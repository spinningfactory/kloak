package ebpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	dto "github.com/prometheus/client_model/go"
)

// goWriteRelease is what the discovery tool (tools/go-tls-offsets) records of
// crypto/tls.(*Conn).Write in a Go release's fixture.
type goWriteRelease struct {
	GoVersion string `json:"go_version"`
	Arch      string `json:"arch"`
	GoWrite   *struct {
		Symbol      string `json:"symbol"`
		Code        string `json:"code"`
		PrologueEnd int    `json:"prologue_end"`
	} `json:"go_write"`
}

// TestGoWriteStackCheckReleases runs the stack-check decoder over
// crypto/tls.(*Conn).Write as every supported Go release compiles it, on
// amd64 and arm64: the code the discovery tool recorded from its fixture in
// tools/go-tls-offsets/results/. The nightly's watcher adds a new release's
// JSON in its PR, so a release whose check the decoder doesn't recognize
// fails that PR here, before kloak attaches its uprobe at the entry for any
// user (goWriteEntryFallbacks); the nightly runs this over the latest patch
// releases.
//
// The end the decoder finds is checked against the compiler's own mark:
// DWARF's prologue_end, which Go puts on the instruction that allocates the
// frame. On arm64 (and amd64 before Go 1.21) that instruction follows the
// stack check; on amd64 since Go 1.21 the frame pointer is saved first
// (PUSHQ BP; MOVQ SP, BP), and nothing else may come between.
func TestGoWriteStackCheckReleases(t *testing.T) {
	pattern := filepath.Join("..", "..", "tools", "go-tls-offsets", "results", "go-*.json")
	paths, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, p := range paths {
		version, arch, ok := parseFixtureFilename(filepath.Base(p))
		if !ok {
			t.Errorf("unparseable result filename: %s", p)
			continue
		}
		seen[extractGoMajorMinor(version)+"-"+arch] = true
		t.Run(version+"-"+arch, func(t *testing.T) {
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			var rel goWriteRelease
			if err := json.Unmarshal(data, &rel); err != nil {
				t.Fatalf("parse %s: %v", p, err)
			}
			w := rel.GoWrite
			if w == nil || w.Code == "" {
				t.Fatalf("%s has no go_write: regenerate it with tools/go-tls-offsets", p)
			}
			if w.Symbol != "crypto/tls.(*Conn).Write" {
				t.Fatalf("go_write is %s", w.Symbol)
			}
			code, err := hex.DecodeString(w.Code)
			if err != nil {
				t.Fatal(err)
			}
			var machine elf.Machine
			switch rel.Arch {
			case "amd64":
				machine = elf.EM_X86_64
			case "arm64":
				machine = elf.EM_AARCH64
			default:
				t.Fatalf("arch %q", rel.Arch)
			}
			end, err := goStackCheckEnd(machine, code)
			if err != nil {
				t.Fatalf("%s %s: %v: kloak would attach Write's uprobe at its entry", rel.GoVersion, rel.Arch, err)
			}
			if w.PrologueEnd < 0 {
				t.Fatalf("%s has no prologue_end", p)
			}
			between := code[end:min(max(end, w.PrologueEnd), len(code))]
			fpSave := []byte{0x55, 0x48, 0x89, 0xe5} // PUSHQ BP; MOVQ SP, BP
			if end > w.PrologueEnd || len(between) != 0 && (machine != elf.EM_X86_64 || !bytes.Equal(between, fpSave)) {
				t.Fatalf("%s %s: the stack check ends at %#x, but the frame is allocated at %#x (prologue_end), after % x",
					rel.GoVersion, rel.Arch, end, w.PrologueEnd, between)
			}
			t.Logf("%s %s: the stack check ends at %#x, prologue_end %#x", rel.GoVersion, rel.Arch, end, w.PrologueEnd)
		})
	}
	// Every Go release the offset table supports, on both arches.
	for v := range goTLSOffsetTableBase {
		for _, arch := range []string{"amd64", "arm64"} {
			if !seen[v+"-"+arch] {
				t.Errorf("no tools/go-tls-offsets/results/go-%s-%s.json: Go %s %s's Write is not checked", v, arch, v, arch)
			}
		}
	}
}

// TestCountGoWriteEntryFallback checks the path that counts a Go Write
// uprobe attached at the entry: goFuncBodyOffset's error for a function
// whose stack check is gone (a NOSPLIT frame setup in its place), and for
// one it cannot read, is counted under its reason, and only there. A
// function with its stack check gets the offset past it.
func TestCountGoWriteEntryFallback(t *testing.T) {
	// goFuncBodyOffset reads any Go function; the code is "arm64 small",
	// whose stack check ends at 12.
	const sym = "main.(*conn).write"
	small := goStackCheckCode(t, goStackCheckCases[3].code)
	off, err := goFuncBodyOffset(writeGoELF(t, elf.EM_AARCH64, sym, small), sym)
	if err != nil || off != goTestELFTextOff+12 {
		t.Fatalf("goFuncBodyOffset of a function with its stack check = %#x, %v; want %#x", off, err, goTestELFTextOff+12)
	}
	nosplit := append([]byte{0xfe, 0x0f, 0x1d, 0xf8}, small[4:]...) // str x30, [sp, #-48]!
	_, unrecognized := goFuncBodyOffset(writeGoELF(t, elf.EM_AARCH64, sym, nosplit), sym)
	if !errors.Is(unrecognized, errNoGoStackCheck) {
		t.Fatalf("goFuncBodyOffset of a function without its stack check: %v, want errNoGoStackCheck", unrecognized)
	}
	_, unreadable := goFuncBodyOffset(writeGoELF(t, elf.EM_AARCH64, sym, nil), sym)
	if unreadable == nil || errors.Is(unreadable, errNoGoStackCheck) {
		t.Fatalf("goFuncBodyOffset of a function of size 0: %v, want another error", unreadable)
	}

	for _, c := range []struct {
		err  error
		want string
	}{
		{unrecognized, goWriteFallbackStackCheck},
		{unreadable, goWriteFallbackUnreadable},
	} {
		before := map[string]float64{}
		for _, r := range []string{goWriteFallbackStackCheck, goWriteFallbackUnreadable} {
			before[r] = goWriteEntryFallbacksOf(t, r)
		}
		if got := countGoWriteEntryFallback(c.err); got != c.want {
			t.Errorf("countGoWriteEntryFallback(%v) = %q, want %q", c.err, got, c.want)
		}
		for r, v := range before {
			want := v
			if r == c.want {
				want++
			}
			if got := goWriteEntryFallbacksOf(t, r); got != want {
				t.Errorf("after %v: kloak_go_write_uprobe_entry_fallbacks_total{reason=%q} = %v, want %v", c.err, r, got, want)
			}
		}
	}
}

// goTestELFTextOff is the file offset of writeGoELF's code.
const goTestELFTextOff = 0x200

// writeGoELF writes a minimal Go executable for goFuncBodyOffset: an ELF
// whose one executable segment holds code as function sym, with a
// .go.buildinfo section and a symbol table. The test binary itself has no
// symbol table (go test links it with -s).
func writeGoELF(t *testing.T, machine elf.Machine, sym string, code []byte) string {
	t.Helper()
	const vaddr = 0x400000 + goTestELFTextOff
	shstr := "\x00.text\x00.go.buildinfo\x00.symtab\x00.strtab\x00.shstrtab\x00"
	name := func(s string) uint32 { return uint32(bytes.Index([]byte(shstr), []byte("\x00"+s+"\x00")) + 1) }
	strtab := "\x00" + sym + "\x00"
	var symtab bytes.Buffer
	for _, s := range []elf.Sym64{{}, {Name: 1, Info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC), Shndx: 1, Value: vaddr, Size: uint64(len(code))}} {
		if err := binary.Write(&symtab, binary.LittleEndian, s); err != nil {
			t.Fatal(err)
		}
	}
	// Sections, from goTestELFTextOff: .text, .go.buildinfo (32 zero
	// bytes), .symtab, .strtab, .shstrtab, then the section headers.
	buildinfoOff := uint64(goTestELFTextOff + len(code))
	symtabOff := buildinfoOff + 32
	strtabOff := symtabOff + uint64(symtab.Len())
	shstrOff := strtabOff + uint64(len(strtab))
	shOff := shstrOff + uint64(len(shstr))
	sections := []elf.Section64{
		{},
		{Name: name(".text"), Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR), Addr: vaddr, Off: goTestELFTextOff, Size: uint64(len(code))},
		{Name: name(".go.buildinfo"), Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Off: buildinfoOff, Size: 32},
		{Name: name(".symtab"), Type: uint32(elf.SHT_SYMTAB), Off: symtabOff, Size: uint64(symtab.Len()), Link: 4, Info: 1, Entsize: 24},
		{Name: name(".strtab"), Type: uint32(elf.SHT_STRTAB), Off: strtabOff, Size: uint64(len(strtab))},
		{Name: name(".shstrtab"), Type: uint32(elf.SHT_STRTAB), Off: shstrOff, Size: uint64(len(shstr))},
	}
	hdr := elf.Header64{
		Type: uint16(elf.ET_EXEC), Machine: uint16(machine), Version: uint32(elf.EV_CURRENT),
		Phoff: 64, Shoff: shOff, Ehsize: 64, Phentsize: 56, Phnum: 1, Shentsize: 64,
		Shnum: uint16(len(sections)), Shstrndx: uint16(len(sections) - 1),
	}
	copy(hdr.Ident[:], elf.ELFMAG)
	hdr.Ident[elf.EI_CLASS], hdr.Ident[elf.EI_DATA], hdr.Ident[elf.EI_VERSION] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)
	prog := elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Off: goTestELFTextOff, Vaddr: vaddr,
		Paddr: vaddr, Filesz: uint64(len(code)), Memsz: uint64(len(code)), Align: 0x1000}

	var b bytes.Buffer
	for _, v := range []any{hdr, prog} {
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	b.Write(make([]byte, goTestELFTextOff-b.Len()))
	b.Write(code)
	b.Write(make([]byte, 32))
	b.Write(symtab.Bytes())
	b.WriteString(strtab)
	b.WriteString(shstr)
	if err := binary.Write(&b, binary.LittleEndian, sections); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "go-exe")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func goWriteEntryFallbacksOf(t *testing.T, reason string) float64 {
	t.Helper()
	var m dto.Metric
	if err := goWriteEntryFallbacks.WithLabelValues(reason).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}
