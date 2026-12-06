package ebpf

import (
	"bytes"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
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
