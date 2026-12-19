package ebpf

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cilium/ebpf/link"
)

// elfScanBinaries are ELF files to check the scans against debug/elf: a Go
// binary using crypto/tls, with .symtab (the toolchain's go command: go
// test links its own test binary without one), and the host's libssl and
// libcrypto (.dynsym; a distro's carries no .symtab).
func elfScanBinaries(t *testing.T) []string {
	t.Helper()
	paths := []string{goTLSBinary(t)}
	for _, pattern := range []string{
		"/usr/lib/*-linux-gnu/libcrypto.so.3", "/usr/lib/*-linux-gnu/libssl.so.3",
		"/usr/lib64/libcrypto.so.3", "/usr/lib64/libssl.so.3",
	} {
		m, _ := filepath.Glob(pattern)
		paths = append(paths, m...)
	}
	return paths
}

// goTLSBinary returns a go command (go test's GOROOT, or the PATH's): a Go
// binary with a symbol table, which links crypto/tls.
func goTLSBinary(t *testing.T) string {
	t.Helper()
	if root := os.Getenv("GOROOT"); root != "" {
		if p := filepath.Join(root, "bin", "go"); fileExists(p) {
			return p
		}
	}
	p, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("no go command to read: %v", err)
	}
	return p
}

// withELFScanChunk runs f with scanReader's window at chunk bytes.
func withELFScanChunk(t *testing.T, chunk int, f func()) {
	t.Helper()
	prev := elfScanChunk
	elfScanChunk = chunk
	defer func() { elfScanChunk = prev }()
	f()
}

// sampleSymbolNames returns up to n names of syms, spread over the table,
// with tlsWriteSymbols, cipherInitSymbols and a name no binary has.
func sampleSymbolNames(syms []elf.Symbol, n int) []string {
	names := append(append([]string{"kloak_no_such_symbol"}, tlsWriteSymbols...), cipherInitSymbols...)
	step := max(1, len(syms)/n)
	for i := 0; i < len(syms); i += step {
		if syms[i].Name != "" {
			names = append(names, syms[i].Name)
		}
	}
	return names
}

func symString(s elf.Symbol) string {
	return fmt.Sprintf("%s info=%#x other=%#x sect=%d value=%#x size=%d", s.Name, s.Info, s.Other, s.Section, s.Value, s.Size)
}

// TestScanELFSymbols checks scanELFSymbols finds what debug/elf's Symbols
// and DynamicSymbols return for the same names, in the same order, also
// with windows small enough that names straddle them.
func TestScanELFSymbols(t *testing.T) {
	for _, path := range elfScanBinaries(t) {
		f, err := elf.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, table := range []struct {
			typ  elf.SectionType
			load func() ([]elf.Symbol, error)
		}{{elf.SHT_SYMTAB, f.Symbols}, {elf.SHT_DYNSYM, f.DynamicSymbols}} {
			syms, loadErr := table.load()
			names := sampleSymbolNames(syms, 300)
			want := map[string]bool{}
			for _, n := range names {
				want[n] = true
			}
			var expected []string
			for _, s := range syms {
				if want[s.Name] {
					expected = append(expected, symString(s))
				}
			}
			for _, chunk := range []int{elfScanChunk, 4093} {
				t.Run(fmt.Sprintf("%s/%v/chunk=%d", filepath.Base(path), table.typ, chunk), func(t *testing.T) {
					var got []string
					var err error
					withELFScanChunk(t, chunk, func() {
						err = scanELFSymbols(f, table.typ, names, func(s elf.Symbol) { got = append(got, symString(s)) })
					})
					if errors.Is(loadErr, elf.ErrNoSymbols) {
						if !errors.Is(err, elf.ErrNoSymbols) {
							t.Fatalf("no %v table: got error %v, want elf.ErrNoSymbols", table.typ, err)
						}
						return
					}
					if loadErr != nil || err != nil {
						t.Fatalf("debug/elf: %v, scan: %v", loadErr, err)
					}
					if len(expected) == 0 {
						t.Fatalf("no symbol of %d names found in %d", len(names), len(syms))
					}
					if strings.Join(got, "\n") != strings.Join(expected, "\n") {
						t.Fatalf("scan found\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(expected, "\n"))
					}
				})
			}
		}
		_ = f.Close()
	}
}

// ciliumSymbolOffsets is the oracle for executable.offset: the offsets
// link.Executable resolves (its load, as of cilium/ebpf v0.22).
func ciliumSymbolOffsets(t *testing.T, f *elf.File) map[string]elf.Symbol {
	t.Helper()
	syms, err := f.Symbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		t.Fatal(err)
	}
	dyn, err := f.DynamicSymbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		t.Fatal(err)
	}
	out := map[string]elf.Symbol{}
	for _, s := range append(syms, dyn...) {
		if elf.ST_TYPE(s.Info) != elf.STT_FUNC {
			continue
		}
		for _, prog := range f.Progs {
			if prog.Type != elf.PT_LOAD || prog.Flags&elf.PF_X == 0 {
				continue
			}
			if prog.Vaddr <= s.Value && s.Value < prog.Vaddr+prog.Memsz {
				s.Value = s.Value - prog.Vaddr + prog.Off
				break
			}
		}
		out[s.Name] = s
	}
	return out
}

// TestExecutableOffset checks the uprobe offsets kloak looks up are those
// link.Executable would resolve, and its errors for a symbol it has not.
func TestExecutableOffset(t *testing.T) {
	for _, path := range elfScanBinaries(t) {
		t.Run(filepath.Base(path), func(t *testing.T) {
			f, err := elf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			oracle := ciliumSymbolOffsets(t, f)
			syms, _ := f.Symbols()
			dyn, _ := f.DynamicSymbols()
			names := sampleSymbolNames(append(syms, dyn...), 300)

			ex, err := openExecutable(path)
			if err != nil {
				t.Fatal(err)
			}
			resolved := 0
			for _, name := range names {
				off, err := ex.offset(name)
				want, ok := oracle[name]
				switch {
				case !ok:
					if !errors.Is(err, link.ErrNoSymbol) {
						t.Errorf("%s: not a function: got %#x, %v; want link.ErrNoSymbol", name, off, err)
					}
				case want.Value == 0:
					if !errors.Is(err, link.ErrNotSupported) {
						t.Errorf("%s: imported: got %#x, %v; want link.ErrNotSupported", name, off, err)
					}
				case want.Size == 0:
					if err == nil {
						t.Errorf("%s: size 0: got %#x, want an error", name, off)
					}
				default:
					if err != nil || off != want.Value {
						t.Errorf("%s: got %#x, %v; want %#x", name, off, err, want.Value)
					}
					resolved++
				}
			}
			if resolved == 0 {
				t.Fatalf("none of %d names resolved", len(names))
			}
		})
	}
}

// TestELFScanAllocations bounds what looking up kloak's uprobe symbols in
// a Go binary allocates: the scan's windows, not the symbol
// table (node's took 110 MB through link.Executable, and 560 MB for a whole
// attach with the TLS detections).
func TestELFScanAllocations(t *testing.T) {
	self := goTLSBinary(t)
	allocated := func(f func()) uint64 {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		f()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	scan := allocated(func() {
		ex, err := openExecutable(self)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = ex.offset(goTLSWriteSymbol)
		_, _ = ex.offset("SSL_write")
	})
	load := allocated(func() {
		f, err := elf.Open(self)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		_, _ = f.Symbols()
	})
	t.Logf("lookup allocated %d KiB, debug/elf's Symbols %d KiB", scan>>10, load>>10)
	if limit := uint64(3*elfScanChunk) + 1<<20; scan > limit {
		t.Fatalf("looking up symbols allocated %d bytes, want at most %d (the scan's windows)", scan, limit)
	}
}

// scanTestMarkers are the strings TestScanReaderWindows looks for.
var scanTestMarkers = []string{"openssl_is_boringssl", "vendor/boringssl"}

// TestScanReaderWindows checks the windowed scans find what a scan of the
// whole contents finds, wherever the windows cut: an OpenSSL version and a
// marker at every place around a window's end.
func TestScanReaderWindows(t *testing.T) {
	filler := bytes.Repeat([]byte("abcdefghij"), 20)
	for _, chunk := range []int{1, 2, 7, 13, 64, 100} {
		for at := 0; at < 150; at += 3 {
			data := append([]byte{}, filler...)
			data = append(data[:at], append([]byte("\x00OpenSSL 3.5.10 2026\x00vendor/boringssl"), data[at:]...)...)
			// An older version elsewhere: the best one must win.
			data = append(data, []byte("OpenSSL 3.0 ")...)
			withELFScanChunk(t, chunk, func() {
				got, err := findVersionInReader(bytes.NewReader(data))
				if err != nil || got != findVersionInData(data) || got != "3.5.10" {
					t.Fatalf("chunk %d, at %d: version %q, %v; want %q", chunk, at, got, err, findVersionInData(data))
				}
				if !readerContainsAny(bytes.NewReader(data), scanTestMarkers) {
					t.Fatalf("chunk %d, at %d: marker not found", chunk, at)
				}
				if readerContainsAny(bytes.NewReader(filler), scanTestMarkers) {
					t.Fatalf("chunk %d: marker found in filler", chunk)
				}
			})
		}
	}
	// A version cut by the end of the contents is read as the whole scan
	// reads it.
	for _, tail := range []string{"OpenSSL 3.5", "OpenSSL 3.5.1", "xOpenSSL 3.5.10"} {
		data := append(append([]byte{}, filler...), tail...)
		withELFScanChunk(t, 5, func() {
			if got, _ := findVersionInReader(bytes.NewReader(data)); got != findVersionInData(data) {
				t.Fatalf("tail %q: %q, want %q", tail, got, findVersionInData(data))
			}
		})
	}
}
