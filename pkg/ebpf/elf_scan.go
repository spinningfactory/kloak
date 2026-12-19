package ebpf

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/cilium/ebpf/link"
)

// Reading an executable's ELF without loading it whole.
//
// The binaries kloak attaches are large: node's is 130 MB, with 137,000
// symbols in .symtab (11 MB of names) and 88,000 in .dynsym, and 52 MB of
// .rodata. debug/elf's Symbols and DynamicSymbols build an elf.Symbol, and a
// string, for every symbol, and Section.Data reads a section into one
// buffer: attaching one node process this way allocated 560 MB and grew the
// heap by 160 MB, two at once (a container restart: the NRI hook and the
// exec event attach it together) by 360 MB, and the controller (512 MiB,
// its BPF maps included) was OOM-killed. kloak needs a few symbols and a
// few strings of a binary: these read its sections in windows of
// elfScanChunk bytes, and look a symbol up by its name's offsets in the
// string table, without decoding the other symbols.

// elfScanChunk is the bytes scanSection reads at a time (a variable for the
// tests).
var elfScanChunk = 1 << 20

// scanReader calls fn on successive windows of r's contents, each starting
// with the last overlap bytes of the previous one, so that every substring
// of up to overlap+1 bytes is whole in some window. last reports the window
// that ends r's contents. fn returns false to stop.
func scanReader(r io.Reader, overlap int, fn func(window []byte, last bool) bool) error {
	buf := make([]byte, overlap+elfScanChunk)
	n := 0
	for {
		m, err := io.ReadFull(r, buf[n:])
		n += m
		last := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !last {
			return err
		}
		if !fn(buf[:n], last) || last {
			return nil
		}
		keep := min(overlap, n)
		copy(buf, buf[n-keep:n])
		n = keep
	}
}

// scanSection is scanReader over sec's contents (decompressed).
func scanSection(sec *elf.Section, overlap int, fn func(window []byte, last bool) bool) error {
	if sec.Type == elf.SHT_NOBITS {
		return nil
	}
	return scanReader(sec.Open(), overlap, fn)
}

// sectionContainsAny reports whether sec's contents contain one of markers.
func sectionContainsAny(sec *elf.Section, markers []string) bool {
	if sec.Type == elf.SHT_NOBITS {
		return false
	}
	return readerContainsAny(sec.Open(), markers)
}

// readerContainsAny reports whether r's contents contain one of markers.
func readerContainsAny(r io.Reader, markers []string) bool {
	overlap := 0
	for _, m := range markers {
		overlap = max(overlap, len(m))
	}
	found := false
	_ = scanReader(r, overlap, func(window []byte, _ bool) bool {
		for _, m := range markers {
			if bytes.Contains(window, []byte(m)) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// symbolNamesContainAny reports whether the name of a symbol of f's table
// typ (elf.SHT_SYMTAB or elf.SHT_DYNSYM) contains one of markers. It scans
// the table's string table, which holds its symbols' names (and, for
// .dynstr, the names of the libraries and symbol versions it needs).
func symbolNamesContainAny(f *elf.File, typ elf.SectionType, markers []string) bool {
	for _, sec := range f.Sections {
		if sec.Type != typ || int(sec.Link) <= 0 || int(sec.Link) >= len(f.Sections) {
			continue
		}
		if sectionContainsAny(f.Sections[sec.Link], markers) {
			return true
		}
	}
	return false
}

// scanELFSymbols calls fn, in table order, for each symbol of f's table typ
// (elf.SHT_SYMTAB or elf.SHT_DYNSYM) named one of names, as f.Symbols or
// f.DynamicSymbols would return it (without its version). It returns
// elf.ErrNoSymbols if f has no such table, as they do.
//
// A name is found in the string table first, as every offset where name
// and its terminating NUL are (the linker shares a name's tail with
// another's: "SSL_write" may be the end of "xSSL_write"), and the table's
// entries are then read only for their name's offset.
func scanELFSymbols(f *elf.File, typ elf.SectionType, names []string, fn func(elf.Symbol)) error {
	var symtab *elf.Section
	for _, sec := range f.Sections {
		if sec.Type == typ {
			symtab = sec
			break
		}
	}
	if symtab == nil {
		return elf.ErrNoSymbols
	}
	if int(symtab.Link) <= 0 || int(symtab.Link) >= len(f.Sections) {
		return fmt.Errorf("symbol table %s links no string table", symtab.Name)
	}
	strtab := f.Sections[symtab.Link]

	// The offsets of the names in the string table.
	var needles [][]byte
	var needleNames []string
	overlap := 0
	for _, name := range names {
		if name == "" {
			continue
		}
		needles = append(needles, append([]byte(name), 0))
		needleNames = append(needleNames, name)
		overlap = max(overlap, len(name)+1)
	}
	if len(needles) == 0 {
		return nil
	}
	at := make(map[uint32]string)
	var base int64
	err := scanSection(strtab, overlap, func(window []byte, last bool) bool {
		for i, needle := range needles {
			for from := 0; ; {
				j := bytes.Index(window[from:], needle)
				if j < 0 {
					break
				}
				if off := base + int64(from+j); off <= int64(^uint32(0)) {
					at[uint32(off)] = needleNames[i]
				}
				from += j + 1
			}
		}
		if !last {
			base += int64(len(window) - min(overlap, len(window)))
		}
		return true
	})
	if err != nil {
		return fmt.Errorf("reading %s: %w", strtab.Name, err)
	}
	if len(at) == 0 {
		return nil
	}

	var entSize int
	switch f.Class {
	case elf.ELFCLASS64:
		entSize = elf.Sym64Size
	case elf.ELFCLASS32:
		entSize = elf.Sym32Size
	default:
		return fmt.Errorf("unknown ELF class %v", f.Class)
	}
	bo := f.ByteOrder
	r := symtab.Open()
	buf := make([]byte, entSize*max(1, elfScanChunk/entSize))
	for first := true; ; first = false {
		n, err := io.ReadFull(r, buf)
		n -= n % entSize
		for i := 0; i < n; i += entSize {
			if first && i == 0 {
				continue // the null symbol, which f.Symbols skips
			}
			e := buf[i : i+entSize]
			name, ok := at[bo.Uint32(e[0:4])]
			if !ok {
				continue
			}
			sym := elf.Symbol{Name: name}
			if f.Class == elf.ELFCLASS64 {
				sym.Info, sym.Other = e[4], e[5]
				sym.Section = elf.SectionIndex(bo.Uint16(e[6:8]))
				sym.Value, sym.Size = bo.Uint64(e[8:16]), bo.Uint64(e[16:24])
			} else {
				sym.Value, sym.Size = uint64(bo.Uint32(e[4:8])), uint64(bo.Uint32(e[8:12]))
				sym.Info, sym.Other = e[12], e[13]
				sym.Section = elf.SectionIndex(bo.Uint16(e[14:16]))
			}
			fn(sym)
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return fmt.Errorf("reading %s: %w", symtab.Name, err)
		}
	}
}

// uprobeSymbols are the functions kloak attaches uprobes at by name: an
// executable looks them up together, in one pass over its symbol tables.
var uprobeSymbols = append(append([]string{goTLSWriteSymbol}, tlsWriteSymbols...), cipherInitSymbols...)

// executable is a binary uprobes attach to: link.Executable, with the
// symbols looked up by kloak (offset). Left to look them up itself,
// link.Executable keeps every function of the binary (node: 17 MB, and
// 110 MB allocated on the way) for the few kloak attaches.
type executable struct {
	*link.Executable
	path string

	mu      sync.Mutex
	offsets map[string]symbolOffset // the symbols looked up
}

// symbolOffset is a symbol's uprobe offset, or why it has none.
type symbolOffset struct {
	off uint64
	err error
}

func openExecutable(path string) (*executable, error) {
	ex, err := link.OpenExecutable(path)
	if err != nil {
		return nil, err
	}
	return &executable{Executable: ex, path: path, offsets: make(map[string]symbolOffset)}, nil
}

// offset returns the file offset of function symbol, where its uprobe
// attaches (link.UprobeOptions.Address), as link.Executable resolves it: a
// function (STT_FUNC) of .symtab or .dynsym (.dynsym's if both have it),
// its address made a file offset through the executable segment that maps
// it. It is an error for a symbol that is not there, that the binary
// imports (address 0) or that has size 0, as for link.Executable.
func (ex *executable) offset(symbol string) (uint64, error) {
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if o, ok := ex.offsets[symbol]; ok {
		return o.off, o.err
	}
	names := []string{symbol}
	if len(ex.offsets) == 0 {
		names = append(names, uprobeSymbols...)
	}
	found, err := ex.lookup(names)
	for _, name := range names {
		if _, ok := ex.offsets[name]; ok {
			continue
		}
		o := symbolOffset{err: err}
		if err == nil {
			sym, ok := found[name]
			switch {
			case !ok:
				o.err = fmt.Errorf("symbol %s: %w", name, link.ErrNoSymbol)
			case sym.Value == 0:
				o.err = fmt.Errorf("cannot resolve %s library call '%s': %w", ex.path, name, link.ErrNotSupported)
			case sym.Size == 0:
				o.err = fmt.Errorf("offset 0 is out of range of symbol %s", name)
			default:
				o.off = sym.Value
			}
		}
		ex.offsets[name] = o
	}
	o := ex.offsets[symbol]
	return o.off, o.err
}

// lookup returns the functions of names in ex's symbol tables, their Value
// the file offset.
func (ex *executable) lookup(names []string) (map[string]elf.Symbol, error) {
	f, err := elf.Open(ex.path)
	if err != nil {
		return nil, fmt.Errorf("parse ELF file: %w", err)
	}
	defer func() { _ = f.Close() }()
	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return nil, errors.New("the given file is not an executable or a shared object")
	}
	found := make(map[string]elf.Symbol)
	for _, typ := range []elf.SectionType{elf.SHT_SYMTAB, elf.SHT_DYNSYM} {
		err := scanELFSymbols(f, typ, names, func(s elf.Symbol) {
			if elf.ST_TYPE(s.Info) != elf.STT_FUNC {
				return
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
			found[s.Name] = s
		})
		if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
			return nil, err
		}
	}
	return found, nil
}
