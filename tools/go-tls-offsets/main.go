// go-tls-offsets discovers the struct offsets needed by kloak's eBPF code
// to extract the GHASH H key from Go's crypto/tls internal structures.
//
// It reads DWARF debug info from a Go binary and prints the offset chain:
//
//	tls.Conn → halfConn.cipher (interface) → AEAD wrapper → GCM.productTable → H×2
//
// The output matches the go_tls_offsets struct in tls_uprobe.c:
//   - conn_to_cipher: combined offset to cipher interface data_ptr
//   - aead_iface_off: offset to inner aead interface data_ptr
//   - h2_hi_off: GCM offset to high 64-bit word of H×2
//   - h2_lo_off: GCM offset to low 64-bit word of H×2
//
// Usage:
//
//	go run ./tools/go-tls-offsets /path/to/go-binary
//	go run ./tools/go-tls-offsets  # uses itself as the binary
package main

import (
	"debug/buildinfo"
	"debug/dwarf"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// OffsetResult matches the go_tls_offsets BPF struct layout.
type OffsetResult struct {
	GoVersion    string `json:"go_version"`
	Arch         string `json:"arch"`
	ConnToCipher uint32 `json:"conn_to_cipher"` // Conn.out + halfConn.cipher + 8
	AEADIfaceOff uint32 `json:"aead_iface_off"` // prefixNonceAEAD.aead + 8
	H2HiOff      uint32 `json:"h2_hi_off"`      // GCM + off → high 64 bits of H×2
	H2LoOff      uint32 `json:"h2_lo_off"`      // GCM + off → low 64 bits of H×2
	ConnVersOff  uint32 `json:"conn_vers_off"`  // Conn.vers (uint16 TLS version)
	// The socket a Conn writes to (go_conn_sock in tls_uprobe.c): Conn.conn
	// (a net.Conn), its itab's type hash, which must be *net.TCPConn's, then
	// the TCPConn's netFD and its fd.
	ConnToNetConn  uint32 `json:"conn_to_netconn"`  // Conn.conn
	ItabToHash     uint32 `json:"itab_to_hash"`     // itab.hash
	TCPConnHash    uint32 `json:"tcpconn_hash"`     // *net.TCPConn's type hash (its itabs')
	TCPConnToNetFD uint32 `json:"tcpconn_to_netfd"` // TCPConn.conn + conn.fd
	NetFDToSysfd   uint32 `json:"netfd_to_sysfd"`   // netFD.pfd + poll.FD.Sysfd
	Notes          string `json:"notes,omitempty"`

	// GoWrite is crypto/tls.(*Conn).Write's machine code, which kloak's
	// uprobe attaches to past its stack-split check: the unit tests of
	// pkg/ebpf run the stack-check decoder (go_stack_check.go) over it for
	// every committed (Go version, arch), so a release whose check the
	// decoder doesn't recognize fails CI instead of falling back at runtime.
	GoWrite *FuncCode `json:"go_write,omitempty"`

	// Raw offsets for debugging (not used by BPF).
	Raw struct {
		ConnOut      uint32 `json:"conn_out"`
		CipherOff    uint32 `json:"cipher_off"`
		AEADOff      uint32 `json:"aead_off"`
		ProductTable uint32 `json:"product_table"`
		PDBase       uint32 `json:"pd_base"` // productTable + 224 (H×2 entry)
	} `json:"raw"`
}

func main() {
	path := os.Args[0]
	if len(os.Args) > 1 {
		path = os.Args[1]
	}

	fmt.Fprintf(os.Stderr, "Analyzing: %s\n", path)

	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not read buildinfo: %v\n", err)
	} else {
		fmt.Fprintf(os.Stderr, "Go version: %s\n", bi.GoVersion)
	}

	f, err := elf.Open(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error opening ELF: %v\n", err)
		os.Exit(1)
	}

	dw, err := f.DWARF()
	if err != nil {
		_ = f.Close()
		fmt.Fprintf(os.Stderr, "Error reading DWARF: %v\n", err)
		fmt.Fprintf(os.Stderr, "Binary may be stripped (-ldflags='-s -w'). DWARF is required.\n")
		os.Exit(1)
	}

	result := OffsetResult{}
	if bi != nil {
		result.GoVersion = bi.GoVersion
	}
	switch f.Machine {
	case elf.EM_X86_64:
		result.Arch = "amd64"
	case elf.EM_AARCH64:
		result.Arch = "arm64"
	default:
		result.Arch = fmt.Sprintf("unknown(%d)", f.Machine)
	}

	// Walk DWARF entries to find target structs.
	structs := map[string]map[string]uint32{}
	var tcpConnType uint64 // *net.TCPConn's runtime type descriptor
	reader := dw.Reader()
	for {
		entry, err := reader.Next()
		if err != nil || entry == nil {
			break
		}
		name, _ := entry.Val(dwarf.AttrName).(string)
		if entry.Tag == dwarf.TagPointerType && name == "*net.TCPConn" {
			tcpConnType, _ = entry.Val(attrGoRuntimeType).(uint64)
			continue
		}
		if entry.Tag != dwarf.TagStructType {
			continue
		}
		if !isTargetStruct(name) {
			reader.SkipChildren()
			continue
		}

		fmt.Fprintf(os.Stderr, "\nFound struct: %s\n", name)
		fields := map[string]uint32{}
		for {
			child, err := reader.Next()
			if err != nil || child == nil || child.Tag == 0 {
				break
			}
			if child.Tag != dwarf.TagMember {
				continue
			}
			fieldName, _ := child.Val(dwarf.AttrName).(string)
			var offset uint32
			if loc, ok := child.Val(dwarf.AttrDataMemberLoc).(int64); ok {
				offset = uint32(loc)
			}
			fields[fieldName] = offset
			fmt.Fprintf(os.Stderr, "  .%s = %d\n", fieldName, offset)
		}
		structs[name] = fields
	}

	// Compute combined offsets matching BPF struct layout.
	var missing []string

	// 1. ConnToCipher = Conn.out + halfConn.cipher + 8 (interface data_ptr)
	connOut, ok1 := getField(structs, "crypto/tls.Conn", "out")
	cipherOff, ok2 := getField(structs, "crypto/tls.halfConn", "cipher")
	if ok1 && ok2 {
		result.Raw.ConnOut = connOut
		result.Raw.CipherOff = cipherOff
		result.ConnToCipher = connOut + cipherOff + 8
		fmt.Fprintf(os.Stderr, "\nConnToCipher = %d + %d + 8 = %d\n", connOut, cipherOff, result.ConnToCipher)
	} else {
		missing = append(missing, "Conn.out or halfConn.cipher")
	}

	// 2. AEADIfaceOff = prefixNonceAEAD.aead (or xorNonceAEAD.aead) + 8
	for _, sn := range []string{"crypto/tls.prefixNonceAEAD", "crypto/tls.xorNonceAEAD"} {
		if off, ok := getField(structs, sn, "aead"); ok {
			result.Raw.AEADOff = off
			result.AEADIfaceOff = off + 8
			fmt.Fprintf(os.Stderr, "AEADIfaceOff = %d + 8 = %d (from %s)\n", off, result.AEADIfaceOff, sn)
			break
		}
	}
	if result.AEADIfaceOff == 0 {
		missing = append(missing, "prefixNonceAEAD.aead or xorNonceAEAD.aead")
	}

	// ConnVersOff = Conn.vers (uint16 — negotiated TLS version, e.g. 0x0303).
	// Not strictly required by the data plane (tc_egress falls back to a
	// plaintext_len heuristic when 0xFFFFFFFF), but the table carries it for
	// determinism. Emit only if DWARF has it.
	if versOff, ok := getField(structs, "crypto/tls.Conn", "vers"); ok {
		result.ConnVersOff = versOff
		fmt.Fprintf(os.Stderr, "ConnVersOff = %d (Conn.vers)\n", versOff)
	}

	// The socket chain.
	connConn, ok1 := getField(structs, "crypto/tls.Conn", "conn")
	itabHash, ok2 := getField(structs, "internal/abi.ITab", "Hash")
	if !ok2 {
		itabHash, ok2 = getField(structs, "runtime.itab", "hash")
	}
	tcpConn, ok3 := getField(structs, "net.TCPConn", "conn")
	connFD, ok4 := getField(structs, "net.conn", "fd")
	pfd, ok5 := getField(structs, "net.netFD", "pfd")
	sysfd, ok6 := getField(structs, "internal/poll.FD", "Sysfd")
	typeHash, ok7 := getField(structs, "internal/abi.Type", "Hash")
	if !ok7 {
		typeHash, ok7 = getField(structs, "runtime._type", "hash")
	}
	if ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && tcpConnType != 0 && typesBase(f) != 0 {
		result.ConnToNetConn = connConn
		result.ItabToHash = itabHash
		result.TCPConnToNetFD = tcpConn + connFD
		result.NetFDToSysfd = pfd + sysfd
		result.TCPConnHash = readU32(f, typesBase(f)+tcpConnType+uint64(typeHash))
		// Every itab of the type copies its hash: check it on one, when the
		// linker names them (not from Go 1.27 on).
		if h, ok := itabTypeHash(f, "*net.TCPConn", itabHash); ok && h != result.TCPConnHash {
			missing = append(missing, fmt.Sprintf("*net.TCPConn hash: type %#x, itab %#x", result.TCPConnHash, h))
		}
		fmt.Fprintf(os.Stderr, "Socket chain: conn %d, itab hash %d (*net.TCPConn %#x), netFD %d, Sysfd %d\n",
			result.ConnToNetConn, result.ItabToHash, result.TCPConnHash, result.TCPConnToNetFD, result.NetFDToSysfd)
	}
	if result.TCPConnHash == 0 {
		missing = append(missing, "socket chain (Conn.conn, itab.hash, *net.TCPConn itab, netFD.pfd.Sysfd)")
	}

	// 3. H×2 word offsets from productTable.
	// gcmAesInit stores H×2 (H doubled in GF(2^128)) at productTable offset 224.
	// The two 64-bit words have architecture-dependent order:
	//   AMD64 PSHUFB: hi at +8, lo at +0
	//   ARM64 VREV64: hi at +0, lo at +8
	pdBase, foundPD := uint32(0), false

	// Go 1.24+: GCM.gcmPlatformData → gcmPlatformData.productTable
	gcmPD, okPD := getField(structs, "crypto/internal/fips140/aes/gcm.GCM", "gcmPlatformData")
	pdPT, okPT := getField(structs, "crypto/internal/fips140/aes/gcm.gcmPlatformData", "productTable")
	if okPD && okPT {
		pdBase = gcmPD + pdPT + 224
		foundPD = true
		fmt.Fprintf(os.Stderr, "PDBase = GCM.gcmPlatformData(%d) + productTable(%d) + 224 = %d\n", gcmPD, pdPT, pdBase)
	}

	// Go <1.24: prefer crypto/aes.gcmAsm — the AES-NI/PCLMULQDQ-optimized
	// path that crypto/cipher.NewGCM(aesBlock) actually returns at runtime
	// when the CPU supports it. crypto/cipher.gcm is the SOFTWARE FALLBACK
	// used only when the cipher.Block doesn't implement gcmAble; the AEAD
	// interface in a normal TLS process points to *gcmAsm, not *gcm. Old
	// versions of this tool used cipher.gcm offsets and produced offsets
	// that were correct for the dead fallback type but wrong for the
	// runtime type — `pd_base` was off by 8 bytes (cipher.gcm has its
	// productTable at offset 32 after a 16-byte cipher iface; gcmAsm has
	// it at offset 24 after a 24-byte slice header `ks []uint32`). That
	// 8-byte miss made BPF read garbage, fail GMAC, and silently drop
	// every rewrite for Go 1.20–1.23 demos.
	//
	// `gcmAES` / `gcmAESCBC` are kept as forward-compat hooks; if a future
	// Go ships either, fall back to them (and finally to crypto/cipher.gcm
	// for builds without AES-NI, where the fallback type IS the runtime
	// type — those produce correct offsets too).
	if !foundPD {
		for _, sn := range []string{
			"crypto/aes.gcmAsm",
			"crypto/aes.gcmAES",
			"crypto/cipher.gcmAES",
			"crypto/cipher.gcmAsm",
			"crypto/cipher.gcm", // software-fallback path (no AES-NI)
		} {
			if pt, ok := getField(structs, sn, "productTable"); ok {
				pdBase = pt + 224
				foundPD = true
				fmt.Fprintf(os.Stderr, "PDBase = %s.productTable(%d) + 224 = %d\n", sn, pt, pdBase)
				break
			}
		}
	}

	if foundPD {
		result.Raw.ProductTable = pdBase - 224
		result.Raw.PDBase = pdBase
		if result.Arch == "amd64" {
			result.H2HiOff = pdBase + 8
			result.H2LoOff = pdBase
		} else {
			result.H2HiOff = pdBase
			result.H2LoOff = pdBase + 8
		}
		fmt.Fprintf(os.Stderr, "H2HiOff = %d, H2LoOff = %d (arch=%s)\n", result.H2HiOff, result.H2LoOff, result.Arch)
	} else {
		missing = append(missing, "productTable")
	}

	const goWriteSym = "crypto/tls.(*Conn).Write"
	if fc, err := funcCode(f, dw, goWriteSym); err == nil {
		result.GoWrite = fc
		fmt.Fprintf(os.Stderr, "GoWrite = %s, %d bytes, prologue_end %d\n", goWriteSym, len(fc.Code)/2, fc.PrologueEnd)
	} else {
		missing = append(missing, goWriteSym+" ("+err.Error()+")")
	}

	if len(missing) > 0 {
		result.Notes = fmt.Sprintf("Missing: %s", strings.Join(missing, ", "))
		fmt.Fprintf(os.Stderr, "\nWARNING: missing offsets: %s\n", result.Notes)
		fmt.Fprintf(os.Stderr, "Available structs found:\n")
		for name := range structs {
			fmt.Fprintf(os.Stderr, "  %s\n", name)
		}
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(result); err != nil {
		_ = f.Close()
		fmt.Fprintf(os.Stderr, "Error encoding JSON: %v\n", err)
		os.Exit(1)
	}
	_ = f.Close()
}

// FuncCode is a function's machine code, as the uprobe sees it.
type FuncCode struct {
	Symbol string `json:"symbol"`
	// Code is the function's bytes, from its first instruction to its end
	// (the symbol's size), in hex.
	Code string `json:"code"`
	// PrologueEnd is the offset of the first instruction DWARF's line table
	// marks prologue_end, which the Go compiler puts on the instruction
	// that allocates the frame (after the stack check), or -1.
	PrologueEnd int `json:"prologue_end"`
}

// funcCode reads symbol's machine code and prologue_end from f.
func funcCode(f *elf.File, dw *dwarf.Data, symbol string) (*FuncCode, error) {
	syms, err := f.Symbols()
	if err != nil {
		return nil, err
	}
	var sym *elf.Symbol
	for i := range syms {
		if syms[i].Name == symbol && elf.ST_TYPE(syms[i].Info) == elf.STT_FUNC {
			sym = &syms[i]
			break
		}
	}
	if sym == nil || sym.Size == 0 {
		return nil, fmt.Errorf("no function %s", symbol)
	}
	var code []byte
	for _, sec := range f.Sections {
		if sec.Type == elf.SHT_PROGBITS && sec.Flags&elf.SHF_EXECINSTR != 0 &&
			sym.Value >= sec.Addr && sym.Value+sym.Size <= sec.Addr+sec.Size {
			code = make([]byte, sym.Size)
			if _, err := sec.ReadAt(code, int64(sym.Value-sec.Addr)); err != nil {
				return nil, err
			}
			break
		}
	}
	if code == nil {
		return nil, fmt.Errorf("no executable section holds %s", symbol)
	}
	fc := &FuncCode{Symbol: symbol, Code: hex.EncodeToString(code), PrologueEnd: -1}
	r := dw.Reader()
	for {
		cu, err := r.Next()
		if err != nil || cu == nil {
			break
		}
		if cu.Tag != dwarf.TagCompileUnit {
			r.SkipChildren()
			continue
		}
		r.SkipChildren()
		lr, err := dw.LineReader(cu)
		if err != nil || lr == nil {
			continue
		}
		var le dwarf.LineEntry
		for lr.Next(&le) == nil {
			if le.PrologueEnd && le.Address >= sym.Value && le.Address < sym.Value+sym.Size {
				if off := int(le.Address - sym.Value); fc.PrologueEnd < 0 || off < fc.PrologueEnd {
					fc.PrologueEnd = off
				}
			}
		}
	}
	return fc, nil
}

func getField(structs map[string]map[string]uint32, structName, fieldName string) (uint32, bool) {
	fields, ok := structs[structName]
	if !ok {
		return 0, false
	}
	off, ok := fields[fieldName]
	return off, ok
}

func isTargetStruct(name string) bool {
	targets := []string{
		"crypto/tls.Conn",
		"crypto/tls.halfConn",
		"crypto/tls.prefixNonceAEAD",
		"crypto/tls.xorNonceAEAD",
		// Go 1.20–1.23: AES-NI runtime type lives in crypto/aes; crypto/cipher
		// types are the software fallback used when AES-NI is unavailable.
		"crypto/aes.gcmAsm",
		"crypto/aes.gcmAES",
		"crypto/cipher.gcm",
		"crypto/cipher.gcmAES",
		"crypto/cipher.gcmAsm",
		// Go 1.24+: GCM struct moved into the FIPS 140 module.
		"crypto/internal/fips140/aes/gcm.GCMForSSH",
		"crypto/internal/fips140/aes/gcm.GCM",
		"crypto/internal/fips140/aes/gcm.gcmAES",
		"crypto/internal/fips140/aes/gcm.gcmPlatformData",
		// The socket chain.
		"internal/abi.ITab",
		"runtime.itab",
		"internal/abi.Type",
		"runtime._type",
		"net.TCPConn",
		"net.conn",
		"net.netFD",
		"internal/poll.FD",
	}
	for _, t := range targets {
		if name == t {
			return true
		}
	}
	// Also match any struct containing "gcm" or "GCM" for discovery.
	if strings.Contains(name, "gcm") || strings.Contains(name, "GCM") {
		return true
	}
	return false
}

// attrGoRuntimeType is DW_AT_go_runtime_type: where a Go type's runtime
// descriptor (internal/abi.Type) is, as an offset from runtime.types.
const attrGoRuntimeType = dwarf.Attr(0x2904)

// typesBase is the address of runtime.types, 0 if none.
func typesBase(f *elf.File) uint64 {
	syms, err := f.Symbols()
	if err != nil {
		return 0
	}
	for _, sym := range syms {
		if sym.Name == "runtime.types" {
			return sym.Value
		}
	}
	return 0
}

// readU32 reads the uint32 at address addr of f's loaded image, 0 if none.
func readU32(f *elf.File, addr uint64) uint32 {
	for _, sec := range f.Sections {
		if sec.Type != elf.SHT_PROGBITS || sec.Flags&elf.SHF_ALLOC == 0 || addr < sec.Addr || addr+4 > sec.Addr+sec.Size {
			continue
		}
		var b [4]byte
		if _, err := sec.ReadAt(b[:], int64(addr-sec.Addr)); err != nil {
			return 0
		}
		return f.ByteOrder.Uint32(b[:])
	}
	return 0
}

// itabTypeHash returns the type hash an itab for type name ("*net.TCPConn")
// holds at itabToHash, if the linker named one.
func itabTypeHash(f *elf.File, name string, itabToHash uint32) (uint32, bool) {
	syms, err := f.Symbols()
	if err != nil {
		return 0, false
	}
	for _, sym := range syms {
		if strings.HasPrefix(sym.Name, "go:itab."+name+",") || strings.HasPrefix(sym.Name, "go.itab."+name+",") {
			return readU32(f, sym.Value+uint64(itabToHash)), true
		}
	}
	return 0, false
}
