package ebpf

import (
	"debug/buildinfo"
	"debug/dwarf"
	"debug/elf"
	"fmt"
	"runtime"
	"strings"
)

// GoTLSOffsets contains struct offsets for extracting the GHASH H key from
// Go's crypto/tls internal structures. The layout must match struct
// go_tls_offsets in tls_uprobe.c exactly.
//
// H extraction chain (3 pointer dereferences + GF(2^128) halving):
//
//	Conn + ConnToCipher → cipher interface data_ptr → AEAD wrapper
//	  + AEADIfaceOff → inner aead interface data_ptr → GCM struct
//	    + H2HiOff / H2LoOff → H×2 (two 64-bit words from productTable[224])
//
// Go's gcmAesInit assembly computes H = AES_K(0^128), byte-swaps, then
// doubles in GF(2^128) before storing at productTable offset 224. The BPF
// code reads the two words and applies GF halving to recover standard H.
//
// The word order at offset 224 is architecture-dependent:
//   - AMD64 (PSHUFB full reversal): hi word at +8, lo word at +0
//   - ARM64 (VREV64 per-lane reversal): hi word at +0, lo word at +8
type GoTLSOffsets struct {
	ConnToCipher uint32 // Conn.out offset + halfConn.cipher offset + 8 (interface data_ptr)
	AEADIfaceOff uint32 // prefixNonceAEAD.aead offset + 8 (interface data_ptr)
	H2HiOff      uint32 // GCM + off → high 64 bits of H×2 (byte-swapped)
	H2LoOff      uint32 // GCM + off → low 64 bits of H×2 (byte-swapped)
	ConnVersOff  uint32 // Conn + off → uint16 negotiated TLS version (e.g. 0x0303, 0x0304)

	// The socket a Conn writes to (go_conn_sock in tls_uprobe.c): the
	// uprobe stages a write's references for that socket only, so a send on
	// another socket of the process does not take them (kloak#383).
	//
	//	Conn + ConnToNetConn → net.Conn interface {itab, data}
	//	  itab + ItabToHash == TCPConnHash → data is a *net.TCPConn
	//	  data + TCPConnToNetFD → *netFD, + NetFDToSysfd → fd
	ConnToNetConn  uint32 // crypto/tls.Conn.conn
	ItabToHash     uint32 // runtime itab's hash (a copy of its type's)
	TCPConnHash    uint32 // *net.TCPConn's type hash, the compiler's (per Go version); 0: unknown, no socket
	TCPConnToNetFD uint32 // net.TCPConn.conn + net.conn.fd
	NetFDToSysfd   uint32 // net.netFD.pfd + internal/poll.FD.Sysfd

	// The net.Conn wrappers the uprobe follows to a *net.TCPConn
	// (goConnWrappers; GO_CONN_WRAPS): an interface value whose itab
	// hash is WrapHash[i] holds a pointer to a struct whose embedded
	// net.Conn is at WrapOff[i]. From DWARF only: none without it.
	WrapCount uint32
	WrapHash  [goConnWraps]uint32
	WrapOff   [goConnWraps]uint32
}

// goTLSOffsetTableBase stores architecture-independent offsets plus the
// productTable base offset. The arch-dependent H2 word offsets are computed
// at lookup time by goTLSOffsetsForArch.
type goTLSOffsetEntry struct {
	ConnToCipher uint32
	AEADIfaceOff uint32
	PDBase       uint32 // GCM + gcmPlatformData + productTable + 224 (H×2 entry)
	ConnVersOff  uint32 // Conn.vers offset (uint16 TLS version)
	// The socket chain (GoTLSOffsets.ConnToNetConn ...). The type hash is
	// the compiler's, a function of the type's name that changed in Go 1.24
	// and 1.25: the same in every binary of a version.
	ConnToNetConn  uint32
	ItabToHash     uint32
	TCPConnHash    uint32
	TCPConnToNetFD uint32
	NetFDToSysfd   uint32
}

// goTLSOffsetTableBase maps Go major.minor versions to base struct offsets.
// Discovered by running tools/go-tls-offsets against binaries built
// with each Go version (see tools/go-tls-offsets/results/go-<v>-<arch>.json
// for the canonical reference values; the test in
// pkg/ebpf/go_tls_offsets_test.go asserts this table matches them).
//
// Two distinct shapes:
//
//	Go 1.20–1.23: GCM struct is `crypto/aes.gcmAsm` — the AES-NI/PCLMULQDQ
//	              path that crypto/cipher.NewGCM(aesBlock) actually returns
//	              at runtime. Layout: ks []uint32 (24-byte slice header) +
//	              productTable [256]byte at offset 24 → PDBase = 24 + 224 = 248.
//	              (crypto/cipher.gcm is the dead software fallback; it has
//	              productTable at offset 32 and earlier table entries used
//	              PDBase=256, off-by-8, which silently broke GMAC for
//	              Go ≤1.23 demos.)
//	Go 1.24+:     GCM moved into `crypto/internal/fips140/aes/gcm.GCM` with
//	              a gcmPlatformData wrapper (gcmPlatformData=504,
//	              productTable=0 → PDBase = 504 + 0 + 224 = 728).
//
// To regenerate / extend (a new Go release ships):
//
//	make go-tls-discover    (Docker; rebuilds fixtures + JSONs)
//	then mirror the JSON values into a new entry below.
var goTLSOffsetTableBase = map[string]goTLSOffsetEntry{
	// Go 1.20–1.23: crypto/aes.gcmAsm (PDBase = 24 + 224 = 248).
	"1.20": {ConnToCipher: 552, AEADIfaceOff: 24, PDBase: 248, ConnVersOff: 64, ConnToNetConn: 0, ItabToHash: 16, TCPConnHash: 0xbc020cb9, TCPConnToNetFD: 0, NetFDToSysfd: 16},
	"1.21": {ConnToCipher: 568, AEADIfaceOff: 24, PDBase: 248, ConnVersOff: 72, ConnToNetConn: 0, ItabToHash: 16, TCPConnHash: 0xbc020cb9, TCPConnToNetFD: 0, NetFDToSysfd: 16},
	"1.22": {ConnToCipher: 568, AEADIfaceOff: 24, PDBase: 248, ConnVersOff: 72, ConnToNetConn: 0, ItabToHash: 16, TCPConnHash: 0xbc020cb9, TCPConnToNetFD: 0, NetFDToSysfd: 16},
	"1.23": {ConnToCipher: 576, AEADIfaceOff: 24, PDBase: 248, ConnVersOff: 72, ConnToNetConn: 0, ItabToHash: 16, TCPConnHash: 0xbc020cb9, TCPConnToNetFD: 0, NetFDToSysfd: 16},
	// Go 1.24+: FIPS module, gcmPlatformData (PDBase = 504 + 0 + 224 = 728).
	"1.24": {ConnToCipher: 576, AEADIfaceOff: 24, PDBase: 728, ConnVersOff: 72, ConnToNetConn: 0, ItabToHash: 16, TCPConnHash: 0x425ea6e6, TCPConnToNetFD: 0, NetFDToSysfd: 16},
	"1.25": {ConnToCipher: 560, AEADIfaceOff: 24, PDBase: 728, ConnVersOff: 72, ConnToNetConn: 0, ItabToHash: 16, TCPConnHash: 0x43fdf3b9, TCPConnToNetFD: 0, NetFDToSysfd: 16},
	"1.26": {ConnToCipher: 560, AEADIfaceOff: 24, PDBase: 728, ConnVersOff: 72, ConnToNetConn: 0, ItabToHash: 16, TCPConnHash: 0x43fdf3b9, TCPConnToNetFD: 0, NetFDToSysfd: 16},
	"1.27": {ConnToCipher: 584, AEADIfaceOff: 24, PDBase: 728, ConnVersOff: 72, ConnToNetConn: 0, ItabToHash: 16, TCPConnHash: 0x43fdf3b9, TCPConnToNetFD: 0, NetFDToSysfd: 16},
}

// goTLSOffsetsForArch converts a base entry to arch-specific GoTLSOffsets
// by applying the correct word order for the H×2 entry.
//
// AMD64 PSHUFB (full 16-byte reversal): hi word at +8, lo word at +0
// ARM64 VREV64 (per-lane 8-byte reversal): hi word at +0, lo word at +8
func goTLSOffsetsForArch(entry goTLSOffsetEntry, goarch string) GoTLSOffsets {
	o := GoTLSOffsets{
		ConnToCipher: entry.ConnToCipher,
		AEADIfaceOff: entry.AEADIfaceOff,
		ConnVersOff:  entry.ConnVersOff,

		ConnToNetConn:  entry.ConnToNetConn,
		ItabToHash:     entry.ItabToHash,
		TCPConnToNetFD: entry.TCPConnToNetFD,
		NetFDToSysfd:   entry.NetFDToSysfd,
		TCPConnHash:    entry.TCPConnHash,
	}
	switch goarch {
	case "amd64":
		o.H2HiOff = entry.PDBase + 8
		o.H2LoOff = entry.PDBase + 0
	default: // arm64 and others with per-lane byte reversal
		o.H2HiOff = entry.PDBase + 0
		o.H2LoOff = entry.PDBase + 8
	}
	return o
}

// DetectGoTLSOffsets reads a Go binary and returns the struct offsets needed
// for H extraction. Tries DWARF first, then falls back to version-based lookup.
func DetectGoTLSOffsets(exePath string) (version string, offsets GoTLSOffsets, err error) {
	version, offsets, _, err = detectGoTLSOffsets(exePath)
	return version, offsets, err
}

// detectGoTLSOffsets is DetectGoTLSOffsets, with the names of the net.Conn
// wrappers it found past goConnWraps (not followed: see wrappers).
func detectGoTLSOffsets(exePath string) (version string, offsets GoTLSOffsets, droppedWraps []string, err error) {
	// Try DWARF-based detection first.
	version, offsets, droppedWraps, err = detectGoTLSFromDWARF(exePath)
	if err == nil {
		return version, offsets, droppedWraps, nil
	}

	// Fall back to buildinfo version lookup.
	version, offsets, err = detectGoTLSByVersion(exePath)
	return version, offsets, nil, err
}

// attrGoRuntimeType is DW_AT_go_runtime_type, on a type's DWARF entry:
// where its runtime descriptor (internal/abi.Type) is, as an offset from
// runtime.types (which every Go binary with a symbol table names, while
// Go 1.27 names no type descriptor or itab).
const attrGoRuntimeType = dwarf.Attr(0x2904)

// goTypesBase is the address of runtime.types, 0 if none.
func goTypesBase(f *elf.File) uint64 {
	var base uint64
	found := false
	_ = scanELFSymbols(f, elf.SHT_SYMTAB, []string{"runtime.types"}, func(s elf.Symbol) {
		if !found {
			base, found = s.Value, true
		}
	})
	return base
}

// readELFU32 reads the uint32 at address addr of f's loaded image.
func readELFU32(f *elf.File, addr uint64) (uint32, bool) {
	for _, sec := range f.Sections {
		if sec.Type != elf.SHT_PROGBITS || sec.Flags&elf.SHF_ALLOC == 0 || addr < sec.Addr || addr+4 > sec.Addr+sec.Size {
			continue
		}
		var b [4]byte
		if _, err := sec.ReadAt(b[:], int64(addr-sec.Addr)); err != nil {
			return 0, false
		}
		return f.ByteOrder.Uint32(b[:]), true
	}
	return 0, false
}

func detectGoTLSByVersion(exePath string) (string, GoTLSOffsets, error) {
	bi, err := buildinfo.ReadFile(exePath)
	if err != nil {
		return "", GoTLSOffsets{}, fmt.Errorf("reading buildinfo from %s: %w", exePath, err)
	}

	majorMinor := extractGoMajorMinor(bi.GoVersion)
	entry, ok := goTLSOffsetTableBase[majorMinor]
	if !ok {
		return bi.GoVersion, GoTLSOffsets{}, fmt.Errorf("unsupported Go version %s (major.minor=%s)", bi.GoVersion, majorMinor)
	}

	// Determine target architecture from the ELF binary, not the host.
	goarch, err := elfGoArch(exePath)
	if err != nil {
		goarch = runtime.GOARCH // fallback to host arch
	}

	return bi.GoVersion, goTLSOffsetsForArch(entry, goarch), nil
}

// elfGoArch returns the GOARCH string for an ELF binary.
func elfGoArch(path string) (string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	switch f.Machine {
	case elf.EM_X86_64:
		return "amd64", nil
	case elf.EM_AARCH64:
		return "arm64", nil
	default:
		return "", fmt.Errorf("unknown ELF machine %v", f.Machine)
	}
}

// detectGoTLSFromDWARF reads the offsets from exePath's DWARF, and names
// the net.Conn wrappers it found past goConnWraps (see wrappers).
func detectGoTLSFromDWARF(exePath string) (version string, offsets GoTLSOffsets, droppedWraps []string, err error) {
	f, err := elf.Open(exePath)
	if err != nil {
		return "", GoTLSOffsets{}, nil, fmt.Errorf("opening ELF %s: %w", exePath, err)
	}
	defer func() { _ = f.Close() }()

	dw, err := f.DWARF()
	if err != nil {
		return "", GoTLSOffsets{}, nil, fmt.Errorf("reading DWARF from %s: %w", exePath, err)
	}

	// Get Go version from buildinfo.
	var goVersion string
	bi, err := buildinfo.ReadFile(exePath)
	if err == nil {
		goVersion = bi.GoVersion
	}

	// Walk DWARF to find our target structs, and the net.Conn wrappers.
	structFields := map[string]map[string]uint32{}
	var tcpConnType uint64 // *net.TCPConn's runtime type descriptor
	wraps := newGoConnWrapScan(dw)
	var dropped []string
	reader := dw.Reader()
	for {
		entry, err := reader.Next()
		if err != nil || entry == nil {
			break
		}
		name, _ := entry.Val(dwarf.AttrName).(string)
		wraps.visit(entry, name)
		if entry.Tag == dwarf.TagPointerType && name == "*net.TCPConn" {
			tcpConnType, _ = entry.Val(attrGoRuntimeType).(uint64)
			continue
		}
		if entry.Tag == dwarf.TagSubprogram {
			reader.SkipChildren()
			continue
		}
		if entry.Tag != dwarf.TagStructType {
			continue
		}

		target := isGoTLSTargetStruct(name)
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
			loc, ok := child.Val(dwarf.AttrDataMemberLoc).(int64)
			if !ok {
				continue
			}
			if target {
				fields[fieldName] = uint32(loc)
			}
			wraps.member(name, child, uint32(loc))
		}
		if target {
			structFields[name] = fields
		}
	}

	// Extract the 3 combined offsets.
	var result GoTLSOffsets
	var missing []string

	// 1. ConnToCipher = Conn.out + halfConn.cipher + 8 (interface data_ptr)
	connOut, ok1 := getField(structFields, "crypto/tls.Conn", "out")
	cipherOff, ok2 := getField(structFields, "crypto/tls.halfConn", "cipher")
	if ok1 && ok2 {
		result.ConnToCipher = connOut + cipherOff + 8
	} else {
		missing = append(missing, "Conn.out or halfConn.cipher")
	}

	// 2. AEADIfaceOff = prefixNonceAEAD.aead (or xorNonceAEAD.aead) + 8
	aeadOff, found := uint32(0), false
	for _, sn := range []string{"crypto/tls.prefixNonceAEAD", "crypto/tls.xorNonceAEAD"} {
		if off, ok := getField(structFields, sn, "aead"); ok {
			aeadOff = off
			found = true
			break
		}
	}
	if found {
		result.AEADIfaceOff = aeadOff + 8
	} else {
		missing = append(missing, "prefixNonceAEAD.aead")
	}

	// 3. H×2 word offsets from productTable offset 224.
	// gcmAesInit stores H×2 (H doubled in GF(2^128)) at productTable[224].
	// The two 64-bit words are in different order on AMD64 vs ARM64.
	pdBase, foundPD := uint32(0), false

	// Go 1.24+: GCM.gcmPlatformData → gcmPlatformData.productTable
	gcmPD, okPD := getField(structFields, "crypto/internal/fips140/aes/gcm.GCM", "gcmPlatformData")
	pdPT, okPT := getField(structFields, "crypto/internal/fips140/aes/gcm.gcmPlatformData", "productTable")
	if okPD && okPT {
		pdBase = gcmPD + pdPT + 224 // H×2 at entry 14 (offset 224 within productTable)
		foundPD = true
	}

	// Go <1.24: prefer crypto/aes.gcmAsm — the AES-NI/PCLMULQDQ runtime
	// type that crypto/cipher.NewGCM(aesBlock) actually returns. Layout:
	// ks []uint32 (24-byte slice header) + productTable [256]byte at
	// offset 24, so PDBase = 24 + 224 = 248. The crypto/cipher.gcm path
	// is the SOFTWARE FALLBACK used only when the cipher.Block lacks
	// gcmAble; its productTable lives 8 bytes later (offset 32) and
	// reading from it produces an off-by-8 garbage value that breaks
	// GMAC for normal AES-NI builds. Mirrors the search order in
	// tools/go-tls-offsets/main.go.
	if !foundPD {
		for _, sn := range []string{
			"crypto/aes.gcmAsm",
			"crypto/aes.gcmAES",
			"crypto/cipher.gcmAES",
			"crypto/cipher.gcmAsm",
			"crypto/cipher.gcm", // software-fallback (no AES-NI)
		} {
			if pt, ok := getField(structFields, sn, "productTable"); ok {
				pdBase = pt + 224
				foundPD = true
				break
			}
		}
	}

	if foundPD {
		// Determine target architecture from the ELF binary.
		goarch := ""
		switch f.Machine {
		case elf.EM_X86_64:
			goarch = "amd64"
		case elf.EM_AARCH64:
			goarch = "arm64"
		}
		if goarch == "amd64" {
			// PSHUFB full 16-byte reversal: hi word at +8, lo word at +0
			result.H2HiOff = pdBase + 8
			result.H2LoOff = pdBase + 0
		} else {
			// ARM64 VREV64 per-lane reversal: hi word at +0, lo word at +8
			result.H2HiOff = pdBase + 0
			result.H2LoOff = pdBase + 8
		}
	} else {
		missing = append(missing, "gcmAES.productTable")
	}

	// 4. ConnVersOff = Conn.vers (uint16 TLS version, e.g. 0x0303 or 0x0304)
	// Not critical — if missing, tc_egress falls back to plaintext_len heuristic.
	if versOff, ok := getField(structFields, "crypto/tls.Conn", "vers"); ok {
		result.ConnVersOff = versOff
	}

	// The socket chain. Not required: without it (TCPConnHash 0) the
	// uprobe stages writes for no socket in particular, as before.
	connConn, ok1 := getField(structFields, "crypto/tls.Conn", "conn")
	itabHash, ok2 := getField(structFields, "internal/abi.ITab", "Hash")
	if !ok2 {
		itabHash, ok2 = getField(structFields, "runtime.itab", "hash")
	}
	tcpConn, ok3 := getField(structFields, "net.TCPConn", "conn")
	connFD, ok4 := getField(structFields, "net.conn", "fd")
	pfd, ok5 := getField(structFields, "net.netFD", "pfd")
	sysfd, ok6 := getField(structFields, "internal/poll.FD", "Sysfd")
	typeHash, ok7 := getField(structFields, "internal/abi.Type", "Hash")
	if !ok7 {
		typeHash, ok7 = getField(structFields, "runtime._type", "hash")
	}
	if base := goTypesBase(f); ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && tcpConnType != 0 && base != 0 {
		if h, ok := readELFU32(f, base+tcpConnType+uint64(typeHash)); ok {
			result.ConnToNetConn = connConn
			result.ItabToHash = itabHash
			result.TCPConnToNetFD = tcpConn + connFD
			result.NetFDToSysfd = pfd + sysfd
			result.TCPConnHash = h
			var kept []goConnWrapper
			kept, dropped = wraps.wrappers(f, base, uint64(typeHash))
			for i, w := range kept {
				result.WrapHash[i] = w.hash
				result.WrapOff[i] = w.off
				result.WrapCount = uint32(i + 1)
			}
		}
	}

	if len(missing) > 0 {
		return goVersion, result, dropped, fmt.Errorf("missing DWARF offsets: %s", strings.Join(missing, ", "))
	}

	return goVersion, result, dropped, nil
}

func getField(structFields map[string]map[string]uint32, structName, fieldName string) (uint32, bool) {
	fields, ok := structFields[structName]
	if !ok {
		return 0, false
	}
	off, ok := fields[fieldName]
	return off, ok
}

func isGoTLSTargetStruct(name string) bool {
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
		// Go 1.24+: moved into the FIPS 140 module. Include the SSH and
		// internal AES variants for parity with tools/go-tls-offsets/main.go;
		// they don't appear in current upstream Go but a future minor or a
		// specific build configuration could expose them.
		"crypto/internal/fips140/aes/gcm.GCM",
		"crypto/internal/fips140/aes/gcm.GCMForSSH",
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
	return false
}

// extractGoMajorMinor returns "1.25" from "go1.25.1" or "go1.25".
func extractGoMajorMinor(version string) string {
	v := strings.TrimPrefix(version, "go")
	parts := strings.SplitN(v, ".", 3)
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return v
}
