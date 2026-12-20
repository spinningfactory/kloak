package ebpf

import (
	"debug/elf"
	"fmt"
	"strings"
)

// BoringSSLOffsets contains the struct offsets for walking an SSL* object to
// the AES-GCM hash key on a BoringSSL build. Unlike OpenSSL — whose provider
// GCM context persists the raw 16-byte hash subkey H (gcm128_context.H) —
// BoringSSL's GCM128_KEY stores only the precomputed, platform-specific GHASH
// powers table (Htable); the raw subkey ghash_key = AES_encrypt(0) is a local
// in CRYPTO_gcm128_init_aes_key that is discarded after the table is built.
//
// The chain is shorter than OpenSSL's (no OSSL_RECORD_LAYER indirection):
//
//	SSL* + SSLToS3        → SSL3_STATE*       (pointer deref)
//	     + S3ToAEAD       → SSLAEADContext*   (pointer deref; UniquePtr aead_write_ctx)
//	     + AEADToAESKey    → AES_KEY.rd_key   (direct read of the round-key schedule)
//
// and, for the records' layout, SSL3_STATE* + S3ToVersion → uint16_t version.
//
// AEADToAESKey collapses the embedded hops SSLAEADContext.ctx_ (EVP_AEAD_CTX,
// an embedded ScopedEVP_AEAD_CTX) → EVP_AEAD_CTX.state (embedded union) →
// aead_aes_gcm_ctx.key (GCM128_KEY) → gcm128_key_st.aes (AES_KEY). All hops
// after the first two are embedded structs, so AEADToAESKey is one additive
// offset.
//
// Why the AES_KEY and not the GHASH table: BoringSSL's GCM128_KEY persists
// only the precomputed, CPU-specific GHASH powers table (Htable) — never the
// raw 16-byte subkey H that kloak's tag recomputation needs. But it DOES keep
// the AES round-key schedule, and BoringSSL itself derives H exactly as
// H = AES_encrypt(0) over that schedule (see CRYPTO_gcm128_init_aes_key). So
// the BPF data plane reads AES_KEY.rd_key + rounds and recomputes
// H = AES_block(0) in-kernel (see the BoringSSL branch in
// pkg/ebpf/bpf/tls_uprobe.c). This is architecture- and GHASH-impl-independent,
// unlike recovering H from the Htable representation.
//
// AES_KEY layout: uint32_t rd_key[60] then uint32_t rounds, so the round count
// sits at AESKeyRoundsOff (240) bytes past rd_key.
//
// Offsets are discovered via pahole in tools/boringssl-offsets/ and committed
// to tools/boringssl-offsets/results/; TestBoringSSLOffsets_AgainstReferenceJSON
// asserts this table matches them.
type BoringSSLOffsets struct {
	SSLToS3  uint32 // SSL* → SSL3_STATE* (pointer deref)
	S3ToAEAD uint32 // SSL3_STATE* → SSLAEADContext* (pointer deref, aead_write_ctx)
	// S3ToVersion is SSL3_STATE.version's offset: the connection's protocol
	// version (uint16_t, 0x0303 / 0x0304, 0 until negotiated). The data plane
	// reads it at each write for the records' layout (explicit nonce, inner
	// content type), without which a write can only be rewritten when it
	// fits one record. 0 = unknown: such writes then go out as written.
	S3ToVersion  uint32
	AEADToAESKey uint32 // SSLAEADContext* → AES_KEY.rd_key (direct read)
	SSLToWBIO    uint32 // SSL* → wbio BIO* (socket fd recovery, same role as OpenSSL)
	// BIOToNum is BIO.num's offset: a socket BIO's fd, 0 in a memory BIO. It
	// tells a socket write (records anchored at its send) from a memory-BIO
	// one (Bun: one-record writes only); BoringSSL's BIO is not OpenSSL's.
	BIOToNum uint32
	// S3ToClientRandom is SSL3_STATE.client_random's offset, the connection's
	// ClientHello random: a memory-BIO write (Bun) is published only on the
	// socket whose first ClientHello carried it. SSLToMaxSendFragment is the
	// SSL's max_send_fragment (uint16_t): every record of a write but its last
	// carries that many bytes, which places a memory-BIO write's records on
	// the wire. 0 = unknown: memory-BIO writes are then rewritten only when
	// they fit one record.
	S3ToClientRandom     uint32
	SSLToMaxSendFragment uint32
	// S3ToWriteSequence is SSL3_STATE.write_sequence (uint64_t), the records
	// sealed in the current epoch, and S3ToUnreportedBytes /
	// S3ToPendingWrite are unreported_bytes_written (size_t) and pending_write
	// (Span: data, size), set while a write that returned
	// SSL_ERROR_WANT_WRITE waits for its retry. They place a memory-BIO
	// write in its connection's TLS stream exactly (membio_count_entry): 0 =
	// unknown, and the build's memory-BIO writes are not rewritten.
	S3ToWriteSequence   uint32
	S3ToUnreportedBytes uint32
	S3ToPendingWrite    uint32
	// AEADToFixedNonce is SSLAEADContext.fixed_nonce_'s offset: in TLS 1.3
	// the write IV, which with the AES key gives a record's keystream. The
	// data plane decrypts the first block of the record it takes as a
	// memory-BIO count's first (Bun) to check it is that record
	// (membio_count_base): 0 = unknown, and the build's TLS 1.3 memory-BIO
	// writes are not rewritten.
	AEADToFixedNonce uint32
	// SSLToServerBit is SSL.server's place, in bits from the SSL pointer
	// (byte * 8 + bit, the bit counted from the byte's least significant):
	// a bool bitfield, set on the server half of a connection
	// (SSL_set_accept_state). Only client connections' memory-BIO writes are
	// rewritten, so a server SSL gets no record count (membio_count_entry),
	// whose entries would evict the clients' on a busy Bun server. 0 =
	// unknown: server SSLs are counted too.
	SSLToServerBit uint32
}

// AESKeyRoundsOff is the offset of AES_KEY.rounds past rd_key (rd_key is
// uint32_t[60] = 240 bytes). Constant across BoringSSL builds.
const AESKeyRoundsOff = 240

// boringsslOffsetTable maps a BoringSSL identity key to its struct offsets.
//
// BoringSSL is a rolling git repo and does not embed a resolvable semver in the
// shared library, so unlike OpenSSL there is no version string to key runtime
// detection off. The "default" row carries the offsets verified against the
// most-recent tracked release tag; the nightly discovery (keyed by release tag
// 0.YYYYMMDD.0 in tools/boringssl-offsets/results/) exists to DETECT DRIFT —
// if a new tag changes the layout, CI flags it and a tag-specific row is added.
// The struct navigation (s3, aead_write_ctx, embedded GCM key) has been stable
// across BoringSSL revisions.
var boringsslOffsetTable = map[string]BoringSSLOffsets{
	// Verified via pahole on aarch64 against release tag 0.20260616.0
	// (tools/boringssl-offsets/results/boringssl-0.20260616.0-arm64.json):
	//   ssl_st.s3 = 48, SSL3_STATE.aead_write_ctx = 272,
	//   SSLAEADContext.ctx_(8) + EVP_AEAD_CTX.state(8) + key(0) + gcm128_key.aes(272) = 288,
	//   ssl_st.wbio = 32, SSL3_STATE.version = 208 (every tracked tag).
	// The LP64 struct layout is architecture-independent (same on x86_64).
	"default": {SSLToS3: 48, S3ToAEAD: 272, S3ToVersion: 208, AEADToAESKey: 288, SSLToWBIO: 32, BIOToNum: 40, S3ToClientRandom: 48, SSLToMaxSendFragment: 16, S3ToWriteSequence: 8, S3ToUnreportedBytes: 144, S3ToPendingWrite: 152, AEADToFixedNonce: 584, SSLToServerBit: 1312}, // verified against 0.20261208.0
}

// DetectBoringSSL reports whether the library/binary at libPath is BoringSSL
// and, if so, returns its struct offsets. The library is accessed via
// /proc/<pid>/root/<libPath> to reach into the container's overlay filesystem
// (libPath may instead be an absolute /proc path such as /proc/<pid>/exe).
//
// BoringSSL does not embed a resolvable version, so all builds map to the
// "default" offset row; the returned key is "default".
func DetectBoringSSL(pid int, libPath string) (key string, offsets BoringSSLOffsets, err error) {
	hostPath := libPath
	if !strings.HasPrefix(libPath, "/proc/") {
		hostPath = fmt.Sprintf("/proc/%d/root%s", pid, libPath)
	}

	f, err := elf.Open(hostPath)
	if err != nil {
		return "", BoringSSLOffsets{}, fmt.Errorf("opening ELF %s: %w", hostPath, err)
	}
	defer func() { _ = f.Close() }()

	if !isBoringSSL(f) {
		return "", BoringSSLOffsets{}, fmt.Errorf("%s is not BoringSSL", hostPath)
	}

	offsets, ok := boringsslOffsetTable["default"]
	if !ok || offsets.SSLToS3 == 0 {
		return "default", BoringSSLOffsets{}, fmt.Errorf("BoringSSL offsets not calibrated")
	}
	return "default", offsets, nil
}

// boringSSLSymbolMarkers are substrings that appear in BoringSSL symbol names
// but never in OpenSSL's. BoringSSL is C++ and namespaces most of its internals
// under `bssl::` (mangled as "N4bssl"...), exports BORINGSSL_-prefixed FIPS
// self-test entry points, and is the only one of the two with the EVP_AEAD API.
// These live in the symbol tables (.dynsym/.symtab → .dynstr/.strtab).
var boringSSLSymbolMarkers = []string{"BORINGSSL_", "N4bssl", "EVP_AEAD_CTX_seal"}

// isBoringSSL reports whether an ELF is BoringSSL, from its symbols: a
// BoringSSL-only symbol name (boringSSLSymbolMarkers) in .symtab or
// .dynsym. A name is looked for in the string table that holds the table's
// names, read in windows (elf_scan.go), not loaded.
//
// Text in the binary's data is no evidence: node (OpenSSL) bundles
// JavaScript that names BoringSSL ("openssl_is_boringssl:
// openSSLIsBoringSSL" in its process.config code, "BoringSSL" in others),
// so a .rodata scan took node for BoringSSL, skipped its EVP_CipherInit
// hook and kept it on the kprobe walk. Every BoringSSL build kloak attaches
// has the symbols: a shared libssl or libcrypto exports them, a static one
// (Bun's profile build) has them in .symtab, and a build stripped of them
// (Bun's release build) exports no SSL_write for a uprobe either (a Bun
// single-executable is found by DetectBun instead).
func isBoringSSL(f *elf.File) bool {
	for _, typ := range []elf.SectionType{elf.SHT_SYMTAB, elf.SHT_DYNSYM} {
		if symbolNamesContainAny(f, typ, boringSSLSymbolMarkers) {
			return true
		}
	}
	return false
}
