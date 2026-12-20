package ebpf

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// TLSOffsets contains struct offsets for extracting TLS key material from an
// SSL* object at runtime. Two chain variants exist:
//
// 4-hop (OpenSSL 3.2+):
//
//	SSL* + SSLToWRL → WRL* + WRLToEncCtx → EVP_CIPHER_CTX* + EncCtxToAlgctx → algctx* + AlgctxToH → H
//
// 3-hop (OpenSSL 3.0-3.1):
//
//	SSL* + SSLToWRL → EVP_CIPHER_CTX* + EncCtxToAlgctx → algctx* + AlgctxToH → H
//
// The 3-hop chain skips the record layer indirection. SSLToWRL stores the
// enc_write_ctx offset directly, and WRLToEncCtx=0 signals 3-hop mode to BPF.
//
// These are version-specific and must match the OpenSSL build in the container.
type TLSOffsets struct {
	SSLToWRL       uint32 // 4-hop: SSL* → WRL*. 3-hop: SSL* → EVP_CIPHER_CTX* (when WRLToEncCtx=0)
	WRLToEncCtx    uint32 // wrl* → EVP_CIPHER_CTX*. 0 = 3-hop mode (no record layer)
	EncCtxToAlgctx uint32 // enc_ctx* + off → algctx/PROV_GCM_CTX* (pointer deref)
	AlgctxToH      uint32 // algctx* + off → H (16 bytes, direct read)
	SSLToVersion   uint32 // SSL_CONNECTION* + off → int version (0xFFFFFFFF=unknown, use heuristic)
	// SSLToWBIO is the offset from the SSL/SSL_CONNECTION pointer to its
	// `wbio` BIO* field. The BPF data plane reads SSL → wbio → BIO.num to
	// recover the socket fd, then looks it up in conn_ip_map to confirm
	// client-mode (set by connect()). 3.0/3.1 use struct ssl_st where
	// wbio sits at 24; 3.2+ wrapped SSL in ssl_connection_st and moved it
	// to 88. Before this field existed, the BPF program hardcoded 88 —
	// which silently broke every 3.0/3.1 workload by reading garbage and
	// tripping the server-mode guard in bpf_uprobe_ssl_write.
	SSLToWBIO uint32

	// The next three drive ossl_read_gcm_h in the BPF data plane (issue #275).
	// 0 means "not calibrated": the data plane falls back to the legacy
	// "raw H non-zero ⇒ GCM" heuristic and has no AVX-512 recovery.
	//
	// AlgctxToGCMKey is algctx → GCM128_CONTEXT.key and AlgctxToKeySched is
	// algctx → PROV_AES_GCM_CTX.ks. Every keyed OpenSSL GCM context points
	// gcm.key at its own ks, so the pair is a self-pointer gate that non-GCM
	// contexts (whose bytes at AlgctxToH are unrelated) cannot pass.
	AlgctxToGCMKey   uint32
	AlgctxToKeySched uint32
	// AlgctxToVAESHKey1 is algctx → GCM128_CONTEXT.Htable[15]. On x86-64 CPUs
	// with AVX-512 + VAES + VPCLMULQDQ, OpenSSL ≥ 3.1 never writes the raw H
	// field; ossl_aes_gcm_init_avx512 stores HashKey_1 = bswap128(H)<<1 mod P
	// there instead, which the data plane inverts. 0 for versions without that
	// code path (3.0) or whose asm layout discovery did not recognise.
	AlgctxToVAESHKey1 uint32

	// EncCtxToEncrypt is EVP_CIPHER_CTX → encrypt, 1 in a context that
	// encrypts. The data plane checks it on the context a chain walk reaches
	// before trusting its H (ossl_enc_ctx_encrypts): the read side's context
	// is the same kind of keyed GCM context, one pointer away, and its H
	// would corrupt every tag. 16 in 3.x (after cipher and engine), 8 in 4.x
	// (ENGINE removed). Never 0 for a calibrated row; 0 fails closed.
	EncCtxToEncrypt uint32

	// SSLToClientRandom is SSL_CONNECTION → s3.client_random, the
	// connection's ClientHello random, and BIOToNumWrite is BIO → num_write,
	// the bytes written to the BIO so far. A memory-BIO write (Node, Python's
	// SSLObject) is published only on the socket whose first ClientHello
	// carried that random, anchored at the ClientHello's sequence number plus
	// the wbio's num_write when the write starts: its first record's place in
	// the TLS stream. 0 = unknown: memory-BIO writes are then rewritten only
	// when they fit one record.
	SSLToClientRandom uint32
	BIOToNumWrite     uint32

	// TLS 1.3 record padding (ossl_write_pads in the data plane): a TLS 1.3
	// connection that pads its records has its writes refused, since tc
	// places a write's bytes by its records' lengths. SSLTo* are the SSL's
	// settings: SSL_CONNECTION.rlayer.{record_padding_cb, block_padding,
	// hs_padding} (3.2+), ssl_st.{record_padding_cb, block_padding} (3.0/3.1).
	// WRLTo* are the write record layer's (3.2+, from the SSLToWRL pointer):
	// OSSL_RECORD_LAYER.{padding, block_padding, hs_padding}, copied from the
	// SSL's when it is created (each new epoch). 0 = the release has no such
	// field (hs_padding before 3.4, WRLTo* before 3.2); SSLToBlockPadding 0 =
	// not calibrated (writes are not checked). The rows hold upstream's; at
	// attach the controller places SSLTo* for the build from its own
	// SSL_get_record_padding_callback_arg (opensslPaddingOffsets: Ubuntu's
	// and Debian's 3.0 keep them 16 bytes further), or zeroes every padding
	// field when it cannot. A release without its own row gets no WRLTo*
	// (lookupOpenSSLOffsets).
	SSLToPaddingCb    uint32
	SSLToBlockPadding uint32
	SSLToHSPadding    uint32
	WRLToPaddingCb    uint32
	WRLToBlockPadding uint32
	WRLToHSPadding    uint32

	// AlgctxToKeySchedAlt is a second algctx → PROV_AES_GCM_CTX.ks offset the
	// GCM self-pointer gate accepts, from a distro build of the release (0 =
	// none). Not in the upstream rows: lookupOpenSSLOffsets merges it in from
	// opensslDistroLayouts.
	AlgctxToKeySchedAlt uint32
}

// opensslOffsetTable maps OpenSSL versions (major.minor.patch) to their TLS
// struct offsets, one row per release discovered with pahole on both aarch64
// and x86_64 (tools/openssl-offsets/discover.sh) and committed to
// tools/openssl-offsets/results/. TestOpenSSLOffsets_AgainstReferenceJSON
// asserts that every row has its reference JSONs and matches them.
//
// Rows are per release, not per minor: a patch release can move a field. 4.1.1
// added a field to SSL_CONNECTION's statem, before rlayer, and the 4.1.0 row's
// SSLToWRL then read rlayer.rrl, the read record layer: every tag kloak
// recomputed used the peer's H. A version without a row gets the nearest
// release of its minor (lookupOpenSSLOffsets), behind the data plane's
// direction gate (EncCtxToEncrypt), which refuses a read-side context.
//
// To add a release: the nightly's watcher opens the PR (discovery,
// apply-new-versions.sh); by hand, run discover.sh, commit the JSONs and run
// apply-new-versions.sh <version>.
var opensslOffsetTable = map[string]TLSOffsets{
	// 4-hop chain (3.2+): SSL_CONNECTION.rlayer.wrl → enc_ctx → algctx → gcm.H
	// 3-hop chain (3.0-3.1): SSL.enc_write_ctx → algctx → gcm.H
	//   SSLToWRL stores enc_write_ctx offset; WRLToEncCtx=0 signals 3-hop to BPF.

	// SSLToWBIO is the SSL → wbio field offset (used by ssl_read_fd in the
	// BPF data plane). 3.0/3.1 use struct ssl_st where wbio = 24 (verified
	// empirically on OpenSSL 3.0.13 via SSL_set_bio + pointer scan: rbio
	// at 16, wbio at 24). 3.2+ wrapped SSL inside ssl_connection_st and
	// moved wbio to 88. Before this field was added, the BPF program
	// hardcoded 88 — which silently broke every 3.0/3.1 caller.

	// AlgctxToGCMKey / AlgctxToKeySched / AlgctxToVAESHKey1: see TLSOffsets.
	// 3.1+ share one GCM128_CONTEXT layout (gcm at 248: key at +392, Htable
	// at +96 → HashKey_1 at 248+96+15*16 = 584; ks right after the 704-byte
	// PROV_GCM_CTX). 3.0's GCM128_CONTEXT is 8 bytes shorter before `key`, and
	// 3.0 has no AVX-512 GCM path, so its HashKey_1 offset is 0.

	// EncCtxToEncrypt: see TLSOffsets. 4.0 removed EVP_CIPHER_CTX.engine.

	"4.1.1":  {SSLToWRL: 3728, WRLToEncCtx: 4128, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 8, SSLToClientRandom: 408, BIOToNumWrite: 104, SSLToPaddingCb: 3824, SSLToBlockPadding: 3840, SSLToHSPadding: 3848, WRLToPaddingCb: 4472, WRLToBlockPadding: 4200, WRLToHSPadding: 4208},
	"4.1.0":  {SSLToWRL: 3720, WRLToEncCtx: 4128, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 8, SSLToClientRandom: 400, BIOToNumWrite: 104, SSLToPaddingCb: 3816, SSLToBlockPadding: 3832, SSLToHSPadding: 3840, WRLToPaddingCb: 4472, WRLToBlockPadding: 4200, WRLToHSPadding: 4208},
	"4.0.4":  {SSLToWRL: 3648, WRLToEncCtx: 4128, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 8, SSLToClientRandom: 392, BIOToNumWrite: 104, SSLToPaddingCb: 3744, SSLToBlockPadding: 3760, SSLToHSPadding: 3768, WRLToPaddingCb: 4400, WRLToBlockPadding: 4192, WRLToHSPadding: 4200},
	"4.0.1":  {SSLToWRL: 3648, WRLToEncCtx: 4128, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 8, SSLToClientRandom: 392, BIOToNumWrite: 104, SSLToPaddingCb: 3744, SSLToBlockPadding: 3760, SSLToHSPadding: 3768, WRLToPaddingCb: 4408, WRLToBlockPadding: 4192, WRLToHSPadding: 4200},
	"3.6.5":  {SSLToWRL: 3216, WRLToEncCtx: 4128, EncCtxToAlgctx: 176, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 392, BIOToNumWrite: 104, SSLToPaddingCb: 3312, SSLToBlockPadding: 3328, SSLToHSPadding: 3336, WRLToPaddingCb: 4400, WRLToBlockPadding: 4192, WRLToHSPadding: 4200},
	"3.6.3":  {SSLToWRL: 3216, WRLToEncCtx: 4128, EncCtxToAlgctx: 176, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 392, BIOToNumWrite: 104, SSLToPaddingCb: 3312, SSLToBlockPadding: 3328, SSLToHSPadding: 3336, WRLToPaddingCb: 4408, WRLToBlockPadding: 4192, WRLToHSPadding: 4200},
	"3.5.10": {SSLToWRL: 3208, WRLToEncCtx: 4128, EncCtxToAlgctx: 176, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 392, BIOToNumWrite: 104, SSLToPaddingCb: 3304, SSLToBlockPadding: 3320, SSLToHSPadding: 3328, WRLToPaddingCb: 4400, WRLToBlockPadding: 4192, WRLToHSPadding: 4200},
	// OpenSSL 3.5.x — SSLToWRL grew due to new fields in SSL_CONNECTION.
	// SSLToVersion=72: ssl_connection_st.version (after 64-byte embedded ssl_st).
	"3.5.0": {SSLToWRL: 3208, WRLToEncCtx: 4128, EncCtxToAlgctx: 176, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 392, BIOToNumWrite: 104, SSLToPaddingCb: 3304, SSLToBlockPadding: 3320, SSLToHSPadding: 3328, WRLToPaddingCb: 4408, WRLToBlockPadding: 4192, WRLToHSPadding: 4200},

	"3.4.8": {SSLToWRL: 3056, WRLToEncCtx: 4128, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 328, BIOToNumWrite: 104, SSLToPaddingCb: 3152, SSLToBlockPadding: 3168, SSLToHSPadding: 3176, WRLToPaddingCb: 4400, WRLToBlockPadding: 4192, WRLToHSPadding: 4200},
	// OpenSSL 3.2.x–3.4.x — identical offsets across these versions.
	// SSLToVersion=72: verified via pahole on aarch64 and x86_64 (openssl-offsets workflow).
	"3.4.1": {SSLToWRL: 3056, WRLToEncCtx: 4128, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 328, BIOToNumWrite: 104, SSLToPaddingCb: 3152, SSLToBlockPadding: 3168, SSLToHSPadding: 3176, WRLToPaddingCb: 4408, WRLToBlockPadding: 4192, WRLToHSPadding: 4200},
	"3.3.7": {SSLToWRL: 3056, WRLToEncCtx: 4128, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 328, BIOToNumWrite: 104, SSLToPaddingCb: 3152, SSLToBlockPadding: 3168, SSLToHSPadding: 0, WRLToPaddingCb: 4392, WRLToBlockPadding: 4184, WRLToHSPadding: 0},
	"3.3.3": {SSLToWRL: 3056, WRLToEncCtx: 4128, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 328, BIOToNumWrite: 104, SSLToPaddingCb: 3152, SSLToBlockPadding: 3168, SSLToHSPadding: 0, WRLToPaddingCb: 4392, WRLToBlockPadding: 4184, WRLToHSPadding: 0},
	"3.2.6": {SSLToWRL: 3056, WRLToEncCtx: 4128, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 328, BIOToNumWrite: 104, SSLToPaddingCb: 3160, SSLToBlockPadding: 3176, SSLToHSPadding: 0, WRLToPaddingCb: 4408, WRLToBlockPadding: 4184, WRLToHSPadding: 0},
	"3.2.4": {SSLToWRL: 3056, WRLToEncCtx: 4128, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 72, SSLToWBIO: 88, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 328, BIOToNumWrite: 104, SSLToPaddingCb: 3160, SSLToBlockPadding: 3176, SSLToHSPadding: 0, WRLToPaddingCb: 4408, WRLToBlockPadding: 4184, WRLToHSPadding: 0},

	"3.1.8": {SSLToWRL: 2168, WRLToEncCtx: 0, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 0, SSLToWBIO: 24, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 352, BIOToNumWrite: 104, SSLToPaddingCb: 7504, SSLToBlockPadding: 7520, SSLToHSPadding: 0, WRLToPaddingCb: 0, WRLToBlockPadding: 0, WRLToHSPadding: 0},
	// OpenSSL 3.0.x–3.1.x — 3-hop chain (no record layer indirection).
	// SSLToWRL stores enc_write_ctx=2168; WRLToEncCtx=0 signals 3-hop to BPF.
	// SSLToVersion=0: ssl_st.version is at offset 0 (verified via pahole on Debian bookworm).
	// SSLToWBIO=24: empirically confirmed on Ubuntu 24.04's libssl3 (3.0.13).
	"3.1.7":  {SSLToWRL: 2168, WRLToEncCtx: 0, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 0, SSLToWBIO: 24, AlgctxToGCMKey: 640, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 584, EncCtxToEncrypt: 16, SSLToClientRandom: 352, BIOToNumWrite: 104, SSLToPaddingCb: 7504, SSLToBlockPadding: 7520, SSLToHSPadding: 0, WRLToPaddingCb: 0, WRLToBlockPadding: 0, WRLToHSPadding: 0},
	"3.0.22": {SSLToWRL: 2168, WRLToEncCtx: 0, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 0, SSLToWBIO: 24, AlgctxToGCMKey: 632, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 0, EncCtxToEncrypt: 16, SSLToClientRandom: 352, BIOToNumWrite: 104, SSLToPaddingCb: 7504, SSLToBlockPadding: 7520, SSLToHSPadding: 0, WRLToPaddingCb: 0, WRLToBlockPadding: 0, WRLToHSPadding: 0},
	"3.0.16": {SSLToWRL: 2168, WRLToEncCtx: 0, EncCtxToAlgctx: 168, AlgctxToH: 328, SSLToVersion: 0, SSLToWBIO: 24, AlgctxToGCMKey: 632, AlgctxToKeySched: 704, AlgctxToVAESHKey1: 0, EncCtxToEncrypt: 16, SSLToClientRandom: 352, BIOToNumWrite: 104, SSLToPaddingCb: 7504, SSLToBlockPadding: 7520, SSLToHSPadding: 0, WRLToPaddingCb: 0, WRLToBlockPadding: 0, WRLToHSPadding: 0},
}

// opensslDistroLayout is what distro builds of an OpenSSL minor change in the
// GCM context, compared with the upstream rows of that minor.
type opensslDistroLayout struct {
	// AlgctxToKeySchedAlt: their PROV_AES_GCM_CTX.ks (TLSOffsets.AlgctxToKeySchedAlt).
	AlgctxToKeySchedAlt uint32
	// AlgctxToVAESHKey1: their AVX-512 HashKey_1 slot, for a minor whose
	// upstream releases have no AVX-512 GCM path (their rows say 0).
	AlgctxToVAESHKey1 uint32
}

// opensslDistroLayouts maps an OpenSSL minor (major.minor) to what distro
// builds of it change in the GCM context. Distros ship upstream's version
// string with their own patches, and a patch can move a field: kloak finds the
// build by its version like any other and gets its upstream row, with these
// fields merged in (lookupOpenSSLOffsets).
//
// Each entry comes from the distro's own debug info
// (tools/openssl-offsets/distro/, results under
// tools/openssl-offsets/results/distro/): TestOpenSSLDistroResults checks
// every committed distro result against the offsets kloak would use for it,
// and that every entry here is one of them; the nightly rediscovers the
// distro images. Only the GCM context's key schedule and HashKey_1 slot can
// differ this way, because only they are checked at runtime by themselves:
// the self-pointer gate (gcm.key == algctx + ks, exact) accepts the distro's
// ks as strictly as upstream's, and HashKey_1 is read only for a context
// whose raw H is zero, which never happens on a build without the AVX-512
// path. A distro build that moves a chain offset or H needs rows of its own
// (keyed by the library's build ID, TODO(kloak#383) when one appears): the
// test fails on it instead of merging it here.
var opensslDistroLayouts = map[string]opensslDistroLayout{
	// Ubuntu 24.04 (noble) 3.0.13-0ubuntu3.x carries Intel's AVX-512 VAES GCM
	// backport (debian/patches/intel/, LP #2030784), whose fix drops
	// PROV_GCM_CTX.ks (upstream 143ca66, as in 3.1): ks moves 704 → 696 on
	// both arches, and on x86-64 CPUs with AVX-512 + VAES the raw H is never
	// written, HashKey_1 sitting in Htable[15] as in 3.1.
	"3.0": {AlgctxToKeySchedAlt: 696, AlgctxToVAESHKey1: 584},
}

// lookupOpenSSLOffsets returns the offsets for an OpenSSL version and the
// table row they come from: the version's own row, or, for a release without
// one, the nearest release of the same major.minor (the newest one before it,
// else the oldest one after it). Within a minor, OpenSSL keeps struct layouts
// in nearly every patch release (every tracked minor's latest patch matched
// its first one, except 4.1.1), so the neighbour is right far more often
// than not; when it is not, its walk reaches the wrong field, which the data
// plane's gates refuse (the direction gate for a neighbouring context, the
// GCM self-pointer gate for anything else): the write goes out as written
// and kprobe_bridge_h_fail / ossl_direction_gate_fail count it. Refusing
// every release without a row would instead stop rewriting on every distro
// build of a supported minor (Ubuntu 24.04 ships 3.0.13) until the table
// caught up. A minor with no row is unsupported (ok false). The minor's
// opensslDistroLayouts entry, if any, is merged into the row.
//
// A neighbour's write record layer padding offsets (WRLTo*) are not used:
// no gate checks them, and 3.5 moved OSSL_RECORD_LAYER.padding within the
// minor (4408 in 3.5.0, 4400 in 3.5.10), where a wrong one would refuse
// every TLS 1.3 write it read a pointer at. Those releases check the SSL's
// padding settings only (placed from the build's code:
// opensslPaddingOffsets), which a record layer is created with.
func lookupOpenSSLOffsets(version string) (offsets TLSOffsets, row string, ok bool) {
	maj, minor, patch, valid := parseOpenSSLVersion(version)
	if o, found := opensslOffsetTable[version]; found {
		return withDistroLayout(o, maj, minor), version, true
	}
	if !valid {
		return TLSOffsets{}, "", false
	}
	below, above := -1, -1
	for v := range opensslOffsetTable {
		rmaj, rmin, rpatch, _ := parseOpenSSLVersion(v)
		if rmaj != maj || rmin != minor {
			continue
		}
		switch {
		case rpatch <= patch && rpatch > below:
			below = rpatch
		case rpatch > patch && (above < 0 || rpatch < above):
			above = rpatch
		}
	}
	best := below
	if best < 0 {
		best = above
	}
	if best < 0 {
		return TLSOffsets{}, "", false
	}
	row = fmt.Sprintf("%d.%d.%d", maj, minor, best)
	o := withDistroLayout(opensslOffsetTable[row], maj, minor)
	o.WRLToPaddingCb, o.WRLToBlockPadding, o.WRLToHSPadding = 0, 0, 0
	return o, row, true
}

// withDistroLayout merges the minor's opensslDistroLayouts entry into an
// upstream row.
func withDistroLayout(o TLSOffsets, maj, minor int) TLSOffsets {
	d, ok := opensslDistroLayouts[fmt.Sprintf("%d.%d", maj, minor)]
	if !ok {
		return o
	}
	if d.AlgctxToKeySchedAlt != o.AlgctxToKeySched {
		o.AlgctxToKeySchedAlt = d.AlgctxToKeySchedAlt
	}
	if o.AlgctxToVAESHKey1 == 0 {
		o.AlgctxToVAESHKey1 = d.AlgctxToVAESHKey1
	}
	return o
}

// parseOpenSSLVersion splits "X.Y.Z" (a suffix after Z's digits, such as a
// pre-release's "-alpha1" or 1.1.1's letter, is ignored) into numbers.
func parseOpenSSLVersion(version string) (maj, minor, patch int, ok bool) {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	var err error
	if maj, err = strconv.Atoi(parts[0]); err != nil {
		return 0, 0, 0, false
	}
	if minor, err = strconv.Atoi(parts[1]); err != nil {
		return 0, 0, 0, false
	}
	digits := strings.IndexFunc(parts[2], func(r rune) bool { return r < '0' || r > '9' })
	if digits < 0 {
		digits = len(parts[2])
	}
	if patch, err = strconv.Atoi(parts[2][:digits]); err != nil {
		return 0, 0, 0, false
	}
	return maj, minor, patch, true
}

// DetectOpenSSLVersion reads an OpenSSL/libssl shared library from a
// container's filesystem and determines its version. Returns the version
// string (e.g., "3.2.1"), the opensslOffsetTable row used for it (the version
// itself, or its nearest release: see lookupOpenSSLOffsets) and the
// corresponding struct offsets.
//
// The library is accessed via /proc/<pid>/root/<libPath> to reach into
// the container's overlay filesystem.
func DetectOpenSSLVersion(pid int, libPath string) (version, row string, offsets TLSOffsets, err error) {
	// If libPath is already an absolute host path (e.g., /proc/PID/exe),
	// use it directly. Otherwise, prefix with /proc/PID/root for container paths.
	hostPath := opensslHostPath(pid, libPath)
	f, err := elf.Open(hostPath)
	if err != nil {
		return "", "", TLSOffsets{}, fmt.Errorf("opening ELF %s: %w", hostPath, err)
	}
	defer func() { _ = f.Close() }()

	version, err = readOpenSSLVersion(f)
	if err != nil {
		return "", "", TLSOffsets{}, fmt.Errorf("reading OpenSSL version from %s: %w", hostPath, err)
	}

	offsets, row, ok := lookupOpenSSLOffsets(version)
	if !ok {
		return version, "", TLSOffsets{}, fmt.Errorf("unsupported OpenSSL version %s (no release of %s in the offset table)", version, extractMajorMinor(version))
	}

	if offsets.SSLToWRL == 0 {
		return version, row, offsets, fmt.Errorf("OpenSSL %s offsets not yet calibrated (SSLToWRL=0)", version)
	}

	return version, row, offsets, nil
}

// opensslHostPath is libPath, a path in process pid's container, as the
// controller reaches it: through /proc/<pid>/root, unless it is already a
// host path under /proc (/proc/<pid>/exe).
func opensslHostPath(pid int, libPath string) string {
	if strings.HasPrefix(libPath, "/proc/") {
		return libPath
	}
	return fmt.Sprintf("/proc/%d/root%s", pid, libPath)
}

// readOpenSSLVersion attempts to find the OpenSSL version string in the
// library's .rodata section. Looks for patterns like "OpenSSL 3.2.1 ".
// The sections are read in windows (scanSection): node's .rodata is 52 MB.
func readOpenSSLVersion(f *elf.File) (string, error) {
	// Try .rodata first, then .data
	for _, name := range []string{".rodata", ".data"} {
		sec := f.Section(name)
		if sec == nil {
			continue
		}
		if sec.Type == elf.SHT_NOBITS {
			continue
		}
		best, err := findVersionInReader(sec.Open())
		if err != nil {
			continue
		}
		if best != "" {
			return best, nil
		}
	}

	// Fallback: check for OpenSSL_version_num symbol
	var sym *elf.Symbol
	_ = scanELFSymbols(f, elf.SHT_DYNSYM, []string{"OpenSSL_version_num"}, func(s elf.Symbol) {
		if sym == nil && s.Value != 0 {
			sym = &s
		}
	})
	if sym != nil {
		return readVersionFromSymbol(f, sym)
	}

	return "", fmt.Errorf("could not determine OpenSSL version")
}

// opensslVersionSpan bounds the bytes of an "OpenSSL X.Y.Z" string
// findVersionInData reads: its prefix and up to 20 bytes of version.
const opensslVersionSpan = 64

// findVersionInData scans a byte slice for "OpenSSL X.Y.Z" patterns.
func findVersionInData(data []byte) string {
	return bestVersionIn(data, len(data), "")
}

// findVersionInReader is findVersionInData over r's contents, read in
// windows (scanReader).
func findVersionInReader(r io.Reader) (string, error) {
	var best string
	err := scanReader(r, opensslVersionSpan, func(window []byte, last bool) bool {
		limit := len(window)
		if !last {
			// A version starting in the last opensslVersionSpan bytes is
			// read whole from the next window.
			limit -= opensslVersionSpan
		}
		best = bestVersionIn(window, limit, best)
		return true
	})
	return best, err
}

// bestVersionIn is findVersionInData for the versions starting before
// limit in data, best the best found so far.
func bestVersionIn(data []byte, limit int, best string) string {
	prefix := []byte("OpenSSL ")
	for i := 0; i < limit && i+len(prefix)+5 < len(data); i++ {
		if data[i] != 'O' {
			continue
		}
		if !startsWith(data[i:], prefix) {
			continue
		}
		// Extract version string after "OpenSSL "
		start := i + len(prefix)
		end := start
		for end < len(data) && end-start < 20 && data[end] != ' ' && data[end] != 0 && data[end] != '\n' {
			end++
		}
		version := string(data[start:end])
		// Validate: must look like X.Y or X.Y.Z
		if len(version) >= 3 && version[0] >= '0' && version[0] <= '9' {
			// Prefer more specific versions (X.Y.Z over X.Y) and higher versions.
			// Binaries may embed multiple version strings (e.g., Node.js bundles
			// OpenSSL 3.5.5 but also references the system's OpenSSL 3.0).
			if best == "" || versionBetter(version, best) {
				best = version
			}
		}
	}
	return best
}

// versionBetter returns true if a is a better match than b.
// Prefers versions with more components (3.5.5 > 3.0) and higher values.
func versionBetter(a, b string) bool {
	aParts := strings.SplitN(a, ".", 4)
	bParts := strings.SplitN(b, ".", 4)
	// More components = more specific = better
	if len(aParts) != len(bParts) {
		return len(aParts) > len(bParts)
	}
	// Same specificity: compare numerically (handles 3.10 > 3.9)
	for i := range aParts {
		ai, _ := strconv.Atoi(aParts[i])
		bi, _ := strconv.Atoi(bParts[i])
		if ai != bi {
			return ai > bi
		}
	}
	return false
}

func startsWith(data, prefix []byte) bool {
	if len(data) < len(prefix) {
		return false
	}
	for i := range prefix {
		if data[i] != prefix[i] {
			return false
		}
	}
	return true
}

// readVersionFromSymbol reads the version number from the OpenSSL_version_num
// symbol value. The version number is encoded as 0xMNN00PP0 where M=major,
// NN=minor, PP=patch (OpenSSL 3.x encoding).
func readVersionFromSymbol(f *elf.File, sym *elf.Symbol) (string, error) {
	// For OpenSSL 3.x, the version_num function returns a value, not a constant.
	// We can try to read from the .data section at the symbol's address.
	for _, sec := range f.Sections {
		if sec.Addr > sym.Value || sym.Value >= sec.Addr+sec.Size {
			continue
		}
		offset := sym.Value - sec.Addr
		if sec.Type == elf.SHT_NOBITS || offset+4 > sec.Size {
			continue
		}
		// The 4 bytes only, not the section (.text: 40 MB in node).
		var data [4]byte
		r := sec.Open()
		if _, err := r.Seek(int64(offset), io.SeekStart); err != nil {
			continue
		}
		if _, err := io.ReadFull(r, data[:]); err != nil {
			continue
		}
		var num uint32
		if f.ByteOrder == binary.LittleEndian {
			num = binary.LittleEndian.Uint32(data[:])
		} else {
			num = binary.BigEndian.Uint32(data[:])
		}
		if num > 0 {
			major := (num >> 28) & 0xF
			minor := (num >> 20) & 0xFF
			patch := (num >> 4) & 0xFF
			return fmt.Sprintf("%d.%d.%d", major, minor, patch), nil
		}
	}
	return "", fmt.Errorf("could not read version from symbol")
}

// extractMajorMinor returns "X.Y" from a version string like "3.2.1".
func extractMajorMinor(version string) string {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return version
}
