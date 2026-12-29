// go:build ignore

// tls_uprobe.c - eBPF uprobes for TLS interception in Go and OpenSSL apps.
// Uses a per-CPU array as scratch buffer (not ringbuf) to avoid verifier
// issues with ringbuf_mem pointer tracking in loops.
// Supports both x86_64 and ARM64 architectures.
// Host filtering uses virtual IPs: the host of a connection is the host of
// the fake IP it connected to.

// Include arch-specific vmlinux.h (generated, committed per-arch).
#if defined(__TARGET_ARCH_x86) || defined(__x86_64__) || defined(__amd64__)
#include "vmlinux_x86.h"
#else
#include "vmlinux_arm64.h"
#endif
#include <bpf/bpf_helpers.h>

// Architecture detection
#if defined(__TARGET_ARCH_x86) || defined(__x86_64__) || defined(__amd64__)
#define bpf_target_x86
#endif

#if defined(__TARGET_ARCH_arm64) || defined(__aarch64__)
#define bpf_target_arm64
#endif

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

/* Define KLOAK_DEBUG at compile time to enable verbose bpf_printk tracing.
 * Example: add -DKLOAK_DEBUG to the bpf2go cflags in uprobe.go.
 * Do NOT enable in production: bpf_printk writes to trace_pipe on every
 * TLS write call and adds significant overhead. */

// Buffer size for reading TLS data per chunk. Must be a power of 2 for bitmask.
// The prescan uses bpf_loop() to scan the full SSL_write buffer in
// MAX_DATA_SIZE-byte chunks with SECRET_KEY_LEN-1 overlap, so there is no
// upper limit on the buffer size that can be scanned.
// Requires kernel 5.17+ for bpf_loop().
#define MAX_DATA_SIZE 256
// Bytes of a placeholder one secret_chunks entry holds (see struct
// secret_chunk). A power of two, so that a byte offset splits into a chunk
// index and an in-chunk offset with a shift and a mask, and a multiple of 8.
#define SECRET_CHUNK_LEN 256
// BPF map key length — short key for lookup (kl:: + 4 UUID chars)
#define SECRET_KEY_LEN 8
// Max prefix bytes stored in secret_value (for future verification use)
#define SECRET_PREFIX_MAX 42
// Chunk stride for bpf_loop scanning: overlap of SECRET_KEY_LEN-1 bytes
// ensures tokens straddling chunk boundaries are always detected.
#define CHUNK_STRIDE (MAX_DATA_SIZE - (SECRET_KEY_LEN - 1)) // 249
// Max host length for matching
#define MAX_HOST_LEN 64
// Maximum DNS message size tc_dns_rewrite parses
#define MAX_DNS_PKT 512

#include "helpers.h"

// BPF Map: shadow secret prefix -> real secret value
struct secret_key {
  char prefix[SECRET_KEY_LEN];
};

// The phase 2 contract types (struct xor_ref, the kprobe's ledger_inbox, the
// tc ledger's state): notes/ledger-design.md "Contracts".
#include "ledger_types.h"

struct secret_value {
  __u32 len;                           // placeholder bytes on the wire (raw, or its HPACK-Huffman code)
  __u32 gen;                           // generation of the entry's secret_chunks; never 0 for an entry sync wrote
  __u32 host_len;                      // 0 = wildcard (allow all hosts)
  char allowed_host[MAX_HOST_LEN];     // e.g. "httpbin.org"
  __u32 ip_len;                        // 0 = no IP filter, 16 = IPv4-mapped-IPv6
  char allowed_ip[16];                 // IPv4-mapped-IPv6 address
  __u16 port;                          // 0 = wildcard, otherwise port number (host byte order)
  __u8 protocol;                       // IPPROTO_TCP (6) = TCP, IPPROTO_UDP (17) = UDP
  __u8 pad_bits;                       // low bits of the last byte the patch keeps (patch_tail_mask); 0 = whole byte
  __u32 prefix_len;                    // actual prefix length (8..42)
  char full_prefix[SECRET_PREFIX_MAX]; // full kl::UUID prefix for verification
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __uint(map_flags, BPF_F_RDONLY_PROG);
  __type(key, struct secret_key);
  __type(value, struct secret_value);
} secret_map SEC(".maps");

_Static_assert(offsetof(struct secret_value, gen) == 4,
               "secret_value: len and gen first");

// The secret store (spinningfactory/kloak#383): a secret_map entry's
// placeholder and patch, of any length, in SECRET_CHUNK_LEN-byte chunks.
// secret_map keeps an entry's metadata (length, host, IP and port
// restrictions) and names its generation; chunk idx of generation gen holds
// bytes [idx * SECRET_CHUNK_LEN, idx * SECRET_CHUNK_LEN + SECRET_CHUNK_LEN)
// of the entry, for idx in 0 .. ceil(len / SECRET_CHUNK_LEN) - 1. Written by
// pkg/ebpf/sync.go (secretStore), read-only to programs.
//
// A change of an entry's placeholder or real value is a new generation:
// sync writes every chunk of gen+1, then points the secret_map entry at it,
// and deletes the previous generation's chunks only after a grace period
// longer than anything in flight may still refer to them (a published
// write's references live LEDGER_SLOT_TTL_NS, a decided record's
// LEDGER_REC_TTL_NS). A reader that holds (key, gen) from an earlier
// lookup therefore finds that generation's chunks whole, or, past the grace
// period, none: a missing chunk means the patch is refused, never that
// another generation's bytes are used. An unchanged entry keeps its
// generation (host, IP or port changes are made in place). A changed entry
// whose new generation can't be written is removed from secret_map, never
// left on its previous one. The real value is nowhere else in the kernel:
// the data plane patches from the chunks' deltas only.
struct secret_chunk_key {
  struct secret_key key; // the secret_map key: raw placeholder, or its HPACK-Huffman entry
  __u32 gen;             // secret_value.gen of the entry these chunks belong to
  __u32 idx;             // chunk index
};

struct secret_chunk {
  // The placeholder's bytes as on the wire: the shadow, or Huffman(shadow)
  // for an HPACK-Huffman entry, whose last byte then ends with the code's EOS
  // padding (1s) in its pad_bits low bits: compare it under patch_tail_mask.
  __u8 shadow[SECRET_CHUNK_LEN];
  // shadow XOR the real value as on the wire (Huffman(real) for an HPACK
  // entry), 0 in the pad_bits low bits of the placeholder's last byte: those
  // bits belong to what follows the placeholder, and the patch leaves them
  // (patch_tail_mask). XORed onto the ciphertext, it turns the placeholder
  // into the real value.
  __u8 delta[SECRET_CHUNK_LEN];
  // Both arrays are 0 past the entry's len.
};

_Static_assert((SECRET_CHUNK_LEN & (SECRET_CHUNK_LEN - 1)) == 0 && SECRET_CHUNK_LEN % 8 == 0,
               "SECRET_CHUNK_LEN must be a power of two and a multiple of 8");
_Static_assert(sizeof(struct secret_chunk_key) == SECRET_KEY_LEN + 8 &&
                   offsetof(struct secret_chunk_key, gen) == SECRET_KEY_LEN &&
                   offsetof(struct secret_chunk_key, idx) == SECRET_KEY_LEN + 4,
               "secret_chunk_key must have no holes");
_Static_assert(sizeof(struct secret_chunk) == 2 * SECRET_CHUNK_LEN &&
                   offsetof(struct secret_chunk, delta) == SECRET_CHUNK_LEN &&
                   SECRET_CHUNK_LEN % 8 == 0,
               "secret_chunk: shadow and delta back to back, both 8-byte aligned");

// max_entries is set at load from the controller's byte budget
// (--secret-store-bytes, secretStoreEntries in pkg/ebpf/secret_store.go); a
// preallocated hash map, so the budget is reserved kernel memory. This value
// is for loaders that don't size it: one chunk for every secret_map entry,
// twice (a rotation keeps two generations for the grace period). Read by
// tc_ghash_stage (the tc ledger's GHASH stage).
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __uint(map_flags, BPF_F_RDONLY_PROG);
  __type(key, struct secret_chunk_key);
  __type(value, struct secret_chunk);
} secret_chunks SEC(".maps");

// Per-pod secret binding: a placeholder is redeemed only by processes whose
// cgroup belongs to a pod that references the owning secret in its spec
// (Secret volume, env secretKeyRef, envFrom secretRef). Keyed by container
// cgroup and placeholder BPF key; a placeholder's HPACK-Huffman key gets its
// own entry. Written and pruned by pkg/ebpf/secret_binding.go.
struct secret_acl_key {
  __u64 cgroup_id;
  struct secret_key key;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __uint(map_flags, BPF_F_RDONLY_PROG);
  __type(key, struct secret_acl_key);
  __type(value, __u8);
} secret_acl SEC(".maps");

// Binding mode, index 0. Enforce is the zero value, so an unconfigured map
// still enforces.
#define SECRET_BINDING_ENFORCE 0
#define SECRET_BINDING_AUDIT 1

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __uint(map_flags, BPF_F_RDONLY_PROG);
  __type(key, __u32);
  __type(value, __u32);
} secret_binding_mode SEC(".maps");

// Placeholders matched per write (SSL_write or Go Write). bpf_xor_path
// processes one match per invocation and tail-calls back to itself.
#define XOR_MAX_MATCHES 4

_Static_assert(XOR_MAX_REFS == XOR_MAX_MATCHES,
               "every verified match of a write is one of its references");

// The buffer the prescan reads the write into, one step at a time
// (prescan_step). Per thread (task local storage), like the chain's state
// (uprobe_chain), not per CPU: a uprobe program runs migrate-disabled but
// preemptible, so another task's uprobe preempting this one on its CPU would
// read its own write into a per-CPU buffer, and this one would resume
// scanning the other write's bytes (TestUprobeChainPerThread).
struct scratch_buf {
  __u32 read_len;       // bytes the entry uprobe read into data[] (debug traces)
  __u32 _pad;
  char data[MAX_DATA_SIZE];
};

struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, struct scratch_buf);
} scratch SEC(".maps");

// Tail-call program array:
//   index 1 = bpf_xor_path (AES-GCM ciphertext patching path)
//   index 2 = bpf_h_extract (GHASH key H extraction on first SSL_write)
//   index 3 = bpf_kprobe_membio_publish (PROG_KPROBE_MEMBIO: the tcp_sendmsg
//             kprobe's memory-BIO writes, each in its own slot)
struct {
  __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
  __uint(max_entries, 4); // indices 1, 2, and 3 used
  __type(key, __u32);
  __type(value, __u32);
} prog_array SEC(".maps");
#define PROG_KPROBE_MEMBIO 3

// Tail-call array for tc programs:
//   index 0 = unused (tc_ghash_update's, before the tc ledger)
//   index 1 = tc_ghash_stage (TC_PROG_GHASH_STAGE: the tc ledger's GHASH stage)
//   index 2 = tc_ledger, the tc ledger (TC_PROG_LEDGER_RESUME): from
//             tc_egress_patch, and from tc_ghash_stage with the job's result
//   index 3 = spare
// (notes/ledger-design.md, 1.4; the ledger's ledger_types.h defines the same
// constants.)
#define TC_PROG_LEDGER_RESUME 2
#define TC_PROG_ARRAY_LEN 4
struct {
  __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
  __uint(max_entries, TC_PROG_ARRAY_LEN);
  __type(key, __u32);
  __type(value, __u32);
} tc_prog_array SEC(".maps");

// Secret-binding violations reported to userspace (see secret_binding_allows).
// Only the controller's log consumes these, so a full buffer just drops events.
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 64 * 1024);
} secret_binding_events SEC(".maps");

// Why a placeholder was not rewritten (secret_binding_event.reason).
#define SECRET_EVT_BINDING 0 // its pod does not reference the secret (secret_acl)
#define SECRET_EVT_SNI 1     // the connection's SNI is not the secret's host (sni_state)

// A process redeemed a placeholder it may not redeem. Must match
// secretBindingEvent in pkg/ebpf/secret_binding.go.
struct secret_binding_event {
  __u64 cgroup_id;
  __u32 tgid;
  __u8 audit;      // 1 = audit mode, the rewrite went ahead; 0 = refused
  __u8 reason;     // SECRET_EVT_*
  __u8 sni_status; // SECRET_EVT_SNI: the connection's SNI_STATUS_*
  __u8 memory_bio; // SECRET_EVT_SNI: 1 = memory-BIO writer, the socket may be another connection
  char key[8];     // placeholder BPF key (SECRET_KEY_LEN)
  char sni[MAX_HOST_LEN]; // SECRET_EVT_SNI: the connection's SNI, if any
};

// report_secret_event submits a refused (or, in audit mode, allowed)
// redemption to secret_binding_events. sni may be NULL. Ring buffer memory
// is not zeroed, so every field is written.
static __always_inline void report_secret_event(const struct secret_key *key,
                                                __u8 audit, __u8 reason,
                                                __u8 sni_status, __u8 memory_bio,
                                                const char *sni) {
  struct secret_binding_event *evt =
      bpf_ringbuf_reserve(&secret_binding_events, sizeof(*evt), 0);
  if (!evt)
    return;
  evt->cgroup_id = bpf_get_current_cgroup_id();
  evt->tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  evt->audit = audit;
  evt->reason = reason;
  evt->sni_status = sni_status;
  evt->memory_bio = memory_bio;
  __builtin_memcpy(evt->key, key->prefix, sizeof(evt->key));
  if (sni)
    __builtin_memcpy(evt->sni, sni, MAX_HOST_LEN);
  else
    __builtin_memset(evt->sni, 0, MAX_HOST_LEN);
  bpf_ringbuf_submit(evt, 0);
}

// Debug counters for diagnosing the data plane.
// Index: see DBG_* constants below; dataplaneEvents in dataplane_metrics.go must match.
enum {
  DBG_XOR_CONN_CHECK = 0,         // entry uprobe checked tls_conn_state
  DBG_XOR_CONN_HIT,           // tls_conn_state found + AES-GCM confirmed
  DBG_XOR_PRESCAN_MATCH,      // pre-scan verified a placeholder against the store: it took a match slot
  DBG_XOR_PRESCAN_UNCONFIRMED, // pre-scan candidate (kl:: or its Huffman prefix) not in secret_map: skipped
  DBG_XOR_TAILCALL,           // tail-called to xor_path
  DBG_XOR_PATH_ENTERED,       // bpf_xor_path entered
  DBG_XOR_SECRET_FOUND,       // secret_map lookup succeeded in xor_path
  DBG_XOR_DELTA_DONE,         // a write's verified references staged in xor_pending
  DBG_TC_ENTRY,               // tc egress program entered (any packet)
  DBG_KPROBE_BRIDGE,          // kprobe published a write's references to ledger_inbox
  DBG_KPROBE_BRIDGE_NO_ENTRY, // kprobe found no xor_pending entry
  DBG_KPROBE_BRIDGE_H_FAIL,   // kprobe H extraction failed (nothing published)
  DBG_EVP_INIT_ENTRY,         // EVP_CipherInit_ex entry uprobe fired (cipher init started)
  DBG_EVP_INIT_H_OK,          // EVP_CipherInit_ex uretprobe extracted non-zero H
  DBG_EVP_INIT_H_ZERO,        // EVP_CipherInit_ex uretprobe found no usable H (non-GCM / unkeyed ctx)
  DBG_EVP_INIT_CHAIN_FAIL,    // EVP_CipherInit_ex uretprobe failed at evp_ctx → algctx hop
  DBG_H_EXTRACT_CACHE_HIT,    // bpf_h_extract found H in evp_h_cache
  DBG_H_EXTRACT_CACHE_MISS,   // bpf_h_extract walked SSL→wrl→enc_ctx but cache had no entry
  DBG_KPROBE_BRIDGE_FROM_PENDING, // kprobe used H carried via xor_pending (libcrypto-hook hot path)
  DBG_KPROBE_WALK_LEGACY,     // kprobe walked SSL→wrl→enc_ctx→algctx→H (BoringSSL/cold-start path)
  DBG_H_EXTRACT_LIVE_WALK,    // bpf_h_extract derived H live from enc_ctx→algctx→H on cache miss
  DBG_BSSL_REACHED,           // kprobe entered the BoringSSL branch (tls_lib==BORINGSSL)
  DBG_BSSL_H_OK,              // BoringSSL bssl_recover_h recovered a non-zero H
  DBG_BSSL_S3_NULL,          // bssl: SSL→s3 read failed / null
  DBG_BSSL_AEAD_NULL,        // bssl: s3→aead_write_ctx read failed / null
  DBG_BSSL_RDKEY_FAIL,       // bssl: AES_KEY.rd_key read failed
  DBG_BSSL_ROUNDS_BAD,       // bssl: AES_KEY.rounds not in {9,10,12,13,14}
  DBG_BSSL_HZERO,            // bssl: recovered H was all-zero
  DBG_OSSL_GCM_GATE_FAIL,    // OpenSSL: algctx failed the gcm.key == &ks check (not a keyed GCM ctx)
  DBG_OSSL_H_FROM_HKEY1,     // OpenSSL: H recovered from the AVX-512 HashKey_1 slot (raw H field zero)
  DBG_SECRET_BINDING_DENY,   // placeholder redeemed outside its pod binding: refused
  DBG_SECRET_BINDING_AUDIT,  // same, but audit mode let the rewrite go ahead
  DBG_SNI_CAPTURED,          // first handshake record on a connection parsed into sni_state
  DBG_SNI_DENY,              // patch for a host-restricted secret refused: SNI missing / not the host
  DBG_SNI_AUDIT,             // same, but audit mode let the rewrite go ahead
  DBG_VIP_DNS_REWRITTEN,     // tc_dns_rewrite replaced a watched host's A / AAAA records with its fake IP
  DBG_VIP_DNS_UNCHANGED,     // a watched host's answer left unchanged (not every record could be read)
  DBG_VIP_CONNECT_REDIRECT,  // vip_connect4 sent a connect to a fake IP to a real address
  DBG_VIP_CONNECT_REFUSED,   // connect to a fake IP refused: unallocated, or no address recorded yet
  DBG_VIP_DNS_UNBOUND,       // a watched host's answer left unchanged: the pod has no secret for the host
  DBG_VIP_SOCK_HOST_DENY,    // patch refused at tcp_sendmsg: the socket did not connect to the secret host's fake IP
  DBG_VIP_SOCK_ADDR_DENY,    // patch refused at tcp_sendmsg: the socket's real address or port is not the secret's
  DBG_XOR_SHADOW_READ_FAIL,  // bpf_xor_path could not read a placeholder's bytes: skipped
  DBG_XOR_PLACEHOLDER_CUT,   // a verified placeholder runs past the end of its write: continued in the next
  DBG_XOR_VERIFY_MISMATCH,   // a confirmed placeholder's bytes are not the stored shadow: skipped
  DBG_XOR_VERIFY_NO_CHUNK,   // a chunk of the entry's generation is missing: skipped
  DBG_XOR_VERIFY_GEN0,       // the secret_map entry has no generation (gen 0): skipped
  DBG_XOR_VERIFY_BUSY,       // the verification was overwritten by another task on the CPU: skipped
  DBG_XOR_PRESCAN_BUDGET,    // a write confirmed PRESCAN_MAX_CONFIRMED candidates: the prescan stopped
  DBG_XOR_CHAIN_UNAVAILABLE, // the thread's uprobe_chain could not be had: the write is not rewritten
  DBG_KPROBE_SEND_TOO_SMALL, // a tcp_sendmsg can't hold the write's first record: kept for the next one
  DBG_LEDGER_PUBLISH,        // the kprobe published a write in ledger_inbox
  DBG_LEDGER_NO_COOKIE,      // the socket had no cookie: the write was not published
  DBG_LEDGER_PUBLISH_FAIL,   // a ledger_inbox or ledger_pending update failed
  DBG_XOR_CONT_MATCH,        // a write continued a cut placeholder: referenced
  DBG_XOR_CONT_MISMATCH,     // a write did not continue a cut placeholder (or its entry changed): the rest goes out as it is
  DBG_XOR_CONT_EXPIRED,      // a cut placeholder's continuation came after XOR_CONT_TTL_NS: the rest goes out as it is
  DBG_OSSL_DIRECTION_GATE_FAIL, // OpenSSL: the chain's EVP_CIPHER_CTX does not encrypt (read side, or offsets off): no H
  DBG_XOR_PENDING_REPLACED,  // a write's references replaced by the next write's before a send published them
  DBG_XOR_PENDING_EXPIRED,   // a memory-BIO write no send published within XOR_PENDING_TTL_NS
  DBG_XOR_PENDING_STALE_SOCK, // a write's references for a socket closed since: another socket has its address
  DBG_XOR_CONN_UNBOUND,      // a socket write whose socket the uprobe could not resolve: any send of the process (Go: of its goroutine) takes it
  DBG_XOR_CONN_NESTED,       // an unbound Go write dropped: its goroutine wrote to another Conn before its send (TLS in TLS)
  DBG_MEMBIO_OTHER_CONN,     // a send of the process on a socket whose ClientHello random is not the memory-BIO write's SSL's
  DBG_MEMBIO_NO_HELLO,       // a send on a socket whose ClientHello kloak did not see: a memory-BIO write is not bound to it
  DBG_MEMBIO_ANCHOR_SENT,    // a memory-BIO write's place in the TLS stream is before the send: not published
  DBG_MEMBIO_QUEUE_FULL,     // a memory-BIO write not staged: its connection has MEMBIO_QUEUE_MAX writes no send took
  DBG_MEMBIO_COUNT_RETRY,    // a BoringSSL memory-BIO write retried after SSL_ERROR_WANT_WRITE: counted and staged once
  DBG_MEMBIO_COUNT_BAD,      // a memory-BIO connection's record count disagreed with the library's: its writes refused
  DBG_MEMBIO_BASE_MISMATCH,  // the send that places a counted connection is not what its count says (membio_count_base)
  DBG_MEMBIO_UNPLACED,       // a memory-BIO write with no exact place in the stream: not published
  DBG_MEMBIO_BASE_AMBIGUOUS, // the send that places a counted connection fits more than one place: refused
  DBG_MEMBIO_NONCE_MISMATCH, // a TLS 1.2 memory-BIO write's record nonce is not its sequence number: refused
  DBG_MEMBIO_BASE_NOKEY,     // a TLS 1.3 count's first record cannot be checked (no IV offset, key unreadable): refused
  DBG_MEMBIO_BASE_KS_MISMATCH, // records of a TLS 1.3 count's lengths, none decrypting to its first write: refused
  DBG_MEMBIO_BASE_SHORT,     // a TLS 1.3 count whose first write is too short to check its record: refused
  DBG_OSSL_GCM_GATE_ALT,     // OpenSSL: algctx passed the gcm.key self-pointer gate at a distro build's ks (ossl_algctx_to_ks_alt)
  DBG_LEDGER_PENDING_FULL,   // ledger_pending full (--ledger-pending-writes): the write was not published
  DBG_LEDGER_PENDING_CONT,   // the rest of a placeholder whose write was not published: not published either
  DBG_XOR_FRAMED_H2,         // a placeholder (or its part in a write) referenced around HTTP/2 frame headers
  DBG_XOR_FRAMED_CHUNKED,    // a placeholder (or its part in a write) referenced around chunk-size lines
  DBG_XOR_GAP_BAD,           // a placeholder cut by bytes that are not the framing that can be there: as written
  DBG_XOR_GAP_STREAM,        // an HTTP/2 frame of the placeholder's kind for another stream cuts it: as written
  DBG_XOR_GAP_INTERLEAVED,   // another stream's or kind's HTTP/2 frame cuts a placeholder: as written
  DBG_XOR_GAP_LONG,          // framing longer than FRAME_GAP_MAX (padding, control frames) cuts a placeholder: as written
  DBG_XOR_GAP_END,           // a placeholder goes on past its stream's or header block's end, or the last chunk: as written
  DBG_XOR_GAP_REFS,          // a framed placeholder needs more references than the write has left: as written
  DBG_XOR_GAP_DENSE,         // a framed placeholder's pieces could put more than 4 in a TLS record: as written
  DBG_XOR_GAP_STEPS,         // a write's placeholders take more than FRAME_WRITE_STEPS pieces and gaps: as written
  DBG_XOR_PENDING_FULL,      // xor_pending full (--ledger-pending-writes): the write was not staged, as written
  DBG_XOR_PENDING_FAIL,      // staging the write in xor_pending failed otherwise: as written
  DBG_MEMBIO_COUNT_SERVER,   // a BoringSSL memory-BIO write on a server SSL: not counted (membio_count_entry)
  DBG_MEMBIO_QUEUE_DROPPED,  // a queued memory-BIO write dropped when its connection's queue overflowed: as written
  DBG_MEMBIO_QUEUE_DEPTH_1,      // a memory-BIO write queued alone (its connection's queue, it included)
  DBG_MEMBIO_QUEUE_DEPTH_2_8,    // ... queued 2nd to 8th
  DBG_MEMBIO_QUEUE_DEPTH_9_32,   // ... 9th to 32nd
  DBG_MEMBIO_QUEUE_DEPTH_33_64,  // ... 33rd to 64th
  DBG_MEMBIO_QUEUE_DEPTH_65_128, // ... 65th to MEMBIO_QUEUE_MAX
  DBG_MEMBIO_CONT_EVICTED,   // a memory-BIO write continuing a placeholder whose earlier write was in an evicted queue: both as written
  DBG_LEDGER_POISON_EXPIRED, // a memory-BIO write past XOR_PENDING_TTL_NS cut a placeholder: its rest is not published either
  DBG_LEDGER_POISON_UNPLACED, // a memory-BIO write with no exact place cut a placeholder: its rest is not published either
  DBG_LEDGER_POISON_NO_H,    // a write with no H cut a placeholder: its rest is not published either
  DBG_LEDGER_POISON_REPLACED, // the rest of a placeholder whose write was replaced before a send took it: dropped at the uprobe
  DBG_LEDGER_POISON_FAIL,    // a dropped write's poison could not be stored (no cookie, inbox update failed): its rest may be patched alone
  DBG_OSSL_PAD_BLOCK,        // OpenSSL TLS 1.3 write on a connection with block padding: refused (ossl_write_pads)
  DBG_OSSL_PAD_CALLBACK,     // same, a record padding callback: refused
  DBG_OSSL_PAD_HS,           // same, handshake record padding (SSL_CTX_set_block_padding_ex): refused
  DBG_OSSL_PAD_UNREAD,       // same, its padding settings could not be read: refused
  DBG_ICMP_SCRUBBED,         // tc_icmp_scrub dropped an inbound ICMP error quoting a pod packet's TCP payload (patched ciphertext)
  DBG_MAX,
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 128); // must be >= DBG_MAX

  __type(key, __u32);
  __type(value, __u64);
} debug_counters SEC(".maps");

static __always_inline void dbg_inc(__u32 idx) {
  __u64 *val = bpf_map_lookup_elem(&debug_counters, &idx);
  if (val)
    __sync_fetch_and_add(val, 1);
}

static __always_inline void dbg_add(__u32 idx, __u64 n) {
  __u64 *val = bpf_map_lookup_elem(&debug_counters, &idx);
  if (val && n)
    __sync_fetch_and_add(val, n);
}

// secret_binding_allows reports whether the current process may redeem the
// placeholder `key`: its cgroup must be bound to the owning secret in
// secret_acl. Must run in the writing process's context (the SSL_write /
// Go Write uprobes and their tail calls). An unbound redemption is refused,
// or allowed in audit mode; either way it is reported on
// secret_binding_events so the controller can name the pod and the secret.
static __always_inline int secret_binding_allows(const struct secret_key *key) {
  struct secret_acl_key ak = {};
  ak.cgroup_id = bpf_get_current_cgroup_id();
  __builtin_memcpy(&ak.key, key, sizeof(ak.key));
  if (bpf_map_lookup_elem(&secret_acl, &ak))
    return 1;

  __u32 zero = 0;
  __u32 *mode = bpf_map_lookup_elem(&secret_binding_mode, &zero);
  int audit = mode && *mode == SECRET_BINDING_AUDIT;
  dbg_inc(audit ? DBG_SECRET_BINDING_AUDIT : DBG_SECRET_BINDING_DENY);
  report_secret_event(key, (__u8)audit, SECRET_EVT_BINDING, 0, 0, NULL);
  return audit;
}

// =============================================================================
// Process and connection tracking maps
// =============================================================================

// Per-process opt-in filter: only track these TGIDs.
// Populated by the exec tracepoint for all kubepods processes.
// Sized for busy clusters with many concurrent container processes.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 16384);
  __type(key, __u32);   // tgid
  __type(value, __u8);  // 1 = tracked
} tracked_tgids SEC(".maps");

// A 16-byte address: IPv6, or IPv4-mapped.
struct dns_ip_key {
  __u8 ip[16];
};

// TCP connection fd -> peer IP and port per process, for every connect()
// (tp_exit_connect). The SSL_write uprobe uses it to tell the connections a
// process made from those it accepted.
struct conn_ip_key {
  __u32 tgid;
  __u32 fd;
};

struct conn_ip_val {
  __u8 ip[16]; // IPv4-mapped-IPv6 or native IPv6
  __u16 port;  // destination port (network byte order)
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct conn_ip_key);
  __type(value, struct conn_ip_val);
} conn_ip_map SEC(".maps");

// Trusted DNS server IPs: tc_dns_rewrite only rewrites their answers.
// Populated from userspace (kube-dns's ClusterIPs and endpoints, and
// --trusted-dns-servers).
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 32);
  __type(key, struct dns_ip_key);  // 16-byte IPv4-mapped-IPv6
  __type(value, __u8);             // 1 = trusted
} trusted_dns_servers SEC(".maps");

// Flag: 1 if trusted_dns_servers whitelist is active, 0 if not configured.
// Used to distinguish "map empty = allow all" from "IP not in map = reject".
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u8);  // 0 = allow all, 1 = whitelist active
} dns_whitelist_enabled SEC(".maps");

// Scratch for connect enter->exit correlation: save fd, IP, and port.
struct connect_pending_val {
  __u32 fd;
  __u8 ip[16];  // destination IP (IPv4-mapped-IPv6)
  __u16 port;   // destination port (network byte order)
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);

  __type(key, __u64);   // pid_tgid
  __type(value, struct connect_pending_val);
} connect_pending SEC(".maps");

// Scratch for EVP_CipherInit_ex enter→return correlation: stash arg0
// (EVP_CIPHER_CTX *) so the uretprobe can read H from it after OpenSSL has
// finished setting up the cipher state.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u64);   // pid_tgid
  __type(value, __u64); // EVP_CIPHER_CTX *
} evp_init_scratch SEC(".maps");

// Cached GHASH H per (tgid, EVP_CIPHER_CTX *), populated by the uretprobe
// on EVP_CipherInit_ex. SSL_write uprobe walks SSL→wrl→enc_ctx and looks
// H up by the enc_ctx pointer — eliminates the dependency on lazy
// initialization of wrl→enc_ctx in libssl 3.5+.
struct evp_h_key {
  __u32 tgid;
  __u32 _pad;
  __u64 evp_ctx_ptr;
};
struct evp_h_val {
  __u8  ghash_h[16];
  __u16 cipher_type;        // KLOAK_CIPHER_AES_GCM (set on success)
  __u8  nonce_len;          // 0xFF — actual nonce_len comes from SSL_CONNECTION.version
  __u8  _pad[5];
};
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 4096);
  __type(key, struct evp_h_key);
  __type(value, struct evp_h_val);
} evp_h_cache SEC(".maps");

// A watched hostname, zero-padded: the key of vip_host_ip.
struct watched_host_key {
  char host[MAX_HOST_LEN];
};

// =============================================================================
// Virtual IP host resolution (spinningfactory/kloak#327)
// =============================================================================

// Every watched host gets a fake IP from a reserved range (virtual_ip.go), and
// a fake IPv6 from the IPv6 range when one is configured. tc_dns_rewrite
// hands a pod the fake IP of the answer's family in place of the host's
// addresses, and records the real ones in vip_upstream; vip_connect4/6 send a
// connect to the fake IP to one of them. vip_host_ip and vip_ip_host are
// written only by userspace. The vip_* maps holding state (vip_host_ip,
// vip_ip_host, vip_upstream) are pinned in bpffs, so a
// controller restart keeps the fake IPs apps may have cached and where they
// lead.

// Watched host -> its fake IPs.
struct vip_host_val {
  __u8 ip4[4];  // fake IPv4, network byte order
  __u8 ip6[16]; // fake IPv6; all zero without an IPv6 range
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __uint(map_flags, BPF_F_RDONLY_PROG);
  __type(key, struct watched_host_key);
  __type(value, struct vip_host_val);
} vip_host_ip SEC(".maps");

// Set on a fake IP whose host is no longer watched. The IP stays reserved
// for that host (and still resolves to it) for a retention period, so it is
// not handed to another host while apps may still cache it.
#define VIP_F_RETIRED 1

// Fake IP -> host.
struct vip_ip_val {
  char host[MAX_HOST_LEN]; // lowercased, zero-padded (hosts_match-comparable)
  __u32 host_len;
  __u32 flags;      // VIP_F_*
  __u64 retired_at; // unix seconds; userspace bookkeeping only
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096); // active hosts plus retired reservations
  __uint(map_flags, BPF_F_RDONLY_PROG);
  __type(key, struct dns_ip_key); // IPv4-mapped-IPv6 or native IPv6
  __type(value, struct vip_ip_val);
} vip_ip_host SEC(".maps");

// The virtual IP ranges, written by userspace at startup. mask4 == 0 (the
// default, before that) disables tc_dns_rewrite and vip_connect4/6; an
// all-zero mask6 means no IPv6 range (AAAA answers are left unchanged).
struct vip_config_val {
  __u32 net4;     // range address, network byte order
  __u32 mask4;    // range mask, network byte order
  __u8 net6[16];  // IPv6 range address
  __u8 mask6[16]; // IPv6 range mask
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct vip_config_val);
} vip_config SEC(".maps");

static __always_inline int vip_in_range(const struct vip_config_val *cfg,
                                        __u32 ip4) {
  return cfg->mask4 && (ip4 & cfg->mask4) == cfg->net4;
}

// vip_addr_in_range reports whether ip (IPv4-mapped or IPv6) is a fake IP:
// in the virtual IP range of its family.
static __always_inline int vip_addr_in_range(const struct vip_config_val *cfg,
                                             const __u8 *ip) {
  if (vip_addr_v4mapped(ip)) {
    __u32 ip4;
    __builtin_memcpy(&ip4, ip + 12, 4);
    return vip_in_range(cfg, ip4);
  }
  return cfg->mask4 && vip_in_prefix6(cfg->net6, cfg->mask6, ip);
}

// Fake IP -> the real addresses of its host (struct vip_upstream_val in
// helpers.h), as the trusted resolvers last returned them to a pod.
// Written by tc_dns_rewrite; userspace deletes the entry of a fake IP that
// is released or handed to another host.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096); // = vip_ip_host
  __type(key, struct dns_ip_key); // fake IP, IPv4-mapped-IPv6 or IPv6
  __type(value, struct vip_upstream_val);
} vip_upstream SEC(".maps");

// Per socket: the fake IP vip_connect4/6 redirected it from, so that
// getpeername() reports the address the app connected to.
struct vip_sock_val {
  __u8 fake_ip[16]; // IPv4-mapped-IPv6 or IPv6
  __u8 real_ip[16]; // the same family as fake_ip
  __u32 port;       // bpf_sock_addr.user_port (network byte order)
};

struct {
  __uint(type, BPF_MAP_TYPE_SK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, struct vip_sock_val);
} vip_sock SEC(".maps");

// Socket cookie -> host of the fake IP the socket connected to. Written by
// vip_connect4/6; read at tcp_sendmsg (socket_filter_refs), which decides
// a host-restricted secret on it. Keyed by cookie, not in vip_sock: a kprobe
// can't read socket storage, and cookies are never reused. An entry goes
// when its socket connects anywhere else or closes; a socket whose entry is
// missing gets no host-restricted secret.
struct vip_sock_host_val {
  char host[MAX_HOST_LEN]; // as vip_ip_val.host
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536); // = sni_state
  __type(key, __u64);
  __type(value, struct vip_sock_host_val);
} vip_sock_host SEC(".maps");

// Socket cookie -> the address and port a TCP socket connected to, as
// vip_connect4/6 leave the connect: after their own redirect, before a
// connect hook further up the cgroup tree runs. A CNI's socket load balancer
// there (Cilium's kube-proxy replacement, on the root cgroup) replaces a
// Service's ClusterIP with a backend's, so the socket's own destination is
// the backend. socket_filter_refs checks a secret's IP and port against
// this instead, so that they mean the same with and without socket load
// balancing: the address the app connected to, as kube-proxy (which DNATs
// the packets, not the socket) leaves it. Removed when the socket closes;
// without an entry (evicted, or the socket connected before the hooks were
// attached), the socket's own destination is used.
struct vip_sock_dst_val {
  __u8 ip[16]; // IPv4-mapped or IPv6
  __u16 port;  // host byte order
  __u16 _pad;
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536); // = vip_sock_host
  __type(key, __u64);
  __type(value, struct vip_sock_dst_val);
} vip_sock_dst SEC(".maps");

// The (pod IP, host) pairs tc_dns_rewrite rewrites answers for: a pod gets
// the fake IP of a host only if it references a secret restricted to that
// host (its secret_acl bindings). An all-zero host stands for every watched
// host (--secret-binding=audit, where a pod may redeem any secret). Written
// only by userspace, from the pod bindings; not pinned (rebuilt at startup).
struct vip_pod_host_key {
  __u8 pod_ip[16];         // IPv4-mapped-IPv6 or IPv6, as dns_ip_key
  char host[MAX_HOST_LEN]; // as watched_host_key
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 16384);
  __uint(map_flags, BPF_F_RDONLY_PROG);
  __type(key, struct vip_pod_host_key);
  __type(value, __u8);
} vip_pod_host SEC(".maps");

// Per-CPU state of tc_dns_rewrite: the DNS message and the walks over it
// (too large for the stack). Its own: tc runs in softirq context, which can
// interrupt another program using a shared scratch buffer on the same CPU.
struct dns_rewrite_buf {
  __u8 msg[MAX_DNS_PKT];
  struct dns_question q;
  struct dns_answers a;
  struct vip_upstream_val up;
  struct vip_pod_host_key pod;
  __u8 rdata[16]; // the fake IP as an answer record holds it (A: 4 bytes)
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct dns_rewrite_buf);
} dns_rewrite_scratch SEC(".maps");

// =============================================================================
// Container process lifecycle tracking
// =============================================================================

// Tracked container cgroups: cgroup inode ID -> enabled.
// Populated from userspace when a container is discovered by the reconciler.
// Used by sched_process_exec/exit tracepoints to filter events to tracked containers.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, __u64);  // cgroup id (inode)
  __type(value, __u8); // 1 = tracked
} tracked_cgroups SEC(".maps");

// Cgroup array for bpf_current_task_under_cgroup() ancestor check.
// Index 0 holds the fd of the kubepods ancestor cgroup. The exec
// tracepoint uses this to catch ALL container execs without needing
// individual container cgroup IDs to be pre-registered.
struct {
  __uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u32);
} cgroup_ancestor SEC(".maps");

// Ring buffer for process lifecycle events (exec) to notify userspace.
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 64 * 1024);
} proc_events SEC(".maps");

// Event sent to userspace when a tracked process execs a new binary.
struct kloak_proc_event {
  __u32 tgid;
  __u8 type; // 1 = exec, 2 = exit
  __u8 _pad[3];
  __u64 cgroup_id;
};

// =============================================================================
// TLS AES-GCM XOR-patch maps (post-encryption ciphertext patching)
//
// When the negotiated cipher is AES-GCM, the entry uprobe does NOT rewrite the
// plaintext buffer. It verifies each placeholder against the secret store and
// passes references to the store's deltas (struct xor_ref) through the
// tcp_sendmsg kprobe to the tc ledger, which patches the ciphertext and the
// GHASH auth tag entirely in kernel skb memory. The real secret never exists
// in user-space memory.
// =============================================================================

// Per-connection TLS state: GHASH key H and cipher suite.
// Written by bpf_h_extract (libcrypto-hook path) and by the tcp_sendmsg
// kprobe once it has H; read by bpf_xor_path and by tc, which derives H's
// table and powers itself (ghash_key_cache).
struct tls_conn_key {
  __u32 tgid;
  __u32 _pad;
  __u64 ssl_ptr;
};

struct tls_conn_state {
  __u8  ghash_h[16];         // GHASH key H = AES(K, 0^128)
  __u16 cipher_type;        // KLOAK_CIPHER_AES_GCM or KLOAK_CIPHER_UNKNOWN
  __u8  nonce_len;           // 0 = TLS 1.3, 8 = TLS 1.2, 0xFF = unknown (use heuristic)
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 4096);
  __type(key, struct tls_conn_key);
  __type(value, struct tls_conn_state);
} tls_conn_state SEC(".maps");

// A write's verified placeholders, from the uprobe to the tcp_sendmsg
// kprobe, per (process, socket): see xor_pending.
struct xor_pending_val {
  __u64 ssl_ptr;
  __u32 tgid;
  __u32 _tgid_pad;
  __u8  active;
  __u8  chain_type;         // 0=OpenSSL/BoringSSL, CHAIN_GO_TLS=Go crypto/tls
  __u8  memory_bio;         // 1=memory BIO (Node.js, Bun): the app sends the record later, maybe after other sends
  __u8  h_valid;            // 1 if ghash_h was populated at uprobe time (libcrypto-hook path)
  __u32 plaintext_len;      // SSL_write data length (for TLS version detection in tc)
  __u64 created_at;         // bpf_ktime_get_ns() before the write's store lookups (prescan):
                            // the TTL of a memory-BIO write, and the ledger's
                            // (ledger_slot.created_at: a reference's gen stays whole
                            // for a grace period from when secret_map stopped naming it)
  // GHASH H carried from uprobe to kprobe when the libcrypto cipher-init hook
  // populated evp_h_cache and bpf_h_extract found a hit. h_valid=0 means the
  // process is on STRATEGY_KPROBE_WALK (BoringSSL, statically-linked, or
  // libcrypto attach failed) and the kprobe must walk SSL→…→H itself.
  __u8  ghash_h[16];
  __u16 cipher_type;        // KLOAK_CIPHER_AES_GCM if h_valid=1, else KLOAK_CIPHER_UNKNOWN
  __u8  nonce_len;          // 0=TLS 1.3, 8=TLS 1.2, 0xFF=unknown
  __u8  membio_bind;        // memory BIO: MEMBIO_BIND_* (membio_read_conn)
  __u8  membio_ovh;         // MEMBIO_BIND_COUNTED: a record's bytes besides its plaintext
  __u16 frag;               // memory BIO: the library's record size (ledger_slot.frag), 0 unknown
  __u64 sk_cookie;          // the socket's cookie when the uprobe resolved it (0: none yet)
  // Memory BIO (membio_read_conn): the SSL's ClientHello random, which binds
  // the write to its socket, and the bytes the SSL wrote to its BIO before
  // the write, which place it in the connection's TLS stream.
  __u64 bio_written;
  // MEMBIO_BIND_COUNTED: the sequence number of the write's first record (in
  // TLS 1.2, its explicit nonce).
  __u64 membio_seq;
  __u8  client_random[TLS_RANDOM_LEN];
  // The write's verified placeholders, in write_off order, not overlapping:
  // what the tcp_sendmsg kprobe's pending-write slots carry to the tc ledger
  // (struct xor_ref, notes/ledger-design.md "Contracts").
  __u32 ref_count;
  __u32 _ref_pad;
  struct xor_ref refs[XOR_MAX_REFS];
};

// The connection a write's references are for, as the tcp_sendmsg kprobe
// sees it: the process and the socket (struct sock *) the write's records
// leave on (spinningfactory/kloak#383, review finding 7).
//
// Keyed by the process alone, another thread's send on another socket of the
// process took a write's references (published on the wrong connection: the
// ledger then misfit the write, or patched another connection's record of
// the same length, which failed its tag), and another thread's write replaced
// them before their own send (lost). So the uprobe resolves the socket the
// write is for (xor_write_sock: the fd of an OpenSSL / BoringSSL socket BIO,
// a Go crypto/tls Conn's *net.TCPConn) and the kprobe takes only its own
// socket's references.
//
// A Go write is also keyed by its goroutine (g): crypto/tls.(*Conn).Write's
// uprobe runs before Write takes the Conn's output lock, so keyed by the
// socket alone, a second goroutine's write on the Conn replaced the first's
// references before the first's send (lost), and the first's send took the
// second's. Write sends its records on the goroutine that called it, within
// Write, so the kprobe takes the entry of the goroutine whose send it sees
// (go_user_g). Go's register ABI keeps g in a register at every call and at
// the system call: R14 on amd64, R28 on arm64 (go_g_of). g is 0 for other
// writes.
//
// sk is 0 when the uprobe does not know the socket:
//   - a memory BIO (Node.js, Bun, Python's SSLObject): the TLS library
//     writes the record into a buffer the application sends later, maybe
//     with other bytes, so the write has no socket yet. It is keyed by its
//     connection instead (conn: the SSL's ClientHello random, which the SNI
//     kprobe records for the socket that sent that ClientHello, sni_state),
//     so the kprobe takes it only on a send of that socket, from whichever
//     thread sends it (event loops on several threads: Node worker_threads,
//     Bun workers), and places it there exactly (membio_place). A write
//     whose SSL gave no random has no connection: not staged (counted,
//     membio_unplaced). An application can encrypt several writes before it
//     sends them (Bun cuts a request into 16 KiB SSL_writes and sends them
//     at once; Node corks), so each write has its own slot: idx, its place
//     in its connection's queue (membio_queue). The kprobe of the
//     connection's send publishes every queued write, each in its own
//     ledger slot at its own place (bpf_kprobe_membio_publish).
//   - a Go Conn whose net.Conn is neither a *net.TCPConn nor a wrapper of
//     one the binary's DWARF describes (go_conn_sock: a wrapper whose Write
//     is its own, a stripped binary's wrapper, TLS in TLS), or a socket the
//     uprobe could not resolve (counted, xor_conn_unbound): taken by the
//     next send on any socket of the process (a Go write's: of its
//     goroutine). An unbound Go write is dropped when its goroutine enters
//     another Conn's Write before its send (counted, xor_conn_nested): the
//     inner Conn of TLS in TLS writes its records through the outer's
//     Write, so they leave on the socket as the outer's plaintext, never as
//     the inner wrote them.
struct xor_pending_key {
  __u32 tgid;
  __u32 idx;  // a memory-BIO write's index in its connection's queue (membio_queue); else 0
  __u64 sk;   // struct sock *; 0: the socket is not known (see above)
  __u64 g;    // a Go write's goroutine (runtime.g *); 0: not a Go write
  __u64 conn; // a memory-BIO write's connection: its ClientHello random's first 8 bytes (membio_conn_id); else 0
};

// membio_conn_id is a memory-BIO connection's xor_pending_key.conn: the
// first 8 bytes of its first ClientHello's random, which the uprobe reads
// from the SSL (membio_read_conn) and the kprobe from its socket's sni_state.
// A lookup key: membio_place compares the whole random, so two connections
// whose randoms share 8 bytes (2^-64) replace each other's writes, never
// take them. 0: none (the write is not staged).
static __always_inline __u64 membio_conn_id(const __u8 *random) {
  __u64 id = 0;
  __builtin_memcpy(&id, random, sizeof(id));
  return id;
}

// A memory-BIO connection's queue of staged writes, per (tgid, conn): the
// uprobe stages a write at xor_pending (tgid, idx = tail, conn), then
// advances tail; the kprobe of the connection's send publishes from head
// on, advancing head (bpf_kprobe_membio_publish). Each side writes only
// its own field. A connection holds at most MEMBIO_QUEUE_MAX writes no send
// took (a 1 MiB request Bun cuts into 16 KiB writes is 64); one more is not
// staged (counted, membio_queue_full). An LRU: a queue evicted (4096
// connections staging at once) leaves its writes to their TTL, unpublished,
// and the rest of a placeholder they cut is refused with them
// (membio_cont_held).
#define MEMBIO_QUEUE_MAX 128

struct membio_queue_key {
  __u32 tgid;
  __u32 _pad;
  __u64 conn; // membio_conn_id
};

struct membio_queue_val {
  __u32 head; // the next write to publish
  __u32 tail; // the next write's idx
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 4096);
  __type(key, struct membio_queue_key);
  __type(value, struct membio_queue_val);
} membio_queue SEC(".maps");


#ifndef E2BIG
#define E2BIG 7 // a full hash map's update (uapi errno; vmlinux.h has no macros)
#endif

// Sized at load like ledger_pending (--ledger-pending-writes): every write
// staged here waits for its send, and then for tc in ledger_pending. A write
// that finds it full is not staged (counted, xor_pending_full): its
// placeholders go out as written.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);

  __type(key, struct xor_pending_key);
  __type(value, struct xor_pending_val);
} xor_pending SEC(".maps");

// go_g_of returns the goroutine in Go's g register of regs, user registers
// (struct pt_regs): R14 on amd64 (pt_regs.r14), R28 on arm64 (regs[28]).
// Go's internal register ABI (1.17+) keeps g there in all Go code, and the
// write system call's path (syscall.write, Syscall, RawSyscall6, then the
// assembly Syscall6, which moves only the arguments: checked for Go 1.20 to
// 1.27, both arches) does not change it, so the registers the write's
// system call saved hold the g that called crypto/tls.(*Conn).Write.
static __always_inline __u64 go_g_of(const void *regs) {
  __u64 g = 0;
#if defined(bpf_target_x86)
  bpf_probe_read_kernel(&g, sizeof(g), (const char *)regs + 8);   // r14
#elif defined(bpf_target_arm64)
  bpf_probe_read_kernel(&g, sizeof(g), (const char *)regs + 224); // regs[28]
#endif
  return g;
}

// go_user_g returns the g register of the current task's user registers,
// those its system call saved: the goroutine that made it, in a Go process
// (go_g_of); in another, a value no Go write's entry has.
static __always_inline __u64 go_user_g(void) {
  void *regs = (void *)bpf_task_pt_regs(bpf_get_current_task_btf());
  return regs ? go_g_of(regs) : 0;
}

// =============================================================================
// Framed placeholders (spinningfactory/kloak#383, notes/framing-design.md)
//
// HTTP framing cuts a long placeholder into pieces: HTTP/2 frame headers
// (CONTINUATION in a header block, DATA in a body) and chunk-size lines sit
// between them (frame_gap_step in helpers.h). The prescan walks a placeholder
// piece by piece: the first gap is where its bytes stop matching the shadow,
// every later one exactly where the frame or chunk before it ends. Each piece
// is verified against the store, each gap must parse as the framing that can
// be there, and the gap's bytes are never patched. A regular run of pieces is
// one strided reference (struct xor_ref).
// =============================================================================

#define WALK_IDLE 0
#define WALK_PIECE 1 // verify the placeholder's next piece, at off
#define WALK_CAND 2  // the first gap: try it at q - cand
#define WALK_GAP 3   // parse the gap at off (gs)

// Gap starts tried back from the first byte that differs: an HPACK Huffman
// shadow's last bytes can equal a CONTINUATION header's first ones by chance.
// A raw shadow's bytes are printable; a frame header's first byte (its
// length's top byte), a chunk line's CR and padding are not: one try.
#define FRAME_GAP_CANDS 9
// Walk steps (pieces, gaps, gap starts tried) of one write at most: 1 MiB in
// 16 KiB frames takes ~130.
#define FRAME_WRITE_STEPS 1024

struct frame_walk {
  struct secret_key key; // the placeholder's store entry
  __u32 gen;
  __u32 len;             // its length
  __u32 doff;            // its delta bytes taken so far
  __u32 off;             // write offset of the walk's next byte
  __u32 start;           // write offset of its key; 0 for a continuation
  __u32 piece_left;      // payload bytes left in the frame or chunk at off; 0: not known
  __u32 frame_len;       // the payload length of the frame or chunk at off (0: not known)
  __u32 q;               // WALK_CAND: write offset of the first byte that differed
  __u32 last_piece;      // bytes of the last piece added to refs
  __u32 run_sid;         // HTTP/2 stream of the run (0: none yet)
  __u32 gap_used;        // bytes the last gap parse took
  __s32 gap_r;           // its frame_gap_step result
  __s32 first_r;         // WALK_CAND: the first try's result (the counters)
  __u32 cand_off;        // WALK_CAND: off and doff before the gap tried, to
  __u32 cand_doff;       // try the next if the piece after it does not verify
  __u8 state;            // WALK_*
  __u8 pad_bits;         // secret_value.pad_bits
  __u8 cand;             // WALK_CAND: gap starts tried
  __u8 nref;             // references in refs
  __u8 pad_after;        // padding after the payload at off: zero bytes before the next gap
  __u8 cont;             // the placeholder began in an earlier write
  __u8 run_kind;         // FRAME_KIND_* of its gaps so far
  __u8 gaps;             // gaps taken in this write (the counters)
  __u8 in_gap;           // a cut: the write ended in a gap (gs carries it)
  __u8 zrun;             // zero bytes at the first difference (WALK_CAND)
  __u8 first_c;          // the byte at the first difference
  __u8 trial;            // the piece after a first gap tried is being verified
  struct frame_gap gs;   // the gap being parsed
  struct xor_ref refs[XOR_MAX_REFS]; // its pieces in this write, as runs
  __u8 buf[FRAME_GAP_MAX];           // the gap's bytes, read from the write
};

// The state of one write's chain of uprobe programs (entry uprobe ->
// bpf_h_extract -> bpf_xor_path, once per match): the write, its verified
// matches, the prescan's walk, and the xor_pending entry it builds until it
// is committed.
//
// Per thread (task local storage, freed with the thread), not per CPU: a
// uprobe program runs migrate-disabled but preemptible (bpf_prog_run_array_uprobe),
// so a thread preempted between two programs of its chain, or in one, could
// find another thread's chain state in a per-CPU map when it resumes on the
// same CPU, and commit that thread's references (offsets, deltas, a binding
// checked in the other pod) as its own write's (TestUprobeChainPerThread).
// The prescan's read buffer and the verification's state (scratch,
// verify_scratch) are per thread too, for the same reason.
// Each context has its own maps: kprobe_stage for the tcp_sendmsg kprobe,
// ghash_engine_scratch and ghash_job for tc (softirq, which can interrupt
// either).
struct uprobe_chain {
  __u64 user_data_ptr;  // the write's buffer
  __u64 ssl_ptr;        // SSL* or Go *tls.Conn: the connection, for H and tls_conn_state
  __u32 total_data_len; // the write's length
  __u8  chain_type;     // 0=OpenSSL/BoringSSL, CHAIN_GO_TLS=Go crypto/tls
  __u8  h_fresh;        // 1: bpf_h_extract stored this write's H in tls_conn_state
  __u8  memory_bio;     // 1: the TLS library writes to a memory BIO (see xor_pending_val)
  __u8  _pad;
  __u32 bio_fd;         // OpenSSL / BoringSSL: BIO.num, the socket BIO's fd (memory BIO: 0, or BIO_NUM_MEM)
  __u32 _pad_fd;
  __u64 started_at;        // bpf_ktime_get_ns() before the prescan's first store lookup
  __u64 go_g;              // CHAIN_GO_TLS: the writing goroutine (xor_pending_key.g)
  __u32 xor_match_count;   // placeholders the prescan verified (prescan_step)
  __u32 xor_current_match; // index of the next match bpf_xor_path processes
  struct xor_ref xor_matches[XOR_MAX_MATCHES]; // in write_off order, not overlapping
  // prescan_step's walk: in a map value, not in its bpf_loop ctx (see
  // struct verify_buf).
  __u32 scan_resume;    // write offset the next scan step starts at
  __u32 scan_cand;      // write offset of the candidate the next step verifies
  __u32 scan_confirmed; // candidates confirmed in secret_map (PRESCAN_MAX_CONFIRMED)
  __u8  scan_pending;   // 1: the next step verifies scan_cand
  __u8  _scan_pad[3];
  struct secret_key scan_key; // scan_cand's key
  __u32 cont_membio_idx; // prescan_continue: the continuation's membio_idx and membio_at
  __u64 cont_membio_at;
  // membio_count_entry: the write's place in its connection's TLS stream (a
  // BoringSSL memory BIO's), when the connection's count placed it.
  __u64 membio_pos;
  __u64 membio_seq;     // the write's first record's sequence number (TLS 1.2: its explicit nonce)
  __u8  membio_counted;
  __u8  membio_ovh;     // the count's overhead (struct membio_count)
  __u8  _pad3[2];
  __u32 walk_steps;     // walk steps taken in this write (FRAME_WRITE_STEPS)
  struct frame_walk walk; // the placeholder the prescan is walking
  // The xor_pending entry being built (bpf_xor_path), committed whole.
  struct xor_pending_val pending;
};

struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, struct uprobe_chain);
} uprobe_chain SEC(".maps");

// A placeholder cut at the end of a write, whose bytes there verified (they
// got a reference): what the connection's next write must start with to
// get one for the rest (prescan_continue). Keyed by the connection as the
// uprobe sees it (tgid, SSL* or Go *tls.Conn; tls_conn_key): a TLS library
// serializes a connection's writes, and an SSL object a later connection
// reuses finds a continuation its first bytes must still verify against, in
// XOR_CONT_TTL_NS. An LRU: one evicted leaves the rest unpatched.
struct xor_cont_val {
  struct secret_key key; // the placeholder's store entry
  __u32 gen;             // the generation its first bytes verified against
  __u32 len;             // the placeholder's length
  __u32 next_off;        // entry offset of the next byte the next write must start with
  __u8  pad_bits;        // secret_value.pad_bits: its last byte's tail mask
  __u8  in_gap;          // the write ended in a gap, or where one starts: gs carries it
  __u8  run_kind;        // FRAME_KIND_* of the placeholder's gaps so far
  __u8  pad_after;       // padding after the current payload (frame_walk.pad_after)
  __u64 created_at;      // bpf_ktime_get_ns() of the write that left it
  __u32 piece_left;      // frame_walk.piece_left at the write's end
  __u32 frame_len;       // frame_walk.frame_len
  __u32 run_sid;         // frame_walk.run_sid
  __u32 membio_idx;      // memory BIO: the staged write with the placeholder's bytes before (xor_pending_key.idx)
  struct frame_gap gs;   // in_gap: the gap so far
  __u64 membio_at;       // memory BIO: that write's created_at; 0: none staged (membio_cont_held)
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 4096);
  __type(key, struct tls_conn_key);
  __type(value, struct xor_cont_val);
} xor_continuation SEC(".maps");

// KLOAK_GLOBAL_FN marks a global BPF function: the verifier checks it once,
// on its own, with only its arguments' types (scalars here, which every
// kernel kloak supports takes; pointer arguments are not), and a
// call to it costs the caller one instruction whatever the function's
// paths. A static subprogram is instead verified again at each call, for
// each state reaching the call, and its every exit state goes on through
// the caller. The memory-BIO count's steps loop over a send's records and
// a count's writes and try every layout in a bpf_loop callback (which newer
// kernels verify as a loop): as static subprograms, clang 21's code for
// them took the tcp_sendmsg kprobe past the verifier's 1M instructions.
// The framing walk's commit (walk_commit), reached from every step of
// the prescan's walk, took the TLS-write uprobes past it on Linux 7.0.
// Each looks up the scratch it works on itself.
#define KLOAK_GLOBAL_FN __attribute__((noinline))

// uprobe_chain_get returns this thread's chain state; with
// BPF_LOCAL_STORAGE_GET_F_CREATE (the entry uprobes), a zeroed one if it has
// none yet. NULL when it can't be allocated, or when another program on
// this CPU is in a task storage helper: the write is then not rewritten.
static __always_inline struct uprobe_chain *uprobe_chain_get(__u64 flags) {
  return bpf_task_storage_get(&uprobe_chain, bpf_get_current_task_btf(), 0,
                              flags);
}

// Userspace-configured struct offsets for extracting TLS key material.
// Populated once per library at uprobe attach time after the controller
// detects the OpenSSL version. Supports a 4-level pointer chain:
//   SSL* + off1 → wrl* + off2 → enc_ctx* + off3 → algctx* + off4 → H (16 bytes)
// For OpenSSL 3.2+, the record layer refactoring added an extra hop.
struct tls_offsets {
  __u32 ssl_to_wrl;         // SSL* + off → OSSL_RECORD_LAYER* (pointer deref)
  __u32 wrl_to_enc_ctx;     // wrl* + off → EVP_CIPHER_CTX* (pointer deref)
  __u32 enc_ctx_to_algctx;  // enc_ctx* + off → algctx/PROV_GCM_CTX* (pointer deref)
  __u32 algctx_to_h;        // algctx* + off → H (16 bytes, direct read)
  __u32 ssl_to_version;     // SSL_CONNECTION* + off → int version (0xFFFFFFFF=unknown)
  // ssl_to_wbio is the offset from the SSL/SSL_CONNECTION pointer to its
  // `wbio` BIO* field. Used by ssl_read_fd() to walk SSL → wbio → BIO.num
  // (the socket fd). 3.0/3.1 use struct ssl_st where wbio lives at 24;
  // 3.2+ wrapped SSL in ssl_connection_st and moved wbio to 88. Pushed by
  // pushTLSOffsets per detected OpenSSL major.minor — 0 here means
  // "unknown; ssl_read_fd should fall back to the legacy hardcoded 88".
  __u32 ssl_to_wbio;

  // tls_lib selects the H-extraction chain. The OpenSSL fields above (ssl_to_wrl
  // …) are unused when tls_lib == TLS_LIB_BORINGSSL, and the BoringSSL fields
  // below are unused when tls_lib == TLS_LIB_OPENSSL.
  __u32 tls_lib;
  // BoringSSL chain (no OSSL_RECORD_LAYER indirection):
  //   SSL* + bssl_ssl_to_s3       → SSL3_STATE*     (pointer deref)
  //        + bssl_s3_to_aead      → SSLAEADContext* (pointer deref, aead_write_ctx)
  //        + bssl_aead_to_aeskey  → AES_KEY.rd_key  (direct read of round keys)
  // BoringSSL persists no raw H — only the AES round-key schedule — so the
  // walk lands on AES_KEY and the data plane recomputes H = AES_encrypt(0).
  // AES_KEY.rounds sits BSSL_AESKEY_ROUNDS_OFF (240) past rd_key.
  __u32 bssl_ssl_to_s3;
  __u32 bssl_s3_to_aead;
  __u32 bssl_aead_to_aeskey;

  // OpenSSL provider GCM context (algctx) layout used by ossl_read_gcm_h.
  // Appended last so every field above keeps its offset; 0 = not calibrated.
  //   ossl_algctx_to_gcm_key:    algctx + off → GCM128_CONTEXT.key (AES_KEY*)
  //   ossl_algctx_to_ks:         algctx + off → PROV_AES_GCM_CTX.ks, which every
  //                              keyed GCM ctx points gcm.key at (self-pointer)
  //   ossl_algctx_to_vaes_hkey1: algctx + off → GCM128_CONTEXT.Htable[15], where
  //                              the AVX-512 GCM path stores HashKey_1 instead
  //                              of writing the raw H field (issue #275)
  __u32 ossl_algctx_to_gcm_key;
  __u32 ossl_algctx_to_ks;
  __u32 ossl_algctx_to_vaes_hkey1;

  // BoringSSL: SSL3_STATE* + bssl_s3_to_version → uint16_t version, the
  // connection's protocol version (BoringSSL keeps it in SSL3_STATE, not at
  // a fixed SSL offset, so ssl_to_version can't serve). Appended last like
  // the fields above; 0 = unknown (bssl_nonce_len).
  __u32 bssl_s3_to_version;

  // BIO* + bio_to_num → int num: a socket BIO's fd, 0 in a memory BIO
  // (ssl_read_fd). BoringSSL's BIO is not OpenSSL's: 0 = OpenSSL's
  // offset (BIO_NUM_OFFSET).
  __u32 bio_to_num;

  // OpenSSL: EVP_CIPHER_CTX* + ossl_enc_ctx_to_encrypt → int encrypt, 1 in
  // a context that encrypts (the write direction), 0 in one that decrypts.
  // ossl_enc_ctx_encrypts gates every SSL → enc_ctx walk on it, so a chain
  // offset that lands on the read side never hands the write the read key's
  // H. 0 = not calibrated: the gate fails closed.
  __u32 ossl_enc_ctx_to_encrypt;

  // A memory-BIO write's connection and place in the TLS stream
  // (membio_read_conn; 0 = unknown). OpenSSL: SSL_CONNECTION* + off →
  // s3.client_random[32], and BIO* + off → uint64_t num_write (the SSL's
  // wbio: bytes written to it so far). BoringSSL: SSL3_STATE* + off →
  // client_random[32], and SSL* + off → uint16_t max_send_fragment.
  __u32 ossl_ssl_to_client_random;
  __u32 ossl_bio_to_num_write;
  __u32 bssl_s3_to_client_random;
  __u32 bssl_ssl_to_max_send_fragment;

  // BoringSSL (Bun): what places a memory-BIO write in its connection's TLS
  // stream (membio_count_entry). SSL3_STATE* + off → uint64_t
  // write_sequence (records sealed in the epoch), size_t
  // unreported_bytes_written and Span pending_write (data, size): either set
  // while a write that returned SSL_ERROR_WANT_WRITE waits for its retry.
  // 0 = unknown: the connection's memory-BIO writes are not rewritten.
  __u32 bssl_s3_to_write_sequence;
  __u32 bssl_s3_to_unreported;
  __u32 bssl_s3_to_pending_write;
  // SSLAEADContext* + off → fixed_nonce_ (TLS 1.3: the 12-byte write IV).
  // The tcp_sendmsg kprobe decrypts the first block of the record it takes
  // as a memory-BIO count's first with it (membio_count_base). 0 = unknown:
  // TLS 1.3 memory-BIO writes are not rewritten.
  __u32 bssl_aead_to_fixed_nonce;
  // OpenSSL: algctx + off → PROV_AES_GCM_CTX.ks in a distro build of the
  // release whose GCM context differs from upstream's there, a second offset
  // the self-pointer gate of ossl_read_gcm_h accepts. Ubuntu 24.04's 3.0.13
  // carries the AVX-512 GCM backport (debian/patches/intel/, LP #2030784),
  // whose fix drops PROV_GCM_CTX.ks: the key schedule sits at 696, not 704.
  // Appended last like the fields above; 0 = none.
  __u32 ossl_algctx_to_ks_alt;
  // BoringSSL: SSL.server, a bool bitfield (SSL_set_accept_state), in bits
  // from the SSL pointer: byte * 8 + bit, the bit counted from the byte's
  // least significant. A server SSL gets no record count
  // (membio_count_entry). 0 = unknown: server SSLs are counted too.
  __u32 bssl_ssl_to_server_bit;
  // OpenSSL TLS 1.3 record padding (ossl_write_pads): the SSL's settings,
  // SSL* + off → record_padding_cb (a function pointer), block_padding and
  // hs_padding (size_t; 3.4+): SSL_CONNECTION.rlayer's in 3.2+, ssl_st's in
  // 3.0/3.1; and the write record layer's (3.2+), OSSL_RECORD_LAYER* (the
  // chain's wrl) + off → padding (the callback's wrapper), block_padding,
  // hs_padding. 0 = the release has no such field (hs_padding before 3.4,
  // the record layer's before 3.2); ossl_ssl_to_block_pad 0 = nothing is
  // checked, ossl_wrl_to_block_pad 0 = not the record layer's.
  __u32 ossl_ssl_to_pad_cb;
  __u32 ossl_ssl_to_block_pad;
  __u32 ossl_ssl_to_hs_pad;
  __u32 ossl_wrl_to_pad_cb;
  __u32 ossl_wrl_to_block_pad;
  __u32 ossl_wrl_to_hs_pad;
};

#define TLS_LIB_OPENSSL 0
#define TLS_LIB_BORINGSSL 1
#define BSSL_AESKEY_ROUNDS_OFF 240  // AES_KEY: uint32_t rd_key[60]; uint32_t rounds;
#define BSSL_AES_RDKEY_BYTES 240    // (AES_MAXNR+1)*16 = 15*16

// An offsets entry is uncalibrated (push not yet seen / wrong key) when neither
// the OpenSSL chain (ssl_to_wrl) nor the BoringSSL chain (bssl_ssl_to_s3) is
// populated. Used to gate the per-binary offset lookup + its exe_inode=0
// fallback in the kprobe H-walk.
#define OFFSETS_UNCALIBRATED(o)                                                 \
  ((o)->ssl_to_wrl == 0 &&                                                      \
   !((o)->tls_lib == TLS_LIB_BORINGSSL && (o)->bssl_ssl_to_s3 != 0))

// ossl_read_gcm_h results. Only RAW and HKEY1 yield a usable H.
#define OSSL_H_READ_FAIL 0 // a probe read faulted
#define OSSL_H_ZERO      1 // no H available (raw field zero, no recovery path)
#define OSSL_H_NOT_GCM   2 // definite gate mismatch: not a keyed GCM context
#define OSSL_H_RAW       3 // H read from GCM128_CONTEXT.H
#define OSSL_H_HKEY1     4 // H recovered from the AVX-512 HashKey_1 slot
#define OSSL_H_OK(r) ((r) >= OSSL_H_RAW)

// ossl_read_gcm_h reads the GHASH subkey H for an OpenSSL provider GCM
// context, writing it to h as the 16-byte big-endian GHASH string.
//
// Gate: every keyed OpenSSL GCM context has gcm.key pointing at its own
// PROV_AES_GCM_CTX.ks (CRYPTO_gcm128_init / vaes_gcm_setkey). Garbage at the
// H offset of a non-GCM context (AES-CTR DRBG, ChaCha20, …) or of a context
// not keyed yet cannot satisfy that self-pointer. Distro builds may place ks
// elsewhere than upstream (ossl_algctx_to_ks_alt, discovered from the
// distro's own debug info): the gate accepts that offset too, by the same
// exact equality, so it is as strict for them. Uncalibrated gate offsets
// fall back to the legacy heuristic (raw H non-zero ⇒ GCM).
//
// H source: OpenSSL's generic and AES-NI GCM paths write GCM128_CONTEXT.H at
// key setup. On x86-64 CPUs with AVX-512 + VAES + VPCLMULQDQ, OpenSSL ≥ 3.1
// uses vaes_gcm instead: vaes_gcm_setkey zeroes the GCM128_CONTEXT and
// ossl_aes_gcm_init_avx512 only fills Htable, storing
// HashKey_1 = (bswap128(H) << 1) ^ (MSB ? POLY : 0) in Htable[15] — so the raw
// H field is always zero there. That slot is inverted with gf128_halve_to_h.
// arm64 GCM paths always write raw H, so a zero there means an unknown
// implementation and fails closed.
//
// Always inline, and h is the caller's buffer (no locals beyond scalars):
// bpf_h_extract is a tail-call program and the tcp_sendmsg kprobe is close to
// the 512-byte stack limit, so neither can afford a BPF-to-BPF call frame.
static __always_inline int ossl_read_gcm_h(__u64 algctx,
                                           const struct tls_offsets *o,
                                           __u64 h[2]) {
  int gated = o->ossl_algctx_to_gcm_key != 0 && o->ossl_algctx_to_ks != 0;
  if (gated) {
    if (bpf_probe_read_user(&h[0], 8, (void *)(algctx + o->ossl_algctx_to_gcm_key)) < 0)
      return OSSL_H_READ_FAIL;
    if (h[0] != algctx + o->ossl_algctx_to_ks) {
      if (o->ossl_algctx_to_ks_alt == 0 || h[0] != algctx + o->ossl_algctx_to_ks_alt) {
        dbg_inc(DBG_OSSL_GCM_GATE_FAIL);
        return OSSL_H_NOT_GCM;
      }
      dbg_inc(DBG_OSSL_GCM_GATE_ALT);
    }
  }

  if (bpf_probe_read_user(h, 16, (void *)(algctx + o->algctx_to_h)) < 0)
    return OSSL_H_READ_FAIL;
  if (h[0] | h[1]) {
    // GCM128_CONTEXT.H holds H as native u64 halves; GHASH wants big-endian.
    h[0] = __builtin_bswap64(h[0]);
    h[1] = __builtin_bswap64(h[1]);
    return OSSL_H_RAW;
  }

#if defined(bpf_target_x86)
  if (gated && o->ossl_algctx_to_vaes_hkey1 != 0) {
    if (bpf_probe_read_user(h, 16, (void *)(algctx + o->ossl_algctx_to_vaes_hkey1)) < 0)
      return OSSL_H_READ_FAIL;
    if (h[0] | h[1]) {
      gf128_halve_to_h(h[0], h[1], (__u8 *)h);
      dbg_inc(DBG_OSSL_H_FROM_HKEY1);
      return OSSL_H_HKEY1;
    }
  }
#endif
  return OSSL_H_ZERO;
}

// ossl_enc_ctx_encrypts reports whether the EVP_CIPHER_CTX an OpenSSL chain
// walk reached (SSL → wrl → enc_ctx, or SSL → enc_write_ctx) encrypts. The
// write and read sides of a connection hold the same kind of keyed GCM
// context, next to each other in SSL_CONNECTION (rlayer.rrl sits right before
// rlayer.wrl; enc_read_ctx near enc_write_ctx in 3.0/3.1), so the GCM gate of
// ossl_read_gcm_h passes on both. A chain offset off by one pointer, as the
// 4.1.0 offsets were on 4.1.1 (8 bytes added to SSL_CONNECTION's statem
// before rlayer), reaches the read side and yields the peer's H: every tag
// recomputed with it is wrong and the server answers bad_record_mac. The
// context's own `encrypt` (set from EVP_CipherInit_ex's enc argument,
// normalised to 0 or 1: the record layer passes its direction) tells them
// apart. A context that does not encrypt, or offsets without the field, fail
// closed: no H, the write goes out as written, counted.
static __always_inline int ossl_enc_ctx_encrypts(__u64 enc_ctx,
                                                 const struct tls_offsets *o) {
  __s32 encrypt = 0;
  if (o->ossl_enc_ctx_to_encrypt == 0 ||
      bpf_probe_read_user(&encrypt, sizeof(encrypt),
                          (void *)(enc_ctx + o->ossl_enc_ctx_to_encrypt)) < 0 ||
      encrypt != 1) {
    dbg_inc(DBG_OSSL_DIRECTION_GATE_FAIL);
    return 0;
  }
  return 1;
}

// Per-CPU scratch for reading BoringSSL's AES round-key schedule off the BPF
// stack (240 bytes would otherwise crowd the kprobe stack frame), and the
// write IV and AES block membio_count_keystream works on: 6.1 / 6.6 count
// every frame of a call chain against the 512-byte stack.
struct aes_scratch_buf {
  __u8 rd_key[BSSL_AES_RDKEY_BYTES];
  __u8 iv[16];
  __u8 blk[16];
};
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct aes_scratch_buf);
} aes_scratch SEC(".maps");

// Diagnostic capture for the BoringSSL H-walk (read by the controller). Records
// the last walk's pointers + the rounds value read at the configured offset,
// plus a scan that reports the offset where a valid AES round count (10/12/14)
// actually sits — so a wrong AEADToAESKey on a given build/arch is visible
// without local reproduction. Only written in KLOAK_DEBUG builds; otherwise it
// stays zero and the controller logs nothing for it.
struct bssl_probe_val {
  __u64 ssl;
  __u64 s3;
  __u64 aead;
  __u32 cfg_off;       // configured aead_to_aeskey
  __u32 raw_rounds;    // rounds read at aead + cfg_off + 240
  __u32 good_off;      // scanned offset where rounds ∈ {9,10,12,13,14} (0 if none)
  __u32 good_rounds;
};
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct bssl_probe_val);
} bssl_probe SEC(".maps");

// bssl_nonce_len reads a BoringSSL connection's protocol version
// (SSL → s3 → version) and returns the explicit nonce length of its AES-GCM
// records: 0 for TLS 1.3, 8 for TLS 1.2, 0xFF (unknown) for anything else:
// no version offset for the build, a failed read, or a version not yet
// negotiated (0). AES-GCM exists only in TLS 1.2 and 1.3, so any other
// value is a wrong offset, and unknown keeps the write to what tc can check
// without it (a record that is exactly the write).
static __always_inline __u8 bssl_nonce_len(__u64 ssl_ptr, __u32 ssl_to_s3,
                                          __u32 s3_to_version) {
  __u64 s3 = 0;
  __u16 ver = 0;
  if (!s3_to_version)
    return 0xFF;
  if (bpf_probe_read_user(&s3, 8, (void *)(ssl_ptr + ssl_to_s3)) < 0 || !s3)
    return 0xFF;
  if (bpf_probe_read_user(&ver, 2, (void *)(s3 + s3_to_version)) < 0)
    return 0xFF;
  if (ver == TLS_VERSION_1_3)
    return 0;
  if (ver == TLS_VERSION_1_2)
    return 8;
  return 0xFF;
}

// bssl_recover_h walks the BoringSSL chain SSL → s3 → aead_write_ctx → AES_KEY
// and recomputes the GHASH subkey H = AES_encrypt(0), writing 16 bytes to
// h_out. Returns 1 on success, 0 on any failure.
//
// Deliberately __noinline: the AES round function plus the 240-byte round-key
// read need their own stack frame. Inlining this into the already stack-heavy
// bpf_kprobe_tcp_sendmsg blows the 512-byte BPF stack limit; a BPF-to-BPF call
// gives it a separate frame. Offsets are passed by value (not the map-value
// pointer) to keep the verifier's job simple.
static __attribute__((noinline)) int bssl_recover_h(__u64 ssl_ptr, __u32 ssl_to_s3,
                                                    __u32 s3_to_aead,
                                                    __u32 aead_to_aeskey,
                                                    __u8 *h_out) {
  __u64 s3 = 0, aead = 0;
  if (bpf_probe_read_user(&s3, 8, (void *)(ssl_ptr + ssl_to_s3)) < 0 || !s3) {
    dbg_inc(DBG_BSSL_S3_NULL);
#ifdef KLOAK_DEBUG
    bpf_printk("kloak [BSSL] s3 read fail ssl=%llx off=%u", ssl_ptr, ssl_to_s3);
#endif
    return 0;
  }
  if (bpf_probe_read_user(&aead, 8, (void *)(s3 + s3_to_aead)) < 0 || !aead) {
    dbg_inc(DBG_BSSL_AEAD_NULL);
#ifdef KLOAK_DEBUG
    bpf_printk("kloak [BSSL] aead read fail s3=%llx off=%u", s3, s3_to_aead);
#endif
    return 0;
  }

  __u32 zk = 0;
  struct aes_scratch_buf *ab = bpf_map_lookup_elem(&aes_scratch, &zk);
  if (!ab)
    return 0;

  __u64 aeskey = aead + aead_to_aeskey;
  if (bpf_probe_read_user(ab->rd_key, BSSL_AES_RDKEY_BYTES, (void *)aeskey) < 0) {
    dbg_inc(DBG_BSSL_RDKEY_FAIL);
#ifdef KLOAK_DEBUG
    bpf_printk("kloak [BSSL] rd_key read fail aead=%llx off=%u", aead, aead_to_aeskey);
#endif
    return 0;
  }
  __u32 rounds = 0;
  if (bpf_probe_read_user(&rounds, 4, (void *)(aeskey + BSSL_AESKEY_ROUNDS_OFF)) < 0) {
    dbg_inc(DBG_BSSL_RDKEY_FAIL);
    return 0;
  }

  // Diagnostic: record the walk + scan for where a valid AES round count
  // actually sits (the SSLAEADContext is the heap object `aead` points to;
  // scan a window of offsets within it). Helps pin AEADToAESKey per build/arch.
  // KLOAK_DEBUG builds only (the e2e and nightly images): the scan is dead
  // weight in the stack-heavy tcp_sendmsg kprobe otherwise.
#ifdef KLOAK_DEBUG
  {
    __u32 zero = 0;
    struct bssl_probe_val *pv = bpf_map_lookup_elem(&bssl_probe, &zero);
    if (pv) {
      pv->ssl = ssl_ptr;
      pv->s3 = s3;
      pv->aead = aead;
      pv->cfg_off = aead_to_aeskey;
      pv->raw_rounds = rounds;
      pv->good_off = 0;
      pv->good_rounds = 0;
      for (__u32 off = 16; off <= 400; off += 8) {
        __u32 r = 0;
        if (bpf_probe_read_user(&r, 4, (void *)(aead + off + BSSL_AESKEY_ROUNDS_OFF)) < 0)
          continue;
        if (r == 10 || r == 9 || r == 12 || r == 14 || r == 13) {  // 9/13 = x86 AES-NI nr-1
          pv->good_off = off;
          pv->good_rounds = r;
          break;
        }
      }
    }
  }
#endif

  // aes_recover_h validates rounds ∈ {10,14} and writes H to h_out in place.
  if (!aes_recover_h(ab->rd_key, rounds, h_out)) {
    dbg_inc(DBG_BSSL_ROUNDS_BAD);
#ifdef KLOAK_DEBUG
    bpf_printk("kloak [BSSL] aes_recover_h fail rounds=%u", rounds);
#endif
    return 0;
  }

  __u64 *bh = (__u64 *)h_out;
  if (bh[0] == 0 && bh[1] == 0) {
    dbg_inc(DBG_BSSL_HZERO);
    return 0;
  }
#ifdef KLOAK_DEBUG
  bpf_printk("kloak [BSSL] H ok rounds=%u h0=%llx h1=%llx", rounds, bh[0], bh[1]);
#endif
  return 1;
}

// Shared key for per-binary TLS config maps (see tls_offset_config and
// go_tls_offset_config below). Keyed by (cgroup_id, exe_inode) rather than
// tgid for two reasons:
//   1. cgroup_id survives PID namespace mismatches in nested setups
//      (kind, k3d) where BPF's bpf_get_current_pid_tgid() returns
//      root-NS PIDs while userspace sees its own NS PIDs.
//   2. exe_inode distinguishes different binaries running inside the same
//      cgroup (e.g. a shell that exec's an app, or one binary spawning
//      another). Without it, the last-pushed offsets would overwrite
//      earlier ones and corrupt TLS for the first binary.
struct tls_binary_key {
  __u64 cgroup_id;
  __u64 exe_inode;
};

// Per-binary OpenSSL/BoringSSL offsets for the XOR-patch path. Per-binary
// keying lets different OpenSSL versions coexist on the same node (e.g.,
// Node.js with statically linked BoringSSL + curl with system OpenSSL 3.0).
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, struct tls_binary_key);
  __type(value, struct tls_offsets);
} tls_offset_config SEC(".maps");

// Per-binary H-extraction strategy, keyed like the offsets (tls_binary_key):
// by cgroup, which the controller can name whatever PID namespace it runs in,
// and cleans up with the container, and by executable, which decides the
// strategy with the container's libraries. Written by the controller when
// the libcrypto EVP_CipherInit_ex uretprobe attaches for a binary. Read in
// bpf_uprobe_ssl_write to choose between the cache-lookup path
// (LIBCRYPTO_HOOK) and the legacy kprobe-walk path (default 0).
//   0 = STRATEGY_KPROBE_WALK    — BoringSSL, static binaries, OpenSSL where
//                                 the libcrypto attach failed. Pre-existing
//                                 SSL_write→xor_path→kprobe-walks-chain flow.
//   1 = STRATEGY_LIBCRYPTO_HOOK — OpenSSL where libcrypto.so was found and
//                                 EVP_CipherInit_ex hooks are in place.
//                                 SSL_write→h_extract(cache)→xor_path→kprobe
//                                 reads H from xor_pending.
#define STRATEGY_KPROBE_WALK    0
#define STRATEGY_LIBCRYPTO_HOOK 1
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, struct tls_binary_key);
  __type(value, __u8);  // strategy
} tls_strategy SEC(".maps");

// Go crypto/tls struct offsets for H extraction.
// Keyed by TGID (per-process), allowing different Go versions to coexist.
//
// H extraction chain (3 pointer dereferences + GF halving):
//   Conn + conn_to_cipher → cipher interface data_ptr (1st deref)
//     → prefixNonceAEAD/xorNonceAEAD + aead_iface_off → aead interface data_ptr (2nd deref)
//       → GCM + h2_hi_off / h2_lo_off → H×2 (two 64-bit words from productTable[224])
//
// Go's gcmAesInit assembly computes H = AES_K(0^128), byte-swaps, then doubles
// in GF(2^128) before storing in productTable at offset 224. We read the two
// 64-bit words (arch-dependent order: AMD64 PSHUFB vs ARM64 VREV64) and apply
// GF(2^128) halving to recover the standard big-endian GHASH H key.
//
// conn_to_cipher combines Conn.out offset + halfConn.cipher offset + 8 (interface data_ptr).
// aead_iface_off is the offset to the inner aead interface data_ptr within the AEAD wrapper.
#define CHAIN_GO_TLS 2

// The net.Conn wrappers go_tls_offsets holds per binary, and how many of
// them go_conn_sock follows between a Conn and its *net.TCPConn.
#define GO_CONN_WRAPS 16
#define GO_CONN_WRAP_DEPTH 4

struct go_tls_offsets {
  __u32 conn_to_cipher;   // Conn* + off → halfConn.cipher interface data_ptr (combined offset)
  __u32 aead_iface_off;   // wrapper + off → inner aead interface data_ptr
  __u32 h2_hi_off;        // GCM* + off → high 64 bits of H×2 (byte-swapped, arch-dependent)
  __u32 h2_lo_off;        // GCM* + off → low 64 bits of H×2 (byte-swapped, arch-dependent)
  __u32 conn_vers_off;    // Conn* + off → uint16 negotiated TLS version (e.g. 0x0303, 0x0304)
  // The socket a Conn writes to (go_conn_sock): Conn.conn, a net.Conn
  // interface, holds a *net.TCPConn, whose netFD holds the fd.
  __u32 conn_to_netconn;  // Conn* + off → net.Conn interface: itab word (data word at +8)
  __u32 itab_to_hash;     // itab* + off → uint32 hash of the interface value's dynamic type
  __u32 tcpconn_hash;     // that hash for *net.TCPConn in this binary; 0: unknown, no socket
  __u32 tcpconn_to_netfd; // *net.TCPConn + off → *netFD (net.conn.fd)
  __u32 netfd_to_sysfd;   // netFD* + off → int fd (netFD.pfd + poll.FD.Sysfd)
  // net.Conn wrappers the binary has (goConnWrappers): pointers to structs
  // that embed a net.Conn and whose Write is the compiler's promoted one,
  // which writes the same bytes to the embedded net.Conn, on the same
  // goroutine. go_conn_sock follows one to the net.Conn it embeds.
  __u32 wrap_count;                // entries of wrap_hash / wrap_off in use
  __u32 wrap_hash[GO_CONN_WRAPS];  // the wrapper's type hash (as itab_to_hash reads it)
  __u32 wrap_off[GO_CONN_WRAPS];   // wrapper* + off → the embedded net.Conn interface
};

// Per-binary Go crypto/tls offsets. Shares the tls_binary_key struct with
// tls_offset_config — see the commentary there for the rationale.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 256);
  __type(key, struct tls_binary_key);
  __type(value, struct go_tls_offsets);
} go_tls_offset_config SEC(".maps");

// A connection as the tcp_sendmsg kprobe and tc see it (the ledger's
// struct ledger_key adds the destination port).
struct tc_dest_key {
  __u8  dst_ip[16]; // IPv4-mapped-IPv6 or native IPv6
  __u16 src_port;   // source port (network byte order) — unique per connection
  __u16 _pad;
  __u64 cgroup_id;  // per-container isolation
};

// Per-CPU scratch of the tcp_sendmsg kprobe (bpf_kprobe_tcp_sendmsg,
// socket_filter_refs, ledger_publish): what it builds from a write's
// xor_pending entry before storing it. Its own, not tc's: tc can
// interrupt the kprobe on the same CPU (see uprobe_chain).
struct kprobe_stage_buf {
  __u32 plaintext_len;      // xor_pending_val.plaintext_len: the write's length
  __u32 anchor;             // the write's first header: the send's write_seq, or a
                            // memory-BIO write's place in the TLS stream (anchored)
  __u64 write_created_at;   // xor_pending_val.created_at
  __u32 ref_count;          // refs that may leave on the socket (socket_filter_refs)
  __u8  memory_bio;         // xor_pending_val.memory_bio
  __u8  anchored;           // memory BIO: anchor is exact (LEDGER_SLOT_ANCHORED)
  __u16 frag;               // memory BIO: xor_pending_val.frag (ledger_slot.frag)
  struct xor_ref refs[XOR_MAX_REFS]; // the write's references, then those kept
  struct ledger_inbox inbox;         // the connection's ledger_inbox entry, as published
  struct ledger_pending_key pk;      // the write's place in ledger_pending
  struct ledger_slot slot;           // the write, as published
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct kprobe_stage_buf);
} kprobe_stage SEC(".maps");

// The writes waiting for the tc ledger (ledger_types.h, "Pending writes";
// notes/ledger-design.md §1.2): the tcp_sendmsg kprobe publishes each write
// that has references, with the H it is encrypted under and its write_seq
// anchor, in ledger_pending under the connection's next seq, and tc adopts
// them in publication order. ledger_inbox numbers each connection's: keyed
// by struct ledger_key, the socket's cookie in the value telling a new
// connection behind the same key from the old one. The kprobe is the only
// writer of both (a TLS library serializes the writes of a connection); tc
// reads the inbox and deletes from the pool what it adopts.
//
// ledger_inbox is an LRU: an entry evicted under pressure (4096 connections
// publishing at once) starts a new epoch at its next write, and the writes
// of the old one tc has not adopted are never adopted (they go out as
// written; the lifecycle sweep deletes them). ledger_pending is not: a
// write that finds it full is refused and counted (ledger_pending_full),
// rather than evict another connection's. Preallocated, so that the kprobe
// can insert into it on any kernel; max_entries is set at load
// (--ledger-pending-writes).
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 4096);
  __type(key, struct ledger_key);
  __type(value, struct ledger_inbox);
} ledger_inbox SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 16384); // set at load: LedgerConfig.PendingWrites
  __type(key, struct ledger_pending_key);
  __type(value, struct ledger_slot);
} ledger_pending SEC(".maps");

// The GHASH engine's state for one H (helpers.h, "GHASH engine"): H's 4-bit
// table and its powers H^(2^i), built once per H and cached in
// ghash_key_cache. 448 bytes.
struct ghash_key_state {
  struct gf128 h;                   // the H it was built for
  struct gf128_table ht;            // H's 4-bit table
  struct gf128 pow[GHASH_POW_BITS]; // pow[i] = H^(2^i)
};

// The GHASH stage's job (PLAN.md, Contracts, "GHASH stage"): the tc ledger
// fills it and tail-calls tc_ghash_stage, which writes the result and
// tail-calls next_prog. A span is the part of one placeholder that one record
// carries, its delta read from the secret store.
#define TC_PROG_GHASH_STAGE 1 // tc_prog_array slot of tc_ghash_stage
#define GHASH_JOB_MAX_SPANS 4 // a piece of at most each of a write's placeholders
_Static_assert(GHASH_JOB_MAX_SPANS == XOR_MAX_REFS &&
                   (GHASH_JOB_MAX_SPANS & (GHASH_JOB_MAX_SPANS - 1)) == 0,
               "a record carries at most XOR_MAX_REFS spans");

struct ghash_job_span {
  struct secret_key key; // the placeholder's store entry (secret_chunks key)
  __u32 gen;             // its generation, from the reference (0: refused)
  __u32 delta_off;       // offset in the entry's delta of the span's first byte
  __u32 len;             // bytes, at least 1
  __u32 ct_off;          // offset of that byte in the record's ciphertext
};

#define GHASH_JOB_PENDING 0       // not run (the ledger's value before the call)
#define GHASH_JOB_OK 1
#define GHASH_JOB_REFUSED_RANGE 2 // bad nspans or ct_len, or a span empty or outside the ciphertext
#define GHASH_JOB_REFUSED_GEN 3   // a span's gen is 0
#define GHASH_JOB_REFUSED_CHUNK 4 // a chunk (key, gen, idx) of a span is missing
#define GHASH_JOB_REFUSED_KEY 5   // h is zero: no connection's H (a tag delta of 0 would break the record)

struct ghash_job {
  __u8 h[16];          // in: H of the record's write (tls_conn_state.ghash_h form)
  __u32 ct_len;        // in: the record's ciphertext bytes (TLS 1.2 nonce and tag excluded)
  __u32 nspans;        // in: 1 .. GHASH_JOB_MAX_SPANS
  __u32 next_prog;     // in: the tc_prog_array slot tc_ghash_stage tail-calls when done
  __u32 status;        // in: GHASH_JOB_PENDING; out: GHASH_JOB_*
  __u32 refused_span;  // out: the span refused, for a refusal
  __u32 _pad;
  __u8 tag_delta[16];  // out: XOR into the record's tag, if GHASH_JOB_OK (0 otherwise)
  struct ghash_job_span spans[GHASH_JOB_MAX_SPANS];
};
_Static_assert(sizeof(struct ghash_job_span) == 24 && sizeof(struct ghash_job) == 152,
               "ghash_job is the PLAN.md contract's layout");

// The GHASH engine: the state of tc_ghash_stage and its bpf_loop callbacks,
// in its own per-CPU map (ghash_engine_scratch).
struct ghash_engine {
  struct ghash_key_state key;   // H's
  struct gf128_table pow_table; // the table of a power of H (ghash_pow_iter)
  __u64 rem[16];                // the reduction table (gf128_rem4_init)
  struct gf128 acc;             // the span being hashed: Horner's accumulator
  struct gf128 tag_delta;       // the record's: the XOR of its spans'
  struct ghash_span span;       // the span's blocks and exponent
  __u32 sec_off;                // the span's offset in the record's ciphertext
  __u32 len;                    // and its length
  __u32 spans;                  // spans hashed into tag_delta
  __u32 status;                 // GHASH_JOB_OK, or why the record is refused
  __u32 refused_span;           // which span was, then
  // The delta source (ghash_span_block): win is the span's delta window,
  // byte d of the span at win[(win_off + d) & (GHASH_RING_LEN - 1)]
  // (ghash_block_delta64), the ring of the two store chunks a block reads
  // (win_off the span's offset in its entry's delta), ring[h] holding chunk
  // index + 1 in half h, 0 none.
  __u32 win_off;
  __u32 _win_pad;
  struct secret_chunk_key chunk_key; // the span's entry and generation (idx: scratch)
  __u32 ring[2];
  __u8 win[GHASH_RING_LEN];
  // The multiply in progress (ghash_mul_iter): mul_z = mul_x * the element
  // of table mul_tab (GHASH_TABLE_H or GHASH_TABLE_POW).
  struct gf128 mul_x;
  struct gf128 mul_z;
  __u32 mul_tab;
};

// The GHASH engine's per-CPU state. tc only (see uprobe_chain): tc_ghash_stage
// runs in softirq, which does not nest on a CPU.
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct ghash_engine);
} ghash_engine_scratch SEC(".maps");

// The GHASH stage's job, one per CPU (PLAN.md): written by the tc ledger
// before its tail call to tc_ghash_stage, for one packet's chain. tc only.
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct ghash_job);
} ghash_job SEC(".maps");

// Per-CPU scratch for the tls_conn_state that bpf_kprobe_tcp_sendmsg builds
// before committing it to the tls_conn_state map. Kept off the kprobe's
// stack, which together with the bpf-to-bpf call into bssl_recover_h is the
// deepest frame chain in this file (512-byte verifier limit).
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct tls_conn_state);
} conn_state_scratch SEC(".maps");

// The GHASH key state of every H in use, keyed by H itself: the engine
// builds an H's table and powers the first time it hashes a record under it
// (a table and ten squarings, about as much work as hashing a 128-byte
// patch), and copies them from here after (ghash_load_key). Keyed by H, as
// the state is a function of H alone: it can't be stale for a connection
// whose H changed (a TLS 1.3 KeyUpdate, an ssl_ptr reused), and tc needs no
// connection identity for it (the tc ledger keys connections by socket). An
// H no longer used ages out. LRU, as many entries as tls_conn_state: 4096 of
// 464 bytes (key and value), about 2 MB preallocated; a miss only costs the
// rebuild. tc only.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 4096);
  __type(key, struct gf128);
  __type(value, struct ghash_key_state);
} ghash_key_cache SEC(".maps");

// =============================================================================
// tc egress: pending XOR patch map keyed by TCP 4-tuple.
// Populated by the entry uprobe, consumed by the tc egress BPF program.
// The tc program modifies kernel skb data (not user-space memory), so the
// encrypted real secret never exists in user-space memory.
// =============================================================================


// =============================================================================
// Address helpers
// =============================================================================

// Convert an IPv4 address (4 bytes, network order) to IPv4-mapped-IPv6 (16 bytes).
static __always_inline void ipv4_to_mapped(__u8 *out16, const __u8 *ipv4) {
  __builtin_memset(out16, 0, 10);
  out16[10] = 0xff;
  out16[11] = 0xff;
  out16[12] = ipv4[0];
  out16[13] = ipv4[1];
  out16[14] = ipv4[2];
  out16[15] = ipv4[3];
}

// dns_server_trusted reports whether DNS answers from ip (IPv4-mapped-IPv6
// or IPv6) are believed: any server while no trusted_dns_servers whitelist
// is configured, otherwise only the listed ones.
static __always_inline int dns_server_trusted(const __u8 *ip) {
  __u32 flag_key = 0;
  __u8 *enabled = bpf_map_lookup_elem(&dns_whitelist_enabled, &flag_key);
  if (!enabled || *enabled != 1)
    return 1;
  struct dns_ip_key key = {};
  __builtin_memcpy(key.ip, ip, 16);
  return bpf_map_lookup_elem(&trusted_dns_servers, &key) != NULL;
}

// =============================================================================
// TCP connect tracepoints (connect enter/exit)
// =============================================================================

// tp/syscalls/sys_enter_connect: save fd and destination IP.
// connect(int fd, const struct sockaddr *addr, socklen_t addrlen)
SEC("tracepoint/syscalls/sys_enter_connect")
int tp_enter_connect(struct trace_event_raw_sys_enter *ctx) {
  __u64 pid_tgid = bpf_get_current_pid_tgid();

  __u32 fd = (__u32)ctx->args[0];
  __u64 addr_ptr = (__u64)ctx->args[1];

  if (addr_ptr == 0)
    return 0;

  // Read sa_family
  __u16 sa_family = 0;
  bpf_probe_read_user(&sa_family, sizeof(sa_family), (void *)addr_ptr);

  struct connect_pending_val val = {};
  val.fd = fd;

  if (sa_family == 2) { // AF_INET
    __u8 ipv4[4] = {};
    bpf_probe_read_user(ipv4, 4, (void *)(addr_ptr + 4));
    ipv4_to_mapped(val.ip, ipv4);
    // Port is at offset 2 in sockaddr_in (after sa_family)
    __u16 port_be = 0;
    bpf_probe_read_user(&port_be, sizeof(port_be), (void *)(addr_ptr + 2));
    val.port = port_be;
  } else if (sa_family == 10) { // AF_INET6
    bpf_probe_read_user(val.ip, 16, (void *)(addr_ptr + 8));
    // Port is at offset 2 in sockaddr_in6
    __u16 port_be = 0;
    bpf_probe_read_user(&port_be, sizeof(port_be), (void *)(addr_ptr + 2));
    val.port = port_be;
  } else {
    return 0;
  }

  bpf_map_update_elem(&connect_pending, &pid_tgid, &val, BPF_ANY);
  return 0;
}

// tp/syscalls/sys_exit_connect: on success (or EINPROGRESS), record fd->IP.
SEC("tracepoint/syscalls/sys_exit_connect")
int tp_exit_connect(struct trace_event_raw_sys_exit *ctx) {
  __u64 pid_tgid = bpf_get_current_pid_tgid();
  __u32 tgid = (__u32)(pid_tgid >> 32);

  struct connect_pending_val *pending =
      bpf_map_lookup_elem(&connect_pending, &pid_tgid);
  if (!pending) {
    return 0;
  }

  // Save before delete
  __u32 fd = pending->fd;
  __u8 ip[16];
  __u16 port = pending->port;
  __builtin_memcpy(ip, pending->ip, 16);

  bpf_map_delete_elem(&connect_pending, &pid_tgid);

  // connect returns 0 on success, or -EINPROGRESS (-115) for non-blocking.
  long ret = ctx->ret;
  if (ret != 0 && ret != -115)
    return 0;

  struct conn_ip_key cik = {.tgid = tgid, .fd = fd};
  struct conn_ip_val civ;
  __builtin_memcpy(civ.ip, ip, 16);
  civ.port = port;
  bpf_map_update_elem(&conn_ip_map, &cik, &civ, BPF_ANY);
  return 0;
}

// tp/syscalls/sys_enter_close: clean up connection state when an fd is closed.
// Prevents stale conn_ip_map entries from being used after fd reuse.
// close(int fd)
SEC("tracepoint/syscalls/sys_enter_close")
int tp_enter_close(struct trace_event_raw_sys_enter *ctx) {
  __u64 pid_tgid = bpf_get_current_pid_tgid();
  __u32 tgid = (__u32)(pid_tgid >> 32);
  __u32 fd = (__u32)ctx->args[0];

  // Clean up conn_ip_map entry for this fd (no-op if fd wasn't a tracked connection)
  struct conn_ip_key cik = {.tgid = tgid, .fd = fd};
  bpf_map_delete_elem(&conn_ip_map, &cik);
  return 0;
}

// Fallback wbio offset used only when tls_offset_config has no entry for
// the current binary yet (cold path very early in a process's lifetime,
// before pushTLSOffsets has run). Matches OpenSSL 3.2+ ssl_connection_st.
// 3.0/3.1 resolve their own (smaller) wbio offset at runtime — keeping
// the fallback at 88 preserves the pre-fix behavior for callers that
// happen to be on 3.2+ but raced the userspace push.
#define SSL_WBIO_OFFSET_FALLBACK 88
// offsetof(bio_st, num) in OpenSSL. Confirmed identical on OpenSSL 3.0.13
// and 3.5 via pahole + empirical SSL_set_bio + pointer-scan; the bio_st
// layout hasn't been reshuffled across 3.x. BoringSSL's differs: its
// offset comes in tls_offsets.bio_to_num (tools/boringssl-offsets).
#define BIO_NUM_OFFSET  56
// BIO.num of OpenSSL's memory BIO (BIO_s_mem: mem_init sets it to -1).
#define BIO_NUM_MEM 0xFFFFFFFFu

// resolve_bio_offsets returns the SSL → wbio field offset for the calling
// process's TLS library, and sets *num_off to the BIO → num offset, from
// the per-binary tls_offset_config pushed by pushTLSOffsets. Falls back to
// OpenSSL 3.2+'s values if the map has no entry yet (race with userspace
// push) so existing 3.2+ workloads keep working even on the cold path.
static __always_inline __u32 resolve_bio_offsets(__u32 *num_off) {
  struct tls_binary_key bk = {};
  bk.cgroup_id = bpf_get_current_cgroup_id();
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  bk.exe_inode = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
  struct tls_offsets *off = bpf_map_lookup_elem(&tls_offset_config, &bk);
  if (!off || off->ssl_to_wbio == 0) {
    bk.exe_inode = 0;
    off = bpf_map_lookup_elem(&tls_offset_config, &bk);
  }
  *num_off = BIO_NUM_OFFSET;
  if (!off || off->ssl_to_wbio == 0)
    return SSL_WBIO_OFFSET_FALLBACK;
  if (off->bio_to_num)
    *num_off = off->bio_to_num;
  return off->ssl_to_wbio;
}

// tls_random_eq compares two ClientHello randoms (map memory).
static __always_inline int tls_random_eq(const __u8 *a, const __u8 *b) {
  __u64 x = 0;
  for (__u32 i = 0; i < TLS_RANDOM_LEN; i += 8) {
    __u64 u, v;
    __builtin_memcpy(&u, a + i, 8);
    __builtin_memcpy(&v, b + i, 8);
    x |= u ^ v;
  }
  return x == 0;
}

// membio_bind: what membio_read_conn could read of a memory-BIO write's
// connection.
#define MEMBIO_BIND_RANDOM 0x1  // client_random: the write is for the socket of
                                // the ClientHello that carried it
#define MEMBIO_BIND_COUNTED 0x4 // bio_written is the write's place counted by
                                // membio_count_entry (BoringSSL): the ciphertext
                                // of its connection's records before it
#define MEMBIO_BIND_WRITTEN 0x2 // bio_written: the write's records start that
                                // many bytes into the TLS stream

// tls_offsets_current returns the calling process's TLS offsets: its
// binary's, else its cgroup's fallback (pushOffsetVal), or NULL when neither
// is calibrated.
static __always_inline struct tls_offsets *tls_offsets_current(void) {
  struct tls_binary_key bk = {};
  bk.cgroup_id = bpf_get_current_cgroup_id();
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  bk.exe_inode = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
  struct tls_offsets *off = bpf_map_lookup_elem(&tls_offset_config, &bk);
  if (!off || OFFSETS_UNCALIBRATED(off)) {
    bk.exe_inode = 0;
    off = bpf_map_lookup_elem(&tls_offset_config, &bk);
  }
  if (!off || OFFSETS_UNCALIBRATED(off))
    return NULL;
  return off;
}

// membio_read_conn reads, at a memory-BIO SSL_write's entry, what ties the
// write to its connection, which the BIO (no socket) cannot: the SSL's
// ClientHello random, the bytes it wrote to its write BIO so far (OpenSSL:
// Node's TLSWrap and Python's SSLObject keep one BIO per connection), and
// its record size (BoringSSL: Bun's uSockets shares one BIO between the
// connections of an event loop, whose byte count is no connection's). What
// the library's offsets lack stays unset (tls_offsets: 0).
static __always_inline void membio_read_conn(__u64 ssl_ptr,
                                             struct xor_pending_val *pv) {
  struct tls_offsets *off = tls_offsets_current();
  if (!off || !ssl_ptr)
    return;
  __u64 base = ssl_ptr;
  __u32 cr_off = off->ossl_ssl_to_client_random;
  if (off->tls_lib == TLS_LIB_BORINGSSL) {
    base = 0;
    cr_off = off->bssl_s3_to_client_random;
    if (cr_off && off->bssl_ssl_to_s3)
      bpf_probe_read_user(&base, sizeof(base), (void *)(ssl_ptr + off->bssl_ssl_to_s3));
    __u16 frag = 0;
    if (off->bssl_ssl_to_max_send_fragment &&
        bpf_probe_read_user(&frag, sizeof(frag),
                            (void *)(ssl_ptr + off->bssl_ssl_to_max_send_fragment)) == 0)
      pv->frag = frag;
  } else if (off->ossl_bio_to_num_write && off->ssl_to_wbio) {
    __u64 wbio = 0;
    if (bpf_probe_read_user(&wbio, sizeof(wbio), (void *)(ssl_ptr + off->ssl_to_wbio)) == 0 &&
        wbio &&
        bpf_probe_read_user(&pv->bio_written, sizeof(pv->bio_written),
                            (void *)(wbio + off->ossl_bio_to_num_write)) == 0)
      pv->membio_bind |= MEMBIO_BIND_WRITTEN;
  }
  if (cr_off && base &&
      bpf_probe_read_user(pv->client_random, TLS_RANDOM_LEN, (void *)(base + cr_off)) == 0)
    pv->membio_bind |= MEMBIO_BIND_RANDOM;
}

// ossl_pads_at reads one set of OpenSSL's TLS 1.3 padding settings at base
// (ossl_write_pads): a DBG_OSSL_PAD_* reason if they pad, else 0. An offset
// of 0 is a field the release does not have.
static __always_inline __u32 ossl_pads_at(__u64 base, __u32 cb_off,
                                          __u32 block_off, __u32 hs_off) {
  __u64 v = 0;
  if (cb_off) {
    if (bpf_probe_read_user(&v, sizeof(v), (void *)(base + cb_off)))
      return DBG_OSSL_PAD_UNREAD;
    if (v)
      return DBG_OSSL_PAD_CALLBACK;
  }
  if (bpf_probe_read_user(&v, sizeof(v), (void *)(base + block_off)))
    return DBG_OSSL_PAD_UNREAD;
  if (v)
    return DBG_OSSL_PAD_BLOCK;
  if (hs_off) {
    if (bpf_probe_read_user(&v, sizeof(v), (void *)(base + hs_off)))
      return DBG_OSSL_PAD_UNREAD;
    if (v)
      return DBG_OSSL_PAD_HS;
  }
  return 0;
}

// OSSL_RECORD_LAYER.cbarg is the record layer's SSL_CONNECTION, three
// callbacks before its padding callback (every 3.2+ release:
// ssl/record/methods/recmethod_local.h).
#define OSSL_WRL_CBARG_TO_PADDING 32
// How far from the row's place ossl_wrl_padding_at looks for cbarg: patch
// releases of 3.4, 3.5, 3.6 and 4.0 dropped 8 bytes of fields before it
// (3.5.8: processed_rcds, rbuf), and a release without a row of its own
// takes its neighbour's.
#define OSSL_WRL_CBARG_SLACK 24

// ossl_wrl_padding_at returns the offset of the write record layer's padding
// callback in wrl, placed by its cbarg, which holds ssl: at the row's place
// (pad_cb - OSSL_WRL_CBARG_TO_PADDING), or at most OSSL_WRL_CBARG_SLACK
// bytes from it. 0 if cbarg is not there: the record layer cannot be read.
static __always_inline __u32 ossl_wrl_padding_at(__u64 wrl, __u64 ssl,
                                                 __u32 pad_cb) {
  if (pad_cb < OSSL_WRL_CBARG_TO_PADDING + OSSL_WRL_CBARG_SLACK)
    return 0;
  __u32 at = pad_cb - OSSL_WRL_CBARG_TO_PADDING;
#pragma unroll
  for (int i = 0; i <= 2 * OSSL_WRL_CBARG_SLACK / 8; i++) {
    // 0, -8, +8, -16, +16, ...: the row's place first.
    int d = (i & 1) ? -8 * ((i + 1) / 2) : 8 * (i / 2);
    __u64 v = 0;
    if (bpf_probe_read_user(&v, sizeof(v), (void *)(wrl + at + d)) == 0 && v == ssl)
      return at + d + OSSL_WRL_CBARG_TO_PADDING;
  }
  return 0;
}

// ossl_write_pads reports, at an OpenSSL SSL_write, why the write may not be
// rewritten for TLS 1.3 record padding: a DBG_OSSL_PAD_* reason, or 0.
//
// tc places a write's bytes by its records' lengths: a TLS 1.3 record
// carries its length less the content type and tag in plaintext
// (ledger_parse_rec). A padded one carries fewer, zeros following its
// content type, and the write's later bytes would be mapped to the wrong
// record: the patch would land on other bytes than the placeholder's, under
// a tag tc recomputes for them. OpenSSL pads
// only when asked to (SSL_CTX_set_block_padding[_ex],
// SSL_CTX_set_record_padding_callback); BoringSSL and Go have no record
// padding at all (their sealers add only the content type).
//
// The write record layer pads with the settings it was created with, the
// SSL's when it was (3.2+: at SSL_new and at each new epoch, the
// application keys and every KeyUpdate); the SSL's are those of the next
// one, which an SSL_write that completes the handshake or sends a KeyUpdate
// writes its records with. Either padding refuses the write. hs_padding
// pads only handshake and alert records, but a KeyUpdate the write sends
// first is one, under the old key: padded, it is no longer too small to be
// taken for the write's first record (tls_send_holds_first_record). 3.0/3.1
// read ssl_st's settings as each record is sealed. TLS 1.2 records are never
// padded: a connection that negotiated it is not refused (before the
// handshake, version is the method's, TLS_ANY_VERSION). Offsets that are
// not calibrated check nothing (the controller could not place the SSL's
// for the build). The write record layer's padding callback is placed by
// the record layer's own cbarg (ossl_wrl_padding_at): a record layer that
// cannot be read is refused, never guessed (a write the record layer pads
// would leave corrupted under a valid tag).
static __always_inline __u32 ossl_write_pads(__u64 ssl_ptr) {
  struct tls_offsets *off = tls_offsets_current();
  if (!off || off->tls_lib != TLS_LIB_OPENSSL || !ssl_ptr ||
      !off->ossl_ssl_to_block_pad)
    return 0;
  if (off->ssl_to_version != 0xFFFFFFFF) {
    __u32 ver = 0;
    if (bpf_probe_read_user(&ver, sizeof(ver),
                            (void *)(ssl_ptr + off->ssl_to_version)) == 0 &&
        ver >= 0x0300 && ver <= TLS_VERSION_1_2)
      return 0;
  }
  __u32 r = ossl_pads_at(ssl_ptr, off->ossl_ssl_to_pad_cb,
                         off->ossl_ssl_to_block_pad, off->ossl_ssl_to_hs_pad);
  if (r || !off->wrl_to_enc_ctx || !off->ossl_wrl_to_block_pad)
    return r;
  __u64 wrl = 0;
  if (bpf_probe_read_user(&wrl, sizeof(wrl), (void *)(ssl_ptr + off->ssl_to_wrl)) || !wrl)
    return DBG_OSSL_PAD_UNREAD;
  __u32 pad_cb = ossl_wrl_padding_at(wrl, ssl_ptr, off->ossl_wrl_to_pad_cb);
  if (!pad_cb)
    return DBG_OSSL_PAD_UNREAD;
  return ossl_pads_at(wrl, pad_cb, off->ossl_wrl_to_block_pad,
                      off->ossl_wrl_to_hs_pad);
}

// A memory-BIO connection's record count (struct membio_count, ledger.h),
// keyed by its ClientHello random, which the tcp_sendmsg kprobe finds for a
// socket in sni_state. Written by the SSL_write uprobe (membio_count_entry)
// and, for its base, by the kprobe; both run on the connection's event-loop
// thread. An LRU: a count evicted mid-connection is not restarted (its next
// write's sequence is not the epoch's start), and its writes are refused.
struct tls_random_key {
  __u8 r[TLS_RANDOM_LEN];
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct tls_random_key);
  __type(value, struct membio_count);
} membio_counts SEC(".maps");

// A new count is built here (it is too large for the uprobe's stack). Per
// task, like the uprobe's other scratch (scratch, verify_scratch): a uprobe
// program can be preempted, and another task's uprobe would then build its
// count in the same per-CPU buffer.
struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, struct membio_count);
} membio_count_scratch SEC(".maps");

// membio_count_entry counts, at its entry, an SSL_write of a BoringSSL
// memory BIO (Bun) in its connection's record count, and places it there
// when it can (ch->membio_counted, membio_pos): every write runs it, those
// with no placeholder too, so the writes after them are placed exactly.
// Libraries other than BoringSSL, and builds whose offsets lack the
// sequence, place nothing: their memory-BIO writes are not rewritten (an
// OpenSSL one is placed by its BIO's byte count, membio_read_conn).
//
// The epoch's start: TLS 1.3's application keys start at sequence 0; TLS 1.2's
// first record under the new keys is the Finished, so its application data
// starts at 1. A write before the version is negotiated (one that drives
// the handshake) places nothing, and the count, if it starts later, is not
// the library's: refused.
//
// A server SSL (SSL.server, bssl_ssl_to_server_bit) is not counted: a Bun
// server's connections use memory BIOs too, but only a client's sends take
// counts (no ClientHello of theirs is ever sent: membio_no_hello), and on a
// busy server their entries would evict the clients' from the LRU, whose
// writes would then be refused. A build without the offset counts them, as
// before.
//
// Deliberately __noinline: its own stack frame, away from the entry uprobe's.
static __attribute__((noinline)) void membio_count_entry(struct uprobe_chain *ch) {
  ch->membio_counted = 0;
  if (!ch->memory_bio || !ch->ssl_ptr)
    return;
  __u64 ssl = ch->ssl_ptr, buf = ch->user_data_ptr;
  __u32 len = ch->total_data_len;
  struct tls_offsets *off = tls_offsets_current();
  if (!off || off->tls_lib != TLS_LIB_BORINGSSL || !off->bssl_ssl_to_s3 ||
      !off->bssl_s3_to_version || !off->bssl_s3_to_client_random ||
      !off->bssl_ssl_to_max_send_fragment || !off->bssl_s3_to_write_sequence ||
      !off->bssl_s3_to_unreported || !off->bssl_s3_to_pending_write)
    return;
  __u32 o_ver = off->bssl_s3_to_version, o_cr = off->bssl_s3_to_client_random;
  __u32 o_frag = off->bssl_ssl_to_max_send_fragment;
  __u32 o_seq = off->bssl_s3_to_write_sequence;
  __u32 o_unrep = off->bssl_s3_to_unreported, o_pend = off->bssl_s3_to_pending_write;
  __u32 server_bit = off->bssl_ssl_to_server_bit;
  if (server_bit) {
    __u8 b = 0;
    if (bpf_probe_read_user(&b, sizeof(b), (void *)(ssl + (server_bit >> 3))) < 0)
      return;
    if ((b >> (server_bit & 7)) & 1) {
      dbg_inc(DBG_MEMBIO_COUNT_SERVER);
      return;
    }
  }
  __u64 s3 = 0;
  if (bpf_probe_read_user(&s3, sizeof(s3), (void *)(ssl + off->bssl_ssl_to_s3)) < 0 || !s3)
    return;
  __u16 ver = 0, frag = 0;
  __u64 start, seq = 0, unrep = 0, pend = 0;
  __u8 overhead;
  if (bpf_probe_read_user(&ver, sizeof(ver), (void *)(s3 + o_ver)) < 0)
    return;
  int tls13 = ver == TLS_VERSION_1_3;
  if (tls13) {
    start = 0;
    overhead = TLS_RECORD_HDR_LEN + 1 + 16; // inner content type, tag
  } else if (ver == TLS_VERSION_1_2) {
    start = 1;
    overhead = TLS_RECORD_HDR_LEN + 8 + 16; // explicit nonce, tag (AES-GCM)
  } else {
    return;
  }
  struct tls_random_key k;
  if (bpf_probe_read_user(&frag, sizeof(frag), (void *)(ssl + o_frag)) < 0 ||
      bpf_probe_read_user(&seq, sizeof(seq), (void *)(s3 + o_seq)) < 0 ||
      bpf_probe_read_user(&unrep, sizeof(unrep), (void *)(s3 + o_unrep)) < 0 ||
      bpf_probe_read_user(&pend, sizeof(pend), (void *)(s3 + o_pend + 8)) < 0 ||
      bpf_probe_read_user(k.r, sizeof(k.r), (void *)(s3 + o_cr)) < 0)
    return;
  int retry = unrep != 0 || pend != 0;
  if (retry)
    dbg_inc(DBG_MEMBIO_COUNT_RETRY);

  long long pos;
  __u8 flags;
  struct membio_count *e = bpf_map_lookup_elem(&membio_counts, &k);
  if (e) {
    __u8 was = e->flags;
    pos = membio_count_write(e, 1, seq, start, tls13, retry, len, frag, overhead);
    flags = e->flags;
    if (!(was & MEMBIO_CNT_BAD) && (flags & MEMBIO_CNT_BAD))
      dbg_inc(DBG_MEMBIO_COUNT_BAD);
  } else {
    // In the scratch, not on the stack: the count keeps its writes' lengths.
    struct membio_count *c = bpf_task_storage_get(&membio_count_scratch, bpf_get_current_task_btf(), 0,
                                                  BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!c)
      return;
    pos = membio_count_write(c, 0, seq, start, tls13, retry, len, frag, overhead);
    c->seq_addr = s3 + o_seq;
    // What the kprobe checks the count's first record on the wire with
    // (TLS 1.3, membio_count_base): the write key and IV, read through the
    // SSL's aead_write_ctx when the record is sent, and this write's
    // opening bytes. An offset that does not fit leaves them unknown: the
    // count's base is then refused.
    c->aead_addr = s3 + off->bssl_s3_to_aead;
    if (off->bssl_aead_to_aeskey < 0x10000 && off->bssl_aead_to_fixed_nonce < 0x10000) {
      c->aead_to_aeskey = (__u16)off->bssl_aead_to_aeskey;
      c->aead_to_nonce = (__u16)off->bssl_aead_to_fixed_nonce;
    }
    // 64-bit and hidden from clang (barrier_var), so the size passed is the
    // register bounded here: clang 21 otherwise proved hn <= 16 from len and
    // passed a 32-bit copy of len, whose bound 6.1's verifier loses.
    __u64 hn = len;
    barrier_var(hn);
    if (hn > 16)
      hn = 16;
    if (hn > 0 && hn <= 16 && (!buf || bpf_probe_read_user(c->head, hn, (void *)buf) < 0))
      c->aead_to_nonce = 0; // opening bytes unreadable: the base is refused
    flags = c->flags;
    bpf_map_update_elem(&membio_counts, &k, c, BPF_NOEXIST);
    if (flags & MEMBIO_CNT_BAD)
      dbg_inc(DBG_MEMBIO_COUNT_BAD);
  }
  ch = uprobe_chain_get(0);
  if (!ch)
    return;
  if (pos < 0)
    return;
  ch->membio_pos = (__u64)pos;
  ch->membio_seq = seq;
  ch->membio_ovh = overhead;
  ch->membio_counted = 1;
}

// Read the socket fd directly from the SSL struct's write BIO.
// Returns the fd, or 0 if the read fails or the BIO holds none (a memory
// BIO).
static __always_inline __u32 ssl_read_fd(__u64 ssl_ptr) {
  if (!ssl_ptr) return 0;
  __u32 num_off = BIO_NUM_OFFSET;
  __u32 wbio_off = resolve_bio_offsets(&num_off);
  __u64 wbio = 0;
  if (bpf_probe_read_user(&wbio, 8, (void *)(ssl_ptr + wbio_off)) < 0 || !wbio)
    return 0;
  __u32 fd = 0;
  if (bpf_probe_read_user(&fd, 4, (void *)(wbio + num_off)) < 0)
    return 0;
  return fd;
}

#define KLOAK_S_IFMT   0170000
#define KLOAK_S_IFSOCK 0140000

// task_fd_sock returns the struct sock * behind the current process's fd,
// 0 if the fd is not open or not a socket: task → files → fdt → fd[fd] →
// file → socket → sk, the pointer tcp_sendmsg gets (xor_pending_key). The
// reads are probe reads: a fd closed meanwhile reads as another file or
// none, which the kprobe's cookie check (xor_pending_val.sk_cookie) or the
// socket's own references tell apart.
static __always_inline __u64 task_fd_sock(__u64 fd) {
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
  if (!fdt)
    return 0;
  __u32 max_fds = BPF_CORE_READ(fdt, max_fds);
  if (fd >= max_fds)
    return 0;
  struct file **fds = BPF_CORE_READ(fdt, fd);
  struct file *file = NULL;
  if (!fds || bpf_probe_read_kernel(&file, sizeof(file), &fds[fd]) < 0 || !file)
    return 0;
  __u16 mode = BPF_CORE_READ(file, f_inode, i_mode);
  if ((mode & KLOAK_S_IFMT) != KLOAK_S_IFSOCK)
    return 0;
  struct socket *sock = (struct socket *)BPF_CORE_READ(file, private_data);
  if (!sock)
    return 0;
  return (__u64)BPF_CORE_READ(sock, sk);
}

// go_conn_sock returns the socket a Go crypto/tls Conn writes to: its
// net.Conn, if that is a *net.TCPConn (the itab's type hash says so; any
// other type's fields are not a netFD), → netFD → fd → task_fd_sock. 0 when
// it is another type or the binary's offsets are not known.
static __always_inline __u64 go_conn_sock(__u64 conn_ptr) {
  struct tls_binary_key gk = {};
  gk.cgroup_id = bpf_get_current_cgroup_id();
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  gk.exe_inode = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
  struct go_tls_offsets *off = bpf_map_lookup_elem(&go_tls_offset_config, &gk);
  if (!off || !off->tcpconn_hash)
    return 0;
  // The net.Conn interface value {itab, data}: a *net.TCPConn, or a known
  // wrapper (go_tls_offsets.wrap_hash), followed to the net.Conn it embeds.
  // Another type (a wrapper whose Write is its own, a *tls.Conn: TLS in TLS)
  // has no socket the write's records leave on as written.
  __u64 iface = conn_ptr + off->conn_to_netconn;
  __u64 data = 0;
  for (int depth = 0; depth < GO_CONN_WRAP_DEPTH; depth++) {
    __u64 itab = 0;
    __u32 hash = 0;
    if (bpf_probe_read_user(&itab, 8, (void *)iface) < 0 || !itab ||
        bpf_probe_read_user(&hash, 4, (void *)(itab + off->itab_to_hash)) < 0 ||
        bpf_probe_read_user(&data, 8, (void *)(iface + 8)) < 0 || !data)
      return 0;
    if (hash == off->tcpconn_hash)
      goto tcpconn;
    __u32 n = off->wrap_count;
    int wrapped = 0;
    for (__u32 i = 0; i < GO_CONN_WRAPS; i++) {
      if (i < n && off->wrap_hash[i] == hash) {
        iface = data + off->wrap_off[i];
        wrapped = 1;
        break;
      }
    }
    if (!wrapped)
      return 0;
  }
  return 0; // deeper than GO_CONN_WRAP_DEPTH wrappers
tcpconn:;
  __u64 netfd = 0;
  __s64 fd = -1;
  if (bpf_probe_read_user(&netfd, 8, (void *)(data + off->tcpconn_to_netfd)) < 0 || !netfd ||
      bpf_probe_read_user(&fd, 8, (void *)(netfd + off->netfd_to_sysfd)) < 0 || fd < 0)
    return 0;
  return task_fd_sock((__u64)fd);
}

// =============================================================================
// Whole-placeholder verification (spinningfactory/kloak#383)
//
// A placeholder is rewritten only when every one of its bytes in the write is
// the stored shadow (secret_chunks), not just its 8-byte key: a key followed
// by other bytes (text that starts like a placeholder, a framing header
// inside one, a placeholder the app cut and joined again) would otherwise get
// the delta XORed over bytes that are not the shadow, under a valid tag. The
// comparison walks the stored entry one chunk per bpf_loop call, so the
// verifier's cost does not depend on the secret's length.
// =============================================================================

#define VERIFY_OK 0
#define VERIFY_MISMATCH 1  // a byte differs from the stored shadow
#define VERIFY_NO_CHUNK 2  // a chunk of the generation is missing: never use another
#define VERIFY_READ_FAIL 3 // the write's bytes could not be read (a page not present)
#define VERIFY_BUSY 4      // no verification buffer, or not this verification's (see owner)

// One verification's parameters, walk and result, and the buffer a piece of
// the write is compared in. In a map value, not in the bpf_loop ctx on the
// caller's stack: before Linux 6.7 the verifier walks a callback once, with
// the caller's stack as it was at the call, so a constant there hides the
// callback's branches on it (and the caller's on what the callback wrote).
//
// Per thread (task local storage), not per CPU: a uprobe program runs
// migrate-disabled but preemptible, and with a per-CPU buffer another task's
// uprobe could verify on this CPU in the middle of this verification and
// leave its own result where this one reads it (TestUprobeChainPerThread).
// owner, written before anything else and checked after the walk, stays as
// a check that nothing else used the buffer.
struct verify_buf {
  __u64 owner;                // bpf_get_current_pid_tgid() of the verifying program
  __u64 ptr;                  // user address of the first byte to verify
  struct secret_chunk_key ck; // the entry's key and generation; idx per chunk
  __u32 pos;                  // entry offset of the next byte to verify
  __u32 left;                 // bytes still to verify
  __u32 src;                  // offset from ptr of the byte at pos
  __u32 len;                  // the entry's length: its last byte is compared under its tail mask
  __u32 result;               // VERIFY_*
  __u8 pad_bits;              // the entry's secret_value.pad_bits
  __u8 _pad[3];
  // VERIFY_MISMATCH: where the differing chunk's bytes are in buf (diff_o,
  // diff_n bytes, read from ptr + src), the chunk's shadow being copied into
  // buf's second half; verify_first_diff's result.
  __u32 diff_o;
  __u32 diff_n;
  __u32 diff_at;
  __u32 _pad2;
  // A copy of the stored chunk with the write's piece read over it: room for
  // a SECRET_CHUNK_LEN-byte read at any offset in the chunk, for the verifier.
  // The read ends inside the first half (a piece stays in its chunk).
  __u8 buf[2 * SECRET_CHUNK_LEN];
};

_Static_assert(offsetof(struct verify_buf, buf) % 8 == 0,
               "verify_buf.buf is compared as words");

struct {
  __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, struct verify_buf);
} verify_scratch SEC(".maps");

// bpf_loop callback: verify the piece of the entry that the chunk holding
// verify_buf.pos holds (ledger_chunk_span). The chunk's shadow is copied
// into buf and the write's bytes read over it, at the same offset, so that
// the bytes outside the piece compare equal and the whole chunk is compared
// as words (store_chunk_differs); the entry's last byte gets its pad bits
// filled first (placeholder_tail_fill).
static int verify_piece(__u32 k, void *_unused) {
  struct verify_buf *v =
      bpf_task_storage_get(&verify_scratch, bpf_get_current_task_btf(), 0, 0);
  if (!v || v->left == 0)
    return 1;

  __u32 idx = 0, off = 0;
  __u32 n = ledger_chunk_span(v->pos, v->left, &idx, &off);
  struct secret_chunk_key ck = v->ck;
  ck.idx = idx;
  struct secret_chunk *c = bpf_map_lookup_elem(&secret_chunks, &ck);
  if (!c) {
    v->result = VERIFY_NO_CHUNK;
    return 1;
  }
  __builtin_memcpy(v->buf, c->shadow, SECRET_CHUNK_LEN);

  // n is in [1, SECRET_CHUNK_LEN - off]: masked in 64 bits behind
  // barrier_var, so that clang neither drops the masks nor checks one copy
  // of a value and uses another (notes/ledger-design.md, verifier findings).
  __u64 o = off;
  __u64 m = (__u64)n - 1;
  barrier_var(o);
  barrier_var(m);
  o &= SECRET_CHUNK_LEN - 1;
  m &= SECRET_CHUNK_LEN - 1;
  if (bpf_probe_read_user(v->buf + o, m + 1, (void *)(v->ptr + v->src)) < 0) {
    v->result = VERIFY_READ_FAIL;
    return 1;
  }
  if ((__u64)v->pos + n == v->len) {
    __u64 t = o + m;
    barrier_var(t);
    t &= 2 * SECRET_CHUNK_LEN - 1;
    v->buf[t] = placeholder_tail_fill(v->buf[t], v->pad_bits);
  }
  if (store_chunk_differs(v->buf, c->shadow)) {
    // For verify_first_diff (a framed placeholder's first gap starts there).
    __builtin_memcpy(v->buf + SECRET_CHUNK_LEN, c->shadow, SECRET_CHUNK_LEN);
    v->diff_o = o;
    v->diff_n = m + 1;
    v->result = VERIFY_MISMATCH;
    return 1;
  }
  v->pos += n;
  v->src += n;
  v->left -= n;
  return 0;
}

// placeholder_verify reports (VERIFY_*) whether the n bytes at user address
// ptr are bytes [doff, doff + n) of the shadow of store entry (key, gen),
// len bytes long, whose last byte is compared under pad_bits' tail mask.
static __always_inline __u32 placeholder_verify(__u64 ptr,
                                                const struct secret_key *key,
                                                __u32 gen, __u32 len,
                                                __u8 pad_bits, __u32 doff,
                                                __u32 n) {
  __u64 me = bpf_get_current_pid_tgid();
  struct verify_buf *v = bpf_task_storage_get(&verify_scratch, bpf_get_current_task_btf(), 0,
                                              BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (!v)
    return VERIFY_BUSY;
  v->owner = me;
  v->ptr = ptr;
  __builtin_memcpy(&v->ck.key, key, sizeof(*key));
  v->ck.gen = gen;
  v->ck.idx = 0;
  v->pos = doff;
  v->left = n;
  v->src = 0;
  v->len = len;
  v->pad_bits = pad_bits;
  v->result = VERIFY_OK;

  // One call per chunk the bytes span; a failed bpf_loop (more calls than
  // it takes) leaves bytes unverified, which fails below.
  __u64 pieces = n ? ((__u64)doff + n - 1) / SECRET_CHUNK_LEN - doff / SECRET_CHUNK_LEN + 1 : 0;
  bpf_loop(pieces, verify_piece, NULL, 0);

  v = bpf_task_storage_get(&verify_scratch, bpf_get_current_task_btf(), 0, 0);
  if (!v || v->owner != me)
    return VERIFY_BUSY;
  if (v->result != VERIFY_OK)
    return v->result;
  return v->left == 0 ? VERIFY_OK : VERIFY_BUSY;
}

// first_diff_step: bpf_loop callback over the bytes of the chunk
// placeholder_verify found different (verify_buf.diff_o, diff_n): stops at
// the first one that differs from the shadow.
static int first_diff_step(__u32 i, void *_unused) {
  struct verify_buf *v =
      bpf_task_storage_get(&verify_scratch, bpf_get_current_task_btf(), 0, 0);
  if (!v)
    return 1;
  __u32 j = (v->diff_o + i) & (SECRET_CHUNK_LEN - 1);
  if (v->buf[j] != v->buf[SECRET_CHUNK_LEN + j]) {
    v->diff_at = v->src + i;
    return 1;
  }
  return 0;
}

// verify_first_diff returns, after placeholder_verify reported
// VERIFY_MISMATCH, the offset from the pointer it verified of the first byte
// that differs from the shadow; -1 when the thread's verification buffer is
// gone or not that verification's.
static __always_inline __s64 verify_first_diff(void) {
  __u64 me = bpf_get_current_pid_tgid();
  struct verify_buf *v =
      bpf_task_storage_get(&verify_scratch, bpf_get_current_task_btf(), 0, 0);
  if (!v || v->owner != me || v->result != VERIFY_MISMATCH)
    return -1;
  v->diff_at = ~0u;
  bpf_loop(v->diff_n, first_diff_step, NULL, 0);
  v = bpf_task_storage_get(&verify_scratch, bpf_get_current_task_btf(), 0, 0);
  if (!v || v->owner != me || v->diff_at == ~0u)
    return -1;
  return v->diff_at;
}

// -----------------------------------------------------------------------------
// Prescan: bpf_loop callback that finds the placeholders in the SSL_write (or
// Go Write) buffer. Each call is one step: a scan step reads MAX_DATA_SIZE
// bytes at scan_resume and tries the start positions whose SECRET_KEY_LEN-
// byte key lies in them (prescan_scan_len in helpers.h), up to the first
// candidate confirmed in secret_map; the next steps walk that candidate's
// placeholder (walk_step): a piece verified, a gap parsed per step. Scan steps
// advance by CHUNK_STRIDE, or past a candidate, so each start position is
// tried at most once and a placeholder straddling two reads is found once.
// Positions are global byte offsets in the write.
//
// A candidate (kl::, or its HPACK Huffman prefix) takes one of the
// XOR_MAX_MATCHES slots only once its key is confirmed in secret_map and its
// bytes verified against the store (placeholder_verify): a stray kl:: in a
// body, the Huffman prefix in binary data (1 position in 2^24), or a key
// followed by other bytes would otherwise use up the slots and hide the
// placeholders after it. A placeholder that verifies but that the writer's
// pod is not bound to still takes a slot: bpf_xor_path checks the pod binding
// and reports the refusal.
//
// The walk is made of steps of their own rather than calls in the scan loop,
// whose 249 exits the verifier walks one by one: the scan only records the
// candidate in the map value, and the loop's exits converge.
// -----------------------------------------------------------------------------

// Most candidates of a write confirmed in secret_map (each costs a
// verification). Past them the prescan stops: an app that writes many copies
// of a key with other bytes after them only delays its own writes.
#define PRESCAN_MAX_CONFIRMED 16

// The number of prescan steps a write of total_len bytes takes at most: a
// scan step per chunk, and for each confirmed candidate the step that
// confirms it and the scan step it cut short, and the walks' steps.
#define PRESCAN_STEPS(total_len) \
  (prescan_num_chunks(total_len) + 2 * PRESCAN_MAX_CONFIRMED + FRAME_WRITE_STEPS + 1)

struct prescan_ctx {
  __u64 user_data_ptr;
  __u32 total_len;
};

// min_nb returns min(a, b) without a branch: the verifier would walk what
// follows once per side.
static __always_inline __u64 min_nb(__u64 a, __u64 b) {
  __s64 d = (__s64)(a - b);
  barrier_var(d);
  return a - (__u64)(d & ~(d >> 63));
}

static __always_inline __u32 walk_gap_dbg(__s32 r) {
  return r == FRAME_GAP_STREAM      ? DBG_XOR_GAP_STREAM :
         r == FRAME_GAP_INTERLEAVED ? DBG_XOR_GAP_INTERLEAVED :
         r == FRAME_GAP_LONG        ? DBG_XOR_GAP_LONG :
         r == FRAME_GAP_MORE        ? DBG_XOR_GAP_LONG :
         r == FRAME_GAP_END         ? DBG_XOR_GAP_END :
                                      DBG_XOR_GAP_BAD;
}

static __always_inline __u32 walk_verify_dbg(__u32 r, __u8 cont) {
  if (r == VERIFY_MISMATCH)
    return cont ? DBG_XOR_CONT_MISMATCH : DBG_XOR_VERIFY_MISMATCH;
  return r == VERIFY_NO_CHUNK  ? DBG_XOR_VERIFY_NO_CHUNK :
         r == VERIFY_READ_FAIL ? DBG_XOR_SHADOW_READ_FAIL :
                                 DBG_XOR_VERIFY_BUSY;
}

// walk_refuse ends the walk without a reference: the placeholder (its rest,
// for a continuation) goes out as written. The scan resumes after the key of
// a placeholder that does not verify (a key inside it is still tried), and at
// the write's first byte after a continuation that does not.
static __always_inline void walk_refuse(struct uprobe_chain *ch, __u32 dbg) {
  dbg_inc(dbg);
  ch->scan_resume = ch->walk.cont ? 0 : ch->walk.start + 1;
  ch->walk.state = WALK_IDLE;
}

// walk_add_piece appends the n verified bytes at write offset woff (the
// placeholder's delta bytes from walk.doff) to the walk's references: to the
// last one when its run goes on (a whole period before the same gap, the
// piece a period at most), else as a new one. 0 when all
// XOR_MAX_REFS are taken.
static __always_inline int walk_add_piece(struct frame_walk *w, __u32 woff,
                                          __u32 n) {
  __u32 k = w->nref;
  if (k > 0 && k <= XOR_MAX_REFS) {
    // The masks reach the verifier only on an index hidden from clang
    // (barrier_var): clang 21 proves k - 1 <= 3 here, drops the mask and
    // indexes with an unbounded copy of k.
    __u64 last = (__u64)k - 1;
    barrier_var(last);
    struct xor_ref *r = &w->refs[last & (XOR_MAX_REFS - 1)];
    __u32 end = r->write_off + xor_ref_extent(r);
    __u32 g = woff - end;
    if (woff > end && g <= 0xffff && w->frame_len && n <= w->frame_len) {
      if (r->first == r->len) { // plain: its one piece becomes the first
        r->period = w->frame_len;
        r->gap = (__u16)g;
        r->len += n;
        w->last_piece = n;
        return 1;
      }
      // The next piece one gap after a whole period, of a period at most
      // (a shorter one is the last: the value ends in its frame).
      if (g == r->gap && w->last_piece == r->period && n <= r->period) {
        r->len += n;
        w->last_piece = n;
        return 1;
      }
    }
  }
  if (k >= XOR_MAX_REFS)
    return 0;
  __u64 next = k;
  barrier_var(next);
  struct xor_ref *r = &w->refs[next & (XOR_MAX_REFS - 1)];
  __builtin_memcpy(&r->key, &w->key, sizeof(r->key));
  r->gen = w->gen;
  xor_ref_plain(r, woff, w->doff, n);
  w->nref = k + 1;
  w->last_piece = n;
  return 1;
}

// walk_commit gives the walk's references slots (the placeholder ended in
// this write, or the write ended: cut), all or none, and for a cut leaves its
// continuation (xor_continuation, prescan_continue). A record carries
// GHASH_JOB_MAX_SPANS pieces at most, which tc must never have to refuse (it
// would leave the rest of the placeholder real and its start not): the
// write's references must fit that in any record (xor_ref_window_pieces).
// A global function (KLOAK_GLOBAL_FN): verified once, not again for each
// state of the walk that reaches one of its calls.
KLOAK_GLOBAL_FN int walk_commit(int cut) {
  struct uprobe_chain *ch = uprobe_chain_get(0);
  if (!ch)
    return 0;
  struct frame_walk *w = &ch->walk;
  __u32 have = ch->xor_match_count, nref = w->nref;
  if (have + nref > XOR_MAX_MATCHES) {
    walk_refuse(ch, DBG_XOR_GAP_REFS);
    return 0;
  }
  __u32 cost = 0;
  for (__u32 i = 0; i < XOR_MAX_MATCHES; i++)
    if (i < have)
      cost += xor_ref_window_pieces(&ch->xor_matches[i], TLS_MAX_PLAINTEXT);
  for (__u32 i = 0; i < XOR_MAX_REFS; i++)
    if (i < nref)
      cost += xor_ref_window_pieces(&w->refs[i], TLS_MAX_PLAINTEXT);
  if (cost > GHASH_JOB_MAX_SPANS) {
    walk_refuse(ch, DBG_XOR_GAP_DENSE);
    return 0;
  }
  for (__u32 i = 0; i < XOR_MAX_REFS; i++)
    if (i < nref)
      ch->xor_matches[(have + i) & (XOR_MAX_MATCHES - 1)] = w->refs[i];
  ch->xor_match_count = have + nref;
  ch->scan_resume = w->off;
  w->state = WALK_IDLE;
  if (nref)
    dbg_inc(w->cont ? DBG_XOR_CONT_MATCH : DBG_XOR_PRESCAN_MATCH);
  if (nref && w->gaps)
    dbg_inc(w->run_kind == FRAME_KIND_CHUNKED ? DBG_XOR_FRAMED_CHUNKED
                                              : DBG_XOR_FRAMED_H2);
  if (!cut)
    return 0;

  // The next write must continue it: its next bytes, or the gap it is in.
  // Its bytes here are never patched past the write's plaintext: that would
  // be over its record's inner content type and tag, or another write's
  // record.
  struct tls_conn_key ck = {};
  ck.tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  ck.ssl_ptr = ch->ssl_ptr;
  struct xor_cont_val cv = {};
  __builtin_memcpy(&cv.key, &w->key, sizeof(cv.key));
  cv.gen = w->gen;
  cv.len = w->len;
  cv.next_off = w->doff;
  cv.pad_bits = w->pad_bits;
  cv.created_at = ch->started_at;
  cv.piece_left = w->piece_left;
  cv.frame_len = w->frame_len;
  cv.run_kind = w->run_kind;
  cv.run_sid = w->run_sid;
  cv.pad_after = w->pad_after;
  // A carried continuation keeps naming the write with its earlier bytes;
  // bpf_xor_path names this one once it stages it.
  if (w->cont) {
    cv.membio_idx = ch->cont_membio_idx;
    cv.membio_at = ch->cont_membio_at;
  }
  if (w->in_gap) {
    cv.in_gap = 1;
    cv.gs = w->gs;
  } else if (w->piece_left == 0 && w->run_kind != FRAME_KIND_NONE) {
    cv.in_gap = 1; // its frame ended with the write: a gap comes next
    frame_gap_begin(&cv.gs, w->run_kind, w->run_sid, w->pad_after);
  }
  bpf_map_update_elem(&xor_continuation, &ck, &cv, BPF_ANY);
  if (!w->cont)
    dbg_inc(DBG_XOR_PLACEHOLDER_CUT);
  return 0;
}

// gap_byte_step: bpf_loop callback feeding the walk's gap bytes (walk.buf)
// to frame_gap_step, up to the end of the gap.
static int gap_byte_step(__u32 i, void *_unused) {
  struct uprobe_chain *ch = uprobe_chain_get(0);
  if (!ch)
    return 1;
  struct frame_walk *w = &ch->walk;
  __s32 r = frame_gap_step(&w->gs, w->buf[i & (FRAME_GAP_MAX - 1)]);
  w->gap_r = r;
  w->gap_used = i + 1;
  return r != FRAME_GAP_MORE;
}

// zero_run_step: bpf_loop callback counting the zero bytes walk.buf starts
// with (walk.zrun).
static int zero_run_step(__u32 i, void *_unused) {
  struct uprobe_chain *ch = uprobe_chain_get(0);
  if (!ch || ch->walk.buf[i & (FRAME_GAP_MAX - 1)])
    return 1;
  ch->walk.zrun = (__u8)(i + 1);
  return 0;
}

// walk_parse_gap reads the write's bytes at `at` (to its end, FRAME_GAP_MAX
// at most) and feeds them to walk.gs. Returns the chain (NULL: gone), with
// walk.gap_r and walk.gap_used set, and *n the bytes read; gap_r is
// FRAME_GAP_BAD when they could not be read.
static __always_inline struct uprobe_chain *walk_parse_gap(__u64 ptr, __u32 at,
                                                           __u32 total,
                                                           __u32 *n) {
  struct uprobe_chain *ch = uprobe_chain_get(0);
  if (!ch)
    return NULL;
  struct frame_walk *w = &ch->walk;
  w->gap_r = FRAME_GAP_MORE;
  w->gap_used = 0;
  *n = 0;
  if (at >= total)
    return ch;
  __u64 m = min_nb(total - at, FRAME_GAP_MAX) - 1;
  barrier_var(m);
  m &= FRAME_GAP_MAX - 1;
  if (bpf_probe_read_user(w->buf, m + 1, (void *)(ptr + at)) < 0) {
    w->gap_r = FRAME_GAP_BAD;
    return ch;
  }
  *n = m + 1;
  bpf_loop(m + 1, gap_byte_step, NULL, 0);
  return uprobe_chain_get(0);
}

// walk_gap_done takes the gap that ends walk.gap_used bytes after `at`: the
// next piece is the payload it opens.
static __always_inline void walk_gap_done(struct uprobe_chain *ch, __u32 at) {
  struct frame_walk *w = &ch->walk;
  if (w->gs.last && w->len - w->doff > w->gs.val) {
    walk_refuse(ch, DBG_XOR_GAP_END); // the stream, block or body ends first
    return;
  }
  w->off = at + w->gap_used;
  w->run_kind = w->gs.kind;
  w->run_sid = w->gs.sid;
  w->piece_left = w->gs.val;
  w->frame_len = w->gs.val;
  w->pad_after = w->gs.pad;
  w->gaps++;
  w->state = WALK_PIECE;
}

// walk_piece verifies the placeholder's next piece: to its end, the write's,
// or the end of the frame or chunk it is in. A piece whose frame is not
// known (from the key, or a continuation before any gap) is verified as far
// as it matches: the first byte that differs is where a gap may start.
static __always_inline void walk_piece(struct uprobe_chain *ch,
                                       struct prescan_ctx *pctx) {
  struct frame_walk *w = &ch->walk;
  __u32 total = pctx->total_len, off = w->off, doff = w->doff;
  __u32 known = w->piece_left;
  if (doff >= w->len || off >= total) {
    w->in_gap = 0;
    walk_commit(doff < w->len);
    return;
  }
  // n = min(rest, write left, payload left); known 0 is no limit.
  __u64 lim = (((__u64)known - 1) & 0xffffffffULL) + 1;
  __u32 n = (__u32)min_nb(min_nb(w->len - doff, total - off), lim);
  struct secret_key key;
  __builtin_memcpy(&key, &w->key, sizeof(key));
  __u32 r = placeholder_verify(pctx->user_data_ptr + off, &key, w->gen,
                               w->len, w->pad_bits, doff, n);
  __s64 q = -1;
  if (r == VERIFY_MISMATCH && known == 0)
    q = verify_first_diff();
  ch = uprobe_chain_get(0);
  if (!ch)
    return;
  w = &ch->walk;
  if (r == VERIFY_MISMATCH && known == 0) {
    if (q < 0) {
      walk_refuse(ch, DBG_XOR_VERIFY_BUSY);
      return;
    }
    w->q = off + (__u32)q;
    w->cand = 0;
    w->state = WALK_CAND;
    return;
  }
  if (r == VERIFY_MISMATCH && w->trial) {
    // The first gap tried parsed by chance: back to the bytes before it,
    // and the next start (walk_cand). Its piece is the walk's only one.
    if (w->cand == 0)
      w->first_r = FRAME_GAP_OK;
    w->trial = 0;
    w->nref = 0;
    w->off = w->cand_off;
    w->doff = w->cand_doff;
    w->run_kind = FRAME_KIND_NONE;
    w->run_sid = 0;
    w->piece_left = 0;
    w->frame_len = 0;
    w->pad_after = 0;
    w->gaps = 0;
    w->cand++;
    w->state = WALK_CAND;
    return;
  }
  if (r != VERIFY_OK) {
    walk_refuse(ch, walk_verify_dbg(r, w->cont));
    return;
  }
  w->trial = 0;
  if (!walk_add_piece(w, off, n)) {
    walk_refuse(ch, DBG_XOR_GAP_REFS);
    return;
  }
  w->off = off + n;
  w->doff = doff + n;
  w->piece_left = known ? known - n : 0;
  if (w->doff >= w->len || w->off >= total) {
    w->in_gap = 0;
    walk_commit(w->doff < w->len);
    return;
  }
  // The frame or chunk ended inside the placeholder: the next gap is here.
  frame_gap_begin(&w->gs, w->run_kind, w->run_sid, w->pad_after);
  w->state = WALK_GAP;
}

// walk_cand tries the placeholder's first gap at q - cand: the bytes before
// it verified (the first difference is at q), and a gap must parse there.
static __always_inline void walk_cand(struct uprobe_chain *ch,
                                      struct prescan_ctx *pctx) {
  struct frame_walk *w = &ch->walk;
  __u32 total = pctx->total_len, off = w->off, q = w->q, c = w->cand;
  // A raw shadow's bytes are printable, framing's first byte is not.
  int huff = !is_kloak_prefix((const char *)w->key.prefix);
  __u32 ncand = huff ? FRAME_GAP_CANDS : 1;
  // The first frame's padding (zero bytes, a PADDED DATA frame's: so not
  // in a header block) is not known: past the first difference's zero run
  // the next frame header starts with 0 to 2 zero bytes of its length.
  __u32 npad = huff || w->run_kind == FRAME_KIND_CHUNKED ? 0 : 3;
  __u32 zeros = 0;
  if (c >= ncand && c < ncand + npad) {
    __u32 k = c - ncand; // the header's leading zeros: 1, 2, 0
    __u32 hz = k == 2 ? 0 : k + 1;
    if (w->zrun <= hz) {
      w->cand = c + 1;
      return;
    }
    zeros = w->zrun - hz;
  }
  // A placeholder's key stays whole (a key cut by framing is not found).
  __u32 lo = w->cont ? off : off + SECRET_KEY_LEN;
  __u32 back = c < ncand ? c : 0;
  if (c >= ncand + npad || back > q || q - back < lo || q - back >= total) {
    // Framing starts with a CR or a frame header's top length byte (0 below
    // 64 KiB): any other byte is not framing at all, and a gap that parsed
    // but had no shadow after it was not either.
    __u32 dbg = walk_gap_dbg(w->first_r);
    if (w->first_r == FRAME_GAP_OK || (w->first_c && w->first_c != '\r'))
      dbg = walk_verify_dbg(VERIFY_MISMATCH, w->cont);
    walk_refuse(ch, dbg);
    return;
  }
  __u32 f = q - back;
  // An HPACK Huffman placeholder is in a header block: CONTINUATION only.
  __u8 kind = w->run_kind;
  if (kind == FRAME_KIND_NONE && huff)
    kind = FRAME_KIND_H2_CONT;
  frame_gap_begin(&w->gs, kind, w->run_sid, (__u8)zeros);
  __u32 got = 0;
  ch = walk_parse_gap(pctx->user_data_ptr, f, total, &got);
  if (!ch)
    return;
  w = &ch->walk;
  __s32 r = w->gap_r;
  // A frame that ends its stream or header block before the value's end.
  if (r == FRAME_GAP_OK && w->gs.last &&
      w->len - w->doff - (f - off) > w->gs.val)
    r = FRAME_GAP_END;
  if (c == 0) {
    w->first_r = r;
    w->first_c = got ? w->buf[0] : 0;
    w->zrun = 0;
    if (got)
      bpf_loop(got, zero_run_step, NULL, 0); // walk.buf holds the bytes at q
    ch = uprobe_chain_get(0);
    if (!ch)
      return;
    w = &ch->walk;
  }
  int open = r == FRAME_GAP_MORE && got && f + got == total;
  if (r != FRAME_GAP_OK && !open) {
    w->cand = c + 1;
    return;
  }
  w->cand_off = off;
  w->cand_doff = w->doff;
  if (f > off) {
    if (!walk_add_piece(w, off, f - off)) {
      walk_refuse(ch, DBG_XOR_GAP_REFS);
      return;
    }
    w->doff += f - off;
  }
  if (open) { // the write ends in the gap: the next one goes on with it
    w->off = total;
    w->in_gap = 1;
    walk_commit(1);
    return;
  }
  w->trial = 1;
  walk_gap_done(ch, f);
}

// walk_gap parses the gap at off, where the frame or chunk before it ended
// (or where the previous write left it).
static __always_inline void walk_gap(struct uprobe_chain *ch,
                                     struct prescan_ctx *pctx) {
  __u32 total = pctx->total_len, off = ch->walk.off, got = 0;
  ch = walk_parse_gap(pctx->user_data_ptr, off, total, &got);
  if (!ch)
    return;
  struct frame_walk *w = &ch->walk;
  __s32 r = w->gap_r;
  if (r == FRAME_GAP_OK) {
    walk_gap_done(ch, off);
    return;
  }
  if (r == FRAME_GAP_MORE && off + got == total) {
    w->off = total; // the write ends in the gap
    w->in_gap = 1;
    walk_commit(1);
    return;
  }
  walk_refuse(ch, walk_gap_dbg(r == FRAME_GAP_MORE ? FRAME_GAP_LONG : r));
}

// walk_step takes one step of the placeholder walk_start began.
static __always_inline void walk_step(struct uprobe_chain *ch,
                                      struct prescan_ctx *pctx) {
  if (++ch->walk_steps > FRAME_WRITE_STEPS) {
    walk_refuse(ch, DBG_XOR_GAP_STEPS);
    return;
  }
  __u8 st = ch->walk.state;
  if (st == WALK_PIECE)
    walk_piece(ch, pctx);
  else if (st == WALK_CAND)
    walk_cand(ch, pctx);
  else
    walk_gap(ch, pctx);
}

// prescan_verify_cand starts the walk of the candidate the last scan step
// confirmed (uprobe_chain.scan_cand). The scan resumes after a candidate that
// does not verify, and after the end of one that does: a key inside a
// verified placeholder (another secret's, in a shadow minted before the
// generator avoided them), or straddling its end with the text after it,
// would take a slot for bytes the first reference already patches, and the
// references of a write must not overlap (struct ledger_slot). A key inside
// a placeholder that does not verify is still tried.
//
// A placeholder cut off at the write's end (its key is in the write, the rest
// in the app's next write: a buffered writer flushing) gets references for
// the bytes it has, if they verify, and leaves what the next write must start
// with (xor_continuation, prescan_continue). A placeholder cut inside its key
// is not found at all (its bytes in this write can't be told from text, and
// leave before the next write shows the rest): it goes out as it is.
// TODO(kloak#383): carry the last SECRET_KEY_LEN - 1 bytes of a write per
// connection, so that a key cut across two writes is found in the next
// (notes/key-cut-design.md).
static __always_inline void prescan_verify_cand(struct uprobe_chain *ch) {
  __u32 pos = ch->scan_cand;
  struct secret_key key;
  __builtin_memcpy(&key, &ch->scan_key, sizeof(key));
  ch->scan_resume = pos + 1;

  struct secret_value *val = bpf_map_lookup_elem(&secret_map, &key);
  if (!val || val->len == 0)
    return; // removed since the scan step
  if (val->gen == 0) {
    dbg_inc(DBG_XOR_VERIFY_GEN0); // no chunks to verify (or patch) against
    return;
  }
  struct frame_walk *w = &ch->walk;
  __builtin_memcpy(&w->key, &key, sizeof(key));
  w->gen = val->gen;
  w->len = val->len;
  w->pad_bits = val->pad_bits;
  w->doff = 0;
  w->off = pos;
  w->start = pos;
  w->piece_left = 0;
  w->frame_len = 0;
  w->run_kind = FRAME_KIND_NONE;
  w->run_sid = 0;
  w->pad_after = 0;
  w->cont = 0;
  w->nref = 0;
  w->gaps = 0;
  w->in_gap = 0;
  w->trial = 0;
  w->state = WALK_PIECE;
}

static int prescan_step(__u32 step, void *ctx) {
  struct prescan_ctx *pctx = (struct prescan_ctx *)ctx;
  struct uprobe_chain *ch = uprobe_chain_get(0);
  if (!ch || ch->xor_match_count >= XOR_MAX_MATCHES)
    return 1; // all slots taken: stop scanning

  if (ch->walk.state != WALK_IDLE) {
    walk_step(ch, pctx);
    return 0;
  }
  if (ch->scan_pending) {
    ch->scan_pending = 0;
    prescan_verify_cand(ch);
    return 0;
  }

  __u32 offset = ch->scan_resume;
  struct scratch_buf *sd =
      bpf_task_storage_get(&scratch, bpf_get_current_task_btf(), 0, 0);
  if (!sd)
    return 1;
  if ((__u64)offset + SECRET_KEY_LEN > pctx->total_len)
    return 1; // no key fits in the rest of the write
  // 64-bit: clang 21 copies the length before bounding it, and 6.1's
  // verifier carries a bound over to a copy only across a 64-bit move (a
  // 32-bit one left the size passed to bpf_probe_read_user unbounded).
  __u64 read_len = (__u64)pctx->total_len - offset;
  if (read_len > MAX_DATA_SIZE)
    read_len = MAX_DATA_SIZE;
  bpf_probe_read_user(sd->data, read_len,
                      (void *)(pctx->user_data_ptr + offset));

  // i < CHUNK_STRIDE keeps the key at data[i] inside data[] for the verifier;
  // barrier_var keeps clang from dropping it (it can prove scan_len <=
  // CHUNK_STRIDE, which the verifier cannot through the 64-bit read_len).
  __u32 scan_len = prescan_scan_len((__u32)read_len);
  barrier_var(scan_len);
  for (__u32 i = 0; i < CHUNK_STRIDE && i < scan_len; i++) {
    if (!is_kloak_candidate((const unsigned char *)&sd->data[i]))
      continue;

    // Confirm the candidate: its key is the SECRET_KEY_LEN bytes at data[i].
    if (!bpf_map_lookup_elem(&secret_map, &sd->data[i])) {
      dbg_inc(DBG_XOR_PRESCAN_UNCONFIRMED);
      continue;
    }
    ch->scan_cand = offset + i;
    __builtin_memcpy(ch->scan_key.prefix, &sd->data[i], SECRET_KEY_LEN);
    ch->scan_pending = 1;
    break;
  }

  if (ch->scan_pending) {
    if (ch->scan_confirmed >= PRESCAN_MAX_CONFIRMED) {
      dbg_inc(DBG_XOR_PRESCAN_BUDGET);
      return 1;
    }
    ch->scan_confirmed++;
    return 0;
  }
  ch->scan_resume = offset + scan_len;
  return 0;
}

// xor_cont_ttl_ns is XOR_CONT_TTL_NS, set lower by tests (load time).
volatile const __u64 xor_cont_ttl_ns = XOR_CONT_TTL_NS;

// prescan_continue takes the continuation the connection's previous write
// left (a placeholder cut at its end, xor_continuation): the write must go on
// with it, still the generation in secret_map: with the placeholder's next
// bytes, or with the framing it was cut by (walk_step from offset 0: a gap,
// and the bytes after it). Its references then have delta_off > 0 (and
// write_off > 0 after a gap). A write that ends inside it too leaves the rest
// to the next one; a write that is only framing (a chunk's CRLF, a SETTINGS
// ACK written alone) carries it on with no reference. Anything else ends the
// continuation, and what the app writes goes out as it is: the scan starts
// at the write's first byte.
//
// Deliberately __noinline: its own stack frame, away from the entry
// uprobes'.
static __attribute__((noinline)) void prescan_continue(struct uprobe_chain *ch) {
  ch->cont_membio_at = 0;
  __u32 total = ch->total_data_len;
  if (total == 0)
    return; // nothing written: the next write continues
  struct tls_conn_key ck = {};
  ck.tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  ck.ssl_ptr = ch->ssl_ptr;
  struct xor_cont_val *cvp = bpf_map_lookup_elem(&xor_continuation, &ck);
  if (!cvp)
    return;
  struct xor_cont_val cv = *cvp;
  bpf_map_delete_elem(&xor_continuation, &ck);

  if (tc_entry_expired(ch->started_at, cv.created_at, xor_cont_ttl_ns)) {
    dbg_inc(DBG_XOR_CONT_EXPIRED);
    return;
  }
  struct secret_value *val = bpf_map_lookup_elem(&secret_map, &cv.key);
  if (!val || val->gen != cv.gen || val->len != cv.len ||
      cv.next_off == 0 || cv.next_off >= cv.len) {
    dbg_inc(DBG_XOR_CONT_MISMATCH); // the entry changed since
    return;
  }
  ch->cont_membio_idx = cv.membio_idx;
  ch->cont_membio_at = cv.membio_at;
  struct frame_walk *w = &ch->walk;
  __builtin_memcpy(&w->key, &cv.key, sizeof(cv.key));
  w->gen = cv.gen;
  w->len = cv.len;
  w->pad_bits = cv.pad_bits;
  w->doff = cv.next_off;
  w->off = 0;
  w->start = 0;
  w->piece_left = cv.piece_left;
  w->frame_len = cv.frame_len;
  w->run_kind = cv.run_kind;
  w->run_sid = cv.run_sid;
  w->pad_after = cv.pad_after;
  w->cont = 1;
  w->nref = 0;
  w->gaps = 0;
  w->in_gap = 0;
  w->trial = 0;
  w->state = WALK_PIECE;
  if (cv.in_gap) {
    w->gs = cv.gs;
    w->state = WALK_GAP;
  }
}

// prescan_start resets the prescan's state in the thread's chain and runs it
// over the write at user_data_ptr, after the continuation of a placeholder
// the connection's previous write cut (prescan_continue).
static __always_inline void prescan_start(struct uprobe_chain *ch) {
  ch->started_at = bpf_ktime_get_ns();
  ch->xor_match_count = 0;
  ch->xor_current_match = 0;
  ch->scan_resume = 0;
  ch->scan_cand = 0;
  ch->scan_confirmed = 0;
  ch->scan_pending = 0;
  ch->walk_steps = 0;
  ch->walk.state = WALK_IDLE;
  prescan_continue(ch);
  ch = uprobe_chain_get(0);
  if (!ch)
    return;
  struct prescan_ctx pctx = {
      .user_data_ptr = ch->user_data_ptr,
      .total_len = ch->total_data_len,
  };
  bpf_loop(PRESCAN_STEPS(pctx.total_len), prescan_step, &pctx, 0);
}

// =============================================================================
// TLS 1.3 AES-GCM XOR-patch path
//
// When the connection uses AES-GCM, the entry uprobe does NOT write the real
// secret to user memory. It stages references to the secret store's deltas
// in xor_pending, which the tcp_sendmsg kprobe publishes to the tc ledger
// (ledger_inbox); tc patches the ciphertext and recomputes the GHASH auth tag
// entirely in kernel skb memory.
// =============================================================================

// Tail-called XOR-path program (index 1 in prog_array).
// Reads ssl_ptr from scratch_buf, checks for AES-GCM, verifies each
// placeholder against the secret store, and stages its references in
// xor_pending for the tcp_sendmsg kprobe.
// Has its own verifier budget and 512-byte stack (separate from the entry uprobe).

// =============================================================================
// libcrypto EVP_CipherInit_ex hooks — capture H at the canonical moment
// OpenSSL keys the cipher. Cached by (tgid, EVP_CIPHER_CTX *), looked up
// later by bpf_h_extract during SSL_write. Eliminates the dependency on
// libssl 3.5+'s lazy wrl→enc_ctx initialization, since by the time the
// uretprobe fires, OpenSSL has fully set up the EVP_CIPHER_CTX.
// =============================================================================

SEC("uprobe/evp_cipher_init")
int bpf_uprobe_evp_cipher_init(void *ctx) {
  __u64 cgroup_id = bpf_get_current_cgroup_id();
  if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
    return 0;

  __u64 evp_ctx_ptr = 0;
#if defined(bpf_target_x86)
  bpf_probe_read_kernel(&evp_ctx_ptr, sizeof(evp_ctx_ptr), (char *)ctx + 112); // RDI
#elif defined(bpf_target_arm64)
  bpf_probe_read_kernel(&evp_ctx_ptr, sizeof(evp_ctx_ptr), (char *)ctx + 0);   // X0
#else
  return 0;
#endif
  if (!evp_ctx_ptr)
    return 0;

  __u64 pid_tgid = bpf_get_current_pid_tgid();
  bpf_map_update_elem(&evp_init_scratch, &pid_tgid, &evp_ctx_ptr, BPF_ANY);
  dbg_inc(DBG_EVP_INIT_ENTRY);
  return 0;
}

SEC("uretprobe/evp_cipher_init")
int bpf_uretprobe_evp_cipher_init(void *ctx) {
  __u64 pid_tgid = bpf_get_current_pid_tgid();
  __u64 *evp_ctx_p = bpf_map_lookup_elem(&evp_init_scratch, &pid_tgid);
  if (!evp_ctx_p)
    return 0;
  __u64 evp_ctx_ptr = *evp_ctx_p;
  bpf_map_delete_elem(&evp_init_scratch, &pid_tgid);

  // Look up offsets — we need enc_ctx_to_algctx + the GCM H offsets read by
  // ossl_read_gcm_h. The EVP_CIPHER_CTX layout is the same internal struct
  // that the kprobe walks through to today, so the existing offsets table
  // covers it.
  struct tls_binary_key bk = {};
  bk.cgroup_id = bpf_get_current_cgroup_id();
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  bk.exe_inode = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
  struct tls_offsets *offsets = bpf_map_lookup_elem(&tls_offset_config, &bk);
  if (!offsets || offsets->enc_ctx_to_algctx == 0) {
    bk.exe_inode = 0;
    offsets = bpf_map_lookup_elem(&tls_offset_config, &bk);
    if (!offsets || offsets->enc_ctx_to_algctx == 0) {
      dbg_inc(DBG_EVP_INIT_CHAIN_FAIL);
      return 0;
    }
  }

  // Walk EVP_CIPHER_CTX → algctx → H.
  __u64 algctx = 0;
  if (bpf_probe_read_user(&algctx, 8,
                          (void *)(evp_ctx_ptr + offsets->enc_ctx_to_algctx)) < 0 ||
      !algctx) {
    dbg_inc(DBG_EVP_INIT_CHAIN_FAIL);
    return 0;
  }

  struct evp_h_key key = {};
  key.tgid = (__u32)(pid_tgid >> 32);
  key.evp_ctx_ptr = evp_ctx_ptr;

  __u64 h[2] = {0, 0};
  int src = ossl_read_gcm_h(algctx, offsets, h);
  if (!OSSL_H_OK(src)) {
    dbg_inc(src == OSSL_H_READ_FAIL ? DBG_EVP_INIT_CHAIN_FAIL : DBG_EVP_INIT_H_ZERO);
    // A definite gate mismatch means this ctx is not (or no longer) a keyed
    // GCM context — the key-less first init of a cipher switch, or an
    // EVP_CIPHER_CTX* reused for another cipher. Drop any H cached for the
    // pointer so h_extract cannot serve a stale value. Read failures and
    // uncalibrated offsets prove nothing, so they leave the cache alone.
    if (src == OSSL_H_NOT_GCM)
      bpf_map_delete_elem(&evp_h_cache, &key);
    return 0;
  }

  struct evp_h_val val;
  __builtin_memset(&val, 0, sizeof(val));
  __builtin_memcpy(val.ghash_h, h, 16);
  val.cipher_type = KLOAK_CIPHER_AES_GCM;
  val.nonce_len = 0xFF; // actual nonce_len is determined per-connection in h_extract.

  bpf_map_update_elem(&evp_h_cache, &key, &val, BPF_ANY);
  dbg_inc(DBG_EVP_INIT_H_OK);
  return 0;
}

// =============================================================================
// H extraction — tail-called on first SSL_write per connection (libcrypto-hook
// path only; STRATEGY_KPROBE_WALK skips this and goes straight to xor_path).
// Walks SSL → wrl → enc_ctx and looks up cached H by enc_ctx pointer.
// =============================================================================

SEC("uprobe/h_extract")
int bpf_h_extract(void *ctx) {
  struct uprobe_chain *ch = uprobe_chain_get(0);
  if (!ch)
    return 0;

  __u64 ssl_ptr = ch->ssl_ptr;
  if (!ssl_ptr)
    return 0;

  struct tls_binary_key bk = {};
  bk.cgroup_id = bpf_get_current_cgroup_id();
  struct task_struct *h_task = (struct task_struct *)bpf_get_current_task();
  bk.exe_inode = BPF_CORE_READ(h_task, mm, exe_file, f_inode, i_ino);
  struct tls_offsets *offsets = bpf_map_lookup_elem(&tls_offset_config, &bk);
  if (!offsets || offsets->ssl_to_wrl == 0) {
    bk.exe_inode = 0;
    offsets = bpf_map_lookup_elem(&tls_offset_config, &bk);
    if (!offsets || offsets->ssl_to_wrl == 0) {
      dbg_inc(DBG_H_EXTRACT_CACHE_MISS);
      return 0;
    }
  }

  // Walk SSL → wrl → enc_ctx (no further). H is read at cipher-init time
  // by bpf_uretprobe_evp_cipher_init and looked up here by enc_ctx pointer.
  __u64 enc_ctx = 0;
  if (offsets->wrl_to_enc_ctx > 0) {
    __u64 wrl = 0;
    if (bpf_probe_read_user(&wrl, 8, (void *)(ssl_ptr + offsets->ssl_to_wrl)) < 0 || !wrl) {
      dbg_inc(DBG_H_EXTRACT_CACHE_MISS);
      return 0;
    }
    if (bpf_probe_read_user(&enc_ctx, 8, (void *)(wrl + offsets->wrl_to_enc_ctx)) < 0 || !enc_ctx) {
      dbg_inc(DBG_H_EXTRACT_CACHE_MISS);
      return 0;
    }
  } else {
    if (bpf_probe_read_user(&enc_ctx, 8, (void *)(ssl_ptr + offsets->ssl_to_wrl)) < 0 || !enc_ctx) {
      dbg_inc(DBG_H_EXTRACT_CACHE_MISS);
      return 0;
    }
  }
  // evp_h_cache holds the H of read contexts too (the EVP_CipherInit_ex hook
  // sees both directions): only a context that encrypts may be looked up.
  if (!ossl_enc_ctx_encrypts(enc_ctx, offsets))
    return 0;

  __u64 pid_tgid = bpf_get_current_pid_tgid();
  __u32 tgid = (__u32)(pid_tgid >> 32);
  struct evp_h_key key = {};
  key.tgid = tgid;
  key.evp_ctx_ptr = enc_ctx;
  struct evp_h_val *cached = bpf_map_lookup_elem(&evp_h_cache, &key);

  // H source: prefer the value captured at EVP_CipherInit_ex time (fast
  // path). On a cache miss the handshake completed before kloak's libcrypto
  // uretprobe attached (cold-start race), or the enc_ctx was rebuilt (e.g.
  // TLS 1.3 KeyUpdate). Letting the write go out unmodified would
  // permanently break rewriting on a keep-alive connection whose enc_ctx is
  // never re-initialised under our hook — so instead we derive H live from
  // the same enc_ctx → algctx → H chain the uretprobe and the kprobe-walk
  // fallback use. The cache is therefore a pure optimisation, not a
  // correctness dependency.
  // 8-byte-aligned backing store: ossl_read_gcm_h operates on it as __u64, so
  // an under-aligned __u8[16] could trip strict-alignment arches or the BPF
  // verifier. It is also that routine's only scratch space — this tail-call
  // program has no stack to spare.
  __u64 ghash_h64[2] = {0};
  __u8 *ghash_h = (__u8 *)ghash_h64;
  __u8 cipher_type;
  if (cached) {
    __builtin_memcpy(ghash_h, cached->ghash_h, 16);
    cipher_type = cached->cipher_type;
    dbg_inc(DBG_H_EXTRACT_CACHE_HIT);
  } else {
    __u64 algctx = 0;
    if (bpf_probe_read_user(&algctx, 8,
                            (void *)(enc_ctx + offsets->enc_ctx_to_algctx)) < 0 ||
        !algctx) {
      dbg_inc(DBG_H_EXTRACT_CACHE_MISS);
      return 0;
    }
    // Same H source as the uretprobe and the kprobe walk, including the
    // AVX-512 HashKey_1 recovery — so a VAES context whose raw H field is
    // zero is still rewritable on a cache miss.
    if (!OSSL_H_OK(ossl_read_gcm_h(algctx, offsets, ghash_h64))) {
      dbg_inc(DBG_H_EXTRACT_CACHE_MISS);
      return 0;
    }
    cipher_type = KLOAK_CIPHER_AES_GCM;

    // Backfill the cache so subsequent writes on this enc_ctx take the
    // fast path. nonce_len is resolved per-connection below, so the cached
    // entry keeps the sentinel.
    struct evp_h_val backfill;
    __builtin_memset(&backfill, 0, sizeof(backfill));
    __builtin_memcpy(backfill.ghash_h, ghash_h, 16);
    backfill.cipher_type = KLOAK_CIPHER_AES_GCM;
    backfill.nonce_len = 0xFF;
    bpf_map_update_elem(&evp_h_cache, &key, &backfill, BPF_ANY);
    dbg_inc(DBG_H_EXTRACT_LIVE_WALK);
  }

  // Determine nonce_len from SSL_CONNECTION.version (per-connection, not
  // per-EVP_CIPHER_CTX). 0xFFFFFFFF means we don't have a known offset
  // for this libssl version → fall back to plaintext_len heuristic in tc.
  __u8 nonce_len = 0xFF;
  if (offsets->ssl_to_version != 0xFFFFFFFF) {
    __u32 ssl_ver = 0;
    bpf_probe_read_user(&ssl_ver, 4, (void *)(ssl_ptr + offsets->ssl_to_version));
    nonce_len = (ssl_ver >= 0x0304) ? 0 : 8;
  }

  struct tls_conn_state new_conn;
  __builtin_memset(&new_conn, 0, sizeof(new_conn));
  __builtin_memcpy(new_conn.ghash_h, ghash_h, 16);
  new_conn.cipher_type = cipher_type;
  new_conn.nonce_len = nonce_len;

  struct tls_conn_key ck;
  __builtin_memset(&ck, 0, sizeof(ck));
  ck.tgid = tgid;
  ck.ssl_ptr = ssl_ptr;
  bpf_map_update_elem(&tls_conn_state, &ck, &new_conn, BPF_ANY);

  // CACHE_HIT / LIVE_WALK already counted above per H source.
  dbg_inc(DBG_XOR_CONN_HIT);

  ch = uprobe_chain_get(0);
  if (!ch)
    return 0;
  ch->h_fresh = 1;
  bpf_tail_call(ctx, &prog_array, 1);
  return 0;
}

// membio_queue_drop_step deletes the queued write head + i (bpf_loop).
struct membio_queue_drop {
  struct xor_pending_key pk; // tgid, conn; idx set per write
  __u32 head;
  __u32 n;
  __u32 dropped;
};

static long membio_queue_drop_step(__u64 i, void *data) {
  struct membio_queue_drop *d = data;
  if (i >= d->n)
    return 1;
  d->pk.idx = d->head + (__u32)i;
  if (bpf_map_delete_elem(&xor_pending, &d->pk) == 0)
    d->dropped++;
  return 0;
}

// xor_cont_end ends the connection's continuation (xor_continuation) when
// the write that cut a placeholder is not staged: the rest of it in the
// next write would be patched alone, part real, part placeholder.
static __always_inline void xor_cont_end(__u32 tgid, __u64 ssl_ptr) {
  struct tls_conn_key ck = {};
  ck.tgid = tgid;
  ck.ssl_ptr = ssl_ptr;
  bpf_map_delete_elem(&xor_continuation, &ck);
}

// xor_cont_end_of ends the connection's continuation only if the write
// staged at `at` (xor_pending_val.created_at) left it: both are the write's
// started_at. Called away from that write's own uprobe, where a later write
// on the connection (another goroutine's, past a wrapper that buffers) may
// have left its own since, which stays.
static __always_inline void xor_cont_end_of(__u32 tgid, __u64 ssl_ptr, __u64 at) {
  struct tls_conn_key ck = {};
  ck.tgid = tgid;
  ck.ssl_ptr = ssl_ptr;
  struct xor_cont_val *cv = bpf_map_lookup_elem(&xor_continuation, &ck);
  if (cv && cv->created_at == at)
    bpf_map_delete_elem(&xor_continuation, &ck);
}

// membio_cont_held: a memory-BIO write whose first reference continues a
// placeholder (delta_off > 0) is staged only if the write with the
// placeholder's earlier bytes (the continuation's membio_idx, membio_at)
// was taken by a send (no longer in xor_pending) or is still in the
// connection's queue. One staged in a queue since evicted (membio_queue is
// an LRU; this write started a new one, fresh, at idx 0) is never
// published: it is dropped, and 0 returned, so neither part is patched. 0
// too when no write was staged with the earlier bytes.
// A send that takes the earlier write but drops it before ledger_publish
// (expired, no H, no exact place) poisons the connection for the rest
// (ledger_poison_drop).
static __always_inline int membio_cont_held(const struct uprobe_chain *ch,
                                            const struct xor_pending_key *pk,
                                            const struct membio_queue_val *q, int fresh) {
  __u64 at = ch->cont_membio_at;
  if (!at)
    return 0;
  struct xor_pending_key ek = *pk;
  ek.idx = ch->cont_membio_idx;
  struct xor_pending_val *e = bpf_map_lookup_elem(&xor_pending, &ek);
  if (!e || e->created_at != at)
    return 1; // taken by a send (a later write of a later queue may hold its slot)
  if (!fresh && ek.idx - q->head < q->tail - q->head)
    return 1; // queued: a send publishes both, in order
  bpf_map_delete_elem(&xor_pending, &ek);
  return 0;
}

// membio_queue_overflow refuses a memory-BIO write that finds its
// connection's queue full (MEMBIO_QUEUE_MAX writes no send took), and fails
// closed: a placeholder may run across the queued writes and this one (a
// 1 MiB one is 64 writes of 16 KiB), so every queued write of the
// connection is dropped too and its continuation (xor_continuation) ended.
// They all go out as the application wrote them, never part real, part
// placeholder. Counted: membio_queue_full for the write, membio_queue_dropped
// for each queued one.
static __always_inline void membio_queue_overflow(struct membio_queue_val *q,
                                                  const struct membio_queue_key *qk,
                                                  __u64 ssl_ptr) {
  dbg_inc(DBG_MEMBIO_QUEUE_FULL);
  struct membio_queue_drop d = {};
  d.pk.tgid = qk->tgid;
  d.pk.conn = qk->conn;
  d.head = q->head;
  d.n = q->tail - q->head;
  bpf_loop(MEMBIO_QUEUE_MAX, membio_queue_drop_step, &d, 0);
  q = bpf_map_lookup_elem(&membio_queue, qk);
  if (q)
    q->head = q->tail; // empty: the next write starts a queue
  dbg_add(DBG_MEMBIO_QUEUE_DROPPED, d.dropped);
  xor_cont_end(qk->tgid, ssl_ptr);
}

SEC("uprobe/xor_path")
int bpf_xor_path(void *ctx) {
  struct uprobe_chain *ch = uprobe_chain_get(0);
  if (!ch)
    return 0;

  __u32 mi = ch->xor_current_match;
  if (mi >= ch->xor_match_count || mi >= XOR_MAX_MATCHES)
    return 0; // No matches to process — bail without touching a stale staged entry.

  // Initialize the staged xor_pending entry on first invocation.
  if (mi == 0) {
    __builtin_memset(&ch->pending, 0, sizeof(ch->pending));
    ch->pending.ssl_ptr = ch->ssl_ptr;
    ch->pending.tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ch->pending.active = 1;
    ch->pending.chain_type = ch->chain_type;
    ch->pending.plaintext_len = ch->total_data_len;
    ch->pending.memory_bio = ch->memory_bio;
    ch->pending.created_at = ch->started_at;
    if (ch->memory_bio && ch->chain_type != CHAIN_GO_TLS) {
      membio_read_conn(ch->ssl_ptr, &ch->pending);
      if (ch->membio_counted) {
        ch->pending.bio_written = ch->membio_pos;
        ch->pending.membio_seq = ch->membio_seq;
        ch->pending.membio_ovh = ch->membio_ovh;
        ch->pending.membio_bind |= MEMBIO_BIND_COUNTED;
      }
    }

    // For OpenSSL/BoringSSL, if h_extract just populated tls_conn_state
    // (libcrypto-hook path), carry H through xor_pending so the kprobe
    // doesn't need to re-walk the chain. Otherwise h_valid stays 0 and the
    // kprobe walks the chain itself: an entry it stored for an earlier write
    // may belong to an earlier connection, whose SSL object this one reuses
    // (same ssl_ptr, another key). Go's H derivation is shaped differently
    // and stays in the kprobe.
    if (ch->chain_type != CHAIN_GO_TLS && ch->h_fresh) {
      struct tls_conn_key ck = {};
      ck.tgid = ch->pending.tgid;
      ck.ssl_ptr = ch->ssl_ptr;
      struct tls_conn_state *conn = bpf_map_lookup_elem(&tls_conn_state, &ck);
      if (conn && conn->cipher_type == KLOAK_CIPHER_AES_GCM) {
        __builtin_memcpy(ch->pending.ghash_h, conn->ghash_h, 16);
        ch->pending.cipher_type = conn->cipher_type;
        ch->pending.nonce_len = conn->nonce_len;
        ch->pending.h_valid = 1;
      }
    }
  }

  dbg_inc(DBG_XOR_PATH_ENTERED);

  // The current match: a placeholder the prescan verified against the
  // store (prescan_verify_cand). Fixed index via bitmask for the verifier.
  struct xor_ref ref;
  __builtin_memcpy(&ref, &ch->xor_matches[mi & (XOR_MAX_MATCHES - 1)], sizeof(ref));

  // The host, IP and port restrictions are checked on the socket the record
  // leaves on, at tcp_sendmsg (socket_filter_refs). An entry removed
  // since the prescan is not rewritten.
  if (!bpf_map_lookup_elem(&secret_map, &ref.key))
    goto next;

  // Pod binding last, so a violation is reported only when it is the sole
  // reason this placeholder is not rewritten.
  if (!secret_binding_allows(&ref.key))
    goto next;

  dbg_inc(DBG_XOR_SECRET_FOUND);

  ch = uprobe_chain_get(0);
  if (!ch) return 0;
  __u32 rc = ch->pending.ref_count;
  if (rc >= XOR_MAX_REFS)
    goto next;
  __builtin_memcpy(&ch->pending.refs[rc & (XOR_MAX_REFS - 1)], &ref, sizeof(ref));
  ch->pending.ref_count = rc + 1;

next:
  // Increment current match and tail-call back to process the next one.
  ch = uprobe_chain_get(0);
  if (!ch) return 0;
  ch->xor_current_match = mi + 1;
  if (mi + 1 < ch->xor_match_count && mi + 1 < XOR_MAX_MATCHES) {
    bpf_tail_call(ctx, &prog_array, 1); // Tail-call back to xor_path.
  }

  // All matches processed: stage the references for the socket the write
  // leaves on (xor_pending_key), resolved only now, for writes that have
  // some. The kprobe of a send on another socket does not take them.
  ch = uprobe_chain_get(0);
  if (!ch || ch->pending.ref_count == 0)
    return 0;
  // An OpenSSL TLS 1.3 connection that pads its records: not staged.
  if (ch->chain_type != CHAIN_GO_TLS) {
    __u32 pad = ossl_write_pads(ch->ssl_ptr);
    if (pad) {
      dbg_inc(pad);
      return 0;
    }
  }
  ch = uprobe_chain_get(0);
  if (!ch)
    return 0;
  // A BIO_s_mem write whose SSL gave no ClientHello random (an OpenSSL
  // release without offsets) could be a server's: not staged, as before
  // memory BIOs of this kind were taken.
  struct xor_pending_key pk = {};
  pk.tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  // Not staged from here on: the continuation the write leaves ends too
  // (xor_cont_end).
  __u64 ssl_ptr = ch->ssl_ptr;
  if (ch->memory_bio && ch->bio_fd == BIO_NUM_MEM &&
      !(ch->pending.membio_bind & MEMBIO_BIND_RANDOM)) {
    xor_cont_end(pk.tgid, ssl_ptr);
    return 0;
  }
  __u8 membio = ch->memory_bio;
  if (ch->chain_type == CHAIN_GO_TLS) {
    pk.g = ch->go_g;
    pk.sk = go_conn_sock(ch->ssl_ptr);
  } else if (!membio) {
    pk.sk = task_fd_sock(ch->bio_fd);
  } else {
    // A memory-BIO write is its connection's (see xor_pending_key): one
    // with no ClientHello random has none, and could never be placed.
    if (ch->pending.membio_bind & MEMBIO_BIND_RANDOM)
      pk.conn = membio_conn_id(ch->pending.client_random);
    if (!pk.conn) {
      dbg_inc(DBG_MEMBIO_UNPLACED);
      xor_cont_end(pk.tgid, ssl_ptr);
      return 0;
    }
  }
  // Not BPF_CORE_READ((struct sock *)pk.sk, ...): its access-index builtin
  // would make pk.sk, a local struct's field, a CO-RE relocation too.
  struct sock *wsk = (struct sock *)pk.sk;
  __u64 cookie = 0;
  if (wsk)
    cookie = BPF_CORE_READ(wsk, __sk_common.skc_cookie.counter);
  else if (!membio)
    dbg_inc(DBG_XOR_CONN_UNBOUND);

  // A memory-BIO write takes the next slot of its connection's queue
  // (membio_queue), written before tail counts it, so the kprobe never
  // reads a slot not written yet.
  struct membio_queue_key qk = {};
  struct membio_queue_val *q = NULL;
  if (membio) {
    qk.tgid = pk.tgid;
    qk.conn = pk.conn;
    q = bpf_map_lookup_elem(&membio_queue, &qk);
    int fresh = !q;
    if (!q) {
      struct membio_queue_val q0 = {};
      bpf_map_update_elem(&membio_queue, &qk, &q0, BPF_NOEXIST);
      q = bpf_map_lookup_elem(&membio_queue, &qk);
      if (!q) {
        xor_cont_end(pk.tgid, ssl_ptr);
        return 0;
      }
    }
    __u32 tail = q->tail;
    if (tail - q->head >= MEMBIO_QUEUE_MAX) {
      membio_queue_overflow(q, &qk, ssl_ptr);
      return 0;
    }
    pk.idx = tail;
    // The rest of a placeholder whose earlier bytes are in a write of an
    // evicted queue: this whole write is refused (membio_cont_evicted).
    ch = uprobe_chain_get(0);
    if (!ch)
      return 0;
    if (ch->pending.refs[0].delta_off && !membio_cont_held(ch, &pk, q, fresh)) {
      dbg_inc(DBG_MEMBIO_CONT_EVICTED);
      xor_cont_end(pk.tgid, ssl_ptr);
      return 0;
    }
  }

  // References no send published yet are lost when replaced: a write whose
  // sends all failed (a socket write's next write on its socket, a Go
  // write's on its goroutine).
  ch = uprobe_chain_get(0);
  if (!ch)
    return 0;
  struct xor_pending_val *old = bpf_map_lookup_elem(&xor_pending, &pk);
  if (old && !membio) {
    dbg_inc(DBG_XOR_PENDING_REPLACED);
    // The replaced write went out as written: the rest of a placeholder it
    // cut (its connection's, this write's first references) is not
    // published alone either (ledger_poison_strip, as the kprobe does for
    // a write it dropped). Nothing left: not staged, and the replaced
    // write is not left for this write's send.
    if (old->ssl_ptr == ssl_ptr) {
      struct ledger_poison poison;
      ledger_poison_from(&poison, old->refs, old->ref_count, old->plaintext_len, FRAME_GAP_MAX);
      if (ledger_poison_strip(&poison, ch->pending.refs, &ch->pending.ref_count,
                              ch->pending.plaintext_len, FRAME_GAP_MAX)) {
        dbg_inc(DBG_LEDGER_POISON_REPLACED);
        if (ch->pending.ref_count == 0) {
          bpf_map_delete_elem(&xor_pending, &pk);
          xor_cont_end(pk.tgid, ssl_ptr);
          return 0;
        }
      }
    }
  }
  ch->pending.sk_cookie = cookie;
  // ssl_ptr, tgid, active already set during mi=0 initialization.
  // Full (-E2BIG; compared as 32 bits, see ledger_publish): not staged.
  long err = bpf_map_update_elem(&xor_pending, &pk, &ch->pending, BPF_ANY);
  if (err) {
    dbg_inc((int)err == -E2BIG ? DBG_XOR_PENDING_FULL : DBG_XOR_PENDING_FAIL);
    xor_cont_end(pk.tgid, ssl_ptr);
    return 0;
  }
  if (q) {
    // The continuation this write leaves (a placeholder it cuts) names it,
    // for the next write's membio_cont_held.
    struct tls_conn_key ck = {};
    ck.tgid = pk.tgid;
    ck.ssl_ptr = ssl_ptr;
    struct xor_cont_val *cv = bpf_map_lookup_elem(&xor_continuation, &ck);
    if (cv) {
      cv->membio_idx = pk.idx;
      cv->membio_at = ch->pending.created_at;
    }
    q->tail = pk.idx + 1;
    // How deep the connection's queue got (the writes no send took yet,
    // this one included): how close applications come to MEMBIO_QUEUE_MAX.
    __u32 depth = pk.idx + 1 - q->head;
    dbg_inc(depth <= 1 ? DBG_MEMBIO_QUEUE_DEPTH_1 :
            depth <= 8 ? DBG_MEMBIO_QUEUE_DEPTH_2_8 :
            depth <= 32 ? DBG_MEMBIO_QUEUE_DEPTH_9_32 :
            depth <= 64 ? DBG_MEMBIO_QUEUE_DEPTH_33_64 : DBG_MEMBIO_QUEUE_DEPTH_65_128);
  }

  dbg_inc(DBG_XOR_DELTA_DONE);
  return 0;
}

// =============================================================================
// GHASH engine: a record's tag delta (helpers.h, "GHASH engine"), for
// tc_ghash_stage (the tc ledger's jobs).
//
// A record's tag delta is the XOR of its spans'. Per span, a bpf_loop over
// the blocks it changes (ghash_horner_iter: one table multiply each), then
// one over the bits of the exponent of H that the blocks after it add
// (ghash_pow_iter: one multiply per set bit). The verifier walks each
// callback once whatever the span length, so its cost does not grow with
// it; the runtime is one multiply per block plus at most GHASH_POW_BITS per
// span. Each multiply is two iterations of ghash_mul_iter, 16 table steps
// each. ghash_load_key takes H's table and powers from ghash_key_cache, or
// builds them once per H (ghash_square_iter).
//
// The state is in ghash_engine_scratch (struct ghash_engine), looked up
// again in every callback.
// =============================================================================

// The delta source: the engine reads a span's delta only through
// ghash_span_block, from the window e->win, which ghash_span_store fills:
// the span's bytes of its secret store entry, read through a ring of the two
// chunks a block reads (ghash_block_chunks), each loaded when a block first
// needs it. A missing chunk refuses the
//   record (GHASH_JOB_REFUSED_CHUNK): a generation's chunks are whole or
//   gone, and never mixed with another's (PLAN.md, secret store).
static __always_inline void ghash_span_store(struct ghash_engine *e,
                                             const struct ghash_job_span *s) {
  e->win_off = s->delta_off;
  e->chunk_key.key = s->key;
  e->chunk_key.gen = s->gen;
  e->chunk_key.idx = 0;
  e->ring[0] = 0;
  e->ring[1] = 0;
}

// ghash_ring_ensure loads chunk c of the span's entry into its half of the
// ring (c & 1), unless that half holds it already. Returns 0 when the store
// has no such chunk. The half is widened to 64 bits once, as the callback
// indexes are (ghash_square_iter).
static __always_inline int ghash_ring_ensure(struct ghash_engine *e, __u32 c) {
  __u64 half = c & 1;
  barrier_var(half);
  if (e->ring[half] == c + 1)
    return 1;
  struct secret_chunk_key k = e->chunk_key;
  k.idx = c;
  struct secret_chunk *ch = bpf_map_lookup_elem(&secret_chunks, &k);
  if (!ch)
    return 0;
  __builtin_memcpy(e->win + half * SECRET_CHUNK_LEN, ch->delta, SECRET_CHUNK_LEN);
  e->ring[half] = c + 1;
  return 1;
}

// ghash_span_block writes to out what block b of the record changes by
// under the span. Returns 0 when a store chunk it needs is missing.
static __always_inline int ghash_span_block(struct ghash_engine *e, __u32 b,
                                            struct gf128 *out) {
  __u32 lo, hi;
  if (ghash_block_chunks(e->sec_off, e->len, e->win_off, b, &lo, &hi) &&
      (!ghash_ring_ensure(e, lo) || !ghash_ring_ensure(e, hi)))
    return 0;
  ghash_block_delta64(e->win, GHASH_RING_LEN - 1, e->win_off, b, e->sec_off,
                      e->len, out);
  return 1;
}

// The tables a multiply reads (ghash_engine.mul_tab).
#define GHASH_TABLE_H 0   // key.ht: H's
#define GHASH_TABLE_POW 1 // pow_table: a power of H's, built for the multiply

// bpf_loop callback: half of the table multiply in progress, the 16 nibbles
// of word i (lo, then hi) of mul_x (gf128_table_mul). Two iterations of 16
// unrolled steps rather than one of 32: the verifier walks the callback once
// per call site, and half the code per multiply halved the tag computation's
// verifier cost on Linux 7.2 (29807 -> 15027 instructions), for 15% and 10%
// more on 6.1 and 6.6 (7760 -> 8907, 7154 -> 7869) and 5-12% more run time.
static int ghash_mul_iter(__u32 i, void *_unused) {
  __u32 zero = 0;
  struct ghash_engine *e = bpf_map_lookup_elem(&ghash_engine_scratch, &zero);
  if (!e)
    return 1;
  __u64 word = i == 0 ? e->mul_x.lo : e->mul_x.hi;
  if (e->mul_tab == GHASH_TABLE_POW)
    gf128_table_mul_word(&e->mul_z, word, &e->pow_table, e->rem);
  else
    gf128_table_mul_word(&e->mul_z, word, &e->key.ht, e->rem);
  return 0;
}

// ghash_mul sets up mul_z = x * table tab's element, runs it, and returns the
// engine again, or NULL. The product is in mul_z.
static __always_inline struct ghash_engine *ghash_mul(struct ghash_engine *e,
                                                      __u64 xhi, __u64 xlo,
                                                      __u32 tab) {
  __u32 zero = 0;
  e->mul_x.hi = xhi;
  e->mul_x.lo = xlo;
  e->mul_z.hi = 0;
  e->mul_z.lo = 0;
  e->mul_tab = tab;
  bpf_loop(2, ghash_mul_iter, NULL, 0);
  return bpf_map_lookup_elem(&ghash_engine_scratch, &zero);
}

// bpf_loop callback: pow[i + 1] = pow[i]^2, for the H state being built.
//
// The index is widened to 64 bits once (barrier_var), and that register is
// both checked and used: from the 32-bit argument, clang checks one
// zero-extension of it and indexes with another, whose bounds the verifier
// does not have.
static int ghash_square_iter(__u32 idx, void *_unused) {
  __u64 i = idx;
  barrier_var(i);
  if (i >= GHASH_POW_BITS - 1)
    return 1;
  __u32 zero = 0;
  struct ghash_engine *e = bpf_map_lookup_elem(&ghash_engine_scratch, &zero);
  if (!e)
    return 1;
  gf128_table_init(&e->pow_table, &e->key.pow[i]);
  e = ghash_mul(e, e->key.pow[i].hi, e->key.pow[i].lo, GHASH_TABLE_POW);
  if (!e)
    return 1;
  e->key.pow[i + 1] = e->mul_z;
  return 0;
}

// ghash_load_key puts the H state of h in the engine: the cached one, or
// built and cached. It also sets up the reduction table. Returns the engine
// again, or NULL.
static __always_inline struct ghash_engine *ghash_load_key(struct ghash_engine *e,
                                                           const struct gf128 *h) {
  __u32 zero = 0;
  struct gf128 hk = *h;
  gf128_rem4_init(e->rem);
  int cached = 0;
  struct ghash_key_state *ks = bpf_map_lookup_elem(&ghash_key_cache, &hk);
  if (ks && ks->h.hi == hk.hi && ks->h.lo == hk.lo) {
    __builtin_memcpy(&e->key, ks, sizeof(e->key));
    // Another CPU adding a key may recycle this LRU element meanwhile: the
    // H is checked again after the copy, which catches a recycle that wrote
    // the element's H before then. One that races the copy byte for byte is
    // not excluded; its torn table gives a wrong tag, which the peer
    // rejects: the connection fails, it does not carry wrong data. The
    // compiler barrier keeps the re-check a reload after the copy.
    asm volatile("" ::: "memory");
    cached = ks->h.hi == hk.hi && ks->h.lo == hk.lo;
  }
  if (cached)
    return e;
  e->key.h = hk;
  gf128_table_init(&e->key.ht, &hk);
  e->key.pow[0] = hk;
  bpf_loop(GHASH_POW_BITS - 1, ghash_square_iter, NULL, 0);
  e = bpf_map_lookup_elem(&ghash_engine_scratch, &zero);
  if (!e)
    return NULL;
  bpf_map_update_elem(&ghash_key_cache, &hk, &e->key, BPF_ANY);
  return e;
}

// bpf_loop callback: block span.first + i of the span being hashed, one
// Horner step: acc = (acc ^ D) * H. Stops, the record refused, when the
// block's store chunk is missing.
static int ghash_horner_iter(__u32 i, void *_unused) {
  __u32 zero = 0;
  struct ghash_engine *e = bpf_map_lookup_elem(&ghash_engine_scratch, &zero);
  if (!e)
    return 1;
  struct gf128 d;
  if (!ghash_span_block(e, e->span.first + i, &d)) {
    e->status = GHASH_JOB_REFUSED_CHUNK;
    return 1;
  }
  e = ghash_mul(e, e->acc.hi ^ d.hi, e->acc.lo ^ d.lo, GHASH_TABLE_H);
  if (!e)
    return 1;
  e->acc = e->mul_z;
  return 0;
}

// bpf_loop callback: bit `bit` of the span's exponent: acc = acc * H^(2^bit)
// when it is set (the table of H^(2^bit) is built for it). Stops after the
// exponent's top bit. The index is widened as in ghash_square_iter.
static int ghash_pow_iter(__u32 idx, void *_unused) {
  __u64 bit = idx;
  barrier_var(bit);
  if (bit >= GHASH_POW_BITS)
    return 1;
  __u32 zero = 0;
  struct ghash_engine *e = bpf_map_lookup_elem(&ghash_engine_scratch, &zero);
  if (!e)
    return 1;
  __u32 exp = e->span.exp;
  if ((exp >> bit) & 1) {
    gf128_table_init(&e->pow_table, &e->key.pow[bit]);
    e = ghash_mul(e, e->acc.hi, e->acc.lo, GHASH_TABLE_POW);
    if (!e)
      return 1;
    e->acc = e->mul_z;
  }
  return (exp >> bit) <= 1;
}

// ghash_hash_span XORs the tag delta of the span set up in the engine
// (span, sec_off, len, delta source) into tag_delta. Returns the engine
// again, or NULL; e->status says whether the span was refused.
static __always_inline struct ghash_engine *ghash_hash_span(struct ghash_engine *e) {
  __u32 zero = 0;
  e->acc.hi = 0;
  e->acc.lo = 0;
  bpf_loop(e->span.count, ghash_horner_iter, NULL, 0);
  e = bpf_map_lookup_elem(&ghash_engine_scratch, &zero);
  if (!e || e->status != GHASH_JOB_OK)
    return e;
  bpf_loop(GHASH_POW_BITS, ghash_pow_iter, NULL, 0);
  e = bpf_map_lookup_elem(&ghash_engine_scratch, &zero);
  if (!e)
    return NULL;
  e->tag_delta.hi ^= e->acc.hi;
  e->tag_delta.lo ^= e->acc.lo;
  e->spans++;
  return e;
}

// bpf_loop callback: tc_ghash_stage's span p, hashed into the record's tag
// delta. Stops at the first span refused, recording why in the engine.
static int ghash_job_span_iter(__u32 p, void *_unused) {
  __u32 zero = 0;
  struct ghash_job *job = bpf_map_lookup_elem(&ghash_job, &zero);
  struct ghash_engine *e = bpf_map_lookup_elem(&ghash_engine_scratch, &zero);
  if (!job || !e || e->status != GHASH_JOB_OK)
    return 1;
  const struct ghash_job_span *s = &job->spans[p & (GHASH_JOB_MAX_SPANS - 1)];
  __u32 status = GHASH_JOB_OK;
  if (s->gen == 0)
    status = GHASH_JOB_REFUSED_GEN;
  else if (!ghash_span_plan(s->ct_off, s->len, job->ct_len, &e->span))
    status = GHASH_JOB_REFUSED_RANGE;
  if (status == GHASH_JOB_OK) {
    e->sec_off = s->ct_off;
    e->len = s->len;
    ghash_span_store(e, s);
    e = ghash_hash_span(e);
    if (!e)
      return 1;
    status = e->status;
  }
  if (status != GHASH_JOB_OK) {
    e->status = status;
    e->refused_span = p;
    return 1;
  }
  return 0;
}

// =============================================================================
// SNI check (spinningfactory/kloak#328)
//
// A secret restricted to a hostname is only rewritten on a connection whose
// first ClientHello named that host. The destination-IP check alone lets a
// compromised pod open TLS to a verified IP of the host (a CDN or cloud load
// balancer edge) with the SNI of another tenant on the same front end, which
// then routes the real value to that tenant.
//
// bpf_kprobe_tcp_sendmsg_sni parses the first handshake record written on
// each TCP connection into sni_state; tp_inet_sock_set_state clears the entry
// when a socket starts a new connection or closes, so a reused struct sock
// never inherits an old SNI. The bridge kprobe (bpf_kprobe_tcp_sendmsg) drops
// patches whose secret host is not the SNI of the socket they would leave on.
// =============================================================================

struct sni_state_val {
  __u32 status; // SNI_STATUS_* (helpers.h)
  __u32 len;    // host length when status == SNI_STATUS_SEEN
  char sni[MAX_HOST_LEN]; // lowercased, zero-padded (hosts_match-comparable)
  // The first ClientHello's random and the sequence number of its first
  // byte (tcp_sock.write_seq at its send), valid when hello_seen is 1: the
  // TLS stream of the connection starts there. A memory-BIO write is bound
  // to the socket whose random its SSL object holds, and anchored at
  // hello_seq plus the bytes its SSL wrote to its BIO before it
  // (bpf_kprobe_tcp_sendmsg, membio_bind).
  __u32 hello_seq;
  __u32 hello_seen;
  __u8 client_random[TLS_RANDOM_LEN];
};

// struct sock * -> SNI of the first ClientHello on that connection. A
// missing (never seen, or evicted) entry refuses host-restricted patches.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, __u64);
  __type(value, struct sni_state_val);
} sni_state SEC(".maps");

struct sni_scratch_buf {
  __u8 buf[TLS_SNI_BUF_LEN]; // copy of the ClientHello prefix
  struct sni_state_val st;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct sni_scratch_buf);
} sni_scratch SEC(".maps");

// SNI check mode, index 0. Enforce is the zero value, so an unconfigured map
// still enforces.
#define SNI_CHECK_ENFORCE 0
#define SNI_CHECK_AUDIT 1

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __uint(map_flags, BPF_F_RDONLY_PROG);
  __type(key, __u32);
  __type(value, __u32);
} sni_check_mode SEC(".maps");

// iov_iter before Linux 6.4 named the iovec array `iov` (now `__iov`).
struct iov_iter___pre_6_4 {
  const struct iovec *iov;
} __attribute__((preserve_access_index));

// sendmsg_first_buf returns the user address and length of the first
// contiguous chunk of a tcp_sendmsg payload: the whole buffer for write() /
// send() (ITER_UBUF), the first iovec for writev() / sendmsg() (ITER_IOVEC).
// A ClientHello is written in one piece by every TLS stack kloak supports.
static __always_inline int sendmsg_first_buf(struct msghdr *msg, __u64 *base,
                                             __u64 *len) {
  if (!bpf_core_field_exists(msg->msg_iter.iter_type))
    return -1; // < 5.14: no stable iter_type; the check fails closed
  __u8 type = BPF_CORE_READ(msg, msg_iter.iter_type);
  __u64 count = BPF_CORE_READ(msg, msg_iter.count);
  __u64 skip = BPF_CORE_READ(msg, msg_iter.iov_offset);

  if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) &&
      type == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
    *base = (__u64)BPF_CORE_READ(msg, msg_iter.ubuf) + skip;
    *len = count;
    return 0;
  }
  if (type != bpf_core_enum_value(enum iter_type, ITER_IOVEC))
    return -1;

  const struct iovec *iov;
  if (bpf_core_field_exists(msg->msg_iter.__iov)) {
    iov = BPF_CORE_READ(msg, msg_iter.__iov);
  } else {
    struct iov_iter___pre_6_4 *it = (void *)&msg->msg_iter;
    iov = BPF_CORE_READ(it, iov);
  }
  if (!iov)
    return -1;
  __u64 iov_base = (__u64)BPF_CORE_READ(iov, iov_base);
  __u64 iov_len = BPF_CORE_READ(iov, iov_len);
  if (skip >= iov_len)
    return -1;
  *base = iov_base + skip;
  *len = iov_len - skip;
  if (*len > count)
    *len = count;
  return 0;
}

// kprobe/tcp_sendmsg: record the SNI of the first handshake record each
// connection writes. Runs before any SSL_write on that connection, so the
// bridge kprobe below always finds it.
//
// The first TLS handshake record decides: anything that starts with
// 0x16 0x03 and is not a parseable ClientHello leaves the connection
// unusable for host-restricted secrets. Plaintext before it (STARTTLS-style
// protocols) is ignored. A later valid ClientHello (after a
// HelloRetryRequest) that names another host or carries ECH marks the
// connection SNI_STATUS_MISMATCH.
SEC("kprobe/tcp_sendmsg")
int bpf_kprobe_tcp_sendmsg_sni(void *ctx) {
  __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  if (!bpf_map_lookup_elem(&tracked_tgids, &tgid))
    return 0;

  // tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size)
  struct sock *sk = NULL;
  struct msghdr *msg = NULL;
#if defined(bpf_target_x86)
  bpf_probe_read_kernel(&sk, sizeof(sk), (char *)ctx + 112); // RDI
  bpf_probe_read_kernel(&msg, sizeof(msg), (char *)ctx + 104); // RSI
#elif defined(bpf_target_arm64)
  bpf_probe_read_kernel(&sk, sizeof(sk), (char *)ctx + 0); // X0
  bpf_probe_read_kernel(&msg, sizeof(msg), (char *)ctx + 8); // X1
#else
  return 0;
#endif
  if (!sk || !msg)
    return 0;

  __u64 base = 0, len = 0;
  if (sendmsg_first_buf(msg, &base, &len) < 0 || len < 2)
    return 0;
  __u8 hdr[2] = {};
  if (bpf_probe_read_user(hdr, sizeof(hdr), (void *)base) < 0)
    return 0;
  if (hdr[0] != TLS_CT_HANDSHAKE || hdr[1] != 0x03)
    return 0;

  __u64 sk_key = (__u64)sk;
  struct sni_state_val *cur = bpf_map_lookup_elem(&sni_state, &sk_key);
  __u32 cur_status = cur ? cur->status : SNI_STATUS_NONE;
  if (cur_status != SNI_STATUS_NONE && cur_status != SNI_STATUS_SEEN)
    return 0; // already decided, and not by a valid ClientHello

  __u32 zero = 0;
  struct sni_scratch_buf *s = bpf_map_lookup_elem(&sni_scratch, &zero);
  if (!s)
    return 0;
  __u32 n = len > TLS_SNI_BUF_LEN ? TLS_SNI_BUF_LEN : (__u32)len;
  if (bpf_probe_read_user(s->buf, n, (void *)base) < 0)
    return 0;
  __builtin_memset(&s->st, 0, sizeof(s->st));
  // The random first: after tls_parse_sni, every state its walk leaves
  // would verify the copy again (clang 21 took the kprobe past the
  // verifier's 1M instructions that way).
  if (tls_client_hello_random(s->buf, n, s->st.client_random)) {
    BPF_CORE_READ_INTO(&s->st.hello_seq, (struct tcp_sock *)sk, write_seq);
    s->st.hello_seen = 1;
  }
  // The host length goes straight to the map value, not the stack: see the
  // end of tls_parse_sni.
  __u32 status = tls_parse_sni(s->buf, n, s->st.sni, &s->st.len);

  if (cur_status == SNI_STATUS_SEEN) {
    // Only a fully valid ClientHello can change a decided connection: an
    // encrypted TLS 1.2 handshake record (Finished) also starts with
    // 0x16 0x03, and the server would reject a malformed second ClientHello.
    int other = status == SNI_STATUS_ECH ||
                (status == SNI_STATUS_SEEN && !hosts_match(cur->sni, s->st.sni));
    if (other) {
      cur = bpf_map_lookup_elem(&sni_state, &sk_key);
      if (cur)
        cur->status = SNI_STATUS_MISMATCH;
    }
    return 0;
  }

  if (status == SNI_NOT_CLIENT_HELLO)
    status = SNI_STATUS_MALFORMED; // a handshake record, but not a ClientHello
  s->st.status = status;
  bpf_map_update_elem(&sni_state, &sk_key, &s->st, BPF_ANY);
  dbg_inc(DBG_SNI_CAPTURED);
  return 0;
}

// tracepoint/sock/inet_sock_set_state: forget a socket's SNI when it starts
// a new connection (SYN_SENT, before any data) or closes, so a reused
// struct sock address never inherits another connection's SNI. On close,
// also forget the host its connect recorded (vip_sock_host): a TCP socket
// can connect again after a failed connect, without going through
// vip_connect4 if the hooks are detached at that moment.
SEC("tracepoint/sock/inet_sock_set_state")
int tp_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx) {
  if (ctx->protocol != IPPROTO_TCP)
    return 0;
  if (ctx->newstate != TCP_SYN_SENT && ctx->newstate != TCP_CLOSE)
    return 0;
  __u64 sk_key = (__u64)ctx->skaddr;
  bpf_map_delete_elem(&sni_state, &sk_key);
  if (ctx->newstate == TCP_CLOSE) {
    __u64 cookie = BPF_CORE_READ((struct sock *)ctx->skaddr, __sk_common.skc_cookie.counter);
    if (cookie) {
      bpf_map_delete_elem(&vip_sock_host, &cookie);
      bpf_map_delete_elem(&vip_sock_dst, &cookie);
    }
  }
  return 0;
}

// sock_dst_addr reads the destination of sk into out (16 bytes, network byte
// order): IPv6, or IPv4-mapped for an IPv4 peer, from an AF_INET socket or
// an AF_INET6 one connected to a v4-mapped address (whose packets are IPv4).
// This is the address tc_egress_patch keys on (bpf_sock dst_ip4 / dst_ip6).
static __always_inline void sock_dst_addr(struct sock *sk, __u8 *out) {
  if (BPF_CORE_READ(sk, __sk_common.skc_family) == 10) { // AF_INET6
    bpf_core_read(out, 16, &sk->__sk_common.skc_v6_daddr);
    if (!vip_addr_v4mapped(out))
      return;
  }
  __u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
  ipv4_to_mapped(out, (const __u8 *)&daddr);
}

// socket_filter_refs drops, from kprobe_stage, the references whose secret
// may not leave on `sk`, the socket the write's records will leave on:
//   - a secret restricted to a hostname that is not the socket's SNI;
//   - a secret whose host, IP or port restriction the socket does not meet:
//     the host of the fake IP it connected to (vip_sock_host), and the
//     address and port it connected to (vip_sock_dst, else its own
//     destination, sock_dst_addr). bpf_xor_path leaves these restrictions
//     to this check.
// Each reference is checked on its own: the write's others still go. Refused
// references are removed, not zeroed (ledger_slot.n_refs counts the ones
// there are). Returns the number of references kept.
//
// Deliberately __noinline: its own stack frame, away from the bridge
// kprobe's, which is close to the 512-byte limit.
// Global (no static): the verifier checks it once on its own, not again at
// each call (bpf_kprobe_membio_publish calls it from a bpf_loop callback,
// which the verifier walks more than once). Its arguments are scalars.
__attribute__((noinline)) __u32 socket_filter_refs(__u64 sk_key, __u8 memory_bio) {
  __u32 zero = 0;
  __u32 *mode = bpf_map_lookup_elem(&sni_check_mode, &zero);
  __u8 audit = mode && *mode == SNI_CHECK_AUDIT;

  struct sock *sk = (struct sock *)sk_key;
  __u8 daddr16[16];
  sock_dst_addr(sk, daddr16);
  __u64 cookie = BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);
  __u16 dport = __bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
  struct vip_sock_dst_val *dst =
      cookie ? bpf_map_lookup_elem(&vip_sock_dst, &cookie) : NULL;
  if (dst) {
    __builtin_memcpy(daddr16, dst->ip, 16);
    dport = dst->port;
  }

  struct kprobe_stage_buf *st = bpf_map_lookup_elem(&kprobe_stage, &zero);
  if (!st)
    return 0;
  __u32 rc = st->ref_count;
  if (rc > XOR_MAX_REFS)
    rc = XOR_MAX_REFS;

  __u32 kept = 0;
  for (__u32 r = 0; r < XOR_MAX_REFS; r++) {
    if (r >= rc)
      break;
    st = bpf_map_lookup_elem(&kprobe_stage, &zero);
    if (!st)
      return 0;
    struct secret_key key;
    __builtin_memcpy(&key, &st->refs[r & (XOR_MAX_REFS - 1)].key, sizeof(key));

    int keep = 1;
    struct secret_value *val = bpf_map_lookup_elem(&secret_map, &key);
    if (!val) {
      keep = 0; // secret removed since the uprobe staged it
    } else {
      struct vip_sock_host_val *sh =
          cookie ? bpf_map_lookup_elem(&vip_sock_host, &cookie) : NULL;
      int why = vip_socket_check(sh ? sh->host : NULL, val->host_len,
                                 val->allowed_host, val->ip_len,
                                 (const __u8 *)val->allowed_ip, daddr16,
                                 val->port, dport);
      if (why != VIP_SOCK_OK) {
        dbg_inc(why == VIP_SOCK_DENY_HOST ? DBG_VIP_SOCK_HOST_DENY
                                          : DBG_VIP_SOCK_ADDR_DENY);
        keep = 0;
      }
    }
    if (keep && val && val->host_len > 0 && val->host_len < MAX_HOST_LEN) {
      struct sni_state_val *ss = bpf_map_lookup_elem(&sni_state, &sk_key);
      __u32 status = ss ? ss->status : SNI_STATUS_NONE;
      if (status == SNI_STATUS_SEEN && !hosts_match(ss->sni, val->allowed_host))
        status = SNI_STATUS_MISMATCH;
      if (status != SNI_STATUS_SEEN) {
        dbg_inc(audit ? DBG_SNI_AUDIT : DBG_SNI_DENY);
        report_secret_event(&key, audit, SECRET_EVT_SNI, (__u8)status,
                            memory_bio, ss ? ss->sni : NULL);
        keep = audit;
      }
    }
    if (!keep)
      continue;

    st = bpf_map_lookup_elem(&kprobe_stage, &zero);
    if (!st)
      return 0;
    if (kept != r)
      st->refs[kept & (XOR_MAX_REFS - 1)] = st->refs[r & (XOR_MAX_REFS - 1)];
    kept++;
  }

  st = bpf_map_lookup_elem(&kprobe_stage, &zero);
  if (!st)
    return 0;
  st->ref_count = kept;
  return kept;
}

// ledger_poison_set remembers, in the inbox, the placeholder the write's
// last reference cuts at the write's end (ledger_poison_from): the write was
// not published. A placeholder cut by HTTP framing may end up to
// FRAME_GAP_MAX bytes before it (the gap's first bytes are in this write).
static __always_inline void ledger_poison_set(struct ledger_inbox *in,
                                              const struct kprobe_stage_buf *st) {
  ledger_poison_from(&in->poison, st->refs, st->ref_count, st->plaintext_len, FRAME_GAP_MAX);
}

// ledger_poison_apply drops the write's leading references that continue a
// placeholder whose earlier write was not published (ledger_poison_strip:
// all its runs), and carries the poison on if they reach this write's end
// too. A continuation is the connection's next write with a reference: a
// write with no reference keeps the poison (a chunk's CRLF written alone,
// between a placeholder's pieces), any other ends it.
static __always_inline void ledger_poison_apply(struct ledger_inbox *in,
                                                struct kprobe_stage_buf *st) {
  if (ledger_poison_strip(&in->poison, st->refs, &st->ref_count, st->plaintext_len,
                          FRAME_GAP_MAX))
    dbg_inc(DBG_LEDGER_PENDING_CONT);
}

// ledger_inbox_load builds the connection's ledger_key of a send into
// st->pk.conn (its tc_dest_key plus the destination port: two sockets of a
// container can share a source port) and copies its inbox into st->inbox,
// or starts a new one there (a new epoch) when it has none or another
// socket's (the cookie).
static __always_inline void ledger_inbox_load(const struct tc_dest_key *tdk, struct sock *sk,
                                              __u64 cookie, struct kprobe_stage_buf *st) {
  struct ledger_key *lk = &st->pk.conn;
  __builtin_memset(&st->pk, 0, sizeof(st->pk));
  __builtin_memcpy(lk->dst_ip, tdk->dst_ip, sizeof(lk->dst_ip));
  lk->src_port = tdk->src_port;
  lk->dst_port = BPF_CORE_READ(sk, __sk_common.skc_dport);
  lk->cgroup_id = tdk->cgroup_id;

  struct ledger_inbox *in = &st->inbox;
  struct ledger_inbox *cur = bpf_map_lookup_elem(&ledger_inbox, lk);
  if (cur && cur->cookie == cookie && cur->next_seq != 0) {
    __builtin_memcpy(in, cur, sizeof(*in));
  } else {
    __builtin_memset(in, 0, sizeof(*in));
    in->epoch = bpf_get_prandom_u32() | 1;
    in->next_seq = 1;
    in->cookie = cookie;
  }
}

// ledger_poison_drop: the write staged in kprobe_stage (its references,
// ref_count and plaintext_len) was taken by this send and dropped before
// ledger_publish, for reason (a DBG_LEDGER_POISON_* counter). If its last
// reference cuts a placeholder (reaches the write's end, and the entry goes
// on past it), the connection's inbox is poisoned with it,
// as ledger_publish does for a write the pool refused, so the rest, in a
// later write, is not published alone (part real, part placeholder). An
// inbox with nothing published (next_seq 1) is one tc passes. Returns 1
// when poisoned; a poison that cannot be stored (no cookie yet, the inbox
// update failed) is counted (ledger_poison_fail).
// Global: verified once on its own (see ledger_publish); scalar arguments.
__attribute__((noinline)) int ledger_poison_drop(struct tc_dest_key *tdk, __u64 sk_key,
                                                 int reason) {
  if (!tdk)
    return 0;
  __u32 zero = 0;
  struct kprobe_stage_buf *st = bpf_map_lookup_elem(&kprobe_stage, &zero);
  if (!st)
    return 0;
  struct ledger_poison p;
  ledger_poison_from(&p, st->refs, st->ref_count, st->plaintext_len, FRAME_GAP_MAX);
  if (p.gen == 0)
    return 0; // cuts nothing
  // Ends in the write (its entry's length): it has no rest to poison. An
  // entry gone or of another generation since: poisoned all the same.
  struct secret_value *val = bpf_map_lookup_elem(&secret_map, &p.key);
  if (val && val->gen == p.gen && p.delta_off >= val->len)
    return 0;
  struct sock *sk = (struct sock *)sk_key;
  __u64 cookie = BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);
  if (!cookie) {
    dbg_inc(DBG_LEDGER_POISON_FAIL);
    return 0;
  }
  st = bpf_map_lookup_elem(&kprobe_stage, &zero);
  if (!st)
    return 0;
  ledger_inbox_load(tdk, sk, cookie, st);
  st->inbox.poison = p;
  st->inbox.csum = ledger_inbox_csum(&st->inbox);
  if (bpf_map_update_elem(&ledger_inbox, &st->pk.conn, &st->inbox, BPF_ANY)) {
    dbg_inc(DBG_LEDGER_POISON_FAIL);
    return 0;
  }
  dbg_inc(reason);
  return 1;
}

// ledger_publish publishes the write staged in kprobe_stage (its references
// kept by socket_filter_refs) for tc, with the H of conn_state_scratch
// (notes/ledger-design.md §1.2, producer protocol): the write's slot in
// ledger_pending under the connection's next seq (zeroed, filled, its keyed
// checksum last), then the connection's inbox, its next_seq advanced,
// stored whole. No atomics: tc reads an inbox the update replaces whole and
// a slot inserted whole before the inbox counts it, and checks both
// checksums against a copy torn by an element recycled under it.
//
// Deliberately __noinline: its own stack frame (see socket_filter_refs).
// Global (no static): the verifier checks it once on its own, not again at
// each call (bpf_kprobe_membio_publish calls it from a bpf_loop callback,
// which the verifier walks more than once). Its arguments are scalars.
// Returns 1 when the write was published.
__attribute__((noinline)) int ledger_publish(struct tc_dest_key *tdk, __u64 sk_key,
                                             __u32 tgid) {
  if (!tdk)
    return 0;
  struct sock *sk = (struct sock *)sk_key;
  // tc checks the socket's cookie against the entry's (a new connection
  // behind the same key starts a new one). tc creates every socket's
  // cookie on its SYN, so a socket has one by its first write.
  __u64 cookie = BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);
  if (!cookie) {
    dbg_inc(DBG_LEDGER_NO_COOKIE);
    return 0;
  }

  __u32 zero = 0;
  struct kprobe_stage_buf *st = bpf_map_lookup_elem(&kprobe_stage, &zero);
  struct tls_conn_state *conn = bpf_map_lookup_elem(&conn_state_scratch, &zero);
  if (!st || !conn)
    return 0;
  ledger_inbox_load(tdk, sk, cookie, st);
  struct ledger_key *lk = &st->pk.conn;
  struct ledger_inbox *in = &st->inbox;

  // A memory-BIO write's id, unique per write of the process (the time of
  // its store lookups, as the TTLs count from it): tc decides it once
  // (ledger_membio_done).
  __u64 membio_id = 0;
  if (st->memory_bio)
    membio_id = ((__u64)tgid << 32) | (__u32)st->write_created_at;

  ledger_poison_apply(in, st);
  __u64 seq = in->next_seq;
  struct ledger_slot *sl = &st->slot;
  __builtin_memset(sl, 0, sizeof(*sl));
  if (st->ref_count) {
    sl->seq = seq;
    sl->created_at = st->write_created_at;
    sl->membio_id = membio_id;
    __builtin_memcpy(sl->h, conn->ghash_h, 16);
    sl->write_seq = st->anchor;
    sl->write_len = st->plaintext_len;
    if (conn->nonce_len == 0) {
      sl->version = TLS_VERSION_1_3;
      sl->nonce_len = 0;
    } else if (conn->nonce_len == 8) {
      sl->version = TLS_VERSION_1_2;
      sl->nonce_len = 8;
    } else {
      // The version is unknown (a library build with no version offset, or
      // a version read that failed): tc patches the write only if its first
      // record is exactly the write, under either layout.
      sl->version = 0;
      sl->nonce_len = TLS_NONCE_UNKNOWN;
    }
    sl->flags = 0;
    if (st->memory_bio) {
      sl->flags = LEDGER_SLOT_MEMBIO;
      if (st->anchored)
        sl->flags |= LEDGER_SLOT_ANCHORED;
      sl->frag = st->frag; // BoringSSL's: the write's records are cut by it
    }
    __u32 n = st->ref_count;
    if (n > XOR_MAX_REFS)
      n = XOR_MAX_REFS;
    sl->n_refs = n;
    for (__u32 r = 0; r < XOR_MAX_REFS; r++)
      if (r < n)
        sl->refs[r] = st->refs[r];
    st->pk.epoch = in->epoch;
    st->pk.seq = seq;
    sl->csum = ledger_pending_csum(sl, &st->pk);
    long err = bpf_map_update_elem(&ledger_pending, &st->pk, sl, BPF_NOEXIST);
    if (err) {
      // Full (-E2BIG: the node's --ledger-pending-writes), or the seq taken
      // (-EEXIST: two writers on one connection at once, which a TLS
      // library does not do). Not published; a placeholder the write cuts
      // is not published past it either. The errno is compared as 32 bits:
      // before Linux 6.4 a map's update op returns int, and a 64-bit JIT
      // calls it directly, so R0 holds -E2BIG zero-extended (0xfffffff9).
      dbg_inc((int)err == -E2BIG ? DBG_LEDGER_PENDING_FULL : DBG_LEDGER_PUBLISH_FAIL);
      ledger_poison_set(in, st);
      st->ref_count = 0;
    } else {
      in->next_seq = seq + 1;
    }
  }
  // Published, or the poison changed: the inbox, whole.
  in->csum = ledger_inbox_csum(in);
  if (bpf_map_update_elem(&ledger_inbox, lk, in, BPF_ANY)) {
    dbg_inc(DBG_LEDGER_PUBLISH_FAIL);
    // tc would never count it: not published.
    if (st->ref_count)
      bpf_map_delete_elem(&ledger_pending, &st->pk);
    return 0;
  }
  if (st->ref_count)
    dbg_inc(DBG_LEDGER_PUBLISH);
  return st->ref_count != 0;
}


// The tcp_sendmsg kprobe's own scratch for a send's records, a count's record
// lengths and what its first record is checked with (membio_count_base): tc,
// which can interrupt it, never uses it.
struct membio_walk_buf {
  struct membio_send_recs sr;
  __u32 cl[MEMBIO_BASE_RECS];
  struct tls_random_key key; // the connection's count (membio_counts), off the stack
  __u8 ks[16];   // TLS 1.3: the keystream block of the count's first record
  __u8 head[16]; // the count's first write's opening bytes
  __u32 rec_pt;  // plaintext bytes of the count's first record
  struct membio_rec_cursor cur; // membio_counted_recs' cursor, off the registers
  // Handed from membio_count_base to membio_count_keystream and
  // membio_count_pick (the kprobe calls them in turn, each one call deep).
  __u64 seq0;      // the count's first sequence number
  __u64 sealed;    // the count's records sealed (1 .. MEMBIO_BASE_RECS+)
  __u64 aead_loc;  // TLS 1.3: where the SSL's write SSLAEADContext * is
  __u32 aeskey_off, nonce_off; // TLS 1.3: its AES_KEY and fixed nonce
  __u32 wseq;      // the send's sequence number
  __u32 tls13;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct membio_walk_buf);
} membio_walk SEC(".maps");

// membio_walk_send reads the TLS records of a send of size bytes at user
// address base into membio_walk's sr: each record's offset, length (header
// included), content type and, for application data, the first 16 bytes
// after its header. It returns 0 when the send is whole records, at most
// MEMBIO_BASE_RECS, each with a TLS record header; -1 otherwise.
//
// A global function (KLOAK_GLOBAL_FN): its own stack frame, verified once.
KLOAK_GLOBAL_FN int membio_walk_send(__u64 base, __u32 size) {
  __u32 zero = 0;
  struct membio_walk_buf *w = bpf_map_lookup_elem(&membio_walk, &zero);
  if (!w)
    return -1;
  struct membio_send_recs *sr = &w->sr;
  sr->n = 0;
  __u32 off = 0;
  for (__u32 i = 0; i < MEMBIO_BASE_RECS; i++) {
    if (off >= size)
      break;
    if (off + TLS_RECORD_HDR_LEN > size)
      return -1;
    __u8 h[TLS_RECORD_HDR_LEN] = {};
    if (bpf_probe_read_user(h, sizeof(h), (void *)(base + off)) < 0)
      return -1;
    if (h[0] < 20 || h[0] > 23 || h[1] != 3)
      return -1;
    __u32 rl = TLS_RECORD_HDR_LEN + (((__u32)h[3] << 8) | h[4]);
    sr->off[i] = off;
    sr->len[i] = rl;
    sr->type[i] = h[0];
    __builtin_memset(sr->body[i], 0, 16);
    if (h[0] == 23 && rl >= TLS_RECORD_HDR_LEN + 16 && off + TLS_RECORD_HDR_LEN + 16 <= size &&
        bpf_probe_read_user(sr->body[i], 16, (void *)(base + off + TLS_RECORD_HDR_LEN)) < 0)
      return -1;
    off += rl;
    sr->n = i + 1;
  }
  return off == size ? 0 : -1;
}

// membio_count_refuse ends a count: its writes are refused from now on.
static __always_inline void membio_count_refuse(const struct tls_random_key *k, __u32 dbg) {
  struct membio_count *c = bpf_map_lookup_elem(&membio_counts, k);
  if (c)
    c->flags |= MEMBIO_CNT_BAD;
  dbg_inc(dbg);
}

// membio_count_keystream computes, for a TLS 1.3 count membio_count_base
// prepared, the keystream block of its first record (sequence number seq0)
// under the SSL's current write key (BoringSSL: the SSLAEADContext at
// *aead_loc, its AES_KEY at aeskey_off and fixed nonce, the write IV, at
// nonce_off): AES_K(IV XOR seq0 || 2), the record's first plaintext block
// XORed with its first ciphertext block, into membio_walk's ks. It returns
// 1 (TLS 1.2: nothing to compute), or 0 when the key cannot be read (or is
// not an AES one): the count is refused.
//
// A global function (KLOAK_GLOBAL_FN), called by the kprobe itself, not by
// membio_count_base: the AES rounds and the round-key read need their own
// stack frame (see bssl_recover_h), and 6.1 / 6.6 add every frame of a call
// chain against the 512-byte stack.
KLOAK_GLOBAL_FN int membio_count_keystream(void) {
  __u32 zk = 0;
  struct membio_walk_buf *w = bpf_map_lookup_elem(&membio_walk, &zk);
  if (!w)
    return 0;
  if (!w->tls13)
    return 1;
  struct aes_scratch_buf *ab = bpf_map_lookup_elem(&aes_scratch, &zk);
  if (!ab)
    return 0;
  __u64 aead = 0;
  __u32 rounds = 0;
  if (bpf_probe_read_user(&aead, sizeof(aead), (void *)w->aead_loc) < 0 || !aead ||
      bpf_probe_read_user(ab->rd_key, BSSL_AES_RDKEY_BYTES, (void *)(aead + w->aeskey_off)) < 0 ||
      bpf_probe_read_user(&rounds, sizeof(rounds),
                          (void *)(aead + w->aeskey_off + BSSL_AESKEY_ROUNDS_OFF)) < 0 ||
      bpf_probe_read_user(ab->iv, 12, (void *)(aead + w->nonce_off)) < 0)
    goto nokey;
  tls13_gcm_ctr_block(ab->iv, w->seq0, ab->blk);
  if (!aes_encrypt_rounds(ab->rd_key, rounds, ab->blk))
    goto nokey;
  __builtin_memcpy(w->ks, ab->blk, 16);
  return 1;
nokey:
  membio_count_refuse(&w->key, DBG_MEMBIO_BASE_NOKEY);
  return 0;
}

// The layouts membio_count_base tries (bpf_loop: one verification of the
// per-layout check); the send's records and the count's lengths are in
// membio_walk, looked up again in the callback.
struct membio_pick_ctx {
  __u64 seq0;
  int tls13;
  int fits;   // layouts of the count's lengths (TLS 1.2: and nonces)
  int ok;     // of them, the count's (TLS 1.3: decrypting to its first write)
  int shorts; // TLS 1.3: of them, too short to check
  int pick;   // the last that was the count's
};

// membio_layout_try checks the layout of the send in membio_walk that ends
// after the count's m-th record (membio_layout_check). A global function
// (KLOAK_GLOBAL_FN): the callback that calls it stays a few instructions
// however many times the verifier walks the loop.
KLOAK_GLOBAL_FN int membio_layout_try(__u32 m, int tls13, __u64 seq0) {
  __u32 zero = 0;
  struct membio_walk_buf *w = bpf_map_lookup_elem(&membio_walk, &zero);
  if (!w)
    return MEMBIO_LAYOUT_NONE;
  return membio_layout_check(&w->sr, w->cl, m, tls13, seq0, w->ks, w->head, w->rec_pt);
}

static int membio_pick_step(__u32 i, void *ctx) {
  struct membio_pick_ctx *pc = ctx;
  __u32 m = i + 1;
  int r = membio_layout_try(m, pc->tls13, pc->seq0);
  if (r == MEMBIO_LAYOUT_NONE)
    return 0;
  pc->fits++;
  if (r == MEMBIO_LAYOUT_SHORT)
    pc->shorts++;
  if (r != MEMBIO_LAYOUT_OK)
    return 0;
  pc->ok++;
  pc->pick = (int)m;
  return 0;
}

// membio_count_lens fills membio_walk's cl with the lengths of the first ncl
// records of the count keyed by its key (membio_counted_recs): 0, or -1.
// A global function (KLOAK_GLOBAL_FN).
KLOAK_GLOBAL_FN int membio_count_lens(__u32 ncl) {
  __u32 zero = 0;
  struct membio_walk_buf *w = bpf_map_lookup_elem(&membio_walk, &zero);
  if (!w)
    return -1;
  struct membio_count *c = bpf_map_lookup_elem(&membio_counts, &w->key);
  if (!c)
    return -1;
  return membio_counted_recs(c, ncl, w->cl, &w->cur);
}

// membio_count_base gives a counted memory-BIO connection (membio_counts)
// its place in the TLS stream: the sequence number of its first counted
// record (base_seq), read from the first send that holds records of the
// count. Run on every send, before the send's pending write is looked up:
// the first write usually has no placeholder, and the writes after it are
// placed from it.
//
// The library's write_sequence (read through the count) says how many of
// the count's records are sealed; the send holds the first of them after
// bytes the count does not know (the handshake's last flight sent with the
// first write, or, for a count that began after the connection's first
// writes or after a KeyUpdate, records of before it), and may stop short of
// the last. Each layout (the send ends after the count's m-th record) whose
// last m records have the count's lengths is a candidate, and the record it
// takes as the count's first must be it: in TLS 1.2 every record's explicit
// nonce is its sequence number; in TLS 1.3 the record's first block must
// decrypt, under the write key and the nonce of the count's first sequence
// number (membio_count_keystream), to the count's first write's opening bytes
// (membio_ks_match: a false match is 2^-64 or less). One such layout sets
// the base. Candidates of which none is the count's, or several, end the
// count (refused, counted): no write is ever placed by a guess. A send with
// no candidate holds none of the count's records: the count waits for the
// next (MEMBIO_BASE_WAITS sends at most).
//
// It takes three steps, each called by the kprobe (one call deep: 6.1 / 6.6
// add every frame of a call chain against the 512-byte stack), which hand
// on through membio_walk: membio_count_base reads the send and the count
// and returns 1 when a layout is to be chosen; membio_count_keystream (TLS
// 1.3) computes the keystream block; membio_count_pick chooses. sk and msg
// are the kprobe's struct sock * and struct msghdr *.
//
// Global functions (KLOAK_GLOBAL_FN): their own stack frames, verified once.
KLOAK_GLOBAL_FN int membio_count_base(__u64 sk_key, __u64 msg_addr, __u32 wseq, __u64 size) {
  struct msghdr *msg = (struct msghdr *)msg_addr;
  if (!sk_key || !msg || size == 0 || size > 0xffffffffULL)
    return 0;
  struct sni_state_val *ss = bpf_map_lookup_elem(&sni_state, &sk_key);
  if (!ss || !ss->hello_seen || wseq == ss->hello_seq)
    return 0; // no ClientHello seen, or the ClientHello's own send
  // The send's records, the count's key and what its first record is
  // checked with live in the kprobe's scratch, not on this frame.
  __u32 zero = 0;
  struct membio_walk_buf *w = bpf_map_lookup_elem(&membio_walk, &zero);
  if (!w)
    return 0;
  struct tls_random_key *k = &w->key;
  __builtin_memcpy(k->r, ss->client_random, TLS_RANDOM_LEN);
  struct membio_count *c = bpf_map_lookup_elem(&membio_counts, k);
  if (!c || (c->flags & (MEMBIO_CNT_BAD | MEMBIO_CNT_BASE)))
    return 0;

  __u64 now = 0, addr = c->seq_addr;
  if (bpf_probe_read_user(&now, sizeof(now), (void *)addr) < 0) {
    membio_count_refuse(k, DBG_MEMBIO_BASE_MISMATCH);
    return 0;
  }
  c = bpf_map_lookup_elem(&membio_counts, k);
  if (!c)
    return 0;
  if (now < c->seq0) {
    membio_count_refuse(k, DBG_MEMBIO_BASE_MISMATCH);
    return 0;
  }
  __u64 sealed = now - c->seq0;
  if (sealed == 0)
    return 0; // none of the count's records sealed: a send of before them
  if (sealed > c->recs + membio_recs_of(c->open_len, c->frag)) {
    // A record no counted write accounts for.
    membio_count_refuse(k, DBG_MEMBIO_BASE_MISMATCH);
    return 0;
  }
  int tls13 = !(c->flags & MEMBIO_CNT_TLS12);
  __u64 seq0 = c->seq0;

  __u64 base = 0, len = 0;
  int walked = sendmsg_first_buf(msg, &base, &len) == 0 && len >= size &&
               membio_walk_send(base, (__u32)size) == 0;
  c = bpf_map_lookup_elem(&membio_counts, k);
  if (!c)
    return 0;
  if (!walked) {
    // Not whole records kloak can read: the count's first record is not
    // found here; wait for a send that is.
    if (++c->waits > MEMBIO_BASE_WAITS)
      membio_count_refuse(k, DBG_MEMBIO_BASE_MISMATCH);
    return 0;
  }
  __u32 ncl = w->sr.n;
  if (sealed < ncl)
    ncl = (__u32)sealed;
  if (membio_count_lens(ncl) < 0) {
    membio_count_refuse(k, DBG_MEMBIO_BASE_MISMATCH);
    return 0;
  }
  w->tls13 = tls13;
  w->seq0 = seq0;
  w->sealed = sealed;
  w->wseq = wseq;
  if (tls13) {
    __u32 frag = c->frag, first = c->lens[0];
    w->aead_loc = c->aead_addr;
    w->aeskey_off = c->aead_to_aeskey;
    w->nonce_off = c->aead_to_nonce;
    __builtin_memcpy(w->head, c->head, sizeof(w->head));
    w->rec_pt = first < frag ? first : frag;
    if (!w->aeskey_off || !w->nonce_off) {
      membio_count_refuse(k, DBG_MEMBIO_BASE_NOKEY);
      return 0;
    }
  }
  return 1;
}

// membio_count_pick tries the layouts of a send membio_count_base prepared
// (its records and the count's lengths, and in TLS 1.3 the keystream block
// membio_count_keystream computed, in membio_walk) and sets the count's base
// from the one that is the count's, or refuses the count or lets it wait
// (see membio_count_base). It returns 0.
//
// A global function (KLOAK_GLOBAL_FN): its own stack frame, verified once.
KLOAK_GLOBAL_FN int membio_count_pick(void) {
  __u32 zero = 0;
  struct membio_walk_buf *w = bpf_map_lookup_elem(&membio_walk, &zero);
  if (!w)
    return 0;
  struct tls_random_key *k = &w->key;
  __u64 sealed = w->sealed;
  __u32 wseq = w->wseq;
  struct membio_pick_ctx pc = {.seq0 = w->seq0, .tls13 = (int)w->tls13, .fits = 0, .ok = 0, .shorts = 0, .pick = 0};
  __u32 layouts = membio_base_layouts(&w->sr, sealed > MEMBIO_BASE_RECS ? MEMBIO_BASE_RECS : (__u32)sealed);
  if (layouts > 0)
    bpf_loop(layouts, membio_pick_step, &pc, 0);
  int m = membio_base_decide(pc.fits, pc.ok, pc.shorts, pc.pick);
  struct membio_count *c;
  if (m == MEMBIO_BASE_WAIT) {
    c = bpf_map_lookup_elem(&membio_counts, k);
    if (c && ++c->waits > MEMBIO_BASE_WAITS)
      membio_count_refuse(k, DBG_MEMBIO_BASE_MISMATCH);
    return 0;
  }
  if (m < 0) {
    __u32 why = m == MEMBIO_BASE_AMBIGUOUS ? DBG_MEMBIO_BASE_AMBIGUOUS
                : m == MEMBIO_BASE_SHORT   ? DBG_MEMBIO_BASE_SHORT
                                           : DBG_MEMBIO_BASE_KS_MISMATCH;
    membio_count_refuse(k, why);
    return 0;
  }
  __u64 idx = (__u64)w->sr.n - (__u32)m;
  barrier_var(idx);
  if (idx >= MEMBIO_BASE_RECS)
    return 0;
  __u32 off = w->sr.off[idx];
  c = bpf_map_lookup_elem(&membio_counts, k);
  if (!c)
    return 0;
  c->base_seq = wseq + off;
  c->flags |= MEMBIO_CNT_BASE;
  return 0;
}

// membio_nonce_ok checks a TLS 1.2 memory-BIO write's first record, when
// the send at sequence number wseq (size bytes) holds its header and
// explicit nonce at anchor: the nonce must be the record's sequence number
// (BoringSSL's), seq. It returns 1 when it is, or when the send does not
// hold the record (it was placed by the count, whose base the nonces fixed).
static __attribute__((noinline)) int membio_nonce_ok(struct msghdr *msg, __u32 wseq,
                                                     __u64 size, __u32 anchor, __u64 seq) {
  if (!msg)
    return 0;
  __u32 off = anchor - wseq;
  if ((__u64)off + TLS_RECORD_HDR_LEN + 8 > size)
    return 1;
  __u64 base = 0, len = 0;
  if (sendmsg_first_buf(msg, &base, &len) < 0 || (__u64)off + TLS_RECORD_HDR_LEN + 8 > len)
    return 1;
  __u8 h[TLS_RECORD_HDR_LEN + 8] = {};
  if (bpf_probe_read_user(h, sizeof(h), (void *)(base + off)) < 0)
    return 0;
  __u64 nb = 0;
  __builtin_memcpy(&nb, &h[TLS_RECORD_HDR_LEN], sizeof(nb));
  return h[0] == 23 && __builtin_bswap64(nb) == seq;
}

// kprobe_find_h finds the GHASH key H (and the record layout) of the
// connection a write is for into new_conn (conn_state_scratch): Go's from
// its gcmAsm, else the H the libcrypto hook carried in the write's
// xor_pending entry (pk), else by walking the library's structs from
// ssl_ptr (BoringSSL's AES key schedule, OpenSSL's GCM context). 1 when
// found; 0 (counted) when not, and the write must not be published: tc
// would patch its ciphertext without the tag's key.
// Inlined: both kprobe programs that publish writes call it, and a frame
// of its own would add to their stacks' chains (bssl_recover_h's below it).
static __always_inline int kprobe_find_h(__u64 ssl_ptr, __u8 chain, __u32 tgid,
                                         struct xor_pending_key *pk,
                                         struct tls_conn_state *new_conn) {
  struct xor_pending_val *pending = bpf_map_lookup_elem(&xor_pending, pk);
  if (!pending)
    return 0;
  if (chain == CHAIN_GO_TLS) {
    // Go crypto/tls: H×2 stored at productTable offset 224 (entry 14).
    // gcmAesInit computes H = AES_K(0^128), byte-swaps, doubles in GF(2^128).
    // We read the two 64-bit words and apply GF halving to recover H.
    // Look up Go offsets by (cgroup_id, exe_inode) — see tls_binary_key
    // rationale near the map declaration.
    struct tls_binary_key gk = {};
    gk.cgroup_id = bpf_get_current_cgroup_id();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    gk.exe_inode = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
    struct go_tls_offsets *go_off = bpf_map_lookup_elem(&go_tls_offset_config, &gk);
    if (!go_off) {
#ifdef KLOAK_DEBUG
      bpf_printk("kloak [2-KPROBE-GO] H-fail: no offsets cgid=%llx ino=%llu tgid=%u",
                 gk.cgroup_id, gk.exe_inode, tgid);
#endif
      dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
      return 0;
    }

    __u64 cipher_data = 0;
    long r_cd = bpf_probe_read_user(&cipher_data, 8,
        (void *)(ssl_ptr + go_off->conn_to_cipher));
    if (r_cd < 0 || !cipher_data) {
#ifdef KLOAK_DEBUG
      bpf_printk("kloak [2-KPROBE-GO] H-fail: cipher_data r=%ld val=%llx off=%u",
                 r_cd, cipher_data, go_off->conn_to_cipher);
#endif
      dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
      return 0;
    }
    __u64 gcm_ptr = 0;
    long r_gp = bpf_probe_read_user(&gcm_ptr, 8,
        (void *)(cipher_data + go_off->aead_iface_off));
    if (r_gp < 0 || !gcm_ptr) {
#ifdef KLOAK_DEBUG
      bpf_printk("kloak [2-KPROBE-GO] H-fail: gcm_ptr r=%ld val=%llx off=%u",
                 r_gp, gcm_ptr, go_off->aead_iface_off);
#endif
      dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
      return 0;
    }

    // Read H×2 as two separate 64-bit words (arch-aware offsets from userspace).
    // h2_hi_off points to the GF "high" word (contains the GF MSB at bit 63).
    // h2_lo_off points to the GF "low" word (contains the GF LSB at bit 0).
    __u64 hi = 0, lo = 0;
    long r_hi = bpf_probe_read_user(&hi, 8, (void *)(gcm_ptr + go_off->h2_hi_off));
    long r_lo = bpf_probe_read_user(&lo, 8, (void *)(gcm_ptr + go_off->h2_lo_off));
    if (r_hi < 0 || r_lo < 0) {
#ifdef KLOAK_DEBUG
      bpf_printk("kloak [2-KPROBE-GO] H-fail: h2 read r_hi=%ld r_lo=%ld", r_hi, r_lo);
#endif
      dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
      return 0;
    }

    if (hi == 0 && lo == 0) {
#ifdef KLOAK_DEBUG
      bpf_printk("kloak [2-KPROBE-GO] H-fail: hi=0 lo=0 gcm=%llx hi_off=%u lo_off=%u",
                 gcm_ptr, go_off->h2_hi_off, go_off->h2_lo_off);
#endif
      dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
      return 0;
    }
#ifdef KLOAK_DEBUG
    bpf_printk("kloak [2-KPROBE-GO] H-ok hi=%llx lo=%llx", hi, lo);
#endif

    // Go's gcmAesInit stores H×2: V' = (V << 1) ^ (V.MSB ? poly : 0), with
    // the 128-bit value V = hi * 2^64 + lo where
    //   - AMD64: hi = XMM[64:127], lo = XMM[0:63]
    //   - ARM64: hi = D[0], lo = D[1]
    // gf128_halve_to_h undoes the doubling and emits big-endian GHASH H.
    gf128_halve_to_h(lo, hi, new_conn->ghash_h);

    new_conn->cipher_type = KLOAK_CIPHER_AES_GCM;

    // Read negotiated TLS version from Conn.vers for nonce_len determination.
    // TLS 1.3 (0x0304) has no explicit nonce; TLS 1.2 (0x0303) has 8-byte nonce.
    __u16 go_tls_ver = 0;
    if (go_off->conn_vers_off > 0)
      bpf_probe_read_user(&go_tls_ver, 2, (void *)(ssl_ptr + go_off->conn_vers_off));
    new_conn->nonce_len = (go_tls_ver >= 0x0304) ? 0 : 8;
  } else if (pending->h_valid && pending->cipher_type == KLOAK_CIPHER_AES_GCM) {
    // Libcrypto-hook hot path: H was captured at EVP_CipherInit_ex time and
    // carried through xor_pending. No chain walk needed. (h_extract already
    // looked up evp_h_cache and tls_conn_state has the same H — but we copy
    // from pending here so the kprobe doesn't depend on tls_conn_state still
    // being there for the same (tgid, ssl_ptr).)
    __builtin_memcpy(new_conn->ghash_h, pending->ghash_h, 16);
    new_conn->cipher_type = pending->cipher_type;
    new_conn->nonce_len = pending->nonce_len;
    dbg_inc(DBG_KPROBE_BRIDGE_FROM_PENDING);
  } else {
    // STRATEGY_KPROBE_WALK path (BoringSSL, statically-linked OpenSSL, or
    // OpenSSL where libcrypto attach failed / cipher_init fired before
    // kloak attached). Walk SSL → wrl → enc_ctx → algctx → H exactly as on
    // main today. This is the same code that has been shipping; no changes.
    dbg_inc(DBG_KPROBE_WALK_LEGACY);
    struct tls_binary_key bk = {};
    bk.cgroup_id = bpf_get_current_cgroup_id();
    struct task_struct *ssl_task = (struct task_struct *)bpf_get_current_task();
    bk.exe_inode = BPF_CORE_READ(ssl_task, mm, exe_file, f_inode, i_ino);
    struct tls_offsets *offsets = bpf_map_lookup_elem(&tls_offset_config, &bk);
    if (!offsets || OFFSETS_UNCALIBRATED(offsets)) {
      bk.exe_inode = 0;
      offsets = bpf_map_lookup_elem(&tls_offset_config, &bk);
      if (!offsets || OFFSETS_UNCALIBRATED(offsets)) {
#ifdef KLOAK_DEBUG
        bpf_printk("kloak [2-KPROBE] H-fail: no offsets cgid=%llx",
                   bk.cgroup_id);
#endif
        dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
        return 0;
      }
    }

    if (offsets->tls_lib == TLS_LIB_BORINGSSL) {
      // BoringSSL: recover H via the AES round-key schedule in a separate
      // BPF-to-BPF subprogram (its own stack frame — see bssl_recover_h). The
      // AES output is the raw subkey in the same byte layout the OpenSSL branch
      // produces AFTER its bswap, so no bswap here.
      dbg_inc(DBG_BSSL_REACHED);
      if (!bssl_recover_h(ssl_ptr, offsets->bssl_ssl_to_s3,
                          offsets->bssl_s3_to_aead, offsets->bssl_aead_to_aeskey,
                          new_conn->ghash_h)) {
        dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
        return 0;
      }
      dbg_inc(DBG_BSSL_H_OK);
      new_conn->cipher_type = KLOAK_CIPHER_AES_GCM;
      // The version is read at every write (not cached with H): it is what
      // ledger_publish gives tc to map the write onto its records.
      new_conn->nonce_len = bssl_nonce_len(ssl_ptr, offsets->bssl_ssl_to_s3,
                                           offsets->bssl_s3_to_version);
      return 1;
    }

    __u64 ptr = 0;
    if (offsets->wrl_to_enc_ctx > 0) {
      __u64 wrl = 0;
      if (bpf_probe_read_user(&wrl, 8, (void *)(ssl_ptr + offsets->ssl_to_wrl)) < 0 || !wrl) {
#ifdef KLOAK_DEBUG
        bpf_printk("kloak [2-KPROBE] H-fail: 4hop wrl null ssl=%llx off=%u", ssl_ptr, offsets->ssl_to_wrl);
#endif
        dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
        return 0;
      }
      if (bpf_probe_read_user(&ptr, 8, (void *)(wrl + offsets->wrl_to_enc_ctx)) < 0 || !ptr) {
#ifdef KLOAK_DEBUG
        bpf_printk("kloak [2-KPROBE] H-fail: 4hop enc_ctx null wrl=%llx off=%u", wrl, offsets->wrl_to_enc_ctx);
#endif
        dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
        return 0;
      }
    } else {
      if (bpf_probe_read_user(&ptr, 8, (void *)(ssl_ptr + offsets->ssl_to_wrl)) < 0 || !ptr) {
#ifdef KLOAK_DEBUG
        __u32 ver = 0;
        bpf_probe_read_user(&ver, 4, (void *)ssl_ptr);
        __u64 wbio = 0;
        bpf_probe_read_user(&wbio, 8, (void *)(ssl_ptr + 24));
        bpf_printk("kloak [2-KPROBE] H-fail: enc_write_ctx null ssl=%llx off=%u ver=0x%x wbio=%llx", ssl_ptr, offsets->ssl_to_wrl, ver, wbio);
#endif
        dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
        return 0;
      }
    }
    if (!ossl_enc_ctx_encrypts(ptr, offsets)) {
#ifdef KLOAK_DEBUG
      bpf_printk("kloak [2-KPROBE] H-fail: enc_ctx=%llx does not encrypt (off=%u)",
                 ptr, offsets->ossl_enc_ctx_to_encrypt);
#endif
      dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
      return 0;
    }
    if (bpf_probe_read_user(&ptr, 8, (void *)(ptr + offsets->enc_ctx_to_algctx)) < 0 || !ptr) {
#ifdef KLOAK_DEBUG
      bpf_printk("kloak [2-KPROBE] H-fail: algctx null");
#endif
      dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
      return 0;
    }
    // new_conn lives in the per-CPU conn_state_scratch map, so its ghash_h
    // doubles as ossl_read_gcm_h's scratch without touching this program's
    // stack (already close to the 512-byte limit with bssl_recover_h).
    int h_src = ossl_read_gcm_h(ptr, offsets, (__u64 *)new_conn->ghash_h);
    if (!OSSL_H_OK(h_src)) {
#ifdef KLOAK_DEBUG
      bpf_printk("kloak [2-KPROBE] H-fail: src=%d algctx=%llx off=%u",
                 h_src, ptr, offsets->algctx_to_h);
#endif
      dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
      return 0;
    }

    new_conn->cipher_type = KLOAK_CIPHER_AES_GCM;

    if (offsets->ssl_to_version != 0xFFFFFFFF) {
      __u32 ssl_ver = 0;
      bpf_probe_read_user(&ssl_ver, 4, (void *)(ssl_ptr + offsets->ssl_to_version));
      new_conn->nonce_len = (ssl_ver >= 0x0304) ? 0 : 8;
    } else {
      new_conn->nonce_len = 0xFF;
    }
  }

  return 1;
}

// kprobe_store_h records the H kprobe_find_h found in tls_conn_state, for
// the next writes of the connection (only if it changed).
static __always_inline void kprobe_store_h(__u32 tgid, __u64 ssl_ptr,
                                           struct tls_conn_state *new_conn) {
  struct tls_conn_key ck = {};
  ck.tgid = tgid;
  ck.ssl_ptr = ssl_ptr;
  struct tls_conn_state *existing = bpf_map_lookup_elem(&tls_conn_state, &ck);
  if (!existing ||
      ((__u64 *)existing->ghash_h)[0] != ((__u64 *)new_conn->ghash_h)[0] ||
      ((__u64 *)existing->ghash_h)[1] != ((__u64 *)new_conn->ghash_h)[1]) {
    bpf_map_update_elem(&tls_conn_state, &ck, new_conn, BPF_ANY);
  }
}

// kprobe/tcp_sendmsg — publish a write's references to the tc ledger.
//
// SSL_write → encrypt → write()/send() → tcp_sendmsg (this kprobe) → kernel TCP
//
// The uprobe stages a write's references in xor_pending[(tgid, socket)]
// (xor_pending_key). This kprobe takes its own socket's, checks them against
// the socket the write leaves on (socket_filter_refs), finds the
// connection's GHASH key H, and publishes them, anchored at the
// socket's write_seq, in a slot of ledger_inbox[(dst_ip, src_port, dst_port,
// cgroup_id)], where tc finds them by packet headers (ledger_publish).
// -----------------------------------------------------------------------------

// membio_place places a memory-BIO write in its socket's TLS stream (see
// bpf_kprobe_membio_publish) and records the place in kprobe_stage: 1
// placed; 0 never placed (counted: the write is dropped);
// MEMBIO_PLACE_WAIT not yet (its count has no base yet: the send of its
// connection's first counted record gives one). Out of line, so its locals
// are not on the kprobe's frame (6.1 / 6.6 add every frame of a call chain
// against the 512-byte stack); global, so the verifier checks it once (see
// socket_filter_refs).
#define MEMBIO_PLACE_WAIT 2
__attribute__((noinline)) int membio_place(__u64 sk_key, __u64 msg_key,
                                           struct xor_pending_key *pk_arg, __u32 wseq,
                                           __u64 size) {
  void *sk = (void *)sk_key;
  struct msghdr *msg = (struct msghdr *)msg_key;
  if (!sk || !pk_arg)
    return 0;
  struct xor_pending_key k = *pk_arg; // a map key on the stack
  struct xor_pending_key *pk = &k;
  __u32 zero = 0;
  struct xor_pending_val *pending = bpf_map_lookup_elem(&xor_pending, pk);
  if (!pending)
    return 0;
  __u32 anchor = wseq;
  __u16 frag = pending->frag;
  __u8 bind = pending->membio_bind;
  __u32 written = (__u32)pending->bio_written;
  __u64 wseq_rec = pending->membio_seq;
  if (!(bind & MEMBIO_BIND_RANDOM) ||
      !(bind & (MEMBIO_BIND_WRITTEN | MEMBIO_BIND_COUNTED))) {
    dbg_inc(DBG_MEMBIO_UNPLACED);
    return 0;
  }
  {
    __u64 sk_key = (__u64)sk;
    struct sni_state_val *ss = bpf_map_lookup_elem(&sni_state, &sk_key);
    if (!ss || !ss->hello_seen) {
      dbg_inc(DBG_MEMBIO_NO_HELLO);
      return 0;
    }
    pending = bpf_map_lookup_elem(&xor_pending, pk);
    if (!pending)
      return 0;
    if (!tls_random_eq(ss->client_random, pending->client_random)) {
      dbg_inc(DBG_MEMBIO_OTHER_CONN);
      return 0;
    }
    if (bind & MEMBIO_BIND_COUNTED) {
      // The count's place, if it still holds: a count that disagreed with
      // the library's since the write was placed may have placed it wrong.
      struct tls_random_key ck;
      __builtin_memcpy(ck.r, ss->client_random, TLS_RANDOM_LEN);
      struct membio_count *c = bpf_map_lookup_elem(&membio_counts, &ck);
      if (!c || (c->flags & MEMBIO_CNT_BAD)) {
        dbg_inc(DBG_MEMBIO_UNPLACED);
        return 0;
      }
      if (!(c->flags & MEMBIO_CNT_BASE))
        return MEMBIO_PLACE_WAIT;
      anchor = c->base_seq + written;
      int tls12 = c->flags & MEMBIO_CNT_TLS12;
      // The write's records come after the bytes queued before this send;
      // a place before them is a stream kloak cannot map: not published.
      if (ledger_seq_before(anchor, wseq)) {
        dbg_inc(DBG_MEMBIO_ANCHOR_SENT);
        return 0;
      }
      // TLS 1.2: the record at the place carries the sequence number the
      // count gives it, or the count is not the library's.
      if (tls12 && !membio_nonce_ok(msg, wseq, size, anchor, wseq_rec)) {
        membio_count_refuse(&ck, DBG_MEMBIO_NONCE_MISMATCH);
        return 0;
      }
    } else {
      anchor = ss->hello_seq + written;
    }
    // The write's records come after the bytes queued before this send;
    // a place before them is a stream kloak cannot map (the BIO is not
    // the connection's alone, or not the one its ClientHello went
    // through): not published.
    if (ledger_seq_before(anchor, wseq)) {
      dbg_inc(DBG_MEMBIO_ANCHOR_SENT);
      return 0;
    }
  }
  struct kprobe_stage_buf *st = bpf_map_lookup_elem(&kprobe_stage, &zero);
  if (!st)
    return 0;
  st->anchor = anchor;
  st->anchored = 1;
  st->frag = frag;
  return 1;
}

// tcp_sendmsg_args reads tcp_sendmsg(struct sock *sk, struct msghdr *msg,
// size_t size)'s arguments from a kprobe's registers: 0 when sk is NULL.
static __always_inline int tcp_sendmsg_args(void *ctx, void **sk, struct msghdr **msg,
                                            __u64 *size) {
#if defined(bpf_target_x86)
  bpf_probe_read_kernel(sk, sizeof(void *), (char *)ctx + 112);   // RDI
  bpf_probe_read_kernel(msg, sizeof(*msg), (char *)ctx + 104);    // RSI
  bpf_probe_read_kernel(size, sizeof(*size), (char *)ctx + 96);   // RDX
#elif defined(bpf_target_arm64)
  bpf_probe_read_kernel(sk, sizeof(void *), (char *)ctx + 0);     // X0
  bpf_probe_read_kernel(msg, sizeof(*msg), (char *)ctx + 8);      // X1
  bpf_probe_read_kernel(size, sizeof(*size), (char *)ctx + 16);   // X2
#else
  return 0;
#endif
  return *sk != NULL;
}

// sendmsg_dest_key is the connection a send is for, as tc sees it:
// (dst_ip, src_port, cgroup_id); ledger_publish adds the destination port.
// dst_ip is the socket's destination, IPv6 or IPv4-mapped; src_port tells
// the container's connections to one address apart; cgroup_id isolates
// containers.
static __always_inline void sendmsg_dest_key(void *sk, struct tc_dest_key *tdk) {
  __u16 src_port_h = 0; // struct sock → __sk_common.skc_num (host byte order)
  bpf_probe_read_kernel(&src_port_h, sizeof(src_port_h),
                        (void *)sk + offsetof(struct sock, __sk_common.skc_num));
  sock_dst_addr((struct sock *)sk, tdk->dst_ip);
  tdk->src_port = __bpf_htons(src_port_h);
  tdk->cgroup_id = bpf_get_current_cgroup_id();
}

SEC("kprobe/tcp_sendmsg")
int bpf_kprobe_tcp_sendmsg(void *ctx) {
  __u64 pid_tgid = bpf_get_current_pid_tgid();
  __u32 tgid = (__u32)(pid_tgid >> 32);

  // tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size)
  void *sk = NULL;
  struct msghdr *msg = NULL;
  __u64 size = 0;
  if (!tcp_sendmsg_args(ctx, &sk, &msg, &size))
    return 0;

  {
    __u32 seq0 = 0;
    BPF_CORE_READ_INTO(&seq0, (struct tcp_sock *)sk, write_seq);
    if (membio_count_base((__u64)sk, (__u64)msg, seq0, size) && membio_count_keystream())
      membio_count_pick();
  }

  // This socket's pending write, else its connection's memory-BIO write,
  // else one whose socket the uprobe did not know (see xor_pending_key). A Go write's is its
  // goroutine's: the one that called Write is the one that sends it
  // (go_user_g), and another goroutine's send on the Conn (its own write, a
  // KeyUpdate or an alert) does not take it.
  __u64 g = go_user_g();
  struct xor_pending_key pk = {};
  pk.tgid = tgid;
  pk.sk = (__u64)sk;
  pk.g = g;
  struct xor_pending_val *pending = g ? bpf_map_lookup_elem(&xor_pending, &pk) : NULL;
  if (!pending) {
    pk.g = 0;
    pending = bpf_map_lookup_elem(&xor_pending, &pk);
  }
  if (!pending && g) {
    pk.sk = 0;
    pk.g = g;
    pending = bpf_map_lookup_elem(&xor_pending, &pk);
  }
  // The memory-BIO writes of the connection whose first ClientHello this
  // socket sent (its random names their connection, xor_pending_key) are
  // published by bpf_kprobe_membio_publish, each in its own slot.
  if (!pending) {
    __u64 sk_key = (__u64)sk;
    struct sni_state_val *ss = bpf_map_lookup_elem(&sni_state, &sk_key);
    if (ss && ss->hello_seen) {
      struct membio_queue_key qk = {};
      qk.tgid = tgid;
      qk.conn = membio_conn_id(ss->client_random);
      struct membio_queue_val *q = qk.conn ? bpf_map_lookup_elem(&membio_queue, &qk) : NULL;
      if (q && q->head != q->tail)
        bpf_tail_call(ctx, &prog_array, PROG_KPROBE_MEMBIO);
    }
    pk.sk = 0;
    pk.g = 0;
    pending = bpf_map_lookup_elem(&xor_pending, &pk);
  }
  if (!pending || pending->ref_count == 0) {
    dbg_inc(DBG_KPROBE_BRIDGE_NO_ENTRY);
    return 0;
  }

  // The socket closed since the uprobe resolved it, and this one has its
  // address: the references are not this connection's. A cookie the socket
  // did not have yet at the uprobe (0) proves nothing either way.
  if (pk.sk && pending->sk_cookie &&
      BPF_CORE_READ((struct sock *)sk, __sk_common.skc_cookie.counter) != pending->sk_cookie) {
    dbg_inc(DBG_XOR_PENDING_STALE_SOCK);
    bpf_map_delete_elem(&xor_pending, &pk);
    return 0;
  }

#ifdef KLOAK_DEBUG
  bpf_printk("kloak [2-KPROBE] FOUND xor_pending tgid=%u sk=%llx refs=%u",
             tgid, pk.sk, pending->ref_count);
#endif

  struct tc_dest_key tdk = {};
  sendmsg_dest_key(sk, &tdk);

  // Save values from xor_pending before helper calls invalidate the pointer.
  __u32 zero = 0;

  pending = bpf_map_lookup_elem(&xor_pending, &pk);
  if (!pending) return 0;

  __u64 ssl_ptr = pending->ssl_ptr;
  __u32 plaintext_len = pending->plaintext_len;
  __u8 chain = pending->chain_type;

  // Filter the references first: a write none of whose references may
  // leave on this socket must not reach the H extraction below, which stores
  // the connection's H in tls_conn_state for the next writes with this
  // ssl_ptr (an SSL object reused by a later connection would inherit it).
  struct kprobe_stage_buf *st = bpf_map_lookup_elem(&kprobe_stage, &zero);
  if (!st) return 0;

  pending = bpf_map_lookup_elem(&xor_pending, &pk);
  if (!pending) return 0;

  // Read TCP write_seq to identify the exact segment in tc_egress.
  // tcp_sendmsg appends data starting at write_seq. The tc_egress program
  // checks that tcp->seq falls within this range before patching.
  // Use BPF_CORE_READ for kernel version portability (tcp_sock layout varies).
  __u32 wseq = 0;
  BPF_CORE_READ_INTO(&wseq, (struct tcp_sock *)sk, write_seq);

  st->anchor = wseq;
  st->anchored = 0;
  st->frag = 0;

  // The inbox is not reset here: it is copied over in ledger_publish.
  st->plaintext_len = plaintext_len;
  st->write_created_at = pending->created_at;
  st->memory_bio = 0;
  st->ref_count = pending->ref_count;
  if (st->ref_count > XOR_MAX_REFS)
    st->ref_count = XOR_MAX_REFS;
  for (__u32 r = 0; r < XOR_MAX_REFS; r++)
    st->refs[r] = pending->refs[r];

  // SNI and host / IP / port check: keep only the references whose secret
  // may leave on this socket.
  if (socket_filter_refs((__u64)sk, 0) == 0) {
    bpf_map_delete_elem(&xor_pending, &pk);
    return 0;
  }
  st = bpf_map_lookup_elem(&kprobe_stage, &zero);
  if (!st) return 0;

  pending = bpf_map_lookup_elem(&xor_pending, &pk);
  if (!pending) return 0;

  // Extract H before publishing the write. If H extraction fails, the write
  // must not be published: tc would patch the ciphertext without being able
  // to recompute the GHASH tag, causing "bad record MAC".
  // new_conn lives in a per-CPU scratch map, not on the stack — see
  // conn_state_scratch. BPF programs run with preemption disabled, so the
  // per-CPU slot cannot be re-entered while this kprobe is executing.
  struct tls_conn_state *new_conn = bpf_map_lookup_elem(&conn_state_scratch, &zero);
  if (!new_conn) return 0;
  __builtin_memset(new_conn, 0, sizeof(*new_conn));
  if (!kprobe_find_h(ssl_ptr, chain, tgid, &pk, new_conn)) {
    // A send that could hold the write's first record (in either layout)
    // is the write's: it goes out as written, and a placeholder it cuts
    // poisons the connection (ledger_poison_drop). A later send would
    // anchor it at its own write_seq, not the write's. A smaller one is
    // left as below.
    if (tls_send_holds_first_record(size, TLS_NONCE_UNKNOWN, plaintext_len)) {
      ledger_poison_drop(&tdk, (__u64)sk, DBG_LEDGER_POISON_NO_H);
      bpf_map_delete_elem(&xor_pending, &pk);
    }
    return 0;
  }

  // A send too small for the write's first record carries something the
  // library writes ahead of it (OpenSSL's KeyUpdate): the write is left
  // for the next send, which carries its record.
  if (!tls_send_holds_first_record(size, new_conn->nonce_len, plaintext_len)) {
    dbg_inc(DBG_KPROBE_SEND_TOO_SMALL);
    return 0;
  }

  // H extraction succeeded — store connection state (only if H changed).
  kprobe_store_h(tgid, ssl_ptr, new_conn);

  // Publish the write for the tc ledger: every reference, H of this write,
  // write_seq anchor; then delete it: the first send is the write's
  // (SSL_write → tcp_sendmsg is synchronous).
  dbg_inc(DBG_KPROBE_BRIDGE);
  ledger_publish(&tdk, (__u64)sk, tgid);
#ifdef KLOAK_DEBUG
  bpf_printk("kloak [2-KPROBE] sport=%u cg=%x", __bpf_ntohs(tdk.src_port), (__u32)tdk.cgroup_id);
#endif
  bpf_map_delete_elem(&xor_pending, &pk);
  return 0;
}

// The memory-BIO writes one send may publish (bpf_kprobe_membio_publish),
// the loop's state, on the program's stack.
struct membio_publish_loop {
  void *sk;
  struct msghdr *msg;
  __u64 size;
  __u64 conn;            // the connection (membio_conn_id)
  struct tc_dest_key tdk;
  __u32 tgid;
  __u32 wseq;            // the socket's write_seq: this send's first byte
  __u32 head;            // the next queued write
  __u32 tail;            // the queue's tail, as the send found it
  __u8 h[16];            // the connection's H, found once per send (kprobe_find_h)
  __u8 h_ok;
  __u8 nonce_len;
  __u8 cipher_type;
};

// membio_poison_drop stages the connection's queued write idx (all its
// references) for ledger_poison_drop. Global, so the verifier checks it
// once, not once per pass over membio_publish_step (bpf_loop).
__attribute__((noinline)) int membio_poison_drop(struct membio_publish_loop *lc, __u32 idx,
                                                 int reason) {
  if (!lc)
    return 0;
  struct xor_pending_key pk = {};
  pk.tgid = lc->tgid;
  pk.idx = idx;
  pk.conn = lc->conn;
  __u32 zero = 0;
  struct kprobe_stage_buf *st = bpf_map_lookup_elem(&kprobe_stage, &zero);
  struct xor_pending_val *pending = bpf_map_lookup_elem(&xor_pending, &pk);
  if (!st || !pending)
    return 0;
  st->plaintext_len = pending->plaintext_len;
  st->ref_count = pending->ref_count;
  if (st->ref_count > XOR_MAX_REFS)
    st->ref_count = XOR_MAX_REFS;
  for (__u32 r = 0; r < XOR_MAX_REFS; r++)
    st->refs[r] = pending->refs[r];
  return ledger_poison_drop(&lc->tdk, (__u64)lc->sk, reason);
}

// membio_publish_step publishes the connection's next queued write in its
// own slot (ledger_publish) and drops it from the queue; a write never
// placed (counted) or refused on this socket is dropped too: its
// placeholders go out as written. It stops at a write not placed yet
// (MEMBIO_PLACE_WAIT): the queue is the order the library wrote them, so
// the ones after it wait too.
static long membio_publish_step(__u64 i, void *data) {
  struct membio_publish_loop *lc = data;
  if (lc->head == lc->tail)
    return 1;
  struct xor_pending_key pk = {};
  pk.tgid = lc->tgid;
  pk.idx = lc->head;
  pk.conn = lc->conn;
  struct xor_pending_val *pending = bpf_map_lookup_elem(&xor_pending, &pk);
  if (!pending) { // evicted, or swept
    lc->head++;
    return 0;
  }
  // A write no send took within XOR_PENDING_TTL_NS (the encrypt→send gap
  // is typically < 10 ms) went out as written.
  // A write dropped for a reason (poison != 0) poisons the connection if
  // it cuts a placeholder (membio_poison_drop).
  int poison = 0;
  if (tc_entry_expired(bpf_ktime_get_ns(), pending->created_at, XOR_PENDING_TTL_NS)) {
    dbg_inc(DBG_XOR_PENDING_EXPIRED);
    poison = DBG_LEDGER_POISON_EXPIRED;
    goto drop;
  }
  int placed = membio_place((__u64)lc->sk, (__u64)lc->msg, &pk, lc->wseq, lc->size);
  if (placed == MEMBIO_PLACE_WAIT)
    return 1;
  if (placed != 1) {
    poison = DBG_LEDGER_POISON_UNPLACED;
    goto drop;
  }

  __u32 zero = 0;
  struct kprobe_stage_buf *st = bpf_map_lookup_elem(&kprobe_stage, &zero);
  pending = bpf_map_lookup_elem(&xor_pending, &pk);
  if (!st || !pending)
    goto drop;
  st->plaintext_len = pending->plaintext_len;
  st->write_created_at = pending->created_at;
  st->memory_bio = 1;
  st->ref_count = pending->ref_count;
  if (st->ref_count > XOR_MAX_REFS)
    st->ref_count = XOR_MAX_REFS;
  for (__u32 r = 0; r < XOR_MAX_REFS; r++)
    st->refs[r] = pending->refs[r];
  // Its socket is the write's own (its ClientHello's): a reference
  // refused here is refused for good, and so is the rest of its
  // placeholder in a later write (the same secret, the same socket).
  if (socket_filter_refs((__u64)lc->sk, 1) == 0)
    goto drop;
  // H: the write's own, which the libcrypto hook carried (keys can change
  // between two writes), else the connection's, found for this send.
  struct tls_conn_state *new_conn = bpf_map_lookup_elem(&conn_state_scratch, &zero);
  pending = bpf_map_lookup_elem(&xor_pending, &pk);
  if (!new_conn || !pending)
    goto drop;
  if (pending->h_valid && pending->cipher_type == KLOAK_CIPHER_AES_GCM) {
    __builtin_memcpy(new_conn->ghash_h, pending->ghash_h, 16);
    new_conn->cipher_type = pending->cipher_type;
    new_conn->nonce_len = pending->nonce_len;
  } else if (lc->h_ok) {
    __builtin_memcpy(new_conn->ghash_h, lc->h, 16);
    new_conn->cipher_type = lc->cipher_type;
    new_conn->nonce_len = lc->nonce_len;
  } else {
    dbg_inc(DBG_KPROBE_BRIDGE_H_FAIL);
    poison = DBG_LEDGER_POISON_NO_H;
    goto drop;
  }
  dbg_inc(DBG_KPROBE_BRIDGE);
  ledger_publish(&lc->tdk, (__u64)lc->sk, lc->tgid);
drop:
  if (poison)
    membio_poison_drop(lc, pk.idx, poison);
  bpf_map_delete_elem(&xor_pending, &pk);
  lc->head++;
  return 0;
}

// membio_send_h finds the H of a send's connection into lc, from its first
// queued write (one SSL: the writes of a connection share it), once for
// every write of the send. Global, so the verifier checks it once on its
// own and the send's writes (bpf_loop) once after it, not once per path
// through the H walk.
__attribute__((noinline)) int membio_send_h(struct membio_publish_loop *lc) {
  if (!lc)
    return 0;
  struct xor_pending_key hk = {};
  hk.tgid = lc->tgid;
  hk.idx = lc->head;
  hk.conn = lc->conn;
  __u32 zero = 0;
  struct xor_pending_val *pending = bpf_map_lookup_elem(&xor_pending, &hk);
  struct tls_conn_state *new_conn = bpf_map_lookup_elem(&conn_state_scratch, &zero);
  if (!pending || !new_conn)
    return 0;
  __u64 ssl_ptr = pending->ssl_ptr;
  __builtin_memset(new_conn, 0, sizeof(*new_conn));
  if (!kprobe_find_h(ssl_ptr, pending->chain_type, hk.tgid, &hk, new_conn))
    return 0;
  __builtin_memcpy(lc->h, new_conn->ghash_h, 16);
  lc->nonce_len = new_conn->nonce_len;
  lc->cipher_type = new_conn->cipher_type;
  lc->h_ok = 1;
  kprobe_store_h(hk.tgid, ssl_ptr, new_conn);
  return 1;
}

// The tcp_sendmsg kprobe's memory-BIO writes (prog_array PROG_KPROBE_MEMBIO,
// tail-called by bpf_kprobe_tcp_sendmsg for a send whose connection has
// writes queued, membio_queue): every write of the connection this send
// carries, in the order the library wrote them, each published in its own
// ledger slot at its exact place in the socket's TLS stream (membio_place:
// OpenSSL's, the ClientHello's sequence number plus the bytes the SSL wrote
// to its BIO before it; BoringSSL's, the sequence number of its
// connection's first counted record plus the ciphertext counted before it).
// An application may encrypt several writes before one send (Bun cuts a
// request into 16 KiB writes; Node corks), or one write may leave over
// several sends: its slot is anchored at its own first record, which tc
// follows the stream to, so a write whose records come after this send is
// published now. A write with no exact place (a count that
// disagreed with the library's) is not published: its placeholders go out
// as written, never patched into another write's record of the same length.
SEC("kprobe/tcp_sendmsg")
int bpf_kprobe_membio_publish(void *ctx) {
  struct membio_publish_loop lc = {};
  if (!tcp_sendmsg_args(ctx, &lc.sk, &lc.msg, &lc.size))
    return 0;
  lc.tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  __u64 sk_key = (__u64)lc.sk;
  struct sni_state_val *ss = bpf_map_lookup_elem(&sni_state, &sk_key);
  if (!ss || !ss->hello_seen)
    return 0;
  lc.conn = membio_conn_id(ss->client_random);
  struct membio_queue_key qk = {};
  qk.tgid = lc.tgid;
  qk.conn = lc.conn;
  struct membio_queue_val *q = bpf_map_lookup_elem(&membio_queue, &qk);
  if (!lc.conn || !q)
    return 0;
  lc.head = q->head;
  lc.tail = q->tail;
  if (lc.head == lc.tail)
    return 0;
  // Through a local: inside BPF_CORE_READ_INTO, lc.sk would be a CO-RE
  // access of lc's own struct, which the kernel's BTF does not have.
  void *sk = lc.sk;
  __u32 wseq = 0;
  BPF_CORE_READ_INTO(&wseq, (struct tcp_sock *)sk, write_seq);
  lc.wseq = wseq;
  sendmsg_dest_key(sk, &lc.tdk);
  membio_send_h(&lc);
  bpf_loop(MEMBIO_QUEUE_MAX, membio_publish_step, &lc, 0);
  // The uprobe moves only tail, and a send of the connection only head.
  q = bpf_map_lookup_elem(&membio_queue, &qk);
  if (q && (__s32)(lc.head - q->head) > 0)
    q->head = lc.head;
  return 0;
}

// -----------------------------------------------------------------------------
// Go crypto/tls.(*Conn).Write uprobe
//
// Go register ABI (1.17+):
//   x86_64: RAX=receiver, RBX=data, RCX=len  (pt_regs offsets: bx=40, cx=88)
//   ARM64:  R0=receiver,  R1=data,  R2=len    (pt_regs: regs[1], regs[2])
//
// Go doesn't call SSL_set_tlsext_host_name.
// -----------------------------------------------------------------------------

SEC("uprobe/go_tls_write")
int bpf_uprobe_go_tls_write(void *ctx) {
  // No cgroup filter — Go uprobes use PID-scoped attachment because
  // Go binaries are statically linked (unique per container).

  void *conn_ptr; // *tls.Conn receiver — used as connection ID and for H extraction
  void *data_ptr;
  __u64 data_len;

#if defined(bpf_target_x86)
  // x86_64 Go register ABI: RAX=receiver, RBX=data, RCX=len
  // pt_regs offsets: rax=80, rbx=40, rcx=88
  bpf_probe_read_kernel(&conn_ptr, sizeof(void *), (char *)ctx + 80);
  bpf_probe_read_kernel(&data_ptr, sizeof(void *), (char *)ctx + 40);
  bpf_probe_read_kernel(&data_len, sizeof(__u64), (char *)ctx + 88);
#elif defined(bpf_target_arm64)
  // ARM64 Go register ABI: R0=receiver, R1=data, R2=len
  // user_pt_regs offsets: regs[0]=0, regs[1]=8, regs[2]=16
  bpf_probe_read_kernel(&conn_ptr, sizeof(void *), (char *)ctx + 0);
  bpf_probe_read_kernel(&data_ptr, sizeof(void *), (char *)ctx + 8);
  bpf_probe_read_kernel(&data_len, sizeof(__u64), (char *)ctx + 16);
#else
  return 0;
#endif

#ifdef KLOAK_DEBUG
  __u32 pid = bpf_get_current_pid_tgid();
  bpf_printk("kloak go_tls: conn=%llx ptr=%llx len=%llu pid=%d",
             (__u64)conn_ptr, (__u64)data_ptr, data_len, pid);
#endif

  if (!data_ptr || data_len == 0)
    return 0;

  struct scratch_buf *scratch_data = bpf_task_storage_get(
      &scratch, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (!scratch_data)
    return 0;
  struct uprobe_chain *ch = uprobe_chain_get(BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (!ch) {
    dbg_inc(DBG_XOR_CHAIN_UNAVAILABLE);
    return 0;
  }

  __u32 read_len = data_len;
  if (read_len > MAX_DATA_SIZE)
    read_len = MAX_DATA_SIZE;

  long ret __attribute__((unused)) =
      bpf_probe_read_user(scratch_data->data, read_len, data_ptr);
#ifdef KLOAK_DEBUG
  bpf_printk("kloak go_tls: read_user ret=%ld read_len=%u first4=%.4s", ret,
             read_len, scratch_data->data);
#endif

  scratch_data->read_len = read_len;
  ch->user_data_ptr = (__u64)data_ptr;
  ch->total_data_len = (__u32)data_len;

  // crypto/tls writes each record to its net.Conn within Write, so the
  // record leaves on the next tcp_sendmsg, as with a socket BIO; bpf_xor_path
  // finds the net.Conn's socket (go_conn_sock).
  ch->memory_bio = 0;
  ch->bio_fd = 0;

  // Pre-scan for kl:: prefix and tail-call to xor_path.
  // Same flow as SSL_write — the downstream pipeline is generic.
  dbg_inc(DBG_XOR_CONN_CHECK);
  ch->ssl_ptr = (__u64)conn_ptr; // reuse ssl_ptr field as connection ID
  ch->chain_type = CHAIN_GO_TLS;
  ch->go_g = go_g_of(ctx); // the goroutine whose send takes the write (xor_pending_key)

  // An unbound write of this goroutine on another Conn, not sent yet: this
  // Write is the one its records go through (TLS in TLS: the inner Conn's
  // net.Conn is this Conn), so they never leave on the socket as written.
  // Dropped (see xor_pending_key), before this write's own staging. The
  // kprobe deletes a Go write's entry when it publishes it, so the one found
  // was not sent. A placeholder it cut ends with it (xor_cont_end_of): the
  // rest in the inner Conn's next write is not patched alone.
  {
    struct xor_pending_key nk = {};
    nk.tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    nk.g = ch->go_g;
    struct xor_pending_val *nested = nk.g ? bpf_map_lookup_elem(&xor_pending, &nk) : NULL;
    if (nested && nested->chain_type == CHAIN_GO_TLS && nested->ssl_ptr != (__u64)conn_ptr) {
      __u64 inner = nested->ssl_ptr;
      __u64 at = nested->created_at;
      dbg_inc(DBG_XOR_CONN_NESTED);
      bpf_map_delete_elem(&xor_pending, &nk);
      xor_cont_end_of(nk.tgid, inner, at);
    }
    ch = uprobe_chain_get(0);
    if (!ch)
      return 0;
  }
  ch->h_fresh = 0;
  prescan_start(ch);

  // H extraction is deferred to the tcp_sendmsg kprobe (same as OpenSSL).
  bpf_tail_call(ctx, &prog_array, 1);

  return 0;
}

// -----------------------------------------------------------------------------
// OpenSSL/BoringSSL SSL_write uprobe
//
// C calling convention:  SSL_write(SSL *ssl, const void *buf, int num)
//   x86_64: RDI=ssl, RSI=buf, RDX=num  (pt_regs offsets: di=112, si=104, dx=96)
//   ARM64:  X0=ssl,  X1=buf,  X2=num   (pt_regs: regs[0]=0, regs[1]=8, regs[2]=16)
// -----------------------------------------------------------------------------

SEC("uprobe/ssl_write")
int bpf_uprobe_ssl_write(void *ctx) {
  // Filter by cgroup: only intercept processes in tracked containers.
  __u64 cgroup_id = bpf_get_current_cgroup_id();
  if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
    return 0;

  void *ssl_ptr;
  void *data_ptr;
  int num;

#if defined(bpf_target_x86)
  // x86_64 C ABI: RDI=ssl, RSI=buf, RDX=num
  bpf_probe_read_kernel(&ssl_ptr, sizeof(void *), (char *)ctx + 112);
  bpf_probe_read_kernel(&data_ptr, sizeof(void *), (char *)ctx + 104);
  bpf_probe_read_kernel(&num, sizeof(int), (char *)ctx + 96);
#elif defined(bpf_target_arm64)
  // ARM64 C ABI: X0=ssl, X1=buf, X2=num
  bpf_probe_read_kernel(&ssl_ptr, sizeof(void *), (char *)ctx + 0);
  bpf_probe_read_kernel(&data_ptr, sizeof(void *), (char *)ctx + 8);
  bpf_probe_read_kernel(&num, sizeof(int), (char *)ctx + 16);
#else
  return 0;
#endif

  // Skip server-mode SSL connections. Server sockets are created via accept(),
  // which never populates conn_ip_map (only connect() does via tp_exit_connect).
  // Without this check, the H extraction path runs against server-mode SSL*
  // objects whose internal layout differs from client-mode, producing garbage
  // GHASH keys that corrupt outbound TLS authentication tags ("bad record MAC").
  //
  // If ssl_read_fd fails (returns 0), we cannot determine client vs server mode,
  // so we fall through and let the existing logic handle it. We only bail when
  // we have a valid fd that is positively NOT in conn_ip_map (server-mode).
  __u32 bio_fd = ssl_read_fd((__u64)ssl_ptr);
  if (bio_fd != 0 && bio_fd != BIO_NUM_MEM) {
    __u32 cur_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct conn_ip_key cik = {};
    cik.tgid = cur_tgid;
    cik.fd = bio_fd;
    if (!bpf_map_lookup_elem(&conn_ip_map, &cik))
      return 0;  // server-mode: fd exists but not from connect()
  }

#ifdef KLOAK_DEBUG
  __u32 pid = bpf_get_current_pid_tgid();
  bpf_printk("kloak ssl: ssl=%llx ptr=%llx num=%d pid=%d", (__u64)ssl_ptr,
             (__u64)data_ptr, num, pid);
#endif

  if (!data_ptr || num <= 0)
    return 0;

  struct scratch_buf *scratch_data = bpf_task_storage_get(
      &scratch, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (!scratch_data)
    return 0;
  struct uprobe_chain *ch = uprobe_chain_get(BPF_LOCAL_STORAGE_GET_F_CREATE);
  if (!ch) {
    dbg_inc(DBG_XOR_CHAIN_UNAVAILABLE);
    return 0;
  }

  __u32 read_len = num;
  if (read_len > MAX_DATA_SIZE)
    read_len = MAX_DATA_SIZE;

  long ret __attribute__((unused)) =
      bpf_probe_read_user(scratch_data->data, read_len, data_ptr);
#ifdef KLOAK_DEBUG
  bpf_printk("kloak ssl: read_user ret=%ld len=%u first4=%.4s", ret, read_len,
             scratch_data->data);
#endif

  scratch_data->read_len = read_len;
  ch->user_data_ptr = (__u64)data_ptr;
  ch->total_data_len = (__u32)num;

  // A socket BIO holds the connection's fd (a client socket, checked above):
  // bpf_xor_path resolves it to the socket the write's references are for
  // (xor_pending_key). A memory BIO holds none: 0 in Node.js's and Bun's,
  // -1 in OpenSSL's BIO_s_mem (Python's ssl.MemoryBIO: asyncio). Neither
  // can be told client from server here: the kprobe publishes a memory-BIO
  // write only on the socket whose ClientHello carried its SSL's random,
  // which a server's socket never sent.
  ch->memory_bio = bio_fd == 0 || bio_fd == BIO_NUM_MEM;
  ch->bio_fd = bio_fd;
  ch->ssl_ptr = (__u64)ssl_ptr;

  // Every memory-BIO write counts in its connection's record count, the
  // writes with no placeholder too (membio_count_entry).
  membio_count_entry(ch);
  ch = uprobe_chain_get(0);
  if (!ch)
    return 0;

  // Pre-scan for kl:: prefix BEFORE conn_state check, so both
  // h_extract and xor_path have the match positions in the thread's chain.
  dbg_inc(DBG_XOR_CONN_CHECK);
  ch->ssl_ptr = (__u64)ssl_ptr;
  ch->chain_type = 0; // OpenSSL/BoringSSL
  ch->h_fresh = 0;

  // Scan the FULL SSL_write buffer for placeholders (prescan_step): only
  // those verified against the store take a match slot. Match positions are
  // global offsets relative to the SSL_write buffer start.
  prescan_start(ch);

  // Route by the binary's H-extraction strategy. STRATEGY_LIBCRYPTO_HOOK
  // (set by the controller when EVP_CipherInit_ex hooks attached for this
  // binary's libcrypto) goes through h_extract → cache lookup → xor_path.
  // STRATEGY_KPROBE_WALK (default — BoringSSL, statically-linked, or
  // libcrypto attach failed) goes straight to xor_path; the tcp_sendmsg
  // kprobe then walks SSL→…→H itself.
  struct tls_binary_key sk = {};
  sk.cgroup_id = cgroup_id;
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  sk.exe_inode = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
  __u8 *strat = bpf_map_lookup_elem(&tls_strategy, &sk);
  if (strat && *strat == STRATEGY_LIBCRYPTO_HOOK) {
    bpf_tail_call(ctx, &prog_array, 2);
  } else {
    bpf_tail_call(ctx, &prog_array, 1);
  }

  return 0;
}

// =============================================================================
// Container process lifecycle tracepoints
// =============================================================================

// tp/sched/sched_process_exec: detect when a process in a tracked container
// execs a new binary. Notifies userspace via ring buffer to attach uprobes.
SEC("tracepoint/sched/sched_process_exec")
int tp_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx) {
  // Check if the process is under the kubepods cgroup hierarchy.
  // This catches ALL container execs without needing per-container cgroup
  // tracking, eliminating the timing gap where the reconciler hasn't yet
  // registered the container's cgroup. Userspace filters by pod annotation.
  if (bpf_current_task_under_cgroup(&cgroup_ancestor, 0) != 1)
    return 0;

  __u64 cgroup_id = bpf_get_current_cgroup_id();

  __u32 tgid = ctx->pid; // pid field is the TGID in this context

  // Ensure the new process is tracked for DNS/connect and SSL_write filtering.
  __u8 val = 1;
  bpf_map_update_elem(&tracked_tgids, &tgid, &val, BPF_ANY);
  bpf_map_update_elem(&tracked_cgroups, &cgroup_id, &val, BPF_ANY);

  // Notify userspace to attach uprobes to the new binary
  struct kloak_proc_event *evt = bpf_ringbuf_reserve(&proc_events, sizeof(*evt), 0);
  if (evt) {
    evt->tgid = tgid;
    evt->type = 1; // exec
    evt->cgroup_id = cgroup_id;
    bpf_ringbuf_submit(evt, 0);
  }
  return 0;
}

// tp/sched/sched_process_exit: clean up stale map entries when any process
// exits. Unlike the exec handler, this does NOT gate on cgroup_ancestor
// because during container teardown the process may already be moved out
// of the kubepods cgroup hierarchy before the exit tracepoint fires.
// Unconditional deletes are safe — if the key doesn't exist, it's a no-op.
SEC("tracepoint/sched/sched_process_exit")
int tp_sched_process_exit(struct trace_event_raw_sched_process_template *ctx) {
  __u32 tgid = ctx->pid;

  // Clean up tracked_tgids (no-op if not tracked)
  bpf_map_delete_elem(&tracked_tgids, &tgid);

  // We cannot iterate the LRU map in BPF, so we rely on LRU eviction for
  // conn_ip_map entries keyed by (tgid, *). The LRU will naturally evict
  // stale entries over time.

  return 0;
}

// =============================================================================
// tc egress: XOR-patch ciphertext + GHASH tag in kernel skb data.
//
// This runs AFTER tcp_sendmsg copies user-space data to kernel skbs.
// Modifications happen in kernel memory only — the user-space iov is untouched.
// The encrypted real secret NEVER exists in user-space memory.
// =============================================================================

// The verdict of the tc programs for a packet they let through (patched or
// not): TC_ACT_UNSPEC hands it to the next program on the hook (TCX_NEXT
// with TCX, the next filter with cls_bpf), such as a CNI's (Cilium's on the
// pod's host-side veth); TC_ACT_OK would end the chain there. With no
// program after, the packet passes.
#ifndef TC_ACT_UNSPEC
#define TC_ACT_UNSPEC (-1)
#endif
#define TC_PASS TC_ACT_UNSPEC

// The tc ledger: records across segments and retransmissions, from the
// writes the tcp_sendmsg kprobe publishes (spinningfactory/kloak#383).
#include "tc_ledger.h"

SEC("tc")
int tc_egress_patch(struct __sk_buff *skb) {
  dbg_inc(DBG_TC_ENTRY);

  // Parse Ethernet header (if present)
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;

  // Determine L3 offset. For tc, skb->protocol tells us the L3 protocol
  // (IPv4 or IPv6). On veth pairs the skb typically starts with an Ethernet
  // header; raw IP devices have none.
  __u16 l3_proto = skb->protocol;
  if (l3_proto != __bpf_htons(0x0800) && l3_proto != __bpf_htons(0x86DD))
    return TC_PASS;
  __u32 l3_off = 0;
  {
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
      return TC_PASS;
    if (eth->h_proto == l3_proto)
      l3_off = sizeof(struct ethhdr);
    // else: raw IP, l3_off stays 0
  }

  // Parse the IP header, and key on the connection's original (pre-DNAT)
  // destination, read from the socket rather than the packet: for cluster
  // services, iptables/kube-proxy DNATs the packet's destination to the pod
  // IP, but the socket still holds the service ClusterIP, which is what the
  // kprobe keyed the write's ledger_inbox slot by (sock_dst_addr).
  // The packet's destination is read first and the socket's after the
  // bpf_sk_fullsock call: otherwise the compiler may merge the two loads into
  // one through a selected pointer, which the verifier refuses on a socket.
  struct tc_dest_key key = {};
  struct bpf_sock *bsk = skb->sk;
  __u32 ip_hdr_len;
  __u32 l4_len; // TCP header and payload
  if (l3_proto == __bpf_htons(0x0800)) {
    struct iphdr *ip = data + l3_off;
    if ((void *)(ip + 1) > data_end)
      return TC_PASS;
    if (ip->protocol != 6) // Not TCP
      return TC_PASS;
    ip_hdr_len = ip->ihl * 4;
    if (ip_hdr_len < 20)
      return TC_PASS;
    l4_len = __bpf_ntohs(ip->tot_len) - ip_hdr_len;
    __u32 daddr = ip->daddr; // fallback: the packet's
    if (bsk) {
      bsk = bpf_sk_fullsock(bsk);
      // bpf_sock.dst_ip4 is the original connect() destination. barrier_var
      // keeps the load in this branch: clang would otherwise load from a
      // pointer selected between the socket's field and daddr, pointer
      // arithmetic on a socket that the verifier refuses.
      if (bsk) {
        __u32 sk_daddr = bsk->dst_ip4;
        barrier_var(sk_daddr);
        daddr = sk_daddr;
      }
    }
    ipv4_to_mapped(key.dst_ip, (const __u8 *)&daddr);
  } else {
    struct ipv6hdr *ip6 = data + l3_off;
    if ((void *)(ip6 + 1) > data_end)
      return TC_PASS;
    // TCP right after the fixed header: a Linux TCP socket sends no
    // extension headers of its own.
    if (ip6->nexthdr != 6)
      return TC_PASS;
    ip_hdr_len = sizeof(struct ipv6hdr);
    l4_len = __bpf_ntohs(ip6->payload_len);
    __builtin_memcpy(key.dst_ip, &ip6->daddr, 16); // fallback: the packet's
    if (bsk) {
      bsk = bpf_sk_fullsock(bsk);
      if (bsk) {
        __u32 *d = (__u32 *)key.dst_ip;
        d[0] = bsk->dst_ip6[0];
        d[1] = bsk->dst_ip6[1];
        d[2] = bsk->dst_ip6[2];
        d[3] = bsk->dst_ip6[3];
      }
    }
  }

  // Parse TCP header
  struct tcphdr *tcp = data + l3_off + ip_hdr_len;
  if ((void *)(tcp + 1) > data_end)
    return TC_PASS;

  __u32 tcp_hdr_len = tcp->doff * 4;
  if (tcp_hdr_len < 20)
    return TC_PASS;

  // Save header fields to locals before helper calls invalidate direct pointers.
  __u16 sport = tcp->source;
  __u16 dport = tcp->dest;
  __u32 pkt_seq = __bpf_ntohl(tcp->seq);
  __u8 syn = tcp->syn;

  // Key: destination IP + source port (per-connection isolation).
  key.src_port = sport;
  key.cgroup_id = bpf_skb_cgroup_id(skb);

  __u32 payload_off = l3_off + ip_hdr_len + tcp_hdr_len;
  __u32 payload_len = l4_len - tcp_hdr_len;

  // Give the socket its cookie: the tcp_sendmsg kprobe keys a connection's
  // published writes on it (notes/ledger-design.md §1.2), and can only read
  // it (bpf_get_socket_cookie takes a BTF socket pointer in tracing
  // programs, none in a kprobe). A socket connected through kloak's cgroup
  // connect hooks has one already (vip_connect4/6), so does any after its
  // SYN here. One that connected before either was attached (kloak started
  // after the pod) gets it on its next segment: the write the kprobe saw
  // without one went out unpatched, the next ones are published. A cookie
  // once set is only read (sock_gen_cookie), so every segment may ask.
  bpf_get_socket_cookie(skb);
  // The tc ledger takes the connections the kprobe published writes for (or
  // that have ledger state); every other segment leaves as it is.
  if (!syn && payload_len != 0 && ledger_claims(skb, &key, dport))
    return ledger_enter(skb, &key, dport, payload_off, pkt_seq, payload_len);
  return TC_PASS;
}

// =============================================================================
// tc GHASH stage (PLAN.md, Contracts, "GHASH stage"; spinningfactory/kloak#383
// phase 2): the tag delta of one record from store-backed spans, for the tc
// ledger. The ledger fills ghash_job (status GHASH_JOB_PENDING) and
// tail-calls TC_PROG_GHASH_STAGE; the stage writes the job's status and tag
// delta, and tail-calls job.next_prog (TC_PROG_LEDGER_RESUME), which patches
// the record only on GHASH_JOB_OK. If the stage can't hand the result back
// (that tail call fails), it drops the packet: it may carry bytes of records
// the ledger decided earlier, which must not leave unpatched, and TCP
// retransmits it (notes/ledger-design.md, 1.4).
// =============================================================================

#ifndef TC_ACT_SHOT
#define TC_ACT_SHOT 2
#endif

SEC("tc")
int tc_ghash_stage(struct __sk_buff *skb) {
  __u32 zero = 0;
  struct ghash_job *job = bpf_map_lookup_elem(&ghash_job, &zero);
  if (!job)
    return TC_ACT_SHOT;
  __u32 status = GHASH_JOB_REFUSED_RANGE;
  __builtin_memset(job->tag_delta, 0, sizeof(job->tag_delta));
  job->refused_span = 0;
  __u32 n = job->nspans;
  struct ghash_engine *e = bpf_map_lookup_elem(&ghash_engine_scratch, &zero);
  if (!e)
    status = GHASH_JOB_PENDING;
  else if (n >= 1 && n <= GHASH_JOB_MAX_SPANS && job->ct_len >= 1 &&
           job->ct_len <= GHASH_MAX_CT_BLOCKS * 16) {
    struct gf128 h;
    gf128_load(job->h, &h);
    // A zero H hashes every span to 0: the record would be patched under
    // its old tag. Every producer path refuses one already (Go's,
    // BoringSSL's, OpenSSL's and the libcrypto hook's H checks); this is
    // the stage's own guard.
    if (!(h.hi | h.lo)) {
      e = NULL;
      status = GHASH_JOB_REFUSED_KEY;
    } else {
      e = ghash_load_key(e, &h);
      status = GHASH_JOB_PENDING;
    }
    if (e) {
      e->tag_delta.hi = 0;
      e->tag_delta.lo = 0;
      e->spans = 0;
      e->status = GHASH_JOB_OK;
      e->refused_span = 0;
      bpf_loop(n, ghash_job_span_iter, NULL, 0);
      e = bpf_map_lookup_elem(&ghash_engine_scratch, &zero);
      if (e) {
        status = e->status;
        job->refused_span = e->refused_span;
        // Every span hashed, or the record is not patched.
        if (status == GHASH_JOB_OK && e->spans != n)
          status = GHASH_JOB_PENDING;
        if (status == GHASH_JOB_OK)
          gf128_store(job->tag_delta, &e->tag_delta);
      }
    }
  }
  job->status = status;
  bpf_tail_call(skb, &tc_prog_array, job->next_prog);
  return TC_ACT_SHOT;
}

// =============================================================================
// Virtual IP host resolution (spinningfactory/kloak#327)
//
// tc_dns_rewrite runs at tc ingress on the pod's own interface, inside the pod
// netns: past the CNI (which may deliver with bpf_redirect_peer and skip the
// host side of the veth), before the pod's sockets. It replaces every A
// record of a trusted resolver's answer for a watched host with the host's
// fake IP, and every AAAA record with its fake IPv6 (when an IPv6 range is
// configured), if the pod has a secret for the host (vip_pod_host), and
// records the real addresses in vip_upstream. vip_connect4 / vip_connect6
// (cgroup connect4/6 on the kubepods cgroup) send a connect to a fake IP to
// one of them, before any CNI socket load balancer sees it (connect6 also
// takes the v4-mapped form of a fake IPv4); vip_getpeername4/6 report the
// fake IP back to the app.
//
// Host attribution is the socket's: vip_connect4/6 record, per socket
// cookie, the host of the fake IP it connected to (vip_sock_host), and the
// tcp_sendmsg kprobe checks a secret's host, IP and port against the socket
// the record leaves on (socket_filter_refs).
// A connection that did not go through a fake IP (a hardcoded or
// unrewritten address) gets no host-restricted secret. The socket and the
// packets carry the real address, which the tcp_sendmsg kprobe and
// tc_egress_patch key on as before.
// =============================================================================

#ifndef TC_ACT_SHOT
#define TC_ACT_SHOT 2
#endif

// vip_rewrite_addr overwrites the address of an A (six = 0, 4 bytes) or AAAA
// (six = 1, 16 bytes) record at skb offset `at` with `to` (was `from`; both
// hold the address in their first 4 or 16 of 16 bytes) and updates the UDP
// checksum at csum_off. odd: `at` is an odd number of bytes past the UDP
// header. has_csum: the datagram carries a checksum (UDP over IPv4 may send
// 0).
static __always_inline long vip_rewrite_addr(struct __sk_buff *skb, __u32 at,
                                             __u32 csum_off, int odd,
                                             int has_csum, const __u8 *from,
                                             const __u8 *to, int six) {
  // No BPF_F_RECOMPUTE_CSUM with a checksum: the checksum field moves by the
  // opposite of the payload change, so a CHECKSUM_COMPLETE skb->csum stays
  // right.
  __u64 flags = has_csum ? 0 : BPF_F_RECOMPUTE_CSUM;
  long err = six ? bpf_skb_store_bytes(skb, at, to, 16, flags)
                 : bpf_skb_store_bytes(skb, at, to, 4, flags);
  if (err || !has_csum)
    return err;
  __u32 words = six ? 4 : 1;
  for (__u32 k = 0; k < 4; k++) {
    if (k >= words)
      break;
    __u32 f, t;
    __builtin_memcpy(&f, from + 4 * k, 4);
    __builtin_memcpy(&t, to + 4 * k, 4);
    if (odd) {
      f = csum_odd_bytes(f);
      t = csum_odd_bytes(t);
    }
    err = bpf_l4_csum_replace(skb, csum_off, f, t,
                              BPF_F_MARK_MANGLED_0 | sizeof(__u32));
    if (err)
      return err;
  }
  return 0;
}

// vip_record_addr returns a record's address (A: its 4 bytes) as a 16-byte
// address in out: IPv4-mapped for an A record.
static __always_inline void vip_record_addr(const struct dns_addr_record *r,
                                            int six, __u8 *out) {
  if (six)
    __builtin_memcpy(out, r->ip, 16);
  else
    ipv4_to_mapped(out, r->ip);
}

// bpf_loop callbacks driving the DNS walks of helpers.h over the message in
// dns_rewrite_scratch (looked up again per callback for the verifier).
static int dns_question_cb(__u32 idx, void *ctx) {
  __u32 zero = 0;
  struct dns_rewrite_buf *buf = bpf_map_lookup_elem(&dns_rewrite_scratch, &zero);
  if (!buf)
    return 1;
  return dns_question_step(&buf->q, buf->msg);
}

static int dns_answers_cb(__u32 idx, void *ctx) {
  __u32 zero = 0;
  struct dns_rewrite_buf *buf = bpf_map_lookup_elem(&dns_rewrite_scratch, &zero);
  if (!buf)
    return 1;
  return dns_answers_step(&buf->a, buf->msg);
}

SEC("tc")
int tc_dns_rewrite(struct __sk_buff *skb) {
  __u32 zero = 0;
  struct vip_config_val *cfg = bpf_map_lookup_elem(&vip_config, &zero);
  if (!cfg || !cfg->mask4)
    return TC_PASS;
  __u16 l3_proto = skb->protocol;
  if (l3_proto != __bpf_htons(0x0800) && l3_proto != __bpf_htons(0x86DD))
    return TC_PASS;

  // Ethernet header if present (see tc_egress_patch).
  __u32 l3_off = 0;
  __u16 h_proto = 0;
  if (bpf_skb_load_bytes(skb, 12, &h_proto, sizeof(h_proto)) == 0 &&
      h_proto == l3_proto)
    l3_off = sizeof(struct ethhdr);

  struct dns_rewrite_buf *buf = bpf_map_lookup_elem(&dns_rewrite_scratch, &zero);
  if (!buf)
    return TC_PASS;
  // The answer's source (the resolver) and destination (the pod), as 16-byte
  // addresses.
  __u8 src[16];
  struct vip_pod_host_key *pk = &buf->pod;
  __u32 l4_off;
  if (l3_proto == __bpf_htons(0x0800)) {
    struct iphdr ip;
    if (bpf_skb_load_bytes(skb, l3_off, &ip, sizeof(ip)))
      return TC_PASS;
    if (ip.version != 4 || ip.protocol != IPPROTO_UDP)
      return TC_PASS;
    // A fragment carries only part of the message (MF or a fragment offset).
    if (ip.frag_off & __bpf_htons(0x3FFF))
      return TC_PASS;
    __u32 ihl = ip.ihl * 4;
    if (ihl < sizeof(struct iphdr))
      return TC_PASS;
    l4_off = l3_off + ihl;
    ipv4_to_mapped(src, (const __u8 *)&ip.saddr);
    ipv4_to_mapped(pk->pod_ip, (const __u8 *)&ip.daddr);
  } else {
    struct ipv6hdr ip6;
    if (bpf_skb_load_bytes(skb, l3_off, &ip6, sizeof(ip6)))
      return TC_PASS;
    // UDP right after the fixed header: a message behind extension headers,
    // a fragment header included, is left unchanged.
    if (ip6.version != 6 || ip6.nexthdr != IPPROTO_UDP)
      return TC_PASS;
    l4_off = l3_off + sizeof(struct ipv6hdr);
    __builtin_memcpy(src, &ip6.saddr, 16);
    __builtin_memcpy(pk->pod_ip, &ip6.daddr, 16);
  }

  struct udphdr udp;
  if (bpf_skb_load_bytes(skb, l4_off, &udp, sizeof(udp)))
    return TC_PASS;
  if (udp.source != __bpf_htons(53))
    return TC_PASS;

  if (!dns_server_trusted(src))
    return TC_PASS;

  // A message larger than the copy buffer could hold records past it: left
  // unchanged.
  // 64-bit with the two checks kept apart: as a __u32, or merged into one
  // range check, the bounds end up on a copy and the verifier rejects the
  // variable-length copy below.
  __u64 udp_len = __bpf_ntohs(udp.len);
  if (udp_len < sizeof(struct udphdr) + 12)
    return TC_PASS;
  barrier_var(udp_len);
  if (udp_len > sizeof(struct udphdr) + MAX_DNS_PKT)
    return TC_PASS;
  __u32 msg_len = udp_len - sizeof(struct udphdr);

  __u32 msg_off = l4_off + sizeof(struct udphdr);
  if (bpf_skb_load_bytes(skb, msg_off, buf->msg, msg_len))
    return TC_PASS;

  struct dns_question *q = &buf->q;
  __builtin_memset(q, 0, sizeof(*q));
  dns_question_begin(q, buf->msg, msg_len);
  if (q->status == DNS_SCAN_RUNNING)
    bpf_loop(DNS_QNAME_STEPS, dns_question_cb, NULL, 0);
  if (dns_question_end(q) != DNS_SCAN_OK)
    return TC_PASS;
  // An A question gets the host's fake IPv4, an AAAA question its fake IPv6.
  __u32 qtype = q->qtype;
  int six = qtype == DNS_TYPE_AAAA;
  if (!six && qtype != DNS_TYPE_A)
    return TC_PASS;
  // q->qname is laid out as a watched_host_key.
  struct vip_host_val *hv = bpf_map_lookup_elem(&vip_host_ip, q->qname);
  if (!hv)
    return TC_PASS;
  struct dns_ip_key fk = {}; // the fake IP, as vip_upstream's key
  if (six)
    __builtin_memcpy(fk.ip, hv->ip6, 16);
  else
    ipv4_to_mapped(fk.ip, hv->ip4);
  // No fake IP of the question's family (an all-zero ip6: no IPv6 range),
  // or one the range no longer holds: the answer is left unchanged.
  if (!vip_addr_in_range(cfg, fk.ip))
    return TC_PASS;

  // Only for a pod with a secret for the host (the answer's destination is
  // the pod's address): any other pod keeps the real addresses, and gets
  // no host-restricted secret.
  __builtin_memcpy(pk->host, q->qname, MAX_HOST_LEN);
  if (!bpf_map_lookup_elem(&vip_pod_host, pk)) {
    __builtin_memset(pk->host, 0, MAX_HOST_LEN);
    if (!bpf_map_lookup_elem(&vip_pod_host, pk)) {
      dbg_inc(DBG_VIP_DNS_UNBOUND);
      return TC_PASS;
    }
  }

  struct dns_answers *a = &buf->a;
  __builtin_memset(a, 0, sizeof(*a));
  dns_answers_begin(a, msg_len, q->answers_off, q->ancount, qtype);
  bpf_loop(DNS_SCAN_STEPS, dns_answers_cb, NULL, 0);
  if (dns_answers_end(a) != DNS_SCAN_OK) {
    // The app gets the real addresses, and no host-restricted secret.
    dbg_inc(DBG_VIP_DNS_UNCHANGED);
    return TC_PASS;
  }
  __u32 n = a->n_recs;
  if (n == 0)
    return TC_PASS; // e.g. no address of the question's family

  // Record the real addresses before handing out the fake IP, so a connect
  // that follows the answer finds them.
  struct vip_upstream_val *up = &buf->up;
  struct vip_upstream_val *cur = bpf_map_lookup_elem(&vip_upstream, &fk);
  if (cur)
    __builtin_memcpy(up, cur, sizeof(*up));
  else
    __builtin_memset(up, 0, sizeof(*up));
  __u64 now = bpf_ktime_get_boot_ns();
  int recorded = 0;
  __u8 real[16];
  for (__u32 i = 0; i < DNS_MAX_ADDR_RECORDS; i++) {
    if (i >= n)
      break;
    vip_record_addr(&a->recs[i], six, real);
    // Already a fake IP (the program ran twice on this packet): not an
    // upstream.
    if (vip_addr_in_range(cfg, real))
      continue;
    // RFC 2181: a TTL with the top bit set means 0.
    __u64 ttl = a->recs[i].ttl > 0x7FFFFFFF ? 0 : a->recs[i].ttl;
    vip_upstream_record(up, real, now + ttl * 1000000000ULL);
    recorded = 1;
  }
  if (!recorded)
    return TC_PASS;
  if (bpf_map_update_elem(&vip_upstream, &fk, up, BPF_ANY))
    return TC_PASS; // nowhere to redirect to: leave the real addresses

  // The record data to write: the fake IPv6, or the fake IPv4's 4 bytes.
  if (six)
    __builtin_memcpy(buf->rdata, fk.ip, 16);
  else
    __builtin_memcpy(buf->rdata, &fk.ip[12], 4);
  int has_csum = udp.check != 0;
  __u32 csum_off = l4_off + offsetof(struct udphdr, check);
  for (__u32 i = 0; i < DNS_MAX_ADDR_RECORDS; i++) {
    if (i >= n)
      break;
    vip_record_addr(&a->recs[i], six, real);
    if (vip_addr_in_range(cfg, real))
      continue;
    // The message starts 8 bytes (even) past the UDP header.
    if (vip_rewrite_addr(skb, msg_off + a->recs[i].off, csum_off,
                         a->recs[i].off & 1, has_csum, a->recs[i].ip,
                         buf->rdata, six)) {
      // Part of the answer may already hold the fake IP: drop it rather
      // than deliver a mix; the resolver retries.
      return TC_ACT_SHOT;
    }
  }
  dbg_inc(DBG_VIP_DNS_REWRITTEN);
#ifdef KLOAK_DEBUG
  bpf_printk("kloak [vip] dns rewrite host=%s records=%u fake=%pI6", q->qname,
             n, fk.ip);
#endif
  return TC_PASS;
}

// ICMP_QUOTE_SCAN is the bounded prefix of an inbound frame that tc_icmp_scrub
// copies to locate the inner TCP payload offset: outer IP header (<= 60) +
// ICMP header (8) + the quoted inner IP header (<= 60) + the inner TCP data-
// offset byte. 128 covers the usual option-free headers with room to spare; a
// quote with enough options that the inner payload offset falls past it is
// passed through (icmp_quote_drop returns 0 when it cannot read that far),
// which is safe — it never leaks on the drop side. Sized by KLOAK_ICMP_SCAN
// (helpers.h), which must stay a power of two: icmp_quote_drop masks a
// packet-derived index into this window.
#define ICMP_QUOTE_SCAN KLOAK_ICMP_SCAN

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u8[ICMP_QUOTE_SCAN]);
} icmp_scan_scratch SEC(".maps");

// tc_icmp_scrub runs at tc EGRESS on the host side of the pod's veth, i.e. on
// traffic going host -> pod (inbound), the mirror of tc_egress_patch's host-
// side ingress hook. It drops inbound ICMP / ICMPv6 error messages that quote
// TCP application-data bytes of a packet the pod sent: on the wire those bytes
// are the ciphertext kloak already patched to carry the real secret, so an
// error echoing them back into the pod would hand the real secret to the app
// that holds the TLS session keys (AES-GCM is a stream cipher, so even a
// prefix of the quote decrypts). See icmp_quote_drop in helpers.h. Errors that
// quote only headers are passed, so path-MTU discovery still works. The scope
// is the pod's own veth, so only this pod's inbound ICMP is affected.
SEC("tc")
int tc_icmp_scrub(struct __sk_buff *skb) {
  __u16 l3_proto = skb->protocol;
  int v6;
  if (l3_proto == __bpf_htons(0x0800))
    v6 = 0;
  else if (l3_proto == __bpf_htons(0x86DD))
    v6 = 1;
  else
    return TC_PASS;

  // Ethernet header if present (see tc_egress_patch / tc_dns_rewrite).
  __u32 l3_off = 0;
  __u16 h_proto = 0;
  if (bpf_skb_load_bytes(skb, 12, &h_proto, sizeof(h_proto)) == 0 &&
      h_proto == l3_proto)
    l3_off = sizeof(struct ethhdr);

  // The full L3 length available (icmp_quote_drop uses it to tell whether a
  // payload byte exists past the inner headers), and the bounded prefix to
  // copy. Kept as a __u64 with the bound checks apart, like tc_dns_rewrite's
  // message copy, so the verifier accepts the variable-length load.
  __u64 l3_len = skb->len > l3_off ? skb->len - l3_off : 0;
  if (l3_len < 20)
    return TC_PASS; // too short for even an IPv4 + inner header
  __u64 n = l3_len;
  barrier_var(n);
  if (n > ICMP_QUOTE_SCAN)
    n = ICMP_QUOTE_SCAN;

  __u32 zero = 0;
  __u8 *buf = bpf_map_lookup_elem(&icmp_scan_scratch, &zero);
  if (!buf)
    return TC_PASS;
  if (bpf_skb_load_bytes(skb, l3_off, buf, n))
    return TC_PASS;

  if (icmp_quote_drop(buf, n, l3_len, v6)) {
    dbg_inc(DBG_ICMP_SCRUBBED);
#ifdef KLOAK_DEBUG
    bpf_printk("kloak [icmp] dropped inbound error quoting tcp payload v6=%d",
               v6);
#endif
    return TC_ACT_SHOT;
  }
  return TC_PASS;
}

// vip_redirect decides where a connect to dst (IPv4-mapped or IPv6) goes:
// -1 leaves it alone (not a fake IP), 0 refuses it, 1 sends it to real (an
// address of dst's family) and records the socket's fake IP for
// getpeername.
static __always_inline int vip_redirect(struct bpf_sock_addr *ctx,
                                        const __u8 *dst, __u8 *real) {
  __u32 zero = 0;
  struct vip_config_val *cfg = bpf_map_lookup_elem(&vip_config, &zero);
  if (!cfg || !vip_addr_in_range(cfg, dst))
    return -1;

  // From here on the connect either goes to a real address or fails: the
  // range is unrouted, a connect left on the fake IP would only time out.
  struct dns_ip_key k = {};
  __builtin_memcpy(k.ip, dst, 16);
  struct vip_upstream_val *up = NULL;
  struct vip_ip_val *ih = bpf_map_lookup_elem(&vip_ip_host, &k);
  if (ih)
    up = bpf_map_lookup_elem(&vip_upstream, &k);
  if (!ih || !up ||
      !vip_upstream_pick(up, bpf_ktime_get_boot_ns(), bpf_get_prandom_u32(), real) ||
      vip_addr_v4mapped(real) != vip_addr_v4mapped(dst)) {
    dbg_inc(DBG_VIP_CONNECT_REFUSED);
    return 0;
  }

  // The host this socket's secrets are checked against (vip_sock_host).
  // Without the entry it gets no host-restricted secret, but still connects.
  __u64 cookie = bpf_get_socket_cookie(ctx);
  bpf_map_update_elem(&vip_sock_host, &cookie, ih->host, BPF_ANY);

  struct bpf_sock *sk = ctx->sk;
  if (sk) {
    struct vip_sock_val *sv =
        bpf_sk_storage_get(&vip_sock, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (sv) {
      __builtin_memcpy(sv->fake_ip, dst, 16);
      __builtin_memcpy(sv->real_ip, real, 16);
      sv->port = ctx->user_port;
    }
  }
  dbg_inc(DBG_VIP_CONNECT_REDIRECT);
  return 1;
}

// vip_peer_fake copies to fake the fake IP a socket connected to, and sets
// the port getpeername reports to the one the app connected to, if the
// socket's last connect went to a fake IP (vip_forget_host clears it
// otherwise). Returns 0 when it did not. The address getpeername reports
// (peer) is not checked: a socket load balancer acting after vip_redirect
// (Cilium's) replaces the real address it chose with a backend's. peer is
// only used to keep the family: a fake IPv4 for an IPv4 peer.
static __always_inline int vip_peer_fake(struct bpf_sock_addr *ctx,
                                         const __u8 *peer, __u8 *fake) {
  struct bpf_sock *sk = ctx->sk;
  if (!sk)
    return 0;
  struct vip_sock_val *sv = bpf_sk_storage_get(&vip_sock, sk, 0, 0);
  if (!sv || vip_addr_v4mapped(sv->fake_ip) != vip_addr_v4mapped(peer))
    return 0;
  __builtin_memcpy(fake, sv->fake_ip, 16);
  ctx->user_port = sv->port;
  return 1;
}

// vip_forget_host drops what a socket's earlier connect to a fake IP
// recorded (its host, and the fake IP getpeername reports), when it connects
// anywhere but a fake IP: a TCP socket can connect again after a failed
// connect, a UDP socket at any time.
static __always_inline void vip_forget_host(struct bpf_sock_addr *ctx) {
  __u64 cookie = bpf_get_socket_cookie(ctx);
  bpf_map_delete_elem(&vip_sock_host, &cookie);
  struct bpf_sock *sk = ctx->sk;
  if (sk)
    bpf_sk_storage_delete(&vip_sock, sk);
}

// vip_record_dst records where a TCP socket connects (vip_sock_dst): dst
// (IPv4-mapped or IPv6) and the connect's port.
static __always_inline void vip_record_dst(struct bpf_sock_addr *ctx,
                                           const __u8 *dst) {
  if (ctx->type != 1) // SOCK_STREAM
    return;
  struct vip_sock_dst_val v = {};
  __builtin_memcpy(v.ip, dst, 16);
  v.port = __bpf_ntohs((__u16)ctx->user_port);
  __u64 cookie = bpf_get_socket_cookie(ctx);
  bpf_map_update_elem(&vip_sock_dst, &cookie, &v, BPF_ANY);
}

// bpf_sock_addr's user_ip6 as a 16-byte address, read word by word (the
// context allows 4-byte loads of it).
static __always_inline void vip_user_ip6(const struct bpf_sock_addr *ctx,
                                         __u32 *out) {
  out[0] = ctx->user_ip6[0];
  out[1] = ctx->user_ip6[1];
  out[2] = ctx->user_ip6[2];
  out[3] = ctx->user_ip6[3];
}

static __always_inline void vip_set_user_ip6(struct bpf_sock_addr *ctx,
                                             const __u32 *ip) {
  ctx->user_ip6[0] = ip[0];
  ctx->user_ip6[1] = ip[1];
  ctx->user_ip6[2] = ip[2];
  ctx->user_ip6[3] = ip[3];
}

SEC("cgroup/connect4")
int vip_connect4(struct bpf_sock_addr *ctx) {
  __u32 dst4 = ctx->user_ip4;
  __u8 dst[16], real[16];
  ipv4_to_mapped(dst, (const __u8 *)&dst4);
  int r = vip_redirect(ctx, dst, real);
  if (r == 1) {
    __u32 real4;
    __builtin_memcpy(&real4, &real[12], 4);
    ctx->user_ip4 = real4;
    vip_record_dst(ctx, real);
  } else {
    vip_forget_host(ctx);
    if (r < 0)
      vip_record_dst(ctx, dst);
  }
  return r != 0; // 0: EPERM
}

// An AF_INET6 socket connects to an IPv6 address, or to an IPv4 address
// through its v4-mapped form (::ffff:a.b.c.d; Java does by default): both
// go through the connect6 hook, not connect4.
SEC("cgroup/connect6")
int vip_connect6(struct bpf_sock_addr *ctx) {
  __u32 dst[4], real[4];
  vip_user_ip6(ctx, dst);
  int r = vip_redirect(ctx, (const __u8 *)dst, (__u8 *)real);
  if (r == 1) {
    vip_set_user_ip6(ctx, real);
    vip_record_dst(ctx, (const __u8 *)real);
  } else {
    vip_forget_host(ctx);
    if (r < 0)
      vip_record_dst(ctx, (const __u8 *)dst);
  }
  return r != 0;
}

SEC("cgroup/getpeername4")
int vip_getpeername4(struct bpf_sock_addr *ctx) {
  __u32 peer4 = ctx->user_ip4;
  __u8 peer[16], fake[16];
  ipv4_to_mapped(peer, (const __u8 *)&peer4);
  if (vip_peer_fake(ctx, peer, fake)) {
    __u32 fake4;
    __builtin_memcpy(&fake4, &fake[12], 4);
    ctx->user_ip4 = fake4;
  }
  return 1;
}

SEC("cgroup/getpeername6")
int vip_getpeername6(struct bpf_sock_addr *ctx) {
  __u32 peer[4], fake[4];
  vip_user_ip6(ctx, peer);
  if (vip_peer_fake(ctx, (const __u8 *)peer, (__u8 *)fake))
    vip_set_user_ip6(ctx, fake);
  return 1;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
