// ledger_types.h — The contract between the three parts of the phase 2 data
// plane (spinningfactory/kloak#383, notes/ledger-design.md "Contracts"):
//
//   uprobe (verify placeholders, xor_ref)  ->  tcp_sendmsg kprobe (slots in
//   ledger_pending, numbered by ledger_inbox, anchored by write_seq)  ->  tc ledger (ledger_conn in sk_storage,
//   decided records in ledger_recs)  <->  GHASH stage (ghash_job, PLAN.md "GHASH stage", ghash-engine's).
//
// Types, constants and pure helpers only: each map is defined once in
// tls_uprobe.c by the part that owns it. tls_uprobe.c includes this file
// after struct secret_key; the userspace tests define it (and struct
// bpf_spin_lock) themselves. struct xor_ref is the coordinator's (PLAN.md
// "Placeholder reference"), defined here so that producer and consumer share
// one definition. Changes go through notes/ledger-design.md and the streams'
// status files.

#ifndef KLOAK_LEDGER_TYPES_H
#define KLOAK_LEDGER_TYPES_H

#include "ledger.h"

// ============================================================================
// References (uprobe -> kprobe -> tc)
// ============================================================================

// References per write: the uprobe's XOR_MAX_MATCHES, the GHASH stage's
// GHASH_JOB_MAX_SPANS (tls_uprobe.c static-asserts they are equal).
#define XOR_MAX_REFS 4

// One verified placeholder, or the part of one, in a write (PLAN.md
// "Placeholder reference"). Its delta bytes are
// secret_chunks[(key, gen, (delta_off + i) / 256)].delta[(delta_off + i) % 256];
// the delta itself never leaves the secret store.
//
// HTTP framing can cut a placeholder into pieces (HTTP/2 frame headers,
// chunk-size lines between them: notes/framing-design.md). A regular run of
// pieces is one reference: piece 0 is the first `first` bytes at write_off,
// then every later piece is `period` bytes (the last one fewer), `gap` write
// bytes after the one before. The gap bytes are framing: never patched. A
// plain reference (no gap) has first == len, period == gap == 0.
struct xor_ref {
  struct secret_key key; // store entry (raw or HPACK-Huffman), secret_chunks key
  __u32 gen;             // generation the uprobe verified the placeholder against (never 0)
  __u32 write_off;       // offset of the first patched byte in the write's plaintext
  __u32 delta_off;       // offset of that byte in the entry's delta
                         // (0 unless the placeholder began in an earlier write)
  __u32 len;             // delta bytes to patch in this write, over all the pieces, >= 1
  __u32 first;           // bytes of the first piece, 1 .. len (len: plain)
  __u32 period;          // bytes of each later piece but the last; 0: plain
  __u16 gap;             // write bytes between two pieces; 0: plain
  __u16 _pad;            // 0
};
_Static_assert(sizeof(struct xor_ref) == 36, "xor_ref layout");

// Plaintext bytes of a TLS record at most (RFC 8446 §5.1, RFC 5246 §6.2.1):
// a record overlaps at most this many bytes of a write.
#define TLS_MAX_PLAINTEXT 16384

// xor_ref_plain fills r as a plain reference.
HELPER_INLINE void xor_ref_plain(struct xor_ref *r, __u32 write_off,
                                 __u32 delta_off, __u32 len) {
  r->write_off = write_off;
  r->delta_off = delta_off;
  r->len = len;
  r->first = len;
  r->period = 0;
  r->gap = 0;
  r->_pad = 0;
}

// xor_ref_pieces returns r's pieces; 0 for a reference that is not well
// formed (xor_ref_valid).
HELPER_INLINE __u32 xor_ref_pieces(const struct xor_ref *r) {
  if (r->len == 0 || r->first == 0 || r->first > r->len)
    return 0;
  if (r->first == r->len)
    return 1;
  if (r->period == 0 || r->gap == 0)
    return 0;
  return 1 + (r->len - r->first + r->period - 1) / r->period;
}

// xor_ref_extent returns the write bytes r spans, gaps between its pieces
// included: [write_off, write_off + extent). 0 when not well formed.
HELPER_INLINE __u32 xor_ref_extent(const struct xor_ref *r) {
  __u32 n = xor_ref_pieces(r);
  if (n == 0)
    return 0;
  return r->len + (n - 1) * (__u32)r->gap;
}

// xor_ref_valid reports whether r is well formed and lies within a write of
// write_len bytes. Its pieces then fit in 32 bits: extent <= write_len.
HELPER_INLINE int xor_ref_valid(const struct xor_ref *r, __u32 write_len) {
  __u32 n = xor_ref_pieces(r);
  if (n == 0 || (n == 1 && (r->period || r->gap)))
    return 0;
  __u64 ext = r->len + (__u64)(n - 1) * r->gap;
  return (__u64)r->write_off + ext <= write_len;
}

// xor_ref_reaches_end reports whether r, well formed and within a write of
// write_len bytes, ends no more than slack bytes before the write's end:
// what follows it there can only be framing (a placeholder cut by HTTP
// framing at the write's end goes on after the gap, in the next write).
HELPER_INLINE int xor_ref_reaches_end(const struct xor_ref *r, __u32 write_len,
                                      __u32 slack) {
  if (!xor_ref_valid(r, write_len))
    return 0;
  __u32 end = r->write_off + xor_ref_extent(r);
  return write_len - end <= slack;
}

// xor_ref_piece returns piece j of r (0-based): its write offset, delta
// offset and length; 0 when r has no piece j.
HELPER_INLINE __u32 xor_ref_piece(const struct xor_ref *r, __u32 j,
                                  __u32 *woff, __u32 *doff) {
  __u32 n = xor_ref_pieces(r);
  if (j >= n)
    return 0;
  if (j == 0) {
    *woff = r->write_off;
    *doff = r->delta_off;
    return r->first;
  }
  __u32 done = r->first + (j - 1) * r->period;
  *woff = r->write_off + done + j * (__u32)r->gap;
  *doff = r->delta_off + done;
  __u32 left = r->len - done;
  return left < r->period ? left : r->period;
}

// xor_ref_piece_at returns the first piece of r that ends after write
// offset off (xor_ref_pieces(r) when none does).
HELPER_INLINE __u32 xor_ref_piece_at(const struct xor_ref *r, __u32 off) {
  __u32 n = xor_ref_pieces(r);
  if (n <= 1 || off < r->write_off + r->first)
    return off < r->write_off + r->len ? 0 : n;
  __u32 base = r->write_off + r->first + r->gap; // piece 1's first byte
  if (off < base)
    return 1;
  __u32 stride = r->period + r->gap;
  __u32 rel = off - base;
  __u32 j = 1 + rel / stride;
  if (rel % stride >= r->period)
    j++; // in the gap after piece j: the next one
  if (j >= n)
    return n;
  if (j == n - 1 && off >= r->write_off + xor_ref_extent(r))
    return n; // past the last piece, which may be shorter than period
  return j;
}

// xor_ref_window_pieces returns how many of r's pieces a window of w write
// bytes (a TLS record's plaintext) overlaps at most. A window over m >= 2
// pieces holds the last byte of the first, m - 1 gaps, m - 2 whole periods
// (a piece other than the first and the last carries period bytes) and the
// first byte of the last: w >= 2 + gap + (m - 2) * (period + gap).
HELPER_INLINE __u32 xor_ref_window_pieces(const struct xor_ref *r, __u32 w) {
  __u32 n = xor_ref_pieces(r);
  if (n <= 1 || w < 2 + (__u32)r->gap)
    return n ? 1 : 0;
  __u32 m = 2 + (w - 2 - r->gap) / (r->period + r->gap);
  return m < n ? m : n;
}

// xor_refs_prepend makes one write of two consecutive memory-BIO writes of a
// connection: the first's references prev[0 .. n_prev), of a write of
// prev_len bytes, go before the second's refs[0 .. n), which move up by
// prev_len, all in refs (bpf_xor_path: an application that encrypts several
// writes before one send, as Bun cuts a request into 16 KiB writes). The
// second's first reference joins the first's last when it continues the
// placeholder the first cut at its end (prescan_continue): one placeholder
// stays one reference however many writes it spans. Returns the references
// of the joined write, or 0 when they are more than XOR_MAX_REFS (refs is
// then unchanged).
HELPER_INLINE __u32 xor_refs_prepend(struct xor_ref *refs, __u32 n,
                                     const struct xor_ref *prev, __u32 n_prev,
                                     __u32 prev_len) {
  if (n > XOR_MAX_REFS || n_prev > XOR_MAX_REFS)
    return 0;
  __u32 join = 0;
  if (n && n_prev) {
    const struct xor_ref *a = &prev[(n_prev - 1) & (XOR_MAX_REFS - 1)];
    __u64 ka, kb;
    __builtin_memcpy(&ka, &a->key, sizeof(ka));
    __builtin_memcpy(&kb, &refs[0].key, sizeof(kb));
    // Plain references only: a framed one's pieces could not run on
    // across the two writes' boundary as one stride.
    if (ka == kb && a->gen == refs[0].gen && refs[0].write_off == 0 &&
        a->first == a->len && refs[0].first == refs[0].len &&
        a->write_off + a->len == prev_len &&
        refs[0].delta_off == a->delta_off + a->len)
      join = 1;
  }
  __u32 total = n_prev + n - join;
  if (total > XOR_MAX_REFS)
    return 0;
  __u32 joined_len = join ? refs[0].len : 0;
  // The second write's own references move up, the last first: each one's
  // place (n_prev + j - join) is at or after its own.
  for (__u32 i = 0; i < XOR_MAX_REFS; i++) {
    __u32 j = XOR_MAX_REFS - 1 - i;
    if (j < join || j >= n)
      continue;
    __u32 d = (n_prev + j - join) & (XOR_MAX_REFS - 1);
    refs[d] = refs[j];
    refs[d].write_off += prev_len;
  }
  for (__u32 i = 0; i < XOR_MAX_REFS && i < n_prev; i++)
    refs[i] = prev[i];
  if (join) {
    refs[(n_prev - 1) & (XOR_MAX_REFS - 1)].len += joined_len;
    refs[(n_prev - 1) & (XOR_MAX_REFS - 1)].first += joined_len;
  }
  return total;
}

// ============================================================================
// Pending writes (kprobe -> tc): ledger_inbox + ledger_pending
//
// The tcp_sendmsg kprobe publishes every write that has references; tc adopts
// them, in publication order, when it sees the connection's segments. A
// connection can have any number published and not adopted yet: everything
// its socket holds back (a new connection's congestion window, a busy one)
// waits there, hundreds of writes for a long header sent 4 KiB at a time.
// So the writes are not kept per connection but in one node-wide pool,
// ledger_pending (BPF_MAP_TYPE_HASH, preallocated, its size set at load from
// --ledger-pending-writes), keyed by (connection, epoch, seq); per
// connection, ledger_inbox (LRU_HASH keyed by struct ledger_key) only numbers
// them. A write that finds the pool full is not published, and neither is
// the rest of a placeholder it cut (ledger_inbox.poison): fail closed.
//
// Single writer, the tcp_sendmsg kprobe (a TLS library serializes the writes
// of a connection). It inserts the write's slot under the next seq
// (BPF_NOEXIST), then stores the connection's inbox whole (copied into its
// per-CPU scratch, next_seq advanced) with bpf_map_update_elem. No atomics:
// arm64's JIT has none but add before Linux 6.0, and a kprobe cannot use a
// map with a bpf_spin_lock. tc only reads the inbox; it deletes from the
// pool what it adopted, and keeps its place in its own state
// (ledger_conn.adopted_seq). The lifecycle sweep deletes slots past their
// TTL that tc never adopted (a closed socket's, an evicted inbox's).
//
// A copy tc makes can tear: a hash element deleted (or replaced, for the
// inbox) is reused at once, not after an RCU grace period, so another update
// can rewrite it while tc copies it. Both carry a checksum, the slot's keyed
// by its pool key (a slot recycled for another connection, whole, does not
// pass for this one's); tc ignores a copy whose checksum does not match and
// reads it again on the next segment. notes/ledger-design.md §1.2 has the
// protocol and why it holds under concurrency.
// ============================================================================

// A connection as both sides see it: struct tc_dest_key plus the
// destination port. Without the port, two live sockets of one container can
// share a key: Linux gives an ephemeral source port to several connections
// whose destinations differ (__inet_hash_connect), so two connections to two
// ports of one address (HTTPS and gRPC of one host) would overwrite each
// other's published writes. Both sides agree on every field: no DNAT happens
// before tc on the host side of the pod's veth (kube-proxy's runs after it, at
// PREROUTING), and a socket load balancer (Cilium's) rewrites the socket's
// destination, which the kprobe reads, as well as its packets'.
//   kprobe: sock_dst_addr(sk), bpf_htons(skc_num), skc_dport,
//           bpf_get_current_cgroup_id()
//   tc:     the socket's destination (bpf_sk_fullsock), the TCP header's source
//           and destination ports, bpf_skb_cgroup_id()
struct ledger_key {
  __u8 dst_ip[16];  // IPv4-mapped IPv6, or IPv6
  __u16 src_port;   // network byte order
  __u16 dst_port;   // network byte order
  __u32 _pad;       // 0
  __u64 cgroup_id;
};
_Static_assert(sizeof(struct ledger_key) == 32, "ledger_key layout");

// Memory-BIO writes an inbox remembers, so that a write is published once on
// a connection (ledger_inbox.membio_recent).
#define LEDGER_MEMBIO_RECENT 4

// ledger_slot.flags
#define LEDGER_SLOT_MEMBIO 0x1 // memory-BIO write (Node, Bun)
#define LEDGER_SLOT_ANCHORED 0x2 // with LEDGER_SLOT_MEMBIO: write_seq is the write's
                                 // place in the TLS stream: OpenSSL's, the ClientHello's
                                 // sequence number plus the bytes the SSL wrote to its
                                 // BIO before the write; BoringSSL's, its connection's
                                 // record count (membio_count, ledger.h), with frag set:
                                 // every record of the write is then exactly of the
                                 // length the count gave it. The producer publishes
                                 // no memory-BIO write without it.

// How long a slot (and the references in it) stays valid after the uprobe
// looked the secrets up: the secret store keeps a generation whole for at
// least 30 s after secret_map stops pointing at it.
#define LEDGER_SLOT_TTL_NS 10000000000ULL // 10 s
#define LEDGER_REC_TTL_NS 25000000000ULL  // a decided record re-applies its deltas
                                          // (retransmissions) until created_at + 25 s

struct ledger_slot {
  __u64 seq;           // publish number in this inbox epoch: 1, 2, ...; 0 = empty
  __u64 created_at;    // bpf_ktime_get_ns() when the uprobe looked up the oldest ref's entry
  __u64 membio_id;     // LEDGER_SLOT_MEMBIO: (tgid << 32) | the uprobe's write counter,
                       // so one write is decided on one connection only; else 0
  __u8 h[16];          // the GHASH key the write's records are encrypted under
                       // (tls_conn_state.ghash_h form): per write, as TLS 1.3 KeyUpdate
                       // changes it mid-connection
  __u32 write_seq;     // tcp_sock.write_seq at the kprobe: the write's first header
  __u32 write_len;     // the write's plaintext length
  __u16 version;       // TLS_VERSION_1_2 or TLS_VERSION_1_3; 0: unknown (see notes)
  __u8 nonce_len;      // 8 (TLS 1.2), 0 (TLS 1.3), TLS_NONCE_UNKNOWN with version 0
  __u8 flags;          // LEDGER_SLOT_*
  __u16 n_refs;        // 1 .. XOR_MAX_REFS, in write_off order, not overlapping,
                       // each xor_ref_valid in write_len
  __u16 frag;          // memory BIO, not anchored: the library's record size
                       // (BoringSSL's max_send_fragment): every record of the write
                       // but its last carries frag bytes. 0: unknown, the write must
                       // fit one record
  struct xor_ref refs[XOR_MAX_REFS];
  __u64 csum;          // ledger_pending_csum: its key, then everything above
};
_Static_assert(sizeof(struct ledger_slot) == 208, "ledger_slot layout");

// The rest of a placeholder whose write was not published (the pool was
// full): a later write of the connection that continues it is not published
// with it either, so that the peer gets the placeholder's rest as written,
// not a mix of real and placeholder bytes past the refusal.
struct ledger_poison {
  struct secret_key key; // the placeholder's store entry
  __u32 gen;             // 0: none
  __u32 delta_off;       // where its continuation would start, in the entry's delta
};

struct ledger_inbox {
  __u64 epoch;     // random when the entry is created (bpf_get_prandom_u32() | 1): tc
                   // restarts adopted_seq when it changes (LRU eviction, new socket),
                   // and the pool keys hold it (an older epoch's slots are never read)
  __u64 next_seq;  // seq of the next write published: ledger_pending holds 1 .. next_seq - 1
                   // but those tc adopted
  __u64 cookie;    // the socket's cookie (sk->__sk_common.skc_cookie), 0 when not set:
                   // a different socket behind the same ledger_key resets the entry
  __u64 membio_recent[LEDGER_MEMBIO_RECENT]; // the last memory-BIO writes published
                                             // (ledger_slot.membio_id), 0: none
  struct ledger_poison poison;
  __u64 csum;      // ledger_inbox_csum of everything above
};
_Static_assert(sizeof(struct ledger_inbox) == 80, "ledger_inbox layout");

// A pending write's place in the pool: its connection, the inbox epoch and
// the seq it was published under.
struct ledger_pending_key {
  struct ledger_key conn;
  __u64 epoch;
  __u64 seq;
};
_Static_assert(sizeof(struct ledger_pending_key) == 48, "ledger_pending_key layout");

#define LEDGER_SLOT_WORDS ((sizeof(struct ledger_slot) - sizeof(__u64)) / 8)

// An 8-byte word of a struct read in place: may_alias, as the checksum reads
// the slot's fields as words.
typedef __u64 __attribute__((__may_alias__)) ledger_word;

// ledger_fnv: FNV-1a over n 8-byte words, from h. Not a MAC: the checksums
// only have to tell a torn copy (two values' bytes mixed) from a whole one.
// Constant bound, no branch. The words are loaded in place (the structs are
// 8-byte aligned): copied out with __builtin_memcpy, clang unrolls the loop
// and gives every copy a stack slot, past the BPF stack limit.
#define LEDGER_FNV_OFFSET 0xcbf29ce484222325ULL
HELPER_INLINE __u64 ledger_fnv(__u64 h, const void *p, __u32 n) {
  const ledger_word *w = (const ledger_word *)p;
  for (__u32 i = 0; i < n; i++)
    h = (h ^ w[i]) * 0x100000001b3ULL;
  return h;
}

// ledger_slot_csum: FNV-1a over the slot's 8-byte words but csum.
HELPER_INLINE __u64 ledger_slot_csum(const struct ledger_slot *s) {
  return ledger_fnv(LEDGER_FNV_OFFSET, s, LEDGER_SLOT_WORDS);
}

// ledger_pending_csum: a pool slot's checksum, over its key, then its words
// but csum. Keyed: a slot tc copies while its element is reused for another
// connection's write is torn, or that write whole, which the key tells apart.
HELPER_INLINE __u64 ledger_pending_csum(const struct ledger_slot *s,
                                        const struct ledger_pending_key *k) {
  return ledger_fnv(ledger_fnv(LEDGER_FNV_OFFSET, k, sizeof(*k) / 8), s,
                    LEDGER_SLOT_WORDS);
}

// ledger_inbox_csum: FNV-1a over the inbox's 8-byte words but csum.
HELPER_INLINE __u64 ledger_inbox_csum(const struct ledger_inbox *in) {
  return ledger_fnv(LEDGER_FNV_OFFSET, in, (sizeof(*in) - sizeof(__u64)) / 8);
}
_Static_assert(_Alignof(struct ledger_inbox) == 8, "ledger_inbox is read as words");
_Static_assert(_Alignof(struct ledger_pending_key) == 8, "ledger_pending_key is read as words");
_Static_assert(_Alignof(struct ledger_slot) == 8, "ledger_slot is read as words");

// ============================================================================
// The tc ledger (tc only): ledger_conn, one per socket with writes to patch,
// in BPF_MAP_TYPE_SK_STORAGE (ledger_sk); its decided records in ledger_recs.
//
// sk_storage, because the ledger then lives exactly as long as its socket:
// the kernel frees it with the socket, after an RCU grace period, and the skb
// tc is processing holds a reference to that socket, so no ledger can be
// freed, or its memory reused for another connection, while tc works on it.
// A map keyed by connection would need deleting by someone, and a hash
// element deleted while another CPU holds a pointer to it can be reused for
// another connection under that pointer; its size would also cap the rate of
// new connections (entries outlive their sockets until swept).
// notes/ledger-design.md §1.3 has the comparison.
//
// Tests: BPF_PROG_TEST_RUN gives every run a new dummy socket, so per-socket
// state does not survive from one test segment to the next. With the
// load-time constant ledger_storage_hash set (tests only), the ledger is
// instead in ledger_conns, a hash map keyed by struct ledger_key; cookie then
// guards against a 4-tuple reused by another socket (0: not checked), and
// the lifecycle sweep deletes entries idle for over LEDGER_IDLE_SWEEP_NS.
// Production leaves it 0, and the verifier prunes that path.
//
// lock guards owner only: the program that sets owner holds the ledger for
// one packet's chain of tail calls (no bpf_loop or helper call under the
// lock itself).
// ============================================================================

#define LEDGER_IDLE_SWEEP_NS 60000000000ULL // tests' ledger_conns: 60 s idle: swept

#define LEDGER_MAX_WRITES 4 // adopted writes not yet followed to their end

// Decided records a connection keeps until acknowledged or expired: its
// window of ordinals in ledger_recs. 64 MiB of 16 KiB records (a 1 MiB value
// is 64 of them), more than any send buffer holds unacknowledged. The node's
// ledger_recs (sized at load from the controller's --ledger-bytes) is the
// limit that matters; a record refused for either limit taints its
// placeholders (they go out as written, never in part).
#define LEDGER_MAX_RECS_PER_CONN 4096
#define LEDGER_REC_SEARCH_STEPS 13 // binary search over the window: log2(4096) + 1
// Decided records looked at for one segment. A segment over this many is
// dropped: TCP retransmits at most one MSS of it at a time (tcp_retransmit_skb
// fragments larger skbs), 9000 / 22 bytes per record at most.
#define LEDGER_APPLY_MAX_RECS 512
#define LEDGER_GC_STEPS 64 // records freed per segment (acknowledged or expired)

// The controller's sweep deletes ledger_recs entries past expires_at +
// LEDGER_REC_SWEEP_GRACE_NS (those of closed sockets: a live ledger frees its
// own). tc never uses a record past expires_at, and a tc chain lasts
// microseconds: no program holds a pointer to an entry by then.
#define LEDGER_REC_SWEEP_GRACE_NS 10000000000ULL

// A write's records are full but its last: OpenSSL and BoringSSL cut a write
// into max_send_fragment records (512 at least), Go crypto/tls into records of
// at least 1179 bytes (dynamic sizing: an MSS estimate of 1208 less overhead).
// A record of a write's chain that is neither its last nor this long, or that
// holds more than the rest of the write, is not the write's: a TLS 1.3
// post-handshake message (KeyUpdate, 5 bytes; the producer anchors past those
// it writes first) looks like application data on the wire. The write is
// then refused from that record on (ledger_rec_fits_write).
#define LEDGER_MIN_FRAGMENT 512

#define LEDGER_IDLE 0      // no write being followed
#define LEDGER_FOLLOWING 1 // the cursor follows writes[w_head]'s records
#define LEDGER_LOST 2      // lost track: no record of the current write is decided
#define LEDGER_NEW 3       // (re)set, no write followed yet: follow_end and sent_end
                           // come from the first write's anchor (none of a write's
                           // bytes can pass before its slot is published, whatever
                           // segment, reordered, made the ledger)

// A decided record's change: delta bytes [delta_off, delta_off + len) of the
// entry (key, gen), XORed into ciphertext [seq, seq + len). Laid out like
// ghash_job_span, with the sequence number for ct_off.
struct ledger_range {
  struct secret_key key;
  __u32 gen;
  __u32 delta_off;
  __u32 len;
  __u32 seq;
};
_Static_assert(sizeof(struct ledger_range) == 24, "ledger_range layout");

// ledger_recs' key: the ledger's id (random per ledger, so a new socket's
// ledger never finds a former one's records) and the record's ordinal
// (records get consecutive ordinals in decision order, which is sequence
// order: a connection's are found by binary search over its window).
struct ledger_rec_key {
  __u64 id;
  __u32 ord;
  __u32 _pad;
};
_Static_assert(sizeof(struct ledger_rec_key) == 16, "ledger_rec_key layout");

struct ledger_rec {
  __u32 hdr_seq;    // the record is [hdr_seq, hdr_seq + end_off)
  __u32 end_off;
  __u32 tag_seq;    // hdr_seq + tag_off
  __u32 n_ranges;   // 0: freed (a missing chunk), kept for the window's order
  __u64 expires_at; // slot.created_at + LEDGER_REC_TTL_NS: non-decreasing with ord
  __u64 id;         // its key, checked after each lookup
  __u32 ord;
  __u32 _pad;
  __u8 tag_delta[16];
  struct ledger_range ranges[XOR_MAX_REFS];
};
_Static_assert(sizeof(struct ledger_rec) == 152, "ledger_rec layout");

// Records looked at from a memory-BIO candidate anchor for the write's first
// one, or from an exact anchor for small records the library wrote into its
// BIO at the write's start (a TLS 1.3 KeyUpdate) before it.
#define LEDGER_MEMBIO_SCAN 8

struct ledger_write {
  struct ledger_slot slot; // as adopted (checksum verified)
  __u32 refused_refs;      // refs left unpatched: one of their records was refused
  __u32 scanned;           // memory BIO: records looked at for the write's first one
};

struct ledger_conn {
  struct bpf_spin_lock lock;
  __u32 owner;             // 0, or bpf_get_smp_processor_id() + 1 of the holder
                           // (one chain per CPU at a time: ledger_chain)
  __u64 owner_since;       // bpf_ktime_get_ns(); a holder older than
                           // LEDGER_OWNER_STALE_NS is taken over (a failed tail call)
  __u64 inbox_epoch;       // ledger_inbox.epoch adopted_seq counts in
  __u64 adopted_seq;       // last slot seq adopted
  __u64 miss_since;        // a published slot not found in ledger_pending since then
                           // (ledger_adopt); 0: none
  struct ledger_cursor cur;     // the record chain of writes[w_head]
  struct ledger_hdr_acc acc;    // the next header, as far as seen
  __u32 state;             // LEDGER_IDLE / _FOLLOWING / _LOST / _NEW
  __u32 sent_end;          // end of the furthest segment passed (serial max)
  __u32 follow_end;        // seq after the last record followed: anchors before it are
                           // retries of a write already followed
  __u32 w_head;            // writes[] ring: oldest adopted write
  __u64 stall_since;       // first drop waiting for the next header, 0 when not stalled
  __u32 w_count;
  __u32 _pad;
  __u64 cookie;            // tests' ledger_conns: the socket's cookie (0: not checked)
  __u64 last_used;         // bpf_ktime_get_ns() of the last segment; 0: not set up yet
  __u64 id;                // ledger_rec_key.id of its records, never 0
  __u32 rec_first;         // ordinal of the oldest record kept
  __u32 rec_next;          // ordinal of the next record decided
  struct ledger_write writes[LEDGER_MAX_WRITES];
};
_Static_assert(sizeof(struct ledger_write) == 216, "ledger_write layout");
_Static_assert(sizeof(struct ledger_conn) == 120 + 216 * LEDGER_MAX_WRITES,
               "ledger_conn layout (984 bytes)");

// A holder older than this is taken over (ledger_conn.owner, ledger_chain):
// only a chain that ended without releasing (the GHASH stage's tail call
// back failed: a prog_array slot emptied) leaves one, never in steady state.
// It is long because on PREEMPT_RT (6.18+ without PREEMPT_RT_NEEDS_BH_LOCK)
// softirq is preemptible and a live chain can be scheduled out for a while:
// taking it over then would let two chains change one ledger.
#define LEDGER_OWNER_STALE_NS 1000000000ULL // 1 s: a tc chain takes microseconds
#define LEDGER_STALL_NS 1000000000ULL     // 1 s waiting for a header: LEDGER_LOST
// A published slot tc does not find in ledger_pending is not visible yet (a
// segment of an earlier write, on a CPU that read the inbox ahead of the
// pool), or was swept, far past its TTL. The first is over in nanoseconds:
// tc looks again on the next segment, and gives the slot up (ledger_slot_lost)
// when it is still missing this long after it first was.
#define LEDGER_MISS_NS 10000000ULL        // 10 ms
#define LEDGER_MAX_HDRS_PER_SKB 32768     // headers followed per skb (bpf_loop bound):
                                          // 512 KiB BIG TCP skb / 22-byte records
#define LEDGER_MAX_DECISIONS_PER_SKB 12   // 2 tail calls each, under the limit of 33

// ============================================================================
// The GHASH stage: struct ghash_job, its map and TC_PROG_GHASH_STAGE are
// ghash-engine's (PLAN.md "GHASH stage"). The ledger fills the job for one
// record, its pieces as spans (ledger_range minus seq, ct_off = the piece's
// rec_off), with next_prog = TC_PROG_LEDGER_RESUME, and tail-calls
// TC_PROG_GHASH_STAGE.
// tc_prog_array slots: 0 unused (tc_ghash_update's, before the ledger), 1 the GHASH
// stage, 2 the ledger's resume program, 3 spare: max_entries becomes
// TC_PROG_ARRAY_LEN.
// ============================================================================

#define TC_PROG_LEDGER_RESUME 2
#define TC_PROG_ARRAY_LEN 4

#endif // KLOAK_LEDGER_TYPES_H
