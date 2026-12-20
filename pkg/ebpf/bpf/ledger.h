// ledger.h — Pure logic for the tc ledger (spinningfactory/kloak#383, phases
// 2 and 3): positions in TCP sequence space, TLS record framing in that
// space, and the mapping of a write's plaintext ranges onto the records and
// segments that carry them. Compiled like helpers.h: __always_inline eBPF
// when __BPF__ is defined, plain C otherwise (ledger_test.c).
//
// Why sequence space. tc sees a connection's byte stream as segments: GSO
// super-packets of up to 64 KB (more with BIG TCP) on first transmission,
// and later retransmissions of any part of it, rebuilt by TCP from the
// unpatched data in its retransmit queue (tc writes a private copy of the
// skb: skb_ensure_writable). A placeholder of a write may lie in a record
// that spans several segments, in several records, and its record's tag in
// yet another segment. Keyed by sequence number, every byte the patch
// changes has one position, whatever segment carries it and however often:
// tc applies to each segment the part of each range that the segment holds.
//
// The helpers below compute those parts. They hold no state and touch no
// skb, so the BPF side can call them from bpf_loop callbacks and test them
// here. Constraints are those of helpers.h: no loop bounded by a variable,
// array indices masked, arithmetic range checks where a comparison would
// make the verifier walk a branch per byte.
//
// Wrap-around. Sequence numbers wrap at 2^32. Every helper takes a range as
// (start, length), never (start, end), and compares positions as offsets
// from a start, modulo 2^32: an offset below a length lies in the range. It
// is exact as long as each length is at most LEDGER_SEQ_MAX_LEN (2^31), the
// same bound TCP's own before()/after() rely on, and as long as no ledger
// entry outlives 2^31 bytes of the connection (TTL and snd_una retire them
// much earlier).

#ifndef KLOAK_LEDGER_H
#define KLOAK_LEDGER_H

#include "helpers.h"

// ============================================================================
// Sequence space
// ============================================================================

// The longest range or segment the helpers take. Two arcs of the 2^32 circle
// whose lengths add up to at most 2^32 overlap in at most one arc, which
// starts where one of them starts: that is what makes ledger_seq_overlap
// exact.
#define LEDGER_SEQ_MAX_LEN 0x80000000U

// ledger_seq_before reports whether sequence number a comes before b
// (RFC 1982 serial-number arithmetic, as TCP's before()).
HELPER_INLINE int ledger_seq_before(__u32 a, __u32 b) {
  return (__u32)(a - b) >= 0x80000000U;
}

// The bytes a range and a segment have in common.
struct ledger_overlap {
  __u32 pkt_off;   // offset of the first common byte in the segment
  __u32 range_off; // offset of that byte in the range
  __u32 len;       // common bytes; 0 (and both offsets 0) when disjoint
};

// ledger_seq_overlap computes the overlap of the range [lo, lo + range_len)
// with the segment [pkt_seq, pkt_seq + pkt_len), and returns its length.
// Lengths above LEDGER_SEQ_MAX_LEN overlap nothing.
//
// The segment starts inside the range, or the range starts inside the
// segment, or they are disjoint: with both lengths at most 2^31 the first two
// cannot both hold unless the starts are equal (the first is taken), so the
// two offsets below decide it without a serial comparison.
HELPER_INLINE __u32 ledger_seq_overlap(__u32 lo, __u32 range_len,
                                       __u32 pkt_seq, __u32 pkt_len,
                                       struct ledger_overlap *o) {
  o->pkt_off = 0;
  o->range_off = 0;
  o->len = 0;
  if (range_len == 0 || pkt_len == 0 || range_len > LEDGER_SEQ_MAX_LEN ||
      pkt_len > LEDGER_SEQ_MAX_LEN)
    return 0;
  __u32 seg_in_range = pkt_seq - lo; // where the segment starts, in the range
  __u32 range_in_seg = lo - pkt_seq; // where the range starts, in the segment
  if (seg_in_range < range_len) {
    __u32 n = range_len - seg_in_range;
    o->range_off = seg_in_range;
    o->len = n < pkt_len ? n : pkt_len;
  } else if (range_in_seg < pkt_len) {
    __u32 n = pkt_len - range_in_seg;
    o->pkt_off = range_in_seg;
    o->len = n < range_len ? n : range_len;
  }
  return o->len;
}

// ledger_len_m1 returns n - 1 (2^64 - 1 for n = 0), hidden from clang, for
// the size argument of a BPF helper that takes 1 to max bytes
// (bpf_skb_load_bytes / bpf_skb_store_bytes: ARG_CONST_SIZE). Use it as
//
//   __u64 m = ledger_len_m1(o.len);
//   if (m >= max)          // n == 0 or n > max
//     return ...;
//   bpf_skb_load_bytes(skb, off, buf, m + 1);
//
// The lengths the helpers below compute are bounded (a tag piece by 16, a
// header piece by 5, a chunk span by SECRET_CHUNK_LEN) and nonzero when
// they overlap, and clang knows it, so it drops a caller's own `n == 0 || n
// > max` check; the verifier does not keep those bounds through their
// arithmetic (it loses them where clang zero-extends a 32-bit result), and
// rejects the call as a possibly zero-sized or unbounded access. Measured
// with clang 18, each part of the pattern is needed:
// - barrier_var hides the value from clang, as sni_idx does an offset, so
//   the check stays;
// - the zero check is an unsigned range comparison on the value passed: the
//   verifiers of Linux 6.1 and 6.6 do not narrow [0, max] to [1, max] on n
//   != 0 (7.2's does), and clang turns n < 1 into n == 0, hence n - 1;
// - 64-bit: a 32-bit value is zero-extended into copies, and clang checks
//   one and passes another, whose bound the verifier does not know.
HELPER_INLINE __u64 ledger_len_m1(__u32 n) {
  __u64 m = (__u64)n - 1;
  barrier_var(m);
  return m;
}

// ledger_range_acked reports whether every byte of [lo, lo + len) was
// cumulatively acknowledged: lo + len <= snd_una as serial numbers. TCP
// never sends acknowledged bytes again (tcp_retransmit_skb trims them off
// the head of a retransmission), so a ledger entry whose ranges and tag are
// all acknowledged can be freed. A stale snd_una (tc reads it without the
// socket lock, bpf_tcp_sock) is only older, which keeps entries longer.
// Should a segment still carry acknowledged bytes after its entry was freed
// (it left TCP before the ACK arrived), the receiver discards them as a
// duplicate: TCP does not compare retransmitted data.
HELPER_INLINE int ledger_range_acked(__u32 lo, __u32 len, __u32 snd_una) {
  return !ledger_seq_before(snd_una, lo + len);
}

// ledger_rec_untouched reports whether none of the bytes from first_change
// on has left tc yet, sent_end being the end of the furthest segment tc
// passed on the connection before the current one. A record is patched all
// or nothing: tc decides it at its header, and only while its first changed
// byte (a patch, or else its tag) is still to come. Otherwise a byte of it
// left as the TLS library wrote it, and the record cannot be made
// consistent with its tag any more. tc holds back (drops) a segment that
// reaches past a header it has not seen, so this refuses a record only when
// the ledger learned of a write late (notes/ledger-design.md).
HELPER_INLINE int ledger_rec_untouched(__u32 first_change, __u32 sent_end) {
  return !ledger_seq_before(first_change, sent_end);
}

// ============================================================================
// TLS records in sequence space
// ============================================================================

#define TLS_RECORD_HDR_LEN 5
#define TLS_GCM_TAG_LEN 16
#define TLS_GCM_EXPLICIT_NONCE_LEN 8 // TLS 1.2 AES-GCM (RFC 5288 §3)
#define TLS_VERSION_1_2 0x0303
#define TLS_VERSION_1_3 0x0304
#define TLS_MAX_PLAINTEXT_LEN 16384 // 2^14 (RFC 5246 §6.2.1, RFC 8446 §5.1)

// AES-GCM application_data record lengths (TLSCiphertext.length):
//   TLS 1.2: explicit nonce (8) + plaintext (at most 2^14, null compression)
//            + tag (16);
//   TLS 1.3: plaintext + inner content type (1) + padding + tag (16), the
//            inner plaintext at most 2^14 + 1 (RFC 8446 §5.4). The record
//            version is 0x0303 in both.
// Bounds tighter than tls_record_hdr_kind's (which also takes other record
// types and versions): the ledger follows headers at positions it computed,
// so a header out of these bounds means it lost track of the stream.
#define LEDGER_TLS12_MIN_REC_LEN (TLS_GCM_EXPLICIT_NONCE_LEN + TLS_GCM_TAG_LEN)
#define LEDGER_TLS12_MAX_REC_LEN (LEDGER_TLS12_MIN_REC_LEN + TLS_MAX_PLAINTEXT_LEN)
#define LEDGER_TLS13_MIN_REC_LEN (1 + TLS_GCM_TAG_LEN)
#define LEDGER_TLS13_MAX_REC_LEN (LEDGER_TLS13_MIN_REC_LEN + TLS_MAX_PLAINTEXT_LEN)

// The layout of one record, offsets from the first byte of its header. The
// GHASH ciphertext (C in NIST SP 800-38D) is [ct_off, ct_off + ct_len); the
// application plaintext, whose byte i is ciphertext byte i (CTR mode), is
// its first pt_len bytes.
struct ledger_rec_layout {
  __u32 rec_len;   // TLSCiphertext.length: the bytes after the header
  __u32 end_off;   // the next record's header: TLS_RECORD_HDR_LEN + rec_len
  // Set for LEDGER_REC_APPDATA only (0 otherwise):
  __u32 ct_off;    // first ciphertext byte: header + explicit nonce
  __u32 ct_len;    // ciphertext bytes before the tag
  __u32 pt_len;    // application plaintext bytes: ct_len, minus the inner
                   // content type in TLS 1.3
  __u32 tag_off;   // first tag byte: ct_off + ct_len
  __u32 ct_blocks; // GHASH ciphertext blocks: ceil(ct_len / 16)
};

// ledger_parse_rec results.
#define LEDGER_REC_INVALID 0 // not a record header, or not one the ledger can lay out
#define LEDGER_REC_OTHER 1   // a record without application data (ChangeCipherSpec,
                             // alert, handshake): followed, never patched
#define LEDGER_REC_APPDATA 2 // an AES-GCM application_data record

// ledger_parse_rec lays out the record whose 5-byte header is hdr, on a
// connection that negotiated TLS version `version` (TLS_VERSION_1_2 or
// TLS_VERSION_1_3) with an AES-GCM cipher suite, whose explicit nonce is
// nonce_len bytes long (8 in TLS 1.2, 0 in TLS 1.3; the connection's
// tls_conn_state.nonce_len). Any other version or nonce length is refused:
// TLS_NONCE_UNKNOWN leaves the layout undecidable, and the ledger must not
// guess it (a wrong guess shifts every patch by 8 bytes).
//
// Assumptions, which the ledger cannot check without the keys:
// - TLS 1.3 records carry no padding. With padding, the record's
//   application plaintext is shorter than pt_len, and a write's later bytes
//   would be mapped to the wrong record. Go's crypto/tls and BoringSSL
//   cannot pad (their sealers add only the content type: (*halfConn).encrypt,
//   do_seal_record). OpenSSL pads when configured to
//   (SSL_CTX_set_block_padding, SSL_CTX_set_record_padding_callback, and
//   from 3.4 SSL_CTX_set_block_padding_ex for handshake records), and the
//   uprobe refuses the writes of a TLS 1.3 connection that does
//   (ossl_write_pads, at the offsets the controller reads from the build:
//   opensslPaddingOffsets).
// - In TLS 1.3 every record after the handshake is application_data on the
//   wire: a post-handshake message (KeyUpdate, the client's post-handshake
//   authentication) looks like one, and would be taken for the write's
//   data if it came between the write's records. Writes are serialized by
//   the TLS library, and these messages are written between writes, but an
//   OpenSSL KeyUpdate queued by SSL_key_update goes out at the start of the
//   next SSL_write, ahead of its records (see notes/ledger-design.md).
// - No TLS 1.2 compression (disabled everywhere since CRIME).
HELPER_INLINE int ledger_parse_rec(const __u8 hdr[TLS_RECORD_HDR_LEN],
                                   __u32 version, __u32 nonce_len,
                                   struct ledger_rec_layout *l) {
  l->rec_len = 0;
  l->end_off = 0;
  l->ct_off = 0;
  l->ct_len = 0;
  l->pt_len = 0;
  l->tag_off = 0;
  l->ct_blocks = 0;

  __u32 min_len, max_len, inner_type;
  if (version == TLS_VERSION_1_3 && nonce_len == 0) {
    min_len = LEDGER_TLS13_MIN_REC_LEN;
    max_len = LEDGER_TLS13_MAX_REC_LEN;
    inner_type = 1;
  } else if (version == TLS_VERSION_1_2 &&
             nonce_len == TLS_GCM_EXPLICIT_NONCE_LEN) {
    min_len = LEDGER_TLS12_MIN_REC_LEN;
    max_len = LEDGER_TLS12_MAX_REC_LEN;
    inner_type = 0;
  } else {
    return LEDGER_REC_INVALID;
  }

  __u32 rec_len = 0;
  int kind = tls_record_hdr_kind(hdr, &rec_len);
  if (kind == TLS_REC_INVALID)
    return LEDGER_REC_INVALID;
  if (kind == TLS_REC_SKIPPABLE) {
    l->rec_len = rec_len;
    l->end_off = TLS_RECORD_HDR_LEN + rec_len;
    return LEDGER_REC_OTHER;
  }
  // Application data is protected: its record version is 0x0303 in TLS 1.2
  // and 1.3 alike (RFC 8446 §5.2).
  if (hdr[1] != 0x03 || hdr[2] != 0x03 || rec_len < min_len ||
      rec_len > max_len)
    return LEDGER_REC_INVALID;

  __u32 ct_len = rec_len - nonce_len - TLS_GCM_TAG_LEN;
  l->rec_len = rec_len;
  l->end_off = TLS_RECORD_HDR_LEN + rec_len;
  l->ct_off = TLS_RECORD_HDR_LEN + nonce_len;
  l->ct_len = ct_len;
  l->pt_len = ct_len - inner_type;
  l->tag_off = l->ct_off + ct_len;
  l->ct_blocks = (ct_len + 15) / 16;
  return LEDGER_REC_APPDATA;
}

// A record header that may arrive in pieces: split across two segments, or
// seen partly in a retransmission. Bytes are merged by position, so pieces
// may come in any order and overlap.
struct ledger_hdr_acc {
  __u8 b[TLS_RECORD_HDR_LEN];
  __u8 have; // bit i set: b[i] is known
  __u8 _pad[2];
};

#define LEDGER_HDR_ALL ((1u << TLS_RECORD_HDR_LEN) - 1)

// ledger_hdr_acc_merge results.
#define LEDGER_HDR_PARTIAL 0  // bytes are still missing
#define LEDGER_HDR_COMPLETE 1 // all 5 bytes are known: a->b is the header
#define LEDGER_HDR_CONFLICT 2 // a byte differs from the one already seen at
                              // its position: the ledger lost track of the
                              // stream (TCP never sends other data at a
                              // position)

HELPER_INLINE void ledger_hdr_acc_reset(struct ledger_hdr_acc *a) {
  for (__u32 i = 0; i < TLS_RECORD_HDR_LEN; i++)
    a->b[i] = 0;
  a->have = 0;
}

// ledger_hdr_acc_merge adds the len header bytes that a segment holds from
// header byte range_off on (the ledger_overlap of [hdr_seq, hdr_seq + 5)
// with the segment), copied to src[0..len), and reports whether the header
// is complete. The loop runs over the 5 header positions, not over len.
// The index into src is 64-bit and hidden from clang: as a 32-bit value
// clang zero-extends it into two copies, checks one and indexes with the
// other, whose bound the verifier does not know (see ledger_len_m1).
HELPER_INLINE int ledger_hdr_acc_merge(struct ledger_hdr_acc *a,
                                       const __u8 src[TLS_RECORD_HDR_LEN],
                                       __u32 range_off, __u32 len) {
  __u8 have = a->have;
  int conflict = 0;
#pragma GCC unroll 5
  for (__u32 i = 0; i < TLS_RECORD_HDR_LEN; i++) {
    // The byte's index in src, when in the piece; huge when i < range_off.
    __u64 j = (__u64)i - range_off;
    barrier_var(j);
    if (j >= len || j >= TLS_RECORD_HDR_LEN)
      continue;
    __u8 v = src[j];
    if ((have >> i) & 1) {
      conflict |= a->b[i] != v;
      continue;
    }
    a->b[i] = v;
    have |= (__u8)(1u << i);
  }
  a->have = have;
  if (conflict)
    return LEDGER_HDR_CONFLICT;
  return have == LEDGER_HDR_ALL ? LEDGER_HDR_COMPLETE : LEDGER_HDR_PARTIAL;
}

// Where a segment lies relative to the next record header the ledger
// expects, at hdr_seq.
#define LEDGER_SEG_BEFORE 0 // it ends before the header (or is empty): an earlier
                            // record's bytes, or a retransmission
#define LEDGER_SEG_HDR 1    // it holds some of the header's 5 bytes
#define LEDGER_SEG_AFTER 2  // it starts past the header: the header was not seen
                            // (a lost track, or segments reaching tc out of order)

HELPER_INLINE int ledger_seg_vs_hdr(__u32 hdr_seq, __u32 pkt_seq,
                                    __u32 pkt_len) {
  struct ledger_overlap o;
  if (pkt_len == 0)
    return LEDGER_SEG_BEFORE;
  if (ledger_seq_overlap(hdr_seq, TLS_RECORD_HDR_LEN, pkt_seq, pkt_len, &o))
    return LEDGER_SEG_HDR;
  return ledger_seq_before(pkt_seq, hdr_seq) ? LEDGER_SEG_BEFORE
                                             : LEDGER_SEG_AFTER;
}

// ============================================================================
// A write's plaintext through its chain of records
//
// tcp_sendmsg appends a socket-BIO write to the stream at write_seq, which
// the kprobe reads: the first record of the write starts there, and its
// other records follow back to back (the TLS library serializes writes on a
// connection). The cursor walks them header by header, as tc sees them: at
// each, the write plaintext the records before it carried is pt_done, so the
// record holds write plaintext [pt_done, pt_done + pt_len).
// ============================================================================

struct ledger_cursor {
  __u32 hdr_seq; // sequence number of the next record's header
  __u32 pt_done; // write plaintext carried by the write's records before it
};

HELPER_INLINE void ledger_cursor_begin(struct ledger_cursor *c,
                                       __u32 write_seq) {
  c->hdr_seq = write_seq;
  c->pt_done = 0;
}

// ledger_cursor_advance moves the cursor past the record laid out in l, of
// kind `kind` (ledger_parse_rec's result, not LEDGER_REC_INVALID).
HELPER_INLINE void ledger_cursor_advance(struct ledger_cursor *c,
                                         const struct ledger_rec_layout *l,
                                         int kind) {
  c->hdr_seq += l->end_off;
  if (kind == LEDGER_REC_APPDATA)
    c->pt_done += l->pt_len;
}

// ledger_write_done reports whether the records the cursor passed carry all
// write_len bytes of the write.
HELPER_INLINE int ledger_write_done(const struct ledger_cursor *c,
                                    __u32 write_len) {
  return c->pt_done >= write_len;
}

// ledger_rec_fits_write reports whether an application_data record of pt_len
// plaintext bytes can be the next record of a write of write_len bytes whose
// earlier records carried pt_done (< write_len) of them: it is the write's last
// record (exactly the rest), or a record of at least min_fragment bytes that
// leaves some of the write for the next ones. Anything else is another
// message between the write's records (ledger_types.h, LEDGER_MIN_FRAGMENT).
HELPER_INLINE int ledger_rec_fits_write(__u32 pt_done, __u32 write_len,
                                        __u32 pt_len, __u32 min_fragment) {
  if (pt_done >= write_len)
    return 0;
  __u32 rest = write_len - pt_done;
  return pt_len == rest || (pt_len < rest && pt_len >= min_fragment);
}

// A memory-BIO connection's record count (BoringSSL: Bun). Its writes are
// encrypted into a BIO the event loop shares between its connections, so
// nothing counts one connection's bytes; kloak counts them: every SSL_write's
// records, from the count's first write, cut by the library's rule (records
// of frag bytes, the last the rest). A write's place in the TLS stream is
// then the TCP sequence number of the count's first record (base, set by the
// tcp_sendmsg kprobe: membio_count_base) plus the ciphertext of the records
// counted before it: exact, so tc never takes another write's record of the
// same length for it.
//
// The count is checked against the library's own: BoringSSL's
// write_sequence, the records it sealed in the epoch. A write the uprobe
// missed, a record no write accounts for (a KeyUpdate, post-handshake
// messages), a new epoch or a count evicted from its map make them
// disagree, and the connection's writes are refused from then on
// (MEMBIO_CNT_BAD) rather than placed by a count that is wrong.
//
// A count may start at any write (seq0: write_sequence there): kloak attached
// after the connection's first writes, or after a KeyUpdate. Its first record
// is found on the wire by what it is, not by what comes before it: in TLS
// 1.2 by its explicit nonce (BoringSSL's is the sequence number), in TLS 1.3
// by decrypting its first block (membio_ks_match: the record's nonce is the
// write IV XORed with seq0, and its plaintext starts with the first counted
// write's opening bytes, kept in head).
#define MEMBIO_CNT_BAD 0x1   // the count is not the library's: writes refused
#define MEMBIO_CNT_BASE 0x2  // base_seq holds the first counted record's place
#define MEMBIO_CNT_TLS12 0x8 // TLS 1.2: records carry their sequence number (explicit nonce)

// The writes (and their records) a count's base can be found from: the
// lengths of the writes counted before the base is set are kept, and a send
// that sets it is read up to this many records.
#define MEMBIO_BASE_WRITES 16
#define MEMBIO_BASE_RECS 16
// The sends with the count's first record sealed but none of its records in
// them a count waits through for its base; then it is refused.
#define MEMBIO_BASE_WAITS 8

struct membio_count {
  __u64 ct;        // ciphertext bytes of the committed records
  __u64 recs;      // committed records (write_sequence - seq0)
  __u64 seq0;      // write_sequence at the count's first write: its first record's
  __u64 seq_addr;  // user address of the SSL's write_sequence (the kprobe reads
                   // the records sealed so far there)
  __u64 aead_addr; // user address of the SSL's aead_write_ctx pointer (the
                   // kprobe reads the write key and IV through it)
  __u32 open_len;  // plaintext bytes of the last write, not committed yet: its
                   // records are known sealed at the next write (0: none)
  __u32 base_seq;  // MEMBIO_CNT_BASE: TCP sequence number of the first counted record
  __u16 frag;      // the library's record size the count was made with
  __u8 overhead;   // bytes of a record besides its plaintext (header, nonce, tag)
  __u8 flags;      // MEMBIO_CNT_*
  __u8 n_lens;     // writes in lens (MEMBIO_BASE_WRITES + 1: more, the base cannot be set)
  __u8 waits;      // sends the base waited through (MEMBIO_BASE_WAITS)
  __u16 aead_to_aeskey; // SSLAEADContext → AES_KEY.rd_key (0: unknown)
  __u16 aead_to_nonce;  // SSLAEADContext → fixed_nonce_ (0: unknown: TLS 1.3 refused)
  __u8 _pad[2];
  __u8 head[16];   // the first counted write's opening bytes (min(16, its length))
  __u32 lens[MEMBIO_BASE_WRITES]; // until the base is set: the counted writes' lengths
};

// membio_recs_of returns the records a write of len bytes is cut into.
HELPER_INLINE __u64 membio_recs_of(__u32 len, __u32 frag) {
  return frag ? (len + (__u64)frag - 1) / frag : 0;
}

// membio_ct_of returns the ciphertext bytes of a write of len bytes: its
// plaintext plus overhead per record.
HELPER_INLINE __u64 membio_ct_of(__u32 len, __u32 frag, __u32 overhead) {
  return len + membio_recs_of(len, frag) * overhead;
}

// membio_count_write accounts, at its entry, for an SSL_write of len bytes on
// a connection whose count is c (exists 0: none yet, c is set up), the
// library's write_sequence being seq (start: its value at the epoch's first
// application-data record, 0 in TLS 1.3, 1 in TLS 1.2 after the Finished)
// and retry set when the library still holds a write it could not finish
// (SSL_ERROR_WANT_WRITE): this call is that write's retry. It returns the
// write's place, the ciphertext bytes of the count's records before it, or
// -1 when the write must not be staged: a retry (its first attempt was), a
// count that is not the library's, or a write before the epoch's start. The
// previous write is committed here, by the records the library sealed
// since: exactly as many as its length gives, or the count is not the
// library's (the write failed, or a record no write accounts for came
// first).
HELPER_INLINE long long membio_count_write(struct membio_count *c, int exists,
                                           __u64 seq, __u64 start, int tls13,
                                           int retry, __u32 len, __u16 frag,
                                           __u8 overhead) {
  if (!exists) {
    __builtin_memset(c, 0, sizeof(*c));
    c->frag = frag;
    c->overhead = overhead;
    c->seq0 = seq;
    if (!tls13)
      c->flags = MEMBIO_CNT_TLS12;
    if (retry || seq < start || frag == 0 || len == 0) {
      c->flags |= MEMBIO_CNT_BAD;
      return -1;
    }
    c->open_len = len;
    c->lens[0] = len;
    c->n_lens = 1;
    return 0;
  }
  if (c->flags & MEMBIO_CNT_BAD)
    return -1;
  if (frag != c->frag || overhead != c->overhead || len == 0) {
    // A record size changed mid-connection (SSL_set_max_send_fragment).
    c->flags |= MEMBIO_CNT_BAD;
    return -1;
  }
  if (retry) {
    // The write the library still holds, retried: counted when it began.
    if (len != c->open_len)
      c->flags |= MEMBIO_CNT_BAD;
    return -1;
  }
  if (seq < c->seq0 + c->recs) {
    c->flags |= MEMBIO_CNT_BAD;
    return -1;
  }
  __u64 sealed = seq - c->seq0 - c->recs;
  if (sealed != membio_recs_of(c->open_len, c->frag)) {
    c->flags |= MEMBIO_CNT_BAD;
    return -1;
  }
  c->ct += membio_ct_of(c->open_len, c->frag, c->overhead);
  c->recs += sealed;
  c->open_len = len;
  if (!(c->flags & MEMBIO_CNT_BASE)) {
    __u8 n = c->n_lens;
    if (n < MEMBIO_BASE_WRITES) {
      c->lens[n] = len;
      c->n_lens = n + 1;
    } else {
      c->n_lens = MEMBIO_BASE_WRITES + 1;
    }
  }
  return (long long)c->ct;
}

// The cursor membio_counted_recs walks a count's writes with: the write it
// is in and the bytes of it not yet cut into records.
struct membio_rec_cursor {
  __u64 w;
  __u32 rest;
  __u32 _pad;
};

// membio_counted_recs fills out[0..n) with the lengths, header included, of
// the first n records of a count (n <= MEMBIO_BASE_RECS): its writes'
// records in order, each cut by frag. It returns 0, or -1 when the count no
// longer holds its writes' lengths (more than MEMBIO_BASE_WRITES) or they
// carry fewer than n records.
//
// cur is the cursor over the writes, kept in memory: in BPF, a map value
// (the kprobe's membio_walk), whose contents the verifier does not track.
// Each record reads it back (the memory barrier keeps clang from holding it
// in registers), so every iteration starts from the same verifier state but
// the record index: carried in registers, the write index and the bytes
// left took a different range on each path, no state pruned another, and
// clang 21's code took the tcp_sendmsg kprobe past 1M instructions.
HELPER_INLINE int membio_counted_recs(const struct membio_count *c, __u32 n,
                                      __u32 out[MEMBIO_BASE_RECS],
                                      struct membio_rec_cursor *cur) {
  __u32 nw = c->n_lens, frag = c->frag;
  if (n > MEMBIO_BASE_RECS || nw > MEMBIO_BASE_WRITES || frag == 0)
    return -1;
  // One pass over the records, a cursor over the writes: a counted write is
  // never empty, so a write is done after its last record and the next
  // starts at the next record.
  cur->w = 0;
  cur->rest = nw > 0 ? c->lens[0] : 0;
  for (__u32 k = 0; k < MEMBIO_BASE_RECS; k++) {
    if (k >= n)
      break;
    asm volatile("" ::: "memory");
    __u64 w = cur->w;
    __u32 rest = cur->rest;
    if (rest == 0) {
      w++;
      if (w >= nw || w >= MEMBIO_BASE_WRITES)
        return -1;
      rest = c->lens[w];
      if (rest == 0)
        return -1;
    }
    __u32 pt = rest < frag ? rest : frag;
    out[k] = pt + c->overhead;
    cur->w = w;
    cur->rest = rest - pt;
  }
  return 0;
}

// The records of a send, as membio_count_base reads them: each one's length
// (header included), content type, offset in the send, and the first 16
// bytes after its header (TLS 1.2: the explicit nonce, then ciphertext; TLS
// 1.3: the first ciphertext block).
struct membio_send_recs {
  __u32 len[MEMBIO_BASE_RECS];
  __u32 off[MEMBIO_BASE_RECS];
  __u8 type[MEMBIO_BASE_RECS];
  __u8 body[MEMBIO_BASE_RECS][16];
  __u32 n; // records in the send
};

// membio_tls12_nonce returns a TLS 1.2 record's explicit nonce (big-endian,
// the first 8 bytes after its header).
HELPER_INLINE __u64 membio_tls12_nonce(const __u8 body[16]) {
  __u64 v = 0;
  for (int i = 0; i < 8; i++)
    v = (v << 8) | body[i];
  return v;
}

// membio_base_fits reports whether a send whose records are sr can end right
// after the count's m-th record (1 <= m <= sr->n; cl: the count's record
// lengths): its last m records are application data of the count's first m
// records' lengths, and in TLS 1.2 carry their sequence numbers (seq0,
// seq0 + 1, ...) as explicit nonces. In TLS 1.3 nothing on the wire carries
// the sequence: a layout that fits is then checked by decrypting the record
// it takes as the count's first (membio_ks_match).
HELPER_INLINE int membio_base_fits(const struct membio_send_recs *sr,
                                   const __u32 cl[MEMBIO_BASE_RECS], __u32 m,
                                   int tls13, __u64 seq0) {
  __u32 n = sr->n;
  if (n > MEMBIO_BASE_RECS || m > n || m == 0)
    return 0;
  __u32 lead = n - m;
  // Indexes are 64-bit and hidden from clang (barrier_var) so the bound
  // checks reach the verifier on the register used (see ledger_len_m1).
  for (__u32 i = 0; i < MEMBIO_BASE_RECS; i++) {
    if (i >= m)
      break;
    __u64 j = (__u64)lead + i;
    barrier_var(j);
    if (j >= MEMBIO_BASE_RECS)
      return 0;
    if (sr->type[j] != 23 || sr->len[j] != cl[i])
      return 0;
    if (!tls13 && membio_tls12_nonce(sr->body[j]) != seq0 + i)
      return 0;
  }
  return 1;
}

// What membio_layout_check makes of one layout of a send.
#define MEMBIO_LAYOUT_NONE 0  // the records do not have the count's lengths (TLS 1.2: nonces)
#define MEMBIO_LAYOUT_OK 1    // the count's: the send ends after its m-th record
#define MEMBIO_LAYOUT_OTHER 2 // the lengths fit, but the record is not the count's first
#define MEMBIO_LAYOUT_SHORT 3 // the lengths fit; the count's first write is too short to check

// membio_layout_check checks the layout of a send whose records are sr that
// ends after the count's m-th record: membio_base_fits, then in TLS 1.3
// whether the record it takes as the count's first decrypts, under ks (the
// keystream block of the count's first sequence number), to the count's
// first write's opening bytes head (that record carrying rec_pt plaintext
// bytes): membio_ks_match.
HELPER_INLINE int membio_layout_check(const struct membio_send_recs *sr,
                                      const __u32 cl[MEMBIO_BASE_RECS], __u32 m,
                                      int tls13, __u64 seq0, const __u8 ks[16],
                                      const __u8 head[16], __u32 rec_pt) {
  if (!membio_base_fits(sr, cl, m, tls13, seq0))
    return MEMBIO_LAYOUT_NONE;
  if (!tls13)
    return MEMBIO_LAYOUT_OK;
  __u64 lead = (__u64)sr->n - m;
  barrier_var(lead);
  if (lead >= MEMBIO_BASE_RECS)
    return MEMBIO_LAYOUT_NONE;
  int r = membio_ks_match(ks, sr->body[lead], head, rec_pt);
  if (r < 0)
    return MEMBIO_LAYOUT_SHORT;
  return r ? MEMBIO_LAYOUT_OK : MEMBIO_LAYOUT_OTHER;
}

// membio_base_layouts returns the largest m membio_base_fits is tried with:
// the send's records, or the count's sealed ones if fewer.
HELPER_INLINE __u32 membio_base_layouts(const struct membio_send_recs *sr, __u32 sealed) {
  __u32 lim = sealed < sr->n ? sealed : sr->n;
  return lim > MEMBIO_BASE_RECS ? MEMBIO_BASE_RECS : lim;
}

// What a send makes of a count's base (membio_base_decide).
#define MEMBIO_BASE_WAIT -1      // no record of the count in the send: wait
#define MEMBIO_BASE_AMBIGUOUS -2 // two layouts are the count's: refused
#define MEMBIO_BASE_MISMATCH -3  // layouts fit the lengths, none is the count's: refused
#define MEMBIO_BASE_SHORT -4     // TLS 1.3: the first write is too short to check: refused

// membio_base_decide turns the layouts tried on a send (m = 1 ..
// membio_base_layouts) into the count's base: fits layouts fit the lengths
// (and TLS 1.2 nonces), of which ok were confirmed the count's (TLS 1.3:
// decrypted, short of them too short to check; TLS 1.2: ok == fits), the
// last confirmed being pick. It returns pick (>= 1: the send ends after the
// count's pick-th record) or a MEMBIO_BASE_* code. A layout that fits the
// lengths but decrypts to something else is another record of the same
// length (the count's first is later, or the count is not the library's):
// refused rather than waited on, so a guess never places a write.
HELPER_INLINE int membio_base_decide(int fits, int ok, int shorts, int pick) {
  if (ok > 1)
    return MEMBIO_BASE_AMBIGUOUS;
  if (ok == 1)
    return pick;
  if (shorts > 0)
    return MEMBIO_BASE_SHORT;
  return fits > 0 ? MEMBIO_BASE_MISMATCH : MEMBIO_BASE_WAIT;
}

// ledger_membio_rec_len returns the plaintext length of the next record of a
// memory-BIO write of write_len bytes whose earlier records carried pt_done
// (< write_len) of them, as the library cuts it: records of frag bytes, the
// last one the rest (OpenSSL with one pipeline: split_send_fragment;
// BoringSSL: max_send_fragment). frag 0 (not known): the whole write, one
// record. Its write is found by this length on the wire, so it is exact.
HELPER_INLINE __u32 ledger_membio_rec_len(__u32 pt_done, __u32 write_len,
                                          __u32 frag) {
  __u32 rest = write_len - pt_done;
  if (frag == 0 || rest <= frag)
    return rest;
  return frag;
}

// ledger_rec_ends_after reports whether a record [hdr_seq, hdr_seq + end_off)
// ends after seq: ledger_recs' windows are searched with it (records in
// ordinal order are in sequence order, so their ends are too).
HELPER_INLINE int ledger_rec_ends_after(__u32 hdr_seq, __u32 end_off, __u32 seq) {
  return ledger_seq_before(seq, hdr_seq + end_off);
}

// The part of a write-plaintext range that one record carries, and where it
// falls in the record's GHASH blocks.
struct ledger_piece {
  __u32 len;         // bytes of the range in this record; 0 when none
  __u32 range_off;   // offset of the piece's first byte in the range (in the
                     // reference's delta)
  __u32 rec_off;     // offset of that byte in the record's plaintext, which
                     // is its offset in the record's ciphertext
  __u32 seq;         // its sequence number
  __u32 first_block; // GHASH ciphertext block holding it: rec_off / 16
  __u32 block_off;   // its offset in that block: rec_off % 16
  __u32 last_block;  // GHASH ciphertext block holding the piece's last byte
  __u32 tail_power;  // ct_blocks - last_block: see below
};

// ledger_rec_piece computes the part of write-plaintext range [off, off +
// len) (a placeholder's bytes) in the application_data record laid out in l,
// at the cursor c, and returns its length.
//
// GHASH alignment: the tag delta is the sum over changed ciphertext blocks
// b (0-based) of delta_b * H^(ct_blocks - b + 1) (the AAD block comes
// first; the length block, unchanged, last: the GHASH engine's convention).
// A Horner pass over the piece's blocks, acc = (acc ^ delta_b) * H for b =
// first_block .. last_block, leaves acc = sum delta_b * H^(last_block - b +
// 1); multiplied by H^tail_power it is the piece's share of the tag delta,
// since (last_block - b + 1) + (ct_blocks - last_block) = ct_blocks - b + 1.
// tail_power is at least 1.
HELPER_INLINE __u32 ledger_rec_piece(const struct ledger_cursor *c,
                                     const struct ledger_rec_layout *l,
                                     __u32 off, __u32 len,
                                     struct ledger_piece *p) {
  struct ledger_overlap o;
  p->len = 0;
  p->range_off = 0;
  p->rec_off = 0;
  p->seq = 0;
  p->first_block = 0;
  p->block_off = 0;
  p->last_block = 0;
  p->tail_power = 0;
  // The record's plaintext is the "segment" of write-plaintext space here.
  if (!ledger_seq_overlap(off, len, c->pt_done, l->pt_len, &o))
    return 0;
  __u32 last = o.pkt_off + o.len - 1;
  p->len = o.len;
  p->range_off = o.range_off;
  p->rec_off = o.pkt_off;
  p->seq = c->hdr_seq + l->ct_off + o.pkt_off;
  p->first_block = o.pkt_off / 16;
  p->block_off = o.pkt_off % 16;
  p->last_block = last / 16;
  p->tail_power = l->ct_blocks - p->last_block;
  return p->len;
}

// ============================================================================
// Split tags
//
// A record's tag ([tag_seq, tag_seq + 16), tag_seq = hdr_seq + tag_off) can be
// cut by a segment boundary anywhere, and come again in a retransmission.
// tc XORs into each segment the bytes of the record's tag delta that the
// segment holds: tag bytes [o.range_off, o.range_off + o.len) at segment
// offset o.pkt_off, for o = the ledger_overlap of the tag with the segment.
// ============================================================================

HELPER_INLINE __u32 ledger_tag_overlap(__u32 tag_seq, __u32 pkt_seq,
                                       __u32 pkt_len,
                                       struct ledger_overlap *o) {
  return ledger_seq_overlap(tag_seq, TLS_GCM_TAG_LEN, pkt_seq, pkt_len, o);
}

// ledger_tag_window writes to out the tag delta bytes [tag_off, tag_off + len)
// (tag_off + len <= 16, as ledger_tag_overlap gives them) at out[0..len), and
// 0 at out[len..16): XORed into the 16 bytes loaded at the segment offset,
// it changes only the tag's. Arithmetic range check, unrolled, as in
// ghash_block_delta: no branch per byte. tag_off is hidden from clang: from
// ledger_tag_overlap it knows tag_off < 16 and drops the index mask, while
// the verifier holds that bound on another copy of the register.
HELPER_INLINE void ledger_tag_window(const __u8 tag_delta[TLS_GCM_TAG_LEN],
                                     __u32 tag_off, __u32 len,
                                     __u8 out[TLS_GCM_TAG_LEN]) {
  barrier_var(tag_off);
  barrier_var(len);
#pragma GCC unroll 16
  for (int i = 0; i < TLS_GCM_TAG_LEN; i++) {
    __u64 d = (__u64)i - len; // top bit set while i < len
    barrier_var(d);
    __u8 in = (__u8)(d >> 63);
    out[i] = tag_delta[(tag_off + i) & (TLS_GCM_TAG_LEN - 1)] & -in;
  }
}

// ============================================================================
// Delta chunks
//
// A placeholder's delta (shadow XOR real-on-wire) lives in the secret store
// in SECRET_CHUNK_LEN-byte chunks (struct secret_chunk, keyed by (key, gen,
// idx), PLAN.md). Applying delta bytes [pos, pos + len) to a segment walks
// them chunk by chunk, so every load and store has a constant upper bound.
// ============================================================================

#ifndef SECRET_CHUNK_LEN
#define SECRET_CHUNK_LEN 256
#endif
_Static_assert((SECRET_CHUNK_LEN & (SECRET_CHUNK_LEN - 1)) == 0 &&
                   SECRET_CHUNK_LEN % 8 == 0,
               "SECRET_CHUNK_LEN must be a power of two and a multiple of 8");

// ledger_chunk_span returns how many of the delta bytes [pos, pos + len) the
// chunk holding pos holds (at most SECRET_CHUNK_LEN, 0 when len is 0), and
// writes that chunk's index to *idx and pos's offset in it to *off. A walk
// over the range repeats it with pos += n, len -= n.
HELPER_INLINE __u32 ledger_chunk_span(__u32 pos, __u32 len, __u32 *idx,
                                      __u32 *off) {
  __u32 o = pos & (SECRET_CHUNK_LEN - 1);
  __u32 room = SECRET_CHUNK_LEN - o;
  *idx = pos / SECRET_CHUNK_LEN;
  *off = o;
  return len < room ? len : room;
}

#endif // KLOAK_LEDGER_H
