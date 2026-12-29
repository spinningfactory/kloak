// helpers.h — Pure logic extracted from tls_uprobe.c for dual-target compilation.
// Compiles as __always_inline eBPF when __BPF__ is defined (clang -target bpf),
// and as regular userspace C otherwise (for unit testing with gcc/clang).

#ifndef KLOAK_HELPERS_H
#define KLOAK_HELPERS_H

#ifdef __BPF__
#define HELPER_INLINE static __always_inline
#else
#include <stdint.h>
#include <string.h>
typedef uint8_t __u8;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int64_t __s64;
#define HELPER_INLINE static inline
#ifndef MAX_HOST_LEN
#define MAX_HOST_LEN 64
#endif
#ifndef MAX_DATA_SIZE
#define MAX_DATA_SIZE 256
#endif
#ifndef SECRET_KEY_LEN
#define SECRET_KEY_LEN 8
#endif
#ifndef CHUNK_STRIDE
#define CHUNK_STRIDE (MAX_DATA_SIZE - (SECRET_KEY_LEN - 1))
#endif
#ifndef SECRET_CHUNK_LEN
#define SECRET_CHUNK_LEN 256
#endif
typedef uint16_t __u16;
typedef int int32_t;
// libbpf's, from bpf_helpers.h.
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

// Parse HTTP "Host: " header from a data buffer.
// Scans data[0..data_len) for "Host: ", then extracts the hostname up to
// the first ':', '\r', or '\n'. Writes into host_out (caller must zero it).
// Returns the hostname length, or 0 if not found or empty.
HELPER_INLINE __u32 parse_http_host(const char *data, __u32 data_len,
                                    char *host_out, __u32 host_max_len) {
  if (data_len > MAX_DATA_SIZE)
    data_len = MAX_DATA_SIZE;

  __u32 host_start = 0;
  for (__u32 i = 0; i < MAX_DATA_SIZE; i++) {
    if (i + 6 > data_len)
      break;
    if (data[i] == 'H' && data[i + 1] == 'o' && data[i + 2] == 's' &&
        data[i + 3] == 't' && data[i + 4] == ':' && data[i + 5] == ' ') {
      host_start = i + 6;
      break;
    }
  }

  if (host_start == 0)
    return 0;

  __u32 host_len = 0;
  for (__u32 j = 0; j < MAX_HOST_LEN; j++) {
    if (j >= host_max_len)
      break;
    __u32 idx = host_start + j;
    if (idx >= data_len)
      break;
    char c = data[idx];
    if (c == '\r' || c == '\n' || c == ':')
      break;
    host_out[j] = c;
    host_len++;
  }
  return host_len;
}

// Compare two host buffers (each MAX_HOST_LEN bytes) as uint64 chunks.
// Returns 1 if all bytes match, 0 otherwise.
// _Static_assert below enforces the 8-byte alignment invariant: if MAX_HOST_LEN
// is ever changed, this will produce a compile error rather than silently
// skipping trailing bytes or reading out of bounds.
_Static_assert(MAX_HOST_LEN % 8 == 0,
               "MAX_HOST_LEN must be a multiple of 8 for hosts_match chunked comparison");
HELPER_INLINE int hosts_match(const char *a, const char *b) {
  for (__u32 i = 0; i < MAX_HOST_LEN; i += 8) {
    __u64 va, vb;
    __builtin_memcpy(&va, a + i, 8);
    __builtin_memcpy(&vb, b + i, 8);
    if (va != vb) return 0;
  }
  return 1;
}

// Check if buffer starts with the 4-byte "kl::" prefix (HTTP/1.1 plaintext).
// Returns 1 if it matches, 0 otherwise. Caller must ensure buf has >= 4 bytes.
//
// Historical "kloak:" (6 bytes / 37 Huffman bits) shortened to "kl::"
// (4 bytes / 27 Huffman bits) to widen the byte-by-byte shadow generator's
// feasibility window. The trailing `::` is still distinctive enough that
// the cheap prefix filter rejects ~99.999% of byte windows; the 8-byte
// secret_map lookup confirms genuine matches.
HELPER_INLINE int is_kloak_prefix(const char *buf) {
  return (buf[0] == 'k' && buf[1] == 'l' && buf[2] == ':' && buf[3] == ':')
             ? 1
             : 0;
}

// Check if buffer starts with the HPACK Huffman encoding of "kl::" (HTTP/2).
// The HPACK static Huffman table (RFC 7541 Appendix B) encodes "kl::" as
// 27 bits, of which the first 3 stable bytes are 0xeb 0x45 0xcb. The 4th
// byte's bits depend on the character after the second ":" because the
// 27-bit "kl::" doesn't end on a byte boundary. 3 bytes (24 bits) is
// sufficient to keep BPF false-positive lookups rare; the 8-byte
// secret_map confirms genuine matches.
HELPER_INLINE int is_kloak_prefix_huffman(const unsigned char *buf) {
  return (buf[0] == 0xeb && buf[1] == 0x45 && buf[2] == 0xcb)
             ? 1
             : 0;
}

// is_kloak_candidate reports whether a placeholder may start at buf: "kl::"
// (HTTP/1.1) or its HPACK Huffman prefix (HTTP/2). It is only a filter: the
// prescan confirms a candidate by looking its SECRET_KEY_LEN bytes up in
// secret_map before it takes a match slot. Caller must ensure buf has >= 4
// bytes.
HELPER_INLINE int is_kloak_candidate(const unsigned char *buf) {
  return is_kloak_prefix((const char *)buf) || is_kloak_prefix_huffman(buf);
}

// Prescan chunking (prescan_chunk in tls_uprobe.c). Chunk k of a write reads
// up to MAX_DATA_SIZE bytes at k * CHUNK_STRIDE and tries prescan_scan_len()
// start positions in it: those whose SECRET_KEY_LEN-byte key lies inside the
// chunk. A full chunk tries CHUNK_STRIDE positions, so the chunks tile the
// write's start positions: each is tried exactly once, and a key straddling
// two chunks is tried in the first, which holds all of it. The chunks overlap
// by SECRET_KEY_LEN - 1 bytes only to hold that key's tail.
_Static_assert(CHUNK_STRIDE == MAX_DATA_SIZE - SECRET_KEY_LEN + 1,
               "prescan chunks must tile the start positions");

// prescan_num_chunks returns the number of chunks the prescan reads for a
// write of total_len bytes.
HELPER_INLINE __u32 prescan_num_chunks(__u32 total_len) {
  return (total_len + CHUNK_STRIDE - 1) / CHUNK_STRIDE;
}

// prescan_scan_len returns how many start positions the prescan tries in a
// chunk of read_len bytes (at most CHUNK_STRIDE).
HELPER_INLINE __u32 prescan_scan_len(__u32 read_len) {
  if (read_len > MAX_DATA_SIZE)
    read_len = MAX_DATA_SIZE;
  return read_len >= SECRET_KEY_LEN ? read_len - SECRET_KEY_LEN + 1 : 0;
}

// The bits of a patch's last byte that belong to the placeholder. An
// HPACK-Huffman-coded placeholder need not end on a byte boundary: when its
// code is not a multiple of 8 bits long, the low pad_bits bits of its last
// byte are the first bits of what follows it in the same string, or the
// string's EOS padding (RFC 7541 §5.2) when nothing does. pad_bits is 0 for a
// raw placeholder, and for a code that ends on a byte boundary: the whole
// byte is the placeholder's.
HELPER_INLINE __u8 patch_tail_mask(__u8 pad_bits) {
  return (__u8)(0xff << (pad_bits & 7));
}

// placeholder_tail_fill returns the last wire byte of a placeholder with its
// pad_bits low bits set: for an HPACK-Huffman entry those bits are the first
// bits of what follows the placeholder in the same string, and the stored
// shadow (struct secret_chunk) holds the code's EOS padding, all 1s, there.
// Filled, the byte compares equal to the stored one exactly when the
// placeholder's own bits do. A raw entry (pad_bits 0) is unchanged.
HELPER_INLINE __u8 placeholder_tail_fill(__u8 b, __u8 pad_bits) {
  return b | (__u8)~patch_tail_mask(pad_bits);
}

// store_chunk_differs reports whether two SECRET_CHUNK_LEN-byte buffers (the
// uprobe's copy of a store chunk with a piece of the write read over it, and
// the chunk's stored shadow) differ: an OR of their words' XORs, without a
// branch per word, so that the verifier walks it once. Both are 8-byte
// aligned (map values).
HELPER_INLINE __u64 store_chunk_differs(const __u8 *a, const __u8 *b) {
  const __u64 *x = (const __u64 *)a, *y = (const __u64 *)b;
  __u64 d = 0;
  for (__u32 i = 0; i < SECRET_CHUNK_LEN / 8; i++)
    d |= x[i] ^ y[i];
  return d;
}

// ============================================================================
// HTTP framing inside a placeholder (kloak#383, notes/framing-design.md)
//
// HTTP/2 cuts a long header block into HEADERS + CONTINUATION frames and a
// body into DATA frames, each behind a 9-byte header; HTTP/1.1 chunked
// coding puts a chunk-size line between chunks. A long placeholder is then
// not contiguous in the TLS plaintext: its bytes come in pieces with framing
// (a gap) between them. The prescan verifies the pieces against the shadow
// and takes a gap only when it parses as the exact framing that can be there
// (frame_gap_step); the gap's bytes are never patched.
//
// The parser takes one byte at a time, so that a gap cut by the end of a
// write carries on in the connection's next write as this small state, and
// so that the uprobe runs it from a bpf_loop callback (one verified step
// rather than a loop the verifier walks byte by byte).
// ============================================================================

#define FRAME_GAP_MAX 64 // gap bytes at most (control frames and padding included)
#define FRAME_GAP_MAX_CTRL 3 // HTTP/2 control frames a gap may hold

// The framing a run of pieces is cut by (frame_gap.kind).
#define FRAME_KIND_NONE 0    // no gap seen yet: any
#define FRAME_KIND_H2_DATA 1 // HTTP/2 DATA frames (a body)
#define FRAME_KIND_H2_CONT 2 // HTTP/2 CONTINUATION frames (a header block)
#define FRAME_KIND_CHUNKED 3 // HTTP/1.1 chunked coding

// frame_gap_step's results.
#define FRAME_GAP_MORE 0        // the byte was taken: the gap goes on
#define FRAME_GAP_OK 1          // the byte ended the gap: the next one is a payload's
#define FRAME_GAP_BAD 2         // not framing that can be there
#define FRAME_GAP_STREAM 3      // a frame of the run's kind for another HTTP/2 stream
#define FRAME_GAP_INTERLEAVED 4 // another stream's or kind's frame (HEADERS, RST_STREAM...)
#define FRAME_GAP_LONG 5        // more than FRAME_GAP_MAX bytes, or FRAME_GAP_MAX_CTRL control frames
#define FRAME_GAP_END 6         // the last chunk (size 0)

#define FRAME_ST_ZERO 0    // the previous frame's padding: zero bytes
#define FRAME_ST_START 1   // the gap's first byte decides HTTP/2 or chunked
#define FRAME_ST_H2_HDR 2  // an HTTP/2 frame header, byte hi
#define FRAME_ST_H2_SKIP 3 // a control frame's payload
#define FRAME_ST_H2_PAD 4  // a PADDED DATA frame's pad length
#define FRAME_ST_C_LF1 5   // chunked: the LF after the previous chunk's CR
#define FRAME_ST_C_HEX0 6  // the size's first hex digit
#define FRAME_ST_C_HEX 7   // more hex digits, BWS, ';' or CR
#define FRAME_ST_C_WS 8    // BWS before ';'
#define FRAME_ST_C_EXT 9   // a chunk extension, to CR
#define FRAME_ST_C_LF2 10  // the size line's LF

#define H2_FRAME_DATA 0x0
#define H2_FRAME_HEADERS 0x1
#define H2_FRAME_SETTINGS 0x4
#define H2_FRAME_PING 0x6
#define H2_FRAME_WINDOW_UPDATE 0x8
#define H2_FRAME_CONTINUATION 0x9
#define H2_FLAG_END_STREAM 0x1
#define H2_FLAG_ACK 0x1
#define H2_FLAG_END_HEADERS 0x4
#define H2_FLAG_PADDED 0x8

struct frame_gap {
  __u32 pos;     // gap bytes taken
  __u32 val;     // HTTP/2: the frame's length, then its payload's; chunked: the size
  __u32 skip;    // a control frame's payload bytes left
  __u32 sid;     // in: the run's HTTP/2 stream (0: none yet); out: the gap's
  __u32 fsid;    // the stream of the frame header being read
  __u8 kind;     // in: the run's FRAME_KIND_*; out: the gap's
  __u8 st;       // FRAME_ST_*
  __u8 hi;       // byte of the frame header, or hex digits, read
  __u8 type;     // the frame header's type
  __u8 flags;    // its flags
  __u8 ctrl;     // control frames taken
  __u8 pad;      // out, PADDED: padding bytes after the payload
  __u8 zeros;    // the previous frame's padding still to take
  __u8 last;     // out: END_STREAM / END_HEADERS: the value must end in this payload
  __u8 _gpad[3];
};

// frame_gap_begin starts a gap of a run of kind `kind` on HTTP/2 stream
// `sid` (0 and FRAME_KIND_NONE before the run's first gap), behind `zeros`
// bytes of padding of the frame before it.
HELPER_INLINE void frame_gap_begin(struct frame_gap *g, __u8 kind, __u32 sid,
                                   __u8 zeros) {
  __builtin_memset(g, 0, sizeof(*g));
  g->kind = kind;
  g->sid = sid;
  g->zeros = zeros;
  g->st = zeros ? FRAME_ST_ZERO : FRAME_ST_START;
}

HELPER_INLINE int frame_hex(__u8 c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

// frame_h2_header_done checks the HTTP/2 frame header just read (RFC 9113
// §4.1, §6): a control frame that may sit between two DATA frames (stream 0
// SETTINGS, PING; WINDOW_UPDATE of any stream) is skipped, a DATA or
// CONTINUATION frame of the run's kind and stream ends the gap. A header
// block (CONTINUATION) admits no other frame between its parts (§6.10).
HELPER_INLINE int frame_h2_header_done(struct frame_gap *g) {
  __u32 len = g->val;
  __u8 t = g->type, f = g->flags;
  if (t == H2_FRAME_DATA || t == H2_FRAME_CONTINUATION) {
    if (g->fsid == 0)
      return FRAME_GAP_BAD;
    if (g->sid && g->fsid != g->sid)
      return FRAME_GAP_STREAM;
    g->sid = g->fsid;
    g->kind = t == H2_FRAME_DATA ? FRAME_KIND_H2_DATA : FRAME_KIND_H2_CONT;
    g->last = t == H2_FRAME_DATA ? (f & H2_FLAG_END_STREAM) != 0
                                 : (f & H2_FLAG_END_HEADERS) != 0;
    if (t == H2_FRAME_DATA && (f & H2_FLAG_PADDED)) {
      g->st = FRAME_ST_H2_PAD;
      return FRAME_GAP_MORE;
    }
    if (len == 0)
      return FRAME_GAP_BAD; // no payload: the value cannot go on in it
    return FRAME_GAP_OK;
  }
  if (g->ctrl >= FRAME_GAP_MAX_CTRL)
    return FRAME_GAP_LONG;
  g->ctrl++;
  if (t == H2_FRAME_SETTINGS) {
    if (g->fsid || len % 6 || ((f & H2_FLAG_ACK) && len))
      return FRAME_GAP_BAD;
  } else if (t == H2_FRAME_PING) {
    if (g->fsid || len != 8)
      return FRAME_GAP_BAD;
  } else if (len != 4) { // WINDOW_UPDATE
    return FRAME_GAP_BAD;
  }
  g->skip = len;
  g->hi = 0;
  g->val = 0;
  g->st = len ? FRAME_ST_H2_SKIP : FRAME_ST_H2_HDR;
  return FRAME_GAP_MORE;
}

// frame_h2_hdr_byte takes byte g->hi of an HTTP/2 frame header.
HELPER_INLINE int frame_h2_hdr_byte(struct frame_gap *g, __u8 c) {
  __u8 i = g->hi++;
  if (i < 3) {
    g->val = (g->val << 8) | c;
  } else if (i == 3) {
    g->type = c;
    if (c == H2_FRAME_CONTINUATION) {
      if (g->kind == FRAME_KIND_H2_DATA || g->ctrl)
        return FRAME_GAP_BAD;
    } else if (g->kind == FRAME_KIND_H2_CONT) {
      return FRAME_GAP_BAD; // nothing else inside a header block
    } else if (c != H2_FRAME_DATA && c != H2_FRAME_SETTINGS &&
               c != H2_FRAME_PING && c != H2_FRAME_WINDOW_UPDATE) {
      return FRAME_GAP_INTERLEAVED;
    }
  } else if (i == 4) {
    __u8 ok = g->type == H2_FRAME_DATA         ? (H2_FLAG_END_STREAM | H2_FLAG_PADDED)
              : g->type == H2_FRAME_CONTINUATION ? H2_FLAG_END_HEADERS
              : g->type == H2_FRAME_WINDOW_UPDATE ? 0
                                                  : H2_FLAG_ACK;
    if (c & ~ok)
      return FRAME_GAP_BAD;
    g->flags = c;
  } else {
    if (i == 5 && (c & 0x80))
      return FRAME_GAP_BAD; // the reserved bit
    g->fsid = (g->fsid << 8) | c;
    if (i == 8)
      return frame_h2_header_done(g);
  }
  return FRAME_GAP_MORE;
}

// frame_gap_step takes the gap's next byte c and returns FRAME_GAP_MORE,
// FRAME_GAP_OK (c was its last byte: g->val is the payload's length,
// g->pad its padding, g->kind and g->sid the run's) or a refusal.
//
// The gap's first byte tells the framing apart: chunked coding starts with
// the CR ending the previous chunk, an HTTP/2 frame header with its length's
// top byte (CR only for a frame of 832 KiB or more: refused as chunked
// framing that does not parse). Accepted:
//   HTTP/2: up to FRAME_GAP_MAX_CTRL control frames, then a DATA (flags in
//     END_STREAM | PADDED) or CONTINUATION (END_HEADERS) frame header with
//     the R bit 0 and a stream other than 0 (the run's, once it has one),
//     a payload of at least one byte;
//   chunked: CRLF, 1 to 8 hex digits, an optional `BWS ; ext` of visible
//     ASCII, SP and HTAB, CRLF.
HELPER_INLINE int frame_gap_step(struct frame_gap *g, __u8 c) {
  if (g->pos >= FRAME_GAP_MAX)
    return FRAME_GAP_LONG;
  g->pos++;
  switch (g->st) {
  case FRAME_ST_ZERO:
    if (c)
      return FRAME_GAP_BAD; // padding octets are zero (RFC 9113 §6.1)
    if (--g->zeros == 0)
      g->st = FRAME_ST_START;
    return FRAME_GAP_MORE;
  case FRAME_ST_START:
    if (g->kind == FRAME_KIND_CHUNKED || (g->kind == FRAME_KIND_NONE && c == '\r')) {
      if (c != '\r')
        return FRAME_GAP_BAD;
      g->kind = FRAME_KIND_CHUNKED;
      g->st = FRAME_ST_C_LF1;
      return FRAME_GAP_MORE;
    }
    g->st = FRAME_ST_H2_HDR;
    g->hi = 0;
    g->val = 0;
    return frame_h2_hdr_byte(g, c); // c is the header's first byte
  case FRAME_ST_H2_HDR:
    return frame_h2_hdr_byte(g, c);
  case FRAME_ST_H2_SKIP:
    if (--g->skip == 0) {
      g->st = FRAME_ST_H2_HDR;
      g->hi = 0;
      g->val = 0;
      g->fsid = 0;
    }
    return FRAME_GAP_MORE;
  case FRAME_ST_H2_PAD:
    if ((__u32)c + 2 > g->val)
      return FRAME_GAP_BAD; // the padding leaves no payload byte
    g->pad = c;
    g->val -= (__u32)c + 1;
    return FRAME_GAP_OK;
  case FRAME_ST_C_LF1:
    if (c != '\n')
      return FRAME_GAP_BAD;
    g->st = FRAME_ST_C_HEX0;
    return FRAME_GAP_MORE;
  case FRAME_ST_C_HEX0: {
    int d = frame_hex(c);
    if (d < 0)
      return FRAME_GAP_BAD;
    g->val = d;
    g->hi = 1;
    g->st = FRAME_ST_C_HEX;
    return FRAME_GAP_MORE;
  }
  case FRAME_ST_C_HEX: {
    int d = frame_hex(c);
    if (d >= 0) {
      if (g->hi >= 8)
        return FRAME_GAP_BAD;
      g->val = (g->val << 4) | (__u32)d;
      g->hi++;
      return FRAME_GAP_MORE;
    }
    if (c == ' ' || c == '\t') {
      g->st = FRAME_ST_C_WS;
      return FRAME_GAP_MORE;
    }
    if (c == ';') {
      g->st = FRAME_ST_C_EXT;
      return FRAME_GAP_MORE;
    }
    if (c == '\r') {
      g->st = FRAME_ST_C_LF2;
      return FRAME_GAP_MORE;
    }
    return FRAME_GAP_BAD;
  }
  case FRAME_ST_C_WS:
    if (c == ' ' || c == '\t')
      return FRAME_GAP_MORE;
    if (c == ';') {
      g->st = FRAME_ST_C_EXT;
      return FRAME_GAP_MORE;
    }
    return FRAME_GAP_BAD;
  case FRAME_ST_C_EXT:
    if (c == '\r') {
      g->st = FRAME_ST_C_LF2;
      return FRAME_GAP_MORE;
    }
    return (c == '\t' || (c >= 0x20 && c <= 0x7e)) ? FRAME_GAP_MORE : FRAME_GAP_BAD;
  case FRAME_ST_C_LF2:
    if (c != '\n')
      return FRAME_GAP_BAD;
    return g->val ? FRAME_GAP_OK : FRAME_GAP_END;
  }
  return FRAME_GAP_BAD;
}

// ============================================================================
// GF(2^128) arithmetic for AES-GCM GHASH tag recomputation.
// Uses the GHASH convention: MSB-first bit ordering within bytes,
// irreducible polynomial x^128 + x^7 + x^2 + x + 1 (R = 0xe1000...0).
// Reference: NIST SP 800-38D Section 6.3.
// ============================================================================

// gf128_halve_to_h recovers the GHASH subkey H from the doubled value that
// carry-less-multiply GHASH implementations precompute at key setup:
//
//   V = (bswap128(H) << 1) ^ (MSB ? POLY : 0),  POLY = {hi: 0xC2<<56, lo: 1}
//
// Both Go's gcmAesInit (crypto/aes, the "H·2" register value) and OpenSSL's
// AVX-512 GCM (HashKey_1 in GCM128_CONTEXT.Htable, see ossl_read_gcm_h) store
// H in this form instead of the raw subkey. lo/hi are V's low/high 64-bit
// lanes as loaded from memory. Writes H as the 16-byte big-endian GHASH string.
//
// Reduction indicator: the left shift always clears bit 0, and POLY sets it,
// so lo.bit0 says whether POLY was XORed in. Undo that, then undo the 128-bit
// shift, restoring the MSB that the reduction consumed.
HELPER_INLINE void gf128_halve_to_h(__u64 lo, __u64 hi, __u8 out[16]) {
  __u64 reduced = lo & 1;
  if (reduced) {
    hi ^= 0xC200000000000000ULL;
    lo ^= 0x0000000000000001ULL;
  }
  lo = (lo >> 1) | (hi << 63);
  hi = (hi >> 1) | (reduced << 63);
  for (int i = 0; i < 8; i++) {
    out[i] = (__u8)(hi >> (56 - 8 * i));
    out[8 + i] = (__u8)(lo >> (56 - 8 * i));
  }
}

// ============================================================================
// GHASH engine: 4-bit table multiplication and per-span tag deltas
// (tc_ghash_stage).
//
// An element is two 64-bit words: hi is bytes 0..7 of its 16-byte GHASH
// string read big-endian, lo bytes 8..15. The x^0 coefficient is hi's MSB and
// x^127 lo's LSB, so multiplying by x is a 128-bit right shift. BPF does
// 64-bit arithmetic natively, and a word holds 16 of the 32 nibbles a table
// multiply reads.
// ============================================================================

struct gf128 {
  __u64 hi;
  __u64 lo;
};

// x^128 = 1 + x + x^2 + x^7 (mod P), as a hi word: what a bit shifted out
// past x^127 comes back as.
#define GF128_R 0xE100000000000000ULL

HELPER_INLINE __u64 gf128_load64(const __u8 p[8]) {
  __u64 v = 0;
  for (int i = 0; i < 8; i++)
    v = (v << 8) | p[i];
  return v;
}

HELPER_INLINE void gf128_store64(__u8 p[8], __u64 v) {
  for (int i = 0; i < 8; i++)
    p[i] = (__u8)(v >> (56 - 8 * i));
}

HELPER_INLINE void gf128_load(const __u8 b[16], struct gf128 *v) {
  v->hi = gf128_load64(b);
  v->lo = gf128_load64(b + 8);
}

HELPER_INLINE void gf128_store(__u8 b[16], const struct gf128 *v) {
  gf128_store64(b, v->hi);
  gf128_store64(b + 8, v->lo);
}

// v = v * x.
HELPER_INLINE void gf128_mulx(struct gf128 *v) {
  __u64 r = -(v->lo & 1) & GF128_R;
  v->lo = (v->lo >> 1) | (v->hi << 63);
  v->hi = (v->hi >> 1) ^ r;
}

// Shoup's 4-bit table of an element H: m[n] = n * H for every 4-bit n, read
// MSB-first like the GHASH strings (n's bit 3, 8, is x^0, its bit 0, 1, is
// x^3). 16 elements, 256 bytes.
struct gf128_table {
  struct gf128 m[16];
};

// m[a ^ b] for a and b with no bit in common.
HELPER_INLINE void gf128_table_sum(struct gf128_table *t, int a, int b) {
  t->m[a ^ b].hi = t->m[a].hi ^ t->m[b].hi;
  t->m[a ^ b].lo = t->m[a].lo ^ t->m[b].lo;
}

// Written out entry by entry: as a loop, clang kept it rolled in BPF and
// addressed m[n - top] through a pointer offset by a negative constant,
// which the verifier rejects as an unbounded access since Linux 7.2 (it now
// keeps a pointer's constant offset in its variable bounds).
HELPER_INLINE void gf128_table_init(struct gf128_table *t, const struct gf128 *h) {
  struct gf128 v = *h;
  t->m[0].hi = 0;
  t->m[0].lo = 0;
  t->m[8] = v;
  gf128_mulx(&v);
  t->m[4] = v;
  gf128_mulx(&v);
  t->m[2] = v;
  gf128_mulx(&v);
  t->m[1] = v;
  // Every other n is the sum of its top bit's entry and the rest's.
  gf128_table_sum(t, 2, 1);
  gf128_table_sum(t, 4, 1);
  gf128_table_sum(t, 4, 2);
  gf128_table_sum(t, 4, 3);
  gf128_table_sum(t, 8, 1);
  gf128_table_sum(t, 8, 2);
  gf128_table_sum(t, 8, 3);
  gf128_table_sum(t, 8, 4);
  gf128_table_sum(t, 8, 5);
  gf128_table_sum(t, 8, 6);
  gf128_table_sum(t, 8, 7);
}

// The reduction table of gf128_table_mul: r[n] is what the 4 bits n that a
// multiplication by x^4 (a 4-bit right shift) pushes out of lo come back as,
// as a hi word. Bit k of n, x^(127-k), becomes x^(131-k) = x^(3-k) * x^128 =
// x^(3-k) * (1 + x + x^2 + x^7): GF128_R shifted right by 3-k.
HELPER_INLINE void gf128_rem4_init(__u64 r[16]) {
  // Unrolled into 16 constant stores (load-bearing: the BPF caller runs it
  // for every record).
#pragma GCC unroll 16
  for (int n = 0; n < 16; n++) {
    __u64 v = 0;
    for (int k = 0; k < 4; k++)
      if ((n >> k) & 1)
        v ^= GF128_R >> (3 - k);
    r[n] = v;
  }
}

// gf128_table_mul_word runs 16 steps of Shoup's method (gf128_table_mul) on
// z, over the nibbles of w, one word of x, from its bottom nibble up. The
// steps are unrolled: every shift of w is a constant, and the verifier walks
// them as straight-line code, with no loop state to track (a loop would also
// invite the negative constant pointer offsets Linux 7.2 rejects, see
// gf128_table_init). The table indexes are 4-bit masks, which keep the reads
// of t and r in bounds for the verifier.
HELPER_INLINE void gf128_table_mul_word(struct gf128 *z, __u64 w,
                                        const struct gf128_table *t,
                                        const __u64 r[16]) {
  __u64 zhi = z->hi, zlo = z->lo;
  // Load-bearing: rolled, the shifts of w are no longer constants, and the
  // verifier walks the loop iteration by iteration.
#pragma GCC unroll 16
  for (int i = 15; i >= 0; i--) {
    __u32 n = (w >> (60 - 4 * i)) & 0xF;
    __u32 rem = zlo & 0xF;
    zlo = (zlo >> 4) | (zhi << 60);
    zhi = (zhi >> 4) ^ r[rem];
    zhi ^= t->m[n].hi;
    zlo ^= t->m[n].lo;
  }
  z->hi = zhi;
  z->lo = zlo;
}

// gf128_table_mul sets x = x * H, t being H's table (gf128_table_init) and r
// the reduction table (gf128_rem4_init).
//
// Shoup's method: x is 32 nibbles x^4 apart, n_0 (hi's top nibble) to n_31
// (lo's bottom one), x = sum of n_i * x^(4i), so x * H = sum of m[n_i] *
// x^(4i), which Horner's rule computes from n_31 down: z = z * x^4 + m[n_i].
// z * x^4 is a 4-bit right shift whose 4 bits pushed out of lo come back
// reduced from r. 32 table steps instead of the 128 conditional XORs and
// shifts of a bit-serial multiply: lo's 16 nibbles, then hi's.
//
// tc runs the two words as two iterations of a bpf_loop callback
// (ghash_mul_iter), which halves the code the verifier walks per multiply.
HELPER_INLINE void gf128_table_mul(struct gf128 *x, const struct gf128_table *t,
                                   const __u64 r[16]) {
  struct gf128 z = {0, 0};
  gf128_table_mul_word(&z, x->lo, t, r);
  gf128_table_mul_word(&z, x->hi, t, r);
  *x = z;
}

// ----------------------------------------------------------------------------
// Tag delta of a patch: Horner's rule over its span, then one power of H.
//
// The record's GHASH input is its AAD blocks, its n ciphertext blocks and the
// length block, each XORed into the accumulator, which is then multiplied by
// H. Ciphertext block b (0-based) is therefore multiplied by H once for
// itself and once for each block after it: n - 1 - b ciphertext blocks and
// the length block, H^(n + 1 - b) in all. Changing the ciphertext by D_b in
// block b changes the tag by D_b * H^(n + 1 - b): the tag mask E(K, J0), the
// AAD and the length block cancel, and the sum is linear in the D_b.
//
// A patch changes the contiguous blocks first..last. Horner's rule over them,
// acc = (acc ^ D_b) * H from b = first to b = last, leaves
// acc = sum of D_b * H^(last + 1 - b), one table multiply per block; times
// H^(n - last) that is the patch's tag delta. ghash_span_plan computes
// first, the block count and exp = n - last, which is at least 1 (the length
// block) and below 2^GHASH_POW_BITS; tc multiplies by H^exp one set bit at a
// time, from the cached H^(2^i) (ghash_horner_iter and ghash_pow_iter in
// tls_uprobe.c).
//
// Patches add up: the record's tag delta is the XOR of its patches' (two
// patches in one block each contribute their own bytes of it).
// ----------------------------------------------------------------------------

// The cached H^(2^i) cover i < GHASH_POW_BITS, so a span's exponent, at most
// the record's ciphertext block count, must stay below 2^GHASH_POW_BITS
// (asserted against TLS_MAX_RECORD_LEN below).
#define GHASH_POW_BITS 11
#define GHASH_MAX_CT_BLOCKS ((1u << GHASH_POW_BITS) - 1)

struct ghash_span {
  __u32 first; // first ciphertext block the patch changes
  __u32 count; // blocks it changes: Horner steps
  __u32 exp;   // the power of H that the Horner sum is multiplied by
};

// ghash_span_plan fills s for a patch of len bytes at byte sec_off of a
// record's ct_len ciphertext bytes (TLS 1.2's explicit nonce and the tag
// excluded). It returns 0, and the record must not be patched, when the
// patch can't be hashed: empty, not inside the ciphertext, or the record
// longer than any TLS record.
HELPER_INLINE int ghash_span_plan(__u32 sec_off, __u32 len, __u32 ct_len,
                                  struct ghash_span *s) {
  if (len == 0 || ct_len > GHASH_MAX_CT_BLOCKS * 16 || sec_off >= ct_len ||
      len > ct_len - sec_off)
    return 0;
  __u32 last = (sec_off + len - 1) / 16;
  s->first = sec_off / 16;
  s->count = last - s->first + 1;
  s->exp = (ct_len + 15) / 16 - last;
  return 1;
}

// ghash_block_delta64 returns in out what ciphertext block `block` (masked to
// GHASH_POW_BITS bits) changes by under a patch of len bytes at sec_off:
// byte i is the delta byte of position pos = block * 16 + i when pos is in
// the patch, 0 elsewhere.
//
// The range check is arithmetic, not a comparison: BPF has no conditional
// set, so a comparison is a branch, and 16 of them against bounds the
// verifier doesn't know made Linux 7.2's verifier walk ~320K instructions of
// the tag computation. d is pos - sec_off in 64 bits, negative (top bit set)
// when pos is before the patch; the byte is in the patch when d's top bit is
// clear and d - len's is set. The loop is unrolled so every shift is a
// constant, and barrier_var keeps each byte's arithmetic in its own
// iteration: without it clang computes all 16 up front and spills them,
// which took the old byte-wise version's callback stack frame from 32 bytes
// to 248.
//
// The delta bytes come from win, a window of win_mask + 1 bytes (a power of
// two, a constant): patch byte d (pos - sec_off) is win[(win_off + d) &
// win_mask]: a ring of secret store chunks holding the two a block needs
// (GHASH_RING_LEN, win_off the span's offset in its entry's delta).
HELPER_INLINE void ghash_block_delta64(const __u8 *win, __u32 win_mask,
                                       __u32 win_off, __u32 block,
                                       __u32 sec_off, __u32 len,
                                       struct gf128 *out) {
  __u64 start = (__u64)(block & GHASH_MAX_CT_BLOCKS) * 16 - sec_off;
  __u64 hi = 0, lo = 0;
#pragma GCC unroll 16
  for (int i = 0; i < 16; i++) {
    __u64 d = start + i;
    barrier_var(d);
    __u64 in = (~d & (d - len)) >> 63;
    __u64 byte = win[(win_off + d) & win_mask] & -in;
    if (i < 8)
      hi |= byte << (56 - 8 * i);
    else
      lo |= byte << (56 - 8 * (i - 8));
  }
  out->hi = hi;
  out->lo = lo;
}

// ----------------------------------------------------------------------------
// Store-backed deltas: a ring of two chunks.
//
// A span's delta is bytes [delta_off, delta_off + len) of its secret store
// entry's delta (delta_off > 0 for a placeholder that an earlier write
// began, or that an earlier record carried part of), in SECRET_CHUNK_LEN-byte
// chunks (struct secret_chunk). The engine keeps the chunks it reads in a
// ring of two: chunk c at (c * SECRET_CHUNK_LEN) & (GHASH_RING_LEN - 1). A
// block's 16 bytes lie in at most two consecutive chunks, which the ring then
// holds side by side, and every delta byte is read through the window rule of
// ghash_block_delta64 with win_off = delta_off: entry byte e is
// ring[e & (GHASH_RING_LEN - 1)].
// ----------------------------------------------------------------------------

#define GHASH_RING_LEN (2 * SECRET_CHUNK_LEN)
_Static_assert((SECRET_CHUNK_LEN & (SECRET_CHUNK_LEN - 1)) == 0 &&
                   SECRET_CHUNK_LEN >= 16,
               "a 16-byte block must span at most two chunks");

// ghash_block_chunks reports whether block `block` of a record holds bytes
// of the span at ciphertext offset ct_off (len bytes, delta from entry offset
// delta_off), and the chunks of the first and last of them: *lo and *hi,
// equal or consecutive. The ring must hold both before the block is read.
HELPER_INLINE int ghash_block_chunks(__u32 ct_off, __u32 len, __u32 delta_off,
                                     __u32 block, __u32 *lo, __u32 *hi) {
  __u64 b0 = (__u64)(block & GHASH_MAX_CT_BLOCKS) * 16, b1 = b0 + 16;
  __u64 s0 = ct_off, s1 = (__u64)ct_off + len;
  __u64 first = b0 > s0 ? b0 : s0, end = b1 < s1 ? b1 : s1;
  if (first >= end)
    return 0;
  *lo = (__u32)((delta_off + (first - s0)) / SECRET_CHUNK_LEN);
  *hi = (__u32)((delta_off + (end - 1 - s0)) / SECRET_CHUNK_LEN);
  return 1;
}

// Kloak internal cipher type enum (not TLS cipher suite IDs).
// The cipher type is determined implicitly: successful H extraction = AES-GCM.
#define KLOAK_CIPHER_UNKNOWN 0
#define KLOAK_CIPHER_AES_GCM 1  // AES-128-GCM or AES-256-GCM (TLS 1.2 or 1.3)

// Check if the connection uses AES-GCM (compatible with XOR patching + GHASH).
HELPER_INLINE int is_aes_gcm(__u32 cipher_type) {
  return cipher_type == KLOAK_CIPHER_AES_GCM;
}

// ============================================================================
// TLS record framing (the tc ledger's record walk)
// ============================================================================

#define TLS_CT_CHANGE_CIPHER_SPEC 0x14
#define TLS_CT_ALERT 0x15
#define TLS_CT_HANDSHAKE 0x16
#define TLS_CT_APPLICATION_DATA 0x17

// Largest legal TLSCiphertext.length (RFC 5246 §6.2.3: 2^14 + 2048). Anything
// larger cannot be a record boundary.
#define TLS_MAX_RECORD_LEN (16384 + 2048)

// Every ciphertext block of a record, and so every span's exponent, stays
// within the H^(2^i) that the GHASH engine keeps (ghash_span_plan).
_Static_assert((TLS_MAX_RECORD_LEN + 15) / 16 <= GHASH_MAX_CT_BLOCKS,
               "a TLS record has more blocks than GHASH_POW_BITS cover");

// Smallest application_data record: TLS 1.3 with 0 plaintext bytes =
// 1 (inner content type) + 16 (AEAD tag).
#define TLS_APPDATA_MIN_RECORD_LEN 17

// Per-connection nonce length is not known (no TLS-version offset for this
// TLS library, e.g. BoringSSL statically linked into Bun). Mirrors the 0xFF
// sentinel stored in tls_conn_state.nonce_len.
#define TLS_NONCE_UNKNOWN 0xFF

// tls_send_holds_first_record reports whether a tcp_sendmsg of size bytes
// can hold the first record of a write of write_len plaintext bytes: its
// header (5), explicit nonce (TLS 1.2: 8) or inner content type (TLS 1.3: 1;
// the smaller of the two when the version is unknown), tag (16), and at
// least min(write_len, 64) plaintext bytes (a library may cut its first
// record short of the write, not this short). A smaller send carries
// something else the library writes ahead of the record, such as the
// 27-byte KeyUpdate OpenSSL sends at the start of an SSL_write: the
// tcp_sendmsg kprobe keeps the write for the next send instead of anchoring
// it there.
HELPER_INLINE int tls_send_holds_first_record(__u64 size, __u8 nonce_len,
                                              __u32 write_len) {
  __u64 over = nonce_len == 8 ? 8 : 1;
  __u64 pt = write_len < 64 ? write_len : 64;
  return size >= 5 + over + 16 + pt;
}

#define TLS_REC_INVALID 0   // not a record boundary (e.g. continuation bytes)
#define TLS_REC_SKIPPABLE 1 // plausible CCS / alert / handshake record
#define TLS_REC_APPDATA 2   // plausible application_data record

// tls_record_hdr_kind classifies the 5-byte TLS record header at hdr and, for
// any valid header, stores the record body length in *rec_len.
//
// The tc ledger uses it to follow records through the TCP stream. A TLS
// stack may flush non-application records in the same write as the first
// application_data record — e.g. a TLS 1.3 client's ChangeCipherSpec +
// encrypted Finished + first application write (Bun >= 1.4.1 does this) — so
// the record carrying the secret is not necessarily the first in the segment.
//
// The checks are deliberately strict (version 0x0300-0x0303, per-type length
// bounds, CCS body exactly 1 byte) so random ciphertext in a TCP continuation
// segment is very unlikely to be mistaken for a record boundary.
HELPER_INLINE int tls_record_hdr_kind(const __u8 *hdr, __u32 *rec_len) {
  if (hdr[1] != 0x03 || hdr[2] > 0x03)
    return TLS_REC_INVALID;
  __u32 len = ((__u32)hdr[3] << 8) | (__u32)hdr[4];
  if (len > TLS_MAX_RECORD_LEN)
    return TLS_REC_INVALID;

  int kind;
  switch (hdr[0]) {
  case TLS_CT_APPLICATION_DATA:
    if (len < TLS_APPDATA_MIN_RECORD_LEN)
      return TLS_REC_INVALID;
    kind = TLS_REC_APPDATA;
    break;
  case TLS_CT_CHANGE_CIPHER_SPEC:
    // ChangeCipherSpec is always a single 0x01 byte (TLS 1.2 and the TLS 1.3
    // middlebox-compatibility record alike).
    if (len != 1)
      return TLS_REC_INVALID;
    kind = TLS_REC_SKIPPABLE;
    break;
  case TLS_CT_ALERT:
    // Plaintext alerts are 2 bytes; TLS 1.2 encrypted alerts are larger.
    if (len < 2)
      return TLS_REC_INVALID;
    kind = TLS_REC_SKIPPABLE;
    break;
  case TLS_CT_HANDSHAKE:
    if (len < 4) // handshake message header
      return TLS_REC_INVALID;
    kind = TLS_REC_SKIPPABLE;
    break;
  default:
    return TLS_REC_INVALID;
  }
  *rec_len = len;
  return kind;
}

// tls_appdata_reclen_match reports whether an AES-GCM application_data record
// of length rec_len carries exactly pt_len plaintext bytes:
//   TLS 1.3 (nonce_len 0): rec_len = pt_len + 1 (inner type) + 16 (tag)
//   TLS 1.2 (nonce_len 8): rec_len = pt_len + 8 (explicit nonce) + 16 (tag)
// With nonce_len == TLS_NONCE_UNKNOWN either layout matches. On a match the
// nonce length that matched is written to *out_nonce and 1 is returned.
HELPER_INLINE int tls_appdata_reclen_match(__u32 rec_len, __u32 pt_len,
                                           __u32 nonce_len, __u32 *out_nonce) {
  if (pt_len == 0)
    return 0;
  if (nonce_len != 8 && rec_len == pt_len + 17) {
    *out_nonce = 0;
    return 1;
  }
  if (nonce_len != 0 && rec_len == pt_len + 24) {
    *out_nonce = 8;
    return 1;
  }
  return 0;
}

// Lifetimes of staged writes that no kprobe used.
//   XOR_PENDING_TTL_NS: a memory-BIO write's xor_pending entry (the app
//     sends the record after the SSL_write, typically within 10 ms).
//   XOR_CONT_TTL_NS: the continuation of a placeholder cut at the end of a
//     write (xor_continuation): the app writes the rest next, as a buffered
//     writer flushes (Go's bufio, 4 KiB at a time), but that write can
//     block on a full socket for seconds (a slow or lossy path, a peer that
//     reads slowly). Not part of the secret store's grace budget: the
//     continuation re-checks that its generation is current, and verifies
//     every byte against the shadow. Load-time xor_cont_ttl_ns (tests).
#define XOR_PENDING_TTL_NS 2000000000ULL
#define XOR_CONT_TTL_NS 30000000000ULL

// tc_entry_expired reports whether an entry created at created_at
// (bpf_ktime_get_ns) is older than ttl at now.
HELPER_INLINE int tc_entry_expired(__u64 now, __u64 created_at, __u64 ttl) {
  return now > created_at && now - created_at > ttl;
}

// ============================================================================
// TLS ClientHello SNI extraction (SNI check, spinningfactory/kloak#328)
//
// A secret restricted to a hostname is only rewritten on a connection whose
// first ClientHello named that host, so a shared front end (CDN, cloud load
// balancer) cannot route the real value to another tenant. The ClientHello is
// sent in the clear; tls_parse_sni reads it from the first bytes of a
// tcp_sendmsg buffer copied into a TLS_SNI_BUF_LEN scratch buffer.
// ============================================================================

// Copy size for the ClientHello prefix. Post-quantum key shares
// (X25519MLKEM768) push ClientHellos to ~1.2-1.8 KB, and server_name may come
// after key_share. Must be a power of two: offsets are masked with it for the
// verifier.
#define TLS_SNI_BUF_LEN 2048
#define TLS_SNI_BUF_MASK (TLS_SNI_BUF_LEN - 1)
// Extensions walked before giving up. Real ClientHellos carry ~10-20.
#define TLS_SNI_MAX_EXTS 32

#define TLS_HS_CLIENT_HELLO 0x01
#define TLS_EXT_SERVER_NAME 0x0000
#define TLS_EXT_ECH 0xfe0d

// tls_parse_sni results. SNI_STATUS_NONE is the zero value, so a zeroed
// sni_state entry reads as "no ClientHello seen yet".
#define SNI_STATUS_NONE 0       // no ClientHello seen on this connection
#define SNI_STATUS_SEEN 1       // ClientHello with a valid host_name
#define SNI_STATUS_ABSENT 2     // ClientHello without server_name
#define SNI_STATUS_ECH 3        // encrypted ClientHello: the outer SNI is not the real host
#define SNI_STATUS_TRUNCATED 4  // server_name not within the copied bytes
#define SNI_STATUS_MALFORMED 5  // lengths inconsistent or host_name invalid
#define SNI_STATUS_MISMATCH 6   // a later ClientHello (HelloRetryRequest) named another host
#define SNI_NOT_CLIENT_HELLO 0xFF // buffer does not start with a ClientHello

// sni_idx masks a buffer offset. The empty asm hides the value from the
// compiler: it can often prove off < TLS_SNI_BUF_LEN from an earlier
// `off + k > len` check and drop the mask, but the verifier loses that link
// once the register is spilled, and rejects the access.
HELPER_INLINE __u32 sni_idx(__u32 off) {
#ifdef __BPF__
  asm volatile("" : "+r"(off));
#endif
  return off & TLS_SNI_BUF_MASK;
}

HELPER_INLINE __u32 sni_rd16(const __u8 *b, __u32 off) {
  return ((__u32)b[sni_idx(off)] << 8) | (__u32)b[sni_idx(off + 1)];
}

// A host_name byte the SNI check accepts: lowercase LDH, '.', '_'.
// Rejecting everything else (notably NUL) keeps a host such as
// "api.example.com\0evil" from comparing equal to a zero-padded
// "api.example.com" in hosts_match.
HELPER_INLINE int sni_host_char_ok(__u8 c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
         c == '.' || c == '_';
}

#define TLS_RANDOM_LEN 32
#define TLS_CH_RANDOM_OFF 11 // record header (5), handshake header (4), client_version (2)

// tls_client_hello_random copies the random of the ClientHello at buf[0..len)
// (a TLS_SNI_BUF_LEN copy of a send's first bytes) to out and returns 1, or
// returns 0 when buf does not start with a handshake record carrying a
// ClientHello whose random it holds. The random identifies the connection to
// the TLS library: its SSL object keeps it (s3.client_random), which binds a
// memory-BIO write to the socket its ClientHello left on.
HELPER_INLINE int tls_client_hello_random(const __u8 *buf, __u32 len,
                                          __u8 out[TLS_RANDOM_LEN]) {
  if (len < TLS_CH_RANDOM_OFF + TLS_RANDOM_LEN)
    return 0;
  if (buf[0] != TLS_CT_HANDSHAKE || buf[1] != 0x03 ||
      buf[5] != TLS_HS_CLIENT_HELLO)
    return 0;
  // The record and the handshake message must both hold the random.
  if (5 + sni_rd16(buf, 3) < TLS_CH_RANDOM_OFF + TLS_RANDOM_LEN ||
      9 + (((__u32)buf[6] << 16) | sni_rd16(buf, 7)) < TLS_CH_RANDOM_OFF + TLS_RANDOM_LEN)
    return 0;
  for (__u32 i = 0; i < TLS_RANDOM_LEN; i++)
    out[i] = buf[TLS_CH_RANDOM_OFF + i];
  return 1;
}

// tls_parse_sni parses the TLS record at buf[0..len) as a ClientHello and, on
// SNI_STATUS_SEEN, writes the lowercased host_name without a trailing dot to
// host_out (MAX_HOST_LEN bytes, zeroed by the caller) and its length to
// *host_len. Returns SNI_NOT_CLIENT_HELLO when the buffer does not start with
// a handshake record carrying a ClientHello, otherwise an SNI_STATUS_* value.
// An ECH extension wins over a readable server_name: with ECH the outer SNI
// is the front end's public name, not the host the request is for. In BPF,
// host_len must point into map memory, not the stack (see the copy below).
HELPER_INLINE __u32 tls_parse_sni(const __u8 *buf, __u32 len, char *host_out,
                                  __u32 *host_len) {
  *host_len = 0;
  if (len > TLS_SNI_BUF_LEN)
    len = TLS_SNI_BUF_LEN;
  // Record header (5) + handshake header (4).
  if (len < 9)
    return SNI_NOT_CLIENT_HELLO;
  if (buf[0] != TLS_CT_HANDSHAKE || buf[1] != 0x03 ||
      buf[5] != TLS_HS_CLIENT_HELLO)
    return SNI_NOT_CLIENT_HELLO;

  __u32 rec_end = 5 + sni_rd16(buf, 3);
  __u32 hs_end = 9 + (((__u32)buf[6] << 16) | sni_rd16(buf, 7));
  // A ClientHello fragmented across records is legal but never seen in
  // practice; refuse rather than reassemble.
  if (hs_end > rec_end)
    return SNI_STATUS_MALFORMED;

  // client_version (2) + random (32).
  __u32 off = 9 + 2 + 32;
  // session_id
  if (off + 1 > len)
    return SNI_STATUS_TRUNCATED;
  off += 1 + buf[sni_idx(off)];
  // cipher_suites
  if (off + 2 > len)
    return SNI_STATUS_TRUNCATED;
  off += 2 + sni_rd16(buf, off);
  // compression_methods
  if (off + 1 > len)
    return SNI_STATUS_TRUNCATED;
  off += 1 + buf[sni_idx(off)];
  if (off > hs_end)
    return SNI_STATUS_MALFORMED;
  if (off == hs_end)
    return SNI_STATUS_ABSENT; // no extensions at all
  if (off + 2 > len)
    return SNI_STATUS_TRUNCATED;
  __u32 ext_end = off + 2 + sni_rd16(buf, off);
  if (ext_end != hs_end)
    return SNI_STATUS_MALFORMED;
  off += 2;

  int ech = 0;
  int found = 0;
  int truncated = 0;
  __u32 n = 0, name_off = 0;
  for (__u32 i = 0; i < TLS_SNI_MAX_EXTS; i++) {
    if (off >= ext_end)
      break;
    if (off + 4 > ext_end)
      return SNI_STATUS_MALFORMED;
    if (off + 4 > len) {
      truncated = 1;
      break;
    }
    __u32 type = sni_rd16(buf, off);
    __u32 elen = sni_rd16(buf, off + 2);
    off += 4;
    if (off + elen > ext_end)
      return SNI_STATUS_MALFORMED;

    if (type == TLS_EXT_ECH)
      ech = 1;

    if (type == TLS_EXT_SERVER_NAME) {
      // A second server_name extension is illegal (RFC 8446 §4.2).
      if (found)
        return SNI_STATUS_MALFORMED;
      if (off + elen > len) {
        truncated = 1;
        break;
      }
      // ServerNameList: list_len (2), name_type (1), name_len (2), name.
      // Only a single host_name entry is accepted.
      if (elen < 5 || sni_rd16(buf, off) != elen - 2 ||
          buf[sni_idx(off + 2)] != 0)
        return SNI_STATUS_MALFORMED;
      n = sni_rd16(buf, off + 3);
      if (n == 0 || n + 5 != elen || n >= MAX_HOST_LEN)
        return SNI_STATUS_MALFORMED;
      // Copied after the walk: a copy loop nested in this one multiplies the
      // paths the BPF verifier explores past its instruction budget.
      name_off = off + 5;
      found = 1;
    }
    off += elen;
  }

  if (ech)
    return SNI_STATUS_ECH;
  // ECH may sit after the copied bytes or past the walk limit: only trust
  // a server_name when every extension was seen.
  if (truncated)
    return SNI_STATUS_TRUNCATED;
  if (off < ext_end)
    return SNI_STATUS_MALFORMED; // more than TLS_SNI_MAX_EXTS extensions
  if (!found)
    return SNI_STATUS_ABSENT;

  // Park name_off in *host_len and read it back, for the BPF verifier: the
  // BPF caller points host_len into map memory, whose contents it does not
  // track, so name_off comes back with no range. Otherwise it is tracked
  // precisely (it indexes buf), with a range that differs with the
  // extension that held server_name, and each of those paths walks the copy
  // loop below on its own: 86% of the 859K instructions Linux 7.2's
  // verifier spent on bpf_kprobe_tcp_sendmsg_sni.
  *(volatile __u32 *)host_len = name_off;
  name_off = *(volatile __u32 *)host_len;
  *host_len = 0;

  for (__u32 j = 0; j < MAX_HOST_LEN; j++) {
    if (j >= n)
      break;
    __u8 c = buf[sni_idx(name_off + j)];
    if (c >= 'A' && c <= 'Z')
      c = c - 'A' + 'a';
    if (!sni_host_char_ok(c))
      return SNI_STATUS_MALFORMED;
    host_out[j & (MAX_HOST_LEN - 1)] = (char)c;
  }
  if (host_out[(n - 1) & (MAX_HOST_LEN - 1)] == '.') {
    host_out[(n - 1) & (MAX_HOST_LEN - 1)] = 0;
    n--;
  }
  if (n == 0)
    return SNI_STATUS_MALFORMED;
  *host_len = n;
  return SNI_STATUS_SEEN;
}

// ============================================================================
// DNS answers for the virtual IP rewrite (tc_dns_rewrite). dns_parse_question
// reads the question of a response and dns_scan_addr_records lists the
// address records of its answer section (A for an A question, AAAA for an
// AAAA one), so the tc program can replace each address with the host's fake
// IP of that family. Both read the first MAX_DNS_PKT bytes of the message,
// copied into a buffer of that size.
// ============================================================================

#ifndef MAX_DNS_PKT
#define MAX_DNS_PKT 512
#endif
#define DNS_MSG_MASK (MAX_DNS_PKT - 1)
_Static_assert((MAX_DNS_PKT & DNS_MSG_MASK) == 0,
               "MAX_DNS_PKT must be a power of two: offsets are masked with it");

// Address records rewritten per answer. An answer with more is left
// unchanged.
#define DNS_MAX_ADDR_RECORDS 8
// Answer section walk budget: one step per owner name label and one per
// record. Covers DNS_MAX_ADDR_RECORDS records under compressed names with room
// for a CNAME chain or uncompressed names.
#define DNS_SCAN_STEPS 64

#define DNS_TYPE_A 1
#define DNS_TYPE_AAAA 28
#define DNS_CLASS_IN 1

// dns_parse_question / dns_scan_addr_records results.
#define DNS_SCAN_OK 0
#define DNS_SCAN_NOT_ANSWER 1 // not an untruncated NOERROR answer to one question
#define DNS_SCAN_BAD_NAME 2   // the question is not a name a watched host can have
#define DNS_SCAN_INCOMPLETE 3 // the answer section is cut short or past the walk budget
#define DNS_SCAN_MALFORMED 4  // lengths or label types are invalid

// An IN A or AAAA record of an answer section.
struct dns_addr_record {
  __u32 off; // offset of the address (RDATA) in the message
  __u32 ttl;
  __u8 ip[16]; // an A record's address in the first 4 bytes
};

// dns_addr_len returns the address length of the records answering a
// question of type qtype: 4 for A, 16 for AAAA, 0 for any other type.
HELPER_INLINE __u32 dns_addr_len(__u32 qtype) {
  if (qtype == DNS_TYPE_A)
    return 4;
  if (qtype == DNS_TYPE_AAAA)
    return 16;
  return 0;
}

// dns_idx masks a message offset, hidden from the compiler like sni_idx.
HELPER_INLINE __u32 dns_idx(__u32 off) {
#ifdef __BPF__
  asm volatile("" : "+r"(off));
#endif
  return off & DNS_MSG_MASK;
}

HELPER_INLINE __u32 dns_rd16(const __u8 *b, __u32 off) {
  return ((__u32)b[dns_idx(off)] << 8) | (__u32)b[dns_idx(off + 1)];
}

// The walks below take one bounded step per name byte, label or record, so
// that BPF can drive them with bpf_loop: unrolled, their branches multiply
// the paths the verifier explores past its instruction budget. Each has a
// begin / step / end triple (step returns 1 once the walk is over) and a
// plain-loop driver used by the userspace tests.
#define DNS_SCAN_RUNNING 0xFF

// Question walk: one step per byte of the question name. A name of
// MAX_HOST_LEN - 1 bytes takes MAX_HOST_LEN + 1 bytes on the wire.
#define DNS_QNAME_STEPS (MAX_HOST_LEN + 1)

struct dns_question {
  char qname[MAX_HOST_LEN]; // lowercased, without the root label, zero-padded
  __u32 qname_len;
  __u32 qtype;
  __u32 ancount;
  __u32 answers_off; // where the answer section starts
  __u32 status;      // DNS_SCAN_*
  __u32 len;         // message length (at most MAX_DNS_PKT)
  __u32 off;         // next byte of the name
  __u32 label_rem;   // bytes left in the current label
};

// dns_question_begin checks that msg[0..len) is an untruncated NOERROR
// response to a single standard query, with at least one answer, and starts
// the walk of its question name. q must be zeroed by the caller.
HELPER_INLINE void dns_question_begin(struct dns_question *q, const __u8 *msg,
                                      __u32 len) {
  q->status = DNS_SCAN_NOT_ANSWER;
  if (len > MAX_DNS_PKT)
    len = MAX_DNS_PKT;
  q->len = len;
  if (len < 12)
    return;
  // QR = 1, opcode QUERY, TC = 0; RCODE NOERROR.
  if ((msg[2] & 0xFA) != 0x80 || (msg[3] & 0x0F) != 0)
    return;
  if (dns_rd16(msg, 4) != 1)
    return;
  q->ancount = dns_rd16(msg, 6);
  if (q->ancount == 0)
    return;
  q->off = 12;
  q->status = DNS_SCAN_RUNNING;
}

// dns_question_step reads one byte of the question name into q->qname. A
// name longer than MAX_HOST_LEN - 1 bytes, compressed, or with a byte a
// hostname cannot hold (sni_host_char_ok, and no '.' inside a label) is
// refused with DNS_SCAN_BAD_NAME: no watched host can match it.
HELPER_INLINE int dns_question_step(struct dns_question *q, const __u8 *msg) {
  if (q->status != DNS_SCAN_RUNNING)
    return 1;
  __u32 off = q->off, len = q->len, n = q->qname_len;
  if (off >= len || off >= MAX_DNS_PKT) {
    q->status = DNS_SCAN_NOT_ANSWER;
    return 1;
  }
  __u8 c = msg[dns_idx(off)];
  q->off = off + 1;
  if (q->label_rem == 0) {
    if (c == 0) { // root label: the name is complete
      // QTYPE, QCLASS
      if (n == 0) {
        q->status = DNS_SCAN_BAD_NAME;
      } else if (off + 1 + 4 > len) {
        q->status = DNS_SCAN_NOT_ANSWER;
      } else {
        q->qtype = dns_rd16(msg, off + 1);
        q->answers_off = off + 1 + 4;
        q->status = DNS_SCAN_OK;
      }
      return 1;
    }
    if (c > 63) { // compression pointer or reserved label type
      q->status = DNS_SCAN_BAD_NAME;
      return 1;
    }
    if (n > 0) {
      if (n >= MAX_HOST_LEN - 1) {
        q->status = DNS_SCAN_BAD_NAME;
        return 1;
      }
      q->qname[n & (MAX_HOST_LEN - 1)] = '.';
      q->qname_len = n + 1;
    }
    q->label_rem = c;
    return 0;
  }
  if (c >= 'A' && c <= 'Z')
    c = c - 'A' + 'a';
  if (c == '.' || !sni_host_char_ok(c) || n >= MAX_HOST_LEN - 1) {
    q->status = DNS_SCAN_BAD_NAME;
    return 1;
  }
  q->qname[n & (MAX_HOST_LEN - 1)] = (char)c;
  q->qname_len = n + 1;
  q->label_rem--;
  return 0;
}

// dns_question_end returns the walk's DNS_SCAN_* result. On DNS_SCAN_OK
// q->qname, q->qname_len, q->qtype, q->ancount and q->answers_off are set.
HELPER_INLINE __u32 dns_question_end(struct dns_question *q) {
  if (q->status == DNS_SCAN_RUNNING) // name longer than the step budget
    q->status = DNS_SCAN_BAD_NAME;
  return q->status;
}

HELPER_INLINE __u32 dns_parse_question(const __u8 *msg, __u32 len,
                                       struct dns_question *q) {
  dns_question_begin(q, msg, len);
  for (__u32 i = 0; i < DNS_QNAME_STEPS; i++)
    if (dns_question_step(q, msg))
      break;
  return dns_question_end(q);
}

// Answer walk: one step per owner name label or per record.
struct dns_answers {
  struct dns_addr_record recs[DNS_MAX_ADDR_RECORDS];
  __u32 n_recs;
  __u32 rr_type; // the record type listed (the question's)
  __u32 rr_len;  // its address length (dns_addr_len), 0: none listed
  __u32 status;  // DNS_SCAN_*
  __u32 len;     // message length (at most MAX_DNS_PKT)
  __u32 off;     // next label or record
  __u32 ancount; // records in the answer section
  __u32 done;    // records walked
  __u32 in_name; // 1 while walking an owner name
};

// dns_answers_begin starts the walk of the ancount records of the answer
// section at msg[off] (dns_question.answers_off), listing the IN records of
// type qtype if it is A or AAAA. a must be zeroed by the caller.
HELPER_INLINE void dns_answers_begin(struct dns_answers *a, __u32 len,
                                     __u32 off, __u32 ancount, __u32 qtype) {
  if (len > MAX_DNS_PKT)
    len = MAX_DNS_PKT;
  a->rr_type = qtype;
  a->rr_len = dns_addr_len(qtype);
  a->len = len;
  a->off = off;
  a->ancount = ancount;
  a->in_name = 1;
  a->status = DNS_SCAN_RUNNING;
}

// dns_answers_step walks one owner name label or one record, listing the IN
// records of type a->rr_type in a->recs. Other records, such as the CNAME
// chain leading to the addresses, are skipped.
HELPER_INLINE int dns_answers_step(struct dns_answers *a, const __u8 *msg) {
  if (a->status != DNS_SCAN_RUNNING)
    return 1;
  if (a->done >= a->ancount) {
    a->status = DNS_SCAN_OK;
    return 1;
  }
  __u32 off = a->off, len = a->len;
  if (a->in_name) {
    if (off >= len || off >= MAX_DNS_PKT) {
      a->status = DNS_SCAN_INCOMPLETE;
      return 1;
    }
    __u8 b = msg[dns_idx(off)];
    if (b == 0) {
      a->off = off + 1;
      a->in_name = 0;
    } else if ((b & 0xC0) == 0xC0) { // a compression pointer ends the name
      a->off = off + 2;
      a->in_name = 0;
    } else if (b & 0xC0) {
      a->status = DNS_SCAN_MALFORMED;
      return 1;
    } else {
      a->off = off + 1 + (__u32)b;
    }
    return 0;
  }
  // TYPE (2), CLASS (2), TTL (4), RDLENGTH (2)
  if (off + 10 > len || off >= MAX_DNS_PKT) {
    a->status = DNS_SCAN_INCOMPLETE;
    return 1;
  }
  __u32 type = dns_rd16(msg, off);
  __u32 cls = dns_rd16(msg, off + 2);
  __u32 ttl = (dns_rd16(msg, off + 4) << 16) | dns_rd16(msg, off + 6);
  __u32 rdlen = dns_rd16(msg, off + 8);
  off += 10;
  if (off + rdlen > len) {
    a->status = DNS_SCAN_INCOMPLETE;
    return 1;
  }
  __u32 alen = a->rr_len;
  if (alen && type == a->rr_type && cls == DNS_CLASS_IN) {
    __u32 n = a->n_recs;
    if (rdlen != alen) {
      a->status = DNS_SCAN_MALFORMED;
      return 1;
    }
    if (n >= DNS_MAX_ADDR_RECORDS) {
      a->status = DNS_SCAN_INCOMPLETE;
      return 1;
    }
    struct dns_addr_record *r = &a->recs[n & (DNS_MAX_ADDR_RECORDS - 1)];
    r->off = off;
    r->ttl = ttl;
    for (__u32 k = 0; k < 16; k++)
      r->ip[k] = k < alen ? msg[dns_idx(off + k)] : 0;
    a->n_recs = n + 1;
  }
  a->off = off + rdlen;
  a->done++;
  a->in_name = 1;
  return 0;
}

// dns_answers_end returns DNS_SCAN_OK only when every record was walked:
// rewriting part of an answer would hand the app a mix of fake and real
// addresses.
HELPER_INLINE __u32 dns_answers_end(struct dns_answers *a) {
  if (a->status == DNS_SCAN_RUNNING)
    a->status = a->done >= a->ancount ? DNS_SCAN_OK : DNS_SCAN_INCOMPLETE;
  return a->status;
}

HELPER_INLINE __u32 dns_scan_addr_records(const __u8 *msg, __u32 len,
                                          __u32 off, __u32 ancount,
                                          __u32 qtype, struct dns_answers *a) {
  dns_answers_begin(a, len, off, ancount, qtype);
  for (__u32 i = 0; i < DNS_SCAN_STEPS; i++)
    if (dns_answers_step(a, msg))
      break;
  return dns_answers_end(a);
}

// csum_odd_bytes prepares a 4-byte value that starts at an odd offset from
// the start of a checksummed area for the ones' complement update helpers
// (bpf_l4_csum_replace), which sum it as two aligned 16-bit words. At an odd
// offset each byte lands in the other half of its word, which is the same as
// swapping the bytes of each 16-bit half (RFC 1071 byte order independence).
// The result holds the bytes b1 b0 b3 b2 in memory order, on either
// endianness.
HELPER_INLINE __u32 csum_odd_bytes(__u32 v) {
  return ((v & 0x00FF00FFu) << 8) | ((v >> 8) & 0x00FF00FFu);
}

// ============================================================================
// Virtual IP addresses. Every address is 16 bytes, network byte order: IPv6,
// or IPv4-mapped (::ffff:a.b.c.d) for IPv4. The tests below OR the bytes
// together rather than stop at the first one that decides: one branch per
// test, where an early exit per byte multiplies the paths the verifier walks
// (with clang 19, past its budget in vip_connect6).
// ============================================================================

// vip_addr_eq reports whether the addresses a and b are equal.
HELPER_INLINE int vip_addr_eq(const __u8 *a, const __u8 *b) {
  __u8 diff = 0;
  for (__u32 i = 0; i < 16; i++)
    diff |= a[i] ^ b[i];
  return diff == 0;
}

// vip_addr_v4mapped reports whether ip is an IPv4-mapped address.
HELPER_INLINE int vip_addr_v4mapped(const __u8 *ip) {
  __u8 diff = (__u8)(ip[10] ^ 0xff) | (__u8)(ip[11] ^ 0xff);
  for (__u32 i = 0; i < 10; i++)
    diff |= ip[i];
  return diff == 0;
}

// vip_addr_unspecified reports whether ip is :: or 0.0.0.0 (IPv4-mapped).
HELPER_INLINE int vip_addr_unspecified(const __u8 *ip) {
  __u8 rest = ip[12] | ip[13] | ip[14] | ip[15];
  for (__u32 i = 0; i < 10; i++)
    rest |= ip[i];
  if (rest)
    return 0;
  return (ip[10] | ip[11]) == 0 || (ip[10] & ip[11]) == 0xff;
}

// vip_in_prefix6 reports whether the IPv6 address ip is in the range
// net/mask; never when mask is all zero (no IPv6 range).
HELPER_INLINE int vip_in_prefix6(const __u8 *net, const __u8 *mask,
                                 const __u8 *ip) {
  __u8 diff = 0, any = 0;
  for (__u32 i = 0; i < 16; i++) {
    diff |= (ip[i] & mask[i]) ^ net[i];
    any |= mask[i];
  }
  return diff == 0 && any != 0;
}

// Virtual IP upstreams (vip_upstream): the real addresses the trusted
// resolvers returned for a fake IP's host, in the fake IP's family (from the
// A records for a fake IPv4, the AAAA records for a fake IPv6).
// tc_dns_rewrite records them, the connect redirect picks one.

#define VIP_UPSTREAM_SLOTS 4

struct vip_upstream_slot {
  __u8 ip[16];
  __u64 expires_at; // bpf_ktime_get_boot_ns() at which the record's TTL ran
                    // out; 0 = empty slot
};

struct vip_upstream_val {
  struct vip_upstream_slot slot[VIP_UPSTREAM_SLOTS];
};

// vip_upstream_record adds ip, valid until expires_at (not 0), to v. A slot
// already holding ip keeps the later expiry; otherwise ip takes the slot
// that expires first (an empty one if any). An unspecified address (:: or
// 0.0.0.0) is not recorded.
HELPER_INLINE void vip_upstream_record(struct vip_upstream_val *v,
                                       const __u8 *ip, __u64 expires_at) {
  if (expires_at == 0 || vip_addr_unspecified(ip))
    return;
  __u32 victim = 0;
  __u64 victim_exp = ~0ULL;
  for (__u32 i = 0; i < VIP_UPSTREAM_SLOTS; i++) {
    __u64 exp = v->slot[i].expires_at;
    if (exp && vip_addr_eq(v->slot[i].ip, ip)) {
      if (expires_at > exp)
        v->slot[i].expires_at = expires_at;
      return;
    }
    if (exp < victim_exp) {
      victim_exp = exp;
      victim = i;
    }
  }
  struct vip_upstream_slot *s = &v->slot[victim & (VIP_UPSTREAM_SLOTS - 1)];
  __builtin_memcpy(s->ip, ip, 16);
  s->expires_at = expires_at;
}

// vip_upstream_pick copies to out the address a connect to v's fake IP goes
// to at time now: one of the unexpired addresses, chosen by rnd, or else the
// one that expired last, as a resolver serving a stale answer would.
// Returns 0 (out untouched) when v holds none.
HELPER_INLINE int vip_upstream_pick(const struct vip_upstream_val *v,
                                    __u64 now, __u32 rnd, __u8 *out) {
  __u32 n_live = 0, newest = VIP_UPSTREAM_SLOTS;
  __u64 newest_exp = 0;
  for (__u32 i = 0; i < VIP_UPSTREAM_SLOTS; i++) {
    __u64 exp = v->slot[i].expires_at;
    if (exp == 0)
      continue;
    if (exp > now)
      n_live++;
    if (exp > newest_exp) {
      newest = i;
      newest_exp = exp;
    }
  }
  if (newest == VIP_UPSTREAM_SLOTS)
    return 0;
  __u32 pick = newest;
  if (n_live > 0) {
    // The k-th unexpired slot (no variable index into a stack array: the
    // verifier rejects it).
    __u32 k = rnd % n_live;
    for (__u32 i = 0; i < VIP_UPSTREAM_SLOTS; i++) {
      if (v->slot[i].expires_at <= now)
        continue;
      if (k == 0) {
        pick = i;
        break;
      }
      k--;
    }
  }
  __builtin_memcpy(out, v->slot[pick & (VIP_UPSTREAM_SLOTS - 1)].ip, 16);
  return 1;
}

// Results of vip_socket_check.
#define VIP_SOCK_OK 0
#define VIP_SOCK_DENY_HOST 1 // the socket did not connect to the host's fake IP
#define VIP_SOCK_DENY_ADDR 2 // the socket's real address or port is not the allowed one

// vip_socket_check applies a secret's host, IP and port restrictions to the
// socket a record leaves on (at tcp_sendmsg): a host length of 0 or
// MAX_HOST_LEN and more, an IP length other than 16 and a port of 0 restrict
// nothing.
//   sock_host: the host of the fake IP the socket connected to (zero-padded,
//              as vip_ip_val.host), NULL when it connected to none;
//   daddr16:   the socket's real destination, IPv6 or IPv4-mapped;
//   dport:     the socket's destination port, host byte order.
HELPER_INLINE int vip_socket_check(const char *sock_host, __u32 host_len,
                                   const char *allowed_host, __u32 ip_len,
                                   const __u8 *allowed_ip, const __u8 *daddr16,
                                   __u16 port, __u16 dport) {
  if (host_len > 0 && host_len < MAX_HOST_LEN &&
      (!sock_host || !hosts_match(sock_host, allowed_host)))
    return VIP_SOCK_DENY_HOST;
  if (ip_len == 16 && __builtin_memcmp(daddr16, allowed_ip, 16) != 0)
    return VIP_SOCK_DENY_ADDR;
  if (port != 0 && dport != port)
    return VIP_SOCK_DENY_ADDR;
  return VIP_SOCK_OK;
}

// ============================================================================
// AES single-block encryption — used to recover the GHASH subkey H for
// BoringSSL.
//
// OpenSSL persists the raw GHASH subkey H (gcm128_context.H) which kloak reads
// directly. BoringSSL does NOT: its GCM128_KEY keeps only the precomputed,
// CPU-specific GHASH powers table. But BoringSSL itself derives the subkey as
// H = AES_encrypt(0) over the AES round-key schedule it DOES persist
// (gcm128_key_st.aes, an AES_KEY). So kloak reads that schedule and recomputes
// H = AES_block(0) here. This is architecture- and GHASH-impl-independent.
//
// aes_block_encrypt operates on a standard FIPS-197 expanded key schedule
// (rk = (nr+1) consecutive 16-byte round keys, column-major bytes) exactly as
// BoringSSL's AES_KEY.rd_key stores it on a little-endian build (verified
// empirically against BoringSSL on amd64 and arm64). Bounded loops keep it
// eBPF-verifier-friendly; FIPS-197 known-answer tests live in helpers_test.c.
// ============================================================================

static const __u8 KLOAK_AES_SBOX[256] = {
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};

// Specialized GF(2^8) multiply-by-2 and multiply-by-3 for AES MixColumns.
// MixColumns only ever multiplies by 2 or 3, so these two inlines replace the
// general 8-iteration loop, cutting thousands of eBPF instructions and keeping
// verifier complexity low.
HELPER_INLINE __u8 aes_mul2(__u8 x) {
  return (__u8)((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
}
HELPER_INLINE __u8 aes_mul3(__u8 x) {
  return (__u8)(aes_mul2(x) ^ x);
}

// aes_shift_rows / aes_mix_columns operate IN PLACE on a column-major state
// (byte index = row + 4*col), using only scalar temporaries — important because
// this code is inlined into kloak's already stack-heavy kprobe, and the eBPF
// stack limit is 512 bytes. No 16-byte working arrays.
HELPER_INLINE void aes_shift_rows(__u8 s[16]) {
  __u8 t;
  // row 1: <<1
  t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
  // row 2: <<2 (swap pairs)
  t = s[2]; s[2] = s[10]; s[10] = t;
  t = s[6]; s[6] = s[14]; s[14] = t;
  // row 3: <<3 (== >>1)
  t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
}
HELPER_INLINE void aes_mix_columns(__u8 s[16]) {
  for (int c = 0; c < 4; c++) {
    __u8 a0 = s[4 * c + 0], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
    s[4 * c + 0] = (__u8)(aes_mul2(a0) ^ aes_mul3(a1) ^ a2 ^ a3);
    s[4 * c + 1] = (__u8)(a0 ^ aes_mul2(a1) ^ aes_mul3(a2) ^ a3);
    s[4 * c + 2] = (__u8)(a0 ^ a1 ^ aes_mul2(a2) ^ aes_mul3(a3));
    s[4 * c + 3] = (__u8)(aes_mul3(a0) ^ a1 ^ a2 ^ aes_mul2(a3));
  }
}

// aes_block_encrypt encrypts the 16-byte block in `state` IN PLACE under the
// expanded key schedule `rk` ((nr+1)*16 bytes). nr in {10,14}. Operating in
// place keeps the BPF stack frame flat (no 16-byte temporaries).
HELPER_INLINE void aes_block_encrypt(const __u8 *rk, __u32 nr, __u8 state[16]) {
  for (int i = 0; i < 16; i++) state[i] ^= rk[i]; // AddRoundKey 0

  // Up to 13 mid rounds (AES-256 nr=14 → 13). Bounded by a constant so every
  // round key sits at a constant offset; `round >= nr` ends AES-128 early.
  for (__u32 round = 1; round < 14; round++) {
    if (round >= nr)
      break;
    for (int i = 0; i < 16; i++) state[i] = KLOAK_AES_SBOX[state[i]];
    aes_shift_rows(state);
    aes_mix_columns(state);
    const __u8 *k = rk + 16 * round;
    for (int i = 0; i < 16; i++) state[i] ^= k[i];
  }

  // Final round (SubBytes + ShiftRows + AddRoundKey, no MixColumns). The last
  // round key is picked from two constants rather than computed as rk + 16*nr:
  // nr can be a runtime value, and the verifier rejects a variable offset here.
  for (int i = 0; i < 16; i++) state[i] = KLOAK_AES_SBOX[state[i]];
  aes_shift_rows(state);
  const __u8 *k = nr == 14 ? rk + 16 * 14 : rk + 16 * 10;
  for (int i = 0; i < 16; i++) state[i] ^= k[i];
}

// aes_encrypt_rounds encrypts the 16-byte block IN PLACE under a persisted
// AES round-key schedule whose AES_KEY.rounds is `rounds`. Returns 1, or 0 if
// `rounds` is not a TLS AES round count (a guard against a bogus offset read).
//
// Both key sizes share a single inlined aes_block_encrypt: inlining it once per
// key size doubled the AES code in bssl_recover_h (~480 eBPF instructions and
// ~100 bytes of stack). Only AES-128 (10) and AES-256 (14) are handled — TLS
// never negotiates AES-192-GCM, so 12 is intentionally treated as unsupported.
//
// x86 AES-NI stores AES_KEY.rounds as nr-1 (9 for AES-128, 13 for AES-256),
// so both the canonical and AES-NI values are accepted for each key size.
HELPER_INLINE int aes_encrypt_rounds(const __u8 *rd_key, __u32 rounds, __u8 block[16]) {
  __u32 nr;
  if (rounds == 10 || rounds == 9)        // 9 = x86 AES-NI stores nr-1 for AES-128
    nr = 10;
  else if (rounds == 14 || rounds == 13)  // 13 = x86 AES-NI stores nr-1 for AES-256
    nr = 14;
  else
    return 0;
#ifdef __BPF__
  // Hide nr from clang, which otherwise splits the call back into one copy
  // per constant key size.
  asm volatile("" : "+r"(nr));
#endif
  aes_block_encrypt(rd_key, nr, block);
  return 1;
}

// aes_recover_h recomputes the GHASH subkey H = AES_encrypt(0) from a persisted
// AES round-key schedule, writing 16 bytes to h_out. Returns 1 on success, 0 if
// `rounds` is not a TLS AES round count. h_out doubles as the in-place AES
// state, so no scratch block is needed.
HELPER_INLINE int aes_recover_h(const __u8 *rd_key, __u32 rounds, __u8 h_out[16]) {
  for (int i = 0; i < 16; i++) h_out[i] = 0; // plaintext block = 0
  return aes_encrypt_rounds(rd_key, rounds, h_out);
}

// tls13_gcm_ctr_block writes the AES-GCM counter block of a TLS 1.3 record's
// first 16 plaintext bytes: the record's nonce (the 12-byte write IV XORed
// with its sequence number, left-padded: RFC 8446 5.3) and the block counter
// 2 (1 is J0, which masks the tag). AES_K of it XORed with the record's first
// ciphertext block is the record's first plaintext block.
HELPER_INLINE void tls13_gcm_ctr_block(const __u8 iv[12], __u64 seq, __u8 out[16]) {
  for (int i = 0; i < 12; i++)
    out[i] = iv[i];
  for (int j = 0; j < 8; j++)
    out[4 + j] ^= (__u8)(seq >> (56 - 8 * j));
  out[12] = 0;
  out[13] = 0;
  out[14] = 0;
  out[15] = 2;
}

// The opening bytes a TLS 1.3 record's first block must decrypt to for the
// record to be taken as a write's first (membio_ks_match): fewer than this
// many known bytes is too weak a check (a false match is 2^-8 per byte).
#define MEMBIO_KS_MIN_BYTES 8

// membio_ks_match reports whether the first ciphertext block ct of a TLS 1.3
// record, under the keystream block ks (AES_K of tls13_gcm_ctr_block),
// decrypts to the opening of a write whose first record carries rec_pt
// plaintext bytes, the first of them head (min(16, rec_pt) bytes): those
// bytes, then, if the record's plaintext ends within the block, its inner
// content type (application_data, 23). 1: it does; 0: it does not; -1: the
// write is too short for the check to mean anything (fewer than
// MEMBIO_KS_MIN_BYTES known bytes). A false match is 2^-64 at 8 bytes.
HELPER_INLINE int membio_ks_match(const __u8 ks[16], const __u8 ct[16],
                                  const __u8 head[16], __u32 rec_pt) {
  __u32 n = rec_pt < 16 ? rec_pt + 1 : 16;
  if (n < MEMBIO_KS_MIN_BYTES)
    return -1;
  for (__u32 i = 0; i < 16; i++) {
    if (i >= n)
      break;
    __u8 p = i < rec_pt ? head[i] : 23;
    if ((__u8)(ct[i] ^ ks[i]) != p)
      return 0;
  }
  return 1;
}

// =============================================================================
// Inbound ICMP scrub (tc_icmp_scrub): decide whether an inbound ICMP / ICMPv6
// message is an error that quotes TCP application-data bytes of the packet
// that triggered it.
//
// ICMP error messages (RFC 792 / RFC 4443) echo back a leading slice of the
// datagram that provoked them. When that datagram was one of the pod's own
// outbound TLS records, the quoted bytes are the ciphertext as it left the
// host-side veth — i.e. the version kloak already patched to carry the real
// secret. Because AES-GCM is a stream cipher, even a prefix of that ciphertext
// decrypts to the matching prefix of the real secret under the session keys
// the app holds. An ICMP error carrying those bytes back into the pod would
// therefore leak the real secret, defeating the host-side patching that keeps
// patched ciphertext out of in-pod capture.
//
// icmp_quote_drop returns 1 when hdr (the L3 frame, i.e. buf[0] is the outer
// IP header) is such an error AND its quote reaches past the inner TCP header
// into application data. hdr_len is how many bytes were copied into hdr (a
// bounded prefix); l3_len is the full L3 length available in the packet, used
// only to tell whether a payload byte exists beyond the inner headers. Errors
// that quote only headers return 0 and pass, so path-MTU discovery (which
// needs the inner IP+TCP headers and the MTU in the ICMP header, never the
// payload) keeps working. A quote whose inner protocol is not TCP, or that is
// too short to locate the inner TCP payload offset, also passes.
//
// outer_v6 selects the outer family: 0 for IPv4 (expects IPPROTO_ICMP = 1),
// 1 for IPv6 (expects IPPROTO_ICMPV6 = 58). Inner IPv6 extension headers are
// not chased (a Linux TCP socket emits none), so an inner packet whose first
// next-header is not TCP passes, matching tc_egress_patch's assumption.
#ifndef KLOAK_IPPROTO_TCP
#define KLOAK_IPPROTO_TCP 6
#endif

// KLOAK_ICMP_SCAN is the size of the bounded prefix tc_icmp_scrub copies and
// hands to icmp_quote_drop (it sizes icmp_scan_scratch in tls_uprobe.c). It
// covers the deepest byte icmp_quote_drop reads: with a 60-byte outer IPv4
// header, the 8-byte ICMP header and a 60-byte inner one, the inner TCP
// data-offset byte is at 140. Both headers' options are the pod's to choose
// (the outer one echoes them), so a smaller window would let a sender push
// that byte out of view.
#ifndef KLOAK_ICMP_SCAN
#define KLOAK_ICMP_SCAN 192
#endif

// icmp_v4_may_quote: ICMPv4 messages that may quote the invoking datagram.
// Fail closed: every type except the informational ones known not to quote
// it (echo / echo reply, router advertisement / solicitation, timestamp,
// information, address mask, extended echo) is treated as one that might,
// so an obscure or future error type (e.g. Photuris, 40) is not a way out.
HELPER_INLINE int icmp_v4_may_quote(__u8 type) {
  switch (type) {
  case 0: case 8:          // echo reply / echo request
  case 9: case 10:         // router advertisement / solicitation
  case 13: case 14:        // timestamp / timestamp reply
  case 15: case 16:        // information request / reply
  case 17: case 18:        // address mask request / reply
  case 42: case 43:        // extended echo request / reply (RFC 8335)
    return 0;
  default:
    return 1;
  }
}

// icmp_v6_is_error: ICMPv6 error messages have a type below 128
// (dest-unreachable, packet-too-big, time-exceeded, parameter-problem, and
// any future error type, RFC 4443 2.1); 128 and up are informational.
HELPER_INLINE int icmp_v6_is_error(__u8 type) {
  return type < 128;
}

HELPER_INLINE int icmp_quote_drop(const __u8 *hdr, __u32 hdr_len,
                                  __u32 l3_len, int outer_v6) {
  // Offset, within the L3 frame, where the ICMP message's quoted datagram
  // begins: outer IP header + the 8-byte ICMP/ICMPv6 header.
  __u32 inner_off;
  if (outer_v6) {
    // Outer IPv6: fixed 40-byte header, next-header must be ICMPv6 (58).
    if (hdr_len < 40 + 8)
      return 0;
    if ((hdr[0] >> 4) != 6 || hdr[6] != 58)
      return 0;
    if (!icmp_v6_is_error(hdr[40]))
      return 0;
    inner_off = 40 + 8;
  } else {
    // Outer IPv4: IHL words, protocol must be ICMP (1). The outer header may
    // carry options: Linux echoes the offending packet's IP options into
    // the error (ip_options_echo), and those are the sender's to choose.
    if (hdr_len < 20)
      return 0;
    if ((hdr[0] >> 4) != 4)
      return 0;
    __u32 ihl = (hdr[0] & 0x0f) * 4;
    if (ihl < 20)
      return 0;
    if (hdr[9] != 1)
      return 0;
    if (hdr_len < ihl + 8)
      return 0;
    if (!icmp_v4_may_quote(hdr[ihl]))
      return 0;
    inner_off = ihl + 8;
  }

  // Parse the quoted (inner) IP header to find the inner TCP header. Only a
  // packet whose IPv4 protocol, or IPv6 fixed-header next header, is TCP can
  // hold patched ciphertext: tc_egress_patch patches nothing else (an IPv6
  // packet with extension headers, or any non-TCP packet, goes out as the
  // pod wrote it), so any other inner packet passes.
  __u32 inner_tcp_off;
  if (outer_v6) {
    if (hdr_len < inner_off + 40)
      return 0;
    const __u8 *in = hdr + inner_off;
    if ((in[0] >> 4) != 6 || in[6] != KLOAK_IPPROTO_TCP)
      return 0;
    inner_tcp_off = inner_off + 40;
  } else {
    if (hdr_len < inner_off + 20)
      return 0;
    const __u8 *in = hdr + inner_off;
    if ((in[0] >> 4) != 4)
      return 0;
    __u32 in_ihl = (in[0] & 0x0f) * 4;
    if (in_ihl < 20)
      return 0;
    if (in[9] != KLOAK_IPPROTO_TCP)
      return 0;
    inner_tcp_off = inner_off + in_ihl;
    // A non-first fragment (fragment offset != 0) carries no TCP header:
    // the bytes right after its IP header are segment payload, i.e. the
    // patched ciphertext itself.
    if ((((__u32)(in[6] & 0x1f) << 8) | in[7]) != 0)
      return inner_tcp_off < l3_len;
  }

  // KLOAK_ICMP_SCAN covers the largest inner TCP offset the parse above can
  // produce (128: two 60-byte IPv4 headers and the ICMP header), so this
  // never holds; it bounds the read below with a constant for the verifier
  // and, should it ever hold, assumes a minimal TCP header (fail closed).
  if (inner_tcp_off > KLOAK_ICMP_SCAN - 16)
    return inner_tcp_off + 20 < l3_len;
  // Need the inner TCP data-offset nibble (byte 12 of the TCP header) to
  // know where its payload starts. hdr_len is l3_len, capped at the window,
  // which holds that byte for any frame longer than the window: a shorter
  // hdr_len here means the frame ends before it, so no payload is quoted.
  if (inner_tcp_off + 13 > hdr_len)
    return 0;
  __u32 doff = (hdr[inner_tcp_off + 12] >> 4) * 4;
  // A data offset below the 20-byte minimum is malformed (a TCP stack never
  // sends one): take the minimum, so anything past it counts as payload.
  if (doff < 20)
    doff = 20;
  __u32 inner_payload_off = inner_tcp_off + doff;

  // Drop when the ICMP quote carries an inner-TCP payload byte (patched
  // ciphertext). l3_len is the whole L3 frame on the wire, which may extend
  // past the bounded prefix copied into hdr.
  return inner_payload_off < l3_len;
}

#endif // KLOAK_HELPERS_H
