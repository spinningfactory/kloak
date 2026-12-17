// ledger_test.c — Userspace tests for the tc ledger helpers in ledger.h.
// Compile and run: gcc -Wall -Werror -o /tmp/ledger_test ledger_test.c && /tmp/ledger_test
//
// Besides tests of each helper against brute force or 64-bit models, a
// reference model of the tc ledger (model_segment: follow the write's record
// headers, decide each record at its header, apply to every segment the
// parts of the placeholders and tags it holds) runs over AES-GCM-encrypted
// TLS 1.2 and 1.3 streams cut into segments every way the tests can think
// of: at every byte boundary, at MSS and GSO sizes, at random, retransmitted
// and reordered. The bytes the receiver gets must be exactly the stream a
// TLS library would have written for the write with its real values: the
// tests decrypt every record and check its tag. The model is the algorithm
// notes/ledger-design.md proposes for phase 2.

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ledger.h"

// What tls_uprobe.c (and vmlinux.h) define before ledger_types.h.
struct secret_key {
  char prefix[SECRET_KEY_LEN];
};
struct bpf_spin_lock {
  __u32 val;
};
#include "ledger_types.h"

static int tests_run = 0;
static int tests_passed = 0;

#define RUN_TEST(fn)                                                           \
  do {                                                                         \
    tests_run++;                                                               \
    printf("  %-55s", #fn);                                                    \
    fflush(stdout);                                                            \
    fn();                                                                      \
    tests_passed++;                                                            \
    printf("PASS\n");                                                          \
  } while (0)

// xorshift64: deterministic, so a failure reproduces.
static __u64 rng_state = 0x9E3779B97F4A7C15ULL;

static __u32 rnd32(void) {
  rng_state ^= rng_state << 13;
  rng_state ^= rng_state >> 7;
  rng_state ^= rng_state << 17;
  return (__u32)(rng_state >> 32);
}

static __u32 rnd_below(__u32 n) { return n ? rnd32() % n : 0; }

static void rnd_bytes(__u8 *b, __u32 n) {
  for (__u32 i = 0; i < n; i++)
    b[i] = (__u8)rnd32();
}

static void *xmalloc(size_t n) {
  void *p = calloc(1, n ? n : 1);
  assert(p);
  return p;
}

// Sequence-number bases the tests start ranges at: both sides of 0 and of
// 2^31, and a few random ones.
static const __u32 seq_bases[] = {
    0u,          1u,          17u,         0x7FFFFFF0u, 0x7FFFFFFFu,
    0x80000000u, 0x80000001u, 0xFFFFFFE0u, 0xFFFFFFFEu, 0xFFFFFFFFu,
    0x12345678u, 0xDEADBEEFu, 0x0000FFF0u,
};
#define N_SEQ_BASES (sizeof(seq_bases) / sizeof(seq_bases[0]))

// ============================================================================
// Sequence space
// ============================================================================

static void test_seq_before(void) {
  assert(ledger_seq_before(1, 2));
  assert(!ledger_seq_before(2, 1));
  assert(!ledger_seq_before(5, 5));
  assert(ledger_seq_before(0xFFFFFFFFu, 0));
  assert(!ledger_seq_before(0, 0xFFFFFFFFu));
  assert(ledger_seq_before(0xFFFFFF00u, 0x100));
  // Up to 2^31 - 1 apart either way.
  for (__u32 b = 0; b < N_SEQ_BASES; b++) {
    __u32 a = seq_bases[b];
    assert(ledger_seq_before(a, a + 0x7FFFFFFFu));
    assert(!ledger_seq_before(a + 0x7FFFFFFFu, a));
    assert(ledger_seq_before(a - 0x7FFFFFFFu, a));
    assert(!ledger_seq_before(a, a - 0x7FFFFFFFu));
  }
}

// Brute force: walk the range byte by byte. Also checks that the common
// bytes are one run.
static void overlap_ref(__u32 lo, __u32 rl, __u32 ps, __u32 pl,
                        struct ledger_overlap *o) {
  o->pkt_off = o->range_off = o->len = 0;
  int found = 0;
  __u32 prev = 0;
  for (__u32 k = 0; k < rl; k++) {
    __u32 pos = lo + k;
    if ((__u32)(pos - ps) >= pl)
      continue;
    if (!found) {
      o->range_off = k;
      o->pkt_off = pos - ps;
      found = 1;
    } else {
      assert(k == prev + 1);
    }
    prev = k;
    o->len++;
  }
}

static void check_overlap(__u32 lo, __u32 rl, __u32 ps, __u32 pl) {
  struct ledger_overlap got, want;
  __u32 n = ledger_seq_overlap(lo, rl, ps, pl, &got);
  overlap_ref(lo, rl, ps, pl, &want);
  assert(n == got.len);
  assert(got.len == want.len);
  assert(got.pkt_off == want.pkt_off);
  assert(got.range_off == want.range_off);
}

// Every relative position and small length, at every base (so across 2^32).
static void test_seq_overlap_exhaustive_small(void) {
  for (__u32 b = 0; b < N_SEQ_BASES; b++)
    for (int d = -40; d <= 40; d++)
      for (__u32 rl = 0; rl <= 24; rl++)
        for (__u32 pl = 0; pl <= 24; pl++)
          check_overlap(seq_bases[b], rl, seq_bases[b] + (__u32)d, pl);
}

// Lengths up to 2^31, against 64-bit arithmetic: unwrapped positions where
// neither arc reaches round the circle to the other's start.
static __u32 rnd_len(void) {
  __u32 bits = 1 + rnd_below(31); // 1 .. 2^31
  __u32 v = rnd32() & ((1u << bits) - 1);
  return v ? v : 1;
}

static void test_seq_overlap_large(void) {
  for (int t = 0; t < 400000; t++) {
    __u64 rl = t % 50 == 0 ? LEDGER_SEQ_MAX_LEN : rnd_len();
    __u64 pl = t % 70 == 0 ? LEDGER_SEQ_MAX_LEN : rnd_len();
    __u64 L = (1ULL << 34) + rnd32();
    // Segment starts from a bit before the range to a bit after its end.
    __u64 span = rl + pl + 64;
    __u64 P = L - pl - 32 + ((((__u64)rnd32() << 32) | rnd32()) % span);
    if (P + pl > L + (1ULL << 32) || L + rl > P + (1ULL << 32))
      continue; // the arcs meet round the circle: not a valid pair
    __u64 s = L > P ? L : P;
    __u64 e = L + rl < P + pl ? L + rl : P + pl;
    struct ledger_overlap o;
    __u32 n = ledger_seq_overlap((__u32)L, (__u32)rl, (__u32)P, (__u32)pl, &o);
    if (e <= s) {
      assert(n == 0 && o.len == 0 && o.pkt_off == 0 && o.range_off == 0);
    } else {
      assert(n == e - s);
      assert(o.range_off == s - L);
      assert(o.pkt_off == s - P);
    }
  }
  // Longer than 2^31: refused.
  struct ledger_overlap o;
  assert(ledger_seq_overlap(0, 0x80000001u, 0, 10, &o) == 0);
  assert(ledger_seq_overlap(0, 10, 0, 0x80000001u, &o) == 0);
  assert(ledger_seq_overlap(0, 0x80000000u, 0x7FFFFFFFu, 0x80000000u, &o) == 1);
  assert(o.range_off == 0x7FFFFFFFu && o.pkt_off == 0);
}

static void test_len_m1(void) {
  static const __u32 maxes[] = {TLS_RECORD_HDR_LEN, TLS_GCM_TAG_LEN, SECRET_CHUNK_LEN};
  for (__u32 n = 0; n <= 2 * SECRET_CHUNK_LEN; n++) {
    __u64 m = ledger_len_m1(n);
    assert(n == 0 ? m == ~0ULL : m + 1 == n);
    for (int k = 0; k < 3; k++)
      assert((m >= maxes[k]) == (n == 0 || n > maxes[k]));
  }
  assert(ledger_len_m1(0xFFFFFFFFu) == 0xFFFFFFFEull);
}

static void test_range_acked(void) {
  for (__u32 b = 0; b < N_SEQ_BASES; b++) {
    __u32 lo = seq_bases[b];
    for (__u32 len = 0; len <= 40; len++)
      for (int d = -60; d <= 60; d++) {
        __u32 una = lo + (__u32)d;
        int want = d >= (int)len; // lo + len <= una
        assert(ledger_range_acked(lo, len, una) == want);
      }
  }
  // Far apart (up to 2^31 - 1): still decided by the serial order.
  for (int t = 0; t < 200000; t++) {
    __u32 lo = rnd32(), len = rnd_below(1u << 20);
    __u32 dist = rnd_below(0x7FFFFFFFu - len);
    __u32 una_after = lo + len + dist, una_before = lo + len - 1 - dist;
    assert(ledger_range_acked(lo, len, una_after));
    assert(!ledger_range_acked(lo, len, una_before));
  }
}

static void test_rec_untouched(void) {
  for (__u32 b = 0; b < N_SEQ_BASES; b++) {
    __u32 s = seq_bases[b];
    for (int d = -50; d <= 50; d++)
      assert(ledger_rec_untouched(s + (__u32)d, s) == (d >= 0));
  }
}

// ============================================================================
// TLS record layout
// ============================================================================

static void mkhdr(__u8 h[5], __u8 type, __u8 v1, __u8 v2, __u32 len) {
  h[0] = type;
  h[1] = v1;
  h[2] = v2;
  h[3] = (__u8)(len >> 8);
  h[4] = (__u8)len;
}

static void test_parse_rec_appdata_every_len(void) {
  __u8 h[5];
  struct ledger_rec_layout l;
  for (__u32 len = 0; len <= TLS_MAX_RECORD_LEN + 2; len++) {
    // TLS 1.3
    mkhdr(h, TLS_CT_APPLICATION_DATA, 3, 3, len);
    int k = ledger_parse_rec(h, TLS_VERSION_1_3, 0, &l);
    if (len < 17 || len > 16384 + 17) {
      assert(k == LEDGER_REC_INVALID);
      assert(l.rec_len == 0 && l.end_off == 0 && l.pt_len == 0);
    } else {
      assert(k == LEDGER_REC_APPDATA);
      assert(l.rec_len == len && l.end_off == 5 + len);
      assert(l.ct_off == 5 && l.ct_len == len - 16 && l.pt_len == len - 17);
      assert(l.tag_off == 5 + len - 16);
      assert(l.ct_blocks == (len - 16 + 15) / 16);
      assert(l.ct_blocks * 16 >= l.ct_len && l.ct_blocks * 16 < l.ct_len + 16);
    }
    // TLS 1.2
    k = ledger_parse_rec(h, TLS_VERSION_1_2, 8, &l);
    if (len < 24 || len > 16384 + 24) {
      assert(k == LEDGER_REC_INVALID);
    } else {
      assert(k == LEDGER_REC_APPDATA);
      assert(l.rec_len == len && l.end_off == 5 + len);
      assert(l.ct_off == 13 && l.ct_len == len - 24 && l.pt_len == len - 24);
      assert(l.tag_off == 13 + len - 24);
      assert(l.ct_blocks == (len - 24 + 15) / 16);
    }
  }
}

static void test_parse_rec_other_and_invalid(void) {
  __u8 h[5];
  struct ledger_rec_layout l;
  // Records without application data are followed in both versions.
  mkhdr(h, TLS_CT_CHANGE_CIPHER_SPEC, 3, 3, 1);
  assert(ledger_parse_rec(h, TLS_VERSION_1_3, 0, &l) == LEDGER_REC_OTHER);
  assert(l.rec_len == 1 && l.end_off == 6 && l.pt_len == 0 && l.ct_len == 0);
  mkhdr(h, TLS_CT_ALERT, 3, 3, 26); // TLS 1.2 encrypted alert
  assert(ledger_parse_rec(h, TLS_VERSION_1_2, 8, &l) == LEDGER_REC_OTHER);
  assert(l.end_off == 31 && l.pt_len == 0);
  mkhdr(h, TLS_CT_HANDSHAKE, 3, 3, 300); // TLS 1.2 renegotiation
  assert(ledger_parse_rec(h, TLS_VERSION_1_2, 8, &l) == LEDGER_REC_OTHER);
  assert(l.end_off == 305);
  // Not a header.
  mkhdr(h, 0x42, 3, 3, 100);
  assert(ledger_parse_rec(h, TLS_VERSION_1_3, 0, &l) == LEDGER_REC_INVALID);
  mkhdr(h, TLS_CT_CHANGE_CIPHER_SPEC, 3, 3, 2);
  assert(ledger_parse_rec(h, TLS_VERSION_1_3, 0, &l) == LEDGER_REC_INVALID);
  mkhdr(h, TLS_CT_APPLICATION_DATA, 4, 3, 100);
  assert(ledger_parse_rec(h, TLS_VERSION_1_3, 0, &l) == LEDGER_REC_INVALID);
  // Application data under another record version.
  mkhdr(h, TLS_CT_APPLICATION_DATA, 3, 1, 100);
  assert(ledger_parse_rec(h, TLS_VERSION_1_2, 8, &l) == LEDGER_REC_INVALID);
  mkhdr(h, TLS_CT_APPLICATION_DATA, 3, 3, 100);
  assert(ledger_parse_rec(h, TLS_VERSION_1_2, 8, &l) == LEDGER_REC_APPDATA);
  // Versions and nonce lengths it cannot lay out.
  assert(ledger_parse_rec(h, TLS_VERSION_1_3, 8, &l) == LEDGER_REC_INVALID);
  assert(ledger_parse_rec(h, TLS_VERSION_1_2, 0, &l) == LEDGER_REC_INVALID);
  assert(ledger_parse_rec(h, TLS_VERSION_1_2, TLS_NONCE_UNKNOWN, &l) ==
         LEDGER_REC_INVALID);
  assert(ledger_parse_rec(h, TLS_VERSION_1_3, TLS_NONCE_UNKNOWN, &l) ==
         LEDGER_REC_INVALID);
  assert(ledger_parse_rec(h, 0x0302, 8, &l) == LEDGER_REC_INVALID);
  assert(ledger_parse_rec(h, 0, 0, &l) == LEDGER_REC_INVALID);
}

// ============================================================================
// Header accumulation
// ============================================================================

// Every split of a header into up to three pieces, merged in every order.
static void test_hdr_acc_every_split_and_order(void) {
  const __u8 hdr[5] = {0x17, 0x03, 0x03, 0x12, 0x34};
  static const int perms[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
                                  {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
  for (__u32 c1 = 0; c1 <= 5; c1++)
    for (__u32 c2 = c1; c2 <= 5; c2++) {
      __u32 start[3] = {0, c1, c2}, end[3] = {c1, c2, 5};
      for (int p = 0; p < 6; p++) {
        struct ledger_hdr_acc a;
        ledger_hdr_acc_reset(&a);
        __u32 known = 0;
        for (int k = 0; k < 3; k++) {
          int piece = perms[p][k];
          __u32 n = end[piece] - start[piece];
          __u8 src[5] = {0xEE, 0xEE, 0xEE, 0xEE, 0xEE};
          memcpy(src, hdr + start[piece], n);
          int st = ledger_hdr_acc_merge(&a, src, start[piece], n);
          known += n;
          assert(st == (known == 5 ? LEDGER_HDR_COMPLETE : LEDGER_HDR_PARTIAL));
        }
        assert(memcmp(a.b, hdr, 5) == 0 && a.have == LEDGER_HDR_ALL);
      }
    }
}

static void test_hdr_acc_overlap_and_conflict(void) {
  const __u8 hdr[5] = {0x17, 0x03, 0x03, 0x40, 0x11};
  for (__u32 off = 0; off < 5; off++)
    for (__u32 len = 1; off + len <= 5; len++)
      for (__u32 off2 = 0; off2 < 5; off2++)
        for (__u32 len2 = 1; off2 + len2 <= 5; len2++) {
          struct ledger_hdr_acc a;
          ledger_hdr_acc_reset(&a);
          __u8 src[5] = {0};
          memcpy(src, hdr + off, len);
          ledger_hdr_acc_merge(&a, src, off, len);
          // The same bytes again (a retransmission): never a conflict.
          memset(src, 0, 5);
          memcpy(src, hdr + off2, len2);
          int st = ledger_hdr_acc_merge(&a, src, off2, len2);
          assert(st != LEDGER_HDR_CONFLICT);
          // Other bytes at a known position: a conflict.
          int overlaps = off2 < off + len && off < off2 + len2;
          src[0] ^= 0x80;
          st = ledger_hdr_acc_merge(&a, src, off2, len2);
          if (overlaps || (a.have >> off2) & 1)
            assert(st == LEDGER_HDR_CONFLICT);
        }
  // A piece that does not touch the header changes nothing.
  struct ledger_hdr_acc a;
  ledger_hdr_acc_reset(&a);
  __u8 src[5] = {1, 2, 3, 4, 5};
  assert(ledger_hdr_acc_merge(&a, src, 0, 0) == LEDGER_HDR_PARTIAL);
  assert(ledger_hdr_acc_merge(&a, src, 5, 3) == LEDGER_HDR_PARTIAL);
  assert(a.have == 0);
}

static void test_seg_vs_hdr(void) {
  for (__u32 b = 0; b < N_SEQ_BASES; b++) {
    __u32 h = seq_bases[b];
    for (int d = -40; d <= 40; d++)
      for (__u32 pl = 0; pl <= 30; pl++) {
        __u32 ps = h + (__u32)d;
        int want;
        if (pl == 0)
          want = LEDGER_SEG_BEFORE;
        else if (d + (int)pl <= 0)
          want = LEDGER_SEG_BEFORE;
        else if (d < 5)
          want = LEDGER_SEG_HDR;
        else
          want = LEDGER_SEG_AFTER;
        assert(ledger_seg_vs_hdr(h, ps, pl) == want);
      }
  }
}

// ============================================================================
// Split tags and delta chunks
// ============================================================================

static void test_tag_window_exhaustive(void) {
  __u8 delta[16], out[16];
  for (int i = 0; i < 16; i++)
    delta[i] = (__u8)(0xA0 + i);
  for (__u32 off = 0; off <= 16; off++)
    for (__u32 len = 0; off + len <= 16; len++) {
      memset(out, 0x55, 16);
      ledger_tag_window(delta, off, len, out);
      for (__u32 i = 0; i < 16; i++)
        assert(out[i] == (i < len ? delta[off + i] : 0));
    }
}

// A tag cut at every pair of byte positions (up to three segments), and
// every segment start around it: each tag byte is XORed exactly once, and
// nothing outside the tag.
static void test_tag_split_every_byte(void) {
  for (__u32 b = 0; b < N_SEQ_BASES; b++) {
    __u32 tag_seq = seq_bases[b] + 3;
    __u8 delta[16];
    rnd_bytes(delta, 16);
    for (__u32 c1 = 0; c1 <= 16; c1++)
      for (__u32 c2 = c1; c2 <= 16; c2++) {
        // Segments [s-8, tag+c1), [tag+c1, tag+c2), [tag+c2, tag+24): the
        // area is tag_seq - 8 .. tag_seq + 24.
        __u8 area[32] = {0};
        __u32 cuts[4] = {0, 8 + c1, 8 + c2, 32};
        for (int s = 0; s < 3; s++) {
          __u32 pkt_off = cuts[s], pkt_len = cuts[s + 1] - cuts[s];
          __u32 pkt_seq = tag_seq - 8 + pkt_off;
          struct ledger_overlap o;
          if (!ledger_tag_overlap(tag_seq, pkt_seq, pkt_len, &o))
            continue;
          assert(o.pkt_off + o.len <= pkt_len && o.range_off + o.len <= 16);
          __u8 win[16], buf[16] = {0};
          ledger_tag_window(delta, o.range_off, o.len, win);
          memcpy(buf, area + pkt_off + o.pkt_off, o.len);
          for (int i = 0; i < 16; i++)
            buf[i] ^= win[i];
          memcpy(area + pkt_off + o.pkt_off, buf, o.len);
        }
        for (__u32 i = 0; i < 32; i++)
          assert(area[i] == (i >= 8 && i < 24 ? delta[i - 8] : 0));
      }
  }
}

static void test_chunk_span_walk(void) {
  for (__u32 pos = 0; pos < 3 * SECRET_CHUNK_LEN; pos++)
    for (__u32 len = 0; len < 3 * SECRET_CHUNK_LEN; len++) {
      __u32 p = pos, rem = len, steps = 0;
      while (rem) {
        __u32 idx, off;
        __u32 n = ledger_chunk_span(p, rem, &idx, &off);
        assert(n >= 1 && n <= SECRET_CHUNK_LEN && n <= rem);
        assert(idx * SECRET_CHUNK_LEN + off == p);
        assert(off + n <= SECRET_CHUNK_LEN);
        // Every step but the last ends its chunk.
        assert(n == rem || off + n == SECRET_CHUNK_LEN);
        p += n;
        rem -= n;
        steps++;
      }
      assert(p == pos + len);
      assert(steps <= len / SECRET_CHUNK_LEN + 2);
      __u32 idx, off;
      assert(ledger_chunk_span(pos, 0, &idx, &off) == 0);
    }
}

// ============================================================================
// AES-128-GCM for the end-to-end checks (aes_block_encrypt and gf128_mul from
// helpers.h; FIPS-197 / GCM-spec known answers below)
// ============================================================================

// Bit-serial GF(2^128) multiply in GHASH's convention (NIST SP 800-38D
// algorithm 1): the tests' own reference, independent of helpers.h's engine.
static void gf128_mul(const __u8 x[16], const __u8 y[16], __u8 out[16]) {
  __u8 z[16] = {0}, v[16];
  memcpy(v, y, 16);
  for (int i = 0; i < 128; i++) {
    if ((x[i / 8] >> (7 - i % 8)) & 1)
      for (int j = 0; j < 16; j++)
        z[j] ^= v[j];
    int lsb = v[15] & 1;
    for (int j = 15; j > 0; j--)
      v[j] = (__u8)((v[j] >> 1) | (v[j - 1] << 7));
    v[0] >>= 1;
    if (lsb)
      v[0] ^= 0xe1;
  }
  memcpy(out, z, 16);
}

// H^power by square-and-multiply (power >= 1).
static void gf128_h_power(const __u8 h[16], __u32 power, __u8 out[16]) {
  __u8 r[16] = {0x80}, b[16], t[16];
  memcpy(b, h, 16);
  for (; power; power >>= 1) {
    if (power & 1) {
      gf128_mul(r, b, t);
      memcpy(r, t, 16);
    }
    gf128_mul(b, b, t);
    memcpy(b, t, 16);
  }
  memcpy(out, r, 16);
}

static void aes128_expand(const __u8 key[16], __u8 rk[176]) {
  static const __u8 rcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10,
                                0x20, 0x40, 0x80, 0x1b, 0x36};
  memcpy(rk, key, 16);
  for (int i = 4; i < 44; i++) {
    __u8 t[4];
    memcpy(t, rk + 4 * (i - 1), 4);
    if (i % 4 == 0) {
      __u8 u = t[0];
      t[0] = KLOAK_AES_SBOX[t[1]] ^ rcon[i / 4 - 1];
      t[1] = KLOAK_AES_SBOX[t[2]];
      t[2] = KLOAK_AES_SBOX[t[3]];
      t[3] = KLOAK_AES_SBOX[u];
    }
    for (int j = 0; j < 4; j++)
      rk[4 * i + j] = rk[4 * (i - 4) + j] ^ t[j];
  }
}

static void gcm_ctr_block(const __u8 rk[176], const __u8 iv[12], __u32 ctr,
                          __u8 out[16]) {
  memcpy(out, iv, 12);
  out[12] = (__u8)(ctr >> 24);
  out[13] = (__u8)(ctr >> 16);
  out[14] = (__u8)(ctr >> 8);
  out[15] = (__u8)ctr;
  aes_block_encrypt(rk, 10, out);
}

static void ghash_update(const __u8 h[16], __u8 x[16], const __u8 *data,
                         __u32 len) {
  for (__u32 i = 0; i < len; i += 16) {
    __u8 blk[16] = {0}, t[16];
    memcpy(blk, data + i, len - i < 16 ? len - i : 16);
    for (int j = 0; j < 16; j++)
      x[j] ^= blk[j];
    gf128_mul(x, h, t);
    memcpy(x, t, 16);
  }
}

static void gcm_tag(const __u8 rk[176], const __u8 h[16], const __u8 iv[12],
                    const __u8 *aad, __u32 aad_len, const __u8 *ct,
                    __u32 ct_len, __u8 tag[16]) {
  __u8 x[16] = {0}, lb[16], ek[16];
  ghash_update(h, x, aad, aad_len);
  ghash_update(h, x, ct, ct_len);
  __u64 a = (__u64)aad_len * 8, c = (__u64)ct_len * 8;
  for (int i = 0; i < 8; i++) {
    lb[i] = (__u8)(a >> (56 - 8 * i));
    lb[8 + i] = (__u8)(c >> (56 - 8 * i));
  }
  ghash_update(h, x, lb, 16);
  gcm_ctr_block(rk, iv, 1, ek);
  for (int i = 0; i < 16; i++)
    tag[i] = x[i] ^ ek[i];
}

static void gcm_crypt(const __u8 rk[176], const __u8 iv[12], const __u8 *in,
                      __u8 *out, __u32 len) {
  for (__u32 i = 0; i < len; i += 16) {
    __u8 ks[16];
    gcm_ctr_block(rk, iv, 2 + i / 16, ks);
    for (__u32 j = 0; j < 16 && i + j < len; j++)
      out[i + j] = in[i + j] ^ ks[j];
  }
}

static void unhex(const char *s, __u8 *out) {
  for (; *s; s += 2)
    sscanf(s, "%2hhx", out++);
}

static void test_gcm_known_answers(void) {
  // FIPS-197 C.1, which checks aes128_expand.
  __u8 key[16], rk[176], blk[16], want[16];
  unhex("000102030405060708090a0b0c0d0e0f", key);
  unhex("00112233445566778899aabbccddeeff", blk);
  unhex("69c4e0d86a7b0430d8cdb78070b4c55a", want);
  aes128_expand(key, rk);
  aes_block_encrypt(rk, 10, blk);
  assert(memcmp(blk, want, 16) == 0);
  // GCM spec test cases 1 and 2: K = 0, IV = 0.
  __u8 zero[16] = {0}, iv[12] = {0}, h[16] = {0}, tag[16], ct[16];
  aes128_expand(zero, rk);
  aes_block_encrypt(rk, 10, h);
  gcm_tag(rk, h, iv, NULL, 0, NULL, 0, tag);
  unhex("58e2fccefa7e3061367f1d57a4e7455a", want);
  assert(memcmp(tag, want, 16) == 0);
  gcm_crypt(rk, iv, zero, ct, 16);
  unhex("0388dace60b6a392f328c2b971b2fe78", want);
  assert(memcmp(ct, want, 16) == 0);
  gcm_tag(rk, h, iv, NULL, 0, ct, 16, tag);
  unhex("ab6e47d42cec13bdf53a67b21257bddf", want);
  assert(memcmp(tag, want, 16) == 0);
}

// ============================================================================
// Simulated TLS streams
// ============================================================================

#define SIM_MAX_RECS 64
#define SIM_MAX_REFS 8

struct sim_rec {
  __u32 off;      // header offset in the stream
  __u32 rec_len;
  __u8 type;
  __u8 app;       // AES-GCM application_data
  __u8 in_write;  // carries the write's plaintext
  __u32 pt_start; // write offset of its first plaintext byte
  __u32 pt_len;
  __u8 iv[12];
  __u8 *final_pt; // plaintext the receiver must decrypt (+ inner type in 1.3)
};

// A placeholder: write bytes [off, off + len), delta = shadow XOR real,
// padded to whole chunks as the secret store holds it.
struct sim_ref {
  __u32 off, len;
  __u8 *delta;
};

struct sim {
  __u32 version, nonce_len;
  __u8 rk[176], h[16];
  __u32 base_seq;  // sequence number of stream byte 0
  __u32 write_off; // the write's first record header, in the stream
  __u32 write_len;
  __u8 *write_pt;  // as the app wrote it: shadows at the placeholders
  __u8 *final_pt;  // as the server must read it: real values in place
  struct sim_ref refs[SIM_MAX_REFS];
  __u32 n_refs;
  struct sim_rec recs[SIM_MAX_RECS];
  __u32 n_recs;
  __u8 *stream;   // as the TLS library wrote it
  __u8 *expected; // as the receiver must get it
  __u32 len;
};

// Record sizes: n > 0 an application_data record of n plaintext bytes, n < 0
// a handshake record of -n body bytes (in a write's chain: TLS 1.2
// renegotiation; followed, never patched).
struct sim_spec {
  __u32 version;
  __u32 base_seq;
  const int *prefix; // records before the write (earlier writes)
  __u32 n_prefix;
  const int *write;  // the write's records
  __u32 n_write;
  const int *suffix; // records after it (a later write)
  __u32 n_suffix;
  const __u32 (*refs)[2]; // placeholders: {offset in the write, length}
  __u32 n_refs;
};

static __u32 sim_rec_len(const struct sim *s, int n) {
  if (n < 0)
    return (__u32)-n;
  return s->nonce_len + (__u32)n + (s->version == TLS_VERSION_1_3 ? 1 : 0) +
         TLS_GCM_TAG_LEN;
}

// Encrypts record r's plaintext (pt_len bytes, inner type appended for TLS
// 1.3) into the stream, header, explicit nonce and tag included.
static void sim_write_rec(struct sim *s, struct sim_rec *r, const __u8 *pt) {
  __u8 *p = s->stream + r->off;
  mkhdr(p, r->type, 3, 3, r->rec_len);
  if (!r->app) {
    rnd_bytes(p + 5, r->rec_len);
    return;
  }
  __u32 inner = s->version == TLS_VERSION_1_3 ? 1 : 0;
  __u32 ct_len = r->pt_len + inner;
  __u8 *buf = xmalloc(ct_len);
  memcpy(buf, pt, r->pt_len);
  if (inner)
    buf[r->pt_len] = TLS_CT_APPLICATION_DATA;
  rnd_bytes(r->iv, 12);
  if (s->nonce_len)
    memcpy(p + 5, r->iv + 4, 8); // TLS 1.2: salt || explicit nonce
  __u8 *ct = p + 5 + s->nonce_len;
  gcm_crypt(s->rk, r->iv, buf, ct, ct_len);
  gcm_tag(s->rk, s->h, r->iv, p, 5, ct, ct_len, ct + ct_len);
  free(buf);
}

// The stream position of write plaintext byte q.
static __u32 sim_pos(const struct sim *s, __u32 q) {
  for (__u32 i = 0; i < s->n_recs; i++) {
    const struct sim_rec *r = &s->recs[i];
    if (r->in_write && r->app && q >= r->pt_start && q < r->pt_start + r->pt_len)
      return r->off + 5 + s->nonce_len + (q - r->pt_start);
  }
  assert(0 && "write byte not in any record");
  return 0;
}

// expected = stream with the placeholders in ref_mask patched and each
// changed record's tag fixed, computed independently of ledger.h: positions
// from the record table, the tag delta block by block as sum delta_b *
// H^(ct_blocks - b + 1).
static void sim_expected(const struct sim *s, __u32 ref_mask, __u8 *out) {
  memcpy(out, s->stream, s->len);
  for (__u32 r = 0; r < s->n_refs; r++) {
    if (!((ref_mask >> r) & 1))
      continue;
    for (__u32 k = 0; k < s->refs[r].len; k++)
      out[sim_pos(s, s->refs[r].off + k)] ^= s->refs[r].delta[k];
  }
  for (__u32 i = 0; i < s->n_recs; i++) {
    const struct sim_rec *r = &s->recs[i];
    if (!r->app)
      continue;
    __u32 ct_off = r->off + 5 + s->nonce_len;
    __u32 ct_len = r->rec_len - s->nonce_len - 16;
    __u32 ct_blocks = (ct_len + 15) / 16;
    __u8 tag_delta[16] = {0};
    int changed = 0;
    for (__u32 b = 0; b < ct_blocks; b++) {
      __u8 d[16] = {0}, hp[16], c[16];
      int any = 0;
      for (__u32 j = 0; j < 16 && b * 16 + j < ct_len; j++) {
        d[j] = out[ct_off + b * 16 + j] ^ s->stream[ct_off + b * 16 + j];
        any |= d[j];
      }
      if (!any)
        continue;
      changed = 1;
      gf128_h_power(s->h, ct_blocks - b + 1, hp);
      gf128_mul(d, hp, c);
      for (int j = 0; j < 16; j++)
        tag_delta[j] ^= c[j];
    }
    if (changed)
      for (int j = 0; j < 16; j++)
        out[ct_off + ct_len + j] ^= tag_delta[j];
  }
}

// Decrypts every application_data record of buf and checks its tag; with
// want_final, the plaintext must be the final one (real values), otherwise
// the one the app wrote.
static void sim_verify(const struct sim *s, const __u8 *buf, int want_final) {
  for (__u32 i = 0; i < s->n_recs; i++) {
    const struct sim_rec *r = &s->recs[i];
    if (!r->app)
      continue;
    const __u8 *ct = buf + r->off + 5 + s->nonce_len;
    __u32 ct_len = r->rec_len - s->nonce_len - 16;
    __u8 tag[16];
    gcm_tag(s->rk, s->h, r->iv, buf + r->off, 5, ct, ct_len, tag);
    assert(memcmp(tag, ct + ct_len, 16) == 0);
    __u8 *pt = xmalloc(ct_len);
    gcm_crypt(s->rk, r->iv, ct, pt, ct_len);
    if (r->in_write) {
      const __u8 *want = (want_final ? s->final_pt : s->write_pt) + r->pt_start;
      assert(memcmp(pt, want, r->pt_len) == 0);
    } else {
      assert(memcmp(pt, r->final_pt, r->pt_len) == 0);
    }
    if (s->version == TLS_VERSION_1_3)
      assert(pt[r->pt_len] == TLS_CT_APPLICATION_DATA);
    free(pt);
  }
}

static void sim_add_recs(struct sim *s, const int *sizes, __u32 n,
                         int in_write, __u32 *off, __u32 *pt) {
  for (__u32 i = 0; i < n; i++) {
    assert(s->n_recs < SIM_MAX_RECS);
    struct sim_rec *r = &s->recs[s->n_recs++];
    r->off = *off;
    r->rec_len = sim_rec_len(s, sizes[i]);
    r->app = sizes[i] > 0;
    r->type = r->app ? TLS_CT_APPLICATION_DATA : TLS_CT_HANDSHAKE;
    r->in_write = (__u8)in_write;
    r->pt_len = r->app ? (__u32)sizes[i] : 0;
    r->pt_start = *pt;
    if (in_write && r->app)
      *pt += r->pt_len;
    *off += 5 + r->rec_len;
  }
}

static struct sim *sim_build(const struct sim_spec *sp) {
  struct sim *s = xmalloc(sizeof(*s));
  s->version = sp->version;
  s->nonce_len = sp->version == TLS_VERSION_1_3 ? 0 : 8;
  s->base_seq = sp->base_seq;
  __u8 key[16];
  rnd_bytes(key, 16);
  aes128_expand(key, s->rk);
  aes_block_encrypt(s->rk, 10, s->h); // H = E(K, 0^128)

  __u32 off = 0, pt = 0;
  sim_add_recs(s, sp->prefix, sp->n_prefix, 0, &off, &pt);
  s->write_off = off;
  sim_add_recs(s, sp->write, sp->n_write, 1, &off, &pt);
  s->write_len = pt;
  sim_add_recs(s, sp->suffix, sp->n_suffix, 0, &off, &pt);
  s->len = off;

  s->write_pt = xmalloc(s->write_len);
  s->final_pt = xmalloc(s->write_len);
  rnd_bytes(s->write_pt, s->write_len);
  memcpy(s->final_pt, s->write_pt, s->write_len);
  assert(sp->n_refs <= SIM_MAX_REFS);
  s->n_refs = sp->n_refs;
  for (__u32 i = 0; i < sp->n_refs; i++) {
    struct sim_ref *r = &s->refs[i];
    r->off = sp->refs[i][0];
    r->len = sp->refs[i][1];
    assert(r->len > 0 && r->off + r->len <= s->write_len);
    __u32 padded = (r->len + SECRET_CHUNK_LEN - 1) / SECRET_CHUNK_LEN *
                   SECRET_CHUNK_LEN;
    r->delta = xmalloc(padded); // bytes past len stay 0, as in the store
    __u8 *real = xmalloc(r->len);
    rnd_bytes(real, r->len);
    for (__u32 k = 0; k < r->len; k++) {
      r->delta[k] = s->write_pt[r->off + k] ^ real[k];
      s->final_pt[r->off + k] = real[k];
    }
    free(real);
    // Placeholders do not overlap (the uprobe never stages two at once).
    for (__u32 j = 0; j < i; j++)
      assert(r->off >= s->refs[j].off + s->refs[j].len ||
             s->refs[j].off >= r->off + r->len);
  }

  s->stream = xmalloc(s->len);
  s->expected = xmalloc(s->len);
  for (__u32 i = 0; i < s->n_recs; i++) {
    struct sim_rec *r = &s->recs[i];
    if (r->app && !r->in_write) {
      r->final_pt = xmalloc(r->pt_len + 1);
      rnd_bytes(r->final_pt, r->pt_len);
      sim_write_rec(s, r, r->final_pt);
    } else {
      sim_write_rec(s, r, s->write_pt + r->pt_start);
    }
  }
  sim_verify(s, s->stream, 0);
  sim_expected(s, ~0u, s->expected);
  sim_verify(s, s->expected, 1);
  return s;
}

static void sim_free(struct sim *s) {
  for (__u32 i = 0; i < s->n_refs; i++)
    free(s->refs[i].delta);
  for (__u32 i = 0; i < s->n_recs; i++)
    free(s->recs[i].final_pt);
  free(s->write_pt);
  free(s->final_pt);
  free(s->stream);
  free(s->expected);
  free(s);
}

// Go crypto/tls (*Conn).maxPayloadSizeForWrite (crypto/tls/conn.go, Go
// 1.25): on a fresh connection the k-th application_data record (k from 0)
// carries at most payload * (k + 1) bytes, capped at 2^14, with payload =
// tcpMSSEstimate (1208) - header (5) - explicit nonce - AEAD overhead (16),
// minus 1 for TLS 1.3's inner content type: 1186 for TLS 1.3, 1179 for TLS
// 1.2 AES-GCM. Records are full size once 128 KiB were sent.
static __u32 go_record_sizes(__u32 version, __u32 write_len, int *out,
                             __u32 max) {
  __u32 payload = version == TLS_VERSION_1_3 ? 1186 : 1179;
  __u32 n = 0, done = 0, sent = 0;
  while (done < write_len) {
    __u32 cap = payload * (n + 1);
    if (cap > TLS_MAX_PLAINTEXT_LEN || sent >= 128 * 1024)
      cap = TLS_MAX_PLAINTEXT_LEN;
    __u32 m = write_len - done < cap ? write_len - done : cap;
    assert(n < max);
    out[n++] = (int)m;
    done += m;
    sent += 5 + m + (version == TLS_VERSION_1_3 ? 17 : 24);
  }
  return n;
}

static void test_go_record_sizes(void) {
  int sz[64];
  __u32 n = go_record_sizes(TLS_VERSION_1_3, 20480, sz, 64);
  const int want13[] = {1186, 2372, 3558, 4744, 5930, 2690};
  assert(n == 6 && memcmp(sz, want13, sizeof(want13)) == 0);
  n = go_record_sizes(TLS_VERSION_1_2, 20480, sz, 64);
  const int want12[] = {1179, 2358, 3537, 4716, 5895, 2795};
  assert(n == 6 && memcmp(sz, want12, sizeof(want12)) == 0);
  // 1186 * 14 = 16604: capped at 2^14 from the 14th record on.
  n = go_record_sizes(TLS_VERSION_1_3, 200000, sz, 64);
  assert(sz[12] == 1186 * 13 && sz[13] == 16384);
}

// A memory-BIO write's records as the library cuts it: frag bytes each, the
// last the rest (ledger_membio_rec_len), which always fit the write too; frag
// 0 is one record.
static void test_membio_rec_len(void) {
  const __u32 frags[] = {0, 512, 4096, 16384};
  const __u32 lens[] = {1, 511, 512, 513, 16383, 16384, 16385, 24600, 65536, 1048576};
  for (__u32 f = 0; f < 4; f++) {
    for (__u32 i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
      __u32 wl = lens[i], done = 0, recs = 0;
      while (done < wl) {
        __u32 n = ledger_membio_rec_len(done, wl, frags[f]);
        assert(n >= 1 && n <= wl - done);
        if (frags[f])
          assert(n == frags[f] || n == wl - done);
        assert(ledger_rec_fits_write(done, wl, n, frags[f] ? frags[f] : 1));
        done += n;
        recs++;
      }
      assert(done == wl);
      if (frags[f] == 0)
        assert(recs == 1);
      else
        assert(recs == (wl + frags[f] - 1) / frags[f]);
    }
  }
  assert(ledger_membio_rec_len(16384, 24600, 16384) == 8216);
  assert(ledger_membio_rec_len(0, 24600, 16384) == 16384);
}

// Every chain a library cuts a write into fits (ledger_rec_fits_write); a
// post-handshake message does not, wherever it falls in the chain.
static struct xor_ref mkref(const char *key, __u32 gen, __u32 write_off,
                            __u32 delta_off, __u32 len) {
  struct xor_ref r;
  memset(&r, 0, sizeof(r));
  memcpy(r.key.prefix, key, sizeof(r.key.prefix));
  r.gen = gen;
  xor_ref_plain(&r, write_off, delta_off, len);
  return r;
}

static int ref_eq(const struct xor_ref *a, const struct xor_ref *b) {
  return memcmp(a, b, sizeof(*a)) == 0;
}

// Two consecutive memory-BIO writes become one (xor_refs_prepend): the
// first's references first, the second's moved up by the first's length; a
// placeholder the first cut at its end and the second continued is one
// reference; more than XOR_MAX_REFS refuses the join and leaves refs alone.
static void test_xor_refs_prepend(void) {
  struct xor_ref prev[XOR_MAX_REFS], refs[XOR_MAX_REFS], want;

  // Not joined: two placeholders apart.
  prev[0] = mkref("kl::AAAA", 1, 10, 0, 5);
  refs[0] = mkref("kl::BBBB", 2, 3, 0, 7);
  refs[1] = mkref("kl::CCCC", 2, 20, 0, 9);
  assert(xor_refs_prepend(refs, 2, prev, 1, 100) == 3);
  want = mkref("kl::AAAA", 1, 10, 0, 5);
  assert(ref_eq(&refs[0], &want));
  want = mkref("kl::BBBB", 2, 103, 0, 7);
  assert(ref_eq(&refs[1], &want));
  want = mkref("kl::CCCC", 2, 120, 0, 9);
  assert(ref_eq(&refs[2], &want));

  // Joined: Bun's 16384 + 259 bytes, a placeholder cut at 16384 and
  // continued; the second write's next reference moves up.
  prev[0] = mkref("kl::AAAA", 1, 40, 0, 8199);
  prev[1] = mkref("kl::BBBB", 1, 8270, 0, 8114);
  refs[0] = mkref("kl::BBBB", 1, 0, 8114, 78);
  refs[1] = mkref("kl::CCCC", 3, 100, 0, 50);
  assert(xor_refs_prepend(refs, 2, prev, 2, 16384) == 3);
  want = mkref("kl::AAAA", 1, 40, 0, 8199);
  assert(ref_eq(&refs[0], &want));
  want = mkref("kl::BBBB", 1, 8270, 0, 8192);
  assert(ref_eq(&refs[1], &want));
  want = mkref("kl::CCCC", 3, 16484, 0, 50);
  assert(ref_eq(&refs[2], &want));

  // Not joined when anything differs: key, generation, a gap in the delta,
  // a gap in the write, or the second's reference not at its first byte.
  for (int c = 0; c < 5; c++) {
    prev[0] = mkref("kl::AAAA", 1, 0, 0, 100);
    refs[0] = mkref("kl::AAAA", 1, 0, 100, 50);
    if (c == 0) memcpy(refs[0].key.prefix, "kl::ZZZZ", 8);
    if (c == 1) refs[0].gen = 2;
    if (c == 2) refs[0].delta_off = 101;
    if (c == 3) prev[0].len = prev[0].first = 99;
    if (c == 4) refs[0].write_off = 1;
    assert(xor_refs_prepend(refs, 1, prev, 1, 100) == 2);
    assert(refs[0].len == prev[0].len && refs[1].write_off == 100 + (c == 4));
  }

  // One placeholder over many writes stays one reference.
  prev[0] = mkref("kl::AAAA", 1, 5, 0, 16379);
  __u32 n = 1, len = 16384;
  for (__u32 w = 1; w < 64; w++) {
    __u32 piece = w < 63 ? 16384 : 1000;
    refs[0] = mkref("kl::AAAA", 1, 0, prev[0].len, piece);
    n = xor_refs_prepend(refs, 1, prev, n, len);
    assert(n == 1);
    len += piece;
    prev[0] = refs[0];
  }
  want = mkref("kl::AAAA", 1, 5, 0, 16379 + 62 * 16384 + 1000);
  assert(ref_eq(&prev[0], &want) && len == 5 + want.len);

  // Too many: 3 + 2 unjoined is refused, refs unchanged; 4 + 1 joined fits.
  for (int i = 0; i < 3; i++)
    prev[i] = mkref("kl::AAAA", 1, 10 * i, 0, 5);
  refs[0] = mkref("kl::BBBB", 1, 0, 0, 5);
  refs[1] = mkref("kl::CCCC", 1, 9, 0, 5);
  struct xor_ref keep[2] = {refs[0], refs[1]};
  assert(xor_refs_prepend(refs, 2, prev, 3, 100) == 0);
  assert(ref_eq(&refs[0], &keep[0]) && ref_eq(&refs[1], &keep[1]));
  for (int i = 0; i < 4; i++)
    prev[i] = mkref("kl::AAAA", 1, 10 * i, 0, 5);
  prev[3].len = prev[3].first = 70; // ends the 100-byte write: cut
  refs[0] = mkref("kl::AAAA", 1, 0, 70, 30);
  assert(xor_refs_prepend(refs, 1, prev, 4, 100) == 4);
  assert(refs[3].len == 100 && refs[3].write_off == 30);

  // The second write without references: the first's, unchanged.
  prev[0] = mkref("kl::AAAA", 1, 7, 0, 5);
  assert(xor_refs_prepend(refs, 0, prev, 1, 100) == 1);
  assert(ref_eq(&refs[0], &prev[0]));
}

// A memory-BIO connection's record count (membio_count_write): writes placed
// by the ciphertext before them, the previous one committed by the records
// the library sealed since; a retry neither placed nor counted twice; any
// disagreement with the library's sequence ends the count for good; a TLS
// 1.3 count that does not start at its epoch's first record is refused.
static void test_membio_count(void) {
  struct membio_count c;
  const __u16 frag = 16384;
  const __u8 o13 = 22, o12 = 29;

  // TLS 1.3 (start 0): Bun's 16384 + 259 request, then a 100-byte one.
  assert(membio_count_write(&c, 0, 0, 0, 1, 0, 16384, frag, o13) == 0);
  assert(c.open_len == 16384 && !c.flags && c.seq0 == 0 && c.n_lens == 1 && c.lens[0] == 16384);
  assert(membio_count_write(&c, 1, 1, 0, 1, 0, 259, frag, o13) == 16406);
  assert(membio_count_write(&c, 1, 2, 0, 1, 0, 100, frag, o13) == 16406 + 281);
  assert(c.recs == 2 && c.ct == 16406 + 281);
  assert(c.n_lens == 3 && c.lens[1] == 259 && c.lens[2] == 100);
  // A 40000-byte write is 3 records: 16384, 16384, 7232.
  assert(membio_count_write(&c, 1, 3, 0, 1, 0, 40000, frag, o13) == 16406 + 281 + 122);
  assert(membio_count_write(&c, 1, 6, 0, 1, 0, 1, frag, o13) ==
         16406 + 281 + 122 + 40000 + 3 * 22);
  assert(membio_ct_of(40000, frag, 22) == 40066 && membio_recs_of(16384, frag) == 1 &&
         membio_recs_of(16385, frag) == 2 && membio_recs_of(0, frag) == 0);
  // Once the base is set, the writes' lengths are no longer kept.
  c.flags |= MEMBIO_CNT_BASE;
  assert(membio_count_write(&c, 1, 7, 0, 1, 0, 5, frag, o13) > 0 && c.n_lens == 5);

  // TLS 1.2 (start 1: the Finished is the epoch's first record), from its
  // start or later: its records carry their sequence numbers.
  assert(membio_count_write(&c, 0, 1, 1, 0, 0, 5000, frag, o12) == 0);
  assert(c.flags == MEMBIO_CNT_TLS12 && c.seq0 == 1);
  assert(membio_count_write(&c, 1, 2, 1, 0, 0, 5000, frag, o12) == 5029);
  assert(membio_count_write(&c, 0, 9, 1, 0, 0, 5000, frag, o12) == 0);
  assert(c.flags == MEMBIO_CNT_TLS12 && c.seq0 == 9);
  assert(membio_count_write(&c, 1, 10, 1, 0, 0, 7, frag, o12) == 5029);

  // A TLS 1.3 count that begins late (the uprobe attached after the
  // connection's first writes, or after a KeyUpdate) counts from there: the
  // kprobe finds its first record by decrypting it.
  assert(membio_count_write(&c, 0, 7, 0, 1, 0, 300, frag, o13) == 0);
  assert(c.flags == 0 && c.seq0 == 7);
  assert(membio_count_write(&c, 1, 8, 0, 1, 0, 300, frag, o13) == 322);

  // More writes before the base than the count keeps: the base cannot be set.
  assert(membio_count_write(&c, 0, 0, 0, 1, 0, 10, frag, o13) == 0);
  for (int i = 1; i <= MEMBIO_BASE_WRITES; i++)
    assert(membio_count_write(&c, 1, (__u64)i, 0, 1, 0, 10, frag, o13) == 32LL * i);
  assert(c.n_lens == MEMBIO_BASE_WRITES + 1);

  // A retry (the library holds the open write): not placed, not counted
  // again; the write after it is placed after the retried one.
  assert(membio_count_write(&c, 0, 0, 0, 1, 0, 20000, frag, o13) == 0);
  assert(membio_count_write(&c, 1, 1, 0, 1, 1, 20000, frag, o13) == -1); // one record sealed
  assert(membio_count_write(&c, 1, 2, 0, 1, 1, 20000, frag, o13) == -1); // both, unflushed
  assert(!(c.flags & MEMBIO_CNT_BAD));
  assert(membio_count_write(&c, 1, 2, 0, 1, 0, 10, frag, o13) == 20044);
  // A retry with another length, or with no open write, ends the count.
  assert(membio_count_write(&c, 1, 3, 0, 1, 1, 11, frag, o13) == -1 && (c.flags & MEMBIO_CNT_BAD));

  // Disagreements end the count, and nothing is placed after them.
  for (int k = 0; k < 6; k++) {
    assert(membio_count_write(&c, 0, 0, 0, 1, 0, 300, frag, o13) == 0);
    long long r = 0;
    switch (k) {
    case 0: r = membio_count_write(&c, 1, 2, 0, 1, 0, 300, frag, o13); break; // a KeyUpdate first
    case 1: r = membio_count_write(&c, 1, 0, 0, 1, 0, 300, frag, o13); break; // the write sealed nothing
    case 2: r = membio_count_write(&c, 1, 1, 0, 1, 0, 300, 4096, o13); break; // record size changed
    case 3: r = membio_count_write(&c, 1, 1, 0, 1, 0, 300, frag, o12); break; // overhead changed
    case 4:                                                                    // a new epoch (KeyUpdate)
      assert(membio_count_write(&c, 1, 1, 0, 1, 0, 300, frag, o13) == 322);
      r = membio_count_write(&c, 1, 0, 0, 1, 0, 300, frag, o13);
      break;
    case 5: r = membio_count_write(&c, 1, 1, 0, 1, 1, 300 + 1, frag, o13); break; // longer retry
    }
    assert(r == -1 && (c.flags & MEMBIO_CNT_BAD));
    assert(membio_count_write(&c, 1, 1, 0, 1, 0, 300, frag, o13) == -1);
  }
  // A count that starts with a retry, before its epoch, or with no record
  // size never places a write.
  assert(membio_count_write(&c, 0, 0, 0, 1, 1, 300, frag, o13) == -1 && (c.flags & MEMBIO_CNT_BAD));
  assert(membio_count_write(&c, 0, 0, 1, 0, 0, 300, frag, o12) == -1 && (c.flags & MEMBIO_CNT_BAD));
  assert(membio_count_write(&c, 0, 0, 0, 1, 0, 300, 0, o13) == -1);
}

// membio_counted_recs: a count's first records, cut by frag.
static void test_membio_counted_recs(void) {
  struct membio_rec_cursor cur;
  struct membio_count c;
  __u32 out[MEMBIO_BASE_RECS];
  assert(membio_count_write(&c, 0, 0, 0, 1, 0, 40000, 16384, 22) == 0);
  assert(membio_count_write(&c, 1, 3, 0, 1, 0, 259, 16384, 22) > 0);
  assert(membio_counted_recs(&c, 4, out, &cur) == 0);
  assert(out[0] == 16406 && out[1] == 16406 && out[2] == 7232 + 22 && out[3] == 281);
  assert(membio_counted_recs(&c, 2, out, &cur) == 0 && out[1] == 16406);
  assert(membio_counted_recs(&c, 5, out, &cur) == -1);                    // only 4 records
  assert(membio_counted_recs(&c, MEMBIO_BASE_RECS + 1, out, &cur) == -1); // over the bound
  c.n_lens = MEMBIO_BASE_WRITES + 1;
  assert(membio_counted_recs(&c, 1, out, &cur) == -1); // the lengths were not all kept
}

// tls13 keystream: a TLS 1.3 record's first block decrypts to its plaintext
// under AES_K(IV XOR seq || 2). GCM spec test case 3 (seq 0: the nonce is
// the IV): K feffe992..., IV cafebabefacedbaddecaf888.
static void test_membio_keystream(void) {
  __u8 key[16], iv[12], p[16], c[16], rk[176], ks[16];
  unhex("feffe9928665731c6d6a8f9467308308", key);
  unhex("cafebabefacedbaddecaf888", iv);
  unhex("d9313225f88406e5a55909c5aff5269a", p);
  unhex("42831ec2217774244b7221b784d0d49c", c);
  aes128_expand(key, rk);
  tls13_gcm_ctr_block(iv, 0, ks);
  assert(ks[15] == 2 && memcmp(ks, iv, 12) == 0);
  assert(aes_encrypt_rounds(rk, 10, ks) == 1);
  for (int i = 0; i < 16; i++)
    assert((__u8)(ks[i] ^ c[i]) == p[i]);
  assert(membio_ks_match(ks, c, p, 64) == 1);
  c[3] ^= 1;
  assert(membio_ks_match(ks, c, p, 64) == 0);
  c[3] ^= 1;
  // Another sequence number: another nonce, another keystream.
  __u8 ks1[16];
  tls13_gcm_ctr_block(iv, 1, ks1);
  assert(ks1[11] == (iv[11] ^ 1) && ks1[10] == iv[10]);
  tls13_gcm_ctr_block(iv, 0x0102030405060708ULL, ks1);
  assert(ks1[4] == (iv[4] ^ 1) && ks1[11] == (iv[11] ^ 8) && ks1[3] == iv[3]);
  assert(aes_encrypt_rounds(rk, 10, ks1) == 1);
  assert(membio_ks_match(ks1, c, p, 64) == 0);
  assert(aes_encrypt_rounds(rk, 12, ks1) == 0); // AES-192: not TLS's
  // A record of 7 plaintext bytes: 7 bytes and the inner content type (23)
  // are known, 8 in all; 6 bytes are too few to check.
  __u8 short_ct[16];
  for (int i = 0; i < 16; i++)
    short_ct[i] = ks[i] ^ (i < 7 ? p[i] : (i == 7 ? 23 : 0x55));
  assert(membio_ks_match(ks, short_ct, p, 7) == 1);
  short_ct[7] ^= 1; // another content type
  assert(membio_ks_match(ks, short_ct, p, 7) == 0);
  assert(membio_ks_match(ks, short_ct, p, 6) == -1);
}

// A send's records for membio_layout_check: lengths (type 23 unless < 0:
// -6 is a ChangeCipherSpec, other negatives a handshake record), each body
// random but the ones set with rec_body.
static void send_recs(struct membio_send_recs *sr, const int *lens, __u32 n) {
  memset(sr, 0, sizeof(*sr));
  __u32 off = 0;
  for (__u32 i = 0; i < n; i++) {
    sr->type[i] = lens[i] == -6 ? 20 : (lens[i] < 0 ? 22 : 23);
    sr->len[i] = (__u32)(lens[i] < 0 ? -lens[i] : lens[i]);
    sr->off[i] = off;
    for (int j = 0; j < 16; j++)
      sr->body[i][j] = (__u8)(rand() & 0xff);
    off += sr->len[i];
  }
  sr->n = n;
}

// rec_is sets record i's first block to what the count's first record is:
// head under ks (TLS 1.3).
static void rec_is(struct membio_send_recs *sr, __u32 i, const __u8 ks[16], const __u8 head[16]) {
  for (int j = 0; j < 16; j++)
    sr->body[i][j] = ks[j] ^ head[j];
}

static void rec_nonce(struct membio_send_recs *sr, __u32 i, __u64 nonce) {
  for (int j = 0; j < 8; j++)
    sr->body[i][j] = (__u8)(nonce >> (56 - 8 * j));
}

// pick runs the kprobe's selection (membio_count_base's bpf_loop) on a send.
static int pick(const struct membio_send_recs *sr, const __u32 *cl, __u32 sealed, int tls13,
                __u64 seq0, const __u8 ks[16], const __u8 head[16], __u32 rec_pt) {
  int fits = 0, ok = 0, shorts = 0, p = 0;
  __u32 lim = membio_base_layouts(sr, sealed);
  for (__u32 m = 1; m <= lim; m++) {
    int r = membio_layout_check(sr, cl, m, tls13, seq0, ks, head, rec_pt);
    if (r == MEMBIO_LAYOUT_NONE)
      continue;
    fits++;
    if (r == MEMBIO_LAYOUT_SHORT)
      shorts++;
    if (r == MEMBIO_LAYOUT_OK) {
      ok++;
      p = (int)m;
    }
  }
  return membio_base_decide(fits, ok, shorts, p);
}

// membio_layout_check / membio_base_decide: the one layout of a send whose
// record taken as the count's first is it (TLS 1.3: decrypts to its first
// write; TLS 1.2: its nonce), whatever came before it on the connection.
static void test_membio_base_layouts(void) {
  struct membio_send_recs sr;
  __u32 cl[MEMBIO_BASE_RECS] = {0};
  __u8 ks[16], head[16];
  for (int j = 0; j < 16; j++) {
    ks[j] = (__u8)(0xa0 + j);
    head[j] = (__u8)("POST /v1/messages"[j]);
  }
  const int F = 58, KU = 27; // a Finished, a KeyUpdate

  // Bun's first send: CCS + Finished + the first request's record.
  cl[0] = 2329;
  {
    int l[] = {-6, F, 2329};
    send_recs(&sr, l, 3);
    rec_is(&sr, 2, ks, head);
    assert(pick(&sr, cl, 1, 1, 0, ks, head, 2307) == 1);
  }
  // A count restarted after a KeyUpdate, or one that began late, the
  // connection's older records in the same send, one of them of the first
  // record's length: the record that decrypts is the count's.
  {
    int l[] = {2329, KU, 2329};
    send_recs(&sr, l, 3);
    rec_is(&sr, 2, ks, head);
    assert(pick(&sr, cl, 1, 1, 0, ks, head, 2307) == 1);
  }
  // The send holds the older record only (the count's first sealed, not
  // sent yet): it has the length but is not the count's first: refused.
  {
    int l[] = {2329};
    send_recs(&sr, l, 1);
    assert(pick(&sr, cl, 1, 1, 7, ks, head, 2307) == MEMBIO_BASE_MISMATCH);
  }
  // No record of the count's lengths: it comes later.
  {
    int l[] = {-6, F};
    send_recs(&sr, l, 2);
    assert(pick(&sr, cl, 1, 1, 0, ks, head, 2307) == MEMBIO_BASE_WAIT);
  }
  // An mTLS flight of several records, then 16384 + 259 (Bun's 8 KiB
  // request).
  cl[0] = 16406;
  cl[1] = 281;
  {
    int l[] = {-6, 16406, 900, 16406, 281};
    send_recs(&sr, l, 5);
    rec_is(&sr, 3, ks, head);
    assert(pick(&sr, cl, 2, 1, 0, ks, head, 16384) == 2);
    // The same send one record short (the 281 sealed, not sent): the flight's
    // last record has the count's second length but not the first's place.
    int l2[] = {-6, 16406, 900, 16406};
    send_recs(&sr, l2, 4);
    rec_is(&sr, 3, ks, head);
    assert(pick(&sr, cl, 2, 1, 0, ks, head, 16384) == 1);
  }
  // Records of a Finished's length: lengths alone fit two layouts, the
  // keystream one.
  cl[0] = F;
  cl[1] = F;
  {
    int l[] = {-6, F, F, F};
    send_recs(&sr, l, 4);
    rec_is(&sr, 2, ks, head);
    assert(pick(&sr, cl, 2, 1, 0, ks, head, 36) == 2);
    // One record short: [F][r0] could be the count's first two by length;
    // only the layout ending after r0 decrypts.
    int l2[] = {-6, F, F};
    send_recs(&sr, l2, 3);
    rec_is(&sr, 2, ks, head);
    assert(pick(&sr, cl, 2, 1, 0, ks, head, 36) == 1);
    // Neither decrypts (a wrong candidate of the same length): refused.
    send_recs(&sr, l2, 3);
    assert(pick(&sr, cl, 2, 1, 0, ks, head, 36) == MEMBIO_BASE_MISMATCH);
  }
  // A first write too short to check: refused.
  cl[0] = 27;
  {
    int l[] = {-6, F, 27};
    send_recs(&sr, l, 3);
    rec_is(&sr, 2, ks, head);
    assert(pick(&sr, cl, 1, 1, 0, ks, head, 5) == MEMBIO_BASE_SHORT);
  }
  // Two layouts that both decrypt cannot happen with a real keystream (the
  // same block twice); the decision still refuses it.
  assert(membio_base_decide(2, 2, 0, 2) == MEMBIO_BASE_AMBIGUOUS);

  // TLS 1.2: the explicit nonces place the records, from the Finished
  // (sequence 0) on, or for a count that began later.
  cl[0] = 16413;
  cl[1] = 16413;
  {
    int l[] = {-6, -45, 16413, 16413};
    send_recs(&sr, l, 4);
    rec_nonce(&sr, 2, 1);
    rec_nonce(&sr, 3, 2);
    assert(pick(&sr, cl, 2, 0, 1, ks, head, 16384) == 2);
    int l2[] = {16413, 16413, 16413};
    send_recs(&sr, l2, 3);
    rec_nonce(&sr, 0, 8);
    rec_nonce(&sr, 1, 9);
    rec_nonce(&sr, 2, 10);
    assert(pick(&sr, cl, 2, 0, 9, ks, head, 16384) == 2);
    // Nonces that are not the count's: none of its records here.
    rec_nonce(&sr, 1, 100);
    rec_nonce(&sr, 2, 101);
    assert(pick(&sr, cl, 2, 0, 9, ks, head, 16384) == MEMBIO_BASE_WAIT);
  }
}

static void test_rec_fits_write(void) {
  // Exhaustive over small writes, with a small minimum fragment.
  for (__u32 wl = 1; wl <= 40; wl++)
    for (__u32 done = 0; done <= wl + 2; done++)
      for (__u32 pt = 0; pt <= 50; pt++) {
        int want = done < wl && (pt == wl - done || (pt < wl - done && pt >= 8));
        assert(ledger_rec_fits_write(done, wl, pt, 8) == want);
      }
  // Go's dynamic record sizes, both versions, up to 1 MiB.
  int sz[256];
  for (int v = 0; v < 2; v++) {
    __u32 version = v ? TLS_VERSION_1_3 : TLS_VERSION_1_2;
    for (__u32 wl = 8; wl <= (1u << 20); wl = wl * 3 + 1) {
      __u32 n = go_record_sizes(version, wl, sz, 256), done = 0;
      for (__u32 i = 0; i < n; i++) {
        assert(ledger_rec_fits_write(done, wl, (__u32)sz[i], LEDGER_MIN_FRAGMENT));
        // A KeyUpdate (5 bytes of plaintext) never fits: placeholders make
        // writes of 8 bytes at least, so it can only pass for a last record
        // of 5 bytes, which only follows a full record.
        if (wl - done != 5)
          assert(!ledger_rec_fits_write(done, wl, 5, LEDGER_MIN_FRAGMENT));
        done += (__u32)sz[i];
      }
      assert(done == wl);
    }
  }
  // OpenSSL / BoringSSL: max_send_fragment records (512 .. 2^14), the last
  // one the rest.
  for (__u32 frag = 512; frag <= TLS_MAX_PLAINTEXT_LEN; frag *= 2)
    for (__u32 wl = 8; wl <= 70000; wl += 997) {
      __u32 done = 0;
      while (done < wl) {
        __u32 m = wl - done < frag ? wl - done : frag;
        assert(ledger_rec_fits_write(done, wl, m, LEDGER_MIN_FRAGMENT));
        assert(!ledger_rec_fits_write(done, wl, wl - done + 1, LEDGER_MIN_FRAGMENT));
        done += m;
      }
      assert(!ledger_rec_fits_write(done, wl, 0, LEDGER_MIN_FRAGMENT));
    }
}

// ledger_rec_ends_after orders a window of records whatever its sequence
// base: a binary search with it finds the first record a segment reaches,
// across the 2^32 wrap.
static void test_rec_window_search(void) {
  enum { N = 300 };
  __u32 hdr[N], end[N];
  for (__u32 b = 0; b < N_SEQ_BASES; b++) {
    __u32 seq = seq_bases[b];
    for (__u32 i = 0; i < N; i++) {
      seq += rnd_below(5000); // gaps: records without placeholders
      hdr[i] = seq;
      end[i] = 22 + rnd_below(TLS_MAX_PLAINTEXT_LEN);
      seq += end[i];
    }
    for (int t = 0; t < 2000; t++) {
      __u32 at = hdr[0] - 100 + rnd_below(seq - hdr[0] + 200);
      __u32 lo = 0, hi = N;
      for (int step = 0; step < 10 && lo < hi; step++) {
        __u32 mid = lo + (hi - lo) / 2;
        if (ledger_rec_ends_after(hdr[mid], end[mid], at))
          hi = mid;
        else
          lo = mid + 1;
      }
      assert(lo == hi);
      __u32 want = 0;
      while (want < N && !ledger_seq_before(at, hdr[want] + end[want]))
        want++;
      assert(lo == want);
    }
  }
}

// ============================================================================
// Pieces through a chain of records, without the crypto
// ============================================================================

// Walks the write's records of s with the cursor, as tc would header by
// header, and checks the pieces of [off, off + len): one run in order, every
// byte at its stream position, block fields consistent.
static void check_pieces(const struct sim *s, __u32 off, __u32 len) {
  struct ledger_cursor c;
  ledger_cursor_begin(&c, s->base_seq + s->write_off);
  __u32 covered = 0;
  for (__u32 i = 0; i < s->n_recs; i++) {
    const struct sim_rec *r = &s->recs[i];
    if (r->off < s->write_off || ledger_write_done(&c, s->write_len))
      continue;
    assert(c.hdr_seq == s->base_seq + r->off);
    struct ledger_rec_layout l;
    int kind = ledger_parse_rec(s->stream + r->off, s->version, s->nonce_len, &l);
    assert(kind == (r->app ? LEDGER_REC_APPDATA : LEDGER_REC_OTHER));
    if (kind == LEDGER_REC_APPDATA) {
      assert(c.pt_done == r->pt_start && l.pt_len == r->pt_len);
      struct ledger_piece p;
      __u32 n = ledger_rec_piece(&c, &l, off, len, &p);
      if (n) {
        assert(p.range_off == covered); // continues the previous piece
        assert(p.rec_off + p.len <= l.pt_len);
        assert(p.first_block == p.rec_off / 16 && p.block_off == p.rec_off % 16);
        assert(p.last_block == (p.rec_off + p.len - 1) / 16);
        assert(p.tail_power >= 1 && p.tail_power == l.ct_blocks - p.last_block);
        assert(p.seq - s->base_seq == sim_pos(s, off + p.range_off));
        assert(p.seq - s->base_seq + p.len - 1 ==
               sim_pos(s, off + p.range_off + p.len - 1));
        covered += n;
      }
    }
    ledger_cursor_advance(&c, &l, kind);
  }
  assert(covered == len);
}

static void test_pieces_go_records(void) {
  __u32 versions[2] = {TLS_VERSION_1_3, TLS_VERSION_1_2};
  for (int v = 0; v < 2; v++) {
    int sz[64];
    __u32 n = go_record_sizes(versions[v], 9000, sz, 64);
    static const int pre[] = {77};
    struct sim_spec sp = {versions[v], 0xFFFFF000u, pre, 1, sz, n, NULL, 0, NULL, 0};
    struct sim *s = sim_build(&sp);
    // Every range of up to 40 bytes, and longer ones from every offset near
    // a record boundary.
    for (__u32 off = 0; off < s->write_len; off++)
      for (__u32 len = 1; len <= 40 && off + len <= s->write_len; len++)
        check_pieces(s, off, len);
    for (__u32 i = 0; i < s->n_recs; i++) {
      __u32 bnd = s->recs[i].pt_start;
      if (!s->recs[i].in_write || bnd == 0)
        continue;
      for (__u32 off = bnd - 40; off < bnd + 40; off++)
        for (__u32 len = 1; off + len <= s->write_len; len += 1 + len / 8)
          check_pieces(s, off, len);
    }
    check_pieces(s, 0, s->write_len);
    sim_free(s);
  }
}

static void test_pieces_full_records_and_other(void) {
  // 16 KiB records, a write of 64 KiB + 1, TLS 1.2 and 1.3; and a TLS 1.2
  // chain with a handshake record in it.
  static const int full[] = {16384, 16384, 16384, 16384, 1};
  static const int reneg[] = {500, -40, 700, -4, 3};
  __u32 versions[2] = {TLS_VERSION_1_3, TLS_VERSION_1_2};
  for (int v = 0; v < 2; v++) {
    struct sim_spec sp = {versions[v], 0xFFFF8000u, NULL, 0, full, 5, NULL, 0, NULL, 0};
    struct sim *s = sim_build(&sp);
    for (int t = 0; t < 20000; t++) {
      __u32 off = rnd_below(s->write_len);
      __u32 len = 1 + rnd_below(s->write_len - off);
      check_pieces(s, off, len);
    }
    for (__u32 k = 1; k <= 4; k++)
      for (__u32 off = k * 16384 - 20; off < k * 16384 + 2; off++)
        for (__u32 len = 1; off + len <= s->write_len; len += 1 + len / 2)
          check_pieces(s, off, len);
    sim_free(s);
  }
  struct sim_spec sp = {TLS_VERSION_1_2, 7, NULL, 0, reneg, 5, NULL, 0, NULL, 0};
  struct sim *s = sim_build(&sp);
  for (__u32 off = 0; off < s->write_len; off++)
    for (__u32 len = 1; off + len <= s->write_len; len++)
      check_pieces(s, off, len);
  sim_free(s);
}

// Horner over a piece's blocks times H^tail_power is the piece's share of
// the tag delta under the per-block convention (tc_ghash_update's).
static void test_piece_ghash_alignment(void) {
  __u8 h[16];
  for (int t = 0; t < 300; t++) {
    rnd_bytes(h, 16);
    __u32 version = t & 1 ? TLS_VERSION_1_3 : TLS_VERSION_1_2;
    __u32 nonce = version == TLS_VERSION_1_3 ? 0 : 8;
    __u32 pt_len = 1 + rnd_below(t % 10 == 0 ? 16384 : 600);
    __u8 hdr[5];
    mkhdr(hdr, TLS_CT_APPLICATION_DATA, 3, 3,
          nonce + pt_len + (nonce ? 0 : 1) + 16);
    struct ledger_rec_layout l;
    assert(ledger_parse_rec(hdr, version, nonce, &l) == LEDGER_REC_APPDATA);
    struct ledger_cursor c;
    ledger_cursor_begin(&c, rnd32());
    c.pt_done = rnd_below(5000);
    // A range from before the record (or in it) into it or past it.
    __u32 off = c.pt_done - rnd_below(c.pt_done + 1) + rnd_below(pt_len);
    __u32 len = 1 + rnd_below(pt_len + 200);
    struct ledger_piece p;
    if (!ledger_rec_piece(&c, &l, off, len, &p))
      continue;
    __u8 *delta = xmalloc(p.len);
    rnd_bytes(delta, p.len);
    // Per block: sum D_b * H^(ct_blocks - b + 1).
    __u8 want[16] = {0}, acc[16] = {0}, tmp[16], hp[16];
    for (__u32 b = p.first_block; b <= p.last_block; b++) {
      __u8 d[16] = {0};
      for (__u32 j = 0; j < 16; j++) {
        __u32 pos = b * 16 + j;
        if (pos >= p.rec_off && pos < p.rec_off + p.len)
          d[j] = delta[pos - p.rec_off];
      }
      gf128_h_power(h, l.ct_blocks - b + 1, hp);
      gf128_mul(d, hp, tmp);
      for (int j = 0; j < 16; j++)
        want[j] ^= tmp[j];
      // Horner: acc = (acc ^ D_b) * H.
      for (int j = 0; j < 16; j++)
        acc[j] ^= d[j];
      gf128_mul(acc, h, tmp);
      memcpy(acc, tmp, 16);
    }
    gf128_h_power(h, p.tail_power, hp);
    gf128_mul(acc, hp, tmp);
    assert(memcmp(tmp, want, 16) == 0);
    free(delta);
  }
}

// ============================================================================
// Reference model of the tc ledger (one write)
// ============================================================================

#define M_MAX_DECS 64
#define M_PASS 0
#define M_DROP 1

struct model_dec {
  __u32 hdr_seq;
  struct ledger_rec_layout l;
  struct ledger_piece pieces[SIM_MAX_REFS];
  __u32 piece_ref[SIM_MAX_REFS];
  __u32 n_pieces;
  __u32 tag_seq;
  __u8 tag_delta[16];
};

struct model {
  const struct sim *s;
  struct ledger_cursor cur;
  struct ledger_hdr_acc acc;
  int done, lost;
  __u32 sent_end; // end of the furthest segment passed
  __u32 refused_refs; // placeholders not patched: one of their records was refused
  struct model_dec decs[M_MAX_DECS];
  __u32 n_decs;
  __u32 drops, stall, stall_budget, refused;
};

// The write was staged (kprobe) when tc had passed everything up to
// sent_end (the anchor normally: tcp_sendmsg queues the write after the
// kprobe ran).
static void model_init(struct model *m, const struct sim *s, __u32 sent_end,
                       __u32 stall_budget) {
  memset(m, 0, sizeof(*m));
  m->s = s;
  ledger_cursor_begin(&m->cur, s->base_seq + s->write_off);
  ledger_hdr_acc_reset(&m->acc);
  m->sent_end = sent_end;
  m->stall_budget = stall_budget;
}

// The tag delta of a decided record: per piece, Horner over its blocks from
// the delta chunks, times H^tail_power (ghash-engine's job in BPF).
static void model_tag_delta(const struct model *m, struct model_dec *d) {
  const struct sim *s = m->s;
  memset(d->tag_delta, 0, 16);
  for (__u32 i = 0; i < d->n_pieces; i++) {
    const struct ledger_piece *p = &d->pieces[i];
    const struct sim_ref *r = &s->refs[d->piece_ref[i]];
    __u8 acc[16] = {0}, tmp[16], hp[16];
    for (__u32 b = p->first_block; b <= p->last_block; b++) {
      for (__u32 j = 0; j < 16; j++) {
        __u32 pos = b * 16 + j;
        if (pos >= p->rec_off && pos < p->rec_off + p->len)
          acc[j] ^= r->delta[p->range_off + pos - p->rec_off];
      }
      gf128_mul(acc, s->h, tmp);
      memcpy(acc, tmp, 16);
    }
    gf128_h_power(s->h, p->tail_power, hp);
    gf128_mul(acc, hp, tmp);
    for (int j = 0; j < 16; j++)
      d->tag_delta[j] ^= tmp[j];
  }
}

// At a record's header: the pieces of every placeholder in it, the tag
// delta, or nothing (no placeholder, or a byte it would change already
// passed: all or nothing).
static void model_decide(struct model *m, const struct ledger_rec_layout *l) {
  const struct sim *s = m->s;
  struct model_dec d;
  memset(&d, 0, sizeof(d));
  d.hdr_seq = m->cur.hdr_seq;
  d.l = *l;
  d.tag_seq = d.hdr_seq + l->tag_off;
  __u32 first = d.tag_seq, refs_here = 0;
  for (__u32 r = 0; r < s->n_refs; r++) {
    struct ledger_piece p;
    if (!ledger_rec_piece(&m->cur, l, s->refs[r].off, s->refs[r].len, &p))
      continue;
    refs_here |= 1u << r;
    if ((m->refused_refs >> r) & 1)
      continue; // its earlier part went out unpatched: leave all of it
    d.pieces[d.n_pieces] = p;
    d.piece_ref[d.n_pieces] = r;
    d.n_pieces++;
    if (ledger_seq_before(p.seq, first))
      first = p.seq;
  }
  if (d.n_pieces == 0)
    return;
  if (!ledger_rec_untouched(first, m->sent_end)) {
    m->refused++;
    m->refused_refs |= refs_here;
    return;
  }
  model_tag_delta(m, &d);
  assert(m->n_decs < M_MAX_DECS);
  m->decs[m->n_decs++] = d;
}

// XORs into seg every byte of the decided records it holds.
static void model_apply(const struct model *m, __u32 pkt_seq, __u8 *seg,
                        __u32 pkt_len) {
  const struct sim *s = m->s;
  for (__u32 i = 0; i < m->n_decs; i++) {
    const struct model_dec *d = &m->decs[i];
    struct ledger_overlap o;
    for (__u32 k = 0; k < d->n_pieces; k++) {
      const struct ledger_piece *p = &d->pieces[k];
      if (!ledger_seq_overlap(p->seq, p->len, pkt_seq, pkt_len, &o))
        continue;
      // Chunk by chunk, as BPF reads secret_chunks.
      const __u8 *delta = s->refs[d->piece_ref[k]].delta;
      __u32 pos = p->range_off + o.range_off, at = o.pkt_off, rem = o.len;
      while (rem) {
        __u32 idx, off;
        __u32 n = ledger_chunk_span(pos, rem, &idx, &off);
        const __u8 *chunk = delta + idx * SECRET_CHUNK_LEN;
        assert(off + n <= SECRET_CHUNK_LEN);
        for (__u32 j = 0; j < n; j++)
          seg[at + j] ^= chunk[off + j];
        pos += n;
        at += n;
        rem -= n;
      }
    }
    if (ledger_tag_overlap(d->tag_seq, pkt_seq, pkt_len, &o)) {
      __u8 win[16], buf[16] = {0};
      ledger_tag_window(d->tag_delta, o.range_off, o.len, win);
      memcpy(buf, seg + o.pkt_off, o.len);
      for (int j = 0; j < 16; j++)
        buf[j] ^= win[j];
      memcpy(seg + o.pkt_off, buf, o.len);
    }
  }
}

// GC: forget the records the receiver acknowledged.
static void model_ack(struct model *m, __u32 snd_una) {
  __u32 n = 0;
  for (__u32 i = 0; i < m->n_decs; i++)
    if (!ledger_range_acked(m->decs[i].hdr_seq, m->decs[i].l.end_off, snd_una))
      m->decs[n++] = m->decs[i];
  m->n_decs = n;
}

// One segment through tc: follow the headers it holds, then patch it. A
// segment past a header not seen yet is held back (dropped: TCP sends it
// again), up to stall_budget times in a row; then the ledger gives up and
// lets the rest of the write go out unpatched.
static int model_segment(struct model *m, __u32 pkt_seq, __u8 *seg,
                         __u32 pkt_len) {
  const struct sim *s = m->s;
  while (!m->done && !m->lost) {
    int where = ledger_seg_vs_hdr(m->cur.hdr_seq, pkt_seq, pkt_len);
    if (where == LEDGER_SEG_BEFORE)
      break;
    struct ledger_overlap o;
    int st = LEDGER_HDR_PARTIAL;
    if (where == LEDGER_SEG_HDR) {
      ledger_seq_overlap(m->cur.hdr_seq, TLS_RECORD_HDR_LEN, pkt_seq, pkt_len, &o);
      __u8 src[5] = {0};
      memcpy(src, seg + o.pkt_off, o.len);
      st = ledger_hdr_acc_merge(&m->acc, src, o.range_off, o.len);
      if (st == LEDGER_HDR_CONFLICT) {
        m->lost = 1;
        break;
      }
    }
    if (st == LEDGER_HDR_PARTIAL) {
      // Header bytes are never changed: a segment ending inside the
      // header passes. One reaching past it holds bytes of an undecided
      // record.
      if (where == LEDGER_SEG_HDR &&
          !ledger_seq_before(m->cur.hdr_seq + TLS_RECORD_HDR_LEN, pkt_seq + pkt_len))
        break;
      if (m->stall >= m->stall_budget) {
        m->lost = 1;
        break;
      }
      m->stall++;
      m->drops++;
      return M_DROP;
    }
    struct ledger_rec_layout l;
    int kind = ledger_parse_rec(m->acc.b, s->version, s->nonce_len, &l);
    if (kind == LEDGER_REC_INVALID) {
      m->lost = 1;
      break;
    }
    if (kind == LEDGER_REC_APPDATA)
      model_decide(m, &l);
    ledger_cursor_advance(&m->cur, &l, kind);
    ledger_hdr_acc_reset(&m->acc);
    m->stall = 0;
    if (ledger_write_done(&m->cur, s->write_len))
      m->done = 1;
  }
  model_apply(m, pkt_seq, seg, pkt_len);
  __u32 end = pkt_seq + pkt_len;
  if (ledger_seq_before(m->sent_end, end))
    m->sent_end = end;
  return M_PASS;
}

// ----------------------------------------------------------------------------
// The network: segments from the stream through the model to a receiver
// ----------------------------------------------------------------------------

struct rx {
  __u8 *bytes, *have;
  __u32 len;
};

static struct rx *rx_new(__u32 len) {
  struct rx *r = xmalloc(sizeof(*r));
  r->bytes = xmalloc(len);
  r->have = xmalloc(len);
  r->len = len;
  return r;
}

static void rx_free(struct rx *r) {
  free(r->bytes);
  free(r->have);
  free(r);
}

// Sends stream bytes [off, off + len) through the model. A passed segment
// must be exactly the expected bytes (exact), and reaches the receiver,
// which keeps the first copy of each byte, as TCP does.
static int net_send(struct model *m, struct rx *rx, __u32 off, __u32 len,
                    const __u8 *exact) {
  const struct sim *s = m->s;
  __u8 *seg = xmalloc(len);
  memcpy(seg, s->stream + off, len);
  int v = model_segment(m, s->base_seq + off, seg, len);
  if (v == M_PASS) {
    if (exact)
      assert(memcmp(seg, exact + off, len) == 0);
    if (rx)
      for (__u32 i = 0; i < len; i++)
        if (!rx->have[off + i]) {
          rx->bytes[off + i] = seg[i];
          rx->have[off + i] = 1;
        }
  }
  free(seg);
  return v;
}

// Sends the stream cut at cuts[0..n) (increasing, inside the stream), in
// order, and checks the receiver got exactly the expected stream.
static void run_cuts(const struct sim *s, const __u32 *cuts, __u32 n) {
  struct model m;
  model_init(&m, s, s->base_seq + s->write_off, 64);
  struct rx *rx = rx_new(s->len);
  __u32 prev = 0;
  for (__u32 i = 0; i <= n; i++) {
    __u32 c = i < n ? cuts[i] : s->len;
    if (c > prev)
      assert(net_send(&m, rx, prev, c - prev, s->expected) == M_PASS);
    prev = c;
  }
  assert(m.done && !m.lost && m.refused == 0 && m.drops == 0);
  assert(memcmp(rx->bytes, s->expected, s->len) == 0);
  rx_free(rx);
}

static void run_every_cut(const struct sim *s) {
  for (__u32 c = 1; c < s->len; c++)
    run_cuts(s, &c, 1);
}

static void run_every_cut_pair(const struct sim *s) {
  for (__u32 c1 = 1; c1 < s->len; c1++)
    for (__u32 c2 = c1 + 1; c2 < s->len; c2++) {
      __u32 cuts[2] = {c1, c2};
      run_cuts(s, cuts, 2);
    }
}

// Two-way cuts at every byte near each record header, tag and placeholder
// end, for streams too long to cut everywhere.
static void run_cuts_near_edges(const struct sim *s, __u32 radius) {
  for (__u32 i = 0; i < s->n_recs; i++) {
    const struct sim_rec *r = &s->recs[i];
    __u32 edges[2] = {r->off, r->off + 5 + r->rec_len - 16};
    for (int e = 0; e < 2; e++)
      for (__u32 c = edges[e] > radius ? edges[e] - radius : 1;
           c < edges[e] + radius && c < s->len; c++)
        run_cuts(s, &c, 1);
  }
  for (__u32 i = 0; i < s->n_refs; i++) {
    __u32 a = sim_pos(s, s->refs[i].off);
    __u32 b = sim_pos(s, s->refs[i].off + s->refs[i].len - 1) + 1;
    __u32 edges[2] = {a, b};
    for (int e = 0; e < 2; e++)
      for (__u32 c = edges[e] > radius ? edges[e] - radius : 1;
           c < edges[e] + radius && c < s->len; c++)
        run_cuts(s, &c, 1);
  }
}

static void run_fixed_size(const struct sim *s, __u32 size) {
  __u32 *cuts = xmalloc((s->len / size + 1) * sizeof(__u32)), n = 0;
  for (__u32 c = size; c < s->len; c += size)
    cuts[n++] = c;
  run_cuts(s, cuts, n);
  free(cuts);
}

static void run_random_cuts(const struct sim *s, int rounds, __u32 max_seg) {
  for (int t = 0; t < rounds; t++) {
    __u32 cuts[4096], n = 0;
    for (__u32 c = 1 + rnd_below(max_seg); c < s->len && n < 4096;
         c += 1 + rnd_below(max_seg))
      cuts[n++] = c;
    run_cuts(s, cuts, n);
  }
}

// First transmissions in order at MSS size, then retransmissions of random
// ranges (TCP rebuilds them from its queue: the unpatched stream, cut
// anywhere, coalesced), some after an ACK freed the records below snd_una:
// at a record's end or a few bytes short of it (the tag's last bytes still
// unacknowledged), and then from snd_una on, as TCP retransmits the head.
// Every retransmitted segment must come out exactly as expected.
static void run_retransmits(const struct sim *s, int rounds) {
  for (int t = 0; t < rounds; t++) {
    struct model m;
    model_init(&m, s, s->base_seq + s->write_off, 64);
    struct rx *rx = rx_new(s->len);
    for (__u32 off = 0; off < s->len; off += 1448)
      net_send(&m, rx, off, s->len - off < 1448 ? s->len - off : 1448, s->expected);
    assert(memcmp(rx->bytes, s->expected, s->len) == 0);
    __u32 una_off = 0;
    for (int k = 0; k < 40; k++) {
      __u32 off;
      if (k == 20) {
        // An ACK: TCP retransmits nothing below snd_una after it.
        if (t & 1) {
          const struct sim_rec *r = &s->recs[rnd_below(s->n_recs)];
          static const __u32 short_by[] = {0, 1, 2, 15, 16, 17};
          una_off = r->off + 5 + r->rec_len - short_by[rnd_below(6)];
        } else {
          una_off = rnd_below(s->len);
        }
        model_ack(&m, s->base_seq + una_off);
        off = una_off;
      } else {
        off = una_off + rnd_below(s->len - una_off);
      }
      if (off >= s->len)
        continue;
      __u32 len = 1 + rnd_below(s->len - off < 5000 ? s->len - off : 5000);
      assert(net_send(&m, NULL, off, len, s->expected) == M_PASS);
    }
    // The records left are those not wholly acknowledged.
    for (__u32 i = 0; i < m.n_decs; i++)
      assert(!ledger_range_acked(m.decs[i].hdr_seq, m.decs[i].l.end_off,
                                 s->base_seq + una_off));
    rx_free(rx);
  }
}

// First transmissions at MSS size with adjacent pairs swapped (two CPUs'
// backlogs): a segment past a header not seen yet is dropped and comes again
// later, in order. Nothing is refused, and the receiver gets the expected
// stream.
static void run_reordered(const struct sim *s, int rounds) {
  __u32 nseg = (s->len + 1447) / 1448;
  __u32 *order = xmalloc(nseg * sizeof(__u32));
  __u32 *queue = xmalloc(nseg * 64 * sizeof(__u32));
  for (int t = 0; t < rounds; t++) {
    for (__u32 i = 0; i < nseg; i++)
      order[i] = i;
    for (__u32 i = 0; i + 1 < nseg; i++)
      if (rnd_below(4) == 0) {
        __u32 tmp = order[i];
        order[i] = order[i + 1];
        order[i + 1] = tmp;
        i++;
      }
    struct model m;
    model_init(&m, s, s->base_seq + s->write_off, 64);
    struct rx *rx = rx_new(s->len);
    __u32 qn = 0;
    for (__u32 i = 0; i < nseg; i++) {
      __u32 off = order[i] * 1448;
      __u32 len = s->len - off < 1448 ? s->len - off : 1448;
      if (net_send(&m, rx, off, len, s->expected) == M_DROP)
        queue[qn++] = order[i];
    }
    // Retransmissions of what was dropped, in sequence order, until all
    // passed.
    for (int round = 0; qn && round < 64; round++) {
      for (__u32 i = 1; i < qn; i++)
        for (__u32 j = i; j > 0 && queue[j - 1] > queue[j]; j--) {
          __u32 tmp = queue[j];
          queue[j] = queue[j - 1];
          queue[j - 1] = tmp;
        }
      __u32 n = qn;
      qn = 0;
      for (__u32 i = 0; i < n; i++) {
        __u32 off = queue[i] * 1448;
        __u32 len = s->len - off < 1448 ? s->len - off : 1448;
        if (net_send(&m, rx, off, len, s->expected) == M_DROP)
          queue[qn++] = queue[i];
      }
    }
    assert(qn == 0 && m.done && !m.lost && m.refused == 0);
    assert(memcmp(rx->bytes, s->expected, s->len) == 0);
    rx_free(rx);
  }
  free(order);
  free(queue);
}

// Sends stream bytes [from, s->len) through the model at MSS size,
// resending what it drops (in order) until everything passed.
static void net_send_rest(struct model *m, struct rx *rx, __u32 from,
                          const __u8 *exact) {
  const struct sim *s = m->s;
  __u32 off = from;
  for (int sends = 0; off < s->len; sends++) {
    assert(sends < 100000);
    __u32 len = s->len - off < 1448 ? s->len - off : 1448;
    if (net_send(m, rx, off, len, exact) == M_PASS)
      off += len; // else TCP sends it again
  }
}

// The ledger learned of the write only after tc passed some of its bytes,
// up to `late` past the anchor (sent_end): those reached the receiver as the
// TLS library wrote them. A spurious retransmission brings the record
// headers back, the rest of the write follows. A record whose bytes to
// change had already left must be refused (patched now, it would reach the
// receiver half patched), a placeholder with a refused record is left
// unpatched in its later records too, every other record is patched, and
// the receiver's stream decrypts, the refused placeholders still shadows.
// want_refused: whether any record had a changed byte below the late point.
static void run_late_start(const struct sim *s, __u32 late, int want_refused) {
  struct model m;
  model_init(&m, s, s->base_seq + s->write_off + late, 64);
  struct rx *rx = rx_new(s->len);
  __u32 early = s->write_off + late;
  memcpy(rx->bytes, s->stream, early);
  memset(rx->have, 1, early);
  assert(net_send(&m, rx, s->write_off, late, NULL) == M_PASS);
  net_send_rest(&m, rx, early, NULL);
  assert((m.refused > 0) == want_refused && !m.lost);
  __u32 mask = ~m.refused_refs & ((1u << s->n_refs) - 1);
  __u8 *want = xmalloc(s->len);
  sim_expected(s, mask, want);
  assert(memcmp(rx->bytes, want, s->len) == 0);
  struct sim tmp = *s;
  tmp.final_pt = xmalloc(s->write_len);
  memcpy(tmp.final_pt, s->write_pt, s->write_len);
  for (__u32 r = 0; r < s->n_refs; r++)
    if ((mask >> r) & 1)
      memcpy(tmp.final_pt + s->refs[r].off, s->final_pt + s->refs[r].off,
             s->refs[r].len);
  sim_verify(&tmp, rx->bytes, 1);
  free(tmp.final_pt);
  free(want);
  rx_free(rx);
}

// The same, without the retransmission: the ledger never sees the write's
// first header, holds back what follows it up to its stall budget, then
// gives up. Nothing is patched; the receiver gets the stream as written.
static void run_never_saw_header(const struct sim *s, __u32 late) {
  struct model m;
  model_init(&m, s, s->base_seq + s->write_off + late, 8);
  struct rx *rx = rx_new(s->len);
  __u32 early = s->write_off + late;
  memcpy(rx->bytes, s->stream, early);
  memset(rx->have, 1, early);
  net_send_rest(&m, rx, early, NULL);
  assert(m.lost && m.n_decs == 0 && m.drops == 8); // the stall budget
  assert(memcmp(rx->bytes, s->stream, s->len) == 0);
  sim_verify(s, rx->bytes, 0);
  rx_free(rx);
}

// ----------------------------------------------------------------------------
// Scenarios
// ----------------------------------------------------------------------------

// Small streams, cut at every byte: Go's first two TLS 1.3 / 1.2 records
// (1186 / 1179 bytes, then the rest of a 3000-byte write) between an
// earlier and a later write, across 2^32; placeholders at the start,
// across the record boundary, of one byte, and at the end.
static void test_model_go_small_every_cut(void) {
  static const __u32 refs[][2] = {{0, 20}, {1100, 200}, {1500, 1}, {2950, 50}};
  static const int pre[] = {37}, suf[] = {25};
  __u32 versions[2] = {TLS_VERSION_1_3, TLS_VERSION_1_2};
  for (int v = 0; v < 2; v++) {
    int sz[8];
    __u32 n = go_record_sizes(versions[v], 3000, sz, 8);
    assert(n == 2);
    struct sim_spec sp = {versions[v], 0xFFFFF800u, pre, 1, sz, n, suf, 1, refs, 4};
    struct sim *s = sim_build(&sp);
    run_every_cut(s);
    run_retransmits(s, 20);
    sim_free(s);
  }
}

// Tiny streams, cut at every pair of bytes (up to three segments: a header,
// a placeholder and a tag each split every way, and at once). A
// placeholder across three records, one of them 1 byte long; in TLS 1.2 a
// handshake record inside the write.
static void test_model_tiny_every_cut_pair(void) {
  static const int pre[] = {3}, suf[] = {2};
  static const int w13[] = {40, 1, 79};
  static const __u32 r13[][2] = {{35, 10}, {100, 20}};
  struct sim_spec sp13 = {TLS_VERSION_1_3, 0xFFFFFF80u, pre, 1, w13, 3, suf, 1, r13, 2};
  struct sim *s = sim_build(&sp13);
  run_every_cut_pair(s);
  sim_free(s);
  static const int w12[] = {40, -12, 60};
  static const __u32 r12[][2] = {{0, 8}, {30, 30}};
  struct sim_spec sp12 = {TLS_VERSION_1_2, 0x7FFFFFC0u, pre, 1, w12, 3, suf, 1, r12, 2};
  s = sim_build(&sp12);
  run_every_cut_pair(s);
  sim_free(s);
}

// A 20 KiB write in Go's growing records (6 records), TLS 1.3 and 1.2: MSS
// and GSO segments, random cuts, two-way cuts near every edge,
// retransmissions, reordering, a late start.
static void test_model_go_20k(void) {
  static const __u32 refs[][2] = {{100, 50}, {1150, 100}, {3500, 4096}, {20400, 80}};
  static const int pre[] = {300}, suf[] = {1000};
  __u32 versions[2] = {TLS_VERSION_1_3, TLS_VERSION_1_2};
  for (int v = 0; v < 2; v++) {
    int sz[16];
    __u32 n = go_record_sizes(versions[v], 20480, sz, 16);
    struct sim_spec sp = {versions[v], 0xFFFFC000u, pre, 1, sz, n, suf, 1, refs, 4};
    struct sim *s = sim_build(&sp);
    run_cuts(s, NULL, 0);
    run_fixed_size(s, 1448);
    run_fixed_size(s, 65160);
    run_fixed_size(s, 1);
    run_random_cuts(s, 200, 3000);
    run_cuts_near_edges(s, 20);
    run_retransmits(s, 20);
    run_reordered(s, 50);
    run_late_start(s, 200, 1);
    // Right at the first changed byte, and one past it.
    __u32 first = sim_pos(s, refs[0][0]) - s->write_off;
    run_late_start(s, first, 0);
    run_late_start(s, first + 1, 1);
    run_never_saw_header(s, 200);
    sim_free(s);
  }
}

// Full 16 KiB records, a write of 64 KiB + 1 with a 40 KiB placeholder over
// three records and one across the last boundary into a 1-byte record.
static void test_model_full_records_64k(void) {
  static const int w[] = {16384, 16384, 16384, 16384, 1};
  static const __u32 refs[][2] = {{1000, 40960}, {65530, 7}};
  static const int pre[] = {16384};
  __u32 versions[2] = {TLS_VERSION_1_3, TLS_VERSION_1_2};
  for (int v = 0; v < 2; v++) {
    struct sim_spec sp = {versions[v], 0xFFFF0000u, pre, 1, w, 5, NULL, 0, refs, 2};
    struct sim *s = sim_build(&sp);
    run_cuts(s, NULL, 0);
    run_fixed_size(s, 1448);
    run_fixed_size(s, 65160);
    run_random_cuts(s, 30, 9000);
    run_cuts_near_edges(s, 17);
    run_retransmits(s, 5);
    run_reordered(s, 10);
    run_late_start(s, 1500, 1);
    run_never_saw_header(s, 1);
    sim_free(s);
  }
}

// A header the stream does not hold where the cursor expects one (a
// placeholder-free write between, desync): the ledger gives up instead of
// patching at a wrong position, and the stream is left as written.
static void test_model_lost_track(void) {
  static const int w[] = {500, 700};
  static const __u32 refs[][2] = {{600, 50}};
  struct sim_spec sp = {TLS_VERSION_1_3, 1000, NULL, 0, w, 2, NULL, 0, refs, 1};
  struct sim *s = sim_build(&sp);
  struct model m;
  model_init(&m, s, s->base_seq, 64);
  m.cur.hdr_seq += 3; // wrong anchor
  struct rx *rx = rx_new(s->len);
  for (__u32 off = 0; off < s->len; off += 1448)
    net_send(&m, rx, off, s->len - off < 1448 ? s->len - off : 1448, NULL);
  assert(m.lost && m.n_decs == 0);
  assert(memcmp(rx->bytes, s->stream, s->len) == 0);
  rx_free(rx);
  sim_free(s);
}

// ============================================================================
// Contract types (ledger_types.h)
// ============================================================================

// A slot copied while its element was recycled is a mix of two slots' bytes,
// in any pattern of 8-byte words or bytes: the checksum must refuse every mix
// that is neither of them.
static void test_slot_csum_torn(void) {
  struct ledger_slot a, b, m;
  for (int t = 0; t < 200; t++) {
    rnd_bytes((__u8 *)&a, sizeof(a));
    rnd_bytes((__u8 *)&b, sizeof(b));
    if (t % 2)
      memcpy(&b, &a, sizeof(a)), b.write_seq ^= 1u << (t % 32); // one bit apart
    a.csum = ledger_slot_csum(&a);
    b.csum = ledger_slot_csum(&b);
    assert(a.csum != b.csum);
    // Every cut: a's first c bytes, b's rest, and the other way round.
    for (__u32 c = 1; c < sizeof(a); c++) {
      memcpy(&m, &a, c);
      memcpy((__u8 *)&m + c, (__u8 *)&b + c, sizeof(m) - c);
      if (memcmp(&m, &a, sizeof(m)) && memcmp(&m, &b, sizeof(m)))
        assert(ledger_slot_csum(&m) != m.csum);
      memcpy(&m, &b, c);
      memcpy((__u8 *)&m + c, (__u8 *)&a + c, sizeof(m) - c);
      if (memcmp(&m, &a, sizeof(m)) && memcmp(&m, &b, sizeof(m)))
        assert(ledger_slot_csum(&m) != m.csum);
    }
    // Random word mixes (out-of-order copies).
    for (int k = 0; k < 200; k++) {
      for (__u32 w = 0; w < sizeof(m) / 8; w++)
        memcpy((__u8 *)&m + 8 * w, (rnd32() & 1 ? (__u8 *)&a : (__u8 *)&b) + 8 * w, 8);
      if (memcmp(&m, &a, sizeof(m)) && memcmp(&m, &b, sizeof(m)))
        assert(ledger_slot_csum(&m) != m.csum);
    }
  }
}

// A framed reference's pieces (xor_ref_piece, xor_ref_piece_at,
// xor_ref_window_pieces) against the write it was cut from, built byte by
// byte: frames of `period` payload bytes behind `gap` bytes of framing.
static void test_xor_ref_pieces(void) {
  static __u8 owner[1 << 16]; // write byte -> 1 + piece index, 0: framing/other
  static __u32 dof[1 << 16];  // write byte -> delta offset
  const __u32 periods[] = {1, 7, 100, 4096, 16384};
  const __u16 gaps[] = {1, 6, 9, 18, 64};
  for (unsigned pi = 0; pi < sizeof(periods) / sizeof(periods[0]); pi++)
    for (unsigned gi = 0; gi < sizeof(gaps) / sizeof(gaps[0]); gi++)
      for (__u32 first = 1; first < 40; first += 13)
        for (__u32 extra = 1; extra < 3 * periods[pi] + 5; extra += 1 + periods[pi] / 3) {
          struct xor_ref r = mkref("kl::AAAA", 1, 0, 0, 1);
          r.write_off = 37;
          r.delta_off = 1000;
          r.first = first;
          r.len = first + extra;
          r.period = periods[pi];
          r.gap = gaps[gi];
          // The write, piece by piece.
          memset(owner, 0, sizeof(owner));
          __u32 w = r.write_off, d = 0, piece = 0, in = 0;
          while (d < r.len) {
            __u32 cap = piece == 0 ? r.first : r.period;
            if (in == cap) {
              w += r.gap;
              piece++;
              in = 0;
              continue;
            }
            assert(w < sizeof(owner));
            owner[w] = 1 + piece;
            dof[w] = r.delta_off + d;
            w++, d++, in++;
          }
          __u32 n = xor_ref_pieces(&r);
          assert(n == piece + 1);
          assert(xor_ref_extent(&r) == w - r.write_off);
          assert(xor_ref_valid(&r, w) && !xor_ref_valid(&r, w - 1));
          // Every piece is exactly its bytes.
          __u32 total = 0;
          for (__u32 j = 0; j <= n; j++) {
            __u32 wo = 0, doff = 0, l = xor_ref_piece(&r, j, &wo, &doff);
            if (j == n) {
              assert(l == 0);
              break;
            }
            assert(l >= 1 && (j == 0 || j == n - 1 || l == r.period));
            for (__u32 k = 0; k < l; k++)
              assert(owner[wo + k] == 1 + j && dof[wo + k] == doff + k);
            assert(wo == 0 || owner[wo - 1] != 1 + j);
            total += l;
          }
          assert(total == r.len);
          // piece_at: the first piece ending after each offset.
          for (__u32 o = 0; o < w + 3; o++) {
            __u32 want = n;
            for (__u32 x = o; x < w; x++)
              if (owner[x]) {
                want = owner[x] - 1;
                break;
              }
            assert(xor_ref_piece_at(&r, o) == want);
          }
          // The window bound holds, and is reached.
          const __u32 wins[] = {1, 2, 10, 300, 16384};
          for (unsigned wi = 0; wi < sizeof(wins) / sizeof(wins[0]); wi++) {
            __u32 W = wins[wi], best = 0;
            for (__u32 a = r.write_off; a < w; a++) {
              __u32 cnt = 0, last = 0;
              for (__u32 x = a; x < a + W && x < w; x++)
                if (owner[x] && owner[x] != last) {
                  cnt++;
                  last = owner[x];
                }
              if (cnt > best)
                best = cnt;
            }
            __u32 bound = xor_ref_window_pieces(&r, W);
            assert(best <= bound);
            if (W >= w - r.write_off || best < n)
              assert(best == bound || W < 2u + r.gap + r.period); // tight once a middle piece fits
          }
        }
  // Not well formed.
  struct xor_ref r = mkref("kl::AAAA", 1, 0, 0, 10);
  assert(xor_ref_pieces(&r) == 1 && xor_ref_valid(&r, 10));
  r.gap = 9; // plain with a gap
  assert(!xor_ref_valid(&r, 100));
  r = mkref("kl::AAAA", 1, 0, 0, 10);
  r.first = 5; // framed without a period
  assert(xor_ref_pieces(&r) == 0 && !xor_ref_valid(&r, 100));
  r.first = 11;
  assert(xor_ref_pieces(&r) == 0);
  r.first = 0;
  assert(xor_ref_pieces(&r) == 0);
  // Extents near 2^32 do not wrap.
  r = mkref("kl::AAAA", 1, 0xfffffff0u, 0, 8);
  assert(xor_ref_valid(&r, 0xfffffff8u) && !xor_ref_valid(&r, 0xfffffff7u));
  r.first = 1;
  r.period = 1;
  r.gap = 0xffff;
  assert(!xor_ref_valid(&r, 0xffffffffu));
}

// xor_ref_reaches_end: a reference ending at the write's end, or framing
// (slack) before it, reaches it; one ending earlier, past the write, or not
// well formed does not.
static void test_xor_ref_reaches_end(void) {
  struct xor_ref r = mkref("kl::AAAA", 1, 10, 0, 90);
  assert(xor_ref_reaches_end(&r, 100, 0));
  assert(xor_ref_reaches_end(&r, 164, 64) && !xor_ref_reaches_end(&r, 165, 64));
  assert(!xor_ref_reaches_end(&r, 99, 64)); // past the write
  // Strided: 20 bytes, then 50-byte pieces behind 9-byte gaps.
  r.first = 20;
  r.len = 120;
  r.period = 50;
  r.gap = 9;
  assert(xor_ref_extent(&r) == 138);
  assert(xor_ref_reaches_end(&r, 148, 0) && !xor_ref_reaches_end(&r, 149, 0));
  assert(xor_ref_reaches_end(&r, 157, 9));
  r.period = 0; // not well formed
  assert(!xor_ref_reaches_end(&r, 148, 64));
}

// A pool slot's checksum is keyed by its place: the same slot under another
// connection, epoch or seq (an element recycled for another connection's
// write and copied whole) does not pass, and the slot checksum is the
// keyed one's tail (ledger_fnv chains).
static void test_pending_csum_keyed(void) {
  struct ledger_slot sl;
  struct ledger_pending_key k, o;
  for (int t = 0; t < 2000; t++) {
    rnd_bytes((__u8 *)&sl, sizeof(sl));
    rnd_bytes((__u8 *)&k, sizeof(k));
    __u64 c = ledger_pending_csum(&sl, &k);
    assert(c == ledger_fnv(ledger_fnv(LEDGER_FNV_OFFSET, &k, 6), &sl, LEDGER_SLOT_WORDS));
    assert(ledger_slot_csum(&sl) == ledger_fnv(LEDGER_FNV_OFFSET, &sl, LEDGER_SLOT_WORDS));
    // Any one bit of the key changed: another place.
    o = k;
    __u32 bit = rnd32() % (8 * sizeof(o));
    ((__u8 *)&o)[bit / 8] ^= 1u << (bit % 8);
    assert(ledger_pending_csum(&sl, &o) != c);
    // The csum field is not covered.
    struct ledger_slot m = sl;
    m.csum ^= 0x5a5a;
    assert(ledger_pending_csum(&m, &k) == c);
  }
}

// An inbox copied while its element was recycled: every cut of two inboxes
// that is neither of them is refused.
static void test_inbox_csum_torn(void) {
  struct ledger_inbox a, b, m;
  for (int t = 0; t < 200; t++) {
    rnd_bytes((__u8 *)&a, sizeof(a));
    rnd_bytes((__u8 *)&b, sizeof(b));
    if (t % 2)
      memcpy(&b, &a, sizeof(a)), b.next_seq ^= 1ull << (t % 64);
    a.csum = ledger_inbox_csum(&a);
    b.csum = ledger_inbox_csum(&b);
    assert(a.csum != b.csum);
    for (__u32 c = 1; c < sizeof(a); c++) {
      memcpy(&m, &a, c);
      memcpy((__u8 *)&m + c, (__u8 *)&b + c, sizeof(m) - c);
      if (memcmp(&m, &a, sizeof(m)) && memcmp(&m, &b, sizeof(m)))
        assert(ledger_inbox_csum(&m) != m.csum);
      memcpy(&m, &b, c);
      memcpy((__u8 *)&m + c, (__u8 *)&a + c, sizeof(m) - c);
      if (memcmp(&m, &a, sizeof(m)) && memcmp(&m, &b, sizeof(m)))
        assert(ledger_inbox_csum(&m) != m.csum);
    }
  }
}

int main(void) {
  printf("ledger_test:\n");
  RUN_TEST(test_seq_before);
  RUN_TEST(test_seq_overlap_exhaustive_small);
  RUN_TEST(test_seq_overlap_large);
  RUN_TEST(test_len_m1);
  RUN_TEST(test_range_acked);
  RUN_TEST(test_rec_untouched);
  RUN_TEST(test_parse_rec_appdata_every_len);
  RUN_TEST(test_parse_rec_other_and_invalid);
  RUN_TEST(test_hdr_acc_every_split_and_order);
  RUN_TEST(test_hdr_acc_overlap_and_conflict);
  RUN_TEST(test_seg_vs_hdr);
  RUN_TEST(test_tag_window_exhaustive);
  RUN_TEST(test_tag_split_every_byte);
  RUN_TEST(test_chunk_span_walk);
  RUN_TEST(test_gcm_known_answers);
  RUN_TEST(test_go_record_sizes);
  RUN_TEST(test_rec_fits_write);
  RUN_TEST(test_membio_rec_len);
  RUN_TEST(test_xor_refs_prepend);
  RUN_TEST(test_xor_ref_pieces);
  RUN_TEST(test_membio_count);
  RUN_TEST(test_membio_counted_recs);
  RUN_TEST(test_membio_keystream);
  RUN_TEST(test_membio_base_layouts);
  RUN_TEST(test_rec_window_search);
  RUN_TEST(test_pieces_go_records);
  RUN_TEST(test_pieces_full_records_and_other);
  RUN_TEST(test_piece_ghash_alignment);
  RUN_TEST(test_model_go_small_every_cut);
  RUN_TEST(test_model_tiny_every_cut_pair);
  RUN_TEST(test_model_go_20k);
  RUN_TEST(test_model_full_records_64k);
  RUN_TEST(test_model_lost_track);
  RUN_TEST(test_slot_csum_torn);
  RUN_TEST(test_xor_ref_reaches_end);
  RUN_TEST(test_pending_csum_keyed);
  RUN_TEST(test_inbox_csum_torn);
  printf("%d/%d tests passed\n", tests_passed, tests_run);
  return tests_passed == tests_run ? 0 : 1;
}
