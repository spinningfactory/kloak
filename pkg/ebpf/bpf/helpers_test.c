// helpers_test.c — Userspace unit tests for eBPF helper functions.
// Compile and run: gcc -Wall -Werror -o /tmp/helpers_test helpers_test.c && /tmp/helpers_test

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "helpers.h"

// The delta window of the GHASH engine tests (ghash_block_delta64,
// engine_span_delta): a power of two, masked with ENGINE_WIN_LEN - 1.
#define ENGINE_WIN_LEN 128

static int tests_run = 0;
static int tests_passed = 0;

#define RUN_TEST(fn)                                                           \
  do {                                                                         \
    tests_run++;                                                               \
    printf("  %-55s", #fn);                                                    \
    fn();                                                                      \
    tests_passed++;                                                            \
    printf("PASS\n");                                                          \
  } while (0)

// ============================================================================
// parse_http_host
// ============================================================================

static void test_parse_host_basic(void) {
  const char *data = "GET / HTTP/1.1\r\nHost: example.com\r\n";
  char host[MAX_HOST_LEN] = {0};
  __u32 len = parse_http_host(data, (__u32)strlen(data), host, MAX_HOST_LEN);
  assert(len == 11);
  assert(memcmp(host, "example.com", 11) == 0);
}

static void test_parse_host_with_port(void) {
  const char *data = "Host: example.com:8080\r\n";
  char host[MAX_HOST_LEN] = {0};
  __u32 len = parse_http_host(data, (__u32)strlen(data), host, MAX_HOST_LEN);
  assert(len == 11);
  assert(memcmp(host, "example.com", 11) == 0);
}

static void test_parse_host_short(void) {
  const char *data = "Host: a.b\r\n";
  char host[MAX_HOST_LEN] = {0};
  __u32 len = parse_http_host(data, (__u32)strlen(data), host, MAX_HOST_LEN);
  assert(len == 3);
  assert(memcmp(host, "a.b", 3) == 0);
}

static void test_parse_host_missing(void) {
  const char *data = "GET / HTTP/1.1\r\nContent-Type: text/html\r\n";
  char host[MAX_HOST_LEN] = {0};
  __u32 len = parse_http_host(data, (__u32)strlen(data), host, MAX_HOST_LEN);
  assert(len == 0);
}

static void test_parse_host_near_boundary(void) {
  // Place "Host: ab" at the end of a 256-byte buffer.
  // "Host: " starts at 248, host value at 254.
  char data[MAX_DATA_SIZE];
  memset(data, 'X', sizeof(data));
  memcpy(&data[248], "Host: ab", 8);
  char host[MAX_HOST_LEN] = {0};
  __u32 len = parse_http_host(data, MAX_DATA_SIZE, host, MAX_HOST_LEN);
  assert(len == 2);
  assert(host[0] == 'a' && host[1] == 'b');
}

static void test_parse_host_empty_value(void) {
  const char *data = "Host: \r\n";
  char host[MAX_HOST_LEN] = {0};
  __u32 len = parse_http_host(data, (__u32)strlen(data), host, MAX_HOST_LEN);
  assert(len == 0);
}

static void test_parse_host_truncated(void) {
  // Host value longer than MAX_HOST_LEN is truncated.
  char data[512];
  memset(data, 0, sizeof(data));
  memcpy(data, "Host: ", 6);
  memset(&data[6], 'a', MAX_HOST_LEN + 10); // more than MAX_HOST_LEN chars
  memcpy(&data[6 + MAX_HOST_LEN + 10], "\r\n", 2);
  char host[MAX_HOST_LEN] = {0};
  __u32 len = parse_http_host(data, 6 + MAX_HOST_LEN + 12, host, MAX_HOST_LEN);
  assert(len == MAX_HOST_LEN);
  for (int i = 0; i < MAX_HOST_LEN; i++)
    assert(host[i] == 'a');
}

static void test_parse_host_data_len_clamped(void) {
  // data_len > MAX_DATA_SIZE is clamped — host beyond 256 bytes not found.
  char data[300];
  memset(data, 'X', sizeof(data));
  // Place "Host: ok\r\n" at byte 260, beyond MAX_DATA_SIZE.
  memcpy(&data[260], "Host: ok\r\n", 10);
  char host[MAX_HOST_LEN] = {0};
  __u32 len = parse_http_host(data, 300, host, MAX_HOST_LEN);
  assert(len == 0);
}

// ============================================================================
// hosts_match
// ============================================================================

static void test_hosts_match_exact(void) {
  char a[MAX_HOST_LEN] = {0};
  char b[MAX_HOST_LEN] = {0};
  memcpy(a, "example.com", 11);
  memcpy(b, "example.com", 11);
  assert(hosts_match(a, b) == 1);
}

static void test_hosts_match_differ_first(void) {
  char a[MAX_HOST_LEN] = {0};
  char b[MAX_HOST_LEN] = {0};
  memcpy(a, "example.com", 11);
  memcpy(b, "fxample.com", 11);
  assert(hosts_match(a, b) == 0);
}

static void test_hosts_match_differ_last_byte(void) {
  char a[MAX_HOST_LEN] = {0};
  char b[MAX_HOST_LEN] = {0};
  memcpy(a, "example.com", 11);
  memcpy(b, "example.com", 11);
  a[MAX_HOST_LEN - 1] = 'x';
  assert(hosts_match(a, b) == 0);
}

static void test_hosts_match_both_empty(void) {
  char a[MAX_HOST_LEN] = {0};
  char b[MAX_HOST_LEN] = {0};
  assert(hosts_match(a, b) == 1);
}

static void test_hosts_match_different_lengths(void) {
  char a[MAX_HOST_LEN] = {0};
  char b[MAX_HOST_LEN] = {0};
  memcpy(a, "example.com", 11);
  memcpy(b, "example.com.au", 14);
  assert(hosts_match(a, b) == 0);
}

// ============================================================================
// is_kloak_prefix — matches the 4-byte "kl::" plaintext prefix.
// ============================================================================

static void test_prefix_valid(void) {
  assert(is_kloak_prefix("kl::abc") == 1);
}

static void test_prefix_single_colon(void) {
  // One colon is not the prefix; the matcher requires both colons.
  assert(is_kloak_prefix("kl:abcd") == 0);
}

static void test_prefix_uppercase(void) {
  assert(is_kloak_prefix("Kl::abc") == 0);
}

static void test_prefix_wrong_second_char(void) {
  assert(is_kloak_prefix("ka::abc") == 0);
}

static void test_prefix_exact_four(void) {
  assert(is_kloak_prefix("kl::") == 1);
}

// ============================================================================
// is_kloak_candidate — "kl::" or its HPACK Huffman prefix (eb 45 cb).
// ============================================================================

static void test_candidate_plain(void) {
  assert(is_kloak_candidate((const unsigned char *)"kl::abcd") == 1);
}

static void test_candidate_huffman(void) {
  const unsigned char buf[] = {0xeb, 0x45, 0xcb, 0x12, 0x34, 0x56, 0x78, 0x9a};
  assert(is_kloak_candidate(buf) == 1);
}

static void test_candidate_huffman_partial(void) {
  const unsigned char buf[] = {0xeb, 0x45, 0xca, 0x12};
  assert(is_kloak_candidate(buf) == 0);
}

static void test_candidate_neither(void) {
  assert(is_kloak_candidate((const unsigned char *)"kl:;abcd") == 0);
  assert(is_kloak_candidate((const unsigned char *)"Bearer x") == 0);
}

// ============================================================================
// prescan_num_chunks / prescan_scan_len — the prescan tries every start
// position whose key fits in the write exactly once, so a placeholder in the
// overlap of two chunks is recorded once.
// ============================================================================

static void test_prescan_chunks_tile_positions(void) {
  static unsigned char tried[4 * MAX_DATA_SIZE + 2 * SECRET_KEY_LEN];
  for (__u32 total = 0; total < sizeof(tried); total++) {
    memset(tried, 0, sizeof(tried));
    __u32 chunks = prescan_num_chunks(total);
    for (__u32 c = 0; c < chunks; c++) {
      __u32 offset = c * CHUNK_STRIDE;
      assert(offset < total); // prescan_chunk stops at offset >= total
      __u32 read_len = total - offset;
      if (read_len > MAX_DATA_SIZE)
        read_len = MAX_DATA_SIZE;
      __u32 scan = prescan_scan_len(read_len);
      assert(scan <= CHUNK_STRIDE);
      for (__u32 i = 0; i < scan; i++) {
        assert(i + SECRET_KEY_LEN <= read_len); // the key lies in the chunk
        tried[offset + i]++;
      }
    }
    for (__u32 p = 0; p < total; p++)
      assert(tried[p] == (p + SECRET_KEY_LEN <= total ? 1 : 0));
  }
}

static void test_prescan_scan_len_bounds(void) {
  assert(prescan_scan_len(0) == 0);
  assert(prescan_scan_len(SECRET_KEY_LEN - 1) == 0);
  assert(prescan_scan_len(SECRET_KEY_LEN) == 1);
  assert(prescan_scan_len(MAX_DATA_SIZE) == CHUNK_STRIDE);
  assert(prescan_scan_len(MAX_DATA_SIZE + 100) == CHUNK_STRIDE);
  assert(prescan_num_chunks(0) == 0);
  assert(prescan_num_chunks(1) == 1);
  assert(prescan_num_chunks(CHUNK_STRIDE) == 1);
  assert(prescan_num_chunks(CHUNK_STRIDE + 1) == 2);
}

// ============================================================================
// a placeholder's delta: the secret store's (shadow ^ real, pad bits kept)
// ============================================================================

#include "hpack_tail_fixtures.h"

static void print_hex(const char *label, const __u8 *data, int len);

static void test_patch_tail_mask(void) {
  assert(patch_tail_mask(0) == 0xff);
  assert(patch_tail_mask(1) == 0xfe);
  assert(patch_tail_mask(5) == 0xe0);
  assert(patch_tail_mask(7) == 0x80);
  for (__u8 p = 0; p < 8; p++)
    assert(patch_tail_mask(p) == (__u8)(0xff << p));
}

// What sync stores for a placeholder (newStoreEntry in
// pkg/ebpf/secret_store.go: shadow ^ real, the last byte under
// patch_tail_mask) and tc XORs onto the len wire bytes at off.
static void apply_patch(const unsigned char *wire, __u32 wire_len, __u32 off,
                        const unsigned char *real_secret, __u32 len,
                        __u8 pad_bits, unsigned char *out) {
  assert(len >= 1 && off + len <= wire_len);
  memcpy(out, wire, wire_len);
  for (__u32 j = 0; j < len; j++) {
    __u8 d = wire[off + j] ^ real_secret[j];
    if (j == len - 1)
      d &= patch_tail_mask(pad_bits);
    out[off + j] ^= d;
  }
}

// A raw placeholder has no pad bits: the delta is shadow ^ real over all of
// its bytes, and nothing after it changes.
static void test_patch_delta_raw(void) {
  const char *wire = "X-Key: kl::abcdefgh;tail\r\n";
  const char *want = "X-Key: real-value12;tail\r\n";
  unsigned char out[64];
  apply_patch((const unsigned char *)wire, strlen(wire), 7,
              (const unsigned char *)"real-value12", 12, 0, out);
  assert(memcmp(out, want, strlen(want)) == 0);
}

// spinningfactory/kloak#228 (1.7): for an HPACK-Huffman placeholder, the
// patch must not touch the bits after the placeholder's code, which are the
// next character's when text follows it in the same header value. Every case
// is Go's hpack encoding of prefix + shadow + suffix, which must become that
// of prefix + real + suffix, for every shadow bit length mod 8.
static void test_patch_delta_hpack_tail(void) {
  unsigned pads = 0;
  int unmasked_wrong = 0, short_key_misses = 0;
  for (size_t i = 0; i < sizeof(hpack_tail_cases) / sizeof(hpack_tail_cases[0]); i++) {
    const struct hpack_tail_case *c = &hpack_tail_cases[i];
    const struct hpack_tail_entry *e = &hpack_tail_entries[c->entry];
    pads |= 1u << e->pad_bits;
    assert(c->offset + e->len <= c->len);

    // The prescan's match: Huffman "kl::" on a byte boundary, keyed by the
    // 8 bytes from there.
    __u32 pos = 0;
    while (pos + 3 <= c->len && !is_kloak_prefix_huffman(c->wire + pos))
      pos++;
    assert(pos == c->offset);
    if (memcmp(c->wire + pos, e->key, sizeof(e->key)) != 0) {
      // Only a code of exactly 8 bytes that does not end on a byte boundary:
      // its key's last bits are the padding sync keyed it by, but on the
      // wire, the text after it. No match, the placeholder goes out as is.
      assert(e->len == sizeof(e->key) && e->pad_bits != 0 && c->suffix[0]);
      short_key_misses++;
      continue;
    }

    unsigned char out[HPACK_TAIL_MAX];
    apply_patch(c->wire, c->len, c->offset, e->real_secret, e->len,
                e->pad_bits, out);
    if (memcmp(out, c->want, c->len) != 0) {
      printf("\n    %s: \"%s\" + shadow + \"%s\"", e->shadow, c->prefix, c->suffix);
      print_hex("got ", out, c->len);
      print_hex("want", c->want, c->len);
      printf("\n");
      assert(0);
    }
    // The patch before the fix replaced the bits after the code with the
    // real's EOS padding.
    apply_patch(c->wire, c->len, c->offset, e->real_secret, e->len, 0, out);
    if (memcmp(out, c->want, c->len) != 0)
      unmasked_wrong++;
  }
  assert(pads == 0xff);
  assert(unmasked_wrong > 0);
  assert(short_key_misses > 0);
}

// ============================================================================
// gf128_mul — GHASH GF(2^128) multiplication
// Test vectors from "The Galois/Counter Mode of Operation (GCM)"
// McGrew & Viega, and NIST SP 800-38D.
// ============================================================================

// Helper to parse hex string into byte array
static void hex_to_bytes(const char *hex, __u8 *out, int len) {
  for (int i = 0; i < len; i++) {
    unsigned int byte;
    sscanf(hex + 2 * i, "%02x", &byte);
    out[i] = (__u8)byte;
  }
}

static int bytes_equal(const __u8 *a, const __u8 *b, int len) {
  return memcmp(a, b, len) == 0;
}

static void print_hex(const char *label, const __u8 *data, int len) {
  printf("\n    %s: ", label);
  for (int i = 0; i < len; i++)
    printf("%02x", data[i]);
}

// The bit-serial GF(2^128) multiply (NIST SP 800-38D §6.3, Algorithm 1):
// the reference the GHASH engine's table multiply is checked against. Step i,
// for bit i of a (MSB-first: bit 0 is the MSB of byte 0): z ^= v if the bit
// is set, then v = v * x, a 1-bit right shift that folds the bit shifted out
// of v[15] back in as R = 0xe1 || 0^120. Start with z = 0 and v = b; after
// steps 0..127, z = a * b.
static void gf128_mul_step(const __u8 a[16], __u8 v[16], __u8 z[16], __u32 i) {
  __u8 mask = -(__u8)((a[i >> 3] >> (7 - (i & 7))) & 1);
  __u8 prev = 0;
  for (int j = 0; j < 16; j++) {
    __u8 cur = v[j];
    z[j] ^= cur & mask;
    v[j] = (cur >> 1) | (__u8)(prev << 7);
    prev = cur;
  }
  if (prev & 1)
    v[0] ^= 0xe1;
}

static void gf128_mul(const __u8 a[16], const __u8 b[16], __u8 result[16]) {
  __u8 v[16], z[16];
  memset(z, 0, 16);
  memcpy(v, b, 16);
  for (__u32 i = 0; i < 128; i++)
    gf128_mul_step(a, v, z, i);
  memcpy(result, z, 16);
}

static void test_gf128_mul_identity(void) {
  // Multiplying by the identity element (0x80, 0, ..., 0) should return
  // the other operand unchanged.
  __u8 identity[16] = {0x80};
  __u8 x[16];
  __u8 result[16];

  hex_to_bytes("0388dace60b6a392f328c2b971b2fe78", x, 16);
  gf128_mul(identity, x, result);
  assert(bytes_equal(result, x, 16));

  // Commutative: x * identity = identity * x
  gf128_mul(x, identity, result);
  assert(bytes_equal(result, x, 16));
}

static void test_gf128_mul_zero(void) {
  // Multiplying by zero gives zero.
  __u8 zero[16] = {0};
  __u8 x[16];
  __u8 result[16];

  hex_to_bytes("0388dace60b6a392f328c2b971b2fe78", x, 16);
  gf128_mul(zero, x, result);
  assert(bytes_equal(result, zero, 16));
}

static void test_gf128_mul_known_vector(void) {
  // Known test vector: H * H where H = AES_K(0^128).
  // From GCM spec test case 2: K = 0x00000...0, so H = AES(0, 0^128).
  // H = 66e94bd4ef8a2c3b884cfa59ca342b2e
  // H^2 should be a known value we can verify.
  __u8 h[16], h_squared[16], result[16];
  hex_to_bytes("66e94bd4ef8a2c3b884cfa59ca342b2e", h, 16);

  gf128_mul(h, h, result);

  // H^2 for this specific H (precomputed):
  // We verify by computing H * H * identity = H^2
  // and checking H^2 * H^{-1} = H (but we don't have inverse).
  // Instead verify: gf128_mul is commutative and associative
  // by checking H * H = H^2 and then H^2 * H = H * (H * H).
  memcpy(h_squared, result, 16);

  __u8 h_cubed_1[16], h_cubed_2[16];
  gf128_mul(h_squared, h, h_cubed_1);
  gf128_mul(h, h_squared, h_cubed_2);
  assert(bytes_equal(h_cubed_1, h_cubed_2, 16));
}

static void test_gf128_mul_gcm_vector(void) {
  // GCM spec test case 2 (K = 0, P = 0^128, IV = 0^96): X1 = C * H, and
  // GHASH = (X1 ^ len(A)||len(C)) * H, which is T ^ E(K, Y0). Checks the
  // reduction too, which the algebraic tests above can't tell apart.
  __u8 h[16], c[16], x1[16], ghash[16], result[16], ws_v[16], ws_z[16];
  hex_to_bytes("66e94bd4ef8a2c3b884cfa59ca342b2e", h, 16);
  hex_to_bytes("0388dace60b6a392f328c2b971b2fe78", c, 16);
  hex_to_bytes("5e2ec746917062882c85b0685353deb7", x1, 16);
  hex_to_bytes("f38cbb1ad69223dcc3457ae5b6b0f885", ghash, 16);

  gf128_mul(c, h, result);
  assert(bytes_equal(result, x1, 16));

  // The steps one by one.
  __builtin_memset(ws_z, 0, 16);
  __builtin_memcpy(ws_v, h, 16);
  __u8 a[16];
  __builtin_memcpy(a, x1, 16);
  a[15] ^= 0x80; // len(A) || len(C) = 0 || 128
  for (__u32 i = 0; i < 128; i++)
    gf128_mul_step(a, ws_v, ws_z, i);
  assert(bytes_equal(ws_z, ghash, 16));
}

static void test_gf128_mul_commutativity(void) {
  __u8 a[16], b[16], ab[16], ba[16];
  hex_to_bytes("0388dace60b6a392f328c2b971b2fe78", a, 16);
  hex_to_bytes("66e94bd4ef8a2c3b884cfa59ca342b2e", b, 16);

  gf128_mul(a, b, ab);
  gf128_mul(b, a, ba);
  assert(bytes_equal(ab, ba, 16));
}

static void test_is_aes_gcm(void) {
  assert(is_aes_gcm(KLOAK_CIPHER_AES_GCM) == 1);
  assert(is_aes_gcm(KLOAK_CIPHER_UNKNOWN) == 0);
  assert(is_aes_gcm(0) == 0);
  assert(is_aes_gcm(99) == 0);
}

// ============================================================================
// tls_record_hdr_kind / tls_appdata_reclen_match (tc_egress record selection)
// ============================================================================

static void test_tls_hdr_appdata(void) {
  const __u8 h[5] = {0x17, 0x03, 0x03, 0x00, 0x42};
  __u32 len = 0;
  assert(tls_record_hdr_kind(h, &len) == TLS_REC_APPDATA);
  assert(len == 0x42);
}

static void test_tls_hdr_appdata_too_short(void) {
  const __u8 h[5] = {0x17, 0x03, 0x03, 0x00, 16};
  __u32 len = 0;
  assert(tls_record_hdr_kind(h, &len) == TLS_REC_INVALID);
}

static void test_tls_hdr_ccs(void) {
  const __u8 ok[5] = {0x14, 0x03, 0x03, 0x00, 0x01};
  const __u8 bad[5] = {0x14, 0x03, 0x03, 0x00, 0x02};
  __u32 len = 0;
  assert(tls_record_hdr_kind(ok, &len) == TLS_REC_SKIPPABLE);
  assert(len == 1);
  assert(tls_record_hdr_kind(bad, &len) == TLS_REC_INVALID);
}

static void test_tls_hdr_handshake_and_alert(void) {
  const __u8 hs[5] = {0x16, 0x03, 0x01, 0x05, 0x9b};
  const __u8 alert[5] = {0x15, 0x03, 0x03, 0x00, 0x02};
  const __u8 hs_short[5] = {0x16, 0x03, 0x03, 0x00, 0x03};
  __u32 len = 0;
  assert(tls_record_hdr_kind(hs, &len) == TLS_REC_SKIPPABLE);
  assert(len == 0x59b);
  assert(tls_record_hdr_kind(alert, &len) == TLS_REC_SKIPPABLE);
  assert(tls_record_hdr_kind(hs_short, &len) == TLS_REC_INVALID);
}

static void test_tls_hdr_rejects_garbage(void) {
  const __u8 bad_type[5] = {0x42, 0x03, 0x03, 0x00, 0x42};
  const __u8 bad_major[5] = {0x17, 0x02, 0x03, 0x00, 0x42};
  const __u8 bad_minor[5] = {0x17, 0x03, 0x04, 0x00, 0x42};
  const __u8 too_long[5] = {0x17, 0x03, 0x03, 0x48, 0x01}; // 18433
  const __u8 max_len[5] = {0x17, 0x03, 0x03, 0x48, 0x00};  // 18432
  __u32 len = 0;
  assert(tls_record_hdr_kind(bad_type, &len) == TLS_REC_INVALID);
  assert(tls_record_hdr_kind(bad_major, &len) == TLS_REC_INVALID);
  assert(tls_record_hdr_kind(bad_minor, &len) == TLS_REC_INVALID);
  assert(tls_record_hdr_kind(too_long, &len) == TLS_REC_INVALID);
  assert(tls_record_hdr_kind(max_len, &len) == TLS_REC_APPDATA);
}

static void test_tls_reclen_match_known_nonce(void) {
  __u32 n = 0xAA;
  assert(tls_appdata_reclen_match(49 + 17, 49, 0, &n) == 1 && n == 0);
  assert(tls_appdata_reclen_match(49 + 24, 49, 0, &n) == 0);
  assert(tls_appdata_reclen_match(49 + 24, 49, 8, &n) == 1 && n == 8);
  assert(tls_appdata_reclen_match(49 + 17, 49, 8, &n) == 0);
}

static void test_tls_reclen_match_unknown_nonce(void) {
  __u32 n = 0xAA;
  assert(tls_appdata_reclen_match(49 + 17, 49, TLS_NONCE_UNKNOWN, &n) == 1 && n == 0);
  assert(tls_appdata_reclen_match(49 + 24, 49, TLS_NONCE_UNKNOWN, &n) == 1 && n == 8);
  // Encrypted TLS 1.3 Finished coalesced ahead of the write must not match.
  assert(tls_appdata_reclen_match(69, 49, TLS_NONCE_UNKNOWN, &n) == 0);
}

static void test_tls_reclen_match_zero_plaintext(void) {
  __u32 n = 0xAA;
  assert(tls_appdata_reclen_match(17, 0, TLS_NONCE_UNKNOWN, &n) == 0);
  assert(n == 0xAA);
}

static void test_tls_send_holds_first_record(void) {
  // OpenSSL's KeyUpdate (5 + 4 + 1 + 16 = 26..27 bytes) is never taken for
  // the first record of a write that holds a placeholder (>= 8 bytes).
  for (__u32 wl = 8; wl < 200; wl++)
    for (unsigned nl = 0; nl < 256; nl++)
      assert(!tls_send_holds_first_record(27, (__u8)nl, wl));
  // Exact bounds: TLS 1.2, TLS 1.3, unknown (TLS 1.3's, the smaller).
  assert(tls_send_holds_first_record(5 + 8 + 16 + 40, 8, 40));
  assert(!tls_send_holds_first_record(5 + 8 + 16 + 39, 8, 40));
  assert(tls_send_holds_first_record(5 + 1 + 16 + 40, 0, 40));
  assert(!tls_send_holds_first_record(5 + 1 + 16 + 39, 0, 40));
  assert(tls_send_holds_first_record(5 + 1 + 16 + 40, TLS_NONCE_UNKNOWN, 40));
  assert(!tls_send_holds_first_record(5 + 1 + 16 + 39, TLS_NONCE_UNKNOWN, 40));
  // A long write's first record needs only 64 plaintext bytes.
  assert(tls_send_holds_first_record(5 + 8 + 16 + 64, 8, 100000));
  assert(!tls_send_holds_first_record(5 + 8 + 16 + 63, 8, 100000));
  // The record a write of exactly its length makes always passes.
  for (__u32 wl = 1; wl <= 16384; wl++) {
    assert(tls_send_holds_first_record(5 + 8 + wl + 16, 8, wl));
    assert(tls_send_holds_first_record(5 + wl + 1 + 16, 0, wl));
  }
}

static void test_placeholder_tail_fill(void) {
  assert(placeholder_tail_fill(0x5a, 0) == 0x5a); // raw: the whole byte is the placeholder's
  assert(placeholder_tail_fill(0x50, 3) == 0x57);
  assert(placeholder_tail_fill(0x57, 3) == 0x57);
  // Two bytes that differ only in their pad bits fill to the same byte...
  for (unsigned pad = 0; pad < 8; pad++)
    for (unsigned a = 0; a < 256; a++)
      for (unsigned b = 0; b < 256; b++) {
        int same_code = ((a ^ b) & patch_tail_mask((__u8)pad)) == 0;
        // ...and only those.
        assert((placeholder_tail_fill((__u8)a, (__u8)pad) ==
                placeholder_tail_fill((__u8)b, (__u8)pad)) == same_code);
      }
}

static void test_store_chunk_differs(void) {
  _Alignas(8) __u8 a[SECRET_CHUNK_LEN], b[SECRET_CHUNK_LEN];
  for (int i = 0; i < SECRET_CHUNK_LEN; i++)
    a[i] = b[i] = (__u8)(i * 7 + 3);
  assert(!store_chunk_differs(a, b));
  for (int i = 0; i < SECRET_CHUNK_LEN; i++)
    for (int bit = 0; bit < 8; bit++) {
      b[i] ^= (__u8)(1 << bit);
      assert(store_chunk_differs(a, b));
      b[i] ^= (__u8)(1 << bit);
    }
  assert(!store_chunk_differs(a, b));
}

static void test_tc_entry_expired(void) {
  const __u64 t0 = 5000000000000ULL;
  assert(!tc_entry_expired(t0, t0, XOR_PENDING_TTL_NS));
  assert(!tc_entry_expired(t0 + XOR_PENDING_TTL_NS, t0, XOR_PENDING_TTL_NS));
  assert(tc_entry_expired(t0 + XOR_PENDING_TTL_NS + 1, t0, XOR_PENDING_TTL_NS));
  assert(!tc_entry_expired(t0 + XOR_PENDING_TTL_NS + 1, t0, XOR_PENDING_TTL_NS + 1));
  // An entry stamped after now (another CPU's clock read) is not expired.
  assert(!tc_entry_expired(t0, t0 + 10, XOR_PENDING_TTL_NS));
}

// ============================================================================
// AES (H recovery for BoringSSL)
// ============================================================================

// Standard FIPS-197 key expansion — only for the known-answer tests. The eBPF
// data plane never expands a key; it reads BoringSSL's persisted AES_KEY.rd_key
// (already expanded) and calls aes_block_encrypt directly.
static void aes_kat_expand(const __u8 *key, int nk, __u8 *rk, int nr) {
  static const __u8 rcon[] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
                              0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d};
  int total = 4 * (nr + 1);
  for (int i = 0; i < 4 * nk; i++) rk[i] = key[i];
  for (int i = nk; i < total; i++) {
    __u8 t[4] = {rk[4 * (i - 1) + 0], rk[4 * (i - 1) + 1],
                 rk[4 * (i - 1) + 2], rk[4 * (i - 1) + 3]};
    if (i % nk == 0) {
      __u8 tmp = t[0];
      t[0] = KLOAK_AES_SBOX[t[1]] ^ rcon[i / nk - 1];
      t[1] = KLOAK_AES_SBOX[t[2]];
      t[2] = KLOAK_AES_SBOX[t[3]];
      t[3] = KLOAK_AES_SBOX[tmp];
    } else if (nk > 6 && i % nk == 4) {
      for (int j = 0; j < 4; j++) t[j] = KLOAK_AES_SBOX[t[j]];
    }
    for (int j = 0; j < 4; j++) rk[4 * i + j] = rk[4 * (i - nk) + j] ^ t[j];
  }
}

static void test_aes128_fips197(void) {
  // FIPS-197 Appendix C.1: key 000102…0f, pt 00112233…ff.
  __u8 key[16], block[16], rk[176], want[16];
  for (int i = 0; i < 16; i++) {
    key[i] = (__u8)i;
    block[i] = (__u8)(i * 0x11); // plaintext, encrypted in place
  }
  hex_to_bytes("69c4e0d86a7b0430d8cdb78070b4c55a", want, 16);
  aes_kat_expand(key, 4, rk, 10);
  aes_block_encrypt(rk, 10, block);
  assert(bytes_equal(block, want, 16));
}

static void test_aes256_fips197(void) {
  // FIPS-197 Appendix C.3: key 000102…1f, pt 00112233…ff.
  __u8 key[32], block[16], rk[240], want[16];
  for (int i = 0; i < 32; i++) key[i] = (__u8)i;
  for (int i = 0; i < 16; i++) block[i] = (__u8)(i * 0x11);
  hex_to_bytes("8ea2b7ca516745bfeafc49904b496089", want, 16);
  aes_kat_expand(key, 8, rk, 14);
  aes_block_encrypt(rk, 14, block);
  assert(bytes_equal(block, want, 16));
}

static void test_aes_recover_h(void) {
  // H = AES_encrypt(0). For key 0102…10 BoringSSL yields this subkey (verified
  // empirically against a real BoringSSL AES-GCM context on amd64 + arm64).
  __u8 key[16], rk[176], h[16], want[16];
  for (int i = 0; i < 16; i++) key[i] = (__u8)(i + 1);
  hex_to_bytes("dbf184112eb9111659712bafcff2ab24", want, 16);
  aes_kat_expand(key, 4, rk, 10);
  assert(aes_recover_h(rk, 10, h) == 1);
  assert(bytes_equal(h, want, 16));
  // x86 AES-NI stores rounds as nr-1; both forms must work.
  assert(aes_recover_h(rk, 9, h) == 1);
  assert(bytes_equal(h, want, 16));
  // Invalid round counts are rejected (guards against a bogus offset read).
  assert(aes_recover_h(rk, 0, h) == 0);
}

// ============================================================================
// gf128_halve_to_h (OpenSSL AVX-512 HashKey_1 / Go H·2 → H)
// ============================================================================

// Literal transcription of ossl_aes_gcm_init_avx512's HashKey_1 precompute
// (crypto/modes/asm/aes-gcm-avx512.pl, OpenSSL 3.1+), starting from
// HashKey = AES_K(0):
//   vpshufb SHUF_MASK         → reverse all 16 bytes
//   vpsllq $1                 → shift each 64-bit lane left by one
//   vpsrlq $63 / vpslldq $8   → carry lane0's MSB into lane1's bit 0
//   vpsrldq $8 / TWOONE / POLY → XOR POLY when lane1's MSB (bit 127) was set
// The result is stored with vmovdqu64, so lane0/lane1 are the slot's
// little-endian low/high 8 bytes — exactly what the BPF probe read sees.
static void vaes_hkey1_forward(const __u8 h[16], __u64 *lo_out, __u64 *hi_out) {
  __u8 s[16];
  for (int i = 0; i < 16; i++)
    s[i] = h[15 - i];
  __u64 lo = 0, hi = 0;
  for (int i = 0; i < 8; i++) {
    lo |= (__u64)s[i] << (8 * i);
    hi |= (__u64)s[8 + i] << (8 * i);
  }
  __u64 carry_out = hi >> 63;
  hi = (hi << 1) | (lo >> 63);
  lo <<= 1;
  if (carry_out) {
    lo ^= 0x0000000000000001ULL;
    hi ^= 0xC200000000000000ULL;
  }
  *lo_out = lo;
  *hi_out = hi;
}

// want_reduced: 1/0 asserts which reduction branch the forward transform
// took (so each branch is provably covered); -1 skips the check.
static void check_hkey1_roundtrip(const __u8 h[16], int want_reduced) {
  __u64 lo, hi;
  __u8 got[16];
  vaes_hkey1_forward(h, &lo, &hi);
  if (want_reduced >= 0)
    assert((int)(lo & 1) == want_reduced);
  gf128_halve_to_h(lo, hi, got);
  if (!bytes_equal(got, h, 16)) {
    print_hex("want", h, 16);
    print_hex("got ", got, 16);
  }
  assert(bytes_equal(got, h, 16));
}

static void test_gf128_halve_to_h_aes_keys(void) {
  __u8 key[32], rk[240], h[16], want[16];

  // NIST GCM test cases 1/2: K = 0^128 → H = 66e94bd4… (MSB clear).
  memset(key, 0, sizeof(key));
  aes_kat_expand(key, 4, rk, 10);
  memset(h, 0, 16);
  aes_block_encrypt(rk, 10, h);
  hex_to_bytes("66e94bd4ef8a2c3b884cfa59ca342b2e", want, 16);
  assert(bytes_equal(h, want, 16));
  check_hkey1_roundtrip(h, 0);

  // K = 01..10 → H = dbf18411… (MSB set → POLY reduction branch).
  for (int i = 0; i < 16; i++)
    key[i] = (__u8)(i + 1);
  aes_kat_expand(key, 4, rk, 10);
  memset(h, 0, 16);
  aes_block_encrypt(rk, 10, h);
  hex_to_bytes("dbf184112eb9111659712bafcff2ab24", want, 16);
  assert(bytes_equal(h, want, 16));
  check_hkey1_roundtrip(h, 1);

  // AES-256, K = 00..1f.
  for (int i = 0; i < 32; i++)
    key[i] = (__u8)i;
  aes_kat_expand(key, 8, rk, 14);
  memset(h, 0, 16);
  aes_block_encrypt(rk, 14, h);
  check_hkey1_roundtrip(h, -1);
}

static void test_gf128_halve_to_h_edges(void) {
  static const char *const hs[] = {
      "80000000000000000000000000000000", // only the bit that triggers reduction
      "00000000000000000000000000000001",
      "00000000000000008000000000000000", // carry across the 64-bit lane boundary
      "00000000000000010000000000000000",
      "ffffffffffffffffffffffffffffffff",
      "7fffffffffffffffffffffffffffffff",
      "0123456789abcdeffedcba9876543210",
  };
  __u8 h[16];
  for (unsigned i = 0; i < sizeof(hs) / sizeof(hs[0]); i++) {
    hex_to_bytes(hs[i], h, 16);
    check_hkey1_roundtrip(h, h[0] >> 7);
  }
}

// ============================================================================
// GHASH engine: table multiply, span tag deltas
// ============================================================================

// xorshift64*: a fixed sequence, so a failure reproduces.
static __u64 rng_state = 0x9E3779B97F4A7C15ULL;
static __u64 rng64(void) {
  rng_state ^= rng_state >> 12;
  rng_state ^= rng_state << 25;
  rng_state ^= rng_state >> 27;
  return rng_state * 0x2545F4914F6CDD1DULL;
}

static void rng_bytes(__u8 *p, __u32 n) {
  for (__u32 i = 0; i < n; i++)
    p[i] = (__u8)(rng64() >> 56);
}

static struct gf128 rng_gf128(void) {
  struct gf128 v = {rng64(), rng64()};
  return v;
}

static int gf_eq(const struct gf128 *a, const struct gf128 *b) {
  return a->hi == b->hi && a->lo == b->lo;
}

static void gf_xor(struct gf128 *a, const struct gf128 *b) {
  a->hi ^= b->hi;
  a->lo ^= b->lo;
}

static void print_gf(const char *label, const struct gf128 *v) {
  printf("\n    %s: %016llx%016llx", label, (unsigned long long)v->hi,
         (unsigned long long)v->lo);
}

// The bit-serial multiply (gf128_mul, checked against the GCM spec's vectors
// above), on the engine's words.
static struct gf128 ref_mul(const struct gf128 *a, const struct gf128 *b) {
  __u8 ab[16], bb[16], rb[16];
  struct gf128 r;
  gf128_store(ab, a);
  gf128_store(bb, b);
  gf128_mul(ab, bb, rb);
  gf128_load(rb, &r);
  return r;
}

static __u64 rem4[16];

static struct gf128 table_mul(const struct gf128 *x, const struct gf128 *h) {
  struct gf128_table t;
  struct gf128 r = *x;
  gf128_table_init(&t, h);
  gf128_table_mul(&r, &t, rem4);
  return r;
}

static void test_gf128_words(void) {
  __u8 b[16], back[16];
  hex_to_bytes("66e94bd4ef8a2c3b884cfa59ca342b2e", b, 16);
  struct gf128 v;
  gf128_load(b, &v);
  assert(v.hi == 0x66e94bd4ef8a2c3bULL && v.lo == 0x884cfa59ca342b2eULL);
  gf128_store(back, &v);
  assert(bytes_equal(b, back, 16));

  // x * x^127 = x^128 = 1 + x + x^2 + x^7; x^0 * x = x.
  struct gf128 top = {0, 1}, one = {1ULL << 63, 0};
  gf128_mulx(&top);
  assert(top.hi == GF128_R && top.lo == 0);
  gf128_mulx(&one);
  assert(one.hi == 1ULL << 62 && one.lo == 0);
}

static void test_gf128_rem4(void) {
  // The reduction constants of the 4-bit method (Shoup; McGrew & Viega).
  static const __u64 want[16] = {0x0000, 0x1C20, 0x3840, 0x2460,
                                 0x7080, 0x6CA0, 0x48C0, 0x54E0,
                                 0xE100, 0xFD20, 0xD940, 0xC560,
                                 0x9180, 0x8DA0, 0xA9C0, 0xB5E0};
  for (int n = 0; n < 16; n++)
    assert(rem4[n] == want[n] << 48);
}

static void test_gf128_table_entries(void) {
  // m[n] = n * H, n read MSB-first: the bit-serial product of H and the
  // element whose first four coefficients are n's bits.
  struct gf128 h = rng_gf128();
  struct gf128_table t;
  gf128_table_init(&t, &h);
  for (__u64 n = 0; n < 16; n++) {
    struct gf128 e = {n << 60, 0};
    struct gf128 want = ref_mul(&e, &h);
    assert(gf_eq(&t.m[n], &want));
  }
}

static void check_table_mul(const struct gf128 *x, const struct gf128 *h) {
  struct gf128 want = ref_mul(x, h), got = table_mul(x, h);
  if (!gf_eq(&want, &got)) {
    print_gf("x   ", x);
    print_gf("h   ", h);
    print_gf("want", &want);
    print_gf("got ", &got);
  }
  assert(gf_eq(&want, &got));
}

static void test_gf128_table_mul(void) {
  // Edge elements: 0, 1, all ones, every single coefficient x^0 .. x^127,
  // and the GCM spec's H values; each against all of them.
  struct gf128 edge[136];
  int n = 0;
  edge[n++] = (struct gf128){0, 0};
  edge[n++] = (struct gf128){~0ULL, ~0ULL};
  for (int i = 0; i < 64; i++) {
    edge[n++] = (struct gf128){1ULL << (63 - i), 0};
    edge[n++] = (struct gf128){0, 1ULL << (63 - i)};
  }
  edge[n++] = (struct gf128){0x66e94bd4ef8a2c3bULL, 0x884cfa59ca342b2eULL};
  edge[n++] = (struct gf128){0xb83b533708bf535dULL, 0x0aa6e52980d53b78ULL};
  for (int i = 0; i < n; i++)
    for (int j = 0; j < n; j++)
      check_table_mul(&edge[i], &edge[j]);

  // Random elements, against the edges and against each other.
  for (int i = 0; i < 20000; i++) {
    struct gf128 x = rng_gf128(), h = rng_gf128();
    check_table_mul(&x, &h);
    check_table_mul(&x, &edge[i % n]);
    check_table_mul(&edge[i % n], &h);
  }

  // GCM spec test case 2: C * H = X1.
  struct gf128 h = {0x66e94bd4ef8a2c3bULL, 0x884cfa59ca342b2eULL};
  struct gf128 c = {0x0388dace60b6a392ULL, 0xf328c2b971b2fe78ULL};
  struct gf128 x1 = table_mul(&c, &h);
  assert(x1.hi == 0x5e2ec74691706288ULL && x1.lo == 0x2c85b0685353deb7ULL);
}

// x = x * y, as tc multiplies by an element without a cached table (a power
// of H): y's table built in scratch space (over whatever was there), then the
// two words of x, as tc's ghash_mul_iter runs them.
static void mul_by(struct gf128 *x, const struct gf128 *y,
                   struct gf128_table *scratch) {
  gf128_table_init(scratch, y);
  struct gf128 z = {0, 0};
  gf128_table_mul_word(&z, x->lo, scratch, rem4);
  gf128_table_mul_word(&z, x->hi, scratch, rem4);
  *x = z;
}

static void test_gf128_mul_by(void) {
  struct gf128_table scratch;
  memset(&scratch, 0x5A, sizeof(scratch));
  for (int i = 0; i < 2000; i++) {
    struct gf128 x = rng_gf128(), y = rng_gf128();
    struct gf128 want = ref_mul(&x, &y), got = x;
    mul_by(&got, &y, &scratch);
    assert(gf_eq(&want, &got));
    // Squaring, which builds the H^(2^i) powers: x and y the same element.
    want = ref_mul(&x, &x);
    got = x;
    mul_by(&got, &x, &scratch);
    assert(gf_eq(&want, &got));
  }
}

static void test_ghash_span_plan(void) {
  struct ghash_span s;
  // A 24-byte placeholder at offset 2 of a 26-byte ciphertext: blocks 0..1
  // of 2; the length block follows the last one.
  assert(ghash_span_plan(2, 24, 26, &s));
  assert(s.first == 0 && s.count == 2 && s.exp == 1);
  // One byte at the end of block 3 of 10 blocks: 6 blocks and the length
  // block after it.
  assert(ghash_span_plan(63, 1, 160, &s));
  assert(s.first == 3 && s.count == 1 && s.exp == 7);
  // A whole block, then the same byte count one byte later (two blocks).
  assert(ghash_span_plan(16, 16, 33, &s) && s.first == 1 && s.count == 1 && s.exp == 2);
  assert(ghash_span_plan(17, 16, 33, &s) && s.first == 1 && s.count == 2 && s.exp == 1);
  // The largest TLS 1.2 record (no AEAD record is longer): 1151 blocks, the
  // exponent of block 0 at most 1151, 11 bits.
  __u32 ct12 = TLS_MAX_RECORD_LEN - 8 - 16;
  assert(ghash_span_plan(0, 1, ct12, &s) && s.exp == (ct12 + 15) / 16);
  assert(s.exp < (1u << GHASH_POW_BITS));
  assert(ghash_span_plan(0, ct12, ct12, &s) && s.count == (ct12 + 15) / 16 && s.exp == 1);
  assert(ghash_span_plan(0, 1, GHASH_MAX_CT_BLOCKS * 16, &s) &&
         s.exp == GHASH_MAX_CT_BLOCKS);

  // Not hashable: empty, past the ciphertext (at its end, running over it,
  // offsets so large that sec_off + len wraps), too long a record.
  assert(!ghash_span_plan(2, 0, 26, &s));
  assert(!ghash_span_plan(26, 1, 26, &s));
  assert(!ghash_span_plan(3, 24, 26, &s));
  assert(!ghash_span_plan(0, 27, 26, &s));
  assert(!ghash_span_plan(0xFFFFFFF0u, 0x20, 26, &s));
  assert(!ghash_span_plan(2, 0xFFFFFFFFu, 26, &s));
  assert(!ghash_span_plan(0, 1, GHASH_MAX_CT_BLOCKS * 16 + 1, &s));
}

// The bytes of block b under a patch of len bytes at sec_off whose delta
// byte d is delta[d] (the engine's words).
static struct gf128 block_delta_ref(const __u8 *delta, __u32 b, __u32 sec_off,
                                    __u32 len) {
  __u8 out[16] = {0};
  for (__u32 i = 0; i < 16; i++) {
    __u64 pos = (__u64)(b & GHASH_MAX_CT_BLOCKS) * 16 + i;
    if (pos >= sec_off && pos < (__u64)sec_off + len)
      out[i] = delta[pos - sec_off];
  }
  struct gf128 v;
  gf128_load(out, &v);
  return v;
}

static void test_ghash_block_delta64(void) {
  __u8 xor_delta[ENGINE_WIN_LEN];
  for (int i = 0; i < ENGINE_WIN_LEN; i++)
    xor_delta[i] = (__u8)(i * 37 + 1); // no zero bytes, so a miss shows

  // The inline xor_delta window: every patch at every offset in the first
  // 400 bytes, against every block it can touch and its neighbours, and
  // blocks past 1023 (the old byte-wise gather's 10-bit mask) up to the
  // last one an 11-bit exponent covers, and past it (masked).
  for (__u32 len = 1; len <= ENGINE_WIN_LEN; len++) {
    for (__u32 sec_off = 0; sec_off < 400; sec_off++)
      for (__u32 b = 0; b < 35; b++) {
        struct gf128 want = block_delta_ref(xor_delta, b, sec_off, len), got;
        ghash_block_delta64(xor_delta, ENGINE_WIN_LEN - 1, 0, b, sec_off, len, &got);
        assert(gf_eq(&want, &got));
      }
    // And offsets so large that a 32-bit sec_off + len wraps.
    static const __u32 offs[] = {16352, 16367, 16368, 16383, 16384, 18400, 32750,
                                 0xFFFFFFFFu - ENGINE_WIN_LEN, 0xFFFFFFF0u,
                                 0xFFFFFFFFu};
    static const __u32 blocks[] = {0,    1,    1022, 1023, 1024,       1025,
                                   1150, 2046, 2047, 2048, 0xFFFFFFFFu};
    for (unsigned o = 0; o < sizeof(offs) / sizeof(offs[0]); o++)
      for (unsigned k = 0; k < sizeof(blocks) / sizeof(blocks[0]); k++) {
        struct gf128 want = block_delta_ref(xor_delta, blocks[k], offs[o], len), got;
        ghash_block_delta64(xor_delta, ENGINE_WIN_LEN - 1, 0, blocks[k], offs[o], len, &got);
        assert(gf_eq(&want, &got));
      }
  }
}

// The engine's H state, as tc's per-connection cache keeps it: H's table and
// H^(2^i) for i < GHASH_POW_BITS (squared as tc's ghash_square_iter does).
struct engine_key {
  struct gf128_table ht;
  struct gf128 pow[GHASH_POW_BITS];
};

static void engine_key_init(struct engine_key *k, const struct gf128 *h) {
  struct gf128_table scratch;
  gf128_table_init(&k->ht, h);
  k->pow[0] = *h;
  for (int i = 1; i < GHASH_POW_BITS; i++) {
    k->pow[i] = k->pow[i - 1];
    mul_by(&k->pow[i], &k->pow[i - 1], &scratch);
  }
}

// The tag delta of a patch, step by step as tc_ghash_update's callbacks run
// it: one Horner step per block of the span (ghash_horner_iter), one multiply
// per set exponent bit (ghash_pow_iter). delta is a window of win_mask + 1 bytes (see
// ghash_block_delta64). Returns 0 when ghash_span_plan refuses the patch.
static int engine_span_delta(const struct engine_key *k, const __u8 *delta,
                             __u32 win_mask, __u32 sec_off, __u32 len,
                             __u32 ct_len, struct gf128 *out) {
  struct ghash_span s;
  if (!ghash_span_plan(sec_off, len, ct_len, &s))
    return 0;
  struct gf128 acc = {0, 0};
  for (__u32 i = 0; i < s.count; i++) {
    struct gf128 d;
    ghash_block_delta64(delta, win_mask, 0, s.first + i, sec_off, len, &d);
    gf_xor(&acc, &d);
    gf128_table_mul(&acc, &k->ht, rem4);
  }
  struct gf128_table scratch;
  for (__u32 bit = 0; bit < GHASH_POW_BITS; bit++)
    if ((s.exp >> bit) & 1)
      mul_by(&acc, &k->pow[bit], &scratch);
  *out = acc;
  return 1;
}

// H^1 .. H^GHASH_MAX_CT_BLOCKS+1 by repeated bit-serial multiplication.
static struct gf128 ref_pow[GHASH_MAX_CT_BLOCKS + 2];

static void ref_pow_init(const struct gf128 *h) {
  ref_pow[0] = (struct gf128){1ULL << 63, 0};
  for (__u32 i = 1; i < GHASH_MAX_CT_BLOCKS + 2; i++)
    ref_pow[i] = ref_mul(&ref_pow[i - 1], h);
}

// The tag delta as the old tc code computed it: every block the patch
// touches times H^(n + 1 - b), each its own power.
static struct gf128 naive_span_delta(const __u8 *delta, __u32 sec_off,
                                     __u32 len, __u32 ct_len) {
  __u32 n = (ct_len + 15) / 16;
  struct gf128 sum = {0, 0};
  for (__u32 b = sec_off / 16; b <= (sec_off + len - 1) / 16; b++) {
    struct gf128 d = block_delta_ref(delta, b, sec_off, len);
    struct gf128 c = ref_mul(&d, &ref_pow[n + 1 - b]);
    gf_xor(&sum, &c);
  }
  return sum;
}

static __u8 span_delta_buf[32768];

static void check_span(const struct engine_key *k, __u32 sec_off, __u32 len,
                       __u32 ct_len) {
  struct gf128 want = naive_span_delta(span_delta_buf, sec_off, len, ct_len), got;
  assert(engine_span_delta(k, span_delta_buf, sizeof(span_delta_buf) - 1,
                           sec_off, len, ct_len, &got));
  if (!gf_eq(&want, &got)) {
    printf("\n    sec_off=%u len=%u ct_len=%u", sec_off, len, ct_len);
    print_gf("want", &want);
    print_gf("got ", &got);
  }
  assert(gf_eq(&want, &got));
}

static void test_ghash_span_vs_naive(void) {
  struct gf128 h = rng_gf128();
  struct engine_key k;
  engine_key_init(&k, &h);
  ref_pow_init(&h);
  for (int i = 1; i < GHASH_POW_BITS; i++)
    assert(gf_eq(&k.pow[i], &ref_pow[1u << i]));
  rng_bytes(span_delta_buf, sizeof(span_delta_buf));

  const __u32 ct13 = 16384 + 256;                 // largest TLS 1.3 ciphertext
  const __u32 ct12 = TLS_MAX_RECORD_LEN - 8 - 16; // largest TLS 1.2 one

  // Short patches: every alignment, every length up to 4 blocks, records
  // ending with the patch or later.
  for (__u32 a = 0; a < 16; a++)
    for (__u32 len = 1; len <= 64; len++)
      for (__u32 base = 0; base <= 48; base += 48) {
        __u32 off = base + a;
        static const __u32 extra[] = {0, 1, 17, 1000};
        for (unsigned e = 0; e < 4; e++)
          check_span(&k, off, len, off + len + extra[e]);
        check_span(&k, off, len, ct13);
      }

  // Long patches, up to a whole record, at every alignment.
  static const __u32 lens[] = {127,  128,  129,  255,  256,  257,   1000,
                               1024, 4095, 4096, 4097, 8191, 16383, 16384};
  for (unsigned l = 0; l < sizeof(lens) / sizeof(lens[0]); l++)
    for (__u32 a = 0; a < 16; a++) {
      __u32 len = lens[l], off = a;
      check_span(&k, off, len, off + len);
      check_span(&k, off, len, off + len + 15);
      check_span(&k, off, len, ct12);
      if (off + len <= ct13)
        check_span(&k, off, len, ct13);
      check_span(&k, ct12 - len - a, len, ct12); // ending a's bytes from the end
    }
  check_span(&k, 0, ct12, ct12);
  check_span(&k, 0, ct13, ct13);

  // Random patches in random records.
  for (int t = 0; t < 500; t++) {
    __u32 ct_len = 1 + rng64() % ct12;
    __u32 sec_off = rng64() % ct_len;
    __u32 len = 1 + rng64() % (ct_len - sec_off);
    if (t % 2)
      len = 1 + (len - 1) % 300; // placeholder-sized, more often
    check_span(&k, sec_off, len, ct_len);
  }
}

// GHASH(H, A, C) by the definition (NIST SP 800-38D §6.4), bit-serial.
static struct gf128 ref_ghash(const struct gf128 *h, const __u8 *a, __u32 alen,
                              const __u8 *c, __u32 clen) {
  struct gf128 x = {0, 0};
  const __u8 *parts[2] = {a, c};
  __u32 lens[2] = {alen, clen};
  for (int p = 0; p < 2; p++)
    for (__u32 i = 0; i < lens[p]; i += 16) {
      __u8 blk[16] = {0};
      memcpy(blk, parts[p] + i, lens[p] - i < 16 ? lens[p] - i : 16);
      struct gf128 v;
      gf128_load(blk, &v);
      gf_xor(&x, &v);
      x = ref_mul(&x, h);
    }
  struct gf128 l = {(__u64)alen * 8, (__u64)clen * 8};
  gf_xor(&x, &l);
  return ref_mul(&x, h);
}

static void test_ghash_span_vs_definition(void) {
  // The GCM spec's test cases 3 and 4: H, ciphertext, AAD and GHASH. The
  // engine computes GHASH itself as the tag delta of "patching" an all-zero
  // ciphertext into C (whose GHASH is the length block's L * H).
  __u8 hb[16], c[64], a[20], g3[16], g4[16];
  hex_to_bytes("b83b533708bf535d0aa6e52980d53b78", hb, 16);
  hex_to_bytes("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
               "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
               c, 64);
  hex_to_bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2", a, 20);
  hex_to_bytes("7f1b32b81b820d02614f8895ac1d4eac", g3, 16);
  hex_to_bytes("698e57f70e6ecc7fd9463b7260a9ae5f", g4, 16);
  struct gf128 h, want3, want4;
  gf128_load(hb, &h);
  gf128_load(g3, &want3);
  gf128_load(g4, &want4);
  struct gf128 r3 = ref_ghash(&h, NULL, 0, c, 64), r4 = ref_ghash(&h, a, 20, c, 60);
  assert(gf_eq(&r3, &want3) && gf_eq(&r4, &want4));

  struct engine_key k;
  engine_key_init(&k, &h);
  struct gf128 got3, got4;
  static __u8 win[ENGINE_WIN_LEN];
  memset(win, 0, sizeof(win));
  memcpy(win, c, 64);
  assert(engine_span_delta(&k, win, ENGINE_WIN_LEN - 1, 0, 64, 64, &got3));
  struct gf128 z3 = ref_ghash(&h, NULL, 0, (const __u8[64]){0}, 64);
  gf_xor(&got3, &z3);
  assert(gf_eq(&got3, &want3));
  assert(engine_span_delta(&k, win, ENGINE_WIN_LEN - 1, 0, 60, 60, &got4));
  struct gf128 z4 = ref_ghash(&h, a, 20, (const __u8[60]){0}, 60);
  gf_xor(&got4, &z4);
  assert(gf_eq(&got4, &want4));

  // Random records with a TLS 1.2 AAD (13 bytes): the tag delta of
  // patching C into C' is GHASH(A, C') ^ GHASH(A, C), up to the largest
  // record, one to four patches each (two of them may share a block).
  static __u8 ct[TLS_MAX_RECORD_LEN], patched[TLS_MAX_RECORD_LEN];
  static const __u32 sizes[] = {17, 100, 1500, 4096, 16384 + 256,
                                TLS_MAX_RECORD_LEN - 8 - 16};
  for (unsigned s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++)
    for (int t = 0; t < 4; t++) {
      __u32 ct_len = sizes[s];
      struct gf128 hk = rng_gf128();
      engine_key_init(&k, &hk);
      __u8 aad[13];
      rng_bytes(aad, 13);
      rng_bytes(ct, ct_len);
      memcpy(patched, ct, ct_len);
      struct gf128 sum = {0, 0};
      __u32 npatch = 1 + t, at = rng64() % 40;
      for (__u32 p = 0; p < npatch && at < ct_len; p++) {
        __u32 len = 1 + rng64() % ENGINE_WIN_LEN;
        if (len > ct_len - at)
          len = ct_len - at;
        __u8 d[ENGINE_WIN_LEN] = {0};
        rng_bytes(d, len);
        for (__u32 i = 0; i < len; i++)
          patched[at + i] ^= d[i];
        struct gf128 one;
        assert(engine_span_delta(&k, d, ENGINE_WIN_LEN - 1, at, len, ct_len, &one));
        gf_xor(&sum, &one);
        at += len + rng64() % (ct_len / 4 + 1); // 0: the next patch shares a block
      }
      struct gf128 before = ref_ghash(&hk, aad, 13, ct, ct_len);
      struct gf128 after = ref_ghash(&hk, aad, 13, patched, ct_len);
      gf_xor(&after, &before);
      assert(gf_eq(&sum, &after));
    }
}

static void test_ghash_span_vs_go_gcm(void) {
  // Tag deltas from Go's crypto/cipher GCM (AES-128 and AES-256, a random
  // 13-byte AAD): Seal(P) ^ Seal(P ^ delta at off), the tags only. Cases:
  // the tc fixture's shape, the largest TLS 1.3 ciphertext with a
  // placeholder at its start and a full-size one at its end, the largest
  // TLS 1.2 one, a patch across blocks 1023/1024, a mid-size record.
  static const struct {
    const char *h;
    __u32 ct_len, off;
    const char *delta, *want;
  } v[] = {
      {"25d5215d0dea6f003ad099040ce385eb", 26, 2, "6f140d24abc4c0b707c2057d6f8f32951ec04a6cf5ddc3b1",
       "7b17ad5063eeaaf9ca0b5f0bcece510c"},
      {"a27112340e58c1019a2a68230abab4fc", 16640, 3, "67b679734830791249e89293a065311132c0972ea1183e7d",
       "07002daf6e6db7566eb4e76c21e70db0"},
      {"89ff96f22532ac84f2d632e291075d9d", 16640, 16512,
       "6d13ed76b635bd10719db7178ff5ed13f391f7a4dd73f75b478d1e8256fb401c4fbc33bcf8810c5d4736dc9e1234f50c"
       "02cd5efc796179aee16ec80e63206c4e628d5f510f0dec4814f938e098245108117a64cb46d2aee0dd6525cdcbd530bf"
       "c9147b96225b4db88b76bdf43c68b3ab8ba1143a2d4685ccc0c0c5ebc64a9109",
       "784d0d8ecda2c178ff15f596c4f12505"},
      {"63d839b1721b2c13d9eb659955f3c50c", 18408, 1029,
       "ef6b04b80c787983bb7162bb2a3db7ee85d9aa62e47b11166d99f15af206e0a2f6716ac2e68bc5edfc22f20b68f0fa91"
       "c8763bf2690d9fdcfe6e3a79dd09c61a0c1f4a1c6215e56b4a48d77106",
       "5c77a53fa6952561005de00924ba8baf"},
      {"20920db436d539e7e65de4f45a78ac94", 18408, 16371,
       "c144a79cb46299cbbc5c725e37807c883e69cd5bcd1606f72e650226037ca538dd08db61d1251ac7",
       "807b465d4cdf4c2e169873c04411f668"},
      {"cb317e55fd37b4a6131af74e408f05b0", 4096, 17,
       "681b8dfc4593e37edb931d870715518506dcdd2dc298da2c40e0b48bb6e75a84abed74c15047a8046d2cae29659146c9"
       "7b7f6b5be32a27267f439ad9169541ef2e819f3aa2881c364c38bf387b2f1d23d97bb4c4791d892d7ce3c0f6f4b94918"
       "6c24676b496c3bbf995d71a9c4c72366bdbdc268c6047ee35d5d975ccd0c87a1",
       "d3b0fe8a774f303e43e6bf600e9c1944"},
  };
  for (unsigned i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
    __u8 hb[16], wb[16], d[ENGINE_WIN_LEN] = {0};
    __u32 len = strlen(v[i].delta) / 2;
    assert(len <= ENGINE_WIN_LEN);
    hex_to_bytes(v[i].h, hb, 16);
    hex_to_bytes(v[i].want, wb, 16);
    hex_to_bytes(v[i].delta, d, len);
    struct gf128 h, want, got;
    gf128_load(hb, &h);
    gf128_load(wb, &want);
    struct engine_key k;
    engine_key_init(&k, &h);
    assert(engine_span_delta(&k, d, ENGINE_WIN_LEN - 1, v[i].off, len, v[i].ct_len, &got));
    assert(gf_eq(&got, &want));
  }
}

// A secret store entry for the ring tests: its delta (0 past len, as sync
// writes it), and a chunk the store is missing (-1: none).
struct test_entry {
  __u8 delta[32768];
  __u32 len;
  int missing;
};

// The ring of two chunks as tc's engine keeps it (ghash_ring_ensure).
struct test_ring {
  __u8 win[GHASH_RING_LEN];
  __u32 chunk[2]; // chunk index + 1 held in each half, 0: none
  __u32 loads;
};

static int ring_ensure(struct test_ring *r, const struct test_entry *e, __u32 c) {
  __u32 slot = c & 1;
  if (r->chunk[slot] == c + 1)
    return 1;
  if ((int)c == e->missing || (c + 1) * SECRET_CHUNK_LEN > sizeof(e->delta))
    return 0;
  memcpy(r->win + slot * SECRET_CHUNK_LEN, e->delta + c * SECRET_CHUNK_LEN,
         SECRET_CHUNK_LEN);
  r->chunk[slot] = c + 1;
  r->loads++;
  return 1;
}

// Block b of a store-backed span, as tc's ghash_span_block reads it: the
// chunks of its first and last span bytes loaded, then the window read.
static int ring_block(struct test_ring *r, const struct test_entry *e,
                      __u32 ct_off, __u32 len, __u32 delta_off, __u32 b,
                      struct gf128 *out) {
  __u32 lo, hi;
  if (ghash_block_chunks(ct_off, len, delta_off, b, &lo, &hi) &&
      (!ring_ensure(r, e, lo) || !ring_ensure(r, e, hi)))
    return 0;
  ghash_block_delta64(r->win, GHASH_RING_LEN - 1, delta_off, b, ct_off, len, out);
  return 1;
}

static struct test_entry ring_entry;

// Every block of the span, read through a fresh ring, against the entry's
// bytes; each chunk of [delta_off, delta_off + len) loaded once, no other.
static void check_ring_span(__u32 ct_off, __u32 len, __u32 delta_off) {
  struct test_ring r;
  memset(&r, 0, sizeof(r));
  memset(r.win, 0xEE, sizeof(r.win));
  for (__u32 b = ct_off / 16; b <= (ct_off + len - 1) / 16; b++) {
    struct gf128 got;
    assert(ring_block(&r, &ring_entry, ct_off, len, delta_off, b, &got));
    struct gf128 want = block_delta_ref(ring_entry.delta + delta_off, b, ct_off, len);
    if (!gf_eq(&want, &got))
      printf("\n    ct_off=%u len=%u delta_off=%u block=%u", ct_off, len, delta_off, b);
    assert(gf_eq(&want, &got));
  }
  __u32 chunks = (delta_off + len - 1) / SECRET_CHUNK_LEN - delta_off / SECRET_CHUNK_LEN + 1;
  assert(r.loads == chunks);
}

static void test_ghash_block_chunks(void) {
  __u32 lo, hi;
  // A block before, inside, across the end of the span.
  assert(!ghash_block_chunks(32, 10, 0, 1, &lo, &hi));
  assert(ghash_block_chunks(32, 10, 0, 2, &lo, &hi) && lo == 0 && hi == 0);
  assert(!ghash_block_chunks(32, 10, 0, 3, &lo, &hi));
  // Delta bytes 250 .. 265 straddle chunks 0 and 1.
  assert(ghash_block_chunks(0, 100, 250, 0, &lo, &hi) && lo == 0 && hi == 1);
  // The first block of a span starting mid-block, deep in its entry.
  assert(ghash_block_chunks(7, 20, 1000, 0, &lo, &hi) && lo == 3 && hi == 3);
  assert(ghash_block_chunks(7, 20, 1010, 1, &lo, &hi) && lo == 3 && hi == 4); // 1019 .. 1029
  assert(ghash_block_chunks(7, 20, 1016, 1, &lo, &hi) && lo == 4 && hi == 4); // 1025 .. 1035
  // Blocks past the 11-bit mask wrap like ghash_block_delta64's.
  assert(ghash_block_chunks(0, 16, 0, GHASH_MAX_CT_BLOCKS + 1, &lo, &hi) && lo == 0);
}

static void test_ghash_ring_spans(void) {
  ring_entry.len = sizeof(ring_entry.delta) - SECRET_CHUNK_LEN;
  ring_entry.missing = -1;
  rng_bytes(ring_entry.delta, ring_entry.len);
  memset(ring_entry.delta + ring_entry.len, 0, sizeof(ring_entry.delta) - ring_entry.len);

  // Spans crossing chunk boundaries at every offset: delta_off around
  // them, every block alignment of ct_off, lengths around chunk sizes.
  static const __u32 doffs[] = {0, 1, 15, 16, 17, 100, 240, 241, 255, 256, 257, 511, 512, 1000};
  static const __u32 lens[] = {1, 2, 15, 16, 17, 31, 32, 33, 239, 240, 241,
                               255, 256, 257, 511, 512, 513, 1000};
  for (unsigned d = 0; d < sizeof(doffs) / sizeof(doffs[0]); d++)
    for (unsigned l = 0; l < sizeof(lens) / sizeof(lens[0]); l++)
      for (__u32 a = 0; a < 16; a++)
        for (__u32 base = 0; base <= 32; base += 32)
          check_ring_span(base + a, lens[l], doffs[d]);
  // Every delta_off in two chunks, for one length that crosses a boundary.
  for (__u32 doff = 0; doff < 2 * SECRET_CHUNK_LEN; doff++)
    for (__u32 a = 0; a < 16; a++)
      check_ring_span(a, 40, doff);
  // Long spans, up to a whole record.
  static const __u32 long_lens[] = {4096, 4097, 16384, 16384 + 256};
  for (unsigned l = 0; l < 4; l++)
    for (__u32 a = 0; a < 16; a += 5)
      check_ring_span(a, long_lens[l], 7 + a);

  // The last chunk partial: a span ending at its entry's end (bytes past
  // the entry's len are 0 in the store, and outside the span anyway).
  check_ring_span(3, ring_entry.len - 300, 300);

  // A missing chunk inside the span: every block before the one that needs
  // it reads, that one fails. Outside the span: nothing fails.
  for (int t = 0; t < 300; t++) {
    __u32 len = 1 + rng64() % 3000, doff = rng64() % 5000, ct_off = rng64() % 64;
    __u32 c0 = doff / SECRET_CHUNK_LEN, c1 = (doff + len - 1) / SECRET_CHUNK_LEN;
    ring_entry.missing = (int)(c0 + rng64() % (c1 - c0 + 1));
    struct test_ring r;
    memset(&r, 0, sizeof(r));
    int failed = 0;
    for (__u32 b = ct_off / 16; b <= (ct_off + len - 1) / 16 && !failed; b++) {
      struct gf128 got;
      __u32 lo, hi;
      assert(ghash_block_chunks(ct_off, len, doff, b, &lo, &hi));
      int needs = (int)lo == ring_entry.missing || (int)hi == ring_entry.missing;
      failed = !ring_block(&r, &ring_entry, ct_off, len, doff, b, &got);
      assert(failed == needs);
    }
    assert(failed);
    ring_entry.missing = (int)c1 + 1 + (int)(rng64() % 3); // after the span
    check_ring_span(ct_off, len, doff);
    if (c0 > 0) {
      ring_entry.missing = (int)c0 - 1; // before it
      check_ring_span(ct_off, len, doff);
    }
  }
  ring_entry.missing = -1;
}

// The tag delta of a store-backed span, as tc_ghash_stage computes it: the
// engine with the ring as its delta source. Returns 0 when refused (out of
// the ciphertext, or a chunk missing).
static int store_span_delta(const struct engine_key *k, const struct test_entry *e,
                            __u32 ct_off, __u32 len, __u32 delta_off,
                            __u32 ct_len, struct gf128 *out) {
  struct ghash_span s;
  if (!ghash_span_plan(ct_off, len, ct_len, &s))
    return 0;
  struct test_ring r;
  memset(&r, 0, sizeof(r));
  struct gf128 acc = {0, 0};
  for (__u32 i = 0; i < s.count; i++) {
    struct gf128 d;
    if (!ring_block(&r, e, ct_off, len, delta_off, s.first + i, &d))
      return 0;
    gf_xor(&acc, &d);
    gf128_table_mul(&acc, &k->ht, rem4);
  }
  struct gf128_table scratch;
  for (__u32 bit = 0; bit < GHASH_POW_BITS; bit++)
    if ((s.exp >> bit) & 1)
      mul_by(&acc, &k->pow[bit], &scratch);
  *out = acc;
  return 1;
}

static void test_ghash_store_spans_vs_definition(void) {
  // Up to four spans from different entries (the delta offsets of
  // placeholders continued from an earlier record or write) in records up
  // to the largest TLS 1.2 one: the XOR of the spans' tag deltas is
  // GHASH(A, C') ^ GHASH(A, C).
  static struct test_entry entries[4];
  for (int i = 0; i < 4; i++) {
    entries[i].len = sizeof(entries[i].delta) - SECRET_CHUNK_LEN;
    entries[i].missing = -1;
    rng_bytes(entries[i].delta, entries[i].len);
  }
  static __u8 ct[TLS_MAX_RECORD_LEN], patched[TLS_MAX_RECORD_LEN];
  static const __u32 sizes[] = {17, 300, 4096, 16384 + 256, TLS_MAX_RECORD_LEN - 8 - 16};
  for (unsigned sz = 0; sz < sizeof(sizes) / sizeof(sizes[0]); sz++)
    for (int t = 0; t < 6; t++) {
      __u32 ct_len = sizes[sz];
      struct gf128 h = rng_gf128();
      struct engine_key k;
      engine_key_init(&k, &h);
      __u8 aad[13];
      rng_bytes(aad, 13);
      rng_bytes(ct, ct_len);
      memcpy(patched, ct, ct_len);
      struct gf128 sum = {0, 0};
      __u32 at = rng64() % 20;
      for (int p = 0; p < 4 && at < ct_len; p++) {
        __u32 len = t < 3 ? 1 + rng64() % 600 : 1 + rng64() % (ct_len - at);
        if (len > ct_len - at)
          len = ct_len - at;
        __u32 doff = rng64() % 3000;
        const struct test_entry *e = &entries[p];
        for (__u32 i = 0; i < len; i++)
          patched[at + i] ^= e->delta[doff + i];
        struct gf128 one;
        assert(store_span_delta(&k, e, at, len, doff, ct_len, &one));
        gf_xor(&sum, &one);
        at += len + rng64() % 300; // 0: the next span shares a block
      }
      struct gf128 before = ref_ghash(&h, aad, 13, ct, ct_len);
      struct gf128 after = ref_ghash(&h, aad, 13, patched, ct_len);
      gf_xor(&after, &before);
      assert(gf_eq(&sum, &after));
    }
}

// ============================================================================
// main
// ============================================================================

// ============================================================================
// tls_parse_sni
// ============================================================================

#include "tls_sni_fixtures.h"

static __u32 parse_sni(const unsigned char *ch, __u32 len, char host[MAX_HOST_LEN],
                       __u32 *host_len) {
  // The BPF caller parses a TLS_SNI_BUF_LEN scratch copy; mirror that.
  static __u8 buf[TLS_SNI_BUF_LEN];
  memset(buf, 0, sizeof(buf));
  memcpy(buf, ch, len < sizeof(buf) ? len : sizeof(buf));
  memset(host, 0, MAX_HOST_LEN);
  return tls_parse_sni(buf, len, host, host_len);
}

static void assert_sni(const unsigned char *ch, __u32 len, const char *want) {
  char host[MAX_HOST_LEN];
  __u32 n = 0;
  assert(parse_sni(ch, len, host, &n) == SNI_STATUS_SEEN);
  assert(n == strlen(want));
  assert(memcmp(host, want, n) == 0);
  // Zero-padded, so hosts_match against a synced allowed_host works.
  for (__u32 i = n; i < MAX_HOST_LEN; i++)
    assert(host[i] == 0);
}

static void test_sni_go(void) { assert_sni(ch_go, sizeof(ch_go), "api.example.com"); }
static void test_sni_node(void) { assert_sni(ch_node, sizeof(ch_node), "api.example.com"); }
static void test_sni_bun(void) { assert_sni(ch_bun, sizeof(ch_bun), "api.example.com"); }

static void test_sni_lowercase_trailing_dot(void) {
  // Python sent "API.Example.com." verbatim.
  assert_sni(ch_py, sizeof(ch_py), "api.example.com");
}

static void test_sni_absent(void) {
  char host[MAX_HOST_LEN];
  __u32 n = 7;
  assert(parse_sni(ch_py_nosni, sizeof(ch_py_nosni), host, &n) == SNI_STATUS_ABSENT);
  assert(n == 0);
}

static void test_sni_truncated_real(void) {
  // A prefix of a real ClientHello is TRUNCATED until every extension header
  // (type + length) is inside it: an unseen header could be ECH. Only the
  // body of the last extension may be cut (Go's ~1.2 KB key_share ends the
  // list), since bodies other than server_name are skipped, not read.
  char host[MAX_HOST_LEN];
  __u32 n;
  int seen = 0;
  for (__u32 len = 0; len < sizeof(ch_go); len++) {
    __u32 st = parse_sni(ch_go, len, host, &n);
    if (st == SNI_STATUS_SEEN) {
      seen = 1;
      assert(n == 15 && memcmp(host, "api.example.com", 15) == 0);
      continue;
    }
    assert(!seen); // once every header is in, longer prefixes stay SEEN
    assert(st == SNI_STATUS_TRUNCATED || st == SNI_NOT_CLIENT_HELLO);
  }
}

static void test_sni_not_client_hello(void) {
  char host[MAX_HOST_LEN];
  __u32 n;
  unsigned char appdata[64] = {0x17, 0x03, 0x03, 0x00, 0x3b};
  assert(parse_sni(appdata, sizeof(appdata), host, &n) == SNI_NOT_CLIENT_HELLO);
  unsigned char server_hello[64] = {0x16, 0x03, 0x03, 0x00, 0x3b, 0x02};
  assert(parse_sni(server_hello, sizeof(server_hello), host, &n) == SNI_NOT_CLIENT_HELLO);
  unsigned char http[] = "GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
  assert(parse_sni(http, sizeof(http) - 1, host, &n) == SNI_NOT_CLIENT_HELLO);
}

// build_ch wraps an extensions block in a minimal ClientHello record.
static __u32 build_ch(unsigned char *out, const unsigned char *exts, __u32 exts_len) {
  __u32 body = 2 + 32 + 1 + 4 + 2 + 2 + exts_len; // version..compression + ext len
  __u32 o = 0;
  out[o++] = 0x16; out[o++] = 0x03; out[o++] = 0x01;
  out[o++] = (unsigned char)((body + 4) >> 8); out[o++] = (unsigned char)(body + 4);
  out[o++] = 0x01;
  out[o++] = 0; out[o++] = (unsigned char)(body >> 8); out[o++] = (unsigned char)body;
  out[o++] = 0x03; out[o++] = 0x03;
  memset(out + o, 0xAB, 32); o += 32;  // random
  out[o++] = 0;                        // session_id
  out[o++] = 0; out[o++] = 2; out[o++] = 0x13; out[o++] = 0x01; // one cipher suite
  out[o++] = 1; out[o++] = 0;          // null compression
  out[o++] = (unsigned char)(exts_len >> 8); out[o++] = (unsigned char)exts_len;
  memcpy(out + o, exts, exts_len);
  return o + exts_len;
}

// sni_ext appends a server_name extension with one host_name entry.
static __u32 sni_ext(unsigned char *out, const char *name, __u32 name_len) {
  __u32 o = 0;
  out[o++] = 0; out[o++] = 0;
  out[o++] = (unsigned char)((name_len + 5) >> 8); out[o++] = (unsigned char)(name_len + 5);
  out[o++] = (unsigned char)((name_len + 3) >> 8); out[o++] = (unsigned char)(name_len + 3);
  out[o++] = 0;
  out[o++] = (unsigned char)(name_len >> 8); out[o++] = (unsigned char)name_len;
  memcpy(out + o, name, name_len);
  return o + name_len;
}

static __u32 dummy_ext(unsigned char *out, __u32 type, __u32 len) {
  out[0] = (unsigned char)(type >> 8); out[1] = (unsigned char)type;
  out[2] = (unsigned char)(len >> 8); out[3] = (unsigned char)len;
  memset(out + 4, 0x5A, len);
  return 4 + len;
}

static void test_sni_synthetic(void) {
  unsigned char exts[256], ch[512];
  __u32 e = sni_ext(exts, "Svc.NS.svc.cluster.local", 24);
  __u32 len = build_ch(ch, exts, e);
  assert_sni(ch, len, "svc.ns.svc.cluster.local");
}

static void test_sni_ech_wins(void) {
  // ECH before or after a readable server_name: the outer SNI is not the
  // real host, refuse either way.
  unsigned char exts[256], ch[512];
  char host[MAX_HOST_LEN];
  __u32 n;
  __u32 e = sni_ext(exts, "api.example.com", 15);
  e += dummy_ext(exts + e, TLS_EXT_ECH, 32);
  __u32 len = build_ch(ch, exts, e);
  assert(parse_sni(ch, len, host, &n) == SNI_STATUS_ECH);

  e = dummy_ext(exts, TLS_EXT_ECH, 32);
  e += sni_ext(exts + e, "api.example.com", 15);
  len = build_ch(ch, exts, e);
  assert(parse_sni(ch, len, host, &n) == SNI_STATUS_ECH);
}

static void test_client_hello_random(void) {
  static __u8 buf[TLS_SNI_BUF_LEN];
  __u8 r[TLS_RANDOM_LEN];
  const unsigned char *chs[] = {ch_go, ch_node, ch_bun, ch_py};
  const __u32 lens[] = {sizeof(ch_go), sizeof(ch_node), sizeof(ch_bun), sizeof(ch_py)};
  for (int i = 0; i < 4; i++) {
    memset(buf, 0, sizeof(buf));
    memcpy(buf, chs[i], lens[i]);
    memset(r, 0, sizeof(r));
    assert(tls_client_hello_random(buf, lens[i], r) == 1);
    assert(memcmp(r, chs[i] + 11, TLS_RANDOM_LEN) == 0);
    // Cut before the random's last byte: not held.
    assert(tls_client_hello_random(buf, 42, r) == 0);
    assert(tls_client_hello_random(buf, 43, r) == 1);
  }
  // Not a ClientHello: a ServerHello (handshake type 2), application data.
  memcpy(buf, ch_go, sizeof(ch_go));
  buf[5] = 0x02;
  assert(tls_client_hello_random(buf, sizeof(ch_go), r) == 0);
  memcpy(buf, ch_go, sizeof(ch_go));
  buf[0] = 0x17;
  assert(tls_client_hello_random(buf, sizeof(ch_go), r) == 0);
  // A record or handshake message too short for the random.
  memcpy(buf, ch_go, sizeof(ch_go));
  buf[3] = 0;
  buf[4] = 37;
  assert(tls_client_hello_random(buf, sizeof(ch_go), r) == 0);
  memcpy(buf, ch_go, sizeof(ch_go));
  buf[6] = 0;
  buf[7] = 0;
  buf[8] = 33;
  assert(tls_client_hello_random(buf, sizeof(ch_go), r) == 0);
}

static void test_sni_rejects_bad_host_bytes(void) {
  unsigned char exts[256], ch[512];
  char host[MAX_HOST_LEN];
  __u32 n;
  // Embedded NUL would compare equal to a zero-padded "api.example.com".
  __u32 len = build_ch(ch, exts, sni_ext(exts, "api.example.com\0evil", 20));
  assert(parse_sni(ch, len, host, &n) == SNI_STATUS_MALFORMED);
  len = build_ch(ch, exts, sni_ext(exts, "api example.com", 15));
  assert(parse_sni(ch, len, host, &n) == SNI_STATUS_MALFORMED);
  // A lone "." strips to an empty host.
  len = build_ch(ch, exts, sni_ext(exts, ".", 1));
  assert(parse_sni(ch, len, host, &n) == SNI_STATUS_MALFORMED);
}

static void test_sni_too_long(void) {
  unsigned char exts[256], ch[512];
  char host[MAX_HOST_LEN], name[MAX_HOST_LEN];
  __u32 n;
  memset(name, 'a', sizeof(name));
  // MAX_HOST_LEN - 1 fits (sync rejects hosts >= MAX_HOST_LEN), MAX_HOST_LEN does not.
  __u32 len = build_ch(ch, exts, sni_ext(exts, name, MAX_HOST_LEN - 1));
  assert(parse_sni(ch, len, host, &n) == SNI_STATUS_SEEN && n == MAX_HOST_LEN - 1);
  len = build_ch(ch, exts, sni_ext(exts, name, MAX_HOST_LEN));
  assert(parse_sni(ch, len, host, &n) == SNI_STATUS_MALFORMED);
}

static void test_sni_duplicate_server_name(void) {
  unsigned char exts[256], ch[512];
  char host[MAX_HOST_LEN];
  __u32 n;
  __u32 e = sni_ext(exts, "api.example.com", 15);
  e += sni_ext(exts + e, "evil.example", 12);
  __u32 len = build_ch(ch, exts, e);
  assert(parse_sni(ch, len, host, &n) == SNI_STATUS_MALFORMED);
}

static void test_sni_lying_lengths(void) {
  unsigned char exts[256], ch[512];
  char host[MAX_HOST_LEN];
  __u32 n;
  __u32 e = sni_ext(exts, "api.example.com", 15);
  __u32 len = build_ch(ch, exts, e);

  unsigned char bad[512];
  // Extension length runs past the extensions block.
  memcpy(bad, ch, len);
  bad[len - e + 3] = 0xFF;
  assert(parse_sni(bad, len, host, &n) == SNI_STATUS_MALFORMED);
  // Host name length disagrees with the extension length.
  memcpy(bad, ch, len);
  bad[len - 15 - 1] = 14;
  assert(parse_sni(bad, len, host, &n) == SNI_STATUS_MALFORMED);
  // Handshake longer than its record.
  memcpy(bad, ch, len);
  bad[4] = (unsigned char)(bad[4] - 1);
  assert(parse_sni(bad, len, host, &n) == SNI_STATUS_MALFORMED);
  // Extensions block shorter than the handshake says.
  memcpy(bad, ch, len);
  bad[len - e - 1] = (unsigned char)(bad[len - e - 1] - 1);
  assert(parse_sni(bad, len, host, &n) == SNI_STATUS_MALFORMED);
}

static void test_sni_too_many_extensions(void) {
  unsigned char exts[512], ch[1024];
  char host[MAX_HOST_LEN];
  __u32 n;
  __u32 e = 0;
  for (int i = 0; i < TLS_SNI_MAX_EXTS; i++)
    e += dummy_ext(exts + e, 0x1000 + (__u32)i, 0);
  e += sni_ext(exts + e, "api.example.com", 15);
  __u32 len = build_ch(ch, exts, e);
  // server_name sits past the walk limit: not trusted.
  assert(parse_sni(ch, len, host, &n) == SNI_STATUS_MALFORMED);
}

static void test_sni_past_copy_buffer(void) {
  // server_name after TLS_SNI_BUF_LEN bytes of padding: TRUNCATED.
  static unsigned char exts[TLS_SNI_BUF_LEN + 64], ch[TLS_SNI_BUF_LEN + 192];
  char host[MAX_HOST_LEN];
  __u32 n;
  __u32 e = dummy_ext(exts, 0x0015, TLS_SNI_BUF_LEN); // padding extension
  e += sni_ext(exts + e, "api.example.com", 15);
  __u32 len = build_ch(ch, exts, e);
  assert(len > TLS_SNI_BUF_LEN);
  assert(parse_sni(ch, len, host, &n) == SNI_STATUS_TRUNCATED);
}

// ============================================================================
// DNS answer walks (dns_parse_question, dns_scan_addr_records)
// ============================================================================

struct dns_msg {
  __u8 b[MAX_DNS_PKT];
  __u32 len;
};

static void dm_u8(struct dns_msg *m, __u8 v) {
  assert(m->len < MAX_DNS_PKT);
  m->b[m->len++] = v;
}

static void dm_u16(struct dns_msg *m, __u16 v) {
  dm_u8(m, (__u8)(v >> 8));
  dm_u8(m, (__u8)v);
}

static void dm_u32(struct dns_msg *m, __u32 v) {
  dm_u16(m, (__u16)(v >> 16));
  dm_u16(m, (__u16)v);
}

// dm_name writes a dotted name as uncompressed labels.
static void dm_name(struct dns_msg *m, const char *name) {
  while (*name) {
    const char *dot = strchr(name, '.');
    __u32 n = dot ? (__u32)(dot - name) : (__u32)strlen(name);
    dm_u8(m, (__u8)n);
    for (__u32 i = 0; i < n; i++)
      dm_u8(m, (__u8)name[i]);
    name += n;
    if (*name == '.')
      name++;
  }
  dm_u8(m, 0);
}

static void dm_ptr(struct dns_msg *m, __u16 off) { dm_u16(m, 0xC000 | off); }

// dm_response starts a NOERROR response (QR, RD, RA) with one question.
static void dm_response(struct dns_msg *m, const char *qname, __u16 qtype,
                        __u16 ancount) {
  memset(m, 0, sizeof(*m));
  dm_u16(m, 0x1234); // ID
  dm_u16(m, 0x8180); // flags
  dm_u16(m, 1);      // QDCOUNT
  dm_u16(m, ancount);
  dm_u16(m, 0); // NSCOUNT
  dm_u16(m, 0); // ARCOUNT
  dm_name(m, qname);
  dm_u16(m, qtype);
  dm_u16(m, DNS_CLASS_IN);
}

// dm_rr writes a record's fixed part and rdata; the owner name comes first.
static void dm_rr(struct dns_msg *m, __u16 type, __u32 ttl, const __u8 *rdata,
                  __u16 rdlen) {
  dm_u16(m, type);
  dm_u16(m, DNS_CLASS_IN);
  dm_u32(m, ttl);
  dm_u16(m, rdlen);
  for (__u16 i = 0; i < rdlen; i++)
    dm_u8(m, rdata[i]);
}

static void dm_a(struct dns_msg *m, __u32 ttl, __u8 a, __u8 b, __u8 c, __u8 d) {
  __u8 ip[4] = {a, b, c, d};
  dm_rr(m, DNS_TYPE_A, ttl, ip, 4);
}

// dm_aaaa writes an AAAA record for 2001:db8::<last>.
static void dm_aaaa(struct dns_msg *m, __u32 ttl, __u8 last) {
  __u8 ip[16] = {0x20, 0x01, 0x0d, 0xb8};
  ip[15] = last;
  dm_rr(m, DNS_TYPE_AAAA, ttl, ip, 16);
}

static __u32 dns_question(const struct dns_msg *m, struct dns_question *q) {
  memset(q, 0, sizeof(*q));
  return dns_parse_question(m->b, m->len, q);
}

static __u32 dns_answers(const struct dns_msg *m, struct dns_answers *a) {
  struct dns_question q;
  assert(dns_question(m, &q) == DNS_SCAN_OK);
  memset(a, 0, sizeof(*a));
  return dns_scan_addr_records(m->b, m->len, q.answers_off, q.ancount, q.qtype, a);
}

static void test_dns_question_basic(void) {
  struct dns_msg m;
  dm_response(&m, "API.Example.COM", DNS_TYPE_A, 1);
  __u32 answers = m.len;
  dm_ptr(&m, 12);
  dm_a(&m, 30, 10, 0, 0, 1);

  struct dns_question q;
  assert(dns_question(&m, &q) == DNS_SCAN_OK);
  assert(q.qname_len == 15);
  assert(memcmp(q.qname, "api.example.com", 16) == 0); // zero-padded
  assert(q.qtype == DNS_TYPE_A);
  assert(q.ancount == 1);
  assert(q.answers_off == answers);

  dm_response(&m, "api.example.com", DNS_TYPE_AAAA, 1);
  assert(dns_question(&m, &q) == DNS_SCAN_OK);
  assert(q.qtype == DNS_TYPE_AAAA);
}

static void test_dns_question_not_an_answer(void) {
  struct dns_msg m;
  struct dns_question q;
  struct {
    __u8 byte, value;
  } cases[] = {
      {2, 0x01}, // a query (QR = 0)
      {2, 0x83}, // truncated (TC = 1)
      {2, 0x89}, // opcode 1 (IQUERY)
      {3, 0x83}, // NXDOMAIN
      {5, 2},    // two questions
      {7, 0},    // no answers
  };
  for (__u32 i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    dm_response(&m, "api.example.com", DNS_TYPE_A, 1);
    dm_ptr(&m, 12);
    dm_a(&m, 30, 10, 0, 0, 1);
    m.b[cases[i].byte] = cases[i].value;
    assert(dns_question(&m, &q) == DNS_SCAN_NOT_ANSWER);
  }
  // Shorter than a header, cut inside the name, cut before QTYPE/QCLASS.
  dm_response(&m, "api.example.com", DNS_TYPE_A, 1);
  assert(dns_parse_question(m.b, 11, &q) == DNS_SCAN_NOT_ANSWER);
  memset(&q, 0, sizeof(q));
  assert(dns_parse_question(m.b, 20, &q) == DNS_SCAN_NOT_ANSWER);
  memset(&q, 0, sizeof(q));
  assert(dns_parse_question(m.b, m.len - 1, &q) == DNS_SCAN_NOT_ANSWER);
}

static void test_dns_question_bad_names(void) {
  struct dns_msg m;
  struct dns_question q;
  const char *bad[] = {
      "a b.example.com",  // space
      "ex\x01mple.com",   // control byte
      "",                 // root
  };
  for (__u32 i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    dm_response(&m, bad[i], DNS_TYPE_A, 1);
    assert(dns_question(&m, &q) == DNS_SCAN_BAD_NAME);
  }

  // A '.' inside a label (escaped dot) must not read as a label boundary.
  dm_response(&m, "x", DNS_TYPE_A, 1);
  m.len = 12;
  dm_u8(&m, 3);
  dm_u8(&m, 'a');
  dm_u8(&m, '.');
  dm_u8(&m, 'b');
  dm_u8(&m, 0);
  dm_u16(&m, DNS_TYPE_A);
  dm_u16(&m, DNS_CLASS_IN);
  assert(dns_question(&m, &q) == DNS_SCAN_BAD_NAME);

  // A compression pointer in the question.
  dm_response(&m, "x", DNS_TYPE_A, 1);
  m.len = 12;
  dm_ptr(&m, 12);
  dm_u16(&m, DNS_TYPE_A);
  dm_u16(&m, DNS_CLASS_IN);
  assert(dns_question(&m, &q) == DNS_SCAN_BAD_NAME);
}

static void test_dns_question_name_length(void) {
  // 63 bytes, the longest host kloak watches: accepted.
  char name[80];
  memset(name, 'a', sizeof(name));
  memcpy(name + 59, ".com", 5); // 59 + 4 = 63 bytes, NUL included above
  assert(strlen(name) == 63);
  struct dns_msg m;
  struct dns_question q;
  dm_response(&m, name, DNS_TYPE_A, 1);
  assert(dns_question(&m, &q) == DNS_SCAN_OK);
  assert(q.qname_len == 63 && q.qname[63] == 0);
  assert(memcmp(q.qname, name, 63) == 0);

  // 64 bytes: refused, it could never match.
  memset(name, 'a', sizeof(name));
  memcpy(name + 60, ".com", 5);
  dm_response(&m, name, DNS_TYPE_A, 1);
  assert(dns_question(&m, &q) == DNS_SCAN_BAD_NAME);
}

static void test_dns_answers_cname_chain(void) {
  struct dns_msg m;
  dm_response(&m, "api.example.com", DNS_TYPE_A, 3);
  // api.example.com CNAME edge.example.net
  __u32 cname_owner = m.len;
  dm_ptr(&m, 12);
  struct dns_msg target = {0};
  dm_name(&target, "edge.example.net");
  dm_rr(&m, 5, 300, target.b, (__u16)target.len);
  __u32 cname_target = cname_owner + 2 + 10;
  // edge.example.net A 192.0.2.10 / 192.0.2.11 (owner: pointer to the target)
  dm_ptr(&m, (__u16)cname_target);
  dm_a(&m, 60, 192, 0, 2, 10);
  __u32 second = m.len;
  dm_ptr(&m, (__u16)cname_target);
  dm_a(&m, 61, 192, 0, 2, 11);

  struct dns_answers a;
  assert(dns_answers(&m, &a) == DNS_SCAN_OK);
  assert(a.n_recs == 2);
  assert(a.recs[0].ttl == 60 && a.recs[1].ttl == 61);
  assert(a.recs[1].off == second + 2 + 10);
  assert(memcmp(a.recs[1].ip, "\xc0\x00\x02\x0b", 4) == 0);
  assert(memcmp(m.b + a.recs[0].off, "\xc0\x00\x02\x0a", 4) == 0);
}

static void test_dns_answers_uncompressed_and_aaaa(void) {
  struct dns_msg m;
  dm_response(&m, "api.example.com", DNS_TYPE_A, 3);
  dm_name(&m, "api.example.com"); // uncompressed owner
  dm_a(&m, 5, 198, 51, 100, 7);
  dm_ptr(&m, 12);
  dm_aaaa(&m, 5, 1); // AAAA in the answer to an A question: not listed
  dm_ptr(&m, 12);
  dm_a(&m, 5, 198, 51, 100, 8);

  struct dns_answers a;
  assert(dns_answers(&m, &a) == DNS_SCAN_OK);
  assert(a.n_recs == 2);
  assert(a.recs[0].ip[3] == 7 && a.recs[1].ip[3] == 8);
  // Only the 4 bytes of an A record's address are set.
  for (__u32 i = 4; i < 16; i++)
    assert(a.recs[0].ip[i] == 0);
}

static void test_dns_answers_aaaa(void) {
  // The answer to an AAAA question lists its AAAA records, behind a CNAME,
  // and skips any A record.
  struct dns_msg m;
  dm_response(&m, "api.example.com", DNS_TYPE_AAAA, 4);
  __u32 cname_owner = m.len;
  dm_ptr(&m, 12);
  struct dns_msg target = {0};
  dm_name(&target, "edge.example.net");
  dm_rr(&m, 5, 300, target.b, (__u16)target.len);
  __u32 cname_target = cname_owner + 2 + 10;
  dm_ptr(&m, (__u16)cname_target);
  dm_aaaa(&m, 60, 0x10);
  dm_ptr(&m, (__u16)cname_target);
  dm_a(&m, 60, 192, 0, 2, 10);
  __u32 second = m.len;
  dm_ptr(&m, (__u16)cname_target);
  dm_aaaa(&m, 61, 0x11);

  struct dns_answers a;
  assert(dns_answers(&m, &a) == DNS_SCAN_OK);
  assert(a.n_recs == 2);
  assert(a.recs[0].ttl == 60 && a.recs[1].ttl == 61);
  assert(a.recs[1].off == second + 2 + 10);
  const __u8 want[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11};
  assert(memcmp(a.recs[1].ip, want, 16) == 0);
  assert(memcmp(m.b + a.recs[1].off, want, 16) == 0);

  // An AAAA record that is not 16 bytes long.
  dm_response(&m, "api.example.com", DNS_TYPE_AAAA, 1);
  dm_ptr(&m, 12);
  __u8 four[4] = {1, 2, 3, 4};
  dm_rr(&m, DNS_TYPE_AAAA, 5, four, 4);
  assert(dns_answers(&m, &a) == DNS_SCAN_MALFORMED);

  // Another question type: nothing is listed.
  dm_response(&m, "api.example.com", 16 /* TXT */, 1);
  dm_ptr(&m, 12);
  dm_a(&m, 5, 192, 0, 2, 10);
  assert(dns_answers(&m, &a) == DNS_SCAN_OK);
  assert(a.n_recs == 0 && a.rr_len == 0);
}

static void test_dns_answers_limits(void) {
  struct dns_msg m;
  struct dns_answers a;
  // DNS_MAX_ADDR_RECORDS records fit, one more leaves the answer unchanged.
  for (__u32 count = DNS_MAX_ADDR_RECORDS; count <= DNS_MAX_ADDR_RECORDS + 1; count++) {
    dm_response(&m, "api.example.com", DNS_TYPE_A, (__u16)count);
    for (__u32 i = 0; i < count; i++) {
      dm_ptr(&m, 12);
      dm_a(&m, 5, 10, 0, 0, (__u8)i);
    }
    __u32 want = count == DNS_MAX_ADDR_RECORDS ? DNS_SCAN_OK : DNS_SCAN_INCOMPLETE;
    assert(dns_answers(&m, &a) == want);
  }

  // Fewer records than ancount, or the last one cut short.
  dm_response(&m, "api.example.com", DNS_TYPE_A, 3);
  dm_ptr(&m, 12);
  dm_a(&m, 5, 10, 0, 0, 1);
  dm_ptr(&m, 12);
  dm_a(&m, 5, 10, 0, 0, 2);
  assert(dns_answers(&m, &a) == DNS_SCAN_INCOMPLETE);
  m.b[7] = 2;
  m.len -= 1;
  assert(dns_answers(&m, &a) == DNS_SCAN_INCOMPLETE);

  // An A record that is not 4 bytes long.
  dm_response(&m, "api.example.com", DNS_TYPE_A, 1);
  dm_ptr(&m, 12);
  __u8 five[5] = {1, 2, 3, 4, 5};
  dm_rr(&m, DNS_TYPE_A, 5, five, 5);
  assert(dns_answers(&m, &a) == DNS_SCAN_MALFORMED);

  // A reserved label type in an owner name.
  dm_response(&m, "api.example.com", DNS_TYPE_A, 1);
  dm_u8(&m, 0x80);
  dm_a(&m, 5, 10, 0, 0, 1);
  assert(dns_answers(&m, &a) == DNS_SCAN_MALFORMED);
}

// Ones' complement helpers mirroring the kernel's csum_replace4.
static __u16 oc_add(__u16 a, __u16 b) {
  __u32 s = (__u32)a + b;
  return (__u16)((s & 0xFFFF) + (s >> 16));
}

static __u16 oc_sum(const __u8 *b, __u32 len) {
  __u16 s = 0;
  for (__u32 i = 0; i + 1 < len; i += 2)
    s = oc_add(s, (__u16)((b[i] << 8) | b[i + 1]));
  if (len & 1)
    s = oc_add(s, (__u16)(b[len - 1] << 8));
  return s;
}

static __u16 csum_replace4(__u16 check, __u32 from, __u32 to) {
  __u8 f[4], t[4];
  memcpy(f, &from, 4);
  memcpy(t, &to, 4);
  __u16 fs = oc_add((__u16)((f[0] << 8) | f[1]), (__u16)((f[2] << 8) | f[3]));
  __u16 ts = oc_add((__u16)((t[0] << 8) | t[1]), (__u16)((t[2] << 8) | t[3]));
  return (__u16)~oc_add(oc_add((__u16)~check, (__u16)~fs), ts);
}

static void test_csum_odd_bytes(void) {
  __u32 v;
  memcpy(&v, "\x01\x02\x03\x04", 4);
  __u32 w = csum_odd_bytes(v);
  assert(memcmp(&w, "\x02\x01\x04\x03", 4) == 0);

  // Updating the checksum for a 4-byte change at every offset of a buffer
  // matches recomputing it, with csum_odd_bytes at odd offsets.
  __u8 buf[40];
  for (__u32 i = 0; i < sizeof(buf); i++)
    buf[i] = (__u8)(i * 37 + 11);
  for (__u32 off = 0; off + 4 <= sizeof(buf); off++) {
    __u8 b[40];
    memcpy(b, buf, sizeof(b));
    __u16 check = (__u16)~oc_sum(b, sizeof(b));
    __u32 from, to;
    memcpy(&from, b + off, 4);
    memcpy(&to, "\xc6\x12\x00\x05", 4); // 198.18.0.5
    memcpy(b + off, &to, 4);
    if (off & 1) {
      from = csum_odd_bytes(from);
      to = csum_odd_bytes(to);
    }
    __u16 updated = csum_replace4(check, from, to);
    __u16 want = (__u16)~oc_sum(b, sizeof(b));
    // 0x0000 and 0xFFFF are the same ones' complement value.
    assert((updated == 0xFFFF ? 0 : updated) == (want == 0xFFFF ? 0 : want));
  }
}

// v4 returns a.b.c.d IPv4-mapped; v6 returns 2001:db8::<last>.
static const __u8 *v4(__u8 *out, __u8 a, __u8 b, __u8 c, __u8 d) {
  memset(out, 0, 16);
  out[10] = out[11] = 0xff;
  out[12] = a;
  out[13] = b;
  out[14] = c;
  out[15] = d;
  return out;
}

static const __u8 *v6(__u8 *out, __u8 last) {
  memset(out, 0, 16);
  out[0] = 0x20;
  out[1] = 0x01;
  out[2] = 0x0d;
  out[3] = 0xb8;
  out[15] = last;
  return out;
}

static void test_vip_addr(void) {
  __u8 b[16], c[16];
  assert(vip_addr_eq(v6(b, 1), v6(c, 1)));
  assert(!vip_addr_eq(v6(b, 1), v6(c, 2)));
  v6(c, 1);
  c[0] ^= 0x80; // first byte differs
  assert(!vip_addr_eq(v6(b, 1), c));
  assert(!vip_addr_eq(v4(b, 0, 0, 0, 1), v6(c, 1)));
  assert(vip_addr_v4mapped(v4(b, 10, 0, 0, 1)));
  assert(!vip_addr_v4mapped(v6(b, 1)));
  memset(b, 0, 16);
  assert(!vip_addr_v4mapped(b) && vip_addr_unspecified(b)); // ::
  assert(vip_addr_unspecified(v4(b, 0, 0, 0, 0)));         // 0.0.0.0
  assert(!vip_addr_unspecified(v4(b, 0, 0, 0, 1)));
  assert(!vip_addr_unspecified(v6(b, 0)));                 // 2001:db8::
  memset(b, 0, 16);
  b[15] = 1;
  assert(!vip_addr_unspecified(b)); // ::1
  memset(b, 0, 16);
  b[10] = 0xff;
  assert(!vip_addr_unspecified(b) && !vip_addr_v4mapped(b)); // ::ff00:0:0

  // 2001:2::/48.
  const __u8 net[16] = {0x20, 0x01, 0x00, 0x02};
  const __u8 mask[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  __u8 in[16] = {0x20, 0x01, 0x00, 0x02, 0, 0, 0xab, 0xcd};
  in[15] = 9;
  assert(vip_in_prefix6(net, mask, in));
  in[5] = 1; // 2001:2:1::/48
  assert(!vip_in_prefix6(net, mask, in));
  assert(!vip_in_prefix6(net, mask, v4(b, 198, 18, 0, 5)));
  // No IPv6 range: nothing is in it, not even ::.
  const __u8 zero[16] = {0};
  assert(!vip_in_prefix6(zero, zero, zero));
  // A /52: the mask's partial byte counts.
  const __u8 mask52[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf0};
  in[5] = 0;
  in[6] = 0x0f;
  assert(vip_in_prefix6(net, mask52, in));
  in[6] = 0x10;
  assert(!vip_in_prefix6(net, mask52, in));
}

static void test_vip_upstream_record(void) {
  struct vip_upstream_val v;
  memset(&v, 0, sizeof(v));
  __u8 a[16], b[16], c[16], d[16], e[16], zero[16];
  v4(a, 10, 0, 0, 1);
  v4(b, 10, 0, 0, 2);
  v4(c, 10, 0, 0, 3);
  v4(d, 10, 0, 0, 4);
  v4(e, 10, 0, 0, 5);
  v4(zero, 0, 0, 0, 0);

  vip_upstream_record(&v, a, 100);
  assert(memcmp(v.slot[0].ip, a, 16) == 0 && v.slot[0].expires_at == 100);
  // Same address: the later expiry wins, an earlier one doesn't shorten it.
  vip_upstream_record(&v, a, 200);
  vip_upstream_record(&v, a, 150);
  assert(v.slot[0].expires_at == 200 && v.slot[1].expires_at == 0);
  // Unspecified addresses are not recorded.
  vip_upstream_record(&v, zero, 999);
  memset(zero, 0, 16);
  vip_upstream_record(&v, zero, 999);
  // Nor is an address without an expiry (expires_at 0 marks empty slots).
  vip_upstream_record(&v, b, 0);
  assert(vip_addr_unspecified(v.slot[1].ip) && v.slot[1].expires_at == 0);

  vip_upstream_record(&v, b, 300);
  vip_upstream_record(&v, c, 50);
  vip_upstream_record(&v, d, 400);
  // Full: e replaces c, the slot that expires first.
  vip_upstream_record(&v, e, 500);
  assert(memcmp(v.slot[2].ip, e, 16) == 0 && v.slot[2].expires_at == 500);
  assert(memcmp(v.slot[0].ip, a, 16) == 0 && memcmp(v.slot[1].ip, b, 16) == 0 &&
         memcmp(v.slot[3].ip, d, 16) == 0);

  // IPv6 addresses (a fake IPv6's upstreams) are compared whole.
  memset(&v, 0, sizeof(v));
  vip_upstream_record(&v, v6(a, 1), 100);
  vip_upstream_record(&v, v6(b, 2), 100);
  vip_upstream_record(&v, v6(c, 1), 300);
  assert(memcmp(v.slot[0].ip, a, 16) == 0 && v.slot[0].expires_at == 300);
  assert(memcmp(v.slot[1].ip, b, 16) == 0 && vip_addr_unspecified(v.slot[2].ip));
}

static void test_vip_upstream_pick(void) {
  struct vip_upstream_val v;
  memset(&v, 0, sizeof(v));
  __u8 out[16], want[16];
  memset(out, 0xaa, 16);
  assert(!vip_upstream_pick(&v, 0, 0, out));
  assert(out[0] == 0xaa); // untouched

  __u8 a[16], b[16], c[16];
  vip_upstream_record(&v, v4(a, 10, 0, 0, 1), 100);
  vip_upstream_record(&v, v4(b, 10, 0, 0, 2), 300);
  vip_upstream_record(&v, v4(c, 10, 0, 0, 3), 200);
  // All unexpired: rnd picks among them, in slot order.
  assert(vip_upstream_pick(&v, 50, 0, out) && memcmp(out, a, 16) == 0);
  assert(vip_upstream_pick(&v, 50, 1, out) && memcmp(out, b, 16) == 0);
  assert(vip_upstream_pick(&v, 50, 2, out) && memcmp(out, c, 16) == 0);
  assert(vip_upstream_pick(&v, 50, 3, out) && memcmp(out, a, 16) == 0);
  // a expired: only b and c.
  assert(vip_upstream_pick(&v, 150, 0, out) && memcmp(out, b, 16) == 0);
  assert(vip_upstream_pick(&v, 150, 1, out) && memcmp(out, c, 16) == 0);
  // All expired: the one that expired last.
  assert(vip_upstream_pick(&v, 1000, 7, out) && memcmp(out, b, 16) == 0);

  memset(&v, 0, sizeof(v));
  vip_upstream_record(&v, v6(a, 7), 100);
  assert(vip_upstream_pick(&v, 50, 5, out) && memcmp(out, v6(want, 7), 16) == 0);
}

static void test_vip_socket_check(void) {
  char api[MAX_HOST_LEN] = "api.example.com";
  char other[MAX_HOST_LEN] = "api.example.co";
  const __u8 real[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 10};
  const __u8 elsewhere[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 11};
  __u32 api_len = (__u32)strlen(api);

  // No restriction: any socket, even one that connected to no fake IP.
  assert(vip_socket_check(NULL, 0, api, 0, real, elsewhere, 0, 1) == VIP_SOCK_OK);
  // A host length of MAX_HOST_LEN or more restricts nothing (as in the uprobe).
  assert(vip_socket_check(NULL, MAX_HOST_LEN, api, 0, real, elsewhere, 0, 1) == VIP_SOCK_OK);

  // Host: only a socket that connected to that host's fake IP.
  assert(vip_socket_check(api, api_len, api, 0, real, real, 0, 443) == VIP_SOCK_OK);
  assert(vip_socket_check(NULL, api_len, api, 0, real, real, 0, 443) == VIP_SOCK_DENY_HOST);
  assert(vip_socket_check(other, api_len, api, 0, real, real, 0, 443) == VIP_SOCK_DENY_HOST);

  // IP: the socket's real destination, whatever the app connected to.
  assert(vip_socket_check(api, 0, other, 16, real, real, 0, 443) == VIP_SOCK_OK);
  assert(vip_socket_check(api, 0, other, 16, real, elsewhere, 0, 443) == VIP_SOCK_DENY_ADDR);
  // Any other IP length restricts nothing.
  assert(vip_socket_check(NULL, 0, other, 4, real, elsewhere, 0, 443) == VIP_SOCK_OK);

  // Port.
  assert(vip_socket_check(api, api_len, api, 0, real, real, 443, 443) == VIP_SOCK_OK);
  assert(vip_socket_check(api, api_len, api, 0, real, real, 443, 8443) == VIP_SOCK_DENY_ADDR);

  // Every restriction applies; the host is reported first.
  assert(vip_socket_check(api, api_len, api, 16, real, real, 443, 443) == VIP_SOCK_OK);
  assert(vip_socket_check(other, api_len, api, 16, real, elsewhere, 443, 80) == VIP_SOCK_DENY_HOST);
  assert(vip_socket_check(api, api_len, api, 16, real, elsewhere, 443, 443) == VIP_SOCK_DENY_ADDR);

  // An IPv6 secret IP against an IPv6 socket, and never against the IPv4
  // socket whose address ends in the same bytes.
  __u8 real6[16], other6[16];
  v6(real6, 10);
  v6(other6, 11);
  __u8 tail[16];
  v4(tail, 0, 0, 0, 10);
  assert(vip_socket_check(api, api_len, api, 16, real6, real6, 443, 443) == VIP_SOCK_OK);
  assert(vip_socket_check(api, api_len, api, 16, real6, other6, 443, 443) == VIP_SOCK_DENY_ADDR);
  assert(vip_socket_check(api, api_len, api, 16, real6, tail, 443, 443) == VIP_SOCK_DENY_ADDR);
}

// ============================================================================
// frame_gap_step (HTTP framing inside a placeholder)
// ============================================================================

// gap_feed runs frame_gap_step over b[0..n) and returns the first result
// that is not FRAME_GAP_MORE (FRAME_GAP_MORE if none), with *used the bytes
// taken up to and including it.
static int gap_feed(struct frame_gap *g, const __u8 *b, __u32 n, __u32 *used) {
  for (__u32 i = 0; i < n; i++) {
    int r = frame_gap_step(g, b[i]);
    if (r != FRAME_GAP_MORE) {
      *used = i + 1;
      return r;
    }
  }
  *used = n;
  return FRAME_GAP_MORE;
}

static __u32 h2_hdr(__u8 *b, __u32 len, __u8 type, __u8 flags, __u32 sid) {
  b[0] = len >> 16;
  b[1] = len >> 8;
  b[2] = len;
  b[3] = type;
  b[4] = flags;
  b[5] = sid >> 24;
  b[6] = sid >> 16;
  b[7] = sid >> 8;
  b[8] = sid;
  return 9;
}

static int gap_run(const __u8 *b, __u32 n, __u8 kind, __u32 sid, __u8 zeros,
                   struct frame_gap *g, __u32 *used) {
  frame_gap_begin(g, kind, sid, zeros);
  return gap_feed(g, b, n, used);
}

static void test_frame_gap_h2_data(void) {
  __u8 b[FRAME_GAP_MAX];
  struct frame_gap g;
  __u32 used, n = h2_hdr(b, 16384, H2_FRAME_DATA, 0, 1);
  assert(gap_run(b, n, FRAME_KIND_NONE, 0, 0, &g, &used) == FRAME_GAP_OK);
  assert(used == 9 && g.pos == 9 && g.val == 16384 && g.kind == FRAME_KIND_H2_DATA);
  assert(g.sid == 1 && !g.last && g.pad == 0);
  // The run's stream and kind, END_STREAM.
  n = h2_hdr(b, 32, H2_FRAME_DATA, H2_FLAG_END_STREAM, 3);
  assert(gap_run(b, n, FRAME_KIND_H2_DATA, 3, 0, &g, &used) == FRAME_GAP_OK);
  assert(g.val == 32 && g.last);
  // Another stream's DATA frame.
  n = h2_hdr(b, 16384, H2_FRAME_DATA, 0, 5);
  assert(gap_run(b, n, FRAME_KIND_H2_DATA, 3, 0, &g, &used) == FRAME_GAP_STREAM);
  // A frame size raised by SETTINGS (1 MiB) is read from the header.
  n = h2_hdr(b, 1 << 20, H2_FRAME_DATA, 0, 1);
  assert(gap_run(b, n, FRAME_KIND_NONE, 0, 0, &g, &used) == FRAME_GAP_OK && g.val == 1u << 20);
}

static void test_frame_gap_h2_padded(void) {
  __u8 b[FRAME_GAP_MAX];
  struct frame_gap g;
  __u32 used, n = h2_hdr(b, 100, H2_FRAME_DATA, H2_FLAG_PADDED, 1);
  b[n++] = 10; // pad length
  assert(gap_run(b, n, FRAME_KIND_H2_DATA, 1, 0, &g, &used) == FRAME_GAP_OK);
  assert(used == 10 && g.val == 89 && g.pad == 10);
  // The next gap starts with the 10 zero bytes of padding.
  __u8 c[FRAME_GAP_MAX] = {0};
  n = 10 + h2_hdr(c + 10, 50, H2_FRAME_DATA, 0, 1);
  assert(gap_run(c, n, FRAME_KIND_H2_DATA, 1, 10, &g, &used) == FRAME_GAP_OK);
  assert(used == 19 && g.val == 50);
  c[3] = 1; // padding that is not zero
  assert(gap_run(c, n, FRAME_KIND_H2_DATA, 1, 10, &g, &used) == FRAME_GAP_BAD && used == 4);
  // Padding that leaves no payload.
  n = h2_hdr(b, 11, H2_FRAME_DATA, H2_FLAG_PADDED, 1);
  b[n++] = 10;
  assert(gap_run(b, n, FRAME_KIND_H2_DATA, 1, 0, &g, &used) == FRAME_GAP_BAD);
  // Padding longer than a gap may hold.
  __u8 z[FRAME_GAP_MAX] = {0};
  assert(gap_run(z, FRAME_GAP_MAX, FRAME_KIND_H2_DATA, 1, 200, &g, &used) == FRAME_GAP_MORE);
  assert(frame_gap_step(&g, 0) == FRAME_GAP_LONG);
}

static void test_frame_gap_h2_control(void) {
  __u8 b[FRAME_GAP_MAX];
  struct frame_gap g;
  __u32 used, n = 0;
  // SETTINGS ACK, then DATA (every client at a body's 64 KiB, measured).
  n += h2_hdr(b + n, 0, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0);
  n += h2_hdr(b + n, 1, H2_FRAME_DATA, 0, 1);
  assert(gap_run(b, n, FRAME_KIND_H2_DATA, 1, 0, &g, &used) == FRAME_GAP_OK);
  assert(used == 18 && g.val == 1);
  // WINDOW_UPDATE, PING, SETTINGS (one parameter), then DATA.
  n = h2_hdr(b, 4, H2_FRAME_WINDOW_UPDATE, 0, 0);
  memset(b + n, 0x01, 4);
  n += 4;
  n += h2_hdr(b + n, 8, H2_FRAME_PING, 0, 0);
  memset(b + n, 0xab, 8);
  n += 8;
  n += h2_hdr(b + n, 6, H2_FRAME_SETTINGS, 0, 0);
  memset(b + n, 0, 6);
  n += 6;
  __u32 at = n;
  n += h2_hdr(b + n, 16384, H2_FRAME_DATA, 0, 1);
  assert(gap_run(b, n, FRAME_KIND_NONE, 0, 0, &g, &used) == FRAME_GAP_OK);
  assert(used == n && g.kind == FRAME_KIND_H2_DATA && g.ctrl == 3);
  // A fourth control frame.
  __u8 c[FRAME_GAP_MAX];
  __u32 m = 0;
  for (int i = 0; i < 4; i++)
    m += h2_hdr(c + m, 0, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0);
  assert(gap_run(c, m, FRAME_KIND_H2_DATA, 1, 0, &g, &used) == FRAME_GAP_LONG && used == 36);
  // Bad control frames.
  m = h2_hdr(c, 0, H2_FRAME_SETTINGS, H2_FLAG_ACK, 1); // stream 1
  assert(gap_run(c, m, FRAME_KIND_H2_DATA, 1, 0, &g, &used) == FRAME_GAP_BAD);
  m = h2_hdr(c, 6, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0); // ACK with a payload
  assert(gap_run(c, m, FRAME_KIND_H2_DATA, 1, 0, &g, &used) == FRAME_GAP_BAD);
  m = h2_hdr(c, 4, H2_FRAME_PING, 0, 0); // PING is 8 bytes
  assert(gap_run(c, m, FRAME_KIND_H2_DATA, 1, 0, &g, &used) == FRAME_GAP_BAD);
  // No control frame inside a header block.
  m = h2_hdr(c, 0, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0);
  assert(gap_run(c, m, FRAME_KIND_H2_CONT, 1, 0, &g, &used) == FRAME_GAP_BAD && used == 4);
  m += h2_hdr(c + m, 100, H2_FRAME_CONTINUATION, 0, 1);
  assert(gap_run(c, m, FRAME_KIND_NONE, 0, 0, &g, &used) == FRAME_GAP_BAD && used == 13);
  (void)at;
}

static void test_frame_gap_h2_continuation(void) {
  __u8 b[FRAME_GAP_MAX];
  struct frame_gap g;
  __u32 used, n = h2_hdr(b, 16384, H2_FRAME_CONTINUATION, 0, 1);
  assert(gap_run(b, n, FRAME_KIND_NONE, 0, 0, &g, &used) == FRAME_GAP_OK);
  assert(g.kind == FRAME_KIND_H2_CONT && g.val == 16384 && !g.last);
  n = h2_hdr(b, 77, H2_FRAME_CONTINUATION, H2_FLAG_END_HEADERS, 1);
  assert(gap_run(b, n, FRAME_KIND_H2_CONT, 1, 0, &g, &used) == FRAME_GAP_OK && g.last);
  // Wrong kind, wrong stream, bad flags, the reserved bit, stream 0.
  n = h2_hdr(b, 16384, H2_FRAME_DATA, 0, 1);
  assert(gap_run(b, n, FRAME_KIND_H2_CONT, 1, 0, &g, &used) == FRAME_GAP_BAD);
  n = h2_hdr(b, 16384, H2_FRAME_CONTINUATION, 0, 1);
  assert(gap_run(b, n, FRAME_KIND_H2_DATA, 1, 0, &g, &used) == FRAME_GAP_BAD);
  assert(gap_run(b, n, FRAME_KIND_H2_CONT, 3, 0, &g, &used) == FRAME_GAP_STREAM);
  n = h2_hdr(b, 16384, H2_FRAME_CONTINUATION, H2_FLAG_PADDED, 1);
  assert(gap_run(b, n, FRAME_KIND_H2_CONT, 1, 0, &g, &used) == FRAME_GAP_BAD && used == 5);
  n = h2_hdr(b, 16384, H2_FRAME_CONTINUATION, 0, 0x80000001u);
  assert(gap_run(b, n, FRAME_KIND_H2_CONT, 1, 0, &g, &used) == FRAME_GAP_BAD && used == 6);
  n = h2_hdr(b, 16384, H2_FRAME_CONTINUATION, 0, 0);
  assert(gap_run(b, n, FRAME_KIND_NONE, 0, 0, &g, &used) == FRAME_GAP_BAD && used == 9);
  n = h2_hdr(b, 0, H2_FRAME_CONTINUATION, 0, 1); // no payload
  assert(gap_run(b, n, FRAME_KIND_H2_CONT, 1, 0, &g, &used) == FRAME_GAP_BAD);
}

static void test_frame_gap_h2_interleaved(void) {
  __u8 b[FRAME_GAP_MAX];
  struct frame_gap g;
  __u32 used;
  const __u8 types[] = {H2_FRAME_HEADERS, 0x2, 0x3, 0x5, 0x7, 0xa, 0x10};
  for (unsigned i = 0; i < sizeof(types); i++) {
    __u32 n = h2_hdr(b, 20, types[i], 0, 3);
    assert(gap_run(b, n, FRAME_KIND_H2_DATA, 1, 0, &g, &used) == FRAME_GAP_INTERLEAVED);
    assert(used == 4);
  }
}

static void test_frame_gap_chunked(void) {
  struct frame_gap g;
  __u32 used;
  const char *a = "\r\n4000\r\n";
  assert(gap_run((const __u8 *)a, 8, FRAME_KIND_NONE, 0, 0, &g, &used) == FRAME_GAP_OK);
  assert(used == 8 && g.kind == FRAME_KIND_CHUNKED && g.val == 0x4000);
  const char *e = "\r\nfff4 ;name=\"v\\\" x\"\t;n2\r\n";
  __u32 el = (__u32)strlen(e);
  assert(gap_run((const __u8 *)e, el, FRAME_KIND_CHUNKED, 0, 0, &g, &used) == FRAME_GAP_OK);
  assert(used == el && g.val == 0xfff4);
  const char *u = "\r\n1A2b3C4d\r\n"; // 8 digits, mixed case
  assert(gap_run((const __u8 *)u, 12, FRAME_KIND_CHUNKED, 0, 0, &g, &used) == FRAME_GAP_OK);
  assert(g.val == 0x1a2b3c4d);
  // Malformed lines.
  const char *bad[] = {"\r\n\r\n", "\n4000\r\n", "\r4000\r\n", "\r\n4000\n",
                       "\r\n123456789\r\n", "\r\n40 00\r\n", "\r\nx\r\n",
                       "\r\n40;\x01\r\n", "\r\n40\r\r"};
  for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    __u32 n = (__u32)strlen(bad[i]);
    int r = gap_run((const __u8 *)bad[i], n, FRAME_KIND_CHUNKED, 0, 0, &g, &used);
    assert(r == FRAME_GAP_BAD);
  }
  // The last chunk: the value cannot go on.
  assert(gap_run((const __u8 *)"\r\n0\r\n", 5, FRAME_KIND_CHUNKED, 0, 0, &g, &used) == FRAME_GAP_END);
  // An HTTP/2 header in a chunked run.
  __u8 b[9];
  h2_hdr(b, 16384, H2_FRAME_DATA, 0, 1);
  assert(gap_run(b, 9, FRAME_KIND_CHUNKED, 0, 0, &g, &used) == FRAME_GAP_BAD && used == 1);
  // A chunk line in an HTTP/2 run is a frame header that does not parse.
  assert(gap_run((const __u8 *)a, 8, FRAME_KIND_H2_DATA, 1, 0, &g, &used) != FRAME_GAP_OK);
  // Too long an extension.
  char lng[FRAME_GAP_MAX + 8];
  memset(lng, 'x', sizeof(lng));
  memcpy(lng, "\r\n10;", 5);
  assert(gap_run((const __u8 *)lng, sizeof(lng), FRAME_KIND_CHUNKED, 0, 0, &g, &used) == FRAME_GAP_LONG);
  assert(used == FRAME_GAP_MAX + 1);
}

// A gap cut anywhere resumes from its state, byte for byte the same as whole.
static void test_frame_gap_resume(void) {
  __u8 b[FRAME_GAP_MAX];
  __u32 n = 0;
  n += h2_hdr(b + n, 0, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0);
  n += h2_hdr(b + n, 200, H2_FRAME_DATA, H2_FLAG_PADDED, 7);
  b[n++] = 3;
  for (__u32 cut = 0; cut <= n; cut++) {
    struct frame_gap g, h;
    __u32 used;
    frame_gap_begin(&g, FRAME_KIND_NONE, 0, 0);
    assert(gap_feed(&g, b, cut, &used) == FRAME_GAP_MORE || cut == n);
    h = g; // carried to the next write
    int r = gap_feed(&h, b + cut, n - cut, &used);
    if (cut < n)
      assert(r == FRAME_GAP_OK && used == n - cut);
    assert(h.val == 196 && h.pad == 3 && h.sid == 7 && h.pos == n);
  }
  const char *c = "\r\n8000;a=b\r\n";
  __u32 cl = (__u32)strlen(c);
  for (__u32 cut = 0; cut < cl; cut++) {
    struct frame_gap g;
    __u32 used;
    frame_gap_begin(&g, FRAME_KIND_NONE, 0, 0);
    assert(gap_feed(&g, (const __u8 *)c, cut, &used) == FRAME_GAP_MORE);
    assert(gap_feed(&g, (const __u8 *)c + cut, cl - cut, &used) == FRAME_GAP_OK);
    assert(g.val == 0x8000 && g.kind == FRAME_KIND_CHUNKED);
  }
}

// Random bytes almost never parse as a gap (the false-accept bound in
// notes/framing-design.md counts on that).
static void test_frame_gap_random(void) {
  __u32 x = 12345, ok = 0, trials = 2000000;
  for (__u32 t = 0; t < trials; t++) {
    __u8 b[FRAME_GAP_MAX];
    for (int i = 0; i < FRAME_GAP_MAX; i++) {
      x = x * 1103515245u + 12345u;
      b[i] = x >> 16;
    }
    struct frame_gap g;
    __u32 used;
    if (gap_run(b, FRAME_GAP_MAX, FRAME_KIND_NONE, 0, 0, &g, &used) == FRAME_GAP_OK)
      ok++;
  }
  printf("(%u of %u parse) ", ok, trials);
  assert(ok * 4096u < trials); // under 2^-12
}

// ============================================================================
// icmp_quote_drop (inbound ICMP scrub)
// ============================================================================

// Builds an ICMPv4 error frame: outer IPv4 (proto ICMP) + 8-byte ICMP header
// (type `type`) + a quoted inner IPv4 datagram (proto TCP) whose TCP header is
// 20 bytes and which carries `inner_payload` bytes of application data.
// Returns the total L3 length; *hdr_len_out is how much to pretend was copied
// into the bounded prefix (defaults to the whole frame when 0).
static __u32 build_icmp4(__u8 *buf, __u8 type, __u32 inner_payload) {
  memset(buf, 0, 256);
  buf[0] = 0x45; // IPv4, IHL=5
  buf[9] = 1;    // proto ICMP
  buf[20] = type;
  // inner IPv4 at offset 28 (20 + 8)
  __u8 *in = buf + 28;
  in[0] = 0x45; // IPv4, IHL=5
  in[9] = KLOAK_IPPROTO_TCP;
  // inner TCP at offset 28 + 20 = 48; data offset nibble = 5 (20 bytes)
  buf[48 + 12] = 0x50;
  return 28 + 20 + 20 + inner_payload;
}

// Builds an ICMPv6 error frame: outer IPv6 (nexthdr ICMPv6) + 8-byte header +
// quoted inner IPv6 (nexthdr TCP) + 20-byte TCP + inner_payload bytes.
static __u32 build_icmp6(__u8 *buf, __u8 type, __u32 inner_payload) {
  memset(buf, 0, 256);
  buf[0] = 0x60; // IPv6
  buf[6] = 58;   // nexthdr ICMPv6
  buf[40] = type;
  __u8 *in = buf + 48; // 40 + 8
  in[0] = 0x60;
  in[6] = KLOAK_IPPROTO_TCP;
  in[40 + 12] = 0x50; // inner TCP data offset = 5
  return 48 + 40 + 20 + inner_payload;
}

// build_icmp4_opts is build_icmp4 with the outer and inner IPv4 header
// lengths (options) and the inner TCP data offset chosen. buf holds 256.
static __u32 build_icmp4_opts(__u8 *buf, __u8 type, __u32 outer_ihl,
                              __u32 inner_ihl, __u32 doff, __u32 payload) {
  memset(buf, 0, 256);
  buf[0] = 0x40 | (outer_ihl / 4);
  buf[9] = 1; // ICMP
  buf[outer_ihl] = type;
  __u8 *in = buf + outer_ihl + 8;
  in[0] = 0x40 | (inner_ihl / 4);
  in[9] = KLOAK_IPPROTO_TCP;
  buf[outer_ihl + 8 + inner_ihl + 12] = (__u8)((doff / 4) << 4);
  return outer_ihl + 8 + inner_ihl + (doff < 20 ? 20 : doff) + payload;
}

// The sender chooses its own IP options (IP_OPTIONS) and Linux echoes them
// into the error's outer header: with both at 60 bytes the inner TCP header
// is at 128, and its payload must still be found (not passed for being out
// of view).
static void test_icmp_v4_max_options_drops(void) {
  __u8 buf[256];
  __u32 len = build_icmp4_opts(buf, 11, 60, 60, 20, 8);
  assert(icmp_quote_drop(buf, len < KLOAK_ICMP_SCAN ? len : KLOAK_ICMP_SCAN, len, 0) == 1);
}

static void test_icmp_v4_max_options_header_only_passes(void) {
  __u8 buf[256];
  __u32 len = build_icmp4_opts(buf, 11, 60, 60, 60, 0);
  assert(icmp_quote_drop(buf, len < KLOAK_ICMP_SCAN ? len : KLOAK_ICMP_SCAN, len, 0) == 0);
}

// A data offset below 20 is malformed: taken as 20, so a quote past the
// minimal header still counts as quoting payload.
static void test_icmp_v4_malformed_doff_drops(void) {
  __u8 buf[256];
  __u32 len = build_icmp4_opts(buf, 3, 20, 20, 0, 16);
  assert(icmp_quote_drop(buf, len, len, 0) == 1);
}

// A non-first fragment has no TCP header: what follows its IP header is
// payload, whatever the byte where a data offset would be says.
static void test_icmp_v4_fragment_drops(void) {
  __u8 buf[256];
  __u32 len = build_icmp4_opts(buf, 3, 20, 20, 0, 8);
  buf[28 + 6] = 0x00;
  buf[28 + 7] = 0xb9; // fragment offset 185 (x8 bytes)
  assert(icmp_quote_drop(buf, len, len, 0) == 1);
}

static void test_icmp_v4_fragment_header_only_passes(void) {
  __u8 buf[256];
  build_icmp4_opts(buf, 3, 20, 20, 20, 0);
  buf[28 + 6] = 0x00;
  buf[28 + 7] = 0xb9;
  __u32 len = 28 + 20; // the quote ends with the inner IP header
  assert(icmp_quote_drop(buf, len, len, 0) == 0);
}

// Fail closed on ICMPv4 types: any type not known to be informational is
// treated as one that may quote the datagram.
static void test_icmp_v4_unknown_type_drops(void) {
  __u8 buf[256];
  __u32 len = build_icmp4(buf, 40, 16); // Photuris quotes the datagram
  assert(icmp_quote_drop(buf, len, len, 0) == 1);
  len = build_icmp4(buf, 0, 16); // echo reply: informational
  assert(icmp_quote_drop(buf, len, len, 0) == 0);
}

static void test_icmp_v4_quotes_payload_drops(void) {
  __u8 buf[256];
  __u32 len = build_icmp4(buf, 3, 16); // dest-unreachable, 16 payload bytes
  assert(icmp_quote_drop(buf, len, len, 0) == 1);
}

static void test_icmp_v4_header_only_passes(void) {
  __u8 buf[256];
  __u32 len = build_icmp4(buf, 3, 0); // quote ends at inner TCP header
  assert(icmp_quote_drop(buf, len, len, 0) == 0);
}

static void test_icmp_v4_truncated_quote_passes(void) {
  __u8 buf[256];
  // The frame (the error's quote) ends inside the inner TCP header, before
  // its data-offset byte at 48+12=60: no payload is quoted. (tc_icmp_scrub
  // copies min(frame, window), so hdr_len is the frame length here.)
  build_icmp4(buf, 11, 64);
  assert(icmp_quote_drop(buf, 60, 60, 0) == 0);
}

static void test_icmp_v4_not_error_type_passes(void) {
  __u8 buf[256];
  __u32 len = build_icmp4(buf, 8, 64); // echo request quotes nothing
  assert(icmp_quote_drop(buf, len, len, 0) == 0);
}

static void test_icmp_v4_inner_not_tcp_passes(void) {
  __u8 buf[256];
  __u32 len = build_icmp4(buf, 3, 64);
  buf[28 + 9] = 17; // inner proto UDP
  assert(icmp_quote_drop(buf, len, len, 0) == 0);
}

static void test_icmp_v4_not_icmp_passes(void) {
  __u8 buf[256];
  __u32 len = build_icmp4(buf, 3, 64);
  buf[9] = KLOAK_IPPROTO_TCP; // outer is plain TCP, not an ICMP error
  assert(icmp_quote_drop(buf, len, len, 0) == 0);
}

static void test_icmp_v4_inner_tcp_options_drops(void) {
  __u8 buf[256];
  // Inner TCP header with options (data offset 8 = 32 bytes), then payload.
  __u32 len = build_icmp4(buf, 3, 8);
  buf[48 + 12] = 0x80;      // doff nibble = 8 -> 32-byte TCP header
  len = 28 + 20 + 32 + 8;   // 8 payload bytes past the longer header
  assert(icmp_quote_drop(buf, len, len, 0) == 1);
}

static void test_icmp_v6_quotes_payload_drops(void) {
  __u8 buf[256];
  __u32 len = build_icmp6(buf, 2, 16); // packet-too-big, 16 payload bytes
  assert(icmp_quote_drop(buf, len, len, 1) == 1);
}

static void test_icmp_v6_header_only_passes(void) {
  __u8 buf[256];
  __u32 len = build_icmp6(buf, 1, 0);
  assert(icmp_quote_drop(buf, len, len, 1) == 0);
}

static void test_icmp_v6_informational_passes(void) {
  __u8 buf[256];
  __u32 len = build_icmp6(buf, 128, 64); // echo request: informational
  assert(icmp_quote_drop(buf, len, len, 1) == 0);
}

static void test_icmp_v6_inner_not_tcp_passes(void) {
  __u8 buf[256];
  __u32 len = build_icmp6(buf, 3, 64);
  buf[48 + 6] = 17; // inner nexthdr UDP (extension headers not chased)
  assert(icmp_quote_drop(buf, len, len, 1) == 0);
}

int main(void) {
  printf("parse_http_host:\n");
  RUN_TEST(test_parse_host_basic);
  RUN_TEST(test_parse_host_with_port);
  RUN_TEST(test_parse_host_short);
  RUN_TEST(test_parse_host_missing);
  RUN_TEST(test_parse_host_near_boundary);
  RUN_TEST(test_parse_host_empty_value);
  RUN_TEST(test_parse_host_truncated);
  RUN_TEST(test_parse_host_data_len_clamped);

  printf("hosts_match:\n");
  RUN_TEST(test_hosts_match_exact);
  RUN_TEST(test_hosts_match_differ_first);
  RUN_TEST(test_hosts_match_differ_last_byte);
  RUN_TEST(test_hosts_match_both_empty);
  RUN_TEST(test_hosts_match_different_lengths);

  printf("is_kloak_prefix:\n");
  RUN_TEST(test_prefix_valid);
  RUN_TEST(test_prefix_single_colon);
  RUN_TEST(test_prefix_uppercase);
  RUN_TEST(test_prefix_wrong_second_char);
  RUN_TEST(test_prefix_exact_four);

  printf("is_kloak_candidate:\n");
  RUN_TEST(test_candidate_plain);
  RUN_TEST(test_candidate_huffman);
  RUN_TEST(test_candidate_huffman_partial);
  RUN_TEST(test_candidate_neither);

  printf("prescan chunking:\n");
  RUN_TEST(test_prescan_chunks_tile_positions);
  RUN_TEST(test_prescan_scan_len_bounds);

  printf("placeholder delta:\n");
  RUN_TEST(test_patch_tail_mask);
  RUN_TEST(test_patch_delta_raw);
  RUN_TEST(test_patch_delta_hpack_tail);

  printf("gf128_mul:\n");
  RUN_TEST(test_gf128_mul_identity);
  RUN_TEST(test_gf128_mul_zero);
  RUN_TEST(test_gf128_mul_known_vector);
  RUN_TEST(test_gf128_mul_gcm_vector);
  RUN_TEST(test_gf128_mul_commutativity);
  RUN_TEST(test_is_aes_gcm);

  printf("tls record framing (tc_egress):\n");
  RUN_TEST(test_tls_hdr_appdata);
  RUN_TEST(test_tls_hdr_appdata_too_short);
  RUN_TEST(test_tls_hdr_ccs);
  RUN_TEST(test_tls_hdr_handshake_and_alert);
  RUN_TEST(test_tls_hdr_rejects_garbage);
  RUN_TEST(test_tls_reclen_match_known_nonce);
  RUN_TEST(test_tls_reclen_match_unknown_nonce);
  RUN_TEST(test_tls_reclen_match_zero_plaintext);
  RUN_TEST(test_tls_send_holds_first_record);
  RUN_TEST(test_placeholder_tail_fill);
  RUN_TEST(test_store_chunk_differs);
  RUN_TEST(test_tc_entry_expired);

  printf("aes (BoringSSL H recovery):\n");
  RUN_TEST(test_aes128_fips197);
  RUN_TEST(test_aes256_fips197);
  RUN_TEST(test_aes_recover_h);

  printf("gf128_halve_to_h (OpenSSL AVX-512 / Go H recovery):\n");
  RUN_TEST(test_gf128_halve_to_h_aes_keys);
  RUN_TEST(test_gf128_halve_to_h_edges);

  printf("ghash engine (table multiply, span tag deltas):\n");
  gf128_rem4_init(rem4);
  RUN_TEST(test_gf128_words);
  RUN_TEST(test_gf128_rem4);
  RUN_TEST(test_gf128_table_entries);
  RUN_TEST(test_gf128_table_mul);
  RUN_TEST(test_gf128_mul_by);
  RUN_TEST(test_ghash_span_plan);
  RUN_TEST(test_ghash_block_delta64);
  RUN_TEST(test_ghash_span_vs_naive);
  RUN_TEST(test_ghash_span_vs_definition);
  RUN_TEST(test_ghash_span_vs_go_gcm);
  RUN_TEST(test_ghash_block_chunks);
  RUN_TEST(test_ghash_ring_spans);
  RUN_TEST(test_ghash_store_spans_vs_definition);

  printf("frame_gap_step (HTTP framing in a placeholder):\n");
  RUN_TEST(test_frame_gap_h2_data);
  RUN_TEST(test_frame_gap_h2_padded);
  RUN_TEST(test_frame_gap_h2_control);
  RUN_TEST(test_frame_gap_h2_continuation);
  RUN_TEST(test_frame_gap_h2_interleaved);
  RUN_TEST(test_frame_gap_chunked);
  RUN_TEST(test_frame_gap_resume);
  RUN_TEST(test_frame_gap_random);

  printf("tls_parse_sni (SNI check):\n");
  RUN_TEST(test_sni_go);
  RUN_TEST(test_sni_node);
  RUN_TEST(test_sni_bun);
  RUN_TEST(test_sni_lowercase_trailing_dot);
  RUN_TEST(test_sni_absent);
  RUN_TEST(test_sni_truncated_real);
  RUN_TEST(test_sni_not_client_hello);
  RUN_TEST(test_sni_synthetic);
  RUN_TEST(test_sni_ech_wins);
  RUN_TEST(test_sni_rejects_bad_host_bytes);
  RUN_TEST(test_client_hello_random);
  RUN_TEST(test_sni_too_long);
  RUN_TEST(test_sni_duplicate_server_name);
  RUN_TEST(test_sni_lying_lengths);
  RUN_TEST(test_sni_too_many_extensions);
  RUN_TEST(test_sni_past_copy_buffer);

  printf("dns rewrite walks:\n");
  RUN_TEST(test_dns_question_basic);
  RUN_TEST(test_dns_question_not_an_answer);
  RUN_TEST(test_dns_question_bad_names);
  RUN_TEST(test_dns_question_name_length);
  RUN_TEST(test_dns_answers_cname_chain);
  RUN_TEST(test_dns_answers_uncompressed_and_aaaa);
  RUN_TEST(test_dns_answers_aaaa);
  RUN_TEST(test_dns_answers_limits);
  RUN_TEST(test_csum_odd_bytes);

  printf("vip_upstream:\n");
  RUN_TEST(test_vip_addr);
  RUN_TEST(test_vip_upstream_record);
  RUN_TEST(test_vip_upstream_pick);
  RUN_TEST(test_vip_socket_check);

  printf("icmp_quote_drop (inbound ICMP scrub):\n");
  RUN_TEST(test_icmp_v4_quotes_payload_drops);
  RUN_TEST(test_icmp_v4_header_only_passes);
  RUN_TEST(test_icmp_v4_truncated_quote_passes);
  RUN_TEST(test_icmp_v4_not_error_type_passes);
  RUN_TEST(test_icmp_v4_inner_not_tcp_passes);
  RUN_TEST(test_icmp_v4_not_icmp_passes);
  RUN_TEST(test_icmp_v4_inner_tcp_options_drops);
  RUN_TEST(test_icmp_v4_max_options_drops);
  RUN_TEST(test_icmp_v4_max_options_header_only_passes);
  RUN_TEST(test_icmp_v4_malformed_doff_drops);
  RUN_TEST(test_icmp_v4_fragment_drops);
  RUN_TEST(test_icmp_v4_fragment_header_only_passes);
  RUN_TEST(test_icmp_v4_unknown_type_drops);
  RUN_TEST(test_icmp_v6_quotes_payload_drops);
  RUN_TEST(test_icmp_v6_header_only_passes);
  RUN_TEST(test_icmp_v6_informational_passes);
  RUN_TEST(test_icmp_v6_inner_not_tcp_passes);

  printf("\n%d/%d tests passed.\n", tests_passed, tests_run);
  return 0;
}
