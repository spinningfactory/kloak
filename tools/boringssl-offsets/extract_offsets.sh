#!/bin/sh
# Extract kloak-required BoringSSL struct offsets using pahole (DWARF debug info).
# Run inside a BoringSSL cmake build tree built with -g -O0 (see Dockerfile).
#
# BoringSSL's H-extraction chain (no OSSL_RECORD_LAYER indirection — simpler
# than OpenSSL 3.2+'s 4-hop):
#
#   SSL* + ssl_to_s3            -> SSL3_STATE*       (pointer deref)
#       + s3_to_aead_write_ctx  -> SSLAEADContext*   (pointer deref, UniquePtr)
#       + aead_to_ctx           -> EVP_AEAD_CTX      (embedded struct, add)
#       + ctx_to_aead_state     -> aead_state*       (pointer deref, void*)
#       + state_to_h            -> H / Htable        (direct 16-byte read)
#
# and, for the records' layout, SSL* + ssl_to_s3 -> SSL3_STATE* + s3_to_version
# -> uint16_t version.
# The socket fd: SSL* + ssl_to_wbio -> BIO* + bio_num_offset -> int num
# (0 for a memory BIO).
#
# Whether each hop is a pointer-deref or an embedded-struct add is determined
# empirically from the pahole dumps emitted to stderr; the kloak BPF walk
# encodes those semantics, this script only reports the numeric offsets.
#
# Emits the same JSON envelope shape as tools/openssl-offsets/extract_offsets.sh
# (version / arch / chain / offsets / sizes / kloak_config) so the in-tree
# table test (pkg/ebpf/boringssl_offsets_test.go) can assert against it.

set -e

BUILD_DIR="${BUILD_DIR:-/tmp/boringssl/build}"
VERSION="${BORINGSSL_VERSION:-unknown}"
ARCH=$(uname -m)

# Helper: get offset of a field from pahole output.
# Usage: get_offset <object_file> <struct_name> <field_name>
get_offset() {
    obj="$1"; struct="$2"; field="$3"
    pahole -C "$struct" "$obj" 2>/dev/null | \
        grep -E "[[:space:]]${field}[;[:space:]\[]" | head -1 | \
        sed -n 's|.*/\*[[:space:]]*\([0-9]*\)[[:space:]].*\*/|\1|p' | tr -d ' '
}

# Helper: get sizeof a struct.
get_sizeof() {
    obj="$1"; struct="$2"
    pahole -C "$struct" "$obj" 2>/dev/null | grep '/\* size:' | \
        sed -n 's|.*size: \([0-9]*\).*|\1|p' | head -1
}

# Try a field across several candidate struct names (BoringSSL is C++ and may
# namespace structs as bssl::Name in DWARF). Echoes "offset|struct" on success.
get_offset_multi() {
    obj="$1"; field="$2"; shift 2
    for s in "$@"; do
        off=$(get_offset "$obj" "$s" "$field")
        if [ -n "$off" ]; then
            echo "${off}|${s}"
            return 0
        fi
    done
    return 0
}

# Object files in a cmake Debug build live under build/ as *.c.o / *.cc.o.
SSL_OBJ=$(find "$BUILD_DIR" -name 'ssl_lib.cc.o' -o -name 'ssl_lib.c.o' 2>/dev/null | head -1)
[ -z "$SSL_OBJ" ] && SSL_OBJ=$(find "$BUILD_DIR" -path '*ssl*' -name '*.o' 2>/dev/null | head -1)
T13_OBJ=$(find "$BUILD_DIR" -name 'tls13_enc.cc.o' -o -name 'tls_record.cc.o' 2>/dev/null | head -1)
# The crypto object must carry aead_aes_gcm_ctx and gcm128_key_st in its
# DWARF. Not every candidate does (cipher_extra's doesn't), and find's order
# is the directory's, which varies between builds: taking the first one found
# left every GCM offset null on some nights. Take the first candidate, in a
# fixed order, whose DWARF has both.
CRYPTO_OBJ=""
for name in e_aes.c.o e_aes.cc.o gcm.c.o gcm.cc.o bcm.c.o bcm.cc.o cipher_extra.c.o cipher_extra.cc.o; do
    for o in $(find "$BUILD_DIR" -name "$name" 2>/dev/null | sort); do
        if [ -n "$(get_offset "$o" aead_aes_gcm_ctx key)" ] && \
           [ -n "$(get_offset_multi "$o" aes gcm128_key_st gcm128_context GCM128_KEY)" ]; then
            CRYPTO_OBJ="$o"
            break 2
        fi
    done
done
[ -z "$CRYPTO_OBJ" ] && CRYPTO_OBJ=$(find "$BUILD_DIR" -name 'gcm.c.o' -o -name 'gcm.cc.o' -o -name 'e_aes.c.o' -o -name 'cipher_extra.c.o' 2>/dev/null | sort | head -1)
[ -z "$CRYPTO_OBJ" ] && CRYPTO_OBJ=$(find "$BUILD_DIR" -path '*crypto*' -name '*.o' 2>/dev/null | sort | head -1)
BIO_OBJ=$(find "$BUILD_DIR" -name 'bio.cc.o' -o -name 'bio.c.o' 2>/dev/null | head -1)

echo "=== BoringSSL Offset Discovery ===" >&2
echo "Version: $VERSION  Arch: $ARCH" >&2
echo "SSL object:    $SSL_OBJ" >&2
echo "TLS13 object:  $T13_OBJ" >&2
echo "Crypto object: $CRYPTO_OBJ" >&2
echo "BIO object:    $BIO_OBJ" >&2

# SSL* -> s3
# BoringSSL 0.20260803.0+ refactored the C shim: `ssl_st` became a 1-byte
# opaque shell (DECLARE_OPAQUE_STRUCT) and the real fields moved to
# bssl::SSLImpl, which derives from it. The empty base contributes zero
# bytes, so the numeric offsets are unchanged — only the DWARF name moved.
# Candidates are tried in order, so older tags still resolve via ssl_st.
r=$(get_offset_multi "$SSL_OBJ" "s3" "ssl_st" "SSLImpl" "bssl::SSL" "SSL")
SSL_TO_S3="${r%%|*}"; SSL_STRUCT="${r##*|}"

# SSL* -> wbio (socket fd recovery)
r=$(get_offset_multi "$SSL_OBJ" "wbio" "ssl_st" "SSLImpl" "bssl::SSL" "SSL")
SSL_TO_WBIO="${r%%|*}"

# SSL3_STATE -> aead_write_ctx
r=$(get_offset_multi "$SSL_OBJ" "aead_write_ctx" "ssl3_state_st" "bssl::SSL3_STATE" "SSL3_STATE")
S3_TO_AEAD="${r%%|*}"; S3_STRUCT="${r##*|}"

# SSL3_STATE -> version: the connection's protocol version (0x0303 TLS 1.2,
# 0x0304 TLS 1.3; 0 until negotiated). The data plane reads it at each write
# to know the records' layout (TLS 1.2's explicit nonce, TLS 1.3's inner
# content type), so a write that spans several records can be mapped onto
# them. SSLAEADContext kept its own copy (version_) only in older revisions.
r=$(get_offset_multi "$SSL_OBJ" "version" "ssl3_state_st" "bssl::SSL3_STATE" "SSL3_STATE")
S3_TO_VERSION="${r%%|*}"

# SSL3_STATE -> client_random: the ClientHello random of the connection. The
# data plane binds a memory-BIO write (Bun, whose BIO holds no socket) to the
# socket whose first ClientHello carried the same random.
r=$(get_offset_multi "$SSL_OBJ" "client_random" "ssl3_state_st" "bssl::SSL3_STATE" "SSL3_STATE")
S3_TO_CLIENT_RANDOM="${r%%|*}"

# SSL* -> max_send_fragment (uint16_t): the plaintext of every record of a
# write but its last (tls_write_app_data), which the data plane needs to find
# a memory-BIO write's records on the wire.
r=$(get_offset_multi "$SSL_OBJ" "max_send_fragment" "ssl_st" "SSLImpl" "bssl::SSL" "SSL")
SSL_TO_MAX_SEND_FRAGMENT="${r%%|*}"

# SSL* -> server: true for the server half of a connection (bool server : 1,
# set by SSL_set_accept_state). A bitfield: pahole prints "byte: bit size",
# the bit counted from the byte's least significant one (little-endian), and
# this reports the bit's offset from the SSL pointer, byte * 8 + bit. The data
# plane counts only client connections' memory-BIO records (membio_counts): a
# Bun server's SSLs would otherwise take entries no send of theirs uses, and
# evict the clients' on a busy server.
get_bit_offset() {
    obj="$1"; struct="$2"; field="$3"
    pahole -C "$struct" "$obj" 2>/dev/null | \
        grep -E "[[:space:]]${field}:1;" | head -1 | \
        sed -n 's|.*/\*[[:space:]]*\([0-9]*\):[[:space:]]*\([0-9]*\)[[:space:]].*\*/|\1 \2|p'
}
SSL_TO_SERVER_BIT=""
for s in ssl_st SSLImpl bssl::SSL SSL; do
    r=$(get_bit_offset "$SSL_OBJ" "$s" server)
    if [ -n "$r" ]; then SSL_TO_SERVER_BIT=$(( ${r% *} * 8 + ${r#* } )); break; fi
done

# SSL3_STATE -> write_sequence (uint64_t): the records sealed in the current
# write epoch. The data plane counts a memory-BIO connection's records (Bun)
# and checks the count against it, so a write it missed, a KeyUpdate or early
# data refuses the connection's writes instead of misplacing them.
r=$(get_offset_multi "$SSL_OBJ" "write_sequence" "ssl3_state_st" "bssl::SSL3_STATE" "SSL3_STATE")
S3_TO_WRITE_SEQUENCE="${r%%|*}"

# SSL3_STATE -> unreported_bytes_written (size_t) and pending_write
# (Span<const uint8_t>: data, then size): a write that returned
# SSL_ERROR_WANT_WRITE leaves one of them set until its retry completes, which
# tells the data plane a retried SSL_write from a new one.
r=$(get_offset_multi "$SSL_OBJ" "unreported_bytes_written" "ssl3_state_st" "bssl::SSL3_STATE" "SSL3_STATE")
S3_TO_UNREPORTED="${r%%|*}"
r=$(get_offset_multi "$SSL_OBJ" "pending_write" "ssl3_state_st" "bssl::SSL3_STATE" "SSL3_STATE")
S3_TO_PENDING_WRITE="${r%%|*}"

# SSLAEADContext -> ctx_ (EVP_AEAD_CTX)
r=$(get_offset_multi "$SSL_OBJ" "ctx_" "bssl::SSLAEADContext" "SSLAEADContext")
[ -z "${r%%|*}" ] && r=$(get_offset_multi "$SSL_OBJ" "ctx" "bssl::SSLAEADContext" "SSLAEADContext")
AEAD_TO_CTX="${r%%|*}"; AEAD_STRUCT="${r##*|}"

# EVP_AEAD_CTX -> state (embedded union holding the cipher-specific aead ctx).
# In modern BoringSSL the cipher state is INLINE (union evp_aead_ctx_st_state),
# not a pointer — so this is an additive offset, not a deref.
r=$(get_offset_multi "$SSL_OBJ" "state" "evp_aead_ctx_st" "EVP_AEAD_CTX")
[ -z "${r%%|*}" ] && r=$(get_offset_multi "$CRYPTO_OBJ" "state" "evp_aead_ctx_st" "EVP_AEAD_CTX")
CTX_TO_STATE="${r%%|*}"; EVP_AEAD_STRUCT="${r##*|}"

# aead_aes_gcm_ctx.key (GCM128_KEY) — offset of the gcm key within the inline
# aes-gcm aead state (0 in current BoringSSL).
r=$(get_offset_multi "$CRYPTO_OBJ" "key" "aead_aes_gcm_ctx")
AEAD_GCM_KEY="${r%%|*}"

# GCM ghash table (Htable) within gcm128_key_st (offset 0). The 16 bytes here
# are the first GHASH-table entry, NOT the raw subkey — kloak's BPF recovers
# raw H from it (see the BoringSSL branch in bpf/tls_uprobe.c).
r=$(get_offset_multi "$CRYPTO_OBJ" "Htable" "gcm128_key_st" "gcm128_context" "GCM128_KEY")
[ -z "${r%%|*}" ] && r=$(get_offset_multi "$CRYPTO_OBJ" "H" "gcm128_key_st" "gcm128_context" "GCM128_KEY")
GCM_H_OFFSET="${r%%|*}"; GCM_STRUCT="${r##*|}"

# gcm128_key_st.aes (AES_KEY) — kloak reads the round-key schedule here and
# recomputes H = AES_encrypt(0) in-kernel (BoringSSL doesn't persist raw H).
r=$(get_offset_multi "$CRYPTO_OBJ" "aes" "gcm128_key_st" "gcm128_context" "GCM128_KEY")
GCM_AES_OFF="${r%%|*}"

# AEADToH collapses the embedded hops SSLAEADContext.ctx_ → EVP_AEAD_CTX.state
# → aead_aes_gcm_ctx.key → gcm128_key.Htable into one additive offset from the
# SSLAEADContext pointer (the GHASH table — for reference/debug only).
AEAD_TO_H=""
if [ -n "$AEAD_TO_CTX" ] && [ -n "$CTX_TO_STATE" ] && [ -n "$AEAD_GCM_KEY" ] && [ -n "$GCM_H_OFFSET" ]; then
    AEAD_TO_H=$((AEAD_TO_CTX + CTX_TO_STATE + AEAD_GCM_KEY + GCM_H_OFFSET))
fi

# AEADToAESKey collapses SSLAEADContext.ctx_ → EVP_AEAD_CTX.state →
# aead_aes_gcm_ctx.key → gcm128_key.aes into one additive offset to AES_KEY.rd_key.
AEAD_TO_AESKEY=""
if [ -n "$AEAD_TO_CTX" ] && [ -n "$CTX_TO_STATE" ] && [ -n "$AEAD_GCM_KEY" ] && [ -n "$GCM_AES_OFF" ]; then
    AEAD_TO_AESKEY=$((AEAD_TO_CTX + CTX_TO_STATE + AEAD_GCM_KEY + GCM_AES_OFF))
fi

# SSLAEADContext -> fixed_nonce_: the AEAD's fixed nonce (TLS 1.3: the
# 12-byte write IV, XORed with each record's sequence number). The data plane
# checks the record it takes as a memory-BIO connection's first counted one
# (Bun) against the keystream of the count's first sequence number, which
# places the count exactly.
r=$(get_offset_multi "$SSL_OBJ" "fixed_nonce_" "bssl::SSLAEADContext" "SSLAEADContext")
[ -z "${r%%|*}" ] && r=$(get_offset_multi "$SSL_OBJ" "fixed_nonce" "bssl::SSLAEADContext" "SSLAEADContext")
AEAD_TO_FIXED_NONCE="${r%%|*}"

# BIO -> num (socket fd). The same 0.20260803.0+ refactor renamed the real BIO
# struct to bssl::Bio (opaque `bio_st` shell), and the definition only lands
# in bio.cc.o's DWARF — ssl_lib/gcm TUs reference BIO only as an opaque
# pointer, which is why this never resolved pre-refactor.
r=$(get_offset_multi "$BIO_OBJ" "num" "bio_st" "Bio" "bssl::BIO" "BIO")
[ -z "${r%%|*}" ] && r=$(get_offset_multi "$SSL_OBJ" "num" "bio_st" "bssl::BIO" "BIO")
[ -z "${r%%|*}" ] && r=$(get_offset_multi "$CRYPTO_OBJ" "num" "bio_st" "BIO")
BIO_NUM="${r%%|*}"

# Dump the relevant struct layouts to stderr so the deref-vs-embed semantics
# of each hop can be confirmed when calibrating the BPF walk.
echo "" >&2
echo "=== struct dumps ===" >&2
for sp in "$SSL_STRUCT:$SSL_OBJ" "$S3_STRUCT:$SSL_OBJ" "$AEAD_STRUCT:$SSL_OBJ" \
          "$EVP_AEAD_STRUCT:$CRYPTO_OBJ" "$GCM_STRUCT:$CRYPTO_OBJ"; do
    s="${sp%%:*}"; o="${sp##*:}"
    [ -n "$s" ] || continue
    echo "--- $s ($o) ---" >&2
    pahole -C "$s" "$o" 2>/dev/null | head -60 >&2 || true
done

SIZEOF_SSL=$(get_sizeof "$SSL_OBJ" "${SSL_STRUCT:-ssl_st}")
SIZEOF_S3=$(get_sizeof "$SSL_OBJ" "${S3_STRUCT:-ssl3_state_st}")

cat <<EOF
{
  "library": "BoringSSL",
  "version": "${VERSION}",
  "arch": "${ARCH}",
  "chain": "boringssl",
  "structs": {
    "ssl": "${SSL_STRUCT:-unknown}",
    "s3": "${S3_STRUCT:-unknown}",
    "aead_ctx": "${AEAD_STRUCT:-unknown}",
    "evp_aead_ctx": "${EVP_AEAD_STRUCT:-unknown}",
    "gcm_key": "${GCM_STRUCT:-unknown}"
  },
  "offsets": {
    "ssl_to_s3": ${SSL_TO_S3:-null},
    "ssl_to_wbio": ${SSL_TO_WBIO:-null},
    "s3_to_aead_write_ctx": ${S3_TO_AEAD:-null},
    "s3_to_version": ${S3_TO_VERSION:-null},
    "aead_to_ctx": ${AEAD_TO_CTX:-null},
    "ctx_to_state": ${CTX_TO_STATE:-null},
    "aead_gcm_key": ${AEAD_GCM_KEY:-null},
    "gcm_h_offset": ${GCM_H_OFFSET:-null},
    "gcm_aes_offset": ${GCM_AES_OFF:-null},
    "aead_to_h": ${AEAD_TO_H:-null},
    "aead_to_aeskey": ${AEAD_TO_AESKEY:-null},
    "bio_num_offset": ${BIO_NUM:-null},
    "s3_to_client_random": ${S3_TO_CLIENT_RANDOM:-null},
    "ssl_to_max_send_fragment": ${SSL_TO_MAX_SEND_FRAGMENT:-null},
    "s3_to_write_sequence": ${S3_TO_WRITE_SEQUENCE:-null},
    "s3_to_unreported_bytes_written": ${S3_TO_UNREPORTED:-null},
    "s3_to_pending_write": ${S3_TO_PENDING_WRITE:-null},
    "aead_to_fixed_nonce": ${AEAD_TO_FIXED_NONCE:-null},
    "ssl_to_server_bit": ${SSL_TO_SERVER_BIT:-null}
  },
  "sizes": {
    "SSL": ${SIZEOF_SSL:-null},
    "SSL3_STATE": ${SIZEOF_S3:-null}
  },
  "kloak_config": {
    "SSLToS3": ${SSL_TO_S3:-null},
    "S3ToAEAD": ${S3_TO_AEAD:-null},
    "S3ToVersion": ${S3_TO_VERSION:-null},
    "AEADToAESKey": ${AEAD_TO_AESKEY:-null},
    "SSLToWBIO": ${SSL_TO_WBIO:-null},
    "BIOToNum": ${BIO_NUM:-null},
    "S3ToClientRandom": ${S3_TO_CLIENT_RANDOM:-null},
    "SSLToMaxSendFragment": ${SSL_TO_MAX_SEND_FRAGMENT:-null},
    "S3ToWriteSequence": ${S3_TO_WRITE_SEQUENCE:-null},
    "S3ToUnreportedBytes": ${S3_TO_UNREPORTED:-null},
    "S3ToPendingWrite": ${S3_TO_PENDING_WRITE:-null},
    "AEADToFixedNonce": ${AEAD_TO_FIXED_NONCE:-null},
    "SSLToServerBit": ${SSL_TO_SERVER_BIT:-null}
  }
}
EOF
