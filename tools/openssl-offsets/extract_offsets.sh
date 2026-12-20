#!/bin/sh
# Extract kloak-required OpenSSL struct offsets using pahole (DWARF debug info).
# Run inside the OpenSSL build directory after `make build_sw` with -g.

set -e

OPENSSL_VERSION=$(grep 'OPENSSL_VERSION_TEXT' include/openssl/opensslv.h 2>/dev/null | sed 's/.*"\(.*\)".*/\1/' || echo "unknown")
ARCH=$(uname -m)

# Helper: get offset of a field from pahole output
# Usage: get_offset <object_file> <struct_name> <field_name>
get_offset() {
    local obj="$1" struct="$2" field="$3"
    pahole -C "$struct" "$obj" 2>/dev/null | \
        grep -E "[[:space:]]${field}[;[]" | head -1 | \
        sed -n 's|.*/\*[[:space:]]*\([0-9]*\)[[:space:]].*\*/|\1|p' | tr -d ' '
}

# Helper: get sizeof
get_sizeof() {
    local obj="$1" struct="$2"
    pahole -C "$struct" "$obj" 2>/dev/null | grep '\/\* size:' | \
        sed -n 's|.*size: \([0-9]*\).*|\1|p' | head -1
}

# Find object files (OpenSSL 3.x prefixes with libssl-lib- or libcrypto-lib-)
SSL_OBJ=$(find . -name '*s3_lib.o' | head -1)
EVP_OBJ=$(find . -name '*evp_enc.o' | head -1)
MODES_OBJ=$(find . -name '*gcm128.o' | head -1)
PROV_OBJ=$(find . -name '*ciphercommon_gcm.o' -o -name '*cipher_aes_gcm.o' -o -name '*gcm_hw.o' | head -1)
# OSSL_RECORD_LAYER is in the record layer source files
REC_OBJ=$(find . -name '*tls_common.o' -o -name '*tlsrecord.o' | head -1)

# SSL_CONNECTION offsets (3.2+) or ssl_st (3.0-3.1)
# Try ssl_connection_st first, fall back to ssl_st
SSL_STRUCT="ssl_connection_st"
SSL_TO_VERSION=$(get_offset "$SSL_OBJ" "$SSL_STRUCT" "version")
if [ -z "$SSL_TO_VERSION" ]; then
    SSL_STRUCT="ssl_st"
    SSL_TO_VERSION=$(get_offset "$SSL_OBJ" "$SSL_STRUCT" "version")
fi
SIZEOF_SSL_CONNECTION=$(get_sizeof "$SSL_OBJ" "$SSL_STRUCT")

# ssl_to_wbio: SSL/SSL_CONNECTION → wbio BIO* field.
# 3-hop (3.0/3.1): ssl_st.wbio is a direct field (offset 24).
# 4-hop (3.2+):    try ssl_connection_st.wbio directly; if wbio lives
# inside an embedded ssl_st, fall back to ssl_connection_st.ssl + ssl_st.wbio.
SSL_TO_WBIO=$(get_offset "$SSL_OBJ" "$SSL_STRUCT" "wbio")
if [ -z "$SSL_TO_WBIO" ] && [ "$SSL_STRUCT" = "ssl_connection_st" ]; then
    SSL_ST_IN_CONN=$(get_offset "$SSL_OBJ" "ssl_connection_st" "ssl")
    WBIO_IN_SSL_ST=$(get_offset "$SSL_OBJ" "ssl_st" "wbio")
    if [ -n "$SSL_ST_IN_CONN" ] && [ -n "$WBIO_IN_SSL_ST" ]; then
        SSL_TO_WBIO=$((SSL_ST_IN_CONN + WBIO_IN_SSL_ST))
    fi
fi

# rlayer.wrl (3.2+ only — nested struct)
RLAYER_OFFSET=$(get_offset "$SSL_OBJ" "$SSL_STRUCT" "rlayer")
WRL_IN_RLAYER=$(get_offset "$SSL_OBJ" "record_layer_st" "wrl")
# For 3.0-3.1: enc_write_ctx directly on the SSL struct
SSL_TO_ENC_WRITE_CTX=$(get_offset "$SSL_OBJ" "$SSL_STRUCT" "enc_write_ctx")

SSL_TO_WRL=""
if [ -n "$RLAYER_OFFSET" ] && [ -n "$WRL_IN_RLAYER" ]; then
    SSL_TO_WRL=$((RLAYER_OFFSET + WRL_IN_RLAYER))
fi

# OSSL_RECORD_LAYER.enc_ctx (4-hop chain, 3.2+)
WRL_TO_ENC_CTX=""
if [ -n "$REC_OBJ" ]; then
    WRL_TO_ENC_CTX=$(get_offset "$REC_OBJ" "ossl_record_layer_st" "enc_ctx")
fi

# EVP_CIPHER_CTX.algctx
ENC_CTX_TO_ALGCTX=$(get_offset "$EVP_OBJ" "evp_cipher_ctx_st" "algctx")
# EVP_CIPHER_CTX.encrypt: the data plane's direction gate (1 = encrypts) on the
# context the chain reaches, so a read-side context is never used for writes.
ENC_CTX_TO_ENCRYPT=$(get_offset "$EVP_OBJ" "evp_cipher_ctx_st" "encrypt")

# SSL_CONNECTION.s3.client_random: the connection's ClientHello random. The
# data plane binds a memory-BIO write (Node, Python's SSLObject), whose BIO
# holds no socket, to the socket whose first ClientHello carried that random.
# s3 is an inline anonymous struct: pahole prints its members at their offsets
# in SSL_CONNECTION.
SSL_TO_CLIENT_RANDOM=$(get_offset "$SSL_OBJ" "$SSL_STRUCT" "client_random")

# BIO.num_write: the bytes written to a BIO so far. Read from the SSL's wbio
# when a write starts, it is the write's first record's offset in the TLS
# byte stream (its ClientHello at 0), which anchors a memory-BIO write's
# records on the wire.
BIO_OBJ=$(find . -name '*bio_lib.o' | head -1)
BIO_TO_NUM_WRITE=$(get_offset "$BIO_OBJ" "bio_st" "num_write")

# TLS 1.3 record padding (SSL_CTX_set_block_padding[_ex],
# SSL_CTX_set_record_padding_callback): a padded record's plaintext is shorter
# than its length, which the tc ledger cannot place, so the data plane refuses
# the writes of a TLS 1.3 connection that pads (ossl_write_pads). Where the
# settings live:
# - 3.0/3.1: ssl_st.record_padding_cb / block_padding, read by do_ssl3_write
#   as it seals each record.
# - 3.2+: SSL_CONNECTION.rlayer (record_layer_st) .record_padding_cb /
#   block_padding / hs_padding (3.4+), copied into each write record layer
#   (OSSL_RECORD_LAYER.padding: the callback's wrapper, set only when the SSL
#   had a callback; .block_padding / .hs_padding) when it is created: at
#   SSL_new and each new epoch (the handshake keys, the application keys, a
#   KeyUpdate). The record layer pads; the SSL's copy is what its next record
#   layer will. The data plane reads both.
# A function pointer prints as `size_t (*record_padding_cb)(...)` in pahole.
get_offset_fnptr() {
    local obj="$1" struct="$2" field="$3"
    pahole -C "$struct" "$obj" 2>/dev/null | \
        grep -E "\(\*${field}\)\(" | head -1 | \
        sed -n 's|.*/\*[[:space:]]*\([0-9]*\)[[:space:]].*\*/|\1|p' | tr -d ' '
}
# hs_padding (handshake and alert records, SSL_CTX_set_block_padding_ex) is
# new in 3.4: 0 (none) before, and a release from 3.4 on without it is a
# layout change (null).
HS_PADDING_SINCE_34=0
case "$OPENSSL_VERSION" in
    "OpenSSL 3."[0-3]"."*) ;;
    *) HS_PADDING_SINCE_34=1 ;;
esac
hs_or_none() { # hs_or_none <offset>: the offset, or 0 / empty (see above)
    if [ -n "$1" ]; then echo "$1"; elif [ "$HS_PADDING_SINCE_34" = 0 ]; then echo 0; fi
}
SSL_TO_PAD_CB="" SSL_TO_BLOCK_PAD="" SSL_TO_HS_PAD=""
WRL_TO_PAD_CB="" WRL_TO_BLOCK_PAD="" WRL_TO_HS_PAD=""
if [ "$SSL_STRUCT" = "ssl_st" ]; then
    SSL_TO_PAD_CB=$(get_offset_fnptr "$SSL_OBJ" ssl_st record_padding_cb)
    SSL_TO_BLOCK_PAD=$(get_offset "$SSL_OBJ" ssl_st block_padding)
    SSL_TO_HS_PAD=0
    WRL_TO_PAD_CB=0 WRL_TO_BLOCK_PAD=0 WRL_TO_HS_PAD=0
elif [ -n "$RLAYER_OFFSET" ]; then
    rl_cb=$(get_offset_fnptr "$SSL_OBJ" record_layer_st record_padding_cb)
    rl_block=$(get_offset "$SSL_OBJ" record_layer_st block_padding)
    rl_hs=$(get_offset "$SSL_OBJ" record_layer_st hs_padding)
    [ -n "$rl_cb" ] && SSL_TO_PAD_CB=$((RLAYER_OFFSET + rl_cb))
    [ -n "$rl_block" ] && SSL_TO_BLOCK_PAD=$((RLAYER_OFFSET + rl_block))
    if [ -n "$rl_hs" ]; then SSL_TO_HS_PAD=$((RLAYER_OFFSET + rl_hs)); else SSL_TO_HS_PAD=$(hs_or_none ""); fi
    if [ -n "$REC_OBJ" ]; then
        WRL_TO_PAD_CB=$(get_offset "$REC_OBJ" ossl_record_layer_st padding)
        WRL_TO_BLOCK_PAD=$(get_offset "$REC_OBJ" ossl_record_layer_st block_padding)
        WRL_TO_HS_PAD=$(hs_or_none "$(get_offset "$REC_OBJ" ossl_record_layer_st hs_padding)")
    fi
fi

# GCM128_CONTEXT.H
GCM128_H_OFFSET=$(get_offset "$MODES_OBJ" "gcm128_context" "H")

# PROV_GCM_CTX.gcm (provider-internal)
ALGCTX_TO_GCM=""
if [ -n "$PROV_OBJ" ]; then
    ALGCTX_TO_GCM=$(get_offset "$PROV_OBJ" "prov_gcm_ctx_st" "gcm")
fi

# Compute algctx_to_h = PROV_GCM_CTX.gcm + GCM128_CONTEXT.H
ALGCTX_TO_H=""
if [ -n "$ALGCTX_TO_GCM" ] && [ -n "$GCM128_H_OFFSET" ]; then
    ALGCTX_TO_H=$((ALGCTX_TO_GCM + GCM128_H_OFFSET))
fi

# ---------------------------------------------------------------------------
# GCM self-pointer gate + AVX-512 HashKey_1 (issue #275), consumed by
# ossl_read_gcm_h in pkg/ebpf/bpf/tls_uprobe.c.
# ---------------------------------------------------------------------------

# Like get_offset, but for a member declared as an inline union/struct: pahole
# prints the members of `union { ... } ks;` first, so the offset of the member
# itself is on its closing `} ks;` line.
get_offset_closing() {
    local obj="$1" struct="$2" field="$3"
    pahole -C "$struct" "$obj" 2>/dev/null | \
        grep -E "^[[:space:]]*}[[:space:]]*${field};" | head -1 | \
        sed -n 's|.*/\*[[:space:]]*\([0-9]*\)[[:space:]].*\*/|\1|p' | tr -d ' '
}

# GCM128_CONTEXT.key: every keyed OpenSSL GCM context points it at its own
# PROV_AES_GCM_CTX.ks (CRYPTO_gcm128_init / vaes_gcm_setkey).
GCM128_KEY_OFFSET=$(get_offset "$MODES_OBJ" "gcm128_context" "key")
GCM128_HTABLE_OFFSET=$(get_offset "$MODES_OBJ" "gcm128_context" "Htable")
ALGCTX_TO_GCM_KEY=""
if [ -n "$ALGCTX_TO_GCM" ] && [ -n "$GCM128_KEY_OFFSET" ]; then
    ALGCTX_TO_GCM_KEY=$((ALGCTX_TO_GCM + GCM128_KEY_OFFSET))
fi

# PROV_AES_GCM_CTX.ks — looked up in the AES-GCM objects specifically (the
# shared PROV_OBJ glob above may resolve to ciphercommon_gcm.o). The union
# follows the PROV_GCM_CTX base at its 8-byte alignment; anything else means
# the layout changed, so emit null and fail loudly.
AES_GCM_OBJ=$(find . -name '*cipher_aes_gcm.o' -o -name '*cipher_aes_gcm_hw.o' | head -1)
ALGCTX_TO_KS=""
if [ -n "$AES_GCM_OBJ" ]; then
    ALGCTX_TO_KS=$(get_offset_closing "$AES_GCM_OBJ" "prov_aes_gcm_ctx_st" "ks")
fi
SIZEOF_PROV_GCM_FOR_KS=$(get_sizeof "$PROV_OBJ" "prov_gcm_ctx_st" 2>/dev/null)
if [ -n "$ALGCTX_TO_KS" ] && [ -n "$SIZEOF_PROV_GCM_FOR_KS" ] && \
   [ "$ALGCTX_TO_KS" -ne $(( (SIZEOF_PROV_GCM_FOR_KS + 7) / 8 * 8 )) ]; then
    echo "WARNING: PROV_AES_GCM_CTX.ks at $ALGCTX_TO_KS, expected right after the ${SIZEOF_PROV_GCM_FOR_KS}-byte PROV_GCM_CTX" >&2
    ALGCTX_TO_KS=""
fi

# HashKey_1 — OpenSSL >= 3.1 on x86-64 with AVX-512 + VAES + VPCLMULQDQ runs
# vaes_gcm, which never writes GCM128_CONTEXT.H; ossl_aes_gcm_init_avx512
# stores HashKey_1 = bswap128(H)<<1 mod POLY in Htable instead, and the data
# plane inverts it. That inversion is only correct for the exact layout and
# transform checked below, so the offset is emitted only when every check
# passes; otherwise 0 (recovery disabled) with status "unrecognized", which
# fails TestOpenSSLOffsets_AgainstReferenceJSON until a human reviews it. The
# checks read sources, not built objects, so both arches agree. They find the
# C code by what it defines, not by file name: 4.1 moved it from
# cipher_aes_gcm_hw_{aesni,vaes_avx512}.inc into cipher_aes_hw_aesni.c.
AVX512_PL=crypto/modes/asm/aes-gcm-avx512.pl
CIPHERS_DIR=providers/implementations/ciphers

# Prints the one cipher source that matches the ERE $1; fails if none or
# several do.
cipher_source() {
    local files
    files=$(grep -lE "$1" "$CIPHERS_DIR"/*.c "$CIPHERS_DIR"/*.inc 2>/dev/null || true)
    if [ -z "$files" ] || [ "$(printf '%s\n' "$files" | wc -l)" -ne 1 ]; then
        echo "hkey1: expected one file in $CIPHERS_DIR matching '$1', found: $(printf '%s' "${files:-none}" | tr '\n' ' ')" >&2
        return 1
    fi
    printf '%s\n' "$files"
}

# Prints the definition of the PROV_GCM_HW getter $2 in file $1.
gcm_hw_getter() {
    awk -v name="$2" 'index($0, "const PROV_GCM_HW *" name "(") == 1 { f = 1 } f { print } f && /^}/ { exit }' "$1"
}

# The instruction sequence (comments and whitespace stripped) between
# HashKey = AES_K(0) and the HashKey_1 store that gf128_halve_to_h inverts.
VAES_HKEY1_EXPECTED_ASM='vpshufb SHUF_MASK(%rip),%xmm16,%xmm16
vmovdqa64 %xmm16,%xmm2
vpsllq \$1,%xmm16,%xmm16
vpsrlq \$63,%xmm2,%xmm2
vmovdqa %xmm2,%xmm1
vpslldq \$8,%xmm2,%xmm2
vpsrldq \$8,%xmm1,%xmm1
vporq %xmm2,%xmm16,%xmm16
vpshufd \$0b00100100,%xmm1,%xmm2
vpcmpeqd TWOONE(%rip),%xmm2,%xmm2
vpand POLY(%rip),%xmm2,%xmm2
vpxorq %xmm2,%xmm16,%xmm16
vmovdqu64 %xmm16,@{[HashKeyByIdx(1,$arg2)]}'

# Prints "<HashKey_1 offset in GCM128_CONTEXT> <asm Htable offset>" when the
# tree matches; returns non-zero (printing the reason to stderr) otherwise.
vaes_hkey1_offset() {
    # (a) The x86 dispatch still chooses only between these three GCM paths.
    # Up to 4.0 the getter that returns vaes_gcm (ossl_prov_aes_hw_gcm) also
    # returns the other two; from 4.1 it (ossl_prov_aes_hw_gcm_aesni) returns
    # NULL without AES-NI, which the generic ossl_prov_aes_hw_gcm replaces.
    x86_src=$(cipher_source 'return &vaes_gcm;') || return 1
    x86_getter=$(awk '/^const PROV_GCM_HW \*[a-z0-9_]+\(/ { name = $0; sub(/^const PROV_GCM_HW \*/, "", name); sub(/\(.*/, "", name) }
                      /return &vaes_gcm;/ { print name; exit }' "$x86_src")
    x86_body=$(gcm_hw_getter "$x86_src" "$x86_getter")
    if [ -z "$x86_body" ]; then
        echo "hkey1: no PROV_GCM_HW getter returns vaes_gcm in $x86_src" >&2; return 1
    fi
    targets=$(printf '%s\n' "$x86_body" | grep -o 'return &[a-z0-9_]*' | sed 's/return &//')
    if printf '%s\n' "$x86_body" | grep -qF 'return NULL;'; then
        generic_src=$(cipher_source '^const PROV_GCM_HW \*ossl_prov_aes_hw_gcm\(size_t keybits\)') || return 1
        generic_body=$(gcm_hw_getter "$generic_src" ossl_prov_aes_hw_gcm)
        if ! printf '%s\n' "$generic_body" | grep -qF "= ${x86_getter}();"; then
            echo "hkey1: ossl_prov_aes_hw_gcm in $generic_src no longer calls $x86_getter" >&2; return 1
        fi
        targets="$targets
$(printf '%s\n' "$generic_body" | grep -o '&[a-z_][a-z0-9_]*' | sed 's/&//')"
    fi
    dispatch=$(printf '%s\n' "$targets" | grep . | LC_ALL=C sort -u | tr '\n' ' ')
    if [ "$dispatch" != "aes_gcm aesni_gcm vaes_gcm " ]; then
        echo "hkey1: unexpected GCM dispatch in $x86_getter: $dispatch" >&2; return 1
    fi
    # (b) vaes_gcm_setkey zeroes the context and leaves H to the asm.
    vaes_src=$(cipher_source '^static int vaes_gcm_setkey\(') || return 1
    setkey=$(sed -n '/^static int vaes_gcm_setkey/,/^}/p' "$vaes_src")
    for want in 'memset(gcmctx, 0, sizeof(*gcmctx));' 'gcmctx->key = ks;' \
                'ossl_aes_gcm_init_avx512(ks, gcmctx);'; do
        if ! printf '%s\n' "$setkey" | grep -qF "$want"; then
            echo "hkey1: vaes_gcm_setkey lacks: $want" >&2; return 1
        fi
    done
    # (c) HashKey = AES_K(0), then exactly the expected transform and store.
    init=$(awk '/^ossl_aes_gcm_init_avx512:/{f=1} f{print} f&&/^\.Labort_init:/{exit}' "$AVX512_PL")
    if ! printf '%s\n' "$init" | grep -qE '"vpxorq[[:space:]]+%xmm16,%xmm16,%xmm16' || \
       ! printf '%s\n' "$init" | grep -qF 'ENCRYPT_SINGLE_BLOCK("$arg1", "%xmm16"'; then
        echo "hkey1: HashKey is no longer AES_K(0) of a zeroed xmm16" >&2; return 1
    fi
    asm=$(printf '%s\n' "$init" | \
        awk '/vpshufb[[:space:]]+SHUF_MASK\(%rip\),%xmm16,%xmm16/{p=1} p{print} p&&/HashKeyByIdx\(1,/{exit}' | \
        sed 's/#.*//' | tr -s ' \t' ' ' | sed 's/^ //;s/ $//' | grep -v '^$')
    if [ "$asm" != "$VAES_HKEY1_EXPECTED_ASM" ]; then
        echo "hkey1: HashKey_1 precompute differs from the inverted transform" >&2; return 1
    fi
    # (d) The constants that transform depends on.
    grep -qE '^POLY:[[:space:]]+\.quad[[:space:]]+0x0000000000000001,[[:space:]]*0xC200000000000000[[:space:]]*$' "$AVX512_PL" && \
    grep -qE '^TWOONE:[[:space:]]+\.quad[[:space:]]+0x0000000000000001,[[:space:]]*0x0000000100000000[[:space:]]*$' "$AVX512_PL" && \
    grep -A1 '^SHUF_MASK:' "$AVX512_PL" | grep -qE '\.quad[[:space:]]+0x08090A0B0C0D0E0F,[[:space:]]*0x0001020304050607' || {
        echo "hkey1: POLY/TWOONE/SHUF_MASK constants changed" >&2; return 1; }
    # (e) Evaluate the asm's own HashKey_1 context offset.
    perl -e '
        my $src = do { local $/; <STDIN> };
        my $code = "";
        for my $n (qw(AES_BLOCK_SIZE HKEYS_CONTEXT_CAPACITY CTX_OFFSET_HTable)) {
            $src =~ /^(my \$$n\s*=[^;]*;)/m or die "missing \$$n\n";
            $code .= "$1\n";
        }
        $src =~ /^(sub HashKeyOffsetByIdx \{.*?^\})/ms or die "missing HashKeyOffsetByIdx\n";
        $code .= "$1\nprint HashKeyOffsetByIdx(1, \"context\"), \" \", \$CTX_OFFSET_HTable, \"\\n\";\n";
        eval $code; die $@ if $@;
    ' < "$AVX512_PL"
}

ALGCTX_TO_VAES_HKEY1=0
VAES_HKEY1_STATUS="not_applicable"   # no AVX-512 GCM path in this version (3.0)
VAES_HKEY1_REASON=""
if [ -f "$AVX512_PL" ]; then
    VAES_HKEY1_STATUS="unrecognized"
    hkey1_log=$(mktemp)
    if offs=$(vaes_hkey1_offset 2>"$hkey1_log"); then
        hkey1_in_gcm=${offs% *}
        asm_htable=${offs#* }
        if [ -n "$ALGCTX_TO_GCM" ] && [ "$asm_htable" = "$GCM128_HTABLE_OFFSET" ]; then
            ALGCTX_TO_VAES_HKEY1=$((ALGCTX_TO_GCM + hkey1_in_gcm))
            VAES_HKEY1_STATUS="ok"
        else
            echo "hkey1: asm Htable offset $asm_htable != pahole $GCM128_HTABLE_OFFSET" >>"$hkey1_log"
        fi
    fi
    VAES_HKEY1_REASON=$(cat "$hkey1_log")
    rm -f "$hkey1_log"
    [ -z "$VAES_HKEY1_REASON" ] || printf '%s\n' "$VAES_HKEY1_REASON" >&2
fi

# An unrecognized layout carries its reason in the JSON, so the auto-PR and the
# reference-JSON test say which check failed.
VAES_HKEY1_REASON_FIELD=""
if [ "$VAES_HKEY1_STATUS" = "unrecognized" ]; then
    VAES_HKEY1_REASON_FIELD="
  \"vaes_hkey1_reason\": $(printf '%s' "${VAES_HKEY1_REASON:-no reason reported}" | jq -Rs .),"
fi

# Chain type
CHAIN="unknown"
if [ -n "$SSL_TO_WRL" ] && [ -n "$WRL_TO_ENC_CTX" ]; then
    CHAIN="4-hop"
elif [ -n "$SSL_TO_ENC_WRITE_CTX" ]; then
    CHAIN="3-hop"
fi

# Sizes
SIZEOF_SSL_CONNECTION=$(get_sizeof "$SSL_OBJ" "ssl_connection_st")
SIZEOF_EVP_CIPHER_CTX=$(get_sizeof "$EVP_OBJ" "evp_cipher_ctx_st")
SIZEOF_GCM128=$(get_sizeof "$MODES_OBJ" "gcm128_context")
SIZEOF_PROV_GCM=$(get_sizeof "$PROV_OBJ" "prov_gcm_ctx_st" 2>/dev/null)

cat <<EOF
{
  "openssl_version": "${OPENSSL_VERSION}",
  "arch": "${ARCH}",
  "chain": "${CHAIN}",
  "vaes_hkey1_status": "${VAES_HKEY1_STATUS}",${VAES_HKEY1_REASON_FIELD}
  "offsets": {
    "ssl_to_wrl": ${SSL_TO_WRL:-null},
    "ssl_to_enc_write_ctx": ${SSL_TO_ENC_WRITE_CTX:-null},
    "wrl_to_enc_ctx": ${WRL_TO_ENC_CTX:-null},
    "enc_ctx_to_algctx": ${ENC_CTX_TO_ALGCTX:-null},
    "enc_ctx_to_encrypt": ${ENC_CTX_TO_ENCRYPT:-null},
    "algctx_to_gcm": ${ALGCTX_TO_GCM:-null},
    "gcm128_h_offset": ${GCM128_H_OFFSET:-null},
    "algctx_to_h": ${ALGCTX_TO_H:-null},
    "gcm128_key_offset": ${GCM128_KEY_OFFSET:-null},
    "gcm128_htable_offset": ${GCM128_HTABLE_OFFSET:-null},
    "algctx_to_gcm_key": ${ALGCTX_TO_GCM_KEY:-null},
    "algctx_to_ks": ${ALGCTX_TO_KS:-null},
    "algctx_to_vaes_hkey1": ${ALGCTX_TO_VAES_HKEY1},
    "ssl_to_version": ${SSL_TO_VERSION:-null},
    "ssl_to_wbio": ${SSL_TO_WBIO:-null},
    "ssl_to_client_random": ${SSL_TO_CLIENT_RANDOM:-null},
    "bio_to_num_write": ${BIO_TO_NUM_WRITE:-null},
    "ssl_to_padding_cb": ${SSL_TO_PAD_CB:-null},
    "ssl_to_block_padding": ${SSL_TO_BLOCK_PAD:-null},
    "ssl_to_hs_padding": ${SSL_TO_HS_PAD:-null},
    "wrl_to_padding_cb": ${WRL_TO_PAD_CB:-null},
    "wrl_to_block_padding": ${WRL_TO_BLOCK_PAD:-null},
    "wrl_to_hs_padding": ${WRL_TO_HS_PAD:-null}
  },
  "sizes": {
    "SSL_CONNECTION": ${SIZEOF_SSL_CONNECTION:-null},
    "EVP_CIPHER_CTX": ${SIZEOF_EVP_CIPHER_CTX:-null},
    "GCM128_CONTEXT": ${SIZEOF_GCM128:-null},
    "PROV_GCM_CTX": ${SIZEOF_PROV_GCM:-null}
  },
  "kloak_config": {
$(if [ "$CHAIN" = "3-hop" ]; then
    echo "    \"SSLToWRL\": ${SSL_TO_ENC_WRITE_CTX:-null},"
    echo "    \"WRLToEncCtx\": 0,"
else
    echo "    \"SSLToWRL\": ${SSL_TO_WRL:-null},"
    echo "    \"WRLToEncCtx\": ${WRL_TO_ENC_CTX:-null},"
fi)
    "EncCtxToAlgctx": ${ENC_CTX_TO_ALGCTX:-null},
    "AlgctxToH": ${ALGCTX_TO_H:-null},
    "SSLToVersion": ${SSL_TO_VERSION:-null},
    "SSLToWBIO": ${SSL_TO_WBIO:-null},
    "AlgctxToGCMKey": ${ALGCTX_TO_GCM_KEY:-null},
    "AlgctxToKeySched": ${ALGCTX_TO_KS:-null},
    "AlgctxToVAESHKey1": ${ALGCTX_TO_VAES_HKEY1},
    "EncCtxToEncrypt": ${ENC_CTX_TO_ENCRYPT:-null},
    "SSLToClientRandom": ${SSL_TO_CLIENT_RANDOM:-null},
    "BIOToNumWrite": ${BIO_TO_NUM_WRITE:-null},
    "SSLToPaddingCb": ${SSL_TO_PAD_CB:-null},
    "SSLToBlockPadding": ${SSL_TO_BLOCK_PAD:-null},
    "SSLToHSPadding": ${SSL_TO_HS_PAD:-null},
    "WRLToPaddingCb": ${WRL_TO_PAD_CB:-null},
    "WRLToBlockPadding": ${WRL_TO_BLOCK_PAD:-null},
    "WRLToHSPadding": ${WRL_TO_HS_PAD:-null}
  }
}
EOF
