#!/usr/bin/env bash
# Reads the struct offsets kloak's OpenSSL row needs from a distro build's own
# debug info (gdb, which reads the dwz-compressed DWARF distros ship; pahole
# does not) and prints a result JSON in the shape of extract_offsets.sh's, so
# pkg/ebpf's tests can compare it with the row kloak uses for its version.
#
# Usage: query.sh <root> <image> <arch>
#   <root>: the packages unpacked by fetch.sh (/out/<arch>/root).
# Requires gdb-multiarch, readelf, jq.
set -euo pipefail
ROOT=$1 IMAGE=$2 ARCH=$3
DBG=$ROOT/usr/lib/debug
HERE=$(cd "$(dirname "$0")" && pwd)

gdbq() { # gdbq <file> <expr>...: one line per expr, its value or empty
  local f=$1; shift; local args=()
  for e in "$@"; do args+=(-ex "print $e"); done
  gdb-multiarch -batch -iex "set debug-file-directory $DBG" -iex "set auto-load off" "${args[@]}" "$f" 2>&1 |
    grep -E '^\$[0-9]+ = |No struct|no member|There is no|No symbol' |
    sed -E 's/^\$[0-9]+ = ([0-9]+)$/\1/; t; s/.*//'
}
off() { echo "(long)&((struct $1*)0)->$2"; }

NAMES=(ssl_st.version ssl_st.wbio ssl_st.enc_write_ctx ssl_conn.version ssl_conn.wbio ssl_conn.rlayer
  rlayer.wrl evp.algctx evp.encrypt gcmctx.gcm gcmctx.size gcm128.H gcm128.key gcm128.Htable aesgcm.ks)
EXPRS=(
  "$(off ssl_st version)" "$(off ssl_st wbio)" "$(off ssl_st enc_write_ctx)"
  "$(off ssl_connection_st version)" "$(off ssl_connection_st wbio)" "$(off ssl_connection_st rlayer)"
  "$(off record_layer_st wrl)"
  "$(off evp_cipher_ctx_st algctx)" "$(off evp_cipher_ctx_st encrypt)"
  "$(off prov_gcm_ctx_st gcm)" "sizeof(struct prov_gcm_ctx_st)"
  "$(off gcm128_context H)" "$(off gcm128_context key)" "$(off gcm128_context Htable)"
  "$(off prov_aes_gcm_ctx_st ks)"
)

# The package's ELF debug files (not the dwz common files), and the libraries
# themselves for a distro that does not split debug info.
mapfile -t FILES < <(
  find "$DBG" -path '*/.dwz' -prune -o -type f \( -name '*.debug' -o -name 'lib*.so*' \) -print 2>/dev/null
  find "$ROOT" -path "$DBG" -prune -o -type f \( -name 'libssl.so.3*' -o -name 'libcrypto.so.3*' \) -print)
declare -A V
vaes=no
for f in "${FILES[@]}"; do
  head -c 4 "$f" | grep -q ELF || continue
  mapfile -t out < <(gdbq "$f" "${EXPRS[@]}")
  for i in "${!NAMES[@]}"; do
    [[ ${out[$i]:-} =~ ^[0-9]+$ ]] && [ -z "${V[${NAMES[$i]}]:-}" ] && V[${NAMES[$i]}]=${out[$i]}
  done
  # OSSL_RECORD_LAYER.enc_ctx of the TLS record layer (3.2+): QUIC declares
  # a struct of the same name, so take the type from a record-layer function.
  rl=$(gdb-multiarch -batch -iex "set debug-file-directory $DBG" -iex "set auto-load off" \
    -x "$HERE/record_layer.py" "$f" 2>/dev/null | awk '/^rl_enc_ctx/{print $2}')
  [ -n "$rl" ] && [ -z "${V[wrl.enc_ctx]:-}" ] && V[wrl.enc_ctx]=$rl
  # The AVX-512 VAES GCM path compiled in (upstream ≥ 3.1 on x86-64, or a
  # distro's backport): its init function in the debug symbol table.
  # (grep -c, not -q: an early exit would fail the pipe under pipefail).
  [ "$(readelf -Ws "$f" 2>/dev/null | grep -cE ' ossl_aes_gcm_init_avx512$')" -gt 0 ] && vaes=yes
done
g() { echo "${V[$1]:-null}"; }

version=""; buildids="{}"
while IFS= read -r l; do
  v=$(strings -a "$l" | grep -E '^OpenSSL [0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
  [ -n "$v" ] && version=$v
  id=$(readelf -n "$l" 2>/dev/null | awk '/Build ID/{print $3}')
  buildids=$(jq -c --arg k "$(basename "$l")" --arg v "$id" '. + {($k): $v}' <<<"$buildids")
done < <(find "$ROOT" -path "$DBG" -prune -o \( -name 'libssl.so.3' -o -name 'libcrypto.so.3' \) -print)

# kloak_config as extract_offsets.sh computes it: the 4-hop chain (3.2+,
# SSL_CONNECTION.rlayer.wrl → enc_ctx) or the 3-hop one (ssl_st.enc_write_ctx).
if [ -n "${V[ssl_conn.rlayer]:-}" ]; then
  chain=4-hop
  ssl_to_wrl=$(( ${V[ssl_conn.rlayer]} + ${V[rlayer.wrl]} )); wrl_to_enc=$(g wrl.enc_ctx)
  ssl_to_version=$(g ssl_conn.version); ssl_to_wbio=$(g ssl_conn.wbio)
else
  chain=3-hop
  ssl_to_wrl=$(g ssl_st.enc_write_ctx); wrl_to_enc=0
  ssl_to_version=$(g ssl_st.version); ssl_to_wbio=$(g ssl_st.wbio)
fi
sum() { [ "${V[$1]:-}" ] && [ "${V[$2]:-}" ] && echo $(( ${V[$1]} + ${V[$2]} )) || echo null; }
hkey1=0; hstatus=not_applicable
if [ $vaes = yes ]; then
  # ossl_aes_gcm_init_avx512 stores HashKey_1 in Htable[15] (aes-gcm-avx512.pl:
  # HashKeyOffsetByIdx(1) = CTX_OFFSET_HTable + 16 * 15).
  hkey1=$(( ${V[gcmctx.gcm]} + ${V[gcm128.Htable]} + 240 )); hstatus=ok
fi

jq -n --arg image "$IMAGE" --arg arch "$ARCH" --arg version "$version" --arg chain "$chain" \
  --arg hstatus "$hstatus" --argjson buildids "$buildids" \
  --argjson packages "$(jq -R . < "$(dirname "$ROOT")/packages" | jq -s .)" \
  --argjson ssl_to_wrl "$ssl_to_wrl" --argjson wrl_to_enc "$wrl_to_enc" \
  --argjson algctx "$(g evp.algctx)" --argjson encrypt "$(g evp.encrypt)" \
  --argjson h "$(sum gcmctx.gcm gcm128.H)" --argjson gcmkey "$(sum gcmctx.gcm gcm128.key)" \
  --argjson ks "$(g aesgcm.ks)" --argjson hkey1 "$hkey1" \
  --argjson ssl_to_version "$ssl_to_version" --argjson ssl_to_wbio "$ssl_to_wbio" \
  --argjson prov_gcm "$(g gcmctx.size)" '{
  image: $image, arch: $arch, openssl_version: $version, packages: $packages, build_ids: $buildids,
  chain: $chain, vaes_hkey1_status: $hstatus,
  sizes: {PROV_GCM_CTX: $prov_gcm},
  kloak_config: {
    SSLToWRL: $ssl_to_wrl, WRLToEncCtx: $wrl_to_enc, EncCtxToAlgctx: $algctx, AlgctxToH: $h,
    SSLToVersion: $ssl_to_version, SSLToWBIO: $ssl_to_wbio, AlgctxToGCMKey: $gcmkey,
    AlgctxToKeySched: $ks, AlgctxToVAESHKey1: $hkey1, EncCtxToEncrypt: $encrypt
  }}'
