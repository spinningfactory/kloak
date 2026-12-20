#!/usr/bin/env bash
# Add opensslOffsetTable rows + matrix list updates for newly-supported
# OpenSSL releases (new minors and new patch releases alike: rows are per
# release, since a patch release can move a field), after their JSON
# reference files have been generated.
#
# Inputs:
#   $1 — comma-separated list of new full versions (e.g. "3.6.0,4.1.1")
#
# Reads tools/openssl-offsets/results/openssl-<v>-amd64.json (must exist)
# and updates:
#   - pkg/ebpf/openssl_offsets.go         (inserts into opensslOffsetTable, in descending version order)
#   - .github/workflows/openssl-offsets.yml  (appends to matrix.openssl)
#
# Note: openssl-versions-nightly.yml is NOT updated here — its discover/e2e
# matrix is resolved dynamically at runtime via the resolve-matrix job, so
# adding a row to opensslOffsetTable is enough for it to appear automatically.
#
# Idempotent: versions already in the table or matrix are skipped.
# Used by openssl-versions-nightly.yml's auto-PR job.

set -euo pipefail

if [ $# -lt 1 ] || [ -z "${1:-}" ]; then
  echo "Usage: $0 <comma-separated-versions>" >&2
  echo "  e.g. $0 3.6.0,3.7.0" >&2
  exit 1
fi

cd "$(dirname "$0")/../.."

IFS=',' read -r -a _RAW_VERSIONS <<<"$1"
# Process oldest-first: each entry is inserted at the top of the table (above the
# current newest), so the final order ends up newest-first (descending), matching
# the table's hand-curated convention. Portable numeric sort (no bash mapfile /
# GNU `sort -V`, so this also works on the BSD tools shipped on macOS).
NEW_VERSIONS=()
while IFS= read -r _v; do
  [ -n "$_v" ] && NEW_VERSIONS+=("$_v")
done < <(printf '%s\n' "${_RAW_VERSIONS[@]}" | sort -t. -k1,1n -k2,2n -k3,3n)

OFFSETS_GO="pkg/ebpf/openssl_offsets.go"
DISCOVERY_YML=".github/workflows/openssl-offsets.yml"

for v in "${NEW_VERSIONS[@]}"; do
  json="tools/openssl-offsets/results/openssl-$v-amd64.json"
  if [ ! -f "$json" ]; then
    echo "ERROR: $json not found — generate it before running this script" >&2
    exit 1
  fi

  # ── opensslOffsetTable insert ──────────────────────────────────────────────
  if grep -qF "\"$v\":" "$OFFSETS_GO"; then
    echo "==> $v already in $OFFSETS_GO — skipping table insert"
  else
    ssl_to_wrl=$(jq -r '.kloak_config.SSLToWRL' "$json")
    wrl_to_enc=$(jq -r '.kloak_config.WRLToEncCtx' "$json")
    enc_to_algctx=$(jq -r '.kloak_config.EncCtxToAlgctx' "$json")
    algctx_to_h=$(jq -r '.kloak_config.AlgctxToH' "$json")
    ssl_to_ver=$(jq -r '.kloak_config.SSLToVersion' "$json")
    ssl_to_wbio=$(jq -r '.kloak_config.SSLToWBIO' "$json")
    # GCM gate + AVX-512 HashKey_1 offsets (ossl_read_gcm_h, issue #275).
    # AlgctxToVAESHKey1 may legitimately be 0 (no AVX-512 GCM path); an
    # "unrecognized" status is surfaced by the Go reference-JSON test.
    algctx_to_gcm_key=$(jq -r '.kloak_config.AlgctxToGCMKey' "$json")
    algctx_to_ks=$(jq -r '.kloak_config.AlgctxToKeySched' "$json")
    algctx_to_vaes_hkey1=$(jq -r '.kloak_config.AlgctxToVAESHKey1' "$json")
    # Direction gate (ossl_enc_ctx_encrypts): EVP_CIPHER_CTX.encrypt.
    enc_ctx_to_encrypt=$(jq -r '.kloak_config.EncCtxToEncrypt' "$json")
    # Memory-BIO binding and anchor: s3.client_random, BIO.num_write.
    ssl_to_client_random=$(jq -r '.kloak_config.SSLToClientRandom' "$json")
    bio_to_num_write=$(jq -r '.kloak_config.BIOToNumWrite' "$json")
    # TLS 1.3 record padding (ossl_write_pads): the SSL's and the write
    # record layer's settings (0 = a field the release does not have).
    ssl_to_pad_cb=$(jq -r '.kloak_config.SSLToPaddingCb' "$json")
    ssl_to_block_pad=$(jq -r '.kloak_config.SSLToBlockPadding' "$json")
    ssl_to_hs_pad=$(jq -r '.kloak_config.SSLToHSPadding' "$json")
    wrl_to_pad_cb=$(jq -r '.kloak_config.WRLToPaddingCb' "$json")
    wrl_to_block_pad=$(jq -r '.kloak_config.WRLToBlockPadding' "$json")
    wrl_to_hs_pad=$(jq -r '.kloak_config.WRLToHSPadding' "$json")

    for field in ssl_to_wrl wrl_to_enc enc_to_algctx algctx_to_h ssl_to_ver ssl_to_wbio \
                 algctx_to_gcm_key algctx_to_ks algctx_to_vaes_hkey1 enc_ctx_to_encrypt \
                 ssl_to_client_random bio_to_num_write ssl_to_pad_cb ssl_to_block_pad ssl_to_hs_pad \
                 wrl_to_pad_cb wrl_to_block_pad wrl_to_hs_pad; do
      val="${!field}"
      if [ -z "$val" ] || [ "$val" = "null" ]; then
        echo "ERROR: $json is missing field $field — re-run offset discovery" >&2
        exit 1
      fi
    done
    if [ "$(jq -r '.vaes_hkey1_status' "$json")" = "unrecognized" ]; then
      echo "WARNING: $json: AVX-512 GCM layout unrecognized — HashKey_1 recovery disabled for $v until reviewed" >&2
    fi

    entry=$(printf '\t"%s": {SSLToWRL: %s, WRLToEncCtx: %s, EncCtxToAlgctx: %s, AlgctxToH: %s, SSLToVersion: %s, SSLToWBIO: %s, AlgctxToGCMKey: %s, AlgctxToKeySched: %s, AlgctxToVAESHKey1: %s, EncCtxToEncrypt: %s, SSLToClientRandom: %s, BIOToNumWrite: %s, SSLToPaddingCb: %s, SSLToBlockPadding: %s, SSLToHSPadding: %s, WRLToPaddingCb: %s, WRLToBlockPadding: %s, WRLToHSPadding: %s},' \
      "$v" "$ssl_to_wrl" "$wrl_to_enc" "$enc_to_algctx" "$algctx_to_h" "$ssl_to_ver" "$ssl_to_wbio" \
      "$algctx_to_gcm_key" "$algctx_to_ks" "$algctx_to_vaes_hkey1" "$enc_ctx_to_encrypt" \
      "$ssl_to_client_random" "$bio_to_num_write" "$ssl_to_pad_cb" "$ssl_to_block_pad" "$ssl_to_hs_pad" \
      "$wrl_to_pad_cb" "$wrl_to_block_pad" "$wrl_to_hs_pad")

    # Insert before the first existing row of a lower version, keeping the
    # table in descending version order (a patch release of an older minor
    # goes next to its minor's rows, not at the top).
    #
    # Comments need care: the leading *general* doc comments (separated from the
    # entries by blank lines) must stay at the top, but a *version-specific*
    # comment block sitting immediately above a row (e.g.
    # "// OpenSSL 3.5.x — …") documents that row and must stay with it,
    # below the newly inserted line. So we buffer comment lines, flush them in
    # place at each blank line (general blocks) or above a row the new one
    # does not precede, and emit whatever remains buffered *after* the new
    # entry. Falls back to before the closing `}` if no row is lower.
    awk -v new="$entry" -v nv="$v" '
      function vcmp(a, b,   x, y, i) {
        split(a, x, "."); split(b, y, ".")
        for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) return (x[i] + 0 < y[i] + 0) ? -1 : 1
        return 0
      }
      /^var opensslOffsetTable = map\[string\]TLSOffsets\{/ { in_map=1; print; next }
      in_map && !done && /^[[:space:]]*\/\// { comment_buf = comment_buf $0 "\n"; next }
      in_map && !done && /^[[:space:]]*$/ { printf "%s%s\n", comment_buf, $0; comment_buf=""; next }
      in_map && !done && /^[[:space:]]*"[0-9]+\.[0-9]+\.[0-9]+":[[:space:]]*\{/ {
        match($0, /"[0-9]+\.[0-9]+\.[0-9]+"/)
        if (vcmp(substr($0, RSTART + 1, RLENGTH - 2), nv) < 0) { print new; done=1 }
        printf "%s", comment_buf; comment_buf=""
      }
      in_map && /^\}$/ {
        if (!done) { printf "%s", comment_buf; comment_buf=""; print new; done=1 }
        in_map=0
      }
      { print }
    ' "$OFFSETS_GO" > "$OFFSETS_GO.tmp"
    mv "$OFFSETS_GO.tmp" "$OFFSETS_GO"
    echo "==> Inserted OpenSSL $v row into $OFFSETS_GO"
  fi

  # ── matrix.openssl append ─────────────────────────────────────────────────
  # The openssl matrix is a YAML block list (one entry per line). We append
  # the new full version immediately after the last existing `- "X.Y.Z"` entry
  # in each openssl: section, using awk to locate the insertion point.
  for yml in "$DISCOVERY_YML"; do
    [ -f "$yml" ] || continue
    if grep -qF "\"$v\"" "$yml"; then
      echo "==> $v already in $yml — skipping"
      continue
    fi
    # Insert `          - "v"` immediately after the last `- "X.Y.Z"` line
    # in each openssl: block. Stream-based so line order is preserved.
    awk -v new="          - \"$v\"" '
      /^[[:space:]]+openssl:/ { in_openssl=1; has_versions=0; print; next }
      in_openssl && /^[[:space:]]+-[[:space:]]+"[0-9]+\.[0-9]+\.[0-9]+"/ {
        has_versions=1; print; next
      }
      in_openssl {
        if (has_versions) { print new; has_versions=0 }
        in_openssl=0
      }
      { print }
      END { if (in_openssl && has_versions) print new }
    ' "$yml" > "$yml.tmp"
    mv "$yml.tmp" "$yml"
    echo "==> Appended OpenSSL $v to matrix in $yml"
  done
done

# gofmt so the table patch lands clean.
if command -v gofmt >/dev/null 2>&1; then
  gofmt -w "$OFFSETS_GO"
fi

echo
echo "Done. Modified files:"
git diff --name-only -- "$OFFSETS_GO" "$DISCOVERY_YML" 2>/dev/null || true
