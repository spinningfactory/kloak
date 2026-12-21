#!/usr/bin/env bash
# Discover Bun SSL_write file offset and BoringSSL struct offsets for a given
# Bun release version and architecture.
#
# Usage:
#   BUN_VERSION=1.4.4 ARCH=amd64 ./discover.sh
#   BUN_VERSION=1.4.4 ARCH=arm64 ./discover.sh
#
# Downloads the official Bun profile build (production optimisation flags,
# symbol table retained) from GitHub releases, extracts the SSL_write virtual
# address, converts it to a file offset via va_to_offset.py, then emits JSON
# to stdout and writes it to results/bun-<version>-<arch>.json.
#
# BoringSSL struct offsets: Bun statically embeds BoringSSL (oven-sh's fork,
# at a commit each release pins) and its profile build carries no DWARF, so
# boringssl_struct_offsets.sh compiles that revision's relevant sources with
# debug info and runs tools/boringssl-offsets/extract_offsets.sh on them
# (needs git, g++ and pahole). Without g++ or pahole the script falls back to
# the boringsslOffsetTable "default" values with a warning: the nightly
# installs both, so its diff catches a layout change.
#
# Called by bun-versions-nightly.yml's discover and detect-new-version jobs.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
RESULTS_DIR="$SCRIPT_DIR/results"

BUN_VERSION="${BUN_VERSION:-1.4.4}"
ARCH="${ARCH:-amd64}"

case "$ARCH" in
  amd64) BUN_ARCH="x64" ;;
  arm64) BUN_ARCH="aarch64" ;;
  *) echo "Unknown arch: $ARCH — expected amd64 or arm64" >&2; exit 1 ;;
esac

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

# Download the profile build — same optimisation flags as production, but with
# the symbol table intact (stripped production build has no SSL_write entry).
URL="https://github.com/oven-sh/bun/releases/download/bun-v${BUN_VERSION}/bun-linux-${BUN_ARCH}-profile.zip"
echo "==> Downloading $URL ..." >&2
curl -fsSL "$URL" -o "$TMPDIR/bun.zip"
unzip -j "$TMPDIR/bun.zip" -d "$TMPDIR/" >&2

BUN_BIN=$(find "$TMPDIR" -maxdepth 1 -name "bun*" -not -name "*.json" -not -name "*.zip" -not -name "*.linker-map" -type f | head -1)
[[ -n "$BUN_BIN" ]] || { echo "ERROR: bun binary not found in zip" >&2; exit 1; }
chmod +x "$BUN_BIN"

# Extract SSL_write virtual address from the symbol table.
# awk exits as soon as it prints the match, closing the pipe while nm is
# still writing the rest of a very large symbol table — nm then dies from
# SIGPIPE (exit 141). That's expected, not a real failure; `|| true` keeps
# it from tripping `set -e` before the emptiness check below can run.
SSL_VA=$(nm "$BUN_BIN" 2>/dev/null | awk '/[[:space:]][Tt][[:space:]]SSL_write$/ {print "0x"$1; exit}' || true)
[[ -n "$SSL_VA" ]] || { echo "ERROR: SSL_write not found in $BUN_BIN — check if this version ships a profile build" >&2; exit 1; }
echo "==> SSL_write VA: $SSL_VA" >&2

# Convert virtual address to file offset.
SSL_OFFSET_HEX=$(python3 "$SCRIPT_DIR/va_to_offset.py" "$BUN_BIN" "$SSL_VA")
SSL_OFFSET_DEC=$(python3 -c "print(int('$SSL_OFFSET_HEX', 16))")
echo "==> SSL_write file offset: $SSL_OFFSET_HEX ($SSL_OFFSET_DEC)" >&2

# BoringSSL struct offsets: discovered from the pinned BoringSSL revision, or
# the "default" row's values when the toolchain is missing.
SSL_TO_S3=48
S3_TO_AEAD=272
S3_TO_VERSION=208
AEAD_TO_AES=288
SSL_TO_WBIO=32
BIO_TO_NUM=40
S3_TO_CLIENT_RANDOM=48
SSL_TO_MAX_SEND_FRAGMENT=16
S3_TO_WRITE_SEQUENCE=8
S3_TO_UNREPORTED=144
S3_TO_PENDING_WRITE=152
AEAD_TO_FIXED_NONCE=584
SSL_TO_SERVER_BIT=1312 # SSL.server: byte 164, bit 0

if command -v g++ >/dev/null 2>&1 && command -v pahole >/dev/null 2>&1; then
  echo "==> discovering BoringSSL struct offsets from bun-v${BUN_VERSION}'s pinned revision" >&2
  CFG=$("$SCRIPT_DIR/boringssl_struct_offsets.sh" "$BUN_VERSION")
  SSL_TO_S3=$(jq '.SSLToS3' <<<"$CFG")
  S3_TO_AEAD=$(jq '.S3ToAEAD' <<<"$CFG")
  S3_TO_VERSION=$(jq '.S3ToVersion' <<<"$CFG")
  AEAD_TO_AES=$(jq '.AEADToAESKey' <<<"$CFG")
  SSL_TO_WBIO=$(jq '.SSLToWBIO' <<<"$CFG")
  BIO_TO_NUM=$(jq '.BIOToNum' <<<"$CFG")
  S3_TO_CLIENT_RANDOM=$(jq '.S3ToClientRandom' <<<"$CFG")
  SSL_TO_MAX_SEND_FRAGMENT=$(jq '.SSLToMaxSendFragment' <<<"$CFG")
  S3_TO_WRITE_SEQUENCE=$(jq '.S3ToWriteSequence' <<<"$CFG")
  S3_TO_UNREPORTED=$(jq '.S3ToUnreportedBytes' <<<"$CFG")
  S3_TO_PENDING_WRITE=$(jq '.S3ToPendingWrite' <<<"$CFG")
  AEAD_TO_FIXED_NONCE=$(jq '.AEADToFixedNonce' <<<"$CFG")
  SSL_TO_SERVER_BIT=$(jq '.SSLToServerBit' <<<"$CFG")
else
  echo "WARN: g++ or pahole missing — using the default BoringSSL struct offsets" >&2
fi

# Emit JSON result.
OUT=$(jq -n \
  --arg version "$BUN_VERSION" \
  --arg arch "$ARCH" \
  --argjson ssl_write_offset "$SSL_OFFSET_DEC" \
  --argjson ssl_to_s3 "$SSL_TO_S3" \
  --argjson s3_to_aead "$S3_TO_AEAD" \
  --argjson s3_to_version "$S3_TO_VERSION" \
  --argjson aead_to_aes "$AEAD_TO_AES" \
  --argjson ssl_to_wbio "$SSL_TO_WBIO" \
  --argjson bio_to_num "$BIO_TO_NUM" \
  --argjson s3_to_client_random "$S3_TO_CLIENT_RANDOM" \
  --argjson ssl_to_max_send_fragment "$SSL_TO_MAX_SEND_FRAGMENT" \
  --argjson s3_to_write_sequence "$S3_TO_WRITE_SEQUENCE" \
  --argjson s3_to_unreported "$S3_TO_UNREPORTED" \
  --argjson s3_to_pending_write "$S3_TO_PENDING_WRITE" \
  --argjson aead_to_fixed_nonce "$AEAD_TO_FIXED_NONCE" \
  --argjson ssl_to_server_bit "$SSL_TO_SERVER_BIT" \
  '{version:$version, arch:$arch, chain:"bun",
    ssl_write_offset:$ssl_write_offset,
    boringssl:{SSLToS3:$ssl_to_s3, S3ToAEAD:$s3_to_aead, S3ToVersion:$s3_to_version, AEADToAESKey:$aead_to_aes, SSLToWBIO:$ssl_to_wbio, BIOToNum:$bio_to_num, S3ToClientRandom:$s3_to_client_random, SSLToMaxSendFragment:$ssl_to_max_send_fragment, S3ToWriteSequence:$s3_to_write_sequence, S3ToUnreportedBytes:$s3_to_unreported, S3ToPendingWrite:$s3_to_pending_write, AEADToFixedNonce:$aead_to_fixed_nonce, SSLToServerBit:$ssl_to_server_bit}}')

mkdir -p "$RESULTS_DIR"
OUT_FILE="$RESULTS_DIR/bun-${BUN_VERSION}-${ARCH}.json"
echo "$OUT" > "$OUT_FILE"
echo "==> Wrote $OUT_FILE" >&2
echo "$OUT"
