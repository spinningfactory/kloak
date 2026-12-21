#!/usr/bin/env bash
# Discover the BoringSSL struct offsets kloak needs inside a Bun release, from
# the BoringSSL revision that release pins (Bun builds oven-sh/boringssl at a
# fixed commit; its profile build has a symbol table but no DWARF).
#
# Usage: boringssl_struct_offsets.sh <bun-version>     e.g. 1.4.5
# Prints the kloak_config object of tools/boringssl-offsets/extract_offsets.sh
# ({"SSLToS3":…, "S3ToAEAD":…, "S3ToVersion":…, "AEADToAESKey":…,
# "SSLToWBIO":…, "BIOToNum":…, "S3ToClientRandom":…, "SSLToMaxSendFragment":…, "S3ToWriteSequence":…, "S3ToUnreportedBytes":…, "S3ToPendingWrite":…, "AEADToFixedNonce":…, "SSLToServerBit":…}) on stdout, diagnostics on stderr; exits non-zero if any
# offset could not be found.
#
# Only the translation units the extractor reads are compiled (ssl_lib.cc for
# the SSL / SSL3_STATE / SSLAEADContext layouts, bcm.cc for the AES-GCM key,
# bio.cc for BIO), with g++ -g -O0 so their DWARF holds the full class
# definitions (clang's default limited debug info leaves SSL3_STATE out).
# The layouts are LP64 and architecture-independent, so the host's compiler
# serves every target architecture.
#
# Needs git, g++, pahole (dwarves), jq, curl.

set -euo pipefail

BUN_VERSION="${1:?usage: $0 <bun-version>}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
EXTRACT="$SCRIPT_DIR/../boringssl-offsets/extract_offsets.sh"

# The pinned commit: scripts/build/deps/boringssl.ts since Bun 1.3
# (`const BORINGSSL_COMMIT = "<sha>"`), cmake/targets/BuildBoringSSL.cmake
# before (`COMMIT <sha>`).
raw="https://raw.githubusercontent.com/oven-sh/bun/bun-v${BUN_VERSION}"
commit=$(curl -fsSL "$raw/scripts/build/deps/boringssl.ts" 2>/dev/null |
  sed -n 's/.*BORINGSSL_COMMIT *= *"\([0-9a-f]\{40\}\)".*/\1/p' | head -1 || true)
if [[ -z "$commit" ]]; then
  commit=$(curl -fsSL "$raw/cmake/targets/BuildBoringSSL.cmake" 2>/dev/null |
    sed -n 's/^ *COMMIT *\([0-9a-f]\{40\}\).*/\1/p' | head -1 || true)
fi
[[ -n "$commit" ]] || { echo "ERROR: no BoringSSL commit found for bun-v${BUN_VERSION}" >&2; exit 1; }
echo "==> bun-v${BUN_VERSION} pins oven-sh/boringssl@${commit}" >&2

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git -C "$work" init -q src
git -C "$work/src" fetch -q --depth=1 https://github.com/oven-sh/boringssl "$commit"
git -C "$work/src" checkout -q FETCH_HEAD

# The extractor finds objects by name: ssl_lib.cc.o, gcm.cc.o (the AES-GCM
# key types; bcm.cc includes the FIPS module's gcm.cc.inc), bio.cc.o.
src="$work/src" build="$work/build"
mkdir -p "$build/ssl" "$build/crypto"
cxx() { g++ -std=c++17 -g -O0 -I"$src/include" -c "$src/$1" -o "$build/$2"; }
cxx ssl/ssl_lib.cc ssl/ssl_lib.cc.o
cxx crypto/fipsmodule/bcm.cc crypto/gcm.cc.o
cxx crypto/bio/bio.cc crypto/bio.cc.o

out=$(BUILD_DIR="$build" BORINGSSL_VERSION="oven-sh@${commit}" sh "$EXTRACT" 2>/dev/null)
cfg=$(jq -c .kloak_config <<<"$out")
if jq -e 'to_entries | any(.value == null)' <<<"$cfg" >/dev/null; then
  echo "ERROR: offsets missing for oven-sh/boringssl@${commit}: $cfg" >&2
  exit 1
fi
echo "$cfg"
