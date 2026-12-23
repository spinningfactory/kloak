#!/usr/bin/env bash
# Discover the OpenSSL struct offsets of distro base images' system libssl,
# from each distro's own debug-info packages, for both arches.
#
# Distros ship upstream's version string with their own patches (Ubuntu 24.04's
# 3.0.13 carries an AVX-512 GCM backport that moves PROV_AES_GCM_CTX.ks), so
# kloak checks each of these builds against the row it would use for its
# version: TestOpenSSLDistroResults over the committed results, and
# TestOpenSSLOffsets_DistroDiscovered over a fresh run (the OpenSSL nightly).
# Each result also carries the build's SSL_get_record_padding_callback_arg
# (padding_getter), which kloak decodes at attach to place the TLS 1.3
# padding settings, and whether the debug info read is the library's own
# build's (debug_matches: a distro's debug archive can lag its updates).
#
# Usage: discover.sh <outdir> [<name>=<image>]...
#   Without images: the images listed in images.txt.
#   Writes <outdir>/<name>-<arch>.json (arch: amd64, arm64).
#
# Runs each image natively (it fetches the other arch's packages instead of
# running them). Requires docker (CONTAINER_CLI overrides it, e.g. nerdctl),
# gdb-multiarch, binutils, jq.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
CLI=${CONTAINER_CLI:-docker}
OUT=$(mkdir -p "$1" && cd "$1" && pwd); shift
if [ $# -eq 0 ]; then
  mapfile -t specs < <(grep -vE '^\s*(#|$)' "$HERE/images.txt")
else
  specs=("$@")
fi

status=0
for spec in "${specs[@]}"; do
  name=${spec%%=*} image=${spec#*=}
  work=$(mktemp -d)
  echo "== $name ($image)"
  # The container runs as root and writes root-owned files: chown them back.
  if ! $CLI run --rm -v "$HERE/fetch.sh:/fetch.sh:ro" -v "$work:/out" "$image" \
       sh -c "sh /fetch.sh; rc=\$?; chown -R $(id -u):$(id -g) /out; exit \$rc" >"$work.log" 2>&1; then
    echo "$name: fetching packages failed:"; tail -20 "$work.log"; status=1
  fi
  for arch in arm64 amd64; do
    [ -d "$work/$arch/root" ] || { echo "$name $arch: no packages"; status=1; continue; }
    if bash "$HERE/query.sh" "$work/$arch/root" "$image" "$arch" >"$OUT/$name-$arch.json"; then
      jq -c '{openssl_version, kloak_config}' "$OUT/$name-$arch.json"
    else
      echo "$name $arch: reading offsets failed"; status=1
    fi
  done
  rm -rf "$work" "$work.log"
done
exit $status
