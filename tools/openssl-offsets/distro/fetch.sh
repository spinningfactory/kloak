#!/bin/sh
# Runs inside a distro base image (discover.sh mounts it with /out). For each
# arch in $ARCHES, downloads the distro's own libssl/libcrypto package and its
# debug-info package and unpacks both into /out/<arch>/root. Packages of the
# other arch are fetched, not run, so no emulation is needed. /out/<arch>/packages
# lists the package files.
#
# Supported: Ubuntu, Debian (dbgsym from ddebs.ubuntu.com / debian-debug),
# RHEL UBI, Amazon Linux, Fedora-likes (debuginfo repos), Alpine (openssl-dbg).
set -eu
ARCHES=${ARCHES:-"arm64 amd64"}
. /etc/os-release

unpack_deb() { mkdir -p "$2"; for f in $1; do dpkg-deb -x "$f" "$2"; done; }
unpack_rpm() { mkdir -p "$2"; for f in $1; do (cd "$2" && rpm2cpio "$f" | cpio -idm --quiet); done; }
rpm_arch() { case $1 in amd64) echo x86_64 ;; arm64) echo aarch64 ;; esac; }

case "$ID" in
ubuntu|debian)
  export DEBIAN_FRONTEND=noninteractive
  native=$(dpkg --print-architecture)
  apt-get update -qq && apt-get install -y -qq ca-certificates >/dev/null
  if [ "$ID" = ubuntu ]; then
    apt-get install -y -qq ubuntu-dbgsym-keyring >/dev/null
    # ports.ubuntu.com serves arm64 only, archive/security amd64 only: pin
    # the image's own sources to its arch and add the other arch's.
    if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
      sed -i "s/^Types: deb\$/Types: deb\nArchitectures: $native/" /etc/apt/sources.list.d/ubuntu.sources
    else
      sed -i "s/^deb http/deb [arch=$native] http/" /etc/apt/sources.list
    fi
    if [ "$native" = amd64 ]; then
      other="arch=arm64] http://ports.ubuntu.com/ubuntu-ports"; sec=$other
    else
      other="arch=amd64] http://archive.ubuntu.com/ubuntu"; sec="arch=amd64] http://security.ubuntu.com/ubuntu"
    fi
    {
      echo "deb [$other $VERSION_CODENAME main"
      echo "deb [$other $VERSION_CODENAME-updates main"
      echo "deb [$sec $VERSION_CODENAME-security main"
      echo "deb http://ddebs.ubuntu.com $VERSION_CODENAME main"
      echo "deb http://ddebs.ubuntu.com $VERSION_CODENAME-updates main"
    } > /etc/apt/sources.list.d/kloak-distro.list
  else
    {
      echo "deb http://deb.debian.org/debian-debug $VERSION_CODENAME-debug main"
      echo "deb http://deb.debian.org/debian-debug $VERSION_CODENAME-proposed-updates-debug main"
    } > /etc/apt/sources.list.d/kloak-distro.list
  fi
  for a in $ARCHES; do dpkg --add-architecture "$a"; done
  apt-get update -qq
  pkg=libssl3t64; apt-cache show $pkg >/dev/null 2>&1 || pkg=libssl3
  for a in $ARCHES; do
    d=/out/$a; mkdir -p $d/dl; cd $d/dl
    # The library the distro ships now, and the newest dbgsym published for
    # it: Ubuntu's ddebs can lag the security pocket by a revision, so both
    # versions are recorded (a revision that only patches CVEs keeps layouts).
    apt-get download -qq "$pkg:$a"
    dv=$(apt-cache madison "$pkg-dbgsym" | awk '{print $3}' | head -1)
    apt-get download -qq "$pkg-dbgsym:$a=$dv"
    unpack_deb "$(ls ./*.deb ./*.ddeb 2>/dev/null)" $d/root
    ls ./*.deb ./*.ddeb 2>/dev/null | sed 's#^\./##' > $d/packages
  done ;;
rhel|amzn|centos|rocky|almalinux|fedora)
  if [ "$ID" = rhel ]; then repos='--enablerepo=ubi-*-debug-rpms'; else repos='--enablerepo=*debuginfo*'; fi
  dnf -y -q install dnf-plugins-core cpio >/dev/null 2>&1 || dnf -y -q install 'dnf-command(download)' cpio >/dev/null
  for a in $ARCHES; do
    ra=$(rpm_arch $a)
    d=/out/$a; mkdir -p $d/dl; cd $d/dl
    # openssl-debuginfo holds the dwz file the -libs debuginfo refers to.
    dnf -q $repos --forcearch=$ra download --arch=$ra,noarch openssl-libs openssl-libs-debuginfo openssl-debuginfo
    unpack_rpm "$(ls $PWD/*.rpm)" $d/root
    ls ./*.rpm | sed 's#^\./##' > $d/packages
  done ;;
alpine)
  for a in $ARCHES; do
    ra=$(rpm_arch $a)
    d=/out/$a; mkdir -p $d/dl $d/root; cd $d/dl
    apk fetch -q --arch $ra --allow-untrusted --no-cache libssl3 libcrypto3 openssl-dbg
    for f in ./*.apk; do tar xzf "$f" -C $d/root 2>/dev/null || true; done
    ls ./*.apk | sed 's#^\./##' > $d/packages
  done ;;
*) echo "fetch.sh: unsupported distro $ID" >&2; exit 1 ;;
esac
