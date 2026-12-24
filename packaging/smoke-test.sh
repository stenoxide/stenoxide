#!/usr/bin/env bash
# Installs the packages in clean containers of the distributions they target and
# checks that the installed program runs.
#
# usage: packaging/smoke-test.sh <package-dir> <x86_64|aarch64>
#
# Debian 11 and Ubuntu 20.04 are in the list on purpose: they carry the oldest
# glibc supported, so a binary that needs a newer one fails on them.
set -euo pipefail

dist=$(realpath "${1:?package directory}")
arch=${2:?architecture}

check='stenoxide --version
test -s /usr/share/man/man1/stenoxide.1.gz
test -s /usr/share/bash-completion/completions/stenoxide
stenoxide scan /tmp --json >/dev/null'

run() {
  local image=$1 install=$2
  echo "== $image"
  docker run --rm -v "$dist:/dist:ro" "$image" sh -ec "$install
$check"
}

# Several of these images are configured to discard manual pages on install, to
# stay small. That is undone first, so the check reads what the package ships.
for image in debian:11 debian:stable ubuntu:20.04 ubuntu:latest; do
  run "$image" 'rm -f /etc/dpkg/dpkg.cfg.d/excludes /etc/dpkg/dpkg.cfg.d/docker
dpkg -i /dist/*.deb'
done
# The package managers rather than `rpm -i`: the packages are unsigned, which
# recent versions of rpm refuse and these front ends accept for a local file.
for image in almalinux:9 fedora:latest; do
  run "$image" 'dnf install -y --setopt=tsflags= /dist/*.rpm'
done
run opensuse/tumbleweed 'zypper --non-interactive install --allow-unsigned-rpm /dist/*.rpm'
run alpine:latest 'apk add --allow-untrusted --no-network /dist/*.apk'
# The official Arch image is published for x86_64 only.
if [ "$arch" = x86_64 ]; then
  run archlinux:latest 'sed -i "/^NoExtract/d" /etc/pacman.conf
pacman -U --noconfirm /dist/*.pkg.tar.zst'
fi
