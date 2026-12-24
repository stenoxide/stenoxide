#!/usr/bin/env bash
# Turns the built binaries into the Linux release assets: the two bare binaries,
# a tarball and one native package per format. The Alpine package takes the
# static binary and everything else the glibc one.
#
# usage: packaging/package.sh <gnu-binary> <musl-binary> <x86_64|aarch64> <output-dir>
#
# The glibc binary is executed to write its own manual page and completions, so
# it has to be one the host can run.
set -euo pipefail

binary=$(realpath "${1:?glibc binary}")
static=$(realpath "${2:?static binary}")
arch=${3:?architecture}
mkdir -p "${4:?output directory}"
out=$(realpath "$4")
root=$(cd "$(dirname "$0")/.." && pwd)

nfpm_version=2.49.2
case "$arch" in
  x86_64)
    nfpm_asset=nfpm_${nfpm_version}_Linux_x86_64.tar.gz
    nfpm_sha256=494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15
    package_arch=amd64
    ;;
  aarch64)
    nfpm_asset=nfpm_${nfpm_version}_Linux_arm64.tar.gz
    nfpm_sha256=c8fbda66464c76d0dff238ac6edbca5d818c14b333a10611f7dd9a492b7cefde
    package_arch=arm64
    ;;
  *)
    echo "unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n1)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -fsSL -o "$work/$nfpm_asset" \
  "https://github.com/goreleaser/nfpm/releases/download/v$nfpm_version/$nfpm_asset"
echo "$nfpm_sha256  $work/$nfpm_asset" | sha256sum -c --quiet
tar -xzf "$work/$nfpm_asset" -C "$work" nfpm

stage=$work/stage
mkdir -p "$stage/completions"
install -m 755 "$binary" "$stage/stenoxide"
install -m 644 "$root/LICENSE" "$root/README.md" "$stage/"
"$stage/stenoxide" man > "$stage/stenoxide.1"
"$stage/stenoxide" completions bash > "$stage/completions/stenoxide"
"$stage/stenoxide" completions zsh > "$stage/completions/_stenoxide"
"$stage/stenoxide" completions fish > "$stage/completions/stenoxide.fish"

name=stenoxide-$version-linux-$arch
mkdir "$work/$name"
cp -R "$stage/." "$work/$name/"
tar -czf "$out/$name.tar.gz" -C "$work" --owner=0 --group=0 "$name"

install -m 755 "$binary" "$out/stenoxide-linux-$arch"
install -m 755 "$static" "$out/stenoxide-linux-$arch-musl"
# Only for the Alpine package; added after the tarball so it stays out of it.
install -m 755 "$static" "$stage/stenoxide-musl"

gzip -9n -c "$stage/stenoxide.1" > "$stage/stenoxide.1.gz"
(
  cd "$stage"
  for format in deb rpm apk archlinux; do
    VERSION=$version PACKAGE_ARCH=$package_arch \
      "$work/nfpm" package --config "$root/packaging/nfpm.yaml" \
      --packager "$format" --target "$out/"
  done
)
