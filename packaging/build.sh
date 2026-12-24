#!/usr/bin/env bash
# Builds the Linux binary for the architecture of the host.
#
# usage: packaging/build.sh <gnu|musl> <output-dir>
#
# `gnu` links against the glibc of Debian 11, 2.31, so the binary runs on that
# version and any later one. `musl` links statically and depends on no shared
# library, for Alpine and other systems without glibc; it is the slower of the
# two, which is why it is not the only one.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
libc=${1:?gnu or musl}
mkdir -p "${2:?output directory}"
out=$(cd "$2" && pwd)

build='build --release --locked -p stenoxide-cli'
case "$libc" in
  gnu)
    # The image is taken for its C library. It is no longer rebuilt, so the
    # toolchain it carries falls behind and a current one is installed.
    image=rust:1-bullseye
    command="rustup toolchain install stable --profile minimal --no-self-update
cargo +stable $build"
    ;;
  musl)
    image=rust:1-alpine
    command="cargo $build"
    ;;
  *)
    echo "unsupported libc: $libc" >&2
    exit 1
    ;;
esac

docker run --rm --user "$(id -u):$(id -g)" \
  -v "$root:/src:ro" -v "$out:/out" -w /src \
  -e CARGO_HOME=/out/cargo-home -e CARGO_TARGET_DIR=/out/target \
  "$image" sh -ec "$command"

cp "$out/target/release/stenoxide" "$out/stenoxide"
