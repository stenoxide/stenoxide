#!/usr/bin/env bash
# Builds the statically linked Linux binary for the architecture of the host.
#
# usage: packaging/build-static.sh <output-dir>
#
# The build runs inside the Alpine toolchain image, where musl is the native C
# library: the C sources some dependencies carry are compiled by a matching
# compiler, with no cross toolchain to set up. The result depends on no shared
# library, so one file runs on any distribution regardless of its libc.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "${1:?output directory}"
out=$(cd "$1" && pwd)

docker run --rm --user "$(id -u):$(id -g)" \
  -v "$root:/src:ro" -v "$out:/out" -w /src \
  -e CARGO_HOME=/out/cargo-home -e CARGO_TARGET_DIR=/out/target \
  rust:1-alpine cargo build --release --locked -p stenoxide-cli

cp "$out/target/release/stenoxide" "$out/stenoxide"
