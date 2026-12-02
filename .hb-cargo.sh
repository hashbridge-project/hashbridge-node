#!/usr/bin/env bash
# Run cargo for the fork in the Rust 1.99 dev image, with cached registry and target.
set -euo pipefail

cd "$(dirname "$0")"
SRC="$(pwd -W 2>/dev/null || pwd)"
export MSYS_NO_PATHCONV=1

exec docker run --rm \
  -v "$SRC":/src -w /src \
  -v p2p-cargo:/usr/local/cargo/registry \
  -v p2p-rustup:/usr/local/rustup \
  -v hbn-target:/src/target \
  -e CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/src/target}" \
  -e CARGO_TERM_COLOR=never \
  ${DOCKER_ARGS:-} \
  "${HBN_DEV_IMAGE:-p2poolv2-dev:1.99}" cargo "$@"
