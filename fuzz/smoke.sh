#!/usr/bin/env bash
# Run coverage-guided fuzz smoke tests for untrusted Node inputs in Docker.
set -euo pipefail

cd "$(dirname "$0")/.."
SRC="$(pwd -W 2>/dev/null || pwd)"
export MSYS_NO_PATHCONV=1

RUNS="${FUZZ_RUNS:-10000}"
IMAGE="${HBN_FUZZ_IMAGE:-rustlang/rust:nightly-trixie}"
TARGET_DIR="${CARGO_TARGET_DIR:-/fuzz-target}"

docker run --rm \
  -v "$SRC":/src -w / \
  -v p2p-cargo:/usr/local/cargo/registry \
  -v p2p-fuzz-tools:/opt/fuzz-tools \
  -v hbn-fuzz-target:"$TARGET_DIR" \
  -e CARGO_TARGET_DIR="$TARGET_DIR" \
  -e CARGO_TERM_COLOR=never \
  -e DEBIAN_FRONTEND=noninteractive \
  -e FUZZ_RUNS="$RUNS" \
  "$IMAGE" bash -c '
    set -euo pipefail
    export PATH="/opt/fuzz-tools/bin:/usr/local/cargo/bin:$PATH"
    RUSTUP_TOOLCHAIN="$(rustup default | cut -d" " -f1)"
    export RUSTUP_TOOLCHAIN
    cd /src/fuzz
    apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      build-essential clang cmake git libbz2-dev liblz4-dev libsnappy-dev \
      libssl-dev libzmq3-dev libzstd-dev pkg-config zlib1g-dev ca-certificates \
      >/dev/null
    if ! command -v cargo-fuzz >/dev/null 2>&1; then
      cargo install cargo-fuzz --locked --root /opt/fuzz-tools
    fi
    mkdir -p /tmp/corpus/fuzz_hub_ipc /tmp/corpus/fuzz_payee_and_share
    cargo fuzz run fuzz_hub_ipc /tmp/corpus/fuzz_hub_ipc -- -runs="$FUZZ_RUNS"
    cargo fuzz run fuzz_payee_and_share /tmp/corpus/fuzz_payee_and_share -- -runs="$FUZZ_RUNS"
  '
