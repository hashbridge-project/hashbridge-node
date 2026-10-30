#!/usr/bin/env bash
# Run cargo for the fork in the Rust 1.99 dev image, with cached registry and target.
exec docker run --rm -v "$HOME/hashbridge-node:/src" -w /src \
  -v p2p-cargo:/usr/local/cargo/registry -v p2p-rustup:/usr/local/rustup \
  -v hbn-target:/src/target -e CARGO_TERM_COLOR=never p2poolv2-dev:1.99 cargo "$@"
