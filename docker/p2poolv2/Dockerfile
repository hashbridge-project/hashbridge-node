# syntax=docker/dockerfile:1.20
# The builder and runner stages must stay on the same Debian release. A builder
# on a newer release links the binaries against a newer glibc than the runner
# provides, and they fail to start with "GLIBC_2.xx not found".
FROM rust:1.99-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7 AS builder

# Install required build dependencies
RUN apt-get update && \
    apt-get install -y \
    build-essential \
    clang \
    cmake \
    git \
    libbz2-dev \
    liblz4-dev \
    libsnappy-dev \
    libssl-dev \
    libzmq3-dev \
    libzstd-dev \
    pkg-config \
    zlib1g-dev

# Create and set working directory
RUN mkdir -p /p2poolv2
WORKDIR /p2poolv2

# Copies just the essential files to be able to fetch
COPY --parents ./**/Cargo.toml .
COPY --parents ./**/lib.rs .
COPY --parents ./**/main.rs .
COPY --parents ./**/benches/*.rs .
COPY ./Cargo.lock .
COPY ./rust-toolchain.toml .

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/usr/local/rustup \
    --mount=type=cache,target=/p2poolv2/target \
    cargo fetch --locked

# Every workspace crate in the p2poolv2_node dependency graph.
COPY --parents bitcoindrpc/ .
COPY --parents p2poolv2_api/ .
COPY --parents p2poolv2_cli/ .
COPY --parents p2poolv2_config/ .
COPY --parents p2poolv2_lib/ .
COPY --parents p2poolv2_node/ .

ENV RUST_LOG=info

# A test network's easier share floor, compiled in. Empty for every real network.
ARG HASHBRIDGE_SHARE_FLOOR_BITS=""
ENV HASHBRIDGE_SHARE_FLOOR_BITS=$HASHBRIDGE_SHARE_FLOOR_BITS

# When this network's share chain starts, for a network launching after the time in
# the source. Seconds since the epoch.
ARG HASHBRIDGE_GENESIS_TIME=""
ENV HASHBRIDGE_GENESIS_TIME=$HASHBRIDGE_GENESIS_TIME

ARG HASHBRIDGE_RULESET_VERSION=2
ARG HASHBRIDGE_MAX_PAYEES=""
ARG HASHBRIDGE_MAX_UNCLES=3
ENV HASHBRIDGE_RULESET_VERSION=$HASHBRIDGE_RULESET_VERSION \
    HASHBRIDGE_MAX_PAYEES=$HASHBRIDGE_MAX_PAYEES \
    HASHBRIDGE_MAX_UNCLES=$HASHBRIDGE_MAX_UNCLES

# Build and install
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/usr/local/rustup \
    --mount=type=cache,target=/p2poolv2/target \
    cargo install --locked --offline --path ./p2poolv2_node

# Must match the builder's Debian release. See the note above.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runner

# ca-certificates is required, not optional: reqwest builds its HTTPS client
# through rustls-platform-verifier, which loads the platform trust store when
# the client is constructed. Without it every client build fails, so the node
# cannot reach bitcoind even over plain http. curl needs it too.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /p2poolv2

# api, p2p. The hub link ([hub_ipc] listen) is left unexposed on purpose:
# hubs reach it on the host or a private network only.
EXPOSE 46884 \
    6884

# Set sane container defaults
ENV RUST_BACKTRACE=1 \
    RUST_LOG=info \
    P2POOL_LOGGING__CONSOLE=1 \
    P2POOL_CONFIG=/etc/p2poolv2/config.toml

COPY --from=builder /usr/local/cargo/bin/p2poolv2 /usr/local/bin/p2poolv2
COPY --from=builder /usr/local/cargo/bin/p2poolv2_cli /usr/local/bin/p2poolv2_cli
COPY config-docker.sample.toml /etc/p2poolv2/config.toml

LABEL org.opencontainers.image.source=https://github.com/p2poolv2/p2poolv2
LABEL org.opencontainers.image.description="P2Poolv2 is a peer-to-peer Bitcoin mining pool where miners coordinate directly and verify their rewards without centralized operators."
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"

RUN groupadd -r -g 10001 p2poolv2 \
    && useradd -r -u 10001 -g p2poolv2 -s /usr/sbin/nologin -d /p2poolv2 p2poolv2 \
    && chown -R p2poolv2:p2poolv2 /p2poolv2 \
    && chmod 0644 /etc/p2poolv2/config.toml

VOLUME /p2poolv2

USER p2poolv2

# The public endpoint returns 200 when healthy. Keep the JSON reason in
# Docker's health log on a degraded 503 and fail the probe on transport errors.
HEALTHCHECK --interval=5s --timeout=4s --start-period=5s --retries=3 \
    CMD curl --noproxy '*' --silent --show-error --fail-with-body --max-time 3 \
        "http://127.0.0.1:${P2POOL_API__PORT:-46884}/health" || exit 1

ENTRYPOINT ["/usr/local/bin/p2poolv2"]
