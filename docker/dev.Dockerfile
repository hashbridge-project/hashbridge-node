FROM rust:1.99-slim-trixie

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    clang \
    cmake \
    curl \
    git \
    libbz2-dev \
    liblz4-dev \
    libsnappy-dev \
    libssl-dev \
    libzmq3-dev \
    libzstd-dev \
    pkg-config \
    zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

RUN rustup component add rustfmt clippy

RUN case "$(uname -m)" in \
      aarch64|arm64) NEXTEST_URL="https://get.nexte.st/latest/linux-arm" ;; \
      *) NEXTEST_URL="https://get.nexte.st/latest/linux" ;; \
    esac && \
    curl -LsSf "$NEXTEST_URL" | tar zxf - -C /usr/local/cargo/bin

WORKDIR /src
