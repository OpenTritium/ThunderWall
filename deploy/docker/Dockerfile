# syntax=docker/dockerfile:1
#
# ThunderWall data-plane container image (multi-stage).
#
# Targets:
#   - runtime-prebuilt (default, recommended for fast packaging):
#       Packages pre-built host binaries from `target/release/`
#       and `crates/thunderwall-ebpf/target/bpfel-unknown-none/release/`.
#       Pre-build on the host first:
#         cargo +nightly build --manifest-path crates/thunderwall-ebpf/Cargo.toml \
#           --features bpf --target bpfel-unknown-none -Z build-std=core --release
#         cargo +nightly build -p thunderwall-loader \
#           --features rpc,wasm-aot --release
#       Then package:
#         docker build -f deploy/docker/Dockerfile -t thunderwall:latest .
#         # (explicit: --target runtime-prebuilt)
#
#   - runtime (full in-Docker build):
#       Compiles `thunderwall-ebpf` and `thunderwall-loader` (default features: `rpc,wasm-aot`)
#       inside a `debian:trixie` builder stage (matching `debian:trixie-slim` glibc).
#       Build:
#         docker build -f deploy/docker/Dockerfile --target runtime -t thunderwall:latest .
#       Optional pinning:
#         --build-arg RUST_NIGHTLY=nightly-YYYY-MM-DD \
#         --build-arg BPF_LINKER_VERSION=<version> \
#         --build-arg LOADER_FEATURES=rpc,wasm-aot
#
#   - l2 (full in-Docker build of the unprivileged `thunderwall-l2` Tier C sidecar):
#       docker build -f deploy/docker/Dockerfile --target l2 -t thunderwall-l2:latest .
#
#   - l2-prebuilt (fast packaging of pre-built `target/release/thunderwall-l2`):
#       cargo build --release -p thunderwall-l2
#       docker build -f deploy/docker/Dockerfile --target l2-prebuilt -t thunderwall-l2:latest .
#
# Note: Build context is the repository root (`../..` from `deploy/docker/`).
# For smaller build contexts during frequent `runtime-prebuilt` packaging, operators
# may maintain a local `.dockerignore` excluding unrelated `target/` artifacts.

FROM debian:trixie AS builder

# `thunderwall-loader` declares `rust-version = "1.98"` and `thunderwall-ebpf`
# requires nightly `-Z build-std=core` for `bpfel-unknown-none`.
ARG RUST_NIGHTLY=nightly
ARG BPF_LINKER_VERSION=""
ARG LOADER_FEATURES="rpc,wasm-aot"

ENV CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    PATH="/usr/local/cargo/bin:${PATH}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        clang \
        curl \
        lld \
        llvm \
        pkg-config \
        protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --profile minimal --default-toolchain "${RUST_NIGHTLY}" \
    && rustup component add rust-src --toolchain "${RUST_NIGHTLY}" \
    && rustup target add bpfel-unknown-none --toolchain "${RUST_NIGHTLY}" \
    && if [ -n "${BPF_LINKER_VERSION}" ]; then \
        cargo "+${RUST_NIGHTLY}" install bpf-linker --version "${BPF_LINKER_VERSION}" --locked; \
    else \
        cargo "+${RUST_NIGHTLY}" install bpf-linker --locked; \
    fi

WORKDIR /src

# Copy workspace manifests, protobuf contract, and crates.
# Note: all 10 host crates share the root workspace and `Cargo.lock`; only
# `thunderwall-ebpf` (`bpfel-unknown-none`) is excluded.
COPY Cargo.toml Cargo.lock ./
COPY .cargo/config.toml ./.cargo/config.toml
COPY proto ./proto
COPY crates ./crates

RUN cargo "+${RUST_NIGHTLY}" build \
        --manifest-path crates/thunderwall-ebpf/Cargo.toml \
        --features bpf \
        --target bpfel-unknown-none \
        -Z build-std=core \
        --release \
    && cargo "+${RUST_NIGHTLY}" build \
        -p thunderwall-loader \
        --features "${LOADER_FEATURES}" \
        --release \
    && cargo "+${RUST_NIGHTLY}" build \
        -p thunderwall-l2 \
        --release

FROM debian:trixie-slim AS runtime-base

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        iproute2 \
        nftables \
    && rm -rf /var/lib/apt/lists/*

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/thunderwall-loader"]

FROM runtime-base AS runtime

COPY --from=builder \
    /src/target/release/thunderwall-loader \
    /usr/local/bin/thunderwall-loader
COPY --from=builder \
    /src/crates/thunderwall-ebpf/target/bpfel-unknown-none/release/thunderwall-ebpf \
    /usr/lib/thunderwall/thunderwall-ebpf

FROM debian:trixie-slim AS l2-base

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/thunderwall-l2"]

FROM l2-base AS l2

COPY --from=builder \
    /src/target/release/thunderwall-l2 \
    /usr/local/bin/thunderwall-l2

FROM l2-base AS l2-prebuilt

COPY target/release/thunderwall-l2 \
    /usr/local/bin/thunderwall-l2

# Default target (last stage): fast packaging from pre-built host release artifacts.
FROM runtime-base AS runtime-prebuilt

COPY target/release/thunderwall-loader \
    /usr/local/bin/thunderwall-loader
COPY crates/thunderwall-ebpf/target/bpfel-unknown-none/release/thunderwall-ebpf \
    /usr/lib/thunderwall/thunderwall-ebpf
