# syntax=docker/dockerfile:1
#
# ThunderWall data-plane container image (multi-stage).
#
# Targets:
#   - runtime-prebuilt (default, recommended for fast packaging):
#       Packages pre-built host binaries from `crates/thunderwall-loader/target/release/`
#       and `crates/thunderwall-ebpf/target/bpfel-unknown-none/release/`.
#       Pre-build on the host first:
#         cargo +nightly build --manifest-path crates/thunderwall-ebpf/Cargo.toml \
#           --features bpf --target bpfel-unknown-none -Z build-std=core --release
#         cargo +nightly build --manifest-path crates/thunderwall-loader/Cargo.toml \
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
# Note: the 5 standalone crates (`ebpf`, `loader`, `rpc`, `wasm`, `l2`) are excluded
# from the root workspace and each carries its own `Cargo.lock`.
COPY Cargo.toml Cargo.lock ./
COPY proto ./proto
COPY crates ./crates

RUN cargo "+${RUST_NIGHTLY}" build \
        --manifest-path crates/thunderwall-ebpf/Cargo.toml \
        --features bpf \
        --target bpfel-unknown-none \
        -Z build-std=core \
        --release \
    && cargo "+${RUST_NIGHTLY}" build \
        --manifest-path crates/thunderwall-loader/Cargo.toml \
        --features "${LOADER_FEATURES}" \
        --release

FROM debian:trixie-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder \
    /src/crates/thunderwall-loader/target/release/thunderwall-loader \
    /usr/local/bin/thunderwall-loader
COPY --from=builder \
    /src/crates/thunderwall-ebpf/target/bpfel-unknown-none/release/thunderwall-ebpf \
    /usr/lib/thunderwall/thunderwall-ebpf

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/thunderwall-loader"]

# Default target (last stage): fast packaging from pre-built host release artifacts.
FROM debian:trixie-slim AS runtime-prebuilt

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY crates/thunderwall-loader/target/release/thunderwall-loader \
    /usr/local/bin/thunderwall-loader
COPY crates/thunderwall-ebpf/target/bpfel-unknown-none/release/thunderwall-ebpf \
    /usr/lib/thunderwall/thunderwall-ebpf

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/thunderwall-loader"]
