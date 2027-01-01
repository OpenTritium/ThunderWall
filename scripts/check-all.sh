#!/usr/bin/env bash
set -euo pipefail

# Unified verification gate for ThunderWall (10-crate workspace + excluded thunderwall-ebpf).
# Usage:
#   ./scripts/check-all.sh [--offline]

OFFLINE_ARG=()
for arg in "$@"; do
  case "${arg}" in
    --offline)
      OFFLINE_ARG=(--offline)
      ;;
    -h|--help)
      echo "Usage: $0 [--offline]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: ${arg}" >&2
      exit 2
      ;;
  esac
done

export PATH="${HOME}/.cargo/bin:${PATH}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

EXCLUDED_CRATES=(
  thunderwall-ebpf
)

LOADER_FEATURE_MATRIX=(
  ""
  "rpc"
  "wasm-aot"
  "wasm"
  "rpc,wasm-aot"
  "rpc,wasm"
)

echo "=== [1/5] cargo fmt --check (workspace + excluded thunderwall-ebpf) ==="
FMT=(cargo fmt)
if rustup which --toolchain nightly rustfmt >/dev/null 2>&1; then
  FMT=(cargo +nightly fmt)
fi
"${FMT[@]}" --all -- --check
for crate in "${EXCLUDED_CRATES[@]}"; do
  "${FMT[@]}" --manifest-path "crates/${crate}/Cargo.toml" -- --check
done

echo "=== [2/5] Default core crates & io features clippy + test ==="
cargo clippy "${OFFLINE_ARG[@]}" --all-targets -- -D warnings
cargo test "${OFFLINE_ARG[@]}"
cargo clippy "${OFFLINE_ARG[@]}" -p thunderwall-io --features afxdp --all-targets -- -D warnings
cargo test "${OFFLINE_ARG[@]}" -p thunderwall-io --features afxdp
cargo clippy "${OFFLINE_ARG[@]}" -p thunderwall-io --features nfqueue --all-targets -- -D warnings
cargo test "${OFFLINE_ARG[@]}" -p thunderwall-io --features nfqueue

echo "=== [3/5] Non-default workspace crates & ebpf check/clippy + test ==="
cargo check "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-ebpf/Cargo.toml
if [[ "${SKIP_BPF_BUILD:-0}" != "1" ]]; then
  if ! command -v bpf-linker >/dev/null 2>&1; then
    echo "FAIL: bpf-linker not found in PATH (set SKIP_BPF_BUILD=1 to bypass)" >&2
    exit 1
  fi
  cargo +nightly clippy "${OFFLINE_ARG[@]}" \
    --manifest-path crates/thunderwall-ebpf/Cargo.toml \
    --features bpf \
    --target bpfel-unknown-none \
    -Z build-std=core \
    -- -D warnings
  cargo +nightly build "${OFFLINE_ARG[@]}" \
    --manifest-path crates/thunderwall-ebpf/Cargo.toml \
    --features bpf \
    --target bpfel-unknown-none \
    -Z build-std=core \
    --release
  ebpf_elf=crates/thunderwall-ebpf/target/bpfel-unknown-none/release/thunderwall-ebpf
  TW_EBPF_ELF="$PWD/$ebpf_elf" cargo test "${OFFLINE_ARG[@]}" -p thunderwall-loader --lib \
    map_pin::tests::pinned_maps_match_compiled_xdp_object -- --exact --ignored
  if command -v llvm-objdump >/dev/null 2>&1; then
    ebpf_secs="$(llvm-objdump -h "$ebpf_elf")"
    grep -qE '[[:space:]]xdp[[:space:]]' <<<"${ebpf_secs}" || { echo "FAIL: thunderwall-ebpf ELF missing xdp section" >&2; exit 1; }
    grep -qE '[[:space:]]maps[[:space:]]' <<<"${ebpf_secs}" || { echo "FAIL: thunderwall-ebpf ELF missing maps section" >&2; exit 1; }
  fi
fi

cargo clippy "${OFFLINE_ARG[@]}" -p thunderwall-rpc --all-targets -- -D warnings
cargo clippy "${OFFLINE_ARG[@]}" -p thunderwall-rpc --no-default-features --lib -- -D warnings
cargo test "${OFFLINE_ARG[@]}" -p thunderwall-rpc

cargo clippy "${OFFLINE_ARG[@]}" -p thunderwall-wasm --features pack --all-targets -- -D warnings
cargo test "${OFFLINE_ARG[@]}" -p thunderwall-wasm --features pack
cargo test "${OFFLINE_ARG[@]}" -p thunderwall-wasm --no-default-features

cargo clippy "${OFFLINE_ARG[@]}" -p thunderwall-l2 --all-targets -- -D warnings
cargo test "${OFFLINE_ARG[@]}" -p thunderwall-l2

RUSTDOCFLAGS="-D warnings" cargo doc "${OFFLINE_ARG[@]}" --workspace --no-deps

echo "=== [4/5] thunderwall-loader 6-combo feature matrix ==="
for feats in "${LOADER_FEATURE_MATRIX[@]}"; do
  label="${feats:-default}"
  echo "--- thunderwall-loader (${label}) ---"
  if [[ -z "${feats}" ]]; then
    cargo clippy "${OFFLINE_ARG[@]}" -p thunderwall-loader --all-targets -- -D warnings
    cargo test "${OFFLINE_ARG[@]}" -p thunderwall-loader
  else
    cargo clippy "${OFFLINE_ARG[@]}" -p thunderwall-loader --features "${feats}" --all-targets -- -D warnings
    cargo test "${OFFLINE_ARG[@]}" -p thunderwall-loader --features "${feats}"
  fi
done

echo "=== [5/5] Dependency-boundary assertions (cargo tree) ==="
# 1) Root 6 core crates (default features) may only depend on core crates + audited no_std crates
# (including thiserror's compile-time proc-macro chain).
CORE_EXT="$(
  cargo tree "${OFFLINE_ARG[@]}" \
    -p thunderwall-common \
    -p thunderwall-io \
    -p thunderwall-dpi \
    -p thunderwall-policy \
    -p thunderwall-api \
    -p thunderwall-engine \
    --edges normal --prefix none \
    | awk 'NF {print $1}' \
    | sort -u \
    | grep -vE '^(thunderwall-(common|io|dpi|policy|api|engine)|foldhash|httparse|subtle|thiserror|thiserror-impl|proc-macro2|quote|syn|unicode-ident|xxhash-rust)$' \
    || true
)"
if [[ -n "${CORE_EXT}" ]]; then
  echo "FAIL: core workspace has unexpected external dependencies: ${CORE_EXT}" >&2
  exit 1
fi

# 1b) thunderwall-common may only depend on no_std thiserror (and its proc-macro chain) and xxhash-rust for thunderwall-ebpf (#![no_std]).
COMMON_EXT="$(
  cargo tree "${OFFLINE_ARG[@]}" -p thunderwall-common --edges normal --prefix none \
    | awk 'NF {print $1}' \
    | sort -u \
    | grep -vE '^(thunderwall-common|thiserror|thiserror-impl|proc-macro2|quote|syn|unicode-ident|xxhash-rust)$' \
    || true
)"
if [[ -n "${COMMON_EXT}" ]]; then
  echo "FAIL: thunderwall-common has unexpected external dependencies: ${COMMON_EXT}" >&2
  exit 1
fi

# 2) Default thunderwall-loader must stay free of heavy optional crates.
if cargo tree "${OFFLINE_ARG[@]}" -p thunderwall-loader \
  | grep -qE 'tokio|connectrpc|buffa|thunderwall-rpc|wasmtime|thunderwall-wasm|rustls|aws-lc|openssl'; then
  echo "FAIL: default thunderwall-loader pulled forbidden optional dependencies" >&2
  exit 1
fi

# 3) thunderwall-loader --features wasm-aot must stay free of Cranelift compiler crates and wat
# (wasmtime-environ unconditionally uses tiny cranelift-{bitset,bforest,entity} data structures).
if cargo tree "${OFFLINE_ARG[@]}" -p thunderwall-loader --features wasm-aot --edges normal \
  | grep -qE 'cranelift-codegen|cranelift-frontend|wasmtime(-internal)?-cranelift|(^|[[:space:]])wat v'; then
  echo "FAIL: thunderwall-loader --features wasm-aot pulled Cranelift compiler or wat" >&2
  exit 1
fi

# 4) TLS crates must use rustls+ring only (zero aws-lc / openssl).
for spec in \
  "thunderwall-rpc|" \
  "thunderwall-loader|rpc" \
  "thunderwall-l2|"
do
  pkg="${spec%%|*}"
  feats="${spec#*|}"
  if [[ -z "${feats}" ]]; then
    out="$(cargo tree "${OFFLINE_ARG[@]}" -p "${pkg}")"
  else
    out="$(cargo tree "${OFFLINE_ARG[@]}" -p "${pkg}" --features "${feats}")"
  fi
  if grep -qE 'aws-lc|openssl' <<<"${out}"; then
    echo "FAIL: ${pkg} (${feats:-default}) pulled aws-lc/openssl" >&2
    exit 1
  fi
done

# 5) Production thunderwall-l2 must stay decoupled from rpc server/policy/TLS crates.
L2_FORBIDDEN="$(
  cargo tree "${OFFLINE_ARG[@]}" -p thunderwall-l2 --edges normal --prefix none \
    | awk 'NF {print $1}' \
    | sort -u \
    | grep -E '^(thunderwall-policy|rustls|tokio-rustls)$' \
    || true
)"
if [[ -n "${L2_FORBIDDEN}" ]]; then
  echo "FAIL: thunderwall-l2 pulled forbidden server/policy/TLS deps: ${L2_FORBIDDEN}" >&2
  exit 1
fi

echo "CHECK_ALL_PASS"
