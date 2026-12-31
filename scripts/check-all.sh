#!/usr/bin/env bash
set -euo pipefail

# Unified verification gate for ThunderWall (root workspace + all 5 excluded crates).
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

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

EXCLUDED_CRATES=(
  thunderwall-ebpf
  thunderwall-loader
  thunderwall-rpc
  thunderwall-wasm
  thunderwall-l2
)

LOADER_FEATURE_MATRIX=(
  ""
  "rpc"
  "wasm-aot"
  "wasm"
  "rpc,wasm-aot"
  "rpc,wasm"
)

echo "=== [1/5] cargo fmt --check (workspace + 5 excluded crates) ==="
cargo fmt --all -- --check
for crate in "${EXCLUDED_CRATES[@]}"; do
  cargo fmt --manifest-path "crates/${crate}/Cargo.toml" -- --check
done

echo "=== [2/5] Root workspace & afxdp clippy + test ==="
cargo clippy "${OFFLINE_ARG[@]}" --workspace --all-targets -- -D warnings
cargo test "${OFFLINE_ARG[@]}" --workspace
cargo clippy "${OFFLINE_ARG[@]}" -p thunderwall-io --features afxdp --all-targets -- -D warnings
cargo test "${OFFLINE_ARG[@]}" -p thunderwall-io --features afxdp
cargo clippy "${OFFLINE_ARG[@]}" -p thunderwall-io --features nfqueue --all-targets -- -D warnings
cargo test "${OFFLINE_ARG[@]}" -p thunderwall-io --features nfqueue

echo "=== [3/5] Standalone crates check/clippy + test ==="
cargo check "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-ebpf/Cargo.toml

cargo clippy "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-rpc/Cargo.toml --all-targets -- -D warnings
cargo test "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-rpc/Cargo.toml

cargo clippy "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-wasm/Cargo.toml --features pack --all-targets -- -D warnings
cargo test "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-wasm/Cargo.toml --features pack

cargo clippy "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-l2/Cargo.toml --all-targets -- -D warnings
cargo test "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-l2/Cargo.toml

echo "=== [4/5] thunderwall-loader 6-combo feature matrix ==="
for feats in "${LOADER_FEATURE_MATRIX[@]}"; do
  label="${feats:-default}"
  echo "--- thunderwall-loader (${label}) ---"
  if [[ -z "${feats}" ]]; then
    cargo clippy "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-loader/Cargo.toml --all-targets -- -D warnings
    cargo test "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-loader/Cargo.toml
  else
    cargo clippy "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-loader/Cargo.toml --features "${feats}" --all-targets -- -D warnings
    cargo test "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-loader/Cargo.toml --features "${feats}"
  fi
done

echo "=== [5/5] Dependency-boundary assertions (cargo tree) ==="
# 1) Root 6 core crates (default features) must contain zero external dependencies.
CORE_EXT="$(
  cargo tree "${OFFLINE_ARG[@]}" --workspace --edges normal --depth 1 --prefix none \
    | awk 'NF {print $1}' \
    | grep -vE '^(thunderwall-(common|io|dpi|policy|api|engine))$' \
    || true
)"
if [[ -n "${CORE_EXT}" ]]; then
  echo "FAIL: core workspace has unexpected external dependencies: ${CORE_EXT}" >&2
  exit 1
fi

# 2) Default thunderwall-loader must stay free of heavy optional crates.
if cargo tree "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-loader/Cargo.toml \
  | grep -qE 'tokio|connectrpc|buffa|thunderwall-rpc|wasmtime|thunderwall-wasm|rustls|aws-lc|openssl'; then
  echo "FAIL: default thunderwall-loader pulled forbidden optional dependencies" >&2
  exit 1
fi

# 3) thunderwall-loader --features wasm-aot must stay free of Cranelift compiler crates and wat
# (wasmtime-environ unconditionally uses tiny cranelift-{bitset,bforest,entity} data structures).
if cargo tree "${OFFLINE_ARG[@]}" --manifest-path crates/thunderwall-loader/Cargo.toml --features wasm-aot --edges normal \
  | grep -qE 'cranelift-codegen|cranelift-frontend|wasmtime(-internal)?-cranelift|(^|[[:space:]])wat v'; then
  echo "FAIL: thunderwall-loader --features wasm-aot pulled Cranelift compiler or wat" >&2
  exit 1
fi

# 4) TLS crates must use rustls+ring only (zero aws-lc / openssl).
for spec in \
  "crates/thunderwall-rpc/Cargo.toml|" \
  "crates/thunderwall-loader/Cargo.toml|rpc" \
  "crates/thunderwall-l2/Cargo.toml|"
do
  manifest="${spec%%|*}"
  feats="${spec#*|}"
  if [[ -z "${feats}" ]]; then
    out="$(cargo tree "${OFFLINE_ARG[@]}" --manifest-path "${manifest}")"
  else
    out="$(cargo tree "${OFFLINE_ARG[@]}" --manifest-path "${manifest}" --features "${feats}")"
  fi
  if grep -qE 'aws-lc|openssl' <<<"${out}"; then
    echo "FAIL: ${manifest} (${feats:-default}) pulled aws-lc/openssl" >&2
    exit 1
  fi
done

echo "CHECK_ALL_PASS"
