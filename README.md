# ThunderWall

Low-cost, pure-Rust (zero-FFI data plane), split-path network boundary firewall engine.

ThunderWall is strictly a **data-plane engine**: packet I/O, deep traffic identification, split-path policy enforcement, and structured telemetry emission. Rule authoring, UI, RBAC, threat-intel ingestion, asset sync, SIEM storage, and cross-flow aggregation live in external services communicating via Protobuf + ConnectRPC (or local file watch).

## Architecture

See [docs/architecture.md](docs/architecture.md) for the full adversarial-reviewed blueprint.

Core highlights:
- **L0 (`thunderwall-ebpf`)**: Aya eBPF XDP (`XDP_DRV`) fast path with `DEVMAP` zero-copy forwarding for established flows (`AF_XDP XDP_COPY` in Tier 1B), separated `AllowFlowMap` / `BlockFlowMap`, `PERCPU_HASH` counters, `OverrideMap` bitmask fast-skip, EtherType allowlist, and pinned `bpf_link` + maps.
- **L1 (`thunderwall-io`, `thunderwall-dpi`, `thunderwall-policy`)**: Thread-per-core native `std::thread` workers using raw AF_XDP rings + `poll()` (no Tokio, no `io_uring`), split hot/cold fixed-capacity slabs (`128B` `FlowEntry`, lazy `Stage2State` / `FlowMeta` / `ReasmSlab`), `bumpalo` per-batch arena, UB-free 4-way all-atomic `DnsCache`, zero-state OpenGFW-style `FET` classifier, and Bit-Vector pre-indexed zero-allocation Typed IR policy evaluation.
- **Control (`thunderwall-api`, `thunderwall-engine`)**: Tokio on Core 0 hosting ConnectRPC (`uds` default, `tls_token`, `tls_mtls`, loopback-only `plaintext` unless `--unsafe-allow-plaintext-bind`), local `FileWatch`, background `AllowFlowMap` batch eviction, and tiered SPSC telemetry aggregation.

## Workspace Layout

```text
thunderwall/
├── proto/                 # thunderwall.engine.v1 contract source of truth
├── crates/
│   ├── thunderwall-common/     # #![no_std] #[repr(C)] L0/L1 ABI types + compile-time size asserts
│   ├── thunderwall-ebpf/       # Aya XDP program skeleton (bpfel-unknown-none, excluded from host test)
│   ├── thunderwall-io/         # PacketView, PacketIo trait, PcapIo (AfXdpIo in Phase 1)
│   ├── thunderwall-dpi/        # 128B FlowEntry, Stage2/Meta layouts, 4-way atomic DnsCache, FET
│   ├── thunderwall-policy/     # Bit-Vector pre-index + Typed IR policy types
│   ├── thunderwall-api/        # Transport/auth config & non-loopback plaintext safety guard
│   └── thunderwall-engine/     # Binary entry point (Core 0 + TPC orchestration)
├── docs/architecture.md   # Finalized architecture design & honest capability boundaries
└── tests/pcap-corpus/     # Offline regression corpus directory
```

## Status

Phase 0 foundation scaffold:
- Workspace layout, `proto/thunderwall/v1/engine.proto`, shared `#[repr(C)]` ABI types with compile-time layout assertions, `PacketView`/`PacketIo`, `FlowEntry`/`Stage2State`/`FlowMeta`, UB-free 4-way atomic `DnsCache` with concurrent stress tests, OpenGFW-style `FET` classifier, and `plaintext` bind guard.

## Build & Test

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check
```

## Honest Boundaries

- No TLS MITM decryption: ECH inner SNI, HTTP/2-3 connection coalescing, and domain fronting are outside visibility; use external Tier 2/3 proxies or host probes when content DLP is required.
- Tier 1A (SPAN/TAP + optional RST) is observation/Shadow plus best-effort TCP disruption, not active-evasion enforcement.
