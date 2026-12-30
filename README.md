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
├── proto/                      # thunderwall.engine.v1 contract source of truth
├── crates/
│   ├── thunderwall-common/     # #![no_std] #[repr(C)] L0/L1 ABI types + compile-time size asserts
│   ├── thunderwall-io/         # PacketView, PacketIo, PcapIo, optional AfXdpIo (--features afxdp) + PromiscGuard
│   ├── thunderwall-dpi/        # 128B FlowEntry, Stage2/Meta/Reasm/IpFragReasm, 4-way atomic DnsCache, FET, TLS/JA4, QUIC v1/v2
│   ├── thunderwall-policy/     # Bit-Vector pre-index + Typed IR + PolicyCompiler (CEL)
│   ├── thunderwall-api/        # Transport/auth guards, DualTelemetryRing, stats delta tracker, control dispatcher
│   ├── thunderwall-engine/     # Phase0Pipeline, eviction scanner, BackpressureMonitor
│   ├── thunderwall-ebpf/       # Standalone excluded crate: Aya 0.3 XDP fast path (bpfel-unknown-none)
│   ├── thunderwall-loader/     # Standalone excluded crate: Aya 0.16 loader, AF_XDP loop, FragBridge, optional --features rpc
│   └── thunderwall-rpc/        # Standalone excluded crate: ConnectRPC 0.10 + buffa 0.9 server for engine.proto
├── docs/architecture.md        # Finalized architecture design, honest boundaries & Waves 1-9 status
└── tests/pcap-corpus/          # Offline regression corpus directory
```

`crates/thunderwall-ebpf`, `crates/thunderwall-loader`, and `crates/thunderwall-rpc` are excluded from the root workspace (`exclude = [...]`) so the core data-plane workspace stays minimal and builds without `bpf-linker`, `aya`, or `connectrpc`.

## Status

Verified milestones across Waves 1–9:
- **L0 eBPF XDP (`thunderwall-ebpf`)**: 23-map `aya-ebpf 0.3` XDP program verified on Linux `6.12.122+deb13-amd64` (verifier PASS: `xlated 27664B`, `jited 16777B`, max stack `248B`, zero `UND` symbols), **42/42 `bpftool prog run`** tests, pinned links/maps surviving `SIGABRT`/`SIGKILL`, bidirectional `FIN`/`FIN-ACK` closing TTL, and `SYN`/`SYN-ACK` 5-tuple reuse reset.
- **`AF_XDP` I/O (`thunderwall-io`, `thunderwall-loader`)**: `XDP_COPY`, `XDP_SHARED_UMEM`, `PromiscGuard` (`IFF_PROMISC` auto-management), and checked `UmemRegion::write_chunk` TX (≤1522B).
- **IP fragment reassembly**: IPv4/IPv6 `IpFragReasm` + `FragBridge` + `UmemRegion::write_chunk` TX for reassembled frames ≤1522B.
- **L1 safety guards (`thunderwall-engine`)**: P0.1 peer `ACK` confirmation before TCP `ALLOW` offload; P0.2 HTTP/1.x Keep-Alive no-offload guard (keeps HTTP/1.x Keep-Alive flows on L1 for per-request inspection).
- **QUIC v1/v2 Initial decryption (`thunderwall-dpi`)**: RFC 9001/9369 Initial header-protection removal, AES-128-GCM decryption, `CRYPTO` reassembly, and `JA4` (`q...`) extraction; offline verified in `wave4_quic_tunnels`.
- **Core 0 control plane (`thunderwall-rpc`, `thunderwall-loader --features rpc`)**: `ConnectRPC 0.10` + `buffa 0.9` server with Bearer RBAC, lock-safe `ControlPlaneHook`, `Phase0Pipeline::replace_policy`, selective `ALLOW_FLOW_MAP` eviction (`EbpfEvictOps`), `OVERRIDE_*` maps, `IP_TAG_V4_MAP`, `STAGE0_DENY`/`STAGE0_BYPASS`, and `DualTelemetryRing` streaming via `StreamFlowEvents`.
- **Live KVM verification**: **8/8 Wave 9 E2E checks** passed on Debian 13 (`6.12.122+deb13-amd64`) KVM VM (RBAC 401/403/200, established L0 flows, invalid-CEL NACK, hot `ApplyRuleSet` with `evictExisting=true` selective eviction, IPv4 & CIDR overrides, `ip_tag_v4` patch on/off, live `StreamFlowEvents` `ACTION_DROP` verdict, `GetEngineStatus`, and clean exit restoring `IFF_PROMISC` off).

## Build & Test

```bash
# Core workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check

# Optional AF_XDP backend (Linux)
cargo test -p thunderwall-io --features afxdp

# Standalone excluded crates
cargo check --manifest-path crates/thunderwall-ebpf/Cargo.toml
cargo test --manifest-path crates/thunderwall-rpc/Cargo.toml
cargo test --manifest-path crates/thunderwall-loader/Cargo.toml
cargo test --manifest-path crates/thunderwall-loader/Cargo.toml --features rpc
```

## Honest Boundaries

- **No TLS MITM decryption**: ECH inner SNI, HTTP/2-3 connection coalescing, and domain fronting are outside visibility; use external Tier 2/3 proxies or host probes when content DLP is required.
- **Tier 1A (SPAN/TAP)** is observation/Shadow only; active `send_rst` disruption is not implemented.
- **Lazy-DPI `sni_hash=0` on empty policy**: when the initial policy has no TLS rule, TLS parsing is skipped and established flows record `sni_hash=0`, so they cannot be retroactively evicted by SNI later.
- **Fragment TX limit (≤1522B)**: reassembled IP fragments larger than 1522B are dropped because egress IP fragmentation is not implemented.
- **Live VM NIC topology**: live KVM verification ran on single-queue `virtio-net-pci` (`Combined: 1`), not multi-queue RSS hardware NICs.
- **Best-effort eviction**: `EbpfEvictOps` performs non-`BPF_PROG_TYPE_SYSCALL` userspace eviction (best-effort `flow_gen` check rather than atomic kernel helper delete).
- **Live `PatchDataSet` coverage**: `replace_all`, `DOMAIN`, and `JA4` live dataset sync are not yet wired into Stage 0 maps.
