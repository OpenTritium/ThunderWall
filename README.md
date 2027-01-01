# ThunderWall

ThunderWall is a low-cost, Linux-only network boundary firewall with a split-path data plane written in pure Rust.

ThunderWall focuses strictly on **packet I/O, deep traffic identification, split-path policy enforcement, and structured telemetry**. Rule authoring, UI, RBAC, threat-intel ingestion, asset sync, SIEM storage, and cross-flow aggregation live outside the data-plane kernel and integrate via Protobuf + ConnectRPC, local atomic file watch, or the optional `thunderwall-l2` sidecar.

## Documentation

- [docs/architecture.md](docs/architecture.md) — Architecture design, current implementation matrix, and honest boundaries
- [IP addresses and flow keys](docs/ip-addresses.md) — Rust IP types, packet direction, BPF and RPC formats
- [Constants and Rust API migration](docs/constants.md) — protocol values, map names, defaults and compatibility checks
- [Checksum benchmarks](benchmarks/README.md) — Criterion comparisons of the portable and runtime-selected paths with four Rust crates
- [Snapshot publication and API migration](docs/snapshot-publication.md) — worker installation, RPC receipts, delivery and recovery
- [docs/deployment-runbook.md](docs/deployment-runbook.md) — PVE dedicated VM (preferred), Docker/Compose rolling upgrades, operations flags/log markers, and Debian 13 KVM verification notes
- [docs/todo.md](docs/todo.md) — Remaining physical-hardware-gated backlog and explicit non-goals

## Workspace Layout (11 Crates: 10 Host Workspace + 1 Excluded)

```text
thunderwall/
├── benchmarks/                 # Isolated Criterion workspace with its own Cargo.lock
├── proto/                      # thunderwall.engine.v1 contract source of truth
├── crates/                     # 6 core default-member crates (shared root Cargo.lock)
│   ├── thunderwall-common/     # #![no_std] #[repr(C)] L0/L1 ABI types, XXH3-64, domain/eTLD+1, tunnel ID & checksums (thiserror no_std, xxhash-rust)
│   ├── thunderwall-io/         # PacketIo, PcapIo, parse/{mod,ip,ipv6,l4,tests}.rs, optional AfXdpIo (afxdp_linux/) & NfqueueSocket
│   ├── thunderwall-dpi/        # 128B FlowEntry, Stage2Slab/ReasmSlab/IpFragReasm, DnsCache, FET, tls/, quic/, QuicCidTable
│   ├── thunderwall-policy/     # Bit-Vector pre-index, CEL subset compiler, BoolLogic stack VM, Typed IR, verify/, dataset/, LKG
│   ├── thunderwall-api/        # Transport/auth guards (subtle), Stage0Patch, TelemetryHub, stats deltas, FileWatch
│   └── thunderwall-engine/     # InspectionSnapshot, InspectionPipeline, FlowStore, eviction scanner, BackpressureMonitor
├── crates/                     # 4 non-default host workspace crates (shared root Cargo.lock)
│   ├── thunderwall-loader/     # Main daemon (lib+bin): Aya 0.16, cli/, worker/, control_bridge/, live_control/, frag_bridge/, optional rpc/wasm-aot/wasm
│   ├── thunderwall-rpc/        # ConnectRPC 0.10 + buffa 0.9 (default = ["server"]), hyper /metrics, rustls+ring mTLS rotation, reverse NAT tunnel, tracing
│   ├── thunderwall-wasm/       # Optional zero-import Wasmtime Tier B runtime & tw-wasm-pack (clap/sha2/tempfile, 0644 AOT output)
│   └── thunderwall-l2/         # Optional Tier C sidecar (thunderwall-rpc default-features = false, lru, hyper webhook, clap, tracing)
├── crates/thunderwall-ebpf/    # Excluded crate (separate Cargo.lock): Aya 0.3 XDP fast path (bpfel-unknown-none)
├── deploy/docker/              # Multi-stage Dockerfile & minimal-cap docker-compose.yml
├── examples/presets/           # Low-FP Shadow/Enforce baseline rules.conf templates
├── plugins/tier-b/             # Official 10-plugin zero-import Tier B Wasm pack (.wat)
└── scripts/check-all.sh        # Unified fmt, clippy, test, eBPF build/ELF, and cargo tree boundary gate
```

The root workspace unifies all **10 host crates** (with `default-members` set to the 6 core crates and one shared `Cargo.lock`). Only `crates/thunderwall-ebpf` is excluded (`exclude = ["crates/thunderwall-ebpf"]`) because it targets `bpfel-unknown-none` with `panic = "abort"` and keeps its own `Cargo.lock`.

Keep implementation modules private. Use `pub` for items shared between siblings and choose external exports with
explicit `pub use` lists in `mod.rs` or `lib.rs`. Public methods follow their exported type, so keep internal operations
on those types in private modules as free functions.

### Dependency Boundary Policy

- `thunderwall-common` depends only on `thiserror` (`default-features = false`, plus its compile-time proc-macro chain) and `xxhash-rust` (`default-features = false`, `xxh3`). Only the x86-64 host checksum backend imports `std` for CPU detection. The eBPF target stays `no_std`.
- The **6 core crates** (default features) allow only audited `#![no_std]` crates: `{foldhash, httparse, subtle, thiserror, xxhash-rust}` (plus `thiserror`'s compile-time proc-macro chain, and opt-in `libc` under `thunderwall-io --features afxdp` / `nfqueue`).
- Default `thunderwall-loader` (using `clap`, `signal-hook`, `thiserror`, `tracing`, `aya`, `libc`, and core crates) stays free of `tokio`/`connectrpc`/`buffa`/`thunderwall-rpc`/`wasmtime`/`thunderwall-wasm`/`rustls`/`aws-lc`/`openssl`.
- `thunderwall-rpc` gates server, policy, and TLS dependencies behind `default = ["server"]`; production `thunderwall-l2` depends on `thunderwall-rpc` with `default-features = false` (zero `thunderwall-policy`/`rustls`/`tokio-rustls`).
- TLS-enabled crates use `rustls` + `ring` only (zero `aws-lc`/`openssl`).

## Capabilities

- **L0 eBPF XDP (`thunderwall-ebpf`)**: `aya-ebpf 0.3` XDP program (`XDP_DRV`), `DEVMAP` zero-copy Tier 1B forwarding, separated `ALLOW_FLOW_MAP` / `BLOCK_FLOW_MAP`, `FLOW_STATS_MAP` (`PERCPU_HASH`), `OVERRIDE_*` bitmask fast-skip, `STAGE0_DENY`/`STAGE0_BYPASS`/`IP_TAG_V4_MAP`/`STAGE0_RATE_V4`, and explicit `bpffs` link + map pinning with zero-loss hot restarts.
- **L1 Data Plane (`thunderwall-io`, `thunderwall-dpi`, `thunderwall-policy`, `thunderwall-engine`)**:
  - Multi-queue symmetric RSS TPC `AF_XDP` workers (`XDP_COPY`, `XDP_SHARED_UMEM`, `PromiscGuard`, CPU pinning; modularized under `afxdp_linux/` and `worker/`) plus dedicated `tw-frag` cross-queue IPv4/IPv6 fragment reassembly and zero-heap egress re-fragmentation (`<= 1500B` MTU, atomic batch TX; `frag_bridge/`).
  - Bounded `GRE`/`IPIP`/`6in4`/`6in6` decapsulation (max 2 layers, fail-closed beyond 2), `JA4T` TCP SYN fingerprinting, RFC 4861 `NDP` Rogue RA / `mac_mismatch`, `DNS`/`DNSSEC` metadata (no cryptographic `RRSIG` verification), plaintext HTTP/1.1 Keep-Alive smuggling signals (`httparse`-backed: `host_conflict`, `cl_te_conflict`, `invalid_ctl`, bounded `path_traversal`), zero-state `FET`, `SSH`/`WireGuard`/`OpenVPN` outer detectors, TLS 1.2/1.3 (`tls/`: `SNI`/`ALPN`/`JA4`/`has_ech`), and QUIC v1/v2 Initial decryption with bidirectional confirmation and passive `QuicCidTable` migration tracking (`quic/`).
  - Strong zero-cost newtypes (`FlowIdx`/`Stage2Idx`, `DomainHash`/`Etld1Hash`/`Ja4Hash`, `MonotonicSec`/`MonotonicNs`, and `FlowFlags` inside `pipeline/`), `foldhash`-backed zero-alloc `FixedLruMap<K, V>` (backing `QuicCidTable`, `PendingDnsTable`, `LifecycleTracker`, and `RstMetaCache`), and incremental LRU-tail TTL reaping on `FlowSlab`, `PendingDnsTable`, and `QuicCidTable`.
  - CEL-subset compiler -> L3/L4 Bit-Vector pre-index + shared `BoolLogic` iterative stack VM + zero-allocation Typed IR + `verify/` formal policy checker, configurable `@default_action` / `--default-action allow|drop|shadow` (with strict allowlist presets in `examples/presets/` and zero-`FlowSlab` stateless default-deny for unreachable pure TCP SYNs), `dataset/` (`LiveDataSetStore` with `DOMAIN`/`JA4` + `.inDataSet(...)` and in-place patching), active TCP `RST|ACK` disruption, and `BPF_PROG_TYPE_SYSCALL` (`BPF_F_SLEEPABLE`) atomic `flow_gen`-checked eviction (`syscall_evict.rs`, assembled directly because `aya-ebpf 0.3` / `aya 0.16` do not yet expose `BPF_PROG_TYPE_SYSCALL`).
- **Control Plane & Operations (`thunderwall-loader`, `thunderwall-rpc`)**:
  - Default `thunderwall-loader` (`cli/`, `worker/`, `control_bridge/` with `thiserror` `OverrideError`, `live_control/`, `frag_bridge/`) uses `clap`, `signal-hook`, `tracing` (stderr diagnostics vs preserved stdout runbook markers), `aya`, `libc`, and core crates while staying free of `tokio`/`connectrpc`/`buffa`/`thunderwall-rpc`/`wasmtime`/`thunderwall-wasm`/`rustls`/`aws-lc`/`openssl`. File reloads acknowledge `rules.conf`, `ip_tag_v4.list` and `stage0_deny.list` independently and retry unacknowledged changes. Invalid rules leave the active policy intact.
  - Opt-in `--features rpc` adds ConnectRPC (`uds`, `tls_token`, `tls_mtls`, loopback-only `plaintext` unless opted in), `subtle`-backed constant-time Bearer RBAC, `hyper`-backed Prometheus `GET /metrics` & `GET /healthz`, `rustls` + `ring` mTLS hot-rotation (`SIGHUP` + periodic content fingerprint, LKG guarded, zero dropped live HTTP/2 streams), and outbound reverse ConnectRPC over NAT (`TW-REV-1`, `250ms -> 5s` backoff).
- **Optional Protocol Extensions & Sidecar (`thunderwall-wasm`, `plugins/tier-b/`, `thunderwall-l2`)**:
  - 10 official zero-import ABI v1 Tier B Wasm plugins (`zerotier`, `socks5`, `socks4`, `h2c`, `ike`, `smb`, `rdp`, `dhcp`, `llmnr_nbns`, `modbus`) precompiled by `tw-wasm-pack` (`--features pack`, using `clap`/`sha2`/`tempfile` and emitting `0644` Unix permissions) and loaded Cranelift-free via `thunderwall-loader --features wasm-aot`.
  - Out-of-process Tier C sidecar `thunderwall-l2` (depends on `thunderwall-rpc` with `default-features = false` — zero `thunderwall-policy`/`rustls`/`tokio-rustls`; uses `lru`, `clap`, `tracing`, and `hyper`) providing auto-escalation to L0 TTL `OVERRIDE_*`, bounded cross-flow heuristics (`Hll64` slow DNS tunnel, `ExactSet32` `Hysteria2` port-hopping, `PT`, `VLESS`/`MTProto`, `Stratum`; `--heuristics` / `--heuristics-shadow`), and a bounded HTTP/1.1 JSON webhook bridge (`GET /healthz`, `POST /v1/ban`).

## Build & Verify

All user-space crates require a **Linux** compilation target. The XDP program builds separately for `bpfel-unknown-none`.

[Cargo configuration](.cargo/config.toml) sets **x86-64-v2** as the minimum CPU level for Linux x86-64 builds,
including the Docker builder. One binary covers both v2 and v3 hosts. The
[x86-64 checksum implementation](crates/thunderwall-common/src/checksum/x86_64.rs) uses SSSE3 from 16 bytes.
At 128 bytes and above it selects AVX2 when available at runtime. Inputs below 16 bytes, Linux ARM64 and eBPF
use the portable implementation. The [benchmarks](benchmarks/README.md) cover both checksums and L1 parsing.

[rustfmt.toml](rustfmt.toml) uses Rust 2024 style, compact layouts, and a 120-column target.
Use `module/mod.rs` for modules with child files and `module.rs` for leaf modules.
Keep at most one blank line between items. Use nightly rustfmt to merge imports by crate
and sort adjacent imports in one group. Stable rustfmt ignores the two nightly import options.

```bash
cargo +nightly fmt --all
cargo +nightly fmt --manifest-path crates/thunderwall-ebpf/Cargo.toml

# Run full fmt, clippy, test, real bpfel-unknown-none eBPF clippy/ELF/section checks,
# and cargo tree dependency-boundary gate (automatically prepends $HOME/.cargo/bin)
./scripts/check-all.sh --offline

# Escape hatch when bpf-linker / nightly is unavailable in the environment
SKIP_BPF_BUILD=1 ./scripts/check-all.sh --offline

# Build eBPF XDP ELF standalone (requires nightly + rust-src + bpf-linker)
cargo +nightly build --manifest-path crates/thunderwall-ebpf/Cargo.toml \
  --features bpf --target bpfel-unknown-none -Z build-std=core --release
```

## Honest Boundaries

- **No TLS MITM decryption**: ECH inner SNI, HTTP/2-3 connection coalescing, domain fronting, and active encrypted `NEW_CONNECTION_ID` rotation (RFC 9000 §9.5) are invisible without decryption; high-sensitivity segments can drop unknown orphan 1-RTT short headers statelessly via `quic.is_short_header && !quic.migrated`.
- **Physical NIC hardware benchmarks pending**: multi-queue RSS TPC (`--queues 2 --cpus 1,2 --frag-worker`) is verified on 2-queue `veth` (`XDP_DRV` + `XDP_COPY`), not yet on physical `i226-V`/`X710` NICs or `XDP_ZEROCOPY`.
- **Linux `AF_XDP` queue binding (`net/xdp/xsk.c:xsk_rcv_check`)**: cross-queue IP fragment convergence runs on userspace `tw-frag` (`--frag-worker`), keeping `GLOBAL_CFG.frag_xsk_slot = FRAG_SLOT_INGRESS`.
- **Active `send_rst` scope**: best-effort TCP disruption (ineffective against QUIC/UDP); reliable blocking requires Tier 1B inline deployment or upstream ACL/FlowSpec.
- **Dataset updates** share one validation path. Rules and live `DOMAIN` and `JA4` sets publish as an immutable inspection snapshot. XDP applies Stage 0 changes one map write at a time. A failed update can require replaying the same patch.
- **Publication receipts** distinguish rejection from post-commit warnings. Compare the coordinator and worker `snapshot_generation` values in `GetEngineStatus` before relying on a completed rollout.
