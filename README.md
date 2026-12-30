# ThunderWall

Low-cost, pure-Rust (zero-FFI data plane), split-path network boundary firewall engine.

ThunderWall focuses strictly on **packet I/O, deep traffic identification, split-path policy enforcement, and structured telemetry**. Rule authoring, UI, RBAC, threat-intel ingestion, asset sync, SIEM storage, and cross-flow aggregation live outside the data-plane kernel and integrate via Protobuf + ConnectRPC, local atomic file watch, or the optional `thunderwall-l2` sidecar.

## Documentation

- [docs/architecture.md](docs/architecture.md) — Architecture design, current implementation matrix, and honest boundaries
- [docs/deployment-runbook.md](docs/deployment-runbook.md) — PVE dedicated VM (preferred), Docker/Compose rolling upgrades, operations flags/log markers, and Debian 13 KVM verification notes
- [docs/todo.md](docs/todo.md) — Remaining physical-hardware-gated backlog and explicit non-goals

## Workspace Layout (11 Crates)

```text
thunderwall/
├── proto/                      # thunderwall.engine.v1 contract source of truth
├── crates/                     # 6 zero-external-dep core workspace crates
│   ├── thunderwall-common/     # #![no_std] #[repr(C)] L0/L1 ABI types + shared FNV-1a/eTLD+1
│   ├── thunderwall-io/         # PacketIo, PcapIo, bounded L2/L3/tunnel/L4 parse/, optional AfXdpIo
│   ├── thunderwall-dpi/        # 128B FlowEntry, Stage2/Meta/Reasm/IpFragReasm, DnsCache, FET, TLS/JA4, QUIC v1/v2
│   ├── thunderwall-policy/     # Bit-Vector pre-index, CEL subset compiler, Typed IR, LKG, LiveDataSetStore
│   ├── thunderwall-api/        # Transport/auth guards, DualTelemetryRing, stats deltas, FileWatch
│   └── thunderwall-engine/     # InspectionPipeline (pipeline/), eviction scanner, BackpressureMonitor
├── crates/                     # 5 standalone excluded crates
│   ├── thunderwall-ebpf/       # Aya 0.3 XDP fast path (23 maps, bpfel-unknown-none)
│   ├── thunderwall-loader/     # Main daemon (lib+bin): Aya 0.16, AF_XDP TPC workers, CLI, optional rpc/wasm-aot/wasm
│   ├── thunderwall-rpc/        # ConnectRPC 0.10 + buffa 0.9, Prometheus /metrics, rustls+ring mTLS hot rotation, reverse NAT tunnel
│   ├── thunderwall-wasm/       # Optional zero-import Wasmtime Tier B runtime & tw-wasm-pack AOT tool
│   └── thunderwall-l2/         # Optional Tier C sidecar (auto-escalation, cross-flow heuristics, WAF webhook bridge)
├── deploy/docker/              # Multi-stage Dockerfile & minimal-cap docker-compose.yml
├── examples/presets/           # Low-FP Shadow/Enforce baseline rules.conf templates
├── plugins/tier-b/             # Official 10-plugin zero-import Tier B Wasm pack (.wat)
└── scripts/check-all.sh        # Unified fmt, clippy, test, and dependency-boundary gate
```

The 5 standalone crates are excluded from the root workspace (`exclude = [...]`) so the 6 core data-plane crates stay **100% zero external dependencies** (except opt-in `libc` under `thunderwall-io --features afxdp`).

## Capabilities

- **L0 eBPF XDP (`thunderwall-ebpf`)**: 23-map `aya-ebpf 0.3` XDP program (`XDP_DRV`), `DEVMAP` zero-copy Tier 1B forwarding, separated `ALLOW_FLOW_MAP` / `BLOCK_FLOW_MAP`, `FLOW_STATS_MAP` (`PERCPU_HASH`), `OVERRIDE_*` bitmask fast-skip, `STAGE0_DENY`/`STAGE0_BYPASS`/`IP_TAG_V4_MAP`/`STAGE0_RATE_V4`, and explicit `bpffs` link + map pinning with zero-loss hot restarts.
- **L1 Data Plane (`thunderwall-io`, `thunderwall-dpi`, `thunderwall-policy`, `thunderwall-engine`)**:
  - Multi-queue symmetric RSS TPC `AF_XDP` workers (`XDP_COPY`, `XDP_SHARED_UMEM`, `PromiscGuard`, CPU pinning) plus dedicated `tw-frag` cross-queue IPv4/IPv6 fragment reassembly and zero-heap egress re-fragmentation (`<= 1500B` MTU, atomic batch TX).
  - Bounded `GRE`/`IPIP`/`6in4`/`6in6` decapsulation (max 2 layers, fail-closed beyond 2), `JA4T` TCP SYN fingerprinting, RFC 4861 `NDP` Rogue RA / `mac_mismatch`, `DNS`/`DNSSEC` metadata (no cryptographic `RRSIG` verification), plaintext HTTP/1.1 Keep-Alive smuggling signals (`host_conflict`, `cl_te_conflict`, `invalid_ctl`, bounded `path_traversal`), zero-state `FET`, `SSH`/`WireGuard`/`OpenVPN` outer detectors, TLS 1.2/1.3 (`SNI`/`ALPN`/`JA4`/`has_ech`), and QUIC v1/v2 Initial decryption with bidirectional confirmation and passive `QuicCidTable` migration tracking.
  - Strong zero-cost newtypes (`FlowIdx`/`Stage2Idx`/`MetaIdx`, `DomainHash`/`Etld1Hash`/`Ja4Hash`, `MonotonicSec`/`MonotonicNs`), shared zero-alloc `FixedLruMap<K, V>` backing `QuicCidTable`, `PendingDnsTable`, `LifecycleTracker`, and `RstMetaCache`, and incremental LRU-tail TTL reaping on `FlowSlab`, `PendingDnsTable`, and `QuicCidTable`.
  - CEL-subset compiler -> L3/L4 Bit-Vector pre-index + zero-allocation Typed IR, configurable `@default_action` / `--default-action allow|drop|shadow` (with strict allowlist presets in `examples/presets/` and zero-`FlowSlab` stateless default-deny for unreachable pure TCP SYNs), `LiveDataSetStore` (`DOMAIN`/`JA4` + `.inDataSet(...)`), active TCP `RST|ACK` disruption, and `BPF_PROG_TYPE_SYSCALL` (`BPF_F_SLEEPABLE`) atomic `flow_gen`-checked eviction.
- **Control Plane & Operations (`thunderwall-loader`, `thunderwall-rpc`)**:
  - Default `thunderwall-loader` depends only on `aya` + `libc` + core crates and supports atomic `--watch-dir` hot-reload (`rules.conf`, `ip_tag_v4.list`, `stage0_deny.list`, LKG preserved on invalid CEL).
  - Opt-in `--features rpc` adds ConnectRPC (`uds`, `tls_token`, `tls_mtls`, loopback-only `plaintext` unless opted in), Bearer RBAC, Prometheus `GET /metrics` & `GET /healthz`, `rustls` + `ring` mTLS hot-rotation (`SIGHUP` + periodic content fingerprint, LKG guarded, zero dropped live HTTP/2 streams), and outbound reverse ConnectRPC over NAT (`TW-REV-1`, `250ms -> 5s` backoff).
- **Optional Protocol Extensions & Sidecar (`thunderwall-wasm`, `plugins/tier-b/`, `thunderwall-l2`)**:
  - 10 official zero-import ABI v1 Tier B Wasm plugins (`zerotier`, `socks5`, `socks4`, `h2c`, `ike`, `smb`, `rdp`, `dhcp`, `llmnr_nbns`, `modbus`) precompiled by `tw-wasm-pack` (`--features pack`) and loaded Cranelift-free via `thunderwall-loader --features wasm-aot`.
  - Out-of-process Tier C sidecar `thunderwall-l2` providing auto-escalation to L0 TTL `OVERRIDE_*`, bounded cross-flow heuristics (`Hll64` slow DNS tunnel, `ExactSet32` `Hysteria2` port-hopping, `PT`, `VLESS`/`MTProto`, `Stratum`; `--heuristics` / `--heuristics-shadow`), and a bounded HTTP/1.1 JSON webhook bridge (`GET /healthz`, `POST /v1/ban`).

## Build & Verify

```bash
# Run full fmt, clippy, test, and dependency-boundary gate
./scripts/check-all.sh --offline

# Build eBPF XDP ELF (requires nightly + rust-src + bpf-linker)
cargo +nightly build --manifest-path crates/thunderwall-ebpf/Cargo.toml \
  --features bpf --target bpfel-unknown-none -Z build-std=core --release
```

## Honest Boundaries

- **No TLS MITM decryption**: ECH inner SNI, HTTP/2-3 connection coalescing, domain fronting, and active encrypted `NEW_CONNECTION_ID` rotation (RFC 9000 §9.5) are invisible without decryption; high-sensitivity segments can drop unknown orphan 1-RTT short headers statelessly via `quic.is_short_header && !quic.migrated`.
- **Physical NIC hardware benchmarks pending**: multi-queue RSS TPC (`--queues 2 --cpus 1,2 --frag-worker`) is verified on 2-queue `veth` (`XDP_DRV` + `XDP_COPY`), not yet on physical `i226-V`/`X710` NICs or `XDP_ZEROCOPY`.
- **Linux `AF_XDP` queue binding (`net/xdp/xsk.c:xsk_rcv_check`)**: cross-queue IP fragment convergence runs on userspace `tw-frag` (`--frag-worker`), keeping `GLOBAL_CFG.frag_xsk_slot = FRAG_SLOT_INGRESS`.
- **Active `send_rst` scope**: best-effort TCP disruption (ineffective against QUIC/UDP); reliable blocking requires Tier 1B inline deployment or upstream ACL/FlowSpec.
- **Stage 0 vs Stage 1 datasets**: `DOMAIN`/`JA4` live datasets execute on Stage 1 L1 workers; L0 enforces stateless IP/CIDR/tag maps.
