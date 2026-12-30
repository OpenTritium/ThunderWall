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
│   ├── thunderwall-loader/     # Standalone excluded crate: Aya 0.16 loader, AF_XDP loop, FragBridge, optional --features rpc,wasm
│   ├── thunderwall-rpc/        # Standalone excluded crate: ConnectRPC 0.10 + buffa 0.9 server for engine.proto
│   ├── thunderwall-wasm/       # Standalone excluded crate: optional zero-import Wasmtime Tier B plugin runtime
│   └── thunderwall-l2/         # Standalone excluded crate: optional Tier C sidecar (auto-escalation + WAF webhook bridge)
├── deploy/docker/              # Multi-stage Dockerfile & minimal-cap docker-compose.yml
├── examples/presets/           # Low-FP Shadow/Enforce baseline rules.conf templates & rollout checklist
├── plugins/tier-b/             # Official 10-plugin zero-import Tier B Wasm pack (.wat) & example rules
├── docs/
│   ├── architecture.md         # Finalized architecture design, honest boundaries & Waves 1–19 status
│   ├── deployment-runbook.md   # PVE VM (preferred), Docker/Compose rolling upgrade & ops runbook
│   └── todo.md                 # Prioritized roadmap backlog (SafeLine-inspired capabilities, QUIC migration, Tier B/C & ops)
└── tests/pcap-corpus/          # Offline regression corpus directory
```

`crates/thunderwall-ebpf`, `crates/thunderwall-loader`, `crates/thunderwall-rpc`, `crates/thunderwall-wasm`, and `crates/thunderwall-l2` are excluded from the root workspace (`exclude = [...]`) so the core data-plane workspace stays zero-dependency and builds without `bpf-linker`, `aya`, `connectrpc`, or `wasmtime`.

## Status

Verified milestones across Waves 1–19:
- **L0 eBPF XDP (`thunderwall-ebpf`)**: 23-map `aya-ebpf 0.3` XDP program verified on Linux `6.12.122+deb13-amd64` (verifier PASS: `xlated 27664B`, `jited 16777B`, max stack `248B`, zero `UND` symbols), **42/42 `bpftool prog run`** tests, pinned links/maps surviving `SIGABRT`/`SIGKILL`, bidirectional `FIN`/`FIN-ACK` closing TTL, and `SYN`/`SYN-ACK` 5-tuple reuse reset.
- **`AF_XDP` I/O (`thunderwall-io`, `thunderwall-loader`)**: `XDP_COPY`, `XDP_SHARED_UMEM`, `PromiscGuard` (`IFF_PROMISC` auto-management), checked `UmemRegion::write_chunk` TX, atomic `AfXdpSocket::tx_enqueue_batch`, and `--cpu` L1 thread pinning (`taskset -cp` verified `cpu=1`, applied after spawning Core 0 `tw-core0-rpc`).
- **IP fragment reassembly & egress re-fragmentation**: IPv4/IPv6 `IpFragReasm` + `FragBridge` + zero-heap `fragment_egress_frame` (`DEFAULT_EGRESS_L3_MTU = 1500`, `MAX_EGRESS_FRAGS = 16`, atomic batch TX preserving iron rule #1). Verified live on KVM with `2042B` allowed UDP (`frags=2`, byte-exact reassembly on peer) and `>1600B` blocked TLS ClientHello drop.
- **L1 safety guards (`thunderwall-engine`)**: P0.1 peer `ACK` confirmation before TCP `ALLOW` offload; P0.2 HTTP/1.x Keep-Alive no-offload guard (keeps HTTP/1.x Keep-Alive flows on L1 for per-request inspection).
- **QUIC v1/v2 Initial decryption (`thunderwall-dpi`)**: RFC 9001/9369 Initial header-protection removal, AES-128-GCM decryption, `CRYPTO` reassembly, and `JA4` (`q...`) extraction; offline verified in `wave4_quic_tunnels`, plus `crates/thunderwall-dpi/examples/quic_frame_gen.rs` driving live encrypted QUIC v1/v2 Initial (1242B) block/allow and short-header L0 offload (0 extra `L1_PKT`).
- **Core 0 control plane & standalone reload (`thunderwall-rpc`, `thunderwall-loader`)**: `ConnectRPC 0.10` + `buffa 0.9` server (opt-in `--features rpc`) with Bearer RBAC, lock-safe `ControlPlaneHook`, `Phase0Pipeline::replace_policy`, selective `ALLOW_FLOW_MAP` eviction (`EbpfEvictOps`), `OVERRIDE_*` maps with `OverrideTracker` TTL reaping (`>=`, `CLOCK_MONOTONIC` seconds), hot-restart rehydration, and `GLOBAL_CFG.override_active_mask` auto-clear, `IP_TAG_V4_MAP`, `STAGE0_DENY`/`STAGE0_BYPASS` (including zero-blind-spot `PatchDataSet replace_all=true`), `DualTelemetryRing` streaming via `StreamFlowEvents`, and default-build `--watch-dir` atomic hot-reload (`rules.conf`, `ip_tag_v4.list`, `stage0_deny.list`, preserving LKG on invalid CEL). Default `thunderwall-loader` stays free of `tokio`/`connectrpc`/`buffa`/`thunderwall-rpc`.
- **Explicit BPF map pinning & hot restart (Wave 12)**: `crates/thunderwall-loader/src/map_pin.rs` pins and reuses all 23 `thunderwall-ebpf` maps under `/sys/fs/bpf/thunderwall/maps/<MAP_NAME>` via `aya 0.16` `EbpfLoader::map_pin_path` (failing loud on `IncompatiblePinnedMap`), rehydrates `OverrideTracker` + dataset key sets + merged `GLOBAL_CFG` before `bpf_link_update`, and removes both links and all 23 maps on `--unpin-on-exit`.
- **Live KVM verification**: **8/8 Wave 9 E2E**, **9/9 Wave 10 KVM**, **3/3 Wave 11 lifecycle**, and **6/6 Wave 12 KVM suite** passed on Debian 13 (`6.12.122+deb13-amd64`) KVM VM (Wave 12 verified cold start 23 pinned maps, `--watch-dir` `stage0_deny.list` block/clear, `PatchDataSet replace_all=true` on `ip_tag_v4` & `stage0_deny`, true zero-loss hot restart with `reused=23 created=0`, surviving `ALLOW_FLOW_MAP`/`BLOCK_FLOW_MAP`/`OVERRIDE_IPV4_MAP` with 0 `L1_PKT` + post-restart override TTL reap, `2042B` IPv4 egress re-fragmentation `frags=2` + `>1600B` blocked ClientHello drop, and clean `--unpin-on-exit` link+map removal + `PROMISC off` restore).
- **Deployment assets & loader lifecycle (Wave 11)**: See [docs/deployment-runbook.md](docs/deployment-runbook.md) (PVE dedicated Debian 13 VM preferred) and [deploy/docker/](deploy/docker/) (Dockerfile + minimal-capability Compose). Verified on Debian 13 (`6.12.122+deb13-amd64`) KVM (`eaa4800`): `--xdp-mode drv|skb`, `SIGTERM`/`SIGINT` graceful shutdown (`STOP reason=signal`), atomic in-place `bpf_link_update` (`XDP_LINK ... action=replaced`, no `EBUSY`), and `--unpin-on-exit` pin removal / `IFF_PROMISC` restore-off (tested in the `skb` run and Wave 12 Case 6). Local rootless Docker `--target runtime-prebuilt` smoke build succeeded at `eaa4800` (`103591799` B, ~98.8 MiB) and verified invalid `--xdp-mode` rejection.
- **Wave 13 backlog completion (verified 4/4 on Debian 13 `6.12.122+deb13-amd64` KVM)**:
  - **Eager TLS/QUIC fingerprinting on empty policy** (on by default; opt out via `--no-eager-tls`): populates `sni_hash`/`etld1_hash`/`ja4_hash` in `ALLOW_FLOW_MAP` even when the initial policy has no TLS rule, enabling retroactive SNI/JA4 eviction.
  - **Live `DOMAIN` & `JA4` Stage 1 datasets**: `PatchDataSet` supports `DATA_SET_KIND_DOMAIN` (exact + leading `*.` wildcard, ASCII case-folding, trailing dot stripping) and `DATA_SET_KIND_JA4` with zero-blind-spot `replace_all=true`, built-in `domain_deny` / `ja4_deny` enforcement, and CEL `.inDataSet("set_id")` lookups broadcast atomically to all workers.
  - **Active TCP `RST|ACK` disruption**: `UpsertFlowOverride(send_rst=true)` (rejects `send_rst && bypass`) and `--send-rst` policy drops (including Tier 1A `--span --send-rst`) inject checksum-verified IPv4/VLAN/IPv6 `TCP RST|ACK` pairs (`RST_INJECT`).
  - **In-kernel `BPF_PROG_TYPE_SYSCALL` (`BPF_F_SLEEPABLE`) atomic eviction**: pure-Rust `syscall_evict.rs` (`BPF_PROG_TYPE_SYSCALL = 31`, `BPF_F_SLEEPABLE = 1 << 4`) verifies `flow_gen`, inserts `BLOCK_FLOW_MAP`, and deletes `ALLOW_FLOW_MAP` in one `BPF_PROG_TEST_RUN` syscall (`EVICT_PROG mode=bpf_syscall`).
  - **Multi-queue symmetric RSS TPC workers & cross-queue fragment worker**: `--queues N`, `--cpus list` (`--cpu` alias), and `--frag-worker` give each queue isolated `UmemRegion`/`FramePool`/`(sock_a, sock_b)` sockets plus a dedicated `tw-frag` thread that reassembles/re-fragments cross-queue IP fragments without violating `net/xdp/xsk.c:xsk_rcv_check` (`(dev, queue_id)` binding requirement). Verified on 2-queue `veth` (`mode=drv`, `worker0_rx=21`, `worker1_rx=19`, `2042B` UDP `frags=2` byte-exact reassembly).
- **Wave 15 security escalation, HTTP smuggling signals, presets & Tier C sidecar (`TRACK2_WAVE15_ALL_PASS` on Debian 13 KVM)**:
  - **Structured plaintext HTTP smuggling facts (`thunderwall-dpi`, `thunderwall-policy`, `thunderwall-engine`)**: zero-allocation `http.host_conflict`, `http.cl_te_conflict`, `http.invalid_ctl`, and bounded single-pass `http.path_traversal` (`2048B`, non-recursive percent-decode). Verified with HTTP/1.1 Keep-Alive Request #2 CL.TE drop and benign `/api/v1/../v2/status` passthrough.
  - **Directional telemetry & `EVASION_SIGNAL_*` masks (`thunderwall-common`, `thunderwall-api`, `thunderwall-loader`)**: `FlowDecision.directional_endpoints()` and `TelemetryFlowKey` wire real packet-direction `FlowVerdict.key` (IPv4 4B / IPv6 16B) and `evasion_signals` over `StreamFlowEvents` with zero `proto/` or `thunderwall-ebpf` changes.
  - **Low-FP baseline presets (`examples/presets/`)**: paired `baseline-shadow.conf` and `baseline-enforce.conf` templates for Day-1 observation to one-step enforcement via `--watch-dir`.
  - **Tier C sidecar & external WAF webhook bridge (`crates/thunderwall-l2`)**: standalone out-of-process daemon (`4.2 MiB` release) auto-escalating repeat offenders to L0 TTL `OVERRIDE_*` bans (`ShadowLog` defaults to weight `0`, CIDR allowlist protected) and exposing bounded `GET /healthz` + `POST /v1/ban` for SafeLine/Nginx/Caddy integration. Verified `0` new `L1_PKT` during L0 ban, allowlist `403`, `SIGKILL` isolation, and automatic TTL recovery.
- **Wave 16 QUIC connection migration & flow-tracking hardening (`TRACK2_WAVE16_ALL_PASS` on Debian 13 KVM)**:
  - **Bidirectional confirmation & passive CID cache (`thunderwall-dpi`, `thunderwall-engine`)**: `PendingAllow::{Tcp,Quic}` defers QUIC `ALLOW_FLOW_MAP` offload until a matching peer Server `Initial`/`Handshake` confirms `version` and `client_scid` (including default `eager_tls_fingerprints = true` flows), registers `server_scid` in fixed-capacity zero-heap `QuicCidTable`, caches blocked Client Initial `odcid` to stop port-hop bypass, and isolates tunneled traffic (`tunnel.depth > 0`).
  - **Short-header policy fields (`thunderwall-policy`, `thunderwall-engine`)**: exposes `quic.is_short_header` and `quic.migrated` (`Bool` / `FACT_QUIC`, mapped to `Unknown` in `evict.rs`); drops matching orphan unknown 1-RTT short headers statelessly (`stateless_drop = true`, no `BLOCK_FLOW_MAP` poison) so same-port re-handshakes succeed. Verified 5/5 live KVM cases (0 extra `L1_PKT` on offloaded migrated allow & hot-swap block flows) with zero `proto/`, `thunderwall-common`, or `thunderwall-ebpf` changes.
- **Wave 17 official Tier B Wasm plugin pack & Cranelift-free AOT pipeline (`TRACK2_WAVE17_ALL_PASS` on Debian 13 KVM)**:
  - **Official 10-plugin pack (`plugins/tier-b/`) & `tw-wasm-pack`**: zero-import, WASI-free ABI v1 `.wat` plugins (`zerotier`, `socks5`, `socks4`/`4a`, `h2c`, `ike` incl. NAT-T, `smb`, `rdp`, `dhcp`/`bootp`, `llmnr_nbns`, `modbus`) precompiled via `tw-wasm-pack build|verify` (`--features pack`) into `18472B` AOT `.cwasm` artifacts with `sha256sum -c` compatible `manifest.sha256`.
  - **Cranelift-free loader (`--features wasm-aot`)**: `thunderwall-loader --features rpc,wasm-aot` (`7.8M` release, zero `cranelift`/`wat` in `cargo tree`, rejects raw `.wasm`) verified 10/10 live inline drops into `BLOCK_FLOW_MAP`, benign/negative passthrough, and fault isolation when hostile `spin_loop` (fuel exhaustion) and `trap_abort` (`unreachable`) run ahead of `socks5.cwasm`. Default `thunderwall-loader` still depends only on `aya` + `libc`.
- **Wave 18 Tier C `thunderwall-l2` cross-flow heuristics (`TRACK2_WAVE18_ALL_PASS` on Debian 13 KVM)**:
  - **L1 telemetry enrichment (`thunderwall-api`, `thunderwall-engine`, `thunderwall-loader`)**: zero `proto/` or `thunderwall-ebpf` changes; adds `app_proto_id`, `dns_qname_hash`, `dns_etld1_hash`, `dns_qtype`, `dns_label_max_len`, `dns_rcode`, opt-in `eager_fet_telemetry`, multi-batch pump draining, and low-priority non-pending `ALLOW` verdict emission.
  - **Bounded cross-flow detectors (`crates/thunderwall-l2/src/heuristics.rs`)**: `Hll64` slow DNS tunnel sketch (attributing `NXDOMAIN` responses to client `dst_ip`), `ExactSet32` `Hysteria2` UDP port-hopping, `PT` peer/port fan-out, `VLESS`/`MTProto` opaque encrypted TCP, and `Stratum` mining heuristics (`--heuristics` / `--heuristics-shadow`, allowlist + cooldown protected). Verified 4/4 live KVM cases with zero benign false positives (`www.example.com` DNS & HTTP on port `3333`).
- **Wave 19 production operations hardening (`TRACK2_WAVE19_ALL_PASS` on Debian 13 KVM)**:
  - **Prometheus `/metrics` & `/healthz` (`crates/thunderwall-rpc/src/metrics.rs`)**: loopback-only by default unless `--unsafe-allow-metrics-non-loopback`, `0.0.4` text exposition (`8 KiB` headers, `5s` timeout, `32` concurrent cap, `405`/`404` checks).
  - **mTLS hot rotation (`crates/thunderwall-rpc/src/tls.rs`)**: `rustls` + `ring` only (zero `aws-lc`/`openssl`), content-fingerprinted periodic & `SIGHUP` reload (`--rpc-tls-*`), LKG preservation on bad PEM, and zero interruption to established HTTP/2 streams.
  - **Outbound reverse ConnectRPC over NAT (`crates/thunderwall-rpc/src/reverse.rs`)**: `TW-REV-1` HTTP/2 role inversion (`--reverse-connect`, `250ms -> 5s` backoff, pre-dial TLS reload, refuses remote plaintext unless opted in). Verified 3/3 live KVM cases including real `iptables MASQUERADE` NAT (`0` route from controller to `10.98.0.2`), L0 `10.1.0.55` drop (`0` leaked `L1_PKT`), live verdict streaming, and reconnect (`reconnects_total >= 1`).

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
- **Physical multi-queue RSS hardware validation**: Wave 13 verified `--queues 2 --cpus 1,2 --frag-worker` on 2-queue `veth` (`XDP_DRV` + `XDP_COPY`), not yet on multi-queue physical NIC RSS hardware (`i226-V`/`X710`) or `XDP_ZEROCOPY`.
- **Kernel `AF_XDP` queue binding (`net/xdp/xsk.c:xsk_rcv_check`)**: Linux requires `XSKMAP` redirects to match `(dev, rx_queue_index)`. Cross-queue IP fragment convergence therefore uses the userspace `tw-frag` worker (`--frag-worker`) with `frag_xsk_slot = FRAG_SLOT_INGRESS`, rather than redirecting fragments from multiple hardware queues into a single kernel `XSKMAP` slot.
- **Active `send_rst` scope**: best-effort TCP disruption (ineffective against QUIC/UDP and subject to SEQ races or endpoints ignoring RST); reliable blocking requires Tier 1B inline deployment or upstream ACL/FlowSpec.
- **Stage 0 vs Stage 1 datasets**: `DOMAIN` and `JA4` live datasets run on Stage 1 (L1 workers, zero-heap matching) rather than eBPF L0 maps; L0 `ip_tag_v4`, `stage0_deny`, and `stage0_bypass` continue to enforce stateless CIDR/IP filtering.
- **QUIC active `NEW_CONNECTION_ID` rotation (RFC 9000 §9.5)**: alternate CIDs negotiated inside encrypted 1-RTT frames are invisible without MITM decryption. Passive same-CID NAT rebinding is tracked via `QuicCidTable`; high-sensitivity segments can drop unknown orphan 1-RTT short headers statelessly via `quic.is_short_header && !quic.migrated`.
