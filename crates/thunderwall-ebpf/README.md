# `thunderwall-ebpf`

Phase 1 Aya eBPF XDP fast-path crate (`bpfel-unknown-none`).

> **Status**: `src/main.rs` implements the `#![no_std]`/`#![no_main]` Aya 0.3 `thunderwall_xdp` program behind the opt-in `--features bpf` flag (`aya-ebpf = "0.3"`). Verified on a Linux `6.12.122+deb13-amd64` KVM VM via `aya 0.16` loader: verifier PASS (`xlated 27664B`, `jited 16777B`, `memlock 28672B`, **23 maps**, max stack `248B`, zero `UND` symbols, ELF `29920B` unchanged in Wave 13), `XDP_DRV` attach + bpffs pin survival across `SIGABRT`/`SIGKILL`, **42/42 `bpftool prog run`** tests, and live dual-NIC wire tests (including deferred TCP `ALLOW` offload after peer `ACK`, `IP_TAG_V4_MAP`, bidirectional `FIN`/`FIN-ACK` closing TTL, and `SYN`/`SYN-ACK` 5-tuple reuse reset). Waves 6–13 further verified `FragBridge` + zero-heap egress re-fragmentation (`>1522B`, atomic `tx_enqueue_batch`), `BackpressureMonitor` hysteresis, `PromiscGuard`, Core 0 `ConnectRPC` (`thunderwall-loader --features rpc`) driving `OVERRIDE_*` (including `send_rst`), `IP_TAG_V4_MAP`, `STAGE0_DENY`/`STAGE0_BYPASS` (delta + zero-blind-spot `replace_all=true`), live Stage 1 `DOMAIN`/`JA4` datasets + CEL `.inDataSet(...)`, eager TLS/QUIC fingerprinting, pure-Rust `BPF_PROG_TYPE_SYSCALL` (`BPF_F_SLEEPABLE`) in-kernel `flow_gen`-checked atomic eviction (`EVICT_PROG mode=bpf_syscall`), multi-queue symmetric RSS TPC (`--queues 2 --cpus 1,2`) + dedicated `tw-frag` cross-queue worker (`--frag-worker`, verified on 2-queue `veth` `mode=drv`), `DualTelemetryRing`/`StreamFlowEvents`, `OverrideTracker` TTL reaping + hot-restart rehydration, default-build `--watch-dir` atomic hot-reload (`rules.conf`, `ip_tag_v4.list`, `stage0_deny.list`, LKG preserved on invalid CEL), live encrypted QUIC v1/v2 Initial (1242B) + short-header L0 offload, Wave 11 lifecycle (`--xdp-mode drv|skb`, `SIGTERM` `STOP reason=signal`, `bpf_link_update`), and Wave 12 explicit **23-map `bpffs` pinning/reuse** (`reused=23 created=0`, surviving `ALLOW`/`BLOCK`/`OVERRIDE` with 0 `L1_PKT` across hot restart, and `--unpin-on-exit` full links+maps cleanup). Default `thunderwall-loader` stays free of `tokio`/`connectrpc`/`buffa`/`thunderwall-rpc`, and default host builds remain clean without `bpf-linker`.

Shared `#[repr(C)]` ABI types and compile-time size/alignment assertions live in [`../thunderwall-common/src/lib.rs`](../thunderwall-common/src/lib.rs). The full design is in [`../../docs/architecture.md`](../../docs/architecture.md) (§3.1, §4, §5.3, §9.2).

## eBPF Maps Checklist

Actual ELF map names emitted by `src/main.rs` are shown in backticks:

- [x] `GLOBAL_CFG` (`Array<GlobalCfg>`, max 1, exact 32B; holds `override_active_mask`, `default_fail_mode`, `ifindex_a`, `ifindex_b`, `deploy_mode`, `l2_flags`, `frag_xsk_slot`, `reserved`)
- [x] `OVERRIDE_FLOW_MAP` (`HashMap<CanonicalFlowKey, BlockFlowVal>`, max 16,384), `OVERRIDE_IPV4_MAP` (`HashMap<[u8; 4], BlockFlowVal>`, max 16,384), `OVERRIDE_IPV6_MAP` (`HashMap<[u8; 16], BlockFlowVal>`, max 16,384), `OVERRIDE_CIDR_V4` (`LpmTrie<[u8; 4], BlockFlowVal>`, max 16,384, `BPF_F_NO_PREALLOC = 1`), and `OVERRIDE_CIDR_V6` (`LpmTrie<[u8; 16], BlockFlowVal>`, max 16,384, `BPF_F_NO_PREALLOC = 1`) — emergency overrides supporting drop (default) and bypass (`OVERRIDE_FLAG_BYPASS`), checked with `expire_sec`, skipped with 0 lookups when `override_active_mask == 0`
- [x] `BLOCK_FLOW_MAP` (`LruHashMap<CanonicalFlowKey, BlockFlowVal>`, max 65,536 — value 24B; physically separated from `ALLOW_FLOW_MAP`, checked first, never kicked back to L1 by `SYN`; note: currently `LruHashMap` rather than non-LRU `HashMap`)
- [x] `ALLOW_FLOW_MAP` (`LruHashMap<CanonicalFlowKey, AllowFlowVal>`, max 131,072 — key `CanonicalFlowKey` 40B, value `AllowFlowVal` 64B, `align(64)`; fast-paths `FLOW_STATE_ALLOW` and draining `FLOW_STATE_CLOSING`)
- [x] `CTRL_NOTIFY_MAP` (`LruHashMap<CtrlNotifyKey, u64>`, max 65,536 — key `CtrlNotifyKey` 48B `(flow_key, is_forward)`, value last `CLOCK_MONOTONIC` ns when a `SYN`/`SYN-ACK`/`FIN`/`FIN-ACK`/`RST` on an established flow was sent to L1; enforces independent 1/5s per-direction rate limiting)
- [x] `FLOW_STATS_MAP` (`PerCpuHashMap<CanonicalFlowKey, FlowStats>`, max 131,072 — referred to as `PerCpuStats` in `docs/architecture.md`, key `CanonicalFlowKey` 40B, value `thunderwall_common::FlowStats` 16B: `packets`, `bytes`; avoids cross-CPU cache-line bouncing)
- [x] `STAGE0_DENY_V4` (`LpmTrie<[u8; 4], u32>`, max 65,536, `BPF_F_NO_PREALLOC = 1`) and `STAGE0_DENY_V6` (`LpmTrie<[u8; 16], u32>`, max 65,536, `BPF_F_NO_PREALLOC = 1`) — stateless IPv4/IPv6 CIDR denylists for new/unclassified flows only
- [x] `IP_TAG_V4_MAP` (`HashMap<[u8; 4], u32>`, max 65,536 — static entity-tag blocks updated in place, gated by `CFG_FLAG_IP_TAG_ACTIVE` in `GLOBAL_CFG.l2_flags`)
- [x] `STAGE0_BYPASS_FLOW` (`HashMap<CanonicalFlowKey, u32>`, max 16,384 — symmetric bidirectional static bypass keyed by canonical 5-tuple; non-zero value triggers `DEVMAP` in Tier 1B / `XDP_DROP` in Tier 1A and skips L1; gated by `CFG_FLAG_STAGE0_BYPASS_ACTIVE`)
- [x] `STAGE0_BYPASS_V4` (`LpmTrie<[u8; 4], u32>`, max 16,384, `BPF_F_NO_PREALLOC = 1`) and `STAGE0_BYPASS_V6` (`LpmTrie<[u8; 16], u32>`, max 16,384, `BPF_F_NO_PREALLOC = 1`) — group-bitmask CIDR bypass; bypasses only when both endpoints match and `(src_mask & dst_mask) != 0` (gated by `CFG_FLAG_STAGE0_BYPASS_ACTIVE`)
- [x] `RATE_CFG_MAP` (`Array<RateLimitCfg>`, max 1 — value 16B: `tokens_per_sec`, `burst`; missing entry or zero field disables throttling even when `CFG_FLAG_RATE_LIMIT_ACTIVE` is set)
- [x] `STAGE0_RATE_V4` (`LruHashMap<[u8; 4], RateBucket>`, max 65,536 — value 16B: `tokens`, `last_ns` on `CLOCK_MONOTONIC`; per-source IPv4 token bucket for new/unclassified flows only, gated by `CFG_FLAG_RATE_LIMIT_ACTIVE`; lock-free updates are best-effort without single-packet precision under multi-CPU softirq)
- [x] `QUEUE_TO_WORKER_MAP` (`Array<u32>`, max 128 — maps `port_id * MAX_QUEUES_PER_PORT + ctx->rx_queue_index` → `worker_id`, where `MAX_QUEUES_PER_PORT = 32`)
- [x] `WORKER_STATE_MAP` (`Array<WorkerState>`, max 64 — value `thunderwall_common::WorkerState` 16B: `heartbeat_ns: u64`, `overloaded: u32`, `reserved: u32`)
- [x] `XSKMAP` (`XskMap`, max 128 — indexed by `port_id * MAX_QUEUES_PER_PORT + ctx->rx_queue_index`, redirecting undecided flows and IP fragments to bound L1 AF_XDP sockets)
- [x] `DEVMAP` (`DevMap`, max 16 — peer slot `1` for `ifindex_a` ingress, slot `0` for `ifindex_b` ingress; Tier 1B zero-copy L2 forwarding)
- [x] `ARP_RINGBUF` (`RingBuf`, 256 KiB — emits `thunderwall_common::ArpSummaryEvent`, 20B compact struct: `sender_ip` 4B, `target_ip` 4B, `sender_mac` 6B, `vlan_id` 2B, `op` 2B, `reserved` 2B)

## XDP Lookup Order (`docs/architecture.md` §3.1 Steps 1–5)

Every packet entering L0 XDP (`XDP_DRV`) MUST follow this exact 5-step sequence so 90%+ established elephant flows take **1 map lookup** in the steady state:

- [x] **1. EtherType allowlist & bounded header parsing**
  - Allows only `IPv4` (variable IHL `5..=15`), `IPv6` (bounded max 4 extension headers: `HOPOPT`, `ROUTING`, `DSTOPT`, `AH`, `FRAGMENT`), `ARP`, and up to 2 VLAN tags (`802.1Q` / `802.1AD`).
  - Unknown EtherType, `>2` stacked VLAN tags, `>4` IPv6 extension headers, or malformed headers fail closed with `XDP_DROP`.
  - `ARP`: writes a best-effort 20B `ArpSummaryEvent` to `ARP_RINGBUF` (`reserve`/`write`/`submit`) and forwards via `DEVMAP` in Tier 1B (`XDP_DROP` in Tier 1A), independent of L1 health.
  - `STP` (dst MAC `01:80:C2:00:00:00`, 802.3 length `<= 0x05DC`) and `LLDP` (`0x88CC`): controlled per port via `GLOBAL_CFG.l2_flags` (`L2_FLAG_ALLOW_STP_{A,B}`, `L2_FLAG_ALLOW_LLDP_{A,B}`); default `XDP_DROP`.
  - IPv4/IPv6 fragments: redirected via `send_frag_to_l1` to `GLOBAL_CFG.frag_xsk_slot` (or the ingress queue slot when set to `FRAG_SLOT_INGRESS = u32::MAX`), with full worker health/fail-mode check.
  - Complete IP packets: builds canonical bidirectional `CanonicalFlowKey` (smaller `(ip, port)` in `ep0`, larger in `ep1`; direction bit stays local and never enters the key struct).
  - [x] Cross-queue fragment convergence handled in userspace by `thunderwall-loader --frag-worker` (`tw-frag` thread); `frag_xsk_slot` stays `FRAG_SLOT_INGRESS` because Linux `net/xdp/xsk.c:xsk_rcv_check` requires `XSKMAP` redirects to match `(dev, rx_queue_index)`.
- [x] **2. Override bitmask fast-skip (`OVERRIDE_{FLOW,IPV4,IPV6}_MAP` / `OVERRIDE_CIDR_{V4,V6}`)**
  - Reads `GLOBAL_CFG.override_active_mask`; if `0` (normal steady state), skips override lookups with **0 map lookups**.
  - Checks `OVERRIDE_FLOW_MAP` (`OVERRIDE_MASK_FLOW`), `OVERRIDE_IPV4_MAP` (`OVERRIDE_MASK_IPV4`), `OVERRIDE_IPV6_MAP` (`OVERRIDE_MASK_IPV6`), and `OVERRIDE_CIDR_{V4,V6}` (`OVERRIDE_MASK_CIDR`) on `src`/`dst`, validates `expire_sec`, and executes `DEVMAP` bypass (`OVERRIDE_FLAG_BYPASS`) or `XDP_DROP`.
- [x] **3. Separated flow tables (`BLOCK_FLOW_MAP` then `ALLOW_FLOW_MAP`)**
  - Checks `BLOCK_FLOW_MAP` first: unexpired hit returns `XDP_DROP` (never kicked back to L1 on `SYN`).
  - Checks `ALLOW_FLOW_MAP` next: if `state` is `FLOW_STATE_ALLOW` or draining `FLOW_STATE_CLOSING` and not idle-expired (`timeout_sec`):
    - Normal packets: increments `FLOW_STATS_MAP` (per-CPU, no atomics), then redirects via `DEVMAP` in Tier 1B or returns `XDP_DROP` in Tier 1A.
    - TCP `SYN`/`SYN-ACK`/`FIN`/`FIN-ACK`/`RST`: rate-limited via `CTRL_NOTIFY_MAP` keyed by `CtrlNotifyKey` `(flow_key, is_forward)` to **1 notification per 5 seconds per direction** via `send_to_l1` so peer confirmations reach L1 independently while single-side floods stay on the `FLOW_STATS_MAP` + `DEVMAP` fast path.
- [x] **4. Stage 0 hard defense (new / undecided flows only)**
  - Evaluates stateless `STAGE0_DENY_V4` (`LpmTrie<[u8; 4], u32>`) and `STAGE0_DENY_V6` (`LpmTrie<[u8; 16], u32>`), both with `BPF_F_NO_PREALLOC = 1`, on `src` and `dst`, plus `IP_TAG_V4_MAP` when `CFG_FLAG_IP_TAG_ACTIVE` is set.
  - Explicit deny always beats static bypass. When `CFG_FLAG_STAGE0_BYPASS_ACTIVE` is set (0 lookups when clear), checks `STAGE0_BYPASS_FLOW` (non-zero value) and `STAGE0_BYPASS_{V4,V6}` group bitmasks (bypass only when both endpoints match and `(src_mask & dst_mask) != 0`), returning `DEVMAP` in Tier 1B or `XDP_DROP` in Tier 1A and skipping L1.
  - When `CFG_FLAG_RATE_LIMIT_ACTIVE` is set (0 lookups when clear), evaluates `STAGE0_RATE_V4` against `RATE_CFG_MAP` only for new/unclassified IPv4 flows reaching Step 4 after deny and bypass checks (never throttles established `ALLOW_FLOW_MAP` flows). Refill uses overflow-safe 64-bit integer math (`sat_mul_u64(elapsed_ns / 1_000, tokens_per_sec) / 1_000_000`, avoiding `__multi3`), advancing `last_ns` only when `added > 0` so sub-millisecond elapsed time accumulates; returns `XDP_DROP` when `tokens == 0`. Multi-CPU updates are lock-free best-effort (single-packet precision is not guaranteed under multi-CPU softirq).
  - No complex multi-dimensional stateful `ALLOW` rules in L0.
  - [x] Explicit static bidirectional bypass (`CFG_FLAG_STAGE0_BYPASS_ACTIVE`) and new-flow per-source IPv4 rate-limit token buckets (`CFG_FLAG_RATE_LIMIT_ACTIVE`).
- [x] **5. Backpressure & heartbeat check → L1 (`XSKMAP`)**
  - Looks up `worker_id = QUEUE_TO_WORKER_MAP[port_id * MAX_QUEUES_PER_PORT + ctx->rx_queue_index]` (defaults to `0` if missing), then reads `WORKER_STATE_MAP[worker_id]`.
  - If `heartbeat_ns == 0`, `overloaded != 0`, or `now_ns.saturating_sub(heartbeat_ns) > 200_000_000` (200 ms), enforces `default_fail_mode`: `DEVMAP` for `FailMode::Open`, `XDP_DROP` for `FailMode::Closed` (in Tier 1A always `XDP_DROP`). **Tier 1B NEVER returns `XDP_PASS`.**
  - When healthy, redirects via `XSKMAP` (falling back to `apply_fail_mode` on `Err`).

## Loading & `bpftool prog run` Gotchas

- **`aya-ebpf 0.3` emits the legacy `maps` ELF section**: `bpftool prog load` (libbpf v1.0+) rejects the compiled object because libbpf v1.0+ requires BTF-defined `.maps`. You **MUST** load (and pin) `thunderwall-ebpf` using an **`aya` Rust loader** (verified with `aya 0.16`).
- **`bpftool prog run` `ctx_in` gotcha**: When passing `ctx_in`, Linux `bpf_prog_test_run_xdp` does **not** auto-populate `xdp_md.data_end`. Write `data.len() as u32` explicitly at offset `4` (`data_end`), and set `ingress_ifindex` (offset `12`) to a real netdev index on the test kernel (e.g., `lo=1`, `enp0s3=3`).

## Pinning Paths (Phase 1 Convention)

All links and maps are pinned on bpffs (`mount -t bpf bpffs /sys/fs/bpf`) under `/sys/fs/bpf/thunderwall/` so a `SIGKILL` of the userspace daemon never detaches the XDP program or drops `BLOCK_FLOW_MAP`/`DEVMAP`:

- **XDP `bpf_link`s** (one pinned link per data-plane interface in the Tier 1B port pair):
  - `/sys/fs/bpf/thunderwall/links/xdp_<ifname>` (e.g., `xdp_eth1`, `xdp_eth2`)
- **Implemented ELF Maps (23 total)**:
  - `/sys/fs/bpf/thunderwall/maps/GLOBAL_CFG`
  - `/sys/fs/bpf/thunderwall/maps/OVERRIDE_FLOW_MAP`
  - `/sys/fs/bpf/thunderwall/maps/OVERRIDE_IPV4_MAP`
  - `/sys/fs/bpf/thunderwall/maps/OVERRIDE_IPV6_MAP`
  - `/sys/fs/bpf/thunderwall/maps/OVERRIDE_CIDR_V4`
  - `/sys/fs/bpf/thunderwall/maps/OVERRIDE_CIDR_V6`
  - `/sys/fs/bpf/thunderwall/maps/BLOCK_FLOW_MAP`
  - `/sys/fs/bpf/thunderwall/maps/ALLOW_FLOW_MAP`
  - `/sys/fs/bpf/thunderwall/maps/CTRL_NOTIFY_MAP`
  - `/sys/fs/bpf/thunderwall/maps/FLOW_STATS_MAP`
  - `/sys/fs/bpf/thunderwall/maps/STAGE0_DENY_V4`
  - `/sys/fs/bpf/thunderwall/maps/STAGE0_DENY_V6`
  - `/sys/fs/bpf/thunderwall/maps/IP_TAG_V4_MAP`
  - `/sys/fs/bpf/thunderwall/maps/STAGE0_BYPASS_FLOW`
  - `/sys/fs/bpf/thunderwall/maps/STAGE0_BYPASS_V4`
  - `/sys/fs/bpf/thunderwall/maps/STAGE0_BYPASS_V6`
  - `/sys/fs/bpf/thunderwall/maps/RATE_CFG_MAP`
  - `/sys/fs/bpf/thunderwall/maps/STAGE0_RATE_V4`
  - `/sys/fs/bpf/thunderwall/maps/QUEUE_TO_WORKER_MAP`
  - `/sys/fs/bpf/thunderwall/maps/WORKER_STATE_MAP`
  - `/sys/fs/bpf/thunderwall/maps/XSKMAP`
  - `/sys/fs/bpf/thunderwall/maps/DEVMAP`
  - `/sys/fs/bpf/thunderwall/maps/ARP_RINGBUF`

## Timebase Contract: `bpf_ktime_get_ns()` == `CLOCK_MONOTONIC`

- L1 MUST populate `WorkerState.heartbeat_ns` from **`CLOCK_MONOTONIC`** (not `CLOCK_REALTIME` and not `CLOCK_BOOTTIME` / `bpf_ktime_get_boot_ns()`), matching kernel `bpf_ktime_get_ns()`. Both pause identically during system suspend and are immune to NTP wall-clock jumps. `RateBucket.last_ns` uses the same `CLOCK_MONOTONIC` base.
- L0 treats a worker as timed out when `now_ns.saturating_sub(state.heartbeat_ns) > 200_000_000` (200 ms).
- Second-granularity fields (`AllowFlowVal::{first_seen_sec, last_seen_sec}`, `BlockFlowVal::expire_sec`, and override `expire_sec`) MUST share the same monotonic seconds base (`bpf_ktime_get_ns() / 1_000_000_000`).

## Local Verification

See [`../../docs/qemu-alpine-testing.md`](../../docs/qemu-alpine-testing.md) and [`../../scripts/qemu-alpine-xdp-test.sh`](../../scripts/qemu-alpine-xdp-test.sh) for host prerequisites, Alpine dual-NIC VM boot, NIC offload prep, and the Phase 1 `SIGKILL` fail-open checklist. For production deployment (PVE dedicated VM preferred, Docker/Compose packaging, rolling upgrade, and ops checks), see [`../../docs/deployment-runbook.md`](../../docs/deployment-runbook.md) and [`../../deploy/docker/`](../../deploy/docker/).
