# `thunderwall-ebpf`

Phase 1 Aya eBPF XDP fast-path crate (`bpfel-unknown-none`).

> **Status**: Phase 0 placeholder (`src/lib.rs` re-exports `thunderwall_common`). This crate is deliberately excluded from host workspace builds until `aya-ebpf` and `bpf-linker` are wired in Phase 1.

Shared `#[repr(C)]` ABI types and compile-time size/alignment assertions live in [`../thunderwall-common/src/lib.rs`](../thunderwall-common/src/lib.rs). The full design is in [`../../docs/architecture.md`](../../docs/architecture.md) (§3.1, §4, §5.3, §9.2).

## eBPF Maps Checklist

- [ ] `OverrideConfig` (read-only global config holding `override_active_mask: u32` with bits `OVERRIDE_MASK_FLOW`, `OVERRIDE_MASK_IPV4`, `OVERRIDE_MASK_IPV6`, `OVERRIDE_MASK_CIDR` from `thunderwall_common`)
- [ ] `OverrideMap` (5-tuple / IPv4 / IPv6 / CIDR emergency overrides with `expire_sec`; skipped with 0 lookups when `override_active_mask == 0`)
- [ ] `BlockFlowMap` (hash map physically separated from `AllowFlowMap`, value `thunderwall_common::BlockFlowVal` — 24B; never evicted by benign LRU churn or kicked back to L1 by `SYN`)
- [ ] `AllowFlowMap` (`BPF_MAP_TYPE_LRU_HASH`, key `thunderwall_common::CanonicalFlowKey` — 40B, value `thunderwall_common::AllowFlowVal` — 64B, `align(64)`, storing `sni_hash`, `etld1_hash`, `ja4_hash`, `flow_gen`, `app_proto_id`, `state`, `flags`)
- [ ] `FlowStatsMap` (`BPF_MAP_TYPE_PERCPU_HASH`, referred to as `PerCpuStats` in `docs/architecture.md`, key `CanonicalFlowKey` — 40B, value `thunderwall_common::FlowStats` — 16B: `packets`, `bytes`; avoids cross-CPU cache-line bouncing)
- [ ] `Stage0DenyTrie` (`BPF_MAP_TYPE_LPM_TRIE`, stateless high-priority deny prefixes; no complex stateful `ALLOW` rules in L0)
- [ ] `IpTagMap` (static entity-tag blocks updated in place without recompiling rules; static bidirectional bypass and rate-limit token buckets also execute only in Stage 0)
- [ ] `QueueToWorkerMap` (array/hash mapping `port_id * MAX_Q + ctx->rx_queue_index` → `worker_id`)
- [ ] `WorkerStateMap` (value `thunderwall_common::WorkerState` — 16B: `heartbeat_ns: u64`, `overloaded: u32`, `reserved: u32`)
- [ ] `XskMap` (`BPF_MAP_TYPE_XSKMAP`, indexed by `port_id * MAX_Q + ctx->rx_queue_index`, redirecting undecided flows and IP fragments to bound L1 AF_XDP sockets)
- [ ] `DevMap` (`BPF_MAP_TYPE_DEVMAP`, peer `ifindex` for Tier 1B zero-copy L2 forwarding)
- [ ] `ArpRingBuf` (`BPF_MAP_TYPE_RINGBUF`, emitting `thunderwall_common::ArpSummaryEvent` — 20B in `thunderwall-common`; note `docs/architecture.md` §3.1 describes a 42B ARP summary)

## XDP Lookup Order (`docs/architecture.md` §3.1 Steps 1–5)

Every packet entering L0 XDP (`XDP_DRV`) MUST follow this exact 5-step sequence so 90%+ established elephant flows take **1 map lookup** in the steady state:

- [ ] **1. EtherType allowlist & bounded header parsing**
  - Allow only `IPv4`, `IPv6`, `ARP`, and controlled `802.1Q` VLAN (at most 2 VLAN tags, optional variable IPv4 IHL, at most 4 IPv6 extension headers).
  - Gate `STP`/`LLDP` behind per-port switches; unknown EtherType, deeper extension chains, or malformed headers default to `XDP_DROP`.
  - `ARP`: forward immediately via `DEVMAP` in Tier 1B and emit an async summary to Core 0 via `bpf_ringbuf_output()` on `ArpRingBuf` (no double-send, independent of L1 health).
  - IPv4/IPv6 fragments (incomplete L4 ports): redirect via `XSKMAP` to the fixed fragment-reassembly worker.
  - Complete IP packets: build canonical bidirectional `CanonicalFlowKey` (smaller `(ip, port)` in `ep0`, larger in `ep1`; direction bit stays in a local variable and MUST NEVER enter the key struct).
- [ ] **2. Override bitmask fast-skip (`OverrideMap`)**
  - Read `override_active_mask`; if `0` (normal steady state), skip `OverrideMap` with **0 map lookups**.
  - If non-zero, check only the masked override tables and validate `expire_sec`; hit returns `XDP_DROP` or bypass as specified.
- [ ] **3. Separated flow tables (`BlockFlowMap` then `AllowFlowMap`)**
  - Check `BlockFlowMap` first: hit returns `XDP_DROP` (only idle/TTL expiry removes an entry; never kicked back to L1 on `SYN`).
  - Check `AllowFlowMap` next: if present, not idle-expired (TCP 300s / UDP 60s), and `state != FLOW_STATE_PROBING`:
    - Normal packets: increment `FlowStatsMap` (per-CPU, no atomics), then in Tier 1B call `bpf_redirect_map(&DevMap, peer_ifindex, XDP_DROP)` (zero-copy forwarding) or in Tier 1A return `XDP_DROP`.
    - `SYN` (without `ACK`) / `FIN` / `RST`: do **not** tear down or kick the whole flow back to L1; rate-limit (e.g., 1/5s per flow) a control-packet copy/single packet to L1 for bidirectional confirmation before L1 resets to `FLOW_STATE_PROBING` (`flow_gen++`) or sets `FLOW_STATE_CLOSING` (5s TTL).
- [ ] **4. Stage 0 hard defense (new / undecided flows only)**
  - Evaluate stateless `Stage0DenyTrie` (`LPM_TRIE`), explicit static bidirectional bypass, rate-limit token buckets, and `IpTagMap` static tag blocks.
  - Do **not** push complex multi-dimensional stateful `ALLOW` rules to L0.
- [ ] **5. Backpressure & heartbeat check → L1 (`XSKMAP`)**
  - Look up `worker_id = QueueToWorkerMap[port_id * MAX_Q + ctx->rx_queue_index]`, then read `WorkerStateMap[worker_id]`.
  - If heartbeat timed out (`> 200ms`) or `overloaded == 1` (set at >80% ring/slab watermark, cleared at <50%), enforce per-segment `fail_mode`: `DEVMAP` for `FailMode::Open`, `XDP_DROP` for `FailMode::Closed`. **Tier 1B MUST NEVER return `XDP_PASS`.**
  - When healthy, call `bpf_redirect_map(&XskMap, port_id * MAX_Q + ctx->rx_queue_index, ...)`.

## Pinning Paths (Phase 1 Convention)

All links and maps are pinned on bpffs (`mount -t bpf bpffs /sys/fs/bpf`) under `/sys/fs/bpf/thunderwall/` so a `SIGKILL` of the userspace daemon never detaches the XDP program or drops `BlockFlowMap`/`DevMap`:

- **XDP `bpf_link`s** (one pinned link per data-plane interface in the Tier 1B port pair):
  - `/sys/fs/bpf/thunderwall/links/xdp_<ifname>` (e.g., `xdp_eth1`, `xdp_eth2`)
- **Maps**:
  - `/sys/fs/bpf/thunderwall/maps/OverrideConfig`
  - `/sys/fs/bpf/thunderwall/maps/OverrideMap`
  - `/sys/fs/bpf/thunderwall/maps/BlockFlowMap`
  - `/sys/fs/bpf/thunderwall/maps/AllowFlowMap`
  - `/sys/fs/bpf/thunderwall/maps/FlowStatsMap`
  - `/sys/fs/bpf/thunderwall/maps/Stage0DenyTrie`
  - `/sys/fs/bpf/thunderwall/maps/IpTagMap`
  - `/sys/fs/bpf/thunderwall/maps/QueueToWorkerMap`
  - `/sys/fs/bpf/thunderwall/maps/WorkerStateMap`
  - `/sys/fs/bpf/thunderwall/maps/XskMap`
  - `/sys/fs/bpf/thunderwall/maps/DevMap`
  - `/sys/fs/bpf/thunderwall/maps/ArpRingBuf`

## Timebase Contract: `bpf_ktime_get_ns()` == `CLOCK_MONOTONIC`

- L1 MUST populate `WorkerState.heartbeat_ns` from **`CLOCK_MONOTONIC`** (not `CLOCK_REALTIME` and not `CLOCK_BOOTTIME` / `bpf_ktime_get_boot_ns()`), matching kernel `bpf_ktime_get_ns()`. Both pause identically during system suspend and are immune to NTP wall-clock jumps.
- L0 treats a worker as timed out when `now_ns.saturating_sub(state.heartbeat_ns) > 200_000_000` (200 ms).
- Second-granularity fields (`AllowFlowVal::{first_seen_sec, last_seen_sec}`, `BlockFlowVal::expire_sec`, and override `expire_sec`) MUST share the same monotonic seconds base (`bpf_ktime_get_ns() / 1_000_000_000`).

## Local Verification

See [`../../docs/qemu-alpine-testing.md`](../../docs/qemu-alpine-testing.md) and [`../../scripts/qemu-alpine-xdp-test.sh`](../../scripts/qemu-alpine-xdp-test.sh) for host prerequisites, Alpine dual-NIC VM boot, NIC offload prep, and the Phase 1 `SIGKILL` fail-open checklist.
