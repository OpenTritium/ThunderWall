# `thunderwall-ebpf`

Aya 0.3 eBPF XDP fast-path crate (`bpfel-unknown-none`, `#![no_std]`/`#![no_main]`, opt-in `--features bpf`).

The loader keeps XDP links and maps pinned in `bpffs` across restarts. On a warm start, it reuses compatible maps and replaces the program on each pinned link.

Shared `#[repr(C)]` ABI types and compile-time size/alignment assertions live in [`../thunderwall-common/src/lib.rs`](../thunderwall-common/src/lib.rs). Full architecture design lives in [`../../docs/architecture.md`](../../docs/architecture.md), and deployment/KVM notes live in [`../../docs/deployment-runbook.md`](../../docs/deployment-runbook.md).

## Build

```bash
cargo +nightly build --manifest-path crates/thunderwall-ebpf/Cargo.toml \
  --features bpf --target bpfel-unknown-none -Z build-std=core --release
```

## eBPF Maps

[`PinnedMap::ALL`](../thunderwall-common/src/maps.rs) lists the 22 maps pinned under `/sys/fs/bpf/thunderwall/maps/<MAP_NAME>`. XDP links live under `/sys/fs/bpf/thunderwall/links/xdp_<ifname>`.

- `GLOBAL_CFG` (`Array<GlobalCfg>`, max 1, 32B)
- `OVERRIDE_FLOW_MAP`, `OVERRIDE_IPV4_MAP`, `OVERRIDE_IPV6_MAP` (`HashMap`, max 16,384) and `OVERRIDE_CIDR_V4`, `OVERRIDE_CIDR_V6` (`LpmTrie`, max 16,384, `BPF_F_NO_PREALLOC`) — skipped with 0 lookups when `override_active_mask == 0`
- `BLOCK_FLOW_MAP` (`LruHashMap`, max 65,536, 24B value; checked before allow table, never kicked back to L1 on `SYN`)
- `ALLOW_FLOW_MAP` (`LruHashMap`, max 131,072, 40B key / 64B `align(64)` value)
- `CTRL_NOTIFY_MAP` (`LruHashMap`, max 65,536; per-direction 1/5s rate limit for `SYN`/`SYN-ACK`/`FIN`/`FIN-ACK`/`RST`)
- `FLOW_STATS_MAP` (`LruPerCpuHashMap`, max 196,608, 16B `FlowStats`)
- `STAGE0_DENY_V4`, `STAGE0_DENY_V6` (`LpmTrie`, max 65,536, `BPF_F_NO_PREALLOC`)
- `IP_TAG_V4_MAP` (`HashMap`, max 65,536, gated by `ConfigFlags::IP_TAG_ACTIVE`)
- `STAGE0_BYPASS_FLOW` (`HashMap`, max 16,384) and `STAGE0_BYPASS_V4`, `STAGE0_BYPASS_V6` (`LpmTrie`, max 16,384, `BPF_F_NO_PREALLOC`, gated by `ConfigFlags::STAGE0_BYPASS_ACTIVE`)
- `RATE_CFG_MAP` (`Array<RateLimitCfg>`, max 1) and `STAGE0_RATE_V4` (`LruHashMap`, max 65,536, gated by `ConfigFlags::RATE_LIMIT_ACTIVE`)
- `QUEUE_TO_WORKER_MAP` (`Array<u32>`, max 128), `WORKER_STATE_MAP` (`Array<WorkerState>`, max 64)
- `XSKMAP` (`XskMap`, max 128), `DEVMAP` (`DevMap`, max 16)

## XDP Lookup Order

1. **EtherType allowlist and bounded parsing.** XDP handles up to two VLAN tags and optional per-port `STP`/`LLDP`. For ARP it skips payload parsing, redirects inline frames via `DEVMAP` and drops mirrored copies in span mode. IP parsing supports variable IPv4 IHL and up to four IPv6 extension headers. Fragments go to `XSKMAP` on the ingress queue by default. The optional `tw-frag` worker handles cross-queue reassembly.
2. **Override fast-skip**: 0 lookups when `override_active_mask == 0`.
3. **Separated flow tables**: `BLOCK_FLOW_MAP` first, then `ALLOW_FLOW_MAP` + per-CPU `FLOW_STATS_MAP` + `DEVMAP` (Tier 1B) / `XDP_DROP` (Tier 1A); TCP control frames rate-limited via `CTRL_NOTIFY_MAP`.
4. **Stage 0 hard defense** (new/undecided flows only): deny (`LpmTrie` + `IP_TAG_V4_MAP`), static bidirectional bypass, and overflow-safe new-flow IPv4 rate-limit token bucket.
5. **Health & backpressure → `XSKMAP`**: checks `WORKER_STATE_MAP` heartbeat (`CLOCK_MONOTONIC`, 200 ms timeout) and `overloaded`; degrades to `DEVMAP` (`FailMode::Open`) or `XDP_DROP` (`FailMode::Closed`, Tier 1B never returns `XDP_PASS`).

## Timebase & Loading Notes

- All timestamps share **`CLOCK_MONOTONIC`** (`bpf_ktime_get_ns()`).
- `aya-ebpf 0.3` emits the legacy `maps` ELF section rejected by `bpftool prog load` (libbpf v1.0+); load and pin with `thunderwall-loader` (`aya 0.16`).
