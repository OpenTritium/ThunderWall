# `thunderwall-ebpf`

Aya 0.3 eBPF XDP fast-path crate (`bpfel-unknown-none`, `#![no_std]`/`#![no_main]`, opt-in `--features bpf`).

Verified on Linux `6.12.122+deb13-amd64` KVM via `thunderwall-loader` (`aya 0.16`): verifier PASS (`xlated 27664B`, `jited 16777B`, `memlock 28672B`, **23 maps**, max stack `248B`, zero `UND` symbols, ELF `29920B`), **42/42 `bpftool prog run`** cases, and persistent `bpffs` link/map pinning across `SIGABRT`/`SIGKILL` and zero-loss hot restarts (`reused=23 created=0`).

Shared `#[repr(C)]` ABI types and compile-time size/alignment assertions live in [`../thunderwall-common/src/lib.rs`](../thunderwall-common/src/lib.rs). Full architecture design lives in [`../../docs/architecture.md`](../../docs/architecture.md), and deployment/KVM notes live in [`../../docs/deployment-runbook.md`](../../docs/deployment-runbook.md).

## Build

```bash
cargo +nightly build --manifest-path crates/thunderwall-ebpf/Cargo.toml \
  --features bpf --target bpfel-unknown-none -Z build-std=core --release
```

## eBPF Maps (23 Total)

All maps are pinned under `/sys/fs/bpf/thunderwall/maps/<MAP_NAME>` and XDP links under `/sys/fs/bpf/thunderwall/links/xdp_<ifname>`:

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
- `XSKMAP` (`XskMap`, max 128), `DEVMAP` (`DevMap`, max 16), `ARP_RINGBUF` (`RingBuf`, 256 KiB)

## XDP Lookup Order

1. **EtherType allowlist & bounded header parsing**: `IPv4` (variable IHL), `IPv6` (max 4 ext headers), `ARP` (20B `ArpSummaryEvent` to `ARP_RINGBUF` + immediate `DEVMAP`), up to 2 VLAN tags, optional per-port `STP`/`LLDP`; unknown/malformed fails closed (`XDP_DROP`). Fragments route via `XSKMAP` (`frag_xsk_slot = FRAG_SLOT_INGRESS`; cross-queue convergence runs in userspace `tw-frag` due to Linux `xsk_rcv_check`).
2. **Override fast-skip**: 0 lookups when `override_active_mask == 0`.
3. **Separated flow tables**: `BLOCK_FLOW_MAP` first, then `ALLOW_FLOW_MAP` + per-CPU `FLOW_STATS_MAP` + `DEVMAP` (Tier 1B) / `XDP_DROP` (Tier 1A); TCP control frames rate-limited via `CTRL_NOTIFY_MAP`.
4. **Stage 0 hard defense** (new/undecided flows only): deny (`LpmTrie` + `IP_TAG_V4_MAP`), static bidirectional bypass, and overflow-safe new-flow IPv4 rate-limit token bucket.
5. **Health & backpressure → `XSKMAP`**: checks `WORKER_STATE_MAP` heartbeat (`CLOCK_MONOTONIC`, 200 ms timeout) and `overloaded`; degrades to `DEVMAP` (`FailMode::Open`) or `XDP_DROP` (`FailMode::Closed`, Tier 1B never returns `XDP_PASS`).

## Timebase & Loading Notes

- All timestamps share **`CLOCK_MONOTONIC`** (`bpf_ktime_get_ns()`).
- `aya-ebpf 0.3` emits the legacy `maps` ELF section rejected by `bpftool prog load` (libbpf v1.0+); load and pin with `thunderwall-loader` (`aya 0.16`).
