#![no_std]
//! Placeholder crate for the Phase 1 Aya eBPF XDP program (`bpfel-unknown-none`).
//!
//! Planned maps (pinned to bpffs together with `bpf_link` in Phase 1):
//! - `OverrideMap` (guarded by `override_active_mask`)
//! - `BlockFlowMap` (never evicted by `SYN`)
//! - `AllowFlowMap` (`BPF_MAP_TYPE_LRU_HASH`, value = `thunderwall_common::AllowFlowVal`)
//! - `FlowStatsMap` (`BPF_MAP_TYPE_PERCPU_HASH`, value = `thunderwall_common::FlowStats`)
//! - `Stage0DenyTrie` (`LpmTrie`) & `IpTagMap`
//! - `QueueToWorkerMap`, `WorkerStateMap`, `XskMap`, `DevMap`, `ArpRingBuf`
//!
//! Deliberately excluded from host workspace builds until `aya-ebpf` and `bpf-linker`
//! are wired in Phase 1.

pub use thunderwall_common;
