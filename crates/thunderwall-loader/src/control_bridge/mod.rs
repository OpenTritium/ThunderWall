//! Control-plane bridge helpers mapping validated API specs onto live `aya` eBPF maps.
//!
//! Provides:
//! - Shared `Pod` ABI wrappers matching `thunderwall-ebpf` (`GLOBAL_CFG`, flow maps, `FLOW_STATS_MAP`).
//! - TTL-bounded emergency override updates honoring `CLOCK_MONOTONIC` seconds.
//! - Validated delta updates for `IP_TAG_V4_MAP`, `STAGE0_DENY_V4/V6`, and `STAGE0_BYPASS_V4/V6`.
//! - Bounded [`thunderwall_engine::EvictMapOps`] adapter over `ALLOW_FLOW_MAP` and `BLOCK_FLOW_MAP`.
//! - `FLOW_STATS_MAP` per-CPU aggregation feeding [`thunderwall_api::StatsDeltaTracker`] and [`thunderwall_api::DualTelemetryRing`].

mod evict;
mod override_tracker;
mod pod;

pub use evict::EbpfEvictOps;
pub use override_tracker::{
    OverrideError, OverrideOps, OverrideTracker, apply_override, recompute_override_mask,
};
pub use pod::{
    PodAllow, PodBlock, PodFlowStats, PodGlobalCfg, PodKey, record_stats_sample, sum_per_cpu_stats,
};

/// `BlockFlowVal::reason` tag written for emergency control-plane overrides.
pub const OVERRIDE_REASON_CONTROL: u16 = 3;
