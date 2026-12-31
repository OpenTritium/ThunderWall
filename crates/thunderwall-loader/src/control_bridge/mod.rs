//! Control-plane bridge helpers mapping validated API specs onto live `aya` eBPF maps.
//!
//! Provides:
//! - Shared `Pod` ABI wrappers matching `thunderwall-ebpf` (`GLOBAL_CFG`, flow maps, `FLOW_STATS_MAP`).
//! - TTL-bounded emergency override updates honoring `CLOCK_MONOTONIC` seconds.
//! - All-or-nothing delta updates for `IP_TAG_V4_MAP`, `STAGE0_DENY_V4/V6`, and `STAGE0_BYPASS_V4/V6`.
//! - Best-effort [`thunderwall_engine::EvictMapOps`] adapter over `ALLOW_FLOW_MAP` and `BLOCK_FLOW_MAP`.
//! - `FLOW_STATS_MAP` per-CPU aggregation feeding [`thunderwall_api::StatsDeltaTracker`] and [`thunderwall_api::DualTelemetryRing`].

mod override_tracker;
mod pod;
mod stage0;

pub use override_tracker::{
    OverrideError, OverrideOps, OverrideTracker, apply_override, recompute_override_mask,
};
pub use pod::{
    PodAllow, PodBlock, PodFlowStats, PodGlobalCfg, PodKey, poll_flow_stats_batch,
    record_stats_sample, sum_per_cpu_stats,
};
pub use stage0::{
    DataSetMapOps, DeltaSummary, EbpfEvictOps, apply_ip_tag_v4_delta, apply_ip_tag_v4_replace,
    apply_stage0_bypass_cidr_delta, apply_stage0_bypass_cidr_replace,
    apply_stage0_bypass_parsed_delta, apply_stage0_bypass_parsed_replace,
    apply_stage0_deny_cidr_delta, apply_stage0_deny_cidr_replace, apply_stage0_deny_parsed_delta,
    apply_stage0_deny_parsed_replace,
};

/// `BlockFlowVal::reason` tag written for emergency control-plane overrides.
pub const OVERRIDE_REASON_CONTROL: u16 = 3;
