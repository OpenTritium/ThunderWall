//! Shared `Pod` ABI wrappers and `FLOW_STATS_MAP` per-CPU telemetry helpers.

use std::ops::{Deref, DerefMut};

use aya::Pod;
use thunderwall_api::{DualTelemetryRing, StatsDeltaTracker};
use thunderwall_common::{AllowFlowVal, BlockFlowVal, CanonicalFlowKey, FlowStats, GlobalCfg};

/// `Pod` wrapper around shared [`thunderwall_common::GlobalCfg`] (exact 32 bytes).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PodGlobalCfg(pub GlobalCfg);
impl Deref for PodGlobalCfg {
    type Target = GlobalCfg;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl DerefMut for PodGlobalCfg {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
const _: () = assert!(core::mem::size_of::<PodGlobalCfg>() == 32);
// SAFETY: `GlobalCfg` is `#[repr(C)]` with only `u32` fields and no padding.
unsafe impl Pod for PodGlobalCfg {}

/// `Pod` wrapper matching `CanonicalFlowKey` (exact 40 bytes).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PodKey(pub CanonicalFlowKey);
const _: () = assert!(core::mem::size_of::<PodKey>() == 40);
// SAFETY: `CanonicalFlowKey` is `#[repr(C)]` 40 bytes with fixed integer/array fields and no padding.
unsafe impl Pod for PodKey {}

/// `Pod` wrapper matching `AllowFlowVal` (exact 64 bytes, 64-byte aligned).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PodAllow(pub AllowFlowVal);
const _: () = assert!(core::mem::size_of::<PodAllow>() == 64);
// SAFETY: `AllowFlowVal` is `#[repr(C, align(64))]` 64 bytes with explicit `reserved` bytes and no padding.
unsafe impl Pod for PodAllow {}

/// `Pod` wrapper matching `BlockFlowVal` (exact 24 bytes).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PodBlock(pub BlockFlowVal);
const _: () = assert!(core::mem::size_of::<PodBlock>() == 24);
// SAFETY: `BlockFlowVal` is `#[repr(C)]` 24 bytes with fixed integer fields and no padding.
unsafe impl Pod for PodBlock {}

/// `Pod` wrapper matching `FlowStats` (exact 16 bytes).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PodFlowStats(pub FlowStats);
const _: () = assert!(core::mem::size_of::<PodFlowStats>() == 16);
// SAFETY: `FlowStats` is `#[repr(C)]` 16 bytes with two `u64` fields and no padding.
unsafe impl Pod for PodFlowStats {}

/// Sums per-CPU `FLOW_STATS_MAP` slots using saturating arithmetic.
pub fn sum_per_cpu_stats(vals: &[PodFlowStats]) -> FlowStats {
    vals.iter().fold(FlowStats::default(), |mut acc, slot| {
        acc.packets = acc.packets.saturating_add(slot.0.packets);
        acc.bytes = acc.bytes.saturating_add(slot.0.bytes);
        acc
    })
}

/// Feeds one aggregated [`FlowStats`] sample into `tracker`, pushing any emitted
/// `InterimUpdate` onto the low-priority side of `ring` with `now_unix_ms`.
///
/// Returns `true` only when an `InterimUpdate` was emitted and accepted by `ring`.
pub fn record_stats_sample(
    flow_id: u64,
    stats: FlowStats,
    tracker: &mut StatsDeltaTracker,
    ring: &DualTelemetryRing,
    now_sec: u64,
    now_unix_ms: u64,
) -> bool {
    let Some(mut evt) = tracker.observe(flow_id, stats.packets, stats.bytes, now_sec) else {
        return false;
    };
    evt.timestamp_unix_ms = now_unix_ms;
    ring.push_low(evt)
}
