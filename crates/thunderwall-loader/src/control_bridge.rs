//! Control-plane bridge helpers mapping validated API specs onto live `aya` eBPF maps.
//!
//! Provides:
//! - Shared `Pod` ABI wrappers matching `thunderwall-ebpf` (`GLOBAL_CFG`, flow maps, `FLOW_STATS_MAP`).
//! - TTL-bounded emergency override updates honoring `CLOCK_MONOTONIC` seconds.
//! - All-or-nothing delta updates for `IP_TAG_V4_MAP`, `STAGE0_DENY_V4/V6`, and `STAGE0_BYPASS_V4/V6`.
//! - Best-effort [`EvictMapOps`] adapter over `ALLOW_FLOW_MAP` and `BLOCK_FLOW_MAP`.
//! - `FLOW_STATS_MAP` per-CPU aggregation feeding [`StatsDeltaTracker`] and [`DualTelemetryRing`].

use std::collections::{HashMap as StdHashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};

use aya::Pod;
use aya::maps::{HashMap, MapData, PerCpuHashMap};
use thunderwall_api::{DualTelemetryRing, StatsDeltaTracker};
use thunderwall_common::{
    AllowFlowVal, BlockFlowVal, CFG_FLAG_IP_TAG_ACTIVE, CFG_FLAG_STAGE0_BYPASS_ACTIVE,
    CanonicalFlowKey, FlowStats, GlobalCfg, OVERRIDE_FLAG_BYPASS, OVERRIDE_MASK_CIDR,
    OVERRIDE_MASK_FLOW, OVERRIDE_MASK_IPV4, OVERRIDE_MASK_IPV6,
};
use thunderwall_engine::{AllowEntry, EvictMapOps};

/// `BlockFlowVal::reason` tag written for emergency control-plane overrides.
pub const OVERRIDE_REASON_CONTROL: u16 = 3;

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

/// Target key selector for L0 emergency override maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverrideTargetSpec {
    Flow(CanonicalFlowKey),
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
    CidrV4 { prefix_len: u8, addr: [u8; 4] },
    CidrV6 { prefix_len: u8, addr: [u8; 16] },
}

/// Validated and CIDR-masked canonical target key for L0 emergency override maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CanonicalOverrideKey {
    Flow(CanonicalFlowKey),
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
    CidrV4 { prefix_len: u8, addr: [u8; 4] },
    CidrV6 { prefix_len: u8, addr: [u8; 16] },
}

impl CanonicalOverrideKey {
    /// Validates prefix bounds and masks CIDR host bits to construct a canonical override key.
    ///
    /// # Errors
    /// Returns an error if a CIDR prefix length exceeds its address-family maximum.
    pub fn try_from_spec(target: OverrideTargetSpec) -> Result<Self, String> {
        Ok(match target {
            OverrideTargetSpec::Flow(key) => Self::Flow(key),
            OverrideTargetSpec::Ipv4(ip) => Self::Ipv4(ip),
            OverrideTargetSpec::Ipv6(ip) => Self::Ipv6(ip),
            OverrideTargetSpec::CidrV4 { prefix_len, addr } => Self::CidrV4 {
                prefix_len,
                addr: mask_ipv4(addr, prefix_len)?,
            },
            OverrideTargetSpec::CidrV6 { prefix_len, addr } => Self::CidrV6 {
                prefix_len,
                addr: mask_ipv6(addr, prefix_len)?,
            },
        })
    }

    /// Returns the `OVERRIDE_MASK_*` bit corresponding to this override target family.
    pub const fn mask_bit(self) -> u32 {
        match self {
            Self::Flow(_) => OVERRIDE_MASK_FLOW,
            Self::Ipv4(_) => OVERRIDE_MASK_IPV4,
            Self::Ipv6(_) => OVERRIDE_MASK_IPV6,
            Self::CidrV4 { .. } | Self::CidrV6 { .. } => OVERRIDE_MASK_CIDR,
        }
    }

    const fn category_slot(self) -> usize {
        match self {
            Self::Flow(_) => 0,
            Self::Ipv4(_) => 1,
            Self::Ipv6(_) => 2,
            Self::CidrV4 { .. } | Self::CidrV6 { .. } => 3,
        }
    }
}

/// Parsed IPv4 or IPv6 CIDR prefix with masked host bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParsedCidr {
    V4(u8, [u8; 4]),
    V6(u8, [u8; 16]),
}

fn mask_ipv4(addr: [u8; 4], prefix_len: u8) -> Result<[u8; 4], String> {
    if prefix_len > 32 {
        return Err(format!(
            "IPv4 prefix length {prefix_len} exceeds maximum 32"
        ));
    }
    if prefix_len == 0 {
        return Ok([0; 4]);
    }
    let mask = u32::MAX << (32 - prefix_len);
    Ok((u32::from_be_bytes(addr) & mask).to_be_bytes())
}

fn mask_ipv6(addr: [u8; 16], prefix_len: u8) -> Result<[u8; 16], String> {
    if prefix_len > 128 {
        return Err(format!(
            "IPv6 prefix length {prefix_len} exceeds maximum 128"
        ));
    }
    if prefix_len == 0 {
        return Ok([0; 16]);
    }
    let mask = u128::MAX << (128 - prefix_len);
    Ok((u128::from_be_bytes(addr) & mask).to_be_bytes())
}

/// Parses an IPv4 CIDR string, validates `prefix_len <= 32`, and masks host bits.
///
/// # Errors
/// Returns an error if `s` is empty, malformed, not IPv4, or has a prefix length above 32.
pub fn parse_cidr_v4(s: &str) -> Result<(u8, [u8; 4]), String> {
    let (ip, prefix_len) = thunderwall_api::parse_cidr(s).map_err(|e| e.to_string())?;
    let IpAddr::V4(v4) = ip else {
        return Err(format!("expected IPv4 CIDR, got '{s}'"));
    };
    let masked = mask_ipv4(v4.octets(), prefix_len)?;
    Ok((prefix_len, masked))
}

/// Parses an IPv6 CIDR string, validates `prefix_len <= 128`, and masks host bits.
///
/// # Errors
/// Returns an error if `s` is empty, malformed, not IPv6, or has a prefix length above 128.
pub fn parse_cidr_v6(s: &str) -> Result<(u8, [u8; 16]), String> {
    let (ip, prefix_len) = thunderwall_api::parse_cidr(s).map_err(|e| e.to_string())?;
    let IpAddr::V6(v6) = ip else {
        return Err(format!("expected IPv6 CIDR, got '{s}'"));
    };
    let masked = mask_ipv6(v6.octets(), prefix_len)?;
    Ok((prefix_len, masked))
}

/// Parses an IPv4 or IPv6 CIDR string, validates prefix bounds, and masks host bits.
///
/// # Errors
/// Returns an error if `s` is empty, malformed, or has an out-of-range prefix length.
pub fn parse_cidr(s: &str) -> Result<ParsedCidr, String> {
    let (ip, prefix_len) = thunderwall_api::parse_cidr(s).map_err(|e| e.to_string())?;
    match ip {
        IpAddr::V4(v4) => Ok(ParsedCidr::V4(
            prefix_len,
            mask_ipv4(v4.octets(), prefix_len)?,
        )),
        IpAddr::V6(v6) => Ok(ParsedCidr::V6(
            prefix_len,
            mask_ipv6(v6.octets(), prefix_len)?,
        )),
    }
}

/// Abstraction over L0 emergency override maps and `GLOBAL_CFG.override_active_mask`.
pub trait OverrideOps {
    /// Writes a canonical emergency override entry into its corresponding L0 override map.
    ///
    /// # Errors
    /// Returns an error if the underlying map write fails.
    fn put_override(
        &mut self,
        key: &CanonicalOverrideKey,
        val: &BlockFlowVal,
    ) -> Result<(), String>;

    /// Deletes a canonical emergency override entry, returning `true` if it existed.
    ///
    /// # Errors
    /// Returns an error if the underlying map delete fails unexpectedly.
    fn delete_override(&mut self, key: &CanonicalOverrideKey) -> Result<bool, String>;

    /// Reads the current `GLOBAL_CFG.override_active_mask`.
    ///
    /// # Errors
    /// Returns an error if reading `GLOBAL_CFG` fails.
    fn get_override_mask(&self) -> Result<u32, String>;

    /// Updates `GLOBAL_CFG.override_active_mask`.
    ///
    /// # Errors
    /// Returns an error if writing `GLOBAL_CFG` fails.
    fn set_override_mask(&mut self, mask: u32) -> Result<(), String>;
}

/// Computes `GLOBAL_CFG.override_active_mask` from per-map occupancy flags.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "matches four independent OVERRIDE_MASK_* map flags"
)]
pub const fn recompute_override_mask(
    has_flow: bool,
    has_ipv4: bool,
    has_ipv6: bool,
    has_cidr: bool,
) -> u32 {
    let mut mask = 0u32;
    if has_flow {
        mask |= OVERRIDE_MASK_FLOW;
    }
    if has_ipv4 {
        mask |= OVERRIDE_MASK_IPV4;
    }
    if has_ipv6 {
        mask |= OVERRIDE_MASK_IPV6;
    }
    if has_cidr {
        mask |= OVERRIDE_MASK_CIDR;
    }
    mask
}

/// Inserts a TTL-bounded emergency override entry using `CLOCK_MONOTONIC` seconds and enables
/// its `OVERRIDE_MASK_*` bit only after the map write succeeds.
///
/// # Errors
/// Returns an error if `ttl_sec == 0`, a CIDR prefix length is out of range, the map write fails,
/// or reading/updating `GLOBAL_CFG.override_active_mask` fails.
pub fn apply_override(
    ops: &mut impl OverrideOps,
    target: OverrideTargetSpec,
    bypass: bool,
    ttl_sec: u32,
    now_mono_sec: u32,
    rule_id: u32,
) -> Result<u32, String> {
    if ttl_sec == 0 {
        return Err("override ttl_sec must be greater than zero".to_owned());
    }
    let val = BlockFlowVal {
        flow_id: 0,
        expire_sec: now_mono_sec.saturating_add(ttl_sec),
        rule_id,
        flow_gen: 0,
        reason: OVERRIDE_REASON_CONTROL,
        flags: if bypass { OVERRIDE_FLAG_BYPASS } else { 0 },
    };

    let key = CanonicalOverrideKey::try_from_spec(target)?;
    ops.put_override(&key, &val)?;
    let new_mask = ops.get_override_mask()? | key.mask_bit();
    ops.set_override_mask(new_mask)?;
    Ok(new_mask)
}

const fn is_override_expired(expire_sec: u32, now_mono_sec: u32) -> bool {
    expire_sec != 0 && now_mono_sec >= expire_sec
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TrackedOverride {
    expire_sec: u32,
    priority: u32,
}

/// Structured error returned by [`OverrideTracker`] priority-checked mutations.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OverrideError {
    /// Target holds an unexpired override with strictly higher writer priority.
    #[error("cannot overwrite or revoke higher-priority override")]
    HigherPriorityProtected,
    /// Caller-supplied override target or TTL failed validation.
    #[error("{0}")]
    InvalidArgument(String),
    /// Underlying eBPF map or `GLOBAL_CFG` operation failed.
    #[error("{0}")]
    DataPlane(String),
}

/// Tracks active L0 emergency overrides and their monotonic expiry timestamps so expired entries
/// can be deleted and `GLOBAL_CFG.override_active_mask` bits cleared once a map empties.
#[derive(Debug, Default)]
pub struct OverrideTracker {
    entries: StdHashMap<CanonicalOverrideKey, TrackedOverride>,
    category_counts: [usize; 4],
}

impl OverrideTracker {
    /// Creates an empty override tracker.
    pub fn new() -> Self {
        Self::default()
    }

    fn track(&mut self, key: CanonicalOverrideKey, expire_sec: u32, priority: u32) {
        if self
            .entries
            .insert(
                key,
                TrackedOverride {
                    expire_sec,
                    priority,
                },
            )
            .is_none()
        {
            self.category_counts[key.category_slot()] += 1;
        }
    }

    fn untrack(&mut self, key: &CanonicalOverrideKey) {
        if self.entries.remove(key).is_some() {
            self.category_counts[key.category_slot()] -= 1;
        }
    }

    fn check_priority(
        &self,
        key: &CanonicalOverrideKey,
        priority: u32,
        now_mono_sec: u32,
    ) -> Result<(), OverrideError> {
        if let Some(existing) = self.entries.get(key)
            && !is_override_expired(existing.expire_sec, now_mono_sec)
            && existing.priority > priority
        {
            return Err(OverrideError::HigherPriorityProtected);
        }
        Ok(())
    }

    /// Returns the total number of tracked override entries across all target maps.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no override entries are tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Computes `GLOBAL_CFG.override_active_mask` from the tracker's per-map occupancy.
    pub const fn active_mask(&self) -> u32 {
        recompute_override_mask(
            self.category_counts[0] > 0,
            self.category_counts[1] > 0,
            self.category_counts[2] > 0,
            self.category_counts[3] > 0,
        )
    }

    /// Seeds an already-installed kernel override entry into the tracker without issuing map
    /// writes, allowing hot-restart rehydration before calling [`Self::reap_expired`].
    pub fn seed_existing(&mut self, target: OverrideTargetSpec, expire_sec: u32) {
        if let Ok(key) = CanonicalOverrideKey::try_from_spec(target) {
            self.track(key, expire_sec, 0);
        }
    }

    /// Applies an override via [`apply_override`] at priority `0` and tracks it on success.
    ///
    /// # Errors
    /// Returns any error produced by priority validation, [`apply_override`], or CIDR validation.
    pub fn apply_and_track(
        &mut self,
        ops: &mut impl OverrideOps,
        target: OverrideTargetSpec,
        bypass: bool,
        ttl_sec: u32,
        now_mono_sec: u32,
        rule_id: u32,
    ) -> Result<u32, String> {
        self.apply_and_track_with_priority(ops, target, bypass, ttl_sec, now_mono_sec, rule_id, 0)
            .map_err(|err| err.to_string())
    }

    /// Applies an override via [`apply_override`] honoring writer `priority` on unexpired entries.
    ///
    /// # Errors
    /// Returns an error without mutating maps or tracker if an unexpired override on the same
    /// canonical target has strictly higher priority, or if validation or [`apply_override`] fails.
    #[expect(clippy::too_many_arguments)]
    pub fn apply_and_track_with_priority(
        &mut self,
        ops: &mut impl OverrideOps,
        target: OverrideTargetSpec,
        bypass: bool,
        ttl_sec: u32,
        now_mono_sec: u32,
        rule_id: u32,
        priority: u32,
    ) -> Result<u32, OverrideError> {
        let key =
            CanonicalOverrideKey::try_from_spec(target).map_err(OverrideError::InvalidArgument)?;
        self.check_priority(&key, priority, now_mono_sec)?;
        if ttl_sec == 0 {
            return Err(OverrideError::InvalidArgument(
                "override ttl_sec must be greater than zero".to_owned(),
            ));
        }
        let mask = apply_override(ops, target, bypass, ttl_sec, now_mono_sec, rule_id)
            .map_err(OverrideError::DataPlane)?;
        self.track(key, now_mono_sec.saturating_add(ttl_sec), priority);
        Ok(mask)
    }

    /// Explicitly revokes an existing override entry if `priority` is permitted, clearing its
    /// `OVERRIDE_MASK_*` bit when that target map becomes empty.
    ///
    /// # Errors
    /// Returns an error if target validation fails, an unexpired entry has higher priority, or
    /// deleting/updating `GLOBAL_CFG.override_active_mask` fails.
    pub fn revoke_and_untrack(
        &mut self,
        ops: &mut impl OverrideOps,
        target: OverrideTargetSpec,
        priority: u32,
        now_mono_sec: u32,
    ) -> Result<(bool, u32), OverrideError> {
        let key =
            CanonicalOverrideKey::try_from_spec(target).map_err(OverrideError::InvalidArgument)?;
        self.check_priority(&key, priority, now_mono_sec)?;
        let removed = ops
            .delete_override(&key)
            .map_err(OverrideError::DataPlane)?;
        self.untrack(&key);
        let next_mask = self.active_mask();
        if ops.get_override_mask().map_err(OverrideError::DataPlane)? != next_mask {
            ops.set_override_mask(next_mask)
                .map_err(OverrideError::DataPlane)?;
        }
        Ok((removed, next_mask))
    }

    /// Deletes all tracked overrides with `expire_sec != 0 && now_mono_sec >= expire_sec`
    /// (matching `thunderwall-ebpf`'s `is_expired`) and updates `GLOBAL_CFG.override_active_mask`
    /// if any entries were reaped and the mask changed.
    ///
    /// Returns `(reaped_count, active_mask)`. Missing (`Ok(false)`) entries are still evicted from
    /// the tracker and counted so the mask bit cannot remain stuck. If a map delete fails, the
    /// failing key stays tracked and the error is returned immediately.
    ///
    /// # Errors
    /// Returns an error if deleting an expired entry or reading/updating
    /// `GLOBAL_CFG.override_active_mask` fails.
    pub fn reap_expired(
        &mut self,
        ops: &mut impl OverrideOps,
        now_mono_sec: u32,
    ) -> Result<(usize, u32), String> {
        let expired: Vec<CanonicalOverrideKey> = self
            .entries
            .iter()
            .filter_map(|(&key, &entry)| {
                is_override_expired(entry.expire_sec, now_mono_sec).then_some(key)
            })
            .collect();

        let mut reaped = 0usize;
        for key in expired {
            ops.delete_override(&key)?;
            self.untrack(&key);
            reaped = reaped.saturating_add(1);
        }

        let next_mask = self.active_mask();
        if reaped > 0 && ops.get_override_mask()? != next_mask {
            ops.set_override_mask(next_mask)?;
        }
        Ok((reaped, next_mask))
    }
}

/// Counts of applied upserts and deletes returned by Stage 0 dataset delta helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaSummary {
    pub applied_upserts: u32,
    pub applied_deletes: u32,
}

/// Abstraction over Stage 0 dataset maps (`IP_TAG_V4_MAP`, `STAGE0_DENY_V4/V6`,
/// `STAGE0_BYPASS_V4/V6`) and `GLOBAL_CFG.l2_flags`.
pub trait DataSetMapOps {
    /// Upserts a non-zero entity tag into `IP_TAG_V4_MAP`.
    ///
    /// # Errors
    /// Returns an error if the map update fails.
    fn upsert_ip_tag_v4(&mut self, ip: &[u8; 4], tag: u32) -> Result<(), String>;

    /// Deletes an IPv4 entry from `IP_TAG_V4_MAP`, returning `true` if it existed.
    ///
    /// # Errors
    /// Returns an error if the map delete fails unexpectedly.
    fn delete_ip_tag_v4(&mut self, ip: &[u8; 4]) -> Result<bool, String>;

    /// Returns the current number of entries in `IP_TAG_V4_MAP`.
    fn ip_tag_v4_len(&self) -> usize;

    /// Returns a snapshot of currently tracked keys in `IP_TAG_V4_MAP`.
    fn ip_tag_v4_keys(&self) -> Vec<[u8; 4]>;

    /// Returns a snapshot of currently tracked keys in `STAGE0_DENY_V4`.
    fn deny_v4_keys(&self) -> Vec<(u8, [u8; 4])>;

    /// Returns a snapshot of currently tracked keys in `STAGE0_DENY_V6`.
    fn deny_v6_keys(&self) -> Vec<(u8, [u8; 16])>;

    /// Returns a snapshot of currently tracked keys in `STAGE0_BYPASS_V4`.
    fn bypass_v4_keys(&self) -> Vec<(u8, [u8; 4])>;

    /// Returns a snapshot of currently tracked keys in `STAGE0_BYPASS_V6`.
    fn bypass_v6_keys(&self) -> Vec<(u8, [u8; 16])>;

    /// Upserts a canonical IPv4 CIDR entry into `STAGE0_DENY_V4`.
    ///
    /// # Errors
    /// Returns an error if the map update fails.
    fn upsert_deny_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<(), String>;

    /// Deletes a canonical IPv4 CIDR entry from `STAGE0_DENY_V4`, returning `true` if it existed.
    ///
    /// # Errors
    /// Returns an error if the map delete fails unexpectedly.
    fn delete_deny_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<bool, String>;

    /// Upserts a canonical IPv6 CIDR entry into `STAGE0_DENY_V6`.
    ///
    /// # Errors
    /// Returns an error if the map update fails.
    fn upsert_deny_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<(), String>;

    /// Deletes a canonical IPv6 CIDR entry from `STAGE0_DENY_V6`, returning `true` if it existed.
    ///
    /// # Errors
    /// Returns an error if the map delete fails unexpectedly.
    fn delete_deny_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<bool, String>;

    /// Upserts a canonical IPv4 CIDR bypass group mask into `STAGE0_BYPASS_V4`.
    ///
    /// # Errors
    /// Returns an error if the map update fails.
    fn upsert_bypass_v4(
        &mut self,
        prefix_len: u8,
        addr: &[u8; 4],
        group_mask: u32,
    ) -> Result<(), String>;

    /// Deletes a canonical IPv4 CIDR entry from `STAGE0_BYPASS_V4`, returning `true` if it existed.
    ///
    /// # Errors
    /// Returns an error if the map delete fails unexpectedly.
    fn delete_bypass_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<bool, String>;

    /// Upserts a canonical IPv6 CIDR bypass group mask into `STAGE0_BYPASS_V6`.
    ///
    /// # Errors
    /// Returns an error if the map update fails.
    fn upsert_bypass_v6(
        &mut self,
        prefix_len: u8,
        addr: &[u8; 16],
        group_mask: u32,
    ) -> Result<(), String>;

    /// Deletes a canonical IPv6 CIDR entry from `STAGE0_BYPASS_V6`, returning `true` if it existed.
    ///
    /// # Errors
    /// Returns an error if the map delete fails unexpectedly.
    fn delete_bypass_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<bool, String>;

    /// Returns the combined number of active entries across Stage 0 bypass maps.
    fn bypass_len(&self) -> usize;

    /// Reads `GLOBAL_CFG.l2_flags`.
    ///
    /// # Errors
    /// Returns an error if reading `GLOBAL_CFG` fails.
    fn get_l2_flags(&self) -> Result<u32, String>;

    /// Writes `GLOBAL_CFG.l2_flags`.
    ///
    /// # Errors
    /// Returns an error if writing `GLOBAL_CFG` fails.
    fn set_l2_flags(&mut self, flags: u32) -> Result<(), String>;
}

fn toggle_l2_flag(ops: &mut impl DataSetMapOps, flag: u32, active: bool) -> Result<(), String> {
    let cur = ops.get_l2_flags()?;
    let next = if active { cur | flag } else { cur & !flag };
    if next != cur {
        ops.set_l2_flags(next)?;
    }
    Ok(())
}

fn execute_delta<O, K, V>(
    ops: &mut O,
    upserts: &[(K, V)],
    deletes: &[K],
    mut upsert: impl FnMut(&mut O, &K, &V) -> Result<(), String>,
    mut delete: impl FnMut(&mut O, &K) -> Result<bool, String>,
) -> Result<DeltaSummary, String> {
    let mut applied_upserts = 0u32;
    for (key, val) in upserts {
        upsert(ops, key, val)?;
        applied_upserts = applied_upserts.saturating_add(1);
    }
    let mut applied_deletes = 0u32;
    for key in deletes {
        if delete(ops, key)? {
            applied_deletes = applied_deletes.saturating_add(1);
        }
    }
    Ok(DeltaSummary {
        applied_upserts,
        applied_deletes,
    })
}

fn execute_replace<O, K: Copy + Eq + std::hash::Hash, V>(
    ops: &mut O,
    existing: Vec<K>,
    upserts: &[(K, V)],
    deletes: &[K],
    mut upsert: impl FnMut(&mut O, &K, &V) -> Result<(), String>,
    mut delete: impl FnMut(&mut O, &K) -> Result<bool, String>,
) -> Result<DeltaSummary, String> {
    let keep: HashSet<K> = upserts.iter().map(|(k, _)| *k).collect();
    let mut applied_upserts = 0u32;
    for (key, val) in upserts {
        upsert(ops, key, val)?;
        applied_upserts = applied_upserts.saturating_add(1);
    }
    let mut seen_deletes = HashSet::new();
    let mut applied_deletes = 0u32;
    for key in existing
        .into_iter()
        .filter(|k| !keep.contains(k))
        .chain(deletes.iter().copied())
    {
        if seen_deletes.insert(key) && delete(ops, &key)? {
            applied_deletes = applied_deletes.saturating_add(1);
        }
    }
    Ok(DeltaSummary {
        applied_upserts,
        applied_deletes,
    })
}

fn validate_ip_tags(upserts: &[([u8; 4], u32)]) -> Result<(), String> {
    for &(ip, tag) in upserts {
        if tag == 0 {
            return Err(format!(
                "ip_tag_v4 tag must be non-zero for {}.{}.{}.{}",
                ip[0], ip[1], ip[2], ip[3]
            ));
        }
    }
    Ok(())
}

fn parse_cidr_list(cidrs: &[&str]) -> Result<Vec<ParsedCidr>, String> {
    cidrs.iter().map(|s| parse_cidr(s)).collect()
}

fn parse_bypass_upserts(upserts: &[(&str, u32)]) -> Result<Vec<(ParsedCidr, u32)>, String> {
    let mut parsed = Vec::with_capacity(upserts.len());
    for &(s, group_mask) in upserts {
        if group_mask == 0 {
            return Err(format!(
                "stage0 bypass group_mask must be non-zero for '{s}'"
            ));
        }
        parsed.push((parse_cidr(s)?, group_mask));
    }
    Ok(parsed)
}

fn existing_cidr_keys(v4: Vec<(u8, [u8; 4])>, v6: Vec<(u8, [u8; 16])>) -> Vec<ParsedCidr> {
    v4.into_iter()
        .map(|(p, a)| ParsedCidr::V4(p, a))
        .chain(v6.into_iter().map(|(p, a)| ParsedCidr::V6(p, a)))
        .collect()
}

/// Applies an all-or-nothing validated delta to `IP_TAG_V4_MAP` and toggles
/// `CFG_FLAG_IP_TAG_ACTIVE` to match non-empty occupancy.
///
/// Upserts are applied before deletes, matching `thunderwall_api::InMemoryControlSink`.
///
/// # Errors
/// Returns an error without mutating any map if any upsert has `tag == 0`, or if a map or
/// `GLOBAL_CFG.l2_flags` operation fails.
pub fn apply_ip_tag_v4_delta(
    ops: &mut impl DataSetMapOps,
    upserts: &[([u8; 4], u32)],
    deletes: &[[u8; 4]],
) -> Result<DeltaSummary, String> {
    validate_ip_tags(upserts)?;
    let summary = execute_delta(
        ops,
        upserts,
        deletes,
        |o, ip, &tag| o.upsert_ip_tag_v4(ip, tag),
        DataSetMapOps::delete_ip_tag_v4,
    )?;
    toggle_l2_flag(ops, CFG_FLAG_IP_TAG_ACTIVE, ops.ip_tag_v4_len() > 0)?;
    Ok(summary)
}

/// Parses and validates all IPv4/IPv6 CIDRs before applying upserts then deletes to
/// `STAGE0_DENY_V4` and `STAGE0_DENY_V6`.
///
/// # Errors
/// Returns an error without mutating any map if any CIDR string is invalid, or if a map
/// operation fails.
pub fn apply_stage0_deny_cidr_delta(
    ops: &mut impl DataSetMapOps,
    upserts: &[&str],
    deletes: &[&str],
) -> Result<DeltaSummary, String> {
    let parsed_upserts: Vec<(ParsedCidr, ())> = parse_cidr_list(upserts)?
        .into_iter()
        .map(|c| (c, ()))
        .collect();
    let parsed_deletes = parse_cidr_list(deletes)?;
    execute_delta(
        ops,
        &parsed_upserts,
        &parsed_deletes,
        |o, cidr, ()| match cidr {
            ParsedCidr::V4(plen, addr) => o.upsert_deny_v4(*plen, addr),
            ParsedCidr::V6(plen, addr) => o.upsert_deny_v6(*plen, addr),
        },
        |o, cidr| match cidr {
            ParsedCidr::V4(plen, addr) => o.delete_deny_v4(*plen, addr),
            ParsedCidr::V6(plen, addr) => o.delete_deny_v6(*plen, addr),
        },
    )
}

/// Parses and validates all IPv4/IPv6 bypass CIDRs and non-zero group masks before applying
/// upserts then deletes to `STAGE0_BYPASS_V4/V6`, toggling `CFG_FLAG_STAGE0_BYPASS_ACTIVE`.
///
/// # Errors
/// Returns an error without mutating any map if any CIDR string is invalid, any `group_mask`
/// is `0`, or if a map or `GLOBAL_CFG.l2_flags` operation fails.
pub fn apply_stage0_bypass_cidr_delta(
    ops: &mut impl DataSetMapOps,
    upserts: &[(&str, u32)],
    deletes: &[&str],
) -> Result<DeltaSummary, String> {
    let parsed_upserts = parse_bypass_upserts(upserts)?;
    let parsed_deletes = parse_cidr_list(deletes)?;
    let summary = execute_delta(
        ops,
        &parsed_upserts,
        &parsed_deletes,
        |o, cidr, &group_mask| match cidr {
            ParsedCidr::V4(plen, addr) => o.upsert_bypass_v4(*plen, addr, group_mask),
            ParsedCidr::V6(plen, addr) => o.upsert_bypass_v6(*plen, addr, group_mask),
        },
        |o, cidr| match cidr {
            ParsedCidr::V4(plen, addr) => o.delete_bypass_v4(*plen, addr),
            ParsedCidr::V6(plen, addr) => o.delete_bypass_v6(*plen, addr),
        },
    )?;
    toggle_l2_flag(ops, CFG_FLAG_STAGE0_BYPASS_ACTIVE, ops.bypass_len() > 0)?;
    Ok(summary)
}

/// Replaces `IP_TAG_V4_MAP` with zero blind spot: validates all inputs first, upserts every new
/// entry before pruning stale keys (and any explicit `deletes`), then updates
/// `CFG_FLAG_IP_TAG_ACTIVE`.
///
/// # Errors
/// Returns an error without mutating any map if any upsert has `tag == 0`, or if a map or
/// `GLOBAL_CFG.l2_flags` operation fails.
pub fn apply_ip_tag_v4_replace(
    ops: &mut impl DataSetMapOps,
    upserts: &[([u8; 4], u32)],
    deletes: &[[u8; 4]],
) -> Result<DeltaSummary, String> {
    validate_ip_tags(upserts)?;
    let existing = ops.ip_tag_v4_keys();
    let summary = execute_replace(
        ops,
        existing,
        upserts,
        deletes,
        |o, ip, &tag| o.upsert_ip_tag_v4(ip, tag),
        DataSetMapOps::delete_ip_tag_v4,
    )?;
    toggle_l2_flag(ops, CFG_FLAG_IP_TAG_ACTIVE, ops.ip_tag_v4_len() > 0)?;
    Ok(summary)
}

/// Replaces `STAGE0_DENY_V4` and `STAGE0_DENY_V6` with zero blind spot: validates all CIDRs
/// first, upserts every new entry before pruning stale keys and explicit `deletes`.
///
/// # Errors
/// Returns an error without mutating any map if any CIDR string is invalid, or if a map
/// operation fails.
pub fn apply_stage0_deny_cidr_replace(
    ops: &mut impl DataSetMapOps,
    upserts: &[&str],
    deletes: &[&str],
) -> Result<DeltaSummary, String> {
    let parsed_upserts: Vec<(ParsedCidr, ())> = parse_cidr_list(upserts)?
        .into_iter()
        .map(|c| (c, ()))
        .collect();
    let parsed_deletes = parse_cidr_list(deletes)?;
    let existing = existing_cidr_keys(ops.deny_v4_keys(), ops.deny_v6_keys());
    execute_replace(
        ops,
        existing,
        &parsed_upserts,
        &parsed_deletes,
        |o, cidr, ()| match cidr {
            ParsedCidr::V4(plen, addr) => o.upsert_deny_v4(*plen, addr),
            ParsedCidr::V6(plen, addr) => o.upsert_deny_v6(*plen, addr),
        },
        |o, cidr| match cidr {
            ParsedCidr::V4(plen, addr) => o.delete_deny_v4(*plen, addr),
            ParsedCidr::V6(plen, addr) => o.delete_deny_v6(*plen, addr),
        },
    )
}

/// Replaces `STAGE0_BYPASS_V4` and `STAGE0_BYPASS_V6` with zero blind spot: validates all CIDRs
/// and non-zero group masks first, upserts every new entry before pruning stale keys and explicit
/// `deletes`, then toggles `CFG_FLAG_STAGE0_BYPASS_ACTIVE`.
///
/// # Errors
/// Returns an error without mutating any map if any CIDR string is invalid, any `group_mask`
/// is `0`, or if a map or `GLOBAL_CFG.l2_flags` operation fails.
pub fn apply_stage0_bypass_cidr_replace(
    ops: &mut impl DataSetMapOps,
    upserts: &[(&str, u32)],
    deletes: &[&str],
) -> Result<DeltaSummary, String> {
    let parsed_upserts = parse_bypass_upserts(upserts)?;
    let parsed_deletes = parse_cidr_list(deletes)?;
    let existing = existing_cidr_keys(ops.bypass_v4_keys(), ops.bypass_v6_keys());
    let summary = execute_replace(
        ops,
        existing,
        &parsed_upserts,
        &parsed_deletes,
        |o, cidr, &group_mask| match cidr {
            ParsedCidr::V4(plen, addr) => o.upsert_bypass_v4(*plen, addr, group_mask),
            ParsedCidr::V6(plen, addr) => o.upsert_bypass_v6(*plen, addr, group_mask),
        },
        |o, cidr| match cidr {
            ParsedCidr::V4(plen, addr) => o.delete_bypass_v4(*plen, addr),
            ParsedCidr::V6(plen, addr) => o.delete_bypass_v6(*plen, addr),
        },
    )?;
    toggle_l2_flag(ops, CFG_FLAG_STAGE0_BYPASS_ACTIVE, ops.bypass_len() > 0)?;
    Ok(summary)
}

/// [`EvictMapOps`] adapter over live `aya` `ALLOW_FLOW_MAP` and `BLOCK_FLOW_MAP` handles.
///
/// Snapshots `ALLOW_FLOW_MAP` entries when `cursor == 0` so multi-batch eviction scans avoid
/// re-visiting keys shifted by concurrent deletes.
///
/// # Concurrency Note
///
/// [`EvictMapOps::block_and_delete_if_gen_matches`] uses an in-kernel `BPF_PROG_TYPE_SYSCALL`
/// helper when supplied via [`Self::with_syscall_prog`]; otherwise it falls back to a
/// best-effort user-space re-read of `ALLOW_FLOW_MAP`, `flow_gen` check, insert into
/// `BLOCK_FLOW_MAP`, and delete from `ALLOW_FLOW_MAP`.
pub struct EbpfEvictOps<'a> {
    allow_map: &'a mut HashMap<MapData, PodKey, PodAllow>,
    block_map: &'a mut HashMap<MapData, PodKey, PodBlock>,
    syscall_prog: Option<&'a crate::syscall_evict::SyscallEvictProg>,
    flow_stats: Option<&'a mut PerCpuHashMap<MapData, PodKey, PodFlowStats>>,
    snapshot: Vec<AllowEntry>,
}

impl fmt::Debug for EbpfEvictOps<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EbpfEvictOps")
            .field("syscall_prog", &self.syscall_prog.is_some())
            .field("snapshot_len", &self.snapshot.len())
            .finish_non_exhaustive()
    }
}

impl<'a> EbpfEvictOps<'a> {
    /// Creates an eviction adapter backed optionally by a loaded `BPF_PROG_TYPE_SYSCALL` helper.
    pub fn new(
        allow_map: &'a mut HashMap<MapData, PodKey, PodAllow>,
        block_map: &'a mut HashMap<MapData, PodKey, PodBlock>,
        syscall_prog: Option<&'a crate::syscall_evict::SyscallEvictProg>,
    ) -> Self {
        Self {
            allow_map,
            block_map,
            syscall_prog,
            flow_stats: None,
            snapshot: Vec::new(),
        }
    }

    /// Attaches `FLOW_STATS_MAP` for best-effort cleanup after each successful eviction.
    #[must_use]
    pub fn with_flow_stats(
        mut self,
        flow_stats: &'a mut PerCpuHashMap<MapData, PodKey, PodFlowStats>,
    ) -> Self {
        self.flow_stats = Some(flow_stats);
        self
    }
}

impl EvictMapOps for EbpfEvictOps<'_> {
    fn scan_allow_batch(&mut self, cursor: u64, out: &mut [AllowEntry]) -> (u64, usize, bool) {
        if cursor == 0 {
            self.snapshot.clear();
            for item in self.allow_map.iter() {
                let Ok((key, val)) = item else {
                    break;
                };
                self.snapshot.push(AllowEntry {
                    key: key.0,
                    val: val.0,
                });
            }
        }

        let start = usize::try_from(cursor)
            .unwrap_or(self.snapshot.len())
            .min(self.snapshot.len());
        let end = start.saturating_add(out.len()).min(self.snapshot.len());
        let count = end - start;
        out[..count].copy_from_slice(&self.snapshot[start..end]);
        let done = end >= self.snapshot.len();
        (end as u64, count, done)
    }

    fn block_and_delete_if_gen_matches(
        &mut self,
        key: &CanonicalFlowKey,
        expected_flow_gen: u32,
        block: &BlockFlowVal,
    ) -> bool {
        if let Some(prog) = self.syscall_prog {
            let evicted = prog.evict_if_gen_matches(key, expected_flow_gen, block);
            if evicted && let Some(stats) = self.flow_stats.as_mut() {
                let _ = stats.remove(&PodKey(*key));
            }
            return evicted;
        }
        let pod_key = PodKey(*key);
        let Ok(current) = self.allow_map.get(&pod_key, 0) else {
            return false;
        };
        if current.0.flow_gen != expected_flow_gen {
            return false;
        }
        if self
            .block_map
            .insert(&pod_key, &PodBlock(*block), 0)
            .is_err()
        {
            return false;
        }
        // If removal fails after block insertion (e.g. concurrent delete), `BLOCK_FLOW_MAP`
        // still takes precedence in L0 while the caller records an ABA skip.
        let removed = self.allow_map.remove(&pod_key).is_ok();
        if removed && let Some(stats) = self.flow_stats.as_mut() {
            let _ = stats.remove(&pod_key);
        }
        removed
    }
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

/// Sums per-CPU counters across `FLOW_STATS_MAP` and enqueues emitted `InterimUpdate` events
/// onto `ring`, returning the count successfully pushed.
pub fn poll_flow_stats_batch(
    stats_map: &PerCpuHashMap<MapData, PodKey, PodFlowStats>,
    tracker: &mut StatsDeltaTracker,
    ring: &DualTelemetryRing,
    key_to_flow_id: impl Fn(&CanonicalFlowKey) -> u64,
    now_sec: u64,
    now_unix_ms: u64,
) -> usize {
    let mut emitted = 0usize;
    for item in stats_map {
        let Ok((pod_key, per_cpu)) = item else {
            break;
        };
        let total = sum_per_cpu_stats(&per_cpu);
        let flow_id = key_to_flow_id(&pod_key.0);
        if record_stats_sample(flow_id, total, tracker, ring, now_sec, now_unix_ms) {
            emitted = emitted.saturating_add(1);
        }
    }
    emitted
}
