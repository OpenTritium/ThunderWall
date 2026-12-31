//! TTL-bounded emergency L0 override tracking and priority-checked mutation helpers.

use std::collections::HashMap as StdHashMap;

use thunderwall_common::{
    BlockFlowVal, OVERRIDE_FLAG_BYPASS, OVERRIDE_MASK_CIDR, OVERRIDE_MASK_FLOW, OVERRIDE_MASK_IPV4,
    OVERRIDE_MASK_IPV6,
};

use super::{CanonicalOverrideKey, OVERRIDE_REASON_CONTROL, OverrideTargetSpec};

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
