//! Stage 0 dataset map delta/replace helpers and live `aya` [`EvictMapOps`] adapter.

use std::collections::HashSet;
use std::fmt;
use std::num::NonZeroU32;

use aya::maps::{HashMap, MapData, PerCpuHashMap};
use thunderwall_common::{
    BlockFlowVal, CFG_FLAG_IP_TAG_ACTIVE, CFG_FLAG_STAGE0_BYPASS_ACTIVE, CanonicalFlowKey, IpCidr,
    Ipv4Cidr, Ipv6Cidr,
};
use thunderwall_engine::{AllowEntry, EvictMapOps};

use super::{PodAllow, PodBlock, PodFlowStats, PodKey};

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

fn parse_cidr_list(cidrs: &[&str]) -> Result<Vec<IpCidr>, String> {
    cidrs
        .iter()
        .map(|s| IpCidr::parse(s).map_err(|err| format!("invalid CIDR '{s}': {err}")))
        .collect()
}

fn parse_bypass_upserts(upserts: &[(&str, u32)]) -> Result<Vec<(IpCidr, NonZeroU32)>, String> {
    let mut parsed = Vec::with_capacity(upserts.len());
    for &(s, group_mask) in upserts {
        let mask = NonZeroU32::new(group_mask)
            .ok_or_else(|| format!("stage0 bypass group_mask must be non-zero for '{s}'"))?;
        let cidr = IpCidr::parse(s).map_err(|err| format!("invalid CIDR '{s}': {err}"))?;
        parsed.push((cidr, mask));
    }
    Ok(parsed)
}

fn existing_cidr_keys(v4: Vec<(u8, [u8; 4])>, v6: Vec<(u8, [u8; 16])>) -> Vec<IpCidr> {
    v4.into_iter()
        .filter_map(|(p, a)| Ipv4Cidr::new(a, p).ok().map(IpCidr::V4))
        .chain(
            v6.into_iter()
                .filter_map(|(p, a)| Ipv6Cidr::new(a, p).ok().map(IpCidr::V6)),
        )
        .collect()
}

fn apply_deny_delta(
    ops: &mut impl DataSetMapOps,
    upserts: &[(IpCidr, ())],
    deletes: &[IpCidr],
) -> Result<DeltaSummary, String> {
    execute_delta(
        ops,
        upserts,
        deletes,
        |o, cidr, ()| match *cidr {
            IpCidr::V4(c) => o.upsert_deny_v4(c.prefix_len(), &c.octets()),
            IpCidr::V6(c) => o.upsert_deny_v6(c.prefix_len(), &c.octets()),
        },
        |o, cidr| match *cidr {
            IpCidr::V4(c) => o.delete_deny_v4(c.prefix_len(), &c.octets()),
            IpCidr::V6(c) => o.delete_deny_v6(c.prefix_len(), &c.octets()),
        },
    )
}

fn apply_deny_replace(
    ops: &mut impl DataSetMapOps,
    upserts: &[(IpCidr, ())],
    deletes: &[IpCidr],
) -> Result<DeltaSummary, String> {
    let existing = existing_cidr_keys(ops.deny_v4_keys(), ops.deny_v6_keys());
    execute_replace(
        ops,
        existing,
        upserts,
        deletes,
        |o, cidr, ()| match *cidr {
            IpCidr::V4(c) => o.upsert_deny_v4(c.prefix_len(), &c.octets()),
            IpCidr::V6(c) => o.upsert_deny_v6(c.prefix_len(), &c.octets()),
        },
        |o, cidr| match *cidr {
            IpCidr::V4(c) => o.delete_deny_v4(c.prefix_len(), &c.octets()),
            IpCidr::V6(c) => o.delete_deny_v6(c.prefix_len(), &c.octets()),
        },
    )
}

fn collect_deny_upserts(v4: &[Ipv4Cidr], v6: &[Ipv6Cidr]) -> Vec<(IpCidr, ())> {
    v4.iter()
        .copied()
        .map(|c| (IpCidr::V4(c), ()))
        .chain(v6.iter().copied().map(|c| (IpCidr::V6(c), ())))
        .collect()
}

fn collect_deny_deletes(v4: &[Ipv4Cidr], v6: &[Ipv6Cidr]) -> Vec<IpCidr> {
    v4.iter()
        .copied()
        .map(IpCidr::V4)
        .chain(v6.iter().copied().map(IpCidr::V6))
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

/// Applies pre-parsed IPv4/IPv6 CIDR upserts then deletes to `STAGE0_DENY_V4` and `STAGE0_DENY_V6`.
///
/// # Errors
/// Returns an error if a map operation fails.
pub fn apply_stage0_deny_parsed_delta(
    ops: &mut impl DataSetMapOps,
    upserts_v4: &[Ipv4Cidr],
    upserts_v6: &[Ipv6Cidr],
    deletes_v4: &[Ipv4Cidr],
    deletes_v6: &[Ipv6Cidr],
) -> Result<DeltaSummary, String> {
    let upserts = collect_deny_upserts(upserts_v4, upserts_v6);
    let deletes = collect_deny_deletes(deletes_v4, deletes_v6);
    apply_deny_delta(ops, &upserts, &deletes)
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
    let parsed_upserts: Vec<(IpCidr, ())> = parse_cidr_list(upserts)?
        .into_iter()
        .map(|c| (c, ()))
        .collect();
    let parsed_deletes = parse_cidr_list(deletes)?;
    apply_deny_delta(ops, &parsed_upserts, &parsed_deletes)
}

/// Applies pre-parsed IPv4/IPv6 bypass CIDRs and non-zero group masks to `STAGE0_BYPASS_V4/V6`,
/// toggling `CFG_FLAG_STAGE0_BYPASS_ACTIVE`.
///
/// # Errors
/// Returns an error if a map or `GLOBAL_CFG.l2_flags` operation fails.
pub fn apply_stage0_bypass_parsed_delta(
    ops: &mut impl DataSetMapOps,
    upserts: &[(IpCidr, NonZeroU32)],
    deletes: &[IpCidr],
) -> Result<DeltaSummary, String> {
    let summary = execute_delta(
        ops,
        upserts,
        deletes,
        |o, cidr, &group_mask| match *cidr {
            IpCidr::V4(c) => o.upsert_bypass_v4(c.prefix_len(), &c.octets(), group_mask.get()),
            IpCidr::V6(c) => o.upsert_bypass_v6(c.prefix_len(), &c.octets(), group_mask.get()),
        },
        |o, cidr| match *cidr {
            IpCidr::V4(c) => o.delete_bypass_v4(c.prefix_len(), &c.octets()),
            IpCidr::V6(c) => o.delete_bypass_v6(c.prefix_len(), &c.octets()),
        },
    )?;
    toggle_l2_flag(ops, CFG_FLAG_STAGE0_BYPASS_ACTIVE, ops.bypass_len() > 0)?;
    Ok(summary)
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
    apply_stage0_bypass_parsed_delta(ops, &parsed_upserts, &parsed_deletes)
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

/// Replaces `STAGE0_DENY_V4` and `STAGE0_DENY_V6` from pre-parsed CIDRs with zero blind spot:
/// upserts every new entry before pruning stale keys and explicit `deletes`.
///
/// # Errors
/// Returns an error if a map operation fails.
pub fn apply_stage0_deny_parsed_replace(
    ops: &mut impl DataSetMapOps,
    upserts_v4: &[Ipv4Cidr],
    upserts_v6: &[Ipv6Cidr],
    deletes_v4: &[Ipv4Cidr],
    deletes_v6: &[Ipv6Cidr],
) -> Result<DeltaSummary, String> {
    let upserts = collect_deny_upserts(upserts_v4, upserts_v6);
    let deletes = collect_deny_deletes(deletes_v4, deletes_v6);
    apply_deny_replace(ops, &upserts, &deletes)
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
    let parsed_upserts: Vec<(IpCidr, ())> = parse_cidr_list(upserts)?
        .into_iter()
        .map(|c| (c, ()))
        .collect();
    let parsed_deletes = parse_cidr_list(deletes)?;
    apply_deny_replace(ops, &parsed_upserts, &parsed_deletes)
}

/// Replaces `STAGE0_BYPASS_V4` and `STAGE0_BYPASS_V6` from pre-parsed CIDRs and non-zero group
/// masks with zero blind spot, then toggles `CFG_FLAG_STAGE0_BYPASS_ACTIVE`.
///
/// # Errors
/// Returns an error if a map or `GLOBAL_CFG.l2_flags` operation fails.
pub fn apply_stage0_bypass_parsed_replace(
    ops: &mut impl DataSetMapOps,
    upserts: &[(IpCidr, NonZeroU32)],
    deletes: &[IpCidr],
) -> Result<DeltaSummary, String> {
    let existing = existing_cidr_keys(ops.bypass_v4_keys(), ops.bypass_v6_keys());
    let summary = execute_replace(
        ops,
        existing,
        upserts,
        deletes,
        |o, cidr, &group_mask| match *cidr {
            IpCidr::V4(c) => o.upsert_bypass_v4(c.prefix_len(), &c.octets(), group_mask.get()),
            IpCidr::V6(c) => o.upsert_bypass_v6(c.prefix_len(), &c.octets(), group_mask.get()),
        },
        |o, cidr| match *cidr {
            IpCidr::V4(c) => o.delete_bypass_v4(c.prefix_len(), &c.octets()),
            IpCidr::V6(c) => o.delete_bypass_v6(c.prefix_len(), &c.octets()),
        },
    )?;
    toggle_l2_flag(ops, CFG_FLAG_STAGE0_BYPASS_ACTIVE, ops.bypass_len() > 0)?;
    Ok(summary)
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
    apply_stage0_bypass_parsed_replace(ops, &parsed_upserts, &parsed_deletes)
}

/// [`EvictMapOps`] adapter over live `aya` `ALLOW_FLOW_MAP` and `BLOCK_FLOW_MAP` handles.
///
/// Snapshots `ALLOW_FLOW_MAP` entries when `cursor == 0` so multi-batch eviction scans avoid
/// re-visiting keys shifted by concurrent deletes.
///
/// # Concurrency Note
///
/// [`EvictMapOps::block_and_delete_if_gen_matches`] uses an in-kernel `BPF_PROG_TYPE_SYSCALL`
/// helper when supplied via [`Self::new`]; otherwise it falls back to a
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
