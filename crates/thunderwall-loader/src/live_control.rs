//! Live control-plane and telemetry wiring for `thunderwall-loader`.
//!
//! Keeps all mutable eBPF map handles (`GLOBAL_CFG`, `OVERRIDE_*`, `IP_TAG_V4_MAP`,
//! `STAGE0_DENY_*`, `STAGE0_BYPASS_*`, `ALLOW_FLOW_MAP`, `BLOCK_FLOW_MAP`) and
//! `InspectionPipeline` owned strictly by the single L1 thread, eliminating concurrent
//! map-eviction races against L1 packet processing while keeping Core 0 RPC serving
//! (`--features rpc`) responsive on its own Tokio runtime thread.

use std::collections::HashSet;
#[cfg(feature = "rpc")]
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "rpc")]
use std::sync::mpsc;
use std::time::Duration;
#[cfg(feature = "rpc")]
use std::time::{SystemTime, UNIX_EPOCH};

use aya::Ebpf;
use aya::maps::PerCpuHashMap;
use aya::maps::lpm_trie::Key as LpmKey;
use aya::maps::{Array, HashMap, LpmTrie, MapData, MapError};
#[cfg(feature = "rpc")]
use thunderwall_api::{
    Action as ApiAction, DualTelemetryRing, FlowEventKind, FlowEventRecord, StatsDeltaTracker,
    TelemetryFlowKey,
};
use thunderwall_common::BlockFlowVal;
#[cfg(feature = "rpc")]
use thunderwall_common::CanonicalFlowKey;
use thunderwall_engine::run_eviction_scan_with_datasets;
#[cfg(feature = "rpc")]
use thunderwall_engine::run_stage0_dataset_eviction_scan;
#[cfg(feature = "rpc")]
use thunderwall_engine::{FlowDecision, FlowOffload};
#[cfg(feature = "rpc")]
use thunderwall_policy::{LiveDataSetKind, RuleMode, save_datasets_lkg_atomic};
use thunderwall_policy::{
    LiveDataSetStore, PolicySnapshot, RuleAction, WILDCARD_RULE_WARN_THRESHOLD, save_lkg_atomic,
};
#[cfg(feature = "rpc")]
use thunderwall_rpc::{HookError, PatchHookResult};

#[cfg(feature = "rpc")]
use crate::control_bridge::OverrideError;
use crate::control_bridge::{
    CanonicalOverrideKey, DataSetMapOps, EbpfEvictOps, OverrideOps, OverrideTargetSpec,
    OverrideTracker, PodAllow, PodBlock, PodFlowStats, PodGlobalCfg, PodKey, apply_ip_tag_v4_delta,
    apply_stage0_deny_cidr_delta,
};
#[cfg(feature = "rpc")]
use crate::control_bridge::{
    apply_ip_tag_v4_replace, apply_stage0_bypass_cidr_delta, apply_stage0_bypass_cidr_replace,
    apply_stage0_deny_cidr_replace, parse_cidr, poll_flow_stats_batch,
};
use crate::file_reload::FileReloadEvent;
#[cfg(feature = "rpc")]
use crate::rpc_runtime::{ControlCmd, DataSetPatchKind};
use crate::syscall_evict::SyscallEvictProg;
use crate::worker::{self, WorkerHandle};

const EVICT_BATCH_SIZE: usize = 64;
const WORKER_ACK_TIMEOUT: Duration = Duration::from_secs(2);

fn is_enoent(err: &MapError) -> bool {
    matches!(
        err,
        MapError::SyscallError(syscall) if syscall.io_error.raw_os_error() == Some(libc::ENOENT)
    )
}

fn map_err_string(ctx: &str, err: &MapError) -> String {
    format!("{ctx}: {err}")
}

/// Deterministic 64-bit FNV-1a flow identifier derived from a canonical 5-tuple key.
#[cfg(feature = "rpc")]
pub fn flow_key_to_id(key: &CanonicalFlowKey) -> u64 {
    let mut hash = thunderwall_common::FNV1A_64_OFFSET;
    hash = thunderwall_common::fnv1a_64_update(hash, &key.ep0_ip);
    hash = thunderwall_common::fnv1a_64_update(hash, &key.ep1_ip);
    hash = thunderwall_common::fnv1a_64_update(hash, &key.ep0_port.to_be_bytes());
    hash = thunderwall_common::fnv1a_64_update(hash, &key.ep1_port.to_be_bytes());
    hash = thunderwall_common::fnv1a_64_update(hash, &key.vlan_id.to_be_bytes());
    thunderwall_common::fnv1a_64_update(hash, &[key.ip_proto, key.ip_version])
}

/// Returns current wall-clock time in Unix epoch milliseconds.
#[cfg(feature = "rpc")]
pub fn now_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

#[cfg(feature = "rpc")]
fn page_size_bytes() -> u64 {
    static PAGE_SIZE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is read-only and has no preconditions.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        u64::try_from(size).ok().filter(|&v| v > 0).unwrap_or(4096)
    })
}

/// Reads process resident set size (RSS) from `/proc/self/statm`, returning `0` if unavailable.
#[cfg(feature = "rpc")]
pub fn read_rss_bytes() -> u64 {
    let Ok(contents) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let Some(resident_pages) = contents.split_whitespace().nth(1) else {
        return 0;
    };
    let Ok(pages) = resident_pages.parse::<u64>() else {
        return 0;
    };
    pages.saturating_mul(page_size_bytes())
}

/// Formats policy diagnostic warnings for wildcard L3/L4 rule explosions and shadowed rules.
pub fn policy_diagnostic_warnings(snapshot: &PolicySnapshot) -> Vec<String> {
    let mut warnings = Vec::new();
    let wildcards = snapshot.wildcard_l3_l4_rule_count();
    if wildcards > WILDCARD_RULE_WARN_THRESHOLD {
        warnings.push(format!(
            "WARN POLICY_WILDCARD count={wildcards} threshold={WILDCARD_RULE_WARN_THRESHOLD}"
        ));
    }
    let shadowed = snapshot.find_shadowed_rules();
    if !shadowed.is_empty() {
        let ids: Vec<&str> = shadowed
            .iter()
            .take(8)
            .map(|item| item.rule_id.as_str())
            .collect();
        warnings.push(format!(
            "WARN POLICY_SHADOWED count={} rules={}",
            shadowed.len(),
            ids.join(",")
        ));
    }
    warnings
}

/// Logs policy diagnostic warnings (wildcard count and shadowed rules) via `tracing`.
pub fn warn_policy_diagnostics(snapshot: &PolicySnapshot) {
    for warning in policy_diagnostic_warnings(snapshot) {
        tracing::warn!("{warning}");
    }
}

/// Emits a compact `FlowEventKind::Verdict` event onto `ring` without blocking L1.
#[cfg(feature = "rpc")]
pub fn emit_decision_verdict(ring: &DualTelemetryRing, decision: &FlowDecision) {
    let action = if decision.mode == RuleMode::Shadow {
        ApiAction::ShadowLog
    } else {
        match decision.action {
            RuleAction::Allow => ApiAction::Allow,
            RuleAction::Drop => ApiAction::Drop,
            RuleAction::ShadowLog => ApiAction::ShadowLog,
        }
    };
    let (src_ip, dst_ip, src_port, dst_port) = decision.directional_endpoints();
    let key = TelemetryFlowKey {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        vlan_id: decision.flow_key.vlan_id,
        ip_proto: decision.flow_key.ip_proto,
        ip_version: decision.flow_key.ip_version,
    };
    let evt = FlowEventRecord {
        flow_id: flow_key_to_id(&decision.flow_key),
        timestamp_unix_ms: now_unix_ms(),
        kind: FlowEventKind::Verdict {
            key: Some(key),
            action,
            rule_id: decision.matched_rule_id.map_or(0, |id| id as u32),
            app_proto_id: decision.app_proto_id,
            sni_hash: decision.sni_hash,
            etld1_hash: if decision.dns_etld1_hash != 0 {
                decision.dns_etld1_hash
            } else {
                decision.etld1_hash
            },
            dns_qname_hash: decision.dns_qname_hash,
            ja4_hash: decision.ja4_hash,
            tls_has_ech: decision.tls_has_ech,
            dns_valid_proto: decision.dns_valid_proto,
            dns_qtype: decision.dns_qtype,
            dns_label_max_len: decision.dns_label_max_len,
            dns_rcode: decision.dns_rcode,
            fet_yes: decision.fet_yes,
            evasion_confidence: 0.0,
            evasion_signals: decision.evasion_signals,
        },
    };
    if action == ApiAction::Allow && decision.evasion_signals == 0 {
        let _ = ring.push_low(evt);
    } else {
        let _ = ring.push_high(evt);
    }
}

/// Emits a compact `FlowEventKind::Verdict` event for an offloaded decision onto `ring`.
#[cfg(feature = "rpc")]
pub fn emit_offload_verdict(ring: &DualTelemetryRing, off: &FlowOffload) {
    emit_decision_verdict(ring, &off.decision);
}

/// Owned handles to Stage 0, override, and per-CPU stats eBPF maps driven on the L1 thread.
pub struct LiveControlMaps {
    global_cfg: Array<MapData, PodGlobalCfg>,
    override_flow: HashMap<MapData, PodKey, PodBlock>,
    override_ipv4: HashMap<MapData, [u8; 4], PodBlock>,
    override_ipv6: HashMap<MapData, [u8; 16], PodBlock>,
    override_cidr_v4: LpmTrie<MapData, [u8; 4], PodBlock>,
    override_cidr_v6: LpmTrie<MapData, [u8; 16], PodBlock>,
    ip_tag_v4: HashMap<MapData, [u8; 4], u32>,
    deny_v4: LpmTrie<MapData, [u8; 4], u32>,
    deny_v6: LpmTrie<MapData, [u8; 16], u32>,
    bypass_v4: LpmTrie<MapData, [u8; 4], u32>,
    bypass_v6: LpmTrie<MapData, [u8; 16], u32>,
    flow_stats: PerCpuHashMap<MapData, PodKey, PodFlowStats>,
    ip_tag_v4_keys: HashSet<[u8; 4]>,
    deny_v4_keys: HashSet<(u8, [u8; 4])>,
    deny_v6_keys: HashSet<(u8, [u8; 16])>,
    bypass_v4_keys: HashSet<(u8, [u8; 4])>,
    bypass_v6_keys: HashSet<(u8, [u8; 16])>,
}

impl std::fmt::Debug for LiveControlMaps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveControlMaps")
            .field("ip_tag_v4_keys", &self.ip_tag_v4_keys.len())
            .field("deny_v4_keys", &self.deny_v4_keys.len())
            .field("deny_v6_keys", &self.deny_v6_keys.len())
            .field("bypass_v4_keys", &self.bypass_v4_keys.len())
            .field("bypass_v6_keys", &self.bypass_v6_keys.len())
            .finish_non_exhaustive()
    }
}

impl LiveControlMaps {
    /// Takes ownership of all control-plane and stats maps from `bpf` after CLI pre-population
    /// and rehydrates key sets from any reused pinned kernel maps.
    ///
    /// # Errors
    /// Returns an error if any required map is missing, has an unexpected map type, or cannot be
    /// iterated for rehydration.
    pub fn take_from(bpf: &mut Ebpf) -> Result<Self, Box<dyn std::error::Error>> {
        let ip_tag_v4: HashMap<MapData, [u8; 4], u32> =
            HashMap::try_from(crate::map_pin::take_required_map(bpf, "IP_TAG_V4_MAP")?)?;
        let deny_v4: LpmTrie<MapData, [u8; 4], u32> =
            LpmTrie::try_from(crate::map_pin::take_required_map(bpf, "STAGE0_DENY_V4")?)?;
        let deny_v6: LpmTrie<MapData, [u8; 16], u32> =
            LpmTrie::try_from(crate::map_pin::take_required_map(bpf, "STAGE0_DENY_V6")?)?;
        let bypass_v4: LpmTrie<MapData, [u8; 4], u32> =
            LpmTrie::try_from(crate::map_pin::take_required_map(bpf, "STAGE0_BYPASS_V4")?)?;
        let bypass_v6: LpmTrie<MapData, [u8; 16], u32> =
            LpmTrie::try_from(crate::map_pin::take_required_map(bpf, "STAGE0_BYPASS_V6")?)?;

        let mut ip_tag_v4_keys = HashSet::new();
        for key in ip_tag_v4.keys() {
            ip_tag_v4_keys.insert(key?);
        }
        let mut deny_v4_keys = HashSet::new();
        for key in deny_v4.keys() {
            let k = key?;
            deny_v4_keys.insert((u8::try_from(k.prefix_len())?, k.data()));
        }
        let mut deny_v6_keys = HashSet::new();
        for key in deny_v6.keys() {
            let k = key?;
            deny_v6_keys.insert((u8::try_from(k.prefix_len())?, k.data()));
        }
        let mut bypass_v4_keys = HashSet::new();
        for key in bypass_v4.keys() {
            let k = key?;
            bypass_v4_keys.insert((u8::try_from(k.prefix_len())?, k.data()));
        }
        let mut bypass_v6_keys = HashSet::new();
        for key in bypass_v6.keys() {
            let k = key?;
            bypass_v6_keys.insert((u8::try_from(k.prefix_len())?, k.data()));
        }

        Ok(Self {
            global_cfg: Array::try_from(crate::map_pin::take_required_map(bpf, "GLOBAL_CFG")?)?,
            override_flow: HashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                "OVERRIDE_FLOW_MAP",
            )?)?,
            override_ipv4: HashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                "OVERRIDE_IPV4_MAP",
            )?)?,
            override_ipv6: HashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                "OVERRIDE_IPV6_MAP",
            )?)?,
            override_cidr_v4: LpmTrie::try_from(crate::map_pin::take_required_map(
                bpf,
                "OVERRIDE_CIDR_V4",
            )?)?,
            override_cidr_v6: LpmTrie::try_from(crate::map_pin::take_required_map(
                bpf,
                "OVERRIDE_CIDR_V6",
            )?)?,
            ip_tag_v4,
            deny_v4,
            deny_v6,
            bypass_v4,
            bypass_v6,
            flow_stats: PerCpuHashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                "FLOW_STATS_MAP",
            )?)?,
            ip_tag_v4_keys,
            deny_v4_keys,
            deny_v6_keys,
            bypass_v4_keys,
            bypass_v6_keys,
        })
    }

    /// Returns `true` when `IP_TAG_V4_MAP` currently holds at least one entry.
    pub fn has_ip_tag_v4(&self) -> bool {
        !self.ip_tag_v4_keys.is_empty()
    }

    /// Returns `true` when `STAGE0_BYPASS_V4` or `STAGE0_BYPASS_V6` holds at least one entry.
    pub fn has_bypass_cidrs(&self) -> bool {
        !(self.bypass_v4_keys.is_empty() && self.bypass_v6_keys.is_empty())
    }

    /// Populates `tracker` from all existing `OVERRIDE_*` kernel map entries.
    ///
    /// # Errors
    /// Returns an error if iterating any override map fails or a kernel prefix length exceeds `u8`.
    pub fn rehydrate_overrides(&self, tracker: &mut OverrideTracker) -> Result<usize, String> {
        let mut count = 0usize;
        for item in &self.override_flow {
            let (key, val) = item.map_err(|e| map_err_string("iter OVERRIDE_FLOW_MAP", &e))?;
            tracker.seed_existing(OverrideTargetSpec::Flow(key.0), val.0.expire_sec);
            count += 1;
        }
        for item in &self.override_ipv4 {
            let (ip, val) = item.map_err(|e| map_err_string("iter OVERRIDE_IPV4_MAP", &e))?;
            tracker.seed_existing(OverrideTargetSpec::Ipv4(ip), val.0.expire_sec);
            count += 1;
        }
        for item in &self.override_ipv6 {
            let (ip, val) = item.map_err(|e| map_err_string("iter OVERRIDE_IPV6_MAP", &e))?;
            tracker.seed_existing(OverrideTargetSpec::Ipv6(ip), val.0.expire_sec);
            count += 1;
        }
        for item in &self.override_cidr_v4 {
            let (key, val) = item.map_err(|e| map_err_string("iter OVERRIDE_CIDR_V4", &e))?;
            let prefix_len = u8::try_from(key.prefix_len())
                .map_err(|_| format!("invalid OVERRIDE_CIDR_V4 prefix_len {}", key.prefix_len()))?;
            tracker.seed_existing(
                OverrideTargetSpec::CidrV4 {
                    prefix_len,
                    addr: key.data(),
                },
                val.0.expire_sec,
            );
            count += 1;
        }
        for item in &self.override_cidr_v6 {
            let (key, val) = item.map_err(|e| map_err_string("iter OVERRIDE_CIDR_V6", &e))?;
            let prefix_len = u8::try_from(key.prefix_len())
                .map_err(|_| format!("invalid OVERRIDE_CIDR_V6 prefix_len {}", key.prefix_len()))?;
            tracker.seed_existing(
                OverrideTargetSpec::CidrV6 {
                    prefix_len,
                    addr: key.data(),
                },
                val.0.expire_sec,
            );
            count += 1;
        }
        Ok(count)
    }

    /// Writes a merged `GLOBAL_CFG[0]` value after hot-restart rehydration.
    ///
    /// # Errors
    /// Returns an error if updating `GLOBAL_CFG` fails.
    pub fn write_merged_global_cfg(&mut self, cfg: &PodGlobalCfg) -> Result<(), String> {
        self.write_global_cfg(cfg)
    }

    fn read_global_cfg(&self) -> Result<PodGlobalCfg, String> {
        self.global_cfg
            .get(&0, 0)
            .map_err(|e| map_err_string("read GLOBAL_CFG", &e))
    }

    fn write_global_cfg(&mut self, cfg: &PodGlobalCfg) -> Result<(), String> {
        self.global_cfg
            .set(0, cfg, 0)
            .map_err(|e| map_err_string("write GLOBAL_CFG", &e))
    }

    /// Scans `FLOW_STATS_MAP` and enqueues any emitted `InterimUpdate` events onto `ring`.
    #[cfg(feature = "rpc")]
    pub fn poll_stats(
        &self,
        tracker: &mut StatsDeltaTracker,
        ring: &DualTelemetryRing,
        now_sec: u32,
    ) -> usize {
        poll_flow_stats_batch(
            &self.flow_stats,
            tracker,
            ring,
            flow_key_to_id,
            u64::from(now_sec),
            now_unix_ms(),
        )
    }
}

fn remove_or_enoent(res: Result<(), MapError>, ctx: &str) -> Result<bool, String> {
    match res {
        Ok(()) => Ok(true),
        Err(ref e) if is_enoent(e) => Ok(false),
        Err(e) => Err(map_err_string(ctx, &e)),
    }
}

fn remove_lpm_tracked<K: aya::Pod + Copy + Eq + std::hash::Hash, V: aya::Pod>(
    map: &mut LpmTrie<MapData, K, V>,
    keys: &mut HashSet<(u8, K)>,
    prefix_len: u8,
    addr: &K,
    ctx: &str,
) -> Result<bool, String> {
    let removed = remove_or_enoent(map.remove(&LpmKey::new(u32::from(prefix_len), *addr)), ctx)?;
    keys.remove(&(prefix_len, *addr));
    Ok(removed)
}

impl OverrideOps for LiveControlMaps {
    fn put_override(
        &mut self,
        key: &CanonicalOverrideKey,
        val: &BlockFlowVal,
    ) -> Result<(), String> {
        let pod_val = PodBlock(*val);
        match *key {
            CanonicalOverrideKey::Flow(k) => self
                .override_flow
                .insert(&PodKey(k), &pod_val, 0)
                .map_err(|e| map_err_string("insert OVERRIDE_FLOW_MAP", &e)),
            CanonicalOverrideKey::Ipv4(ip) => self
                .override_ipv4
                .insert(&ip, &pod_val, 0)
                .map_err(|e| map_err_string("insert OVERRIDE_IPV4_MAP", &e)),
            CanonicalOverrideKey::Ipv6(ip) => self
                .override_ipv6
                .insert(&ip, &pod_val, 0)
                .map_err(|e| map_err_string("insert OVERRIDE_IPV6_MAP", &e)),
            CanonicalOverrideKey::CidrV4 { prefix_len, addr } => self
                .override_cidr_v4
                .insert(&LpmKey::new(u32::from(prefix_len), addr), &pod_val, 0)
                .map_err(|e| map_err_string("insert OVERRIDE_CIDR_V4", &e)),
            CanonicalOverrideKey::CidrV6 { prefix_len, addr } => self
                .override_cidr_v6
                .insert(&LpmKey::new(u32::from(prefix_len), addr), &pod_val, 0)
                .map_err(|e| map_err_string("insert OVERRIDE_CIDR_V6", &e)),
        }
    }

    fn delete_override(&mut self, key: &CanonicalOverrideKey) -> Result<bool, String> {
        match *key {
            CanonicalOverrideKey::Flow(k) => remove_or_enoent(
                self.override_flow.remove(&PodKey(k)),
                "remove OVERRIDE_FLOW_MAP",
            ),
            CanonicalOverrideKey::Ipv4(ip) => {
                remove_or_enoent(self.override_ipv4.remove(&ip), "remove OVERRIDE_IPV4_MAP")
            }
            CanonicalOverrideKey::Ipv6(ip) => {
                remove_or_enoent(self.override_ipv6.remove(&ip), "remove OVERRIDE_IPV6_MAP")
            }
            CanonicalOverrideKey::CidrV4 { prefix_len, addr } => remove_or_enoent(
                self.override_cidr_v4
                    .remove(&LpmKey::new(u32::from(prefix_len), addr)),
                "remove OVERRIDE_CIDR_V4",
            ),
            CanonicalOverrideKey::CidrV6 { prefix_len, addr } => remove_or_enoent(
                self.override_cidr_v6
                    .remove(&LpmKey::new(u32::from(prefix_len), addr)),
                "remove OVERRIDE_CIDR_V6",
            ),
        }
    }

    fn get_override_mask(&self) -> Result<u32, String> {
        Ok(self.read_global_cfg()?.override_active_mask)
    }

    fn set_override_mask(&mut self, mask: u32) -> Result<(), String> {
        let mut cfg = self.read_global_cfg()?;
        cfg.override_active_mask = mask;
        self.write_global_cfg(&cfg)
    }
}

impl DataSetMapOps for LiveControlMaps {
    fn upsert_ip_tag_v4(&mut self, ip: &[u8; 4], tag: u32) -> Result<(), String> {
        self.ip_tag_v4
            .insert(ip, &tag, 0)
            .map_err(|e| map_err_string("insert IP_TAG_V4_MAP", &e))?;
        self.ip_tag_v4_keys.insert(*ip);
        Ok(())
    }

    fn delete_ip_tag_v4(&mut self, ip: &[u8; 4]) -> Result<bool, String> {
        let removed = remove_or_enoent(self.ip_tag_v4.remove(ip), "remove IP_TAG_V4_MAP")?;
        self.ip_tag_v4_keys.remove(ip);
        Ok(removed)
    }

    fn ip_tag_v4_len(&self) -> usize {
        self.ip_tag_v4_keys.len()
    }

    fn ip_tag_v4_keys(&self) -> Vec<[u8; 4]> {
        self.ip_tag_v4_keys.iter().copied().collect()
    }

    fn deny_v4_keys(&self) -> Vec<(u8, [u8; 4])> {
        self.deny_v4_keys.iter().copied().collect()
    }

    fn deny_v6_keys(&self) -> Vec<(u8, [u8; 16])> {
        self.deny_v6_keys.iter().copied().collect()
    }

    fn bypass_v4_keys(&self) -> Vec<(u8, [u8; 4])> {
        self.bypass_v4_keys.iter().copied().collect()
    }

    fn bypass_v6_keys(&self) -> Vec<(u8, [u8; 16])> {
        self.bypass_v6_keys.iter().copied().collect()
    }

    fn upsert_deny_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<(), String> {
        self.deny_v4
            .insert(&LpmKey::new(u32::from(prefix_len), *addr), &1, 0)
            .map_err(|e| map_err_string("insert STAGE0_DENY_V4", &e))?;
        self.deny_v4_keys.insert((prefix_len, *addr));
        Ok(())
    }

    fn delete_deny_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<bool, String> {
        remove_lpm_tracked(
            &mut self.deny_v4,
            &mut self.deny_v4_keys,
            prefix_len,
            addr,
            "remove STAGE0_DENY_V4",
        )
    }

    fn upsert_deny_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<(), String> {
        self.deny_v6
            .insert(&LpmKey::new(u32::from(prefix_len), *addr), &1, 0)
            .map_err(|e| map_err_string("insert STAGE0_DENY_V6", &e))?;
        self.deny_v6_keys.insert((prefix_len, *addr));
        Ok(())
    }

    fn delete_deny_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<bool, String> {
        remove_lpm_tracked(
            &mut self.deny_v6,
            &mut self.deny_v6_keys,
            prefix_len,
            addr,
            "remove STAGE0_DENY_V6",
        )
    }

    fn upsert_bypass_v4(
        &mut self,
        prefix_len: u8,
        addr: &[u8; 4],
        group_mask: u32,
    ) -> Result<(), String> {
        self.bypass_v4
            .insert(&LpmKey::new(u32::from(prefix_len), *addr), &group_mask, 0)
            .map_err(|e| map_err_string("insert STAGE0_BYPASS_V4", &e))?;
        self.bypass_v4_keys.insert((prefix_len, *addr));
        Ok(())
    }

    fn delete_bypass_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<bool, String> {
        remove_lpm_tracked(
            &mut self.bypass_v4,
            &mut self.bypass_v4_keys,
            prefix_len,
            addr,
            "remove STAGE0_BYPASS_V4",
        )
    }

    fn upsert_bypass_v6(
        &mut self,
        prefix_len: u8,
        addr: &[u8; 16],
        group_mask: u32,
    ) -> Result<(), String> {
        self.bypass_v6
            .insert(&LpmKey::new(u32::from(prefix_len), *addr), &group_mask, 0)
            .map_err(|e| map_err_string("insert STAGE0_BYPASS_V6", &e))?;
        self.bypass_v6_keys.insert((prefix_len, *addr));
        Ok(())
    }

    fn delete_bypass_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<bool, String> {
        remove_lpm_tracked(
            &mut self.bypass_v6,
            &mut self.bypass_v6_keys,
            prefix_len,
            addr,
            "remove STAGE0_BYPASS_V6",
        )
    }

    fn bypass_len(&self) -> usize {
        self.bypass_v4_keys.len() + self.bypass_v6_keys.len()
    }

    fn get_l2_flags(&self) -> Result<u32, String> {
        Ok(self.read_global_cfg()?.l2_flags)
    }

    fn set_l2_flags(&mut self, flags: u32) -> Result<(), String> {
        let mut cfg = self.read_global_cfg()?;
        cfg.l2_flags = flags;
        self.write_global_cfg(&cfg)
    }
}

/// Facade bundling Core 0 live map, policy, worker, and eviction handles.
pub struct Core0ControlCtx<'a> {
    pub maps: &'a mut LiveControlMaps,
    pub evict_policy: &'a mut PolicySnapshot,
    pub workers: &'a [WorkerHandle],
    pub syscall_prog: Option<&'a SyscallEvictProg>,
    pub allow_map: &'a mut HashMap<MapData, PodKey, PodAllow>,
    pub block_map: &'a mut HashMap<MapData, PodKey, PodBlock>,
    pub block_ttl_sec: u32,
    #[cfg_attr(not(feature = "rpc"), allow(dead_code))]
    pub watch_dir_owns_policy: bool,
    pub lkg_dir: Option<&'a Path>,
}

impl std::fmt::Debug for Core0ControlCtx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Core0ControlCtx")
            .field("workers", &self.workers.len())
            .field("syscall_prog", &self.syscall_prog.is_some())
            .field("block_ttl_sec", &self.block_ttl_sec)
            .finish_non_exhaustive()
    }
}

impl Core0ControlCtx<'_> {
    fn swap_policy_and_evict(
        &mut self,
        snapshot: &Arc<PolicySnapshot>,
        datasets: Option<&LiveDataSetStore>,
        evict_existing: bool,
        now_sec: u32,
    ) -> u64 {
        warn_policy_diagnostics(snapshot);
        *self.evict_policy = (**snapshot).clone();
        worker::broadcast_policy(self.workers, snapshot, WORKER_ACK_TIMEOUT);
        if evict_existing {
            let mut evict_ops =
                EbpfEvictOps::new(self.allow_map, self.block_map, self.syscall_prog)
                    .with_flow_stats(&mut self.maps.flow_stats);
            run_eviction_scan_with_datasets(
                self.evict_policy,
                datasets,
                &mut evict_ops,
                EVICT_BATCH_SIZE,
                now_sec,
                self.block_ttl_sec,
            )
            .evicted
        } else {
            0
        }
    }

    /// Applies a validated [`FileReloadEvent`] on Core 0 and broadcasts policy updates to workers.
    pub fn apply_file_reload_event(&mut self, event: FileReloadEvent, now_sec: u32) {
        for warning in event.warnings {
            tracing::warn!("WARN WATCH_RELOAD {warning}");
        }
        if let Some(parsed) = event.rules {
            let rule_count = parsed.snapshot.rule_count();
            let snap_arc = Arc::new(parsed.snapshot);
            let evicted =
                self.swap_policy_and_evict(&snap_arc, None, parsed.evict_existing, now_sec);
            let default_label = match self.evict_policy.default_action() {
                RuleAction::Allow => "allow",
                RuleAction::Drop => "drop",
                RuleAction::ShadowLog => "shadow",
            };
            println!(
                "WATCH_POLICY rules={rule_count} default={default_label} evict={} evicted={evicted}",
                parsed.evict_existing
            );
            let _ = std::io::Write::flush(&mut std::io::stdout());
            if let Some(dir) = self.lkg_dir
                && let Err(err) = save_lkg_atomic(
                    &dir.join("policy.lkg"),
                    "watch-dir",
                    self.evict_policy.default_action(),
                    self.evict_policy.source_rules(),
                )
            {
                tracing::warn!(kind = "policy", %err, "WARN LKG_SAVE");
            }
        }
        if let Some((upserts, deletes)) = event.ip_tag_v4 {
            match apply_ip_tag_v4_delta(self.maps, &upserts, &deletes) {
                Ok(summary) => {
                    println!(
                        "WATCH_DATASET kind=IpTagV4 upserts={} deletes={}",
                        summary.applied_upserts, summary.applied_deletes
                    );
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
                Err(err) => {
                    tracing::warn!(kind = "IpTagV4", %err, "WARN WATCH_DATASET");
                }
            }
        }
        if let Some((upserts, deletes)) = event.stage0_deny {
            let u: Vec<&str> = upserts.iter().map(String::as_str).collect();
            let d: Vec<&str> = deletes.iter().map(String::as_str).collect();
            match apply_stage0_deny_cidr_delta(self.maps, &u, &d) {
                Ok(summary) => {
                    println!(
                        "WATCH_DATASET kind=Stage0DenyCidr upserts={} deletes={}",
                        summary.applied_upserts, summary.applied_deletes
                    );
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
                Err(err) => {
                    tracing::warn!(kind = "Stage0DenyCidr", %err, "WARN WATCH_DATASET");
                }
            }
        }
    }

    /// Drains all queued Core 0 control commands, broadcasts updates to workers, and replies.
    #[cfg(feature = "rpc")]
    pub fn drain_control_cmds(
        &mut self,
        cmd_rx: &mpsc::Receiver<ControlCmd>,
        override_tracker: &mut OverrideTracker,
        datasets: &mut LiveDataSetStore,
        now_sec: u32,
    ) -> usize {
        let mut processed = 0usize;
        while let Ok(cmd) = cmd_rx.try_recv() {
            processed += 1;
            match cmd {
                ControlCmd::ApplyPolicy {
                    version,
                    generation,
                    snapshot,
                    evict_existing,
                    reply,
                } => {
                    let res = self.handle_apply_policy_cmd(
                        &version,
                        generation,
                        &snapshot,
                        datasets,
                        evict_existing,
                        now_sec,
                    );
                    let _ = reply.send(res);
                }
                ControlCmd::UpsertOverride {
                    override_id,
                    target,
                    bypass,
                    ttl_sec,
                    rule_id,
                    send_rst,
                    priority,
                    reply,
                } => {
                    let res = self.handle_override_cmd(
                        override_tracker,
                        &OverrideCmdArgs {
                            override_id,
                            target,
                            bypass,
                            ttl_sec,
                            rule_id,
                            send_rst,
                            priority,
                        },
                        now_sec,
                    );
                    let _ = reply.send(res);
                }
                ControlCmd::PatchDataSet {
                    kind,
                    upserts,
                    deletes,
                    replace_all,
                    evict_existing,
                    reply,
                } => {
                    let res = self.handle_patch_dataset_cmd(
                        datasets,
                        &PatchCmdArgs {
                            kind,
                            upserts,
                            deletes,
                            replace_all,
                            evict_existing,
                        },
                        now_sec,
                    );
                    let _ = reply.send(res);
                }
            }
        }
        processed
    }

    #[cfg(feature = "rpc")]
    fn handle_apply_policy_cmd(
        &mut self,
        version: &str,
        generation: u32,
        snapshot: &Arc<PolicySnapshot>,
        datasets: &LiveDataSetStore,
        evict_existing: bool,
        now_sec: u32,
    ) -> Result<u64, HookError> {
        if self.watch_dir_owns_policy {
            return Err(HookError::new(
                "FAILED_PRECONDITION",
                "ApplyRuleSet is disabled while --watch-dir owns policy",
            ));
        }
        let evicted = self.swap_policy_and_evict(snapshot, Some(datasets), evict_existing, now_sec);
        if let Some(dir) = self.lkg_dir
            && let Err(err) = save_lkg_atomic(
                &dir.join("policy.lkg"),
                version,
                snapshot.default_action(),
                snapshot.source_rules(),
            )
        {
            tracing::warn!(kind = "policy", %err, "WARN LKG_SAVE");
        }
        tracing::info!(
            version,
            generation,
            evict = evict_existing,
            evicted,
            "RPC_POLICY"
        );
        Ok(evicted)
    }

    #[cfg(feature = "rpc")]
    fn handle_patch_dataset_cmd(
        &mut self,
        datasets: &mut LiveDataSetStore,
        cmd: &PatchCmdArgs,
        now_sec: u32,
    ) -> Result<PatchHookResult, HookError> {
        let (applied_upserts, applied_deletes) = handle_patch_dataset(
            self.maps,
            datasets,
            self.workers,
            &cmd.kind,
            &cmd.upserts,
            &cmd.deletes,
            cmd.replace_all,
        )?;
        let evicted_flows = if cmd.evict_existing {
            self.evict_for_dataset_patch(datasets, &cmd.kind, &cmd.upserts, now_sec)
        } else {
            0
        };
        if matches!(
            cmd.kind,
            DataSetPatchKind::Domain { .. } | DataSetPatchKind::Ja4 { .. }
        ) && let Some(dir) = self.lkg_dir
            && let Err(err) = save_datasets_lkg_atomic(&dir.join("datasets.lkg"), datasets)
        {
            tracing::warn!(kind = "datasets", %err, "WARN LKG_SAVE");
        }
        Ok(PatchHookResult {
            applied_upserts,
            applied_deletes,
            evicted_flows,
        })
    }

    #[cfg(feature = "rpc")]
    fn handle_override_cmd(
        &mut self,
        override_tracker: &mut OverrideTracker,
        cmd: &OverrideCmdArgs,
        now_sec: u32,
    ) -> Result<(), HookError> {
        let map_err = |err: OverrideError| {
            let code = match &err {
                OverrideError::HigherPriorityProtected => "PERMISSION_DENIED",
                OverrideError::InvalidArgument(_) => "INVALID_ARGUMENT",
                OverrideError::DataPlane(_) => "DATA_PLANE_ERROR",
            };
            HookError::new(code, err.to_string())
        };
        if cmd.ttl_sec == 0 {
            let result =
                override_tracker.revoke_and_untrack(self.maps, cmd.target, cmd.priority, now_sec);
            match &result {
                Ok((removed, mask)) => {
                    tracing::info!(
                        removed,
                        priority = cmd.priority,
                        mask = format_args!("0x{mask:x}"),
                        "RPC_OVERRIDE_REVOKE"
                    );
                }
                Err(err) => tracing::warn!(%err, "WARN RPC_OVERRIDE_REVOKE"),
            }
            return result.map(|_| ()).map_err(map_err);
        }
        let result = override_tracker.apply_and_track_with_priority(
            self.maps,
            cmd.target,
            cmd.bypass,
            cmd.ttl_sec,
            now_sec,
            cmd.rule_id,
            cmd.priority,
        );
        match &result {
            Ok(mask) => {
                if cmd.send_rst {
                    let _ =
                        worker::broadcast_inject_rst(self.workers, cmd.target, WORKER_ACK_TIMEOUT);
                }
                tracing::info!(
                    id = cmd.override_id,
                    bypass = cmd.bypass,
                    send_rst = cmd.send_rst,
                    ttl = cmd.ttl_sec,
                    priority = cmd.priority,
                    mask = format_args!("0x{mask:x}"),
                    "RPC_OVERRIDE"
                );
            }
            Err(err) => tracing::warn!(id = cmd.override_id, %err, "WARN RPC_OVERRIDE"),
        }
        result.map(|_| ()).map_err(map_err)
    }

    #[cfg(feature = "rpc")]
    fn evict_for_dataset_patch(
        &mut self,
        datasets: &LiveDataSetStore,
        kind: &DataSetPatchKind,
        upserts: &[(String, u32)],
        now_sec: u32,
    ) -> u64 {
        let mut evict_ops = EbpfEvictOps::new(self.allow_map, self.block_map, self.syscall_prog)
            .with_flow_stats(&mut self.maps.flow_stats);
        match kind {
            DataSetPatchKind::Domain { .. } | DataSetPatchKind::Ja4 { .. } => {
                run_eviction_scan_with_datasets(
                    self.evict_policy,
                    Some(datasets),
                    &mut evict_ops,
                    EVICT_BATCH_SIZE,
                    now_sec,
                    self.block_ttl_sec,
                )
                .evicted
            }
            DataSetPatchKind::Stage0DenyCidr => {
                let mut v4 = Vec::new();
                let mut v6 = Vec::new();
                for (raw, _) in upserts {
                    if let Ok(parsed) = parse_cidr(raw) {
                        match parsed {
                            crate::control_bridge::ParsedCidr::V4(p, a) => v4.push((p, a)),
                            crate::control_bridge::ParsedCidr::V6(p, a) => v6.push((p, a)),
                        }
                    }
                }
                run_stage0_dataset_eviction_scan(
                    &v4,
                    &v6,
                    &[],
                    &mut evict_ops,
                    EVICT_BATCH_SIZE,
                    now_sec,
                    self.block_ttl_sec,
                )
                .evicted
            }
            DataSetPatchKind::IpTagV4 => {
                let ips: Vec<[u8; 4]> = upserts
                    .iter()
                    .filter_map(|(s, _)| s.parse::<Ipv4Addr>().ok().map(|ip| ip.octets()))
                    .collect();
                run_stage0_dataset_eviction_scan(
                    &[],
                    &[],
                    &ips,
                    &mut evict_ops,
                    EVICT_BATCH_SIZE,
                    now_sec,
                    self.block_ttl_sec,
                )
                .evicted
            }
            DataSetPatchKind::Stage0BypassCidr => 0,
        }
    }
}

/// Arguments for applying a live dataset patch command in XDP or `NFQUEUE` mode.
#[cfg(feature = "rpc")]
#[derive(Debug)]
pub struct PatchCmdArgs {
    pub kind: DataSetPatchKind,
    pub upserts: Vec<(String, u32)>,
    pub deletes: Vec<String>,
    pub replace_all: bool,
    pub evict_existing: bool,
}

#[cfg(feature = "rpc")]
struct OverrideCmdArgs {
    override_id: u64,
    target: OverrideTargetSpec,
    bypass: bool,
    ttl_sec: u32,
    rule_id: u32,
    send_rst: bool,
    priority: u32,
}

#[cfg(feature = "rpc")]
type IpTagDelta = (Vec<([u8; 4], u32)>, Vec<[u8; 4]>);

#[cfg(feature = "rpc")]
fn parse_ip_tag_delta(
    upserts: &[(String, u32)],
    deletes: &[String],
) -> Result<IpTagDelta, HookError> {
    let mut parsed_upserts = Vec::with_capacity(upserts.len());
    for (ip_str, tag) in upserts {
        let ip = ip_str.parse::<Ipv4Addr>().map_err(|err| {
            HookError::new(
                "INVALID_ARGUMENT",
                format!("invalid IPv4 address {ip_str:?} for ip_tag_v4: {err}"),
            )
        })?;
        parsed_upserts.push((ip.octets(), *tag));
    }
    let mut parsed_deletes = Vec::with_capacity(deletes.len());
    for ip_str in deletes {
        let ip = ip_str.parse::<Ipv4Addr>().map_err(|err| {
            HookError::new(
                "INVALID_ARGUMENT",
                format!("invalid IPv4 address {ip_str:?} for ip_tag_v4 delete: {err}"),
            )
        })?;
        parsed_deletes.push(ip.octets());
    }
    Ok((parsed_upserts, parsed_deletes))
}

#[cfg(feature = "rpc")]
fn handle_patch_dataset(
    maps: &mut LiveControlMaps,
    datasets: &mut LiveDataSetStore,
    workers: &[WorkerHandle],
    kind: &DataSetPatchKind,
    upserts: &[(String, u32)],
    deletes: &[String],
    replace_all: bool,
) -> Result<(u32, u32), HookError> {
    let result = match kind {
        DataSetPatchKind::IpTagV4 => match parse_ip_tag_delta(upserts, deletes) {
            Ok((u, d)) => if replace_all {
                apply_ip_tag_v4_replace(maps, &u, &d)
            } else {
                apply_ip_tag_v4_delta(maps, &u, &d)
            }
            .map_err(|err| HookError::new("DATA_PLANE_ERROR", err)),
            Err(err) => Err(err),
        },
        DataSetPatchKind::Stage0DenyCidr => {
            let u: Vec<&str> = upserts.iter().map(|(s, _)| s.as_str()).collect();
            let d: Vec<&str> = deletes.iter().map(String::as_str).collect();
            if replace_all {
                apply_stage0_deny_cidr_replace(maps, &u, &d)
            } else {
                apply_stage0_deny_cidr_delta(maps, &u, &d)
            }
            .map_err(|err| HookError::new("DATA_PLANE_ERROR", err))
        }
        DataSetPatchKind::Stage0BypassCidr => {
            let u: Vec<(&str, u32)> = upserts
                .iter()
                .map(|(s, mask)| (s.as_str(), *mask))
                .collect();
            let d: Vec<&str> = deletes.iter().map(String::as_str).collect();
            if replace_all {
                apply_stage0_bypass_cidr_replace(maps, &u, &d)
            } else {
                apply_stage0_bypass_cidr_delta(maps, &u, &d)
            }
            .map_err(|err| HookError::new("DATA_PLANE_ERROR", err))
        }
        DataSetPatchKind::Domain { set_id } | DataSetPatchKind::Ja4 { set_id } => {
            let live_kind = if matches!(kind, DataSetPatchKind::Domain { .. }) {
                LiveDataSetKind::Domain
            } else {
                LiveDataSetKind::Ja4
            };
            let keys: Vec<String> = upserts.iter().map(|(s, _)| s.clone()).collect();
            datasets
                .apply_patch(set_id, live_kind, &keys, deletes, replace_all)
                .map(|(applied_upserts, applied_deletes)| {
                    let ds_arc = Arc::new(datasets.clone());
                    worker::broadcast_datasets(workers, &ds_arc, WORKER_ACK_TIMEOUT);
                    crate::control_bridge::DeltaSummary {
                        applied_upserts,
                        applied_deletes,
                    }
                })
                .map_err(|err| HookError::new("INVALID_ARGUMENT", err))
        }
    };
    match &result {
        Ok(summary) => {
            println!(
                "RPC_DATASET kind={kind:?} replace_all={replace_all} upserts={} deletes={}",
                summary.applied_upserts, summary.applied_deletes
            );
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        Err(err) => {
            tracing::warn!(?kind, replace_all, %err, "WARN RPC_DATASET");
        }
    }
    result.map(|s| (s.applied_upserts, s.applied_deletes))
}
