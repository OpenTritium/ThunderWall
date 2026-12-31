//! Live control-plane and telemetry wiring for `thunderwall-loader`.
//!
//! Keeps all mutable eBPF map handles (`GLOBAL_CFG`, `OVERRIDE_*`, `IP_TAG_V4_MAP`,
//! `STAGE0_DENY_*`, `STAGE0_BYPASS_*`, `ALLOW_FLOW_MAP`, `BLOCK_FLOW_MAP`) and
//! `InspectionPipeline` owned strictly by the single L1 thread, eliminating concurrent
//! map-eviction races against L1 packet processing while keeping Core 0 RPC serving
//! (`--features rpc`) responsive on its own Tokio runtime thread.

#[cfg(feature = "rpc")]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "rpc")]
use thunderwall_common::CanonicalFlowKey;
use thunderwall_policy::{PolicySnapshot, WILDCARD_RULE_WARN_THRESHOLD};

#[cfg(feature = "rpc")]
use crate::rpc_runtime::DataSetPatchKind;

mod coordinator;
mod maps;
#[cfg(feature = "rpc")]
mod telemetry;

pub use coordinator::Core0ControlCtx;
pub use maps::LiveControlMaps;
#[cfg(feature = "rpc")]
pub use telemetry::{emit_decision_verdict, emit_offload_verdict};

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
