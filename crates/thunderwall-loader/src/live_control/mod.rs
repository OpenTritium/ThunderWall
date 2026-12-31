//! The coordinator owns the active snapshot and backend effects. Each worker
//! owns its pipeline and installs committed snapshots between packet batches.

#[cfg(feature = "rpc")]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "rpc")]
use thunderwall_common::CanonicalFlowKey;
use thunderwall_policy::PolicySnapshot;

mod coordinator;
mod maps;
#[cfg(feature = "rpc")]
mod stats;
#[cfg(feature = "rpc")]
pub use stats::{StatsHealth, StatsSampler};
#[cfg(feature = "rpc")]
mod telemetry;
mod xdp;

#[cfg(feature = "rpc")]
pub use coordinator::OverrideCommand;
pub use coordinator::{CommitReport, ControlBackend, Coordinator};
pub use maps::LiveControlMaps;
#[cfg(feature = "rpc")]
pub use telemetry::emit_decision_verdict;
pub use xdp::XdpBackend;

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

/// Logs policy diagnostic warnings (wildcard count and shadowed rules) via `tracing`.
pub fn warn_policy_diagnostics(snapshot: &PolicySnapshot) {
    for warning in snapshot.analyze().warnings() {
        tracing::warn!("{warning}");
    }
}
