//! Per-plugin pre-filter and resource-budget policy evaluated before entering Wasm.

use crate::abi::PluginInputMeta;

/// Default maximum invocations per plugin on any single flow.
pub const DEFAULT_MAX_CALLS_PER_FLOW: u32 = 2;

/// Default per-call Wasmtime fuel quota.
pub const DEFAULT_FUEL_PER_CALL: u64 = 50_000;

/// Default per-instance linear memory cap (256 KiB).
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 256 * 1024;

/// Cheap native pre-filter and execution limits attached to a [`crate::PluginInstance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginFilter {
    /// Optional IP protocol restriction (`Some(6)` for TCP, `Some(17)` for UDP).
    pub ip_proto: Option<u8>,
    /// Optional port filter; empty matches any port, otherwise matches `src_port` or `dst_port`.
    pub ports: Vec<u16>,
    /// Optional leading payload byte prefix required before entering Wasm.
    pub prefix: Vec<u8>,
    /// Maximum number of times this plugin may be called on a single flow.
    pub max_calls_per_flow: u32,
    /// Deterministic fuel limit allocated before each `tw_inspect` call.
    pub fuel_per_call: u64,
    /// Maximum linear memory bytes permitted for this instance.
    pub max_memory_bytes: usize,
}

impl Default for PluginFilter {
    fn default() -> Self {
        Self {
            ip_proto: None,
            ports: Vec::new(),
            prefix: Vec::new(),
            max_calls_per_flow: DEFAULT_MAX_CALLS_PER_FLOW,
            fuel_per_call: DEFAULT_FUEL_PER_CALL,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
        }
    }
}

impl PluginFilter {
    /// Returns `true` when `meta` and `payload` satisfy all native pre-filter constraints.
    #[inline]
    pub fn matches(&self, meta: &PluginInputMeta, payload: &[u8]) -> bool {
        if let Some(proto) = self.ip_proto
            && meta.ip_proto != proto
        {
            return false;
        }
        if !self.ports.is_empty()
            && !self.ports.contains(&meta.src_port)
            && !self.ports.contains(&meta.dst_port)
        {
            return false;
        }
        if !self.prefix.is_empty() && !payload.starts_with(&self.prefix) {
            return false;
        }
        true
    }
}
