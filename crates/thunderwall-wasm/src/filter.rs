//! Per-plugin pre-filter and resource-budget policy evaluated before entering Wasm.

use std::fmt;
use std::num::NonZeroU64;

use crate::abi::PluginInputMeta;

/// Default maximum invocations per plugin on any single flow.
pub const DEFAULT_MAX_CALLS_PER_FLOW: u32 = 2;

/// Default per-call Wasmtime fuel quota.
pub const DEFAULT_FUEL_PER_CALL: u64 = 50_000;

/// Minimum linear memory reservation accepted by [`WasmMemoryLimit`] (64 KiB).
pub const MIN_MEMORY_BYTES: usize = 64 * 1024;

/// Default per-instance linear memory cap (256 KiB).
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 256 * 1024;

/// Non-zero per-call Wasmtime fuel quota.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WasmFuel(NonZeroU64);

impl WasmFuel {
    /// Default per-call Wasmtime fuel quota (`DEFAULT_FUEL_PER_CALL`).
    pub const DEFAULT: Self = match NonZeroU64::new(DEFAULT_FUEL_PER_CALL) {
        Some(nz) => Self(nz),
        None => panic!("DEFAULT_FUEL_PER_CALL must be > 0"),
    };

    /// Validates and wraps a non-zero fuel quota, returning `None` for `0`.
    pub const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Returns the raw fuel quota as a `u64`.
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// Returns the underlying [`NonZeroU64`].
    pub const fn as_non_zero(self) -> NonZeroU64 {
        self.0
    }
}

impl Default for WasmFuel {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl fmt::Display for WasmFuel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Validated linear memory limit guaranteed to be at least `MIN_MEMORY_BYTES` (64 KiB).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WasmMemoryLimit(usize);

impl WasmMemoryLimit {
    /// Minimum valid linear memory limit (`MIN_MEMORY_BYTES`, 64 KiB).
    pub const MIN: Self = Self(MIN_MEMORY_BYTES);

    /// Default linear memory limit (`DEFAULT_MAX_MEMORY_BYTES`, 256 KiB).
    pub const DEFAULT: Self = if DEFAULT_MAX_MEMORY_BYTES >= MIN_MEMORY_BYTES {
        Self(DEFAULT_MAX_MEMORY_BYTES)
    } else {
        panic!("DEFAULT_MAX_MEMORY_BYTES must be >= MIN_MEMORY_BYTES")
    };

    /// Validates a linear memory cap in bytes, returning `None` if below `MIN_MEMORY_BYTES`.
    pub const fn new(bytes: usize) -> Option<Self> {
        if bytes >= MIN_MEMORY_BYTES {
            Some(Self(bytes))
        } else {
            None
        }
    }

    /// Returns the linear memory cap in bytes.
    pub const fn get(self) -> usize {
        self.0
    }

    /// Returns the linear memory cap as a `u64` for Wasmtime configuration APIs.
    pub const fn as_u64(self) -> u64 {
        self.0 as u64
    }
}

impl Default for WasmMemoryLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl fmt::Display for WasmMemoryLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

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
    pub fuel_per_call: WasmFuel,
    /// Maximum linear memory bytes permitted for this instance.
    pub max_memory_bytes: WasmMemoryLimit,
}

impl Default for PluginFilter {
    fn default() -> Self {
        Self {
            ip_proto: None,
            ports: Vec::new(),
            prefix: Vec::new(),
            max_calls_per_flow: DEFAULT_MAX_CALLS_PER_FLOW,
            fuel_per_call: WasmFuel::DEFAULT,
            max_memory_bytes: WasmMemoryLimit::DEFAULT,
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
