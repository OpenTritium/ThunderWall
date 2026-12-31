//! Per-plugin pre-filter and resource-budget policy evaluated before entering Wasm.

use std::fmt;
use std::num::NonZeroU64;

use crate::abi::PluginInputMeta;

/// Non-zero per-call Wasmtime fuel quota.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WasmFuel(NonZeroU64);

impl WasmFuel {
    /// Default fuel quota for one plugin invocation.
    pub const DEFAULT: Self = Self::new(50_000).unwrap();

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

impl std::str::FromStr for WasmFuel {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let fuel = raw.parse::<u64>().map_err(|err| err.to_string())?;
        Self::new(fuel).ok_or_else(|| "fuel must be positive".to_owned())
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

/// Validated linear memory limit in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WasmMemoryLimit(usize);

impl WasmMemoryLimit {
    /// A single WebAssembly page.
    pub const MIN: Self = Self(64 * 1024);
    pub const DEFAULT: Self = Self::new(256 * 1024).unwrap();

    /// Returns the number of complete KiB in this memory limit.
    pub const fn as_kib(self) -> usize {
        self.0 / 1024
    }

    /// Parses a command-line limit in KiB for both the loader and packager.
    ///
    /// # Errors
    /// Rejects non-integers, byte counts that overflow `usize`, and limits below [`Self::MIN`].
    pub fn parse_kib(raw: &str) -> Result<Self, String> {
        let kib = raw.parse::<usize>().map_err(|err| err.to_string())?;
        let bytes = kib
            .checked_mul(1024)
            .ok_or_else(|| "memory limit overflow".to_owned())?;
        Self::new(bytes)
            .ok_or_else(|| format!("memory limit must be at least {} KiB", Self::MIN.as_kib()))
    }

    /// Validates a linear memory cap in bytes.
    pub const fn new(bytes: usize) -> Option<Self> {
        if bytes >= Self::MIN.get() {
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
            max_calls_per_flow: 2,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_limits_match_typed_defaults_and_reject_invalid_units() {
        let default = WasmMemoryLimit::DEFAULT;
        assert_eq!(
            WasmMemoryLimit::parse_kib(&default.as_kib().to_string()),
            Ok(default)
        );
        assert_eq!(WasmMemoryLimit::parse_kib("64"), Ok(WasmMemoryLimit::MIN));
        for input in ["", "0", "-1", "63", "64KiB", "1.5"] {
            assert!(WasmMemoryLimit::parse_kib(input).is_err());
        }
        let overflowing_kib = usize::MAX / 1024 + 1;
        assert!(WasmMemoryLimit::parse_kib(&overflowing_kib.to_string()).is_err());
        let fuel = WasmFuel::DEFAULT;
        assert_eq!(fuel.to_string().parse::<WasmFuel>(), Ok(fuel));
        assert!("0".parse::<WasmFuel>().is_err());
        assert!("-1".parse::<WasmFuel>().is_err());
    }
}
