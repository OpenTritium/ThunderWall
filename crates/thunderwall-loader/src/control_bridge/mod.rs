//! Control-plane bridge helpers mapping validated API specs onto live `aya` eBPF maps.
//!
//! Provides:
//! - Shared `Pod` ABI wrappers matching `thunderwall-ebpf` (`GLOBAL_CFG`, flow maps, `FLOW_STATS_MAP`).
//! - TTL-bounded emergency override updates honoring `CLOCK_MONOTONIC` seconds.
//! - All-or-nothing delta updates for `IP_TAG_V4_MAP`, `STAGE0_DENY_V4/V6`, and `STAGE0_BYPASS_V4/V6`.
//! - Best-effort [`thunderwall_engine::EvictMapOps`] adapter over `ALLOW_FLOW_MAP` and `BLOCK_FLOW_MAP`.
//! - `FLOW_STATS_MAP` per-CPU aggregation feeding [`thunderwall_api::StatsDeltaTracker`] and [`thunderwall_api::DualTelemetryRing`].

use std::net::IpAddr;

use thunderwall_common::{
    CanonicalFlowKey, OVERRIDE_MASK_CIDR, OVERRIDE_MASK_FLOW, OVERRIDE_MASK_IPV4,
    OVERRIDE_MASK_IPV6,
};

mod override_tracker;
mod pod;
mod stage0;

pub use override_tracker::{
    OverrideError, OverrideOps, OverrideTracker, apply_override, recompute_override_mask,
};
pub use pod::{
    PodAllow, PodBlock, PodFlowStats, PodGlobalCfg, PodKey, poll_flow_stats_batch,
    record_stats_sample, sum_per_cpu_stats,
};
pub use stage0::{
    DataSetMapOps, DeltaSummary, EbpfEvictOps, apply_ip_tag_v4_delta, apply_ip_tag_v4_replace,
    apply_stage0_bypass_cidr_delta, apply_stage0_bypass_cidr_replace, apply_stage0_deny_cidr_delta,
    apply_stage0_deny_cidr_replace,
};

/// `BlockFlowVal::reason` tag written for emergency control-plane overrides.
pub const OVERRIDE_REASON_CONTROL: u16 = 3;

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

    pub(super) const fn category_slot(self) -> usize {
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
