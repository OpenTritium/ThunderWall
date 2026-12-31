//! Shared control-plane action, override TTL cap, target, and operation validation primitives.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;

use thunderwall_common::{
    CanonicalFlowKey, IpCidr, OVERRIDE_MASK_CIDR, OVERRIDE_MASK_FLOW, OVERRIDE_MASK_IPV4,
    OVERRIDE_MASK_IPV6, VlanId,
};

/// Maximum permitted TTL for an emergency flow override (24 hours).
pub const MAX_OVERRIDE_TTL_SEC: u32 = 86_400;

/// Verdict / enforcement action matching `thunderwall.engine.v1.Action`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Action {
    #[default]
    Unspecified,
    Allow,
    Drop,
    ShadowLog,
}

/// Control-plane validation error returned by override target, TTL, and operation constructors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// Request failed contract validation.
    InvalidRequest { field: &'static str, detail: String },
}

impl ControlError {
    fn invalid(field: &'static str, detail: impl Into<String>) -> Self {
        Self::InvalidRequest {
            field,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest { field, detail } => {
                write!(f, "invalid request field '{field}': {detail}")
            }
        }
    }
}

impl std::error::Error for ControlError {}

/// Validated non-zero emergency override TTL in `1..=MAX_OVERRIDE_TTL_SEC`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OverrideTtl(NonZeroU32);

impl OverrideTtl {
    /// Validates that `ttl_sec` lies in `1..=MAX_OVERRIDE_TTL_SEC`.
    ///
    /// # Errors
    /// Returns [`ControlError::InvalidRequest`] with field `"ttl_sec"` when `ttl_sec` is `0` or
    /// exceeds [`MAX_OVERRIDE_TTL_SEC`].
    pub fn new(ttl_sec: u32) -> Result<Self, ControlError> {
        let Some(nz) = NonZeroU32::new(ttl_sec) else {
            return Err(ControlError::invalid(
                "ttl_sec",
                format!("ttl_sec must be in 1..={MAX_OVERRIDE_TTL_SEC}, got 0"),
            ));
        };
        if ttl_sec > MAX_OVERRIDE_TTL_SEC {
            return Err(ControlError::invalid(
                "ttl_sec",
                format!("ttl_sec must be in 1..={MAX_OVERRIDE_TTL_SEC}, got {ttl_sec}"),
            ));
        }
        Ok(Self(nz))
    }

    /// Returns the validated TTL in seconds.
    #[inline]
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// Returns the inner [`NonZeroU32`].
    #[inline]
    pub const fn as_non_zero(self) -> NonZeroU32 {
        self.0
    }
}

impl fmt::Display for OverrideTtl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Canonical validated emergency override target shared across RPC, loader, and L2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OverrideTarget {
    /// Bidirectional canonical 5-tuple + VLAN flow key.
    Flow(CanonicalFlowKey),
    /// Single IPv4 or IPv6 host address.
    Ip(IpAddr),
    /// Canonical host-masked IPv4 or IPv6 CIDR prefix.
    Cidr(IpCidr),
}

impl OverrideTarget {
    /// Validates raw wire flow fields and returns a canonical [`Self::Flow`] target.
    ///
    /// Rejects mismatched IPv4/IPv6 endpoint pairs, out-of-range ports/protocol numbers, and
    /// VLAN IDs exceeding `4095`.
    ///
    /// # Errors
    /// Returns [`ControlError::InvalidRequest`] on any invalid flow field.
    pub fn from_flow_bytes(
        src_ip: &[u8],
        dst_ip: &[u8],
        src_port: u32,
        dst_port: u32,
        ip_proto: u32,
        vlan_id: u32,
    ) -> Result<Self, ControlError> {
        let src_port = u16::try_from(src_port).map_err(|_| {
            ControlError::invalid(
                "target.flow.src_port",
                format!("flow ports must be in 0..={}, got {src_port}", u16::MAX),
            )
        })?;
        let dst_port = u16::try_from(dst_port).map_err(|_| {
            ControlError::invalid(
                "target.flow.dst_port",
                format!("flow ports must be in 0..={}, got {dst_port}", u16::MAX),
            )
        })?;
        let ip_proto = u8::try_from(ip_proto).map_err(|_| {
            ControlError::invalid(
                "target.flow.ip_proto",
                format!("flow.ip_proto must be in 0..=255, got {ip_proto}"),
            )
        })?;
        let vlan_raw = u16::try_from(vlan_id).map_err(|_| {
            ControlError::invalid(
                "target.flow.vlan_id",
                format!("flow.vlan_id must be in 0..={}, got {vlan_id}", VlanId::MAX),
            )
        })?;
        let vlan = VlanId::new(vlan_raw).ok_or_else(|| {
            ControlError::invalid(
                "target.flow.vlan_id",
                format!("flow.vlan_id must be in 0..={}, got {vlan_id}", VlanId::MAX),
            )
        })?;

        let key = match (src_ip.len(), dst_ip.len()) {
            (4, 4) => {
                let s = [src_ip[0], src_ip[1], src_ip[2], src_ip[3]];
                let d = [dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3]];
                CanonicalFlowKey::from_ipv4(s, d, src_port, dst_port, ip_proto, vlan.raw()).0
            }
            (16, 16) => {
                let mut s = [0u8; 16];
                let mut d = [0u8; 16];
                s.copy_from_slice(src_ip);
                d.copy_from_slice(dst_ip);
                CanonicalFlowKey::from_endpoints(s, d, src_port, dst_port, ip_proto, 6, vlan.raw())
                    .0
            }
            (s_len, d_len) => {
                return Err(ControlError::invalid(
                    "target.flow",
                    format!(
                        "flow.src_ip ({s_len}B) and flow.dst_ip ({d_len}B) must both be 4 bytes (IPv4) or both be 16 bytes (IPv6)"
                    ),
                ));
            }
        };
        Ok(Self::Flow(key))
    }

    /// Parses a host IPv4 or IPv6 string into [`Self::Ip`].
    ///
    /// # Errors
    /// Returns [`ControlError::InvalidRequest`] with field `"target.ip"` when parsing fails.
    pub fn parse_ip(raw: &str) -> Result<Self, ControlError> {
        raw.parse::<IpAddr>()
            .map(Self::Ip)
            .map_err(|err| ControlError::invalid("target.ip", format!("invalid IP '{raw}': {err}")))
    }

    /// Parses a strict CIDR string (`<ip>/<prefix>`) into [`Self::Cidr`].
    ///
    /// # Errors
    /// Returns [`ControlError::InvalidRequest`] with field `"target.cidr"` when parsing fails.
    pub fn parse_cidr(raw: &str) -> Result<Self, ControlError> {
        IpCidr::parse(raw).map(Self::Cidr).map_err(|err| {
            ControlError::invalid("target.cidr", format!("invalid CIDR '{raw}': {err}"))
        })
    }

    /// Returns the `GLOBAL_CFG.override_active_mask` bit corresponding to this target map.
    #[inline]
    pub const fn mask_bit(self) -> u32 {
        match self {
            Self::Flow(_) => OVERRIDE_MASK_FLOW,
            Self::Ip(IpAddr::V4(_)) => OVERRIDE_MASK_IPV4,
            Self::Ip(IpAddr::V6(_)) => OVERRIDE_MASK_IPV6,
            Self::Cidr(_) => OVERRIDE_MASK_CIDR,
        }
    }

    /// Returns the tracker occupancy slot index in `0..4` (`Flow=0, V4=1, V6=2, Cidr=3`).
    #[inline]
    pub const fn category_slot(self) -> usize {
        match self {
            Self::Flow(_) => 0,
            Self::Ip(IpAddr::V4(_)) => 1,
            Self::Ip(IpAddr::V6(_)) => 2,
            Self::Cidr(_) => 3,
        }
    }
}

impl fmt::Display for OverrideTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Flow(k) if k.ip_version == 4 => {
                let ep0 = Ipv4Addr::new(k.ep0_ip[0], k.ep0_ip[1], k.ep0_ip[2], k.ep0_ip[3]);
                let ep1 = Ipv4Addr::new(k.ep1_ip[0], k.ep1_ip[1], k.ep1_ip[2], k.ep1_ip[3]);
                write!(
                    f,
                    "flow:{ep0}:{}:{ep1}:{}:{}:{}",
                    k.ep0_port, k.ep1_port, k.ip_proto, k.vlan_id
                )
            }
            Self::Flow(k) => {
                let ep0 = Ipv6Addr::from(k.ep0_ip);
                let ep1 = Ipv6Addr::from(k.ep1_ip);
                write!(
                    f,
                    "flow:[{ep0}]:{}:[{ep1}]:{}:{}:{}",
                    k.ep0_port, k.ep1_port, k.ip_proto, k.vlan_id
                )
            }
            Self::Ip(ip) => write!(f, "ip:{ip}"),
            Self::Cidr(cidr) => write!(f, "cidr:{cidr}"),
        }
    }
}

/// Validated override operation making invalid combinations (`Revoke + send_rst`,
/// `Allow + send_rst`, `Drop` with `ttl == 0`) unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverrideOp {
    /// Remove any existing override on the target (`ttl_sec == 0`).
    Revoke,
    /// Install a bypass/allow override for `ttl` seconds.
    Allow { ttl: OverrideTtl },
    /// Install a drop override for `ttl` seconds, optionally emitting TCP RST.
    Drop { ttl: OverrideTtl, send_rst: bool },
}

impl OverrideOp {
    /// Validates `(action, ttl_sec, send_rst)` into an [`OverrideOp`].
    ///
    /// # Errors
    /// Returns [`ControlError::InvalidRequest`] when:
    /// - `ttl_sec > MAX_OVERRIDE_TTL_SEC`,
    /// - `ttl_sec == 0 && send_rst`,
    /// - `action == Action::Allow && send_rst`, or
    /// - `ttl_sec > 0` with `Action::Unspecified` or `Action::ShadowLog`.
    pub fn from_parts(action: Action, ttl_sec: u32, send_rst: bool) -> Result<Self, ControlError> {
        if ttl_sec > MAX_OVERRIDE_TTL_SEC {
            return Err(ControlError::invalid(
                "ttl_sec",
                format!("ttl_sec must be in 0..={MAX_OVERRIDE_TTL_SEC}, got {ttl_sec}"),
            ));
        }
        if ttl_sec == 0 {
            if send_rst {
                return Err(ControlError::invalid(
                    "send_rst",
                    "send_rst cannot be set when revoking an override (ttl_sec == 0)",
                ));
            }
            return Ok(Self::Revoke);
        }
        let ttl = OverrideTtl::new(ttl_sec)?;
        match action {
            Action::Allow if send_rst => Err(ControlError::invalid(
                "send_rst",
                "send_rst cannot be set when action is ACTION_ALLOW",
            )),
            Action::Allow => Ok(Self::Allow { ttl }),
            Action::Drop => Ok(Self::Drop { ttl, send_rst }),
            Action::Unspecified | Action::ShadowLog => Err(ControlError::invalid(
                "action",
                "action must be ACTION_ALLOW or ACTION_DROP when ttl_sec > 0",
            )),
        }
    }

    /// Returns `true` for [`Self::Revoke`].
    #[inline]
    pub const fn is_revoke(self) -> bool {
        matches!(self, Self::Revoke)
    }

    /// Returns `true` for [`Self::Allow`].
    #[inline]
    pub const fn is_bypass(self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    /// Returns the TTL in seconds (`0` for [`Self::Revoke`]).
    #[inline]
    pub const fn ttl_sec(self) -> u32 {
        match self {
            Self::Revoke => 0,
            Self::Allow { ttl } | Self::Drop { ttl, .. } => ttl.get(),
        }
    }

    /// Returns the non-zero TTL for active overrides, or `None` for [`Self::Revoke`].
    #[inline]
    pub const fn ttl(self) -> Option<OverrideTtl> {
        match self {
            Self::Revoke => None,
            Self::Allow { ttl } | Self::Drop { ttl, .. } => Some(ttl),
        }
    }

    /// Returns `true` only for [`Self::Drop`] with `send_rst == true`.
    #[inline]
    pub const fn send_rst(self) -> bool {
        matches!(self, Self::Drop { send_rst: true, .. })
    }
}

/// Fully validated override request passed from RPC/L2 into control-plane state and data plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedOverride {
    pub target: OverrideTarget,
    pub op: OverrideOp,
    pub priority: u32,
    pub reason: String,
    pub source_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_ttl_enforces_bounds() {
        assert!(OverrideTtl::new(0).is_err());
        assert!(OverrideTtl::new(MAX_OVERRIDE_TTL_SEC + 1).is_err());
        assert_eq!(OverrideTtl::new(1).unwrap().get(), 1);
        assert_eq!(
            OverrideTtl::new(MAX_OVERRIDE_TTL_SEC).unwrap().get(),
            MAX_OVERRIDE_TTL_SEC
        );
    }

    #[test]
    fn override_target_validates_flow_ip_and_cidr() {
        let f1 = OverrideTarget::from_flow_bytes(&[10, 0, 0, 1], &[1, 1, 1, 1], 50000, 443, 6, 42)
            .unwrap();
        let f2 = OverrideTarget::from_flow_bytes(&[1, 1, 1, 1], &[10, 0, 0, 1], 443, 50000, 6, 42)
            .unwrap();
        assert_eq!(f1, f2);
        assert_eq!(f1.mask_bit(), OVERRIDE_MASK_FLOW);
        assert_eq!(f1.category_slot(), 0);

        let v6_a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let v6_b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        assert!(OverrideTarget::from_flow_bytes(&v6_a, &v6_b, 1234, 443, 17, 4095).is_ok());

        // Mixed IPv4 + IPv6 must fail.
        assert!(OverrideTarget::from_flow_bytes(&[10, 0, 0, 1], &v6_b, 1000, 443, 6, 0).is_err());
        assert!(OverrideTarget::from_flow_bytes(&v6_a, &[10, 0, 0, 2], 1000, 443, 6, 0).is_err());
        // Bad lengths, ports, proto, VLAN ID > 4095 must fail.
        assert!(OverrideTarget::from_flow_bytes(&[10, 0, 0], &[1, 1, 1, 1], 1, 2, 6, 0).is_err());
        assert!(
            OverrideTarget::from_flow_bytes(&[10, 0, 0, 1], &[1, 1, 1, 1], 65_536, 2, 6, 0)
                .is_err()
        );
        assert!(
            OverrideTarget::from_flow_bytes(&[10, 0, 0, 1], &[1, 1, 1, 1], 1, 65_536, 6, 0)
                .is_err()
        );
        assert!(
            OverrideTarget::from_flow_bytes(&[10, 0, 0, 1], &[1, 1, 1, 1], 1, 2, 256, 0).is_err()
        );
        assert!(
            OverrideTarget::from_flow_bytes(&[10, 0, 0, 1], &[1, 1, 1, 1], 1, 2, 6, 4096).is_err()
        );

        let ip4 = OverrideTarget::parse_ip("192.0.2.1").unwrap();
        let ip6 = OverrideTarget::parse_ip("2001:db8::1").unwrap();
        assert_eq!(ip4.mask_bit(), OVERRIDE_MASK_IPV4);
        assert_eq!(ip4.category_slot(), 1);
        assert_eq!(ip6.mask_bit(), OVERRIDE_MASK_IPV6);
        assert_eq!(ip6.category_slot(), 2);
        assert!(OverrideTarget::parse_ip("not-an-ip").is_err());

        let c1 = OverrideTarget::parse_cidr("192.0.2.99/24").unwrap();
        let c2 = OverrideTarget::parse_cidr("192.0.2.0/24").unwrap();
        assert_eq!(c1, c2);
        assert_eq!(c1.mask_bit(), OVERRIDE_MASK_CIDR);
        assert_eq!(c1.category_slot(), 3);
        assert_eq!(c1.to_string(), "cidr:192.0.2.0/24");

        for bad_cidr in [
            "10.0.0.1",
            "10.0.0.0/33",
            "10.0.0.0/256",
            "10.0.0.0/+24",
            "10.0.0.0/",
            "10.0.0.0/24/8",
            "2001:db8::/129",
            "not-an-ip/16",
            "",
        ] {
            let err = OverrideTarget::parse_cidr(bad_cidr)
                .expect_err(&format!("expected err for {bad_cidr:?}"));
            assert!(matches!(
                err,
                ControlError::InvalidRequest {
                    field: "target.cidr",
                    ..
                }
            ));
        }
    }

    #[test]
    fn override_op_rejects_invalid_combinations() {
        assert_eq!(
            OverrideOp::from_parts(Action::Unspecified, 0, false).unwrap(),
            OverrideOp::Revoke
        );
        assert!(OverrideOp::Revoke.is_revoke());
        assert_eq!(OverrideOp::Revoke.ttl_sec(), 0);
        assert!(!OverrideOp::Revoke.send_rst());

        let allow = OverrideOp::from_parts(Action::Allow, 60, false).unwrap();
        assert!(allow.is_bypass());
        assert_eq!(allow.ttl_sec(), 60);
        assert!(!allow.send_rst());

        let drop_rst = OverrideOp::from_parts(Action::Drop, 120, true).unwrap();
        assert!(!drop_rst.is_bypass());
        assert_eq!(drop_rst.ttl_sec(), 120);
        assert!(drop_rst.send_rst());

        assert!(OverrideOp::from_parts(Action::Drop, 0, true).is_err());
        assert!(OverrideOp::from_parts(Action::Allow, 60, true).is_err());
        assert!(OverrideOp::from_parts(Action::Unspecified, 60, false).is_err());
        assert!(OverrideOp::from_parts(Action::ShadowLog, 60, false).is_err());
        assert!(OverrideOp::from_parts(Action::Drop, MAX_OVERRIDE_TTL_SEC + 1, false).is_err());
    }
}
