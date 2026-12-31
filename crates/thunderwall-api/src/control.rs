//! Shared control-plane action, override TTL cap, target, and operation validation primitives.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;

use thunderwall_common::{CanonicalFlowKey, IpCidr, OverrideMap};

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

/// Validated non-zero emergency override TTL in `1..=OverrideTtl::MAX_SEC`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OverrideTtl(NonZeroU32);

impl OverrideTtl {
    /// Maximum duration of an emergency override in seconds (24 hours).
    pub const MAX_SEC: u32 = 24 * 60 * 60;

    /// Validates that `ttl_sec` lies in `1..=OverrideTtl::MAX_SEC`.
    ///
    /// # Errors
    /// Returns [`ControlError::InvalidRequest`] with field `"ttl_sec"` when `ttl_sec` is `0` or
    /// exceeds [`OverrideTtl::MAX_SEC`].
    pub fn new(ttl_sec: u32) -> Result<Self, ControlError> {
        NonZeroU32::new(ttl_sec)
            .filter(|ttl| ttl.get() <= Self::MAX_SEC)
            .map(Self)
            .ok_or_else(|| {
                ControlError::invalid(
                    "ttl_sec",
                    format!("ttl_sec must be in 1..={}, got {ttl_sec}", Self::MAX_SEC),
                )
            })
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

    /// Returns the map family shared by the tracker and the XDP activity mask.
    #[inline]
    pub const fn map(self) -> OverrideMap {
        match self {
            Self::Flow(_) => OverrideMap::Flow,
            Self::Ip(IpAddr::V4(_)) => OverrideMap::Ipv4,
            Self::Ip(IpAddr::V6(_)) => OverrideMap::Ipv6,
            Self::Cidr(_) => OverrideMap::Cidr,
        }
    }
}

impl fmt::Display for OverrideTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Flow(k) => {
                let [port0, port1] = k.ports();
                let ep0 = SocketAddr::new(k.ips().src(), port0);
                let ep1 = SocketAddr::new(k.ips().dst(), port1);
                write!(f, "flow:{ep0}:{ep1}:{}:{}", k.ip_proto(), k.vlan_id())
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
    /// - `ttl_sec > OverrideTtl::MAX_SEC`,
    /// - `ttl_sec == 0 && send_rst`,
    /// - `action == Action::Allow && send_rst`, or
    /// - `ttl_sec > 0` with `Action::Unspecified` or `Action::ShadowLog`.
    pub fn from_parts(action: Action, ttl_sec: u32, send_rst: bool) -> Result<Self, ControlError> {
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
        assert!(OverrideTtl::new(OverrideTtl::MAX_SEC + 1).is_err());
        assert_eq!(OverrideTtl::new(1).unwrap().get(), 1);
        assert_eq!(
            OverrideTtl::new(OverrideTtl::MAX_SEC).unwrap().get(),
            OverrideTtl::MAX_SEC
        );
    }

    #[test]
    fn ipv6_flow_targets_format_canonical_socket_addresses() {
        let (key, _) = CanonicalFlowKey::from_ipv6(
            "2001:db8::2".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            50_000,
            443,
            17,
            42,
        );
        assert_eq!(
            OverrideTarget::Flow(key).to_string(),
            "flow:[2001:db8::1]:443:[2001:db8::2]:50000:17:42"
        );
    }

    #[test]
    fn override_target_validates_flow_ip_and_cidr() {
        let packet = thunderwall_common::PacketMeta::from_ipv4(
            [10, 0, 0, 1].into(),
            [1, 1, 1, 1].into(),
            50_000,
            443,
            6,
            42,
        );
        let flow = OverrideTarget::Flow(CanonicalFlowKey::from_packet(packet).0);
        assert_eq!(
            flow,
            OverrideTarget::Flow(CanonicalFlowKey::from_packet(packet.reversed()).0)
        );
        assert_eq!(flow.map().mask(), OverrideMap::Flow.mask());
        assert_eq!(flow.map() as usize, 0);
        assert_eq!(flow.to_string(), "flow:1.1.1.1:443:10.0.0.1:50000:6:42");

        let ip4 = OverrideTarget::parse_ip("192.0.2.1").unwrap();
        let ip6 = OverrideTarget::parse_ip("2001:db8::1").unwrap();
        assert_eq!(ip4.map().mask(), OverrideMap::Ipv4.mask());
        assert_eq!(ip4.map() as usize, 1);
        assert_eq!(ip6.map().mask(), OverrideMap::Ipv6.mask());
        assert_eq!(ip6.map() as usize, 2);
        assert!(OverrideTarget::parse_ip("not-an-ip").is_err());

        let c1 = OverrideTarget::parse_cidr("192.0.2.99/24").unwrap();
        let c2 = OverrideTarget::parse_cidr("192.0.2.0/24").unwrap();
        assert_eq!(c1, c2);
        assert_eq!(c1.map().mask(), OverrideMap::Cidr.mask());
        assert_eq!(c1.map() as usize, 3);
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
        assert!(OverrideOp::from_parts(Action::Drop, OverrideTtl::MAX_SEC + 1, false).is_err());
    }
}
