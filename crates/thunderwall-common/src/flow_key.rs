//! Typed bidirectional flow identity and the versioned, byte-exact BPF map key.

use crate::{IpAddrPair, IpProto, IpVersion, VlanId, hash::xxh64, ip::FlowIpBytes};
use core::{
    mem::offset_of,
    net::{Ipv4Addr, Ipv6Addr},
};

/// Directional packet metadata shared by policy, flow rechecks and telemetry.
/// Source and destination always follow the packet, including for reverse traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PacketMeta {
    pub ips: IpAddrPair,
    pub ip_proto: IpProto,
    pub src_port: u16,
    pub dst_port: u16,
    pub vlan_id: VlanId,
}

impl PacketMeta {
    /// Derives packet-order addresses and ports from a canonical flow key.
    #[inline]
    pub const fn from_flow(key: &CanonicalFlowKey, is_forward: bool) -> Self {
        let ordered = Self {
            ips: key.ips,
            ip_proto: key.ip_proto,
            src_port: key.ports[0],
            dst_port: key.ports[1],
            vlan_id: key.vlan_id,
        };
        if is_forward { ordered } else { ordered.reversed() }
    }

    #[inline]
    #[must_use]
    pub const fn reversed(self) -> Self {
        Self { ips: self.ips.reversed(), src_port: self.dst_port, dst_port: self.src_port, ..self }
    }

    /// Constructs metadata for an IPv4 packet.
    pub const fn from_ipv4(
        src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16, ip_proto: IpProto, vlan_id: VlanId,
    ) -> Self {
        Self { ips: IpAddrPair::V4(src_ip, dst_ip), ip_proto, src_port, dst_port, vlan_id }
    }

    /// Constructs metadata for an IPv6 packet.
    pub const fn from_ipv6(
        src_ip: Ipv6Addr, dst_ip: Ipv6Addr, src_port: u16, dst_port: u16, ip_proto: IpProto, vlan_id: VlanId,
    ) -> Self {
        Self { ips: IpAddrPair::V6(src_ip, dst_ip), ip_proto, src_port, dst_port, vlan_id }
    }
}

/// Symmetric flow identity. Packet direction is always stored separately.
/// The hot L1 slab needs a 40-byte key. Only [`WireFlowKey`] crosses the BPF ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CanonicalFlowKey {
    ips: IpAddrPair,
    ports: [u16; 2],
    ip_proto: IpProto,
    vlan_id: VlanId,
}

impl CanonicalFlowKey {
    /// Orders endpoints by (address, port). The result bit identifies the input direction.
    #[inline]
    pub fn from_endpoints(
        ips: IpAddrPair, src_port: u16, dst_port: u16, ip_proto: IpProto, vlan_id: VlanId,
    ) -> (Self, bool) {
        Self::from_packet(PacketMeta { ips, ip_proto, src_port, dst_port, vlan_id })
    }

    /// Canonicalizes packet metadata and reports whether the packet was forward.
    #[inline]
    pub fn from_packet(packet: PacketMeta) -> (Self, bool) {
        let PacketMeta { ips, ip_proto, src_port, dst_port, vlan_id } = packet;
        let is_forward = match ips {
            IpAddrPair::V4(src, dst) => (src.to_bits(), src_port) <= (dst.to_bits(), dst_port),
            IpAddrPair::V6(src, dst) => (src.octets(), src_port) <= (dst.octets(), dst_port),
        };
        let (ips, ports) =
            if is_forward { (ips, [src_port, dst_port]) } else { (ips.reversed(), [dst_port, src_port]) };
        (Self { ips, ports, ip_proto, vlan_id }, is_forward)
    }

    #[inline]
    pub fn from_ipv4(
        src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, ip_proto: IpProto, vlan_id: VlanId,
    ) -> (Self, bool) {
        Self::from_endpoints(IpAddrPair::V4(src, dst), src_port, dst_port, ip_proto, vlan_id)
    }

    #[inline]
    pub fn from_ipv6(
        src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16, ip_proto: IpProto, vlan_id: VlanId,
    ) -> (Self, bool) {
        Self::from_endpoints(IpAddrPair::V6(src, dst), src_port, dst_port, ip_proto, vlan_id)
    }

    /// Addresses ordered from endpoint 0 to endpoint 1.
    #[inline]
    pub const fn ip_pair(&self) -> IpAddrPair {
        self.ips
    }

    #[inline]
    pub const fn ip_version(&self) -> IpVersion {
        self.ips.version()
    }

    /// Ports in the same canonical order as [`Self::ip_pair`].
    #[inline]
    pub const fn port_pair(&self) -> [u16; 2] {
        self.ports
    }

    #[inline]
    pub const fn ip_proto(&self) -> IpProto {
        self.ip_proto
    }

    #[inline]
    pub const fn vlan_id(&self) -> VlanId {
        self.vlan_id
    }

    /// Stable identifier shared with counters read from a pinned BPF map.
    pub fn flow_id(&self) -> u64 {
        hash_flow_id(
            FlowIpBytes::encode(self.ips.src()).octets(),
            FlowIpBytes::encode(self.ips.dst()).octets(),
            self.ports,
            self.vlan_id.raw(),
            self.ip_proto.raw(),
            self.ip_version().as_u8(),
        )
    }

    /// Encode only when passing the key to BPF or deriving its stable telemetry ID.
    #[inline]
    pub const fn to_wire(&self) -> WireFlowKey {
        WireFlowKey {
            ep0_ip: FlowIpBytes::encode(self.ips.src()),
            ep1_ip: FlowIpBytes::encode(self.ips.dst()),
            ep0_port: self.ports[0],
            ep1_port: self.ports[1],
            vlan_id: self.vlan_id.raw(),
            ip_proto: self.ip_proto.raw(),
            ip_version: self.ip_version().as_u8(),
        }
    }
}

/// Pinned BPF map ABI. All bit patterns are valid here, even before validation.
/// Ports and VLAN use native byte order, address octets are in network order.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WireFlowKey {
    ep0_ip: FlowIpBytes,
    ep1_ip: FlowIpBytes,
    ep0_port: u16,
    ep1_port: u16,
    vlan_id: u16,
    ip_proto: u8,
    ip_version: u8,
}

const _: () = {
    assert!(size_of::<CanonicalFlowKey>() == 40 && align_of::<CanonicalFlowKey>() == 2);
    assert!(size_of::<WireFlowKey>() == 40 && align_of::<WireFlowKey>() == 2);
    assert!(offset_of!(WireFlowKey, ep0_ip) == 0);
    assert!(offset_of!(WireFlowKey, ep1_ip) == 16);
    assert!(offset_of!(WireFlowKey, ep0_port) == 32);
    assert!(offset_of!(WireFlowKey, ep1_port) == 34);
    assert!(offset_of!(WireFlowKey, vlan_id) == 36);
    assert!(offset_of!(WireFlowKey, ip_proto) == 38);
    assert!(offset_of!(WireFlowKey, ip_version) == 39);
};

/// Error returned when decoding an untrusted [`WireFlowKey`] fails validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WireFlowKeyError {
    /// `ip_version` was neither `4` (`IPv4`) nor `6` (`IPv6`).
    #[error("invalid IP version {0} in flow key")]
    InvalidIpVersion(u8),
    /// An IPv4 address slot had non-zero trailing padding bytes.
    #[error("non-zero IPv4 padding in flow key endpoint {endpoint}")]
    InvalidIpv4Padding { endpoint: u8 },
    /// `vlan_id` exceeded [`VlanId::MAX`].
    #[error("invalid VLAN ID {0} in flow key")]
    InvalidVlanId(u16),
    /// Endpoints were not ordered canonically by `(ip, port)`.
    #[error("flow key endpoints are not in canonical order")]
    NonCanonicalOrder,
}

impl WireFlowKey {
    /// Reject malformed keys instead of silently correcting the lookup key for a live map.
    ///
    /// # Errors
    /// Returns a [`WireFlowKeyError`] describing the first violated key invariant.
    pub fn decode(self) -> Result<CanonicalFlowKey, WireFlowKeyError> {
        let family = IpVersion::from_u8(self.ip_version).ok_or(WireFlowKeyError::InvalidIpVersion(self.ip_version))?;
        let ips = match family {
            IpVersion::V4 => IpAddrPair::V4(
                self.ep0_ip.decode_ipv4().ok_or(WireFlowKeyError::InvalidIpv4Padding { endpoint: 0 })?,
                self.ep1_ip.decode_ipv4().ok_or(WireFlowKeyError::InvalidIpv4Padding { endpoint: 1 })?,
            ),
            IpVersion::V6 => {
                IpAddrPair::V6(Ipv6Addr::from(*self.ep0_ip.octets()), Ipv6Addr::from(*self.ep1_ip.octets()))
            }
        };
        let vlan_id = VlanId::new(self.vlan_id).ok_or(WireFlowKeyError::InvalidVlanId(self.vlan_id))?;
        let (key, forward) =
            CanonicalFlowKey::from_endpoints(ips, self.ep0_port, self.ep1_port, IpProto::new(self.ip_proto), vlan_id);
        if forward { Ok(key) } else { Err(WireFlowKeyError::NonCanonicalOrder) }
    }

    /// Stable XXH64 telemetry identifier. Integers are hashed in network order.
    pub fn flow_id(&self) -> u64 {
        hash_flow_id(
            self.ep0_ip.octets(),
            self.ep1_ip.octets(),
            [self.ep0_port, self.ep1_port],
            self.vlan_id,
            self.ip_proto,
            self.ip_version,
        )
    }
}

fn hash_flow_id(
    ep0_ip: &[u8; 16], ep1_ip: &[u8; 16], ports: [u16; 2], vlan_id: u16, ip_proto: u8, ip_version: u8,
) -> u64 {
    let mut buf = [0u8; 40];
    buf[0..16].copy_from_slice(ep0_ip);
    buf[16..32].copy_from_slice(ep1_ip);
    buf[32..34].copy_from_slice(&ports[0].to_be_bytes());
    buf[34..36].copy_from_slice(&ports[1].to_be_bytes());
    buf[36..38].copy_from_slice(&vlan_id.to_be_bytes());
    buf[38..40].copy_from_slice(&[ip_proto, ip_version]);
    xxh64(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_key_roundtrips_without_losing_direction_or_family() {
        let pair4 = IpAddrPair::V4(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::LOCALHOST);
        let pair6 = IpAddrPair::V6(Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED);
        let vlan = VlanId::new(42).unwrap();
        for ips in [pair4, pair6] {
            let (key, forward) = CanonicalFlowKey::from_endpoints(ips, 4400, 80, IpProto::TCP, vlan);
            let input = PacketMeta { ips, ip_proto: IpProto::TCP, src_port: 4400, dst_port: 80, vlan_id: vlan };
            assert_eq!(PacketMeta::from_flow(&key, forward), input);
            assert_eq!(PacketMeta::from_flow(&key, !forward), input.reversed());
            let wire = key.to_wire();
            assert_eq!(wire.decode(), Ok(key));
            assert_eq!(wire.ip_version, ips.version().as_u8());
            assert_eq!(wire.ep0_port, 80);
            assert_eq!(wire.ep1_port, 4400);
            assert_eq!(wire.decode().unwrap().to_wire(), wire);
        }
    }

    #[test]
    fn telemetry_ids_match_pinned_key_encoding() {
        let vlan = VlanId::new(42).unwrap();
        for (ips, expected_id) in [
            (IpAddrPair::V4(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 2)), 0x3c79_3322_2542_7a36),
            (IpAddrPair::V6("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap()), 0x5787_a56a_3c22_ad71),
        ] {
            let (key, _) = CanonicalFlowKey::from_endpoints(ips, 50_123, 443, IpProto::TCP, vlan);
            let (reverse, _) = CanonicalFlowKey::from_endpoints(ips.reversed(), 443, 50_123, IpProto::TCP, vlan);
            assert_eq!(key.flow_id(), expected_id);
            assert_eq!(reverse.to_wire().flow_id(), expected_id);
        }
    }

    #[test]
    fn raw_key_rejects_unknown_versions_bad_padding_wrong_order_and_invalid_vlan() {
        let mut wire = CanonicalFlowKey::from_ipv4(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::BROADCAST,
            10,
            42,
            IpProto::UDP,
            VlanId::UNTAGGED,
        )
        .0
        .to_wire();
        assert_eq!(*wire.ep0_ip.octets(), [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(WireFlowKey::default().decode(), Err(WireFlowKeyError::InvalidIpVersion(0)));
        assert!(WireFlowKey { vlan_id: VlanId::MAX, ..wire }.decode().is_ok());
        assert_eq!(
            WireFlowKey { vlan_id: VlanId::MAX + 1, ..wire }.decode(),
            Err(WireFlowKeyError::InvalidVlanId(VlanId::MAX + 1))
        );
        let equal_ips = WireFlowKey { ep1_ip: wire.ep0_ip, ..wire };
        assert!(equal_ips.decode().is_ok());
        assert_eq!(WireFlowKey { ep0_port: 43, ..equal_ips }.decode(), Err(WireFlowKeyError::NonCanonicalOrder));
        assert_eq!(
            WireFlowKey { ep1_ip: FlowIpBytes::encode(Ipv6Addr::LOCALHOST.into()), ..wire }.decode(),
            Err(WireFlowKeyError::InvalidIpv4Padding { endpoint: 1 })
        );
        core::mem::swap(&mut wire.ep0_ip, &mut wire.ep1_ip);
        assert_eq!(wire.decode(), Err(WireFlowKeyError::NonCanonicalOrder));
        wire.ep0_ip = FlowIpBytes::encode(Ipv6Addr::LOCALHOST.into());
        assert_eq!(wire.decode(), Err(WireFlowKeyError::InvalidIpv4Padding { endpoint: 0 }));
    }
}
