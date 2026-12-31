//! Typed bidirectional flow identity and the versioned, byte-exact BPF map key.

use core::mem::{align_of, offset_of, size_of};
use core::net::{Ipv4Addr, Ipv6Addr};

use crate::hash::Fnv1a64;
use crate::ip::FlowIpBytes;
use crate::{IpAddrPair, IpVersion};

/// Directional packet metadata shared by policy, flow rechecks and telemetry.
/// Source and destination always follow the packet, including for reverse traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PacketMeta {
    pub ips: IpAddrPair,
    pub ip_proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub vlan_id: u16,
}

impl PacketMeta {
    /// Derives packet-order addresses and ports from a canonical flow key.
    #[inline]
    pub const fn from_flow(key: &CanonicalFlowKey, is_forward: bool) -> Self {
        if is_forward { key.0 } else { key.0.reversed() }
    }

    #[inline]
    #[must_use]
    pub const fn reversed(self) -> Self {
        Self {
            ips: self.ips.reversed(),
            src_port: self.dst_port,
            dst_port: self.src_port,
            ..self
        }
    }

    /// Constructs metadata for an IPv4 packet.
    pub const fn from_ipv4(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        vlan_id: u16,
    ) -> Self {
        Self {
            ips: IpAddrPair::V4(src_ip, dst_ip),
            ip_proto,
            src_port,
            dst_port,
            vlan_id,
        }
    }

    /// Constructs metadata for an IPv6 packet.
    pub const fn from_ipv6(
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        vlan_id: u16,
    ) -> Self {
        Self {
            ips: IpAddrPair::V6(src_ip, dst_ip),
            ip_proto,
            src_port,
            dst_port,
            vlan_id,
        }
    }
}

/// Symmetric flow identity. Packet direction is always stored separately.
/// The hot L1 slab needs a 40-byte key. Only [`WireFlowKey`] crosses the BPF ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CanonicalFlowKey(PacketMeta);

impl Default for CanonicalFlowKey {
    fn default() -> Self {
        Self::from_ipv4(Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, 0, 0, 0, 0).0
    }
}

impl CanonicalFlowKey {
    /// Orders endpoints by (address, port). The result bit identifies the input direction.
    #[inline]
    pub fn from_endpoints(
        ips: IpAddrPair,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        vlan_id: u16,
    ) -> (Self, bool) {
        Self::from_packet(PacketMeta {
            ips,
            ip_proto,
            src_port,
            dst_port,
            vlan_id,
        })
    }

    /// Canonicalizes packet metadata and reports whether the packet was forward.
    #[inline]
    pub fn from_packet(packet: PacketMeta) -> (Self, bool) {
        let PacketMeta {
            ips,
            src_port,
            dst_port,
            ..
        } = packet;
        let is_forward = match ips {
            IpAddrPair::V4(src, dst) => (src.to_bits(), src_port) <= (dst.to_bits(), dst_port),
            IpAddrPair::V6(src, dst) => (src.octets(), src_port) <= (dst.octets(), dst_port),
        };
        let ordered = if is_forward {
            packet
        } else {
            packet.reversed()
        };
        (Self(ordered), is_forward)
    }

    #[inline]
    pub fn from_ipv4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        vlan_id: u16,
    ) -> (Self, bool) {
        Self::from_endpoints(
            IpAddrPair::V4(src, dst),
            src_port,
            dst_port,
            ip_proto,
            vlan_id,
        )
    }

    #[inline]
    pub fn from_ipv6(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        vlan_id: u16,
    ) -> (Self, bool) {
        Self::from_endpoints(
            IpAddrPair::V6(src, dst),
            src_port,
            dst_port,
            ip_proto,
            vlan_id,
        )
    }

    /// Addresses ordered from endpoint 0 to endpoint 1.
    #[inline]
    pub const fn ips(&self) -> IpAddrPair {
        self.0.ips
    }

    #[inline]
    pub const fn ip_version(&self) -> IpVersion {
        self.0.ips.version()
    }

    /// Ports in the same canonical order as [`Self::ips`].
    #[inline]
    pub const fn ports(&self) -> [u16; 2] {
        [self.0.src_port, self.0.dst_port]
    }

    #[inline]
    pub const fn ip_proto(&self) -> u8 {
        self.0.ip_proto
    }

    #[inline]
    pub const fn vlan_id(&self) -> u16 {
        self.0.vlan_id
    }

    /// Stable identifier shared with counters read from a pinned BPF map.
    pub fn flow_id(&self) -> u64 {
        self.to_wire().flow_id()
    }

    /// Encode only when passing the key to BPF or deriving its stable telemetry ID.
    #[inline]
    pub const fn to_wire(&self) -> WireFlowKey {
        WireFlowKey {
            ep0_ip: FlowIpBytes::encode(self.0.ips.src()),
            ep1_ip: FlowIpBytes::encode(self.0.ips.dst()),
            ep0_port: self.0.src_port,
            ep1_port: self.0.dst_port,
            vlan_id: self.0.vlan_id,
            ip_proto: self.0.ip_proto,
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
    assert!(size_of::<WireFlowKey>() == 40 && align_of::<WireFlowKey>() == 2);
    assert!(offset_of!(WireFlowKey, ep0_ip) == 0);
    assert!(offset_of!(WireFlowKey, ep1_ip) == 16);
    assert!(offset_of!(WireFlowKey, ep0_port) == 32);
    assert!(offset_of!(WireFlowKey, ep1_port) == 34);
    assert!(offset_of!(WireFlowKey, vlan_id) == 36);
    assert!(offset_of!(WireFlowKey, ip_proto) == 38);
    assert!(offset_of!(WireFlowKey, ip_version) == 39);
};

impl WireFlowKey {
    /// Reject malformed keys instead of silently correcting the lookup key for a live map.
    pub fn decode(self) -> Option<CanonicalFlowKey> {
        let family = IpVersion::from_u8(self.ip_version)?;
        let ips = IpAddrPair::new(self.ep0_ip.decode(family)?, self.ep1_ip.decode(family)?)?;
        let (key, forward) = CanonicalFlowKey::from_endpoints(
            ips,
            self.ep0_port,
            self.ep1_port,
            self.ip_proto,
            self.vlan_id,
        );
        forward.then_some(key)
    }

    /// Stable FNV-1a telemetry identifier. Integers are hashed in network order.
    pub fn flow_id(&self) -> u64 {
        let mut hash = Fnv1a64::new();
        hash.update(self.ep0_ip.octets());
        hash.update(self.ep1_ip.octets());
        hash.update(&self.ep0_port.to_be_bytes());
        hash.update(&self.ep1_port.to_be_bytes());
        hash.update(&self.vlan_id.to_be_bytes());
        hash.update(&[self.ip_proto, self.ip_version]);
        hash.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_key_roundtrips_without_losing_direction_or_family() {
        let pair4 = IpAddrPair::V4(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::LOCALHOST);
        let pair6 = IpAddrPair::V6(Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED);
        for ips in [pair4, pair6] {
            let (key, forward) = CanonicalFlowKey::from_endpoints(ips, 4400, 80, 6, 42);
            let input = PacketMeta {
                ips,
                ip_proto: 6,
                src_port: 4400,
                dst_port: 80,
                vlan_id: 42,
            };
            assert_eq!(PacketMeta::from_flow(&key, forward), input);
            assert_eq!(PacketMeta::from_flow(&key, !forward), input.reversed());
            let wire = key.to_wire();
            assert_eq!(wire.decode(), Some(key));
            assert_eq!(wire.ip_version, ips.version().as_u8());
            assert_eq!(wire.ep0_port, 80);
            assert_eq!(wire.ep1_port, 4400);
            assert_eq!(wire.decode().unwrap().to_wire(), wire);
        }
    }

    #[test]
    fn telemetry_ids_match_pinned_key_encoding() {
        for (ips, expected_id) in [
            (
                IpAddrPair::V4(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 2)),
                0x5f26_8de5_61a6_b5bb,
            ),
            (
                IpAddrPair::V6(
                    "2001:db8::1".parse().unwrap(),
                    "2001:db8::2".parse().unwrap(),
                ),
                0xcda4_5fd9_3a82_ff04,
            ),
        ] {
            let (key, _) = CanonicalFlowKey::from_endpoints(ips, 50_123, 443, 6, 42);
            let (reverse, _) = CanonicalFlowKey::from_endpoints(ips.reversed(), 443, 50_123, 6, 42);
            assert_eq!(key.flow_id(), expected_id);
            assert_eq!(reverse.to_wire().flow_id(), expected_id);
        }
    }

    #[test]
    fn raw_key_rejects_unknown_versions_bad_padding_and_wrong_order() {
        let mut wire =
            CanonicalFlowKey::from_ipv4(Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST, 10, 42, 17, 0)
                .0
                .to_wire();
        assert_eq!(
            *wire.ep0_ip.octets(),
            [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert!(WireFlowKey::default().decode().is_none());
        let equal_ips = WireFlowKey {
            ep1_ip: wire.ep0_ip,
            ..wire
        };
        assert!(equal_ips.decode().is_some());
        assert!(
            WireFlowKey {
                ep0_port: 43,
                ..equal_ips
            }
            .decode()
            .is_none()
        );
        core::mem::swap(&mut wire.ep0_ip, &mut wire.ep1_ip);
        assert!(wire.decode().is_none());
        wire.ep0_ip = FlowIpBytes::encode(Ipv6Addr::LOCALHOST.into());
        assert!(wire.decode().is_none());
    }
}
