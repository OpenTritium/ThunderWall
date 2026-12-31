//! A protobuf flow carries packet-order, unpadded IP octets. The same validation
//! applies to control requests and telemetry consumed by the sidecar.

use thunderwall_common::{IpAddrPair, PacketMeta, VlanId};

use crate::FlowKey;

impl TryFrom<&FlowKey> for PacketMeta {
    type Error = String;

    fn try_from(key: &FlowKey) -> Result<Self, Self::Error> {
        let ips = IpAddrPair::from_slices(&key.src_ip, &key.dst_ip).ok_or_else(|| {
            format!(
                "flow.src_ip ({}B) and flow.dst_ip ({}B) must both be 4 bytes (IPv4) or both be 16 bytes (IPv6)",
                key.src_ip.len(), key.dst_ip.len(),
            )
        })?;
        let port = |value| {
            u16::try_from(value)
                .map_err(|_| format!("flow ports must be in 0..={}, got {value}", u16::MAX))
        };
        let ip_proto = u8::try_from(key.ip_proto).map_err(|_| {
            format!(
                "flow.ip_proto must be in 0..={}, got {}",
                u8::MAX,
                key.ip_proto
            )
        })?;
        let vlan = u16::try_from(key.vlan_id)
            .ok()
            .and_then(VlanId::new)
            .ok_or_else(|| {
                format!(
                    "flow.vlan_id must be in 0..={}, got {}",
                    VlanId::MAX,
                    key.vlan_id
                )
            })?;
        Ok(Self {
            ips,
            ip_proto,
            src_port: port(key.src_port)?,
            dst_port: port(key.dst_port)?,
            vlan_id: vlan.raw(),
        })
    }
}

impl From<PacketMeta> for FlowKey {
    fn from(packet: PacketMeta) -> Self {
        let (src_ip, dst_ip) = match packet.ips {
            IpAddrPair::V4(src, dst) => (src.octets().to_vec(), dst.octets().to_vec()),
            IpAddrPair::V6(src, dst) => (src.octets().to_vec(), dst.octets().to_vec()),
        };
        Self {
            src_ip,
            dst_ip,
            src_port: u32::from(packet.src_port),
            dst_port: u32::from(packet.dst_port),
            ip_proto: u32::from(packet.ip_proto),
            vlan_id: u32::from(packet.vlan_id),
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn rpc_octets_preserve_direction_family_and_zero_addresses() {
        let mapped = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped();
        for (ips, size) in [
            (
                IpAddrPair::V4(Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED),
                4,
            ),
            (IpAddrPair::V6(mapped, Ipv6Addr::UNSPECIFIED), 16),
        ] {
            let packet = PacketMeta {
                ips,
                ip_proto: u8::MAX,
                src_port: u16::MAX,
                dst_port: 0,
                vlan_id: VlanId::MAX,
            };
            for direction in [packet, packet.reversed()] {
                let wire = FlowKey::from(direction);
                assert_eq!(wire.src_ip.len(), size);
                assert_eq!(wire.dst_ip.len(), size);
                assert_eq!(PacketMeta::try_from(&wire), Ok(direction));
            }
        }
    }

    #[test]
    fn invalid_flow_fields_do_not_become_valid_packet_metadata() {
        let base = FlowKey::from(PacketMeta::from_ipv4(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::BROADCAST,
            1234,
            443,
            6,
            42,
        ));
        for bad in [
            FlowKey {
                src_ip: vec![0; 3],
                ..base.clone()
            },
            FlowKey {
                src_ip: vec![0; 16],
                ..base.clone()
            },
            FlowKey {
                dst_ip: vec![0; 16],
                ..base.clone()
            },
            FlowKey {
                src_port: 65_536,
                ..base.clone()
            },
            FlowKey {
                dst_port: 65_536,
                ..base.clone()
            },
            FlowKey {
                ip_proto: 256,
                ..base.clone()
            },
            FlowKey {
                vlan_id: 4096,
                ..base.clone()
            },
            FlowKey {
                vlan_id: 65_536,
                ..base
            },
        ] {
            assert!(PacketMeta::try_from(&bad).is_err());
        }
    }
}
