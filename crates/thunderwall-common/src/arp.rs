//! Ethernet/IPv4 ARP decoding.

use crate::{EtherType, MacAddr, wire::ARP_IPV4_LEN};
use core::net::Ipv4Addr;

/// Ethernet/`IPv4` ARP summary from [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpInfo {
    /// Sender protocol address (`ar$spa`), `0.0.0.0` in an ARP Probe.
    pub sender_ip: Ipv4Addr,
    /// Target protocol address (`ar$tpa`).
    pub target_ip: Ipv4Addr,
    /// Sender hardware address (`ar$sha`) read from the ARP payload.
    pub sender_mac: MacAddr,
    /// Outermost VLAN ID (`0` when untagged).
    pub vlan_id: u16,
    pub op: u16,
}

impl ArpInfo {
    /// Accepts an Ethernet ARP header carrying two IPv4 addresses.
    #[inline]
    pub fn from_header(b: &[u8; ARP_IPV4_LEN], vlan_id: u16) -> Option<Self> {
        let htype = u16::from_be_bytes([b[0], b[1]]);
        let ptype = EtherType::from_be_bytes([b[2], b[3]]);
        if htype != 1 || ptype != EtherType::IPV4 || b[4] != 6 || b[5] != 4 {
            return None;
        }
        Some(Self {
            sender_ip: Ipv4Addr::new(b[14], b[15], b[16], b[17]),
            target_ip: Ipv4Addr::new(b[24], b[25], b[26], b[27]),
            sender_mac: MacAddr::new(b[8], b[9], b[10], b[11], b[12], b[13]),
            vlan_id,
            op: u16::from_be_bytes([b[6], b[7]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_sender_and_target_in_packet_order() {
        let mut header = [0, 1, 8, 0, 6, 4, 0, 2, 2, 0, 0, 0, 0, 1, 192, 0, 2, 7, 2, 0, 0, 0, 0, 2, 192, 0, 2, 9];
        let arp = ArpInfo::from_header(&header, 42).unwrap();
        assert_eq!(arp.sender_ip, Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!(arp.target_ip, Ipv4Addr::new(192, 0, 2, 9));
        assert_eq!(arp.sender_mac, MacAddr::new(2, 0, 0, 0, 0, 1));
        assert_eq!(arp.op, 2);
        assert_eq!(arp.vlan_id, 42);
        header[5] = 16;
        assert!(ArpInfo::from_header(&header, 42).is_none());
    }
}
