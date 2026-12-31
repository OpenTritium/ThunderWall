//! Ethernet/IPv4 ARP decoding shared by XDP and the userspace parser.

use core::mem::{align_of, size_of};
use core::net::Ipv4Addr;

use crate::{EtherType, MacAddr, wire::ARP_IPV4_LEN};

/// Decoded Ethernet/`IPv4` `ARP` summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpInfo {
    pub sender_ip: Ipv4Addr,
    pub target_ip: Ipv4Addr,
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

    #[inline]
    pub const fn to_wire(&self) -> ArpSummaryEvent {
        ArpSummaryEvent {
            sender_ip: self.sender_ip.octets(),
            target_ip: self.target_ip.octets(),
            sender_mac: self.sender_mac.octets(),
            vlan_id: self.vlan_id,
            op: self.op,
            reserved: 0,
        }
    }
}

/// Compact ARP metadata emitted from L0 to Core 0 via `BPF_MAP_TYPE_RINGBUF`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArpSummaryEvent {
    sender_ip: [u8; 4],
    target_ip: [u8; 4],
    sender_mac: [u8; 6],
    vlan_id: u16,
    op: u16,
    reserved: u16,
}

const _: () = assert!(size_of::<ArpSummaryEvent>() == 20 && align_of::<ArpSummaryEvent>() == 2);

impl ArpSummaryEvent {
    pub fn decode(self) -> ArpInfo {
        ArpInfo {
            sender_ip: self.sender_ip.into(),
            target_ip: self.target_ip.into(),
            sender_mac: MacAddr::from_octets(self.sender_mac),
            vlan_id: self.vlan_id,
            op: self.op,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_header_and_ring_buffer_agree_on_address_order() {
        let mut header = [0, 1, 8, 0, 6, 4, 0, 2, 2, 0, 0, 0, 0, 1, 192, 0, 2, 7, 2, 0, 0, 0, 0, 2, 192, 0, 2, 9];
        let arp = ArpInfo::from_header(&header, 42).unwrap();
        assert_eq!(arp.sender_ip, Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!(arp.target_ip, Ipv4Addr::new(192, 0, 2, 9));
        assert_eq!(arp.sender_mac, MacAddr::new(2, 0, 0, 0, 0, 1));
        assert_eq!(arp.to_wire().sender_mac, [2, 0, 0, 0, 0, 1]);
        assert_eq!(arp.op, 2);
        assert_eq!(arp.vlan_id, 42);
        assert_eq!(arp.to_wire().decode(), arp);
        header[5] = 16;
        assert!(ArpInfo::from_header(&header, 42).is_none());
    }
}
