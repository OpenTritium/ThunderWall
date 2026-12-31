//! Ethernet/IPv4 ARP decoding.

use crate::{EtherType, MacAddr, wire::ARP_IPV4_LEN};
use core::net::Ipv4Addr;

/// ARP operation (`ar$op`) in host byte order. All 16 bits are preserved.
/// Constants mirror [Linux `ARPOP_*`](https://github.com/torvalds/linux/blob/master/include/uapi/linux/if_arp.h).
/// [IANA](https://www.iana.org/assignments/arp-parameters/) lists the full registry.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ArpOp(u16);

impl ArpOp {
    /// ARP request ([RFC 826](https://www.rfc-editor.org/rfc/rfc826.html)).
    pub const REQUEST: Self = Self(1);
    /// ARP reply.
    pub const REPLY: Self = Self(2);
    /// Reverse ARP request ([RFC 903](https://www.rfc-editor.org/rfc/rfc903.html)).
    pub const RREQUEST: Self = Self(3);
    /// Reverse ARP reply.
    pub const RREPLY: Self = Self(4);
    /// Inverse ARP request ([RFC 2390](https://www.rfc-editor.org/rfc/rfc2390.html)).
    pub const INREQUEST: Self = Self(8);
    /// Inverse ARP reply.
    pub const INREPLY: Self = Self(9);
    /// ATM ARP negative acknowledgment ([RFC 1577](https://www.rfc-editor.org/rfc/rfc1577.html)).
    pub const NAK: Self = Self(10);

    #[inline]
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn from_be_bytes(bytes: [u8; 2]) -> Self {
        Self(u16::from_be_bytes(bytes))
    }

    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    #[inline]
    pub const fn raw(self) -> u16 {
        self.0
    }
}

/// Ethernet/`IPv4` ARP summary from [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpInfo {
    /// Sender protocol address (`ar$spa`), `0.0.0.0` in an ARP Probe.
    pub sender_ip: Ipv4Addr,
    /// Target protocol address (`ar$tpa`).
    pub target_ip: Ipv4Addr,
    /// Sender hardware address (`ar$sha`).
    pub sender_mac: MacAddr,
    /// Target hardware address (`ar$tha`) as transmitted, including an all-zero address.
    pub target_mac: MacAddr,
    pub op: ArpOp,
}

impl ArpInfo {
    /// Decodes an Ethernet/`IPv4` ARP header, preserving unknown operation codes.
    #[inline]
    pub fn from_header(b: &[u8; ARP_IPV4_LEN]) -> Option<Self> {
        let htype = u16::from_be_bytes([b[0], b[1]]);
        let ptype = EtherType::from_be_bytes([b[2], b[3]]);
        if htype != 1 || ptype != EtherType::IPV4 || b[4] != 6 || b[5] != 4 {
            return None;
        }
        Some(Self {
            sender_ip: Ipv4Addr::new(b[14], b[15], b[16], b[17]),
            target_ip: Ipv4Addr::new(b[24], b[25], b[26], b[27]),
            sender_mac: MacAddr::new(b[8], b[9], b[10], b[11], b[12], b[13]),
            target_mac: MacAddr::new(b[18], b[19], b[20], b[21], b[22], b[23]),
            op: ArpOp::from_be_bytes([b[6], b[7]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_sender_and_target_in_packet_order() {
        let mut header = [0, 1, 8, 0, 6, 4, 0, 2, 2, 0, 0, 0, 0, 1, 192, 0, 2, 7, 2, 0, 0, 0, 0, 2, 192, 0, 2, 9];
        let arp = ArpInfo::from_header(&header).unwrap();
        assert_eq!(arp.sender_ip, Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!(arp.target_ip, Ipv4Addr::new(192, 0, 2, 9));
        assert_eq!(arp.sender_mac, MacAddr::new(2, 0, 0, 0, 0, 1));
        assert_eq!(arp.target_mac, MacAddr::new(2, 0, 0, 0, 0, 2));
        assert_eq!(arp.op, ArpOp::REPLY);
        header[5] = 16;
        assert!(ArpInfo::from_header(&header).is_none());
    }

    #[test]
    fn preserves_unrecognized_opcodes() {
        let mut header = [0; ARP_IPV4_LEN];
        header[..6].copy_from_slice(&[0, 1, 8, 0, 6, 4]);
        for raw in [0, 24, 0x1234, u16::MAX] {
            header[6..8].copy_from_slice(&raw.to_be_bytes());
            let op = ArpInfo::from_header(&header).unwrap().op;
            assert_eq!(op, ArpOp::new(raw));
            assert_eq!(op.raw(), raw);
            assert_eq!(op.to_be_bytes(), raw.to_be_bytes());
        }
    }
}
