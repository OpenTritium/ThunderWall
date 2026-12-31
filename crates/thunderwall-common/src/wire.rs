//! Wire layout shared by XDP, packet decoders and frame writers. Lengths are in bytes.
//! Protocol numbers and flag bits belong to their corresponding types.

use crate::MacAddr;
use core::net::{Ipv4Addr, Ipv6Addr};

pub const ETH_HDR_LEN: usize = 14;
pub const VLAN_HDR_LEN: usize = 4;
/// Ethernet/`IPv4` ARP message length per [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html).
/// The fixed header takes 8 bytes. Sender and target each add a 6-byte MAC and a 4-byte `IPv4` address.
pub const ARP_IPV4_LEN: usize = 28;
pub const IPV4_MIN_HDR_LEN: usize = 20;
pub const IPV4_MAX_HDR_LEN: usize = 60;
pub const IPV6_HDR_LEN: usize = 40;
pub const IPV6_FRAG_HDR_LEN: usize = 8;
pub const TCP_MIN_HDR_LEN: usize = 20;
pub const TCP_MAX_HDR_LEN: usize = 60;
pub const TCP_MAX_OPTIONS_LEN: usize = TCP_MAX_HDR_LEN - TCP_MIN_HDR_LEN;
pub const UDP_HDR_LEN: usize = 8;

/// Fragment offsets in IPv4 and IPv6 count eight-byte blocks.
pub const FRAG_UNIT: u16 = 8;
pub const IPV4_FRAG_OFFSET_MASK: u16 = 0x1FFF;
pub const IPV4_MF: u16 = 1 << 13;
pub const IPV6_FRAG_OFFSET_MASK: u16 = !(FRAG_UNIT - 1);
pub const IPV6_MF: u16 = 1;

/// Shared XDP and user-space parser limits, inclusive.
pub const MAX_VLAN_TAGS: usize = 2;
pub const MAX_IPV6_EXT_HEADERS: usize = 4;

/// Returns `(source, destination)` in the same order as the IP helpers. Ethernet puts the destination first.
#[inline]
pub const fn ethernet_addresses(header: &[u8; ETH_HDR_LEN]) -> (MacAddr, MacAddr) {
    let src = MacAddr::new(header[6], header[7], header[8], header[9], header[10], header[11]);
    let dst = MacAddr::new(header[0], header[1], header[2], header[3], header[4], header[5]);
    (src, dst)
}

/// Reads addresses in packet order from the fixed portion of an IPv4 header.
#[inline]
pub const fn ipv4_addresses(header: &[u8; IPV4_MIN_HDR_LEN]) -> (Ipv4Addr, Ipv4Addr) {
    (
        Ipv4Addr::new(header[12], header[13], header[14], header[15]),
        Ipv4Addr::new(header[16], header[17], header[18], header[19]),
    )
}

/// Reads addresses in packet order from an IPv6 base header.
#[inline]
pub fn ipv6_addresses(header: &[u8; IPV6_HDR_LEN]) -> (Ipv6Addr, Ipv6Addr) {
    let mut src = [0; 16];
    let mut dst = [0; 16];
    src.copy_from_slice(&header[8..24]);
    dst.copy_from_slice(&header[24..40]);
    (Ipv6Addr::from(src), Ipv6Addr::from(dst))
}
