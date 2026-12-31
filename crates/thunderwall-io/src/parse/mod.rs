//! Zero-copy L2/L3/L4 Ethernet frame decoder with bounded VLAN and IPv6 extension-header walks.

use std::fmt;

use thunderwall_common::CanonicalFlowKey;
pub use thunderwall_common::{IpProto, NormFlags, TcpFlags, VlanId};

/// `EtherType` for `IPv4`.
pub const ETH_TYPE_IPV4: u16 = 0x0800;
/// `EtherType` for `ARP`.
pub const ETH_TYPE_ARP: u16 = 0x0806;
/// `EtherType` for IEEE `802.1Q` customer VLAN tag.
pub const ETH_TYPE_VLAN: u16 = 0x8100;
/// `EtherType` for `IPv6`.
pub const ETH_TYPE_IPV6: u16 = 0x86DD;
/// `EtherType` for IEEE `802.1ad` `QinQ` service VLAN tag.
pub const ETH_TYPE_QINQ: u16 = 0x88A8;
/// `EtherType` for `GRE` Transparent Ethernet Bridging (`GRETAP`).
pub const ETH_TYPE_TEB: u16 = 0x6558;

/// `IPv6` Hop-by-Hop Options extension header.
pub const IP_PROTO_HOPOPT: u8 = 0;
/// `ICMP` protocol number.
pub const IP_PROTO_ICMP: u8 = 1;
/// `IPv4`-in-`IP` (`IPIP`) encapsulation protocol number.
pub const IP_PROTO_IPIP: u8 = 4;
/// `TCP` protocol number.
pub const IP_PROTO_TCP: u8 = 6;
/// `UDP` protocol number.
pub const IP_PROTO_UDP: u8 = 17;
/// `IPv6` encapsulation (`6in4` / `6in6`) protocol number.
pub const IP_PROTO_IPV6_ENCAP: u8 = 41;
/// `IPv6` Routing extension header.
pub const IP_PROTO_ROUTING: u8 = 43;
/// `IPv6` Fragment extension header.
pub const IP_PROTO_FRAGMENT: u8 = 44;
/// Generic Routing Encapsulation (`GRE`) protocol number.
pub const IP_PROTO_GRE: u8 = 47;
/// Authentication Header (`AH`).
pub const IP_PROTO_AH: u8 = 51;
/// `ICMPv6` protocol number.
pub const IP_PROTO_ICMPV6: u8 = 58;
/// `IPv6` Destination Options extension header.
pub const IP_PROTO_DSTOPT: u8 = 60;

/// Maximum stacked VLAN tags (`802.1Q` / `QinQ`) allowed per frame.
pub const MAX_VLAN_TAGS: usize = 2;
/// Maximum `IPv6` extension headers walked per packet.
pub const MAX_IPV6_EXT_HEADERS: usize = 4;
/// Maximum nested L3 tunnel encapsulations (`GRE` / `IPIP` / `IPv6-in-IP`) allowed per frame.
pub const MAX_TUNNEL_LAYERS: usize = 2;

/// `TCP` FIN flag.
pub const TCP_FIN: u8 = 0x01;
/// `TCP` SYN flag.
pub const TCP_SYN: u8 = 0x02;
/// `TCP` RST flag.
pub const TCP_RST: u8 = 0x04;
/// `TCP` PSH flag.
pub const TCP_PSH: u8 = 0x08;
/// `TCP` ACK flag.
pub const TCP_ACK: u8 = 0x10;
/// `TCP` URG flag.
pub const TCP_URG: u8 = 0x20;

/// IPv4 options contain Loose or Strict Source Routing (`LSRR` `0x83` / `SSRR` `0x89`).
pub const NORM_IPV4_SOURCE_ROUTE: u16 = 1 << 0;
/// IPv4 options are truncated or contain an invalid TLV length.
pub const NORM_IPV4_MALFORMED_OPTS: u16 = 1 << 1;
/// TCP header reserved bits (`byte[12] & 0x0E`) are non-zero (preserves RFC 3540/9331 `0x01` `AccECN`).
pub const NORM_TCP_RESERVED_BITS: u16 = 1 << 2;
/// TCP control flags form an invalid or evasion combination.
pub const NORM_TCP_INVALID_FLAGS: u16 = 1 << 3;
/// TCP options are truncated, out-of-bounds, or violate fixed RFC option lengths.
pub const NORM_TCP_MALFORMED_OPTS: u16 = 1 << 4;
/// Bitmask of unambiguous L3/L4 normalization violations rejected in strict mode.
pub const NORM_STRICT_REJECT_MASK: u16 = NORM_IPV4_SOURCE_ROUTE
    | NORM_IPV4_MALFORMED_OPTS
    | NORM_TCP_RESERVED_BITS
    | NORM_TCP_INVALID_FLAGS
    | NORM_TCP_MALFORMED_OPTS;

/// IP header version discriminator (`IPv4` or `IPv6`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpVersion {
    V4 = 4,
    V6 = 6,
}

impl IpVersion {
    /// Returns the numeric wire IP version (`4` or `6`).
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl fmt::Display for IpVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 => f.write_str("IPv4"),
            Self::V6 => f.write_str("IPv6"),
        }
    }
}

/// Fragmentation metadata present only on fragmented `IPv4`/`IPv6` packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpFragInfo {
    /// Fragment offset in bytes (always a multiple of 8).
    pub offset: u16,
    /// `true` when the `MF` (More Fragments) flag is set.
    pub more_fragments: bool,
}

/// Parsed L4 header fields discriminated by transport protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L4Header<'a> {
    Tcp {
        src_port: u16,
        dst_port: u16,
        flags: TcpFlags,
        window: u16,
        options: &'a [u8],
        seq: u32,
        ack: u32,
        /// `true` when `TCP` `SYN` is set and the segment carries non-empty payload (e.g., TFO).
        syn_with_payload: bool,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
    },
    Other,
}

/// Decoded Ethernet frame returned by [`parse_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsedFrame<'a> {
    Ip(ParsedIp<'a>),
    Arp(ArpInfo),
}

/// Outer tunnel metadata captured from layer 1 when decapsulating `GRE` / `IPIP` / `IPv6-in-IP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunnelMeta {
    pub depth: u8,
    pub outer_proto: IpProto,
    pub outer_ip_version: IpVersion,
    pub outer_src_ip: [u8; 16],
    pub outer_dst_ip: [u8; 16],
    pub gre_key: Option<u32>,
}

/// Decoded `IPv4` or `IPv6` packet with zero-copy L4 payload slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedIp<'a> {
    pub flow_key: CanonicalFlowKey,
    pub is_forward: bool,
    /// Source MAC from outer Ethernet II (or inner Ethernet II for `GRETAP`).
    pub src_mac: [u8; 6],
    /// Outermost `VLAN` ID ([`VlanId::UNTAGGED`] when untagged).
    pub vlan_id: VlanId,
    pub ip_version: IpVersion,
    pub ip_proto: IpProto,
    /// `IPv4` TTL or `IPv6` Hop Limit.
    pub hop_limit: u8,
    pub l4: L4Header<'a>,
    pub fragment: Option<IpFragInfo>,
    /// Strict L3 (`IPv4` header), optional `GRE`, and L4 (`TCP`/`UDP` pseudo-header) checksum validity.
    ///
    /// For fragmented packets with `MF == 1` or `frag_offset > 0`, L4 checksum cannot be
    /// verified per fragment so `csum_valid` reflects the L3 header check only.
    pub csum_valid: bool,
    /// Bitmask of L3/L4 normalization anomalies observed across outer and inner layers.
    pub norm_flags: NormFlags,
    pub tunnel: Option<TunnelMeta>,
    pub l4_payload: &'a [u8],
}

impl ParsedIp<'_> {
    /// Returns the L4 source port (`0` for non-`TCP`/`UDP` protocols or non-first fragments).
    #[inline]
    pub const fn src_port(&self) -> u16 {
        match self.l4 {
            L4Header::Tcp { src_port, .. } | L4Header::Udp { src_port, .. } => src_port,
            L4Header::Other => 0,
        }
    }

    /// Returns the L4 destination port (`0` for non-`TCP`/`UDP` protocols or non-first fragments).
    #[inline]
    pub const fn dst_port(&self) -> u16 {
        match self.l4 {
            L4Header::Tcp { dst_port, .. } | L4Header::Udp { dst_port, .. } => dst_port,
            L4Header::Other => 0,
        }
    }

    /// Returns parsed `TCP` control flags ([`TcpFlags::EMPTY`] for non-`TCP` or non-first fragments).
    #[inline]
    pub const fn tcp_flags(&self) -> TcpFlags {
        match self.l4 {
            L4Header::Tcp { flags, .. } => flags,
            L4Header::Udp { .. } | L4Header::Other => TcpFlags::EMPTY,
        }
    }

    /// Returns `true` when this packet is an `IPv4` or `IPv6` fragment.
    #[inline]
    pub const fn is_fragment(&self) -> bool {
        self.fragment.is_some()
    }

    /// Returns the fragment offset in bytes (`0` when unfragmented or first fragment).
    #[inline]
    pub const fn frag_offset(&self) -> u16 {
        match self.fragment {
            Some(frag) => frag.offset,
            None => 0,
        }
    }

    /// Returns `true` when the `MF` (More Fragments) bit is set.
    #[inline]
    pub const fn more_fragments(&self) -> bool {
        match self.fragment {
            Some(frag) => frag.more_fragments,
            None => false,
        }
    }

    /// Returns `true` when `TCP` `SYN` is set and the segment carries non-empty payload.
    #[inline]
    pub const fn syn_with_payload(&self) -> bool {
        matches!(
            self.l4,
            L4Header::Tcp {
                syn_with_payload: true,
                ..
            }
        )
    }
}

/// Decoded Ethernet/`IPv4` `ARP` summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpInfo {
    pub sender_ip: [u8; 4],
    pub target_ip: [u8; 4],
    pub sender_mac: [u8; 6],
    /// Outermost VLAN ID (`0` when untagged).
    pub vlan_id: u16,
    pub op: u16,
}

/// Rejection reasons emitted by [`parse_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    TruncatedEthernet,
    TruncatedVlan,
    TooManyVlans,
    UnsupportedEtherType(u16),
    MalformedArp,
    TruncatedIpv4,
    InvalidIpv4Version(u8),
    InvalidIpv4Ihl(u8),
    InvalidIpv4TotalLen {
        total_len: u16,
        ihl: u8,
        available: usize,
    },
    TruncatedIpv6,
    InvalidIpv6Version(u8),
    InvalidIpv6PayloadLen {
        payload_len: u16,
        available: usize,
    },
    TooManyExtHeaders,
    TruncatedExtHeader,
    TruncatedTcp,
    InvalidTcpDataOffset(u8),
    TruncatedUdp,
    InvalidUdpLen {
        udp_len: u16,
        available: usize,
    },
    TooManyTunnels,
    TruncatedGre,
    MalformedGre,
    UnsupportedGreProtocol(u16),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedEthernet => f.write_str("truncated Ethernet header"),
            Self::TruncatedVlan => f.write_str("truncated VLAN tag"),
            Self::TooManyVlans => write!(f, "more than {MAX_VLAN_TAGS} stacked VLAN tags"),
            Self::UnsupportedEtherType(et) => write!(f, "unsupported EtherType: 0x{et:04x}"),
            Self::MalformedArp => f.write_str("malformed ARP packet"),
            Self::TruncatedIpv4 => f.write_str("truncated IPv4 header"),
            Self::InvalidIpv4Version(v) => write!(f, "invalid IPv4 version: {v}"),
            Self::InvalidIpv4Ihl(ihl) => write!(f, "invalid IPv4 IHL bytes: {ihl}"),
            Self::InvalidIpv4TotalLen {
                total_len,
                ihl,
                available,
            } => write!(
                f,
                "invalid IPv4 total_len {total_len} (ihl={ihl}, available={available})"
            ),
            Self::TruncatedIpv6 => f.write_str("truncated IPv6 header"),
            Self::InvalidIpv6Version(v) => write!(f, "invalid IPv6 version: {v}"),
            Self::InvalidIpv6PayloadLen {
                payload_len,
                available,
            } => write!(
                f,
                "invalid IPv6 payload_len {payload_len} (available={available})"
            ),
            Self::TooManyExtHeaders => {
                write!(f, "more than {MAX_IPV6_EXT_HEADERS} IPv6 extension headers")
            }
            Self::TruncatedExtHeader => f.write_str("truncated IPv6 extension header"),
            Self::TruncatedTcp => f.write_str("truncated TCP header"),
            Self::InvalidTcpDataOffset(off) => write!(f, "invalid TCP data offset words: {off}"),
            Self::TruncatedUdp => f.write_str("truncated UDP header"),
            Self::InvalidUdpLen { udp_len, available } => {
                write!(f, "invalid UDP length {udp_len} (available={available})")
            }
            Self::TooManyTunnels => {
                write!(f, "more than {MAX_TUNNEL_LAYERS} nested L3 tunnel layers")
            }
            Self::TruncatedGre => f.write_str("truncated GRE header"),
            Self::MalformedGre => f.write_str("malformed GRE header"),
            Self::UnsupportedGreProtocol(proto) => {
                write!(f, "unsupported GRE protocol type: 0x{proto:04x}")
            }
        }
    }
}

impl std::error::Error for ParseError {}

/// Parses an Ethernet II frame without heap allocation.
///
/// When one or two VLAN tags (`802.1Q` / `QinQ`) are present, `vlan_id` records the
/// outermost VLAN ID (`0` when untagged).
///
/// # Errors
/// Returns [`ParseError`] for truncated headers, disallowed `EtherType` values,
/// more than [`MAX_VLAN_TAGS`] VLAN tags, more than [`MAX_IPV6_EXT_HEADERS`] `IPv6`
/// extension headers, or malformed L3/L4 lengths.
pub fn parse_frame(frame: &[u8]) -> Result<ParsedFrame<'_>, ParseError> {
    let eth = parse_eth_header(frame)?;
    match eth.ethertype {
        ETH_TYPE_IPV4 | ETH_TYPE_IPV6 => {
            parse_ip_bounded(eth.src_mac, eth.vlan_id, eth.ethertype, eth.payload, false)
                .map(ParsedFrame::Ip)
        }
        ETH_TYPE_ARP => parse_arp(eth.payload, eth.vlan_id.raw()).map(ParsedFrame::Arp),
        other => Err(ParseError::UnsupportedEtherType(other)),
    }
}

/// Parses a raw L3 `IPv4` or `IPv6` packet (without Ethernet header) enforcing L3 and L4 checksums.
///
/// # Errors
/// Returns [`ParseError`] for empty buffers, unsupported IP versions, truncated headers,
/// more than [`MAX_IPV6_EXT_HEADERS`] `IPv6` extension headers, or malformed L3/L4 lengths.
pub fn parse_ip_packet(ip: &[u8]) -> Result<ParsedIp<'_>, ParseError> {
    parse_ip_packet_with_l4_csum(ip, false)
}

/// Parses a raw L3 `IPv4` or `IPv6` packet (without Ethernet header).
///
/// When `trust_l4_csum` is `true` (e.g. kernel reported `NFQA_SKB_CSUMNOTREADY` for
/// `CHECKSUM_PARTIAL` locally originated packets), L4 checksum mismatches are ignored while
/// `IPv4` header checksum validation remains enforced.
///
/// # Errors
/// Returns [`ParseError`] for empty buffers, unsupported IP versions, truncated headers,
/// more than [`MAX_IPV6_EXT_HEADERS`] `IPv6` extension headers, or malformed L3/L4 lengths.
pub fn parse_ip_packet_with_l4_csum(
    ip: &[u8],
    trust_l4_csum: bool,
) -> Result<ParsedIp<'_>, ParseError> {
    let Some(&first) = ip.first() else {
        return Err(ParseError::TruncatedIpv4);
    };
    let ethertype = match first >> 4 {
        4 => ETH_TYPE_IPV4,
        6 => ETH_TYPE_IPV6,
        other => return Err(ParseError::InvalidIpv4Version(other)),
    };
    parse_ip_bounded([0; 6], VlanId::UNTAGGED, ethertype, ip, trust_l4_csum)
}

mod ip;
mod l4;

use ip::parse_ip_bounded;
struct EthHeader<'a> {
    src_mac: [u8; 6],
    vlan_id: VlanId,
    ethertype: u16,
    payload: &'a [u8],
}

fn parse_eth_header(frame: &[u8]) -> Result<EthHeader<'_>, ParseError> {
    if frame.len() < 14 {
        return Err(ParseError::TruncatedEthernet);
    }

    let mut src_mac = [0u8; 6];
    src_mac.copy_from_slice(&frame[6..12]);
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14usize;
    let mut vlan_id = VlanId::UNTAGGED;
    let mut vlan_count = 0usize;

    while ethertype == ETH_TYPE_VLAN || ethertype == ETH_TYPE_QINQ {
        if vlan_count >= MAX_VLAN_TAGS {
            return Err(ParseError::TooManyVlans);
        }
        if frame.len() < offset + 4 {
            return Err(ParseError::TruncatedVlan);
        }
        let tci = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
        if vlan_count == 0 {
            vlan_id = VlanId::new(tci & 0x0FFF).unwrap_or(VlanId::UNTAGGED);
        }
        ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
        offset += 4;
        vlan_count += 1;
    }

    Ok(EthHeader {
        src_mac,
        vlan_id,
        ethertype,
        payload: &frame[offset..],
    })
}

fn parse_arp(payload: &[u8], vlan_id: u16) -> Result<ArpInfo, ParseError> {
    if payload.len() < 28 {
        return Err(ParseError::MalformedArp);
    }
    let htype = u16::from_be_bytes([payload[0], payload[1]]);
    let ptype = u16::from_be_bytes([payload[2], payload[3]]);
    let hlen = payload[4];
    let plen = payload[5];
    if htype != 1 || ptype != ETH_TYPE_IPV4 || hlen != 6 || plen != 4 {
        return Err(ParseError::MalformedArp);
    }

    let op = u16::from_be_bytes([payload[6], payload[7]]);
    let mut sender_mac = [0u8; 6];
    let mut sender_ip = [0u8; 4];
    let mut target_ip = [0u8; 4];
    sender_mac.copy_from_slice(&payload[8..14]);
    sender_ip.copy_from_slice(&payload[14..18]);
    target_ip.copy_from_slice(&payload[24..28]);

    Ok(ArpInfo {
        sender_ip,
        target_ip,
        sender_mac,
        vlan_id,
        op,
    })
}

#[cfg(test)]
mod tests;
