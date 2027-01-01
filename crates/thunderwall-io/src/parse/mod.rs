//! Zero-copy L2/L3/L4 Ethernet frame decoder with bounded VLAN and IPv6 extension-header walks.

use std::{fmt, net::Ipv6Addr};
use thunderwall_common::{
    ArpInfo, CanonicalFlowKey, EtherType, IpAddrPair, IpProto, IpVersion, MacAddr, NormFlags, TcpFlags, VlanId,
    VlanStack,
    wire::{
        ETH_HDR_LEN, FRAG_UNIT, IPV4_FRAG_OFFSET_MASK, IPV4_MF, MAX_IPV6_EXT_HEADERS, MAX_VLAN_TAGS, VLAN_HDR_LEN,
        ethernet_addresses,
    },
};

/// Maximum nested L3 tunnel encapsulations (`GRE` / `IPIP` / `IPv6-in-IP`) allowed per frame.
const MAX_TUNNEL_LAYERS: usize = 2;

/// Fragmentation metadata present only on fragmented `IPv4`/`IPv6` packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpFragInfo {
    /// Fragment offset in bytes (always a multiple of 8).
    pub offset: u16,
    /// `true` when the `MF` (More Fragments) flag is set.
    pub more_fragments: bool,
}

impl IpFragInfo {
    /// Decodes the IPv4 Flags/Fragment Offset field. DF alone does not indicate a fragment.
    #[inline]
    pub const fn from_ipv4_field(field: u16) -> Option<Self> {
        if field & (IPV4_MF | IPV4_FRAG_OFFSET_MASK) == 0 {
            return None;
        }
        Some(Self { offset: (field & IPV4_FRAG_OFFSET_MASK) * FRAG_UNIT, more_fragments: field & IPV4_MF != 0 })
    }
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
    pub outer_ips: IpAddrPair,
    pub gre_key: Option<u32>,
}

/// Decoded `IPv4` or `IPv6` packet with zero-copy L4 payload slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedIp<'a> {
    pub flow_key: CanonicalFlowKey,
    pub is_forward: bool,
    /// Source MAC of the innermost Ethernet II header, or [`MacAddr::ZERO`] for bare IP packets.
    pub src_mac: MacAddr,
    /// Stacked `VLAN` tags in wire order (outermost first, [`VlanStack::EMPTY`] when untagged).
    pub vlan_stack: VlanStack,
    pub ip_proto: IpProto,
    /// Final destination when an active Routing header overrides the on-wire destination.
    routing_dst: Option<Ipv6Addr>,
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
    #[inline]
    pub const fn ip_version(&self) -> IpVersion {
        self.flow_key.ip_version()
    }

    /// Addresses and ports in packet order, including for reverse-direction traffic.
    #[inline]
    pub const fn packet_meta(&self) -> thunderwall_common::PacketMeta {
        thunderwall_common::PacketMeta::from_flow(&self.flow_key, self.is_forward)
    }

    /// Endpoints for upper-layer pseudo-headers, including deferred `ICMPv6` validation.
    /// Flow identity and policy use the on-wire addresses returned by [`Self::packet_meta`].
    #[inline]
    pub fn checksum_ips(&self) -> IpAddrPair {
        ipv6::checksum_ips(self.packet_meta().ips, self.routing_dst)
    }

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
        matches!(self.l4, L4Header::Tcp { syn_with_payload: true, .. })
    }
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
    InvalidIpv4TotalLen { total_len: u16, ihl: u8, available: usize },
    TruncatedIpv6,
    InvalidIpv6Version(u8),
    InvalidIpv6PayloadLen { payload_len: u16, available: usize },
    TooManyExtHeaders,
    TruncatedExtHeader,
    AlreadyFragmented,
    MalformedIpv6Routing,
    UnsupportedIpv6Routing(u8),
    TruncatedTcp,
    InvalidTcpDataOffset(u8),
    TruncatedUdp,
    InvalidUdpLen { udp_len: u16, available: usize },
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
            Self::InvalidIpv4TotalLen { total_len, ihl, available } => {
                write!(f, "invalid IPv4 total_len {total_len} (ihl={ihl}, available={available})")
            }
            Self::TruncatedIpv6 => f.write_str("truncated IPv6 header"),
            Self::InvalidIpv6Version(v) => write!(f, "invalid IPv6 version: {v}"),
            Self::InvalidIpv6PayloadLen { payload_len, available } => {
                write!(f, "invalid IPv6 payload_len {payload_len} (available={available})")
            }
            Self::TooManyExtHeaders => {
                write!(f, "more than {MAX_IPV6_EXT_HEADERS} IPv6 extension headers")
            }
            Self::TruncatedExtHeader => f.write_str("truncated IPv6 extension header"),
            Self::AlreadyFragmented => f.write_str("IPv6 packet already contains a Fragment header"),
            Self::MalformedIpv6Routing => f.write_str("malformed IPv6 Routing header"),
            Self::UnsupportedIpv6Routing(ty) => write!(f, "unsupported active IPv6 Routing type: {ty}"),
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
/// [`ParsedIp::vlan_stack`] records the VLAN tags from outermost to innermost. For ARP frames, use
/// [`parse_eth_header`] to read [`EthHeader::vlan_stack`].
///
/// # Errors
/// Returns [`ParseError`] for truncated headers, disallowed `EtherType` values,
/// more than [`MAX_VLAN_TAGS`] VLAN tags, more than [`MAX_IPV6_EXT_HEADERS`] `IPv6`
/// extension headers, or malformed L3/L4 lengths.
pub fn parse_frame(frame: &[u8]) -> Result<ParsedFrame<'_>, ParseError> {
    let eth = parse_eth_header(frame)?;
    match eth.ethertype {
        EtherType::IPV4 | EtherType::IPV6 => {
            parse_ip_bounded(eth.src_mac, eth.vlan_stack, eth.ethertype, eth.payload, false).map(ParsedFrame::Ip)
        }
        EtherType::ARP => {
            let arp = eth.payload.first_chunk().and_then(ArpInfo::from_header).ok_or(ParseError::MalformedArp)?;
            Ok(ParsedFrame::Arp(arp))
        }
        other => Err(ParseError::UnsupportedEtherType(other.raw())),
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
pub fn parse_ip_packet_with_l4_csum(ip: &[u8], trust_l4_csum: bool) -> Result<ParsedIp<'_>, ParseError> {
    let Some(&first) = ip.first() else {
        return Err(ParseError::TruncatedIpv4);
    };
    let ethertype = match first >> 4 {
        4 => EtherType::IPV4,
        6 => EtherType::IPV6,
        other => return Err(ParseError::InvalidIpv4Version(other)),
    };
    parse_ip_bounded(MacAddr::ZERO, VlanStack::EMPTY, ethertype, ip, trust_l4_csum)
}

mod ip;
mod ipv6;
mod l4;

use ip::parse_ip_bounded;
pub use ipv6::{Ipv6Fragment, Ipv6FragmentLayout, Ipv6FragmentPoint, find_ipv6_fragment, ipv6_fragment_layout};

/// Ethernet header after a bounded VLAN walk, with the original payload borrowed in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthHeader<'a> {
    pub src_mac: MacAddr,
    /// VLAN tags in wire order; the outermost tag supplies the flow key.
    pub vlan_stack: VlanStack,
    pub ethertype: EtherType,
    /// Bytes after the final `EtherType`, including any Ethernet padding.
    pub payload: &'a [u8],
}

/// Decodes just the Ethernet and VLAN headers, leaving higher layers untouched.
///
/// # Errors
/// Returns a truncation error for an incomplete header or [`ParseError::TooManyVlans`]
/// if the stack exceeds [`MAX_VLAN_TAGS`].
#[inline]
pub fn parse_eth_header(frame: &[u8]) -> Result<EthHeader<'_>, ParseError> {
    let header = frame.first_chunk::<ETH_HDR_LEN>().ok_or(ParseError::TruncatedEthernet)?;
    let (src_mac, _) = ethernet_addresses(header);
    let mut ethertype = EtherType::from_be_bytes([header[12], header[13]]);
    let mut offset = ETH_HDR_LEN;
    let mut vlan_stack = VlanStack::EMPTY;

    while ethertype.is_vlan() {
        let tci_off = offset;
        if frame.len() < tci_off + VLAN_HDR_LEN {
            if vlan_stack.as_slice().len() >= MAX_VLAN_TAGS {
                return Err(ParseError::TooManyVlans);
            }
            return Err(ParseError::TruncatedVlan);
        }
        let tci = u16::from_be_bytes([frame[tci_off], frame[tci_off + 1]]);
        if !vlan_stack.push(ethertype, VlanId::from_tci(tci)) {
            return Err(ParseError::TooManyVlans);
        }
        ethertype = EtherType::from_be_bytes([frame[tci_off + 2], frame[tci_off + 3]]);
        offset += VLAN_HDR_LEN;
    }

    Ok(EthHeader { src_mac, vlan_stack, ethertype, payload: &frame[offset..] })
}

#[cfg(test)]
mod tests;
