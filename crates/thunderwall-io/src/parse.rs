//! Zero-copy L2/L3/L4 Ethernet frame decoder with bounded VLAN and IPv6 extension-header walks.

use std::fmt;

use thunderwall_common::CanonicalFlowKey;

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

/// Decoded Ethernet frame returned by [`parse_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsedFrame<'a> {
    Ip(ParsedIp<'a>),
    Arp(ArpInfo),
}

/// Outer tunnel metadata captured from layer 1 when decapsulating `GRE` / `IPIP` / `IPv6-in-IP`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TunnelMeta {
    pub depth: u8,
    pub outer_proto: u8,
    pub outer_ip_version: u8,
    pub outer_src_ip: [u8; 16],
    pub outer_dst_ip: [u8; 16],
    pub gre_key: u32,
    pub has_gre_key: bool,
}

/// Decoded `IPv4` or `IPv6` packet with zero-copy L4 payload slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)]
pub struct ParsedIp<'a> {
    pub flow_key: CanonicalFlowKey,
    pub is_forward: bool,
    /// Source MAC from outer Ethernet II (or inner Ethernet II for `GRETAP`).
    pub src_mac: [u8; 6],
    /// Outermost VLAN ID (`0` when untagged).
    pub vlan_id: u16,
    pub ip_version: u8,
    pub ip_proto: u8,
    /// `IPv4` TTL or `IPv6` Hop Limit.
    pub hop_limit: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub tcp_window: u16,
    pub tcp_options: &'a [u8],
    pub seq: u32,
    pub ack: u32,
    /// `true` when `TCP` `SYN` is set and the segment carries non-empty payload (e.g., TFO).
    pub syn_with_payload: bool,
    pub is_fragment: bool,
    pub frag_offset: u16,
    pub more_fragments: bool,
    /// Strict L3 (`IPv4` header), optional `GRE`, and L4 (`TCP`/`UDP` pseudo-header) checksum validity.
    ///
    /// For fragmented packets with `MF == 1` or `frag_offset > 0`, L4 checksum cannot be
    /// verified per fragment so `csum_valid` reflects the L3 header check only.
    pub csum_valid: bool,
    pub tunnel: TunnelMeta,
    pub l4_payload: &'a [u8],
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
            parse_ip_bounded(eth.src_mac, eth.vlan_id, eth.ethertype, eth.payload)
                .map(ParsedFrame::Ip)
        }
        ETH_TYPE_ARP => parse_arp(eth.payload, eth.vlan_id).map(ParsedFrame::Arp),
        other => Err(ParseError::UnsupportedEtherType(other)),
    }
}

struct EthHeader<'a> {
    src_mac: [u8; 6],
    vlan_id: u16,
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
    let mut vlan_id = 0u16;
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
            vlan_id = tci & 0x0FFF;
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

struct IpLayer<'a> {
    ip_version: u8,
    ip_proto: u8,
    hop_limit: u8,
    addrs: IpAddrPair,
    is_fragment: bool,
    frag_offset: u16,
    more_fragments: bool,
    hdr_csum_valid: bool,
    payload: &'a [u8],
}

#[expect(clippy::too_many_lines)]
fn parse_ip_bounded(
    mut src_mac: [u8; 6],
    mut vlan_id: u16,
    mut ethertype: u16,
    mut payload: &[u8],
) -> Result<ParsedIp<'_>, ParseError> {
    let mut tunnel = TunnelMeta::default();
    let mut outer_csum_valid = true;

    loop {
        let layer = match ethertype {
            ETH_TYPE_IPV4 => parse_ipv4_layer(payload)?,
            ETH_TYPE_IPV6 => parse_ipv6_layer(payload)?,
            other => return Err(ParseError::UnsupportedEtherType(other)),
        };

        let is_tunnel = matches!(
            layer.ip_proto,
            IP_PROTO_IPIP | IP_PROTO_IPV6_ENCAP | IP_PROTO_GRE
        );
        if !layer.is_fragment && is_tunnel {
            let next_depth = tunnel.depth.saturating_add(1);
            if usize::from(next_depth) > MAX_TUNNEL_LAYERS {
                return Err(ParseError::TooManyTunnels);
            }
            outer_csum_valid &= layer.hdr_csum_valid;
            let (outer_src_ip, outer_dst_ip) = layer.addrs.as_ipv6_bytes();
            let (next_mac, next_vlan, next_et, next_payload, gre_key, has_gre_key) = match layer
                .ip_proto
            {
                IP_PROTO_IPIP => (src_mac, vlan_id, ETH_TYPE_IPV4, layer.payload, 0, false),
                IP_PROTO_IPV6_ENCAP => (src_mac, vlan_id, ETH_TYPE_IPV6, layer.payload, 0, false),
                IP_PROTO_GRE => {
                    let gre = parse_gre(layer.payload)?;
                    outer_csum_valid &= gre.csum_valid;
                    match gre.proto_type {
                        ETH_TYPE_IPV4 | ETH_TYPE_IPV6 => (
                            src_mac,
                            vlan_id,
                            gre.proto_type,
                            gre.payload,
                            gre.key,
                            gre.has_key,
                        ),
                        ETH_TYPE_TEB => {
                            let inner = parse_eth_header(gre.payload)?;
                            if inner.ethertype != ETH_TYPE_IPV4 && inner.ethertype != ETH_TYPE_IPV6
                            {
                                return Err(ParseError::UnsupportedGreProtocol(inner.ethertype));
                            }
                            (
                                inner.src_mac,
                                inner.vlan_id,
                                inner.ethertype,
                                inner.payload,
                                gre.key,
                                gre.has_key,
                            )
                        }
                        other => return Err(ParseError::UnsupportedGreProtocol(other)),
                    }
                }
                _ => unreachable!(),
            };

            if tunnel.depth == 0 {
                tunnel = TunnelMeta {
                    depth: next_depth,
                    outer_proto: layer.ip_proto,
                    outer_ip_version: layer.ip_version,
                    outer_src_ip,
                    outer_dst_ip,
                    gre_key,
                    has_gre_key,
                };
            } else {
                tunnel.depth = next_depth;
            }
            src_mac = next_mac;
            vlan_id = next_vlan;
            ethertype = next_et;
            payload = next_payload;
            continue;
        }

        let l4 = if layer.is_fragment && layer.frag_offset > 0 {
            L4Info {
                src_port: 0,
                dst_port: 0,
                tcp_flags: 0,
                tcp_window: 0,
                tcp_options: &[],
                seq: 0,
                ack: 0,
                syn_with_payload: false,
                csum_valid: true,
                l4_payload: layer.payload,
            }
        } else {
            parse_l4(
                layer.ip_proto,
                layer.payload,
                &layer.addrs,
                layer.is_fragment,
            )?
        };

        let (src_ip, dst_ip) = layer.addrs.as_ipv6_bytes();
        let (flow_key, is_forward) = CanonicalFlowKey::from_endpoints(
            src_ip,
            dst_ip,
            l4.src_port,
            l4.dst_port,
            layer.ip_proto,
            layer.ip_version,
            vlan_id,
        );

        return Ok(ParsedIp {
            flow_key,
            is_forward,
            src_mac,
            vlan_id,
            ip_version: layer.ip_version,
            ip_proto: layer.ip_proto,
            hop_limit: layer.hop_limit,
            src_port: l4.src_port,
            dst_port: l4.dst_port,
            tcp_flags: l4.tcp_flags,
            tcp_window: l4.tcp_window,
            tcp_options: l4.tcp_options,
            seq: l4.seq,
            ack: l4.ack,
            syn_with_payload: l4.syn_with_payload,
            is_fragment: layer.is_fragment,
            frag_offset: layer.frag_offset,
            more_fragments: layer.more_fragments,
            csum_valid: outer_csum_valid && layer.hdr_csum_valid && l4.csum_valid,
            tunnel,
            l4_payload: l4.l4_payload,
        });
    }
}

struct GreInfo<'a> {
    proto_type: u16,
    key: u32,
    has_key: bool,
    csum_valid: bool,
    payload: &'a [u8],
}

fn parse_gre(payload: &[u8]) -> Result<GreInfo<'_>, ParseError> {
    if payload.len() < 4 {
        return Err(ParseError::TruncatedGre);
    }
    let flags0 = payload[0];
    let flags1 = payload[1];
    // RFC 2784 / RFC 2890: version must be 0; reject routing (0x40) and reserved bits.
    if (flags0 & 0x4F) != 0 || flags1 != 0 {
        return Err(ParseError::MalformedGre);
    }
    let has_csum = (flags0 & 0x80) != 0;
    let has_key = (flags0 & 0x20) != 0;
    let has_seq = (flags0 & 0x10) != 0;
    let hdr_len =
        4 + usize::from(has_csum) * 4 + usize::from(has_key) * 4 + usize::from(has_seq) * 4;
    if payload.len() < hdr_len {
        return Err(ParseError::TruncatedGre);
    }
    let csum_valid = !has_csum || ones_complement_valid(0, payload);
    let key = if has_key {
        let off = if has_csum { 8 } else { 4 };
        u32::from_be_bytes([
            payload[off],
            payload[off + 1],
            payload[off + 2],
            payload[off + 3],
        ])
    } else {
        0
    };
    let proto_type = u16::from_be_bytes([payload[2], payload[3]]);
    Ok(GreInfo {
        proto_type,
        key,
        has_key,
        csum_valid,
        payload: &payload[hdr_len..],
    })
}

struct L4Info<'a> {
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    tcp_window: u16,
    tcp_options: &'a [u8],
    seq: u32,
    ack: u32,
    syn_with_payload: bool,
    csum_valid: bool,
    l4_payload: &'a [u8],
}

enum IpAddrPair {
    V4([u8; 4], [u8; 4]),
    V6([u8; 16], [u8; 16]),
}

impl IpAddrPair {
    fn is_ipv4(&self) -> bool {
        matches!(self, Self::V4(_, _))
    }

    fn as_ipv6_bytes(&self) -> ([u8; 16], [u8; 16]) {
        match *self {
            Self::V4(src, dst) => {
                let mut s = [0u8; 16];
                let mut d = [0u8; 16];
                s[..4].copy_from_slice(&src);
                d[..4].copy_from_slice(&dst);
                (s, d)
            }
            Self::V6(src, dst) => (src, dst),
        }
    }

    fn pseudo_sum(&self, proto: u8, len: u32) -> u32 {
        match *self {
            Self::V4(src, dst) => sum_bytes(&src) + sum_bytes(&dst) + u32::from(proto) + len,
            Self::V6(src, dst) => {
                sum_bytes(&src) + sum_bytes(&dst) + (len >> 16) + (len & 0xFFFF) + u32::from(proto)
            }
        }
    }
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

fn parse_ipv4_layer(ip: &[u8]) -> Result<IpLayer<'_>, ParseError> {
    if ip.len() < 20 {
        return Err(ParseError::TruncatedIpv4);
    }
    let version = ip[0] >> 4;
    if version != 4 {
        return Err(ParseError::InvalidIpv4Version(version));
    }
    let ihl = (ip[0] & 0x0F) * 4;
    if !(20..=60).contains(&ihl) {
        return Err(ParseError::InvalidIpv4Ihl(ihl));
    }
    let ihl_len = usize::from(ihl);
    if ip.len() < ihl_len {
        return Err(ParseError::TruncatedIpv4);
    }

    let total_len = u16::from_be_bytes([ip[2], ip[3]]);
    let total_len_usize = usize::from(total_len);
    if total_len_usize < ihl_len || total_len_usize > ip.len() {
        return Err(ParseError::InvalidIpv4TotalLen {
            total_len,
            ihl,
            available: ip.len(),
        });
    }

    let hdr_csum_valid = ones_complement_valid(0, &ip[..ihl_len]);
    let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
    let more_fragments = (flags_frag & 0x2000) != 0;
    let frag_offset = (flags_frag & 0x1FFF) * 8;
    let is_fragment = more_fragments || frag_offset > 0;

    let hop_limit = ip[8];
    let ip_proto = ip[9];
    let src_ip = [ip[12], ip[13], ip[14], ip[15]];
    let dst_ip = [ip[16], ip[17], ip[18], ip[19]];

    Ok(IpLayer {
        ip_version: 4,
        ip_proto,
        hop_limit,
        addrs: IpAddrPair::V4(src_ip, dst_ip),
        is_fragment,
        frag_offset,
        more_fragments,
        hdr_csum_valid,
        payload: &ip[ihl_len..total_len_usize],
    })
}

fn parse_ipv6_layer(ip: &[u8]) -> Result<IpLayer<'_>, ParseError> {
    if ip.len() < 40 {
        return Err(ParseError::TruncatedIpv6);
    }
    let version = ip[0] >> 4;
    if version != 6 {
        return Err(ParseError::InvalidIpv6Version(version));
    }

    let payload_len = u16::from_be_bytes([ip[4], ip[5]]);
    let available = ip.len() - 40;
    let payload_len_usize = usize::from(payload_len);
    if payload_len_usize > available {
        return Err(ParseError::InvalidIpv6PayloadLen {
            payload_len,
            available,
        });
    }

    let hop_limit = ip[7];
    let mut src_ip = [0u8; 16];
    let mut dst_ip = [0u8; 16];
    src_ip.copy_from_slice(&ip[8..24]);
    dst_ip.copy_from_slice(&ip[24..40]);

    let ext = walk_ipv6_ext_headers(ip[6], &ip[40..40 + payload_len_usize])?;
    Ok(IpLayer {
        ip_version: 6,
        ip_proto: ext.next_header,
        hop_limit,
        addrs: IpAddrPair::V6(src_ip, dst_ip),
        is_fragment: ext.is_fragment,
        frag_offset: ext.frag_offset,
        more_fragments: ext.more_fragments,
        hdr_csum_valid: true,
        payload: ext.rest,
    })
}

struct Ipv6ExtResult<'a> {
    next_header: u8,
    rest: &'a [u8],
    is_fragment: bool,
    frag_offset: u16,
    more_fragments: bool,
}

fn walk_ipv6_ext_headers(
    mut next_header: u8,
    mut rest: &[u8],
) -> Result<Ipv6ExtResult<'_>, ParseError> {
    let mut ext_count = 0usize;
    let mut is_fragment = false;
    let mut frag_offset = 0u16;
    let mut more_fragments = false;

    loop {
        let hdr_len = match next_header {
            IP_PROTO_HOPOPT | IP_PROTO_ROUTING | IP_PROTO_DSTOPT => {
                check_ext_header(ext_count, rest)?;
                (usize::from(rest[1]) + 1) * 8
            }
            IP_PROTO_AH => {
                check_ext_header(ext_count, rest)?;
                // RFC 4302: AH payload length counts 32-bit words minus 2.
                (usize::from(rest[1]) + 2) * 4
            }
            IP_PROTO_FRAGMENT => {
                check_ext_header(ext_count, rest)?;
                let nh = rest[0];
                let frag_field = u16::from_be_bytes([rest[2], rest[3]]);
                frag_offset = frag_field & 0xFFF8;
                more_fragments |= (frag_field & 0x0001) != 0;
                is_fragment = true;
                rest = &rest[8..];
                next_header = nh;
                ext_count += 1;
                if frag_offset > 0 {
                    break;
                }
                continue;
            }
            _ => break,
        };

        if rest.len() < hdr_len {
            return Err(ParseError::TruncatedExtHeader);
        }
        next_header = rest[0];
        rest = &rest[hdr_len..];
        ext_count += 1;
    }

    Ok(Ipv6ExtResult {
        next_header,
        rest,
        is_fragment,
        frag_offset,
        more_fragments,
    })
}

fn check_ext_header(ext_count: usize, rest: &[u8]) -> Result<(), ParseError> {
    if ext_count >= MAX_IPV6_EXT_HEADERS {
        return Err(ParseError::TooManyExtHeaders);
    }
    if rest.len() < 8 {
        return Err(ParseError::TruncatedExtHeader);
    }
    Ok(())
}

fn parse_l4<'a>(
    proto: u8,
    payload: &'a [u8],
    addrs: &IpAddrPair,
    skip_l4_csum: bool,
) -> Result<L4Info<'a>, ParseError> {
    match proto {
        IP_PROTO_TCP => parse_tcp(payload, addrs, skip_l4_csum),
        IP_PROTO_UDP => parse_udp(payload, addrs, skip_l4_csum),
        _ => Ok(L4Info {
            src_port: 0,
            dst_port: 0,
            tcp_flags: 0,
            tcp_window: 0,
            tcp_options: &[],
            seq: 0,
            ack: 0,
            syn_with_payload: false,
            csum_valid: true,
            l4_payload: payload,
        }),
    }
}

fn parse_tcp<'a>(
    payload: &'a [u8],
    addrs: &IpAddrPair,
    skip_l4_csum: bool,
) -> Result<L4Info<'a>, ParseError> {
    if payload.len() < 20 {
        return Err(ParseError::TruncatedTcp);
    }
    let data_offset_words = payload[12] >> 4;
    let data_offset = usize::from(data_offset_words) * 4;
    if !(20..=60).contains(&data_offset) {
        return Err(ParseError::InvalidTcpDataOffset(data_offset_words));
    }
    if payload.len() < data_offset {
        return Err(ParseError::TruncatedTcp);
    }

    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    let seq = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let ack = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
    let tcp_flags = payload[13];
    let tcp_window = u16::from_be_bytes([payload[14], payload[15]]);
    let tcp_options = &payload[20..data_offset];
    let l4_payload = &payload[data_offset..];
    let syn_with_payload = (tcp_flags & TCP_SYN) != 0 && !l4_payload.is_empty();

    let csum_valid = if skip_l4_csum {
        true
    } else {
        let pseudo = addrs.pseudo_sum(IP_PROTO_TCP, payload.len() as u32);
        ones_complement_valid(pseudo, payload)
    };

    Ok(L4Info {
        src_port,
        dst_port,
        tcp_flags,
        tcp_window,
        tcp_options,
        seq,
        ack,
        syn_with_payload,
        csum_valid,
        l4_payload,
    })
}

fn parse_udp<'a>(
    payload: &'a [u8],
    addrs: &IpAddrPair,
    skip_l4_csum: bool,
) -> Result<L4Info<'a>, ParseError> {
    if payload.len() < 8 {
        return Err(ParseError::TruncatedUdp);
    }
    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    let udp_len = u16::from_be_bytes([payload[4], payload[5]]);
    let udp_len_usize = usize::from(udp_len);
    if udp_len < 8 || (!skip_l4_csum && udp_len_usize > payload.len()) {
        return Err(ParseError::InvalidUdpLen {
            udp_len,
            available: payload.len(),
        });
    }

    let udp_pkt = &payload[..udp_len_usize.min(payload.len())];
    let udp_csum = u16::from_be_bytes([udp_pkt[6], udp_pkt[7]]);
    let csum_valid = if skip_l4_csum {
        true
    } else if udp_csum == 0 {
        addrs.is_ipv4()
    } else {
        let pseudo = addrs.pseudo_sum(IP_PROTO_UDP, u32::from(udp_len));
        ones_complement_valid(pseudo, udp_pkt)
    };

    Ok(L4Info {
        src_port,
        dst_port,
        tcp_flags: 0,
        tcp_window: 0,
        tcp_options: &[],
        seq: 0,
        ack: 0,
        syn_with_payload: false,
        csum_valid,
        l4_payload: &udp_pkt[8..],
    })
}

fn sum_bytes(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    sum
}

fn ones_complement_valid(pseudo_sum: u32, data: &[u8]) -> bool {
    let mut sum = pseudo_sum + sum_bytes(data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ones_complement_checksum(pseudo_sum: u32, data: &[u8]) -> u16 {
        let mut sum = pseudo_sum + sum_bytes(data);
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn ipv4_pseudo_sum(src: [u8; 4], dst: [u8; 4], proto: u8, len: u16) -> u32 {
        sum_bytes(&src) + sum_bytes(&dst) + u32::from(proto) + u32::from(len)
    }

    fn ipv6_pseudo_sum(src: [u8; 16], dst: [u8; 16], proto: u8, len: u32) -> u32 {
        sum_bytes(&src) + sum_bytes(&dst) + (len >> 16) + (len & 0xFFFF) + u32::from(proto)
    }

    fn build_eth_header(vlans: &[(u16, u16)], ethertype: u16) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        for &(tpid, vid) in vlans {
            frame.extend_from_slice(&tpid.to_be_bytes());
            frame.extend_from_slice(&vid.to_be_bytes());
        }
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame
    }

    fn build_ipv4_header(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        options: &[u8],
        flags_frag: u16,
        l4_len: u16,
    ) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let ihl = 20 + options.len();
        let total_len = ihl as u16 + l4_len;
        let mut hdr = Vec::with_capacity(ihl);
        hdr.push((4 << 4) | (ihl / 4) as u8);
        hdr.push(0);
        hdr.extend_from_slice(&total_len.to_be_bytes());
        hdr.extend_from_slice(&0x1234u16.to_be_bytes());
        hdr.extend_from_slice(&flags_frag.to_be_bytes());
        hdr.push(64);
        hdr.push(proto);
        hdr.extend_from_slice(&[0, 0]);
        hdr.extend_from_slice(&src);
        hdr.extend_from_slice(&dst);
        hdr.extend_from_slice(options);
        let csum = ones_complement_checksum(0, &hdr);
        hdr[10..12].copy_from_slice(&csum.to_be_bytes());
        hdr
    }

    fn build_tcp_segment(
        pseudo_sum: u32,
        src_port: u16,
        dst_port: u16,
        seq_ack: (u32, u32),
        flags: u8,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let (seq, ack) = seq_ack;
        assert_eq!(options.len() % 4, 0);
        let hdr_len = 20 + options.len();
        let mut seg = Vec::with_capacity(hdr_len + payload.len());
        seg.extend_from_slice(&src_port.to_be_bytes());
        seg.extend_from_slice(&dst_port.to_be_bytes());
        seg.extend_from_slice(&seq.to_be_bytes());
        seg.extend_from_slice(&ack.to_be_bytes());
        seg.push(((hdr_len / 4) as u8) << 4);
        seg.push(flags);
        seg.extend_from_slice(&65535u16.to_be_bytes());
        seg.extend_from_slice(&[0, 0]);
        seg.extend_from_slice(&[0, 0]);
        seg.extend_from_slice(options);
        seg.extend_from_slice(payload);
        let csum = ones_complement_checksum(pseudo_sum, &seg);
        seg[16..18].copy_from_slice(&csum.to_be_bytes());
        seg
    }

    fn build_udp_datagram(
        pseudo_sum: u32,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
        zero_csum: bool,
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let mut dgram = Vec::with_capacity(usize::from(udp_len));
        dgram.extend_from_slice(&src_port.to_be_bytes());
        dgram.extend_from_slice(&dst_port.to_be_bytes());
        dgram.extend_from_slice(&udp_len.to_be_bytes());
        dgram.extend_from_slice(&[0, 0]);
        dgram.extend_from_slice(payload);
        if !zero_csum {
            let mut csum = ones_complement_checksum(pseudo_sum, &dgram);
            if csum == 0 {
                csum = 0xFFFF;
            }
            dgram[6..8].copy_from_slice(&csum.to_be_bytes());
        }
        dgram
    }

    fn build_ipv4_tcp_frame(
        vlans: &[(u16, u16)],
        addrs: ([u8; 4], [u8; 4]),
        ports: (u16, u16),
        flags: u8,
        ip_opts: &[u8],
        flags_frag: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let (src, dst) = addrs;
        let (src_port, dst_port) = ports;
        let tcp_len = (20 + payload.len()) as u16;
        let pseudo = ipv4_pseudo_sum(src, dst, IP_PROTO_TCP, tcp_len);
        let tcp = build_tcp_segment(pseudo, src_port, dst_port, (100, 200), flags, &[], payload);
        let ip = build_ipv4_header(src, dst, IP_PROTO_TCP, ip_opts, flags_frag, tcp_len);
        let mut frame = build_eth_header(vlans, ETH_TYPE_IPV4);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&tcp);
        frame
    }

    fn build_ipv6_header(
        src: [u8; 16],
        dst: [u8; 16],
        next_header: u8,
        payload_len: u16,
    ) -> Vec<u8> {
        let mut hdr = Vec::with_capacity(40);
        hdr.extend_from_slice(&[0x60, 0, 0, 0]);
        hdr.extend_from_slice(&payload_len.to_be_bytes());
        hdr.push(next_header);
        hdr.push(64);
        hdr.extend_from_slice(&src);
        hdr.extend_from_slice(&dst);
        hdr
    }

    #[test]
    fn ipv4_tcp_valid_checksum_and_canonical_key() {
        let c = [10, 0, 0, 1];
        let s = [1, 1, 1, 1];
        let fwd_frame = build_ipv4_tcp_frame(
            &[],
            (c, s),
            (50000, 443),
            TCP_PSH | TCP_ACK,
            &[],
            0,
            b"hello",
        );
        let rev_frame = build_ipv4_tcp_frame(&[], (s, c), (443, 50000), TCP_ACK, &[], 0, b"world");

        let ParsedFrame::Ip(p1) = parse_frame(&fwd_frame).unwrap() else {
            panic!("expected IP frame");
        };
        let ParsedFrame::Ip(p2) = parse_frame(&rev_frame).unwrap() else {
            panic!("expected IP frame");
        };
        assert_eq!(p1.flow_key, p2.flow_key);
        assert_ne!(p1.is_forward, p2.is_forward);
        assert!(p1.csum_valid);
        assert!(p2.csum_valid);
        assert_eq!(p1.ip_version, 4);
        assert_eq!(p1.ip_proto, IP_PROTO_TCP);
        assert_eq!(p1.src_port, 50000);
        assert_eq!(p1.dst_port, 443);
        assert_eq!(p1.tcp_flags, TCP_PSH | TCP_ACK);
        assert_eq!(p1.seq, 100);
        assert_eq!(p1.ack, 200);
        assert!(!p1.syn_with_payload);
        assert!(!p1.is_fragment);
        assert_eq!(p1.l4_payload, b"hello");
        assert_eq!(p2.l4_payload, b"world");
    }

    #[test]
    fn ipv4_tcp_bad_checksum_flagged() {
        let mut frame = build_ipv4_tcp_frame(
            &[],
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1234, 80),
            TCP_ACK,
            &[],
            0,
            b"ok",
        );
        *frame.last_mut().unwrap() ^= 0x01;
        let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
            panic!("expected IP frame");
        };
        assert!(!p.csum_valid);
    }

    #[test]
    fn ipv4_tcp_zero_checksum_flagged_invalid() {
        let mut frame = build_ipv4_tcp_frame(
            &[],
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1234, 80),
            TCP_ACK,
            &[],
            0,
            b"ok",
        );
        frame[14 + 20 + 16] = 0;
        frame[14 + 20 + 17] = 0;
        let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
            panic!("expected IP frame");
        };
        assert!(!p.csum_valid);
    }

    #[test]
    fn ipv4_bad_header_checksum_flagged() {
        let mut frame = build_ipv4_tcp_frame(
            &[],
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1234, 80),
            TCP_SYN,
            &[],
            0,
            &[],
        );
        // Mutate TTL without updating IPv4 header checksum.
        frame[14 + 8] ^= 0x01;
        let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
            panic!("expected IP frame");
        };
        assert!(!p.csum_valid);
    }

    #[test]
    fn ipv4_tcp_variable_ihl_and_invalid_ihl() {
        let frame_24 = build_ipv4_tcp_frame(
            &[],
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1234, 443),
            TCP_ACK,
            &[1, 1, 1, 1],
            0,
            b"opt",
        );
        let ParsedFrame::Ip(p) = parse_frame(&frame_24).unwrap() else {
            panic!("expected IP frame");
        };
        assert!(p.csum_valid);
        assert_eq!(p.l4_payload, b"opt");

        let opts_40 = [0x01u8; 40];
        let frame_60 = build_ipv4_tcp_frame(
            &[],
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1234, 443),
            TCP_ACK,
            &opts_40,
            0,
            b"max",
        );
        let ParsedFrame::Ip(p60) = parse_frame(&frame_60).unwrap() else {
            panic!("expected IP frame");
        };
        assert!(p60.csum_valid);
        assert_eq!(p60.l4_payload, b"max");

        let mut bad_ihl = frame_24;
        bad_ihl[14] = (4 << 4) | 4; // IHL = 16 bytes
        assert_eq!(
            parse_frame(&bad_ihl).unwrap_err(),
            ParseError::InvalidIpv4Ihl(16)
        );
    }

    #[test]
    fn ipv4_tcp_syn_with_payload_and_ethernet_padding_trimmed() {
        let pure_syn = build_ipv4_tcp_frame(
            &[],
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1234, 443),
            TCP_SYN,
            &[],
            0,
            &[],
        );
        assert_eq!(pure_syn.len(), 54);
        let mut padded_syn = pure_syn;
        padded_syn.resize(60, 0xaa);
        let ParsedFrame::Ip(p_pure) = parse_frame(&padded_syn).unwrap() else {
            panic!("expected IP frame");
        };
        assert!(p_pure.csum_valid);
        assert!(!p_pure.syn_with_payload);
        assert_eq!(p_pure.l4_payload, []);

        let tfo_syn = build_ipv4_tcp_frame(
            &[],
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1234, 443),
            TCP_SYN,
            &[],
            0,
            b"X",
        );
        let ParsedFrame::Ip(p_tfo) = parse_frame(&tfo_syn).unwrap() else {
            panic!("expected IP frame");
        };
        assert!(p_tfo.csum_valid);
        assert!(p_tfo.syn_with_payload);
        assert_eq!(p_tfo.l4_payload, b"X");
    }

    #[test]
    fn ipv4_udp_valid_zero_and_bad_checksum() {
        let src = [192, 168, 1, 10];
        let dst = [8, 8, 8, 8];
        let payload = b"dnsquery";
        let pseudo = ipv4_pseudo_sum(src, dst, IP_PROTO_UDP, (8 + payload.len()) as u16);

        let build = |zero: bool| {
            let udp = build_udp_datagram(pseudo, 54321, 53, payload, zero);
            let ip = build_ipv4_header(src, dst, IP_PROTO_UDP, &[], 0, udp.len() as u16);
            let mut f = build_eth_header(&[], ETH_TYPE_IPV4);
            f.extend_from_slice(&ip);
            f.extend_from_slice(&udp);
            f
        };

        let valid_f = build(false);
        let ParsedFrame::Ip(pv) = parse_frame(&valid_f).unwrap() else {
            panic!("expected IP");
        };
        assert!(pv.csum_valid);
        assert_eq!(pv.src_port, 54321);
        assert_eq!(pv.dst_port, 53);
        assert_eq!(pv.l4_payload, payload);

        let zero_f = build(true);
        let ParsedFrame::Ip(pz) = parse_frame(&zero_f).unwrap() else {
            panic!("expected IP");
        };
        assert!(pz.csum_valid);

        let mut bad_f = valid_f;
        *bad_f.last_mut().unwrap() ^= 0x80;
        let ParsedFrame::Ip(pb) = parse_frame(&bad_f).unwrap() else {
            panic!("expected IP");
        };
        assert!(!pb.csum_valid);
    }

    #[test]
    fn ipv4_udp_checksum_ffff_is_valid() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        // Choose payload so raw sum without checksum hits 0xFFFF => complement is 0 => wire 0xFFFF.
        let mut payload = [0u8, 0u8];
        let pseudo = ipv4_pseudo_sum(src, dst, IP_PROTO_UDP, 10);
        let base_udp = build_udp_datagram(pseudo, 1000, 2000, &payload, true);
        let partial = ones_complement_checksum(pseudo, &base_udp);
        payload = partial.to_be_bytes();
        let udp = build_udp_datagram(pseudo, 1000, 2000, &payload, false);
        assert_eq!(&udp[6..8], &[0xFF, 0xFF]);

        let ip = build_ipv4_header(src, dst, IP_PROTO_UDP, &[], 0, udp.len() as u16);
        let mut f = build_eth_header(&[], ETH_TYPE_IPV4);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&udp);
        let ParsedFrame::Ip(p) = parse_frame(&f).unwrap() else {
            panic!("expected IP");
        };
        assert!(p.csum_valid);
    }

    #[test]
    fn ipv4_udp_invalid_lengths_rejected() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let pseudo = ipv4_pseudo_sum(src, dst, IP_PROTO_UDP, 8);
        let mut udp = build_udp_datagram(pseudo, 1000, 2000, &[], true);
        udp[4..6].copy_from_slice(&7u16.to_be_bytes());
        let ip = build_ipv4_header(src, dst, IP_PROTO_UDP, &[], 0, 8);
        let mut short_udp = build_eth_header(&[], ETH_TYPE_IPV4);
        short_udp.extend_from_slice(&ip);
        short_udp.extend_from_slice(&udp);
        assert_eq!(
            parse_frame(&short_udp).unwrap_err(),
            ParseError::InvalidUdpLen {
                udp_len: 7,
                available: 8,
            }
        );

        let mut big_udp = short_udp;
        big_udp[14 + 20 + 4..14 + 20 + 6].copy_from_slice(&9u16.to_be_bytes());
        assert_eq!(
            parse_frame(&big_udp).unwrap_err(),
            ParseError::InvalidUdpLen {
                udp_len: 9,
                available: 8,
            }
        );
    }

    #[test]
    fn ipv4_icmp_sets_zero_ports_and_payload() {
        let icmp = [8u8, 0, 0, 0, 0, 1, 0, 2, b'p', b'i', b'n', b'g'];
        let ip = build_ipv4_header(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IP_PROTO_ICMP,
            &[],
            0,
            icmp.len() as u16,
        );
        let mut f = build_eth_header(&[], ETH_TYPE_IPV4);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&icmp);
        let ParsedFrame::Ip(p) = parse_frame(&f).unwrap() else {
            panic!("expected IP");
        };
        assert_eq!(p.ip_proto, IP_PROTO_ICMP);
        assert_eq!(p.src_port, 0);
        assert_eq!(p.dst_port, 0);
        assert_eq!(p.l4_payload, &icmp[..]);
        assert!(p.csum_valid);
    }

    #[test]
    fn ipv4_fragments_first_and_non_first() {
        // First fragment: MF=1, offset=0, carries TCP header + partial payload (corrupted csum ignored).
        let mut first = build_ipv4_tcp_frame(
            &[],
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (4444, 80),
            TCP_ACK,
            &[],
            0x2000,
            b"part1",
        );
        // Flip TCP checksum byte to prove L4 checksum is not falsely failing on a partial fragment.
        first[14 + 20 + 16] ^= 0xFF;
        let ParsedFrame::Ip(pf) = parse_frame(&first).unwrap() else {
            panic!("expected IP");
        };
        assert!(pf.is_fragment);
        assert!(pf.more_fragments);
        assert_eq!(pf.frag_offset, 0);
        assert_eq!(pf.src_port, 4444);
        assert_eq!(pf.dst_port, 80);
        assert!(pf.csum_valid);

        // Non-first fragment: MF=0, offset=185 (1480 bytes).
        let body = [0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4];
        let ip = build_ipv4_header(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IP_PROTO_TCP,
            &[],
            185,
            body.len() as u16,
        );
        let mut second = build_eth_header(&[], ETH_TYPE_IPV4);
        second.extend_from_slice(&ip);
        second.extend_from_slice(&body);
        let ParsedFrame::Ip(ps) = parse_frame(&second).unwrap() else {
            panic!("expected IP");
        };
        assert!(ps.is_fragment);
        assert!(!ps.more_fragments);
        assert_eq!(ps.frag_offset, 1480);
        assert_eq!(ps.src_port, 0);
        assert_eq!(ps.dst_port, 0);
        assert_eq!(ps.l4_payload, &body[..]);
        assert!(ps.csum_valid);
    }

    #[test]
    fn ipv4_first_fragment_too_short_for_tcp_rejected() {
        let ip = build_ipv4_header([10, 0, 0, 1], [10, 0, 0, 2], IP_PROTO_TCP, &[], 0x2000, 8);
        let mut frame = build_eth_header(&[], ETH_TYPE_IPV4);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&[0u8; 8]);
        assert_eq!(parse_frame(&frame).unwrap_err(), ParseError::TruncatedTcp);
    }

    #[test]
    fn ipv4_total_len_bounds_rejected() {
        let mut frame = build_ipv4_tcp_frame(
            &[],
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1, 2),
            TCP_SYN,
            &[],
            0,
            &[],
        );
        frame[14 + 2..14 + 4].copy_from_slice(&19u16.to_be_bytes());
        assert_eq!(
            parse_frame(&frame).unwrap_err(),
            ParseError::InvalidIpv4TotalLen {
                total_len: 19,
                ihl: 20,
                available: 40,
            }
        );

        frame[14 + 2..14 + 4].copy_from_slice(&41u16.to_be_bytes());
        assert_eq!(
            parse_frame(&frame).unwrap_err(),
            ParseError::InvalidIpv4TotalLen {
                total_len: 41,
                ihl: 20,
                available: 40,
            }
        );
    }

    #[test]
    fn single_vlan_qinq_and_three_vlans_rejected() {
        let single = build_ipv4_tcp_frame(
            &[(ETH_TYPE_VLAN, 0xE02A)], // PCP=7, VID=42
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1234, 443),
            TCP_SYN,
            &[],
            0,
            &[],
        );
        let ParsedFrame::Ip(ps) = parse_frame(&single).unwrap() else {
            panic!("expected IP");
        };
        assert_eq!(ps.vlan_id, 42);
        assert_eq!(ps.flow_key.vlan_id, 42);

        let qinq = build_ipv4_tcp_frame(
            &[(ETH_TYPE_QINQ, 0x2064), (ETH_TYPE_VLAN, 0x00C8)], // outer=100, inner=200
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1234, 443),
            TCP_SYN,
            &[],
            0,
            &[],
        );
        let ParsedFrame::Ip(pq) = parse_frame(&qinq).unwrap() else {
            panic!("expected IP");
        };
        assert_eq!(pq.vlan_id, 100);
        assert_eq!(pq.flow_key.vlan_id, 100);

        let three = build_ipv4_tcp_frame(
            &[
                (ETH_TYPE_QINQ, 10),
                (ETH_TYPE_VLAN, 20),
                (ETH_TYPE_VLAN, 30),
            ],
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1234, 443),
            TCP_SYN,
            &[],
            0,
            &[],
        );
        assert_eq!(parse_frame(&three).unwrap_err(), ParseError::TooManyVlans);
    }

    #[test]
    fn unknown_ethertype_and_truncations_rejected() {
        assert_eq!(
            parse_frame(&[0u8; 13]).unwrap_err(),
            ParseError::TruncatedEthernet
        );
        let trunc_vlan = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0x00, 0x00, 0x0a];
        assert_eq!(
            parse_frame(&trunc_vlan).unwrap_err(),
            ParseError::TruncatedVlan
        );
        for et in [0x88CCu16, 0x9999] {
            let f = build_eth_header(&[], et);
            assert_eq!(
                parse_frame(&f).unwrap_err(),
                ParseError::UnsupportedEtherType(et)
            );
        }
    }

    #[test]
    fn arp_parsing_with_padding_and_malformed() {
        let mut f = build_eth_header(&[(ETH_TYPE_VLAN, 7)], ETH_TYPE_ARP);
        f.extend_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
        f.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes()); // PTYPE IPv4
        f.push(6); // HLEN
        f.push(4); // PLEN
        f.extend_from_slice(&1u16.to_be_bytes()); // op: request
        f.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
        f.extend_from_slice(&[192, 168, 1, 5]);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&[192, 168, 1, 1]);
        f.resize(64, 0); // Ethernet padding

        let ParsedFrame::Arp(arp) = parse_frame(&f).unwrap() else {
            panic!("expected ARP");
        };
        assert_eq!(arp.vlan_id, 7);
        assert_eq!(arp.op, 1);
        assert_eq!(arp.sender_mac, [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
        assert_eq!(arp.sender_ip, [192, 168, 1, 5]);
        assert_eq!(arp.target_ip, [192, 168, 1, 1]);

        let short = &f[..14 + 4 + 27];
        assert_eq!(parse_frame(short).unwrap_err(), ParseError::MalformedArp);

        let mut bad_ptype = f;
        bad_ptype[14 + 4 + 2..14 + 4 + 4].copy_from_slice(&ETH_TYPE_IPV6.to_be_bytes());
        assert_eq!(
            parse_frame(&bad_ptype).unwrap_err(),
            ParseError::MalformedArp
        );
    }

    #[test]
    fn ipv6_tcp_valid_bad_and_syn_with_payload() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let payload = b"ipv6data";
        let pseudo = ipv6_pseudo_sum(src, dst, IP_PROTO_TCP, (20 + payload.len()) as u32);
        let tcp = build_tcp_segment(pseudo, 50000, 443, (1, 2), TCP_SYN, &[], payload);
        let ip = build_ipv6_header(src, dst, IP_PROTO_TCP, tcp.len() as u16);
        let mut frame = build_eth_header(&[], ETH_TYPE_IPV6);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&tcp);

        let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
            panic!("expected IPv6");
        };
        assert_eq!(p.ip_version, 6);
        assert_eq!(p.flow_key.ip_version, 6);
        assert!(p.csum_valid);
        assert!(p.syn_with_payload);
        assert_eq!(p.l4_payload, payload);

        *frame.last_mut().unwrap() ^= 0x01;
        let ParsedFrame::Ip(bad) = parse_frame(&frame).unwrap() else {
            panic!("expected IPv6");
        };
        assert!(!bad.csum_valid);
    }

    #[test]
    fn ipv6_udp_valid_zero_and_bad_checksum() {
        let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let payload = b"hello6";
        let pseudo = ipv6_pseudo_sum(src, dst, IP_PROTO_UDP, (8 + payload.len()) as u32);

        let build = |zero: bool| {
            let udp = build_udp_datagram(pseudo, 12345, 53, payload, zero);
            let ip = build_ipv6_header(src, dst, IP_PROTO_UDP, udp.len() as u16);
            let mut f = build_eth_header(&[], ETH_TYPE_IPV6);
            f.extend_from_slice(&ip);
            f.extend_from_slice(&udp);
            f
        };

        let valid = build(false);
        let ParsedFrame::Ip(pv) = parse_frame(&valid).unwrap() else {
            panic!("expected IPv6");
        };
        assert!(pv.csum_valid);
        assert_eq!(pv.l4_payload, payload);

        let zero = build(true);
        let ParsedFrame::Ip(pz) = parse_frame(&zero).unwrap() else {
            panic!("expected IPv6");
        };
        assert!(!pz.csum_valid, "RFC 8200 forbids zero UDP checksum in IPv6");

        let mut bad = valid;
        *bad.last_mut().unwrap() ^= 0x01;
        let ParsedFrame::Ip(pb) = parse_frame(&bad).unwrap() else {
            panic!("expected IPv6");
        };
        assert!(!pb.csum_valid);
    }

    #[test]
    fn ipv6_icmpv6_and_padding_trimmed() {
        let src = [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let icmp6 = [128u8, 0, 0, 0];
        let ip = build_ipv6_header(src, dst, IP_PROTO_ICMPV6, icmp6.len() as u16);
        let mut f = build_eth_header(&[], ETH_TYPE_IPV6);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&icmp6);
        f.resize(60, 0xff); // 2B Ethernet padding
        let ParsedFrame::Ip(p) = parse_frame(&f).unwrap() else {
            panic!("expected IPv6");
        };
        assert_eq!(p.ip_proto, IP_PROTO_ICMPV6);
        assert_eq!(p.src_port, 0);
        assert_eq!(p.dst_port, 0);
        assert_eq!(p.l4_payload, &icmp6[..]);
    }

    #[test]
    fn ipv6_ext_headers_four_accepted_five_rejected() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let pseudo = ipv6_pseudo_sum(src, dst, IP_PROTO_TCP, 20);
        let tcp = build_tcp_segment(pseudo, 1000, 443, (0, 0), TCP_SYN, &[], &[]);

        // 4 ext headers: HBH(8B) -> Routing(8B) -> DestOpts(8B) -> AH(12B, hdr_ext_len=1) -> TCP
        let mut body4 = Vec::new();
        body4.extend_from_slice(&[IP_PROTO_ROUTING, 0, 0, 0, 0, 0, 0, 0]);
        body4.extend_from_slice(&[IP_PROTO_DSTOPT, 0, 0, 0, 0, 0, 0, 0]);
        body4.extend_from_slice(&[IP_PROTO_AH, 0, 0, 0, 0, 0, 0, 0]);
        body4.extend_from_slice(&[IP_PROTO_TCP, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        body4.extend_from_slice(&tcp);

        let ip4 = build_ipv6_header(src, dst, IP_PROTO_HOPOPT, body4.len() as u16);
        let mut f4 = build_eth_header(&[], ETH_TYPE_IPV6);
        f4.extend_from_slice(&ip4);
        f4.extend_from_slice(&body4);

        let ParsedFrame::Ip(p4) = parse_frame(&f4).unwrap() else {
            panic!("expected IPv6");
        };
        assert!(p4.csum_valid);
        assert_eq!(p4.ip_proto, IP_PROTO_TCP);
        assert_eq!(p4.src_port, 1000);
        assert_eq!(p4.dst_port, 443);

        // 5 ext headers: prepend another HBH -> rejected.
        let mut body5 = vec![IP_PROTO_HOPOPT, 0, 0, 0, 0, 0, 0, 0];
        body5.extend_from_slice(&body4);
        let ip5 = build_ipv6_header(src, dst, IP_PROTO_HOPOPT, body5.len() as u16);
        let mut f5 = build_eth_header(&[], ETH_TYPE_IPV6);
        f5.extend_from_slice(&ip5);
        f5.extend_from_slice(&body5);
        assert_eq!(parse_frame(&f5).unwrap_err(), ParseError::TooManyExtHeaders);

        // 4 ext headers followed by Fragment header (5th) -> rejected.
        let mut body5_frag = Vec::new();
        body5_frag.extend_from_slice(&[IP_PROTO_ROUTING, 0, 0, 0, 0, 0, 0, 0]);
        body5_frag.extend_from_slice(&[IP_PROTO_DSTOPT, 0, 0, 0, 0, 0, 0, 0]);
        body5_frag.extend_from_slice(&[IP_PROTO_AH, 0, 0, 0, 0, 0, 0, 0]);
        body5_frag.extend_from_slice(&[IP_PROTO_FRAGMENT, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        body5_frag.extend_from_slice(&[IP_PROTO_TCP, 0, 0x00, 0x01, 0, 0, 0, 1]);
        let ip5f = build_ipv6_header(src, dst, IP_PROTO_HOPOPT, body5_frag.len() as u16);
        let mut f5f = build_eth_header(&[], ETH_TYPE_IPV6);
        f5f.extend_from_slice(&ip5f);
        f5f.extend_from_slice(&body5_frag);
        assert_eq!(
            parse_frame(&f5f).unwrap_err(),
            ParseError::TooManyExtHeaders
        );
    }

    #[test]
    fn ipv6_fragment_first_and_non_first() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let pseudo = ipv6_pseudo_sum(src, dst, IP_PROTO_TCP, 24);
        let mut tcp = build_tcp_segment(pseudo, 2222, 443, (1, 2), TCP_ACK, &[], b"frag");
        tcp[16] ^= 0xFF; // partial fragment shouldn't fail L4 checksum

        let mut body_first = vec![IP_PROTO_TCP, 0, 0x00, 0x01, 0, 0, 0, 9]; // offset=0, M=1
        body_first.extend_from_slice(&tcp);
        let ip_first = build_ipv6_header(src, dst, IP_PROTO_FRAGMENT, body_first.len() as u16);
        let mut f_first = build_eth_header(&[], ETH_TYPE_IPV6);
        f_first.extend_from_slice(&ip_first);
        f_first.extend_from_slice(&body_first);

        let ParsedFrame::Ip(pf) = parse_frame(&f_first).unwrap() else {
            panic!("expected IPv6");
        };
        assert!(pf.is_fragment);
        assert!(pf.more_fragments);
        assert_eq!(pf.frag_offset, 0);
        assert_eq!(pf.src_port, 2222);
        assert_eq!(pf.dst_port, 443);
        assert!(pf.csum_valid);

        let mut body_next = vec![IP_PROTO_TCP, 0, 0x00, 0x10, 0, 0, 0, 9]; // offset=16, M=0
        body_next.extend_from_slice(b"tail");
        let ip_next = build_ipv6_header(src, dst, IP_PROTO_FRAGMENT, body_next.len() as u16);
        let mut f_next = build_eth_header(&[], ETH_TYPE_IPV6);
        f_next.extend_from_slice(&ip_next);
        f_next.extend_from_slice(&body_next);

        let ParsedFrame::Ip(pn) = parse_frame(&f_next).unwrap() else {
            panic!("expected IPv6");
        };
        assert!(pn.is_fragment);
        assert!(!pn.more_fragments);
        assert_eq!(pn.frag_offset, 16);
        assert_eq!(pn.src_port, 0);
        assert_eq!(pn.dst_port, 0);
        assert_eq!(pn.l4_payload, b"tail");
        assert!(pn.csum_valid);
    }

    #[test]
    fn ipv6_payload_len_and_truncations_rejected() {
        let src = [0u8; 16];
        let dst = [0u8; 16];
        let ip = build_ipv6_header(src, dst, IP_PROTO_TCP, 20);
        let mut f = build_eth_header(&[], ETH_TYPE_IPV6);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&[0u8; 10]);
        assert_eq!(
            parse_frame(&f).unwrap_err(),
            ParseError::InvalidIpv6PayloadLen {
                payload_len: 20,
                available: 10,
            }
        );

        let ip_ext = build_ipv6_header(src, dst, IP_PROTO_HOPOPT, 4);
        let mut fe = build_eth_header(&[], ETH_TYPE_IPV6);
        fe.extend_from_slice(&ip_ext);
        fe.extend_from_slice(&[IP_PROTO_TCP, 0, 0, 0]);
        assert_eq!(
            parse_frame(&fe).unwrap_err(),
            ParseError::TruncatedExtHeader
        );
    }

    #[test]
    fn ipv4_udp_first_fragment_accepts_datagram_len_exceeding_fragment() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let frag_body = [0xaa; 16];
        let mut udp_hdr = [0u8; 8];
        udp_hdr[0..2].copy_from_slice(&5000u16.to_be_bytes());
        udp_hdr[2..4].copy_from_slice(&53u16.to_be_bytes());
        // Full reassembled UDP datagram length exceeds this first fragment's payload.
        udp_hdr[4..6].copy_from_slice(&2008u16.to_be_bytes());

        let ip = build_ipv4_header(
            src,
            dst,
            IP_PROTO_UDP,
            &[],
            0x2000,
            (udp_hdr.len() + frag_body.len()) as u16,
        );
        let mut frame = build_eth_header(&[], ETH_TYPE_IPV4);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&udp_hdr);
        frame.extend_from_slice(&frag_body);

        let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
            panic!("expected IP");
        };
        assert!(p.is_fragment);
        assert!(p.more_fragments);
        assert_eq!(p.frag_offset, 0);
        assert_eq!(p.src_port, 5000);
        assert_eq!(p.dst_port, 53);
        assert_eq!(p.l4_payload, &frag_body[..]);
        assert!(p.csum_valid);
    }

    #[test]
    fn ipv4_tcp_bad_data_offset_and_truncated_options_rejected() {
        let mut frame = build_ipv4_tcp_frame(
            &[],
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            (1, 2),
            TCP_SYN,
            &[],
            0,
            &[],
        );
        frame[14 + 20 + 12] = 4 << 4; // 16B
        assert_eq!(
            parse_frame(&frame).unwrap_err(),
            ParseError::InvalidTcpDataOffset(4)
        );
        frame[14 + 20 + 12] = 6 << 4; // 24B, only 20B available
        assert_eq!(parse_frame(&frame).unwrap_err(), ParseError::TruncatedTcp);
    }

    fn build_ipv4_pkt(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
        let ip = build_ipv4_header(src, dst, proto, &[], 0, payload.len() as u16);
        let mut out = Vec::with_capacity(ip.len() + payload.len());
        out.extend_from_slice(&ip);
        out.extend_from_slice(payload);
        out
    }

    fn build_ipv6_pkt(src: [u8; 16], dst: [u8; 16], proto: u8, payload: &[u8]) -> Vec<u8> {
        let ip = build_ipv6_header(src, dst, proto, payload.len() as u16);
        let mut out = Vec::with_capacity(ip.len() + payload.len());
        out.extend_from_slice(&ip);
        out.extend_from_slice(payload);
        out
    }

    #[expect(clippy::too_many_arguments)]
    fn build_gre_packet(
        flags0: u8,
        flags1: u8,
        proto: u16,
        key: Option<u32>,
        seq: Option<u32>,
        include_csum: bool,
        bad_csum: bool,
        inner: &[u8],
    ) -> Vec<u8> {
        let mut b0 = flags0;
        if include_csum {
            b0 |= 0x80;
        }
        if key.is_some() {
            b0 |= 0x20;
        }
        if seq.is_some() {
            b0 |= 0x10;
        }
        let mut out = Vec::with_capacity(16 + inner.len());
        out.push(b0);
        out.push(flags1);
        out.extend_from_slice(&proto.to_be_bytes());
        if include_csum {
            out.extend_from_slice(&[0, 0, 0, 0]);
        }
        if let Some(k) = key {
            out.extend_from_slice(&k.to_be_bytes());
        }
        if let Some(s) = seq {
            out.extend_from_slice(&s.to_be_bytes());
        }
        out.extend_from_slice(inner);
        if include_csum {
            let mut csum = ones_complement_checksum(0, &out);
            if bad_csum {
                csum ^= 0x00FF;
            }
            out[4..6].copy_from_slice(&csum.to_be_bytes());
        }
        out
    }

    fn wrap_eth(src_mac: [u8; 6], vlans: &[(u16, u16)], ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&src_mac);
        for &(tpid, vid) in vlans {
            frame.extend_from_slice(&tpid.to_be_bytes());
            frame.extend_from_slice(&vid.to_be_bytes());
        }
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn ipv4_tcp_bytes(
        src: [u8; 4],
        dst: [u8; 4],
        ports: (u16, u16),
        flags: u8,
        opts: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = (20 + opts.len() + payload.len()) as u16;
        let pseudo = ipv4_pseudo_sum(src, dst, IP_PROTO_TCP, tcp_len);
        let tcp = build_tcp_segment(pseudo, ports.0, ports.1, (10, 20), flags, opts, payload);
        build_ipv4_pkt(src, dst, IP_PROTO_TCP, &tcp)
    }

    fn ipv6_tcp_bytes(
        src: [u8; 16],
        dst: [u8; 16],
        ports: (u16, u16),
        flags: u8,
        opts: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = (20 + opts.len() + payload.len()) as u32;
        let pseudo = ipv6_pseudo_sum(src, dst, IP_PROTO_TCP, tcp_len);
        let tcp = build_tcp_segment(pseudo, ports.0, ports.1, (10, 20), flags, opts, payload);
        build_ipv6_pkt(src, dst, IP_PROTO_TCP, &tcp)
    }

    #[test]
    fn parses_src_mac_hop_limit_tcp_window_and_options() {
        let opts = [2, 4, 0x05, 0xb4, 4, 2, 1, 3, 3, 7, 0, 0];
        let v4_pkt = ipv4_tcp_bytes(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            (55555, 443),
            TCP_SYN,
            &opts,
            &[],
        );
        let f4 = wrap_eth(
            [0x52, 0x54, 0x00, 0x00, 0x00, 0x01],
            &[],
            ETH_TYPE_IPV4,
            &v4_pkt,
        );
        let ParsedFrame::Ip(p4) = parse_frame(&f4).unwrap() else {
            panic!("expected IPv4");
        };
        assert_eq!(p4.src_mac, [0x52, 0x54, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(p4.hop_limit, 64);
        assert_eq!(p4.tcp_window, 65535);
        assert_eq!(p4.tcp_options, &opts);
        assert_eq!(p4.tunnel.depth, 0);

        let src6 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst6 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let v6_pkt = ipv6_tcp_bytes(src6, dst6, (44444, 80), TCP_SYN, &opts, &[]);
        let mut f6 = wrap_eth(
            [0x52, 0x54, 0x00, 0x00, 0x00, 0x02],
            &[],
            ETH_TYPE_IPV6,
            &v6_pkt,
        );
        f6[14 + 7] = 255;
        let ParsedFrame::Ip(p6) = parse_frame(&f6).unwrap() else {
            panic!("expected IPv6");
        };
        assert_eq!(p6.src_mac, [0x52, 0x54, 0x00, 0x00, 0x00, 0x02]);
        assert_eq!(p6.hop_limit, 255);
        assert_eq!(p6.tcp_window, 65535);
        assert_eq!(p6.tcp_options, &opts);
        assert_eq!(p6.tunnel.depth, 0);
    }

    #[test]
    #[expect(clippy::too_many_lines)]
    fn decapsulates_gre_variants_gretap_ipip_and_6in4() {
        let inner_v4 = ipv4_tcp_bytes(
            [192, 168, 10, 1],
            [192, 168, 20, 2],
            (40000, 443),
            TCP_ACK,
            &[],
            b"inner",
        );
        let outer_src = [10, 1, 1, 1];
        let outer_dst = [10, 1, 1, 2];

        // Plain GRE
        let gre_plain = build_gre_packet(0, 0, ETH_TYPE_IPV4, None, None, false, false, &inner_v4);
        let outer = build_ipv4_pkt(outer_src, outer_dst, IP_PROTO_GRE, &gre_plain);
        let frame = wrap_eth([0xaa, 0, 0, 0, 0, 1], &[], ETH_TYPE_IPV4, &outer);
        let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
            panic!("expected GRE inner IP");
        };
        assert!(p.csum_valid);
        assert_eq!(p.tunnel.depth, 1);
        assert_eq!(p.tunnel.outer_proto, IP_PROTO_GRE);
        assert_eq!(p.tunnel.outer_ip_version, 4);
        assert_eq!(&p.tunnel.outer_src_ip[..4], &outer_src);
        assert_eq!(&p.tunnel.outer_dst_ip[..4], &outer_dst);
        assert!(!p.tunnel.has_gre_key);
        assert_eq!(p.dst_port, 443);
        assert_eq!(p.l4_payload, b"inner");

        // GRE with C+K+S (valid checksum) and bad checksum
        let gre_cks = build_gre_packet(
            0,
            0,
            ETH_TYPE_IPV4,
            Some(42),
            Some(7),
            true,
            false,
            &inner_v4,
        );
        let f_cks = wrap_eth(
            [0xaa, 0, 0, 0, 0, 1],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt(outer_src, outer_dst, IP_PROTO_GRE, &gre_cks),
        );
        let ParsedFrame::Ip(p_cks) = parse_frame(&f_cks).unwrap() else {
            panic!("expected GRE CKS inner IP");
        };
        assert!(p_cks.csum_valid);
        assert!(p_cks.tunnel.has_gre_key);
        assert_eq!(p_cks.tunnel.gre_key, 42);

        let gre_bad = build_gre_packet(
            0,
            0,
            ETH_TYPE_IPV4,
            Some(42),
            Some(7),
            true,
            true,
            &inner_v4,
        );
        let f_bad = wrap_eth(
            [0xaa, 0, 0, 0, 0, 1],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt(outer_src, outer_dst, IP_PROTO_GRE, &gre_bad),
        );
        let ParsedFrame::Ip(p_bad) = parse_frame(&f_bad).unwrap() else {
            panic!("expected GRE bad-csum inner IP");
        };
        assert!(!p_bad.csum_valid);

        // GRETAP (0x6558) with inner VLAN updates src_mac
        let inner_eth = wrap_eth(
            [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02],
            &[(ETH_TYPE_VLAN, 55)],
            ETH_TYPE_IPV4,
            &inner_v4,
        );
        let gre_teb = build_gre_packet(0, 0, ETH_TYPE_TEB, Some(9), None, false, false, &inner_eth);
        let f_teb = wrap_eth(
            [0xaa, 0, 0, 0, 0, 1],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt(outer_src, outer_dst, IP_PROTO_GRE, &gre_teb),
        );
        let ParsedFrame::Ip(p_teb) = parse_frame(&f_teb).unwrap() else {
            panic!("expected GRETAP inner IP");
        };
        assert!(p_teb.csum_valid);
        assert_eq!(p_teb.src_mac, [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]);
        assert_eq!(p_teb.vlan_id, 55);
        assert_eq!(p_teb.tunnel.gre_key, 9);

        // IPIP (4)
        let f_ipip = wrap_eth(
            [0xaa, 0, 0, 0, 0, 1],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt(outer_src, outer_dst, IP_PROTO_IPIP, &inner_v4),
        );
        let ParsedFrame::Ip(p_ipip) = parse_frame(&f_ipip).unwrap() else {
            panic!("expected IPIP inner IP");
        };
        assert!(p_ipip.csum_valid);
        assert_eq!(p_ipip.tunnel.depth, 1);
        assert_eq!(p_ipip.tunnel.outer_proto, IP_PROTO_IPIP);
        assert_eq!(p_ipip.l4_payload, b"inner");

        // Bad outer IPv4 header checksum propagates
        let mut f_bad_outer = f_ipip;
        f_bad_outer[14 + 8] ^= 0x01;
        let ParsedFrame::Ip(p_bo) = parse_frame(&f_bad_outer).unwrap() else {
            panic!("expected IPIP bad outer");
        };
        assert!(!p_bo.csum_valid);

        // IPv6-in-IPv4 (6in4) and IPv6-in-IPv6 (6in6)
        let src6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let inner_v6 = ipv6_tcp_bytes(src6, dst6, (12345, 443), TCP_ACK, &[], b"v6in");
        let f_6in4 = wrap_eth(
            [0xaa, 0, 0, 0, 0, 1],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt(outer_src, outer_dst, IP_PROTO_IPV6_ENCAP, &inner_v6),
        );
        let ParsedFrame::Ip(p_6in4) = parse_frame(&f_6in4).unwrap() else {
            panic!("expected 6in4");
        };
        assert!(p_6in4.csum_valid);
        assert_eq!(p_6in4.ip_version, 6);
        assert_eq!(p_6in4.tunnel.outer_ip_version, 4);
        assert_eq!(p_6in4.tunnel.outer_proto, IP_PROTO_IPV6_ENCAP);
        assert_eq!(p_6in4.l4_payload, b"v6in");

        let outer_src6 = [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let outer_dst6 = [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let f_6in6 = wrap_eth(
            [0xaa, 0, 0, 0, 0, 1],
            &[],
            ETH_TYPE_IPV6,
            &build_ipv6_pkt(outer_src6, outer_dst6, IP_PROTO_IPV6_ENCAP, &inner_v6),
        );
        let ParsedFrame::Ip(p_6in6) = parse_frame(&f_6in6).unwrap() else {
            panic!("expected 6in6");
        };
        assert!(p_6in6.csum_valid);
        assert_eq!(p_6in6.tunnel.outer_ip_version, 6);
        assert_eq!(p_6in6.tunnel.outer_src_ip, outer_src6);
        assert_eq!(p_6in6.l4_payload, b"v6in");
    }

    #[test]
    fn nested_tunnel_two_layers_allowed_three_rejected() {
        let inner = ipv4_tcp_bytes(
            [172, 16, 0, 1],
            [172, 16, 0, 2],
            (1111, 80),
            TCP_ACK,
            &[],
            b"deep",
        );
        // Layer 2: GRE(key=77), Layer 1: IPIP
        let gre = build_gre_packet(0, 0, ETH_TYPE_IPV4, Some(77), None, false, false, &inner);
        let mid_ip = build_ipv4_pkt([10, 2, 0, 1], [10, 2, 0, 2], IP_PROTO_GRE, &gre);
        let outer_ip = build_ipv4_pkt([10, 1, 0, 1], [10, 1, 0, 2], IP_PROTO_IPIP, &mid_ip);
        let f2 = wrap_eth([0; 6], &[], ETH_TYPE_IPV4, &outer_ip);
        let ParsedFrame::Ip(p2) = parse_frame(&f2).unwrap() else {
            panic!("expected 2-layer tunnel");
        };
        assert_eq!(p2.tunnel.depth, 2);
        assert_eq!(p2.tunnel.outer_proto, IP_PROTO_IPIP);
        assert_eq!(&p2.tunnel.outer_src_ip[..4], &[10, 1, 0, 1]);
        assert!(!p2.tunnel.has_gre_key);
        assert_eq!(p2.l4_payload, b"deep");

        // Layer 2: IPIP, Layer 1: GRE(key=88)
        let mid_ipip = build_ipv4_pkt([10, 2, 0, 1], [10, 2, 0, 2], IP_PROTO_IPIP, &inner);
        let outer_gre =
            build_gre_packet(0, 0, ETH_TYPE_IPV4, Some(88), None, false, false, &mid_ipip);
        let f2b = wrap_eth(
            [0; 6],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt([10, 1, 0, 1], [10, 1, 0, 2], IP_PROTO_GRE, &outer_gre),
        );
        let ParsedFrame::Ip(p2b) = parse_frame(&f2b).unwrap() else {
            panic!("expected IPIP-in-GRE");
        };
        assert_eq!(p2b.tunnel.depth, 2);
        assert_eq!(p2b.tunnel.outer_proto, IP_PROTO_GRE);
        assert!(p2b.tunnel.has_gre_key);
        assert_eq!(p2b.tunnel.gre_key, 88);

        // 3-layer IPIP-in-IPIP-in-IPIP rejected fail-closed
        let layer3 = build_ipv4_pkt([10, 3, 0, 1], [10, 3, 0, 2], IP_PROTO_IPIP, &inner);
        let layer2 = build_ipv4_pkt([10, 2, 0, 1], [10, 2, 0, 2], IP_PROTO_IPIP, &layer3);
        let layer1 = build_ipv4_pkt([10, 1, 0, 1], [10, 1, 0, 2], IP_PROTO_IPIP, &layer2);
        assert_eq!(
            parse_frame(&wrap_eth([0; 6], &[], ETH_TYPE_IPV4, &layer1)).unwrap_err(),
            ParseError::TooManyTunnels
        );

        // 3-layer GRE-in-GRE-in-GRE rejected fail-closed
        let g3 = build_gre_packet(0, 0, ETH_TYPE_IPV4, None, None, false, false, &inner);
        let g2 = build_gre_packet(
            0,
            0,
            ETH_TYPE_IPV4,
            None,
            None,
            false,
            false,
            &build_ipv4_pkt([10, 3, 0, 1], [10, 3, 0, 2], IP_PROTO_GRE, &g3),
        );
        let g1 = build_gre_packet(
            0,
            0,
            ETH_TYPE_IPV4,
            None,
            None,
            false,
            false,
            &build_ipv4_pkt([10, 2, 0, 1], [10, 2, 0, 2], IP_PROTO_GRE, &g2),
        );
        let g_frame = wrap_eth(
            [0; 6],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt([10, 1, 0, 1], [10, 1, 0, 2], IP_PROTO_GRE, &g1),
        );
        assert_eq!(
            parse_frame(&g_frame).unwrap_err(),
            ParseError::TooManyTunnels
        );
    }

    #[test]
    fn malformed_gre_and_fragmented_outer_tunnel_handled() {
        // Truncated GRE header (only 3 bytes)
        let f_trunc = wrap_eth(
            [0; 6],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt([10, 0, 0, 1], [10, 0, 0, 2], IP_PROTO_GRE, &[0, 0, 0x08]),
        );
        assert_eq!(parse_frame(&f_trunc).unwrap_err(), ParseError::TruncatedGre);

        // Non-zero version
        let f_ver = wrap_eth(
            [0; 6],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt(
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                IP_PROTO_GRE,
                &[0, 1, 0x08, 0x00],
            ),
        );
        assert_eq!(parse_frame(&f_ver).unwrap_err(), ParseError::MalformedGre);

        // Routing / reserved bit set
        let f_r = wrap_eth(
            [0; 6],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt(
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                IP_PROTO_GRE,
                &[0x40, 0, 0x08, 0x00],
            ),
        );
        assert_eq!(parse_frame(&f_r).unwrap_err(), ParseError::MalformedGre);

        // Unsupported GRE protocol type
        let f_unsup = wrap_eth(
            [0; 6],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt(
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                IP_PROTO_GRE,
                &[0, 0, 0x88, 0x47],
            ),
        );
        assert_eq!(
            parse_frame(&f_unsup).unwrap_err(),
            ParseError::UnsupportedGreProtocol(0x8847)
        );

        // GRETAP carrying non-IP (ARP) rejected fail-closed
        let inner_arp = wrap_eth([0; 6], &[], ETH_TYPE_ARP, &[0u8; 28]);
        let gre_arp = build_gre_packet(0, 0, ETH_TYPE_TEB, None, None, false, false, &inner_arp);
        let f_gre_arp = wrap_eth(
            [0; 6],
            &[],
            ETH_TYPE_IPV4,
            &build_ipv4_pkt([10, 0, 0, 1], [10, 0, 0, 2], IP_PROTO_GRE, &gre_arp),
        );
        assert_eq!(
            parse_frame(&f_gre_arp).unwrap_err(),
            ParseError::UnsupportedGreProtocol(ETH_TYPE_ARP)
        );

        // Fragmented outer GRE packet is NOT decapsulated yet (so tw-frag reassembles first)
        let ip_frag = build_ipv4_header([10, 0, 0, 1], [10, 0, 0, 2], IP_PROTO_GRE, &[], 0x2000, 8);
        let mut f_frag = build_eth_header(&[], ETH_TYPE_IPV4);
        f_frag.extend_from_slice(&ip_frag);
        f_frag.extend_from_slice(&[0u8; 8]);
        let ParsedFrame::Ip(pf) = parse_frame(&f_frag).unwrap() else {
            panic!("expected fragmented outer GRE");
        };
        assert!(pf.is_fragment);
        assert_eq!(pf.ip_proto, IP_PROTO_GRE);
        assert_eq!(pf.tunnel.depth, 0);
    }
}
