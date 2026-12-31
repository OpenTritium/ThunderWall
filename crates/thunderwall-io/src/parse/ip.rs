//! Bounded L3 (`IPv4`/`IPv6`) and L3 tunnel (`GRE`/`IPIP`/`6in4`/`6in6`) parsing.

use thunderwall_common::CanonicalFlowKey;

use super::l4::{L4Info, ones_complement_valid, parse_l4, sum_bytes};
use super::{
    ETH_TYPE_IPV4, ETH_TYPE_IPV6, ETH_TYPE_TEB, IP_PROTO_AH, IP_PROTO_DSTOPT, IP_PROTO_FRAGMENT,
    IP_PROTO_GRE, IP_PROTO_HOPOPT, IP_PROTO_IPIP, IP_PROTO_IPV6_ENCAP, IP_PROTO_ROUTING,
    MAX_IPV6_EXT_HEADERS, MAX_TUNNEL_LAYERS, NORM_IPV4_MALFORMED_OPTS, NORM_IPV4_SOURCE_ROUTE,
    ParseError, ParsedIp, TunnelMeta, parse_eth_header,
};

struct IpLayer<'a> {
    ip_version: u8,
    ip_proto: u8,
    hop_limit: u8,
    addrs: IpAddrPair,
    is_fragment: bool,
    frag_offset: u16,
    more_fragments: bool,
    hdr_csum_valid: bool,
    norm_flags: u16,
    payload: &'a [u8],
}

#[expect(clippy::too_many_lines)]
pub(super) fn parse_ip_bounded(
    mut src_mac: [u8; 6],
    mut vlan_id: u16,
    mut ethertype: u16,
    mut payload: &[u8],
    trust_l4_csum: bool,
) -> Result<ParsedIp<'_>, ParseError> {
    let mut tunnel = TunnelMeta::default();
    let mut outer_csum_valid = true;
    let mut outer_norm_flags = 0u16;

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
            outer_norm_flags |= layer.norm_flags;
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
                norm_flags: 0,
                l4_payload: layer.payload,
            }
        } else {
            parse_l4(
                layer.ip_proto,
                layer.payload,
                &layer.addrs,
                layer.is_fragment,
                !layer.is_fragment && !trust_l4_csum,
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
            csum_valid: outer_csum_valid
                && layer.hdr_csum_valid
                && (trust_l4_csum || l4.csum_valid),
            norm_flags: outer_norm_flags | layer.norm_flags | l4.norm_flags,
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

pub(super) enum IpAddrPair {
    V4([u8; 4], [u8; 4]),
    V6([u8; 16], [u8; 16]),
}

impl IpAddrPair {
    pub(super) fn is_ipv4(&self) -> bool {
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

    pub(super) fn pseudo_sum(&self, proto: u8, len: u32) -> u64 {
        match *self {
            Self::V4(src, dst) => {
                sum_bytes(&src) + sum_bytes(&dst) + u64::from(proto) + u64::from(len)
            }
            Self::V6(src, dst) => {
                sum_bytes(&src)
                    + sum_bytes(&dst)
                    + u64::from(len >> 16)
                    + u64::from(len & 0xFFFF)
                    + u64::from(proto)
            }
        }
    }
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
    let norm_flags = validate_ipv4_options(&ip[20..ihl_len]);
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
        norm_flags,
        payload: &ip[ihl_len..total_len_usize],
    })
}

fn validate_ipv4_options(opts: &[u8]) -> u16 {
    let mut flags = 0u16;
    let mut pos = 0usize;
    while pos < opts.len() {
        let kind = opts[pos];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            pos += 1;
            continue;
        }
        if pos + 1 >= opts.len() {
            flags |= NORM_IPV4_MALFORMED_OPTS;
            break;
        }
        let len = usize::from(opts[pos + 1]);
        if len < 2 || pos + len > opts.len() {
            flags |= NORM_IPV4_MALFORMED_OPTS;
            break;
        }
        if kind == 0x83 || kind == 0x89 {
            flags |= NORM_IPV4_SOURCE_ROUTE;
        }
        pos += len;
    }
    flags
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
        norm_flags: 0,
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
