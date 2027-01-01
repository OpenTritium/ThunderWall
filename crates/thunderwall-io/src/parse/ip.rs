//! Bounded L3 (`IPv4`/`IPv6`) and L3 tunnel (`GRE`/`IPIP`/`6in4`/`6in6`) parsing.

use super::{
    IpFragInfo, L4Header, MAX_TUNNEL_LAYERS, ParseError, ParsedIp, TunnelMeta, ipv6,
    l4::{L4Info, parse_l4},
    parse_eth_header,
};
use std::net::Ipv6Addr;
use thunderwall_common::{
    CanonicalFlowKey, EtherType, IpAddrPair, IpProto, MacAddr, NormFlags, VlanStack, checksum,
    wire::{IPV4_MAX_HDR_LEN, IPV4_MIN_HDR_LEN, IPV6_HDR_LEN, ipv4_addresses, ipv6_addresses},
};

struct IpLayer<'a> {
    ip_proto: IpProto,
    hop_limit: u8,
    addrs: IpAddrPair,
    routing_dst: Option<Ipv6Addr>,
    fragment: Option<IpFragInfo>,
    hdr_csum_valid: bool,
    norm_flags: NormFlags,
    payload: &'a [u8],
}

pub fn parse_ip_bounded(
    mut src_mac: MacAddr, mut vlan_stack: VlanStack, mut ethertype: EtherType, mut payload: &[u8], trust_l4_csum: bool,
) -> Result<ParsedIp<'_>, ParseError> {
    let mut tunnel: Option<TunnelMeta> = None;
    let mut outer_csum_valid = true;
    let mut outer_norm_flags = NormFlags::EMPTY;

    loop {
        let layer = match ethertype {
            EtherType::IPV4 => parse_ipv4_layer(payload)?,
            EtherType::IPV6 => parse_ipv6_layer(payload)?,
            other => return Err(ParseError::UnsupportedEtherType(other.raw())),
        };

        let is_tunnel = matches!(layer.ip_proto, IpProto::IPIP | IpProto::IP6IP | IpProto::GRE);
        if layer.fragment.is_none() && is_tunnel {
            let next_depth = tunnel.map_or(0, |meta| meta.depth).saturating_add(1);
            if usize::from(next_depth) > MAX_TUNNEL_LAYERS {
                return Err(ParseError::TooManyTunnels);
            }
            outer_csum_valid &= layer.hdr_csum_valid;
            outer_norm_flags = outer_norm_flags.with(layer.norm_flags);
            let (next_mac, next_vlans, next_et, next_payload, gre_key) = match layer.ip_proto {
                IpProto::IPIP => (src_mac, vlan_stack, EtherType::IPV4, layer.payload, None),
                IpProto::IP6IP => (src_mac, vlan_stack, EtherType::IPV6, layer.payload, None),
                IpProto::GRE => {
                    let gre = parse_gre(layer.payload)?;
                    outer_csum_valid &= gre.csum_valid;
                    match gre.proto_type {
                        EtherType::IPV4 | EtherType::IPV6 => {
                            (src_mac, vlan_stack, gre.proto_type, gre.payload, gre.key)
                        }
                        EtherType::TEB => {
                            let inner = parse_eth_header(gre.payload)?;
                            if inner.ethertype != EtherType::IPV4 && inner.ethertype != EtherType::IPV6 {
                                return Err(ParseError::UnsupportedGreProtocol(inner.ethertype.raw()));
                            }
                            (inner.src_mac, inner.vlan_stack, inner.ethertype, inner.payload, gre.key)
                        }
                        other => return Err(ParseError::UnsupportedGreProtocol(other.raw())),
                    }
                }
                _ => unreachable!(),
            };

            if let Some(meta) = &mut tunnel {
                meta.depth = next_depth;
            } else {
                tunnel = Some(TunnelMeta {
                    depth: next_depth,
                    outer_proto: layer.ip_proto,
                    outer_ips: layer.addrs,
                    gre_key,
                });
            }
            src_mac = next_mac;
            vlan_stack = next_vlans;
            ethertype = next_et;
            payload = next_payload;
            continue;
        }

        // Atomic IPv6 fragments contain the full transport segment.
        let partial = layer.fragment.is_some_and(|frag| frag.more_fragments || frag.offset != 0);
        let l4 = if layer.fragment.is_some_and(|frag| frag.offset > 0) {
            L4Info {
                header: L4Header::Other,
                csum_valid: true,
                norm_flags: NormFlags::EMPTY,
                l4_payload: layer.payload,
            }
        } else {
            let checksum_ips = ipv6::checksum_ips(layer.addrs, layer.routing_dst);
            parse_l4(layer.ip_proto, layer.payload, &checksum_ips, partial, !partial && !trust_l4_csum)?
        };

        let (src_port, dst_port) = match l4.header {
            L4Header::Tcp { src_port, dst_port, .. } | L4Header::Udp { src_port, dst_port } => (src_port, dst_port),
            L4Header::Other => (0, 0),
        };
        let (flow_key, is_forward) =
            CanonicalFlowKey::from_endpoints(layer.addrs, src_port, dst_port, layer.ip_proto, vlan_stack.outer_id());

        return Ok(ParsedIp {
            flow_key,
            is_forward,
            src_mac,
            vlan_stack,
            ip_proto: layer.ip_proto,
            routing_dst: layer.routing_dst,
            hop_limit: layer.hop_limit,
            l4: l4.header,
            fragment: layer.fragment,
            csum_valid: outer_csum_valid && layer.hdr_csum_valid && (trust_l4_csum || l4.csum_valid),
            norm_flags: outer_norm_flags.with(layer.norm_flags).with(l4.norm_flags),
            tunnel,
            l4_payload: l4.l4_payload,
        });
    }
}

struct GreInfo<'a> {
    proto_type: EtherType,
    key: Option<u32>,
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
    let hdr_len = 4 + usize::from(has_csum) * 4 + usize::from(has_key) * 4 + usize::from(has_seq) * 4;
    if payload.len() < hdr_len {
        return Err(ParseError::TruncatedGre);
    }
    let csum_valid = !has_csum || checksum::verify(0, payload);
    let key = if has_key {
        let off = if has_csum { 8 } else { 4 };
        Some(u32::from_be_bytes([payload[off], payload[off + 1], payload[off + 2], payload[off + 3]]))
    } else {
        None
    };
    let proto_type = EtherType::from_be_bytes([payload[2], payload[3]]);
    Ok(GreInfo { proto_type, key, csum_valid, payload: &payload[hdr_len..] })
}

fn parse_ipv4_layer(ip: &[u8]) -> Result<IpLayer<'_>, ParseError> {
    let header = ip.first_chunk::<IPV4_MIN_HDR_LEN>().ok_or(ParseError::TruncatedIpv4)?;
    let version = ip[0] >> 4;
    if version != 4 {
        return Err(ParseError::InvalidIpv4Version(version));
    }
    let ihl = (ip[0] & 0x0F) * 4;
    if !(IPV4_MIN_HDR_LEN..=IPV4_MAX_HDR_LEN).contains(&usize::from(ihl)) {
        return Err(ParseError::InvalidIpv4Ihl(ihl));
    }
    let ihl_len = usize::from(ihl);
    if ip.len() < ihl_len {
        return Err(ParseError::TruncatedIpv4);
    }

    let total_len = u16::from_be_bytes([ip[2], ip[3]]);
    let total_len_usize = usize::from(total_len);
    if total_len_usize < ihl_len || total_len_usize > ip.len() {
        return Err(ParseError::InvalidIpv4TotalLen { total_len, ihl, available: ip.len() });
    }

    let hdr_csum_valid = checksum::verify(0, &ip[..ihl_len]);
    let norm_flags = validate_ipv4_options(&ip[IPV4_MIN_HDR_LEN..ihl_len]);
    let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
    let fragment = IpFragInfo::from_ipv4_field(flags_frag);

    let hop_limit = ip[8];
    let ip_proto = IpProto::new(ip[9]);
    let (src_ip, dst_ip) = ipv4_addresses(header);

    Ok(IpLayer {
        ip_proto,
        hop_limit,
        addrs: IpAddrPair::V4(src_ip, dst_ip),
        routing_dst: None,
        fragment,
        hdr_csum_valid,
        norm_flags,
        payload: &ip[ihl_len..total_len_usize],
    })
}

fn validate_ipv4_options(opts: &[u8]) -> NormFlags {
    let mut flags = NormFlags::EMPTY;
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
            flags = flags.with(NormFlags::IPV4_MALFORMED_OPTS);
            break;
        }
        let len = usize::from(opts[pos + 1]);
        if len < 2 || pos + len > opts.len() {
            flags = flags.with(NormFlags::IPV4_MALFORMED_OPTS);
            break;
        }
        if kind == 0x83 || kind == 0x89 {
            flags = flags.with(NormFlags::IPV4_SOURCE_ROUTE);
        }
        pos += len;
    }
    flags
}

fn parse_ipv6_layer(ip: &[u8]) -> Result<IpLayer<'_>, ParseError> {
    let header = ip.first_chunk::<IPV6_HDR_LEN>().ok_or(ParseError::TruncatedIpv6)?;
    let version = ip[0] >> 4;
    if version != 6 {
        return Err(ParseError::InvalidIpv6Version(version));
    }

    let payload_len = u16::from_be_bytes([ip[4], ip[5]]);
    let available = ip.len() - IPV6_HDR_LEN;
    let payload_len_usize = usize::from(payload_len);
    if payload_len_usize > available {
        return Err(ParseError::InvalidIpv6PayloadLen { payload_len, available });
    }

    let hop_limit = ip[7];
    let (src_ip, dst_ip) = ipv6_addresses(header);

    let payload = &ip[IPV6_HDR_LEN..IPV6_HDR_LEN + payload_len_usize];
    let upper = ipv6::parse_payload(IpProto::new(ip[6]), payload, dst_ip)?;
    Ok(IpLayer {
        ip_proto: upper.proto,
        hop_limit,
        addrs: IpAddrPair::V6(src_ip, dst_ip),
        routing_dst: upper.routing_dst,
        fragment: upper.fragment,
        hdr_csum_valid: true,
        norm_flags: NormFlags::EMPTY,
        payload: upper.payload,
    })
}
