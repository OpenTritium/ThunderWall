//! Bounded L3 (`IPv4`/`IPv6`) and L3 tunnel (`GRE`/`IPIP`/`6in4`/`6in6`) parsing.

use thunderwall_common::checksum::{ipv4_pseudo_sum, ipv6_pseudo_sum, ones_complement_valid};
use thunderwall_common::{CanonicalFlowKey, IpProto, NormFlags, VlanId};

use super::l4::{L4Info, parse_l4};
use super::{
    ETH_TYPE_IPV4, ETH_TYPE_IPV6, ETH_TYPE_TEB, IpFragInfo, IpVersion, L4Header,
    MAX_IPV6_EXT_HEADERS, MAX_TUNNEL_LAYERS, ParseError, ParsedIp, TunnelMeta, parse_eth_header,
};

struct IpLayer<'a> {
    ip_version: IpVersion,
    ip_proto: IpProto,
    hop_limit: u8,
    addrs: IpAddrPair,
    fragment: Option<IpFragInfo>,
    hdr_csum_valid: bool,
    norm_flags: NormFlags,
    payload: &'a [u8],
}

#[expect(clippy::too_many_lines)]
pub fn parse_ip_bounded(
    mut src_mac: [u8; 6],
    mut vlan_id: VlanId,
    mut ethertype: u16,
    mut payload: &[u8],
    trust_l4_csum: bool,
) -> Result<ParsedIp<'_>, ParseError> {
    let mut tunnel: Option<TunnelMeta> = None;
    let mut outer_csum_valid = true;
    let mut outer_norm_flags = NormFlags::EMPTY;

    loop {
        let layer = match ethertype {
            ETH_TYPE_IPV4 => parse_ipv4_layer(payload)?,
            ETH_TYPE_IPV6 => parse_ipv6_layer(payload)?,
            other => return Err(ParseError::UnsupportedEtherType(other)),
        };

        let is_tunnel = matches!(
            layer.ip_proto,
            IpProto::IPIP | IpProto::IP6IP | IpProto::GRE
        );
        if layer.fragment.is_none() && is_tunnel {
            let next_depth = tunnel.map_or(0, |meta| meta.depth).saturating_add(1);
            if usize::from(next_depth) > MAX_TUNNEL_LAYERS {
                return Err(ParseError::TooManyTunnels);
            }
            outer_csum_valid &= layer.hdr_csum_valid;
            outer_norm_flags = outer_norm_flags.with(layer.norm_flags);
            let (outer_src_ip, outer_dst_ip) = layer.addrs.as_ipv6_bytes();
            let (next_mac, next_vlan, next_et, next_payload, gre_key) = match layer.ip_proto {
                IpProto::IPIP => (src_mac, vlan_id, ETH_TYPE_IPV4, layer.payload, None),
                IpProto::IP6IP => (src_mac, vlan_id, ETH_TYPE_IPV6, layer.payload, None),
                IpProto::GRE => {
                    let gre = parse_gre(layer.payload)?;
                    outer_csum_valid &= gre.csum_valid;
                    match gre.proto_type {
                        ETH_TYPE_IPV4 | ETH_TYPE_IPV6 => {
                            (src_mac, vlan_id, gre.proto_type, gre.payload, gre.key)
                        }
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
                            )
                        }
                        other => return Err(ParseError::UnsupportedGreProtocol(other)),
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
                    outer_ip_version: layer.ip_version,
                    outer_src_ip,
                    outer_dst_ip,
                    gre_key,
                });
            }
            src_mac = next_mac;
            vlan_id = next_vlan;
            ethertype = next_et;
            payload = next_payload;
            continue;
        }

        let is_fragment = layer.fragment.is_some();
        let l4 = if layer.fragment.is_some_and(|frag| frag.offset > 0) {
            L4Info {
                header: L4Header::Other,
                csum_valid: true,
                norm_flags: NormFlags::EMPTY,
                l4_payload: layer.payload,
            }
        } else {
            parse_l4(
                layer.ip_proto,
                layer.payload,
                &layer.addrs,
                is_fragment,
                !is_fragment && !trust_l4_csum,
            )?
        };

        let (src_port, dst_port) = match l4.header {
            L4Header::Tcp {
                src_port, dst_port, ..
            }
            | L4Header::Udp { src_port, dst_port } => (src_port, dst_port),
            L4Header::Other => (0, 0),
        };
        let (src_ip, dst_ip) = layer.addrs.as_ipv6_bytes();
        let (flow_key, is_forward) = CanonicalFlowKey::from_endpoints(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            layer.ip_proto.raw(),
            layer.ip_version.as_u8(),
            vlan_id.raw(),
        );

        return Ok(ParsedIp {
            flow_key,
            is_forward,
            src_mac,
            vlan_id,
            ip_version: layer.ip_version,
            ip_proto: layer.ip_proto,
            hop_limit: layer.hop_limit,
            l4: l4.header,
            fragment: layer.fragment,
            csum_valid: outer_csum_valid
                && layer.hdr_csum_valid
                && (trust_l4_csum || l4.csum_valid),
            norm_flags: outer_norm_flags.with(layer.norm_flags).with(l4.norm_flags),
            tunnel,
            l4_payload: l4.l4_payload,
        });
    }
}

struct GreInfo<'a> {
    proto_type: u16,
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
    let hdr_len =
        4 + usize::from(has_csum) * 4 + usize::from(has_key) * 4 + usize::from(has_seq) * 4;
    if payload.len() < hdr_len {
        return Err(ParseError::TruncatedGre);
    }
    let csum_valid = !has_csum || ones_complement_valid(0, payload);
    let key = if has_key {
        let off = if has_csum { 8 } else { 4 };
        Some(u32::from_be_bytes([
            payload[off],
            payload[off + 1],
            payload[off + 2],
            payload[off + 3],
        ]))
    } else {
        None
    };
    let proto_type = u16::from_be_bytes([payload[2], payload[3]]);
    Ok(GreInfo {
        proto_type,
        key,
        csum_valid,
        payload: &payload[hdr_len..],
    })
}

pub enum IpAddrPair {
    V4([u8; 4], [u8; 4]),
    V6([u8; 16], [u8; 16]),
}

impl IpAddrPair {
    pub fn is_ipv4(&self) -> bool {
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

    pub fn pseudo_sum(&self, proto: IpProto, len: u32) -> u64 {
        match *self {
            Self::V4(src, dst) => ipv4_pseudo_sum(src, dst, proto.raw(), len),
            Self::V6(src, dst) => ipv6_pseudo_sum(src, dst, proto.raw(), len),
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
    let fragment = (more_fragments || frag_offset > 0).then_some(IpFragInfo {
        offset: frag_offset,
        more_fragments,
    });

    let hop_limit = ip[8];
    let ip_proto = IpProto::new(ip[9]);
    let src_ip = [ip[12], ip[13], ip[14], ip[15]];
    let dst_ip = [ip[16], ip[17], ip[18], ip[19]];

    Ok(IpLayer {
        ip_version: IpVersion::V4,
        ip_proto,
        hop_limit,
        addrs: IpAddrPair::V4(src_ip, dst_ip),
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

    let ext = walk_ipv6_ext_headers(IpProto::new(ip[6]), &ip[40..40 + payload_len_usize])?;
    Ok(IpLayer {
        ip_version: IpVersion::V6,
        ip_proto: ext.next_header,
        hop_limit,
        addrs: IpAddrPair::V6(src_ip, dst_ip),
        fragment: ext.fragment,
        hdr_csum_valid: true,
        norm_flags: NormFlags::EMPTY,
        payload: ext.rest,
    })
}

struct Ipv6ExtResult<'a> {
    next_header: IpProto,
    rest: &'a [u8],
    fragment: Option<IpFragInfo>,
}

fn walk_ipv6_ext_headers(
    mut next_header: IpProto,
    mut rest: &[u8],
) -> Result<Ipv6ExtResult<'_>, ParseError> {
    let mut ext_count = 0usize;
    let mut fragment: Option<IpFragInfo> = None;

    loop {
        let hdr_len = match next_header {
            IpProto::HOPOPT | IpProto::ROUTING | IpProto::DSTOPT => {
                check_ext_header(ext_count, rest)?;
                (usize::from(rest[1]) + 1) * 8
            }
            IpProto::AH => {
                check_ext_header(ext_count, rest)?;
                // RFC 4302: AH payload length counts 32-bit words minus 2.
                (usize::from(rest[1]) + 2) * 4
            }
            IpProto::FRAGMENT => {
                check_ext_header(ext_count, rest)?;
                let nh = IpProto::new(rest[0]);
                let frag_field = u16::from_be_bytes([rest[2], rest[3]]);
                let offset = frag_field & 0xFFF8;
                let more_fragments =
                    fragment.is_some_and(|frag| frag.more_fragments) || (frag_field & 0x0001) != 0;
                fragment = Some(IpFragInfo {
                    offset,
                    more_fragments,
                });
                rest = &rest[8..];
                next_header = nh;
                ext_count += 1;
                if offset > 0 {
                    break;
                }
                continue;
            }
            _ => break,
        };

        if rest.len() < hdr_len {
            return Err(ParseError::TruncatedExtHeader);
        }
        next_header = IpProto::new(rest[0]);
        rest = &rest[hdr_len..];
        ext_count += 1;
    }

    Ok(Ipv6ExtResult {
        next_header,
        rest,
        fragment,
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
