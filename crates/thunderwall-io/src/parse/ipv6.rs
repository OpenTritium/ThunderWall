//! Bounded IPv6 extension-header traversal shared by decoding, reassembly and re-fragmentation.

use super::{IpFragInfo, MAX_IPV6_EXT_HEADERS, ParseError, l4::tcp_header_len};
use std::net::Ipv6Addr;
use thunderwall_common::{
    IpAddrPair, IpProto,
    wire::{IPV6_FRAG_OFFSET_MASK, IPV6_HDR_LEN, IPV6_MF, UDP_HDR_LEN},
};

/// Byte offsets from the start of the IPv6 base header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6FragmentPoint {
    /// Where the Fragment header starts or should be inserted.
    pub offset: usize,
    /// Next Header octet in the base header or the extension immediately preceding the fragment.
    pub next_header_offset: usize,
}

impl Ipv6FragmentPoint {
    const AFTER_BASE: Self = Self { offset: IPV6_HDR_LEN, next_header_offset: 6 };
}

/// An IPv6 fragment. Extension headers after the Fragment header remain in `payload` for reassembly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Fragment<'a> {
    pub point: Ipv6FragmentPoint,
    pub next_header: IpProto,
    pub info: IpFragInfo,
    pub ident: u32,
    pub payload: &'a [u8],
}

pub(super) struct UpperLayer<'a> {
    pub proto: IpProto,
    pub payload: &'a [u8],
    pub fragment: Option<IpFragInfo>,
    pub routing_dst: Option<Ipv6Addr>,
}

struct Extensions<'a> {
    proto: IpProto,
    rest: &'a [u8],
    count: usize,
    point: Ipv6FragmentPoint,
}

impl<'a> Extensions<'a> {
    fn new(proto: IpProto, rest: &'a [u8]) -> Self {
        Self { proto, rest, count: 0, point: Ipv6FragmentPoint::AFTER_BASE }
    }

    #[inline]
    fn next(&mut self) -> Result<Option<(IpProto, &'a [u8])>, ParseError> {
        let proto = self.proto;
        let Some(kind) = proto.ipv6_extension() else { return Ok(None) };
        if self.count >= MAX_IPV6_EXT_HEADERS {
            return Err(ParseError::TooManyExtHeaders);
        }
        let length = *self.rest.get(1).ok_or(ParseError::TruncatedExtHeader)?;
        let (header, rest) = self.rest.split_at_checked(kind.byte_len(length)).ok_or(ParseError::TruncatedExtHeader)?;
        self.proto = IpProto::new(header[0]);
        self.rest = rest;
        self.count += 1;
        self.point.next_header_offset = self.point.offset;
        self.point.offset += header.len();
        Ok(Some((proto, header)))
    }
}

fn fragment_info(header: &[u8]) -> IpFragInfo {
    let field = u16::from_be_bytes([header[2], header[3]]);
    IpFragInfo { offset: field & IPV6_FRAG_OFFSET_MASK, more_fragments: field & IPV6_MF != 0 }
}

/// Finds the first Fragment header in the declared IPv6 payload, excluding the base header.
///
/// # Errors
/// Returns an error for truncated extension headers or chains exceeding the parser budget.
pub fn find_ipv6_fragment(next_header: IpProto, payload: &[u8]) -> Result<Option<Ipv6Fragment<'_>>, ParseError> {
    let mut ext = Extensions::new(next_header, payload);
    let mut point = ext.point;
    while let Some((proto, header)) = ext.next()? {
        if proto == IpProto::FRAGMENT {
            return Ok(Some(Ipv6Fragment {
                point,
                next_header: ext.proto,
                info: fragment_info(header),
                ident: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
                payload: ext.rest,
            }));
        }
        point = ext.point;
    }
    Ok(None)
}

/// Placement and minimum first-fragment capacity for an outgoing IPv6 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6FragmentLayout {
    pub point: Ipv6FragmentPoint,
    /// Bytes following the Fragment header required for all remaining extensions and the TCP or UDP header.
    pub min_first_chunk: usize,
}

/// Finds the per-fragment headers of an unfragmented packet per
/// [RFC 8200 §4.5](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5).
/// Pass the declared IPv6 payload without its base header.
///
/// # Errors
/// Rejects existing Fragment headers, malformed TCP/UDP headers, truncated chains and chains without room
/// for another header.
pub fn ipv6_fragment_layout(next_header: IpProto, payload: &[u8]) -> Result<Ipv6FragmentLayout, ParseError> {
    let mut ext = Extensions::new(next_header, payload);
    let mut point = ext.point;
    while let Some((proto, _)) = ext.next()? {
        match proto {
            IpProto::HOPOPT | IpProto::ROUTING => point = ext.point,
            IpProto::FRAGMENT => return Err(ParseError::AlreadyFragmented),
            _ => {}
        }
    }
    if ext.count >= MAX_IPV6_EXT_HEADERS {
        return Err(ParseError::TooManyExtHeaders);
    }
    // The first fragment must contain the whole header chain (RFC 8200 §4.5).
    let transport_len = match ext.proto {
        IpProto::TCP => tcp_header_len(ext.rest)?,
        IpProto::UDP if ext.rest.len() < UDP_HDR_LEN => return Err(ParseError::TruncatedUdp),
        IpProto::UDP => UDP_HDR_LEN,
        IpProto::IP6IP => IPV6_HDR_LEN,
        _ => 0,
    };
    Ok(Ipv6FragmentLayout { point, min_first_chunk: ext.point.offset - point.offset + transport_len })
}

pub(super) fn parse_payload(proto: IpProto, payload: &[u8], dst: Ipv6Addr) -> Result<UpperLayer<'_>, ParseError> {
    let mut ext = Extensions::new(proto, payload);
    let mut routing_dst = None;
    let mut fragment: Option<IpFragInfo> = None;
    while let Some((proto, header)) = ext.next()? {
        match proto {
            // A spent route, including an unknown type, already carries its final destination in the base header.
            IpProto::ROUTING if header[3] != 0 => {
                if routing_dst.is_some() {
                    return Err(ParseError::MalformedIpv6Routing);
                }
                routing_dst = Some(routing_destination(header, dst)?);
            }
            IpProto::FRAGMENT => {
                let mut info = fragment_info(header);
                info.more_fragments |= fragment.is_some_and(|prev| prev.more_fragments);
                fragment = Some(info);
                // Only the first fragment starts on a header boundary.
                if info.offset != 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    Ok(UpperLayer { proto: ext.proto, payload: ext.rest, fragment, routing_dst })
}

#[inline]
pub(super) fn checksum_ips(ips: IpAddrPair, routing_dst: Option<Ipv6Addr>) -> IpAddrPair {
    match (ips, routing_dst) {
        (IpAddrPair::V6(src, _), Some(dst)) => IpAddrPair::V6(src, dst),
        _ => ips,
    }
}

/// Resolves the final destination required by [RFC 8200 §8.1](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1).
/// The walker has already bounded this active Routing header, including its first eight bytes.
fn routing_destination(header: &[u8], dst: Ipv6Addr) -> Result<Ipv6Addr, ParseError> {
    use ParseError::{MalformedIpv6Routing as Malformed, UnsupportedIpv6Routing};
    let left = usize::from(header[3]);
    let addresses = &header[8..];
    match header[2] {
        // Mobile IPv6 home address, RFC 6275 §6.4.
        2 => {
            if left != 1 || addresses.len() != 16 {
                return Err(Malformed);
            }
        }
        3 => return rpl_destination(header, dst),
        // RFC 8754 §2 stores the segment list in reverse order. TLVs may follow the last entry.
        4 => {
            let entries = usize::from(header[4]) + 1;
            if entries > addresses.len() / 16 || left > entries {
                return Err(Malformed);
            }
        }
        // This includes deprecated type 0 and compressed SIDs requiring an external mapping.
        ty => return Err(UnsupportedIpv6Routing(ty)),
    }
    let first = addresses.first_chunk::<16>().ok_or(Malformed)?;
    Ok(Ipv6Addr::from(*first))
}

/// [RFC 6554 §3](https://www.rfc-editor.org/rfc/rfc6554.html#section-3) allows the last address to use
/// a different prefix length and be followed by padding.
fn rpl_destination(header: &[u8], dst: Ipv6Addr) -> Result<Ipv6Addr, ParseError> {
    use ParseError::MalformedIpv6Routing as Malformed;
    let left = usize::from(header[3]);
    let cmpr_i = usize::from(header[4] >> 4);
    let cmpr_e = usize::from(header[4] & 0x0f);
    let pad = usize::from(header[5] >> 4);
    if pad > 7 || (cmpr_i == 0 && cmpr_e == 0 && pad != 0) {
        return Err(Malformed);
    }
    let addresses = &header[8..];
    let stride = 16 - cmpr_i;
    let end = addresses.len().checked_sub(pad).ok_or(Malformed)?;
    let last = end.checked_sub(16 - cmpr_e).ok_or(Malformed)?;
    if !last.is_multiple_of(stride) || left > last / stride + 1 {
        return Err(Malformed);
    }

    let mut final_dst = dst.octets();
    // Each hop swaps in the next destination. Reconstruct the penultimate hop if it supplies prefix bytes.
    if left > 1 && cmpr_e > cmpr_i {
        final_dst[cmpr_i..].copy_from_slice(&addresses[last - stride..last]);
    }
    final_dst[cmpr_e..].copy_from_slice(&addresses[last..end]);
    Ok(Ipv6Addr::from(final_dst))
}
