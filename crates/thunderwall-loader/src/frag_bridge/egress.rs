//! Egress re-fragmentation of IP packets.

use super::{FragDropReason, MAX_EGRESS_FRAGS, map_parse_error};
use thunderwall_common::{
    EtherType, IpProto, L3Mtu, checksum,
    wire::{
        FRAG_UNIT, IPV4_FRAG_OFFSET_MASK, IPV4_MAX_HDR_LEN, IPV4_MF, IPV4_MIN_HDR_LEN, IPV6_FRAG_HDR_LEN,
        IPV6_FRAG_OFFSET_MASK, IPV6_HDR_LEN, IPV6_MF,
    },
};
use thunderwall_io::{Ipv6FragmentLayout, ipv6_fragment_layout, parse_eth_header};

const MAX_EGRESS_FRAME_BUF: usize = 2048;

/// Splits an oversized reassembled Ethernet `IPv4`/`IPv6` frame into valid egress fragments
/// fitting within `l3_mtu`, invoking `emit` once per fragment without heap allocation.
///
/// Frames already within `l3_mtu` are emitted unchanged in a single call.
///
/// # Errors
/// Returns a [`FragDropReason`] if the frame header is malformed, exceeds [`MAX_EGRESS_FRAGS`],
/// exceeds the stack buffer bound (`2048` bytes), or uses an unsupported `EtherType` when
/// oversized.
pub fn fragment_egress_frame<F>(
    frame: &[u8], l3_mtu: L3Mtu, ipv6_frag_id: u32, mut emit: F,
) -> Result<usize, FragDropReason>
where
    F: FnMut(&[u8]),
{
    let eth = parse_eth_header(frame).map_err(map_parse_error)?;
    let l3_off = frame.len() - eth.payload.len();

    let mtu = usize::from(l3_mtu.get());
    if eth.payload.len() <= mtu {
        emit(frame);
        return Ok(1);
    }
    if l3_off.saturating_add(mtu) > MAX_EGRESS_FRAME_BUF {
        return Err(FragDropReason::MtuTooLarge);
    }

    match eth.ethertype {
        EtherType::IPV4 => fragment_egress_ipv4(frame, l3_off, l3_mtu, &mut emit),
        EtherType::IPV6 => fragment_egress_ipv6(frame, l3_off, l3_mtu, ipv6_frag_id, &mut emit),
        _ => Err(FragDropReason::UnsupportedEthertype),
    }
}

fn fragment_egress_ipv4<F>(frame: &[u8], l3_off: usize, l3_mtu: L3Mtu, emit: &mut F) -> Result<usize, FragDropReason>
where
    F: FnMut(&[u8]),
{
    let ip = &frame[l3_off..];
    if ip.len() < IPV4_MIN_HDR_LEN || (ip[0] >> 4) != 4 {
        return Err(FragDropReason::Malformed);
    }
    let ihl = usize::from(ip[0] & 0x0F) * 4;
    if !(IPV4_MIN_HDR_LEN..=IPV4_MAX_HDR_LEN).contains(&ihl) || ip.len() < ihl {
        return Err(FragDropReason::Malformed);
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len < ihl || total_len > ip.len() {
        return Err(FragDropReason::Malformed);
    }
    // `L3Mtu::MIN` (68) >= max IPv4 header (60) + 8 bytes, so `max_chunk >= 8`.
    let mtu = usize::from(l3_mtu.get());
    let max_chunk = ((mtu - ihl) / usize::from(FRAG_UNIT)) * usize::from(FRAG_UNIT);
    let payload = &ip[ihl..total_len];
    let mut buf = [0u8; MAX_EGRESS_FRAME_BUF];
    let mut offset = 0usize;
    let mut frag_count = 0usize;

    while offset < payload.len() {
        if frag_count >= MAX_EGRESS_FRAGS {
            return Err(FragDropReason::TooManyFrags);
        }
        let offset_units = offset / usize::from(FRAG_UNIT);
        if offset_units > usize::from(IPV4_FRAG_OFFSET_MASK) {
            return Err(FragDropReason::InvalidOffset);
        }
        let chunk_len = (payload.len() - offset).min(max_chunk);
        let more = offset + chunk_len < payload.len();
        let frag_total_len = u16::try_from(ihl + chunk_len).map_err(|_| FragDropReason::TooLarge)?;
        let flags_frag = (offset_units as u16) | if more { IPV4_MF } else { 0 };

        let hdr_end = l3_off + ihl;
        buf[..hdr_end].copy_from_slice(&frame[..hdr_end]);
        buf[l3_off + 2..l3_off + 4].copy_from_slice(&frag_total_len.to_be_bytes());
        buf[l3_off + 6..l3_off + 8].copy_from_slice(&flags_frag.to_be_bytes());
        buf[l3_off + 10..l3_off + 12].copy_from_slice(&0u16.to_be_bytes());
        let csum = checksum::compute(0, &buf[l3_off..hdr_end]);
        buf[l3_off + 10..l3_off + 12].copy_from_slice(&csum.to_be_bytes());
        buf[hdr_end..hdr_end + chunk_len].copy_from_slice(&payload[offset..offset + chunk_len]);

        emit(&buf[..hdr_end + chunk_len]);
        offset += chunk_len;
        frag_count += 1;
    }

    Ok(frag_count)
}

fn fragment_egress_ipv6<F>(
    frame: &[u8], l3_off: usize, l3_mtu: L3Mtu, ipv6_frag_id: u32, emit: &mut F,
) -> Result<usize, FragDropReason>
where
    F: FnMut(&[u8]),
{
    let ip = &frame[l3_off..];
    if ip.len() < IPV6_HDR_LEN || (ip[0] >> 4) != 6 {
        return Err(FragDropReason::Malformed);
    }
    let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
    if payload_len > ip.len() - IPV6_HDR_LEN {
        return Err(FragDropReason::Malformed);
    }
    let ip_len = IPV6_HDR_LEN + payload_len;
    let Ipv6FragmentLayout { point, min_first_chunk } =
        ipv6_fragment_layout(IpProto::new(ip[6]), &ip[IPV6_HDR_LEN..ip_len]).map_err(map_parse_error)?;
    let orig_next_hdr = ip[point.next_header_offset];
    let payload = &ip[point.offset..ip_len];
    let headers_len = point.offset + IPV6_FRAG_HDR_LEN;
    let mtu = usize::from(l3_mtu.get());
    let unit = usize::from(FRAG_UNIT);
    let max_chunk = mtu.saturating_sub(headers_len) / unit * unit;
    if max_chunk == 0 || max_chunk < min_first_chunk || payload.is_empty() {
        return Err(FragDropReason::TooLarge);
    }
    if payload.len().div_ceil(max_chunk) > MAX_EGRESS_FRAGS {
        return Err(FragDropReason::TooManyFrags);
    }
    let mut buf = [0u8; MAX_EGRESS_FRAME_BUF];
    let ip_end = l3_off + point.offset;
    let data_start = ip_end + IPV6_FRAG_HDR_LEN;
    buf[..ip_end].copy_from_slice(&frame[..ip_end]);
    buf[l3_off + point.next_header_offset] = IpProto::FRAGMENT.raw();
    buf[ip_end] = orig_next_hdr;
    buf[ip_end + 4..data_start].copy_from_slice(&ipv6_frag_id.to_be_bytes());
    let mut offset = 0usize;
    let mut frag_count = 0usize;

    while offset < payload.len() {
        if offset > usize::from(IPV6_FRAG_OFFSET_MASK) {
            return Err(FragDropReason::InvalidOffset);
        }
        let chunk_len = (payload.len() - offset).min(max_chunk);
        let more = offset + chunk_len < payload.len();
        let frag_payload_len =
            u16::try_from(headers_len - IPV6_HDR_LEN + chunk_len).map_err(|_| FragDropReason::TooLarge)?;
        let frag_field = (offset as u16) | if more { IPV6_MF } else { 0 };

        buf[l3_off + 4..l3_off + 6].copy_from_slice(&frag_payload_len.to_be_bytes());
        buf[ip_end + 2..ip_end + 4].copy_from_slice(&frag_field.to_be_bytes());
        buf[data_start..data_start + chunk_len].copy_from_slice(&payload[offset..offset + chunk_len]);

        emit(&buf[..data_start + chunk_len]);
        offset += chunk_len;
        frag_count += 1;
    }

    Ok(frag_count)
}
