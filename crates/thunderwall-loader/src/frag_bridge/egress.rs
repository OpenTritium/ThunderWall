//! Egress re-fragmentation and IPv4 header checksum helpers.

use thunderwall_common::checksum::ones_complement_checksum;
use thunderwall_io::parse::{
    ETH_TYPE_IPV4, ETH_TYPE_IPV6, ETH_TYPE_QINQ, ETH_TYPE_VLAN, IP_PROTO_FRAGMENT, MAX_VLAN_TAGS,
};

use super::{
    ETH_HDR_LEN, IPV4_MIN_HDR_LEN, IPV6_FRAG_HDR_LEN, IPV6_HDR_LEN, MAX_EGRESS_FRAGS, VLAN_HDR_LEN,
};

const MAX_EGRESS_FRAME_BUF: usize = 2048;

fn ipv4_hdr_checksum_slice(hdr: &[u8]) -> u16 {
    ones_complement_checksum(0, hdr)
}

pub(super) fn ipv4_header_checksum(hdr: &[u8; IPV4_MIN_HDR_LEN]) -> u16 {
    ipv4_hdr_checksum_slice(hdr)
}

/// Splits an oversized reassembled Ethernet `IPv4`/`IPv6` frame into valid egress fragments
/// fitting within `l3_mtu`, invoking `emit` once per fragment without heap allocation.
///
/// Frames already within `l3_mtu` are emitted unchanged in a single call.
///
/// # Errors
/// Returns a static diagnostic string if the frame header is malformed, exceeds
/// [`MAX_EGRESS_FRAGS`], exceeds the stack buffer bound (`2048` bytes), uses an unsupported
/// `EtherType` when oversized, or specifies an `l3_mtu` too small for a fragment header plus 8 bytes.
pub fn fragment_egress_frame<F>(
    frame: &[u8],
    l3_mtu: usize,
    ipv6_frag_id: u32,
    mut emit: F,
) -> Result<usize, &'static str>
where
    F: FnMut(&[u8]),
{
    if frame.len() < ETH_HDR_LEN {
        return Err("malformed");
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut l3_off = ETH_HDR_LEN;
    let mut vlan_count = 0usize;
    while ethertype == ETH_TYPE_VLAN || ethertype == ETH_TYPE_QINQ {
        if vlan_count >= MAX_VLAN_TAGS {
            return Err("too_many_vlans");
        }
        if frame.len() < l3_off + VLAN_HDR_LEN {
            return Err("malformed");
        }
        ethertype = u16::from_be_bytes([frame[l3_off + 2], frame[l3_off + 3]]);
        l3_off += VLAN_HDR_LEN;
        vlan_count += 1;
    }

    if frame.len() - l3_off <= l3_mtu {
        emit(frame);
        return Ok(1);
    }
    if l3_off.saturating_add(l3_mtu) > MAX_EGRESS_FRAME_BUF {
        return Err("mtu_too_large");
    }

    match ethertype {
        ETH_TYPE_IPV4 => fragment_egress_ipv4(frame, l3_off, l3_mtu, &mut emit),
        ETH_TYPE_IPV6 => fragment_egress_ipv6(frame, l3_off, l3_mtu, ipv6_frag_id, &mut emit),
        _ => Err("unsupported_ethertype"),
    }
}

fn fragment_egress_ipv4<F>(
    frame: &[u8],
    l3_off: usize,
    l3_mtu: usize,
    emit: &mut F,
) -> Result<usize, &'static str>
where
    F: FnMut(&[u8]),
{
    let ip = &frame[l3_off..];
    if ip.len() < IPV4_MIN_HDR_LEN || (ip[0] >> 4) != 4 {
        return Err("malformed");
    }
    let ihl = usize::from(ip[0] & 0x0F) * 4;
    if !(IPV4_MIN_HDR_LEN..=60).contains(&ihl) || ip.len() < ihl {
        return Err("malformed");
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len < ihl || total_len > ip.len() {
        return Err("malformed");
    }
    if l3_mtu < ihl + 8 {
        return Err("mtu_too_small");
    }
    let max_chunk = ((l3_mtu - ihl) / 8) * 8;
    let payload = &ip[ihl..total_len];
    let mut buf = [0u8; MAX_EGRESS_FRAME_BUF];
    let mut offset = 0usize;
    let mut frag_count = 0usize;

    while offset < payload.len() {
        if frag_count >= MAX_EGRESS_FRAGS {
            return Err("too_many_frags");
        }
        let offset_units = offset / 8;
        if offset_units > 0x1FFF {
            return Err("invalid_offset");
        }
        let chunk_len = (payload.len() - offset).min(max_chunk);
        let more = offset + chunk_len < payload.len();
        let frag_total_len = u16::try_from(ihl + chunk_len).map_err(|_| "too_large")?;
        let flags_frag = (offset_units as u16) | if more { 0x2000 } else { 0 };

        let hdr_end = l3_off + ihl;
        buf[..hdr_end].copy_from_slice(&frame[..hdr_end]);
        buf[l3_off + 2..l3_off + 4].copy_from_slice(&frag_total_len.to_be_bytes());
        buf[l3_off + 6..l3_off + 8].copy_from_slice(&flags_frag.to_be_bytes());
        buf[l3_off + 10..l3_off + 12].copy_from_slice(&0u16.to_be_bytes());
        let csum = ipv4_hdr_checksum_slice(&buf[l3_off..hdr_end]);
        buf[l3_off + 10..l3_off + 12].copy_from_slice(&csum.to_be_bytes());
        buf[hdr_end..hdr_end + chunk_len].copy_from_slice(&payload[offset..offset + chunk_len]);

        emit(&buf[..hdr_end + chunk_len]);
        offset += chunk_len;
        frag_count += 1;
    }

    Ok(frag_count)
}

fn fragment_egress_ipv6<F>(
    frame: &[u8],
    l3_off: usize,
    l3_mtu: usize,
    ipv6_frag_id: u32,
    emit: &mut F,
) -> Result<usize, &'static str>
where
    F: FnMut(&[u8]),
{
    let ip = &frame[l3_off..];
    if ip.len() < IPV6_HDR_LEN || (ip[0] >> 4) != 6 {
        return Err("malformed");
    }
    let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
    if payload_len > ip.len() - IPV6_HDR_LEN {
        return Err("malformed");
    }
    if l3_mtu < IPV6_HDR_LEN + IPV6_FRAG_HDR_LEN + 8 {
        return Err("mtu_too_small");
    }
    let max_chunk = ((l3_mtu - IPV6_HDR_LEN - IPV6_FRAG_HDR_LEN) / 8) * 8;
    let orig_next_hdr = ip[6];
    let payload = &ip[IPV6_HDR_LEN..IPV6_HDR_LEN + payload_len];
    let mut buf = [0u8; MAX_EGRESS_FRAME_BUF];
    let mut offset = 0usize;
    let mut frag_count = 0usize;

    while offset < payload.len() {
        if frag_count >= MAX_EGRESS_FRAGS {
            return Err("too_many_frags");
        }
        if offset > 0xFFF8 {
            return Err("invalid_offset");
        }
        let chunk_len = (payload.len() - offset).min(max_chunk);
        let more = offset + chunk_len < payload.len();
        let frag_payload_len =
            u16::try_from(IPV6_FRAG_HDR_LEN + chunk_len).map_err(|_| "too_large")?;
        let frag_field = ((offset as u16) & 0xFFF8) | u16::from(more);

        let ip_end = l3_off + IPV6_HDR_LEN;
        let data_start = ip_end + IPV6_FRAG_HDR_LEN;
        buf[..ip_end].copy_from_slice(&frame[..ip_end]);
        buf[l3_off + 4..l3_off + 6].copy_from_slice(&frag_payload_len.to_be_bytes());
        buf[l3_off + 6] = IP_PROTO_FRAGMENT;
        buf[ip_end] = orig_next_hdr;
        buf[ip_end + 1] = 0;
        buf[ip_end + 2..ip_end + 4].copy_from_slice(&frag_field.to_be_bytes());
        buf[ip_end + 4..ip_end + 8].copy_from_slice(&ipv6_frag_id.to_be_bytes());
        buf[data_start..data_start + chunk_len]
            .copy_from_slice(&payload[offset..offset + chunk_len]);

        emit(&buf[..data_start + chunk_len]);
        offset += chunk_len;
        frag_count += 1;
    }

    Ok(frag_count)
}
