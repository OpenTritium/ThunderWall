//! Bridges raw Ethernet `IPv4`/`IPv6` fragmented frames through [`IpFragReasm`].
//!
//! Non-fragmented frames bypass reassembly via [`FragBridgeResult::NotFragment`] so the caller
//! preserves zero-copy `AF_XDP` forwarding. Incomplete, malformed, overlapping, timed-out, or
//! over-capacity fragments are held or dropped fail-closed without forwarding uninspected bytes.

use thunderwall_dpi::frag::{
    DEFAULT_FRAG_TIMEOUT_MS, DEFAULT_MAX_DATAGRAM_BYTES, DEFAULT_MAX_DATAGRAMS, FragError,
    FragInput, FragKey, FragStatus, IpFragReasm,
};
use thunderwall_io::parse::{
    ETH_TYPE_IPV4, ETH_TYPE_IPV6, ETH_TYPE_QINQ, ETH_TYPE_VLAN, IP_PROTO_AH, IP_PROTO_DSTOPT,
    IP_PROTO_FRAGMENT, IP_PROTO_HOPOPT, IP_PROTO_ROUTING, MAX_IPV6_EXT_HEADERS, MAX_VLAN_TAGS,
};

const ETH_HDR_LEN: usize = 14;
const VLAN_HDR_LEN: usize = 4;
const IPV4_MIN_HDR_LEN: usize = 20;
const IPV6_HDR_LEN: usize = 40;
const IPV6_FRAG_HDR_LEN: usize = 8;
const MAX_L2_L3_HDR_LEN: usize = ETH_HDR_LEN + (MAX_VLAN_TAGS * VLAN_HDR_LEN) + IPV6_HDR_LEN;
const MAX_EGRESS_FRAME_BUF: usize = 2048;

/// Default L3 egress MTU used when re-fragmenting oversized reassembled datagrams.
pub const DEFAULT_EGRESS_L3_MTU: usize = 1500;

/// Maximum number of egress fragments permitted for a single reassembled datagram.
pub const MAX_EGRESS_FRAGS: usize = 16;

/// Outcome of passing one raw Ethernet frame through [`FragBridge::process_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragBridgeResult {
    /// Frame is not an `IPv4`/`IPv6` fragment; inspect and forward the original frame unchanged.
    NotFragment,
    /// Fragment was buffered safely in [`IpFragReasm`]; do not forward raw fragment bytes.
    Pending,
    /// Reassembled contiguous Ethernet + `VLAN` + `IP` frame is ready at `&out_frame()[..len]`.
    Reassembled {
        /// Total length of the rebuilt Ethernet frame in bytes.
        len: usize,
    },
    /// Fragment was rejected fail-closed with a static diagnostic reason.
    Dropped(&'static str),
}

/// Fast zero-allocation check returning `true` when `frame` is an `IPv4` or `IPv6` fragment.
pub fn is_ip_fragment(frame: &[u8]) -> bool {
    if frame.len() < ETH_HDR_LEN {
        return false;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut l3_off = ETH_HDR_LEN;
    let mut vlan_count = 0usize;
    while ethertype == ETH_TYPE_VLAN || ethertype == ETH_TYPE_QINQ {
        if vlan_count >= MAX_VLAN_TAGS || frame.len() < l3_off + VLAN_HDR_LEN {
            return false;
        }
        ethertype = u16::from_be_bytes([frame[l3_off + 2], frame[l3_off + 3]]);
        l3_off += VLAN_HDR_LEN;
        vlan_count += 1;
    }
    match ethertype {
        ETH_TYPE_IPV4 => {
            let ip = &frame[l3_off..];
            if ip.len() < IPV4_MIN_HDR_LEN || (ip[0] >> 4) != 4 {
                return false;
            }
            let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
            (flags_frag & 0x3FFF) != 0
        }
        ETH_TYPE_IPV6 => {
            let ip = &frame[l3_off..];
            if ip.len() < IPV6_HDR_LEN || (ip[0] >> 4) != 6 {
                return false;
            }
            let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            let available = (ip.len() - IPV6_HDR_LEN).min(payload_len);
            matches!(
                find_ipv6_frag_header(ip[6], &ip[IPV6_HDR_LEN..IPV6_HDR_LEN + available]),
                Ok(Some(_))
            )
        }
        _ => false,
    }
}

/// Zero-allocation-after-`new()` wrapper around [`IpFragReasm`] that rebuilds Ethernet frames.
#[derive(Debug)]
pub struct FragBridge {
    reasm: IpFragReasm,
    out_frame: Box<[u8]>,
    last_ipv6_frag_id: u32,
}

impl Default for FragBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl FragBridge {
    /// Creates a bridge with default `IpFragReasm` limits (64 datagrams, 16 KiB, 50 ms).
    pub fn new() -> Self {
        Self::with_config(
            DEFAULT_MAX_DATAGRAMS,
            DEFAULT_MAX_DATAGRAM_BYTES,
            DEFAULT_FRAG_TIMEOUT_MS,
        )
    }

    /// Creates a bridge with explicit reassembler capacity, byte limit, and hold timeout.
    ///
    /// # Panics
    /// Panics if [`IpFragReasm::with_config`] rejects the supplied bounds.
    pub fn with_config(max_datagrams: usize, max_datagram_bytes: usize, timeout_ms: u64) -> Self {
        let out_cap = MAX_L2_L3_HDR_LEN + max_datagram_bytes;
        Self {
            reasm: IpFragReasm::with_config(max_datagrams, max_datagram_bytes, timeout_ms),
            out_frame: vec![0u8; out_cap].into_boxed_slice(),
            last_ipv6_frag_id: 0,
        }
    }

    /// Returns the internal contiguous buffer holding the most recently reassembled frame.
    #[inline]
    pub fn out_frame(&self) -> &[u8] {
        &self.out_frame
    }

    /// Returns the 32-bit Fragment Header identification from the most recently reassembled IPv6
    /// datagram (`0` if none has completed yet).
    #[inline]
    pub const fn last_ipv6_frag_id(&self) -> u32 {
        self.last_ipv6_frag_id
    }

    /// Reclaims expired incomplete datagram slots relative to monotonic `now_ms`.
    #[inline]
    pub fn reap_expired(&mut self, now_ms: u64) -> usize {
        self.reasm.reap_expired(now_ms)
    }

    /// Returns the number of currently active incomplete datagrams.
    #[cfg(test)]
    #[inline]
    pub fn active_datagrams(&self) -> usize {
        self.reasm.active_datagrams()
    }

    /// Inspects `frame` for `IPv4`/`IPv6` fragmentation and reassembles fragmented datagrams.
    pub fn process_frame(&mut self, frame: &[u8], now_ns: u64) -> FragBridgeResult {
        if frame.len() < ETH_HDR_LEN {
            return FragBridgeResult::NotFragment;
        }

        let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let mut l3_off = ETH_HDR_LEN;
        let mut vlan_id = 0u16;
        let mut vlan_count = 0usize;

        while ethertype == ETH_TYPE_VLAN || ethertype == ETH_TYPE_QINQ {
            if vlan_count >= MAX_VLAN_TAGS {
                return FragBridgeResult::Dropped("too_many_vlans");
            }
            if frame.len() < l3_off + VLAN_HDR_LEN {
                return FragBridgeResult::Dropped("malformed");
            }
            let tci = u16::from_be_bytes([frame[l3_off], frame[l3_off + 1]]);
            if vlan_count == 0 {
                vlan_id = tci & 0x0FFF;
            }
            ethertype = u16::from_be_bytes([frame[l3_off + 2], frame[l3_off + 3]]);
            l3_off += VLAN_HDR_LEN;
            vlan_count += 1;
        }

        let ts_ms = now_ns / 1_000_000;
        match ethertype {
            ETH_TYPE_IPV4 => self.process_ipv4(frame, l3_off, vlan_id, ts_ms),
            ETH_TYPE_IPV6 => self.process_ipv6(frame, l3_off, vlan_id, ts_ms),
            _ => FragBridgeResult::NotFragment,
        }
    }

    fn process_ipv4(
        &mut self,
        frame: &[u8],
        l3_off: usize,
        vlan_id: u16,
        now_ms: u64,
    ) -> FragBridgeResult {
        let ip = &frame[l3_off..];
        if ip.len() < IPV4_MIN_HDR_LEN {
            return FragBridgeResult::Dropped("malformed");
        }
        if (ip[0] >> 4) != 4 {
            return FragBridgeResult::Dropped("malformed");
        }
        let ihl = usize::from(ip[0] & 0x0F) * 4;
        if !(IPV4_MIN_HDR_LEN..=60).contains(&ihl) || ip.len() < ihl {
            return FragBridgeResult::Dropped("malformed");
        }
        let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if total_len < ihl || total_len > ip.len() {
            return FragBridgeResult::Dropped("malformed");
        }

        let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
        let more_fragments = (flags_frag & 0x2000) != 0;
        let frag_offset_bytes = (flags_frag & 0x1FFF) * 8;
        if !more_fragments && frag_offset_bytes == 0 {
            return FragBridgeResult::NotFragment;
        }

        let ident = u16::from_be_bytes([ip[4], ip[5]]);
        let ip_proto = ip[9];
        let src = [ip[12], ip[13], ip[14], ip[15]];
        let dst = [ip[16], ip[17], ip[18], ip[19]];
        let payload = &ip[ihl..total_len];

        let hdr_len = l3_off + IPV4_MIN_HDR_LEN;
        let max_payload = self.reasm.max_datagram_bytes();
        let input = FragInput {
            key: FragKey::ipv4(src, dst, ident, ip_proto, vlan_id),
            frag_offset_bytes,
            more_fragments,
            payload,
            now_ms,
        };

        match self
            .reasm
            .push(input, &mut self.out_frame[hdr_len..hdr_len + max_payload])
        {
            FragStatus::Pending => FragBridgeResult::Pending,
            FragStatus::Rejected(err) => FragBridgeResult::Dropped(map_frag_error(err)),
            FragStatus::Complete { len, .. } => {
                let Ok(ip_total_len) = u16::try_from(IPV4_MIN_HDR_LEN + len) else {
                    return FragBridgeResult::Dropped("too_large");
                };
                self.out_frame[..l3_off].copy_from_slice(&frame[..l3_off]);
                let mut hdr = [0u8; IPV4_MIN_HDR_LEN];
                hdr.copy_from_slice(&ip[..IPV4_MIN_HDR_LEN]);
                // Rebuild a contiguous 20-byte IPv4 header with DF/MF/offset cleared.
                hdr[0] = 0x45;
                hdr[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
                hdr[6..8].copy_from_slice(&0u16.to_be_bytes());
                hdr[10..12].copy_from_slice(&0u16.to_be_bytes());
                let csum = ipv4_header_checksum(&hdr);
                hdr[10..12].copy_from_slice(&csum.to_be_bytes());
                self.out_frame[l3_off..hdr_len].copy_from_slice(&hdr);
                FragBridgeResult::Reassembled { len: hdr_len + len }
            }
        }
    }

    fn process_ipv6(
        &mut self,
        frame: &[u8],
        l3_off: usize,
        vlan_id: u16,
        now_ms: u64,
    ) -> FragBridgeResult {
        let ip = &frame[l3_off..];
        if ip.len() < IPV6_HDR_LEN {
            return FragBridgeResult::Dropped("malformed");
        }
        if (ip[0] >> 4) != 6 {
            return FragBridgeResult::Dropped("malformed");
        }
        let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
        let available = ip.len() - IPV6_HDR_LEN;
        if payload_len > available {
            return FragBridgeResult::Dropped("malformed");
        }

        let frag = match find_ipv6_frag_header(ip[6], &ip[IPV6_HDR_LEN..IPV6_HDR_LEN + payload_len])
        {
            Ok(Some(frag)) => frag,
            Ok(None) => return FragBridgeResult::NotFragment,
            Err(reason) => return FragBridgeResult::Dropped(reason),
        };

        let mut src_ip = [0u8; 16];
        let mut dst_ip = [0u8; 16];
        src_ip.copy_from_slice(&ip[8..24]);
        dst_ip.copy_from_slice(&ip[24..40]);

        let hdr_len = l3_off + IPV6_HDR_LEN;
        let max_payload = self.reasm.max_datagram_bytes();
        let input = FragInput {
            key: FragKey::ipv6(src_ip, dst_ip, frag.ident, frag.next_hdr, vlan_id),
            frag_offset_bytes: frag.frag_offset_bytes,
            more_fragments: frag.more_fragments,
            payload: frag.payload,
            now_ms,
        };

        match self
            .reasm
            .push(input, &mut self.out_frame[hdr_len..hdr_len + max_payload])
        {
            FragStatus::Pending => FragBridgeResult::Pending,
            FragStatus::Rejected(err) => FragBridgeResult::Dropped(map_frag_error(err)),
            FragStatus::Complete { len, .. } => {
                let Ok(ip_payload_len) = u16::try_from(len) else {
                    return FragBridgeResult::Dropped("too_large");
                };
                self.last_ipv6_frag_id = frag.ident;
                self.out_frame[..l3_off].copy_from_slice(&frame[..l3_off]);
                // Rebuild a contiguous 40-byte IPv6 header pointing directly at `frag.next_hdr`.
                let mut hdr = [0u8; IPV6_HDR_LEN];
                hdr.copy_from_slice(&ip[..IPV6_HDR_LEN]);
                hdr[4..6].copy_from_slice(&ip_payload_len.to_be_bytes());
                hdr[6] = frag.next_hdr;
                self.out_frame[l3_off..hdr_len].copy_from_slice(&hdr);
                FragBridgeResult::Reassembled { len: hdr_len + len }
            }
        }
    }
}

struct Ipv6Frag<'a> {
    next_hdr: u8,
    frag_offset_bytes: u16,
    more_fragments: bool,
    ident: u32,
    payload: &'a [u8],
}

fn find_ipv6_frag_header(
    mut next_header: u8,
    mut rest: &[u8],
) -> Result<Option<Ipv6Frag<'_>>, &'static str> {
    let mut ext_count = 0usize;

    loop {
        let hdr_len = match next_header {
            IP_PROTO_HOPOPT | IP_PROTO_ROUTING | IP_PROTO_DSTOPT => {
                check_ipv6_ext(ext_count, rest)?;
                (usize::from(rest[1]) + 1) * 8
            }
            IP_PROTO_AH => {
                check_ipv6_ext(ext_count, rest)?;
                (usize::from(rest[1]) + 2) * 4
            }
            IP_PROTO_FRAGMENT => {
                check_ipv6_ext(ext_count, rest)?;
                let next_hdr = rest[0];
                let frag_field = u16::from_be_bytes([rest[2], rest[3]]);
                let frag_offset_bytes = frag_field & 0xFFF8;
                let more_fragments = (frag_field & 0x0001) != 0;
                let ident = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
                return Ok(Some(Ipv6Frag {
                    next_hdr,
                    frag_offset_bytes,
                    more_fragments,
                    ident,
                    payload: &rest[IPV6_FRAG_HDR_LEN..],
                }));
            }
            _ => return Ok(None),
        };

        if rest.len() < hdr_len {
            return Err("malformed");
        }
        next_header = rest[0];
        rest = &rest[hdr_len..];
        ext_count += 1;
    }
}

fn check_ipv6_ext(ext_count: usize, rest: &[u8]) -> Result<(), &'static str> {
    if ext_count >= MAX_IPV6_EXT_HEADERS {
        return Err("too_many_ext_headers");
    }
    if rest.len() < IPV6_FRAG_HDR_LEN {
        return Err("malformed");
    }
    Ok(())
}

const fn map_frag_error(err: FragError) -> &'static str {
    match err {
        FragError::InvalidOffset => "invalid_offset",
        FragError::TooLarge => "too_large",
        FragError::OverlapDetected => "overlap",
        FragError::Malformed => "malformed",
        FragError::TableFull => "table_full",
        FragError::TimedOut => "timeout",
        FragError::OutBufTooSmall => "out_buf_too_small",
    }
}

fn ipv4_hdr_checksum_slice(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, _) = hdr.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_header_checksum(hdr: &[u8; IPV4_MIN_HDR_LEN]) -> u16 {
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

#[cfg(test)]
mod tests {
    use super::*;
    use thunderwall_io::parse::{IP_PROTO_TCP, ParsedFrame, parse_frame};

    const SRC_V4: [u8; 4] = [10, 0, 0, 1];
    const DST_V4: [u8; 4] = [10, 0, 0, 2];
    const SRC_V6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const DST_V6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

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

    fn ones_complement_checksum(pseudo_sum: u32, data: &[u8]) -> u16 {
        let mut sum = pseudo_sum + sum_bytes(data);
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_tcp_segment_v4(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut tcp = vec![0u8; IPV4_MIN_HDR_LEN + payload.len()];
        tcp[0..2].copy_from_slice(&49152u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18; // PSH+ACK
        tcp[IPV4_MIN_HDR_LEN..].copy_from_slice(payload);
        let pseudo = sum_bytes(&src)
            + sum_bytes(&dst)
            + u32::from(IP_PROTO_TCP)
            + u32::try_from(tcp.len()).expect("tcp len fits u32");
        let csum = ones_complement_checksum(pseudo, &tcp);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        tcp
    }

    fn build_tcp_segment_v6(src: [u8; 16], dst: [u8; 16], payload: &[u8]) -> Vec<u8> {
        let mut tcp = vec![0u8; IPV4_MIN_HDR_LEN + payload.len()];
        tcp[0..2].copy_from_slice(&49152u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18; // PSH+ACK
        tcp[IPV4_MIN_HDR_LEN..].copy_from_slice(payload);
        let len = u32::try_from(tcp.len()).expect("tcp len fits u32");
        let pseudo = sum_bytes(&src)
            + sum_bytes(&dst)
            + (len >> 16)
            + (len & 0xFFFF)
            + u32::from(IP_PROTO_TCP);
        let csum = ones_complement_checksum(pseudo, &tcp);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        tcp
    }

    fn push_eth_hdr(buf: &mut Vec<u8>, vlan_id: Option<u16>, ethertype: u16) {
        buf.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dst MAC
        buf.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]); // src MAC
        if let Some(vid) = vlan_id {
            buf.extend_from_slice(&ETH_TYPE_VLAN.to_be_bytes());
            buf.extend_from_slice(&vid.to_be_bytes());
        }
        buf.extend_from_slice(&ethertype.to_be_bytes());
    }

    fn build_ipv4_frame(
        vlan_id: Option<u16>,
        ident: u16,
        frag_offset_bytes: u16,
        more_fragments: bool,
        ip_proto: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        push_eth_hdr(&mut frame, vlan_id, ETH_TYPE_IPV4);
        let total_len = u16::try_from(IPV4_MIN_HDR_LEN + payload.len()).expect("fits u16");
        let flags_frag = (if more_fragments { 0x2000 } else { 0 }) | (frag_offset_bytes / 8);
        let mut hdr = [0u8; IPV4_MIN_HDR_LEN];
        hdr[0] = 0x45;
        hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
        hdr[4..6].copy_from_slice(&ident.to_be_bytes());
        hdr[6..8].copy_from_slice(&flags_frag.to_be_bytes());
        hdr[8] = 64;
        hdr[9] = ip_proto;
        hdr[12..16].copy_from_slice(&SRC_V4);
        hdr[16..20].copy_from_slice(&DST_V4);
        let csum = ipv4_header_checksum(&hdr);
        hdr[10..12].copy_from_slice(&csum.to_be_bytes());
        frame.extend_from_slice(&hdr);
        frame.extend_from_slice(payload);
        frame
    }

    fn build_ipv6_frame(
        vlan_id: Option<u16>,
        next_header: u8,
        frag_hdr: Option<(u8, u16, bool, u32)>,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        push_eth_hdr(&mut frame, vlan_id, ETH_TYPE_IPV6);
        let ext_len = if frag_hdr.is_some() {
            IPV6_FRAG_HDR_LEN
        } else {
            0
        };
        let ip_payload_len = u16::try_from(ext_len + payload.len()).expect("fits u16");
        let mut hdr = [0u8; IPV6_HDR_LEN];
        hdr[0] = 0x60;
        hdr[4..6].copy_from_slice(&ip_payload_len.to_be_bytes());
        hdr[6] = if frag_hdr.is_some() {
            IP_PROTO_FRAGMENT
        } else {
            next_header
        };
        hdr[7] = 64;
        hdr[8..24].copy_from_slice(&SRC_V6);
        hdr[24..40].copy_from_slice(&DST_V6);
        frame.extend_from_slice(&hdr);
        if let Some((inner_nh, offset, mf, ident)) = frag_hdr {
            let frag_field = (offset & 0xFFF8) | u16::from(mf);
            frame.push(inner_nh);
            frame.push(0);
            frame.extend_from_slice(&frag_field.to_be_bytes());
            frame.extend_from_slice(&ident.to_be_bytes());
        }
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn non_fragmented_ipv4_and_ipv6_return_not_fragment() {
        let mut bridge = FragBridge::new();
        let tcp4 = build_tcp_segment_v4(SRC_V4, DST_V4, b"hello");
        let v4 = build_ipv4_frame(None, 0x1234, 0, false, IP_PROTO_TCP, &tcp4);
        assert_eq!(
            bridge.process_frame(&v4, 1_000_000),
            FragBridgeResult::NotFragment
        );

        let tcp6 = build_tcp_segment_v6(SRC_V6, DST_V6, b"hello");
        let v6 = build_ipv6_frame(None, IP_PROTO_TCP, None, &tcp6);
        assert_eq!(
            bridge.process_frame(&v6, 2_000_000),
            FragBridgeResult::NotFragment
        );
    }

    #[test]
    fn out_of_order_ipv4_fragments_reassemble_with_valid_checksum_and_zero_flags() {
        let mut bridge = FragBridge::new();
        let payload = b"thunderwall-ipv4-frag-payload!";
        let tcp = build_tcp_segment_v4(SRC_V4, DST_V4, payload);
        let frag1 = build_ipv4_frame(None, 0x4242, 0, true, IP_PROTO_TCP, &tcp[..24]);
        let frag2 = build_ipv4_frame(None, 0x4242, 24, false, IP_PROTO_TCP, &tcp[24..]);

        assert_eq!(
            bridge.process_frame(&frag2, 10_000_000),
            FragBridgeResult::Pending
        );
        assert_eq!(bridge.active_datagrams(), 1);

        let res = bridge.process_frame(&frag1, 12_000_000);
        let FragBridgeResult::Reassembled { len } = res else {
            panic!("expected Reassembled, got {res:?}");
        };
        assert_eq!(bridge.active_datagrams(), 0);
        assert_eq!(len, ETH_HDR_LEN + IPV4_MIN_HDR_LEN + tcp.len());

        let out = &bridge.out_frame()[..len];
        // Verify flags_frag == 0x0000 in the rebuilt IPv4 header.
        assert_eq!(&out[ETH_HDR_LEN + 6..ETH_HDR_LEN + 8], &[0, 0]);

        let ParsedFrame::Ip(parsed) = parse_frame(out).expect("parse rebuilt IPv4 frame") else {
            panic!("expected IP frame");
        };
        assert!(!parsed.is_fragment);
        assert_eq!(parsed.frag_offset, 0);
        assert!(!parsed.more_fragments);
        assert!(parsed.csum_valid);
        assert_eq!(parsed.l4_payload, payload);
    }

    #[test]
    fn ipv6_fragments_with_32bit_ident_reassemble_cleanly() {
        let mut bridge = FragBridge::new();
        let payload = b"thunderwall-ipv6-32bit-ident!!";
        let tcp = build_tcp_segment_v6(SRC_V6, DST_V6, payload);
        let ident = 0xDEAD_BEEFu32;
        let frag1 = build_ipv6_frame(
            None,
            IP_PROTO_TCP,
            Some((IP_PROTO_TCP, 0, true, ident)),
            &tcp[..24],
        );
        let frag2 = build_ipv6_frame(
            None,
            IP_PROTO_TCP,
            Some((IP_PROTO_TCP, 24, false, ident)),
            &tcp[24..],
        );

        assert_eq!(
            bridge.process_frame(&frag1, 20_000_000),
            FragBridgeResult::Pending
        );
        let res = bridge.process_frame(&frag2, 21_000_000);
        let FragBridgeResult::Reassembled { len } = res else {
            panic!("expected Reassembled, got {res:?}");
        };
        assert_eq!(len, ETH_HDR_LEN + IPV6_HDR_LEN + tcp.len());

        let ParsedFrame::Ip(parsed) =
            parse_frame(&bridge.out_frame()[..len]).expect("parse rebuilt IPv6 frame")
        else {
            panic!("expected IP frame");
        };
        assert_eq!(parsed.ip_version, 6);
        assert!(!parsed.is_fragment);
        assert!(parsed.csum_valid);
        assert_eq!(parsed.l4_payload, payload);
    }

    #[test]
    fn conflicting_one_byte_ipv4_overlap_returns_drop_overlap() {
        let mut bridge = FragBridge::new();
        let frag1 = build_ipv4_frame(None, 0x7777, 0, true, IP_PROTO_TCP, &[0xAA; 16]);
        let mut bad_payload = [0xAA; 16];
        bad_payload[7] = 0xBB; // conflicts at byte offset 15 inside [8..16)
        let frag2 = build_ipv4_frame(None, 0x7777, 8, false, IP_PROTO_TCP, &bad_payload);

        assert_eq!(
            bridge.process_frame(&frag1, 30_000_000),
            FragBridgeResult::Pending
        );
        assert_eq!(
            bridge.process_frame(&frag2, 31_000_000),
            FragBridgeResult::Dropped("overlap")
        );
        assert_eq!(bridge.active_datagrams(), 0);
    }

    #[test]
    fn timeout_over_50ms_returns_drop_timeout_and_frees_slot() {
        let mut bridge = FragBridge::new();
        let frag1 = build_ipv4_frame(None, 0x8888, 0, true, IP_PROTO_TCP, &[0x11; 16]);
        let frag2 = build_ipv4_frame(None, 0x8888, 16, false, IP_PROTO_TCP, &[0x22; 16]);

        assert_eq!(
            bridge.process_frame(&frag1, 100_000_000),
            FragBridgeResult::Pending
        );
        assert_eq!(bridge.active_datagrams(), 1);
        assert_eq!(
            bridge.process_frame(&frag2, 151_000_000),
            FragBridgeResult::Dropped("timeout")
        );
        assert_eq!(bridge.active_datagrams(), 0);

        // Also confirm periodic reaping clears an idle slot after >50 ms.
        assert_eq!(
            bridge.process_frame(&frag1, 200_000_000),
            FragBridgeResult::Pending
        );
        assert_eq!(bridge.reap_expired(250), 0);
        assert_eq!(bridge.reap_expired(251), 1);
        assert_eq!(bridge.active_datagrams(), 0);
    }

    #[test]
    fn vlan_tagged_ipv4_fragments_preserve_vlan_header() {
        let mut bridge = FragBridge::new();
        let payload = b"vlan-tagged-fragment-body";
        let tcp = build_tcp_segment_v4(SRC_V4, DST_V4, payload);
        let frag1 = build_ipv4_frame(Some(42), 0x9999, 0, true, IP_PROTO_TCP, &tcp[..24]);
        let frag2 = build_ipv4_frame(Some(42), 0x9999, 24, false, IP_PROTO_TCP, &tcp[24..]);

        assert_eq!(
            bridge.process_frame(&frag1, 40_000_000),
            FragBridgeResult::Pending
        );
        let FragBridgeResult::Reassembled { len } = bridge.process_frame(&frag2, 41_000_000) else {
            panic!("expected Reassembled");
        };
        assert_eq!(
            len,
            ETH_HDR_LEN + VLAN_HDR_LEN + IPV4_MIN_HDR_LEN + tcp.len()
        );

        let out = &bridge.out_frame()[..len];
        assert_eq!(&out[12..18], &frag1[12..18]);
        let ParsedFrame::Ip(parsed) = parse_frame(out).expect("parse VLAN IPv4 frame") else {
            panic!("expected IP frame");
        };
        assert_eq!(parsed.vlan_id, 42);
        assert!(!parsed.is_fragment);
        assert!(parsed.csum_valid);
        assert_eq!(parsed.l4_payload, payload);
    }

    fn build_pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i.wrapping_mul(37) & 0xFF) as u8)
            .collect()
    }

    #[test]
    fn fragment_egress_frame_emits_under_mtu_frames_unchanged() {
        let tcp4 = build_tcp_segment_v4(SRC_V4, DST_V4, b"small-v4");
        let v4 = build_ipv4_frame(None, 0x1111, 0, false, IP_PROTO_TCP, &tcp4);
        let mut out4 = Vec::new();
        assert_eq!(
            fragment_egress_frame(&v4, DEFAULT_EGRESS_L3_MTU, 0, |f| out4.push(f.to_vec())),
            Ok(1)
        );
        assert_eq!(out4, vec![v4]);

        let tcp6 = build_tcp_segment_v6(SRC_V6, DST_V6, b"small-v6");
        let v6 = build_ipv6_frame(Some(7), IP_PROTO_TCP, None, &tcp6);
        let mut out6 = Vec::new();
        assert_eq!(
            fragment_egress_frame(&v6, DEFAULT_EGRESS_L3_MTU, 0x1234, |f| {
                out6.push(f.to_vec());
            }),
            Ok(1)
        );
        assert_eq!(out6, vec![v6]);
    }

    #[test]
    fn fragment_egress_ipv4_roundtrips_oversize_untagged_and_vlan() {
        for (vlan_id, payload_len, expected_frags) in [
            (None, 2000usize, 2usize),
            (None, 3500usize, 3usize),
            (Some(42), 2000usize, 2usize),
            (Some(42), 3500usize, 3usize),
        ] {
            let l3_off = ETH_HDR_LEN + if vlan_id.is_some() { VLAN_HDR_LEN } else { 0 };
            let tcp = build_tcp_segment_v4(SRC_V4, DST_V4, &build_pattern(payload_len));
            let original = build_ipv4_frame(vlan_id, 0x5A5A, 0, false, IP_PROTO_TCP, &tcp);

            let mut frags = Vec::new();
            let count = fragment_egress_frame(&original, DEFAULT_EGRESS_L3_MTU, 0, |f| {
                frags.push(f.to_vec());
            })
            .expect("fragment ipv4");
            assert_eq!(count, expected_frags);
            assert_eq!(frags.len(), expected_frags);

            let mut reasm = FragBridge::new();
            let mut completed = None;
            for (idx, frag) in frags.iter().enumerate() {
                assert!(frag.len() <= l3_off + DEFAULT_EGRESS_L3_MTU);
                let hdr: [u8; IPV4_MIN_HDR_LEN] =
                    frag[l3_off..l3_off + IPV4_MIN_HDR_LEN].try_into().unwrap();
                assert_eq!(ipv4_header_checksum(&hdr), 0);
                let res = reasm.process_frame(frag, (idx as u64 + 1) * 1_000_000);
                if idx + 1 < frags.len() {
                    assert_eq!(res, FragBridgeResult::Pending);
                } else {
                    completed = Some(res);
                }
            }
            let Some(FragBridgeResult::Reassembled { len }) = completed else {
                panic!("expected Reassembled, got {completed:?}");
            };
            assert_eq!(&reasm.out_frame()[..len], original.as_slice());
        }
    }

    #[test]
    fn fragment_egress_ipv6_roundtrips_oversize_untagged_and_vlan_preserving_id() {
        let ident = 0xCAFE_BABEu32;
        for (vlan_id, payload_len, expected_frags) in [
            (None, 2000usize, 2usize),
            (None, 3500usize, 3usize),
            (Some(99), 2000usize, 2usize),
            (Some(99), 3500usize, 3usize),
        ] {
            let l3_off = ETH_HDR_LEN + if vlan_id.is_some() { VLAN_HDR_LEN } else { 0 };
            let tcp = build_tcp_segment_v6(SRC_V6, DST_V6, &build_pattern(payload_len));
            let original = build_ipv6_frame(vlan_id, IP_PROTO_TCP, None, &tcp);

            let mut frags = Vec::new();
            let count = fragment_egress_frame(&original, DEFAULT_EGRESS_L3_MTU, ident, |f| {
                frags.push(f.to_vec());
            })
            .expect("fragment ipv6");
            assert_eq!(count, expected_frags);

            let mut reasm = FragBridge::new();
            let mut completed = None;
            for (idx, frag) in frags.iter().enumerate() {
                assert!(frag.len() <= l3_off + DEFAULT_EGRESS_L3_MTU);
                assert_eq!(frag[l3_off + 6], IP_PROTO_FRAGMENT);
                assert_eq!(frag[l3_off + IPV6_HDR_LEN], IP_PROTO_TCP);
                let frag_id = u32::from_be_bytes(
                    frag[l3_off + IPV6_HDR_LEN + 4..l3_off + IPV6_HDR_LEN + 8]
                        .try_into()
                        .unwrap(),
                );
                assert_eq!(frag_id, ident);
                let res = reasm.process_frame(frag, (idx as u64 + 1) * 1_000_000);
                if idx + 1 < frags.len() {
                    assert_eq!(res, FragBridgeResult::Pending);
                } else {
                    completed = Some(res);
                }
            }
            let Some(FragBridgeResult::Reassembled { len }) = completed else {
                panic!("expected Reassembled, got {completed:?}");
            };
            assert_eq!(reasm.last_ipv6_frag_id(), ident);
            assert_eq!(&reasm.out_frame()[..len], original.as_slice());
        }
    }

    #[test]
    fn fragment_egress_frame_rejects_invalid_inputs_and_excess_fragments() {
        let tcp4 = build_tcp_segment_v4(SRC_V4, DST_V4, &build_pattern(2000));
        let v4 = build_ipv4_frame(None, 0x1010, 0, false, IP_PROTO_TCP, &tcp4);
        assert_eq!(
            fragment_egress_frame(&v4, 27, 0, |_| {}),
            Err("mtu_too_small")
        );
        assert_eq!(fragment_egress_frame(&v4, 150, 0, |_| {}), Ok(16));
        assert_eq!(
            fragment_egress_frame(&v4, 120, 0, |_| {}),
            Err("too_many_frags")
        );
        let tcp4_big = build_tcp_segment_v4(SRC_V4, DST_V4, &build_pattern(2500));
        let v4_big = build_ipv4_frame(None, 0x1011, 0, false, IP_PROTO_TCP, &tcp4_big);
        assert_eq!(
            fragment_egress_frame(&v4_big, 2040, 0, |_| {}),
            Err("mtu_too_large")
        );
        let mut malformed_v4 = v4.clone();
        malformed_v4[ETH_HDR_LEN + 2..ETH_HDR_LEN + 4].copy_from_slice(&0xFFFFu16.to_be_bytes());
        assert_eq!(
            fragment_egress_frame(&malformed_v4, DEFAULT_EGRESS_L3_MTU, 0, |_| {}),
            Err("malformed")
        );

        let tcp6 = build_tcp_segment_v6(SRC_V6, DST_V6, &build_pattern(2000));
        let v6 = build_ipv6_frame(None, IP_PROTO_TCP, None, &tcp6);
        assert_eq!(
            fragment_egress_frame(&v6, 55, 1, |_| {}),
            Err("mtu_too_small")
        );
        assert_eq!(
            fragment_egress_frame(&v6, 150, 1, |_| {}),
            Err("too_many_frags")
        );

        let mut arp = vec![0u8; 1600];
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert_eq!(
            fragment_egress_frame(&arp, DEFAULT_EGRESS_L3_MTU, 0, |_| {}),
            Err("unsupported_ethertype")
        );
        assert_eq!(
            fragment_egress_frame(&[0u8; 10], DEFAULT_EGRESS_L3_MTU, 0, |_| {}),
            Err("malformed")
        );
    }
}
