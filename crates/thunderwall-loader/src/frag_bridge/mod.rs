//! Bridges raw Ethernet `IPv4`/`IPv6` fragmented frames through [`IpFragReasm`].
//!
//! Non-fragmented frames bypass reassembly via [`FragBridgeResult::NotFragment`] so the caller
//! preserves zero-copy `AF_XDP` forwarding. Incomplete, malformed, overlapping, timed-out, or
//! over-capacity fragments are held or dropped fail-closed without forwarding uninspected bytes.

use std::fmt;

#[cfg(test)]
use thunderwall_common::L3Mtu;
use thunderwall_dpi::frag::{
    DEFAULT_FRAG_TIMEOUT_MS, DEFAULT_MAX_DATAGRAM_BYTES, DEFAULT_MAX_DATAGRAMS, FragError,
    FragInput, FragKey, FragStatus, IpFragReasm,
};
use thunderwall_io::parse::{
    ETH_TYPE_IPV4, ETH_TYPE_IPV6, ETH_TYPE_QINQ, ETH_TYPE_VLAN, IP_PROTO_AH, IP_PROTO_DSTOPT,
    IP_PROTO_FRAGMENT, IP_PROTO_HOPOPT, IP_PROTO_ROUTING, MAX_IPV6_EXT_HEADERS, MAX_VLAN_TAGS,
};

mod egress;
#[cfg(test)]
mod tests;

pub use egress::fragment_egress_frame;

const ETH_HDR_LEN: usize = 14;
const VLAN_HDR_LEN: usize = 4;
const IPV4_MIN_HDR_LEN: usize = 20;
const IPV6_HDR_LEN: usize = 40;
const IPV6_FRAG_HDR_LEN: usize = 8;
const MAX_L2_L3_HDR_LEN: usize = ETH_HDR_LEN + (MAX_VLAN_TAGS * VLAN_HDR_LEN) + IPV6_HDR_LEN;

/// Default L3 egress MTU used when re-fragmenting oversized reassembled datagrams.
#[cfg(test)]
pub const DEFAULT_EGRESS_L3_MTU: L3Mtu = L3Mtu::DEFAULT_ETHERNET;

/// Maximum number of egress fragments permitted for a single reassembled datagram.
pub const MAX_EGRESS_FRAGS: usize = 16;

/// Typed fail-closed rejection reason for fragmented or oversized frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FragDropReason {
    Malformed,
    TooManyVlans,
    TooManyExtHeaders,
    InvalidOffset,
    TooLarge,
    Overlap,
    TableFull,
    Timeout,
    OutBufTooSmall,
    MtuTooLarge,
    TooManyFrags,
    UnsupportedEthertype,
}

impl FragDropReason {
    /// Returns the stable lowercase diagnostic label emitted in worker trace logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::TooManyVlans => "too_many_vlans",
            Self::TooManyExtHeaders => "too_many_ext_headers",
            Self::InvalidOffset => "invalid_offset",
            Self::TooLarge => "too_large",
            Self::Overlap => "overlap",
            Self::TableFull => "table_full",
            Self::Timeout => "timeout",
            Self::OutBufTooSmall => "out_buf_too_small",
            Self::MtuTooLarge => "mtu_too_large",
            Self::TooManyFrags => "too_many_frags",
            Self::UnsupportedEthertype => "unsupported_ethertype",
        }
    }
}

impl fmt::Display for FragDropReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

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
    /// Fragment was rejected fail-closed with a typed diagnostic reason.
    Dropped(FragDropReason),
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
                return FragBridgeResult::Dropped(FragDropReason::TooManyVlans);
            }
            if frame.len() < l3_off + VLAN_HDR_LEN {
                return FragBridgeResult::Dropped(FragDropReason::Malformed);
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
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        }
        if (ip[0] >> 4) != 4 {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        }
        let ihl = usize::from(ip[0] & 0x0F) * 4;
        if !(IPV4_MIN_HDR_LEN..=60).contains(&ihl) || ip.len() < ihl {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        }
        let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if total_len < ihl || total_len > ip.len() {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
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
                    return FragBridgeResult::Dropped(FragDropReason::TooLarge);
                };
                self.out_frame[..l3_off].copy_from_slice(&frame[..l3_off]);
                let mut hdr = [0u8; IPV4_MIN_HDR_LEN];
                hdr.copy_from_slice(&ip[..IPV4_MIN_HDR_LEN]);
                // Rebuild a contiguous 20-byte IPv4 header with DF/MF/offset cleared.
                hdr[0] = 0x45;
                hdr[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
                hdr[6..8].copy_from_slice(&0u16.to_be_bytes());
                hdr[10..12].copy_from_slice(&0u16.to_be_bytes());
                let csum = egress::ipv4_header_checksum(&hdr);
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
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        }
        if (ip[0] >> 4) != 6 {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        }
        let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
        let available = ip.len() - IPV6_HDR_LEN;
        if payload_len > available {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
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
                    return FragBridgeResult::Dropped(FragDropReason::TooLarge);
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
) -> Result<Option<Ipv6Frag<'_>>, FragDropReason> {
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
            return Err(FragDropReason::Malformed);
        }
        next_header = rest[0];
        rest = &rest[hdr_len..];
        ext_count += 1;
    }
}

fn check_ipv6_ext(ext_count: usize, rest: &[u8]) -> Result<(), FragDropReason> {
    if ext_count >= MAX_IPV6_EXT_HEADERS {
        return Err(FragDropReason::TooManyExtHeaders);
    }
    if rest.len() < IPV6_FRAG_HDR_LEN {
        return Err(FragDropReason::Malformed);
    }
    Ok(())
}

const fn map_frag_error(err: FragError) -> FragDropReason {
    match err {
        FragError::InvalidOffset => FragDropReason::InvalidOffset,
        FragError::TooLarge => FragDropReason::TooLarge,
        FragError::OverlapDetected => FragDropReason::Overlap,
        FragError::Malformed => FragDropReason::Malformed,
        FragError::TableFull => FragDropReason::TableFull,
        FragError::TimedOut => FragDropReason::Timeout,
        FragError::OutBufTooSmall => FragDropReason::OutBufTooSmall,
    }
}
