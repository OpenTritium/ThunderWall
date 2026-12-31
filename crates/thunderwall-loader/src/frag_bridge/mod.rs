//! Bridges raw Ethernet `IPv4`/`IPv6` fragmented frames through [`IpFragReasm`].
//!
//! Non-fragmented frames bypass reassembly via [`FragBridgeResult::NotFragment`] so the caller
//! preserves zero-copy `AF_XDP` forwarding. Incomplete, malformed, overlapping, timed-out, or
//! over-capacity fragments are held or dropped fail-closed without forwarding uninspected bytes.

use std::fmt;

use thunderwall_common::wire::{
    ETH_HDR_LEN, IPV4_MAX_HDR_LEN, IPV4_MIN_HDR_LEN, IPV6_HDR_LEN, MAX_VLAN_TAGS, VLAN_HDR_LEN,
    ipv4_addresses, ipv6_addresses,
};
use thunderwall_common::{EtherType, IpProto, MonotonicNs};
use thunderwall_dpi::frag::{FragError, FragInput, FragKey, FragStatus, IpFragReasm};
use thunderwall_io::{IpFragInfo, ParseError, find_ipv6_fragment, parse_eth_header};

mod egress;
#[cfg(test)]
mod tests;

pub use egress::fragment_egress_frame;

const MAX_L2_L3_HDR_LEN: usize = ETH_HDR_LEN + (MAX_VLAN_TAGS * VLAN_HDR_LEN) + IPV6_HDR_LEN;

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
    let Ok(eth) = parse_eth_header(frame) else {
        return false;
    };
    let ip = eth.payload;
    match eth.ethertype {
        EtherType::IPV4 => {
            if ip.len() < IPV4_MIN_HDR_LEN || (ip[0] >> 4) != 4 {
                return false;
            }
            let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
            IpFragInfo::from_ipv4_field(flags_frag).is_some()
        }
        EtherType::IPV6 => {
            if ip.len() < IPV6_HDR_LEN || (ip[0] >> 4) != 6 {
                return false;
            }
            let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            let available = (ip.len() - IPV6_HDR_LEN).min(payload_len);
            matches!(
                find_ipv6_fragment(
                    IpProto::new(ip[6]),
                    &ip[IPV6_HDR_LEN..IPV6_HDR_LEN + available]
                ),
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
    /// Sizes the output buffer from the reassembler's actual byte limit.
    pub fn new() -> Self {
        let reasm = IpFragReasm::default();
        let out_cap = MAX_L2_L3_HDR_LEN + reasm.max_datagram_bytes();
        Self {
            reasm,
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

    /// Reclaims expired incomplete datagram slots relative to the same clock as [`Self::process_frame`].
    #[inline]
    pub fn reap_expired(&mut self, now: MonotonicNs) -> usize {
        self.reasm.reap_expired(now.as_ms())
    }

    /// Returns the number of currently active incomplete datagrams.
    #[cfg(test)]
    #[inline]
    pub fn active_datagrams(&self) -> usize {
        self.reasm.active_datagrams()
    }

    /// Inspects `frame` for `IPv4`/`IPv6` fragmentation and reassembles fragmented datagrams.
    pub fn process_frame(&mut self, frame: &[u8], now: MonotonicNs) -> FragBridgeResult {
        let eth = match parse_eth_header(frame) {
            Ok(eth) => eth,
            Err(ParseError::TruncatedEthernet) => return FragBridgeResult::NotFragment,
            Err(err) => return FragBridgeResult::Dropped(map_parse_error(err)),
        };
        let l3_off = frame.len() - eth.payload.len();
        let vlan_id = eth.vlan_id.raw();
        let ts_ms = now.as_ms();
        match eth.ethertype {
            EtherType::IPV4 => self.process_ipv4(frame, l3_off, vlan_id, ts_ms),
            EtherType::IPV6 => self.process_ipv6(frame, l3_off, vlan_id, ts_ms),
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
        let Some(header) = ip.first_chunk::<IPV4_MIN_HDR_LEN>() else {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        };
        if (ip[0] >> 4) != 4 {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        }
        let ihl = usize::from(ip[0] & 0x0F) * 4;
        if !(IPV4_MIN_HDR_LEN..=IPV4_MAX_HDR_LEN).contains(&ihl) || ip.len() < ihl {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        }
        let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if total_len < ihl || total_len > ip.len() {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        }

        let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
        let Some(IpFragInfo {
            offset: frag_offset_bytes,
            more_fragments,
        }) = IpFragInfo::from_ipv4_field(flags_frag)
        else {
            return FragBridgeResult::NotFragment;
        };

        let ident = u16::from_be_bytes([ip[4], ip[5]]);
        let ip_proto = ip[9];
        let (src, dst) = ipv4_addresses(header);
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
        let Some(header) = ip.first_chunk::<IPV6_HDR_LEN>() else {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        };
        if (ip[0] >> 4) != 6 {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        }
        let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
        let available = ip.len() - IPV6_HDR_LEN;
        if payload_len > available {
            return FragBridgeResult::Dropped(FragDropReason::Malformed);
        }

        let frag = match find_ipv6_fragment(
            IpProto::new(ip[6]),
            &ip[IPV6_HDR_LEN..IPV6_HDR_LEN + payload_len],
        ) {
            Ok(Some(frag)) => frag,
            Ok(None) => return FragBridgeResult::NotFragment,
            Err(err) => return FragBridgeResult::Dropped(map_parse_error(err)),
        };

        let (src_ip, dst_ip) = ipv6_addresses(header);

        let hdr_len = l3_off + IPV6_HDR_LEN;
        let max_payload = self.reasm.max_datagram_bytes();
        let input = FragInput {
            key: FragKey::ipv6(src_ip, dst_ip, frag.ident, frag.next_header.raw(), vlan_id),
            frag_offset_bytes: frag.info.offset,
            more_fragments: frag.info.more_fragments,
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
                // Rebuild a contiguous 40-byte IPv6 header pointing directly at `frag.next_header.raw()`.
                let mut hdr = [0u8; IPV6_HDR_LEN];
                hdr.copy_from_slice(&ip[..IPV6_HDR_LEN]);
                hdr[4..6].copy_from_slice(&ip_payload_len.to_be_bytes());
                hdr[6] = frag.next_header.raw();
                self.out_frame[l3_off..hdr_len].copy_from_slice(&hdr);
                FragBridgeResult::Reassembled { len: hdr_len + len }
            }
        }
    }
}

const fn map_parse_error(err: ParseError) -> FragDropReason {
    match err {
        ParseError::TooManyVlans => FragDropReason::TooManyVlans,
        ParseError::TooManyExtHeaders => FragDropReason::TooManyExtHeaders,
        _ => FragDropReason::Malformed,
    }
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
