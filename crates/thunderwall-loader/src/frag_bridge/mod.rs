//! Bridges raw Ethernet `IPv4`/`IPv6` fragmented frames through [`IpFragReasm`].
//!
//! [`parse_fragment`] leaves ordinary frames on the zero-copy forwarding path. Both worker routes
//! accept the same checked fragment, so a bad header never reaches the queue or reassembly table.

use std::fmt;
use thunderwall_common::{
    EtherType, IpProto, MonotonicNs, checksum,
    wire::{
        ETH_HDR_LEN, IPV4_MAX_HDR_LEN, IPV4_MIN_HDR_LEN, IPV6_HDR_LEN, MAX_VLAN_TAGS, VLAN_HDR_LEN, ipv4_addresses,
        ipv6_addresses,
    },
};
use thunderwall_dpi::frag::{FragAddrs, FragError, FragInput, FragKey, FragStatus, IpFragReasm, Ipv6FragHeaders};
use thunderwall_io::{IpFragInfo, Ipv6FragmentPoint, ParseError, find_ipv6_fragment, parse_eth_header};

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
    BadIpv4Checksum,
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
            Self::BadIpv4Checksum => "bad_ipv4_checksum",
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

/// Outcome of adding a validated fragment to [`FragBridge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragBridgeResult {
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

/// The same validated fragment can borrow an RX frame or own its copy on the shared queue.
#[derive(Debug)]
pub struct Fragment<T> {
    frame: T,
    meta: FragmentMeta,
}

#[derive(Debug)]
struct FragmentMeta {
    key: FragKey,
    info: IpFragInfo,
    l3_off: usize,
    payload_off: usize,
    ipv6_headers: Option<(Ipv6FragmentPoint, IpProto)>,
}

impl Fragment<&[u8]> {
    pub fn into_owned(self) -> Fragment<Vec<u8>> {
        Fragment { frame: self.frame.to_vec(), meta: self.meta }
    }
}

impl Fragment<Vec<u8>> {
    pub fn into_bytes(self) -> Vec<u8> {
        self.frame
    }
}

/// Returns a checked fragment, or `None` to pass the original frame to the main decoder.
/// Each `IPv4` fragment has its own checksum over the header including options
/// ([RFC 791 §3.1](https://www.rfc-editor.org/rfc/rfc791.html#section-3.1)).
///
/// # Errors
/// Reject malformed headers and invalid checksums before queueing or reassembly.
pub fn parse_fragment(frame: &[u8]) -> Result<Option<Fragment<&[u8]>>, FragDropReason> {
    let eth = match parse_eth_header(frame) {
        Ok(eth) => eth,
        Err(ParseError::TruncatedEthernet) => return Ok(None),
        Err(err) => return Err(map_parse_error(err)),
    };
    let ip = eth.payload;
    let l3_off = frame.len() - ip.len();
    let vlan_id = eth.vlan_stack.outer_id().raw();
    let (meta, total_len) = match eth.ethertype {
        EtherType::IPV4 => {
            let header = ip.first_chunk::<IPV4_MIN_HDR_LEN>().ok_or(FragDropReason::Malformed)?;
            let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
            let Some(info) = IpFragInfo::from_ipv4_field(flags_frag) else { return Ok(None) };
            let ihl = usize::from(ip[0] & 0x0F) * 4;
            let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            if ip[0] >> 4 != 4
                || !(IPV4_MIN_HDR_LEN..=IPV4_MAX_HDR_LEN).contains(&ihl)
                || !(ihl..=ip.len()).contains(&total_len)
            {
                return Err(FragDropReason::Malformed);
            }
            if !checksum::verify(0, &ip[..ihl]) {
                return Err(FragDropReason::BadIpv4Checksum);
            }
            let (src, dst) = ipv4_addresses(header);
            let key = FragKey::ipv4(src, dst, u16::from_be_bytes([ip[4], ip[5]]), IpProto::new(ip[9]), vlan_id);
            (FragmentMeta { key, info, l3_off, payload_off: l3_off + ihl, ipv6_headers: None }, total_len)
        }
        EtherType::IPV6 => {
            let header = ip.first_chunk::<IPV6_HDR_LEN>().ok_or(FragDropReason::Malformed)?;
            let total_len = IPV6_HDR_LEN + usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            if ip[0] >> 4 != 6 || total_len > ip.len() {
                return Err(FragDropReason::Malformed);
            }
            let Some(frag) =
                find_ipv6_fragment(IpProto::new(ip[6]), &ip[IPV6_HDR_LEN..total_len]).map_err(map_parse_error)?
            else {
                return Ok(None);
            };
            let (src, dst) = ipv6_addresses(header);
            let key = FragKey::ipv6(src, dst, frag.ident, vlan_id);
            let payload_off = l3_off + total_len - frag.payload.len();
            let ipv6_headers = (frag.info.offset == 0).then_some((frag.point, frag.next_header));
            (FragmentMeta { key, info: frag.info, l3_off, payload_off, ipv6_headers }, total_len)
        }
        _ => return Ok(None),
    };
    Ok(Some(Fragment { frame: &frame[..l3_off + total_len], meta }))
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
        Self { reasm, out_frame: vec![0u8; out_cap].into_boxed_slice(), last_ipv6_frag_id: 0 }
    }

    /// Returns the internal contiguous buffer holding the most recently reassembled frame.
    #[inline]
    pub fn out_frame(&self) -> &[u8] {
        &self.out_frame
    }

    /// Fragment identification for the current output, or zero for `IPv4`.
    #[inline]
    pub const fn last_ipv6_frag_id(&self) -> u32 {
        self.last_ipv6_frag_id
    }

    /// Reclaims expired incomplete datagram slots relative to the same clock as [`Self::push`].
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

    pub fn push(&mut self, fragment: &Fragment<impl AsRef<[u8]>>, now: MonotonicNs) -> FragBridgeResult {
        let frame = fragment.frame.as_ref();
        let FragmentMeta { key, info, l3_off, payload_off, ipv6_headers } = fragment.meta;
        let input = FragInput {
            key,
            frag_offset_bytes: info.offset,
            ipv6_headers: ipv6_headers.map(|(point, next_header)| Ipv6FragHeaders {
                bytes: &frame[l3_off..l3_off + point.offset],
                next_header_offset: point.next_header_offset,
                next_header,
            }),
            more_fragments: info.more_fragments,
            payload: &frame[payload_off..],
            now_ms: now.as_ms(),
        };
        // IPv6 reassembly writes its own headers. Reserve room for the rebuilt IPv4 header here.
        let out_off = match key.addrs {
            FragAddrs::V4 { .. } => l3_off + IPV4_MIN_HDR_LEN,
            FragAddrs::V6 { .. } => l3_off,
        };
        let len = match self.reasm.push(input, &mut self.out_frame[out_off..]) {
            FragStatus::Pending => return FragBridgeResult::Pending,
            FragStatus::Rejected(err) => return FragBridgeResult::Dropped(map_frag_error(err)),
            FragStatus::Complete { len, .. } => len,
        };
        self.out_frame[..l3_off].copy_from_slice(&frame[..l3_off]);
        match key.addrs {
            FragAddrs::V4 { .. } => {
                let Ok(total_len) = u16::try_from(IPV4_MIN_HDR_LEN + len) else {
                    return FragBridgeResult::Dropped(FragDropReason::TooLarge);
                };
                let hdr = &mut self.out_frame[l3_off..out_off];
                hdr.copy_from_slice(&frame[l3_off..out_off]);
                hdr[0] = 0x45;
                hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
                hdr[6..8].fill(0);
                hdr[10..12].fill(0);
                let csum = checksum::compute(0, hdr);
                hdr[10..12].copy_from_slice(&csum.to_be_bytes());
                self.last_ipv6_frag_id = 0;
            }
            FragAddrs::V6 { ident, .. } => self.last_ipv6_frag_id = ident,
        }
        FragBridgeResult::Reassembled { len: out_off + len }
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
