//! Packet I/O abstraction separating offline deterministic PCAP replay (`PcapIo`)
//! from the native Linux `AF_XDP` (`XDP_SHARED_UMEM` + `poll()`) backend.

use std::fmt;
use std::io;

pub mod afxdp_abi;
#[cfg(all(target_os = "linux", feature = "afxdp"))]
pub mod afxdp_linux;
pub mod nfqueue_abi;
#[cfg(all(target_os = "linux", feature = "nfqueue"))]
pub mod nfqueue_linux;
pub mod parse;
mod pcap;
pub mod poller;
pub mod umem;

pub use afxdp_abi::{
    AfXdpConfig, AfXdpConfigError, RingDepth, SockaddrXdp, ValidatedAfXdpConfig, XdpBindMode,
    XdpDesc, XdpMmapOffsets, XdpRingOffset, XdpUmemReg,
};
pub use nfqueue_abi::{NetlinkEvent, NfqueueConfig, NfqueueConfigError, NfqueuePacket};
pub use parse::{
    ArpInfo, IpFragInfo, IpVersion, L4Header, NORM_IPV4_MALFORMED_OPTS, NORM_IPV4_SOURCE_ROUTE,
    NORM_STRICT_REJECT_MASK, NORM_TCP_INVALID_FLAGS, NORM_TCP_MALFORMED_OPTS,
    NORM_TCP_RESERVED_BITS, ParseError, ParsedFrame, ParsedIp, TunnelMeta, parse_frame,
    parse_ip_packet, parse_ip_packet_with_l4_csum,
};
pub use pcap::{MAX_PACKET_LEN, PcapByteOrder, PcapIo, PcapTimestampUnit, PcapWriter, write_pcap};
pub use poller::{AdaptivePoller, PollAction};
pub use umem::{ChunkBaseAddr, ChunkSize, CqFrameAddr, FramePool, FramePoolError};

/// Borrowed single-packet view valid only within the current processing call stack.
///
/// Never cache a `PacketView` across packets or batches; copy cross-packet fields
/// into `FlowEntry` before returning.
#[derive(Clone, Copy, Debug)]
pub struct PacketView<'a> {
    pub frame: &'a [u8],
    pub rx_port: u8,
    pub rx_queue: u16,
    pub is_forward: bool,
    pub csum_valid: bool,
    pub timestamp_ns: u64,
}

/// I/O backend error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    /// Underlying reader or file failed with the given [`io::ErrorKind`].
    Io(io::ErrorKind),
    /// Global header, record header, or packet body ended before the expected byte count.
    Truncated,
    /// Unrecognized libpcap magic number (stored in big-endian byte order for stable diagnostics).
    InvalidMagic(u32),
    /// Unsupported libpcap format version (only classic v2.4 is supported).
    UnsupportedVersion { major: u16, minor: u16 },
    /// Unsupported libpcap link-layer header type (only Ethernet `1` is supported).
    UnsupportedLinkType(u32),
    /// Record `incl_len` exceeds [`MAX_PACKET_LEN`].
    InvalidPacketLen(u32),
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "packet I/O error: {kind:?}"),
            Self::Truncated => f.write_str("truncated pcap stream"),
            Self::InvalidMagic(magic) => write!(f, "invalid pcap magic: 0x{magic:08x}"),
            Self::UnsupportedVersion { major, minor } => {
                write!(
                    f,
                    "unsupported pcap version: {major}.{minor} (expected 2.4)"
                )
            }
            Self::UnsupportedLinkType(linktype) => {
                write!(
                    f,
                    "unsupported pcap linktype: {linktype} (expected 1 for Ethernet)"
                )
            }
            Self::InvalidPacketLen(len) => {
                write!(
                    f,
                    "invalid pcap packet length: {len} (max {})",
                    pcap::MAX_PACKET_LEN
                )
            }
        }
    }
}

impl std::error::Error for IoError {}

/// Abstract packet source/sink shared by offline regression and live TPC workers.
pub trait PacketIo {
    /// Reads the next packet frame into the callback/view without heap allocation.
    ///
    /// # Errors
    /// Returns [`IoError`] when the backend cannot produce a frame.
    fn next_packet(&mut self) -> Result<Option<PacketView<'_>>, IoError>;
}
