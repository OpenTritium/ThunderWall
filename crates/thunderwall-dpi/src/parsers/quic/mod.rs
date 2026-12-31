//! Passive QUIC v1 (RFC 9000/9001) and QUIC v2 (RFC 9369) Initial packet classifier,
//! decryptor, and bounded `CRYPTO` stream reassembler.
//!
//! Passes reassembled handshake bytes directly to
//! [`crate::parsers::tls::parse_client_hello_body`] with
//! [`crate::parsers::tls::Ja4Transport::Quic`] so `JA4` is stamped without copying into a
//! synthetic TLS record header.

use core::fmt;
use core::hash::{Hash, Hasher};

use crate::parsers::tls::Ja4Fingerprint;
use crate::quic_cid::{QUIC_MAX_CID_LEN, QUIC_MIN_TRACKED_CID_LEN};

mod crypto_reasm;
mod frames;
mod header;

#[cfg(test)]
mod tests;

pub use crypto_reasm::QuicCryptoReasm;
pub use header::{
    classify_quic_packet, decode_varint, is_quic_short_header, parse_quic_long_header,
};

/// QUIC version 1 wire identifier (RFC 9000 §15).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
/// QUIC version 2 wire identifier (RFC 9369 §3.1).
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;

/// Official QUIC v1 Initial salt (RFC 9001 §5.2).
pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Official QUIC v2 Initial salt (RFC 9369 §3.3.1).
pub const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Maximum inline `CRYPTO` stream capacity per flow (8 KiB).
pub const MAX_QUIC_CRYPTO_BYTES: usize = 8_192;
/// Maximum number of decrypted Initial packets accepted per flow.
pub const MAX_QUIC_INITIAL_PACKETS: u8 = 4;

const MAX_INITIAL_PACKET_BYTES: usize = 4_096;
const AEAD_TAG_LEN: usize = 16;
const HP_SAMPLE_LEN: usize = 16;
const HP_SAMPLE_OFFSET: usize = 4;
const BITMAP_WORDS: usize = MAX_QUIC_CRYPTO_BYTES / 64;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

/// Minimum length of a QUIC 1-RTT short-header packet carrying a full header-protection sample
/// (`1` header byte + `0`-byte DCID + `4`-byte offset + `16`-byte sample).
pub const MIN_QUIC_SHORT_HEADER_BYTES: usize = 21;

/// Supported QUIC wire version (RFC 9000 §15, RFC 9369 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuicVersion {
    V1,
    V2,
}

impl QuicVersion {
    /// Parses a wire version identifier into a supported [`QuicVersion`].
    #[inline]
    pub const fn from_raw(version: u32) -> Option<Self> {
        match version {
            QUIC_VERSION_1 => Some(Self::V1),
            QUIC_VERSION_2 => Some(Self::V2),
            _ => None,
        }
    }

    /// Returns the big-endian wire version identifier.
    #[inline]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::V1 => QUIC_VERSION_1,
            Self::V2 => QUIC_VERSION_2,
        }
    }

    /// Returns the RFC 9001 / RFC 9369 Initial salt for this version.
    #[inline]
    pub const fn initial_salt(self) -> &'static [u8; 20] {
        match self {
            Self::V1 => &QUIC_V1_INITIAL_SALT,
            Self::V2 => &QUIC_V2_INITIAL_SALT,
        }
    }
}

/// Validated QUIC Connection ID (`0..=20` bytes per RFC 9000 §17.2).
///
/// Invariant: `usize::from(len) <= QUIC_MAX_CID_LEN` and trailing bytes `[len..]` are zeroed.
#[derive(Clone, Copy, Default)]
pub struct QuicCid {
    bytes: [u8; QUIC_MAX_CID_LEN],
    len: u8,
}

impl QuicCid {
    /// Zero-length Connection ID.
    pub const EMPTY: Self = Self {
        bytes: [0; QUIC_MAX_CID_LEN],
        len: 0,
    };

    /// Parses a raw byte slice as a Connection ID, returning `None` if `raw.len() > 20`.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() > QUIC_MAX_CID_LEN {
            return None;
        }
        let mut bytes = [0u8; QUIC_MAX_CID_LEN];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self {
            bytes,
            len: raw.len() as u8,
        })
    }

    /// Parses a 1-byte length-prefixed Connection ID from `input`, returning `(cid, rest)`.
    pub fn parse_prefixed(input: &[u8]) -> Option<(Self, &[u8])> {
        let (&len_u8, rest) = input.split_first()?;
        let len = usize::from(len_u8);
        if len > QUIC_MAX_CID_LEN {
            return None;
        }
        let (raw, tail) = rest.split_at_checked(len)?;
        Some((Self::parse(raw)?, tail))
    }

    /// Returns the Connection ID bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Returns the byte length (`0..=20`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if this Connection ID is empty (zero bytes).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Promotes this Connection ID into a [`TrackedQuicCid`] when its length is within `4..=20`.
    #[inline]
    pub const fn try_into_tracked(self) -> Option<TrackedQuicCid> {
        if (self.len as usize) < QUIC_MIN_TRACKED_CID_LEN {
            None
        } else {
            Some(TrackedQuicCid(self))
        }
    }
}

impl PartialEq for QuicCid {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for QuicCid {}

impl Hash for QuicCid {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl PartialEq<[u8]> for QuicCid {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_bytes() == other
    }
}

impl PartialEq<&[u8]> for QuicCid {
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_bytes() == *other
    }
}

impl fmt::Debug for QuicCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("QuicCid").field(&self.as_bytes()).finish()
    }
}

/// Validated QUIC Connection ID guaranteed to be within `4..=20` bytes for tracking in
/// [`crate::QuicCidTable`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TrackedQuicCid(QuicCid);

impl TrackedQuicCid {
    /// Number of valid tracked CID length buckets (`4..=20`, inclusive).
    pub const NUM_LEN_BUCKETS: usize = QUIC_MAX_CID_LEN - QUIC_MIN_TRACKED_CID_LEN + 1;

    /// Parses a raw byte slice as a tracked Connection ID (`4..=20` bytes).
    #[inline]
    pub fn parse(raw: &[u8]) -> Option<Self> {
        QuicCid::parse(raw)?.try_into_tracked()
    }

    /// Returns the Connection ID byte length (`4..=20`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Always returns `false` because a [`TrackedQuicCid`] holds at least 4 bytes.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Returns the zero-based length bucket index in `0..Self::NUM_LEN_BUCKETS`.
    #[inline]
    pub const fn len_bucket(&self) -> usize {
        self.len() - QUIC_MIN_TRACKED_CID_LEN
    }

    /// Returns the Connection ID bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Returns the underlying [`QuicCid`].
    #[inline]
    pub const fn as_cid(&self) -> QuicCid {
        self.0
    }
}

/// Long-header packet type for supported QUIC v1/v2 versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuicLongKind {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

/// Wire classification of a UDP payload as a QUIC packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuicPacketClass {
    Long {
        kind: QuicLongKind,
        version: QuicVersion,
    },
    ShortOrOther,
    NotQuic,
}

/// Errors produced when inserting bytes into [`QuicCryptoReasm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicError {
    /// Overlapping `CRYPTO` byte range contained differing bytes (fail-closed signal).
    OverlapDetected,
    /// `CRYPTO` offset or packet count exceeded the fixed per-flow bound.
    Truncated,
}

impl fmt::Display for QuicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::OverlapDetected => "conflicting QUIC CRYPTO frame overlap detected",
            Self::Truncated => "QUIC Initial CRYPTO reassembly exceeded fixed limit",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for QuicError {}

/// Objective atomic facts extracted from a QUIC Initial `ClientHello`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuicFacts<'a> {
    pub version: QuicVersion,
    pub tls_version: u16,
    pub sni: Option<&'a str>,
    pub etld1: Option<&'a str>,
    pub has_sni: bool,
    pub has_ech: bool,
    pub alpn: Option<&'a str>,
    pub ja4: Ja4Fingerprint,
}

/// Outcome of inspecting a UDP datagram via [`QuicCryptoReasm::process_initial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicInitialOutcome<'a> {
    Complete(QuicFacts<'a>),
    NeedMore,
    /// Caller MUST hold/drop 0-RTT packets until Initial is decided.
    ZeroRtt,
    OverlapDetected,
    NotQuic,
    DecryptFailed,
    Truncated,
}

/// Client Initial packet-protection keys derived from version + Destination Connection ID.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct QuicInitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

impl fmt::Debug for QuicInitialKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicInitialKeys").finish_non_exhaustive()
    }
}

/// Parsed unencrypted prefix of a QUIC v1/v2 long-header packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuicLongHeader {
    pub kind: QuicLongKind,
    pub version: QuicVersion,
    pub dcid: QuicCid,
    pub scid: QuicCid,
}
