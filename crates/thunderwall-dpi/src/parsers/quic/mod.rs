//! Passive QUIC v1 (RFC 9000/9001) and QUIC v2 (RFC 9369) Initial packet classifier,
//! decryptor, and bounded `CRYPTO` stream reassembler.
//!
//! Passes reassembled handshake bytes directly to
//! [`crate::parsers::tls::parse_client_hello_body`] with `b'q'` so `JA4` is stamped without
//! copying into a synthetic TLS record header.

use core::fmt;

mod crypto_reasm;
mod frames;
mod header;

#[cfg(test)]
mod tests;

pub use self::crypto_reasm::QuicCryptoReasm;
pub use self::header::{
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

pub(super) const MAX_INITIAL_PACKET_BYTES: usize = 4_096;
pub(super) const MAX_CID_LEN: usize = 20;
pub(super) const AEAD_TAG_LEN: usize = 16;
pub(super) const HP_SAMPLE_LEN: usize = 16;
pub(super) const HP_SAMPLE_OFFSET: usize = 4;
pub(super) const BITMAP_WORDS: usize = MAX_QUIC_CRYPTO_BYTES / 64;
pub(super) const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

/// Minimum length of a QUIC 1-RTT short-header packet carrying a full header-protection sample
/// (`1` header byte + `0`-byte DCID + `4`-byte offset + `16`-byte sample).
pub const MIN_QUIC_SHORT_HEADER_BYTES: usize = 21;

/// Wire classification of a UDP payload as a QUIC packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicPacketKind {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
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
    pub version: u32,
    pub tls_version: u16,
    pub sni: Option<&'a str>,
    pub etld1: Option<&'a str>,
    pub has_sni: bool,
    pub has_ech: bool,
    pub alpn: Option<&'a str>,
    pub ja4: [u8; 36],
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
pub struct QuicLongHeader<'a> {
    pub kind: QuicPacketKind,
    pub version: u32,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
}
