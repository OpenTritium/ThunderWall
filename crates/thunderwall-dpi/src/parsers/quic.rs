//! Passive QUIC v1 (RFC 9000/9001) and QUIC v2 (RFC 9369) Initial packet classifier,
//! decryptor, and bounded `CRYPTO` stream reassembler.
//!
//! Reuses [`parse_tls_client_hello_buffered`] by wrapping reassembled handshake bytes in a
//! synthetic 5-byte TLS record header and rewriting the `JA4` transport prefix `'t'` -> `'q'`.

use core::fmt;

use crate::crypto::{Aes128, aes128_gcm_decrypt_in_place, hkdf_expand_label, hkdf_extract};
use crate::parsers::tls::{TlsParseStatus, TlsScratch, parse_tls_client_hello_buffered};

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
const MAX_CID_LEN: usize = 20;
const AEAD_TAG_LEN: usize = 16;
const HP_SAMPLE_LEN: usize = 16;
const HP_SAMPLE_OFFSET: usize = 4;
const BITMAP_WORDS: usize = MAX_QUIC_CRYPTO_BYTES / 64;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_RECORD_HEADER_LEN: usize = 5;

const LABEL_CLIENT_IN: &[u8] = b"client in";
const LABEL_V1_KEY: &[u8] = b"quic key";
const LABEL_V1_IV: &[u8] = b"quic iv";
const LABEL_V1_HP: &[u8] = b"quic hp";
const LABEL_V2_KEY: &[u8] = b"quicv2 key";
const LABEL_V2_IV: &[u8] = b"quicv2 iv";
const LABEL_V2_HP: &[u8] = b"quicv2 hp";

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

impl QuicInitialKeys {
    /// Derives client Initial AEAD key, IV, and header-protection key for QUIC v1 or v2.
    pub fn derive(version: u32, dcid: &[u8]) -> Option<Self> {
        let (salt, key_label, iv_label, hp_label) = match version {
            QUIC_VERSION_1 => (
                &QUIC_V1_INITIAL_SALT,
                LABEL_V1_KEY,
                LABEL_V1_IV,
                LABEL_V1_HP,
            ),
            QUIC_VERSION_2 => (
                &QUIC_V2_INITIAL_SALT,
                LABEL_V2_KEY,
                LABEL_V2_IV,
                LABEL_V2_HP,
            ),
            _ => return None,
        };

        let initial_secret = hkdf_extract(salt, dcid);
        let mut client_secret = [0u8; 32];
        hkdf_expand_label(&initial_secret, LABEL_CLIENT_IN, &mut client_secret);

        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp = [0u8; 16];
        hkdf_expand_label(&client_secret, key_label, &mut key);
        hkdf_expand_label(&client_secret, iv_label, &mut iv);
        hkdf_expand_label(&client_secret, hp_label, &mut hp);
        Some(Self { key, iv, hp })
    }
}

/// Classifies a UDP payload's QUIC header type without decrypting.
///
/// Strictly handles version-dependent long-header packet types:
/// - QUIC v1 (`0x0000_0001`): `0=Initial`, `1=0-RTT`, `2=Handshake`, `3=Retry`
/// - QUIC v2 (`0x6b33_43cf`): `0=Retry`, `1=Initial`, `2=0-RTT`, `3=Handshake`
pub fn classify_quic_packet(packet: &[u8]) -> QuicPacketKind {
    let Some(&first) = packet.first() else {
        return QuicPacketKind::NotQuic;
    };

    if (first & 0x80) == 0 {
        return if (first & 0x40) != 0 {
            QuicPacketKind::ShortOrOther
        } else {
            QuicPacketKind::NotQuic
        };
    }

    if packet.len() < 5 {
        return QuicPacketKind::NotQuic;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    if version == 0 {
        return QuicPacketKind::ShortOrOther;
    }
    if (first & 0x40) == 0 {
        return QuicPacketKind::NotQuic;
    }

    let pkt_type = (first >> 4) & 0x03;
    match version {
        QUIC_VERSION_1 => match pkt_type {
            0 => QuicPacketKind::Initial,
            1 => QuicPacketKind::ZeroRtt,
            2 => QuicPacketKind::Handshake,
            3 => QuicPacketKind::Retry,
            _ => unreachable!("2-bit mask"),
        },
        QUIC_VERSION_2 => match pkt_type {
            0 => QuicPacketKind::Retry,
            1 => QuicPacketKind::Initial,
            2 => QuicPacketKind::ZeroRtt,
            3 => QuicPacketKind::Handshake,
            _ => unreachable!("2-bit mask"),
        },
        _ => QuicPacketKind::ShortOrOther,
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

/// Returns `true` when `packet` matches the QUIC 1-RTT short-header framing (`form=0, fixed=1`)
/// and is long enough to hold a header-protection sample.
#[inline]
pub fn is_quic_short_header(packet: &[u8]) -> bool {
    packet.len() >= MIN_QUIC_SHORT_HEADER_BYTES && (packet[0] & 0xc0) == 0x40
}

/// Parses the unencrypted long-header prefix (`kind`, `version`, `dcid`, `scid`) for QUIC v1/v2
/// `Initial`, `ZeroRtt`, `Handshake`, and `Retry` packets.
pub fn parse_quic_long_header(packet: &[u8]) -> Option<QuicLongHeader<'_>> {
    let kind = classify_quic_packet(packet);
    if !matches!(
        kind,
        QuicPacketKind::Initial
            | QuicPacketKind::ZeroRtt
            | QuicPacketKind::Handshake
            | QuicPacketKind::Retry
    ) {
        return None;
    }
    let version = u32::from_be_bytes([
        *packet.get(1)?,
        *packet.get(2)?,
        *packet.get(3)?,
        *packet.get(4)?,
    ]);
    let dcid_len = usize::from(*packet.get(5)?);
    if dcid_len > MAX_CID_LEN {
        return None;
    }
    let scid_len_off = 6usize.checked_add(dcid_len)?;
    let dcid = packet.get(6..scid_len_off)?;
    let scid_len = usize::from(*packet.get(scid_len_off)?);
    if scid_len > MAX_CID_LEN {
        return None;
    }
    let scid_start = scid_len_off.checked_add(1)?;
    let scid_end = scid_start.checked_add(scid_len)?;
    let scid = packet.get(scid_start..scid_end)?;
    Some(QuicLongHeader {
        kind,
        version,
        dcid,
        scid,
    })
}

/// Decodes a QUIC variable-length integer (RFC 9000 §16), returning `(value, bytes_consumed)`.
pub fn decode_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let &first = bytes.first()?;
    let len = 1usize << (first >> 6);
    if bytes.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &bytes[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

/// Fixed-capacity inline `CRYPTO` stream reassembler for QUIC Initial `ClientHello`s.
///
/// Tracks every written byte offset with a bitmap to detect conflicting overlapping bytes
/// (fail-closed) while accepting identical retransmissions idempotently.
#[derive(Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "inline state flags avoid extra indirection or heap allocation on the QUIC hot path"
)]
pub struct QuicCryptoReasm {
    buf: [u8; MAX_QUIC_CRYPTO_BYTES],
    bitmap: [u64; BITMAP_WORDS],
    contiguous_len: usize,
    highest_end: usize,
    packet_count: u8,
    overlap_detected: bool,
    truncated: bool,
    last_version: u32,
    last_dcid: [u8; MAX_CID_LEN],
    last_dcid_len: u8,
    has_dcid: bool,
    retry_reset_done: bool,
}

impl Default for QuicCryptoReasm {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for QuicCryptoReasm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicCryptoReasm")
            .field("contiguous_len", &self.contiguous_len)
            .field("highest_end", &self.highest_end)
            .field("packet_count", &self.packet_count)
            .field("overlap_detected", &self.overlap_detected)
            .field("truncated", &self.truncated)
            .field("last_version", &self.last_version)
            .finish_non_exhaustive()
    }
}

impl QuicCryptoReasm {
    /// Creates an empty inline `CRYPTO` reassembler (zero heap allocation).
    pub const fn new() -> Self {
        Self {
            buf: [0; MAX_QUIC_CRYPTO_BYTES],
            bitmap: [0; BITMAP_WORDS],
            contiguous_len: 0,
            highest_end: 0,
            packet_count: 0,
            overlap_detected: false,
            truncated: false,
            last_version: 0,
            last_dcid: [0; MAX_CID_LEN],
            last_dcid_len: 0,
            has_dcid: false,
            retry_reset_done: false,
        }
    }

    /// Resets all tracked offsets and flags for reuse on a new flow.
    pub fn reset(&mut self) {
        self.bitmap = [0; BITMAP_WORDS];
        self.contiguous_len = 0;
        self.highest_end = 0;
        self.packet_count = 0;
        self.overlap_detected = false;
        self.truncated = false;
        self.last_version = 0;
        self.last_dcid = [0; MAX_CID_LEN];
        self.last_dcid_len = 0;
        self.has_dcid = false;
        self.retry_reset_done = false;
    }

    /// Returns the contiguous reassembled prefix starting at offset 0.
    #[inline]
    pub fn contiguous_bytes(&self) -> &[u8] {
        &self.buf[..self.contiguous_len]
    }

    /// Returns the contiguous length starting at offset 0.
    #[inline]
    pub const fn contiguous_len(&self) -> usize {
        self.contiguous_len
    }

    /// Returns `true` if a conflicting byte overlap was observed.
    #[inline]
    pub const fn has_overlap(&self) -> bool {
        self.overlap_detected
    }

    /// Returns `true` if the byte capacity or packet count limit was exceeded.
    #[inline]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Returns the number of decrypted Initial packets accepted so far.
    #[inline]
    pub const fn packet_count(&self) -> u8 {
        self.packet_count
    }

    /// Inserts a `CRYPTO` frame slice at `offset`, rejecting conflicting overlaps and overflow.
    ///
    /// # Errors
    ///
    /// Returns [`QuicError::OverlapDetected`] if any already-present byte offset differs, or
    /// [`QuicError::Truncated`] if `offset + data.len()` exceeds [`MAX_QUIC_CRYPTO_BYTES`].
    pub fn push_crypto(&mut self, offset: usize, data: &[u8]) -> Result<usize, QuicError> {
        if self.overlap_detected {
            return Err(QuicError::OverlapDetected);
        }
        if data.is_empty() {
            return Ok(self.contiguous_len);
        }
        // First pass checks conflicts on the in-bounds prefix before rejecting oversized writes,
        // so padding past MAX_QUIC_CRYPTO_BYTES cannot hide an overlap attack.
        let check_len = data.len().min(MAX_QUIC_CRYPTO_BYTES.saturating_sub(offset));
        for (idx, &byte) in data[..check_len].iter().enumerate() {
            let pos = offset + idx;
            let word = pos / 64;
            let bit = 1u64 << (pos % 64);
            if (self.bitmap[word] & bit) != 0 && self.buf[pos] != byte {
                self.overlap_detected = true;
                return Err(QuicError::OverlapDetected);
            }
        }

        let Some(end) = offset.checked_add(data.len()) else {
            self.truncated = true;
            return Err(QuicError::Truncated);
        };
        if end > MAX_QUIC_CRYPTO_BYTES {
            self.truncated = true;
            return Err(QuicError::Truncated);
        }

        for (idx, &byte) in data.iter().enumerate() {
            let pos = offset + idx;
            let word = pos / 64;
            let bit = 1u64 << (pos % 64);
            if (self.bitmap[word] & bit) == 0 {
                self.buf[pos] = byte;
                self.bitmap[word] |= bit;
            }
        }

        if end > self.highest_end {
            self.highest_end = end;
        }
        self.advance_contiguous();
        Ok(self.contiguous_len)
    }

    fn advance_contiguous(&mut self) {
        while self.contiguous_len < MAX_QUIC_CRYPTO_BYTES {
            let word = self.contiguous_len / 64;
            let bit_idx = self.contiguous_len % 64;
            let shifted = self.bitmap[word] >> bit_idx;
            let avail_in_word = (!shifted).trailing_zeros() as usize;
            let max_in_word = 64 - bit_idx;
            let step = avail_in_word.min(max_in_word);
            self.contiguous_len += step;
            if step < max_in_word {
                break;
            }
        }
    }

    /// Processes a UDP datagram that may hold one or more coalesced QUIC Initial packets.
    ///
    /// On [`QuicInitialOutcome::Complete`], `ja4_out` and `facts.ja4` carry the `q...` JA4
    /// fingerprint and string slices borrow from `scratch`.
    pub fn process_initial<'s>(
        &mut self,
        packet: &[u8],
        ja4_out: &mut [u8; 36],
        scratch: &'s mut TlsScratch,
    ) -> QuicInitialOutcome<'s> {
        let first_kind = classify_quic_packet(packet);
        match first_kind {
            QuicPacketKind::ZeroRtt => return QuicInitialOutcome::ZeroRtt,
            QuicPacketKind::Initial => {}
            _ => return QuicInitialOutcome::NotQuic,
        }

        if self.overlap_detected {
            return QuicInitialOutcome::OverlapDetected;
        }

        let mut offset = 0usize;
        let mut saw_coalesced_zero_rtt = false;
        while offset < packet.len() {
            let slice = &packet[offset..];
            match classify_quic_packet(slice) {
                QuicPacketKind::Initial => {}
                QuicPacketKind::ZeroRtt => {
                    saw_coalesced_zero_rtt = true;
                    break;
                }
                _ => break,
            }
            match self.process_single_initial(slice) {
                Ok(consumed) => offset += consumed,
                Err(outcome) => return outcome,
            }
        }

        match self.try_parse_client_hello(ja4_out, scratch) {
            QuicInitialOutcome::NeedMore if saw_coalesced_zero_rtt => QuicInitialOutcome::ZeroRtt,
            outcome => outcome,
        }
    }

    fn process_single_initial<'a>(
        &mut self,
        packet: &[u8],
    ) -> Result<usize, QuicInitialOutcome<'a>> {
        if self.packet_count >= MAX_QUIC_INITIAL_PACKETS {
            self.truncated = true;
            return Err(QuicInitialOutcome::Truncated);
        }

        let header = parse_initial_header(packet)?;
        let Some(keys) = QuicInitialKeys::derive(header.version, header.dcid) else {
            return Err(QuicInitialOutcome::NotQuic);
        };

        if header.packet_end > MAX_INITIAL_PACKET_BYTES {
            self.truncated = true;
            return Err(QuicInitialOutcome::Truncated);
        }
        let mut pkt_buf = [0u8; MAX_INITIAL_PACKET_BYTES];
        let pkt = &mut pkt_buf[..header.packet_end];
        pkt.copy_from_slice(&packet[..header.packet_end]);

        let sample_start = header.pn_offset + HP_SAMPLE_OFFSET;
        let sample: [u8; HP_SAMPLE_LEN] = pkt[sample_start..sample_start + HP_SAMPLE_LEN]
            .try_into()
            .map_err(|_| QuicInitialOutcome::DecryptFailed)?;
        let mask = Aes128::new(&keys.hp).encrypt_block(sample);

        pkt[0] ^= mask[0] & 0x0f;
        let unprotected_first = pkt[0];
        let pn_len = usize::from(unprotected_first & 0x03) + 1;
        let header_len = header.pn_offset + pn_len;
        if header_len + AEAD_TAG_LEN > header.packet_end {
            return Err(QuicInitialOutcome::DecryptFailed);
        }

        let mut pn_val = 0u64;
        for i in 0..pn_len {
            let unmasked = pkt[header.pn_offset + i] ^ mask[1 + i];
            pkt[header.pn_offset + i] = unmasked;
            pn_val = (pn_val << 8) | u64::from(unmasked);
        }

        let mut nonce = keys.iv;
        let pn_be = pn_val.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }

        let (aad, rest) = pkt.split_at_mut(header_len);
        let ct_len = rest.len() - AEAD_TAG_LEN;
        let (payload_buf, tag_slice) = rest.split_at_mut(ct_len);
        let tag: [u8; AEAD_TAG_LEN] = tag_slice
            .try_into()
            .map_err(|_| QuicInitialOutcome::DecryptFailed)?;

        if !aes128_gcm_decrypt_in_place(&keys.key, &nonce, aad, payload_buf, &tag) {
            return Err(QuicInitialOutcome::DecryptFailed);
        }
        // RFC 9001 §5.4.1: validate reserved bits only after removing packet protection.
        if (unprotected_first & 0x0c) != 0 {
            return Err(QuicInitialOutcome::DecryptFailed);
        }

        // Validate frame framing before committing Retry reset, DCID, or packet counters so
        // malformed trailing frames cannot wipe in-progress state or burn retry_reset_done.
        validate_initial_frames(payload_buf)?;

        // Only after authentication and frame validation succeed may a DCID change
        // (RFC 9000 §8.1.2 Retry) reset the in-progress CRYPTO buffer.
        if self.has_dcid && header.dcid != &self.last_dcid[..usize::from(self.last_dcid_len)] {
            if self.retry_reset_done {
                return Err(QuicInitialOutcome::DecryptFailed);
            }
            self.bitmap = [0; BITMAP_WORDS];
            self.contiguous_len = 0;
            self.highest_end = 0;
            self.packet_count = 0;
            self.overlap_detected = false;
            self.truncated = false;
            self.retry_reset_done = true;
        }
        let dcid_len = header.dcid.len();
        self.last_dcid[..dcid_len].copy_from_slice(header.dcid);
        #[expect(clippy::cast_possible_truncation)]
        {
            self.last_dcid_len = dcid_len as u8;
        }
        self.has_dcid = true;

        self.packet_count += 1;
        self.last_version = header.version;
        self.parse_initial_frames(payload_buf)?;
        Ok(header.packet_end)
    }

    fn parse_initial_frames<'a>(&mut self, payload: &[u8]) -> Result<(), QuicInitialOutcome<'a>> {
        let mut pos = 0usize;
        while pos < payload.len() {
            let Some((frame_type, ft_len)) = decode_varint(&payload[pos..]) else {
                return Err(QuicInitialOutcome::DecryptFailed);
            };
            pos += ft_len;
            match frame_type {
                0x00 | 0x01 => {} // PADDING / PING
                0x02 | 0x03 => {
                    pos = skip_ack_frame(payload, pos, frame_type == 0x03)?;
                }
                0x06 => {
                    let (crypto_off_u64, data_start, frame_end) =
                        parse_crypto_frame_bounds(payload, pos)?;
                    let Ok(crypto_off) = usize::try_from(crypto_off_u64) else {
                        self.truncated = true;
                        return Err(QuicInitialOutcome::Truncated);
                    };
                    if let Err(err) = self.push_crypto(crypto_off, &payload[data_start..frame_end])
                    {
                        return Err(match err {
                            QuicError::OverlapDetected => QuicInitialOutcome::OverlapDetected,
                            QuicError::Truncated => QuicInitialOutcome::Truncated,
                        });
                    }
                    pos = frame_end;
                }
                0x1c => {
                    pos = skip_connection_close_frame(payload, pos)?;
                }
                _ => return Err(QuicInitialOutcome::DecryptFailed),
            }
        }
        Ok(())
    }

    fn try_parse_client_hello<'s>(
        &mut self,
        ja4_out: &mut [u8; 36],
        scratch: &'s mut TlsScratch,
    ) -> QuicInitialOutcome<'s> {
        if self.contiguous_len < 4 {
            return QuicInitialOutcome::NeedMore;
        }
        if self.buf[0] != TLS_HANDSHAKE_CLIENT_HELLO {
            return QuicInitialOutcome::NotQuic;
        }
        let body_len = (usize::from(self.buf[1]) << 16)
            | (usize::from(self.buf[2]) << 8)
            | usize::from(self.buf[3]);
        let Some(total_hs_len) = body_len.checked_add(4) else {
            self.truncated = true;
            return QuicInitialOutcome::Truncated;
        };
        if total_hs_len > MAX_QUIC_CRYPTO_BYTES {
            self.truncated = true;
            return QuicInitialOutcome::Truncated;
        }
        if self.contiguous_len < total_hs_len {
            return QuicInitialOutcome::NeedMore;
        }

        let mut tls_buf = [0u8; TLS_RECORD_HEADER_LEN + MAX_QUIC_CRYPTO_BYTES];
        tls_buf[0] = 0x16;
        tls_buf[1] = 0x03;
        tls_buf[2] = 0x01;
        let rec_len_bytes = (total_hs_len as u16).to_be_bytes();
        tls_buf[3] = rec_len_bytes[0];
        tls_buf[4] = rec_len_bytes[1];
        tls_buf[TLS_RECORD_HEADER_LEN..TLS_RECORD_HEADER_LEN + total_hs_len]
            .copy_from_slice(&self.buf[..total_hs_len]);

        match parse_tls_client_hello_buffered(
            &tls_buf[..TLS_RECORD_HEADER_LEN + total_hs_len],
            ja4_out,
            scratch,
        ) {
            TlsParseStatus::Complete(facts) => {
                ja4_out[0] = b'q';
                let mut ja4 = facts.ja4;
                ja4[0] = b'q';
                QuicInitialOutcome::Complete(QuicFacts {
                    version: self.last_version,
                    tls_version: facts.tls_version,
                    sni: facts.sni,
                    etld1: facts.etld1,
                    has_sni: facts.has_sni,
                    has_ech: facts.has_ech,
                    alpn: facts.alpn,
                    ja4,
                })
            }
            TlsParseStatus::NeedMore => QuicInitialOutcome::NeedMore,
            TlsParseStatus::Truncated => QuicInitialOutcome::Truncated,
            TlsParseStatus::NotTls => QuicInitialOutcome::NotQuic,
        }
    }
}

struct InitialHeader<'a> {
    version: u32,
    dcid: &'a [u8],
    pn_offset: usize,
    packet_end: usize,
}

fn parse_initial_header<'s>(packet: &[u8]) -> Result<InitialHeader<'_>, QuicInitialOutcome<'s>> {
    if packet.len() < 7 {
        return Err(QuicInitialOutcome::Truncated);
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let dcid_len = usize::from(packet[5]);
    if dcid_len > MAX_CID_LEN {
        return Err(QuicInitialOutcome::NotQuic);
    }
    let Some(scid_len_off) = 6usize.checked_add(dcid_len) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    if scid_len_off >= packet.len() {
        return Err(QuicInitialOutcome::Truncated);
    }
    let dcid = &packet[6..scid_len_off];

    let scid_len = usize::from(packet[scid_len_off]);
    if scid_len > MAX_CID_LEN {
        return Err(QuicInitialOutcome::NotQuic);
    }
    let Some(token_len_off) = scid_len_off.checked_add(1 + scid_len) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let Some((token_len_u64, tok_varint_len)) = decode_varint(&packet[token_len_off..]) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let Ok(token_len) = usize::try_from(token_len_u64) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let Some(pkt_len_off) = token_len_off
        .checked_add(tok_varint_len)
        .and_then(|off| off.checked_add(token_len))
    else {
        return Err(QuicInitialOutcome::Truncated);
    };
    if pkt_len_off >= packet.len() {
        return Err(QuicInitialOutcome::Truncated);
    }

    let Some((pkt_len_u64, pkt_varint_len)) = decode_varint(&packet[pkt_len_off..]) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let Ok(pkt_len) = usize::try_from(pkt_len_u64) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let Some(pn_offset) = pkt_len_off.checked_add(pkt_varint_len) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    // RFC 9001 §5.4.2: header-protection sample requires pn_offset + 4 + 16 bytes inside packet.
    if pkt_len < HP_SAMPLE_OFFSET + HP_SAMPLE_LEN {
        return Err(QuicInitialOutcome::DecryptFailed);
    }
    let Some(packet_end) = pn_offset.checked_add(pkt_len) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    if packet_end > packet.len() {
        return Err(QuicInitialOutcome::Truncated);
    }

    Ok(InitialHeader {
        version,
        dcid,
        pn_offset,
        packet_end,
    })
}

fn skip_ack_frame<'a>(
    payload: &[u8],
    mut pos: usize,
    has_ecn: bool,
) -> Result<usize, QuicInitialOutcome<'a>> {
    // largest_acknowledged, ack_delay, ack_range_count, first_ack_range
    for _ in 0..2 {
        let Some((_, n)) = decode_varint(&payload[pos..]) else {
            return Err(QuicInitialOutcome::DecryptFailed);
        };
        pos += n;
    }
    let Some((range_count, n)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += n;
    let Some((_, n)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += n;

    // Each additional ACK range needs at least 2 bytes (gap + length).
    let max_ranges = ((payload.len() - pos) / 2) as u64;
    if range_count > max_ranges {
        return Err(QuicInitialOutcome::DecryptFailed);
    }
    for _ in 0..range_count {
        let Some((_, gap_len)) = decode_varint(&payload[pos..]) else {
            return Err(QuicInitialOutcome::DecryptFailed);
        };
        pos += gap_len;
        let Some((_, rng_len)) = decode_varint(&payload[pos..]) else {
            return Err(QuicInitialOutcome::DecryptFailed);
        };
        pos += rng_len;
    }
    if has_ecn {
        for _ in 0..3 {
            let Some((_, n)) = decode_varint(&payload[pos..]) else {
                return Err(QuicInitialOutcome::DecryptFailed);
            };
            pos += n;
        }
    }
    Ok(pos)
}

fn parse_crypto_frame_bounds<'a>(
    payload: &[u8],
    mut pos: usize,
) -> Result<(u64, usize, usize), QuicInitialOutcome<'a>> {
    let Some((crypto_off_u64, off_len)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += off_len;
    let Some((crypto_len_u64, len_len)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += len_len;
    let Ok(crypto_len) = usize::try_from(crypto_len_u64) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    let Some(frame_end) = pos.checked_add(crypto_len) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    if frame_end > payload.len() {
        return Err(QuicInitialOutcome::DecryptFailed);
    }
    Ok((crypto_off_u64, pos, frame_end))
}

fn skip_connection_close_frame<'a>(
    payload: &[u8],
    mut pos: usize,
) -> Result<usize, QuicInitialOutcome<'a>> {
    // RFC 9000 §19.19: Error Code (i), Frame Type (i), Reason Phrase Length (i), Reason Phrase (..).
    let Some((_, err_len)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += err_len;
    let Some((_, ft_len)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += ft_len;
    let Some((reason_len_u64, rl_len)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += rl_len;
    let Ok(reason_len) = usize::try_from(reason_len_u64) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    let Some(frame_end) = pos.checked_add(reason_len) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    if frame_end > payload.len() {
        return Err(QuicInitialOutcome::DecryptFailed);
    }
    Ok(frame_end)
}

fn validate_initial_frames<'a>(payload: &[u8]) -> Result<(), QuicInitialOutcome<'a>> {
    let mut pos = 0usize;
    while pos < payload.len() {
        let Some((frame_type, ft_len)) = decode_varint(&payload[pos..]) else {
            return Err(QuicInitialOutcome::DecryptFailed);
        };
        pos += ft_len;
        match frame_type {
            0x00 | 0x01 => {} // PADDING / PING
            0x02 | 0x03 => {
                pos = skip_ack_frame(payload, pos, frame_type == 0x03)?;
            }
            0x06 => {
                let (_, _, frame_end) = parse_crypto_frame_bounds(payload, pos)?;
                pos = frame_end;
            }
            0x1c => {
                pos = skip_connection_close_frame(payload, pos)?;
            }
            _ => return Err(QuicInitialOutcome::DecryptFailed),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aes128_gcm_encrypt_in_place;
    use crate::parsers::tls::parse_tls_client_hello;

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
        out
    }

    fn encode_varint(val: u64, out: &mut Vec<u8>) {
        if val < (1 << 6) {
            out.push(val as u8);
        } else if val < (1 << 14) {
            let b = ((val as u16) | 0x4000).to_be_bytes();
            out.extend_from_slice(&b);
        } else if val < (1 << 30) {
            let b = ((val as u32) | 0x8000_0000).to_be_bytes();
            out.extend_from_slice(&b);
        } else {
            let b = (val | 0xc000_0000_0000_0000).to_be_bytes();
            out.extend_from_slice(&b);
        }
    }

    fn ext(ext_type: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + data.len());
        out.extend_from_slice(&ext_type.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn sni_ext(host: &str) -> Vec<u8> {
        let mut list = vec![0u8];
        list.extend_from_slice(&(host.len() as u16).to_be_bytes());
        list.extend_from_slice(host.as_bytes());
        let mut payload = Vec::new();
        payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
        payload.extend_from_slice(&list);
        ext(0x0000, &payload)
    }

    fn alpn_ext(protos: &[&str]) -> Vec<u8> {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
        payload.extend_from_slice(&list);
        ext(0x0010, &payload)
    }

    fn supported_versions_ext(versions: &[u16]) -> Vec<u8> {
        let mut payload = vec![(versions.len() * 2) as u8];
        for &v in versions {
            payload.extend_from_slice(&v.to_be_bytes());
        }
        ext(0x002b, &payload)
    }

    fn sigalgs_ext(algs: &[u16]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for &a in algs {
            payload.extend_from_slice(&a.to_be_bytes());
        }
        ext(0x000d, &payload)
    }

    fn build_client_hello(host: &str, key_share_len: usize, with_ech: bool) -> Vec<u8> {
        let mut exts = vec![
            sni_ext(host),
            alpn_ext(&["h3"]),
            supported_versions_ext(&[0x0304]),
            sigalgs_ext(&[0x0403, 0x0804]),
        ];
        if with_ech {
            exts.push(ext(0xfe0d, &[0x00, 0x01, 0x02, 0x03]));
        }
        if key_share_len > 0 {
            exts.push(ext(0x0033, &vec![0xab; key_share_len]));
        }

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x55u8; 32]);
        body.push(0); // session_id_len
        let ciphers = [0x1301u16, 0x1302, 0x1303];
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.extend_from_slice(&[1, 0]); // null compression
        let mut ext_buf = Vec::new();
        for e in exts {
            ext_buf.extend_from_slice(&e);
        }
        body.extend_from_slice(&(ext_buf.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_buf);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01);
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn crypto_frame(offset: usize, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x06];
        encode_varint(offset as u64, &mut out);
        encode_varint(data.len() as u64, &mut out);
        out.extend_from_slice(data);
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_initial_packet(
        version: u32,
        dcid: &[u8],
        scid: &[u8],
        token: &[u8],
        pn: u64,
        pn_len: usize,
        frames: &[u8],
        pad_to_1200: bool,
    ) -> Vec<u8> {
        let type_bits = match version {
            QUIC_VERSION_1 => 0u8,
            QUIC_VERSION_2 => 1u8,
            _ => panic!("unsupported version"),
        };
        let keys = QuicInitialKeys::derive(version, dcid).unwrap();
        let first = 0xc0 | (type_bits << 4) | ((pn_len as u8) - 1);

        let mut payload = frames.to_vec();
        let mut hdr_prefix = vec![first];
        hdr_prefix.extend_from_slice(&version.to_be_bytes());
        hdr_prefix.push(dcid.len() as u8);
        hdr_prefix.extend_from_slice(dcid);
        hdr_prefix.push(scid.len() as u8);
        hdr_prefix.extend_from_slice(scid);
        encode_varint(token.len() as u64, &mut hdr_prefix);
        hdr_prefix.extend_from_slice(token);

        if pad_to_1200 {
            let min_pkt = hdr_prefix.len() + 2 + pn_len + payload.len() + AEAD_TAG_LEN;
            if min_pkt < 1200 {
                payload.resize(payload.len() + (1200 - min_pkt), 0x00);
            }
        }
        // Ensure sample (4 + 16 = 20 bytes from pn_offset) exists even for tiny packets.
        if pn_len + payload.len() + AEAD_TAG_LEN < HP_SAMPLE_OFFSET + HP_SAMPLE_LEN {
            let need = HP_SAMPLE_OFFSET + HP_SAMPLE_LEN - (pn_len + payload.len() + AEAD_TAG_LEN);
            payload.resize(payload.len() + need, 0x00);
        }

        let length = (pn_len + payload.len() + AEAD_TAG_LEN) as u64;
        // Encode length as 2-byte varint matching QUIC initial convention when small.
        if pad_to_1200 && length < (1 << 14) {
            hdr_prefix.extend_from_slice(&((length as u16) | 0x4000).to_be_bytes());
        } else {
            encode_varint(length, &mut hdr_prefix);
        }

        let pn_offset = hdr_prefix.len();
        let pn_be = pn.to_be_bytes();
        hdr_prefix.extend_from_slice(&pn_be[8 - pn_len..]);

        let mut nonce = keys.iv;
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }

        let tag = aes128_gcm_encrypt_in_place(&keys.key, &nonce, &hdr_prefix, &mut payload);
        let mut packet = hdr_prefix;
        packet.extend_from_slice(&payload);
        packet.extend_from_slice(&tag);

        let sample: [u8; HP_SAMPLE_LEN] = packet
            [pn_offset + HP_SAMPLE_OFFSET..pn_offset + HP_SAMPLE_OFFSET + HP_SAMPLE_LEN]
            .try_into()
            .unwrap();
        let mask = Aes128::new(&keys.hp).encrypt_block(sample);
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }

    #[test]
    fn rfc_9001_and_rfc_9369_appendix_a1_key_derivation() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

        let initial_v1 = hkdf_extract(&QUIC_V1_INITIAL_SALT, &dcid);
        assert_eq!(
            hex_encode(&initial_v1),
            "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
        );
        let mut client_v1 = [0u8; 32];
        hkdf_expand_label(&initial_v1, b"client in", &mut client_v1);
        assert_eq!(
            hex_encode(&client_v1),
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
        );
        let keys_v1 = QuicInitialKeys::derive(QUIC_VERSION_1, &dcid).unwrap();
        assert_eq!(hex_encode(&keys_v1.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex_encode(&keys_v1.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex_encode(&keys_v1.hp), "9f50449e04a0e810283a1e9933adedd2");

        let initial_v2 = hkdf_extract(&QUIC_V2_INITIAL_SALT, &dcid);
        assert_eq!(
            hex_encode(&initial_v2),
            "2062e8b3cd8d52092614b8071d0aa1fb7c2e3ac193f78b280e72d8f5751f6aba"
        );
        let mut client_v2 = [0u8; 32];
        hkdf_expand_label(&initial_v2, b"client in", &mut client_v2);
        assert_eq!(
            hex_encode(&client_v2),
            "14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b"
        );
        let keys_v2 = QuicInitialKeys::derive(QUIC_VERSION_2, &dcid).unwrap();
        assert_eq!(hex_encode(&keys_v2.key), "8b1a0bc121284290a29e0971b5cd045d");
        assert_eq!(hex_encode(&keys_v2.iv), "91f73e2351d8fa91660e909f");
        assert_eq!(hex_encode(&keys_v2.hp), "45b95e15235d6f45a6b19cbcb0294ba9");
        assert!(QuicInitialKeys::derive(0xdead_beef, &dcid).is_none());
    }

    #[test]
    fn classifies_v1_and_v2_long_headers_and_zero_rtt() {
        for (pkt_type, expected_v1, expected_v2) in [
            (0u8, QuicPacketKind::Initial, QuicPacketKind::Retry),
            (1u8, QuicPacketKind::ZeroRtt, QuicPacketKind::Initial),
            (2u8, QuicPacketKind::Handshake, QuicPacketKind::ZeroRtt),
            (3u8, QuicPacketKind::Retry, QuicPacketKind::Handshake),
        ] {
            let mut p1 = vec![0xc0 | (pkt_type << 4)];
            p1.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
            assert_eq!(classify_quic_packet(&p1), expected_v1);

            let mut p2 = vec![0xc0 | (pkt_type << 4)];
            p2.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
            assert_eq!(classify_quic_packet(&p2), expected_v2);
        }

        // Verify process_initial surfaces ZeroRtt for both v1 (type=1) and v2 (type=2).
        let mut reasm = QuicCryptoReasm::new();
        let mut scratch = TlsScratch::new();
        let mut ja4 = [b'X'; 36];
        let v1_0rtt = [0xd0, 0x00, 0x00, 0x00, 0x01, 0x00];
        let v2_0rtt = [0xe0, 0x6b, 0x33, 0x43, 0xcf, 0x00];
        assert_eq!(
            reasm.process_initial(&v1_0rtt, &mut ja4, &mut scratch),
            QuicInitialOutcome::ZeroRtt
        );
        assert_eq!(
            reasm.process_initial(&v2_0rtt, &mut ja4, &mut scratch),
            QuicInitialOutcome::ZeroRtt
        );
        assert_eq!(ja4, [b'X'; 36]);

        assert_eq!(classify_quic_packet(&[]), QuicPacketKind::NotQuic);
        assert_eq!(classify_quic_packet(&[0x00, 0x01]), QuicPacketKind::NotQuic);
        assert_eq!(classify_quic_packet(&[0x40]), QuicPacketKind::ShortOrOther);
        assert_eq!(
            classify_quic_packet(&[0x80, 0x00, 0x00, 0x00, 0x00]),
            QuicPacketKind::ShortOrOther
        );
    }

    #[test]
    fn decodes_varints_across_all_widths_and_rejects_truncated() {
        assert_eq!(decode_varint(&[0x25]), Some((37, 1)));
        assert_eq!(decode_varint(&[0x7b, 0xbd]), Some((15_293, 2)));
        assert_eq!(
            decode_varint(&[0x9d, 0x7f, 0x3e, 0x7d]),
            Some((494_878_333, 4))
        );
        assert_eq!(
            decode_varint(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]),
            Some((151_288_809_941_952_652, 8))
        );
        assert_eq!(decode_varint(&[]), None);
        assert_eq!(decode_varint(&[0x40]), None);
        assert_eq!(decode_varint(&[0x80, 0x00, 0x00]), None);
        assert_eq!(decode_varint(&[0xc0, 0x00, 0x00, 0x00]), None);
    }

    #[test]
    fn decrypts_v1_rfc9001_dcid_and_v2_initial_packets_with_all_pn_lengths() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let hs = build_client_hello("www.example.co.uk", 0, false);

        // Compute reference TLS JA4 so we assert exact 't' -> 'q' conversion.
        let mut tls_rec = vec![0x16, 0x03, 0x01];
        tls_rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls_rec.extend_from_slice(&hs);
        let mut expected_ja4 = [0u8; 36];
        let TlsParseStatus::Complete(_) = parse_tls_client_hello(&tls_rec, &mut expected_ja4)
        else {
            panic!("expected Complete TLS");
        };
        expected_ja4[0] = b'q';

        // Include PADDING, PING, ACK (0x02), ECN-ACK (0x03), and CRYPTO (0x06).
        let mut frames = vec![0x00, 0x01, 0x02, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00];
        frames.extend_from_slice(&[0x03, 0x02, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03]);
        frames.extend_from_slice(&crypto_frame(0, &hs));

        for (version, pn_len, pn) in [
            (QUIC_VERSION_1, 4, 2u64),
            (QUIC_VERSION_1, 1, 0u64),
            (QUIC_VERSION_1, 2, 1u64),
            (QUIC_VERSION_1, 3, 5u64),
            (QUIC_VERSION_2, 2, 7u64),
        ] {
            let pkt = seal_initial_packet(version, &dcid, &[], &[], pn, pn_len, &frames, true);
            assert_eq!(pkt.len(), 1200);
            let mut reasm = QuicCryptoReasm::new();
            let mut scratch = TlsScratch::new();
            let mut ja4 = [0u8; 36];
            let QuicInitialOutcome::Complete(facts) =
                reasm.process_initial(&pkt, &mut ja4, &mut scratch)
            else {
                panic!("expected Complete for version={version:#x}, pn_len={pn_len}");
            };
            assert_eq!(facts.version, version);
            assert_eq!(facts.tls_version, 0x0304);
            assert_eq!(facts.sni, Some("www.example.co.uk"));
            assert_eq!(facts.etld1, Some("example.co.uk"));
            assert!(facts.has_sni);
            assert!(!facts.has_ech);
            assert_eq!(facts.alpn, Some("h3"));
            assert_eq!(facts.ja4, expected_ja4);
            assert_eq!(ja4, expected_ja4);
            assert!(
                core::str::from_utf8(&ja4)
                    .unwrap()
                    .starts_with("q13d0304h3_")
            );
        }

        // Tampering a ciphertext byte yields DecryptFailed and leaves ja4_out untouched.
        let mut bad = seal_initial_packet(QUIC_VERSION_1, &dcid, &[], &[], 2, 4, &frames, true);
        bad[800] ^= 0x01;
        let mut reasm = QuicCryptoReasm::new();
        let mut scratch = TlsScratch::new();
        let sentinel = [b'Z'; 36];
        let mut ja4 = sentinel;
        assert_eq!(
            reasm.process_initial(&bad, &mut ja4, &mut scratch),
            QuicInitialOutcome::DecryptFailed
        );
        assert_eq!(ja4, sentinel);
    }

    #[test]
    fn reassembles_oversized_pq_client_hello_across_two_initial_packets_out_of_order() {
        let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];
        let hs = build_client_hello("pq.example.com", 1800, true);
        assert!(hs.len() > 1800);

        let split = 980usize;
        let pkt1 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid,
            &[1, 2, 3, 4],
            &[],
            0,
            2,
            &crypto_frame(0, &hs[..split]),
            true,
        );
        let pkt2 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid,
            &[1, 2, 3, 4],
            &[],
            1,
            2,
            &crypto_frame(split, &hs[split..]),
            true,
        );

        let mut reasm = QuicCryptoReasm::new();
        let mut scratch = TlsScratch::new();
        let mut ja4 = [0u8; 36];

        // Out-of-order: second fragment arrives first -> NeedMore.
        assert_eq!(
            reasm.process_initial(&pkt2, &mut ja4, &mut scratch),
            QuicInitialOutcome::NeedMore
        );
        assert_eq!(reasm.contiguous_len(), 0);

        // First fragment arrives second -> Complete with exact facts and q13d JA4.
        let QuicInitialOutcome::Complete(facts) =
            reasm.process_initial(&pkt1, &mut ja4, &mut scratch)
        else {
            panic!("expected Complete after receiving both out-of-order PQ Initial packets");
        };
        assert_eq!(facts.sni, Some("pq.example.com"));
        assert_eq!(facts.etld1, Some("example.com"));
        assert_eq!(facts.alpn, Some("h3"));
        assert!(facts.has_ech);
        assert!(
            core::str::from_utf8(&ja4)
                .unwrap()
                .starts_with("q13d0306h3_")
        );
        assert_eq!(reasm.packet_count(), 2);
        let first_ja4 = facts.ja4;

        // Coalesced datagram carrying both fragments in one UDP payload also succeeds.
        let mut coalesced = pkt1;
        coalesced.extend_from_slice(&pkt2);
        reasm.reset();
        let QuicInitialOutcome::Complete(cfacts) =
            reasm.process_initial(&coalesced, &mut ja4, &mut scratch)
        else {
            panic!("expected Complete for coalesced Initial packets");
        };
        assert_eq!(cfacts.ja4, first_ja4);
    }

    #[test]
    fn detects_conflicting_crypto_overlap_and_allows_identical_retransmit() {
        let mut reasm = QuicCryptoReasm::new();
        assert_eq!(reasm.push_crypto(0, b"hello world"), Ok(11));
        // Identical overlapping retransmission is allowed.
        assert_eq!(reasm.push_crypto(6, b"world!"), Ok(12));
        // Conflicting byte at offset 10 triggers OverlapDetected and latches.
        assert_eq!(
            reasm.push_crypto(8, b"rlX!"),
            Err(QuicError::OverlapDetected)
        );
        assert!(reasm.has_overlap());
        assert_eq!(
            reasm.push_crypto(20, b"more"),
            Err(QuicError::OverlapDetected)
        );

        // End-to-end encrypted conflicting overlap across two Initial packets.
        let dcid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let hs = build_client_hello("evil.example.com", 0, false);
        let mut tampered_hs = hs.clone();
        tampered_hs[20] ^= 0xff;
        let pkt1 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid,
            &[],
            &[],
            0,
            2,
            &crypto_frame(0, &hs[..100]),
            true,
        );
        let pkt2 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid,
            &[],
            &[],
            1,
            2,
            &crypto_frame(10, &tampered_hs[10..100]),
            true,
        );
        reasm.reset();
        let mut scratch = TlsScratch::new();
        let mut ja4 = [0u8; 36];
        assert_eq!(
            reasm.process_initial(&pkt1, &mut ja4, &mut scratch),
            QuicInitialOutcome::NeedMore
        );
        assert_eq!(
            reasm.process_initial(&pkt2, &mut ja4, &mut scratch),
            QuicInitialOutcome::OverlapDetected
        );
    }

    #[test]
    fn enforces_packet_and_buffer_limits_and_rejects_malformed_frames() {
        let mut reasm = QuicCryptoReasm::new();
        assert_eq!(
            reasm.push_crypto(MAX_QUIC_CRYPTO_BYTES - 2, b"abcd"),
            Err(QuicError::Truncated)
        );
        assert!(reasm.is_truncated());

        // 5th Initial packet must return Truncated.
        let dcid = [0x10; 8];
        let pkt = seal_initial_packet(QUIC_VERSION_1, &dcid, &[], &[], 0, 1, &[0x01], true);
        reasm.reset();
        let mut scratch = TlsScratch::new();
        let mut ja4 = [0u8; 36];
        for _ in 0..MAX_QUIC_INITIAL_PACKETS {
            assert_eq!(
                reasm.process_initial(&pkt, &mut ja4, &mut scratch),
                QuicInitialOutcome::NeedMore
            );
        }
        assert_eq!(
            reasm.process_initial(&pkt, &mut ja4, &mut scratch),
            QuicInitialOutcome::Truncated
        );

        // Malformed ACK with absurd range count must fail cleanly without looping.
        let mut bad_ack = vec![0x02, 0x00, 0x00];
        encode_varint(100_000, &mut bad_ack);
        bad_ack.push(0x00);
        let bad_ack_pkt =
            seal_initial_packet(QUIC_VERSION_1, &dcid, &[], &[], 0, 1, &bad_ack, true);
        reasm.reset();
        assert_eq!(
            reasm.process_initial(&bad_ack_pkt, &mut ja4, &mut scratch),
            QuicInitialOutcome::DecryptFailed
        );

        // Malformed CRYPTO frame claiming 2048 bytes beyond the 1200B padded payload.
        let bad_crypto = [0x06, 0x00, 0x48, 0x00];
        let bad_crypto_pkt =
            seal_initial_packet(QUIC_VERSION_1, &dcid, &[], &[], 0, 1, &bad_crypto, true);
        reasm.reset();
        assert_eq!(
            reasm.process_initial(&bad_crypto_pkt, &mut ja4, &mut scratch),
            QuicInitialOutcome::DecryptFailed
        );

        // Unknown frame type inside Initial payload must be rejected cleanly.
        let bad_frame_pkt =
            seal_initial_packet(QUIC_VERSION_1, &dcid, &[], &[], 0, 1, &[0x1e], true);
        reasm.reset();
        assert_eq!(
            reasm.process_initial(&bad_frame_pkt, &mut ja4, &mut scratch),
            QuicInitialOutcome::DecryptFailed
        );

        // Non-empty Retry token is properly accounted for in header parsing and AAD.
        let hs = build_client_hello("retry.example.com", 0, false);
        let token = [0x7eu8; 32];
        let retry_pkt = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid,
            &[0x01, 0x02],
            &token,
            3,
            2,
            &crypto_frame(0, &hs),
            true,
        );
        reasm.reset();
        let QuicInitialOutcome::Complete(rfacts) =
            reasm.process_initial(&retry_pkt, &mut ja4, &mut scratch)
        else {
            panic!("expected Complete for Initial packet carrying Retry token");
        };
        assert_eq!(rfacts.sni, Some("retry.example.com"));
        assert_eq!(rfacts.etld1, Some("example.com"));
    }

    #[test]
    fn short_header_and_long_header_prefix_validation() {
        // Short header requires form=0, fixed=1 (0x40..=0x7f) and >= 21 bytes.
        let mut short_ok = vec![0x40u8; MIN_QUIC_SHORT_HEADER_BYTES];
        short_ok[0] = 0x5f;
        assert!(is_quic_short_header(&short_ok));
        assert!(!is_quic_short_header(
            &short_ok[..MIN_QUIC_SHORT_HEADER_BYTES - 1]
        ));

        let mut bad_fixed = vec![0x00u8; MIN_QUIC_SHORT_HEADER_BYTES];
        assert!(!is_quic_short_header(&bad_fixed));
        bad_fixed[0] = 0xc0; // long header form=1
        assert!(!is_quic_short_header(&bad_fixed));

        // Long header v1 Initial with DCID and SCID.
        let mut pkt = vec![0xc0];
        pkt.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
        pkt.push(4);
        pkt.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        pkt.push(6);
        pkt.extend_from_slice(&[1, 2, 3, 4, 5, 6]);
        pkt.extend_from_slice(&[0x00, 0x00]); // trailing bytes ignored
        let hdr = parse_quic_long_header(&pkt).expect("v1 Initial header");
        assert_eq!(hdr.kind, QuicPacketKind::Initial);
        assert_eq!(hdr.version, QUIC_VERSION_1);
        assert_eq!(hdr.dcid, &[0xaa, 0xbb, 0xcc, 0xdd]);
        assert_eq!(hdr.scid, &[1, 2, 3, 4, 5, 6]);

        // v2 Handshake (type=3).
        let mut v2_hs = vec![0xf0];
        v2_hs.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
        v2_hs.push(0);
        v2_hs.push(8);
        v2_hs.extend_from_slice(&[0x11; 8]);
        let hs = parse_quic_long_header(&v2_hs).expect("v2 Handshake header");
        assert_eq!(hs.kind, QuicPacketKind::Handshake);
        assert_eq!(hs.version, QUIC_VERSION_2);
        assert_eq!(hs.dcid, []);
        assert_eq!(hs.scid, &[0x11; 8]);

        // v1 Retry (type=3) and ZeroRtt (type=1) parse cleanly.
        let mut v1_retry = vec![0xf0];
        v1_retry.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
        v1_retry.extend_from_slice(&[0, 0]);
        assert_eq!(
            parse_quic_long_header(&v1_retry).expect("v1 Retry").kind,
            QuicPacketKind::Retry
        );
        let mut v1_0rtt = vec![0xd0];
        v1_0rtt.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
        v1_0rtt.extend_from_slice(&[0, 0]);
        assert_eq!(
            parse_quic_long_header(&v1_0rtt).expect("v1 0-RTT").kind,
            QuicPacketKind::ZeroRtt
        );

        // Negative cases: unknown version, version negotiation (0), CID len > 20, truncated.
        let mut unknown_ver = vec![0xc0, 0xde, 0xad, 0xbe, 0xef, 0, 0];
        assert_eq!(parse_quic_long_header(&unknown_ver), None);
        unknown_ver[1..5].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(parse_quic_long_header(&unknown_ver), None);

        let mut dcid_too_long = vec![0xc0];
        dcid_too_long.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
        dcid_too_long.push(21);
        dcid_too_long.extend_from_slice(&[0; 22]);
        assert_eq!(parse_quic_long_header(&dcid_too_long), None);

        let mut scid_too_long = vec![0xc0];
        scid_too_long.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
        scid_too_long.push(0);
        scid_too_long.push(21);
        scid_too_long.extend_from_slice(&[0; 21]);
        assert_eq!(parse_quic_long_header(&scid_too_long), None);

        assert_eq!(parse_quic_long_header(&pkt[..pkt.len() - 3]), None);
        assert_eq!(parse_quic_long_header(&short_ok), None);
        assert_eq!(parse_quic_long_header(&[]), None);
    }

    #[test]
    fn retry_dcid_change_resets_crypto_only_after_authentication_and_at_most_once() {
        let dcid1 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let dcid2 = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];
        let hs1 = build_client_hello("first.example.com", 1600, false);
        let hs2 = build_client_hello("retry-ok.example.com", 1600, false);
        let split = 900usize;

        let frag1_d1 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid1,
            &[1, 2, 3, 4],
            &[],
            0,
            2,
            &crypto_frame(0, &hs1[..split]),
            true,
        );
        let frag2_d1 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid1,
            &[1, 2, 3, 4],
            &[],
            1,
            2,
            &crypto_frame(split, &hs1[split..]),
            true,
        );
        let mut forged_d2 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid2,
            &[1, 2, 3, 4],
            &[0x99; 8],
            0,
            2,
            &crypto_frame(0, &hs2[..split]),
            true,
        );
        forged_d2[700] ^= 0xff;

        let mut reasm = QuicCryptoReasm::new();
        let mut scratch = TlsScratch::new();
        let mut ja4 = [0u8; 36];

        // Negative (anti-spoof): forged Initial with a new DCID must NOT wipe buffered state.
        assert_eq!(
            reasm.process_initial(&frag1_d1, &mut ja4, &mut scratch),
            QuicInitialOutcome::NeedMore
        );
        assert_eq!(
            reasm.process_initial(&forged_d2, &mut ja4, &mut scratch),
            QuicInitialOutcome::DecryptFailed
        );
        let QuicInitialOutcome::Complete(orig_facts) =
            reasm.process_initial(&frag2_d1, &mut ja4, &mut scratch)
        else {
            panic!("expected original DCID1 handshake to survive forged DCID2 packet");
        };
        assert_eq!(orig_facts.sni, Some("first.example.com"));

        // Positive: authenticated DCID1 -> DCID2 Retry resets CRYPTO cleanly with no overlap error.
        let frag1_d2 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid2,
            &[1, 2, 3, 4],
            &[0x77; 16],
            0,
            2,
            &crypto_frame(0, &hs2[..split]),
            true,
        );
        let frag2_d2 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid2,
            &[1, 2, 3, 4],
            &[0x77; 16],
            1,
            2,
            &crypto_frame(split, &hs2[split..]),
            true,
        );
        reasm.reset();
        assert_eq!(
            reasm.process_initial(&frag1_d1, &mut ja4, &mut scratch),
            QuicInitialOutcome::NeedMore
        );
        assert_eq!(
            reasm.process_initial(&frag1_d2, &mut ja4, &mut scratch),
            QuicInitialOutcome::NeedMore
        );
        assert!(!reasm.has_overlap());
        assert_eq!(reasm.packet_count(), 1);
        let QuicInitialOutcome::Complete(retry_facts) =
            reasm.process_initial(&frag2_d2, &mut ja4, &mut scratch)
        else {
            panic!("expected Complete after authenticated Retry DCID2 ClientHello");
        };
        assert_eq!(retry_facts.sni, Some("retry-ok.example.com"));
        assert!(core::str::from_utf8(&ja4).unwrap().starts_with('q'));
    }

    #[test]
    fn retry_dcid_change_rejects_second_dcid_change() {
        let dcid1 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let dcid2 = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];
        let dcid3 = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
        let hs = build_client_hello("retry-cap.example.com", 1600, false);
        let split = 900usize;
        let frag1_d1 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid1,
            &[1, 2, 3, 4],
            &[],
            0,
            2,
            &crypto_frame(0, &hs[..split]),
            true,
        );
        let frag1_d2 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid2,
            &[1, 2, 3, 4],
            &[0x77; 16],
            0,
            2,
            &crypto_frame(0, &hs[..split]),
            true,
        );
        let frag1_d3 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid3,
            &[1, 2, 3, 4],
            &[0x55; 8],
            0,
            2,
            &crypto_frame(0, &hs[..split]),
            true,
        );
        let mut reasm = QuicCryptoReasm::new();
        let mut scratch = TlsScratch::new();
        let mut ja4 = [0u8; 36];
        assert_eq!(
            reasm.process_initial(&frag1_d1, &mut ja4, &mut scratch),
            QuicInitialOutcome::NeedMore
        );
        assert_eq!(
            reasm.process_initial(&frag1_d2, &mut ja4, &mut scratch),
            QuicInitialOutcome::NeedMore
        );
        assert_eq!(
            reasm.process_initial(&frag1_d3, &mut ja4, &mut scratch),
            QuicInitialOutcome::DecryptFailed
        );
    }

    #[test]
    fn push_crypto_reports_overlap_before_truncated() {
        let mut reasm = QuicCryptoReasm::new();
        assert_eq!(reasm.push_crypto(MAX_QUIC_CRYPTO_BYTES - 4, b"abcd"), Ok(0));
        // Conflicting byte inside MAX_QUIC_CRYPTO_BYTES padded past the limit must still surface OverlapDetected.
        assert_eq!(
            reasm.push_crypto(MAX_QUIC_CRYPTO_BYTES - 4, b"abXdYYYY"),
            Err(QuicError::OverlapDetected)
        );
        assert!(reasm.has_overlap());
        assert!(!reasm.is_truncated());

        // Non-conflicting oversized write still reports Truncated.
        reasm.reset();
        assert_eq!(reasm.push_crypto(MAX_QUIC_CRYPTO_BYTES - 4, b"abcd"), Ok(0));
        assert_eq!(
            reasm.push_crypto(MAX_QUIC_CRYPTO_BYTES - 4, b"abcdYYYY"),
            Err(QuicError::Truncated)
        );
        assert!(reasm.is_truncated());
        assert!(!reasm.has_overlap());
    }

    #[test]
    fn coalesced_partial_initial_plus_zero_rtt_returns_zero_rtt() {
        let dcid = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];
        let hs = build_client_hello("coalesced.example.com", 1600, false);
        let split = 900usize;
        let partial_initial = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid,
            &[1, 2, 3, 4],
            &[],
            0,
            2,
            &crypto_frame(0, &hs[..split]),
            true,
        );
        let mut coalesced = partial_initial;
        coalesced.extend_from_slice(&[0xd0, 0x00, 0x00, 0x00, 0x01, 0x00]);

        let mut reasm = QuicCryptoReasm::new();
        let mut scratch = TlsScratch::new();
        let mut ja4 = [0u8; 36];
        assert_eq!(
            reasm.process_initial(&coalesced, &mut ja4, &mut scratch),
            QuicInitialOutcome::ZeroRtt
        );

        // Complete Initial coalesced with 0-RTT still yields Complete.
        let complete_hs = build_client_hello("done.example.com", 0, false);
        let mut complete_coalesced = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid,
            &[],
            &[],
            0,
            2,
            &crypto_frame(0, &complete_hs),
            true,
        );
        complete_coalesced.extend_from_slice(&[0xd0, 0x00, 0x00, 0x00, 0x01, 0x00]);
        reasm.reset();
        let QuicInitialOutcome::Complete(facts) =
            reasm.process_initial(&complete_coalesced, &mut ja4, &mut scratch)
        else {
            panic!("expected Complete when Initial already holds full ClientHello");
        };
        assert_eq!(facts.sni, Some("done.example.com"));
    }

    #[test]
    fn accepts_connection_close_frame_and_rejects_truncated_close() {
        let dcid = [0x33; 8];
        // CONNECTION_CLOSE (0x1c): error_code=0x0a (2-byte varint), frame_type=0x06, reason="nope"
        let close_frame = [0x1c, 0x40, 0x0a, 0x06, 0x04, b'n', b'o', b'p', b'e'];
        let pkt = seal_initial_packet(QUIC_VERSION_1, &dcid, &[], &[], 0, 1, &close_frame, true);
        let mut reasm = QuicCryptoReasm::new();
        let mut scratch = TlsScratch::new();
        let mut ja4 = [0u8; 36];
        assert_eq!(
            reasm.process_initial(&pkt, &mut ja4, &mut scratch),
            QuicInitialOutcome::NeedMore
        );

        // Truncated reason phrase (unpadded) must still return DecryptFailed.
        let bad_close = [0x1c, 0x01, 0x06, 0x32, b'x', b'y'];
        let bad_pkt = seal_initial_packet(QUIC_VERSION_1, &dcid, &[], &[], 1, 1, &bad_close, false);
        reasm.reset();
        assert_eq!(
            reasm.process_initial(&bad_pkt, &mut ja4, &mut scratch),
            QuicInitialOutcome::DecryptFailed
        );
    }

    #[test]
    fn malformed_trailing_frame_with_changed_dcid_preserves_state_and_retry_budget() {
        let dcid1 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let dcid2 = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];
        let hs1 = build_client_hello("orig.example.com", 1600, false);
        let hs2 = build_client_hello("retry-valid.example.com", 1600, false);
        let split = 900usize;

        let frag1_d1 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid1,
            &[1, 2, 3, 4],
            &[],
            0,
            2,
            &crypto_frame(0, &hs1[..split]),
            true,
        );
        let frag2_d1 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid1,
            &[1, 2, 3, 4],
            &[],
            1,
            2,
            &crypto_frame(split, &hs1[split..]),
            true,
        );
        let mut bad_retry_frames = crypto_frame(0, &hs2[..100]);
        bad_retry_frames.push(0x1e); // malformed/unknown trailing frame
        let bad_retry_d2 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid2,
            &[1, 2, 3, 4],
            &[0x77; 8],
            0,
            2,
            &bad_retry_frames,
            true,
        );
        let frag1_d2 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid2,
            &[1, 2, 3, 4],
            &[0x77; 8],
            0,
            2,
            &crypto_frame(0, &hs2[..split]),
            true,
        );
        let frag2_d2 = seal_initial_packet(
            QUIC_VERSION_1,
            &dcid2,
            &[1, 2, 3, 4],
            &[0x77; 8],
            1,
            2,
            &crypto_frame(split, &hs2[split..]),
            true,
        );

        let mut reasm = QuicCryptoReasm::new();
        let mut scratch = TlsScratch::new();
        let mut ja4 = [0u8; 36];

        // Case 1: malformed DCID2 packet leaves DCID1 in-progress handshake intact.
        assert_eq!(
            reasm.process_initial(&frag1_d1, &mut ja4, &mut scratch),
            QuicInitialOutcome::NeedMore
        );
        assert_eq!(
            reasm.process_initial(&bad_retry_d2, &mut ja4, &mut scratch),
            QuicInitialOutcome::DecryptFailed
        );
        assert_eq!(reasm.packet_count(), 1);
        let QuicInitialOutcome::Complete(orig) =
            reasm.process_initial(&frag2_d1, &mut ja4, &mut scratch)
        else {
            panic!("expected original DCID1 handshake to survive malformed DCID2 frame");
        };
        assert_eq!(orig.sni, Some("orig.example.com"));

        // Case 2: malformed DCID2 packet does NOT burn retry_reset_done.
        reasm.reset();
        assert_eq!(
            reasm.process_initial(&frag1_d1, &mut ja4, &mut scratch),
            QuicInitialOutcome::NeedMore
        );
        assert_eq!(
            reasm.process_initial(&bad_retry_d2, &mut ja4, &mut scratch),
            QuicInitialOutcome::DecryptFailed
        );
        assert_eq!(
            reasm.process_initial(&frag1_d2, &mut ja4, &mut scratch),
            QuicInitialOutcome::NeedMore
        );
        let QuicInitialOutcome::Complete(retried) =
            reasm.process_initial(&frag2_d2, &mut ja4, &mut scratch)
        else {
            panic!("expected valid Retry DCID2 to succeed after rejected malformed DCID2");
        };
        assert_eq!(retried.sni, Some("retry-valid.example.com"));
    }
}
