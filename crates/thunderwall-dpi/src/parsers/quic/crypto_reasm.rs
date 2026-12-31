use core::fmt;

use crate::parsers::tls::{TlsParseStatus, TlsScratch, parse_client_hello_body};

use super::frames::{
    parse_crypto_frame_bounds, skip_ack_frame, skip_connection_close_frame, validate_initial_frames,
};
use super::header::{
    classify_quic_packet, decode_varint, decrypt_initial_packet, parse_initial_header,
};
use super::{
    BITMAP_WORDS, MAX_CID_LEN, MAX_INITIAL_PACKET_BYTES, MAX_QUIC_CRYPTO_BYTES,
    MAX_QUIC_INITIAL_PACKETS, QuicError, QuicFacts, QuicInitialKeys, QuicInitialOutcome,
    QuicPacketKind, TLS_HANDSHAKE_CLIENT_HELLO,
};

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
        let payload_buf = decrypt_initial_packet(packet, &header, &keys, &mut pkt_buf)?;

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

        match parse_client_hello_body(&self.buf[..total_hs_len], b'q', ja4_out, scratch) {
            TlsParseStatus::Complete(facts) => QuicInitialOutcome::Complete(QuicFacts {
                version: self.last_version,
                tls_version: facts.tls_version,
                sni: facts.sni,
                etld1: facts.etld1,
                has_sni: facts.has_sni,
                has_ech: facts.has_ech,
                alpn: facts.alpn,
                ja4: facts.ja4,
            }),
            TlsParseStatus::NeedMore => QuicInitialOutcome::NeedMore,
            TlsParseStatus::Truncated => QuicInitialOutcome::Truncated,
            TlsParseStatus::NotTls => QuicInitialOutcome::NotQuic,
        }
    }
}
