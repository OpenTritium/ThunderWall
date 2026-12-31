use core::fmt;

use crate::presence;

use crate::parsers::tls::{
    Ja4Transport, TLS_HANDSHAKE_HEADER_LEN, TlsErrorStatus, TlsParseStatus, TlsScratch,
    client_hello_len, parse_client_hello_body,
};

use super::frames::{
    parse_crypto_frame_bounds, skip_ack_frame, skip_connection_close_frame, validate_initial_frames,
};
use super::header::{
    classify_quic_packet, decode_varint, decrypt_initial_packet, parse_initial_header,
};
use super::{
    MAX_INITIAL_PACKET_BYTES, QuicCid, QuicError, QuicFacts, QuicInitialKeys, QuicInitialOutcome,
    QuicLongKind, QuicPacketClass, QuicVersion,
};

const BITMAP_WORDS: usize = presence::words_for(QuicCryptoReasm::MAX_BYTES);

/// Fixed-capacity inline `CRYPTO` stream reassembler for QUIC Initial `ClientHello`s.
///
/// Tracks every written byte offset with a bitmap to detect conflicting overlapping bytes
/// (fail-closed) while accepting identical retransmissions idempotently.
#[derive(Clone)]
pub struct QuicCryptoReasm {
    buf: [u8; QuicCryptoReasm::MAX_BYTES],
    bitmap: [u64; BITMAP_WORDS],
    contiguous_len: usize,
    highest_end: usize,
    packet_count: u8,
    overlap_detected: bool,
    truncated: bool,
    last_version: Option<QuicVersion>,
    last_dcid: Option<QuicCid>,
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
    /// Fixed byte capacity for the per-flow `CRYPTO` stream.
    pub const MAX_BYTES: usize = 8 * 1024;
    /// Number of Initial packets accepted per flow.
    pub const MAX_PACKETS: u8 = 4;

    /// Creates an empty inline `CRYPTO` reassembler (zero heap allocation).
    pub const fn new() -> Self {
        Self {
            buf: [0; Self::MAX_BYTES],
            bitmap: [0; BITMAP_WORDS],
            contiguous_len: 0,
            highest_end: 0,
            packet_count: 0,
            overlap_detected: false,
            truncated: false,
            last_version: None,
            last_dcid: None,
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
        self.last_version = None;
        self.last_dcid = None;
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
    /// [`QuicError::Truncated`] if `offset + data.len()` exceeds [`Self::MAX_BYTES`].
    pub fn push_crypto(&mut self, offset: usize, data: &[u8]) -> Result<usize, QuicError> {
        if self.overlap_detected {
            return Err(QuicError::OverlapDetected);
        }
        if data.is_empty() {
            return Ok(self.contiguous_len);
        }
        // The common in-order path cannot overlap earlier bytes. A gap or a
        // retransmission still needs the full conflict check below.
        if offset == self.contiguous_len
            && offset == self.highest_end
            && data.len() <= Self::MAX_BYTES - offset
        {
            let end = offset + data.len();
            self.buf[offset..end].copy_from_slice(data);
            presence::mark_appended(&mut self.bitmap, offset, end);
            self.highest_end = end;
            self.contiguous_len = end;
            return Ok(end);
        }

        // First pass checks conflicts on the in-bounds prefix before rejecting oversized writes,
        // so padding past Self::MAX_BYTES cannot hide an overlap attack.
        let check_len = data.len().min(Self::MAX_BYTES.saturating_sub(offset));
        for (idx, &byte) in data[..check_len].iter().enumerate() {
            let pos = offset + idx;
            let (word, bit) = presence::location(pos);
            if (self.bitmap[word] & bit) != 0 && self.buf[pos] != byte {
                self.overlap_detected = true;
                return Err(QuicError::OverlapDetected);
            }
        }

        let Some(end) = offset.checked_add(data.len()) else {
            self.truncated = true;
            return Err(QuicError::Truncated);
        };
        if end > Self::MAX_BYTES {
            self.truncated = true;
            return Err(QuicError::Truncated);
        }

        for (idx, &byte) in data.iter().enumerate() {
            let pos = offset + idx;
            let (word, bit) = presence::location(pos);
            if (self.bitmap[word] & bit) == 0 {
                self.buf[pos] = byte;
                self.bitmap[word] |= bit;
            }
        }

        if end > self.highest_end {
            self.highest_end = end;
        }
        self.contiguous_len =
            presence::first_gap(&self.bitmap, self.contiguous_len, self.highest_end);
        Ok(self.contiguous_len)
    }

    /// Processes a UDP datagram that may hold one or more coalesced QUIC Initial packets.
    ///
    /// On [`QuicInitialOutcome::Complete`], [`QuicFacts::ja4`] carries the `q...` `JA4`
    /// fingerprint and string slices borrow from `scratch`.
    pub fn process_initial<'s>(
        &mut self,
        packet: &[u8],
        scratch: &'s mut TlsScratch,
    ) -> QuicInitialOutcome<'s> {
        match classify_quic_packet(packet) {
            QuicPacketClass::Long {
                kind: QuicLongKind::ZeroRtt,
                ..
            } => return QuicInitialOutcome::ZeroRtt,
            QuicPacketClass::Long {
                kind: QuicLongKind::Initial,
                ..
            } => {}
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
                QuicPacketClass::Long {
                    kind: QuicLongKind::Initial,
                    ..
                } => {}
                QuicPacketClass::Long {
                    kind: QuicLongKind::ZeroRtt,
                    ..
                } => {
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

        match self.try_parse_client_hello(scratch) {
            QuicInitialOutcome::NeedMore if saw_coalesced_zero_rtt => QuicInitialOutcome::ZeroRtt,
            outcome => outcome,
        }
    }

    fn process_single_initial<'a>(
        &mut self,
        packet: &[u8],
    ) -> Result<usize, QuicInitialOutcome<'a>> {
        if self.packet_count >= Self::MAX_PACKETS {
            self.truncated = true;
            return Err(QuicInitialOutcome::Truncated);
        }

        let header = parse_initial_header(packet)?;
        let keys = QuicInitialKeys::derive(header.version, header.dcid);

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
        if let Some(prev_dcid) = self.last_dcid
            && header.dcid != prev_dcid
        {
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
        self.last_dcid = Some(header.dcid);
        self.packet_count += 1;
        self.last_version = Some(header.version);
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
        scratch: &'s mut TlsScratch,
    ) -> QuicInitialOutcome<'s> {
        if self.contiguous_len < TLS_HANDSHAKE_HEADER_LEN {
            return QuicInitialOutcome::NeedMore;
        }
        let total_hs_len = match client_hello_len(&self.buf[..self.contiguous_len]) {
            Ok(len) if len <= Self::MAX_BYTES => len,
            Err(TlsErrorStatus::NeedMore) => return QuicInitialOutcome::NeedMore,
            Err(TlsErrorStatus::NotTls) => return QuicInitialOutcome::NotQuic,
            Ok(_) | Err(TlsErrorStatus::Truncated) => {
                self.truncated = true;
                return QuicInitialOutcome::Truncated;
            }
        };
        if self.contiguous_len < total_hs_len {
            return QuicInitialOutcome::NeedMore;
        }
        let Some(version) = self.last_version else {
            return QuicInitialOutcome::NotQuic;
        };

        match parse_client_hello_body(&self.buf[..total_hs_len], Ja4Transport::Quic, scratch) {
            TlsParseStatus::Complete(facts) => QuicInitialOutcome::Complete(QuicFacts {
                version,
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
