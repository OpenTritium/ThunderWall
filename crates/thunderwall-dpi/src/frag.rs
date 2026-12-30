//! Fixed-capacity IPv4/IPv6 fragment reassembler with strict overlap detection.
//!
//! Designed for the dedicated L1 fragment-reassembly worker:
//! - Zero heap allocation after construction
//! - Strict byte-level overlap detection (RFC 5722 / RFC 8200)
//! - Bounded in-flight datagrams and per-datagram byte cap
//! - Fail-closed expiry capped at [`DEFAULT_FRAG_TIMEOUT_MS`] (50 ms)

use core::fmt;

/// Default maximum number of concurrently active fragmented datagrams.
pub const DEFAULT_MAX_DATAGRAMS: usize = 64;
/// Default maximum reassembled datagram size in bytes.
pub const DEFAULT_MAX_DATAGRAM_BYTES: usize = 16_384;
/// Default maximum time a fragmented datagram may remain incomplete (milliseconds).
pub const DEFAULT_FRAG_TIMEOUT_MS: u64 = 50;

/// Maximum legal IPv4/IPv6 non-jumbogram payload length representable by 16-bit offset/length.
const MAX_IP_DATAGRAM_BYTES: usize = u16::MAX as usize;

/// Canonical lookup key identifying one fragmented IPv4 or IPv6 datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FragKey {
    /// Source address (IPv4 stored in `[0..4]` with `[4..16]` zeroed).
    pub src_ip: [u8; 16],
    /// Destination address (IPv4 stored in `[0..4]` with `[4..16]` zeroed).
    pub dst_ip: [u8; 16],
    /// IPv4 identification zero-extended to 32 bits, or full IPv6 32-bit fragment identification.
    pub ident: u32,
    /// Upper-layer IP protocol / next-header number.
    pub ip_proto: u8,
    /// IP version (`4` or `6`).
    pub ip_version: u8,
    /// Outer VLAN identifier (`0` when untagged).
    pub vlan_id: u16,
}

impl FragKey {
    /// Constructs a canonical IPv4 fragment key with zeroed upper address bytes.
    pub const fn ipv4(src: [u8; 4], dst: [u8; 4], ident: u16, ip_proto: u8, vlan_id: u16) -> Self {
        let mut src_ip = [0u8; 16];
        let mut dst_ip = [0u8; 16];
        src_ip[0] = src[0];
        src_ip[1] = src[1];
        src_ip[2] = src[2];
        src_ip[3] = src[3];
        dst_ip[0] = dst[0];
        dst_ip[1] = dst[1];
        dst_ip[2] = dst[2];
        dst_ip[3] = dst[3];
        Self {
            src_ip,
            dst_ip,
            ident: ident as u32,
            ip_proto,
            ip_version: 4,
            vlan_id,
        }
    }

    /// Constructs a canonical IPv6 fragment key preserving the full 32-bit identification.
    pub const fn ipv6(
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
        ident: u32,
        ip_proto: u8,
        vlan_id: u16,
    ) -> Self {
        Self {
            src_ip,
            dst_ip,
            ident,
            ip_proto,
            ip_version: 6,
            vlan_id,
        }
    }
}

/// Incoming IP fragment supplied to [`IpFragReasm::push`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragInput<'a> {
    /// Datagram reassembly key.
    pub key: FragKey,
    /// Byte offset of `payload` within the reassembled datagram (must be a multiple of 8).
    pub frag_offset_bytes: u16,
    /// `true` if additional fragments follow (`MF` / `M` flag).
    pub more_fragments: bool,
    /// Fragment payload bytes.
    pub payload: &'a [u8],
    /// Monotonic timestamp in milliseconds.
    pub now_ms: u64,
}

/// Rejection reasons returned by [`IpFragReasm::push`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragError {
    /// Fragment offset or non-terminal payload length was not 8-byte aligned.
    InvalidOffset,
    /// Fragment exceeded the configured `max_datagram_bytes` or `65_535` bytes.
    TooLarge,
    /// Conflicting byte overlap or inconsistent terminal datagram length detected.
    OverlapDetected,
    /// Fragment payload was empty or key metadata was invalid (e.g., bad IP version).
    Malformed,
    /// All datagram slots are currently occupied by live, unexpired entries.
    TableFull,
    /// Matching datagram slot exceeded the configured hold timeout and was dropped.
    TimedOut,
    /// Caller output buffer was too small; slot remains intact so the caller may retry.
    OutBufTooSmall,
}

impl fmt::Display for FragError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidOffset => {
                "IP fragment offset or non-terminal length is not 8-byte aligned"
            }
            Self::TooLarge => "IP fragment exceeds maximum reassembled datagram size",
            Self::OverlapDetected => "conflicting IP fragment overlap or total length detected",
            Self::Malformed => "malformed IP fragment metadata or empty payload",
            Self::TableFull => "IP fragment reassembly table is full",
            Self::TimedOut => "IP fragment reassembly timed out",
            Self::OutBufTooSmall => "output buffer is too small for reassembled IP datagram",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for FragError {}

/// Outcome of inserting a fragment into [`IpFragReasm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragStatus {
    /// Datagram completed; `len` bytes were written into `out[..len]` and the slot was freed.
    Complete {
        /// Key of the completed datagram.
        key: FragKey,
        /// Total reassembled payload length written into `out`.
        len: usize,
    },
    /// Fragment was buffered; additional fragments are still missing.
    Pending,
    /// Fragment (and possibly its datagram slot) was rejected.
    Rejected(FragError),
}

#[derive(Clone, Copy, Debug)]
struct SlotMeta {
    active: bool,
    key: FragKey,
    created_ms: u64,
    total_len: Option<usize>,
    present_bytes: usize,
    max_end: usize,
}

impl SlotMeta {
    const fn empty() -> Self {
        Self {
            active: false,
            key: FragKey {
                src_ip: [0u8; 16],
                dst_ip: [0u8; 16],
                ident: 0,
                ip_proto: 0,
                ip_version: 0,
                vlan_id: 0,
            },
            created_ms: 0,
            total_len: None,
            present_bytes: 0,
            max_end: 0,
        }
    }
}

/// Deterministic, fixed-capacity, zero-allocation-after-`new()` IPv4/IPv6 fragment reassembler.
pub struct IpFragReasm {
    slots: Box<[SlotMeta]>,
    buffers: Box<[u8]>,
    bitmaps: Box<[u64]>,
    max_datagram_bytes: usize,
    bitmap_words: usize,
    timeout_ms: u64,
    active_count: usize,
}

impl fmt::Debug for IpFragReasm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpFragReasm")
            .field("max_datagrams", &self.slots.len())
            .field("active_datagrams", &self.active_count)
            .field("max_datagram_bytes", &self.max_datagram_bytes)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

impl Default for IpFragReasm {
    fn default() -> Self {
        Self::new()
    }
}

impl IpFragReasm {
    /// Creates a reassembler with default capacity, byte cap, and 50 ms hold timeout.
    pub fn new() -> Self {
        Self::with_config(
            DEFAULT_MAX_DATAGRAMS,
            DEFAULT_MAX_DATAGRAM_BYTES,
            DEFAULT_FRAG_TIMEOUT_MS,
        )
    }

    /// Creates a reassembler with explicit capacity, per-datagram byte cap, and hold timeout.
    ///
    /// # Panics
    /// Panics if `max_datagrams == 0`, `max_datagram_bytes == 0`,
    /// `max_datagram_bytes > 65_535`, or total slab size overflows `usize`.
    pub fn with_config(max_datagrams: usize, max_datagram_bytes: usize, timeout_ms: u64) -> Self {
        assert!(max_datagrams > 0, "max_datagrams must be positive");
        assert!(
            max_datagram_bytes > 0 && max_datagram_bytes <= MAX_IP_DATAGRAM_BYTES,
            "max_datagram_bytes must be within 1..={MAX_IP_DATAGRAM_BYTES}"
        );

        let bitmap_words = max_datagram_bytes.div_ceil(64);
        let total_buf_bytes = max_datagrams
            .checked_mul(max_datagram_bytes)
            .expect("fragment buffer slab overflow");
        let total_bitmap_words = max_datagrams
            .checked_mul(bitmap_words)
            .expect("fragment bitmap slab overflow");

        Self {
            slots: vec![SlotMeta::empty(); max_datagrams].into_boxed_slice(),
            buffers: vec![0u8; total_buf_bytes].into_boxed_slice(),
            bitmaps: vec![0u64; total_bitmap_words].into_boxed_slice(),
            max_datagram_bytes,
            bitmap_words,
            timeout_ms,
            active_count: 0,
        }
    }

    /// Returns the number of currently active incomplete datagrams.
    #[inline]
    pub const fn active_datagrams(&self) -> usize {
        self.active_count
    }

    /// Returns the maximum number of concurrent incomplete datagrams.
    #[inline]
    pub fn max_datagrams(&self) -> usize {
        self.slots.len()
    }

    /// Returns the maximum reassembled datagram size in bytes.
    #[inline]
    pub const fn max_datagram_bytes(&self) -> usize {
        self.max_datagram_bytes
    }

    /// Returns the configured fragment hold timeout in milliseconds.
    #[inline]
    pub const fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    /// Reclaims all active datagram slots older than `timeout_ms` relative to `now_ms`.
    ///
    /// Returns the number of expired slots freed.
    pub fn reap_expired(&mut self, now_ms: u64) -> usize {
        let mut reaped = 0;
        for idx in 0..self.slots.len() {
            if self.slots[idx].active && self.is_expired(idx, now_ms) {
                self.free_slot(idx);
                reaped += 1;
            }
        }
        reaped
    }

    /// Inserts an incoming fragment and copies the completed datagram into `out` when ready.
    ///
    /// On [`FragError::OutBufTooSmall`], the completed slot is kept intact so the caller may
    /// retry with a larger output buffer before the hold timeout expires.
    pub fn push(&mut self, input: FragInput<'_>, out: &mut [u8]) -> FragStatus {
        let (offset, end) = match self.validate_input(input) {
            Ok(bounds) => bounds,
            Err(err) => return FragStatus::Rejected(err),
        };

        let (matched_idx, first_free_idx, key_timed_out) =
            self.reap_and_locate(input.key, input.now_ms);
        if key_timed_out {
            return FragStatus::Rejected(FragError::TimedOut);
        }

        // Atomic fragment (offset == 0, MF == false) with no existing slot bypasses table allocation.
        if matched_idx.is_none() && offset == 0 && !input.more_fragments {
            if out.len() < input.payload.len() {
                return FragStatus::Rejected(FragError::OutBufTooSmall);
            }
            out[..input.payload.len()].copy_from_slice(input.payload);
            return FragStatus::Complete {
                key: input.key,
                len: input.payload.len(),
            };
        }

        let slot_idx = if let Some(idx) = matched_idx {
            idx
        } else if let Some(idx) = first_free_idx {
            self.alloc_slot(idx, input.key, input.now_ms);
            idx
        } else {
            return FragStatus::Rejected(FragError::TableFull);
        };

        if let Err(err) = self.apply_fragment(slot_idx, offset, end, &input) {
            self.free_slot(slot_idx);
            return FragStatus::Rejected(err);
        }

        if let Some(total_len) = self.slots[slot_idx].total_len
            && self.slots[slot_idx].present_bytes == total_len
        {
            if out.len() < total_len {
                return FragStatus::Rejected(FragError::OutBufTooSmall);
            }
            let base_byte = slot_idx * self.max_datagram_bytes;
            out[..total_len].copy_from_slice(&self.buffers[base_byte..base_byte + total_len]);
            let key = self.slots[slot_idx].key;
            self.free_slot(slot_idx);
            return FragStatus::Complete {
                key,
                len: total_len,
            };
        }

        FragStatus::Pending
    }

    fn validate_input(&self, input: FragInput<'_>) -> Result<(usize, usize), FragError> {
        let valid_key = match input.key.ip_version {
            4 => {
                u16::try_from(input.key.ident).is_ok()
                    && input.key.src_ip[4..].iter().all(|&b| b == 0)
                    && input.key.dst_ip[4..].iter().all(|&b| b == 0)
            }
            6 => true,
            _ => false,
        };
        if !valid_key || input.payload.is_empty() {
            return Err(FragError::Malformed);
        }
        if !input.frag_offset_bytes.is_multiple_of(8)
            || (input.more_fragments && !input.payload.len().is_multiple_of(8))
        {
            return Err(FragError::InvalidOffset);
        }

        let offset = usize::from(input.frag_offset_bytes);
        let end = offset
            .checked_add(input.payload.len())
            .ok_or(FragError::TooLarge)?;
        if end > self.max_datagram_bytes || end > MAX_IP_DATAGRAM_BYTES {
            return Err(FragError::TooLarge);
        }
        Ok((offset, end))
    }

    fn reap_and_locate(
        &mut self,
        key: FragKey,
        now_ms: u64,
    ) -> (Option<usize>, Option<usize>, bool) {
        let mut matched_idx = None;
        let mut first_free_idx = None;
        let mut key_timed_out = false;

        for idx in 0..self.slots.len() {
            if self.slots[idx].active {
                if self.is_expired(idx, now_ms) {
                    if self.slots[idx].key == key {
                        key_timed_out = true;
                    }
                    self.free_slot(idx);
                    if first_free_idx.is_none() {
                        first_free_idx = Some(idx);
                    }
                } else if self.slots[idx].key == key {
                    matched_idx = Some(idx);
                }
            } else if first_free_idx.is_none() {
                first_free_idx = Some(idx);
            }
        }

        (matched_idx, first_free_idx, key_timed_out)
    }

    fn apply_fragment(
        &mut self,
        slot_idx: usize,
        offset: usize,
        end: usize,
        input: &FragInput<'_>,
    ) -> Result<(), FragError> {
        let slot = &self.slots[slot_idx];
        if let Some(existing_total) = slot.total_len
            && ((!input.more_fragments && end != existing_total) || end > existing_total)
        {
            return Err(FragError::OverlapDetected);
        }
        if !input.more_fragments && slot.max_end > end {
            return Err(FragError::OverlapDetected);
        }

        let base_byte = slot_idx * self.max_datagram_bytes;
        let base_word = slot_idx * self.bitmap_words;
        let mut newly_present = 0usize;

        for (i, &byte) in input.payload.iter().enumerate() {
            let pos = offset + i;
            let word_idx = base_word + (pos / 64);
            let bit = 1u64 << (pos % 64);
            if (self.bitmaps[word_idx] & bit) != 0 {
                if self.buffers[base_byte + pos] != byte {
                    return Err(FragError::OverlapDetected);
                }
            } else {
                self.buffers[base_byte + pos] = byte;
                self.bitmaps[word_idx] |= bit;
                newly_present += 1;
            }
        }

        let slot = &mut self.slots[slot_idx];
        slot.present_bytes += newly_present;
        if !input.more_fragments {
            slot.total_len = Some(end);
        }
        if end > slot.max_end {
            slot.max_end = end;
        }
        Ok(())
    }

    #[inline]
    fn is_expired(&self, idx: usize, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.slots[idx].created_ms) > self.timeout_ms
    }

    fn alloc_slot(&mut self, idx: usize, key: FragKey, now_ms: u64) {
        debug_assert!(!self.slots[idx].active);
        self.slots[idx] = SlotMeta {
            active: true,
            key,
            created_ms: now_ms,
            total_len: None,
            present_bytes: 0,
            max_end: 0,
        };
        self.active_count += 1;
    }

    fn free_slot(&mut self, idx: usize) {
        debug_assert!(self.slots[idx].active);
        self.slots[idx].active = false;
        self.slots[idx].total_len = None;
        self.slots[idx].present_bytes = 0;
        self.slots[idx].max_end = 0;
        let word_start = idx * self.bitmap_words;
        self.bitmaps[word_start..word_start + self.bitmap_words].fill(0);
        self.active_count -= 1;
    }
}
