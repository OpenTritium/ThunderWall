//! Fixed-capacity IPv4/IPv6 fragment reassembler with strict overlap detection.
//!
//! Designed for the dedicated L1 fragment-reassembly worker:
//! - Zero heap allocation after construction
//! - Strict byte-level overlap detection (RFC 5722 / RFC 8200)
//! - Bounded in-flight datagrams and per-datagram byte cap
//! - Fail-closed expiry after a configurable timeout (50 ms by default)

use crate::presence;
use core::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};
use thunderwall_common::{
    IpProto, IpVersion,
    wire::{FRAG_UNIT, IPV6_HDR_LEN},
};

/// Maximum legal IPv4/IPv6 non-jumbogram payload length representable by 16-bit offset/length.
const MAX_IP_DATAGRAM_BYTES: usize = u16::MAX as usize;

/// Version-tagged IP source/destination addresses and fragment identification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FragAddrs {
    /// `IPv4` addresses and 16-bit identification field.
    V4 { src: Ipv4Addr, dst: Ipv4Addr, ident: u16, proto: IpProto },
    /// The `IPv6` Next Header can differ across fragments and is not part of the reassembly key.
    /// See [RFC 8200 §4.5](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5).
    V6 { src: Ipv6Addr, dst: Ipv6Addr, ident: u32 },
}

/// Canonical lookup key identifying one fragmented `IPv4` or `IPv6` datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FragKey {
    /// Version-tagged source/destination addresses and fragment identification.
    pub addrs: FragAddrs,
    /// Outer `VLAN` identifier (`0` when untagged).
    pub vlan_id: u16,
}

impl FragKey {
    /// Constructs a canonical `IPv4` fragment key.
    pub const fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, ident: u16, proto: IpProto, vlan_id: u16) -> Self {
        Self { addrs: FragAddrs::V4 { src, dst, ident, proto }, vlan_id }
    }

    /// Constructs a canonical `IPv6` fragment key preserving the full 32-bit identification.
    pub const fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, ident: u32, vlan_id: u16) -> Self {
        Self { addrs: FragAddrs::V6 { src, dst, ident }, vlan_id }
    }

    /// Returns the IP version (`4` or `6`).
    #[inline]
    pub const fn ip_version(&self) -> IpVersion {
        match self.addrs {
            FragAddrs::V4 { .. } => IpVersion::V4,
            FragAddrs::V6 { .. } => IpVersion::V6,
        }
    }
}

/// Per-fragment IPv6 headers retained from the offset-zero fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6FragHeaders<'a> {
    /// IPv6 base header and all extensions preceding the Fragment header.
    pub bytes: &'a [u8],
    /// Offset of the Next Header octet that points to the Fragment header.
    pub next_header_offset: usize,
    /// Next Header value from the removed Fragment header.
    pub next_header: IpProto,
}

impl Ipv6FragHeaders<'_> {
    fn write(&self, out: &mut [u8]) {
        out[..self.bytes.len()].copy_from_slice(self.bytes);
        out[self.next_header_offset] = self.next_header.raw();
    }
}

/// Incoming IP fragment supplied to [`IpFragReasm::push`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragInput<'a> {
    /// Datagram reassembly key.
    pub key: FragKey,
    /// Byte offset within the fragmentable part, excluding any retained headers.
    pub frag_offset_bytes: u16,
    /// Supply on the first IPv6 fragment to prepend its headers to the completed payload.
    pub ipv6_headers: Option<Ipv6FragHeaders<'a>>,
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
    /// Fragment payload was empty or the supplied IPv6 header metadata was invalid.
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
            Self::InvalidOffset => "IP fragment offset or non-terminal length is not 8-byte aligned",
            Self::TooLarge => "IP fragment exceeds maximum reassembled datagram size",
            Self::OverlapDetected => "conflicting IP fragment overlap or total length detected",
            Self::Malformed => "invalid IP fragment payload or headers",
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
        /// Total bytes written, including any retained IPv6 headers.
        len: usize,
    },
    /// Fragment was buffered; additional fragments are still missing.
    Pending,
    /// Fragment (and possibly its datagram slot) was rejected.
    Rejected(FragError),
}

impl FragStatus {
    fn complete(key: FragKey, headers: usize, len: usize, out: &mut [u8]) -> Self {
        if headers != 0 {
            // The payload cap includes all retained extensions and excludes the fixed header.
            let payload_len = (len - IPV6_HDR_LEN) as u16;
            out[4..6].copy_from_slice(&payload_len.to_be_bytes());
        }
        Self::Complete { key, len }
    }
}

#[derive(Clone, Copy, Debug)]
struct ActiveFragSlot {
    key: FragKey,
    created_ms: u64,
    total_len: Option<usize>,
    present_bytes: usize,
    max_end: usize,
    header_len: usize,
}

/// Deterministic, fixed-capacity, zero-allocation-after-`new()` `IPv4`/`IPv6` fragment reassembler.
pub struct IpFragReasm {
    slots: Box<[Option<ActiveFragSlot>]>,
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
        Self::with_config(64, 16 * 1024, 50)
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

        let bitmap_words = presence::words_for(max_datagram_bytes);
        // The fragmentable part grows from the front. The first fragment's headers live at the back,
        // so out-of-order delivery never shifts already buffered data. Extensions count against the payload cap.
        let total_buf_bytes =
            max_datagrams.checked_mul(max_datagram_bytes + IPV6_HDR_LEN).expect("fragment buffer slab overflow");
        let total_bitmap_words = max_datagrams.checked_mul(bitmap_words).expect("fragment bitmap slab overflow");

        Self {
            slots: vec![None; max_datagrams].into_boxed_slice(),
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
        if self.active_count == 0 {
            return 0;
        }
        let mut reaped = 0;
        for idx in 0..self.slots.len() {
            let expired = self.slots[idx].as_ref().is_some_and(|slot| self.is_expired(slot, now_ms));
            if expired {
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
        let (offset, end) = match self.validate_input(&input) {
            Ok(bounds) => bounds,
            Err(err) => return FragStatus::Rejected(err),
        };

        let (matched_idx, first_free_idx, key_timed_out) = self.reap_and_locate(input.key, input.now_ms);
        let atomic_v6 = offset == 0 && !input.more_fragments && input.key.ip_version() == IpVersion::V6;
        if key_timed_out && !atomic_v6 {
            return FragStatus::Rejected(FragError::TimedOut);
        }

        // Atomic IPv6 fragments are independent of any in-flight datagram with the same ID (RFC 6946).
        if atomic_v6 || (matched_idx.is_none() && offset == 0 && !input.more_fragments) {
            let header_len = input.ipv6_headers.map_or(0, |h| h.bytes.len());
            let len = header_len + end;
            if out.len() < len {
                return FragStatus::Rejected(FragError::OutBufTooSmall);
            }
            if let Some(headers) = input.ipv6_headers {
                headers.write(out);
            }
            out[header_len..len].copy_from_slice(input.payload);
            return FragStatus::complete(input.key, header_len, len, out);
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

        if let Some(slot) = &self.slots[slot_idx]
            && let Some(total_len) = slot.total_len
            && slot.present_bytes == total_len
        {
            let len = slot.header_len + total_len;
            if out.len() < len {
                return FragStatus::Rejected(FragError::OutBufTooSmall);
            }
            let stride = self.max_datagram_bytes + IPV6_HDR_LEN;
            let base = slot_idx * stride;
            out[..slot.header_len].copy_from_slice(&self.buffers[base + stride - slot.header_len..base + stride]);
            out[slot.header_len..len].copy_from_slice(&self.buffers[base..base + total_len]);
            let status = FragStatus::complete(slot.key, slot.header_len, len, out);
            self.free_slot(slot_idx);
            return status;
        }

        FragStatus::Pending
    }

    fn validate_input(&self, input: &FragInput<'_>) -> Result<(usize, usize), FragError> {
        if input.payload.is_empty() {
            return Err(FragError::Malformed);
        }
        if !input.frag_offset_bytes.is_multiple_of(FRAG_UNIT)
            || (input.more_fragments && !input.payload.len().is_multiple_of(usize::from(FRAG_UNIT)))
        {
            return Err(FragError::InvalidOffset);
        }

        let offset = usize::from(input.frag_offset_bytes);
        let end = offset.checked_add(input.payload.len()).ok_or(FragError::TooLarge)?;
        if end > self.max_datagram_bytes {
            return Err(FragError::TooLarge);
        }
        if let Some(h) = input.ipv6_headers {
            if offset != 0
                || input.key.ip_version() != IpVersion::V6
                || h.bytes.len() < IPV6_HDR_LEN
                || (h.next_header_offset != 6 && h.next_header_offset < IPV6_HDR_LEN)
                || h.bytes.get(h.next_header_offset) != Some(&IpProto::FRAGMENT.raw())
            {
                return Err(FragError::Malformed);
            }
            if h.bytes.len() - IPV6_HDR_LEN > self.max_datagram_bytes - end {
                return Err(FragError::TooLarge);
            }
        }
        Ok((offset, end))
    }

    fn reap_and_locate(&mut self, key: FragKey, now_ms: u64) -> (Option<usize>, Option<usize>, bool) {
        let mut matched_idx = None;
        let mut first_free_idx = None;
        let mut key_timed_out = false;

        for idx in 0..self.slots.len() {
            if let Some(slot) = &self.slots[idx] {
                if self.is_expired(slot, now_ms) {
                    if slot.key == key {
                        key_timed_out = true;
                    }
                    self.free_slot(idx);
                    if first_free_idx.is_none() {
                        first_free_idx = Some(idx);
                    }
                } else if slot.key == key {
                    matched_idx = Some(idx);
                }
            } else if first_free_idx.is_none() {
                first_free_idx = Some(idx);
            }
        }

        (matched_idx, first_free_idx, key_timed_out)
    }

    fn apply_fragment(
        &mut self, slot_idx: usize, offset: usize, end: usize, input: &FragInput<'_>,
    ) -> Result<(), FragError> {
        let mut slot = self.slots[slot_idx].expect("apply_fragment called on active slot");
        if let Some(existing_total) = slot.total_len
            && ((!input.more_fragments && end != existing_total) || end > existing_total)
        {
            return Err(FragError::OverlapDetected);
        }
        if !input.more_fragments && slot.max_end > end {
            return Err(FragError::OverlapDetected);
        }

        let stride = self.max_datagram_bytes + IPV6_HDR_LEN;
        let base_byte = slot_idx * stride;
        if let Some(headers) = input.ipv6_headers {
            let len = headers.bytes.len();
            if len > stride - slot.max_end {
                return Err(FragError::TooLarge);
            }
            if slot.header_len == 0 {
                headers.write(&mut self.buffers[base_byte + stride - len..base_byte + stride]);
                slot.header_len = len;
            }
        }
        if end > stride - slot.header_len {
            return Err(FragError::TooLarge);
        }
        let base_word = slot_idx * self.bitmap_words;
        let words = &mut self.bitmaps[base_word..base_word + self.bitmap_words];
        let dst = &mut self.buffers[base_byte + offset..base_byte + end];
        // At or beyond the high-water mark the entire fragment is new, even if earlier gaps remain.
        let overlap = if offset >= slot.max_end {
            0
        } else {
            let len = end.min(slot.max_end) - offset;
            matching_overlap(words, offset, &dst[..len], &input.payload[..len])?
        };
        if overlap < input.payload.len() {
            presence::mark_range(words, offset, end);
            dst.copy_from_slice(input.payload);
            slot.present_bytes += input.payload.len() - overlap;
        }
        if !input.more_fragments {
            slot.total_len = Some(end);
        }
        if end > slot.max_end {
            slot.max_end = end;
        }
        self.slots[slot_idx] = Some(slot);
        Ok(())
    }

    #[inline]
    const fn is_expired(&self, slot: &ActiveFragSlot, now_ms: u64) -> bool {
        now_ms.saturating_sub(slot.created_ms) > self.timeout_ms
    }

    fn alloc_slot(&mut self, idx: usize, key: FragKey, now_ms: u64) {
        debug_assert!(self.slots[idx].is_none());
        self.slots[idx] = Some(ActiveFragSlot {
            key,
            created_ms: now_ms,
            total_len: None,
            present_bytes: 0,
            max_end: 0,
            header_len: 0,
        });
        self.active_count += 1;
    }

    fn free_slot(&mut self, idx: usize) {
        debug_assert!(self.slots[idx].is_some());
        self.slots[idx] = None;
        let word_start = idx * self.bitmap_words;
        self.bitmaps[word_start..word_start + self.bitmap_words].fill(0);
        self.active_count -= 1;
    }
}

/// Validate all covered spans before writing anything, and count bytes already present.
fn matching_overlap(words: &[u64], offset: usize, stored: &[u8], payload: &[u8]) -> Result<usize, FragError> {
    let end = offset + payload.len();
    let mut start = presence::first_present(words, offset, end);
    let mut overlap = 0;
    while start < end {
        let gap = presence::first_gap(words, start, end);
        let range = start - offset..gap - offset;
        if stored[range.clone()] != payload[range] {
            return Err(FragError::OverlapDetected);
        }
        overlap += gap - start;
        start = presence::first_present(words, gap, end);
    }
    Ok(overlap)
}
