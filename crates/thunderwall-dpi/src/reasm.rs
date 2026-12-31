//! Fixed-capacity TCP reassembly slab with strict overlap detection (zero heap allocation on push).

use core::fmt;
use core::hash::BuildHasher;
use core::net::IpAddr;

use foldhash::fast::RandomState;

/// Fixed page size in bytes.
pub const PAGE_SIZE: usize = 1024;
/// Default maximum reassembly window per flow (32 KiB).
pub const DEFAULT_MAX_FLOW_BYTES: usize = 32_768;
/// Maximum number of pages assignable to a single flow (`32_768 / 1024 = 32`).
pub const MAX_PAGES_PER_FLOW: usize = DEFAULT_MAX_FLOW_BYTES / PAGE_SIZE;

const BITMAP_WORDS: usize = PAGE_SIZE / 64;
const NONE_PAGE: u32 = u32::MAX;

/// Errors returned by [`ReasmSlab`] when inserting a TCP segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReasmError {
    /// Overlapping byte range contained differing payload bytes (fail-closed evasion signal).
    OverlapDetected,
    /// Segment exceeded the configured per-flow reassembly cap.
    Truncated,
    /// Slab page pool could not satisfy the required new pages.
    PoolExhausted,
    /// Per-source page quota would be exceeded by the required new pages.
    SourceQuotaExceeded,
}

impl fmt::Display for ReasmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::OverlapDetected => "conflicting TCP segment overlap detected",
            Self::Truncated => "TCP reassembly window exceeded per-flow limit",
            Self::PoolExhausted => "TCP reassembly page pool exhausted",
            Self::SourceQuotaExceeded => "TCP reassembly per-source page quota exceeded",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for ReasmError {}

/// Per-flow TCP reassembly cursor and page map backed by [`ReasmSlab`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReasmStream {
    pages: [u32; MAX_PAGES_PER_FLOW],
    source: Option<IpAddr>,
    base_seq: u32,
    contiguous_len: u32,
    highest_end: u32,
    page_count: u16,
    initialized: bool,
    overlap_detected: bool,
    truncated: bool,
}

impl Default for ReasmStream {
    fn default() -> Self {
        Self::new()
    }
}

impl ReasmStream {
    /// Creates an empty stream whose `base_seq` is set by the first non-empty segment.
    pub const fn new() -> Self {
        Self {
            pages: [NONE_PAGE; MAX_PAGES_PER_FLOW],
            source: None,
            base_seq: 0,
            contiguous_len: 0,
            highest_end: 0,
            page_count: 0,
            initialized: false,
            overlap_detected: false,
            truncated: false,
        }
    }

    /// Creates an empty stream associated with `source` for per-source quota accounting.
    pub const fn for_source(source: IpAddr) -> Self {
        Self {
            source: Some(source),
            ..Self::new()
        }
    }

    /// Creates an empty stream anchored at an explicit initial sequence number.
    pub const fn with_base_seq(base_seq: u32) -> Self {
        let mut stream = Self::new();
        stream.base_seq = base_seq;
        stream.initialized = true;
        stream
    }

    /// Returns the number of contiguous bytes available starting at `base_seq`.
    #[inline]
    pub const fn contiguous_len(&self) -> usize {
        self.contiguous_len as usize
    }

    /// Returns the highest relative byte offset buffered so far.
    #[inline]
    pub const fn highest_end(&self) -> usize {
        self.highest_end as usize
    }

    /// Returns the number of slab pages currently owned by this stream.
    #[inline]
    pub const fn page_count(&self) -> usize {
        self.page_count as usize
    }

    /// Returns `true` if a conflicting byte overlap was previously observed on this stream.
    #[inline]
    pub const fn has_overlap(&self) -> bool {
        self.overlap_detected
    }

    /// Returns `true` if this stream previously exceeded the per-flow byte cap.
    #[inline]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Unattributed streams share one quota, separate from every IP address.
    #[inline]
    pub const fn source(&self) -> Option<IpAddr> {
        self.source
    }
}

#[derive(Clone, Copy)]
struct ReasmPage {
    present: [u64; BITMAP_WORDS],
    data: [u8; PAGE_SIZE],
}

impl ReasmPage {
    fn empty() -> Self {
        Self {
            present: [0u64; BITMAP_WORDS],
            data: [0u8; PAGE_SIZE],
        }
    }

    #[inline]
    fn is_present(&self, offset: usize) -> bool {
        let word = offset / 64;
        let bit = offset % 64;
        (self.present[word] & (1u64 << bit)) != 0
    }

    #[inline]
    fn set_byte(&mut self, offset: usize, value: u8) {
        let word = offset / 64;
        let bit = offset % 64;
        self.data[offset] = value;
        self.present[word] |= 1u64 << bit;
    }

    #[inline]
    fn clear_bitmap(&mut self) {
        self.present = [0u64; BITMAP_WORDS];
    }
}

#[derive(Clone, Copy, Default)]
struct SrcQuotaEntry {
    source: Option<IpAddr>,
    pages_used: u32,
}

impl SrcQuotaEntry {
    #[inline]
    const fn is_active(&self) -> bool {
        self.pages_used > 0
    }
}

/// Pre-allocated fixed-capacity page pool for bounded TCP stream reassembly.
pub struct ReasmSlab {
    pages: Box<[ReasmPage]>,
    free_list: Box<[u32]>,
    free_top: usize,
    max_flow_bytes: usize,
    max_pages_per_source: Option<usize>,
    src_quotas: Box<[SrcQuotaEntry]>,
    src_mask: usize,
    src_hasher: RandomState,
}

impl fmt::Debug for ReasmSlab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReasmSlab")
            .field("page_size", &PAGE_SIZE)
            .field("total_pages", &self.pages.len())
            .field("free_pages", &self.free_top)
            .field("max_flow_bytes", &self.max_flow_bytes)
            .field("max_pages_per_source", &self.max_pages_per_source)
            .finish_non_exhaustive()
    }
}

impl ReasmSlab {
    /// Creates a slab with `total_pages` × 1 KiB pages, 32 KiB per-flow cap, and no per-source quota.
    ///
    /// # Panics
    /// Panics if `total_pages > u32::MAX as usize`.
    pub fn new(total_pages: usize) -> Self {
        Self::with_limits(total_pages, DEFAULT_MAX_FLOW_BYTES, None)
    }

    /// Creates a slab with explicit per-flow byte cap and optional per-source page quota.
    ///
    /// # Panics
    /// Panics if `total_pages > u32::MAX as usize`, `max_flow_bytes == 0`, or
    /// `max_flow_bytes > DEFAULT_MAX_FLOW_BYTES`.
    pub fn with_limits(
        total_pages: usize,
        max_flow_bytes: usize,
        max_pages_per_source: Option<usize>,
    ) -> Self {
        assert!(
            u32::try_from(total_pages).is_ok(),
            "total_pages exceeds u32 index space"
        );
        assert!(
            max_flow_bytes > 0 && max_flow_bytes <= DEFAULT_MAX_FLOW_BYTES,
            "max_flow_bytes must be within 1..={DEFAULT_MAX_FLOW_BYTES}"
        );

        let pages: Box<[ReasmPage]> = (0..total_pages).map(|_| ReasmPage::empty()).collect();
        let free_list: Box<[u32]> = (0..total_pages).map(|idx| idx as u32).collect();
        let (src_quotas, src_mask) = if max_pages_per_source.is_some() && total_pages > 0 {
            let cap = total_pages
                .checked_mul(2)
                .and_then(usize::checked_next_power_of_two)
                .expect("source quota table overflow")
                .max(16);
            (
                vec![SrcQuotaEntry::default(); cap].into_boxed_slice(),
                cap - 1,
            )
        } else {
            (Vec::new().into_boxed_slice(), 0)
        };

        Self {
            pages,
            free_list,
            free_top: total_pages,
            max_flow_bytes,
            max_pages_per_source,
            src_quotas,
            src_mask,
            src_hasher: RandomState::default(),
        }
    }

    /// Returns the total number of pages in this pool.
    #[inline]
    pub fn total_pages(&self) -> usize {
        self.pages.len()
    }

    /// Returns the number of currently free pages in this pool.
    #[inline]
    pub const fn free_pages(&self) -> usize {
        self.free_top
    }

    /// Returns the per-flow byte cap enforced by this slab.
    #[inline]
    pub const fn max_flow_bytes(&self) -> usize {
        self.max_flow_bytes
    }

    /// Inserts TCP payload bytes at sequence number `seq` into `stream`.
    ///
    /// Identical retransmissions are deduplicated; any conflicting byte in an already-buffered
    /// range sets `stream.has_overlap()` and returns [`ReasmError::OverlapDetected`].
    /// On success, returns `stream.contiguous_len()`.
    ///
    /// # Errors
    /// Returns [`ReasmError`] on conflicting overlap, per-flow cap overflow, pool exhaustion,
    /// or per-source quota violation.
    pub fn push(
        &mut self,
        stream: &mut ReasmStream,
        seq: u32,
        data: &[u8],
    ) -> Result<usize, ReasmError> {
        if stream.overlap_detected {
            return Err(ReasmError::OverlapDetected);
        }
        if stream.truncated {
            return Err(ReasmError::Truncated);
        }
        if data.is_empty() {
            return Ok(stream.contiguous_len());
        }
        if !stream.initialized {
            stream.base_seq = seq;
            stream.initialized = true;
        }

        let rel_start = i128::from(seq.wrapping_sub(stream.base_seq).cast_signed());
        let data_len = i128::try_from(data.len()).unwrap_or(i128::MAX);
        let rel_end = rel_start + data_len;
        if rel_end <= 0 {
            return Ok(stream.contiguous_len());
        }

        let (start, slice) = if rel_start < 0 {
            let skip = usize::try_from(rel_start.unsigned_abs()).unwrap_or(data.len());
            (0usize, &data[skip..])
        } else {
            let Ok(offset) = usize::try_from(rel_start) else {
                stream.truncated = true;
                return Err(ReasmError::Truncated);
            };
            (offset, data)
        };

        let Some(end) = start.checked_add(slice.len()) else {
            stream.truncated = true;
            return Err(ReasmError::Truncated);
        };

        let check_end = end.min(self.max_flow_bytes);
        // Only an in-order append can skip both old-byte checks and hole detection.
        let append = start == stream.highest_end() && start == stream.contiguous_len();
        if !append
            && start < check_end
            && self.has_conflicting_overlap(stream, start, &slice[..check_end - start])
        {
            stream.overlap_detected = true;
            return Err(ReasmError::OverlapDetected);
        }

        if end > self.max_flow_bytes {
            stream.truncated = true;
            return Err(ReasmError::Truncated);
        }

        let first_page = start / PAGE_SIZE;
        let last_page = (end - 1) / PAGE_SIZE;
        let needed_pages = stream.pages[first_page..=last_page]
            .iter()
            .filter(|&&idx| idx == NONE_PAGE)
            .count();

        if needed_pages > self.free_top {
            return Err(ReasmError::PoolExhausted);
        }
        if needed_pages > 0 {
            // No allocations can fail after the free-list check. Check and
            // reserve quota using a single lookup before assigning pages.
            if let Some(limit) = self.max_pages_per_source {
                let idx = self.quota_slot(stream.source);
                let entry = &mut self.src_quotas[idx];
                if (entry.pages_used as usize).saturating_add(needed_pages) > limit {
                    return Err(ReasmError::SourceQuotaExceeded);
                }
                entry.source = stream.source;
                entry.pages_used += needed_pages as u32;
            }
            for slot in &mut stream.pages[first_page..=last_page] {
                if *slot == NONE_PAGE {
                    self.free_top -= 1;
                    *slot = self.free_list[self.free_top];
                    stream.page_count += 1;
                }
            }
        }

        if append {
            self.append_segment(stream, start, slice);
            stream.highest_end = end as u32;
            stream.contiguous_len = end as u32;
            return Ok(end);
        }
        self.write_segment(stream, start, slice);
        let new_highest = stream.highest_end().max(end);
        stream.highest_end = new_highest as u32;
        self.advance_contiguous(stream);
        Ok(stream.contiguous_len())
    }

    /// Copies up to `out.len()` contiguous bytes starting from `base_seq` into `out`.
    ///
    /// Returns the number of bytes copied.
    pub fn copy_contiguous(&self, stream: &ReasmStream, out: &mut [u8]) -> usize {
        let total = stream.contiguous_len().min(out.len());
        let mut copied = 0usize;
        while copied < total {
            let page_slot = copied / PAGE_SIZE;
            let page_off = copied % PAGE_SIZE;
            let chunk_len = (PAGE_SIZE - page_off).min(total - copied);
            let page_idx = stream.pages[page_slot] as usize;
            let page = &self.pages[page_idx];
            out[copied..copied + chunk_len]
                .copy_from_slice(&page.data[page_off..page_off + chunk_len]);
            copied += chunk_len;
        }
        total
    }

    /// Returns all pages owned by `stream` to the free list and resets `stream`.
    ///
    /// Calling `release` on an already-empty stream is a safe no-op.
    pub fn release(&mut self, stream: &mut ReasmStream) {
        let freed = u32::from(stream.page_count);
        for slot in &mut stream.pages {
            if *slot != NONE_PAGE {
                let page_idx = *slot as usize;
                self.pages[page_idx].clear_bitmap();
                self.free_list[self.free_top] = *slot;
                self.free_top += 1;
                *slot = NONE_PAGE;
            }
        }
        if freed > 0 && self.max_pages_per_source.is_some() {
            self.sub_source_pages(stream.source, freed);
        }
        *stream = ReasmStream {
            source: stream.source,
            ..ReasmStream::new()
        };
    }

    fn has_conflicting_overlap(&self, stream: &ReasmStream, start: usize, slice: &[u8]) -> bool {
        for (rel, &byte) in slice.iter().enumerate() {
            let pos = start + rel;
            let page_idx = stream.pages[pos / PAGE_SIZE];
            if page_idx == NONE_PAGE {
                continue;
            }
            let page = &self.pages[page_idx as usize];
            let page_off = pos % PAGE_SIZE;
            if page.is_present(page_off) && page.data[page_off] != byte {
                return true;
            }
        }
        false
    }

    fn append_segment(&mut self, stream: &ReasmStream, mut pos: usize, mut remaining: &[u8]) {
        // Precondition: [0, pos) is fully present and no bytes at or after pos exist.
        while !remaining.is_empty() {
            let page = &mut self.pages[stream.pages[pos / PAGE_SIZE] as usize];
            let off = pos % PAGE_SIZE;
            let n = remaining.len().min(PAGE_SIZE - off);
            let end = off + n;
            page.data[off..end].copy_from_slice(&remaining[..n]);
            page.present[off / 64..end / 64].fill(u64::MAX);
            if !end.is_multiple_of(64) {
                page.present[end / 64] = (1u64 << (end % 64)) - 1;
            }
            pos += n;
            remaining = &remaining[n..];
        }
    }

    fn write_segment(&mut self, stream: &ReasmStream, start: usize, slice: &[u8]) {
        for (rel, &byte) in slice.iter().enumerate() {
            let pos = start + rel;
            let page_idx = stream.pages[pos / PAGE_SIZE] as usize;
            let page = &mut self.pages[page_idx];
            let page_off = pos % PAGE_SIZE;
            if !page.is_present(page_off) {
                page.set_byte(page_off, byte);
            }
        }
    }

    fn advance_contiguous(&self, stream: &mut ReasmStream) {
        let mut pos = stream.contiguous_len();
        let limit = stream.highest_end();
        while pos < limit {
            let page_idx = stream.pages[pos / PAGE_SIZE];
            if page_idx == NONE_PAGE {
                break;
            }
            let page = &self.pages[page_idx as usize];
            let page_off = pos % PAGE_SIZE;
            let word_idx = page_off / 64;
            let bit_off = page_off % 64;
            let shifted = page.present[word_idx] >> bit_off;
            let avail_in_word = (!shifted).trailing_zeros() as usize;
            let max_in_word = (64 - bit_off).min(limit - pos);
            let step = avail_in_word.min(max_in_word);
            pos += step;
            if step < max_in_word {
                break;
            }
        }
        stream.contiguous_len = pos as u32;
    }

    #[inline]
    fn src_hash(&self, source: Option<IpAddr>) -> usize {
        #[expect(clippy::cast_possible_truncation)]
        let bucket = (self.src_hasher.hash_one(source) as usize) & self.src_mask;
        bucket
    }

    // At most one active source per allocated page and at least twice
    // as many slots as pages. A free slot is therefore always reachable.
    fn quota_slot(&self, source: Option<IpAddr>) -> usize {
        let mut idx = self.src_hash(source);
        loop {
            let entry = &self.src_quotas[idx];
            if !entry.is_active() || entry.source == source {
                return idx;
            }
            idx = (idx + 1) & self.src_mask;
        }
    }

    fn sub_source_pages(&mut self, source: Option<IpAddr>, delta: u32) {
        let idx = self.quota_slot(source);
        let entry = &mut self.src_quotas[idx];
        debug_assert!(entry.pages_used >= delta);
        entry.pages_used = entry.pages_used.saturating_sub(delta);
        if entry.pages_used == 0 {
            self.remove_source_quota_at(idx);
        }
    }

    fn remove_source_quota_at(&mut self, mut hole: usize) {
        let mask = self.src_mask;
        let mut next = (hole + 1) & mask;
        loop {
            let entry = self.src_quotas[next];
            if !entry.is_active() {
                self.src_quotas[hole] = SrcQuotaEntry::default();
                return;
            }
            let ideal = self.src_hash(entry.source);
            let dist_next = next.wrapping_sub(ideal) & mask;
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            if dist_hole < dist_next {
                self.src_quotas[hole] = entry;
                hole = next;
            }
            next = (next + 1) & mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: u32) -> IpAddr {
        IpAddr::V4(core::net::Ipv4Addr::from(value))
    }

    #[test]
    fn source_quota_compares_all_octets_and_the_address_family() {
        let mut slab = ReasmSlab::with_limits(8, DEFAULT_MAX_FLOW_BYTES, Some(1));
        let v4 = IpAddr::from([10, 0, 0, 65]);
        let mut bytes = [0u8; 16];
        bytes[..4].copy_from_slice(&[10, 0, 0, 65]);
        let mut first = ReasmStream::for_source(v4);
        let mut second = ReasmStream::for_source(IpAddr::from(bytes));
        let mut third = ReasmStream::for_source(v4);
        assert_eq!(slab.push(&mut first, 1, b"a"), Ok(1));
        assert_eq!(slab.push(&mut second, 1, b"b"), Ok(1));
        assert_eq!(
            slab.push(&mut third, 1, b"c"),
            Err(ReasmError::SourceQuotaExceeded)
        );
        slab.release(&mut first);
        assert_eq!(first.source(), Some(v4));
        assert_eq!(slab.push(&mut third, 1, b"c"), Ok(1));
    }

    #[test]
    fn in_order_and_out_of_order_merge() {
        let mut slab = ReasmSlab::new(64);
        let mut stream = ReasmStream::new();

        assert_eq!(slab.push(&mut stream, 100, b"HELLO ").unwrap(), 6);
        // Gap at [106..111]
        assert_eq!(slab.push(&mut stream, 111, b"WORLD").unwrap(), 6);
        // Fill gap bridging all three segments.
        assert_eq!(slab.push(&mut stream, 106, b"RUSTY").unwrap(), 16);

        let mut out = [0u8; 32];
        let n = slab.copy_contiguous(&stream, &mut out);
        assert_eq!(&out[..n], b"HELLO RUSTYWORLD");

        slab.release(&mut stream);
        assert_eq!(slab.free_pages(), 64);
        assert_eq!(stream.page_count(), 0);
        assert_eq!(stream.contiguous_len(), 0);
    }

    #[test]
    fn identical_retransmission_deduplicates_cleanly() {
        let mut slab = ReasmSlab::new(8);
        let mut stream = ReasmStream::new();

        assert_eq!(slab.push(&mut stream, 10, b"ABCDEF").unwrap(), 6);
        assert_eq!(slab.push(&mut stream, 12, b"CDEFGH").unwrap(), 8);
        assert_eq!(slab.push(&mut stream, 10, b"ABCDEFGH").unwrap(), 8);
        assert!(!stream.has_overlap());

        let mut out = [0u8; 16];
        let n = slab.copy_contiguous(&stream, &mut out);
        assert_eq!(&out[..n], b"ABCDEFGH");
    }

    #[test]
    fn conflicting_byte_overlap_is_rejected_without_leaking_pages() {
        let mut slab = ReasmSlab::new(8);
        let mut stream = ReasmStream::new();

        assert_eq!(slab.push(&mut stream, 100, b"HELLO").unwrap(), 5);
        let free_before = slab.free_pages();
        // Overlaps byte 104 ('O' vs 'X') and spans into a second page.
        let mut payload = vec![b'A'; 1100];
        payload[0] = b'X';
        assert_eq!(
            slab.push(&mut stream, 104, &payload),
            Err(ReasmError::OverlapDetected)
        );
        assert!(stream.has_overlap());
        assert_eq!(slab.free_pages(), free_before);
        // Subsequent pushes stay failed-closed.
        assert_eq!(
            slab.push(&mut stream, 105, b"WORLD"),
            Err(ReasmError::OverlapDetected)
        );

        // Segment starting before base_seq still checks its overlapping suffix.
        let mut s_pre = ReasmStream::new();
        assert_eq!(slab.push(&mut s_pre, 100, b"ABCDE").unwrap(), 5);
        assert_eq!(slab.push(&mut s_pre, 98, b"xxABCDE").unwrap(), 5);
        assert_eq!(
            slab.push(&mut s_pre, 98, b"xxXBCDE"),
            Err(ReasmError::OverlapDetected)
        );
    }

    #[test]
    fn per_flow_cap_returns_truncated_and_checks_prefix_overlap() {
        let mut slab = ReasmSlab::new(64);
        let mut stream = ReasmStream::new();

        let full = vec![0x42u8; DEFAULT_MAX_FLOW_BYTES];
        assert_eq!(
            slab.push(&mut stream, 1, &full).unwrap(),
            DEFAULT_MAX_FLOW_BYTES
        );
        assert_eq!(
            slab.push(&mut stream, 1 + DEFAULT_MAX_FLOW_BYTES as u32, b"Z"),
            Err(ReasmError::Truncated)
        );
        assert!(stream.is_truncated());

        // Overlap in the in-bounds prefix of an oversized segment is still flagged as overlap.
        let mut stream2 = ReasmStream::new();
        assert_eq!(slab.push(&mut stream2, 0, b"ABCD").unwrap(), 4);
        let mut bad = vec![b'Z'; DEFAULT_MAX_FLOW_BYTES + 10];
        bad[0] = b'Q';
        assert_eq!(
            slab.push(&mut stream2, 0, &bad),
            Err(ReasmError::OverlapDetected)
        );
    }

    #[test]
    fn pool_exhaustion_source_quota_and_release_reuse() {
        let mut slab = ReasmSlab::with_limits(4, DEFAULT_MAX_FLOW_BYTES, Some(2));
        let mut s1 = ReasmStream::for_source(ip(7));
        let mut s2 = ReasmStream::for_source(ip(7));
        let mut s3 = ReasmStream::for_source(ip(9));
        let page = [b'x'; PAGE_SIZE];

        assert_eq!(slab.push(&mut s1, 0, &page).unwrap(), PAGE_SIZE);
        assert_eq!(slab.push(&mut s2, 0, &page).unwrap(), PAGE_SIZE);
        // Source 7 already uses 2 pages.
        assert_eq!(
            slab.push(&mut s2, PAGE_SIZE as u32, &page),
            Err(ReasmError::SourceQuotaExceeded)
        );
        // Source 9 uses remaining 2 pages.
        let two_pages = [b'y'; PAGE_SIZE * 2];
        assert_eq!(slab.push(&mut s3, 0, &two_pages).unwrap(), PAGE_SIZE * 2);
        assert_eq!(slab.free_pages(), 0);
        // Pool exhausted even for a fresh source.
        let mut s4 = ReasmStream::for_source(ip(11));
        assert_eq!(slab.push(&mut s4, 0, b"a"), Err(ReasmError::PoolExhausted));

        // Release frees pages and source quota; idempotent on second release.
        slab.release(&mut s1);
        slab.release(&mut s1);
        assert_eq!(slab.free_pages(), 1);
        assert_eq!(
            slab.push(&mut s2, PAGE_SIZE as u32, &page).unwrap(),
            PAGE_SIZE * 2
        );
        slab.release(&mut s2);
        slab.release(&mut s3);
        assert_eq!(slab.free_pages(), 4);
    }

    #[test]
    fn seq_wraparound_and_cross_page_contiguous_advance() {
        let mut slab = ReasmSlab::new(8);
        let mut stream = ReasmStream::new();
        let start = u32::MAX - 2;

        let part1 = [b'a'; 10];
        let part2 = [b'b'; 1500];
        assert_eq!(slab.push(&mut stream, start, &part1).unwrap(), 10);
        assert_eq!(
            slab.push(&mut stream, start.wrapping_add(10), &part2)
                .unwrap(),
            1510
        );

        let mut out = [0u8; 1600];
        let n = slab.copy_contiguous(&stream, &mut out);
        assert_eq!(n, 1510);
        assert!(out[..10].iter().all(|&b| b == b'a'));
        assert!(out[10..n].iter().all(|&b| b == b'b'));
    }

    #[test]
    fn source_quota_churn_leaves_no_tombstones_and_preserves_collision_chains() {
        let mut slab = ReasmSlab::with_limits(8, DEFAULT_MAX_FLOW_BYTES, Some(2));
        let cap = slab.src_quotas.len();
        let page = [b'q'; PAGE_SIZE];

        for source in 1..=(4 * cap as u32) {
            let mut stream = ReasmStream::for_source(ip(source));
            assert_eq!(slab.push(&mut stream, 0, &page).unwrap(), PAGE_SIZE);
            slab.release(&mut stream);
        }
        assert_eq!(slab.free_pages(), 8);
        assert!(
            slab.src_quotas
                .iter()
                .all(|e| !e.is_active() && e.source.is_none())
        );

        // Verify fresh insertions still enforce quota properly, including hash-colliding sources.
        let mut colliding = Vec::new();
        let target_bucket = slab.src_hash(Some(ip(1)));
        let mut cand = 2u32;
        while colliding.len() < 3 {
            if slab.src_hash(Some(ip(cand))) == target_bucket {
                colliding.push(ip(cand));
            }
            cand += 1;
        }
        let mut s0 = ReasmStream::for_source(colliding[0]);
        let mut s1 = ReasmStream::for_source(colliding[1]);
        let mut s2 = ReasmStream::for_source(colliding[2]);
        assert_eq!(slab.push(&mut s0, 0, &page).unwrap(), PAGE_SIZE);
        assert_eq!(slab.push(&mut s1, 0, &page).unwrap(), PAGE_SIZE);
        assert_eq!(slab.push(&mut s2, 0, &page).unwrap(), PAGE_SIZE);
        slab.release(&mut s0);
        // s1 and s2 must remain findable across the shifted probe chain.
        assert_eq!(
            slab.src_quotas[slab.quota_slot(Some(colliding[1]))].pages_used,
            1
        );
        assert_eq!(
            slab.src_quotas[slab.quota_slot(Some(colliding[2]))].pages_used,
            1
        );
        slab.release(&mut s1);
        slab.release(&mut s2);
        assert!(
            slab.src_quotas
                .iter()
                .all(|e| !e.is_active() && e.source.is_none())
        );
    }
}
