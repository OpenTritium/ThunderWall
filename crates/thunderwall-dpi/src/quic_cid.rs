//! Fixed-capacity, zero-heap-after-init QUIC Server Connection ID (and blocked ODCID) cache
//! enabling passive NAT rebinding / same-CID migration tracking in L1.

use core::fmt;

use crate::hash::fnv1a_64;
use crate::parsers::quic::is_quic_short_header;

/// Minimum Connection ID length accepted into [`QuicCidTable`] to limit accidental collisions.
pub const QUIC_MIN_TRACKED_CID_LEN: usize = 4;
/// Maximum QUIC Connection ID length defined by RFC 9000 §17.2.
pub const QUIC_MAX_CID_LEN: usize = 20;
/// Default fixed slot capacity of [`QuicCidTable`].
pub const DEFAULT_QUIC_CID_CAPACITY: usize = 1_024;
/// Default lazy expiry TTL (seconds) for entries in [`QuicCidTable`].
pub const DEFAULT_QUIC_CID_TTL_SEC: u32 = 300;

const NONE_IDX: u32 = u32::MAX;

/// Lookup key scoped by server endpoint (`server_ip`, `server_port`, `ip_version`) and CID.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct QuicCidKey {
    pub server_ip: [u8; 16],
    pub server_port: u16,
    pub ip_version: u8,
    pub cid_len: u8,
    pub cid: [u8; QUIC_MAX_CID_LEN],
}

impl QuicCidKey {
    /// Builds a validated [`QuicCidKey`], returning `None` if `cid.len()` is outside
    /// `QUIC_MIN_TRACKED_CID_LEN..=QUIC_MAX_CID_LEN`.
    pub fn new(server_ip: [u8; 16], server_port: u16, ip_version: u8, cid: &[u8]) -> Option<Self> {
        if cid.len() < QUIC_MIN_TRACKED_CID_LEN || cid.len() > QUIC_MAX_CID_LEN {
            return None;
        }
        let mut buf = [0u8; QUIC_MAX_CID_LEN];
        buf[..cid.len()].copy_from_slice(cid);
        #[expect(clippy::cast_possible_truncation)]
        let cid_len = cid.len() as u8;
        Some(Self {
            server_ip,
            server_port,
            ip_version,
            cid_len,
            cid: buf,
        })
    }
}

/// Cached handshake facts and verdict state carried across passive QUIC CID migration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)]
pub struct QuicCidEntry {
    pub version: u32,
    pub has_sni: bool,
    pub has_ech: bool,
    pub has_ja4: bool,
    pub sni_buf: [u8; 255],
    pub sni_len: u8,
    pub alpn_buf: [u8; 255],
    pub alpn_len: u8,
    pub ja4: [u8; 36],
    pub sni_hash: u64,
    pub etld1_hash: u64,
    pub ja4_hash: u64,
    pub blocked: bool,
    pub last_seen_sec: u32,
}

impl Default for QuicCidEntry {
    fn default() -> Self {
        Self {
            version: 0,
            has_sni: false,
            has_ech: false,
            has_ja4: false,
            sni_buf: [0u8; 255],
            sni_len: 0,
            alpn_buf: [0u8; 255],
            alpn_len: 0,
            ja4: [0u8; 36],
            sni_hash: 0,
            etld1_hash: 0,
            ja4_hash: 0,
            blocked: false,
            last_seen_sec: 0,
        }
    }
}

impl QuicCidEntry {
    /// Returns the cached SNI slice when present and valid UTF-8.
    pub fn sni(&self) -> Option<&str> {
        if self.sni_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.sni_buf[..usize::from(self.sni_len)]).ok()
        }
    }

    /// Returns the cached ALPN slice when present and valid UTF-8.
    pub fn alpn(&self) -> Option<&str> {
        if self.alpn_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.alpn_buf[..usize::from(self.alpn_len)]).ok()
        }
    }
}

#[derive(Clone, Copy)]
struct QuicCidSlot {
    key: QuicCidKey,
    entry: QuicCidEntry,
    prev: u32,
    next: u32,
}

impl Default for QuicCidSlot {
    fn default() -> Self {
        Self {
            key: QuicCidKey::default(),
            entry: QuicCidEntry::default(),
            prev: NONE_IDX,
            next: NONE_IDX,
        }
    }
}

/// Fixed-capacity open-addressing + intrusive LRU cache indexed by [`QuicCidKey`].
///
/// Tracks `len_counts` and `active_len_mask` so 1-RTT short-header lookups only probe CID
/// lengths currently stored in the table (typically a single hash lookup).
#[derive(Clone)]
pub struct QuicCidTable {
    slots: Box<[QuicCidSlot]>,
    index_slots: Box<[u32]>,
    index_mask: usize,
    free_list: Box<[u32]>,
    free_top: usize,
    len: usize,
    head: u32,
    tail: u32,
    ttl_sec: u32,
    len_counts: [u32; QUIC_MAX_CID_LEN + 1],
    active_len_mask: u32,
}

impl QuicCidTable {
    /// Allocates a new fixed-capacity table; no heap allocation occurs on insert or lookup.
    ///
    /// # Panics
    ///
    /// Panics if `capacity == 0` or exceeds `u32::MAX - 1`.
    pub fn new(capacity: usize, ttl_sec: u32) -> Self {
        assert!(capacity > 0, "QuicCidTable capacity must be at least 1");
        assert!(
            capacity <= (u32::MAX - 1) as usize,
            "QuicCidTable capacity exceeds u32 index space"
        );
        let index_len = capacity
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .expect("QuicCidTable index size overflow");
        let slots = vec![QuicCidSlot::default(); capacity].into_boxed_slice();
        let index_slots = vec![NONE_IDX; index_len].into_boxed_slice();
        #[expect(clippy::cast_possible_truncation)]
        let free_list: Box<[u32]> = (0..capacity).rev().map(|idx| idx as u32).collect();
        Self {
            slots,
            index_slots,
            index_mask: index_len - 1,
            free_list,
            free_top: capacity,
            len: 0,
            head: NONE_IDX,
            tail: NONE_IDX,
            ttl_sec,
            len_counts: [0; QUIC_MAX_CID_LEN + 1],
            active_len_mask: 0,
        }
    }

    /// Returns the number of live slots currently stored.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no entries are stored.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the bitmask of CID lengths currently present in the table.
    #[inline]
    pub const fn active_len_mask(&self) -> u32 {
        self.active_len_mask
    }

    /// Inserts or refreshes `key`. Returns `true` if an existing LRU entry was evicted.
    ///
    /// # Panics
    ///
    /// Panics only if the internal open-addressing index invariant is violated.
    pub fn insert(&mut self, key: QuicCidKey, entry: QuicCidEntry) -> bool {
        let cid_len = usize::from(key.cid_len);
        if !(QUIC_MIN_TRACKED_CID_LEN..=QUIC_MAX_CID_LEN).contains(&cid_len) {
            return false;
        }
        if let Some(pos) = self.find_index_pos(&key) {
            let idx = self.index_slots[pos];
            self.slots[idx as usize].entry = entry;
            if self.head != idx {
                self.unlink(idx);
                self.push_front(idx);
            }
            return false;
        }

        let (idx, evicted) = if self.free_top > 0 {
            self.free_top -= 1;
            (self.free_list[self.free_top], false)
        } else {
            let victim_idx = self.tail;
            debug_assert_ne!(victim_idx, NONE_IDX);
            let victim_key = self.slots[victim_idx as usize].key;
            let victim_pos = self
                .find_index_pos(&victim_key)
                .expect("evicted QuicCidTable slot missing from index");
            self.remove_from_index(victim_pos);
            self.unlink(victim_idx);
            self.decrement_len_count(usize::from(victim_key.cid_len));
            self.len -= 1;
            (victim_idx, true)
        };

        self.slots[idx as usize] = QuicCidSlot {
            key,
            entry,
            prev: NONE_IDX,
            next: NONE_IDX,
        };
        self.len += 1;
        self.increment_len_count(cid_len);
        self.insert_into_index(idx, &key);
        self.push_front(idx);
        evicted
    }

    /// Looks up a single validated [`QuicCidKey`], applying lazy TTL eviction and LRU refresh.
    pub fn lookup(&mut self, key: &QuicCidKey, now_sec: u32) -> Option<QuicCidEntry> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos];
        let entry = self.slots[idx as usize].entry;
        if now_sec.saturating_sub(entry.last_seen_sec) > self.ttl_sec {
            self.remove_at_index_pos(pos, idx);
            return None;
        }
        self.slots[idx as usize].entry.last_seen_sec = now_sec;
        if self.head != idx {
            self.unlink(idx);
            self.push_front(idx);
        }
        Some(self.slots[idx as usize].entry)
    }

    /// Probes active CID lengths against a QUIC 1-RTT short header (`packet[1..1 + len]`).
    pub fn lookup_short_header(
        &mut self,
        server_ip: [u8; 16],
        server_port: u16,
        ip_version: u8,
        packet: &[u8],
        now_sec: u32,
    ) -> Option<QuicCidEntry> {
        if !is_quic_short_header(packet) {
            return None;
        }
        let mut mask = self.active_len_mask;
        while mask != 0 {
            let len = mask.ilog2() as usize;
            mask &= !(1u32 << len);
            if !(QUIC_MIN_TRACKED_CID_LEN..=QUIC_MAX_CID_LEN).contains(&len) {
                continue;
            }
            let Some(cid_slice) = packet.get(1..1 + len) else {
                continue;
            };
            let Some(key) = QuicCidKey::new(server_ip, server_port, ip_version, cid_slice) else {
                continue;
            };
            if let Some(entry) = self.lookup(&key, now_sec) {
                return Some(entry);
            }
        }
        None
    }

    #[inline]
    fn increment_len_count(&mut self, cid_len: usize) {
        self.len_counts[cid_len] += 1;
        self.active_len_mask |= 1u32 << cid_len;
    }

    #[inline]
    fn decrement_len_count(&mut self, cid_len: usize) {
        self.len_counts[cid_len] = self.len_counts[cid_len].saturating_sub(1);
        if self.len_counts[cid_len] == 0 {
            self.active_len_mask &= !(1u32 << cid_len);
        }
    }

    fn remove_at_index_pos(&mut self, pos: usize, idx: u32) {
        let cid_len = usize::from(self.slots[idx as usize].key.cid_len);
        self.remove_from_index(pos);
        self.unlink(idx);
        self.decrement_len_count(cid_len);
        self.slots[idx as usize] = QuicCidSlot::default();
        self.free_list[self.free_top] = idx;
        self.free_top += 1;
        self.len -= 1;
    }

    #[inline]
    fn bucket_for_key(&self, key: &QuicCidKey) -> usize {
        #[expect(clippy::cast_possible_truncation)]
        let bucket = (hash_quic_cid_key(key) as usize) & self.index_mask;
        bucket
    }

    fn find_index_pos(&self, key: &QuicCidKey) -> Option<usize> {
        let mut pos = self.bucket_for_key(key);
        loop {
            let slot_idx = self.index_slots[pos];
            if slot_idx == NONE_IDX {
                return None;
            }
            if &self.slots[slot_idx as usize].key == key {
                return Some(pos);
            }
            pos = (pos + 1) & self.index_mask;
        }
    }

    fn insert_into_index(&mut self, slot_idx: u32, key: &QuicCidKey) {
        let mut pos = self.bucket_for_key(key);
        loop {
            if self.index_slots[pos] == NONE_IDX {
                self.index_slots[pos] = slot_idx;
                return;
            }
            pos = (pos + 1) & self.index_mask;
        }
    }

    fn remove_from_index(&mut self, mut hole: usize) {
        let mask = self.index_mask;
        let mut next = (hole + 1) & mask;
        loop {
            let slot_idx = self.index_slots[next];
            if slot_idx == NONE_IDX {
                self.index_slots[hole] = NONE_IDX;
                return;
            }
            let ideal = self.bucket_for_key(&self.slots[slot_idx as usize].key);
            let dist_next = next.wrapping_sub(ideal) & mask;
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            if dist_hole < dist_next {
                self.index_slots[hole] = slot_idx;
                hole = next;
            }
            next = (next + 1) & mask;
        }
    }

    fn push_front(&mut self, idx: u32) {
        let slot = &mut self.slots[idx as usize];
        slot.prev = NONE_IDX;
        slot.next = self.head;
        if self.head == NONE_IDX {
            self.tail = idx;
        } else {
            self.slots[self.head as usize].prev = idx;
        }
        self.head = idx;
    }

    fn unlink(&mut self, idx: u32) {
        let prev = self.slots[idx as usize].prev;
        let next = self.slots[idx as usize].next;
        if prev == NONE_IDX {
            self.head = next;
        } else {
            self.slots[prev as usize].next = next;
        }
        if next == NONE_IDX {
            self.tail = prev;
        } else {
            self.slots[next as usize].prev = prev;
        }
        let slot = &mut self.slots[idx as usize];
        slot.prev = NONE_IDX;
        slot.next = NONE_IDX;
    }
}

#[inline]
fn hash_quic_cid_key(key: &QuicCidKey) -> u64 {
    let mut buf = [0u8; 40];
    buf[..16].copy_from_slice(&key.server_ip);
    buf[16..18].copy_from_slice(&key.server_port.to_ne_bytes());
    buf[18] = key.ip_version;
    buf[19] = key.cid_len;
    buf[20..40].copy_from_slice(&key.cid);
    fnv1a_64(&buf)
}

impl fmt::Debug for QuicCidTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicCidTable")
            .field("len", &self.len)
            .field("capacity", &self.slots.len())
            .field("ttl_sec", &self.ttl_sec)
            .field("active_len_mask", &self.active_len_mask)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip4(b: [u8; 4]) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..4].copy_from_slice(&b);
        out
    }

    fn sample_entry(sni: &str, blocked: bool, now_sec: u32) -> QuicCidEntry {
        let mut entry = QuicCidEntry {
            version: 1,
            has_sni: !sni.is_empty(),
            has_ja4: true,
            ja4: *b"q13d0304h3_000000000000_000000000000",
            sni_hash: 0x1234,
            etld1_hash: 0x5678,
            ja4_hash: 0x9abc,
            blocked,
            last_seen_sec: now_sec,
            ..QuicCidEntry::default()
        };
        let bytes = sni.as_bytes();
        entry.sni_buf[..bytes.len()].copy_from_slice(bytes);
        #[expect(clippy::cast_possible_truncation)]
        {
            entry.sni_len = bytes.len() as u8;
        }
        entry
    }

    fn short_pkt(dcid: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0x42];
        pkt.extend_from_slice(dcid);
        pkt.resize(pkt.len() + 20, 0xaa);
        pkt
    }

    #[test]
    fn validates_cid_bounds_and_active_len_mask() {
        let srv = ip4([10, 0, 0, 2]);
        assert!(QuicCidKey::new(srv, 443, 4, &[]).is_none());
        assert!(QuicCidKey::new(srv, 443, 4, &[1, 2, 3]).is_none());
        assert!(QuicCidKey::new(srv, 443, 4, &[0; 21]).is_none());

        let mut table = QuicCidTable::new(4, 60);
        let k4 = QuicCidKey::new(srv, 443, 4, &[1, 2, 3, 4]).unwrap();
        let k8 = QuicCidKey::new(srv, 443, 4, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert!(!table.insert(k4, sample_entry("four.example", false, 10)));
        assert!(!table.insert(k8, sample_entry("eight.example", false, 10)));
        assert_eq!(table.len(), 2);
        assert_eq!(table.active_len_mask(), (1 << 4) | (1 << 8));

        // Longest-first lookup picks the 8-byte CID match over its 4-byte prefix.
        let hit8 = table
            .lookup_short_header(srv, 443, 4, &short_pkt(&[1, 2, 3, 4, 5, 6, 7, 8]), 15)
            .expect("8-byte hit");
        assert_eq!(hit8.sni(), Some("eight.example"));

        let hit4 = table
            .lookup_short_header(srv, 443, 4, &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]), 15)
            .expect("4-byte hit");
        assert_eq!(hit4.sni(), Some("four.example"));

        // Different server IP, port, or IP version must miss.
        assert!(
            table
                .lookup_short_header(
                    ip4([10, 0, 0, 3]),
                    443,
                    4,
                    &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]),
                    15
                )
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(srv, 8443, 4, &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]), 15)
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(srv, 443, 6, &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]), 15)
                .is_none()
        );

        // Short (<21B) or long-header packets must miss.
        assert!(
            table
                .lookup_short_header(srv, 443, 4, &[0x40; 20], 15)
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(srv, 443, 4, &[0xc0; 30], 15)
                .is_none()
        );
    }

    #[test]
    fn enforces_lru_eviction_updates_len_mask_and_lazy_ttl_expiry() {
        let srv = ip4([10, 1, 0, 2]);
        let mut table = QuicCidTable::new(2, 30);
        let k_a = QuicCidKey::new(srv, 443, 4, &[0xa1, 0xa2, 0xa3, 0xa4]).unwrap();
        let k_b = QuicCidKey::new(
            srv,
            443,
            4,
            &[0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8],
        )
        .unwrap();
        let k_c = QuicCidKey::new(srv, 443, 4, &[0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6]).unwrap();

        assert!(!table.insert(k_a, sample_entry("a.example", false, 100)));
        assert!(!table.insert(k_b, sample_entry("b.example", true, 101)));
        // Refreshing k_a keeps k_a MRU so k_b is evicted when k_c arrives.
        assert_eq!(table.lookup(&k_a, 102).unwrap().sni(), Some("a.example"));
        assert!(table.insert(k_c, sample_entry("c.example", false, 103)));
        assert_eq!(table.len(), 2);
        assert_eq!(table.active_len_mask(), (1 << 4) | (1 << 6));
        assert!(table.lookup(&k_b, 104).is_none());

        // Overwriting an existing key does not evict or double-count len_counts.
        assert!(!table.insert(k_a, sample_entry("a2.example", true, 105)));
        assert_eq!(table.len(), 2);
        let updated = table.lookup(&k_a, 105).expect("updated entry");
        assert_eq!(updated.sni(), Some("a2.example"));
        assert!(updated.blocked);

        // Clock moving backwards must not expire live entries.
        assert!(table.lookup(&k_c, 90).is_some());

        // Lazy TTL expiry clears len_counts and active_len_mask.
        assert!(table.lookup(&k_c, 134).is_none());
        assert_eq!(table.len(), 1);
        assert_eq!(table.active_len_mask(), 1 << 4);
        assert!(table.lookup(&k_a, 136).is_none());
        assert!(table.is_empty());
        assert_eq!(table.active_len_mask(), 0);
    }
}
