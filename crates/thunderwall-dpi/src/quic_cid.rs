//! Fixed-capacity, zero-heap-after-init QUIC Server Connection ID (and blocked ODCID) cache
//! enabling passive NAT rebinding / same-CID migration tracking in L1.

use core::fmt;

use thunderwall_common::{DomainHash, Etld1Hash, Ja4Hash, MonotonicSec};

use crate::hash::fnv1a_64;
use crate::lru_map::{FixedHashKey, FixedLruMap};
use crate::parsers::quic::is_quic_short_header;

/// Minimum Connection ID length accepted into [`QuicCidTable`] to limit accidental collisions.
pub const QUIC_MIN_TRACKED_CID_LEN: usize = 4;
/// Maximum QUIC Connection ID length defined by RFC 9000 §17.2.
pub const QUIC_MAX_CID_LEN: usize = 20;
/// Default fixed slot capacity of [`QuicCidTable`].
pub const DEFAULT_QUIC_CID_CAPACITY: usize = 1_024;
/// Default lazy expiry TTL (seconds) for entries in [`QuicCidTable`].
pub const DEFAULT_QUIC_CID_TTL_SEC: u32 = 300;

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

impl FixedHashKey for QuicCidKey {
    #[inline]
    fn fixed_hash(&self) -> u64 {
        let mut buf = [0u8; 40];
        buf[..16].copy_from_slice(&self.server_ip);
        buf[16..18].copy_from_slice(&self.server_port.to_ne_bytes());
        buf[18] = self.ip_version;
        buf[19] = self.cid_len;
        buf[20..40].copy_from_slice(&self.cid);
        fnv1a_64(&buf)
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
    pub sni_hash: DomainHash,
    pub etld1_hash: Etld1Hash,
    pub ja4_hash: Ja4Hash,
    pub blocked: bool,
    pub last_seen_sec: MonotonicSec,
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
            sni_hash: DomainHash::ZERO,
            etld1_hash: Etld1Hash::ZERO,
            ja4_hash: Ja4Hash::ZERO,
            blocked: false,
            last_seen_sec: MonotonicSec::ZERO,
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

/// Fixed-capacity open-addressing + intrusive LRU cache indexed by [`QuicCidKey`].
///
/// Backed by [`FixedLruMap`] and tracks `len_counts` and `active_len_mask` so 1-RTT short-header
/// lookups only probe CID lengths currently stored in the table (typically a single hash lookup).
#[derive(Clone)]
pub struct QuicCidTable {
    map: FixedLruMap<QuicCidKey, QuicCidEntry>,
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
        Self {
            map: FixedLruMap::new(capacity),
            ttl_sec,
            len_counts: [0; QUIC_MAX_CID_LEN + 1],
            active_len_mask: 0,
        }
    }

    /// Returns the number of live slots currently stored.
    #[inline]
    pub const fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns `true` if no entries are stored.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Returns the bitmask of CID lengths currently present in the table.
    #[inline]
    pub const fn active_len_mask(&self) -> u32 {
        self.active_len_mask
    }

    /// Inserts or refreshes `key`. Returns `true` if an existing LRU entry was evicted.
    pub fn insert(&mut self, key: QuicCidKey, entry: QuicCidEntry) -> bool {
        let cid_len = usize::from(key.cid_len);
        if !(QUIC_MIN_TRACKED_CID_LEN..=QUIC_MAX_CID_LEN).contains(&cid_len) {
            return false;
        }
        if let Some(slot) = self.map.get_touch(&key) {
            *slot = entry;
            return false;
        }
        let evicted = self.map.insert(key, entry);
        let did_evict = if let Some((victim_key, _)) = evicted {
            self.decrement_len_count(usize::from(victim_key.cid_len));
            true
        } else {
            false
        };
        self.increment_len_count(cid_len);
        did_evict
    }

    /// Looks up a single validated [`QuicCidKey`], applying lazy TTL eviction and LRU refresh.
    pub fn lookup(&mut self, key: &QuicCidKey, now_sec: MonotonicSec) -> Option<QuicCidEntry> {
        let entry = *self.map.get(key)?;
        if now_sec.elapsed_since(entry.last_seen_sec) > self.ttl_sec {
            let _ = self.map.remove(key);
            self.decrement_len_count(usize::from(key.cid_len));
            return None;
        }
        let slot = self.map.get_touch(key)?;
        slot.last_seen_sec = now_sec;
        Some(*slot)
    }

    /// Probes active CID lengths against a QUIC 1-RTT short header (`packet[1..1 + len]`).
    pub fn lookup_short_header(
        &mut self,
        server_ip: [u8; 16],
        server_port: u16,
        ip_version: u8,
        packet: &[u8],
        now_sec: MonotonicSec,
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

    /// Reaps up to `max_steps` expired entries from the LRU tail and updates `active_len_mask`.
    pub fn reap_expired(&mut self, now_sec: MonotonicSec, max_steps: usize) -> usize {
        let mut reaped = 0usize;
        while reaped < max_steps {
            let Some((_, entry)) = self.map.peek_lru() else {
                break;
            };
            if now_sec.elapsed_since(entry.last_seen_sec) <= self.ttl_sec {
                break;
            }
            if let Some((victim_key, _)) = self.map.pop_lru() {
                self.decrement_len_count(usize::from(victim_key.cid_len));
                reaped += 1;
            } else {
                break;
            }
        }
        reaped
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
}

impl fmt::Debug for QuicCidTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicCidTable")
            .field("len", &self.map.len())
            .field("capacity", &self.map.capacity())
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
            sni_hash: DomainHash::new(0x1234),
            etld1_hash: Etld1Hash::new(0x5678),
            ja4_hash: Ja4Hash::new(0x9abc),
            blocked,
            last_seen_sec: MonotonicSec::new(now_sec),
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

        let hit8 = table
            .lookup_short_header(
                srv,
                443,
                4,
                &short_pkt(&[1, 2, 3, 4, 5, 6, 7, 8]),
                MonotonicSec::new(15),
            )
            .expect("8-byte hit");
        assert_eq!(hit8.sni(), Some("eight.example"));

        let hit4 = table
            .lookup_short_header(
                srv,
                443,
                4,
                &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]),
                MonotonicSec::new(15),
            )
            .expect("4-byte hit");
        assert_eq!(hit4.sni(), Some("four.example"));

        assert!(
            table
                .lookup_short_header(
                    ip4([10, 0, 0, 3]),
                    443,
                    4,
                    &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]),
                    MonotonicSec::new(15),
                )
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(
                    srv,
                    8443,
                    4,
                    &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]),
                    MonotonicSec::new(15),
                )
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(
                    srv,
                    443,
                    6,
                    &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]),
                    MonotonicSec::new(15),
                )
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(srv, 443, 4, &[0x40; 20], MonotonicSec::new(15))
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(srv, 443, 4, &[0xc0; 30], MonotonicSec::new(15))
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
        assert_eq!(
            table.lookup(&k_a, MonotonicSec::new(102)).unwrap().sni(),
            Some("a.example")
        );
        assert!(table.insert(k_c, sample_entry("c.example", false, 103)));
        assert_eq!(table.len(), 2);
        assert_eq!(table.active_len_mask(), (1 << 4) | (1 << 6));
        assert!(table.lookup(&k_b, MonotonicSec::new(104)).is_none());

        assert!(!table.insert(k_a, sample_entry("a2.example", true, 105)));
        assert_eq!(table.len(), 2);
        let updated = table
            .lookup(&k_a, MonotonicSec::new(105))
            .expect("updated entry");
        assert_eq!(updated.sni(), Some("a2.example"));
        assert!(updated.blocked);

        // Clock moving backwards must not expire live entries.
        assert!(table.lookup(&k_c, MonotonicSec::new(90)).is_some());

        // Lazy TTL expiry clears len_counts and active_len_mask.
        assert!(table.lookup(&k_c, MonotonicSec::new(134)).is_none());
        assert_eq!(table.len(), 1);
        assert_eq!(table.active_len_mask(), 1 << 4);
        assert!(table.lookup(&k_a, MonotonicSec::new(136)).is_none());
        assert!(table.is_empty());
        assert_eq!(table.active_len_mask(), 0);
    }

    #[test]
    fn reap_expired_clears_stale_tail_and_updates_active_len_mask() {
        let srv = ip4([10, 2, 0, 2]);
        let mut table = QuicCidTable::new(4, 30);
        let k4 = QuicCidKey::new(srv, 443, 4, &[1, 2, 3, 4]).unwrap();
        let k8 = QuicCidKey::new(srv, 443, 4, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let k10 = QuicCidKey::new(srv, 443, 4, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]).unwrap();

        table.insert(k4, sample_entry("old1.example", false, 10));
        table.insert(k8, sample_entry("old2.example", false, 15));
        table.insert(k10, sample_entry("fresh.example", false, 40));

        assert_eq!(table.reap_expired(MonotonicSec::new(50), 1), 1);
        assert_eq!(table.len(), 2);
        assert_eq!(table.active_len_mask(), (1 << 8) | (1 << 10));
        assert_eq!(table.reap_expired(MonotonicSec::new(50), 8), 1);
        assert_eq!(table.len(), 1);
        assert_eq!(table.active_len_mask(), 1 << 10);
        assert_eq!(table.reap_expired(MonotonicSec::new(50), 8), 0);
        assert_eq!(table.reap_expired(MonotonicSec::new(5), 8), 0);
    }
}
