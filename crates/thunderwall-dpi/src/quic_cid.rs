//! Fixed-capacity, zero-heap-after-init QUIC Server Connection ID (and blocked ODCID) cache
//! enabling passive NAT rebinding / same-CID migration tracking in L1.

use core::fmt;
use core::net::IpAddr;

use thunderwall_common::{DomainHash, Etld1Hash, InlineStr, Ja4Hash, MonotonicSec};

use crate::lru_map::FixedLruMap;
use crate::parsers::quic::{TrackedQuicCid, is_quic_short_header};
use crate::parsers::tls::{Ja4Fingerprint, SniField};

/// Minimum Connection ID length accepted into [`QuicCidTable`] to limit accidental collisions.
pub const QUIC_MIN_TRACKED_CID_LEN: usize = 4;
/// Maximum QUIC Connection ID length defined by RFC 9000 §17.2.
pub const QUIC_MAX_CID_LEN: usize = 20;
/// Default fixed slot capacity of [`QuicCidTable`].
pub const DEFAULT_QUIC_CID_CAPACITY: usize = 1_024;
/// Default lazy expiry TTL (seconds) for entries in [`QuicCidTable`].
pub const DEFAULT_QUIC_CID_TTL_SEC: u32 = 300;

/// Server transport endpoint scoping a [`QuicCidKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServerEndpoint {
    pub ip: IpAddr,
    pub port: u16,
}

/// Lookup key scoped by [`ServerEndpoint`] and validated [`TrackedQuicCid`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QuicCidKey {
    server: ServerEndpoint,
    cid: TrackedQuicCid,
}

impl QuicCidKey {
    /// Creates a [`QuicCidKey`] from a server endpoint and validated [`TrackedQuicCid`].
    #[inline]
    pub const fn new(server: ServerEndpoint, cid: TrackedQuicCid) -> Self {
        Self { server, cid }
    }

    /// Builds a validated [`QuicCidKey`], returning `None` if `raw_cid.len()` is outside
    /// `QUIC_MIN_TRACKED_CID_LEN..=QUIC_MAX_CID_LEN`.
    #[inline]
    pub fn from_slice(server: ServerEndpoint, raw_cid: &[u8]) -> Option<Self> {
        let cid = TrackedQuicCid::parse(raw_cid)?;
        Some(Self { server, cid })
    }

    /// Returns the server endpoint scoping this key.
    #[inline]
    pub const fn server(&self) -> ServerEndpoint {
        self.server
    }

    /// Returns the validated tracked Connection ID.
    #[inline]
    pub const fn cid(&self) -> TrackedQuicCid {
        self.cid
    }
}

/// Cached handshake facts and verdict state carried across passive QUIC CID migration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuicCidEntry {
    pub version: u32,
    pub sni: SniField,
    pub has_ech: bool,
    pub alpn: InlineStr<255>,
    pub ja4: Option<Ja4Fingerprint>,
    pub sni_hash: DomainHash,
    pub etld1_hash: Etld1Hash,
    pub ja4_hash: Ja4Hash,
    pub blocked: bool,
    pub last_seen_sec: MonotonicSec,
}

impl QuicCidEntry {
    /// Returns the cached SNI slice when present and valid `UTF-8`.
    #[inline]
    pub fn sni(&self) -> Option<&str> {
        self.sni.as_str()
    }

    /// Returns the cached ALPN slice when present.
    #[inline]
    pub fn alpn(&self) -> Option<&str> {
        self.alpn.non_empty()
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
    len_counts: [u32; TrackedQuicCid::NUM_LEN_BUCKETS],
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
            len_counts: [0; TrackedQuicCid::NUM_LEN_BUCKETS],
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
        if let Some(slot) = self.map.get_touch(&key) {
            *slot = entry;
            return false;
        }
        let cid = key.cid();
        let evicted = self.map.insert(key, entry);
        let did_evict = if let Some((victim_key, _)) = evicted {
            self.decrement_len_count(victim_key.cid());
            true
        } else {
            false
        };
        self.increment_len_count(cid);
        did_evict
    }

    /// Looks up a single validated [`QuicCidKey`], applying lazy TTL eviction and LRU refresh.
    pub fn lookup(&mut self, key: &QuicCidKey, now_sec: MonotonicSec) -> Option<QuicCidEntry> {
        let entry = *self.map.get(key)?;
        if now_sec.elapsed_since(entry.last_seen_sec) > self.ttl_sec {
            let _ = self.map.remove(key);
            self.decrement_len_count(key.cid());
            return None;
        }
        let slot = self.map.get_touch(key)?;
        slot.last_seen_sec = now_sec;
        Some(*slot)
    }

    /// Probes active CID lengths against a QUIC 1-RTT short header (`packet[1..1 + len]`).
    pub fn lookup_short_header(
        &mut self,
        server: ServerEndpoint,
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
            let Some(cid_slice) = packet.get(1..1 + len) else {
                continue;
            };
            let Some(cid) = TrackedQuicCid::parse(cid_slice) else {
                continue;
            };
            let key = QuicCidKey::new(server, cid);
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
                self.decrement_len_count(victim_key.cid());
                reaped += 1;
            } else {
                break;
            }
        }
        reaped
    }

    #[inline]
    fn increment_len_count(&mut self, cid: TrackedQuicCid) {
        let bucket = cid.len_bucket();
        self.len_counts[bucket] += 1;
        self.active_len_mask |= 1u32 << cid.len();
    }

    #[inline]
    fn decrement_len_count(&mut self, cid: TrackedQuicCid) {
        let bucket = cid.len_bucket();
        self.len_counts[bucket] = self.len_counts[bucket].saturating_sub(1);
        if self.len_counts[bucket] == 0 {
            self.active_len_mask &= !(1u32 << cid.len());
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
    use core::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn ep4(ip: [u8; 4], port: u16) -> ServerEndpoint {
        ServerEndpoint {
            ip: IpAddr::V4(Ipv4Addr::from(ip)),
            port,
        }
    }

    fn sample_entry(sni: &str, blocked: bool, now_sec: u32) -> QuicCidEntry {
        QuicCidEntry {
            version: 1,
            sni: SniField::from_raw(sni.as_bytes()),
            ja4: Ja4Fingerprint::try_from_bytes(b"q13d0304h3_000000000000_000000000000"),
            sni_hash: DomainHash::new(0x1234),
            etld1_hash: Etld1Hash::new(0x5678),
            ja4_hash: Ja4Hash::new(0x9abc),
            blocked,
            last_seen_sec: MonotonicSec::new(now_sec),
            ..QuicCidEntry::default()
        }
    }

    fn short_pkt(dcid: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0x42];
        pkt.extend_from_slice(dcid);
        pkt.resize(pkt.len() + 20, 0xaa);
        pkt
    }

    #[test]
    fn validates_cid_bounds_and_active_len_mask() {
        let srv = ep4([10, 0, 0, 2], 443);
        let srv_v6 = ServerEndpoint {
            ip: IpAddr::V6(Ipv4Addr::new(10, 0, 0, 2).to_ipv6_mapped()),
            port: 443,
        };
        assert_ne!(srv.ip, srv_v6.ip);
        assert!(QuicCidKey::from_slice(srv, &[]).is_none());
        assert!(QuicCidKey::from_slice(srv, &[1, 2, 3]).is_none());
        assert!(QuicCidKey::from_slice(srv, &[0; 21]).is_none());

        let mut table = QuicCidTable::new(4, 60);
        let k4 = QuicCidKey::from_slice(srv, &[1, 2, 3, 4]).unwrap();
        let k8 = QuicCidKey::from_slice(srv, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert!(!table.insert(k4, sample_entry("four.example", false, 10)));
        assert!(!table.insert(k8, sample_entry("eight.example", false, 10)));
        assert_eq!(table.len(), 2);
        assert_eq!(table.active_len_mask(), (1 << 4) | (1 << 8));

        let hit8 = table
            .lookup_short_header(
                srv,
                &short_pkt(&[1, 2, 3, 4, 5, 6, 7, 8]),
                MonotonicSec::new(15),
            )
            .expect("8-byte hit");
        assert_eq!(hit8.sni(), Some("eight.example"));

        let hit4 = table
            .lookup_short_header(
                srv,
                &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]),
                MonotonicSec::new(15),
            )
            .expect("4-byte hit");
        assert_eq!(hit4.sni(), Some("four.example"));

        assert!(
            table
                .lookup_short_header(
                    ep4([10, 0, 0, 3], 443),
                    &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]),
                    MonotonicSec::new(15),
                )
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(
                    ep4([10, 0, 0, 2], 8443),
                    &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]),
                    MonotonicSec::new(15),
                )
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(
                    srv_v6,
                    &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]),
                    MonotonicSec::new(15),
                )
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(
                    ServerEndpoint {
                        ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
                        port: 443,
                    },
                    &short_pkt(&[1, 2, 3, 4, 9, 9, 9, 9]),
                    MonotonicSec::new(15),
                )
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(srv, &[0x40; 20], MonotonicSec::new(15))
                .is_none()
        );
        assert!(
            table
                .lookup_short_header(srv, &[0xc0; 30], MonotonicSec::new(15))
                .is_none()
        );

        // PresentUnparsed SNI preserves presence while returning None from sni().
        let k_unparsed = QuicCidKey::from_slice(srv, &[9, 8, 7, 6, 5]).unwrap();
        let unparsed_entry = QuicCidEntry {
            sni: SniField::PresentUnparsed,
            last_seen_sec: MonotonicSec::new(10),
            ..QuicCidEntry::default()
        };
        assert!(!table.insert(k_unparsed, unparsed_entry));
        let got_unparsed = table.lookup(&k_unparsed, MonotonicSec::new(11)).unwrap();
        assert_eq!(got_unparsed.sni, SniField::PresentUnparsed);
        assert!(got_unparsed.sni.is_present());
        assert_eq!(got_unparsed.sni(), None);
        assert_eq!(got_unparsed.alpn(), None);
    }

    #[test]
    fn enforces_lru_eviction_updates_len_mask_and_lazy_ttl_expiry() {
        let srv = ep4([10, 1, 0, 2], 443);
        let mut table = QuicCidTable::new(2, 30);
        let k_a = QuicCidKey::from_slice(srv, &[0xa1, 0xa2, 0xa3, 0xa4]).unwrap();
        let k_b =
            QuicCidKey::from_slice(srv, &[0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8]).unwrap();
        let k_c = QuicCidKey::from_slice(srv, &[0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6]).unwrap();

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
        let srv = ep4([10, 2, 0, 2], 443);
        let mut table = QuicCidTable::new(4, 30);
        let k4 = QuicCidKey::from_slice(srv, &[1, 2, 3, 4]).unwrap();
        let k8 = QuicCidKey::from_slice(srv, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let k10 = QuicCidKey::from_slice(srv, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]).unwrap();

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
