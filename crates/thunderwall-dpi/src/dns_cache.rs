//! UB-free 4-way set-associative shared `DnsCache`.
//!
//! Every slot is 64-byte aligned and composed strictly of `AtomicU64` words so concurrent
//! readers and writers never perform non-atomic accesses on shared memory (avoiding Rust
//! data-race UB). Readers retry at most twice before returning `None` (no livelock).
//! Writers use CAS on the odd sequence lock and skip contended slots rather than blocking
//! the L1 forwarding loop.
//!
//! Security boundary: `DnsCache` MUST NOT be used alone as an `ALLOW` bypass signal; it
//! is strictly for blocking enrichment (e.g., DNS-less direct IP / SNI mismatch) and audit.

use core::hash::BuildHasher;
use core::hint::spin_loop;
use core::mem::{align_of, size_of};
use core::net::IpAddr;
use core::sync::atomic::{AtomicU64, Ordering, fence};
use thunderwall_common::ip::{ip_from_words, ip_to_words};

use foldhash::fast::RandomState;
use thunderwall_common::{DomainHash, Etld1Hash, MonotonicSec};

const WAYS: usize = 4;
const MAX_READ_RETRIES: usize = 2;

/// Decoded DNS causal correlation record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsEntry {
    pub client_ip: IpAddr,
    pub resolved_ip: IpAddr,
    pub domain_hash: DomainHash,
    pub etld1_hash: Etld1Hash,
    pub expire_sec: MonotonicSec,
    pub flags: u16,
}

impl DnsEntry {
    #[inline]
    fn encode(self) -> [u64; 7] {
        let (client, [c0, c1]) = ip_to_words(self.client_ip);
        let (resolved, [r0, r1]) = ip_to_words(self.resolved_ip);
        // A response may return an AAAA record over IPv4, or A over IPv6.
        // The two independent tags also distinguish empty (all-zero) slots.
        let meta = u64::from(self.expire_sec.raw())
            | (u64::from(self.flags) << 32)
            | (u64::from(client.as_u8()) << 48)
            | (u64::from(resolved.as_u8()) << 56);
        [
            c0,
            c1,
            r0,
            r1,
            self.domain_hash.raw(),
            self.etld1_hash.raw(),
            meta,
        ]
    }

    #[inline]
    fn decode(raw: [u64; 7]) -> Option<Self> {
        let [c0, c1, r0, r1, domain, etld1, meta] = raw;
        Some(Self {
            client_ip: ip_from_words((meta >> 48) as u8, [c0, c1])?,
            resolved_ip: ip_from_words((meta >> 56) as u8, [r0, r1])?,
            domain_hash: DomainHash::new(domain),
            etld1_hash: Etld1Hash::new(etld1),
            expire_sec: MonotonicSec::new(meta as u32),
            flags: (meta >> 32) as u16,
        })
    }
}

#[repr(C, align(64))]
struct CacheSlot {
    seq: AtomicU64,
    data: [AtomicU64; 7],
}

impl CacheSlot {
    fn empty() -> Self {
        Self {
            seq: AtomicU64::new(0),
            data: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    fn try_read(&self) -> Option<[u64; 7]> {
        for _ in 0..=MAX_READ_RETRIES {
            let s1 = self.seq.load(Ordering::Acquire);
            if s1 & 1 != 0 {
                spin_loop();
                continue;
            }
            let raw = [
                self.data[0].load(Ordering::Relaxed),
                self.data[1].load(Ordering::Relaxed),
                self.data[2].load(Ordering::Relaxed),
                self.data[3].load(Ordering::Relaxed),
                self.data[4].load(Ordering::Relaxed),
                self.data[5].load(Ordering::Relaxed),
                self.data[6].load(Ordering::Relaxed),
            ];
            // Required on weak memory models (e.g., ARM64) so Relaxed loads cannot drift
            // past the validating sequence load.
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            if s1 == s2 {
                return Some(raw);
            }
            spin_loop();
        }
        None
    }

    #[inline]
    fn try_write(&self, raw: [u64; 7]) -> bool {
        let s = self.seq.load(Ordering::Acquire);
        if s & 1 != 0 {
            return false;
        }
        if self
            .seq
            .compare_exchange(s, s.wrapping_add(1), Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        fence(Ordering::Release);
        for (dst, val) in self.data.iter().zip(raw) {
            dst.store(val, Ordering::Relaxed);
        }
        self.seq.store(s.wrapping_add(2), Ordering::Release);
        true
    }
}

const _: () = assert!(size_of::<CacheSlot>() == 64);
const _: () = assert!(align_of::<CacheSlot>() == 64);

/// Fixed-capacity shared 4-way DNS correlation cache (default 8 MiB = 32,768 sets).
pub struct DnsCache {
    slots: Box<[CacheSlot]>,
    set_mask: usize,
    seed: u64,
    hasher: RandomState,
}

impl std::fmt::Debug for DnsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsCache")
            .field("sets", &(self.set_mask + 1))
            .field("ways", &WAYS)
            .field("bytes", &(self.slots.len() * size_of::<CacheSlot>()))
            .finish_non_exhaustive()
    }
}

impl DnsCache {
    /// Creates a new cache with `num_sets` (must be a non-zero power of two).
    ///
    /// # Panics
    /// Panics if `num_sets` is zero or not a power of two.
    pub fn new(num_sets: usize, seed: u64) -> Self {
        assert!(
            num_sets.is_power_of_two(),
            "num_sets must be a non-zero power of two"
        );
        let total = num_sets.checked_mul(WAYS).expect("slot count overflow");
        let slots: Box<[CacheSlot]> = (0..total).map(|_| CacheSlot::empty()).collect();
        Self {
            slots,
            set_mask: num_sets - 1,
            seed,
            hasher: RandomState::default(),
        }
    }

    /// Default 8 MiB cache (`32,768` sets × 4 ways × 64 bytes).
    pub fn default_8mb(seed: u64) -> Self {
        Self::new(32_768, seed)
    }

    #[inline]
    fn set_base(&self, client_ip: &IpAddr, resolved_ip: &IpAddr) -> usize {
        let hash = self.hasher.hash_one((client_ip, resolved_ip)) ^ self.seed;
        ((hash as usize) & self.set_mask) * WAYS
    }

    /// Looks up `(client_ip, resolved_ip)` without blocking or mutating cache lines.
    pub fn lookup(
        &self,
        client_ip: IpAddr,
        resolved_ip: IpAddr,
        now_sec: MonotonicSec,
    ) -> Option<DnsEntry> {
        let base = self.set_base(&client_ip, &resolved_ip);
        for slot in &self.slots[base..base + WAYS] {
            let Some(raw) = slot.try_read() else {
                continue;
            };
            if let Some(entry) = DnsEntry::decode(raw)
                && entry.expire_sec > now_sec
                && entry.client_ip == client_ip
                && entry.resolved_ip == resolved_ip
            {
                return Some(entry);
            }
        }
        None
    }

    /// Inserts or refreshes an entry, skipping identical hot entries with >50% TTL left.
    ///
    /// Returns `true` when written, `false` when skipped (dirty check) or contended.
    pub fn insert(&self, entry: DnsEntry, now_sec: MonotonicSec, ttl_sec: u32) -> bool {
        let base = self.set_base(&entry.client_ip, &entry.resolved_ip);
        let mut victim_idx = base;
        let mut victim_expire = MonotonicSec::new(u32::MAX);

        for offset in 0..WAYS {
            let idx = base + offset;
            let Some(raw) = self.slots[idx].try_read() else {
                continue;
            };
            let Some(cur) = DnsEntry::decode(raw) else {
                victim_idx = idx;
                victim_expire = MonotonicSec::ZERO;
                continue;
            };
            if cur.expire_sec <= now_sec {
                victim_idx = idx;
                victim_expire = MonotonicSec::ZERO;
            } else if cur.client_ip == entry.client_ip && cur.resolved_ip == entry.resolved_ip {
                if cur == entry && cur.expire_sec.elapsed_since(now_sec) > ttl_sec / 2 {
                    return false;
                }
                return self.slots[idx].try_write(entry.encode());
            } else if cur.expire_sec < victim_expire {
                victim_idx = idx;
                victim_expire = cur.expire_sec;
            }
        }

        self.slots[victim_idx].try_write(entry.encode())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::*;

    fn ip4(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    #[test]
    fn all_client_and_answer_family_combinations_remain_distinct_in_one_set() {
        let v4 = IpAddr::from([192, 0, 2, 1]);
        let v6 = "c000:201::".parse::<IpAddr>().unwrap();
        let cache = DnsCache::new(1, 42);
        let now = MonotonicSec::new(100);
        let cases = [(v4, v4), (v4, v6), (v6, v4), (v6, v6)];
        for (i, (client_ip, resolved_ip)) in cases.into_iter().enumerate() {
            assert!(cache.lookup(client_ip, resolved_ip, now).is_none());
            let entry = DnsEntry {
                client_ip,
                resolved_ip,
                domain_hash: DomainHash::new(i as u64),
                etld1_hash: Etld1Hash::new(1),
                expire_sec: MonotonicSec::new(160),
                flags: u16::MAX,
            };
            assert!(cache.insert(entry, now, 60));
        }
        for (i, (client, resolved)) in cases.into_iter().enumerate() {
            let hit = cache.lookup(client, resolved, now).unwrap();
            assert_eq!(hit.domain_hash, DomainHash::new(i as u64));
            assert_eq!(hit.flags, u16::MAX);
        }
    }

    #[test]
    fn insert_lookup_expiry_and_dirty_skip() {
        let cache = DnsCache::new(16, 42);
        let entry = DnsEntry {
            client_ip: ip4(1),
            resolved_ip: ip4(2),
            domain_hash: DomainHash::new(0xaaa),
            etld1_hash: Etld1Hash::new(0xbbb),
            expire_sec: MonotonicSec::new(160),
            flags: 0,
        };
        assert!(cache.insert(entry, MonotonicSec::new(100), 60));
        // Same value with >50% TTL left skips write to prevent MESI bouncing.
        assert!(!cache.insert(entry, MonotonicSec::new(110), 60));
        let got = cache
            .lookup(ip4(1), ip4(2), MonotonicSec::new(120))
            .unwrap();
        assert_eq!(got.domain_hash, DomainHash::new(0xaaa));
        assert_eq!(got.etld1_hash, Etld1Hash::new(0xbbb));
        assert!(
            cache
                .lookup(ip4(1), ip4(2), MonotonicSec::new(160))
                .is_none()
        );
    }

    #[test]
    fn concurrent_reads_never_observe_torn_entries() {
        let cache = Arc::new(DnsCache::new(4, 99));
        let mut handles = Vec::new();

        for writer_id in 0u64..4 {
            let c = Arc::clone(&cache);
            handles.push(thread::spawn(move || {
                for i in 0u64..2_000 {
                    let k = ((writer_id * 16 + (i % 16)) & 0xff) as u8;
                    let domain_hash = u64::from(k).wrapping_mul(0x1111_2222_3333_4445);
                    let entry = DnsEntry {
                        client_ip: ip4(k),
                        resolved_ip: ip4(k.wrapping_add(1)),
                        domain_hash: DomainHash::new(domain_hash),
                        etld1_hash: Etld1Hash::new(domain_hash ^ 0xdead_beef),
                        expire_sec: MonotonicSec::new(1_000),
                        flags: 0,
                    };
                    let _ = c.insert(entry, MonotonicSec::new(10), 990);
                }
            }));
        }

        for _ in 0..4 {
            let c = Arc::clone(&cache);
            handles.push(thread::spawn(move || {
                for i in 0u8..255 {
                    if let Some(got) =
                        c.lookup(ip4(i), ip4(i.wrapping_add(1)), MonotonicSec::new(10))
                    {
                        let expected = u64::from(i).wrapping_mul(0x1111_2222_3333_4445);
                        assert_eq!(got.domain_hash, DomainHash::new(expected));
                        assert_eq!(got.etld1_hash, Etld1Hash::new(expected ^ 0xdead_beef));
                    }
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn updating_flags_or_expire_sec_on_existing_entry_takes_effect() {
        let cache = DnsCache::new(16, 42);
        let entry = DnsEntry {
            client_ip: ip4(1),
            resolved_ip: ip4(2),
            domain_hash: DomainHash::new(0xaaa),
            etld1_hash: Etld1Hash::new(0xbbb),
            expire_sec: MonotonicSec::new(160),
            flags: 0,
        };
        assert!(cache.insert(entry, MonotonicSec::new(100), 60));

        // Changing flags with the same expire_sec and >50% TTL left must write through.
        let flagged = DnsEntry {
            flags: 0x04,
            ..entry
        };
        assert!(cache.insert(flagged, MonotonicSec::new(110), 60));
        let got = cache
            .lookup(ip4(1), ip4(2), MonotonicSec::new(110))
            .unwrap();
        assert_eq!(got.flags, 0x04);

        // Unchanged entry with >50% TTL left is still skipped.
        assert!(!cache.insert(flagged, MonotonicSec::new(115), 60));

        // Changing expire_sec with the same flags and >50% TTL left also writes through.
        let extended = DnsEntry {
            expire_sec: MonotonicSec::new(190),
            ..flagged
        };
        assert!(cache.insert(extended, MonotonicSec::new(115), 60));
        let got = cache
            .lookup(ip4(1), ip4(2), MonotonicSec::new(115))
            .unwrap();
        assert_eq!(got.expire_sec, MonotonicSec::new(190));
        assert_eq!(got.flags, 0x04);
    }
}
