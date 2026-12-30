//! Fixed-capacity intrusive-LRU table tracking in-flight DNS queries.

use thunderwall_common::{DomainHash, MonotonicSec};
use thunderwall_dpi::hash::fnv1a_64;
use thunderwall_dpi::{FixedHashKey, FixedLruMap};

/// Scoped lookup key for matching a DNS response back to its originating query.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) struct PendingDnsKey {
    pub(super) client_ip: [u8; 16],
    pub(super) src_port: u16,
    pub(super) txid: u16,
}

impl FixedHashKey for PendingDnsKey {
    #[inline]
    fn fixed_hash(&self) -> u64 {
        let mut buf = [0u8; 20];
        buf[..16].copy_from_slice(&self.client_ip);
        buf[16..18].copy_from_slice(&self.src_port.to_ne_bytes());
        buf[18..20].copy_from_slice(&self.txid.to_ne_bytes());
        fnv1a_64(&buf)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct PendingDnsQuery {
    pub(super) qname_hash: DomainHash,
    pub(super) expire_sec: MonotonicSec,
}

/// Fixed-capacity, zero-allocation-after-init pending DNS query table backed by [`FixedLruMap`].
pub(super) struct PendingDnsTable {
    map: FixedLruMap<PendingDnsKey, PendingDnsQuery>,
}

impl PendingDnsTable {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            map: FixedLruMap::new(capacity),
        }
    }

    #[inline]
    pub(super) const fn len(&self) -> usize {
        self.map.len()
    }

    /// Inserts or refreshes `key`. Returns `true` if a live (unexpired) entry was evicted.
    pub(super) fn insert(
        &mut self,
        key: PendingDnsKey,
        qname_hash: DomainHash,
        expire_sec: MonotonicSec,
        now_sec: MonotonicSec,
    ) -> bool {
        let evicted = self.map.insert(
            key,
            PendingDnsQuery {
                qname_hash,
                expire_sec,
            },
        );
        evicted.is_some_and(|(_, victim)| victim.expire_sec >= now_sec)
    }

    #[inline]
    pub(super) fn remove(&mut self, key: &PendingDnsKey) -> Option<PendingDnsQuery> {
        self.map.remove(key)
    }

    /// Reaps up to `max_steps` expired entries from the LRU tail.
    pub(super) fn reap_expired(&mut self, now_sec: MonotonicSec, max_steps: usize) -> usize {
        self.map
            .reap_lru_while(max_steps, |_key, query| query.expire_sec < now_sec)
    }
}
