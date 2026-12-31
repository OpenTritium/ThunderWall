//! Fixed-capacity intrusive-LRU table tracking in-flight DNS queries.

use thunderwall_common::{DomainHash, MonotonicSec};
use thunderwall_dpi::FixedLruMap;

/// Scoped lookup key for matching a DNS response back to its originating query.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PendingDnsKey {
    pub client_ip: [u8; 16],
    pub src_port: u16,
    pub txid: u16,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PendingDnsQuery {
    pub qname_hash: DomainHash,
    pub expire_sec: MonotonicSec,
}

/// Fixed-capacity, zero-allocation-after-init pending DNS query table backed by [`FixedLruMap`].
pub struct PendingDnsTable {
    map: FixedLruMap<PendingDnsKey, PendingDnsQuery>,
}

impl PendingDnsTable {
    pub fn new(capacity: usize) -> Self {
        Self {
            map: FixedLruMap::new(capacity),
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.map.len()
    }

    /// Inserts or refreshes `key`. Returns `true` if a live (unexpired) entry was evicted.
    pub fn insert(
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
    pub fn remove(&mut self, key: &PendingDnsKey) -> Option<PendingDnsQuery> {
        self.map.remove(key)
    }

    /// Reaps up to `max_steps` expired entries from the LRU tail.
    pub fn reap_expired(&mut self, now_sec: MonotonicSec, max_steps: usize) -> usize {
        self.map
            .reap_lru_while(max_steps, |_key, query| query.expire_sec < now_sec)
    }
}
