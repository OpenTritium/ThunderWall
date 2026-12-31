//! Fixed-capacity intrusive-LRU table tracking in-flight DNS queries.

use std::net::IpAddr;

use thunderwall_common::{DomainHash, MonotonicSec};
use thunderwall_dpi::FixedLruMap;

use super::types::ip_addr_from_wire;

/// Scoped lookup key for matching a DNS response back to its originating query.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PendingDnsKey {
    pub client_ip: IpAddr,
    pub src_port: u16,
    pub txid: u16,
}

impl PendingDnsKey {
    /// Builds a typed key from wire IP bytes and `ip_version` (`4` or `6`).
    #[inline]
    pub fn from_flow(
        client_ip: [u8; 16],
        ip_version: u8,
        src_port: u16,
        txid: u16,
    ) -> Option<Self> {
        Some(Self {
            client_ip: ip_addr_from_wire(client_ip, ip_version)?,
            src_port,
            txid,
        })
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_and_zero_padded_ipv6_do_not_collide() {
        // IPv4 10.0.0.1 zero-padded to 16 bytes matches IPv6 0a00:0001:: wire bytes identically.
        let shared_wire = [0x0a, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let v4_key = PendingDnsKey::from_flow(shared_wire, 4, 53000, 0x1234).expect("valid v4");
        let v6_key = PendingDnsKey::from_flow(shared_wire, 6, 53000, 0x1234).expect("valid v6");
        assert_ne!(v4_key, v6_key);
        assert!(PendingDnsKey::from_flow(shared_wire, 5, 53000, 0x1234).is_none());

        let mut table = PendingDnsTable::new(8);
        let now = MonotonicSec::new(10);
        let exp = now.saturating_add(10);
        let v4_hash = DomainHash::from_domain("v4.example");
        let v6_hash = DomainHash::from_domain("v6.example");
        assert!(!table.insert(v4_key, v4_hash, exp, now));
        assert!(!table.insert(v6_key, v6_hash, exp, now));
        assert_eq!(table.len(), 2);

        let removed_v4 = table.remove(&v4_key).expect("v4 entry remains distinct");
        assert_eq!(removed_v4.qname_hash, v4_hash);
        let removed_v6 = table.remove(&v6_key).expect("v6 entry remains distinct");
        assert_eq!(removed_v6.qname_hash, v6_hash);
        assert_eq!(table.len(), 0);
    }
}
