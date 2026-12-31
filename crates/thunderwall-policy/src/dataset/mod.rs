//! Live in-memory `DOMAIN` and `JA4` datasets evaluated at Stage 1 without recompiling rules.
//!
//! Domain matching supports exact names (ASCII case-insensitive, trailing `.` stripped) and
//! leading wildcard entries (`*.example.com`, matching subdomains such as `a.b.example.com`
//! while rejecting `notexample.com` and bare `example.com`). Lookup paths use fixed stack
//! buffers with zero heap allocation.

mod patch;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};

use foldhash::fast::RandomState;
use thunderwall_common::{DomainHash, Etld1Hash, Ja4Hash};

pub use patch::DomainPattern;

/// DoS-resistant seeded hash set backing live `DOMAIN` and `JA4` datasets.
pub type DataSetHashSet<T> = HashSet<T, RandomState>;

type DataSetHashMap<K, V> = HashMap<K, V, RandomState>;

const MAX_DOMAIN_LEN: usize = 255;

/// Default maximum total entries permitted across all sets inside [`LiveDataSetStore`].
pub const DEFAULT_MAX_DATASET_ENTRIES: usize = 250_000;

/// Kind of live Stage 1 dataset stored in [`LiveDataSetStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveDataSetKind {
    Domain,
    Ja4,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LiveSet {
    Domain {
        exact: DataSetHashSet<String>,
        wildcards: DataSetHashSet<String>,
        exact_hashes: DataSetHashSet<DomainHash>,
        wildcard_etld1_hashes: DataSetHashSet<Etld1Hash>,
    },
    Ja4 {
        entries: DataSetHashSet<String>,
        hashes: DataSetHashSet<Ja4Hash>,
    },
}

impl LiveSet {
    fn len(&self) -> usize {
        match self {
            Self::Domain {
                exact, wildcards, ..
            } => exact.len() + wildcards.len(),
            Self::Ja4 { entries, .. } => entries.len(),
        }
    }
}

/// Snapshot-friendly store of live `DOMAIN` and `JA4` datasets shared across L1 workers via `Arc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveDataSetStore {
    sets: DataSetHashMap<String, LiveSet>,
    max_total_entries: usize,
}

impl Default for LiveDataSetStore {
    fn default() -> Self {
        Self {
            sets: DataSetHashMap::with_hasher(RandomState::default()),
            max_total_entries: DEFAULT_MAX_DATASET_ENTRIES,
        }
    }
}

impl LiveDataSetStore {
    /// Creates an empty dataset store bounded by [`DEFAULT_MAX_DATASET_ENTRIES`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty dataset store bounded by `max_total_entries`.
    pub fn with_max_entries(max_total_entries: usize) -> Self {
        Self {
            sets: DataSetHashMap::with_hasher(RandomState::default()),
            max_total_entries,
        }
    }

    /// Returns the total number of entries currently stored across all sets.
    pub fn total_entries(&self) -> usize {
        self.sets.values().map(LiveSet::len).sum()
    }

    /// Returns the configured hard maximum total entries across all sets.
    pub const fn max_total_entries(&self) -> usize {
        self.max_total_entries
    }

    /// Iterates all stored `Domain` datasets as `(set_id, exact_entries, wildcard_bases)`.
    pub fn iter_domain_sets(
        &self,
    ) -> impl Iterator<Item = (&str, &DataSetHashSet<String>, &DataSetHashSet<String>)> {
        self.sets.iter().filter_map(|(id, set)| match set {
            LiveSet::Domain {
                exact, wildcards, ..
            } => Some((id.as_str(), exact, wildcards)),
            LiveSet::Ja4 { .. } => None,
        })
    }

    /// Iterates all stored `Ja4` datasets as `(set_id, entries)`.
    pub fn iter_ja4_sets(&self) -> impl Iterator<Item = (&str, &DataSetHashSet<String>)> {
        self.sets.iter().filter_map(|(id, set)| match set {
            LiveSet::Ja4 { entries, .. } => Some((id.as_str(), entries)),
            LiveSet::Domain { .. } => None,
        })
    }

    /// Returns `true` if `set_id` exists and contains at least one entry.
    pub fn has_entries(&self, set_id: &str) -> bool {
        self.sets.get(set_id).is_some_and(|s| s.len() > 0)
    }

    /// Matches `value` against a `Domain` dataset with zero heap allocation.
    pub fn matches_domain(&self, set_id: &str, value: &str) -> bool {
        let Some(LiveSet::Domain {
            exact, wildcards, ..
        }) = self.sets.get(set_id)
        else {
            return false;
        };
        let mut buf = [0u8; MAX_DOMAIN_LEN + 1];
        let Some(len) = patch::normalize_domain_into(value, &mut buf) else {
            return false;
        };
        let Ok(norm) = core::str::from_utf8(&buf[..len]) else {
            return false;
        };
        if exact.contains(norm) {
            return true;
        }
        if wildcards.is_empty() {
            return false;
        }
        for (pos, byte) in norm.bytes().enumerate() {
            if byte == b'.' && pos + 1 < norm.len() && wildcards.contains(&norm[pos + 1..]) {
                return true;
            }
        }
        false
    }

    /// Matches pre-hashed `(sni_hash, etld1_hash)` against a `Domain` dataset in O(1).
    pub fn matches_domain_hash(
        &self,
        set_id: &str,
        sni_hash: DomainHash,
        etld1_hash: Etld1Hash,
    ) -> bool {
        let Some(LiveSet::Domain {
            exact_hashes,
            wildcard_etld1_hashes,
            ..
        }) = self.sets.get(set_id)
        else {
            return false;
        };
        (!sni_hash.is_zero() && exact_hashes.contains(&sni_hash))
            || (!etld1_hash.is_zero()
                && sni_hash.raw() != etld1_hash.raw()
                && wildcard_etld1_hashes.contains(&etld1_hash))
    }

    /// Matches a pre-hashed `eTLD+1` against a `Domain` dataset in O(1).
    pub fn matches_etld1_hash(&self, set_id: &str, etld1_hash: Etld1Hash) -> bool {
        if etld1_hash.is_zero() {
            return false;
        }
        let Some(LiveSet::Domain {
            exact_hashes,
            wildcard_etld1_hashes,
            ..
        }) = self.sets.get(set_id)
        else {
            return false;
        };
        exact_hashes.contains(&DomainHash::new(etld1_hash.raw()))
            || wildcard_etld1_hashes.contains(&etld1_hash)
    }

    /// Matches `value` (ASCII case-insensitive) against a `Ja4` dataset with zero heap allocation.
    pub fn matches_ja4(&self, set_id: &str, value: &str) -> bool {
        let Some(LiveSet::Ja4 { entries, .. }) = self.sets.get(set_id) else {
            return false;
        };
        let bytes = value.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_DOMAIN_LEN {
            return false;
        }
        let mut buf = [0u8; MAX_DOMAIN_LEN];
        for (dst, &b) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = b.to_ascii_lowercase();
        }
        let Ok(norm) = core::str::from_utf8(&buf[..bytes.len()]) else {
            return false;
        };
        entries.contains(norm)
    }

    /// Matches a pre-hashed `JA4` fingerprint against a `Ja4` dataset in O(1).
    pub fn matches_ja4_hash(&self, set_id: &str, ja4_hash: Ja4Hash) -> bool {
        if ja4_hash.is_zero() {
            return false;
        }
        let Some(LiveSet::Ja4 { hashes, .. }) = self.sets.get(set_id) else {
            return false;
        };
        hashes.contains(&ja4_hash)
    }
}
