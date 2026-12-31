//! Large published sets share untouched partitions. Small sets pay for two
//! ordinary tables and no partition directory.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash};
use std::sync::Arc;

use foldhash::fast::{FixedState, RandomState};
use thunderwall_common::{DomainHash, Etld1Hash, Ja4Hash};

use super::LiveDataSetKind;
use crate::evict::is_registrable_etld1;

pub(super) type Names = HashSet<Box<str>, RandomState>;
type Counts = HashMap<Signature, usize, RandomState>;
const PARTITION_THRESHOLD: usize = 4096;
const PARTITIONS: usize = 256;

#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub(super) enum Signature {
    Domain(DomainHash),
    Wildcard(Etld1Hash),
    Ja4(Ja4Hash),
}

impl Signature {
    fn of(kind: LiveDataSetKind, name: &str) -> Option<Self> {
        match kind {
            LiveDataSetKind::Ja4 => Some(Self::Ja4(Ja4Hash::from_ja4_bytes(name.as_bytes()))),
            LiveDataSetKind::Domain => match name.strip_prefix("*.") {
                // The L0 summary only contains the registrable suffix. A
                // wildcard on a deeper name must stay a text-only match.
                Some(base) => {
                    is_registrable_etld1(base).then(|| Self::Wildcard(Etld1Hash::from_etld1(base)))
                }
                None => Some(Self::Domain(DomainHash::from_domain(name))),
            },
        }
    }
}

#[derive(Clone, Debug)]
enum Table<T> {
    Small(T),
    Large(Box<[Arc<T>]>),
}

impl<T: Default + Clone> Table<T> {
    fn new(len: usize) -> Self {
        if len < PARTITION_THRESHOLD {
            Self::Small(T::default())
        } else {
            Self::Large(vec![Arc::default(); PARTITIONS].into_boxed_slice())
        }
    }

    fn partition(key: &impl Hash) -> usize {
        // The outer selector is stable. Each inner map still has its own seed.
        FixedState::default().hash_one(key) as usize % PARTITIONS
    }

    #[inline]
    fn read(&self, key: &impl Hash) -> &T {
        match self {
            Self::Small(table) => table,
            Self::Large(parts) => &parts[Self::partition(key)],
        }
    }

    fn write(&mut self, key: &impl Hash) -> &mut T {
        match self {
            Self::Small(table) => table,
            Self::Large(parts) => Arc::make_mut(&mut parts[Self::partition(key)]),
        }
    }

    fn iter(&self) -> impl Iterator<Item = &T> {
        let (single, parts) = match self {
            Self::Small(table) => (Some(table), &[][..]),
            Self::Large(parts) => (None, parts.as_ref()),
        };
        single.into_iter().chain(parts.iter().map(Arc::as_ref))
    }
}

/// Every name is stored in its canonical wire form. The secondary index counts
/// distinct names, so removing one of two equal signatures preserves the other.
#[derive(Clone, Debug)]
pub(super) struct LiveSet {
    pub kind: LiveDataSetKind,
    pub len: usize,
    pub wildcards: usize,
    names: Table<Names>,
    counts: Table<Counts>,
}

impl PartialEq for LiveSet {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.len == other.len
            && self.entries().all(|name| other.contains(name))
    }
}
impl Eq for LiveSet {}

impl LiveSet {
    pub fn new(kind: LiveDataSetKind, len: usize) -> Self {
        Self {
            kind,
            len: 0,
            wildcards: 0,
            names: Table::new(len),
            counts: Table::new(len),
        }
    }

    pub fn entries(&self) -> impl Iterator<Item = &str> {
        self.names
            .iter()
            .flat_map(|shard| shard.iter().map(AsRef::as_ref))
    }

    pub fn contains(&self, name: &str) -> bool {
        self.names.read(&name).contains(name)
    }

    pub fn matches_hash(&self, hash: Signature) -> bool {
        self.counts.read(&hash).contains_key(&hash)
    }

    pub fn insert(&mut self, name: Box<str>) {
        let hash = Signature::of(self.kind, &name);
        let wildcard = self.kind == LiveDataSetKind::Domain && name.starts_with("*.");
        if self.names.write(&name).insert(name) {
            self.len += 1;
            self.wildcards += usize::from(wildcard);
            if let Some(hash) = hash {
                *self.counts.write(&hash).entry(hash).or_default() += 1;
            }
        }
    }

    pub fn remove(&mut self, name: &str) {
        if self.names.write(&name).remove(name) {
            self.len -= 1;
            self.wildcards -=
                usize::from(self.kind == LiveDataSetKind::Domain && name.starts_with("*."));
            if let Some(hash) = Signature::of(self.kind, name) {
                self.remove_hash(hash);
            }
        }
    }

    fn remove_hash(&mut self, hash: Signature) {
        let counts = self.counts.write(&hash);
        let count = counts
            .get_mut(&hash)
            .expect("a stored name owns its signature");
        *count -= 1;
        if *count == 0 {
            counts.remove(&hash);
        }
    }

    /// Repartition at a boundary, with hysteresis to avoid thrashing on churn.
    pub fn resize(&mut self, next_len: usize) {
        let resize = match self.names {
            Table::Small(_) => next_len >= PARTITION_THRESHOLD,
            Table::Large(_) => next_len < PARTITION_THRESHOLD / 2,
        };
        if resize {
            let mut next = Self::new(self.kind, next_len);
            for name in self.entries() {
                next.insert(Box::from(name));
            }
            *self = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_one_name_does_not_erase_a_shared_signature() {
        let mut set = LiveSet::new(LiveDataSetKind::Domain, 0);
        let key = Signature::Domain(DomainHash::from_domain("test.example"));
        set.counts.write(&key).insert(key, 2);
        set.remove_hash(key);
        assert!(set.matches_hash(key));
        set.remove_hash(key);
        assert!(!set.matches_hash(key));
    }

    fn detached<T>(a: &Table<T>, b: &Table<T>) -> usize {
        let (Table::Large(a), Table::Large(b)) = (a, b) else {
            panic!("expected partitions")
        };
        a.iter().zip(b).filter(|(x, y)| !Arc::ptr_eq(x, y)).count()
    }

    #[test]
    fn single_delete_detaches_one_name_and_one_signature_partition() {
        let mut set = LiveSet::new(LiveDataSetKind::Domain, PARTITION_THRESHOLD);
        for n in 0..PARTITION_THRESHOLD {
            set.insert(format!("edge-{n}.example").into_boxed_str());
        }
        let old = set.clone();
        set.remove("edge-42.example");
        assert_eq!(detached(&old.names, &set.names), 1);
        assert_eq!(detached(&old.counts, &set.counts), 1);
        assert!(old.contains("edge-42.example"));
        assert!(!set.contains("edge-42.example"));
    }
}
