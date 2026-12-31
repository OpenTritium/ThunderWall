//! Live in-memory `DOMAIN` and `JA4` datasets evaluated at Stage 1 without recompiling rules.
//!
//! Domain matching supports exact names (ASCII case-insensitive, trailing `.` stripped) and
//! leading wildcard entries (`*.example.com`, matching subdomains such as `a.b.example.com`
//! while rejecting `notexample.com` and bare `example.com`). Lookup paths use fixed stack
//! buffers with zero heap allocation.

mod index;
mod patch;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::Arc;

use foldhash::fast::RandomState;
use thunderwall_common::{DomainHash, Etld1Hash, Ja4Hash};

use index::{LiveSet, Signature};
pub use patch::{LiveDataSetPatch, LivePatchSummary};

type Directory = HashMap<Arc<str>, Arc<LiveSet>, RandomState>;

const MAX_DOMAIN_LEN: usize = 255;

/// Default maximum total entries permitted across all sets inside [`LiveDataSetStore`].
pub const DEFAULT_MAX_DATASET_ENTRIES: usize = 250_000;

/// Kind of live Stage 1 dataset stored in [`LiveDataSetStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveDataSetKind {
    Domain,
    Ja4,
}

const DOMAIN_DENY: &str = "domain_deny";
const JA4_DENY: &str = "ja4_deny";

impl LiveDataSetKind {
    /// Shared by the CEL compiler and all live writers, including LKG restore.
    pub(crate) fn validate_id(self, id: &str) -> Result<(), String> {
        if id.is_empty() || id.trim() != id || id.chars().any(char::is_control) {
            return Err("dataset name must be nonempty without control characters or surrounding whitespace".to_owned());
        }
        match (id, self) {
            ("ip_tag_v4" | "stage0_deny" | "stage0_bypass", _)
            | (DOMAIN_DENY, Self::Ja4)
            | (JA4_DENY, Self::Domain) => {
                Err(format!("dataset {id:?} does not accept kind {self:?}"))
            }
            _ => Ok(()),
        }
    }
}

/// Copy-on-write snapshot of live `DOMAIN` and `JA4` datasets.
/// A clone shares the entire directory. The first write detaches only the
/// directory and the affected set, leaving other sets shared with readers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveDataSetStore {
    sets: Arc<Directory>,
    total_entries: usize,
    max_total_entries: usize,
}

impl Default for LiveDataSetStore {
    fn default() -> Self {
        Self {
            sets: Arc::new(Directory::default()),
            total_entries: 0,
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
            sets: Arc::new(Directory::default()),
            total_entries: 0,
            max_total_entries,
        }
    }

    fn get(&self, id: &str) -> Option<&LiveSet> {
        self.sets.get(id).map(Arc::as_ref)
    }

    /// Number of canonical names across all sets.
    pub const fn total_entries(&self) -> usize {
        self.total_entries
    }

    /// Empty sets are removed from the directory.
    pub fn set_len(&self, set_id: &str) -> usize {
        self.get(set_id).map_or(0, |set| set.len)
    }

    pub const fn max_total_entries(&self) -> usize {
        self.max_total_entries
    }

    pub fn has_entries(&self, set_id: &str) -> bool {
        self.sets.contains_key(set_id)
    }

    /// Canonical keys preserve the wildcard prefix and borrow their original
    /// storage. Iteration order is unspecified.
    pub fn entries(&self, id: &str) -> impl Iterator<Item = &str> {
        self.get(id).into_iter().flat_map(LiveSet::entries)
    }

    pub fn sets(&self) -> impl Iterator<Item = (&str, LiveDataSetKind)> {
        self.sets.iter().map(|(id, set)| (id.as_ref(), set.kind))
    }

    fn domain_set(&self, id: &str) -> Option<&LiveSet> {
        self.get(id)
            .filter(|set| set.kind == LiveDataSetKind::Domain)
    }

    fn ja4_set(&self, id: &str) -> Option<&LiveSet> {
        self.get(id).filter(|set| set.kind == LiveDataSetKind::Ja4)
    }

    /// Resolve reserved names once per evaluation or scan.
    pub fn deny_lists(&self) -> DenyLists<'_> {
        DenyLists {
            domains: self.domain_set(DOMAIN_DENY),
            ja4: self.ja4_set(JA4_DENY),
        }
    }

    /// Matches exact and wildcard domains using only stack storage.
    pub fn matches_domain(&self, set_id: &str, value: &str) -> bool {
        self.domain_set(set_id)
            .is_some_and(|set| set.matches_domain(value))
    }

    /// Only wildcards on a registrable suffix have a pre-hashed representation.
    pub fn matches_domain_hash(
        &self,
        set_id: &str,
        sni_hash: DomainHash,
        etld1_hash: Etld1Hash,
    ) -> bool {
        self.domain_set(set_id)
            .is_some_and(|set| set.matches_domain_hash(sni_hash, etld1_hash))
    }

    pub fn matches_etld1_hash(&self, set_id: &str, etld1_hash: Etld1Hash) -> bool {
        let Some(set) = self.domain_set(set_id) else {
            return false;
        };
        !etld1_hash.is_zero()
            && (set.matches_hash(Signature::Domain(DomainHash::new(etld1_hash.raw())))
                || set.matches_hash(Signature::Wildcard(etld1_hash)))
    }

    pub fn matches_ja4(&self, set_id: &str, value: &str) -> bool {
        self.ja4_set(set_id)
            .is_some_and(|set| set.matches_ja4(value))
    }

    pub fn matches_ja4_hash(&self, set_id: &str, hash: Ja4Hash) -> bool {
        self.ja4_set(set_id)
            .is_some_and(|set| set.matches_ja4_hash(hash))
    }
}

/// Borrowed view of the two implicit deny lists. They override ordinary
/// allows both during inspection and when rechecking a saved fingerprint.
#[derive(Clone, Copy, Debug)]
pub struct DenyLists<'a> {
    domains: Option<&'a LiveSet>,
    ja4: Option<&'a LiveSet>,
}

impl DenyLists<'_> {
    pub const fn is_empty(self) -> bool {
        self.domains.is_none() && self.ja4.is_none()
    }

    pub fn matches_domain(self, name: &str) -> bool {
        self.domains.is_some_and(|set| set.matches_domain(name))
    }

    pub fn matches_ja4(self, ja4: &str) -> bool {
        self.ja4.is_some_and(|set| set.matches_ja4(ja4))
    }

    pub fn matches_fingerprint(self, sni: DomainHash, etld1: Etld1Hash, ja4: Ja4Hash) -> bool {
        self.domains
            .is_some_and(|set| set.matches_domain_hash(sni, etld1))
            || self.ja4.is_some_and(|set| set.matches_ja4_hash(ja4))
    }
}

impl LiveSet {
    fn matches_domain(&self, value: &str) -> bool {
        let name = value.strip_suffix('.').unwrap_or(value);
        if name.is_empty() || name.len() > MAX_DOMAIN_LEN {
            return false;
        }
        if self.wildcards == 0 && !name.as_bytes().iter().any(u8::is_ascii_uppercase) {
            return self.contains(name);
        }
        let mut buf = [0u8; MAX_DOMAIN_LEN + 1];
        let Some(normalized) = lowercase(name, &mut buf[1..]) else {
            return false;
        };
        if self.contains(normalized) {
            return true;
        }
        if self.wildcards == 0 {
            return false;
        }
        // Each next suffix starts after the previous replacement, so the
        // leading '*' can be written into the same scratch buffer.
        let end = name.len() + 1;
        for dot in 1..end.saturating_sub(1) {
            if buf[dot] == b'.' {
                buf[dot - 1] = b'*';
                if let Ok(pattern) = std::str::from_utf8(&buf[dot - 1..end])
                    && self.contains(pattern)
                {
                    return true;
                }
            }
        }
        false
    }

    fn matches_domain_hash(&self, sni_hash: DomainHash, etld1_hash: Etld1Hash) -> bool {
        !sni_hash.is_zero()
            && (self.matches_hash(Signature::Domain(sni_hash))
                || (self.wildcards != 0
                    && !etld1_hash.is_zero()
                    && sni_hash.raw() != etld1_hash.raw()
                    && self.matches_hash(Signature::Wildcard(etld1_hash))))
    }

    fn matches_ja4(&self, value: &str) -> bool {
        if value.len() > MAX_DOMAIN_LEN {
            return false;
        }
        if value.as_bytes().iter().any(u8::is_ascii_uppercase) {
            lowercase(value, &mut [0; MAX_DOMAIN_LEN]).is_some_and(|name| self.contains(name))
        } else {
            self.contains(value)
        }
    }

    fn matches_ja4_hash(&self, hash: Ja4Hash) -> bool {
        !hash.is_zero() && self.matches_hash(Signature::Ja4(hash))
    }
}

fn lowercase<'a>(input: &str, buf: &'a mut [u8]) -> Option<&'a str> {
    if input.is_empty() {
        return None;
    }
    let slice = buf.get_mut(..input.len())?;
    for (dst, src) in slice.iter_mut().zip(input.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    std::str::from_utf8(slice).ok()
}
