//! Live in-memory `DOMAIN` and `JA4` datasets evaluated at Stage 1 without recompiling rules.
//!
//! Domain matching supports exact names (ASCII case-insensitive, trailing `.` stripped) and
//! leading wildcard entries (`*.example.com`, matching subdomains such as `a.b.example.com`
//! while rejecting `notexample.com` and bare `example.com`). Lookup paths use fixed stack
//! buffers with zero heap allocation.

use std::collections::{HashMap, HashSet};

use foldhash::fast::RandomState;
use thunderwall_common::hash::fnv1a_64_ascii_lower;

use crate::evict::is_registrable_etld1;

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
        exact_hashes: DataSetHashSet<u64>,
        wildcard_etld1_hashes: DataSetHashSet<u64>,
    },
    Ja4 {
        entries: DataSetHashSet<String>,
        hashes: DataSetHashSet<u64>,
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

fn normalize_domain_into(raw: &str, out: &mut [u8; MAX_DOMAIN_LEN + 1]) -> Option<usize> {
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DOMAIN_LEN {
        return None;
    }
    for (dst, &b) in out[..bytes.len()].iter_mut().zip(bytes) {
        *dst = b.to_ascii_lowercase();
    }
    Some(bytes.len())
}

fn rebuild_domain_hashes(
    exact: &DataSetHashSet<String>,
    wildcards: &DataSetHashSet<String>,
    exact_hashes: &mut DataSetHashSet<u64>,
    wildcard_etld1_hashes: &mut DataSetHashSet<u64>,
) {
    exact_hashes.clear();
    for dom in exact {
        exact_hashes.insert(fnv1a_64_ascii_lower(dom.as_bytes()));
    }
    wildcard_etld1_hashes.clear();
    for dom in wildcards {
        if is_registrable_etld1(dom) {
            wildcard_etld1_hashes.insert(fnv1a_64_ascii_lower(dom.as_bytes()));
        }
    }
}

fn parse_domain_key(raw: &str) -> Result<(bool, String), String> {
    if raw.is_empty() || raw.len() > MAX_DOMAIN_LEN + 2 {
        return Err(format!("invalid domain dataset entry {raw:?}"));
    }
    let (is_wildcard, base) = if let Some(rest) = raw.strip_prefix("*.") {
        if rest.is_empty() || rest == "." || rest.starts_with('*') || rest.starts_with('.') {
            return Err(format!("invalid wildcard domain entry {raw:?}"));
        }
        (true, rest)
    } else if raw.contains('*') {
        return Err(format!("invalid wildcard domain entry {raw:?}"));
    } else {
        (false, raw)
    };
    let trimmed = base.strip_suffix('.').unwrap_or(base);
    if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_LEN {
        return Err(format!("invalid domain dataset entry {raw:?}"));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "domain entry {raw:?} contains non-ASCII or whitespace"
        ));
    }
    Ok((is_wildcard, trimmed.to_ascii_lowercase()))
}

fn parse_ja4_key(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_DOMAIN_LEN {
        return Err(format!("invalid JA4 dataset entry {raw:?}"));
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "JA4 entry {raw:?} contains non-ASCII or whitespace"
        ));
    }
    Ok(raw.to_ascii_lowercase())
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
        let Some(len) = normalize_domain_into(value, &mut buf) else {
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
    pub fn matches_domain_hash(&self, set_id: &str, sni_hash: u64, etld1_hash: u64) -> bool {
        let Some(LiveSet::Domain {
            exact_hashes,
            wildcard_etld1_hashes,
            ..
        }) = self.sets.get(set_id)
        else {
            return false;
        };
        (sni_hash != 0 && exact_hashes.contains(&sni_hash))
            || (etld1_hash != 0
                && sni_hash != etld1_hash
                && wildcard_etld1_hashes.contains(&etld1_hash))
    }

    /// Matches a pre-hashed `eTLD+1` against a `Domain` dataset in O(1).
    pub fn matches_etld1_hash(&self, set_id: &str, etld1_hash: u64) -> bool {
        if etld1_hash == 0 {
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
        exact_hashes.contains(&etld1_hash) || wildcard_etld1_hashes.contains(&etld1_hash)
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
    pub fn matches_ja4_hash(&self, set_id: &str, ja4_hash: u64) -> bool {
        if ja4_hash == 0 {
            return false;
        }
        let Some(LiveSet::Ja4 { hashes, .. }) = self.sets.get(set_id) else {
            return false;
        };
        hashes.contains(&ja4_hash)
    }

    /// Validates all inputs first and applies a delta or zero-blind-spot `replace_all` patch.
    ///
    /// Upserts are applied before stale pruning / explicit deletes (matching `InMemoryControlSink`,
    /// where an explicit delete wins if a key appears in both `upserts` and `deletes`).
    ///
    /// # Errors
    /// Returns an error without mutating the store if `set_id` is empty, any key is malformed,
    /// or `kind` conflicts with an existing dataset when `replace_all == false`.
    pub fn apply_patch(
        &mut self,
        set_id: &str,
        kind: LiveDataSetKind,
        upserts: &[String],
        deletes: &[String],
        replace_all: bool,
    ) -> Result<(u32, u32), String> {
        if set_id.is_empty() {
            return Err("dataset set_id must not be empty".to_owned());
        }
        if !replace_all && let Some(existing) = self.sets.get(set_id) {
            let matches_kind = matches!(
                (existing, kind),
                (LiveSet::Domain { .. }, LiveDataSetKind::Domain)
                    | (LiveSet::Ja4 { .. }, LiveDataSetKind::Ja4)
            );
            if !matches_kind {
                return Err(format!(
                    "dataset '{set_id}' kind mismatch for incremental patch"
                ));
            }
        }

        match kind {
            LiveDataSetKind::Domain => {
                self.apply_domain_patch(set_id, upserts, deletes, replace_all)
            }
            LiveDataSetKind::Ja4 => self.apply_ja4_patch(set_id, upserts, deletes, replace_all),
        }
    }

    fn apply_domain_patch(
        &mut self,
        set_id: &str,
        upserts: &[String],
        deletes: &[String],
        replace_all: bool,
    ) -> Result<(u32, u32), String> {
        let parsed_upserts = upserts
            .iter()
            .map(|s| parse_domain_key(s))
            .collect::<Result<Vec<_>, _>>()?;
        let parsed_deletes = deletes
            .iter()
            .map(|s| parse_domain_key(s))
            .collect::<Result<Vec<_>, _>>()?;

        if !replace_all {
            let next_len = self.compute_domain_patch_len(set_id, &parsed_upserts, &parsed_deletes);
            self.check_capacity(set_id, next_len)?;
            return Ok(self.apply_domain_patch_in_place(set_id, parsed_upserts, parsed_deletes));
        }

        let mut exact = DataSetHashSet::default();
        let mut wildcards = DataSetHashSet::default();
        let mut exact_hashes = DataSetHashSet::default();
        let mut wildcard_etld1_hashes = DataSetHashSet::default();

        let prev_exact_and_wild = self.sets.get(set_id).map_or(
            (DataSetHashSet::default(), DataSetHashSet::default()),
            |s| match s {
                LiveSet::Domain {
                    exact, wildcards, ..
                } => (exact.clone(), wildcards.clone()),
                LiveSet::Ja4 { entries, .. } => (entries.clone(), DataSetHashSet::default()),
            },
        );

        let mut applied_upserts = 0u32;
        let mut keep_exact = DataSetHashSet::default();
        let mut keep_wild = DataSetHashSet::default();
        for (is_wild, dom) in parsed_upserts {
            if is_wild {
                keep_wild.insert(dom.clone());
                if is_registrable_etld1(&dom) {
                    wildcard_etld1_hashes.insert(fnv1a_64_ascii_lower(dom.as_bytes()));
                }
                wildcards.insert(dom);
            } else {
                keep_exact.insert(dom.clone());
                exact_hashes.insert(fnv1a_64_ascii_lower(dom.as_bytes()));
                exact.insert(dom);
            }
            applied_upserts = applied_upserts.saturating_add(1);
        }

        let mut applied_deletes = 0u32;
        for old in prev_exact_and_wild.0 {
            if !keep_exact.contains(&old) {
                applied_deletes = applied_deletes.saturating_add(1);
            }
        }
        for old in prev_exact_and_wild.1 {
            if !keep_wild.contains(&old) {
                applied_deletes = applied_deletes.saturating_add(1);
            }
        }
        let mut explicit_removed = false;
        for (is_wild, dom) in parsed_deletes {
            let removed = if is_wild {
                wildcards.remove(&dom)
            } else {
                exact.remove(&dom)
            };
            if removed {
                explicit_removed = true;
                applied_deletes = applied_deletes.saturating_add(1);
            }
        }
        if explicit_removed {
            rebuild_domain_hashes(
                &exact,
                &wildcards,
                &mut exact_hashes,
                &mut wildcard_etld1_hashes,
            );
        }

        self.check_capacity(set_id, exact.len() + wildcards.len())?;

        if exact.is_empty() && wildcards.is_empty() {
            self.sets.remove(set_id);
        } else {
            self.sets.insert(
                set_id.to_owned(),
                LiveSet::Domain {
                    exact,
                    wildcards,
                    exact_hashes,
                    wildcard_etld1_hashes,
                },
            );
        }
        Ok((applied_upserts, applied_deletes))
    }

    fn compute_domain_patch_len(
        &self,
        set_id: &str,
        parsed_upserts: &[(bool, String)],
        parsed_deletes: &[(bool, String)],
    ) -> usize {
        let existing = match self.sets.get(set_id) {
            Some(LiveSet::Domain {
                exact, wildcards, ..
            }) => Some((exact, wildcards)),
            None => None,
            Some(LiveSet::Ja4 { .. }) => unreachable!(),
        };
        let mut deleted_exact = DataSetHashSet::default();
        let mut deleted_wild = DataSetHashSet::default();
        for (is_wild, dom) in parsed_deletes {
            if *is_wild {
                deleted_wild.insert(dom.as_str());
            } else {
                deleted_exact.insert(dom.as_str());
            }
        }
        let mut added_exact = DataSetHashSet::default();
        let mut added_wild = DataSetHashSet::default();
        for (is_wild, dom) in parsed_upserts {
            let key = dom.as_str();
            if *is_wild {
                if !deleted_wild.contains(key) && !existing.is_some_and(|(_, w)| w.contains(key)) {
                    added_wild.insert(key);
                }
            } else if !deleted_exact.contains(key)
                && !existing.is_some_and(|(e, _)| e.contains(key))
            {
                added_exact.insert(key);
            }
        }
        let removed_existing = existing.map_or(0, |(e, w)| {
            deleted_exact.iter().filter(|k| e.contains(**k)).count()
                + deleted_wild.iter().filter(|k| w.contains(**k)).count()
        });
        let current_len = existing.map_or(0, |(e, w)| e.len() + w.len());
        current_len
            .saturating_sub(removed_existing)
            .saturating_add(added_exact.len())
            .saturating_add(added_wild.len())
    }

    fn mutate_domain_set(
        exact: &mut DataSetHashSet<String>,
        wildcards: &mut DataSetHashSet<String>,
        exact_hashes: &mut DataSetHashSet<u64>,
        wildcard_etld1_hashes: &mut DataSetHashSet<u64>,
        parsed_upserts: Vec<(bool, String)>,
        parsed_deletes: Vec<(bool, String)>,
    ) -> (u32, u32) {
        let mut applied_upserts = 0u32;
        for (is_wild, dom) in parsed_upserts {
            if is_wild {
                if is_registrable_etld1(&dom) {
                    wildcard_etld1_hashes.insert(fnv1a_64_ascii_lower(dom.as_bytes()));
                }
                wildcards.insert(dom);
            } else {
                exact_hashes.insert(fnv1a_64_ascii_lower(dom.as_bytes()));
                exact.insert(dom);
            }
            applied_upserts = applied_upserts.saturating_add(1);
        }
        let mut applied_deletes = 0u32;
        let mut explicit_removed = false;
        for (is_wild, dom) in parsed_deletes {
            let removed = if is_wild {
                wildcards.remove(&dom)
            } else {
                exact.remove(&dom)
            };
            if removed {
                explicit_removed = true;
                applied_deletes = applied_deletes.saturating_add(1);
            }
        }
        if explicit_removed {
            rebuild_domain_hashes(exact, wildcards, exact_hashes, wildcard_etld1_hashes);
        }
        (applied_upserts, applied_deletes)
    }

    fn apply_domain_patch_in_place(
        &mut self,
        set_id: &str,
        parsed_upserts: Vec<(bool, String)>,
        parsed_deletes: Vec<(bool, String)>,
    ) -> (u32, u32) {
        let mut is_empty = false;
        let counts = if let Some(LiveSet::Domain {
            exact,
            wildcards,
            exact_hashes,
            wildcard_etld1_hashes,
        }) = self.sets.get_mut(set_id)
        {
            let counts = Self::mutate_domain_set(
                exact,
                wildcards,
                exact_hashes,
                wildcard_etld1_hashes,
                parsed_upserts,
                parsed_deletes,
            );
            is_empty = exact.is_empty() && wildcards.is_empty();
            counts
        } else {
            let mut exact = DataSetHashSet::default();
            let mut wildcards = DataSetHashSet::default();
            let mut exact_hashes = DataSetHashSet::default();
            let mut wildcard_etld1_hashes = DataSetHashSet::default();
            let counts = Self::mutate_domain_set(
                &mut exact,
                &mut wildcards,
                &mut exact_hashes,
                &mut wildcard_etld1_hashes,
                parsed_upserts,
                parsed_deletes,
            );
            if !exact.is_empty() || !wildcards.is_empty() {
                self.sets.insert(
                    set_id.to_owned(),
                    LiveSet::Domain {
                        exact,
                        wildcards,
                        exact_hashes,
                        wildcard_etld1_hashes,
                    },
                );
            }
            counts
        };
        if is_empty {
            self.sets.remove(set_id);
        }
        counts
    }

    fn check_capacity(&self, set_id: &str, next_set_len: usize) -> Result<(), String> {
        let current_set_len = self.sets.get(set_id).map_or(0, LiveSet::len);
        let other_entries = self.total_entries().saturating_sub(current_set_len);
        let next_total = other_entries.saturating_add(next_set_len);
        if next_total > self.max_total_entries {
            return Err(format!(
                "dataset store capacity exceeded: {next_total} > {}",
                self.max_total_entries
            ));
        }
        Ok(())
    }

    fn apply_ja4_patch(
        &mut self,
        set_id: &str,
        upserts: &[String],
        deletes: &[String],
        replace_all: bool,
    ) -> Result<(u32, u32), String> {
        let parsed_upserts = upserts
            .iter()
            .map(|s| parse_ja4_key(s))
            .collect::<Result<Vec<_>, _>>()?;
        let parsed_deletes = deletes
            .iter()
            .map(|s| parse_ja4_key(s))
            .collect::<Result<Vec<_>, _>>()?;

        if !replace_all {
            let next_len = self.compute_ja4_patch_len(set_id, &parsed_upserts, &parsed_deletes);
            self.check_capacity(set_id, next_len)?;
            return Ok(self.apply_ja4_patch_in_place(set_id, parsed_upserts, parsed_deletes));
        }

        let prev_entries =
            self.sets
                .get(set_id)
                .map_or_else(DataSetHashSet::default, |s| match s {
                    LiveSet::Ja4 { entries, .. } => entries.clone(),
                    LiveSet::Domain {
                        exact, wildcards, ..
                    } => exact.union(wildcards).cloned().collect(),
                });

        let mut next = DataSetHashSet::default();
        let mut next_hashes = DataSetHashSet::default();

        let mut applied_upserts = 0u32;
        let mut keep = DataSetHashSet::default();
        for key in parsed_upserts {
            keep.insert(key.clone());
            next_hashes.insert(fnv1a_64_ascii_lower(key.as_bytes()));
            next.insert(key);
            applied_upserts = applied_upserts.saturating_add(1);
        }

        let mut applied_deletes = 0u32;
        for old in prev_entries {
            if !keep.contains(&old) {
                applied_deletes = applied_deletes.saturating_add(1);
            }
        }
        let mut explicit_removed = false;
        for key in parsed_deletes {
            if next.remove(&key) {
                explicit_removed = true;
                applied_deletes = applied_deletes.saturating_add(1);
            }
        }
        if explicit_removed {
            next_hashes.clear();
            for key in &next {
                next_hashes.insert(fnv1a_64_ascii_lower(key.as_bytes()));
            }
        }

        self.check_capacity(set_id, next.len())?;

        if next.is_empty() {
            self.sets.remove(set_id);
        } else {
            self.sets.insert(
                set_id.to_owned(),
                LiveSet::Ja4 {
                    entries: next,
                    hashes: next_hashes,
                },
            );
        }
        Ok((applied_upserts, applied_deletes))
    }

    fn compute_ja4_patch_len(
        &self,
        set_id: &str,
        parsed_upserts: &[String],
        parsed_deletes: &[String],
    ) -> usize {
        let existing = match self.sets.get(set_id) {
            Some(LiveSet::Ja4 { entries, .. }) => Some(entries),
            None => None,
            Some(LiveSet::Domain { .. }) => unreachable!(),
        };
        let mut deleted = DataSetHashSet::default();
        for key in parsed_deletes {
            deleted.insert(key.as_str());
        }
        let mut added = DataSetHashSet::default();
        for key in parsed_upserts {
            let k = key.as_str();
            if !deleted.contains(k) && !existing.is_some_and(|e| e.contains(k)) {
                added.insert(k);
            }
        }
        let removed_existing =
            existing.map_or(0, |e| deleted.iter().filter(|k| e.contains(**k)).count());
        let current_len = existing.map_or(0, DataSetHashSet::len);
        current_len
            .saturating_sub(removed_existing)
            .saturating_add(added.len())
    }

    fn mutate_ja4_set(
        entries: &mut DataSetHashSet<String>,
        hashes: &mut DataSetHashSet<u64>,
        parsed_upserts: Vec<String>,
        parsed_deletes: Vec<String>,
    ) -> (u32, u32) {
        let mut applied_upserts = 0u32;
        for key in parsed_upserts {
            hashes.insert(fnv1a_64_ascii_lower(key.as_bytes()));
            entries.insert(key);
            applied_upserts = applied_upserts.saturating_add(1);
        }
        let mut applied_deletes = 0u32;
        let mut explicit_removed = false;
        for key in parsed_deletes {
            if entries.remove(&key) {
                explicit_removed = true;
                applied_deletes = applied_deletes.saturating_add(1);
            }
        }
        if explicit_removed {
            hashes.clear();
            for key in entries.iter() {
                hashes.insert(fnv1a_64_ascii_lower(key.as_bytes()));
            }
        }
        (applied_upserts, applied_deletes)
    }

    fn apply_ja4_patch_in_place(
        &mut self,
        set_id: &str,
        parsed_upserts: Vec<String>,
        parsed_deletes: Vec<String>,
    ) -> (u32, u32) {
        let mut is_empty = false;
        let counts = if let Some(LiveSet::Ja4 { entries, hashes }) = self.sets.get_mut(set_id) {
            let counts = Self::mutate_ja4_set(entries, hashes, parsed_upserts, parsed_deletes);
            is_empty = entries.is_empty();
            counts
        } else {
            let mut entries = DataSetHashSet::default();
            let mut hashes = DataSetHashSet::default();
            let counts =
                Self::mutate_ja4_set(&mut entries, &mut hashes, parsed_upserts, parsed_deletes);
            if !entries.is_empty() {
                self.sets
                    .insert(set_id.to_owned(), LiveSet::Ja4 { entries, hashes });
            }
            counts
        };
        if is_empty {
            self.sets.remove(set_id);
        }
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_dataset_matches_exact_wildcard_case_and_rejects_boundaries() {
        let mut store = LiveDataSetStore::new();
        let (u, d) = store
            .apply_patch(
                "domain_deny",
                LiveDataSetKind::Domain,
                &["Evil.Example.".to_owned(), "*.Sub.Bad.Org".to_owned()],
                &[],
                false,
            )
            .expect("apply domain patch");
        assert_eq!((u, d), (2, 0));
        assert!(store.has_entries("domain_deny"));
        assert!(store.matches_domain("domain_deny", "evil.example"));
        assert!(store.matches_domain("domain_deny", "EVIL.EXAMPLE."));
        assert!(store.matches_domain("domain_deny", "a.sub.bad.org"));
        assert!(store.matches_domain("domain_deny", "a.b.sub.bad.org"));
        assert!(!store.matches_domain("domain_deny", "sub.bad.org"));
        assert!(!store.matches_domain("domain_deny", "notsub.bad.org"));
        assert!(!store.matches_domain("domain_deny", "ok.example"));

        // Invalid entry rejects atomically without altering existing set.
        assert!(
            store
                .apply_patch(
                    "domain_deny",
                    LiveDataSetKind::Domain,
                    &["good.org".to_owned(), "*bad.org".to_owned()],
                    &[],
                    false,
                )
                .is_err()
        );
        assert!(store.matches_domain("domain_deny", "evil.example"));
        assert!(!store.matches_domain("domain_deny", "good.org"));

        // replace_all prunes stale entries; explicit delete wins if also in upserts.
        let (u2, d2) = store
            .apply_patch(
                "domain_deny",
                LiveDataSetKind::Domain,
                &["new.example".to_owned(), "dropme.example".to_owned()],
                &["dropme.example".to_owned()],
                true,
            )
            .expect("replace_all");
        assert_eq!((u2, d2), (2, 3));
        assert!(!store.matches_domain("domain_deny", "evil.example"));
        assert!(!store.matches_domain("domain_deny", "a.sub.bad.org"));
        assert!(!store.matches_domain("domain_deny", "dropme.example"));
        assert!(store.matches_domain("domain_deny", "new.example"));

        // Empty replace_all clears the set completely.
        let (u3, d3) = store
            .apply_patch("domain_deny", LiveDataSetKind::Domain, &[], &[], true)
            .expect("clear");
        assert_eq!((u3, d3), (0, 1));
        assert!(!store.has_entries("domain_deny"));
    }

    #[test]
    fn ja4_dataset_exact_match_replace_all_and_kind_guard() {
        let mut store = LiveDataSetStore::new();
        let fp1 = "t13d1516h2_8daaf6152771_e5627efa2ab1".to_owned();
        let fp2 = "t13d1715h2_5b57614c22b0_3cbfd9057e0d".to_owned();
        assert_eq!(
            store.apply_patch(
                "ja4_deny",
                LiveDataSetKind::Ja4,
                std::slice::from_ref(&fp1),
                &[],
                false
            ),
            Ok((1, 0))
        );
        assert!(store.matches_ja4("ja4_deny", &fp1));
        assert!(!store.matches_ja4("ja4_deny", &fp2));
        assert!(
            store
                .apply_patch(
                    "ja4_deny",
                    LiveDataSetKind::Domain,
                    &["bad.org".to_owned()],
                    &[],
                    false
                )
                .is_err()
        );
        assert_eq!(
            store.apply_patch(
                "ja4_deny",
                LiveDataSetKind::Ja4,
                std::slice::from_ref(&fp2),
                &[],
                true
            ),
            Ok((1, 1))
        );
        assert!(!store.matches_ja4("ja4_deny", &fp1));
        assert!(store.matches_ja4("ja4_deny", &fp2));
    }

    #[test]
    fn ja4_dataset_matches_case_insensitively() {
        let mut store = LiveDataSetStore::new();
        let lower = "t13d1516h2_8daaf6152771_e5627efa2ab1".to_owned();
        let upper = lower.to_ascii_uppercase();
        assert_eq!(
            store.apply_patch(
                "ja4_deny",
                LiveDataSetKind::Ja4,
                std::slice::from_ref(&lower),
                &[],
                false,
            ),
            Ok((1, 0))
        );
        assert!(store.matches_ja4("ja4_deny", &upper));
        assert!(store.matches_ja4("ja4_deny", &lower));

        // Insert uppercase, query lowercase, delete uppercase.
        let mixed = "T13D1715H2_5B57614C22B0_3CBFD9057E0D".to_owned();
        assert_eq!(
            store.apply_patch(
                "ja4_deny",
                LiveDataSetKind::Ja4,
                std::slice::from_ref(&mixed),
                &[],
                false,
            ),
            Ok((1, 0))
        );
        assert!(store.matches_ja4("ja4_deny", &mixed.to_ascii_lowercase()));
        assert_eq!(
            store.apply_patch("ja4_deny", LiveDataSetKind::Ja4, &[], &[upper], false),
            Ok((0, 1))
        );
        assert!(!store.matches_ja4("ja4_deny", &lower));
        assert!(store.matches_ja4("ja4_deny", &mixed.to_ascii_lowercase()));
    }

    #[test]
    fn capacity_cap_hash_matching_and_wildcard_rule_count() {
        let mut store = LiveDataSetStore::with_max_entries(2);
        assert_eq!(store.max_total_entries(), 2);
        assert_eq!(
            store.apply_patch(
                "d1",
                LiveDataSetKind::Domain,
                &["evil.example".to_owned(), "*.bad.org".to_owned()],
                &[],
                false,
            ),
            Ok((2, 0))
        );
        assert_eq!(store.total_entries(), 2);

        // Exceeding capacity across another set rejects atomically.
        assert!(
            store
                .apply_patch(
                    "j1",
                    LiveDataSetKind::Ja4,
                    &["t13d1516h2_aa_bb".to_owned()],
                    &[],
                    false,
                )
                .is_err()
        );
        assert_eq!(store.total_entries(), 2);
        assert!(!store.has_entries("j1"));

        // replace_all exceeding cap also rejects without mutating existing set.
        assert!(
            store
                .apply_patch(
                    "d1",
                    LiveDataSetKind::Domain,
                    &["a.com".to_owned(), "b.com".to_owned(), "c.com".to_owned()],
                    &[],
                    true,
                )
                .is_err()
        );
        assert!(store.matches_domain("d1", "evil.example"));

        // Hash lookups: exact, wildcard subdomain (not bare apex), zero hash = false.
        let evil_h = fnv1a_64_ascii_lower(b"evil.example");
        let bad_h = fnv1a_64_ascii_lower(b"bad.org");
        let sub_h = fnv1a_64_ascii_lower(b"x.bad.org");
        assert!(store.matches_domain_hash("d1", evil_h, evil_h));
        assert!(store.matches_domain_hash("d1", sub_h, bad_h));
        assert!(!store.matches_domain_hash("d1", bad_h, bad_h));
        assert!(store.matches_etld1_hash("d1", bad_h));
        assert!(!store.matches_domain_hash("d1", 0, 0));
        assert!(!store.matches_etld1_hash("d1", 0));

        // Deleting frees capacity for a JA4 set and verifies JA4 hash lookup.
        assert_eq!(
            store.apply_patch(
                "d1",
                LiveDataSetKind::Domain,
                &[],
                &["evil.example".to_owned()],
                false,
            ),
            Ok((0, 1))
        );
        let fp = "t13d1516h2_aa_bb".to_owned();
        assert_eq!(
            store.apply_patch(
                "j1",
                LiveDataSetKind::Ja4,
                std::slice::from_ref(&fp),
                &[],
                false,
            ),
            Ok((1, 0))
        );
        assert!(store.matches_ja4_hash("j1", fnv1a_64_ascii_lower(fp.as_bytes())));
        assert!(!store.matches_ja4_hash("j1", 0));
    }

    #[test]
    fn wildcard_l3_l4_rule_count_counts_only_fully_wildcard_rules() {
        let rules = vec![
            crate::RuleSpec {
                priority: 1,
                id: "scoped".to_owned(),
                src_cidrs: Vec::new(),
                dst_cidrs: Vec::new(),
                ip_protos: vec![6],
                dst_ports: vec![(443, 443)],
                cel_expr: "tls.has_sni".to_owned(),
                action: crate::RuleAction::Allow,
                mode: crate::RuleMode::Enforce,
                max_packets: 16,
                max_bytes: 16_384,
            },
            crate::RuleSpec {
                priority: 2,
                id: "wild-empty".to_owned(),
                src_cidrs: Vec::new(),
                dst_cidrs: Vec::new(),
                ip_protos: Vec::new(),
                dst_ports: Vec::new(),
                cel_expr: "tls.sni.inDataSet('d1')".to_owned(),
                action: crate::RuleAction::Drop,
                mode: crate::RuleMode::Enforce,
                max_packets: 16,
                max_bytes: 16_384,
            },
            crate::RuleSpec {
                priority: 3,
                id: "wild-full-port".to_owned(),
                src_cidrs: Vec::new(),
                dst_cidrs: Vec::new(),
                ip_protos: Vec::new(),
                dst_ports: vec![(0, u16::MAX)],
                cel_expr: String::new(),
                action: crate::RuleAction::Allow,
                mode: crate::RuleMode::Enforce,
                max_packets: 16,
                max_bytes: 16_384,
            },
        ];
        let snap = crate::PolicyCompiler::compile(&rules, crate::RuleAction::Allow).unwrap();
        assert_eq!(snap.wildcard_l3_l4_rule_count(), 2);
        assert_eq!(snap.source_rules().len(), 3);
    }

    #[test]
    fn incremental_patch_overflow_leaves_existing_store_unmodified() {
        let mut store = LiveDataSetStore::with_max_entries(2);
        assert_eq!(
            store.apply_patch(
                "d1",
                LiveDataSetKind::Domain,
                &["a.example".to_owned(), "*.b.example".to_owned()],
                &[],
                false,
            ),
            Ok((2, 0))
        );
        let before_domain = store.clone();
        assert!(
            store
                .apply_patch(
                    "d1",
                    LiveDataSetKind::Domain,
                    &["c.example".to_owned(), "d.example".to_owned()],
                    &["a.example".to_owned()],
                    false,
                )
                .is_err()
        );
        assert_eq!(store, before_domain);

        let mut ja4 = LiveDataSetStore::with_max_entries(2);
        let fp1 = "t13d1516h2_aa_bb".to_owned();
        let fp2 = "t13d1516h2_cc_dd".to_owned();
        let fp3 = "t13d1516h2_ee_ff".to_owned();
        let fp4 = "t13d1516h2_11_22".to_owned();
        assert_eq!(
            ja4.apply_patch(
                "j1",
                LiveDataSetKind::Ja4,
                &[fp1.clone(), fp2.clone()],
                &[],
                false,
            ),
            Ok((2, 0))
        );
        let before_ja4 = ja4.clone();
        assert!(
            ja4.apply_patch("j1", LiveDataSetKind::Ja4, &[fp3, fp4], &[fp1], false,)
                .is_err()
        );
        assert_eq!(ja4, before_ja4);
    }

    #[test]
    fn incremental_patch_overlapping_upsert_and_delete_preserves_delete_wins() {
        let mut store = LiveDataSetStore::with_max_entries(2);
        assert_eq!(
            store.apply_patch(
                "d1",
                LiveDataSetKind::Domain,
                &["keep.example".to_owned(), "drop.example".to_owned()],
                &[],
                false,
            ),
            Ok((2, 0))
        );
        // Overlapping upsert+delete on both an existing key and a new key:
        // delete wins, net size stays 2 (<= cap), and duplicate delete counts once.
        assert_eq!(
            store.apply_patch(
                "d1",
                LiveDataSetKind::Domain,
                &[
                    "new.example".to_owned(),
                    "drop.example".to_owned(),
                    "temp.example".to_owned(),
                ],
                &[
                    "drop.example".to_owned(),
                    "drop.example".to_owned(),
                    "temp.example".to_owned(),
                ],
                false,
            ),
            Ok((3, 2))
        );
        assert_eq!(store.total_entries(), 2);
        assert!(store.matches_domain("d1", "keep.example"));
        assert!(store.matches_domain("d1", "new.example"));
        assert!(!store.matches_domain("d1", "drop.example"));
        assert!(!store.matches_domain("d1", "temp.example"));
        assert!(!store.matches_domain_hash(
            "d1",
            fnv1a_64_ascii_lower(b"drop.example"),
            fnv1a_64_ascii_lower(b"drop.example"),
        ));
        assert!(!store.matches_domain_hash(
            "d1",
            fnv1a_64_ascii_lower(b"temp.example"),
            fnv1a_64_ascii_lower(b"temp.example"),
        ));

        // Same semantics for a brand-new Domain set where upsert+delete cancels to empty.
        assert_eq!(
            store.apply_patch(
                "d_empty",
                LiveDataSetKind::Domain,
                &["*.ephemeral.example".to_owned()],
                &["*.ephemeral.example".to_owned()],
                false,
            ),
            Ok((1, 1))
        );
        assert!(!store.has_entries("d_empty"));

        // Same semantics for JA4 incremental patch.
        let mut ja4 = LiveDataSetStore::with_max_entries(2);
        let fp1 = "t13d1516h2_aa_bb".to_owned();
        let fp2 = "t13d1516h2_cc_dd".to_owned();
        let fp3 = "t13d1516h2_ee_ff".to_owned();
        let fp4 = "t13d1516h2_11_22".to_owned();
        assert_eq!(
            ja4.apply_patch(
                "j1",
                LiveDataSetKind::Ja4,
                &[fp1.clone(), fp2.clone()],
                &[],
                false,
            ),
            Ok((2, 0))
        );
        assert_eq!(
            ja4.apply_patch(
                "j1",
                LiveDataSetKind::Ja4,
                &[fp3.clone(), fp2.clone(), fp4.clone()],
                &[fp2.clone(), fp2.clone(), fp4.clone()],
                false,
            ),
            Ok((3, 2))
        );
        assert_eq!(ja4.total_entries(), 2);
        assert!(ja4.matches_ja4("j1", &fp1));
        assert!(ja4.matches_ja4("j1", &fp3));
        assert!(!ja4.matches_ja4("j1", &fp2));
        assert!(!ja4.matches_ja4("j1", &fp4));
        assert!(!ja4.matches_ja4_hash("j1", fnv1a_64_ascii_lower(fp2.as_bytes())));
        assert!(!ja4.matches_ja4_hash("j1", fnv1a_64_ascii_lower(fp4.as_bytes())));
    }
}
