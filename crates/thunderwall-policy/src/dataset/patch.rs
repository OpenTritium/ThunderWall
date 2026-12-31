//! Normalization, validation, capacity checking, and patch mutation for [`LiveDataSetStore`].

use thunderwall_common::{DomainHash, Etld1Hash, Ja4Hash};

use crate::evict::is_registrable_etld1;

use super::{DataSetHashSet, LiveDataSetKind, LiveDataSetStore, LiveSet, MAX_DOMAIN_LEN};

/// Normalized domain dataset entry distinguishing exact hostnames from leading wildcards.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DomainPattern {
    Exact(String),
    WildcardSuffix(String),
}

pub fn normalize_domain_into(raw: &str, out: &mut [u8; MAX_DOMAIN_LEN + 1]) -> Option<usize> {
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
    exact_hashes: &mut DataSetHashSet<DomainHash>,
    wildcard_etld1_hashes: &mut DataSetHashSet<Etld1Hash>,
) {
    exact_hashes.clear();
    for dom in exact {
        exact_hashes.insert(DomainHash::from_domain(dom));
    }
    wildcard_etld1_hashes.clear();
    for dom in wildcards {
        if is_registrable_etld1(dom) {
            wildcard_etld1_hashes.insert(Etld1Hash::from_etld1(dom));
        }
    }
}

fn parse_domain_key(raw: &str) -> Result<DomainPattern, String> {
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
    let normalized = trimmed.to_ascii_lowercase();
    if is_wildcard {
        Ok(DomainPattern::WildcardSuffix(normalized))
    } else {
        Ok(DomainPattern::Exact(normalized))
    }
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
        for pattern in parsed_upserts {
            match pattern {
                DomainPattern::WildcardSuffix(dom) => {
                    keep_wild.insert(dom.clone());
                    if is_registrable_etld1(&dom) {
                        wildcard_etld1_hashes.insert(Etld1Hash::from_etld1(&dom));
                    }
                    wildcards.insert(dom);
                }
                DomainPattern::Exact(dom) => {
                    keep_exact.insert(dom.clone());
                    exact_hashes.insert(DomainHash::from_domain(&dom));
                    exact.insert(dom);
                }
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
        for pattern in parsed_deletes {
            let removed = match pattern {
                DomainPattern::WildcardSuffix(dom) => wildcards.remove(&dom),
                DomainPattern::Exact(dom) => exact.remove(&dom),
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
        parsed_upserts: &[DomainPattern],
        parsed_deletes: &[DomainPattern],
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
        for pattern in parsed_deletes {
            match pattern {
                DomainPattern::WildcardSuffix(dom) => {
                    deleted_wild.insert(dom.as_str());
                }
                DomainPattern::Exact(dom) => {
                    deleted_exact.insert(dom.as_str());
                }
            }
        }
        let mut added_exact = DataSetHashSet::default();
        let mut added_wild = DataSetHashSet::default();
        for pattern in parsed_upserts {
            match pattern {
                DomainPattern::WildcardSuffix(dom) => {
                    let key = dom.as_str();
                    if !deleted_wild.contains(key)
                        && !existing.is_some_and(|(_, w)| w.contains(key))
                    {
                        added_wild.insert(key);
                    }
                }
                DomainPattern::Exact(dom) => {
                    let key = dom.as_str();
                    if !deleted_exact.contains(key)
                        && !existing.is_some_and(|(e, _)| e.contains(key))
                    {
                        added_exact.insert(key);
                    }
                }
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
        exact_hashes: &mut DataSetHashSet<DomainHash>,
        wildcard_etld1_hashes: &mut DataSetHashSet<Etld1Hash>,
        parsed_upserts: Vec<DomainPattern>,
        parsed_deletes: Vec<DomainPattern>,
    ) -> (u32, u32) {
        let mut applied_upserts = 0u32;
        for pattern in parsed_upserts {
            match pattern {
                DomainPattern::WildcardSuffix(dom) => {
                    if is_registrable_etld1(&dom) {
                        wildcard_etld1_hashes.insert(Etld1Hash::from_etld1(&dom));
                    }
                    wildcards.insert(dom);
                }
                DomainPattern::Exact(dom) => {
                    exact_hashes.insert(DomainHash::from_domain(&dom));
                    exact.insert(dom);
                }
            }
            applied_upserts = applied_upserts.saturating_add(1);
        }
        let mut applied_deletes = 0u32;
        let mut explicit_removed = false;
        for pattern in parsed_deletes {
            let removed = match pattern {
                DomainPattern::WildcardSuffix(dom) => wildcards.remove(&dom),
                DomainPattern::Exact(dom) => exact.remove(&dom),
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
        parsed_upserts: Vec<DomainPattern>,
        parsed_deletes: Vec<DomainPattern>,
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
            next_hashes.insert(Ja4Hash::from_ja4_bytes(key.as_bytes()));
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
                next_hashes.insert(Ja4Hash::from_ja4_bytes(key.as_bytes()));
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
        hashes: &mut DataSetHashSet<Ja4Hash>,
        parsed_upserts: Vec<String>,
        parsed_deletes: Vec<String>,
    ) -> (u32, u32) {
        let mut applied_upserts = 0u32;
        for key in parsed_upserts {
            hashes.insert(Ja4Hash::from_ja4_bytes(key.as_bytes()));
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
                hashes.insert(Ja4Hash::from_ja4_bytes(key.as_bytes()));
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
