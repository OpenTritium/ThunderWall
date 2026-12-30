//! Live in-memory `DOMAIN` and `JA4` datasets evaluated at Stage 1 without recompiling rules.
//!
//! Domain matching supports exact names (ASCII case-insensitive, trailing `.` stripped) and
//! leading wildcard entries (`*.example.com`, matching subdomains such as `a.b.example.com`
//! while rejecting `notexample.com` and bare `example.com`). Lookup paths use fixed stack
//! buffers with zero heap allocation.

use std::collections::{HashMap, HashSet};

const MAX_DOMAIN_LEN: usize = 255;

/// Kind of live Stage 1 dataset stored in [`LiveDataSetStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveDataSetKind {
    Domain,
    Ja4,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LiveSet {
    Domain {
        exact: HashSet<String>,
        wildcards: HashSet<String>,
    },
    Ja4 {
        entries: HashSet<String>,
    },
}

/// Snapshot-friendly store of live `DOMAIN` and `JA4` datasets shared across L1 workers via `Arc`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveDataSetStore {
    sets: HashMap<String, LiveSet>,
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
    Ok(raw.to_owned())
}

impl LiveDataSetStore {
    /// Creates an empty dataset store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `set_id` exists and contains at least one entry.
    pub fn has_entries(&self, set_id: &str) -> bool {
        match self.sets.get(set_id) {
            Some(LiveSet::Domain { exact, wildcards }) => {
                !(exact.is_empty() && wildcards.is_empty())
            }
            Some(LiveSet::Ja4 { entries }) => !entries.is_empty(),
            None => false,
        }
    }

    /// Matches `value` against a `Domain` dataset with zero heap allocation.
    pub fn matches_domain(&self, set_id: &str, value: &str) -> bool {
        let Some(LiveSet::Domain { exact, wildcards }) = self.sets.get(set_id) else {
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

    /// Matches `value` exactly against a `Ja4` dataset with zero heap allocation.
    pub fn matches_ja4(&self, set_id: &str, value: &str) -> bool {
        let Some(LiveSet::Ja4 { entries }) = self.sets.get(set_id) else {
            return false;
        };
        entries.contains(value)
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

        let mut next = if replace_all {
            LiveSet::Domain {
                exact: HashSet::new(),
                wildcards: HashSet::new(),
            }
        } else {
            self.sets.get(set_id).cloned().unwrap_or(LiveSet::Domain {
                exact: HashSet::new(),
                wildcards: HashSet::new(),
            })
        };
        let LiveSet::Domain { exact, wildcards } = &mut next else {
            unreachable!();
        };

        let prev_exact_and_wild = if replace_all {
            self.sets
                .get(set_id)
                .map_or((HashSet::new(), HashSet::new()), |s| match s {
                    LiveSet::Domain { exact, wildcards } => (exact.clone(), wildcards.clone()),
                    LiveSet::Ja4 { entries } => (entries.clone(), HashSet::new()),
                })
        } else {
            (HashSet::new(), HashSet::new())
        };

        let mut applied_upserts = 0u32;
        let mut keep_exact = HashSet::new();
        let mut keep_wild = HashSet::new();
        for (is_wild, dom) in parsed_upserts {
            if is_wild {
                keep_wild.insert(dom.clone());
                wildcards.insert(dom);
            } else {
                keep_exact.insert(dom.clone());
                exact.insert(dom);
            }
            applied_upserts = applied_upserts.saturating_add(1);
        }

        let mut applied_deletes = 0u32;
        if replace_all {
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
        }
        for (is_wild, dom) in parsed_deletes {
            let removed = if is_wild {
                wildcards.remove(&dom)
            } else {
                exact.remove(&dom)
            };
            if removed {
                applied_deletes = applied_deletes.saturating_add(1);
            }
        }

        if exact.is_empty() && wildcards.is_empty() {
            self.sets.remove(set_id);
        } else {
            self.sets.insert(set_id.to_owned(), next);
        }
        Ok((applied_upserts, applied_deletes))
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

        let prev_entries = if replace_all {
            self.sets
                .get(set_id)
                .map_or_else(HashSet::new, |s| match s {
                    LiveSet::Ja4 { entries } => entries.clone(),
                    LiveSet::Domain { exact, wildcards } => {
                        exact.union(wildcards).cloned().collect()
                    }
                })
        } else {
            HashSet::new()
        };

        let mut next = if replace_all {
            HashSet::new()
        } else {
            match self.sets.get(set_id) {
                Some(LiveSet::Ja4 { entries }) => entries.clone(),
                _ => HashSet::new(),
            }
        };

        let mut applied_upserts = 0u32;
        let mut keep = HashSet::new();
        for key in parsed_upserts {
            keep.insert(key.clone());
            next.insert(key);
            applied_upserts = applied_upserts.saturating_add(1);
        }

        let mut applied_deletes = 0u32;
        if replace_all {
            for old in prev_entries {
                if !keep.contains(&old) {
                    applied_deletes = applied_deletes.saturating_add(1);
                }
            }
        }
        for key in parsed_deletes {
            if next.remove(&key) {
                applied_deletes = applied_deletes.saturating_add(1);
            }
        }

        if next.is_empty() {
            self.sets.remove(set_id);
        } else {
            self.sets
                .insert(set_id.to_owned(), LiveSet::Ja4 { entries: next });
        }
        Ok((applied_upserts, applied_deletes))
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
}
