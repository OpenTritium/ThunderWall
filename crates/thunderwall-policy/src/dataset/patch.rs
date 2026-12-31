//! Both data types use the same normalized patch, validation and accounting.

use std::sync::Arc;

use super::index::Names;
use super::{LiveDataSetKind, LiveDataSetStore, LiveSet, MAX_DOMAIN_LEN};

fn normalize(kind: LiveDataSetKind, mut raw: String) -> Result<Box<str>, String> {
    match kind {
        LiveDataSetKind::Domain => {
            if raw.ends_with('.') {
                raw.pop();
            }
            let value = raw.as_str();
            let base = value.strip_prefix("*.").unwrap_or(value);
            if value.len() > MAX_DOMAIN_LEN || base.split('.').any(str::is_empty) {
                return Err(format!("invalid domain dataset entry {raw:?}"));
            }
            if base.contains('*') {
                return Err(format!("invalid wildcard domain entry {raw:?}"));
            }
        }
        LiveDataSetKind::Ja4 => {
            if raw.is_empty() || raw.len() > MAX_DOMAIN_LEN {
                return Err(format!("invalid JA4 dataset entry {raw:?}"));
            }
        }
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "dataset entry {raw:?} contains non-ASCII or whitespace"
        ));
    }
    raw.make_ascii_lowercase();
    Ok(raw.into_boxed_str())
}

/// Applied rows and the normalized cardinality of the affected set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LivePatchSummary {
    pub applied_upserts: u32,
    pub applied_deletes: u32,
    pub set_len: usize,
}

/// Validated, normalized update. RPC validates once, then hands ownership
/// to the single writer. The writer checks capacity against its current store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveDataSetPatch {
    set_id: Arc<str>,
    kind: LiveDataSetKind,
    additions: Names,
    removals: Names,
    accepted: u32,
}

impl LiveDataSetPatch {
    /// # Errors
    /// Rejects empty set names and invalid entries, including deletes.
    pub fn new(
        set_id: impl Into<Arc<str>>,
        kind: LiveDataSetKind,
        upserts: impl IntoIterator<Item = String>,
        deletes: impl IntoIterator<Item = String>,
    ) -> Result<Self, String> {
        let set_id = set_id.into();
        kind.validate_id(&set_id)?;
        let mut accepted = 0_u32;
        let additions = upserts
            .into_iter()
            .map(|name| {
                accepted = accepted.saturating_add(1);
                normalize(kind, name)
            })
            .collect::<Result<_, _>>()?;
        let removals = deletes
            .into_iter()
            .map(|name| normalize(kind, name))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            set_id,
            kind,
            additions,
            removals,
            accepted,
        })
    }

    pub fn set_id(&self) -> &str {
        &self.set_id
    }
    pub const fn kind(&self) -> LiveDataSetKind {
        self.kind
    }
}

impl LiveDataSetStore {
    /// Validate before detaching shared data. Upserts count accepted input rows,
    /// including duplicates. Deletes count distinct removals, including implicit
    /// pruning on replacement. Explicit deletes always win over an upsert.
    ///
    /// # Errors
    /// Returns an error without mutating the store on malformed input,
    /// incremental type changes or a capacity violation.
    pub fn apply_patch(
        &mut self,
        set_id: &str,
        kind: LiveDataSetKind,
        upserts: &[String],
        deletes: &[String],
        replace_all: bool,
    ) -> Result<(u32, u32), String> {
        let patch = LiveDataSetPatch::new(
            set_id,
            kind,
            upserts.iter().cloned(),
            deletes.iter().cloned(),
        )?;
        let summary = self.apply_prepared(patch, replace_all)?;
        Ok((summary.applied_upserts, summary.applied_deletes))
    }

    /// Applies a normalized patch without copying or parsing any keys.
    /// # Errors
    /// A capacity violation or incremental kind mismatch leaves the store intact.
    pub fn apply_prepared(
        &mut self,
        patch: LiveDataSetPatch,
        replace_all: bool,
    ) -> Result<LivePatchSummary, String> {
        let LiveDataSetPatch {
            set_id,
            kind,
            mut additions,
            mut removals,
            accepted,
        } = patch;
        let old = self.get(&set_id);
        if !replace_all && old.is_some_and(|set| set.kind != kind) {
            return Err(format!(
                "dataset '{set_id}' kind mismatch for incremental patch"
            ));
        }
        let existing = |name: &str| old.is_some_and(|set| set.kind == kind && set.contains(name));
        let old_len = old.map_or(0, |set| set.len);

        // Prune against the replacement before explicit deletes. Only keys in
        // the request need looking up, even when replacing a very large set.
        let mut removed_count = if replace_all {
            old_len - additions.iter().filter(|name| existing(name)).count()
        } else {
            0
        };
        removals.retain(|name| {
            let in_request = additions.remove(name);
            let from_store = !replace_all && existing(name);
            removed_count += usize::from(in_request || from_store);
            from_store
        });
        if !replace_all {
            additions.retain(|name| !existing(name));
        }
        let retained = if replace_all {
            0
        } else {
            old_len - removals.len()
        };
        let next_len = retained + additions.len();
        let total = self.total_entries - old_len + next_len;
        if total > self.max_total_entries {
            return Err(format!(
                "dataset store capacity exceeded: {total} > {}",
                self.max_total_entries
            ));
        }
        let summary = LivePatchSummary {
            applied_upserts: accepted,
            applied_deletes: u32::try_from(removed_count).unwrap_or(u32::MAX),
            set_len: next_len,
        };
        if (!replace_all && additions.is_empty() && removals.is_empty())
            || (replace_all && next_len == old_len && additions.iter().all(|name| existing(name)))
        {
            return Ok(summary);
        }

        let sets = Arc::make_mut(&mut self.sets);
        if next_len == 0 {
            sets.remove(&set_id);
        } else if !replace_all && let Some(set) = sets.get_mut(&set_id) {
            let set = Arc::make_mut(set);
            for name in removals {
                set.remove(&name);
            }
            set.resize(next_len);
            for name in additions {
                set.insert(name);
            }
            debug_assert_eq!(set.len, next_len);
        } else {
            let mut set = LiveSet::new(kind, next_len);
            for name in additions {
                set.insert(name);
            }
            sets.insert(set_id, Arc::new(set));
        }
        self.total_entries = total;
        Ok(summary)
    }
}
