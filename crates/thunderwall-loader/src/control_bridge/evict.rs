//! Bounded, generation-checked eviction over live kernel maps.

use super::{PodAllow, PodBlock, PodFlowStats, PodKey};
use aya::maps::{HashMap, IterableMap, MapData, MapError, PerCpuHashMap};
use std::collections::HashSet;
use std::fmt;
use thunderwall_common::{BlockFlowVal, CanonicalFlowKey};
use thunderwall_engine::{AllowEntry, EvictMapOps, ScanBatch};

/// [`EvictMapOps`] adapter over live `aya` `ALLOW_FLOW_MAP` and `BLOCK_FLOW_MAP` handles.
///
/// Snapshots `ALLOW_FLOW_MAP` keys when `cursor == 0` so multi-batch eviction scans avoid
/// re-visiting keys shifted by concurrent deletes.
///
/// # Concurrency Note
///
/// [`EvictMapOps::block_and_delete_if_gen_matches`] uses an in-kernel `BPF_PROG_TYPE_SYSCALL`
/// helper when supplied via [`Self::new`]; otherwise it falls back to a
/// best-effort user-space re-read of `ALLOW_FLOW_MAP`, `flow_gen` check, insert into
/// `BLOCK_FLOW_MAP`, and delete from `ALLOW_FLOW_MAP`.
pub struct EbpfEvictOps<'a> {
    allow_map: &'a mut HashMap<MapData, PodKey, PodAllow>,
    block_map: &'a mut HashMap<MapData, PodKey, PodBlock>,
    syscall_prog: Option<&'a crate::syscall_evict::SyscallEvictProg>,
    flow_stats: Option<&'a mut PerCpuHashMap<MapData, PodKey, PodFlowStats>>,
    snapshot: Vec<PodKey>,
}

impl fmt::Debug for EbpfEvictOps<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EbpfEvictOps")
            .field("syscall_prog", &self.syscall_prog.is_some())
            .field("snapshot_len", &self.snapshot.len())
            .finish_non_exhaustive()
    }
}

impl<'a> EbpfEvictOps<'a> {
    /// Creates an eviction adapter backed optionally by a loaded `BPF_PROG_TYPE_SYSCALL` helper.
    pub fn new(
        allow_map: &'a mut HashMap<MapData, PodKey, PodAllow>,
        block_map: &'a mut HashMap<MapData, PodKey, PodBlock>,
        syscall_prog: Option<&'a crate::syscall_evict::SyscallEvictProg>,
    ) -> Self {
        Self {
            allow_map,
            block_map,
            syscall_prog,
            flow_stats: None,
            snapshot: Vec::new(),
        }
    }

    /// Attaches `FLOW_STATS_MAP` for best-effort cleanup after each successful eviction.
    #[must_use]
    pub fn with_flow_stats(
        mut self,
        flow_stats: &'a mut PerCpuHashMap<MapData, PodKey, PodFlowStats>,
    ) -> Self {
        self.flow_stats = Some(flow_stats);
        self
    }
}

/// Collect keys before mutating the map. A concurrent deletion can restart
/// the kernel cursor. Bound traversal and de-duplicate restarts without
/// retaining a second copy of every ALLOW value.
fn collect_keys(
    keys: impl IntoIterator<Item = Result<PodKey, String>>,
    capacity: usize,
) -> Result<Vec<PodKey>, String> {
    let mut seen = HashSet::new();
    let budget = capacity.saturating_mul(2);
    for (index, key) in keys.into_iter().enumerate() {
        if index >= budget {
            return Err("ALLOW_FLOW_MAP key walk exceeded its budget".to_owned());
        }
        seen.insert(key?);
        if seen.len() > capacity {
            return Err("ALLOW_FLOW_MAP changed during eviction".to_owned());
        }
    }
    Ok(seen.into_iter().collect())
}

impl EvictMapOps for EbpfEvictOps<'_> {
    fn scan_allow_batch(
        &mut self,
        cursor: u64,
        out: &mut [AllowEntry],
    ) -> Result<ScanBatch, String> {
        if cursor == 0 {
            let capacity = self
                .allow_map
                .map()
                .info()
                .map_err(|e| e.to_string())?
                .max_entries() as usize;
            self.snapshot = collect_keys(
                self.allow_map
                    .keys()
                    .map(|key| key.map_err(|err| err.to_string())),
                capacity,
            )?;
        }

        let mut pos = usize::try_from(cursor).map_err(|_| "invalid eviction cursor")?;
        let mut written = 0;
        while pos < self.snapshot.len() && written < out.len() {
            let key = self.snapshot[pos];
            pos += 1;
            match self.allow_map.get(&key, 0) {
                Ok(val) => {
                    out[written] = AllowEntry {
                        key: key.decode()?,
                        val: val.0,
                    };
                    written += 1;
                }
                Err(MapError::KeyNotFound) => {}
                Err(err) => return Err(format!("read ALLOW_FLOW_MAP: {err}")),
            }
        }
        Ok(ScanBatch {
            written,
            next: (pos < self.snapshot.len()).then_some(pos as u64),
        })
    }

    fn block_and_delete_if_gen_matches(
        &mut self,
        key: &CanonicalFlowKey,
        expected_flow_gen: u32,
        block: &BlockFlowVal,
    ) -> Result<bool, String> {
        let pod_key = PodKey::from(*key);
        let unchanged = || match self.allow_map.get(&pod_key, 0) {
            Ok(current) => Ok(current.0.flow_gen == expected_flow_gen),
            Err(MapError::KeyNotFound) => Ok(false),
            Err(err) => Err(format!("read ALLOW_FLOW_MAP: {err}")),
        };
        if let Some(prog) = self.syscall_prog {
            let evicted = prog
                .evict_if_gen_matches(key, expected_flow_gen, block)
                .map_err(|err| format!("run eviction program: {err}"))?;
            if !evicted {
                // The helper uses the same return code for an ABA skip and a
                // failed map operation. A still-matching entry needs a retry.
                if unchanged()? {
                    return Err(
                        "eviction program left the matching generation installed".to_owned()
                    );
                }
                return Ok(false);
            }
        } else {
            if !unchanged()? {
                return Ok(false);
            }
            self.block_map
                .insert(&pod_key, &PodBlock(*block), 0)
                .map_err(|err| format!("insert BLOCK_FLOW_MAP: {err}"))?;
            match self.allow_map.remove(&pod_key) {
                Ok(()) => {}
                Err(MapError::KeyNotFound) => return Ok(false),
                Err(err) => return Err(format!("delete ALLOW_FLOW_MAP: {err}")),
            }
        }
        if let Some(stats) = self.flow_stats.as_mut() {
            let _ = stats.remove(&pod_key);
        }
        Ok(true)
    }
}

#[cfg(test)]
#[test]
fn eviction_key_snapshot_bounds_restarts_and_propagates_walk_errors() {
    let key = PodKey::default();
    assert_eq!(collect_keys([Ok(key), Ok(key)], 1).unwrap(), vec![key]);
    assert!(collect_keys([Ok(key), Ok(key), Ok(key)], 1).is_err());
    assert_eq!(
        collect_keys([Ok(key), Err("read failed".into())], 3).unwrap_err(),
        "read failed"
    );
}
