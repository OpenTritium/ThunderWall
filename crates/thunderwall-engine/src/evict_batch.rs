//! Coordinator-side scanner for L0 `ALLOW_FLOW_MAP` eviction.
//!
//! When an urgent policy update (`evict_existing = true`) is applied, Core 0 iterates
//! `ALLOW_FLOW_MAP` in fixed-size batches, compares each established flow's compact L3/L4
//! and fingerprint hashes (`sni_hash`, `etld1_hash`, `ja4_hash`, `app_proto_id`) against
//! the new [`InspectionSnapshot`], and writes matching flows to `BLOCK_FLOW_MAP`
//! while deleting the stale `ALLOW_FLOW_MAP` entry only when `flow_gen` still matches.
//!
//! Non-matching flows are left completely untouched, avoiding global epoch churn and XSK
//! thundering herds.
//!
//! Implicit deny lists use the same saved hashes regardless of direction.
//! They override rule-based allows, exactly as in initial inspection.
//!
//! # Canonical Direction Semantics
//!
//! [`CanonicalFlowKey`] intentionally omits packet direction (`ep0` is simply the
//! lexicographically smaller `(ip, port)` tuple), and [`AllowFlowVal`] does not store
//! `is_forward`. Therefore [`run_eviction_scan`] evaluates
//! [`thunderwall_policy::PolicySnapshot::should_evict_established`] in **both** endpoint orientations
//! (`(ep0 -> ep1)` and `(ep1 -> ep0)`):
//!
//! - Within each orientation, `should_evict_established` enforces strict First-Match
//!   priority order and suppresses eviction when a higher-priority `Enforce` `Allow`
//!   rule provably matches that orientation.
//! - If either orientation returns `Some(rule_idx)`, the flow is evicted using the
//!   highest-priority (smallest) matching `rule_idx`.
//! - **Honest limitation**: because `should_evict_established` returns `Option<usize>`
//!   without distinguishing "no rule matched" from "suppressed by `Allow`", a directional
//!   `Allow` rule suppresses eviction only in its matching orientation, whereas an
//!   undirected `Allow` rule (e.g., matching `sni_hash`, `etld1_hash`, or `ja4_hash`
//!   alone) suppresses eviction in both orientations.

use std::num::NonZeroUsize;

use crate::InspectionSnapshot;
use thunderwall_common::{
    AllowFlowState, AllowFlowVal, AppProtoId, BlockFlowVal, BlockReason, CanonicalFlowKey,
    DomainHash, Etld1Hash, IpAddrPair, IpCidr, Ja4Hash, MonotonicSec, NO_MATCHED_RULE, PacketMeta,
};
use thunderwall_policy::{DenyLists, EstablishedFingerprint};

/// Single key/value record copied out of L0 `ALLOW_FLOW_MAP` during a batch scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllowEntry {
    pub key: CanonicalFlowKey,
    pub val: AllowFlowVal,
}

/// Summary counters returned by [`run_eviction_scan`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvictionReport {
    /// Total entries returned across all scanned batches (including non-`ALLOW` states).
    pub scanned: u64,
    /// Number of [`EvictMapOps::scan_allow_batch`] calls performed.
    pub batches: u64,
    /// Entries in [`AllowFlowState::ALLOW`] that matched a drop rule or reserved deny list.
    pub matched: u64,
    /// Matched entries successfully moved to `BLOCK_FLOW_MAP` and deleted from `ALLOW_FLOW_MAP`.
    pub evicted: u64,
    /// Matched entries skipped because `flow_gen` changed or the entry disappeared (ABA guard).
    pub aba_skipped: u64,
}

/// Filled prefix of the supplied buffer and the next strictly increasing
/// cursor. None indicates end of traversal, including for an empty map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanBatch {
    pub written: usize,
    pub next: Option<u64>,
}

/// Map failure after zero or more successful evictions. Previously completed
/// operations are not rolled back.
#[derive(Debug, PartialEq, Eq)]
pub struct EvictionError {
    pub progress: EvictionReport,
    pub reason: String,
}

impl std::fmt::Display for EvictionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "eviction stopped after {} entries ({} evicted): {}",
            self.progress.scanned, self.progress.evicted, self.reason
        )
    }
}

impl std::error::Error for EvictionError {}

/// Abstraction over a bounded traversal and a generation-checked conditional
/// move. A failed operation must never be counted as an ABA skip.
pub trait EvictMapOps {
    /// # Errors
    /// Returns the read failure instead of treating a partial walk as complete.
    fn scan_allow_batch(
        &mut self,
        cursor: u64,
        out: &mut [AllowEntry],
    ) -> Result<ScanBatch, String>;

    /// Returns false if the key disappeared or has a new generation.
    /// # Errors
    /// Returns a failure to read, insert or delete an entry.
    fn block_and_delete_if_gen_matches(
        &mut self,
        key: &CanonicalFlowKey,
        expected_flow_gen: u32,
        block: &BlockFlowVal,
    ) -> Result<bool, String>;
}

/// Maps a canonical L0 [`AllowEntry`] to an [`EstablishedFingerprint`] with `ep0 -> ep1`.
///
/// Because [`CanonicalFlowKey`] does not encode initiator direction, [`run_eviction_scan`]
/// checks both this orientation and the endpoint-swapped orientation `(ep1 -> ep0)`.
pub const fn fingerprint_from_allow(entry: &AllowEntry) -> EstablishedFingerprint {
    fingerprint(
        &entry.key,
        DomainHash::new(entry.val.sni_hash),
        Etld1Hash::new(entry.val.etld1_hash),
        Ja4Hash::new(entry.val.ja4_hash),
        entry.val.app_proto_id,
    )
}

pub(crate) const fn fingerprint(
    key: &CanonicalFlowKey,
    sni_hash: DomainHash,
    etld1_hash: Etld1Hash,
    ja4_hash: Ja4Hash,
    app_proto_id: u16,
) -> EstablishedFingerprint {
    EstablishedFingerprint {
        meta: PacketMeta::from_flow(key, true),
        sni_hash,
        etld1_hash,
        ja4_hash,
        app_proto_id: AppProtoId::from_u16(app_proto_id),
    }
}

const fn swap_endpoints(fp: EstablishedFingerprint) -> EstablishedFingerprint {
    EstablishedFingerprint {
        meta: fp.meta.reversed(),
        ..fp
    }
}

/// Rechecks established flows against one coherent snapshot. No scan occurs
/// for an empty eviction index unless a reserved deny list has entries.
/// A zero block TTL sets no expiry.
///
/// # Errors
/// Returns partial progress on a backend failure or a stalled cursor.
pub fn run_eviction_scan(
    snapshot: &InspectionSnapshot,
    ops: &mut impl EvictMapOps,
    batch_size: NonZeroUsize,
    now_sec: u32,
    block_ttl_sec: u32,
) -> Result<EvictionReport, EvictionError> {
    let Some(matcher) = EvictionMatcher::new(snapshot) else {
        return Ok(EvictionReport::default());
    };
    scan(ops, batch_size, now_sec, block_ttl_sec, |entry| {
        matcher.matching_drop(fingerprint_from_allow(entry))
    })
}

/// An implicit deny revokes the allow without attributing it to a policy rule.
pub(crate) struct Revocation {
    pub(crate) rule_index: Option<u32>,
}

/// L1 and L0 share the same evaluation and resolve reserved sets only once
/// per scan. A priority exception still applies to ordinary named datasets.
pub(crate) struct EvictionMatcher<'a> {
    snapshot: &'a InspectionSnapshot,
    deny: DenyLists<'a>,
}

impl<'a> EvictionMatcher<'a> {
    pub(crate) fn new(snapshot: &'a InspectionSnapshot) -> Option<Self> {
        let deny = snapshot.datasets.deny_lists();
        if snapshot.policy.eviction_index().is_empty() && deny.is_empty() {
            return None;
        }
        Some(Self { snapshot, deny })
    }

    pub(crate) fn matching_drop(&self, forward: EstablishedFingerprint) -> Option<Revocation> {
        let policy = &self.snapshot.policy;
        let datasets = Some(&self.snapshot.datasets);
        let reverse = swap_endpoints(forward);
        let rule = match (
            policy.should_evict_established_with_datasets(&forward, datasets),
            policy.should_evict_established_with_datasets(&reverse, datasets),
        ) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => {
                return self
                    .deny
                    .matches_fingerprint(forward.sni_hash, forward.etld1_hash, forward.ja4_hash)
                    .then_some(Revocation { rule_index: None });
            }
        };
        Some(Revocation {
            rule_index: u32::try_from(rule).ok(),
        })
    }
}

fn scan(
    ops: &mut impl EvictMapOps,
    batch_size: NonZeroUsize,
    now_sec: u32,
    block_ttl_sec: u32,
    check: impl Fn(&AllowEntry) -> Option<Revocation>,
) -> Result<EvictionReport, EvictionError> {
    let mut progress = EvictionReport::default();
    let mut scratch = vec![AllowEntry::default(); batch_size.get()];
    let mut cursor = 0u64;
    let expire_sec = if block_ttl_sec == 0 {
        0
    } else {
        MonotonicSec::new(now_sec)
            .saturating_add(block_ttl_sec)
            .raw()
    };
    loop {
        progress.batches += 1;
        let batch = ops
            .scan_allow_batch(cursor, &mut scratch)
            .map_err(|reason| EvictionError { progress, reason })?;
        if batch.written > scratch.len()
            || batch
                .next
                .is_some_and(|next| next <= cursor || batch.written == 0)
        {
            return Err(EvictionError {
                progress,
                reason: "invalid scan count or cursor did not advance".to_owned(),
            });
        }
        for entry in &scratch[..batch.written] {
            progress.scanned += 1;
            if entry.val.state != AllowFlowState::ALLOW {
                continue;
            }
            let Some(revocation) = check(entry) else {
                continue;
            };
            progress.matched += 1;
            let block = BlockFlowVal {
                flow_id: entry.val.sni_hash,
                expire_sec,
                rule_id: revocation.rule_index.unwrap_or(NO_MATCHED_RULE),
                flow_gen: entry.val.flow_gen,
                reason: BlockReason::EVICTION,
                flags: 0,
            };
            match ops.block_and_delete_if_gen_matches(&entry.key, entry.val.flow_gen, &block) {
                Ok(true) => progress.evicted += 1,
                Ok(false) => progress.aba_skipped += 1,
                Err(reason) => return Err(EvictionError { progress, reason }),
            }
        }
        let Some(next) = batch.next else {
            return Ok(progress);
        };
        cursor = next;
    }
}

/// Compile the union of the affected networks once per patch. Both
/// endpoints of a flow then take at most two binary searches, independent
/// of how many overlapping prefixes the control plane supplied.
#[derive(Default)]
struct Stage0Targets {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn merge_ranges<T: Copy + Ord>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, previous| {
        if next.0 > previous.1 {
            return false;
        }
        previous.1 = previous.1.max(next.1);
        true
    });
}

fn contains<T: Copy + Ord>(ranges: &[(T, T)], address: T) -> bool {
    let end = ranges.partition_point(|&(lo, _)| lo <= address);
    end != 0 && address <= ranges[end - 1].1
}

impl FromIterator<IpCidr> for Stage0Targets {
    fn from_iter<I: IntoIterator<Item = IpCidr>>(targets: I) -> Self {
        let mut index = Self::default();
        for target in targets {
            match target {
                IpCidr::V4(net) => index.v4.push(net.range()),
                IpCidr::V6(net) => index.v6.push(net.range()),
            }
        }
        merge_ranges(&mut index.v4);
        merge_ranges(&mut index.v6);
        index
    }
}

impl Stage0Targets {
    fn matches(&self, key: &CanonicalFlowKey) -> bool {
        match key.ips() {
            IpAddrPair::V4(a, b) => [a, b]
                .into_iter()
                .any(|ip| contains(&self.v4, ip.to_bits())),
            IpAddrPair::V6(a, b) => [a, b]
                .into_iter()
                .any(|ip| contains(&self.v6, ip.to_bits())),
        }
    }
}

/// Evict established flows whose endpoints match a surviving Stage 0
/// upsert. IPv4 entity tags are represented as host prefixes.
///
/// # Errors
/// Returns partial progress on a backend failure or a stalled cursor.
pub fn run_stage0_dataset_eviction_scan(
    targets: impl IntoIterator<Item = IpCidr>,
    ops: &mut impl EvictMapOps,
    batch_size: NonZeroUsize,
    now_sec: u32,
    block_ttl_sec: u32,
) -> Result<EvictionReport, EvictionError> {
    let index: Stage0Targets = targets.into_iter().collect();
    if index.v4.is_empty() && index.v6.is_empty() {
        return Ok(EvictionReport::default());
    }
    scan(ops, batch_size, now_sec, block_ttl_sec, |entry| {
        index
            .matches(&entry.key)
            .then_some(Revocation { rule_index: None })
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    use thunderwall_common::hash::fnv1a_64_ascii_lower;
    use thunderwall_common::{AllowFlowState, Ipv4Cidr, Ipv6Cidr};
    use thunderwall_policy::{LiveDataSetStore, PolicyCompiler, RuleAction, RuleMode, RuleSpec};

    use super::*;

    #[derive(Clone, Copy)]
    enum Failure {
        Scan,
        Move,
    }

    struct FakeMap {
        fail_on_second: Option<Failure>,
        order: Vec<CanonicalFlowKey>,
        entries: HashMap<CanonicalFlowKey, AllowFlowVal>,
        blocked: HashMap<CanonicalFlowKey, BlockFlowVal>,
        block_calls: Vec<CanonicalFlowKey>,
        /// Optional hook run immediately before `block_and_delete_if_gen_matches` executes.
        before_block_key: Option<CanonicalFlowKey>,
        before_block_new_gen: u32,
        stuck_empty: bool,
        scan_calls: u64,
    }

    impl FakeMap {
        fn new(items: Vec<(CanonicalFlowKey, AllowFlowVal)>) -> Self {
            let mut order = Vec::with_capacity(items.len());
            let mut entries = HashMap::with_capacity(items.len());
            for (k, v) in items {
                order.push(k);
                entries.insert(k, v);
            }
            Self {
                order,
                entries,
                blocked: HashMap::new(),
                block_calls: Vec::new(),
                before_block_key: None,
                before_block_new_gen: 0,
                stuck_empty: false,
                fail_on_second: None,
                scan_calls: 0,
            }
        }
    }

    impl EvictMapOps for FakeMap {
        fn scan_allow_batch(
            &mut self,
            cursor: u64,
            out: &mut [AllowEntry],
        ) -> Result<ScanBatch, String> {
            self.scan_calls += 1;
            if matches!(self.fail_on_second, Some(Failure::Scan)) && self.scan_calls == 2 {
                return Err("read failed".into());
            }
            if self.stuck_empty {
                return Ok(ScanBatch {
                    written: 0,
                    next: Some(cursor),
                });
            }

            let start = usize::try_from(cursor).unwrap_or(self.order.len());
            let mut idx = start;
            let mut written = 0usize;
            while idx < self.order.len() && written < out.len() {
                let key = self.order[idx];
                idx += 1;
                if let Some(&val) = self.entries.get(&key) {
                    out[written] = AllowEntry { key, val };
                    written += 1;
                }
            }
            let done = idx >= self.order.len();
            Ok(ScanBatch {
                written,
                next: (!done).then_some(idx as u64),
            })
        }

        fn block_and_delete_if_gen_matches(
            &mut self,
            key: &CanonicalFlowKey,
            expected_flow_gen: u32,
            block: &BlockFlowVal,
        ) -> Result<bool, String> {
            self.block_calls.push(*key);
            if matches!(self.fail_on_second, Some(Failure::Move)) && self.block_calls.len() == 2 {
                return Err("move failed".into());
            }
            if self.before_block_key == Some(*key) {
                self.before_block_key = None;
                if let Some(live) = self.entries.get_mut(key) {
                    live.flow_gen = self.before_block_new_gen;
                }
            }

            let Some(live) = self.entries.get(key) else {
                return Ok(false);
            };
            if live.flow_gen != expected_flow_gen {
                return Ok(false);
            }
            self.entries.remove(key);
            self.blocked.insert(*key, *block);
            Ok(true)
        }
    }

    fn rule(priority: u32, id: &str, cel_expr: &str, action: RuleAction) -> RuleSpec {
        RuleSpec {
            priority,
            id: id.to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: Vec::new(),
            dst_ports: Vec::new(),
            cel_expr: cel_expr.to_owned(),
            action,
            mode: RuleMode::Enforce,
            max_packets: 0,
            max_bytes: 0,
        }
    }

    fn make_entry(
        src: (Ipv4Addr, u16),
        dst: (Ipv4Addr, u16),
        sni: &str,
        etld1: &str,
        ja4: &str,
        flow_gen: u32,
    ) -> (CanonicalFlowKey, AllowFlowVal) {
        let (key, _) = CanonicalFlowKey::from_ipv4(src.0, dst.0, src.1, dst.1, 6, 0);
        let hash_opt = |s: &str| {
            if s.is_empty() {
                0
            } else {
                fnv1a_64_ascii_lower(s.as_bytes())
            }
        };
        let val = AllowFlowVal {
            sni_hash: hash_opt(sni),
            etld1_hash: hash_opt(etld1),
            ja4_hash: hash_opt(ja4),
            flow_gen,
            state: AllowFlowState::ALLOW,
            ..AllowFlowVal::default()
        };
        (key, val)
    }

    fn multi_batch_entries() -> [(CanonicalFlowKey, AllowFlowVal); 5] {
        [
            make_entry(
                ([10, 0, 0, 1].into(), 50001),
                ([93, 184, 216, 1].into(), 443),
                "exact.bad.org",
                "bad.org",
                "other",
                11,
            ),
            make_entry(
                ([10, 0, 0, 2].into(), 50002),
                ([93, 184, 216, 2].into(), 443),
                "c2.evil.com",
                "evil.com",
                "other",
                22,
            ),
            make_entry(
                ([10, 0, 0, 3].into(), 50003),
                ([93, 184, 216, 3].into(), 443),
                "ok.example",
                "ok.example",
                "t13d1516h2_8daaf6152771_b186095e22b6",
                33,
            ),
            make_entry(
                ([10, 0, 0, 4].into(), 50004),
                ([93, 184, 216, 4].into(), 443),
                "safe.evil.com",
                "evil.com",
                "other",
                44,
            ),
            make_entry(
                ([10, 0, 0, 5].into(), 50005),
                ([93, 184, 216, 5].into(), 443),
                "cdn.good.org",
                "good.org",
                "other",
                55,
            ),
        ]
    }

    #[test]
    fn multi_batch_evicts_sni_wildcard_ja4_respects_allow_and_leaves_benign() {
        let snapshot = PolicyCompiler::compile(
            &[
                rule(
                    10,
                    "allow-safe",
                    r#"tls.sni == "safe.evil.com""#,
                    RuleAction::Allow,
                ),
                rule(
                    20,
                    "drop-sni",
                    r#"tls.sni == "exact.bad.org""#,
                    RuleAction::Drop,
                ),
                rule(
                    30,
                    "drop-wild",
                    r#"tls.sni.endsWith(".evil.com")"#,
                    RuleAction::Drop,
                ),
                rule(
                    40,
                    "drop-ja4",
                    r#"tls.ja4 == "t13d1516h2_8daaf6152771_b186095e22b6""#,
                    RuleAction::Drop,
                ),
            ],
            RuleAction::Allow,
        )
        .expect("compile policy");

        let [exact, wild, ja4, allowed, benign] = multi_batch_entries();

        let mut map = FakeMap::new(vec![exact, wild, ja4, allowed, benign]);
        let report = run_eviction_scan(
            &InspectionSnapshot::from(snapshot),
            &mut map,
            NonZeroUsize::new(2).unwrap(),
            1_000,
            300,
        )
        .unwrap();

        assert_eq!(
            report,
            EvictionReport {
                scanned: 5,
                batches: 3,
                matched: 3,
                evicted: 3,
                aba_skipped: 0,
            }
        );
        assert!(!map.entries.contains_key(&exact.0));
        assert!(!map.entries.contains_key(&wild.0));
        assert!(!map.entries.contains_key(&ja4.0));
        assert!(map.entries.contains_key(&allowed.0));
        assert!(map.entries.contains_key(&benign.0));
        assert_eq!(map.block_calls.len(), 3);
        assert_eq!(
            map.blocked[&exact.0],
            BlockFlowVal {
                flow_id: exact.1.sni_hash,
                expire_sec: 1_300,
                rule_id: 1,
                flow_gen: 11,
                reason: BlockReason::EVICTION,
                flags: 0,
            }
        );
        assert_eq!(
            (map.blocked[&wild.0].rule_id, map.blocked[&wild.0].flow_gen),
            (2, 22)
        );
        assert_eq!(
            (map.blocked[&ja4.0].rule_id, map.blocked[&ja4.0].flow_gen),
            (3, 33)
        );
    }

    #[test]
    fn reversed_canonical_endpoint_matches_directional_cidr_rule() {
        let mut drop_cidr = rule(10, "drop-src-cidr", "", RuleAction::Drop);
        drop_cidr.src_cidrs.push("198.51.100.0/24".to_owned());

        let snapshot = PolicyCompiler::compile(&[drop_cidr], RuleAction::Allow).expect("compile");

        // Canonical key sorts `10.0.0.1` into `ep0` and `198.51.100.42` into `ep1`,
        // so only the reversed `(ep1 -> ep0)` orientation matches `src_cidrs`.
        let entry = make_entry(
            ([198, 51, 100, 42].into(), 52000),
            ([10, 0, 0, 1].into(), 443),
            "a.example",
            "a.example",
            "",
            7,
        );
        assert_eq!(entry.0.ips().src(), std::net::IpAddr::from([10, 0, 0, 1]));
        assert_eq!(
            entry.0.ips().dst(),
            std::net::IpAddr::from([198, 51, 100, 42])
        );

        let mut map = FakeMap::new(vec![entry]);
        let report = run_eviction_scan(
            &InspectionSnapshot::from(snapshot),
            &mut map,
            NonZeroUsize::new(4).unwrap(),
            500,
            0,
        )
        .unwrap();

        assert_eq!(
            report,
            EvictionReport {
                scanned: 1,
                batches: 1,
                matched: 1,
                evicted: 1,
                aba_skipped: 0,
            }
        );
        assert_eq!(map.blocked[&entry.0].expire_sec, 0);
        assert_eq!(map.blocked[&entry.0].rule_id, 0);
    }

    #[test]
    fn reversed_orientation_respects_higher_priority_allow() {
        let mut allow_rule = rule(10, "allow-peer", "", RuleAction::Allow);
        allow_rule.src_cidrs.push("198.51.100.42/32".to_owned());
        allow_rule.dst_cidrs.push("10.0.0.1/32".to_owned());

        let mut drop_rule = rule(20, "drop-dst", "", RuleAction::Drop);
        drop_rule.dst_cidrs.push("10.0.0.1/32".to_owned());

        let snapshot =
            PolicyCompiler::compile(&[allow_rule, drop_rule], RuleAction::Allow).expect("compile");
        let entry = make_entry(
            ([198, 51, 100, 42].into(), 52000),
            ([10, 0, 0, 1].into(), 443),
            "",
            "",
            "",
            3,
        );
        let mut map = FakeMap::new(vec![entry]);
        let report = run_eviction_scan(
            &InspectionSnapshot::from(snapshot),
            &mut map,
            NonZeroUsize::new(4).unwrap(),
            500,
            60,
        )
        .unwrap();

        assert_eq!(report.matched, 0);
        assert_eq!(report.evicted, 0);
        assert!(map.entries.contains_key(&entry.0));
    }

    #[test]
    fn backend_errors_keep_partial_progress_without_counting_an_aba_skip() {
        let items = multi_batch_entries();
        for (failure, reason, processed) in [
            (Failure::Scan, "read failed", 1),
            (Failure::Move, "move failed", 2),
        ] {
            let mut map = FakeMap::new(items.to_vec());
            map.fail_on_second = Some(failure);
            let err = scan(&mut map, NonZeroUsize::MIN, 1, 60, |_| {
                Some(Revocation {
                    rule_index: Some(7),
                })
            })
            .unwrap_err();
            assert_eq!(err.reason, reason);
            assert_eq!(
                err.progress,
                EvictionReport {
                    batches: 2,
                    scanned: processed,
                    matched: processed,
                    evicted: 1,
                    aba_skipped: 0,
                }
            );
            assert!(map.blocked.contains_key(&items[0].0));
            assert!(map.entries.contains_key(&items[1].0));
            assert_eq!(map.blocked.len(), 1);

            // A fresh traversal finishes the remaining entries after the
            // transient failure. It must not evict the first key twice.
            map.fail_on_second = None;
            let retry = scan(&mut map, NonZeroUsize::MIN, 2, 60, |_| {
                Some(Revocation {
                    rule_index: Some(7),
                })
            })
            .unwrap();
            assert_eq!(retry.evicted as usize, items.len() - 1);
            assert!(map.entries.is_empty());
        }
    }

    #[test]
    fn aba_flow_gen_mismatch_is_skipped_without_eviction() {
        let snapshot = PolicyCompiler::compile(
            &[rule(
                10,
                "drop-sni",
                r#"tls.sni == "stale.bad""#,
                RuleAction::Drop,
            )],
            RuleAction::Allow,
        )
        .expect("compile");

        let entry = make_entry(
            ([10, 0, 0, 9].into(), 44444),
            ([203, 0, 113, 9].into(), 443),
            "stale.bad",
            "stale.bad",
            "",
            7,
        );
        let mut map = FakeMap::new(vec![entry]);
        map.before_block_key = Some(entry.0);
        map.before_block_new_gen = 8;

        let report = run_eviction_scan(
            &InspectionSnapshot::from(snapshot),
            &mut map,
            NonZeroUsize::new(4).unwrap(),
            100,
            60,
        )
        .unwrap();

        assert_eq!(
            report,
            EvictionReport {
                scanned: 1,
                batches: 1,
                matched: 1,
                evicted: 0,
                aba_skipped: 1,
            }
        );
        assert_eq!(map.entries[&entry.0].flow_gen, 8);
        assert!(map.blocked.is_empty());
    }

    #[test]
    fn non_allow_states_are_scanned_but_not_evicted() {
        let snapshot = PolicyCompiler::compile(
            &[rule(
                10,
                "drop-sni",
                r#"tls.sni == "bad.example""#,
                RuleAction::Drop,
            )],
            RuleAction::Allow,
        )
        .expect("compile");

        let mut probing = make_entry(
            ([10, 0, 0, 1].into(), 40001),
            ([198, 51, 100, 1].into(), 443),
            "bad.example",
            "bad.example",
            "",
            1,
        );
        probing.1.state = AllowFlowState::PROBING;

        let mut closing = make_entry(
            ([10, 0, 0, 2].into(), 40002),
            ([198, 51, 100, 2].into(), 443),
            "bad.example",
            "bad.example",
            "",
            2,
        );
        closing.1.state = AllowFlowState::CLOSING;

        let mut map = FakeMap::new(vec![probing, closing]);
        let report = run_eviction_scan(
            &InspectionSnapshot::from(snapshot),
            &mut map,
            NonZeroUsize::new(4).unwrap(),
            10,
            60,
        )
        .unwrap();

        assert_eq!(report.scanned, 2);
        assert_eq!(report.matched, 0);
        assert_eq!(report.evicted, 0);
        assert_eq!(map.block_calls, []);
    }

    #[test]
    fn zero_count_with_not_done_terminates_without_spinning() {
        let snapshot = PolicyCompiler::compile(
            &[rule(
                10,
                "drop-sni",
                r#"tls.sni == "bad.example""#,
                RuleAction::Drop,
            )],
            RuleAction::Allow,
        )
        .expect("compile");

        let mut map = FakeMap::new(Vec::new());
        map.stuck_empty = true;

        let report = run_eviction_scan(
            &InspectionSnapshot::from(snapshot),
            &mut map,
            NonZeroUsize::MIN,
            10,
            60,
        )
        .unwrap_err()
        .progress;

        assert_eq!(
            report,
            EvictionReport {
                scanned: 0,
                batches: 1,
                matched: 0,
                evicted: 0,
                aba_skipped: 0,
            }
        );
        assert_eq!(map.scan_calls, 1);
    }

    #[test]
    fn empty_eviction_index_skips_map_scan() {
        let snapshot = PolicyCompiler::compile(
            &[rule(
                10,
                "allow-only",
                r#"tls.sni == "ok.example""#,
                RuleAction::Allow,
            )],
            RuleAction::Allow,
        )
        .expect("compile");

        let entry = make_entry(
            ([10, 0, 0, 1].into(), 40001),
            ([198, 51, 100, 1].into(), 443),
            "ok.example",
            "ok.example",
            "",
            1,
        );
        let mut map = FakeMap::new(vec![entry]);

        let report = run_eviction_scan(
            &InspectionSnapshot::from(snapshot),
            &mut map,
            NonZeroUsize::new(4).unwrap(),
            10,
            60,
        )
        .unwrap();

        assert_eq!(report, EvictionReport::default());
        assert_eq!(map.scan_calls, 0);
    }

    fn revoked_sets(domains: &str, ja4: &str) -> LiveDataSetStore {
        use thunderwall_policy::LiveDataSetKind;
        let mut datasets = LiveDataSetStore::new();
        datasets
            .apply_patch(
                domains,
                LiveDataSetKind::Domain,
                &["exact.bad.org".into(), "*.evil.com".into()],
                &[],
                true,
            )
            .unwrap();
        datasets
            .apply_patch(
                ja4,
                LiveDataSetKind::Ja4,
                &["t13d1516h2_8daaf6152771_b186095e22b6".into()],
                &[],
                true,
            )
            .unwrap();
        datasets
    }

    #[test]
    fn implicit_denies_apply_to_stored_fingerprints_without_cel_rules() {
        let datasets = revoked_sets("domain_deny", "ja4_deny");
        let snapshot = PolicyCompiler::compile(&[], RuleAction::Allow).unwrap();
        let mut entries = multi_batch_entries().to_vec();
        for (port, sni) in [(52001, "evil.com"), (52002, "")] {
            entries.push(make_entry(
                ([10, 0, 0, 7].into(), port),
                ([192, 0, 2, 7].into(), 443),
                sni,
                if sni.is_empty() { "" } else { "evil.com" },
                "",
                999,
            ));
        }
        let mut map = FakeMap::new(entries.clone());
        let report = run_eviction_scan(
            &InspectionSnapshot::new(snapshot, datasets),
            &mut map,
            NonZeroUsize::MIN,
            10,
            60,
        )
        .unwrap();
        assert_eq!(report.evicted, 4);
        for (i, (key, _)) in entries.iter().enumerate() {
            if i < 4 {
                assert_eq!(map.blocked[key].rule_id, NO_MATCHED_RULE);
            } else {
                assert!(map.entries.contains_key(key));
            }
        }
    }

    #[test]
    fn named_dataset_rules_respect_a_higher_priority_allow() {
        let datasets = revoked_sets("revoked_names", "revoked_ja4");
        let snapshot = PolicyCompiler::compile(
            &[
                rule(
                    1,
                    "allow-safe",
                    r#"tls.sni == "safe.evil.com""#,
                    RuleAction::Allow,
                ),
                rule(
                    10,
                    "drop-dom-ds",
                    r#"tls.sni.inDataSet("revoked_names")"#,
                    RuleAction::Drop,
                ),
                rule(
                    20,
                    "drop-ja4-ds",
                    r#"tls.ja4.inDataSet("revoked_ja4")"#,
                    RuleAction::Drop,
                ),
            ],
            RuleAction::Allow,
        )
        .expect("compile");

        let [e_exact, e_wild, e_ja4, e_allow, e_ok] = multi_batch_entries();
        let mut map = FakeMap::new(vec![e_exact, e_wild, e_allow, e_ja4, e_ok]);
        let (batch2, batch4) = (NonZeroUsize::new(2).unwrap(), NonZeroUsize::new(4).unwrap());
        // Without datasets, InDataSet evaluates to Unknown -> nothing evicted.
        assert_eq!(
            run_eviction_scan(
                &InspectionSnapshot::from(snapshot.clone()),
                &mut map,
                batch4,
                10,
                60
            )
            .unwrap()
            .evicted,
            0
        );
        let report = run_eviction_scan(
            &InspectionSnapshot::new(snapshot, datasets),
            &mut map,
            batch2,
            10,
            60,
        )
        .unwrap();
        assert_eq!(report.evicted, 3);
        assert!(map.blocked.contains_key(&e_exact.0));
        assert!(map.blocked.contains_key(&e_wild.0));
        assert!(map.blocked.contains_key(&e_ja4.0));
        assert!(!map.blocked.contains_key(&e_allow.0));
        assert!(!map.blocked.contains_key(&e_ok.0));
    }

    #[test]
    fn stage0_interval_union_matches_linear_lookup_at_prefix_boundaries() {
        let mut targets = Vec::new();
        for n in 0..=u8::MAX {
            targets.push(IpCidr::V4(
                Ipv4Cidr::new([192, n, n, n].into(), 24).unwrap(),
            ));
            targets.push(IpCidr::V6(Ipv6Cidr::new([n; 16].into(), 120).unwrap()));
        }
        for s in [
            "192.0.0.0/9",
            "192.1.0.0/16",
            "192.0.0.0/9",
            "255.255.255.255/32",
            "ffff::/16",
        ] {
            targets.push(IpCidr::parse(s).unwrap());
        }
        let index: Stage0Targets = targets.iter().copied().collect();
        for &cidr in &targets {
            match cidr {
                IpCidr::V4(net) => {
                    let (lo, hi) = net.range();
                    for ip in [lo.saturating_sub(1), lo, hi, hi.saturating_add(1)] {
                        let addr = std::net::IpAddr::V4(ip.into());
                        assert_eq!(
                            contains(&index.v4, ip),
                            targets.iter().any(|c| c.contains(addr))
                        );
                    }
                }
                IpCidr::V6(net) => {
                    let (lo, hi) = net.range();
                    for ip in [lo.saturating_sub(1), lo, hi, hi.saturating_add(1)] {
                        let addr = std::net::IpAddr::V6(ip.into());
                        assert_eq!(
                            contains(&index.v6, ip),
                            targets.iter().any(|c| c.contains(addr))
                        );
                    }
                }
            }
        }
        targets.extend([IpCidr::V4(Ipv4Cidr::ALL), IpCidr::V6(Ipv6Cidr::ALL)]);
        let index: Stage0Targets = targets.into_iter().collect();
        assert_eq!(index.v4, [(0, u32::MAX)]);
        assert_eq!(index.v6, [(0, u128::MAX)]);
    }

    #[test]
    fn run_stage0_dataset_eviction_scan_evicts_matching_v4_v6_cidrs_and_ip_tags() {
        let e_v4_ip = make_entry(
            ([10, 0, 0, 1].into(), 40001),
            ([203, 0, 113, 9].into(), 443),
            "",
            "",
            "",
            1,
        );
        let e_v4_cidr = make_entry(
            ([198, 51, 100, 42].into(), 40002),
            ([10, 0, 0, 2].into(), 443),
            "",
            "",
            "",
            1,
        );
        let v6_key = CanonicalFlowKey::from_ipv6(
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
            ]
            .into(),
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
            ]
            .into(),
            50000,
            443,
            6,
            0,
        )
        .0;
        let e_v6 = (
            v6_key,
            AllowFlowVal {
                state: AllowFlowState::ALLOW,
                flow_gen: 1,
                ..AllowFlowVal::default()
            },
        );
        let e_clean = make_entry(
            ([10, 0, 0, 9].into(), 40009),
            ([1, 1, 1, 1].into(), 443),
            "",
            "",
            "",
            1,
        );
        let mut map = FakeMap::new(vec![e_v4_ip, e_v4_cidr, e_v6, e_clean]);

        let empty =
            run_stage0_dataset_eviction_scan([], &mut map, NonZeroUsize::new(4).unwrap(), 10, 60)
                .unwrap();
        assert_eq!(empty, EvictionReport::default());
        assert_eq!(map.scan_calls, 0);

        let v6_prefix = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let report = run_stage0_dataset_eviction_scan(
            [
                IpCidr::V4(Ipv4Cidr::new([198, 51, 100, 0].into(), 24).unwrap()),
                IpCidr::V6(Ipv6Cidr::new(v6_prefix.into(), 32).unwrap()),
                IpCidr::V4(Ipv4Cidr::new([203, 0, 113, 9].into(), 32).unwrap()),
            ],
            &mut map,
            NonZeroUsize::new(2).unwrap(),
            10,
            60,
        )
        .unwrap();
        assert_eq!(report.evicted, 3);
        assert!(map.blocked.contains_key(&e_v4_ip.0));
        assert!(map.blocked.contains_key(&e_v4_cidr.0));
        assert!(map.blocked.contains_key(&e_v6.0));
        assert!(!map.blocked.contains_key(&e_clean.0));
    }
}
