//! Zero-thundering-herd Core 0 background scanner for L0 `ALLOW_FLOW_MAP` eviction.
//!
//! When an urgent policy update (`evict_existing = true`) is applied, Core 0 iterates
//! `ALLOW_FLOW_MAP` in fixed-size batches, compares each established flow's compact L3/L4
//! and fingerprint hashes (`sni_hash`, `etld1_hash`, `ja4_hash`, `app_proto_id`) against
//! the new [`PolicySnapshot`], and atomically writes matching flows to `BLOCK_FLOW_MAP`
//! while deleting the stale `ALLOW_FLOW_MAP` entry only when `flow_gen` still matches.
//!
//! Non-matching flows are left completely untouched, avoiding global epoch churn and XSK
//! thundering herds.
//!
//! # Canonical Direction Semantics
//!
//! [`CanonicalFlowKey`] intentionally omits packet direction (`ep0` is simply the
//! lexicographically smaller `(ip, port)` tuple), and [`AllowFlowVal`] does not store
//! `is_forward`. Therefore [`run_eviction_scan`] evaluates
//! [`PolicySnapshot::should_evict_established`] in **both** endpoint orientations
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

use thunderwall_common::{AllowFlowVal, BlockFlowVal, CanonicalFlowKey, FLOW_STATE_ALLOW};
use thunderwall_policy::{EstablishedFingerprint, LiveDataSetStore, PolicySnapshot};

/// `BlockFlowVal::reason` tag emitted for Core 0 policy-triggered established-flow evictions.
const EVICT_BLOCK_REASON: u16 = 2;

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
    /// Entries in [`FLOW_STATE_ALLOW`] that matched an eviction-eligible `Drop` rule.
    pub matched: u64,
    /// Matched entries successfully moved to `BLOCK_FLOW_MAP` and deleted from `ALLOW_FLOW_MAP`.
    pub evicted: u64,
    /// Matched entries skipped because `flow_gen` changed or the entry disappeared (ABA guard).
    pub aba_skipped: u64,
}

/// Abstraction over L0 `ALLOW_FLOW_MAP` / `BLOCK_FLOW_MAP` batch operations.
///
/// Live Linux deployments back this with `BPF_MAP_LOOKUP_BATCH` and a `flow_gen`-checked
/// `BPF_PROG_TYPE_SYSCALL` (or serialized) delete/block helper; unit tests supply an
/// in-memory fake.
pub trait EvictMapOps {
    /// Scans up to `out.len()` entries starting at `cursor`.
    ///
    /// Returns `(next_cursor, count, done)`, where `count` is the number of populated
    /// leading slots in `out` and `done == true` signals that iteration has finished.
    fn scan_allow_batch(&mut self, cursor: u64, out: &mut [AllowEntry]) -> (u64, usize, bool);

    /// Inserts `block` into `BLOCK_FLOW_MAP` and deletes `key` from `ALLOW_FLOW_MAP` only
    /// if the current `ALLOW_FLOW_MAP` entry still has `flow_gen == expected_flow_gen`.
    ///
    /// Returns `false` when the entry is missing or its `flow_gen` no longer matches (ABA).
    fn block_and_delete_if_gen_matches(
        &mut self,
        key: &CanonicalFlowKey,
        expected_flow_gen: u32,
        block: &BlockFlowVal,
    ) -> bool;
}

/// Maps a canonical L0 [`AllowEntry`] to an [`EstablishedFingerprint`] with `ep0 -> ep1`.
///
/// Because [`CanonicalFlowKey`] does not encode initiator direction, [`run_eviction_scan`]
/// checks both this orientation and the endpoint-swapped orientation `(ep1 -> ep0)`.
pub const fn fingerprint_from_allow(entry: &AllowEntry) -> EstablishedFingerprint {
    EstablishedFingerprint {
        src_ip: entry.key.ep0_ip,
        dst_ip: entry.key.ep1_ip,
        ip_version: entry.key.ip_version,
        ip_proto: entry.key.ip_proto,
        src_port: entry.key.ep0_port,
        dst_port: entry.key.ep1_port,
        vlan_id: entry.key.vlan_id,
        sni_hash: entry.val.sni_hash,
        etld1_hash: entry.val.etld1_hash,
        ja4_hash: entry.val.ja4_hash,
        app_proto_id: entry.val.app_proto_id,
    }
}

const fn swap_endpoints(fp: EstablishedFingerprint) -> EstablishedFingerprint {
    EstablishedFingerprint {
        src_ip: fp.dst_ip,
        dst_ip: fp.src_ip,
        src_port: fp.dst_port,
        dst_port: fp.src_port,
        ..fp
    }
}

/// Scans `ALLOW_FLOW_MAP` in reused batches of `batch_size.max(1)` entries and evicts
/// established flows matching `snapshot`'s eviction-eligible `Enforce` `Drop` rules.
///
/// Note: `thunderwall-policy` exposes `should_evict_established` on [`PolicySnapshot`]
/// (combining its `BitVectorIndex`, rule priorities, and compiled `EvictionIndex`), so
/// this scanner accepts `&PolicySnapshot` directly.
///
/// When `snapshot.eviction_index().is_empty()`, returns [`EvictionReport::default`]
/// without issuing any map scan calls. If `ops.scan_allow_batch` returns
/// `count == 0 && !done`, the loop terminates immediately rather than spinning.
///
/// Setting `block_ttl_sec == 0` writes `expire_sec = 0` (no TTL expiry); otherwise
/// `expire_sec = now_sec.saturating_add(block_ttl_sec)`.
pub fn run_eviction_scan(
    snapshot: &PolicySnapshot,
    ops: &mut impl EvictMapOps,
    batch_size: usize,
    now_sec: u32,
    block_ttl_sec: u32,
) -> EvictionReport {
    run_eviction_scan_with_datasets(snapshot, None, ops, batch_size, now_sec, block_ttl_sec)
}

/// Scans `ALLOW_FLOW_MAP` in reused batches and evicts established flows matching `snapshot`
/// with live `DOMAIN`/`JA4` dataset resolution via `datasets`.
pub fn run_eviction_scan_with_datasets(
    snapshot: &PolicySnapshot,
    datasets: Option<&LiveDataSetStore>,
    ops: &mut impl EvictMapOps,
    batch_size: usize,
    now_sec: u32,
    block_ttl_sec: u32,
) -> EvictionReport {
    let mut report = EvictionReport::default();
    if snapshot.eviction_index().is_empty() {
        return report;
    }

    let mut scratch = vec![AllowEntry::default(); batch_size.max(1)];
    let mut cursor = 0u64;
    let expire_sec = if block_ttl_sec == 0 {
        0
    } else {
        now_sec.saturating_add(block_ttl_sec)
    };

    loop {
        let (next_cursor, count, done) = ops.scan_allow_batch(cursor, &mut scratch);
        report.batches = report.batches.saturating_add(1);
        cursor = next_cursor;

        let valid_count = count.min(scratch.len());
        for entry in &scratch[..valid_count] {
            report.scanned = report.scanned.saturating_add(1);
            if entry.val.state != FLOW_STATE_ALLOW {
                continue;
            }

            let fp_fwd = fingerprint_from_allow(entry);
            let fp_rev = swap_endpoints(fp_fwd);
            let matched_rule = match (
                snapshot.should_evict_established_with_datasets(&fp_fwd, datasets),
                snapshot.should_evict_established_with_datasets(&fp_rev, datasets),
            ) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            };

            let Some(rule_id) = matched_rule else {
                continue;
            };
            report.matched = report.matched.saturating_add(1);

            let block = BlockFlowVal {
                flow_id: entry.val.sni_hash,
                expire_sec,
                rule_id: u32::try_from(rule_id).unwrap_or(u32::MAX),
                flow_gen: entry.val.flow_gen,
                reason: EVICT_BLOCK_REASON,
                flags: 0,
            };

            if ops.block_and_delete_if_gen_matches(&entry.key, entry.val.flow_gen, &block) {
                report.evicted = report.evicted.saturating_add(1);
            } else {
                report.aba_skipped = report.aba_skipped.saturating_add(1);
            }
        }

        if done || valid_count == 0 {
            break;
        }
    }

    report
}

fn ipv4_matches_prefix(ip: &[u8; 16], prefix_len: u8, addr: &[u8; 4]) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len > 32 {
        return false;
    }
    let mask = u32::MAX << (32 - prefix_len);
    let ip_u32 = u32::from_be_bytes([ip[0], ip[1], ip[2], ip[3]]);
    let addr_u32 = u32::from_be_bytes(*addr);
    (ip_u32 & mask) == (addr_u32 & mask)
}

fn ipv6_matches_prefix(ip: &[u8; 16], prefix_len: u8, addr: &[u8; 16]) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len > 128 {
        return false;
    }
    let mask = u128::MAX << (128 - prefix_len);
    (u128::from_be_bytes(*ip) & mask) == (u128::from_be_bytes(*addr) & mask)
}

fn entry_matches_stage0_targets(
    entry: &AllowEntry,
    cidrs_v4: &[(u8, [u8; 4])],
    cidrs_v6: &[(u8, [u8; 16])],
    ips_v4: &[[u8; 4]],
) -> bool {
    match entry.key.ip_version {
        4 => {
            let ep0 = [
                entry.key.ep0_ip[0],
                entry.key.ep0_ip[1],
                entry.key.ep0_ip[2],
                entry.key.ep0_ip[3],
            ];
            let ep1 = [
                entry.key.ep1_ip[0],
                entry.key.ep1_ip[1],
                entry.key.ep1_ip[2],
                entry.key.ep1_ip[3],
            ];
            ips_v4.iter().any(|ip| *ip == ep0 || *ip == ep1)
                || cidrs_v4.iter().any(|&(plen, addr)| {
                    ipv4_matches_prefix(&entry.key.ep0_ip, plen, &addr)
                        || ipv4_matches_prefix(&entry.key.ep1_ip, plen, &addr)
                })
        }
        6 => cidrs_v6.iter().any(|&(plen, addr)| {
            ipv6_matches_prefix(&entry.key.ep0_ip, plen, &addr)
                || ipv6_matches_prefix(&entry.key.ep1_ip, plen, &addr)
        }),
        _ => false,
    }
}

/// Scans `ALLOW_FLOW_MAP` and evicts `FLOW_STATE_ALLOW` flows whose endpoints match any newly
/// upserted Stage 0 deny CIDR or IPv4 entity-tag entry.
pub fn run_stage0_dataset_eviction_scan(
    cidrs_v4: &[(u8, [u8; 4])],
    cidrs_v6: &[(u8, [u8; 16])],
    ips_v4: &[[u8; 4]],
    ops: &mut impl EvictMapOps,
    batch_size: usize,
    now_sec: u32,
    block_ttl_sec: u32,
) -> EvictionReport {
    let mut report = EvictionReport::default();
    if cidrs_v4.is_empty() && cidrs_v6.is_empty() && ips_v4.is_empty() {
        return report;
    }

    let mut scratch = vec![AllowEntry::default(); batch_size.max(1)];
    let mut cursor = 0u64;
    let expire_sec = if block_ttl_sec == 0 {
        0
    } else {
        now_sec.saturating_add(block_ttl_sec)
    };

    loop {
        let (next_cursor, count, done) = ops.scan_allow_batch(cursor, &mut scratch);
        report.batches = report.batches.saturating_add(1);
        cursor = next_cursor;

        let valid_count = count.min(scratch.len());
        for entry in &scratch[..valid_count] {
            report.scanned = report.scanned.saturating_add(1);
            if entry.val.state != FLOW_STATE_ALLOW
                || !entry_matches_stage0_targets(entry, cidrs_v4, cidrs_v6, ips_v4)
            {
                continue;
            }
            report.matched = report.matched.saturating_add(1);
            let block = BlockFlowVal {
                flow_id: entry.val.sni_hash,
                expire_sec,
                rule_id: 0,
                flow_gen: entry.val.flow_gen,
                reason: EVICT_BLOCK_REASON,
                flags: 0,
            };
            if ops.block_and_delete_if_gen_matches(&entry.key, entry.val.flow_gen, &block) {
                report.evicted = report.evicted.saturating_add(1);
            } else {
                report.aba_skipped = report.aba_skipped.saturating_add(1);
            }
        }

        if done || valid_count == 0 {
            break;
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use thunderwall_common::hash::fnv1a_64_ascii_lower;
    use thunderwall_common::{FLOW_STATE_CLOSING, FLOW_STATE_PROBING};
    use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

    use super::*;

    struct FakeMap {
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
                scan_calls: 0,
            }
        }
    }

    impl EvictMapOps for FakeMap {
        fn scan_allow_batch(&mut self, cursor: u64, out: &mut [AllowEntry]) -> (u64, usize, bool) {
            self.scan_calls += 1;
            if self.stuck_empty {
                return (cursor, 0, false);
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
            (idx as u64, written, done)
        }

        fn block_and_delete_if_gen_matches(
            &mut self,
            key: &CanonicalFlowKey,
            expected_flow_gen: u32,
            block: &BlockFlowVal,
        ) -> bool {
            self.block_calls.push(*key);
            if self.before_block_key == Some(*key) {
                self.before_block_key = None;
                if let Some(live) = self.entries.get_mut(key) {
                    live.flow_gen = self.before_block_new_gen;
                }
            }

            let Some(live) = self.entries.get(key) else {
                return false;
            };
            if live.flow_gen != expected_flow_gen {
                return false;
            }
            self.entries.remove(key);
            self.blocked.insert(*key, *block);
            true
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
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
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
            state: FLOW_STATE_ALLOW,
            ..AllowFlowVal::default()
        };
        (key, val)
    }

    fn multi_batch_entries() -> [(CanonicalFlowKey, AllowFlowVal); 5] {
        [
            make_entry(
                ([10, 0, 0, 1], 50001),
                ([93, 184, 216, 1], 443),
                "exact.bad.org",
                "bad.org",
                "other",
                11,
            ),
            make_entry(
                ([10, 0, 0, 2], 50002),
                ([93, 184, 216, 2], 443),
                "c2.evil.com",
                "evil.com",
                "other",
                22,
            ),
            make_entry(
                ([10, 0, 0, 3], 50003),
                ([93, 184, 216, 3], 443),
                "ok.example",
                "ok.example",
                "t13d1516h2_8daaf6152771_b186095e22b6",
                33,
            ),
            make_entry(
                ([10, 0, 0, 4], 50004),
                ([93, 184, 216, 4], 443),
                "safe.evil.com",
                "evil.com",
                "other",
                44,
            ),
            make_entry(
                ([10, 0, 0, 5], 50005),
                ([93, 184, 216, 5], 443),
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
        let report = run_eviction_scan(&snapshot, &mut map, 2, 1_000, 300);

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
                reason: 2,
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
            ([198, 51, 100, 42], 52000),
            ([10, 0, 0, 1], 443),
            "a.example",
            "a.example",
            "",
            7,
        );
        assert_eq!(entry.0.ep0_ip[..4], [10, 0, 0, 1]);
        assert_eq!(entry.0.ep1_ip[..4], [198, 51, 100, 42]);

        let mut map = FakeMap::new(vec![entry]);
        let report = run_eviction_scan(&snapshot, &mut map, 4, 500, 0);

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
            ([198, 51, 100, 42], 52000),
            ([10, 0, 0, 1], 443),
            "",
            "",
            "",
            3,
        );
        let mut map = FakeMap::new(vec![entry]);
        let report = run_eviction_scan(&snapshot, &mut map, 4, 500, 60);

        assert_eq!(report.matched, 0);
        assert_eq!(report.evicted, 0);
        assert!(map.entries.contains_key(&entry.0));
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
            ([10, 0, 0, 9], 44444),
            ([203, 0, 113, 9], 443),
            "stale.bad",
            "stale.bad",
            "",
            7,
        );
        let mut map = FakeMap::new(vec![entry]);
        map.before_block_key = Some(entry.0);
        map.before_block_new_gen = 8;

        let report = run_eviction_scan(&snapshot, &mut map, 4, 100, 60);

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
            ([10, 0, 0, 1], 40001),
            ([198, 51, 100, 1], 443),
            "bad.example",
            "bad.example",
            "",
            1,
        );
        probing.1.state = FLOW_STATE_PROBING;

        let mut closing = make_entry(
            ([10, 0, 0, 2], 40002),
            ([198, 51, 100, 2], 443),
            "bad.example",
            "bad.example",
            "",
            2,
        );
        closing.1.state = FLOW_STATE_CLOSING;

        let mut map = FakeMap::new(vec![probing, closing]);
        let report = run_eviction_scan(&snapshot, &mut map, 4, 10, 60);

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

        let report = run_eviction_scan(&snapshot, &mut map, 0, 10, 60);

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
            ([10, 0, 0, 1], 40001),
            ([198, 51, 100, 1], 443),
            "ok.example",
            "ok.example",
            "",
            1,
        );
        let mut map = FakeMap::new(vec![entry]);

        let report = run_eviction_scan(&snapshot, &mut map, 4, 10, 60);

        assert_eq!(report, EvictionReport::default());
        assert_eq!(map.scan_calls, 0);
    }

    #[test]
    fn run_eviction_scan_with_datasets_evicts_in_dataset_and_respects_allow() {
        let mut datasets = LiveDataSetStore::new();
        datasets
            .apply_patch(
                "domain_deny",
                thunderwall_policy::LiveDataSetKind::Domain,
                &["evil.example".to_owned(), "*.bad.org".to_owned()],
                &[],
                false,
            )
            .unwrap();
        datasets
            .apply_patch(
                "ja4_deny",
                thunderwall_policy::LiveDataSetKind::Ja4,
                &["t13d1516h2_bad_fp".to_owned()],
                &[],
                false,
            )
            .unwrap();

        let snapshot = PolicyCompiler::compile(
            &[
                rule(
                    1,
                    "allow-safe",
                    r#"tls.sni == "safe.bad.org""#,
                    RuleAction::Allow,
                ),
                rule(
                    10,
                    "drop-dom-ds",
                    r#"tls.sni.inDataSet("domain_deny")"#,
                    RuleAction::Drop,
                ),
                rule(
                    20,
                    "drop-ja4-ds",
                    r#"tls.ja4.inDataSet("ja4_deny")"#,
                    RuleAction::Drop,
                ),
            ],
            RuleAction::Allow,
        )
        .expect("compile");

        let e_exact = make_entry(
            ([10, 0, 0, 1], 41001),
            ([198, 51, 100, 1], 443),
            "evil.example",
            "evil.example",
            "",
            1,
        );
        let e_wild = make_entry(
            ([10, 0, 0, 2], 41002),
            ([198, 51, 100, 2], 443),
            "sub.bad.org",
            "bad.org",
            "",
            1,
        );
        let e_allow = make_entry(
            ([10, 0, 0, 3], 41003),
            ([198, 51, 100, 3], 443),
            "safe.bad.org",
            "bad.org",
            "",
            1,
        );
        let e_ja4 = make_entry(
            ([10, 0, 0, 4], 41004),
            ([198, 51, 100, 4], 443),
            "innocent.example",
            "innocent.example",
            "t13d1516h2_bad_fp",
            1,
        );
        let e_ok = make_entry(
            ([10, 0, 0, 5], 41005),
            ([198, 51, 100, 5], 443),
            "good.example",
            "good.example",
            "",
            1,
        );

        let mut map = FakeMap::new(vec![e_exact, e_wild, e_allow, e_ja4, e_ok]);
        // Without datasets, InDataSet evaluates to Unknown -> nothing evicted.
        assert_eq!(
            run_eviction_scan_with_datasets(&snapshot, None, &mut map, 4, 10, 60).evicted,
            0
        );
        let report =
            run_eviction_scan_with_datasets(&snapshot, Some(&datasets), &mut map, 2, 10, 60);
        assert_eq!(report.evicted, 3);
        assert!(map.blocked.contains_key(&e_exact.0));
        assert!(map.blocked.contains_key(&e_wild.0));
        assert!(map.blocked.contains_key(&e_ja4.0));
        assert!(!map.blocked.contains_key(&e_allow.0));
        assert!(!map.blocked.contains_key(&e_ok.0));
    }

    #[test]
    fn run_stage0_dataset_eviction_scan_evicts_matching_v4_v6_cidrs_and_ip_tags() {
        let e_v4_ip = make_entry(
            ([10, 0, 0, 1], 40001),
            ([203, 0, 113, 9], 443),
            "",
            "",
            "",
            1,
        );
        let e_v4_cidr = make_entry(
            ([198, 51, 100, 42], 40002),
            ([10, 0, 0, 2], 443),
            "",
            "",
            "",
            1,
        );
        let v6_key = CanonicalFlowKey::from_endpoints(
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
            ],
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
            ],
            50000,
            443,
            6,
            6,
            0,
        )
        .0;
        let e_v6 = (
            v6_key,
            AllowFlowVal {
                state: FLOW_STATE_ALLOW,
                flow_gen: 1,
                ..AllowFlowVal::default()
            },
        );
        let e_clean = make_entry(([10, 0, 0, 9], 40009), ([1, 1, 1, 1], 443), "", "", "", 1);
        let mut map = FakeMap::new(vec![e_v4_ip, e_v4_cidr, e_v6, e_clean]);

        let empty = run_stage0_dataset_eviction_scan(&[], &[], &[], &mut map, 4, 10, 60);
        assert_eq!(empty, EvictionReport::default());
        assert_eq!(map.scan_calls, 0);

        let v6_prefix = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let report = run_stage0_dataset_eviction_scan(
            &[(24, [198, 51, 100, 0])],
            &[(32, v6_prefix)],
            &[[203, 0, 113, 9]],
            &mut map,
            2,
            10,
            60,
        );
        assert_eq!(report.evicted, 3);
        assert!(map.blocked.contains_key(&e_v4_ip.0));
        assert!(map.blocked.contains_key(&e_v4_cidr.0));
        assert!(map.blocked.contains_key(&e_v6.0));
        assert!(!map.blocked.contains_key(&e_clean.0));
    }
}
