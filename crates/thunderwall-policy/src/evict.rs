//! Zero-thundering-herd established-flow fingerprint re-evaluation index.
//!
//! Designed for Core 0 background `BPF_MAP_LOOKUP_BATCH` scans of L0 `AllowFlowMap` entries
//! when an urgent policy update (`evict_existing = true`) is applied.
//!
//! # Honest Scope & Semantics (`docs/architecture.md` §6.3)
//!
//! Established L0 entries only retain compact L3/L4 tuple metadata and three 64-bit ASCII
//! case-insensitive FNV-1a hashes: `sni_hash`, `etld1_hash`, and `ja4_hash` (plus
//! `app_proto_id`). Consequently:
//!
//! - **Supported predicates**: L3/L4 fields (`src.ip`, `dst.ip`, `ip.proto`, `dst.port`,
//!   `src.port`, `vlan.id`), exact `tls.sni` (`==`, `!=`, `in`), exact `tls.etld1`
//!   (`==`, `!=`, `in`), registrable-domain wildcard `tls.sni.endsWith(".<etld1>")` matched
//!   via `etld1_hash` (excluding bare apex `sni_hash.raw() == etld1_hash.raw()`), and exact
//!   `tls.ja4` (`==`, `!=`, `in`). Empty CEL expressions (pure L3/L4 rules) are always eligible.
//! - **NOT matched against established ciphertext hashes**: arbitrary substring/prefix/suffix
//!   predicates (`contains`, `startsWith`, non-eTLD+1 `endsWith` such as `endsWith("evil.com")`
//!   or `endsWith(".sub.evil.com")` or bare public suffixes like `endsWith(".co.uk")`), regex
//!   rules, plaintext `http.*` / `dns.*` fields, and TLS/behavioral booleans (`tls.has_ech`,
//!   `fet.yes`, etc.). Un-evaluable leaves yield Kleene `Unknown` so a rule never falsely
//!   evicts an established flow on a partial conjunction (e.g., `tls.sni.endsWith(".evil.com")
//!   && !tls.sni.contains("safe")` evaluates to `Unknown`, not `True`), while a provably true
//!   disjunction branch (e.g., `tls.sni == "bad.com" || http.uri.contains("/x")`) still matches.
//! - **Priority & `Allow` / `Shadow` handling**:
//!   - [`RuleMode::Shadow`] and [`RuleAction::ShadowLog`] rules never evict established flows
//!     and never suppress eviction.
//!   - Higher-priority [`RuleMode::Enforce`] [`RuleAction::Allow`] rules whose fingerprint
//!     predicate provably evaluates to `True` **conservatively suppress eviction** (returning
//!     `None`) to preserve First-Match semantics when an exception matches the flow.
//!   - Higher-priority un-evaluable `Allow` rules (e.g., `http.uri.contains(...)`) cannot be
//!     decided from L0 hashes and therefore do not block lower-priority `Drop` evictions.
//! - **Absent hashes**: When `sni_hash`, `etld1_hash`, or `ja4_hash` is zero (`is_zero()`),
//!   equality and inequality checks against that field yield `Unknown` so flows lacking a
//!   fingerprint are never evicted by negation (e.g., `!(tls.sni == "good.com")`).

use std::collections::HashMap;
use std::ops::Range;

use thunderwall_common::hash::{extract_etld1, is_two_part_suffix};
use thunderwall_common::{AppProtoId, DomainHash, Etld1Hash, IpCidr, Ja4Hash};

use crate::compiler::PolicySnapshot;
use crate::dataset::LiveDataSetStore;
use crate::index::PacketMeta;
use crate::ir::{CmpOp, CompiledRule, ExprArena, ExprNode, FieldId, StrOp};
use crate::logic::{self, BoolStep, TriBool, from_bool};
use crate::{CandidateMask2048, RuleAction, RuleMode};

/// Sentinel stored for rules that cannot match any established fingerprint.
const NO_ROOT: u32 = u32::MAX;

/// Compact established-flow fingerprint derived from an L0 `AllowFlowMap` entry and its
/// canonical tuple.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EstablishedFingerprint {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub ip_version: u8,
    pub ip_proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub vlan_id: u16,
    pub sni_hash: DomainHash,
    pub etld1_hash: Etld1Hash,
    pub ja4_hash: Ja4Hash,
    pub app_proto_id: AppProtoId,
}

impl EstablishedFingerprint {
    /// Converts the L3/L4 portion of this fingerprint to a [`PacketMeta`] for bit-vector lookup.
    #[inline]
    pub const fn to_packet_meta(&self) -> PacketMeta {
        PacketMeta {
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            ip_version: self.ip_version,
            ip_proto: self.ip_proto,
            src_port: self.src_port,
            dst_port: self.dst_port,
            vlan_id: self.vlan_id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TypedHash {
    Sni(DomainHash),
    Etld1(Etld1Hash),
    Ja4(Ja4Hash),
}

#[derive(Clone, Debug)]
enum EvictNode {
    Bool(bool),
    Unknown,
    Not(u32),
    And(u32, u32),
    Or(u32, u32),
    CmpMetaU64 {
        field: FieldId,
        op: CmpOp,
        value: u64,
    },
    InMetaU64List {
        field: FieldId,
        range: Range<usize>,
    },
    CmpIp {
        field: FieldId,
        eq: bool,
        addr: [u8; 16],
        ip_version: u8,
    },
    InCidrList {
        field: FieldId,
        range: Range<usize>,
    },
    HashCmp {
        eq: bool,
        hash: TypedHash,
    },
    InSniHashList(Range<usize>),
    InEtld1HashList(Range<usize>),
    InJa4HashList(Range<usize>),
    SniEndsWithEtld1 {
        hash: Etld1Hash,
    },
    InDataSet {
        field: FieldId,
        set_id_range: Range<usize>,
    },
}

/// Pre-compiled compact index of rules eligible for established-flow eviction checks.
#[derive(Clone, Debug, Default)]
pub struct EvictionIndex {
    active_mask: CandidateMask2048,
    drop_mask: CandidateMask2048,
    sni_any: CandidateMask2048,
    sni_map: HashMap<DomainHash, CandidateMask2048>,
    etld1_any: CandidateMask2048,
    etld1_map: HashMap<Etld1Hash, CandidateMask2048>,
    ja4_any: CandidateMask2048,
    ja4_map: HashMap<Ja4Hash, CandidateMask2048>,
    /// Per-rule compiled eviction root (`NO_ROOT` for ineligible rules; `u32::MAX - 1` for
    /// unconditional L3/L4 rules with empty `cel_expr`).
    roots: Vec<u32>,
    nodes: Vec<EvictNode>,
    u64_pool: Vec<u64>,
    sni_hash_pool: Vec<DomainHash>,
    etld1_hash_pool: Vec<Etld1Hash>,
    ja4_hash_pool: Vec<Ja4Hash>,
    cidr_pool: Vec<IpCidr>,
    str_pool: String,
    eligible_drop_count: usize,
    eligible_allow_count: usize,
}

const ALWAYS_TRUE_ROOT: u32 = u32::MAX - 1;

/// Builds an [`EvictionIndex`] from priority-sorted compiled rules and their source arena.
pub fn build_eviction_index(rules: &[CompiledRule], arena: &ExprArena) -> EvictionIndex {
    let mut idx = EvictionIndex {
        roots: vec![NO_ROOT; rules.len()],
        ..EvictionIndex::default()
    };

    for rule in rules {
        if rule.mode != RuleMode::Enforce
            || !matches!(rule.action, RuleAction::Drop | RuleAction::Allow)
        {
            continue;
        }

        let Some(src_root) = rule.root_expr else {
            idx.register_rule(rule, ALWAYS_TRUE_ROOT, None);
            continue;
        };

        let checkpoint = idx.nodes.len();
        let u64_cp = idx.u64_pool.len();
        let sni_hash_cp = idx.sni_hash_pool.len();
        let etld1_hash_cp = idx.etld1_hash_pool.len();
        let ja4_hash_cp = idx.ja4_hash_pool.len();
        let cidr_cp = idx.cidr_pool.len();
        let str_cp = idx.str_pool.len();

        let evict_root = idx.lower_expr(src_root, arena);
        if idx.can_be_true(evict_root) {
            idx.register_rule(rule, evict_root, Some(evict_root));
        } else {
            idx.nodes.truncate(checkpoint);
            idx.u64_pool.truncate(u64_cp);
            idx.sni_hash_pool.truncate(sni_hash_cp);
            idx.etld1_hash_pool.truncate(etld1_hash_cp);
            idx.ja4_hash_pool.truncate(ja4_hash_cp);
            idx.cidr_pool.truncate(cidr_cp);
            idx.str_pool.truncate(str_cp);
        }
    }

    idx
}

impl EvictionIndex {
    /// Returns the number of `Enforce` `Drop` rules indexed for established-flow eviction.
    pub const fn eligible_drop_count(&self) -> usize {
        self.eligible_drop_count
    }

    /// Returns the number of `Enforce` `Allow` rules tracked to suppress eviction.
    pub const fn eligible_allow_count(&self) -> usize {
        self.eligible_allow_count
    }

    /// Returns `true` if no `Drop` rule in this index can match any established fingerprint.
    pub const fn is_empty(&self) -> bool {
        self.eligible_drop_count == 0
    }

    fn register_rule(&mut self, rule: &CompiledRule, root: u32, hash_root: Option<u32>) {
        let bit = rule.index;
        self.roots[bit] = root;
        self.active_mask.set(bit);
        match rule.action {
            RuleAction::Drop => {
                self.drop_mask.set(bit);
                self.eligible_drop_count += 1;
            }
            RuleAction::Allow => {
                self.eligible_allow_count += 1;
            }
            RuleAction::ShadowLog => {
                unreachable!("build_eviction_index filters out ShadowLog rules")
            }
        }

        let mut req_sni = Vec::new();
        let mut req_etld1 = Vec::new();
        let mut req_ja4 = Vec::new();
        if let Some(expr_root) = hash_root {
            self.collect_required_hashes(expr_root, &mut req_sni, &mut req_etld1, &mut req_ja4);
        }

        if req_sni.is_empty() {
            self.sni_any.set(bit);
        } else {
            for hash in req_sni {
                self.sni_map.entry(hash).or_default().set(bit);
            }
        }
        if req_etld1.is_empty() {
            self.etld1_any.set(bit);
        } else {
            for hash in req_etld1 {
                self.etld1_map.entry(hash).or_default().set(bit);
            }
        }
        if req_ja4.is_empty() {
            self.ja4_any.set(bit);
        } else {
            for hash in req_ja4 {
                self.ja4_map.entry(hash).or_default().set(bit);
            }
        }
    }

    fn push_node(&mut self, node: EvictNode) -> u32 {
        let idx = u32::try_from(self.nodes.len()).expect("eviction node count fits in u32");
        self.nodes.push(node);
        idx
    }

    /// Iteratively lowers an [`ExprArena`] DAG/tree into `EvictNode` entries.
    fn lower_expr(&mut self, root: u32, arena: &ExprArena) -> u32 {
        enum Task {
            Visit(u32),
            BuildNot,
            BuildAnd,
            BuildOr,
        }

        let mut tasks = vec![Task::Visit(root)];
        let mut values: Vec<u32> = Vec::new();

        while let Some(task) = tasks.pop() {
            match task {
                Task::Visit(src_idx) => match &arena.nodes[src_idx as usize] {
                    ExprNode::Not(child) => {
                        tasks.push(Task::BuildNot);
                        tasks.push(Task::Visit(*child));
                    }
                    ExprNode::And(lhs, rhs) => {
                        tasks.push(Task::BuildAnd);
                        tasks.push(Task::Visit(*rhs));
                        tasks.push(Task::Visit(*lhs));
                    }
                    ExprNode::Or(lhs, rhs) => {
                        tasks.push(Task::BuildOr);
                        tasks.push(Task::Visit(*rhs));
                        tasks.push(Task::Visit(*lhs));
                    }
                    leaf => {
                        let node = self.lower_leaf(leaf, arena);
                        let id = self.push_node(node);
                        values.push(id);
                    }
                },
                Task::BuildNot => {
                    let child = values.pop().expect("lower_expr not child");
                    let id = self.push_node(EvictNode::Not(child));
                    values.push(id);
                }
                Task::BuildAnd => {
                    let rhs = values.pop().expect("lower_expr and rhs");
                    let lhs = values.pop().expect("lower_expr and lhs");
                    let id = self.push_node(EvictNode::And(lhs, rhs));
                    values.push(id);
                }
                Task::BuildOr => {
                    let rhs = values.pop().expect("lower_expr or rhs");
                    let lhs = values.pop().expect("lower_expr or lhs");
                    let id = self.push_node(EvictNode::Or(lhs, rhs));
                    values.push(id);
                }
            }
        }

        values.pop().expect("lower_expr root value")
    }

    fn lower_leaf(&mut self, node: &ExprNode, arena: &ExprArena) -> EvictNode {
        match node {
            ExprNode::BoolLit(b) => EvictNode::Bool(*b),
            ExprNode::CmpU64 { field, op, value } if is_meta_u64_field(*field) => {
                EvictNode::CmpMetaU64 {
                    field: *field,
                    op: *op,
                    value: *value,
                }
            }
            ExprNode::InU64List { field, range } if is_meta_u64_field(*field) => {
                let start = self.u64_pool.len();
                self.u64_pool
                    .extend_from_slice(&arena.u64_pool[range.clone()]);
                EvictNode::InMetaU64List {
                    field: *field,
                    range: start..self.u64_pool.len(),
                }
            }
            ExprNode::CmpIp {
                field,
                eq,
                addr,
                ip_version,
            } if matches!(field, FieldId::SrcIp | FieldId::DstIp) => EvictNode::CmpIp {
                field: *field,
                eq: *eq,
                addr: *addr,
                ip_version: *ip_version,
            },
            ExprNode::InCidrList { field, range }
                if matches!(field, FieldId::SrcIp | FieldId::DstIp) =>
            {
                let start = self.cidr_pool.len();
                self.cidr_pool
                    .extend_from_slice(&arena.cidr_pool[range.clone()]);
                EvictNode::InCidrList {
                    field: *field,
                    range: start..self.cidr_pool.len(),
                }
            }
            ExprNode::CmpStr {
                field, op, range, ..
            } => lower_cmp_str(*field, *op, &arena.str_pool[range.clone()]),
            ExprNode::InStrList { field, range, .. } => {
                self.lower_in_str_list(*field, range, arena)
            }
            ExprNode::InDataSet {
                field, set_range, ..
            } if matches!(field, FieldId::TlsSni | FieldId::TlsEtld1 | FieldId::TlsJa4) => {
                let start = self.str_pool.len();
                self.str_pool.push_str(&arena.str_pool[set_range.clone()]);
                EvictNode::InDataSet {
                    field: *field,
                    set_id_range: start..self.str_pool.len(),
                }
            }
            ExprNode::CmpIp { .. }
            | ExprNode::InCidrList { .. }
            | ExprNode::CmpBool { .. }
            | ExprNode::CmpU64 { .. }
            | ExprNode::InU64List { .. }
            | ExprNode::InDataSet { .. }
            | ExprNode::Not(_)
            | ExprNode::And(_, _)
            | ExprNode::Or(_, _) => EvictNode::Unknown,
        }
    }

    fn lower_in_str_list(
        &mut self,
        field: FieldId,
        range: &Range<usize>,
        arena: &ExprArena,
    ) -> EvictNode {
        match field {
            FieldId::TlsSni => {
                let start = self.sni_hash_pool.len();
                for item_range in &arena.str_items[range.clone()] {
                    let trimmed = arena.str_pool[item_range.clone()].trim_end_matches('.');
                    if !trimmed.is_empty() {
                        self.sni_hash_pool.push(DomainHash::from_domain(trimmed));
                    }
                }
                if self.sni_hash_pool.len() == start {
                    EvictNode::Unknown
                } else {
                    EvictNode::InSniHashList(start..self.sni_hash_pool.len())
                }
            }
            FieldId::TlsEtld1 => {
                let start = self.etld1_hash_pool.len();
                for item_range in &arena.str_items[range.clone()] {
                    let trimmed = arena.str_pool[item_range.clone()].trim_end_matches('.');
                    if !trimmed.is_empty() {
                        self.etld1_hash_pool.push(Etld1Hash::from_etld1(trimmed));
                    }
                }
                if self.etld1_hash_pool.len() == start {
                    EvictNode::Unknown
                } else {
                    EvictNode::InEtld1HashList(start..self.etld1_hash_pool.len())
                }
            }
            FieldId::TlsJa4 => {
                let start = self.ja4_hash_pool.len();
                for item_range in &arena.str_items[range.clone()] {
                    let raw = &arena.str_pool[item_range.clone()];
                    if !raw.is_empty() {
                        self.ja4_hash_pool
                            .push(Ja4Hash::from_ja4_bytes(raw.as_bytes()));
                    }
                }
                if self.ja4_hash_pool.len() == start {
                    EvictNode::Unknown
                } else {
                    EvictNode::InJa4HashList(start..self.ja4_hash_pool.len())
                }
            }
            _ => EvictNode::Unknown,
        }
    }

    /// Conservatively determines whether `root` can ever evaluate to `TriBool::True`.
    fn can_be_true(&self, root: u32) -> bool {
        enum Task {
            Visit { idx: u32, want_true: bool },
            CombineAnd,
            CombineOr,
        }

        let mut tasks = vec![Task::Visit {
            idx: root,
            want_true: true,
        }];
        let mut results: Vec<bool> = Vec::new();

        while let Some(task) = tasks.pop() {
            match task {
                Task::Visit { idx, want_true } => match &self.nodes[idx as usize] {
                    EvictNode::Bool(b) => results.push(if want_true { *b } else { !*b }),
                    EvictNode::Unknown => results.push(false),
                    EvictNode::Not(child) => tasks.push(Task::Visit {
                        idx: *child,
                        want_true: !want_true,
                    }),
                    EvictNode::And(lhs, rhs) => {
                        if want_true {
                            tasks.push(Task::CombineAnd);
                        } else {
                            tasks.push(Task::CombineOr);
                        }
                        tasks.push(Task::Visit {
                            idx: *rhs,
                            want_true,
                        });
                        tasks.push(Task::Visit {
                            idx: *lhs,
                            want_true,
                        });
                    }
                    EvictNode::Or(lhs, rhs) => {
                        if want_true {
                            tasks.push(Task::CombineOr);
                        } else {
                            tasks.push(Task::CombineAnd);
                        }
                        tasks.push(Task::Visit {
                            idx: *rhs,
                            want_true,
                        });
                        tasks.push(Task::Visit {
                            idx: *lhs,
                            want_true,
                        });
                    }
                    _ => results.push(true),
                },
                Task::CombineAnd => {
                    let rhs = results.pop().expect("and rhs");
                    let lhs = results.pop().expect("and lhs");
                    results.push(lhs && rhs);
                }
                Task::CombineOr => {
                    let rhs = results.pop().expect("or rhs");
                    let lhs = results.pop().expect("or lhs");
                    results.push(lhs || rhs);
                }
            }
        }

        results.pop().expect("can_be_true result")
    }

    /// Collects hash equality requirements appearing directly along top-level `And` chains.
    ///
    /// Every recorded requirement is mathematically necessary for the rule to yield
    /// `TriBool::True`, so filtering candidates by these hash buckets is 100% sound.
    fn collect_required_hashes(
        &self,
        root: u32,
        sni_out: &mut Vec<DomainHash>,
        etld1_out: &mut Vec<Etld1Hash>,
        ja4_out: &mut Vec<Ja4Hash>,
    ) {
        let mut stack = vec![root];
        while let Some(idx) = stack.pop() {
            match &self.nodes[idx as usize] {
                EvictNode::And(lhs, rhs) => {
                    stack.push(*rhs);
                    stack.push(*lhs);
                }
                EvictNode::HashCmp { eq: true, hash } => match hash {
                    TypedHash::Sni(h) if sni_out.is_empty() => sni_out.push(*h),
                    TypedHash::Etld1(h) if etld1_out.is_empty() => etld1_out.push(*h),
                    TypedHash::Ja4(h) if ja4_out.is_empty() => ja4_out.push(*h),
                    _ => {}
                },
                EvictNode::InSniHashList(range) if sni_out.is_empty() => {
                    sni_out.extend_from_slice(&self.sni_hash_pool[range.clone()]);
                }
                EvictNode::InEtld1HashList(range) if etld1_out.is_empty() => {
                    etld1_out.extend_from_slice(&self.etld1_hash_pool[range.clone()]);
                }
                EvictNode::InJa4HashList(range) if ja4_out.is_empty() => {
                    ja4_out.extend_from_slice(&self.ja4_hash_pool[range.clone()]);
                }
                EvictNode::SniEndsWithEtld1 { hash } if etld1_out.is_empty() => {
                    etld1_out.push(*hash);
                }
                _ => {}
            }
        }
    }

    #[inline]
    fn narrow_by_hash_masks(&self, mask: &mut CandidateMask2048, fp: &EstablishedFingerprint) {
        let mut sni_mask = self.sni_any;
        if !fp.sni_hash.is_zero()
            && let Some(bucket) = self.sni_map.get(&fp.sni_hash)
        {
            sni_mask.or_with(bucket);
        }
        mask.and_with(&sni_mask);
        if mask.is_empty() {
            return;
        }

        let mut etld1_mask = self.etld1_any;
        if !fp.etld1_hash.is_zero()
            && let Some(bucket) = self.etld1_map.get(&fp.etld1_hash)
        {
            etld1_mask.or_with(bucket);
        }
        mask.and_with(&etld1_mask);
        if mask.is_empty() {
            return;
        }

        let mut ja4_mask = self.ja4_any;
        if !fp.ja4_hash.is_zero()
            && let Some(bucket) = self.ja4_map.get(&fp.ja4_hash)
        {
            ja4_mask.or_with(bucket);
        }
        mask.and_with(&ja4_mask);
    }

    #[inline]
    fn eval_root(
        &self,
        root: u32,
        fp: &EstablishedFingerprint,
        datasets: Option<&LiveDataSetStore>,
    ) -> TriBool {
        if root == ALWAYS_TRUE_ROOT {
            return TriBool::True;
        }
        if root == NO_ROOT {
            return TriBool::Unknown;
        }

        logic::eval_bool_tree(
            &self.nodes,
            root,
            |node| match node {
                EvictNode::Not(child) => BoolStep::Not(*child),
                EvictNode::And(lhs, rhs) => BoolStep::And(*lhs, *rhs),
                EvictNode::Or(lhs, rhs) => BoolStep::Or(*lhs, *rhs),
                other => BoolStep::Leaf(other),
            },
            |node| self.eval_leaf(node, fp, datasets),
        )
    }

    #[inline]
    fn eval_leaf(
        &self,
        node: &EvictNode,
        fp: &EstablishedFingerprint,
        datasets: Option<&LiveDataSetStore>,
    ) -> TriBool {
        match node {
            EvictNode::Bool(b) => from_bool(*b),
            EvictNode::Unknown => TriBool::Unknown,
            EvictNode::CmpMetaU64 { field, op, value } => {
                from_bool(op.eval_u64(read_meta_u64(*field, fp), *value))
            }
            EvictNode::InMetaU64List { field, range } => {
                let actual = read_meta_u64(*field, fp);
                from_bool(self.u64_pool[range.clone()].contains(&actual))
            }
            EvictNode::CmpIp {
                field,
                eq,
                addr,
                ip_version,
            } => {
                let ip = read_ip(*field, fp);
                let matched = fp.ip_version == *ip_version
                    && if *ip_version == 4 {
                        ip[..4] == addr[..4]
                    } else {
                        ip[..] == addr[..]
                    };
                from_bool(matched == *eq)
            }
            EvictNode::InCidrList { field, range } => {
                let ip = read_ip(*field, fp);
                from_bool(
                    self.cidr_pool[range.clone()]
                        .iter()
                        .any(|cidr| cidr.matches_bytes(ip, fp.ip_version)),
                )
            }
            EvictNode::HashCmp { eq, hash } => {
                let (is_zero, matched) = match hash {
                    TypedHash::Sni(expected) => (fp.sni_hash.is_zero(), fp.sni_hash == *expected),
                    TypedHash::Etld1(expected) => {
                        (fp.etld1_hash.is_zero(), fp.etld1_hash == *expected)
                    }
                    TypedHash::Ja4(expected) => (fp.ja4_hash.is_zero(), fp.ja4_hash == *expected),
                };
                if is_zero {
                    TriBool::Unknown
                } else {
                    from_bool(matched == *eq)
                }
            }
            EvictNode::InSniHashList(range) => {
                if fp.sni_hash.is_zero() {
                    TriBool::Unknown
                } else {
                    from_bool(self.sni_hash_pool[range.clone()].contains(&fp.sni_hash))
                }
            }
            EvictNode::InEtld1HashList(range) => {
                if fp.etld1_hash.is_zero() {
                    TriBool::Unknown
                } else {
                    from_bool(self.etld1_hash_pool[range.clone()].contains(&fp.etld1_hash))
                }
            }
            EvictNode::InJa4HashList(range) => {
                if fp.ja4_hash.is_zero() {
                    TriBool::Unknown
                } else {
                    from_bool(self.ja4_hash_pool[range.clone()].contains(&fp.ja4_hash))
                }
            }
            EvictNode::SniEndsWithEtld1 { hash } => {
                if fp.etld1_hash.is_zero() {
                    TriBool::Unknown
                } else if fp.etld1_hash == *hash && fp.sni_hash.raw() != hash.raw() {
                    TriBool::True
                } else {
                    TriBool::False
                }
            }
            EvictNode::InDataSet {
                field,
                set_id_range,
            } => self.eval_in_dataset(*field, set_id_range, fp, datasets),
            EvictNode::Not(_) | EvictNode::And(_, _) | EvictNode::Or(_, _) => unreachable!(),
        }
    }

    #[inline]
    fn eval_in_dataset(
        &self,
        field: FieldId,
        set_id_range: &Range<usize>,
        fp: &EstablishedFingerprint,
        datasets: Option<&LiveDataSetStore>,
    ) -> TriBool {
        let Some(ds) = datasets else {
            return TriBool::Unknown;
        };
        let set_id = &self.str_pool[set_id_range.clone()];
        match field {
            FieldId::TlsSni => {
                if fp.sni_hash.is_zero() {
                    TriBool::Unknown
                } else {
                    from_bool(ds.matches_domain_hash(set_id, fp.sni_hash, fp.etld1_hash))
                }
            }
            FieldId::TlsEtld1 => {
                if fp.etld1_hash.is_zero() {
                    TriBool::Unknown
                } else {
                    from_bool(ds.matches_etld1_hash(set_id, fp.etld1_hash))
                }
            }
            FieldId::TlsJa4 => {
                if fp.ja4_hash.is_zero() {
                    TriBool::Unknown
                } else {
                    from_bool(ds.matches_ja4_hash(set_id, fp.ja4_hash))
                }
            }
            _ => TriBool::Unknown,
        }
    }
}

impl PolicySnapshot {
    /// Re-evaluates an established L0 flow fingerprint against eviction-eligible rules in strict
    /// priority order with zero heap allocation.
    ///
    /// Returns `Some(rule_index)` for the highest-priority [`RuleMode::Enforce`]
    /// [`RuleAction::Drop`] rule that provably matches `fp`, or `None` if no eligible `Drop`
    /// rule matches or a higher-priority eligible `Allow` rule provably matches `fp`.
    ///
    /// Pure arbitrary substring/regex rules and non-fingerprint protocol fields are NOT matched
    /// against established ciphertext hashes; see [`EvictionIndex`].
    #[inline]
    pub fn should_evict_established(&self, fp: &EstablishedFingerprint) -> Option<usize> {
        self.should_evict_established_with_datasets(fp, None)
    }

    /// Re-evaluates an established L0 flow fingerprint against eviction-eligible rules, resolving
    /// `tls.sni` / `tls.etld1` / `tls.ja4` `inDataSet(...)` predicates against `datasets` when
    /// supplied.
    #[inline]
    pub fn should_evict_established_with_datasets(
        &self,
        fp: &EstablishedFingerprint,
        datasets: Option<&LiveDataSetStore>,
    ) -> Option<usize> {
        let eviction = self.eviction_index();
        if eviction.is_empty() {
            return None;
        }
        let meta = fp.to_packet_meta();
        let mut candidates = self.index().candidates(&meta);
        candidates.and_with(&eviction.active_mask);
        if candidates.is_empty() {
            return None;
        }
        eviction.narrow_by_hash_masks(&mut candidates, fp);
        if candidates.is_empty() {
            return None;
        }

        let mut drop_check = candidates;
        drop_check.and_with(&eviction.drop_mask);
        if drop_check.is_empty() {
            return None;
        }

        while let Some(rule_idx) = candidates.pop_next() {
            let root = eviction.roots[rule_idx];
            if eviction.eval_root(root, fp, datasets) == TriBool::True {
                return match self.rules()[rule_idx].action {
                    RuleAction::Drop => Some(rule_idx),
                    RuleAction::Allow => None,
                    RuleAction::ShadowLog => {
                        unreachable!("build_eviction_index filters out ShadowLog rules")
                    }
                };
            }
        }
        None
    }
}

#[inline]
const fn is_meta_u64_field(field: FieldId) -> bool {
    matches!(
        field,
        FieldId::IpProto | FieldId::DstPort | FieldId::SrcPort | FieldId::VlanId
    )
}

fn lower_cmp_str(field: FieldId, op: StrOp, raw: &str) -> EvictNode {
    match (field, op) {
        (FieldId::TlsSni, StrOp::EndsWith) => {
            if let Some(suffix) = raw.strip_prefix('.') {
                let trimmed = suffix.trim_end_matches('.');
                if is_registrable_etld1(trimmed) {
                    return EvictNode::SniEndsWithEtld1 {
                        hash: Etld1Hash::from_etld1(trimmed),
                    };
                }
            }
            EvictNode::Unknown
        }
        (FieldId::TlsSni, StrOp::Eq | StrOp::Ne) => {
            let trimmed = raw.trim_end_matches('.');
            if trimmed.is_empty() {
                return EvictNode::Unknown;
            }
            EvictNode::HashCmp {
                eq: op == StrOp::Eq,
                hash: TypedHash::Sni(DomainHash::from_domain(trimmed)),
            }
        }
        (FieldId::TlsEtld1, StrOp::Eq | StrOp::Ne) => {
            let trimmed = raw.trim_end_matches('.');
            if trimmed.is_empty() {
                return EvictNode::Unknown;
            }
            EvictNode::HashCmp {
                eq: op == StrOp::Eq,
                hash: TypedHash::Etld1(Etld1Hash::from_etld1(trimmed)),
            }
        }
        (FieldId::TlsJa4, StrOp::Eq | StrOp::Ne) => {
            if raw.is_empty() {
                return EvictNode::Unknown;
            }
            EvictNode::HashCmp {
                eq: op == StrOp::Eq,
                hash: TypedHash::Ja4(Ja4Hash::from_ja4_bytes(raw.as_bytes())),
            }
        }
        _ => EvictNode::Unknown,
    }
}

#[inline]
fn read_meta_u64(field: FieldId, fp: &EstablishedFingerprint) -> u64 {
    match field {
        FieldId::IpProto => u64::from(fp.ip_proto),
        FieldId::DstPort => u64::from(fp.dst_port),
        FieldId::SrcPort => u64::from(fp.src_port),
        FieldId::VlanId => u64::from(fp.vlan_id),
        _ => 0,
    }
}

#[inline]
const fn read_ip(field: FieldId, fp: &EstablishedFingerprint) -> &[u8; 16] {
    match field {
        FieldId::SrcIp => &fp.src_ip,
        _ => &fp.dst_ip,
    }
}

pub fn is_registrable_etld1(domain: &str) -> bool {
    !domain.is_empty()
        && domain.contains('.')
        && !is_two_part_suffix(domain)
        && extract_etld1(domain).eq_ignore_ascii_case(domain)
}
