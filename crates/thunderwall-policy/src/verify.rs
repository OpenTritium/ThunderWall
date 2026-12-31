//! Pure-Rust formal policy verification via exact Header Space Atomic Interval Partitioning.
//!
//! Provides two static checks directly over a compiled [`PolicySnapshot`]:
//! - **Dead / shadowed rule detection** ([`PolicySnapshot::find_shadowed_rules`], [`PolicySnapshot::analyze`])
//! - **Sound L3/L4 invariant proving** ([`PolicySnapshot::verify_invariant`]) with concrete
//!   counterexamples whenever an invariant can be violated.
//!
//! IPv4 (`u32`) and IPv6 (`u128`) header spaces are analyzed independently. Conditional L7/CEL
//! predicates are treated conservatively so `verify_invariant` never emits false `Proven` results.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::cidr::Cidr;
use crate::compiler::PolicySnapshot;
use crate::ir::{CompiledRule, ExprArena, ExprNode};
use crate::parser::MAX_EXPR_DEPTH;
use crate::{RuleAction, RuleMode};

/// Upper bound on atomic header-space cells evaluated per rule or invariant check.
pub const MAX_VERIFICATION_CELLS: usize = 250_000;

/// Why a compiled rule can never be selected by First-Match evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnreachableReason {
    /// Collectively covered by earlier higher-priority rules (IDs in priority order).
    ShadowedBy(Vec<String>),
    /// Source and destination CIDRs share no common IP version (e.g., IPv4 src with IPv6 dst).
    EmptyHeaderSpace,
    /// The rule's CEL expression is the literal constant `false`.
    ConstantFalseExpr,
}

/// Diagnostic record for an unreachable or shadowed policy rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowedRule {
    pub rule_index: usize,
    pub rule_id: String,
    pub priority: u32,
    pub reason: UnreachableReason,
}

/// Combined static analysis summary returned by [`PolicySnapshot::analyze`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyAnalysis {
    pub shadowed: Vec<ShadowedRule>,
    pub wildcard_l3_l4_rules: usize,
    pub truncated: bool,
}

/// Desired enforcement outcome for a [`PolicyInvariant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvariantExpectation {
    /// Every matching packet must be dropped unconditionally by an `Enforce` `Drop` rule or default drop.
    MustDrop,
    /// Every matching packet must be forwarded (`Allow`, `Shadow`, or `ShadowLog`).
    MustAllow,
}

/// Declarative L3/L4 safety property checked against a compiled [`PolicySnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyInvariant {
    pub name: String,
    pub src_cidrs: Vec<Cidr>,
    pub dst_cidrs: Vec<Cidr>,
    pub ip_protos: Vec<u8>,
    pub dst_ports: Vec<(u16, u16)>,
    pub expectation: InvariantExpectation,
}

/// Concrete packet witness disproving a [`PolicyInvariant`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyCounterexample {
    pub ip_version: u8,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub ip_proto: u8,
    pub dst_port: u16,
    pub matched_rule_id: Option<String>,
    /// `true` when the counterexample depends on a conditional L7/CEL rule matching or missing.
    pub conditional: bool,
}

impl fmt::Display for PolicyCounterexample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rule = self.matched_rule_id.as_deref().unwrap_or("<default>");
        let qual = if self.conditional {
            "conditional"
        } else {
            "unconditional"
        };
        if self.ip_version == 4 {
            let src = Ipv4Addr::new(
                self.src_ip[0],
                self.src_ip[1],
                self.src_ip[2],
                self.src_ip[3],
            );
            let dst = Ipv4Addr::new(
                self.dst_ip[0],
                self.dst_ip[1],
                self.dst_ip[2],
                self.dst_ip[3],
            );
            write!(
                f,
                "v4 {src} -> {dst} proto={} dport={} matched={rule} ({qual})",
                self.ip_proto, self.dst_port
            )
        } else {
            let src = Ipv6Addr::from(self.src_ip);
            let dst = Ipv6Addr::from(self.dst_ip);
            write!(
                f,
                "v6 {src} -> {dst} proto={} dport={} matched={rule} ({qual})",
                self.ip_proto, self.dst_port
            )
        }
    }
}

/// Outcome of [`PolicySnapshot::verify_invariant`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvariantResult {
    /// Mathematically proven for all IPv4 and IPv6 packets matching the invariant's L3/L4 space.
    Proven,
    /// Disproven (or conservatively unprovable due to a conditional rule) with a concrete witness.
    Violated(PolicyCounterexample),
    /// Atomic partition exceeded [`MAX_VERIFICATION_CELLS`].
    BudgetExceeded { cells_checked: usize },
}

enum CoverOutcome {
    Covered(BTreeSet<usize>),
    Uncovered,
    BudgetExceeded,
}

#[derive(Clone)]
struct RuleSpaceV4 {
    rule_idx: usize,
    src: Vec<(u32, u32)>,
    dst: Vec<(u32, u32)>,
    protos: [u64; 4],
    ports: Vec<(u16, u16)>,
}

impl RuleSpaceV4 {
    fn from_rule(rule: &CompiledRule) -> Option<Self> {
        let src = cidrs_to_ranges_v4(&rule.src_cidrs);
        let dst = cidrs_to_ranges_v4(&rule.dst_cidrs);
        if src.is_empty() || dst.is_empty() {
            return None;
        }
        Some(Self {
            rule_idx: rule.index,
            src,
            dst,
            protos: protos_to_mask(&rule.ip_protos),
            ports: ports_to_ranges(&rule.dst_ports),
        })
    }

    fn intersects(&self, other: &Self) -> bool {
        mask_intersects(self.protos, other.protos)
            && ranges_intersect(&self.ports, &other.ports)
            && ranges_intersect(&self.src, &other.src)
            && ranges_intersect(&self.dst, &other.dst)
    }

    fn matches(&self, src: u32, dst: u32, proto: u8, port: u16) -> bool {
        mask_contains(self.protos, proto)
            && range_contains(&self.ports, port)
            && range_contains(&self.src, src)
            && range_contains(&self.dst, dst)
    }
}

#[derive(Clone)]
struct RuleSpaceV6 {
    rule_idx: usize,
    src: Vec<(u128, u128)>,
    dst: Vec<(u128, u128)>,
    protos: [u64; 4],
    ports: Vec<(u16, u16)>,
}

impl RuleSpaceV6 {
    fn from_rule(rule: &CompiledRule) -> Option<Self> {
        let src = cidrs_to_ranges_v6(&rule.src_cidrs);
        let dst = cidrs_to_ranges_v6(&rule.dst_cidrs);
        if src.is_empty() || dst.is_empty() {
            return None;
        }
        Some(Self {
            rule_idx: rule.index,
            src,
            dst,
            protos: protos_to_mask(&rule.ip_protos),
            ports: ports_to_ranges(&rule.dst_ports),
        })
    }

    fn intersects(&self, other: &Self) -> bool {
        mask_intersects(self.protos, other.protos)
            && ranges_intersect(&self.ports, &other.ports)
            && ranges_intersect(&self.src, &other.src)
            && ranges_intersect(&self.dst, &other.dst)
    }

    fn matches(&self, src: u128, dst: u128, proto: u8, port: u16) -> bool {
        mask_contains(self.protos, proto)
            && range_contains(&self.ports, port)
            && range_contains(&self.src, src)
            && range_contains(&self.dst, dst)
    }
}

impl PolicySnapshot {
    /// Returns all unreachable or shadowed rules detected via exact Header Space partitioning.
    pub fn find_shadowed_rules(&self) -> Vec<ShadowedRule> {
        self.analyze().shadowed
    }

    /// Runs full static analysis (unreachable/shadowed rules plus wildcard count) on this snapshot.
    pub fn analyze(&self) -> PolicyAnalysis {
        let spaces_v4: Vec<Option<RuleSpaceV4>> =
            self.rules.iter().map(RuleSpaceV4::from_rule).collect();
        let spaces_v6: Vec<Option<RuleSpaceV6>> =
            self.rules.iter().map(RuleSpaceV6::from_rule).collect();

        let mut shadowed = Vec::new();
        let mut truncated = false;

        for (idx, rule) in self.rules.iter().enumerate() {
            if is_const_false(rule, &self.arena) {
                shadowed.push(ShadowedRule {
                    rule_index: rule.index,
                    rule_id: rule.id.clone(),
                    priority: rule.priority,
                    reason: UnreachableReason::ConstantFalseExpr,
                });
                continue;
            }
            if spaces_v4[idx].is_none() && spaces_v6[idx].is_none() {
                shadowed.push(ShadowedRule {
                    rule_index: rule.index,
                    rule_id: rule.id.clone(),
                    priority: rule.priority,
                    reason: UnreachableReason::EmptyHeaderSpace,
                });
                continue;
            }

            let mut cells_checked = 0usize;
            let mut blockers = BTreeSet::new();
            let mut reachable = false;
            let mut hit_budget = false;

            if let Some(target_v4) = &spaces_v4[idx] {
                let earlier_v4: Vec<&RuleSpaceV4> = self.rules[..idx]
                    .iter()
                    .enumerate()
                    .filter(|&(_, cand)| {
                        expr_covers(&self.arena, cand, rule) && !is_const_false(cand, &self.arena)
                    })
                    .filter_map(|(j, _)| spaces_v4[j].as_ref())
                    .filter(|sp| sp.intersects(target_v4))
                    .collect();
                match check_covered_v4(target_v4, &earlier_v4, &mut cells_checked) {
                    CoverOutcome::Covered(used) => blockers.extend(used),
                    CoverOutcome::Uncovered => reachable = true,
                    CoverOutcome::BudgetExceeded => hit_budget = true,
                }
            }

            if !reachable
                && !hit_budget
                && let Some(target_v6) = &spaces_v6[idx]
            {
                let earlier_v6: Vec<&RuleSpaceV6> = self.rules[..idx]
                    .iter()
                    .enumerate()
                    .filter(|&(_, cand)| {
                        expr_covers(&self.arena, cand, rule) && !is_const_false(cand, &self.arena)
                    })
                    .filter_map(|(j, _)| spaces_v6[j].as_ref())
                    .filter(|sp| sp.intersects(target_v6))
                    .collect();
                match check_covered_v6(target_v6, &earlier_v6, &mut cells_checked) {
                    CoverOutcome::Covered(used) => blockers.extend(used),
                    CoverOutcome::Uncovered => reachable = true,
                    CoverOutcome::BudgetExceeded => hit_budget = true,
                }
            }

            if hit_budget {
                truncated = true;
                continue;
            }
            if !reachable {
                let ids = blockers
                    .into_iter()
                    .map(|bi| self.rules[bi].id.clone())
                    .collect();
                shadowed.push(ShadowedRule {
                    rule_index: rule.index,
                    rule_id: rule.id.clone(),
                    priority: rule.priority,
                    reason: UnreachableReason::ShadowedBy(ids),
                });
            }
        }

        PolicyAnalysis {
            shadowed,
            wildcard_l3_l4_rules: self.wildcard_l3_l4_rule_count(),
            truncated,
        }
    }

    /// Soundly proves or refutes `inv` over both IPv4 and IPv6 header spaces.
    ///
    /// Conditional L7/CEL rules are handled conservatively: a conditional `Enforce` `Drop` rule
    /// never satisfies [`InvariantExpectation::MustDrop`], and a conditional `Allow` ahead of an
    /// unconditional `Drop` yields `Violated` with `conditional = true`.
    pub fn verify_invariant(&self, inv: &PolicyInvariant) -> InvariantResult {
        let mut cells_checked = 0usize;

        let src_v4 = cidrs_to_ranges_v4(&inv.src_cidrs);
        let dst_v4 = cidrs_to_ranges_v4(&inv.dst_cidrs);
        if !src_v4.is_empty() && !dst_v4.is_empty() {
            let target = RuleSpaceV4 {
                rule_idx: usize::MAX,
                src: src_v4,
                dst: dst_v4,
                protos: protos_to_mask(&inv.ip_protos),
                ports: ports_to_ranges(&inv.dst_ports),
            };
            let matching: Vec<RuleSpaceV4> = self
                .rules
                .iter()
                .filter(|r| !is_const_false(r, &self.arena))
                .filter_map(RuleSpaceV4::from_rule)
                .filter(|sp| sp.intersects(&target))
                .collect();
            let res = verify_invariant_v4(
                self,
                &target,
                &matching,
                inv.expectation,
                &mut cells_checked,
            );
            if !matches!(res, InvariantResult::Proven) {
                return res;
            }
        }

        let src_v6 = cidrs_to_ranges_v6(&inv.src_cidrs);
        let dst_v6 = cidrs_to_ranges_v6(&inv.dst_cidrs);
        if !src_v6.is_empty() && !dst_v6.is_empty() {
            let target = RuleSpaceV6 {
                rule_idx: usize::MAX,
                src: src_v6,
                dst: dst_v6,
                protos: protos_to_mask(&inv.ip_protos),
                ports: ports_to_ranges(&inv.dst_ports),
            };
            let matching: Vec<RuleSpaceV6> = self
                .rules
                .iter()
                .filter(|r| !is_const_false(r, &self.arena))
                .filter_map(RuleSpaceV6::from_rule)
                .filter(|sp| sp.intersects(&target))
                .collect();
            return verify_invariant_v6(
                self,
                &target,
                &matching,
                inv.expectation,
                &mut cells_checked,
            );
        }

        InvariantResult::Proven
    }
}

fn check_covered_v4(
    target: &RuleSpaceV4,
    earlier: &[&RuleSpaceV4],
    cells_checked: &mut usize,
) -> CoverOutcome {
    if earlier.is_empty() {
        return CoverOutcome::Uncovered;
    }
    let src_others: Vec<&[(u32, u32)]> = earlier.iter().map(|sp| sp.src.as_slice()).collect();
    let dst_others: Vec<&[(u32, u32)]> = earlier.iter().map(|sp| sp.dst.as_slice()).collect();
    let port_others: Vec<&[(u16, u16)]> = earlier.iter().map(|sp| sp.ports.as_slice()).collect();
    let proto_masks: Vec<[u64; 4]> = earlier.iter().map(|sp| sp.protos).collect();

    let src_reps = atomic_reps(&target.src, &src_others, |v| v.checked_add(1));
    let dst_reps = atomic_reps(&target.dst, &dst_others, |v| v.checked_add(1));
    let port_reps = atomic_reps(&target.ports, &port_others, |v| v.checked_add(1));
    let proto_reps = proto_class_reps(target.protos, &proto_masks);

    let mut used = BTreeSet::new();
    for &src in &src_reps {
        for &dst in &dst_reps {
            for &proto in &proto_reps {
                for &port in &port_reps {
                    *cells_checked += 1;
                    if *cells_checked > MAX_VERIFICATION_CELLS {
                        return CoverOutcome::BudgetExceeded;
                    }
                    if let Some(hit) = earlier.iter().find(|sp| sp.matches(src, dst, proto, port)) {
                        used.insert(hit.rule_idx);
                    } else {
                        return CoverOutcome::Uncovered;
                    }
                }
            }
        }
    }
    CoverOutcome::Covered(used)
}

fn check_covered_v6(
    target: &RuleSpaceV6,
    earlier: &[&RuleSpaceV6],
    cells_checked: &mut usize,
) -> CoverOutcome {
    if earlier.is_empty() {
        return CoverOutcome::Uncovered;
    }
    let src_others: Vec<&[(u128, u128)]> = earlier.iter().map(|sp| sp.src.as_slice()).collect();
    let dst_others: Vec<&[(u128, u128)]> = earlier.iter().map(|sp| sp.dst.as_slice()).collect();
    let port_others: Vec<&[(u16, u16)]> = earlier.iter().map(|sp| sp.ports.as_slice()).collect();
    let proto_masks: Vec<[u64; 4]> = earlier.iter().map(|sp| sp.protos).collect();

    let src_reps = atomic_reps(&target.src, &src_others, |v| v.checked_add(1));
    let dst_reps = atomic_reps(&target.dst, &dst_others, |v| v.checked_add(1));
    let port_reps = atomic_reps(&target.ports, &port_others, |v| v.checked_add(1));
    let proto_reps = proto_class_reps(target.protos, &proto_masks);

    let mut used = BTreeSet::new();
    for &src in &src_reps {
        for &dst in &dst_reps {
            for &proto in &proto_reps {
                for &port in &port_reps {
                    *cells_checked += 1;
                    if *cells_checked > MAX_VERIFICATION_CELLS {
                        return CoverOutcome::BudgetExceeded;
                    }
                    if let Some(hit) = earlier.iter().find(|sp| sp.matches(src, dst, proto, port)) {
                        used.insert(hit.rule_idx);
                    } else {
                        return CoverOutcome::Uncovered;
                    }
                }
            }
        }
    }
    CoverOutcome::Covered(used)
}

fn check_cell_invariant(
    snapshot: &PolicySnapshot,
    matching_indices: impl IntoIterator<Item = usize>,
    expectation: InvariantExpectation,
) -> Option<(Option<String>, bool)> {
    for rule_idx in matching_indices {
        let rule = &snapshot.rules[rule_idx];
        let uncond = is_unconditional(rule, &snapshot.arena);
        let drops = rule.mode == RuleMode::Enforce && rule.action == RuleAction::Drop;
        match expectation {
            InvariantExpectation::MustDrop => {
                if uncond && drops {
                    return None;
                }
                if !drops {
                    return Some((Some(rule.id.clone()), !uncond));
                }
            }
            InvariantExpectation::MustAllow => {
                if uncond && !drops {
                    return None;
                }
                if drops {
                    return Some((Some(rule.id.clone()), !uncond));
                }
            }
        }
    }
    let default_safe = match expectation {
        InvariantExpectation::MustDrop => snapshot.default_action == RuleAction::Drop,
        InvariantExpectation::MustAllow => snapshot.default_action != RuleAction::Drop,
    };
    if default_safe {
        None
    } else {
        Some((None, false))
    }
}

fn verify_invariant_v4(
    snapshot: &PolicySnapshot,
    target: &RuleSpaceV4,
    matching: &[RuleSpaceV4],
    expectation: InvariantExpectation,
    cells_checked: &mut usize,
) -> InvariantResult {
    let src_others: Vec<&[(u32, u32)]> = matching.iter().map(|sp| sp.src.as_slice()).collect();
    let dst_others: Vec<&[(u32, u32)]> = matching.iter().map(|sp| sp.dst.as_slice()).collect();
    let port_others: Vec<&[(u16, u16)]> = matching.iter().map(|sp| sp.ports.as_slice()).collect();
    let proto_masks: Vec<[u64; 4]> = matching.iter().map(|sp| sp.protos).collect();

    let src_reps = atomic_reps(&target.src, &src_others, |v| v.checked_add(1));
    let dst_reps = atomic_reps(&target.dst, &dst_others, |v| v.checked_add(1));
    let port_reps = atomic_reps(&target.ports, &port_others, |v| v.checked_add(1));
    let proto_reps = proto_class_reps(target.protos, &proto_masks);

    for &src in &src_reps {
        for &dst in &dst_reps {
            for &proto in &proto_reps {
                for &port in &port_reps {
                    *cells_checked += 1;
                    if *cells_checked > MAX_VERIFICATION_CELLS {
                        return InvariantResult::BudgetExceeded {
                            cells_checked: *cells_checked,
                        };
                    }
                    let hits = matching
                        .iter()
                        .filter(|sp| sp.matches(src, dst, proto, port))
                        .map(|sp| sp.rule_idx);
                    if let Some((matched_rule_id, conditional)) =
                        check_cell_invariant(snapshot, hits, expectation)
                    {
                        let mut src_ip = [0u8; 16];
                        let mut dst_ip = [0u8; 16];
                        src_ip[..4].copy_from_slice(&src.to_be_bytes());
                        dst_ip[..4].copy_from_slice(&dst.to_be_bytes());
                        return InvariantResult::Violated(PolicyCounterexample {
                            ip_version: 4,
                            src_ip,
                            dst_ip,
                            ip_proto: proto,
                            dst_port: port,
                            matched_rule_id,
                            conditional,
                        });
                    }
                }
            }
        }
    }
    InvariantResult::Proven
}

fn verify_invariant_v6(
    snapshot: &PolicySnapshot,
    target: &RuleSpaceV6,
    matching: &[RuleSpaceV6],
    expectation: InvariantExpectation,
    cells_checked: &mut usize,
) -> InvariantResult {
    let src_others: Vec<&[(u128, u128)]> = matching.iter().map(|sp| sp.src.as_slice()).collect();
    let dst_others: Vec<&[(u128, u128)]> = matching.iter().map(|sp| sp.dst.as_slice()).collect();
    let port_others: Vec<&[(u16, u16)]> = matching.iter().map(|sp| sp.ports.as_slice()).collect();
    let proto_masks: Vec<[u64; 4]> = matching.iter().map(|sp| sp.protos).collect();

    let src_reps = atomic_reps(&target.src, &src_others, |v| v.checked_add(1));
    let dst_reps = atomic_reps(&target.dst, &dst_others, |v| v.checked_add(1));
    let port_reps = atomic_reps(&target.ports, &port_others, |v| v.checked_add(1));
    let proto_reps = proto_class_reps(target.protos, &proto_masks);

    for &src in &src_reps {
        for &dst in &dst_reps {
            for &proto in &proto_reps {
                for &port in &port_reps {
                    *cells_checked += 1;
                    if *cells_checked > MAX_VERIFICATION_CELLS {
                        return InvariantResult::BudgetExceeded {
                            cells_checked: *cells_checked,
                        };
                    }
                    let hits = matching
                        .iter()
                        .filter(|sp| sp.matches(src, dst, proto, port))
                        .map(|sp| sp.rule_idx);
                    if let Some((matched_rule_id, conditional)) =
                        check_cell_invariant(snapshot, hits, expectation)
                    {
                        return InvariantResult::Violated(PolicyCounterexample {
                            ip_version: 6,
                            src_ip: src.to_be_bytes(),
                            dst_ip: dst.to_be_bytes(),
                            ip_proto: proto,
                            dst_port: port,
                            matched_rule_id,
                            conditional,
                        });
                    }
                }
            }
        }
    }
    InvariantResult::Proven
}

fn is_unconditional(rule: &CompiledRule, arena: &ExprArena) -> bool {
    rule.root_expr
        .is_none_or(|root| arena.nodes[root as usize] == ExprNode::BoolLit(true))
}

fn is_const_false(rule: &CompiledRule, arena: &ExprArena) -> bool {
    rule.root_expr
        .is_some_and(|root| arena.nodes[root as usize] == ExprNode::BoolLit(false))
}

fn expr_covers(arena: &ExprArena, earlier: &CompiledRule, later: &CompiledRule) -> bool {
    if is_unconditional(earlier, arena) {
        return true;
    }
    match (earlier.root_expr, later.root_expr) {
        (Some(lhs), Some(rhs)) => expr_eq(arena, lhs, rhs),
        _ => false,
    }
}

fn expr_eq(arena: &ExprArena, root_a: u32, root_b: u32) -> bool {
    let mut stack = Vec::with_capacity(16);
    stack.push((root_a, root_b, 0usize));
    while let Some((idx_a, idx_b, depth)) = stack.pop() {
        if depth > MAX_EXPR_DEPTH {
            return false;
        }
        match (&arena.nodes[idx_a as usize], &arena.nodes[idx_b as usize]) {
            (ExprNode::Not(a), ExprNode::Not(b)) => stack.push((*a, *b, depth + 1)),
            (ExprNode::And(al, ar), ExprNode::And(bl, br))
            | (ExprNode::Or(al, ar), ExprNode::Or(bl, br)) => {
                stack.push((*al, *bl, depth + 1));
                stack.push((*ar, *br, depth + 1));
            }
            (node_a, node_b) => {
                if !leaf_eq(arena, node_a, node_b) {
                    return false;
                }
            }
        }
    }
    true
}

fn leaf_eq(arena: &ExprArena, node_a: &ExprNode, node_b: &ExprNode) -> bool {
    match (node_a, node_b) {
        (ExprNode::BoolLit(a), ExprNode::BoolLit(b)) => a == b,
        (ExprNode::CmpBool { field: fa, eq: ea }, ExprNode::CmpBool { field: fb, eq: eb }) => {
            fa == fb && ea == eb
        }
        (
            ExprNode::CmpU64 {
                field: fa,
                op: oa,
                value: va,
            },
            ExprNode::CmpU64 {
                field: fb,
                op: ob,
                value: vb,
            },
        ) => fa == fb && oa == ob && va == vb,
        (
            ExprNode::InU64List {
                field: fa,
                range: ra,
            },
            ExprNode::InU64List {
                field: fb,
                range: rb,
            },
        ) => fa == fb && arena.u64_pool[ra.clone()] == arena.u64_pool[rb.clone()],
        (
            ExprNode::CmpStr {
                field: fa,
                op: oa,
                range: ra,
                ignore_case: ia,
            },
            ExprNode::CmpStr {
                field: fb,
                op: ob,
                range: rb,
                ignore_case: ib,
            },
        ) => fa == fb && oa == ob && ia == ib && str_eq(arena, ra, rb, *ia),
        (
            ExprNode::InStrList {
                field: fa,
                range: ra,
                ignore_case: ia,
            },
            ExprNode::InStrList {
                field: fb,
                range: rb,
                ignore_case: ib,
            },
        ) => fa == fb && ia == ib && str_list_eq(arena, ra.clone(), rb.clone()),
        (
            ExprNode::InDataSet {
                field: fa,
                set_range: ra,
            },
            ExprNode::InDataSet {
                field: fb,
                set_range: rb,
            },
        ) => fa == fb && arena.str_pool[ra.clone()] == arena.str_pool[rb.clone()],
        (
            ExprNode::CmpIp {
                field: fa,
                eq: ea,
                addr: aa,
                ip_version: va,
            },
            ExprNode::CmpIp {
                field: fb,
                eq: eb,
                addr: ab,
                ip_version: vb,
            },
        ) => {
            let len = if *va == 4 { 4 } else { 16 };
            fa == fb && ea == eb && va == vb && aa[..len] == ab[..len]
        }
        (
            ExprNode::InCidrList {
                field: fa,
                range: ra,
            },
            ExprNode::InCidrList {
                field: fb,
                range: rb,
            },
        ) => fa == fb && arena.cidr_pool[ra.clone()] == arena.cidr_pool[rb.clone()],
        _ => false,
    }
}

fn str_eq(
    arena: &ExprArena,
    ra: &std::ops::Range<usize>,
    rb: &std::ops::Range<usize>,
    ignore_case: bool,
) -> bool {
    let a = &arena.str_pool[ra.clone()];
    let b = &arena.str_pool[rb.clone()];
    if ignore_case {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn str_list_eq(arena: &ExprArena, ra: std::ops::Range<usize>, rb: std::ops::Range<usize>) -> bool {
    let items_a = &arena.str_items[ra];
    let items_b = &arena.str_items[rb];
    if items_a.len() != items_b.len() {
        return false;
    }
    items_a
        .iter()
        .zip(items_b)
        .all(|(ia, ib)| arena.str_pool[ia.clone()] == arena.str_pool[ib.clone()])
}

fn cidrs_to_ranges_v4(cidrs: &[Cidr]) -> Vec<(u32, u32)> {
    if cidrs.is_empty() {
        return vec![(0, u32::MAX)];
    }
    let mut raw = Vec::new();
    for cidr in cidrs {
        if cidr.ip_version != 4 {
            continue;
        }
        let start = u32::from_be_bytes([cidr.addr[0], cidr.addr[1], cidr.addr[2], cidr.addr[3]]);
        let host_mask = if cidr.prefix_len == 0 {
            u32::MAX
        } else if cidr.prefix_len == 32 {
            0
        } else {
            !0u32 >> cidr.prefix_len
        };
        raw.push((start, start | host_mask));
    }
    merge_ranges(raw, |v| v.checked_add(1))
}

fn cidrs_to_ranges_v6(cidrs: &[Cidr]) -> Vec<(u128, u128)> {
    if cidrs.is_empty() {
        return vec![(0, u128::MAX)];
    }
    let mut raw = Vec::new();
    for cidr in cidrs {
        if cidr.ip_version != 6 {
            continue;
        }
        let start = u128::from_be_bytes(cidr.addr);
        let host_mask = if cidr.prefix_len == 0 {
            u128::MAX
        } else if cidr.prefix_len == 128 {
            0
        } else {
            !0u128 >> cidr.prefix_len
        };
        raw.push((start, start | host_mask));
    }
    merge_ranges(raw, |v| v.checked_add(1))
}

fn ports_to_ranges(ports: &[(u16, u16)]) -> Vec<(u16, u16)> {
    if ports.is_empty() {
        return vec![(0, u16::MAX)];
    }
    merge_ranges(ports.to_vec(), |v| v.checked_add(1))
}

fn merge_ranges<T: Ord + Copy>(
    mut ranges: Vec<(T, T)>,
    next_val: fn(T) -> Option<T>,
) -> Vec<(T, T)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged = Vec::with_capacity(ranges.len());
    let (mut cur_start, mut cur_end) = ranges[0];
    for (start, end) in ranges.into_iter().skip(1) {
        let touches = next_val(cur_end).is_none_or(|nxt| start <= nxt);
        if touches {
            if end > cur_end {
                cur_end = end;
            }
        } else {
            merged.push((cur_start, cur_end));
            cur_start = start;
            cur_end = end;
        }
    }
    merged.push((cur_start, cur_end));
    merged
}

fn atomic_reps<T: Ord + Copy>(
    target: &[(T, T)],
    others: &[&[(T, T)]],
    next_val: fn(T) -> Option<T>,
) -> Vec<T> {
    let mut cuts = Vec::new();
    for &(start, end) in target {
        cuts.push(start);
        if let Some(after) = next_val(end) {
            cuts.push(after);
        }
    }
    for slice in others {
        for &(start, end) in *slice {
            cuts.push(start);
            if let Some(after) = next_val(end) {
                cuts.push(after);
            }
        }
    }
    cuts.sort_unstable();
    cuts.dedup();

    let mut reps = Vec::new();
    for &(t_start, t_end) in target {
        reps.push(t_start);
        for &cut in &cuts {
            if cut > t_start && cut <= t_end {
                reps.push(cut);
            }
        }
    }
    reps
}

fn protos_to_mask(protos: &[u8]) -> [u64; 4] {
    if protos.is_empty() {
        return [u64::MAX; 4];
    }
    let mut mask = [0u64; 4];
    for &p in protos {
        mask[usize::from(p / 64)] |= 1u64 << (p % 64);
    }
    mask
}

const fn mask_intersects(a: [u64; 4], b: [u64; 4]) -> bool {
    (a[0] & b[0]) != 0 || (a[1] & b[1]) != 0 || (a[2] & b[2]) != 0 || (a[3] & b[3]) != 0
}

const fn mask_contains(mask: [u64; 4], proto: u8) -> bool {
    (mask[(proto / 64) as usize] & (1u64 << (proto % 64))) != 0
}

fn proto_class_reps(target: [u64; 4], rule_masks: &[[u64; 4]]) -> Vec<u8> {
    let mut seen: BTreeSet<Vec<usize>> = BTreeSet::new();
    let mut reps = Vec::new();
    for p in 0u8..=255 {
        if !mask_contains(target, p) {
            continue;
        }
        let sig: Vec<usize> = rule_masks
            .iter()
            .enumerate()
            .filter(|(_, m)| mask_contains(**m, p))
            .map(|(i, _)| i)
            .collect();
        if seen.insert(sig) {
            reps.push(p);
        }
    }
    reps
}

fn ranges_intersect<T: Ord + Copy>(a: &[(T, T)], b: &[(T, T)]) -> bool {
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        let (a_start, a_end) = a[i];
        let (b_start, b_end) = b[j];
        if a_start <= b_end && b_start <= a_end {
            return true;
        }
        if a_end < b_end {
            i += 1;
        } else {
            j += 1;
        }
    }
    false
}

fn range_contains<T: Ord + Copy>(ranges: &[(T, T)], val: T) -> bool {
    ranges
        .binary_search_by(|&(start, end)| {
            if val < start {
                Ordering::Greater
            } else if val > end {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PolicyCompiler, RuleSpec};

    fn make_rule(
        priority: u32,
        id: &str,
        ips: (&[&str], &[&str]),
        l4: (&[u8], &[(u16, u16)]),
        cel: &str,
        action: RuleAction,
        mode: RuleMode,
    ) -> RuleSpec {
        let (src, dst) = ips;
        let (protos, ports) = l4;
        RuleSpec {
            priority,
            id: id.to_owned(),
            src_cidrs: src.iter().map(|s| (*s).to_owned()).collect(),
            dst_cidrs: dst.iter().map(|s| (*s).to_owned()).collect(),
            ip_protos: protos.to_vec(),
            dst_ports: ports.to_vec(),
            cel_expr: cel.to_owned(),
            action,
            mode,
            max_packets: 16,
            max_bytes: 16_384,
        }
    }

    fn cidrs(raw: &[&str]) -> Vec<Cidr> {
        raw.iter().map(|s| Cidr::parse(s).expect("cidr")).collect()
    }

    #[test]
    fn single_rule_l3_l4_shadowing_detected() {
        let snap = PolicyCompiler::compile(
            &[
                make_rule(
                    10,
                    "broad",
                    (&["10.0.0.0/8"], &[]),
                    (&[6], &[(443, 443)]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    20,
                    "narrow",
                    (&["10.1.0.0/16"], &[]),
                    (&[6], &[(443, 443)]),
                    "",
                    RuleAction::Allow,
                    RuleMode::Enforce,
                ),
            ],
            RuleAction::Allow,
        )
        .expect("compile");
        let shadowed = snap.find_shadowed_rules();
        assert_eq!(shadowed.len(), 1);
        assert_eq!(shadowed[0].rule_id, "narrow");
        assert_eq!(
            shadowed[0].reason,
            UnreachableReason::ShadowedBy(vec!["broad".to_owned()])
        );
    }

    #[test]
    fn multi_rule_collective_shadowing_lists_all_blockers() {
        let snap = PolicyCompiler::compile(
            &[
                make_rule(
                    10,
                    "left-half",
                    (&["10.0.0.0/9"], &[]),
                    (&[6], &[]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    20,
                    "right-half",
                    (&["10.128.0.0/9"], &[]),
                    (&[6], &[]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    30,
                    "whole",
                    (&["10.0.0.0/8"], &[]),
                    (&[6], &[]),
                    "",
                    RuleAction::Allow,
                    RuleMode::Enforce,
                ),
            ],
            RuleAction::Allow,
        )
        .expect("compile");
        let shadowed = snap.find_shadowed_rules();
        assert_eq!(shadowed.len(), 1);
        assert_eq!(shadowed[0].rule_id, "whole");
        assert_eq!(
            shadowed[0].reason,
            UnreachableReason::ShadowedBy(vec!["left-half".to_owned(), "right-half".to_owned()])
        );
    }

    #[test]
    fn partial_overlap_is_not_shadowed() {
        let snap = PolicyCompiler::compile(
            &[
                make_rule(
                    10,
                    "half",
                    (&["10.0.0.0/9"], &[]),
                    (&[6], &[]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    20,
                    "whole",
                    (&["10.0.0.0/8"], &[]),
                    (&[6], &[]),
                    "",
                    RuleAction::Allow,
                    RuleMode::Enforce,
                ),
            ],
            RuleAction::Allow,
        )
        .expect("compile");
        assert_eq!(snap.find_shadowed_rules(), []);
    }

    #[test]
    fn cel_structural_equivalence_and_non_shadowing() {
        let snap = PolicyCompiler::compile(
            &[
                make_rule(
                    10,
                    "cel-a",
                    (&[], &[]),
                    (&[6], &[(443, 443)]),
                    r#"(tls.sni == "a.test")"#,
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    20,
                    "cel-b",
                    (&[], &[]),
                    (&[6], &[(443, 443)]),
                    r#"tls.sni == "b.test""#,
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    30,
                    "cel-a-dup",
                    (&[], &[]),
                    (&[6], &[(443, 443)]),
                    "tls.sni == 'a.test'",
                    RuleAction::Allow,
                    RuleMode::Enforce,
                ),
                make_rule(
                    40,
                    "uncond",
                    (&[], &[]),
                    (&[6], &[(443, 443)]),
                    "",
                    RuleAction::Allow,
                    RuleMode::Enforce,
                ),
            ],
            RuleAction::Allow,
        )
        .expect("compile");
        let shadowed = snap.find_shadowed_rules();
        assert_eq!(shadowed.len(), 1);
        assert_eq!(shadowed[0].rule_id, "cel-a-dup");
        assert_eq!(
            shadowed[0].reason,
            UnreachableReason::ShadowedBy(vec!["cel-a".to_owned()])
        );
    }

    #[test]
    fn cel_string_shadowing_respects_ignore_case() {
        let snap = PolicyCompiler::compile(
            &[
                make_rule(
                    10,
                    "sni-upper",
                    (&[], &[]),
                    (&[6], &[(443, 443)]),
                    r#"tls.sni == "A.Example""#,
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    20,
                    "sni-lower",
                    (&[], &[]),
                    (&[6], &[(443, 443)]),
                    r#"tls.sni == "a.example""#,
                    RuleAction::Allow,
                    RuleMode::Enforce,
                ),
                make_rule(
                    30,
                    "uri-upper",
                    (&[], &[]),
                    (&[6], &[(80, 80)]),
                    r#"http.uri == "/Admin""#,
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    40,
                    "uri-lower",
                    (&[], &[]),
                    (&[6], &[(80, 80)]),
                    r#"http.uri == "/admin""#,
                    RuleAction::Allow,
                    RuleMode::Enforce,
                ),
            ],
            RuleAction::Allow,
        )
        .expect("compile");
        let shadowed = snap.find_shadowed_rules();
        assert_eq!(shadowed.len(), 1);
        assert_eq!(shadowed[0].rule_id, "sni-lower");
        assert_eq!(
            shadowed[0].reason,
            UnreachableReason::ShadowedBy(vec!["sni-upper".to_owned()])
        );
    }

    #[test]
    fn unconditional_shadow_rule_shadows_later_enforce_rule() {
        let snap = PolicyCompiler::compile(
            &[
                make_rule(
                    10,
                    "shadow-drop",
                    (&[], &[]),
                    (&[6], &[(80, 80)]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Shadow,
                ),
                make_rule(
                    20,
                    "enforce-drop",
                    (&[], &[]),
                    (&[6], &[(80, 80)]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
            ],
            RuleAction::Allow,
        )
        .expect("compile");
        let shadowed = snap.find_shadowed_rules();
        assert_eq!(shadowed.len(), 1);
        assert_eq!(shadowed[0].rule_id, "enforce-drop");
        assert_eq!(
            shadowed[0].reason,
            UnreachableReason::ShadowedBy(vec!["shadow-drop".to_owned()])
        );
    }

    #[test]
    fn empty_header_space_and_constant_false_detected() {
        let snap = PolicyCompiler::compile(
            &[
                make_rule(
                    10,
                    "mixed-ip",
                    (&["10.0.0.0/8"], &["2001:db8::/32"]),
                    (&[], &[]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    20,
                    "const-false",
                    (&[], &[]),
                    (&[], &[]),
                    "false",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
            ],
            RuleAction::Allow,
        )
        .expect("compile");
        let shadowed = snap.find_shadowed_rules();
        assert_eq!(shadowed.len(), 2);
        assert_eq!(shadowed[0].rule_id, "mixed-ip");
        assert_eq!(shadowed[0].reason, UnreachableReason::EmptyHeaderSpace);
        assert_eq!(shadowed[1].rule_id, "const-false");
        assert_eq!(shadowed[1].reason, UnreachableReason::ConstantFalseExpr);
    }

    #[test]
    fn ipv6_collective_shadowing_and_max_boundary_cidrs() {
        let snap = PolicyCompiler::compile(
            &[
                make_rule(
                    10,
                    "v6-lo",
                    (&["2001:db8::/33"], &[]),
                    (&[6], &[]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    20,
                    "v6-hi",
                    (&["2001:db8:8000::/33"], &[]),
                    (&[6], &[]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    30,
                    "v6-all",
                    (&["2001:db8::/32"], &[]),
                    (&[6], &[]),
                    "",
                    RuleAction::Allow,
                    RuleMode::Enforce,
                ),
                make_rule(
                    40,
                    "v4-max",
                    (&["255.255.255.255/32"], &[]),
                    (&[17], &[(65535, 65535)]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    50,
                    "v4-max-dup",
                    (&["255.255.255.255/32"], &[]),
                    (&[17], &[(65535, 65535)]),
                    "",
                    RuleAction::Allow,
                    RuleMode::Enforce,
                ),
                make_rule(
                    60,
                    "v6-max",
                    (&["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"], &[]),
                    (&[], &[]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
            ],
            RuleAction::Allow,
        )
        .expect("compile");
        let shadowed = snap.find_shadowed_rules();
        assert_eq!(shadowed.len(), 2);
        assert_eq!(shadowed[0].rule_id, "v6-all");
        assert_eq!(
            shadowed[0].reason,
            UnreachableReason::ShadowedBy(vec!["v6-lo".to_owned(), "v6-hi".to_owned()])
        );
        assert_eq!(shadowed[1].rule_id, "v4-max-dup");
        assert_eq!(
            shadowed[1].reason,
            UnreachableReason::ShadowedBy(vec!["v4-max".to_owned()])
        );
    }

    #[test]
    fn invariant_must_drop_proves_and_catches_ipv6_hole() {
        let inv = PolicyInvariant {
            name: "block-db".to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![(5432, 5432)],
            expectation: InvariantExpectation::MustDrop,
        };

        // Only IPv4 blocked under default Allow -> IPv6 counterexample emitted.
        let v4_only = PolicyCompiler::compile(
            &[make_rule(
                10,
                "drop-v4-db",
                (&["0.0.0.0/0"], &["0.0.0.0/0"]),
                (&[6], &[(5432, 5432)]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            )],
            RuleAction::Allow,
        )
        .expect("compile");
        match v4_only.verify_invariant(&inv) {
            InvariantResult::Violated(ce) => {
                assert_eq!(ce.ip_version, 6);
                assert_eq!(ce.dst_port, 5432);
                assert_eq!(ce.matched_rule_id, None);
                assert!(!ce.conditional);
                assert!(ce.to_string().contains("v6 "));
            }
            other => panic!("expected IPv6 counterexample, got {other:?}"),
        }

        // Unconditional all-version drop proves MustDrop.
        let all_blocked = PolicyCompiler::compile(
            &[make_rule(
                10,
                "drop-db",
                (&[], &[]),
                (&[6], &[(5432, 5432)]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            )],
            RuleAction::Allow,
        )
        .expect("compile");
        assert_eq!(all_blocked.verify_invariant(&inv), InvariantResult::Proven);

        // Default Drop also proves MustDrop without explicit rule.
        let default_drop = PolicyCompiler::compile(&[], RuleAction::Drop).expect("compile");
        assert_eq!(default_drop.verify_invariant(&inv), InvariantResult::Proven);
    }

    #[test]
    fn invariant_is_sound_under_conditional_l7_rules() {
        let inv = PolicyInvariant {
            name: "block-db".to_owned(),
            src_cidrs: cidrs(&["10.0.0.0/8"]),
            dst_cidrs: cidrs(&["10.2.0.0/16"]),
            ip_protos: vec![6],
            dst_ports: vec![(5432, 5432)],
            expectation: InvariantExpectation::MustDrop,
        };

        // Conditional Enforce Drop alone must NOT prove MustDrop.
        let cond_drop = PolicyCompiler::compile(
            &[make_rule(
                10,
                "cond-drop",
                (&[], &[]),
                (&[6], &[(5432, 5432)]),
                r#"tls.sni == "bad.test""#,
                RuleAction::Drop,
                RuleMode::Enforce,
            )],
            RuleAction::Allow,
        )
        .expect("compile");
        assert!(matches!(
            cond_drop.verify_invariant(&inv),
            InvariantResult::Violated(PolicyCounterexample {
                matched_rule_id: None,
                conditional: false,
                ..
            })
        ));

        // Conditional Allow before unconditional Drop must yield Violated { conditional: true }.
        let cond_allow = PolicyCompiler::compile(
            &[
                make_rule(
                    10,
                    "cond-allow",
                    (&[], &[]),
                    (&[6], &[(5432, 5432)]),
                    r#"tls.sni == "ops.test""#,
                    RuleAction::Allow,
                    RuleMode::Enforce,
                ),
                make_rule(
                    20,
                    "drop-all",
                    (&[], &[]),
                    (&[6], &[(5432, 5432)]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
            ],
            RuleAction::Drop,
        )
        .expect("compile");
        match cond_allow.verify_invariant(&inv) {
            InvariantResult::Violated(ce) => {
                assert_eq!(ce.matched_rule_id.as_deref(), Some("cond-allow"));
                assert!(ce.conditional);
            }
            other => panic!("expected conditional counterexample, got {other:?}"),
        }
    }

    #[test]
    fn invariant_must_allow_protects_admin_ssh_and_catches_accidental_drop() {
        let admin_ssh = PolicyInvariant {
            name: "keep-admin-ssh".to_owned(),
            src_cidrs: cidrs(&["192.0.2.0/24"]),
            dst_cidrs: cidrs(&["198.51.100.10/32"]),
            ip_protos: vec![6],
            dst_ports: vec![(22, 22)],
            expectation: InvariantExpectation::MustAllow,
        };

        let safe = PolicyCompiler::compile(
            &[make_rule(
                5,
                "allow-admin",
                (&["192.0.2.0/24"], &["198.51.100.10/32"]),
                (&[6], &[(22, 22)]),
                "",
                RuleAction::Allow,
                RuleMode::Enforce,
            )],
            RuleAction::Drop,
        )
        .expect("compile");
        assert_eq!(safe.verify_invariant(&admin_ssh), InvariantResult::Proven);

        let broken = PolicyCompiler::compile(
            &[
                make_rule(
                    1,
                    "oops-drop",
                    (&[], &["198.51.100.0/24"]),
                    (&[6], &[(22, 22)]),
                    "",
                    RuleAction::Drop,
                    RuleMode::Enforce,
                ),
                make_rule(
                    5,
                    "allow-admin",
                    (&["192.0.2.0/24"], &["198.51.100.10/32"]),
                    (&[6], &[(22, 22)]),
                    "",
                    RuleAction::Allow,
                    RuleMode::Enforce,
                ),
            ],
            RuleAction::Drop,
        )
        .expect("compile");
        match broken.verify_invariant(&admin_ssh) {
            InvariantResult::Violated(ce) => {
                assert_eq!(ce.ip_version, 4);
                assert_eq!(ce.matched_rule_id.as_deref(), Some("oops-drop"));
                assert!(!ce.conditional);
                assert!(ce.to_string().contains("v4 "));
            }
            other => panic!("expected violation, got {other:?}"),
        }
    }
}
