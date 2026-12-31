//! Pure-Rust formal policy verification via exact Header Space Atomic Interval Partitioning.
//!
//! Provides two static checks directly over a compiled [`PolicySnapshot`]:
//! - **Dead / shadowed rule detection** ([`PolicySnapshot::find_shadowed_rules`], [`PolicySnapshot::analyze`])
//! - **Sound L3/L4 invariant proving** ([`PolicySnapshot::verify_invariant`]) with concrete
//!   counterexamples whenever an invariant can be violated.
//!
//! IPv4 (`u32`) and IPv6 (`u128`) header spaces are analyzed independently. Conditional L7/CEL
//! predicates are treated conservatively so `verify_invariant` never emits false `Proven` results.

mod expr_eq;
mod space;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use thunderwall_common::{IpCidr, PortRange};

use crate::compiler::{PolicySnapshot, WILDCARD_RULE_WARN_THRESHOLD};

use expr_eq::{ExprScratch, is_const_false};
use space::{
    CoverOutcome, IpSpaceAddr, RuleSpace, check_covered, cidrs_to_ranges, ports_to_ranges,
    protos_to_mask, verify_invariant_space,
};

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

impl PolicyAnalysis {
    /// Formats policy diagnostic warnings for wildcard L3/L4 rule explosions and shadowed rules.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        let wildcards = self.wildcard_l3_l4_rules;
        if wildcards > WILDCARD_RULE_WARN_THRESHOLD {
            warnings.push(format!(
                "WARN POLICY_WILDCARD count={wildcards} threshold={WILDCARD_RULE_WARN_THRESHOLD}"
            ));
        }
        if self.truncated {
            warnings.push("WARN POLICY_ANALYSIS_TRUNCATED verification budget exceeded".to_owned());
        }
        let shadowed = &self.shadowed;
        if !shadowed.is_empty() {
            let ids: Vec<&str> = shadowed
                .iter()
                .take(8)
                .map(|item| item.rule_id.as_str())
                .collect();
            warnings.push(format!(
                "WARN POLICY_SHADOWED count={} rules={}",
                shadowed.len(),
                ids.join(",")
            ));
        }
        warnings
    }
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
    pub src_cidrs: Vec<IpCidr>,
    pub dst_cidrs: Vec<IpCidr>,
    pub ip_protos: Vec<u8>,
    pub dst_ports: Vec<PortRange>,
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

impl PolicySnapshot {
    /// Returns all unreachable or shadowed rules detected via exact Header Space partitioning.
    pub fn find_shadowed_rules(&self) -> Vec<ShadowedRule> {
        self.analyze().shadowed
    }

    /// Runs full static analysis (unreachable/shadowed rules plus wildcard count) on this snapshot.
    pub fn analyze(&self) -> PolicyAnalysis {
        let spaces_v4: Vec<Option<RuleSpace<u32>>> =
            self.rules().iter().map(RuleSpace::from_rule).collect();
        let spaces_v6: Vec<Option<RuleSpace<u128>>> =
            self.rules().iter().map(RuleSpace::from_rule).collect();

        let mut shadowed = Vec::new();
        let mut scratch = ExprScratch::default();
        let mut truncated = false;

        for (idx, rule) in self.rules().iter().enumerate() {
            if is_const_false(rule, self.arena()) {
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
                let earlier_v4 = self.earlier_blockers(idx, target_v4, &spaces_v4, &mut scratch);
                match check_covered(target_v4, &earlier_v4, &mut cells_checked) {
                    CoverOutcome::Covered(used) => blockers.extend(used),
                    CoverOutcome::Uncovered => reachable = true,
                    CoverOutcome::BudgetExceeded => hit_budget = true,
                }
            }

            if !reachable
                && !hit_budget
                && let Some(target_v6) = &spaces_v6[idx]
            {
                let earlier_v6 = self.earlier_blockers(idx, target_v6, &spaces_v6, &mut scratch);
                match check_covered(target_v6, &earlier_v6, &mut cells_checked) {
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
                    .map(|bi| self.rules()[bi].id.clone())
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

    // Keep candidate order identical across both address families. Reject disjoint
    // protocols and ports before comparing CEL, then check address ranges.
    fn earlier_blockers<'a, A: IpSpaceAddr>(
        &self,
        idx: usize,
        target: &RuleSpace<A>,
        spaces: &'a [Option<RuleSpace<A>>],
        scratch: &mut ExprScratch,
    ) -> Vec<&'a RuleSpace<A>> {
        let rule = &self.rules()[idx];
        self.rules()[..idx]
            .iter()
            .enumerate()
            .filter_map(|(j, cand)| {
                let s = spaces[j].as_ref()?;
                (s.intersects_l4(target)
                    && !is_const_false(cand, self.arena())
                    && scratch.covers(self.arena(), cand, rule)
                    && s.intersects_l3(target))
                .then_some(s)
            })
            .collect()
    }

    /// Soundly proves or refutes `inv` over both IPv4 and IPv6 header spaces.
    ///
    /// Conditional L7/CEL rules are handled conservatively: a conditional `Enforce` `Drop` rule
    /// never satisfies [`InvariantExpectation::MustDrop`], and a conditional `Allow` ahead of an
    /// unconditional `Drop` yields `Violated` with `conditional = true`.
    pub fn verify_invariant(&self, inv: &PolicyInvariant) -> InvariantResult {
        let mut cells_checked = 0usize;

        let res_v4 = self.verify_invariant_family::<u32>(inv, &mut cells_checked);
        if !matches!(res_v4, InvariantResult::Proven) {
            return res_v4;
        }
        self.verify_invariant_family::<u128>(inv, &mut cells_checked)
    }

    fn verify_invariant_family<A: IpSpaceAddr>(
        &self,
        inv: &PolicyInvariant,
        cells_checked: &mut usize,
    ) -> InvariantResult {
        let src = cidrs_to_ranges::<A>(&inv.src_cidrs);
        let dst = cidrs_to_ranges::<A>(&inv.dst_cidrs);
        if src.is_empty() || dst.is_empty() {
            return InvariantResult::Proven;
        }
        let target = RuleSpace {
            rule_idx: usize::MAX,
            src,
            dst,
            protos: protos_to_mask(&inv.ip_protos),
            ports: ports_to_ranges(&inv.dst_ports),
        };
        let matching: Vec<RuleSpace<A>> = self
            .rules()
            .iter()
            .filter(|r| !is_const_false(r, self.arena()))
            .filter_map(RuleSpace::from_rule)
            .filter(|sp| sp.intersects(&target))
            .collect();
        verify_invariant_space(self, &target, &matching, inv.expectation, cells_checked)
    }
}
