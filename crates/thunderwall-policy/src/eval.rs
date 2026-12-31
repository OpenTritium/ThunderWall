//! Strict First-Match evaluation with lazy DPI callback and linear reference oracle.

use crate::RuleAction;
use crate::RuleMode;
use crate::compiler::PolicySnapshot;
use crate::index::PacketMeta;
use crate::ir::{CmpOp, ExprNode, FactView, FieldId, StrOp};

/// Fixed evaluation stack capacity (zero recursion, zero heap allocation).
///
/// Parser caps combined paren and unary `!` nesting at `MAX_EXPR_DEPTH = 32`,
/// bounding maximum active frames to `<= 2 * (32 + 1) = 66`.
const EVAL_STACK_CAP: usize = 128;

/// Result of evaluating a packet/flow against a [`PolicySnapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvalOutcome {
    pub action: RuleAction,
    pub mode: RuleMode,
    pub matched_rule_id: Option<usize>,
    pub matched_rule_priority: Option<u32>,
    pub candidates_checked: usize,
    pub facts_requested: u32,
    pub pending_facts: u32,
}

/// Result of lazily extracting missing DPI facts for a candidate rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FactEnsureOutcome {
    pub provided: u32,
    pub pending: u32,
}

#[derive(Clone, Copy)]
enum EvalFrame {
    OnTrue(u32),
    OnFalse(u32),
    Invert,
}

impl PolicySnapshot {
    /// Evaluates `meta` and `view` in strict First-Match priority order with lazy DPI.
    ///
    /// For each candidate rule yielded by the L3/L4 bit-vector index in ascending index order,
    /// `ensure_facts(missing_bits, view)` is invoked only when `rule.needed_facts` contains
    /// fact bits not yet present in `current_facts` or previously requested/provided during
    /// this evaluation. Tracking attempted bits prevents redundant callbacks when a dissector
    /// reports a protocol absent on the current packet.
    ///
    /// Callers that already populated `meta` from L3/L4 headers should include
    /// `thunderwall_common::FACT_L3_L4` in `current_facts`.
    ///
    /// Matching a [`RuleMode::Shadow`] rule returns its [`EvalOutcome`] directly so callers
    /// decide whether to enforce or log-and-continue.
    pub fn eval_lazy<V, F>(
        &self,
        meta: &PacketMeta,
        view: &mut V,
        current_facts: u32,
        mut ensure_facts: F,
    ) -> EvalOutcome
    where
        V: FactView,
        F: FnMut(u32, &mut V) -> u32,
    {
        self.eval_lazy_checked(meta, view, current_facts, |missing, v| FactEnsureOutcome {
            provided: ensure_facts(missing, v),
            pending: 0,
        })
    }

    /// Evaluates `meta` and `view` in strict First-Match order with a pending-fact barrier.
    ///
    /// When `ensure_facts` reports any bit in `res.pending` that overlaps the current rule's
    /// `needed_facts`, evaluation stops immediately and returns the default outcome with
    /// `matched_rule_id: None` and accumulated `pending_facts` so no lower-priority rule can
    /// preempt the incomplete higher-priority rule.
    pub fn eval_lazy_checked<V, F>(
        &self,
        meta: &PacketMeta,
        view: &mut V,
        current_facts: u32,
        mut ensure_facts: F,
    ) -> EvalOutcome
    where
        V: FactView,
        F: FnMut(u32, &mut V) -> FactEnsureOutcome,
    {
        let mut candidates = self.index.candidates(meta);
        let mut attempted_facts = current_facts;
        let mut pending_facts = 0u32;
        let mut facts_requested = 0u32;
        let mut candidates_checked = 0usize;
        let default_mode = if self.default_action == RuleAction::ShadowLog {
            RuleMode::Shadow
        } else {
            RuleMode::Enforce
        };

        while let Some(rule_idx) = candidates.pop_next() {
            let rule = &self.rules[rule_idx];
            candidates_checked += 1;

            let missing = rule.needed_facts & !attempted_facts;
            if missing != 0 {
                facts_requested |= missing;
                let res = ensure_facts(missing, view);
                attempted_facts |= missing | res.provided;
                pending_facts |= res.pending;
            }

            if (rule.needed_facts & pending_facts) != 0 {
                return EvalOutcome {
                    action: self.default_action,
                    mode: default_mode,
                    matched_rule_id: None,
                    matched_rule_priority: None,
                    candidates_checked,
                    facts_requested,
                    pending_facts,
                };
            }

            let matched = rule
                .root_expr
                .is_none_or(|root| self.eval_expr(root, meta, view));
            if matched {
                return EvalOutcome {
                    action: rule.action,
                    mode: rule.mode,
                    matched_rule_id: Some(rule.index),
                    matched_rule_priority: Some(rule.priority),
                    candidates_checked,
                    facts_requested,
                    pending_facts,
                };
            }
        }

        EvalOutcome {
            action: self.default_action,
            mode: default_mode,
            matched_rule_id: None,
            matched_rule_priority: None,
            candidates_checked,
            facts_requested,
            pending_facts,
        }
    }

    /// Naive unindexed linear First-Match reference evaluator for differential testing.
    pub fn eval_linear_reference<V: FactView>(&self, meta: &PacketMeta, view: &V) -> Option<usize> {
        for rule in &self.rules {
            if !rule.matches_l3_l4(meta) {
                continue;
            }
            let matched = rule
                .root_expr
                .is_none_or(|root| self.eval_expr(root, meta, view));
            if matched {
                return Some(rule.index);
            }
        }
        None
    }

    #[inline]
    fn eval_expr<V: FactView>(&self, root: u32, meta: &PacketMeta, view: &V) -> bool {
        let mut stack = [EvalFrame::Invert; EVAL_STACK_CAP];
        let mut sp = 0usize;
        let mut curr = root;

        loop {
            let mut val = match &self.arena.nodes[curr as usize] {
                ExprNode::Not(child) => {
                    if sp >= EVAL_STACK_CAP {
                        return false;
                    }
                    stack[sp] = EvalFrame::Invert;
                    sp += 1;
                    curr = *child;
                    continue;
                }
                ExprNode::And(lhs, rhs) => {
                    if sp >= EVAL_STACK_CAP {
                        return false;
                    }
                    stack[sp] = EvalFrame::OnTrue(*rhs);
                    sp += 1;
                    curr = *lhs;
                    continue;
                }
                ExprNode::Or(lhs, rhs) => {
                    if sp >= EVAL_STACK_CAP {
                        return false;
                    }
                    stack[sp] = EvalFrame::OnFalse(*rhs);
                    sp += 1;
                    curr = *lhs;
                    continue;
                }
                node => self.eval_leaf(node, meta, view),
            };

            // Unwind pending boolean continuations with short-circuit semantics.
            let next_expr = loop {
                if sp == 0 {
                    return val;
                }
                sp -= 1;
                match stack[sp] {
                    EvalFrame::Invert => val = !val,
                    EvalFrame::OnTrue(rhs) => {
                        if val {
                            break rhs;
                        }
                    }
                    EvalFrame::OnFalse(rhs) => {
                        if !val {
                            break rhs;
                        }
                    }
                }
            };
            curr = next_expr;
        }
    }

    #[inline]
    fn eval_leaf<V: FactView>(&self, node: &ExprNode, meta: &PacketMeta, view: &V) -> bool {
        match node {
            ExprNode::BoolLit(b) => *b,
            ExprNode::CmpBool { field, eq } => view.get_bool(*field) == *eq,
            ExprNode::CmpU64 { field, op, value } => {
                cmp_u64(read_u64(*field, meta, view), *op, *value)
            }
            ExprNode::InU64List { field, range } => {
                let actual = read_u64(*field, meta, view);
                self.arena.u64_pool[range.clone()].contains(&actual)
            }
            ExprNode::CmpStr {
                field,
                op,
                range,
                ignore_case,
            } => {
                let actual = view.get_str(*field);
                let needle = &self.arena.str_pool[range.clone()];
                cmp_str(actual, needle, *op, *ignore_case)
            }
            ExprNode::InStrList {
                field,
                range,
                ignore_case,
            } => {
                let actual = view.get_str(*field);
                self.arena.str_items[range.clone()]
                    .iter()
                    .any(|item_range| {
                        let needle = &self.arena.str_pool[item_range.clone()];
                        if *ignore_case {
                            actual.eq_ignore_ascii_case(needle)
                        } else {
                            actual == needle
                        }
                    })
            }
            ExprNode::InDataSet { field, set_range } => {
                let set_id = &self.arena.str_pool[set_range.clone()];
                view.in_dataset(set_id, *field, view.get_str(*field))
            }
            ExprNode::CmpIp {
                field,
                eq,
                addr,
                ip_version,
            } => {
                let (ip, actual_ver) = read_ip(*field, meta, view);
                let matches = actual_ver == *ip_version
                    && if *ip_version == 4 {
                        ip[..4] == addr[..4]
                    } else {
                        ip[..] == addr[..]
                    };
                matches == *eq
            }
            ExprNode::InCidrList { field, range } => {
                let (ip, actual_ver) = read_ip(*field, meta, view);
                self.arena.cidr_pool[range.clone()]
                    .iter()
                    .any(|cidr| cidr.matches(&ip, actual_ver))
            }
            ExprNode::Not(_) | ExprNode::And(_, _) | ExprNode::Or(_, _) => unreachable!(),
        }
    }
}

#[inline]
fn read_u64<V: FactView>(field: FieldId, meta: &PacketMeta, view: &V) -> u64 {
    match field {
        FieldId::IpProto => u64::from(meta.ip_proto),
        FieldId::DstPort => u64::from(meta.dst_port),
        FieldId::SrcPort => u64::from(meta.src_port),
        FieldId::VlanId => u64::from(meta.vlan_id),
        other => view.get_u64(other),
    }
}

#[inline]
fn read_ip<V: FactView>(field: FieldId, meta: &PacketMeta, view: &V) -> ([u8; 16], u8) {
    match field {
        FieldId::SrcIp => (meta.src_ip, meta.ip_version),
        FieldId::DstIp => (meta.dst_ip, meta.ip_version),
        other => view.get_ip(other),
    }
}

#[inline]
const fn cmp_u64(lhs: u64, op: CmpOp, rhs: u64) -> bool {
    match op {
        CmpOp::Eq => lhs == rhs,
        CmpOp::Ne => lhs != rhs,
        CmpOp::Lt => lhs < rhs,
        CmpOp::Le => lhs <= rhs,
        CmpOp::Gt => lhs > rhs,
        CmpOp::Ge => lhs >= rhs,
    }
}

#[inline]
fn cmp_str(haystack: &str, needle: &str, op: StrOp, ignore_case: bool) -> bool {
    if !ignore_case {
        return match op {
            StrOp::Eq => haystack == needle,
            StrOp::Ne => haystack != needle,
            StrOp::StartsWith => haystack.starts_with(needle),
            StrOp::EndsWith => haystack.ends_with(needle),
            StrOp::Contains => haystack.contains(needle),
        };
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    match op {
        StrOp::Eq => hb.eq_ignore_ascii_case(nb),
        StrOp::Ne => !hb.eq_ignore_ascii_case(nb),
        StrOp::StartsWith => hb.len() >= nb.len() && hb[..nb.len()].eq_ignore_ascii_case(nb),
        StrOp::EndsWith => {
            hb.len() >= nb.len() && hb[hb.len() - nb.len()..].eq_ignore_ascii_case(nb)
        }
        StrOp::Contains => {
            nb.is_empty() || hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
        }
    }
}
