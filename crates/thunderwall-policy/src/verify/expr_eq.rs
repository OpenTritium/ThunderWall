//! Structural CEL expression equivalence and constant-predicate helpers.

use std::ops::Range;

use crate::ir::{CompiledRule, ExprArena, ExprNode};
use crate::parser::MAX_EXPR_DEPTH;

pub fn is_unconditional(rule: &CompiledRule, arena: &ExprArena) -> bool {
    rule.root_expr
        .is_none_or(|root| arena.nodes[root as usize] == ExprNode::BoolLit(true))
}

pub fn is_const_false(rule: &CompiledRule, arena: &ExprArena) -> bool {
    rule.root_expr
        .is_some_and(|root| arena.nodes[root as usize] == ExprNode::BoolLit(false))
}

/// Temporary traversal stack local to a single analysis.
#[derive(Default)]
pub(super) struct ExprScratch {
    stack: Vec<(u32, u32, usize)>,
}

impl ExprScratch {
    pub(super) fn covers(
        &mut self,
        arena: &ExprArena,
        earlier: &CompiledRule,
        later: &CompiledRule,
    ) -> bool {
        if is_unconditional(earlier, arena) {
            return true;
        }
        match (earlier.root_expr, later.root_expr) {
            (Some(lhs), Some(rhs)) => self.expr_eq(arena, lhs, rhs),
            _ => false,
        }
    }

    fn expr_eq(&mut self, arena: &ExprArena, root_a: u32, root_b: u32) -> bool {
        // A previous comparison may have returned early with siblings still pending.
        let stack = &mut self.stack;
        stack.clear();
        // Descend directly into the right branch, saving only unexplored siblings.
        let mut current = (root_a, root_b, 0usize);
        loop {
            let (idx_a, idx_b, depth) = current;
            if depth > MAX_EXPR_DEPTH {
                return false;
            }
            match (&arena.nodes[idx_a as usize], &arena.nodes[idx_b as usize]) {
                (ExprNode::Not(a), ExprNode::Not(b)) => current = (*a, *b, depth + 1),
                (ExprNode::And(al, ar), ExprNode::And(bl, br))
                | (ExprNode::Or(al, ar), ExprNode::Or(bl, br)) => {
                    stack.push((*al, *bl, depth + 1));
                    current = (*ar, *br, depth + 1);
                }
                (node_a, node_b) => {
                    if !leaf_eq(arena, node_a, node_b) {
                        return false;
                    }
                    let Some(next) = stack.pop() else { return true };
                    current = next;
                }
            }
        }
    }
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

fn str_eq(arena: &ExprArena, ra: &Range<usize>, rb: &Range<usize>, ignore_case: bool) -> bool {
    let a = &arena.str_pool[ra.clone()];
    let b = &arena.str_pool[rb.clone()];
    if ignore_case {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn str_list_eq(arena: &ExprArena, ra: Range<usize>, rb: Range<usize>) -> bool {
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
