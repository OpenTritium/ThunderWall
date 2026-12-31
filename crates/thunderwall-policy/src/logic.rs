//! Zero-allocation iterative stack evaluator parameterized over boolean logic algebras.
//!
//! Shared between the hot-path strict-boolean policy evaluator (`eval`) and the
//! established-flow Kleene 3-valued eviction evaluator (`evict`).

/// Fixed evaluation stack capacity (zero recursion, zero heap allocation).
///
/// Parser caps combined paren and unary `!` nesting at `MAX_EXPR_DEPTH = 32`,
/// bounding maximum active frames to `<= 2 * (32 + 1) = 66`.
pub(crate) const EVAL_STACK_CAP: usize = 128;

/// Classification of an expression arena node for [`eval_bool_tree`].
pub(crate) enum BoolStep<'a, N> {
    Not(u32),
    And(u32, u32),
    Or(u32, u32),
    Leaf(&'a N),
}

/// Boolean (or Kleene 3-valued) algebra driving [`eval_bool_tree`].
pub(crate) trait BoolLogic: Copy {
    /// Value returned defensively if the fixed evaluation stack overflows.
    const OVERFLOW: Self;

    fn invert(self) -> Self;
    fn and_short_circuit(lhs: Self) -> Option<Self>;
    fn and_is_identity(lhs: Self) -> bool;
    fn and_combine(lhs: Self, rhs: Self) -> Self;
    fn or_short_circuit(lhs: Self) -> Option<Self>;
    fn or_is_identity(lhs: Self) -> bool;
    fn or_combine(lhs: Self, rhs: Self) -> Self;
}

/// Kleene strong 3-valued truth value for partial-information evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TriBool {
    False,
    True,
    Unknown,
}

#[inline]
pub(crate) const fn from_bool(b: bool) -> TriBool {
    if b { TriBool::True } else { TriBool::False }
}

#[inline]
pub(crate) const fn tri_not(v: TriBool) -> TriBool {
    match v {
        TriBool::False => TriBool::True,
        TriBool::True => TriBool::False,
        TriBool::Unknown => TriBool::Unknown,
    }
}

#[inline]
pub(crate) const fn tri_and(lhs: TriBool, rhs: TriBool) -> TriBool {
    match (lhs, rhs) {
        (TriBool::False, _) | (_, TriBool::False) => TriBool::False,
        (TriBool::True, TriBool::True) => TriBool::True,
        _ => TriBool::Unknown,
    }
}

#[inline]
pub(crate) const fn tri_or(lhs: TriBool, rhs: TriBool) -> TriBool {
    match (lhs, rhs) {
        (TriBool::True, _) | (_, TriBool::True) => TriBool::True,
        (TriBool::False, TriBool::False) => TriBool::False,
        _ => TriBool::Unknown,
    }
}

impl BoolLogic for bool {
    const OVERFLOW: Self = false;

    #[inline]
    fn invert(self) -> Self {
        !self
    }

    #[inline]
    fn and_short_circuit(lhs: Self) -> Option<Self> {
        (!lhs).then_some(false)
    }

    #[inline]
    fn and_is_identity(lhs: Self) -> bool {
        lhs
    }

    #[inline]
    fn and_combine(lhs: Self, rhs: Self) -> Self {
        lhs && rhs
    }

    #[inline]
    fn or_short_circuit(lhs: Self) -> Option<Self> {
        lhs.then_some(true)
    }

    #[inline]
    fn or_is_identity(lhs: Self) -> bool {
        !lhs
    }

    #[inline]
    fn or_combine(lhs: Self, rhs: Self) -> Self {
        lhs || rhs
    }
}

impl BoolLogic for TriBool {
    const OVERFLOW: Self = Self::Unknown;

    #[inline]
    fn invert(self) -> Self {
        tri_not(self)
    }

    #[inline]
    fn and_short_circuit(lhs: Self) -> Option<Self> {
        (lhs == Self::False).then_some(Self::False)
    }

    #[inline]
    fn and_is_identity(lhs: Self) -> bool {
        lhs == Self::True
    }

    #[inline]
    fn and_combine(lhs: Self, rhs: Self) -> Self {
        tri_and(lhs, rhs)
    }

    #[inline]
    fn or_short_circuit(lhs: Self) -> Option<Self> {
        (lhs == Self::True).then_some(Self::True)
    }

    #[inline]
    fn or_is_identity(lhs: Self) -> bool {
        lhs == Self::False
    }

    #[inline]
    fn or_combine(lhs: Self, rhs: Self) -> Self {
        tri_or(lhs, rhs)
    }
}

#[derive(Clone, Copy)]
enum EvalFrame<V> {
    Invert,
    AndRight(u32),
    AndCombine(V),
    OrRight(u32),
    OrCombine(V),
}

/// Evaluates a flat indexed boolean tree iteratively with zero heap allocation.
///
/// Short-circuits on absorbing left-hand values and tail-transitions on identity values
/// (`true && rhs`, `false || rhs`) to keep stack depth `O(1)` along right-nested identity
/// chains. Returns [`BoolLogic::OVERFLOW`] if the fixed frame stack fills.
#[inline]
pub(crate) fn eval_bool_tree<N, V: BoolLogic>(
    nodes: &[N],
    root: u32,
    classify: impl Fn(&N) -> BoolStep<'_, N>,
    mut eval_leaf: impl FnMut(&N) -> V,
) -> V {
    let mut stack = [EvalFrame::Invert; EVAL_STACK_CAP];
    let mut sp = 0usize;
    let mut curr = root;

    loop {
        let mut val = match classify(&nodes[curr as usize]) {
            BoolStep::Not(child) => {
                if sp >= EVAL_STACK_CAP {
                    return V::OVERFLOW;
                }
                stack[sp] = EvalFrame::Invert;
                sp += 1;
                curr = child;
                continue;
            }
            BoolStep::And(lhs, rhs) => {
                if sp >= EVAL_STACK_CAP {
                    return V::OVERFLOW;
                }
                stack[sp] = EvalFrame::AndRight(rhs);
                sp += 1;
                curr = lhs;
                continue;
            }
            BoolStep::Or(lhs, rhs) => {
                if sp >= EVAL_STACK_CAP {
                    return V::OVERFLOW;
                }
                stack[sp] = EvalFrame::OrRight(rhs);
                sp += 1;
                curr = lhs;
                continue;
            }
            BoolStep::Leaf(node) => eval_leaf(node),
        };

        let next_expr = loop {
            if sp == 0 {
                return val;
            }
            sp -= 1;
            match stack[sp] {
                EvalFrame::Invert => val = val.invert(),
                EvalFrame::AndRight(rhs) => {
                    if let Some(res) = V::and_short_circuit(val) {
                        val = res;
                    } else if V::and_is_identity(val) {
                        break rhs;
                    } else {
                        if sp >= EVAL_STACK_CAP {
                            return V::OVERFLOW;
                        }
                        stack[sp] = EvalFrame::AndCombine(val);
                        sp += 1;
                        break rhs;
                    }
                }
                EvalFrame::AndCombine(lhs) => val = V::and_combine(lhs, val),
                EvalFrame::OrRight(rhs) => {
                    if let Some(res) = V::or_short_circuit(val) {
                        val = res;
                    } else if V::or_is_identity(val) {
                        break rhs;
                    } else {
                        if sp >= EVAL_STACK_CAP {
                            return V::OVERFLOW;
                        }
                        stack[sp] = EvalFrame::OrCombine(val);
                        sp += 1;
                        break rhs;
                    }
                }
                EvalFrame::OrCombine(lhs) => val = V::or_combine(lhs, val),
            }
        };
        curr = next_expr;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy)]
    enum TestNode<V> {
        Leaf(V),
        Not(u32),
        And(u32, u32),
        Or(u32, u32),
    }

    fn eval_test<V: BoolLogic>(nodes: &[TestNode<V>], root: u32) -> (V, usize) {
        let mut leaf_evals = 0usize;
        let out = eval_bool_tree(
            nodes,
            root,
            |node| match node {
                TestNode::Not(child) => BoolStep::Not(*child),
                TestNode::And(lhs, rhs) => BoolStep::And(*lhs, *rhs),
                TestNode::Or(lhs, rhs) => BoolStep::Or(*lhs, *rhs),
                leaf @ TestNode::Leaf(_) => BoolStep::Leaf(leaf),
            },
            |node| match node {
                TestNode::Leaf(val) => {
                    leaf_evals += 1;
                    *val
                }
                _ => unreachable!(),
            },
        );
        (out, leaf_evals)
    }

    fn build_right_chain<V: Copy>(
        depth: usize,
        lhs_val: V,
        tail_val: V,
        is_and: bool,
    ) -> (Vec<TestNode<V>>, u32) {
        let mut nodes = vec![TestNode::Leaf(tail_val)];
        let mut curr = 0u32;
        for _ in 0..depth {
            let lhs = u32::try_from(nodes.len()).expect("idx");
            nodes.push(TestNode::Leaf(lhs_val));
            let op = u32::try_from(nodes.len()).expect("idx");
            nodes.push(if is_and {
                TestNode::And(lhs, curr)
            } else {
                TestNode::Or(lhs, curr)
            });
            curr = op;
        }
        (nodes, curr)
    }

    fn build_left_chain<V: Copy>(depth: usize, val: V, is_and: bool) -> (Vec<TestNode<V>>, u32) {
        let mut nodes = vec![TestNode::Leaf(val)];
        let mut curr = 0u32;
        for _ in 0..depth {
            let rhs = u32::try_from(nodes.len()).expect("idx");
            nodes.push(TestNode::Leaf(val));
            let op = u32::try_from(nodes.len()).expect("idx");
            nodes.push(if is_and {
                TestNode::And(curr, rhs)
            } else {
                TestNode::Or(curr, rhs)
            });
            curr = op;
        }
        (nodes, curr)
    }

    fn build_not_chain<V: Copy>(depth: usize, leaf: V) -> (Vec<TestNode<V>>, u32) {
        let mut nodes = vec![TestNode::Leaf(leaf)];
        for i in 0..depth {
            nodes.push(TestNode::Not(u32::try_from(i).expect("idx")));
        }
        (nodes, u32::try_from(depth).expect("idx"))
    }

    #[test]
    fn kleene_truth_tables_match_eval_bool_tree() {
        let all = [TriBool::False, TriBool::True, TriBool::Unknown];
        for v in all {
            let expected = match v {
                TriBool::False => TriBool::True,
                TriBool::True => TriBool::False,
                TriBool::Unknown => TriBool::Unknown,
            };
            assert_eq!(tri_not(v), expected);
            let (out, evals) = eval_test(&[TestNode::Leaf(v), TestNode::Not(0)], 1);
            assert_eq!(out, expected);
            assert_eq!(evals, 1);
        }

        for lhs in all {
            for rhs in all {
                let expected_and = match (lhs, rhs) {
                    (TriBool::False, _) | (_, TriBool::False) => TriBool::False,
                    (TriBool::True, TriBool::True) => TriBool::True,
                    _ => TriBool::Unknown,
                };
                assert_eq!(tri_and(lhs, rhs), expected_and);
                let (out_and, evals_and) = eval_test(
                    &[
                        TestNode::Leaf(lhs),
                        TestNode::Leaf(rhs),
                        TestNode::And(0, 1),
                    ],
                    2,
                );
                assert_eq!(out_and, expected_and);
                assert_eq!(evals_and, if lhs == TriBool::False { 1 } else { 2 });

                let expected_or = match (lhs, rhs) {
                    (TriBool::True, _) | (_, TriBool::True) => TriBool::True,
                    (TriBool::False, TriBool::False) => TriBool::False,
                    _ => TriBool::Unknown,
                };
                assert_eq!(tri_or(lhs, rhs), expected_or);
                let (out_or, evals_or) = eval_test(
                    &[TestNode::Leaf(lhs), TestNode::Leaf(rhs), TestNode::Or(0, 1)],
                    2,
                );
                assert_eq!(out_or, expected_or);
                assert_eq!(evals_or, if lhs == TriBool::True { 1 } else { 2 });
            }
        }
    }

    #[test]
    fn bool_truth_tables_and_short_circuit() {
        for lhs in [false, true] {
            for rhs in [false, true] {
                let (out_and, evals_and) = eval_test(
                    &[
                        TestNode::Leaf(lhs),
                        TestNode::Leaf(rhs),
                        TestNode::And(0, 1),
                    ],
                    2,
                );
                assert_eq!(out_and, lhs && rhs);
                assert_eq!(evals_and, if lhs { 2 } else { 1 });

                let (out_or, evals_or) = eval_test(
                    &[TestNode::Leaf(lhs), TestNode::Leaf(rhs), TestNode::Or(0, 1)],
                    2,
                );
                assert_eq!(out_or, lhs || rhs);
                assert_eq!(evals_or, if lhs { 1 } else { 2 });
            }
        }
    }

    #[test]
    fn right_nested_identity_chains_use_constant_stack() {
        let depth = EVAL_STACK_CAP * 4;

        let (b_and_t, root) = build_right_chain(depth, true, true, true);
        assert_eq!(eval_test(&b_and_t, root), (true, depth + 1));

        let (b_and_f, root) = build_right_chain(depth, true, false, true);
        assert_eq!(eval_test(&b_and_f, root), (false, depth + 1));

        let (b_or_f, root) = build_right_chain(depth, false, false, false);
        assert_eq!(eval_test(&b_or_f, root), (false, depth + 1));

        let (b_or_t, root) = build_right_chain(depth, false, true, false);
        assert_eq!(eval_test(&b_or_t, root), (true, depth + 1));

        let (t_and_f, root) = build_right_chain(depth, TriBool::True, TriBool::False, true);
        assert_eq!(eval_test(&t_and_f, root), (TriBool::False, depth + 1));

        let (t_or_t, root) = build_right_chain(depth, TriBool::False, TriBool::True, false);
        assert_eq!(eval_test(&t_or_t, root), (TriBool::True, depth + 1));

        let (t_and_u, root) = build_right_chain(depth, TriBool::True, TriBool::Unknown, true);
        assert_eq!(eval_test(&t_and_u, root), (TriBool::Unknown, depth + 1));
    }

    #[test]
    fn deep_negation_and_combine_chains_return_overflow() {
        // Exact boundary succeeds.
        let (bound_not_bool, root) = build_not_chain(EVAL_STACK_CAP, true);
        assert!(eval_test(&bound_not_bool, root).0);

        let (bound_not_tri, root) = build_not_chain(EVAL_STACK_CAP - 1, TriBool::True);
        assert_eq!(eval_test(&bound_not_tri, root).0, TriBool::False);

        // One past capacity triggers OVERFLOW (odd negation of false would be true).
        let (overflow_not_bool, root) = build_not_chain(EVAL_STACK_CAP + 1, false);
        assert_eq!(eval_test(&overflow_not_bool, root).0, bool::OVERFLOW);

        let (overflow_not_tri, root) = build_not_chain(EVAL_STACK_CAP + 1, TriBool::True);
        assert_eq!(eval_test(&overflow_not_tri, root).0, TriBool::OVERFLOW);

        // Left-nested chains accumulate one frame per level and overflow cleanly.
        let (overflow_left_bool, root) = build_left_chain(EVAL_STACK_CAP + 1, true, true);
        assert_eq!(eval_test(&overflow_left_bool, root).0, bool::OVERFLOW);

        let (overflow_left_tri_and, root) =
            build_left_chain(EVAL_STACK_CAP + 1, TriBool::True, true);
        assert_eq!(eval_test(&overflow_left_tri_and, root).0, TriBool::OVERFLOW);

        let (overflow_left_tri_or, root) =
            build_left_chain(EVAL_STACK_CAP + 1, TriBool::False, false);
        assert_eq!(eval_test(&overflow_left_tri_or, root).0, TriBool::OVERFLOW);

        // Right-nested Unknown chains retain AndCombine/OrCombine frames and overflow at +1.
        let (bound_unk_and, root) =
            build_right_chain(EVAL_STACK_CAP, TriBool::Unknown, TriBool::False, true);
        assert_eq!(eval_test(&bound_unk_and, root).0, TriBool::False);

        let (overflow_unk_and, root) =
            build_right_chain(EVAL_STACK_CAP + 1, TriBool::Unknown, TriBool::False, true);
        assert_eq!(eval_test(&overflow_unk_and, root).0, TriBool::OVERFLOW);

        let (bound_unk_or, root) =
            build_right_chain(EVAL_STACK_CAP, TriBool::Unknown, TriBool::True, false);
        assert_eq!(eval_test(&bound_unk_or, root).0, TriBool::True);

        let (overflow_unk_or, root) =
            build_right_chain(EVAL_STACK_CAP + 1, TriBool::Unknown, TriBool::True, false);
        assert_eq!(eval_test(&overflow_unk_or, root).0, TriBool::OVERFLOW);
    }
}
