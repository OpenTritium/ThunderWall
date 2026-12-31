//! Atomic header-space interval partitioning for IPv4 (`u32`) and IPv6 (`u128`).

use std::cmp::Ordering;
use std::collections::BTreeSet;

use crate::cidr::Cidr;
use crate::compiler::PolicySnapshot;
use crate::ir::CompiledRule;
use crate::{RuleAction, RuleMode};

use super::expr_eq::is_unconditional;
use super::{InvariantExpectation, InvariantResult, MAX_VERIFICATION_CELLS, PolicyCounterexample};

pub(super) enum CoverOutcome {
    Covered(BTreeSet<usize>),
    Uncovered,
    BudgetExceeded,
}

pub(super) trait IpSpaceAddr: Ord + Copy {
    const IP_VERSION: u8;
    const ZERO: Self;
    const MAX: Self;

    fn cidr_range(cidr: &Cidr) -> Option<(Self, Self)>;
    fn checked_next(self) -> Option<Self>;
    fn to_ip_bytes(self) -> [u8; 16];
}

impl IpSpaceAddr for u32 {
    const IP_VERSION: u8 = 4;
    const ZERO: Self = 0;
    const MAX: Self = Self::MAX;

    fn cidr_range(cidr: &Cidr) -> Option<(Self, Self)> {
        if cidr.ip_version != Self::IP_VERSION {
            return None;
        }
        let start = Self::from_be_bytes([cidr.addr[0], cidr.addr[1], cidr.addr[2], cidr.addr[3]]);
        let host_mask = match cidr.prefix_len {
            0 => Self::MAX,
            32 => 0,
            p => !0 >> p,
        };
        Some((start, start | host_mask))
    }

    fn checked_next(self) -> Option<Self> {
        self.checked_add(1)
    }

    fn to_ip_bytes(self) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[..4].copy_from_slice(&self.to_be_bytes());
        buf
    }
}

impl IpSpaceAddr for u128 {
    const IP_VERSION: u8 = 6;
    const ZERO: Self = 0;
    const MAX: Self = Self::MAX;

    fn cidr_range(cidr: &Cidr) -> Option<(Self, Self)> {
        if cidr.ip_version != Self::IP_VERSION {
            return None;
        }
        let start = Self::from_be_bytes(cidr.addr);
        let host_mask = match cidr.prefix_len {
            0 => Self::MAX,
            128 => 0,
            p => !0 >> p,
        };
        Some((start, start | host_mask))
    }

    fn checked_next(self) -> Option<Self> {
        self.checked_add(1)
    }

    fn to_ip_bytes(self) -> [u8; 16] {
        self.to_be_bytes()
    }
}

#[derive(Clone)]
pub(super) struct RuleSpace<A: IpSpaceAddr> {
    pub(super) rule_idx: usize,
    pub(super) src: Vec<(A, A)>,
    pub(super) dst: Vec<(A, A)>,
    pub(super) protos: [u64; 4],
    pub(super) ports: Vec<(u16, u16)>,
}

impl<A: IpSpaceAddr> RuleSpace<A> {
    pub(super) fn from_rule(rule: &CompiledRule) -> Option<Self> {
        let src = cidrs_to_ranges(&rule.src_cidrs);
        let dst = cidrs_to_ranges(&rule.dst_cidrs);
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

    pub(super) fn intersects(&self, other: &Self) -> bool {
        mask_intersects(self.protos, other.protos)
            && ranges_intersect(&self.ports, &other.ports)
            && ranges_intersect(&self.src, &other.src)
            && ranges_intersect(&self.dst, &other.dst)
    }

    fn matches(&self, src: A, dst: A, proto: u8, port: u16) -> bool {
        mask_contains(self.protos, proto)
            && range_contains(&self.ports, port)
            && range_contains(&self.src, src)
            && range_contains(&self.dst, dst)
    }
}

pub(super) fn check_covered<A: IpSpaceAddr>(
    target: &RuleSpace<A>,
    earlier: &[&RuleSpace<A>],
    cells_checked: &mut usize,
) -> CoverOutcome {
    if earlier.is_empty() {
        return CoverOutcome::Uncovered;
    }
    let src_others: Vec<&[(A, A)]> = earlier.iter().map(|sp| sp.src.as_slice()).collect();
    let dst_others: Vec<&[(A, A)]> = earlier.iter().map(|sp| sp.dst.as_slice()).collect();
    let port_others: Vec<&[(u16, u16)]> = earlier.iter().map(|sp| sp.ports.as_slice()).collect();
    let proto_masks: Vec<[u64; 4]> = earlier.iter().map(|sp| sp.protos).collect();

    let src_reps = atomic_reps(&target.src, &src_others, A::checked_next);
    let dst_reps = atomic_reps(&target.dst, &dst_others, A::checked_next);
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

pub(super) fn verify_invariant_space<A: IpSpaceAddr>(
    snapshot: &PolicySnapshot,
    target: &RuleSpace<A>,
    matching: &[RuleSpace<A>],
    expectation: InvariantExpectation,
    cells_checked: &mut usize,
) -> InvariantResult {
    let src_others: Vec<&[(A, A)]> = matching.iter().map(|sp| sp.src.as_slice()).collect();
    let dst_others: Vec<&[(A, A)]> = matching.iter().map(|sp| sp.dst.as_slice()).collect();
    let port_others: Vec<&[(u16, u16)]> = matching.iter().map(|sp| sp.ports.as_slice()).collect();
    let proto_masks: Vec<[u64; 4]> = matching.iter().map(|sp| sp.protos).collect();

    let src_reps = atomic_reps(&target.src, &src_others, A::checked_next);
    let dst_reps = atomic_reps(&target.dst, &dst_others, A::checked_next);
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
                            ip_version: A::IP_VERSION,
                            src_ip: src.to_ip_bytes(),
                            dst_ip: dst.to_ip_bytes(),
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

pub(super) fn cidrs_to_ranges<A: IpSpaceAddr>(cidrs: &[Cidr]) -> Vec<(A, A)> {
    if cidrs.is_empty() {
        return vec![(A::ZERO, A::MAX)];
    }
    let raw: Vec<(A, A)> = cidrs.iter().filter_map(A::cidr_range).collect();
    merge_ranges(raw, A::checked_next)
}

pub(super) fn ports_to_ranges(ports: &[(u16, u16)]) -> Vec<(u16, u16)> {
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
        let first_after = cuts.partition_point(|&c| c <= t_start);
        for &cut in &cuts[first_after..] {
            if cut > t_end {
                break;
            }
            reps.push(cut);
        }
    }
    reps
}

pub(super) fn protos_to_mask(protos: &[u8]) -> [u64; 4] {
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
