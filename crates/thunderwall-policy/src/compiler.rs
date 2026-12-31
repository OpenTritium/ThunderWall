//! Policy compiler and immutable compiled snapshot representation.

use std::fmt;
use std::sync::Arc;

use thunderwall_common::{FactMask, IpCidr, PortRange};

use crate::evict::{EvictionIndex, build_eviction_index};
use crate::index::BitVectorIndex;
use crate::ir::{CompiledRule, ExprArena, new_compiled_rule};
use crate::parser::{ParseErrorKind, parse_into_arena};
use crate::{CandidateMask2048, RuleAction, RuleMode};

/// Declarative input rule compiled on Core 0 into a [`PolicySnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSpec {
    pub priority: u32,
    pub id: String,
    pub src_cidrs: Vec<String>,
    pub dst_cidrs: Vec<String>,
    pub ip_protos: Vec<u8>,
    pub dst_ports: Vec<PortRange>,
    pub cel_expr: String,
    pub action: RuleAction,
    pub mode: RuleMode,
    pub max_packets: u32,
    pub max_bytes: u32,
}

impl RuleSpec {
    /// Starts a rule with unrestricted selectors and the default inspection budget.
    /// Explicit budgets from RPC and saved snapshots are preserved by their decoders.
    pub fn new(
        priority: u32,
        id: String,
        cel_expr: String,
        action: RuleAction,
        mode: RuleMode,
    ) -> Self {
        Self {
            priority,
            id,
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: Vec::new(),
            dst_ports: Vec::new(),
            cel_expr,
            action,
            mode,
            max_packets: 16,
            max_bytes: 16 * 1024,
        }
    }
}

/// Deterministic error classification returned to Core 0 for `NACK` responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompileErrorCode {
    TooManyRules,
    InvalidCidr,
    InvalidPortRange,
    SyntaxError,
    UnknownField,
    TypeMismatch,
    InvalidLiteral,
    ExprTooDeep,
    ExprTooComplex,
}

impl From<ParseErrorKind> for CompileErrorCode {
    fn from(kind: ParseErrorKind) -> Self {
        match kind {
            ParseErrorKind::SyntaxError => Self::SyntaxError,
            ParseErrorKind::UnknownField => Self::UnknownField,
            ParseErrorKind::TypeMismatch => Self::TypeMismatch,
            ParseErrorKind::InvalidLiteral => Self::InvalidLiteral,
            ParseErrorKind::InvalidCidr => Self::InvalidCidr,
            ParseErrorKind::ExprTooDeep => Self::ExprTooDeep,
            ParseErrorKind::ExprTooComplex => Self::ExprTooComplex,
        }
    }
}

/// Structured compilation failure pinpointing the offending rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileError {
    pub rule_id: String,
    pub rule_index: usize,
    pub code: CompileErrorCode,
    pub detail: String,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rule {} (#{}) failed with {:?}: {}",
            self.rule_id, self.rule_index, self.code, self.detail
        )
    }
}

impl std::error::Error for CompileError {}

/// Warn threshold for rules left completely wildcard across L3/L4 bit-vector dimensions.
pub const WILDCARD_RULE_WARN_THRESHOLD: usize = 64;

/// Immutable, shared handle to a compiled policy. Cloning is O(1) and does
/// not copy the rules, expression arena, packet index or eviction index.
#[derive(Clone, Debug)]
pub struct PolicySnapshot(Arc<CompiledPolicy>);

#[derive(Debug)]
struct CompiledPolicy {
    rules: Vec<CompiledRule>,
    source_rules: Box<[RuleSpec]>,
    index: BitVectorIndex,
    arena: ExprArena,
    eviction: EvictionIndex,
    default_action: RuleAction,
    all_needed_facts: FactMask,
}

impl PolicySnapshot {
    /// Returns the priority-sorted compiled rules.
    pub fn rules(&self) -> &[CompiledRule] {
        &self.0.rules
    }

    /// Returns the original declarative [`RuleSpec`] list compiled into this snapshot.
    pub fn source_rules(&self) -> &[RuleSpec] {
        &self.0.source_rules
    }

    /// Returns the pre-built L3/L4 bit-vector index.
    pub fn index(&self) -> &BitVectorIndex {
        &self.0.index
    }

    /// Returns the backing predicate expression arena.
    pub fn arena(&self) -> &ExprArena {
        &self.0.arena
    }

    /// Returns the default action when no rule matches.
    pub fn default_action(&self) -> RuleAction {
        self.0.default_action
    }

    /// Returns the union of all `FactMask` bits referenced by any rule in this snapshot.
    pub fn all_needed_facts(&self) -> FactMask {
        self.0.all_needed_facts
    }

    /// Returns the pre-compiled [`EvictionIndex`] used to scan established L0 flows.
    pub fn eviction_index(&self) -> &EvictionIndex {
        &self.0.eviction
    }

    /// Returns the number of compiled rules in this snapshot.
    pub fn rule_count(&self) -> usize {
        self.0.rules.len()
    }

    /// Returns the number of rules that are wildcard across all four L3/L4 bit-vector dimensions.
    pub fn wildcard_l3_l4_rule_count(&self) -> usize {
        self.0.index.wildcard_l3_l4_rule_count()
    }
}

/// Compiles [`RuleSpec`] entries into a validated [`PolicySnapshot`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PolicyCompiler;

impl PolicyCompiler {
    /// Compiles and validates `rules` into a deterministic First-Match snapshot.
    ///
    /// Rules are sorted by `(priority, original_order)` before assigning bit indices `0..N`.
    ///
    /// # Errors
    /// Returns [`CompileError`] if the rule count exceeds `CandidateMask2048::MAX_RULES` (2,048),
    /// any CIDR is invalid, or any CEL expression fails parsing or type checking.
    pub fn compile(
        rules: &[RuleSpec],
        default_action: RuleAction,
    ) -> Result<PolicySnapshot, CompileError> {
        if rules.len() > CandidateMask2048::MAX_RULES {
            return Err(CompileError {
                rule_id: String::new(),
                rule_index: CandidateMask2048::MAX_RULES,
                code: CompileErrorCode::TooManyRules,
                detail: format!(
                    "rule count {} exceeds maximum {}",
                    rules.len(),
                    CandidateMask2048::MAX_RULES
                ),
            });
        }

        let mut order: Vec<usize> = (0..rules.len()).collect();
        order.sort_by_key(|&orig_idx| (rules[orig_idx].priority, orig_idx));

        let mut compiled_rules = Vec::with_capacity(rules.len());
        let mut index = BitVectorIndex::new();
        let mut arena = ExprArena::default();
        let mut all_needed_facts = FactMask::EMPTY;

        for (bit_idx, orig_idx) in order.into_iter().enumerate() {
            let spec = &rules[orig_idx];

            let src_cidrs = parse_cidrs(&spec.src_cidrs, spec, orig_idx, "src_cidrs")?;
            let dst_cidrs = parse_cidrs(&spec.dst_cidrs, spec, orig_idx, "dst_cidrs")?;

            let (root_expr, needed_facts) = if spec.cel_expr.trim().is_empty() {
                (None, FactMask::EMPTY)
            } else {
                let (root, needed) =
                    parse_into_arena(&spec.cel_expr, &mut arena).map_err(|err| CompileError {
                        rule_id: spec.id.clone(),
                        rule_index: orig_idx,
                        code: err.kind.into(),
                        detail: err.detail,
                    })?;
                (Some(root), needed)
            };

            all_needed_facts |= needed_facts;
            index.insert(
                bit_idx,
                &src_cidrs,
                &dst_cidrs,
                &spec.ip_protos,
                &spec.dst_ports,
            );

            compiled_rules.push(new_compiled_rule(
                bit_idx,
                spec,
                needed_facts,
                root_expr,
                src_cidrs,
                dst_cidrs,
            ));
        }

        index.finalize();
        let eviction = build_eviction_index(&compiled_rules, &arena);

        Ok(PolicySnapshot(Arc::new(CompiledPolicy {
            rules: compiled_rules,
            source_rules: Box::from(rules),
            index,
            arena,
            eviction,
            default_action,
            all_needed_facts,
        })))
    }
}

fn parse_cidrs(
    raw: &[String],
    spec: &RuleSpec,
    orig_idx: usize,
    field_name: &str,
) -> Result<Vec<IpCidr>, CompileError> {
    let mut parsed = Vec::with_capacity(raw.len());
    for entry in raw {
        let cidr = IpCidr::parse(entry).map_err(|err| CompileError {
            rule_id: spec.id.clone(),
            rule_index: orig_idx,
            code: CompileErrorCode::InvalidCidr,
            detail: format!("{field_name} entry {entry:?}: {err}"),
        })?;
        parsed.push(cidr);
    }
    Ok(parsed)
}
