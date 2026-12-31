//! Bit-Vector pre-index and zero-allocation Typed IR policy engine.
//!
//! Full CEL-subset compilation runs exclusively on Core 0. The hot path executes only
//! fixed-word bit-vector intersections and flat, zero-boxing typed predicate nodes with
//! lazy DPI fact extraction.

mod compiler;
mod dataset;
mod eval;
mod evict;
mod index;
mod ir;
mod lkg;
mod logic;
pub mod parser;
mod verify;

pub use compiler::{
    CompileError, CompileErrorCode, PolicyCompiler, PolicySnapshot, RuleSpec,
    WILDCARD_RULE_WARN_THRESHOLD,
};
pub use dataset::{
    DEFAULT_MAX_DATASET_ENTRIES, DenyLists, LiveDataSetKind, LiveDataSetPatch, LiveDataSetStore,
    LivePatchSummary,
};
pub use eval::{EvalOutcome, FactEnsureOutcome};
pub use evict::{EstablishedFingerprint, EvictionIndex};
pub use index::{BitVectorIndex, PacketMeta};
pub use ir::{CmpOp, CompiledRule, ExprArena, ExprNode, FactView, FieldId, FieldType, StrOp};
pub use lkg::{
    LKG_DATASET_FORMAT_VERSION, LKG_DATASET_MAGIC, LKG_FORMAT_VERSION, LKG_MAGIC, LkgError,
    LkgRuleSet, decode_datasets_lkg, decode_lkg, encode_datasets_lkg, encode_lkg,
    load_datasets_lkg_file, load_lkg_file, save_datasets_lkg_atomic, save_lkg_atomic,
};
pub use parser::{
    MAX_EXPR_DEPTH, MAX_EXPR_NODES, ParseError, ParseErrorKind, ParsedExpr, parse_expr,
};
pub use thunderwall_common::{
    AppProtoId, CidrParseError, DomainHash, Etld1Hash, IpCidr, Ipv4Cidr, Ipv6Cidr, Ja4Hash,
    PortRange,
};
pub use verify::{
    InvariantExpectation, InvariantResult, MAX_VERIFICATION_CELLS, PolicyAnalysis,
    PolicyCounterexample, PolicyInvariant, ShadowedRule, UnreachableReason,
};

/// Action returned by a matched policy rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleAction {
    Allow,
    Drop,
    ShadowLog,
}

/// Enforcement mode for a policy rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleMode {
    Enforce,
    Shadow,
}

/// Fixed-word bit-vector mask (2,048 rules = 32 `u64` words = 256 bytes, 4 cache lines).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateMask2048 {
    pub words: [u64; 32],
}

impl Default for CandidateMask2048 {
    fn default() -> Self {
        Self::all_clear()
    }
}

impl CandidateMask2048 {
    pub const MAX_RULES: usize = 2048;

    #[inline]
    pub const fn all_clear() -> Self {
        Self { words: [0; 32] }
    }

    #[inline]
    pub fn set(&mut self, rule_idx: usize) {
        if rule_idx < Self::MAX_RULES {
            self.words[rule_idx / 64] |= 1u64 << (rule_idx % 64);
        }
    }

    /// Returns `true` if no candidate bits are set.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    /// Returns the number of set candidate bits.
    #[inline]
    pub fn count_ones(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Computes bitwise intersection with zero heap allocation.
    #[inline]
    pub fn and_with(&mut self, other: &Self) {
        for (dst, src) in self.words.iter_mut().zip(other.words) {
            *dst &= src;
        }
    }

    /// Computes bitwise union with zero heap allocation.
    #[inline]
    pub fn or_with(&mut self, other: &Self) {
        for (dst, src) in self.words.iter_mut().zip(other.words) {
            *dst |= src;
        }
    }

    /// Pops the lowest-index (highest-priority) candidate rule index.
    #[inline]
    pub fn pop_next(&mut self) -> Option<usize> {
        for (word_idx, word) in self.words.iter_mut().enumerate() {
            if *word != 0 {
                let bit = word.trailing_zeros() as usize;
                *word &= *word - 1;
                return Some(word_idx * 64 + bit);
            }
        }
        None
    }
}
