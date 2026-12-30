//! Bit-Vector pre-index and zero-allocation Typed IR policy foundation.
//!
//! Full `cel-parser` compilation into Typed IR lands in Phase 0. Keeping the candidate
//! bit-vector primitives standalone guarantees strict First-Match priority ordering
//! with zero rule-replication explosion.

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

    /// Computes bitwise intersection with zero heap allocation.
    #[inline]
    pub fn and_with(&mut self, other: &Self) {
        for (dst, src) in self.words.iter_mut().zip(other.words) {
            *dst &= src;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intersection_preserves_first_match_order() {
        let mut a = CandidateMask2048::all_clear();
        let mut b = CandidateMask2048::all_clear();
        for idx in [3, 64, 1500, 2047] {
            a.set(idx);
        }
        for idx in [1, 64, 999, 2047] {
            b.set(idx);
        }
        a.and_with(&b);
        assert_eq!(a.pop_next(), Some(64));
        assert_eq!(a.pop_next(), Some(2047));
        assert_eq!(a.pop_next(), None);
    }
}
