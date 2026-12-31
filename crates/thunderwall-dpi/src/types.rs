//! Niche-backed `#[repr(transparent)]` slab slot index newtypes for L1 tables.

use core::cmp::Ordering;
use core::fmt;
use core::mem::{align_of, size_of};
use core::num::NonZeroU32;

/// Empty slot in raw 32-bit index tables. The typed indices below encode it as `None`.
pub(crate) const NO_SLOT: u32 = u32::MAX;

/// Slab and LRU slot counts must also fit below the reserved index.
#[track_caller]
pub(crate) fn slot_count(capacity: usize) -> u32 {
    let count = u32::try_from(capacity).expect("capacity exceeds u32 index space");
    assert!(count < NO_SLOT, "capacity reaches the reserved slot index");
    count
}

/// A power-of-two table at most half full keeps linear probing bounded.
#[track_caller]
pub(crate) fn probe_table_len(capacity: usize) -> usize {
    assert!(capacity > 0, "indexed capacity must be at least 1");
    capacity
        .checked_mul(2)
        .and_then(usize::checked_next_power_of_two)
        .expect("index table size overflow")
}

macro_rules! define_slot_idx {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[repr(transparent)]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(NonZeroU32);

        impl $name {
            /// Wraps a raw 32-bit slab slot index, returning `None` when `raw == u32::MAX`.
            ///
            /// Internally stores `!raw` in [`NonZeroU32`] so `Option<Self>` uses the all-zero
            /// bit pattern for `None` and remains 4 bytes.
            #[inline]
            pub const fn new(raw: u32) -> Option<Self> {
                match NonZeroU32::new(!raw) {
                    Some(inner) => Some(Self(inner)),
                    None => None,
                }
            }

            /// Returns the underlying raw 32-bit slot index.
            #[inline]
            pub const fn raw(self) -> u32 {
                !self.0.get()
            }

            /// Converts the raw slot index to `usize` for slice indexing.
            #[inline]
            pub const fn as_usize(self) -> usize {
                self.raw() as usize
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.raw()).finish()
            }
        }

        impl PartialOrd for $name {
            #[inline]
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        impl Ord for $name {
            #[inline]
            fn cmp(&self, other: &Self) -> Ordering {
                self.raw().cmp(&other.raw())
            }
        }
    };
}

define_slot_idx!(
    FlowIdx,
    "Niche-backed slot index inside [`crate::FlowSlab`] (`u32::MAX` reserved for `Option::None`)."
);
define_slot_idx!(
    Stage2Idx,
    "Niche-backed slot index inside [`crate::Stage2Slab`] (`u32::MAX` reserved for `Option::None`)."
);

const _: () = assert!(size_of::<FlowIdx>() == 4 && align_of::<FlowIdx>() == 4);
const _: () = assert!(size_of::<Option<FlowIdx>>() == 4 && align_of::<Option<FlowIdx>>() == 4);
const _: () = assert!(size_of::<Stage2Idx>() == 4 && align_of::<Stage2Idx>() == 4);
const _: () = assert!(size_of::<Option<Stage2Idx>>() == 4 && align_of::<Option<Stage2Idx>>() == 4);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_counts_and_probe_tables_have_distinct_lower_bounds() {
        assert_eq!(slot_count(0), 0);
        assert_eq!(slot_count(u32::MAX as usize - 1), u32::MAX - 1);
        assert_eq!(probe_table_len(1), 2);
        assert_eq!(probe_table_len(8), 16);
        assert_eq!(probe_table_len(9), 32);
    }

    #[test]
    #[should_panic(expected = "reserved slot index")]
    fn slot_count_rejects_the_sentinel() {
        slot_count(u32::MAX as usize);
    }

    #[test]
    #[should_panic(expected = "at least 1")]
    fn probe_table_rejects_empty_capacity() {
        probe_table_len(0);
    }

    #[test]
    #[should_panic(expected = "index table size overflow")]
    fn probe_table_rejects_overflow_when_rounding_up() {
        probe_table_len(usize::MAX / 2);
    }

    #[test]
    fn slot_indices_preserve_raw_values_order_and_niche_representation() {
        let zero = FlowIdx::new(0).expect("0 is valid");
        let max_valid = FlowIdx::new(u32::MAX - 1).expect("u32::MAX - 1 is valid");
        assert_eq!(zero.raw(), 0);
        assert_eq!(zero.as_usize(), 0);
        assert_eq!(max_valid.raw(), u32::MAX - 1);
        assert_eq!(FlowIdx::new(u32::MAX), None);
        assert_eq!(Stage2Idx::new(u32::MAX), None);
        assert!(zero < max_valid);
        assert_eq!(format!("{zero:?}"), "FlowIdx(0)");
        assert_eq!(
            format!("{:?}", Stage2Idx::new(7).expect("7 is valid")),
            "Stage2Idx(7)"
        );
        assert_eq!(Option::<FlowIdx>::default(), None);
        assert_eq!(Option::<Stage2Idx>::default(), None);
    }
}
