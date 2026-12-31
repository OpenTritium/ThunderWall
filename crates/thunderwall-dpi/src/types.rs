//! Niche-backed `#[repr(transparent)]` slab slot index newtypes for L1 tables.

use core::cmp::Ordering;
use core::fmt;
use core::mem::{align_of, size_of};
use core::num::NonZeroU32;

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
