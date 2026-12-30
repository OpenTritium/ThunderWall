//! Zero-cost `#[repr(transparent)]` slab slot index newtypes for L1 tables.

use core::mem::{align_of, size_of};

macro_rules! define_slot_idx {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u32);

        impl $name {
            /// Sentinel value (`u32::MAX`) indicating an unallocated or absent slot.
            pub const NONE: Self = Self(u32::MAX);

            /// Wraps a raw 32-bit slab slot index.
            #[inline]
            pub const fn new(raw: u32) -> Self {
                Self(raw)
            }

            /// Returns the underlying raw 32-bit slot index.
            #[inline]
            pub const fn raw(self) -> u32 {
                self.0
            }

            /// Converts the raw slot index to `usize` for slice indexing.
            #[inline]
            pub const fn as_usize(self) -> usize {
                self.0 as usize
            }

            /// Returns `true` when equal to [`Self::NONE`].
            #[inline]
            pub const fn is_none(self) -> bool {
                self.0 == u32::MAX
            }

            /// Returns `true` when not equal to [`Self::NONE`].
            #[inline]
            pub const fn is_some(self) -> bool {
                self.0 != u32::MAX
            }

            /// Converts this index into `Option<Self>`, mapping [`Self::NONE`] to `None`.
            #[inline]
            pub const fn into_option(self) -> Option<Self> {
                if self.is_none() { None } else { Some(self) }
            }
        }

        impl Default for $name {
            #[inline]
            fn default() -> Self {
                Self::NONE
            }
        }
    };
}

define_slot_idx!(
    FlowIdx,
    "Slot index inside [`crate::FlowSlab`] (`u32::MAX` = absent)."
);
define_slot_idx!(
    Stage2Idx,
    "Slot index inside [`crate::Stage2Slab`] (`u32::MAX` = absent)."
);
define_slot_idx!(
    MetaIdx,
    "Slot index inside [`crate::FlowMetaSlab`] (`u32::MAX` = absent)."
);

const _: () = assert!(size_of::<FlowIdx>() == 4 && align_of::<FlowIdx>() == 4);
const _: () = assert!(size_of::<Stage2Idx>() == 4 && align_of::<Stage2Idx>() == 4);
const _: () = assert!(size_of::<MetaIdx>() == 4 && align_of::<MetaIdx>() == 4);
