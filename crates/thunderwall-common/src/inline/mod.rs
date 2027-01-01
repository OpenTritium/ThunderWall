//! Fixed-capacity `#![no_std]` inline string and vector types enforcing length invariants once
//! at construction time with zero heap allocation.

mod str;
mod vec;

pub use str::InlineStr;
pub use vec::InlineVec;
