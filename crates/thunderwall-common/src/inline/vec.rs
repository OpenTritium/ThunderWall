//! Fixed-capacity `#![no_std]` `Copy` inline vector.

use core::{
    fmt,
    hash::{Hash, Hasher},
    mem::MaybeUninit,
    ops::Deref,
    slice::from_raw_parts,
};

/// Fixed-capacity `Copy` inline vector bounded to `N <= 255` elements (zero heap allocation).
///
/// Invariant: `usize::from(len) <= N` and the first `len` elements of `items` are initialized.
/// Unused tail slots in `[len..]` may be uninitialized.
#[derive(Clone, Copy)]
pub struct InlineVec<T: Copy, const N: usize> {
    items: [MaybeUninit<T>; N],
    len: u8,
}

impl<T: Copy, const N: usize> InlineVec<T, N> {
    /// Creates an empty [`InlineVec`] without initializing unused slots.
    pub const fn new() -> Self {
        const { assert!(N <= u8::MAX as usize, "InlineVec capacity must be <= 255") };
        Self { items: [const { MaybeUninit::uninit() }; N], len: 0 }
    }

    /// Appends `item` if capacity allows; returns `Err(item)` when already full.
    ///
    /// # Errors
    /// Returns `Err(item)` when `self.len() == self.capacity()`.
    #[inline]
    pub fn try_push(&mut self, item: T) -> Result<(), T> {
        let idx = usize::from(self.len);
        if idx >= N {
            return Err(item);
        }
        self.items[idx].write(item);
        self.len += 1;
        Ok(())
    }

    /// Removes all elements while keeping capacity.
    #[inline]
    pub const fn clear(&mut self) {
        self.len = 0;
    }

    /// Returns the populated slice.
    #[inline]
    pub fn as_slice(&self) -> &[T] {
        // SAFETY: The type invariant guarantees `usize::from(self.len) <= N` and that the first
        // `self.len` elements of `self.items` are initialized.
        unsafe { from_raw_parts(self.items.as_ptr().cast::<T>(), usize::from(self.len)) }
    }

    /// Returns an iterator over stored elements.
    #[inline]
    pub fn iter(&self) -> core::slice::Iter<'_, T> {
        self.as_slice().iter()
    }

    /// Returns the number of stored elements.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` when empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed maximum capacity in elements.
    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }
}

impl<T: Copy, const N: usize> Deref for InlineVec<T, N> {
    type Target = [T];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<T: Copy, const N: usize> AsRef<[T]> for InlineVec<T, N> {
    #[inline]
    fn as_ref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T: Copy, const N: usize> Default for InlineVec<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, T: Copy, const N: usize> IntoIterator for &'a InlineVec<T, N> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<T: Copy + PartialEq, const N: usize> PartialEq for InlineVec<T, N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<T: Copy + Eq, const N: usize> Eq for InlineVec<T, N> {}

impl<T: Copy + Hash, const N: usize> Hash for InlineVec<T, N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl<T: Copy + fmt::Debug, const N: usize> fmt::Debug for InlineVec<T, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_vec_enforces_capacity_and_equality() {
        let mut zero: InlineVec<u16, 0> = InlineVec::new();
        assert!(zero.is_empty());
        assert_eq!(zero.capacity(), 0);
        assert_eq!(zero.try_push(1), Err(1));
        assert_eq!(zero.as_slice(), &[]);

        let mut v: InlineVec<u16, 2> = InlineVec::new();
        assert!(v.is_empty());
        assert_eq!(v.capacity(), 2);
        assert_eq!(v.try_push(10), Ok(()));
        assert_eq!(v.try_push(20), Ok(()));
        assert_eq!(v.try_push(30), Err(30));
        assert_eq!(&*v, &[10, 20]);
        assert_eq!(v.as_ref(), &[10, 20]);
        assert_eq!(v.len(), 2);
        let copy = v;
        assert_eq!(copy, v);
        v.clear();
        assert!(v.is_empty());
        assert_eq!(copy.as_slice(), &[10, 20]);
    }
}
