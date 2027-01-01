//! Fixed-capacity `#![no_std]` inline string and vector types enforcing length invariants once
//! at construction time with zero heap allocation.

use core::{
    fmt,
    hash::{Hash, Hasher},
    mem::MaybeUninit,
    ptr::copy_nonoverlapping,
    slice::from_raw_parts,
    str::{from_utf8, from_utf8_unchecked},
};

/// Zero-heap, `Copy`, valid-UTF-8 inline string bounded to `N <= 255` bytes.
///
/// Invariant: `usize::from(len) <= N`, the first `len` bytes of `buf` are initialized, and
/// those bytes form valid UTF-8. Trailing bytes in `[len..]` may be uninitialized.
#[derive(Clone, Copy)]
pub struct InlineStr<const N: usize> {
    buf: [MaybeUninit<u8>; N],
    len: u8,
}

impl<const N: usize> InlineStr<N> {
    /// Empty string constant (compile-time asserts `N <= 255`).
    pub const EMPTY: Self = {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        Self { buf: [MaybeUninit::uninit(); N], len: 0 }
    };

    /// Copies already-validated UTF-8 bytes without zeroing the unused tail.
    ///
    /// # Safety
    /// Caller must ensure `N <= 255`, `bytes.len() <= N`, and `bytes` is valid UTF-8.
    #[inline]
    unsafe fn from_valid_utf8_unchecked(bytes: &[u8]) -> Self {
        let mut buf = [MaybeUninit::<u8>::uninit(); N];
        // SAFETY: `bytes.len() <= N`, and `buf` is freshly allocated stack storage so it cannot
        // overlap `bytes`; both pointers are non-null and valid for `bytes.len()` bytes.
        unsafe {
            copy_nonoverlapping(bytes.as_ptr(), buf.as_mut_ptr().cast::<u8>(), bytes.len());
        }
        Self { buf, len: bytes.len() as u8 }
    }

    /// Validates that `bytes.len() <= N` and `bytes` is valid UTF-8.
    pub fn try_from_bytes(bytes: &[u8]) -> Option<Self> {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        if bytes.len() > N {
            return None;
        }
        let _ = from_utf8(bytes).ok()?;
        // SAFETY: `N <= 255`, `bytes.len() <= N`, and `bytes` passed UTF-8 validation above.
        Some(unsafe { Self::from_valid_utf8_unchecked(bytes) })
    }

    /// Validates that `s.len() <= N` without re-checking UTF-8.
    pub fn try_from_str(s: &str) -> Option<Self> {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        if s.len() > N {
            return None;
        }
        // SAFETY: `N <= 255`, `s.len() <= N`, and `&str` guarantees valid UTF-8.
        Some(unsafe { Self::from_valid_utf8_unchecked(s.as_bytes()) })
    }

    /// Validates that `bytes.len() <= N` and every byte is printable ASCII (`b' '..=b'~'`),
    /// copying in a single pass without zeroing the unused tail.
    pub fn try_from_printable_ascii(bytes: &[u8]) -> Option<Self> {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        if bytes.len() > N {
            return None;
        }
        let mut buf = [MaybeUninit::<u8>::uninit(); N];
        for (dst, &byte) in buf.iter_mut().zip(bytes) {
            if !(b' '..=b'~').contains(&byte) {
                return None;
            }
            dst.write(byte);
        }
        Some(Self { buf, len: bytes.len() as u8 })
    }

    /// Copies up to `min(raw_len, src.len(), N)` bytes if all copied bytes are printable ASCII
    /// (`b' '..=b'~'`); otherwise returns [`Self::EMPTY`].
    pub fn from_printable_ascii_clamped(src: &[u8], raw_len: u8) -> Self {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        let take = usize::from(raw_len).min(src.len()).min(N);
        Self::try_from_printable_ascii(&src[..take]).unwrap_or(Self::EMPTY)
    }

    /// Returns the stored UTF-8 string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        // SAFETY: Every constructor preserves valid UTF-8 in `self.as_bytes()`, and no method
        // exposes mutable access to `buf` or `len`.
        unsafe { from_utf8_unchecked(self.as_bytes()) }
    }

    /// Returns `Some(self.as_str())` when non-empty, or `None` when empty.
    #[inline]
    pub fn as_non_empty(&self) -> Option<&str> {
        if self.len == 0 { None } else { Some(self.as_str()) }
    }

    /// Returns the stored byte slice.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: The type invariant guarantees `usize::from(self.len) <= N` and that the first
        // `self.len` elements of `self.buf` are initialized.
        unsafe { from_raw_parts(self.buf.as_ptr().cast::<u8>(), usize::from(self.len)) }
    }

    /// Returns the stored byte length.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` when empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<const N: usize> Default for InlineStr<N> {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl<const N: usize> PartialEq for InlineStr<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> Eq for InlineStr<N> {}

impl<const N: usize> Hash for InlineStr<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl<const N: usize> PartialEq<str> for InlineStr<N> {
    fn eq(&self, other: &str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> PartialEq<&str> for InlineStr<N> {
    fn eq(&self, other: &&str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> AsRef<str> for InlineStr<N> {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> fmt::Debug for InlineStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> fmt::Display for InlineStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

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

    /// Appends `item` if capacity allows; returns `false` when already full.
    #[inline]
    pub fn push(&mut self, item: T) -> bool {
        let idx = usize::from(self.len);
        if idx >= N {
            return false;
        }
        self.items[idx].write(item);
        self.len += 1;
        true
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
        unsafe { core::slice::from_raw_parts(self.items.as_ptr().cast::<T>(), usize::from(self.len)) }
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

impl<T: Copy + fmt::Debug, const N: usize> fmt::Debug for InlineVec<T, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_str_validates_utf8_ascii_and_bounds() {
        assert!(InlineStr::<0>::EMPTY.is_empty());
        assert_eq!(InlineStr::<0>::try_from_str("").unwrap().as_str(), "");
        assert!(InlineStr::<0>::try_from_bytes(b"a").is_none());
        assert!(InlineStr::<4>::EMPTY.is_empty());
        assert_eq!(InlineStr::<4>::EMPTY.as_non_empty(), None);
        let ok = InlineStr::<8>::try_from_str("hello").unwrap();
        assert_eq!(ok.as_str(), "hello");
        assert_eq!(ok.as_non_empty(), Some("hello"));
        assert_eq!(ok, "hello");
        assert_eq!(ok, *"hello");
        assert_eq!(InlineStr::<8>::try_from_bytes("hé".as_bytes()).unwrap().as_str(), "hé");
        assert!(InlineStr::<4>::try_from_str("hello").is_none());
        assert!(InlineStr::<4>::try_from_bytes(&[0xff, 0xfe]).is_none());
        assert!(InlineStr::<8>::try_from_printable_ascii(b"a\nb").is_none());
        assert_eq!(InlineStr::<5>::from_printable_ascii_clamped(b"abcdef", 99).as_str(), "abcde");
        assert!(InlineStr::<5>::from_printable_ascii_clamped(b"ab\x01cd", 5).is_empty());
    }

    #[test]
    fn inline_vec_enforces_capacity_and_equality() {
        let mut zero: InlineVec<u16, 0> = InlineVec::new();
        assert!(zero.is_empty());
        assert!(!zero.push(1));
        assert_eq!(zero.as_slice(), &[]);

        let mut v: InlineVec<u16, 2> = InlineVec::new();
        assert!(v.is_empty());
        assert!(v.push(10));
        assert!(v.push(20));
        assert!(!v.push(30));
        assert_eq!(v.as_slice(), &[10, 20]);
        assert_eq!(v.len(), 2);
        let copy = v;
        assert_eq!(copy, v);
        v.clear();
        assert!(v.is_empty());
        assert_eq!(copy.as_slice(), &[10, 20]);
    }
}
