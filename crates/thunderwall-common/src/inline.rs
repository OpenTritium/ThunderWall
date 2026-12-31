//! Fixed-capacity `#![no_std]` inline string and vector types enforcing length invariants once
//! at construction time with zero heap allocation.

use core::fmt;
use core::hash::{Hash, Hasher};

/// Zero-heap, `Copy`, valid-UTF-8 inline string bounded to `N <= 255` bytes.
///
/// Invariant: `usize::from(len) <= N`, bytes `[len..]` are zeroed, and `&buf[..len]` is valid
/// UTF-8.
#[derive(Clone, Copy)]
pub struct InlineStr<const N: usize> {
    buf: [u8; N],
    len: u8,
}

impl<const N: usize> InlineStr<N> {
    /// Empty string constant (compile-time asserts `N <= 255`).
    pub const EMPTY: Self = {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        Self {
            buf: [0; N],
            len: 0,
        }
    };

    /// Validates that `bytes.len() <= N` and `bytes` is valid UTF-8.
    pub fn try_from_bytes(bytes: &[u8]) -> Option<Self> {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        if bytes.len() > N {
            return None;
        }
        let _ = core::str::from_utf8(bytes).ok()?;
        let mut buf = [0u8; N];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            buf,
            len: bytes.len() as u8,
        })
    }

    /// Validates that `s.len() <= N`.
    pub fn try_from_str(s: &str) -> Option<Self> {
        Self::try_from_bytes(s.as_bytes())
    }

    /// Validates that `bytes.len() <= N` and every byte is printable ASCII (`0x20..=0x7e`).
    pub fn try_from_printable_ascii(bytes: &[u8]) -> Option<Self> {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        if bytes.len() > N || bytes.iter().any(|&b| !(0x20..=0x7e).contains(&b)) {
            return None;
        }
        let mut buf = [0u8; N];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            buf,
            len: bytes.len() as u8,
        })
    }

    /// Copies up to `min(raw_len, src.len(), N)` bytes if all copied bytes are printable ASCII
    /// (`0x20..=0x7e`); otherwise returns [`Self::EMPTY`].
    pub fn from_printable_ascii_clamped(src: &[u8], raw_len: u8) -> Self {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        let take = usize::from(raw_len).min(src.len()).min(N);
        let slice = &src[..take];
        if slice.iter().any(|&b| !(0x20..=0x7e).contains(&b)) {
            return Self::EMPTY;
        }
        let mut buf = [0u8; N];
        buf[..take].copy_from_slice(slice);
        Self {
            buf,
            len: take as u8,
        }
    }

    /// Returns the stored UTF-8 string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..usize::from(self.len)]).unwrap_or("")
    }

    /// Returns `Some(self.as_str())` when non-empty, or `None` when empty.
    #[inline]
    pub fn non_empty(&self) -> Option<&str> {
        if self.len == 0 {
            None
        } else {
            Some(self.as_str())
        }
    }

    /// Returns the stored byte slice.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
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
        self.as_str() == other
    }
}

impl<const N: usize> PartialEq<&str> for InlineStr<N> {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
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
#[derive(Clone, Copy)]
pub struct InlineVec<T: Copy, const N: usize> {
    items: [T; N],
    len: u8,
}

impl<T: Copy + Default, const N: usize> InlineVec<T, N> {
    /// Creates an empty [`InlineVec`].
    pub fn new() -> Self {
        const { assert!(N <= u8::MAX as usize, "InlineVec capacity must be <= 255") };
        Self {
            items: [T::default(); N],
            len: 0,
        }
    }
}

impl<T: Copy, const N: usize> InlineVec<T, N> {
    /// Creates an empty [`InlineVec`] with an explicit fill element (usable in `const` context).
    pub const fn new_with(fill: T) -> Self {
        const { assert!(N <= u8::MAX as usize, "InlineVec capacity must be <= 255") };
        Self {
            items: [fill; N],
            len: 0,
        }
    }

    /// Appends `item` if capacity allows; returns `false` when already full.
    #[inline]
    pub fn push(&mut self, item: T) -> bool {
        let idx = usize::from(self.len);
        if idx >= N {
            return false;
        }
        self.items[idx] = item;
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
        &self.items[..usize::from(self.len)]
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

impl<T: Copy + Default, const N: usize> Default for InlineVec<T, N> {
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
        assert!(InlineStr::<4>::EMPTY.is_empty());
        assert_eq!(InlineStr::<4>::EMPTY.non_empty(), None);
        let ok = InlineStr::<8>::try_from_str("hello").unwrap();
        assert_eq!(ok.as_str(), "hello");
        assert_eq!(ok.non_empty(), Some("hello"));
        assert_eq!(ok, "hello");
        assert!(InlineStr::<4>::try_from_str("hello").is_none());
        assert!(InlineStr::<4>::try_from_bytes(&[0xff, 0xfe]).is_none());
        assert!(InlineStr::<8>::try_from_printable_ascii(b"a\nb").is_none());
        assert_eq!(
            InlineStr::<5>::from_printable_ascii_clamped(b"abcdef", 99).as_str(),
            "abcde"
        );
        assert!(InlineStr::<5>::from_printable_ascii_clamped(b"ab\x01cd", 5).is_empty());
    }

    #[test]
    fn inline_vec_enforces_capacity_and_equality() {
        let mut v: InlineVec<u16, 2> = InlineVec::new();
        assert!(v.is_empty());
        assert!(v.push(10));
        assert!(v.push(20));
        assert!(!v.push(30));
        assert_eq!(v.as_slice(), &[10, 20]);
        assert_eq!(v.len(), 2);
        v.clear();
        assert!(v.is_empty());
    }
}
