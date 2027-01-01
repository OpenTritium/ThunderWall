//! Fixed-capacity `#![no_std]` valid-UTF-8 inline string.

use core::{
    cmp::Ordering,
    fmt,
    hash::{Hash, Hasher},
    mem::MaybeUninit,
    ops::Deref,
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

    /// Copies already-validated UTF-8 bytes into `self` without zeroing the unused tail.
    ///
    /// # Safety
    /// Caller must ensure `N <= 255`, `bytes.len() <= N`, and `bytes` is valid UTF-8.
    #[inline]
    unsafe fn write_valid_utf8_unchecked(&mut self, bytes: &[u8]) {
        // SAFETY: `&mut self` guarantees `self.buf` cannot overlap `bytes`, and caller guarantees
        // `bytes.len() <= N`. Both pointers are non-null and valid for `bytes.len()` bytes.
        unsafe {
            copy_nonoverlapping(bytes.as_ptr(), self.buf.as_mut_ptr().cast::<u8>(), bytes.len());
        }
        self.len = bytes.len() as u8;
    }

    /// Copies already-validated UTF-8 bytes without zeroing the unused tail.
    ///
    /// # Safety
    /// Caller must ensure `N <= 255`, `bytes.len() <= N`, and `bytes` is valid UTF-8.
    #[inline]
    unsafe fn from_valid_utf8_unchecked(bytes: &[u8]) -> Self {
        let mut out = Self::EMPTY;
        // SAFETY: Caller upholds all invariants of `write_valid_utf8_unchecked`.
        unsafe { out.write_valid_utf8_unchecked(bytes) };
        out
    }

    /// Clears the string in place without zeroing storage.
    #[inline]
    pub const fn clear(&mut self) {
        self.len = 0;
    }

    /// Validates that `bytes.len() <= N` and `bytes` is valid UTF-8 (ASCII fast path), writing
    /// directly into `self` to avoid moving a full `Option<Self>`. Leaves `self` unchanged on failure.
    #[inline]
    pub fn try_set_bytes(&mut self, bytes: &[u8]) -> bool {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        if bytes.len() > N || (!bytes.is_ascii() && from_utf8(bytes).is_err()) {
            return false;
        }
        // SAFETY: `N <= 255`, `bytes.len() <= N`, and ASCII or `from_utf8` guarantees valid UTF-8.
        unsafe { self.write_valid_utf8_unchecked(bytes) };
        true
    }

    /// Validates that `s.len() <= N` without re-checking UTF-8, writing directly into `self` to
    /// avoid moving a full `Option<Self>`. Leaves `self` unchanged on failure.
    #[inline]
    pub fn try_set_str(&mut self, s: &str) -> bool {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        if s.len() > N {
            return false;
        }
        // SAFETY: `N <= 255`, `s.len() <= N`, and `&str` guarantees valid UTF-8.
        unsafe { self.write_valid_utf8_unchecked(s.as_bytes()) };
        true
    }

    /// Validates that `bytes.len() <= N` and `bytes` is valid UTF-8 (ASCII fast path).
    pub fn try_from_bytes(bytes: &[u8]) -> Option<Self> {
        const { assert!(N <= u8::MAX as usize, "InlineStr capacity must be <= 255") };
        if bytes.len() > N || (!bytes.is_ascii() && from_utf8(bytes).is_err()) {
            return None;
        }
        // SAFETY: `N <= 255`, `bytes.len() <= N`, and ASCII or `from_utf8` guarantees valid UTF-8.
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

    /// Returns the fixed maximum capacity in bytes.
    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }
}

impl<const N: usize> Deref for InlineStr<N> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_str()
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

impl<const N: usize> PartialOrd for InlineStr<N> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<const N: usize> Ord for InlineStr<N> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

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

impl<const N: usize> PartialEq<InlineStr<N>> for str {
    fn eq(&self, other: &InlineStr<N>) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> PartialEq<&str> for InlineStr<N> {
    fn eq(&self, other: &&str) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> PartialEq<InlineStr<N>> for &str {
    fn eq(&self, other: &InlineStr<N>) -> bool {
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
        assert_eq!(ok.capacity(), 8);
        assert!(ok.starts_with("he"));
        assert_eq!(ok, "hello");
        assert_eq!(ok, *"hello");
        assert_eq!("hello", ok);
        assert_eq!(*"hello", ok);
        assert!(InlineStr::<8>::try_from_str("alpha").unwrap() < InlineStr::<8>::try_from_str("beta").unwrap());
        assert_eq!(InlineStr::<8>::try_from_bytes("hé".as_bytes()).unwrap().as_str(), "hé");
        assert!(InlineStr::<4>::try_from_str("hello").is_none());
        assert!(InlineStr::<4>::try_from_bytes(&[0xff, 0xfe]).is_none());
        assert!(InlineStr::<8>::try_from_printable_ascii(b"a\nb").is_none());
        assert_eq!(InlineStr::<5>::from_printable_ascii_clamped(b"abcdef", 99).as_str(), "abcde");
        assert!(InlineStr::<5>::from_printable_ascii_clamped(b"ab\x01cd", 5).is_empty());

        let mut slot = InlineStr::<5>::EMPTY;
        assert!(slot.try_set_str("abc"));
        assert_eq!(slot, "abc");
        assert!(!slot.try_set_str("abcdef"));
        assert_eq!(slot, "abc");
        assert!(!slot.try_set_bytes(&[0xff]));
        assert_eq!(slot, "abc");
        assert!(slot.try_set_bytes("hé".as_bytes()));
        assert_eq!(slot, "hé");
        slot.clear();
        assert!(slot.is_empty());
    }
}
