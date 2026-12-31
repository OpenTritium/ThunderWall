//! Zero-cost `#![no_std]` strong newtypes for domain/fingerprint hashes and monotonic timestamps.
//!
//! All types are `#[repr(transparent)]` over their underlying integer representation so they add
//! zero bytes or runtime overhead while preventing accidental argument swaps across table APIs.

use core::fmt;
use core::mem::{align_of, size_of};

use crate::hash::{extract_etld1, fnv1a_64_ascii_lower};

macro_rules! define_u64_hash {
    (
        $(#[$meta:meta])*
        pub struct $name:ident,
        zero_doc = $zero_doc:expr,
        new_doc = $new_doc:expr,
    ) => {
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
        pub struct $name(u64);

        impl $name {
            #[doc = $zero_doc]
            pub const ZERO: Self = Self(0);

            #[doc = $new_doc]
            #[inline]
            pub const fn new(raw: u64) -> Self {
                Self(raw)
            }

            /// Returns the underlying 64-bit hash value.
            #[inline]
            pub const fn raw(self) -> u64 {
                self.0
            }

            /// Returns `true` when this hash is the absent sentinel (`0`).
            #[inline]
            pub const fn is_zero(self) -> bool {
                self.0 == 0
            }
        }
    };
}

define_u64_hash!(
    /// ASCII case-insensitive 64-bit FNV-1a hash of a full domain name or TLS/QUIC SNI (`0` = absent).
    pub struct DomainHash,
    zero_doc = "Sentinel representing an absent or unparsed domain/SNI hash.",
    new_doc = "Wraps a raw 64-bit FNV-1a domain hash.",
);

impl DomainHash {
    /// Computes the ASCII case-insensitive FNV-1a hash of `domain`.
    #[inline]
    pub fn from_domain(domain: &str) -> Self {
        Self(fnv1a_64_ascii_lower(domain.as_bytes()))
    }

    /// Computes the ASCII case-insensitive FNV-1a hash of raw domain bytes.
    #[inline]
    pub fn from_bytes_ascii_lower(bytes: &[u8]) -> Self {
        Self(fnv1a_64_ascii_lower(bytes))
    }
}

define_u64_hash!(
    /// ASCII case-insensitive 64-bit FNV-1a hash of an `eTLD+1` registrable domain (`0` = absent).
    pub struct Etld1Hash,
    zero_doc = "Sentinel representing an absent or unparsed `eTLD+1` hash.",
    new_doc = "Wraps a raw 64-bit FNV-1a `eTLD+1` hash.",
);

impl Etld1Hash {
    /// Extracts the `eTLD+1` suffix from `domain` and hashes it ASCII case-insensitively.
    #[inline]
    pub fn from_domain(domain: &str) -> Self {
        Self(fnv1a_64_ascii_lower(extract_etld1(domain).as_bytes()))
    }

    /// Hashes an already-extracted `eTLD+1` string ASCII case-insensitively.
    #[inline]
    pub fn from_etld1(etld1: &str) -> Self {
        Self(fnv1a_64_ascii_lower(etld1.as_bytes()))
    }
}

define_u64_hash!(
    /// ASCII case-insensitive 64-bit FNV-1a hash of a TLS/QUIC `JA4` fingerprint (`0` = absent).
    pub struct Ja4Hash,
    zero_doc = "Sentinel representing an absent or unparsed `JA4` hash.",
    new_doc = "Wraps a raw 64-bit FNV-1a `JA4` hash.",
);

impl Ja4Hash {
    /// Computes the ASCII case-insensitive FNV-1a hash of raw `JA4` fingerprint bytes.
    #[inline]
    pub fn from_ja4_bytes(bytes: &[u8]) -> Self {
        Self(fnv1a_64_ascii_lower(bytes))
    }
}

/// Truncated 32-bit `CLOCK_MONOTONIC` timestamp in seconds.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonotonicSec(u32);

impl MonotonicSec {
    /// Zero seconds (`0`).
    pub const ZERO: Self = Self(0);

    /// Wraps a raw monotonic second counter.
    #[inline]
    pub const fn new(sec: u32) -> Self {
        Self(sec)
    }

    /// Returns the underlying second counter.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Converts a monotonic nanosecond timestamp into truncated seconds.
    #[inline]
    pub const fn from_ns(ns: u64) -> Self {
        Self((ns / 1_000_000_000) as u32)
    }

    /// Adds `secs` using saturating arithmetic.
    #[inline]
    #[must_use]
    pub const fn saturating_add(self, secs: u32) -> Self {
        Self(self.0.saturating_add(secs))
    }

    /// Returns elapsed seconds since `earlier`, saturating to `0` if the clock moved backwards.
    #[inline]
    pub const fn elapsed_since(self, earlier: Self) -> u32 {
        self.0.saturating_sub(earlier.0)
    }
}

/// 64-bit `CLOCK_MONOTONIC` timestamp in nanoseconds.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonotonicNs(u64);

impl MonotonicNs {
    /// Zero nanoseconds (`0`).
    pub const ZERO: Self = Self(0);

    /// Wraps a raw monotonic nanosecond counter.
    #[inline]
    pub const fn new(ns: u64) -> Self {
        Self(ns)
    }

    /// Returns the underlying nanosecond counter.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Truncates this timestamp to [`MonotonicSec`].
    #[inline]
    pub const fn as_sec(self) -> MonotonicSec {
        MonotonicSec::from_ns(self.0)
    }

    /// Truncates this timestamp to milliseconds.
    #[inline]
    pub const fn as_ms(self) -> u64 {
        self.0 / 1_000_000
    }
}

const _: () = assert!(size_of::<DomainHash>() == 8 && align_of::<DomainHash>() == 8);
const _: () = assert!(size_of::<Etld1Hash>() == 8 && align_of::<Etld1Hash>() == 8);
const _: () = assert!(size_of::<Ja4Hash>() == 8 && align_of::<Ja4Hash>() == 8);
const _: () = assert!(size_of::<MonotonicSec>() == 4 && align_of::<MonotonicSec>() == 4);
const _: () = assert!(size_of::<MonotonicNs>() == 8 && align_of::<MonotonicNs>() == 8);

/// Validated inclusive TCP/UDP port range (`start <= end`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    /// Matches all 16-bit port numbers (`0..=65535`).
    pub const ANY: Self = Self {
        start: 0,
        end: u16::MAX,
    };

    /// Constructs a validated inclusive port range, returning `None` if `start > end`.
    #[inline]
    pub const fn new(start: u16, end: u16) -> Option<Self> {
        if start <= end {
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Constructs a single-port range `[port, port]`.
    #[inline]
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    /// Returns the inclusive lower bound.
    #[inline]
    pub const fn start(self) -> u16 {
        self.start
    }

    /// Returns the inclusive upper bound.
    #[inline]
    pub const fn end(self) -> u16 {
        self.end
    }

    /// Returns `true` if `port` lies within `[start, end]`.
    #[inline]
    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }

    /// Returns `true` if `self` and `other` share at least one port.
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    /// Returns `true` when this range equals [`Self::ANY`].
    #[inline]
    pub const fn is_any(self) -> bool {
        self.start == 0 && self.end == u16::MAX
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

/// Validated IEEE 802.1Q VLAN identifier in `0..=4095` (`0` = untagged).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VlanId(u16);

impl VlanId {
    /// Maximum valid 12-bit VLAN identifier (`4095`).
    pub const MAX: u16 = 4095;
    /// Untagged sentinel (`0`).
    pub const UNTAGGED: Self = Self(0);

    /// Wraps `raw` if it lies within `0..=4095`.
    #[inline]
    pub const fn new(raw: u16) -> Option<Self> {
        if raw <= Self::MAX {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Returns the underlying 12-bit identifier.
    #[inline]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Returns `true` when untagged (`0`).
    #[inline]
    pub const fn is_untagged(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for VlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

const _: () = assert!(size_of::<PortRange>() == 4 && align_of::<PortRange>() == 2);
const _: () = assert!(size_of::<VlanId>() == 2 && align_of::<VlanId>() == 2);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_newtypes_normalize_case_and_zero_sentinel() {
        assert!(DomainHash::ZERO.is_zero());
        assert!(Etld1Hash::ZERO.is_zero());
        assert!(Ja4Hash::ZERO.is_zero());

        let d1 = DomainHash::from_domain("API.Example.COM");
        let d2 = DomainHash::from_bytes_ascii_lower(b"api.example.com");
        assert_eq!(d1, d2);
        assert!(!d1.is_zero());
        assert_eq!(d1.raw(), DomainHash::new(d1.raw()).raw());

        let e1 = Etld1Hash::from_domain("sub.API.Example.COM");
        let e2 = Etld1Hash::from_etld1("example.com");
        assert_eq!(e1, e2);

        let j1 = Ja4Hash::from_ja4_bytes(b"T13D1516H2_000000000000_000000000000");
        let j2 = Ja4Hash::from_ja4_bytes(b"t13d1516h2_000000000000_000000000000");
        assert_eq!(j1, j2);
    }

    #[test]
    fn monotonic_time_conversions_and_saturating_elapsed() {
        let ns = MonotonicNs::new(12_345_678_900);
        assert_eq!(ns.raw(), 12_345_678_900);
        assert_eq!(ns.as_ms(), 12_345);
        assert_eq!(ns.as_sec(), MonotonicSec::new(12));
        assert_eq!(MonotonicSec::from_ns(5_999_999_999), MonotonicSec::new(5));

        let t1 = MonotonicSec::new(100);
        let t2 = t1.saturating_add(30);
        assert_eq!(t2, MonotonicSec::new(130));
        assert_eq!(t2.elapsed_since(t1), 30);
        assert_eq!(t1.elapsed_since(t2), 0);
        assert_eq!(
            MonotonicSec::new(u32::MAX - 2).saturating_add(10),
            MonotonicSec::new(u32::MAX)
        );
    }

    #[test]
    fn port_range_and_vlan_id_enforce_bounds() {
        assert!(PortRange::new(443, 80).is_none());
        let r = PortRange::new(80, 443).unwrap();
        assert!(r.contains(80));
        assert!(r.contains(443));
        assert!(!r.contains(444));
        assert!(r.overlaps(PortRange::single(443)));
        assert!(!r.overlaps(PortRange::single(444)));
        assert!(PortRange::ANY.is_any());

        assert_eq!(VlanId::UNTAGGED.raw(), 0);
        assert!(VlanId::UNTAGGED.is_untagged());
        assert_eq!(VlanId::new(4095).unwrap().raw(), 4095);
        assert!(VlanId::new(4096).is_none());
    }
}
