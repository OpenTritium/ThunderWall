//! Zero-cost `#![no_std]` strong newtypes for domain/fingerprint hashes and monotonic timestamps.
//!
//! All types are `#[repr(transparent)]` over their underlying integer representation so they add
//! zero bytes or runtime overhead while preventing accidental argument swaps across table APIs.

use crate::hash::{extract_etld1, fnv1a_64_ascii_lower};
use core::{fmt, num::NonZeroU16};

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

    /// Whole milliseconds since the earlier reading, clamped to zero on clock reversal.
    #[inline]
    pub const fn elapsed_ms_since(self, earlier: Self) -> u64 {
        Self(self.0.saturating_sub(earlier.0)).as_ms()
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
    pub const ANY: Self = Self { start: 0, end: u16::MAX };

    /// Constructs a validated inclusive port range, returning `None` if `start > end`.
    #[inline]
    pub const fn new(start: u16, end: u16) -> Option<Self> {
        if start <= end { Some(Self { start, end }) } else { None }
    }

    /// Constructs a single-port range `[port, port]`.
    #[inline]
    pub const fn single(port: u16) -> Self {
        Self { start: port, end: port }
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
        if self.start == self.end { write!(f, "{}", self.start) } else { write!(f, "{}-{}", self.start, self.end) }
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
        if raw <= Self::MAX { Some(Self(raw)) } else { None }
    }

    /// Extracts the VLAN identifier from a tag control field, discarding PCP and DEI.
    #[inline]
    pub const fn from_tci(tci: u16) -> Self {
        Self(tci & Self::MAX)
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

/// Single IEEE 802.1Q / 802.1ad VLAN tag (`tpid` + 12-bit `id`, PCP/DEI discarded).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VlanTag {
    pub tpid: EtherType,
    pub id: VlanId,
}

/// Bounded VLAN tag stack preserving wire order from outermost to innermost
/// (at most [`crate::wire::MAX_VLAN_TAGS`] tags).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VlanStack {
    tags: [VlanTag; crate::wire::MAX_VLAN_TAGS],
    len: u8,
}

impl VlanStack {
    const EMPTY_TAG: VlanTag = VlanTag { tpid: EtherType::VLAN, id: VlanId::UNTAGGED };

    /// Empty stack representing an untagged Ethernet frame.
    pub const EMPTY: Self = Self { tags: [Self::EMPTY_TAG; crate::wire::MAX_VLAN_TAGS], len: 0 };

    /// Appends an inner tag in wire order; returns `false` when already at capacity.
    #[inline]
    pub fn push(&mut self, tpid: EtherType, id: VlanId) -> bool {
        let idx = usize::from(self.len);
        if idx >= self.tags.len() {
            return false;
        }
        self.tags[idx] = VlanTag { tpid, id };
        self.len += 1;
        true
    }

    /// Returns the stacked tags in wire order from outermost to innermost.
    #[inline]
    pub fn as_slice(&self) -> &[VlanTag] {
        &self.tags[..usize::from(self.len)]
    }

    /// Returns the outermost VLAN ID, or [`VlanId::UNTAGGED`] when untagged.
    #[inline]
    pub const fn outer_id(self) -> VlanId {
        if self.len == 0 { VlanId::UNTAGGED } else { self.tags[0].id }
    }
}

impl Default for VlanStack {
    #[inline]
    fn default() -> Self {
        Self::EMPTY
    }
}

const _: () = assert!(size_of::<PortRange>() == 4 && align_of::<PortRange>() == 2);
const _: () = assert!(size_of::<VlanId>() == 2 && align_of::<VlanId>() == 2);

/// Validated Layer-3 MTU in bytes (`68..=65_535`, RFC 791 minimum `IPv4` MTU is `68`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct L3Mtu(NonZeroU16);

impl L3Mtu {
    /// Minimum valid `IPv4` L3 MTU per RFC 791 (`68` bytes).
    pub const MIN: u16 = 68;
    /// Standard Ethernet L3 MTU (`1500` bytes).
    pub const DEFAULT_ETHERNET: Self = match NonZeroU16::new(1500) {
        Some(v) => Self(v),
        None => panic!("1500 is non-zero"),
    };

    /// Wraps `raw` if it lies within `68..=65_535`.
    #[inline]
    pub const fn new(raw: u16) -> Option<Self> {
        if raw < Self::MIN {
            return None;
        }
        match NonZeroU16::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Returns the validated MTU value in bytes.
    #[inline]
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

impl Default for L3Mtu {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT_ETHERNET
    }
}

impl fmt::Display for L3Mtu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Ethernet type or IEEE 802.3 length field in host byte order. Unknown values round-trip.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EtherType(u16);

impl EtherType {
    pub const IPV4: Self = Self(0x0800);
    pub const ARP: Self = Self(0x0806);
    /// Transparent Ethernet Bridging (GRETAP).
    pub const TEB: Self = Self(0x6558);
    /// IEEE 802.1Q customer tag.
    pub const VLAN: Self = Self(0x8100);
    pub const IPV6: Self = Self(0x86DD);
    /// IEEE 802.1ad service tag.
    pub const QINQ: Self = Self(0x88A8);
    pub const LLDP: Self = Self(0x88CC);

    #[inline]
    pub const fn from_be_bytes(bytes: [u8; 2]) -> Self {
        Self(u16::from_be_bytes(bytes))
    }

    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }

    #[inline]
    pub const fn raw(self) -> u16 {
        self.0
    }

    #[inline]
    pub const fn is_vlan(self) -> bool {
        matches!(self, Self::VLAN | Self::QINQ)
    }

    /// IEEE 802.3 uses values through 1500 for payload lengths.
    #[inline]
    pub const fn is_802_3_length(self) -> bool {
        self.0 <= 1500
    }
}

/// Strong newtype for an `IP` protocol / `IPv6` Next Header number (`0..=255`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpProto(u8);

impl IpProto {
    /// `IPv6` Hop-by-Hop Options extension header (`0`).
    pub const HOPOPT: Self = Self(0);
    /// `ICMP` (`1`).
    pub const ICMP: Self = Self(1);
    /// `IPv4`-in-`IP` (`IPIP`) encapsulation (`4`).
    pub const IPIP: Self = Self(4);
    /// `TCP` (`6`).
    pub const TCP: Self = Self(6);
    /// `UDP` (`17`).
    pub const UDP: Self = Self(17);
    /// `IPv6` encapsulation (`6in4` / `6in6`, `41`).
    pub const IP6IP: Self = Self(41);
    /// `IPv6` Routing extension header (`43`).
    pub const ROUTING: Self = Self(43);
    /// `IPv6` Fragment extension header (`44`).
    pub const FRAGMENT: Self = Self(44);
    /// Generic Routing Encapsulation (`GRE`, `47`).
    pub const GRE: Self = Self(47);
    /// Encapsulating Security Payload (`ESP`, `50`).
    pub const ESP: Self = Self(50);
    /// Authentication Header (`AH`, `51`).
    pub const AH: Self = Self(51);
    /// `ICMPv6` (`58`).
    pub const ICMPV6: Self = Self(58);
    /// `IPv6` Destination Options extension header (`60`).
    pub const DSTOPT: Self = Self(60);

    /// Classifies the extension headers understood by the bounded IPv6 walkers.
    #[inline]
    pub const fn ipv6_extension(self) -> Option<Ipv6Extension> {
        match self {
            Self::HOPOPT | Self::ROUTING | Self::DSTOPT => Some(Ipv6Extension::OptionsOrRouting),
            Self::AH => Some(Ipv6Extension::Authentication),
            Self::FRAGMENT => Some(Ipv6Extension::Fragment),
            _ => None,
        }
    }

    /// Wraps a raw 8-bit protocol number.
    #[inline]
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// Returns the underlying 8-bit protocol number.
    #[inline]
    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// Supported IPv6 extension header formats, grouped by length encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv6Extension {
    OptionsOrRouting,
    Authentication,
    Fragment,
}

impl Ipv6Extension {
    /// Header size in bytes given its second octet (reserved for Fragment headers).
    #[inline]
    pub const fn byte_len(self, length: u8) -> usize {
        match self {
            Self::OptionsOrRouting => (length as usize + 1) * 8,
            // RFC 4302 counts 32-bit words minus two.
            Self::Authentication => (length as usize + 2) * 4,
            Self::Fragment => crate::wire::IPV6_FRAG_HDR_LEN,
        }
    }
}

impl fmt::Display for IpProto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::HOPOPT => f.write_str("HOPOPT"),
            Self::ICMP => f.write_str("ICMP"),
            Self::IPIP => f.write_str("IPIP"),
            Self::TCP => f.write_str("TCP"),
            Self::UDP => f.write_str("UDP"),
            Self::IP6IP => f.write_str("IP6IP"),
            Self::ROUTING => f.write_str("ROUTING"),
            Self::FRAGMENT => f.write_str("FRAGMENT"),
            Self::GRE => f.write_str("GRE"),
            Self::ESP => f.write_str("ESP"),
            Self::AH => f.write_str("AH"),
            Self::ICMPV6 => f.write_str("ICMPv6"),
            Self::DSTOPT => f.write_str("DSTOPT"),
            Self(other) => write!(f, "{other}"),
        }
    }
}

/// Bitflag wrapper for the `TCP` control-flags byte (header byte `13`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TcpFlags(u8);

impl TcpFlags {
    /// Mask covering the six core control flags (`FIN|SYN|RST|PSH|ACK|URG`), ignoring `ECE`/`CWR`.
    const CORE_MASK: u8 = Self::FIN.0 | Self::SYN.0 | Self::RST.0 | Self::PSH.0 | Self::ACK.0 | Self::URG.0;

    /// Empty flag set (`0x00`).
    pub const EMPTY: Self = Self(0);
    /// `FIN` flag (`0x01`).
    pub const FIN: Self = Self(0x01);
    /// `SYN` flag (`0x02`).
    pub const SYN: Self = Self(0x02);
    /// `RST` flag (`0x04`).
    pub const RST: Self = Self(0x04);
    /// `PSH` flag (`0x08`).
    pub const PSH: Self = Self(0x08);
    /// `ACK` flag (`0x10`).
    pub const ACK: Self = Self(0x10);
    /// `URG` flag (`0x20`).
    pub const URG: Self = Self(0x20);

    /// Wraps raw `TCP` flag bits from header byte `13`.
    #[inline]
    pub const fn from_bits(raw: u8) -> Self {
        Self(raw)
    }

    /// Returns the underlying raw flag bits.
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` when every bit in `other` is also set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` when `FIN` is set.
    #[inline]
    pub const fn is_fin(self) -> bool {
        self.contains(Self::FIN)
    }

    /// Returns `true` when `SYN` is set.
    #[inline]
    pub const fn is_syn(self) -> bool {
        self.contains(Self::SYN)
    }

    /// Returns `true` when `RST` is set.
    #[inline]
    pub const fn is_rst(self) -> bool {
        self.contains(Self::RST)
    }

    /// Returns `true` when `PSH` is set.
    #[inline]
    pub const fn is_psh(self) -> bool {
        self.contains(Self::PSH)
    }

    /// Returns `true` when `ACK` is set.
    #[inline]
    pub const fn is_ack(self) -> bool {
        self.contains(Self::ACK)
    }

    /// Returns `true` when `URG` is set.
    #[inline]
    pub const fn is_urg(self) -> bool {
        self.contains(Self::URG)
    }

    /// Returns `true` when `SYN` is the sole core control flag set (ignores `ECE`/`CWR`).
    #[inline]
    pub const fn is_syn_only(self) -> bool {
        (self.0 & Self::CORE_MASK) == Self::SYN.0
    }

    /// Returns `true` when `SYN` and `ACK` are the sole core control flags set (ignores `ECE`/`CWR`).
    #[inline]
    pub const fn is_syn_ack(self) -> bool {
        (self.0 & Self::CORE_MASK) == (Self::SYN.0 | Self::ACK.0)
    }

    /// Returns the union of `self` and `other`.
    #[inline]
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `self` with all bits in `other` cleared.
    #[inline]
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// Bitmask of L3/L4 normalization anomalies observed during packet decoding.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NormFlags(u8);

impl NormFlags {
    /// No normalization anomalies detected (`0x00`).
    pub const EMPTY: Self = Self(0);
    /// `IPv4` options contain Loose or Strict Source Routing (`LSRR` `0x83` / `SSRR` `0x89`).
    pub const IPV4_SOURCE_ROUTE: Self = Self(1 << 0);
    /// `IPv4` options are truncated or contain an invalid `TLV` length.
    pub const IPV4_MALFORMED_OPTS: Self = Self(1 << 1);
    /// `TCP` header reserved bits (`byte[12] & 0x0E`) are non-zero (preserves `0x01` `AccECN`).
    pub const TCP_RESERVED_BITS: Self = Self(1 << 2);
    /// `TCP` control flags form an invalid or evasion combination.
    pub const TCP_INVALID_FLAGS: Self = Self(1 << 3);
    /// `TCP` options are truncated, out-of-bounds, or violate fixed RFC option lengths.
    pub const TCP_MALFORMED_OPTS: Self = Self(1 << 4);
    /// Bitmask of unambiguous L3/L4 normalization violations rejected in strict mode.
    pub const STRICT_REJECT_MASK: Self = Self(
        Self::IPV4_SOURCE_ROUTE.0
            | Self::IPV4_MALFORMED_OPTS.0
            | Self::TCP_RESERVED_BITS.0
            | Self::TCP_INVALID_FLAGS.0
            | Self::TCP_MALFORMED_OPTS.0,
    );

    /// Wraps raw normalization anomaly bits.
    #[inline]
    pub const fn from_bits(raw: u8) -> Self {
        Self(raw)
    }

    /// Returns the underlying raw bitmask.
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` when every bit in `other` is also set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` when `self` and `other` share at least one set bit.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Returns `true` when no anomaly bits are set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the union of `self` and `other`.
    #[inline]
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` when any bit in [`Self::STRICT_REJECT_MASK`] is set.
    #[inline]
    pub const fn has_strict_violation(self) -> bool {
        self.intersects(Self::STRICT_REJECT_MASK)
    }
}

const _: () = assert!(size_of::<L3Mtu>() == 2 && align_of::<L3Mtu>() == 2);
const _: () = assert!(size_of::<IpProto>() == 1 && align_of::<IpProto>() == 1);
const _: () = assert!(size_of::<TcpFlags>() == 1 && align_of::<TcpFlags>() == 1);
const _: () = assert!(size_of::<NormFlags>() == 1 && align_of::<NormFlags>() == 1);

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
        let start = MonotonicNs::new(12_343_900_000);
        assert_eq!(ns.elapsed_ms_since(start), 1);
        assert_eq!(start.elapsed_ms_since(ns), 0);
        assert_eq!(ns.as_sec(), MonotonicSec::new(12));
        assert_eq!(MonotonicSec::from_ns(5_999_999_999), MonotonicSec::new(5));

        let t1 = MonotonicSec::new(100);
        let t2 = t1.saturating_add(30);
        assert_eq!(t2, MonotonicSec::new(130));
        assert_eq!(t2.elapsed_since(t1), 30);
        assert_eq!(t1.elapsed_since(t2), 0);
        assert_eq!(MonotonicSec::new(u32::MAX - 2).saturating_add(10), MonotonicSec::new(u32::MAX));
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

        let mut stack = VlanStack::EMPTY;
        assert_eq!(stack, VlanStack::default());
        assert_eq!(stack.as_slice(), []);
        assert_eq!(stack.outer_id(), VlanId::UNTAGGED);
        assert!(stack.push(EtherType::QINQ, VlanId::new(100).unwrap()));
        assert!(stack.push(EtherType::VLAN, VlanId::new(200).unwrap()));
        assert!(!stack.push(EtherType::VLAN, VlanId::new(300).unwrap()));
        assert_eq!(stack.outer_id(), VlanId::new(100).unwrap());
        assert_eq!(
            stack.as_slice(),
            &[
                VlanTag { tpid: EtherType::QINQ, id: VlanId::new(100).unwrap() },
                VlanTag { tpid: EtherType::VLAN, id: VlanId::new(200).unwrap() },
            ]
        );
    }

    #[test]
    fn l3_mtu_enforces_rfc791_bounds() {
        assert_eq!(L3Mtu::MIN, 68);
        assert_eq!(L3Mtu::default(), L3Mtu::DEFAULT_ETHERNET);
        assert_eq!(L3Mtu::DEFAULT_ETHERNET.get(), 1500);
        assert!(L3Mtu::new(0).is_none());
        assert!(L3Mtu::new(67).is_none());
        assert_eq!(L3Mtu::new(68).unwrap().get(), 68);
        assert_eq!(L3Mtu::new(u16::MAX).unwrap().get(), u16::MAX);
        assert!(L3Mtu::new(68).unwrap() < L3Mtu::DEFAULT_ETHERNET);
    }

    #[test]
    fn ip_proto_roundtrips_and_orders() {
        assert_eq!(IpProto::HOPOPT.raw(), 0);
        assert_eq!(IpProto::ICMP.raw(), 1);
        assert_eq!(IpProto::IPIP.raw(), 4);
        assert_eq!(IpProto::TCP.raw(), 6);
        assert_eq!(IpProto::UDP.raw(), 17);
        assert_eq!(IpProto::IP6IP.raw(), 41);
        assert_eq!(IpProto::ROUTING.raw(), 43);
        assert_eq!(IpProto::FRAGMENT.raw(), 44);
        assert_eq!(IpProto::GRE.raw(), 47);
        assert_eq!(IpProto::ESP.raw(), 50);
        assert_eq!(IpProto::AH.raw(), 51);
        assert_eq!(IpProto::ICMPV6.raw(), 58);
        assert_eq!(IpProto::DSTOPT.raw(), 60);
        assert_eq!(IpProto::new(132).raw(), 132);
        assert!(IpProto::TCP < IpProto::UDP);
    }

    #[test]
    fn tcp_flags_operations_and_ecn_handling() {
        let syn_ack = TcpFlags::SYN.with(TcpFlags::ACK);
        assert!(syn_ack.is_syn());
        assert!(syn_ack.is_ack());
        assert!(syn_ack.is_syn_ack());
        assert!(!syn_ack.is_syn_only());
        assert!(!syn_ack.is_rst());
        assert!(!syn_ack.is_fin());
        assert!(!syn_ack.is_psh());
        assert!(!syn_ack.is_urg());

        let syn_only = syn_ack.without(TcpFlags::ACK);
        assert_eq!(syn_only, TcpFlags::SYN);
        assert!(syn_only.is_syn_only());
        assert!(TcpFlags::from_bits(0xC2).is_syn_only());
        assert!(TcpFlags::from_bits(0x52).is_syn_ack());
        assert!(!syn_ack.with(TcpFlags::RST).is_syn_ack());
        assert!(!TcpFlags::SYN.with(TcpFlags::FIN).is_syn_only());
        assert!(!TcpFlags::EMPTY.is_syn_only());
        assert_eq!(TcpFlags::from_bits(0x3F).bits(), 0x3F);
        assert!(TcpFlags::FIN.with(TcpFlags::PSH).with(TcpFlags::URG).contains(TcpFlags::FIN.with(TcpFlags::URG)));
    }

    #[test]
    fn norm_flags_bitmask_and_strict_violation() {
        assert!(NormFlags::EMPTY.is_empty());
        assert!(!NormFlags::EMPTY.has_strict_violation());
        assert_eq!(NormFlags::STRICT_REJECT_MASK.bits(), 0b0001_1111);

        let combined = NormFlags::IPV4_SOURCE_ROUTE.with(NormFlags::TCP_MALFORMED_OPTS);
        assert!(!combined.is_empty());
        assert!(combined.contains(NormFlags::IPV4_SOURCE_ROUTE));
        assert!(combined.contains(NormFlags::TCP_MALFORMED_OPTS));
        assert!(!combined.contains(NormFlags::TCP_INVALID_FLAGS));
        assert!(combined.intersects(NormFlags::TCP_MALFORMED_OPTS));
        assert!(!combined.intersects(NormFlags::IPV4_MALFORMED_OPTS));
        assert!(combined.has_strict_violation());

        let unknown_only = NormFlags::from_bits(1 << 7);
        assert!(!unknown_only.is_empty());
        assert!(!unknown_only.has_strict_violation());
    }
}
