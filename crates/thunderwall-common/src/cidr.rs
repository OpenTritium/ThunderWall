//! Zero-allocation `#![no_std]` IPv4/IPv6 CIDR types enforcing valid prefix lengths and
//! zeroed host bits at construction time.

use crate::IpVersion;
use core::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

/// Error returned when parsing or constructing a CIDR prefix fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CidrParseError {
    /// Strict CIDR input was missing the `'/'` prefix separator.
    #[error("missing '/' prefix length")]
    MissingPrefix,
    /// Address portion failed to parse as IPv4/IPv6.
    #[error("invalid IP address")]
    InvalidIp,
    /// Prefix length was empty, contained non-ASCII-digit bytes, or overflowed `u8`.
    #[error("invalid prefix length")]
    InvalidPrefix,
    /// Prefix length exceeded `32` (IPv4) or `128` (IPv6).
    #[error("prefix length {prefix_len} out of range for {ip_version}")]
    PrefixOutOfRange { ip_version: IpVersion, prefix_len: u8 },
}

fn parse_prefix_len(prefix_str: &str) -> Result<u8, CidrParseError> {
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CidrParseError::InvalidPrefix);
    }
    prefix_str.parse::<u8>().map_err(|_| CidrParseError::InvalidPrefix)
}

macro_rules! define_family_cidr {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            addr: $addr:ty,
            bits: $bits:ty,
            max_prefix: $max_prefix:literal,
            version: $version:expr,
            family: $family:literal,
            all_doc: $all_doc:literal,
            mask_fn: $mask_fn:ident,
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name {
            network: $addr,
            prefix_len: u8,
        }

        impl $name {
            #[doc = $all_doc]
            pub const ALL: Self = Self { network: <$addr>::UNSPECIFIED, prefix_len: 0 };

            #[inline]
            const fn mask_for(prefix_len: u8) -> $bits {
                if prefix_len == 0 { 0 } else { <$bits>::MAX << ($max_prefix - prefix_len) }
            }

            #[doc = concat!("Constructs a canonical ", $family, " CIDR with host bits masked to zero.")]
            ///
            /// # Errors
            #[doc = concat!(
                "Returns [`CidrParseError::PrefixOutOfRange`] if `prefix_len > ",
                stringify!($max_prefix),
                "`."
            )]
            #[inline]
            pub const fn new(addr: $addr, prefix_len: u8) -> Result<Self, CidrParseError> {
                if prefix_len > $max_prefix {
                    return Err(CidrParseError::PrefixOutOfRange { ip_version: $version, prefix_len });
                }
                let mask = Self::mask_for(prefix_len);
                Ok(Self { network: <$addr>::from_bits(addr.to_bits() & mask), prefix_len })
            }

            #[doc = concat!("Constructs a `/", stringify!($max_prefix), "` host prefix.")]
            #[inline]
            pub const fn from_addr(addr: $addr) -> Self {
                Self { network: addr, prefix_len: $max_prefix }
            }

            fn parse_parts(ip_str: &str, prefix_str: &str) -> Result<Self, CidrParseError> {
                let addr = ip_str.parse::<$addr>().map_err(|_| CidrParseError::InvalidIp)?;
                let prefix_len = parse_prefix_len(prefix_str)?;
                Self::new(addr, prefix_len)
            }

            #[doc = concat!("Parses a strict ", $family, " CIDR string (`\"<ip>/<prefix>\"`).")]
            ///
            /// # Errors
            /// Returns [`CidrParseError`] on missing `/`, invalid IP, or invalid/out-of-range prefix.
            pub fn parse(input: &str) -> Result<Self, CidrParseError> {
                let (ip_str, prefix_str) = input.split_once('/').ok_or(CidrParseError::MissingPrefix)?;
                Self::parse_parts(ip_str, prefix_str)
            }

            #[doc = concat!(
                "Parses either a strict ",
                $family,
                " CIDR or a bare ",
                $family,
                " address (interpreted as `/",
                stringify!($max_prefix),
                "`)."
            )]
            ///
            /// # Errors
            /// Returns [`CidrParseError`] if parsing fails.
            pub fn parse_ip_or_cidr(input: &str) -> Result<Self, CidrParseError> {
                match input.split_once('/') {
                    Some((ip_str, prefix_str)) => Self::parse_parts(ip_str, prefix_str),
                    None => input.parse::<$addr>().map(Self::from_addr).map_err(|_| CidrParseError::InvalidIp),
                }
            }

            /// Returns the masked network address.
            #[inline]
            pub const fn network(self) -> $addr {
                self.network
            }

            /// Returns the network mask in host byte order.
            #[inline]
            pub const fn $mask_fn(self) -> $bits {
                Self::mask_for(self.prefix_len)
            }

            #[doc = concat!("Returns the validated prefix length in `0..=", stringify!($max_prefix), "`.")]
            #[inline]
            pub const fn prefix_len(self) -> u8 {
                self.prefix_len
            }

            /// Returns `true` if `ip` falls inside this prefix.
            #[inline]
            pub const fn contains(self, ip: $addr) -> bool {
                (ip.to_bits() & self.$mask_fn()) == self.network.to_bits()
            }

            /// Returns the inclusive `(start, end)` host-endian address range covered by this prefix.
            #[inline]
            pub const fn range(self) -> ($bits, $bits) {
                let start = self.network.to_bits();
                let end = start | !self.$mask_fn();
                (start, end)
            }

            #[doc = concat!("Returns `true` if `self` and `other` share at least one ", $family, " address.")]
            #[inline]
            pub const fn overlaps(self, other: Self) -> bool {
                let min_prefix = if self.prefix_len < other.prefix_len { self.prefix_len } else { other.prefix_len };
                let mask = Self::mask_for(min_prefix);
                (self.network.to_bits() & mask) == (other.network.to_bits() & mask)
            }
        }

        impl FromStr for $name {
            type Err = CidrParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}/{}", self.network, self.prefix_len)
            }
        }
    };
}

define_family_cidr! {
    /// Canonical masked IPv4 CIDR prefix (`prefix_len <= 32`, host bits always zero).
    pub struct Ipv4Cidr {
        addr: Ipv4Addr,
        bits: u32,
        max_prefix: 32,
        version: IpVersion::V4,
        family: "IPv4",
        all_doc: "Matches every IPv4 address (`0.0.0.0/0`).",
        mask_fn: mask_u32,
    }
}

define_family_cidr! {
    /// Canonical masked IPv6 CIDR prefix (`prefix_len <= 128`, host bits always zero).
    pub struct Ipv6Cidr {
        addr: Ipv6Addr,
        bits: u128,
        max_prefix: 128,
        version: IpVersion::V6,
        family: "IPv6",
        all_doc: "Matches every IPv6 address (`::/0`).",
        mask_fn: mask_u128,
    }
}

/// Family-tagged canonical CIDR prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpCidr {
    V4(Ipv4Cidr),
    V6(Ipv6Cidr),
}

impl IpCidr {
    fn parse_parts(ip_str: &str, prefix_str: &str) -> Result<Self, CidrParseError> {
        let ip = ip_str.parse::<IpAddr>().map_err(|_| CidrParseError::InvalidIp)?;
        let prefix_len = parse_prefix_len(prefix_str)?;
        Self::from_ip_and_prefix(ip, prefix_len)
    }

    /// Parses a strict CIDR string (`"<ip>/<prefix>"`).
    ///
    /// # Errors
    /// Returns [`CidrParseError`] if `/` is missing, the IP is invalid, or the prefix is invalid
    /// or out of range for the address family.
    pub fn parse(input: &str) -> Result<Self, CidrParseError> {
        let (ip_str, prefix_str) = input.split_once('/').ok_or(CidrParseError::MissingPrefix)?;
        Self::parse_parts(ip_str, prefix_str)
    }

    /// Parses either a strict CIDR or a bare IP address (interpreted as `/32` or `/128`).
    ///
    /// # Errors
    /// Returns [`CidrParseError`] if parsing fails.
    pub fn parse_ip_or_cidr(input: &str) -> Result<Self, CidrParseError> {
        match input.split_once('/') {
            Some((ip_str, prefix_str)) => Self::parse_parts(ip_str, prefix_str),
            None => input.parse::<IpAddr>().map(Self::from_ip).map_err(|_| CidrParseError::InvalidIp),
        }
    }

    /// Constructs a host `/32` or `/128` prefix from `ip`.
    #[inline]
    pub const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(Ipv4Cidr::from_addr(v4)),
            IpAddr::V6(v6) => Self::V6(Ipv6Cidr::from_addr(v6)),
        }
    }

    /// Constructs a canonical masked prefix from an [`IpAddr`] and prefix length.
    ///
    /// # Errors
    /// Returns [`CidrParseError::PrefixOutOfRange`] if `prefix_len` exceeds the family width.
    pub const fn from_ip_and_prefix(ip: IpAddr, prefix_len: u8) -> Result<Self, CidrParseError> {
        match ip {
            IpAddr::V4(v4) => match Ipv4Cidr::new(v4, prefix_len) {
                Ok(c) => Ok(Self::V4(c)),
                Err(e) => Err(e),
            },
            IpAddr::V6(v6) => match Ipv6Cidr::new(v6, prefix_len) {
                Ok(c) => Ok(Self::V6(c)),
                Err(e) => Err(e),
            },
        }
    }

    /// Returns the masked network address.
    #[inline]
    pub const fn ip(self) -> IpAddr {
        match self {
            Self::V4(c) => IpAddr::V4(c.network()),
            Self::V6(c) => IpAddr::V6(c.network()),
        }
    }

    /// Returns the address family ([`IpVersion::V4`] or [`IpVersion::V6`]).
    #[inline]
    pub const fn ip_version(self) -> IpVersion {
        match self {
            Self::V4(_) => IpVersion::V4,
            Self::V6(_) => IpVersion::V6,
        }
    }

    /// Returns the validated prefix length.
    #[inline]
    pub const fn prefix_len(self) -> u8 {
        match self {
            Self::V4(c) => c.prefix_len(),
            Self::V6(c) => c.prefix_len(),
        }
    }

    /// Returns `true` for IPv4 prefixes.
    #[inline]
    pub const fn is_ipv4(self) -> bool {
        matches!(self, Self::V4(_))
    }

    /// Returns `true` for IPv6 prefixes.
    #[inline]
    pub const fn is_ipv6(self) -> bool {
        matches!(self, Self::V6(_))
    }

    /// Returns `true` if `ip` matches both address family and prefix bits.
    #[inline]
    pub const fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(c), IpAddr::V4(v4)) => c.contains(v4),
            (Self::V6(c), IpAddr::V6(v6)) => c.contains(v6),
            _ => false,
        }
    }

    /// Returns `true` if `self` and `other` share the same family and at least one address.
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (Self::V4(a), Self::V4(b)) => a.overlaps(b),
            (Self::V6(a), Self::V6(b)) => a.overlaps(b),
            _ => false,
        }
    }
}

impl From<Ipv4Cidr> for IpCidr {
    fn from(value: Ipv4Cidr) -> Self {
        Self::V4(value)
    }
}

impl From<Ipv6Cidr> for IpCidr {
    fn from(value: Ipv6Cidr) -> Self {
        Self::V6(value)
    }
}

impl FromStr for IpCidr {
    type Err = CidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(c) => fmt::Display::fmt(c, f),
            Self::V6(c) => fmt::Display::fmt(c, f),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::string::ToString;

    #[test]
    fn ipv4_cidr_masks_contains_and_overlaps() {
        let c = Ipv4Cidr::parse("192.0.2.55/24").unwrap();
        assert_eq!(c.network(), Ipv4Addr::new(192, 0, 2, 0));
        assert_eq!(c.prefix_len(), 24);
        assert_eq!(c.mask_u32(), 0xffff_ff00);
        assert_eq!(c.to_string(), "192.0.2.0/24");
        assert_eq!(c.to_string().parse::<Ipv4Cidr>(), Ok(c));
        assert!(c.contains(Ipv4Addr::new(192, 0, 2, 255)));
        assert!(!c.contains(Ipv4Addr::new(192, 0, 3, 0)));
        assert_eq!(c.range(), (u32::from_be_bytes([192, 0, 2, 0]), u32::from_be_bytes([192, 0, 2, 255])));
        assert!(c.overlaps(Ipv4Cidr::parse("192.0.2.128/25").unwrap()));
        assert!(!c.overlaps(Ipv4Cidr::parse("192.0.3.0/24").unwrap()));

        let host = Ipv4Cidr::parse_ip_or_cidr("10.0.0.9").unwrap();
        assert_eq!(host, Ipv4Cidr::parse("10.0.0.9/32").unwrap());
        assert_eq!(host.mask_u32(), u32::MAX);
        assert_eq!(Ipv4Cidr::parse_ip_or_cidr("10.0.0.9/24"), Ok(Ipv4Cidr::parse("10.0.0.0/24").unwrap()));
        assert_eq!(Ipv4Cidr::parse_ip_or_cidr("not-an-ip"), Err(CidrParseError::InvalidIp));

        assert_eq!(Ipv4Cidr::ALL.mask_u32(), 0);
        assert_eq!(Ipv4Cidr::ALL.range(), (0, u32::MAX));
        assert!(Ipv4Cidr::ALL.contains(Ipv4Addr::BROADCAST));
    }

    #[test]
    fn ipv6_and_ip_cidr_validate_strictly() {
        let v6 = Ipv6Cidr::parse("2001:db8::abcd/32").unwrap();
        assert_eq!(v6.network(), "2001:db8::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(v6.mask_u128(), !0u128 << 96);
        assert_eq!(v6.to_string(), "2001:db8::/32");
        assert_eq!(v6.to_string().parse::<Ipv6Cidr>(), Ok(v6));
        assert!(v6.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));

        let v6_host = Ipv6Cidr::parse_ip_or_cidr("2001:db8::1").unwrap();
        assert_eq!(v6_host, Ipv6Cidr::parse("2001:db8::1/128").unwrap());
        assert_eq!(v6_host.mask_u128(), u128::MAX);
        assert_eq!(Ipv6Cidr::parse_ip_or_cidr("2001:db8::abcd/32"), Ok(v6));
        assert_eq!(Ipv6Cidr::parse_ip_or_cidr("not-an-ip"), Err(CidrParseError::InvalidIp));
        assert_eq!(Ipv6Cidr::ALL.mask_u128(), 0);
        assert_eq!(Ipv6Cidr::ALL.range(), (0, u128::MAX));

        let ip_v4 = IpCidr::parse_ip_or_cidr("10.0.0.1").unwrap();
        assert_eq!(ip_v4, IpCidr::from_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert_eq!(ip_v4.ip(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(ip_v4.ip_version(), IpVersion::V4);
        assert_eq!(ip_v4.prefix_len(), 32);
        assert!(ip_v4.is_ipv4());
        assert!(!ip_v4.is_ipv6());

        let ip_v6 = IpCidr::from(v6);
        assert_eq!(ip_v6.ip(), IpAddr::V6("2001:db8::".parse().unwrap()));
        assert_eq!(ip_v6.ip_version(), IpVersion::V6);
        assert_eq!(ip_v6.prefix_len(), 32);
        assert!(!ip_v6.is_ipv4());
        assert!(ip_v6.is_ipv6());
        assert_eq!(ip_v6.to_string(), "2001:db8::/32");
        assert_eq!(ip_v6.to_string().parse::<IpCidr>(), Ok(ip_v6));
        assert_eq!(IpCidr::parse_ip_or_cidr("2001:db8::abcd/32"), Ok(ip_v6));
        assert_eq!(IpCidr::parse_ip_or_cidr("not-an-ip"), Err(CidrParseError::InvalidIp));
        assert_eq!(
            IpCidr::from_ip_and_prefix(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 24),
            Ok(IpCidr::parse("10.0.0.0/24").unwrap())
        );

        assert!(ip_v6.overlaps(IpCidr::parse("2001:db8:1::/48").unwrap()));
        assert!(!ip_v6.overlaps(IpCidr::parse("10.0.0.0/8").unwrap()));
        assert!(!IpCidr::parse("10.0.0.0/8").unwrap().contains("a00:1::".parse().unwrap()));
    }

    #[test]
    fn parse_errors_match_variants_display_and_error_trait() {
        let cases = [
            ("", CidrParseError::MissingPrefix, "missing '/' prefix length"),
            ("10.0.0.1", CidrParseError::MissingPrefix, "missing '/' prefix length"),
            ("not-an-ip/16", CidrParseError::InvalidIp, "invalid IP address"),
            ("10.0.0.0/", CidrParseError::InvalidPrefix, "invalid prefix length"),
            ("10.0.0.0/+24", CidrParseError::InvalidPrefix, "invalid prefix length"),
            ("10.0.0.0/256", CidrParseError::InvalidPrefix, "invalid prefix length"),
            ("10.0.0.0/24/8", CidrParseError::InvalidPrefix, "invalid prefix length"),
            (
                "10.0.0.0/33",
                CidrParseError::PrefixOutOfRange { ip_version: IpVersion::V4, prefix_len: 33 },
                "prefix length 33 out of range for IPv4",
            ),
            (
                "2001:db8::/129",
                CidrParseError::PrefixOutOfRange { ip_version: IpVersion::V6, prefix_len: 129 },
                "prefix length 129 out of range for IPv6",
            ),
        ];

        for (input, expected_err, expected_msg) in cases {
            let err = IpCidr::parse(input).unwrap_err();
            let _: &dyn core::error::Error = &err;
            assert_eq!(err, expected_err, "unexpected error variant for {input:?}");
            assert_eq!(err.to_string(), expected_msg, "unexpected error message for {input:?}");
        }
    }
}
