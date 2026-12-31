//! Zero-allocation `#![no_std]` IPv4/IPv6 CIDR types enforcing valid prefix lengths and
//! zeroed host bits at construction time.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

/// Error returned when parsing a CIDR prefix or IP address fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CidrParseError {
    /// Strict CIDR input was missing the `'/'` prefix separator.
    MissingPrefix,
    /// Address portion failed to parse as IPv4/IPv6.
    InvalidIp,
    /// Prefix length was empty, contained non-ASCII-digit bytes, or overflowed `u8`.
    InvalidPrefix,
    /// Prefix length exceeded `32` (IPv4) or `128` (IPv6).
    PrefixOutOfRange { ip_version: u8, prefix_len: u8 },
}

impl fmt::Display for CidrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefix => f.write_str("missing '/' prefix length"),
            Self::InvalidIp => f.write_str("invalid IP address"),
            Self::InvalidPrefix => f.write_str("invalid prefix length"),
            Self::PrefixOutOfRange {
                ip_version,
                prefix_len,
            } => write!(
                f,
                "prefix length {prefix_len} out of range for IPv{ip_version}"
            ),
        }
    }
}

impl core::error::Error for CidrParseError {}

#[inline]
const fn mask_u32_for(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

#[inline]
const fn mask_u128_for(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

fn parse_prefix_len(prefix_str: &str) -> Result<u8, CidrParseError> {
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CidrParseError::InvalidPrefix);
    }
    prefix_str
        .parse::<u8>()
        .map_err(|_| CidrParseError::InvalidPrefix)
}

/// Canonical masked IPv4 CIDR prefix (`prefix_len <= 32`, host bits always zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Cidr {
    network: u32,
    prefix_len: u8,
}

impl Ipv4Cidr {
    /// Matches every IPv4 address (`0.0.0.0/0`).
    pub const ALL: Self = Self {
        network: 0,
        prefix_len: 0,
    };

    /// Constructs a canonical IPv4 CIDR with host bits masked to zero.
    ///
    /// # Errors
    /// Returns [`CidrParseError::PrefixOutOfRange`] if `prefix_len > 32`.
    #[inline]
    pub const fn new(octets: [u8; 4], prefix_len: u8) -> Result<Self, CidrParseError> {
        if prefix_len > 32 {
            return Err(CidrParseError::PrefixOutOfRange {
                ip_version: 4,
                prefix_len,
            });
        }
        let mask = mask_u32_for(prefix_len);
        Ok(Self {
            network: u32::from_be_bytes(octets) & mask,
            prefix_len,
        })
    }

    /// Constructs a `/32` host prefix.
    #[inline]
    pub const fn from_addr(addr: Ipv4Addr) -> Self {
        Self {
            network: u32::from_be_bytes(addr.octets()),
            prefix_len: 32,
        }
    }

    /// Parses a strict IPv4 CIDR string (`"<ipv4>/<prefix>"`).
    ///
    /// # Errors
    /// Returns [`CidrParseError`] on missing `/`, invalid IP, or invalid/out-of-range prefix.
    pub fn parse(input: &str) -> Result<Self, CidrParseError> {
        let (ip_str, prefix_str) = input.split_once('/').ok_or(CidrParseError::MissingPrefix)?;
        let addr = ip_str
            .parse::<Ipv4Addr>()
            .map_err(|_| CidrParseError::InvalidIp)?;
        let prefix_len = parse_prefix_len(prefix_str)?;
        Self::new(addr.octets(), prefix_len)
    }

    /// Parses either a strict IPv4 CIDR or a bare IPv4 address (interpreted as `/32`).
    ///
    /// # Errors
    /// Returns [`CidrParseError`] if parsing fails.
    pub fn parse_ip_or_cidr(input: &str) -> Result<Self, CidrParseError> {
        if input.contains('/') {
            Self::parse(input)
        } else {
            let addr = input
                .parse::<Ipv4Addr>()
                .map_err(|_| CidrParseError::InvalidIp)?;
            Ok(Self::from_addr(addr))
        }
    }

    /// Returns the masked network address.
    #[inline]
    pub const fn network(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.network)
    }

    /// Returns the masked network address in host byte order.
    #[inline]
    pub const fn network_u32(self) -> u32 {
        self.network
    }

    /// Returns the masked network octets.
    #[inline]
    pub const fn octets(self) -> [u8; 4] {
        self.network.to_be_bytes()
    }

    /// Returns the network mask in host byte order.
    #[inline]
    pub const fn mask_u32(self) -> u32 {
        mask_u32_for(self.prefix_len)
    }

    /// Returns the network mask bytes in network order.
    #[inline]
    pub const fn mask_bytes(self) -> [u8; 4] {
        self.mask_u32().to_be_bytes()
    }

    /// Returns the validated prefix length in `0..=32`.
    #[inline]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Returns `true` if `ip` falls inside this prefix.
    #[inline]
    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from_be_bytes(ip.octets()) & self.mask_u32()) == self.network
    }

    /// Returns `true` if raw network-order IPv4 octets fall inside this prefix.
    #[inline]
    pub const fn matches_bytes(self, ip: [u8; 4]) -> bool {
        (u32::from_be_bytes(ip) & self.mask_u32()) == self.network
    }

    /// Returns the inclusive `(start, end)` host-endian address range covered by this prefix.
    #[inline]
    pub const fn range(self) -> (u32, u32) {
        let start = self.network;
        let end = self.network | !self.mask_u32();
        (start, end)
    }

    /// Returns `true` if `self` and `other` share at least one IPv4 address.
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        let min_prefix = if self.prefix_len < other.prefix_len {
            self.prefix_len
        } else {
            other.prefix_len
        };
        let mask = mask_u32_for(min_prefix);
        (self.network & mask) == (other.network & mask)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = CidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix_len)
    }
}

/// Canonical masked IPv6 CIDR prefix (`prefix_len <= 128`, host bits always zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6Cidr {
    network: u128,
    prefix_len: u8,
}

impl Ipv6Cidr {
    /// Matches every IPv6 address (`::/0`).
    pub const ALL: Self = Self {
        network: 0,
        prefix_len: 0,
    };

    /// Constructs a canonical IPv6 CIDR with host bits masked to zero.
    ///
    /// # Errors
    /// Returns [`CidrParseError::PrefixOutOfRange`] if `prefix_len > 128`.
    #[inline]
    pub const fn new(octets: [u8; 16], prefix_len: u8) -> Result<Self, CidrParseError> {
        if prefix_len > 128 {
            return Err(CidrParseError::PrefixOutOfRange {
                ip_version: 6,
                prefix_len,
            });
        }
        let mask = mask_u128_for(prefix_len);
        Ok(Self {
            network: u128::from_be_bytes(octets) & mask,
            prefix_len,
        })
    }

    /// Constructs a `/128` host prefix.
    #[inline]
    pub const fn from_addr(addr: Ipv6Addr) -> Self {
        Self {
            network: u128::from_be_bytes(addr.octets()),
            prefix_len: 128,
        }
    }

    /// Parses a strict IPv6 CIDR string (`"<ipv6>/<prefix>"`).
    ///
    /// # Errors
    /// Returns [`CidrParseError`] on missing `/`, invalid IP, or invalid/out-of-range prefix.
    pub fn parse(input: &str) -> Result<Self, CidrParseError> {
        let (ip_str, prefix_str) = input.split_once('/').ok_or(CidrParseError::MissingPrefix)?;
        let addr = ip_str
            .parse::<Ipv6Addr>()
            .map_err(|_| CidrParseError::InvalidIp)?;
        let prefix_len = parse_prefix_len(prefix_str)?;
        Self::new(addr.octets(), prefix_len)
    }

    /// Parses either a strict IPv6 CIDR or a bare IPv6 address (interpreted as `/128`).
    ///
    /// # Errors
    /// Returns [`CidrParseError`] if parsing fails.
    pub fn parse_ip_or_cidr(input: &str) -> Result<Self, CidrParseError> {
        if input.contains('/') {
            Self::parse(input)
        } else {
            let addr = input
                .parse::<Ipv6Addr>()
                .map_err(|_| CidrParseError::InvalidIp)?;
            Ok(Self::from_addr(addr))
        }
    }

    /// Returns the masked network address.
    #[inline]
    pub const fn network(self) -> Ipv6Addr {
        Ipv6Addr::from_bits(self.network)
    }

    /// Returns the masked network address in host byte order.
    #[inline]
    pub const fn network_u128(self) -> u128 {
        self.network
    }

    /// Returns the masked network octets.
    #[inline]
    pub const fn octets(self) -> [u8; 16] {
        self.network.to_be_bytes()
    }

    /// Returns the network mask in host byte order.
    #[inline]
    pub const fn mask_u128(self) -> u128 {
        mask_u128_for(self.prefix_len)
    }

    /// Returns the network mask bytes in network order.
    #[inline]
    pub const fn mask_bytes(self) -> [u8; 16] {
        self.mask_u128().to_be_bytes()
    }

    /// Returns the validated prefix length in `0..=128`.
    #[inline]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Returns `true` if `ip` falls inside this prefix.
    #[inline]
    pub const fn contains(self, ip: Ipv6Addr) -> bool {
        (u128::from_be_bytes(ip.octets()) & self.mask_u128()) == self.network
    }

    /// Returns `true` if raw network-order IPv6 octets fall inside this prefix.
    #[inline]
    pub const fn matches_bytes(self, ip: [u8; 16]) -> bool {
        (u128::from_be_bytes(ip) & self.mask_u128()) == self.network
    }

    /// Returns the inclusive `(start, end)` host-endian address range covered by this prefix.
    #[inline]
    pub const fn range(self) -> (u128, u128) {
        let start = self.network;
        let end = self.network | !self.mask_u128();
        (start, end)
    }

    /// Returns `true` if `self` and `other` share at least one IPv6 address.
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        let min_prefix = if self.prefix_len < other.prefix_len {
            self.prefix_len
        } else {
            other.prefix_len
        };
        let mask = mask_u128_for(min_prefix);
        (self.network & mask) == (other.network & mask)
    }
}

impl FromStr for Ipv6Cidr {
    type Err = CidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix_len)
    }
}

/// Family-tagged canonical CIDR prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpCidr {
    V4(Ipv4Cidr),
    V6(Ipv6Cidr),
}

impl IpCidr {
    /// Parses a strict CIDR string (`"<ip>/<prefix>"`).
    ///
    /// # Errors
    /// Returns [`CidrParseError`] if `/` is missing, the IP is invalid, or the prefix is invalid
    /// or out of range for the address family.
    pub fn parse(input: &str) -> Result<Self, CidrParseError> {
        let (ip_str, prefix_str) = input.split_once('/').ok_or(CidrParseError::MissingPrefix)?;
        let ip = ip_str
            .parse::<IpAddr>()
            .map_err(|_| CidrParseError::InvalidIp)?;
        let prefix_len = parse_prefix_len(prefix_str)?;
        Self::from_ip_and_prefix(ip, prefix_len)
    }

    /// Parses either a strict CIDR or a bare IP address (interpreted as `/32` or `/128`).
    ///
    /// # Errors
    /// Returns [`CidrParseError`] if parsing fails.
    pub fn parse_ip_or_cidr(input: &str) -> Result<Self, CidrParseError> {
        if input.contains('/') {
            Self::parse(input)
        } else {
            let ip = input
                .parse::<IpAddr>()
                .map_err(|_| CidrParseError::InvalidIp)?;
            Ok(Self::from_ip(ip))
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
            IpAddr::V4(v4) => match Ipv4Cidr::new(v4.octets(), prefix_len) {
                Ok(c) => Ok(Self::V4(c)),
                Err(e) => Err(e),
            },
            IpAddr::V6(v6) => match Ipv6Cidr::new(v6.octets(), prefix_len) {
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

    /// Returns `4` for IPv4 or `6` for IPv6.
    #[inline]
    pub const fn ip_version(self) -> u8 {
        match self {
            Self::V4(_) => 4,
            Self::V6(_) => 6,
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

    /// Returns the masked network address padded into 16 bytes (IPv4 in `[0..4]`, zero tail).
    #[inline]
    pub const fn network_bytes_16(self) -> [u8; 16] {
        match self {
            Self::V4(c) => {
                let b = c.octets();
                [b[0], b[1], b[2], b[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            }
            Self::V6(c) => c.octets(),
        }
    }

    /// Returns the network mask padded into 16 bytes (IPv4 in `[0..4]`, zero tail).
    #[inline]
    pub const fn mask_bytes_16(self) -> [u8; 16] {
        match self {
            Self::V4(c) => {
                let m = c.mask_bytes();
                [m[0], m[1], m[2], m[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            }
            Self::V6(c) => c.mask_bytes(),
        }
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

    /// Returns `true` if raw 16-byte address (IPv4 in `[0..4]`) with `ip_version` matches.
    #[inline]
    pub const fn matches_bytes(self, ip: &[u8; 16], ip_version: u8) -> bool {
        match (self, ip_version) {
            (Self::V4(c), 4) => c.matches_bytes([ip[0], ip[1], ip[2], ip[3]]),
            (Self::V6(c), 6) => c.matches_bytes(*ip),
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
    use super::*;

    #[test]
    fn ipv4_cidr_masks_contains_and_overlaps() {
        let c = Ipv4Cidr::parse("192.0.2.55/24").unwrap();
        assert_eq!(c.network(), Ipv4Addr::new(192, 0, 2, 0));
        assert_eq!(c.prefix_len(), 24);
        assert!(c.contains(Ipv4Addr::new(192, 0, 2, 255)));
        assert!(!c.contains(Ipv4Addr::new(192, 0, 3, 0)));
        assert_eq!(
            c.range(),
            (
                u32::from_be_bytes([192, 0, 2, 0]),
                u32::from_be_bytes([192, 0, 2, 255])
            )
        );
        assert!(c.overlaps(Ipv4Cidr::parse("192.0.2.128/25").unwrap()));
        assert!(!c.overlaps(Ipv4Cidr::parse("192.0.3.0/24").unwrap()));
        assert_eq!(
            Ipv4Cidr::parse_ip_or_cidr("10.0.0.9").unwrap(),
            Ipv4Cidr::parse("10.0.0.9/32").unwrap()
        );
        assert!(Ipv4Cidr::ALL.contains(Ipv4Addr::BROADCAST));
    }

    #[test]
    fn ipv6_and_ip_cidr_validate_strictly() {
        let v6 = Ipv6Cidr::parse("2001:db8::abcd/32").unwrap();
        assert_eq!(v6.network(), "2001:db8::".parse::<Ipv6Addr>().unwrap());
        assert!(v6.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        assert!(IpCidr::from(v6).overlaps(IpCidr::parse("2001:db8:1::/48").unwrap()));
        assert!(!IpCidr::from(v6).overlaps(IpCidr::parse("10.0.0.0/8").unwrap()));
        assert!(
            !IpCidr::parse("10.0.0.0/8")
                .unwrap()
                .matches_bytes(&[10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 6)
        );

        for bad in [
            "",
            "10.0.0.1",
            "10.0.0.0/",
            "10.0.0.0/+24",
            "10.0.0.0/33",
            "10.0.0.0/256",
            "10.0.0.0/24/8",
            "2001:db8::/129",
            "not-an-ip/16",
        ] {
            assert!(
                IpCidr::parse(bad).is_err(),
                "expected parse failure for {bad:?}"
            );
        }
    }
}
