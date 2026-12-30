//! Minimal pure-Rust IPv4/IPv6 CIDR parser and matcher.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Error returned when parsing a CIDR prefix or IP address fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CidrParseError {
    MissingPrefix,
    InvalidIp(String),
    InvalidPrefix(String),
    PrefixOutOfRange { ip_version: u8, prefix_len: u8 },
}

impl fmt::Display for CidrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefix => f.write_str("missing '/' prefix length"),
            Self::InvalidIp(s) => write!(f, "invalid IP address {s:?}"),
            Self::InvalidPrefix(s) => write!(f, "invalid prefix length {s:?}"),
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

impl std::error::Error for CidrParseError {}

/// Canonical masked IPv4 or IPv6 CIDR prefix.
///
/// For IPv4 (`ip_version == 4`), octets occupy `addr[0..4]` and bytes `[4..16]` are zeroed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cidr {
    pub addr: [u8; 16],
    pub mask: [u8; 16],
    pub ip_version: u8,
    pub prefix_len: u8,
}

impl Cidr {
    /// Parses a strict CIDR string (`"<ip>/<prefix_len>"`).
    ///
    /// # Errors
    /// Returns [`CidrParseError`] if `/` is missing, the IP is invalid, or the prefix
    /// length is malformed or out of range (`0..=32` for IPv4, `0..=128` for IPv6).
    pub fn parse(input: &str) -> Result<Self, CidrParseError> {
        let (ip_str, prefix_str) = input.split_once('/').ok_or(CidrParseError::MissingPrefix)?;
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CidrParseError::InvalidPrefix(prefix_str.to_string()));
        }
        let prefix_len = prefix_str
            .parse::<u8>()
            .map_err(|_| CidrParseError::InvalidPrefix(prefix_str.to_string()))?;
        let ip = ip_str
            .parse::<IpAddr>()
            .map_err(|_| CidrParseError::InvalidIp(ip_str.to_string()))?;
        match ip {
            IpAddr::V4(v4) => Self::from_ipv4(v4.octets(), prefix_len),
            IpAddr::V6(v6) => Self::from_ipv6(v6.octets(), prefix_len),
        }
    }

    /// Constructs a host `/32` or `/128` CIDR from an [`IpAddr`].
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let mut addr = [0u8; 16];
                let mut mask = [0u8; 16];
                addr[..4].copy_from_slice(&v4.octets());
                mask[..4].copy_from_slice(&[0xff; 4]);
                Self {
                    addr,
                    mask,
                    ip_version: 4,
                    prefix_len: 32,
                }
            }
            IpAddr::V6(v6) => Self {
                addr: v6.octets(),
                mask: [0xff; 16],
                ip_version: 6,
                prefix_len: 128,
            },
        }
    }

    /// Constructs a canonical IPv4 CIDR with host bits masked to zero.
    ///
    /// # Errors
    /// Returns [`CidrParseError::PrefixOutOfRange`] if `prefix_len > 32`.
    pub fn from_ipv4(octets: [u8; 4], prefix_len: u8) -> Result<Self, CidrParseError> {
        if prefix_len > 32 {
            return Err(CidrParseError::PrefixOutOfRange {
                ip_version: 4,
                prefix_len,
            });
        }
        let mask4 = ipv4_mask(prefix_len);
        let mut addr = [0u8; 16];
        let mut mask = [0u8; 16];
        for i in 0..4 {
            addr[i] = octets[i] & mask4[i];
            mask[i] = mask4[i];
        }
        Ok(Self {
            addr,
            mask,
            ip_version: 4,
            prefix_len,
        })
    }

    /// Constructs a canonical IPv6 CIDR with host bits masked to zero.
    ///
    /// # Errors
    /// Returns [`CidrParseError::PrefixOutOfRange`] if `prefix_len > 128`.
    pub fn from_ipv6(octets: [u8; 16], prefix_len: u8) -> Result<Self, CidrParseError> {
        if prefix_len > 128 {
            return Err(CidrParseError::PrefixOutOfRange {
                ip_version: 6,
                prefix_len,
            });
        }
        let mask = ipv6_mask(prefix_len);
        let mut addr = [0u8; 16];
        for i in 0..16 {
            addr[i] = octets[i] & mask[i];
        }
        Ok(Self {
            addr,
            mask,
            ip_version: 6,
            prefix_len,
        })
    }

    /// Returns `true` if `ip` (with version `ip_version`) matches this CIDR prefix.
    #[inline]
    pub fn matches(&self, ip: &[u8; 16], ip_version: u8) -> bool {
        if self.ip_version != ip_version {
            return false;
        }
        let len = if ip_version == 4 { 4 } else { 16 };
        let mut i = 0;
        while i < len {
            if (ip[i] & self.mask[i]) != self.addr[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Computes the network mask bytes for an IPv4 prefix length in `0..=32`.
#[inline]
pub(crate) const fn ipv4_mask(prefix_len: u8) -> [u8; 4] {
    if prefix_len == 0 {
        [0; 4]
    } else {
        (!0u32 << (32 - prefix_len)).to_be_bytes()
    }
}

/// Computes the network mask bytes for an IPv6 prefix length in `0..=128`.
#[inline]
pub(crate) const fn ipv6_mask(prefix_len: u8) -> [u8; 16] {
    if prefix_len == 0 {
        [0; 16]
    } else {
        (!0u128 << (128 - prefix_len)).to_be_bytes()
    }
}

/// Masks an IPv4 address according to `prefix_len` in `0..=32`.
#[inline]
pub(crate) const fn mask_ipv4(ip: [u8; 4], prefix_len: u8) -> [u8; 4] {
    if prefix_len == 0 {
        [0; 4]
    } else {
        (u32::from_be_bytes(ip) & (!0u32 << (32 - prefix_len))).to_be_bytes()
    }
}

/// Masks an IPv6 address according to `prefix_len` in `0..=128`.
#[inline]
pub(crate) const fn mask_ipv6(ip: [u8; 16], prefix_len: u8) -> [u8; 16] {
    if prefix_len == 0 {
        [0; 16]
    } else {
        (u128::from_be_bytes(ip) & (!0u128 << (128 - prefix_len))).to_be_bytes()
    }
}

impl FromStr for Cidr {
    type Err = CidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.ip_version == 4 {
            let v4 = Ipv4Addr::new(self.addr[0], self.addr[1], self.addr[2], self.addr[3]);
            write!(f, "{v4}/{}", self.prefix_len)
        } else {
            let v6 = Ipv6Addr::from(self.addr);
            write!(f, "{v6}/{}", self.prefix_len)
        }
    }
}
