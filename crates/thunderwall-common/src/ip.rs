//! Address families, same-family packet endpoints and external address encodings.

use crate::{IpProto, checksum};
use core::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// IP header version discriminator (`IPv4` or `IPv6`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpVersion {
    V4 = 4,
    V6 = 6,
}

impl IpVersion {
    /// Returns the numeric wire IP version (`4` or `6`).
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the address family of `ip`.
    #[inline]
    pub const fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    /// Decodes an untrusted version byte at an ABI boundary.
    #[inline]
    pub const fn from_u8(version: u8) -> Option<Self> {
        match version {
            4 => Some(Self::V4),
            6 => Some(Self::V6),
            _ => None,
        }
    }
}

impl fmt::Display for IpVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 => f.write_str("IPv4"),
            Self::V6 => f.write_str("IPv6"),
        }
    }
}

/// Source and destination in one IP header. Mixing families is unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpAddrPair {
    V4(Ipv4Addr, Ipv4Addr),
    V6(Ipv6Addr, Ipv6Addr),
}

impl IpAddrPair {
    /// Validates a pair arriving from a family-agnostic interface.
    #[inline]
    pub const fn new(src: IpAddr, dst: IpAddr) -> Option<Self> {
        match (src, dst) {
            (IpAddr::V4(a), IpAddr::V4(b)) => Some(Self::V4(a, b)),
            (IpAddr::V6(a), IpAddr::V6(b)) => Some(Self::V6(a, b)),
            _ => None,
        }
    }

    /// Accepts two unpadded addresses as supplied by RPC, rejecting mixed families.
    #[inline]
    pub fn from_slices(src: &[u8], dst: &[u8]) -> Option<Self> {
        Self::new(parse_ip_bytes(src)?, parse_ip_bytes(dst)?)
    }

    #[inline]
    pub const fn version(self) -> IpVersion {
        match self {
            Self::V4(..) => IpVersion::V4,
            Self::V6(..) => IpVersion::V6,
        }
    }

    #[inline]
    pub const fn src(self) -> IpAddr {
        match self {
            Self::V4(src, _) => IpAddr::V4(src),
            Self::V6(src, _) => IpAddr::V6(src),
        }
    }

    #[inline]
    pub const fn dst(self) -> IpAddr {
        match self {
            Self::V4(_, dst) => IpAddr::V4(dst),
            Self::V6(_, dst) => IpAddr::V6(dst),
        }
    }

    #[inline]
    #[must_use]
    pub const fn reversed(self) -> Self {
        match self {
            Self::V4(src, dst) => Self::V4(dst, src),
            Self::V6(src, dst) => Self::V6(dst, src),
        }
    }

    /// Sums the transport pseudo-header of a non-jumbo IP packet.
    /// For jumbograms use [`checksum::ipv6_pseudo_sum`] with the full 32-bit length.
    #[inline]
    pub fn pseudo_sum(self, proto: IpProto, len: u16) -> u64 {
        match self {
            Self::V4(src, dst) => checksum::ipv4_pseudo_sum(src, dst, proto, len),
            Self::V6(src, dst) => checksum::ipv6_pseudo_sum(src, dst, proto, u32::from(len)),
        }
    }
}

/// Decodes an unpadded address from a message carrying 4 or 16 network-order octets.
pub fn parse_ip_bytes(bytes: &[u8]) -> Option<IpAddr> {
    if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
        Some(IpAddr::V4(Ipv4Addr::from(octets)))
    } else if let Ok(octets) = <[u8; 16]>::try_from(bytes) {
        Some(IpAddr::V6(Ipv6Addr::from(octets)))
    } else {
        None
    }
}

/// The fixed-width address field of a BPF flow key and atomic cache record.
/// IPv4 occupies the first four bytes. Its zero tail is padding, never an IPv6 mapping.
/// The owner stores the address family separately.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub(crate) struct FlowIpBytes([u8; 16]);

impl FlowIpBytes {
    #[inline]
    pub(crate) const fn encode(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let [a, b, c, d] = v4.octets();
                Self([a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            }
            IpAddr::V6(v6) => Self(v6.octets()),
        }
    }

    #[inline]
    pub(crate) fn decode_ipv4(self) -> Option<Ipv4Addr> {
        (self.0[4..] == [0; 12]).then(|| Ipv4Addr::new(self.0[0], self.0[1], self.0[2], self.0[3]))
    }

    #[inline]
    pub(crate) fn decode_ipv6(self) -> Ipv6Addr {
        Ipv6Addr::from(self.0)
    }

    #[inline]
    pub(crate) const fn octets(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Encodes one address as two words for a fixed-size atomic slot using the same big-endian,
/// right-padded IPv4 layout as `FlowIpBytes` (IPv4 sits in the high 32 bits of word `0`).
/// Store the returned version alongside the words, including for all-zero addresses.
#[inline]
pub const fn ip_to_words(ip: IpAddr) -> (IpVersion, [u64; 2]) {
    match ip {
        IpAddr::V4(v4) => (IpVersion::V4, [(v4.to_bits() as u64) << 32, 0]),
        IpAddr::V6(v6) => {
            let bits = v6.to_bits();
            (IpVersion::V6, [(bits >> 64) as u64, bits as u64])
        }
    }
}

/// Decodes the tagged words produced by [`ip_to_words`], rejecting non-zero IPv4 tail bits.
#[inline]
pub const fn ip_from_words(version: IpVersion, [hi, lo]: [u64; 2]) -> Option<IpAddr> {
    match version {
        IpVersion::V4 if lo == 0 && hi as u32 == 0 => Some(IpAddr::V4(Ipv4Addr::from_bits((hi >> 32) as u32))),
        IpVersion::V4 => None,
        IpVersion::V6 => Some(IpAddr::V6(Ipv6Addr::from_bits(((hi as u128) << 64) | (lo as u128)))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpadded_message_addresses_must_have_matching_widths() {
        let v4 = Ipv4Addr::LOCALHOST;
        let v6 = Ipv6Addr::LOCALHOST;
        assert_eq!(parse_ip_bytes(&v4.octets()), Some(v4.into()));
        assert_eq!(parse_ip_bytes(&v6.octets()), Some(v6.into()));
        assert_eq!(parse_ip_bytes(&[]), None);
        assert_eq!(parse_ip_bytes(&[1, 2, 3]), None);
        assert_eq!(IpAddrPair::from_slices(&v4.octets(), &v4.octets()), Some(IpAddrPair::V4(v4, v4)));
        assert_eq!(IpAddrPair::from_slices(&v4.octets(), &v6.octets()), None);
        assert_eq!(IpAddrPair::from_slices(&v6.octets(), &[]), None);
        assert_eq!(IpAddrPair::from_slices(&[1, 2, 3], &v4.octets()), None);
    }

    #[test]
    fn family_is_required_even_for_matching_octets() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v6 = IpAddr::V6(Ipv6Addr::new(0xc000, 0x201, 0, 0, 0, 0, 0, 0));
        assert_eq!(ip_to_words(v4).1, ip_to_words(v6).1);
        assert!(IpAddrPair::new(v4, v6).is_none());
        assert!(IpAddrPair::new(v6, v4).is_none());
        for ip in [v4, v6, IpAddr::V6(Ipv6Addr::LOCALHOST), IpAddr::V4(Ipv4Addr::UNSPECIFIED)] {
            let (version, words) = ip_to_words(ip);
            let encoded = FlowIpBytes::encode(ip).0;
            let mut roundtrip = [0u8; 16];
            roundtrip[..8].copy_from_slice(&words[0].to_be_bytes());
            roundtrip[8..].copy_from_slice(&words[1].to_be_bytes());
            assert_eq!(roundtrip, encoded);
            assert_eq!(ip_from_words(version, words), Some(ip));
        }
        assert_eq!(ip_from_words(IpVersion::V4, [0, 1]), None);
        assert_eq!(ip_from_words(IpVersion::V4, [1, 0]), None);
    }
}
