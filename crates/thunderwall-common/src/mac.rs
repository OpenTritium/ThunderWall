//! Ethernet addresses and their canonical text representation.

use core::fmt;
use core::mem::{align_of, size_of};
use core::str::FromStr;

const TEXT_LEN: usize = 17;

/// A 48-bit Ethernet address in wire order.
///
/// Text follows the `mac-address` type in [RFC 9911 §3](https://www.rfc-editor.org/rfc/rfc9911.html#section-3).
/// Six colon-separated hexadecimal pairs may use either case. Display always uses lowercase.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddr([u8; 6]);

const _: () = assert!(size_of::<MacAddr>() == 6 && align_of::<MacAddr>() == 1);

impl MacAddr {
    pub const ZERO: Self = Self([0; 6]);
    pub const BROADCAST: Self = Self([0xff; 6]);

    #[inline]
    pub const fn new(o1: u8, o2: u8, o3: u8, o4: u8, o5: u8, o6: u8) -> Self {
        Self([o1, o2, o3, o4, o5, o6])
    }

    #[inline]
    pub const fn from_octets(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    #[inline]
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    #[inline]
    pub fn is_broadcast(self) -> bool {
        self == Self::BROADCAST
    }

    /// Tests the Ethernet group bit. This includes the broadcast address.
    #[inline]
    pub const fn is_multicast(self) -> bool {
        self.0[0] & 1 != 0
    }
}

impl From<[u8; 6]> for MacAddr {
    fn from(octets: [u8; 6]) -> Self {
        Self::from_octets(octets)
    }
}

impl From<MacAddr> for [u8; 6] {
    fn from(mac: MacAddr) -> Self {
        mac.octets()
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        FormattedMac::from(*self).fmt(f)
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Returned when an address is not six colon-separated hexadecimal octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacAddrParseError;

impl fmt::Display for MacAddrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected six colon-separated pairs of hexadecimal digits")
    }
}

impl core::error::Error for MacAddrParseError {}

impl FromStr for MacAddr {
    type Err = MacAddrParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != TEXT_LEN {
            return Err(MacAddrParseError);
        }
        let mut octets = [0; 6];
        let mut parts = text.split(':');
        for octet in &mut octets {
            let pair = parts.next().ok_or(MacAddrParseError)?;
            if pair.len() != 2 || !pair.bytes().all(|ch| ch.is_ascii_hexdigit()) {
                return Err(MacAddrParseError);
            }
            *octet = u8::from_str_radix(pair, 16).map_err(|_| MacAddrParseError)?;
        }
        if parts.next().is_some() {
            return Err(MacAddrParseError);
        }
        Ok(Self::from_octets(octets))
    }
}

/// Cached lowercase address text for consumers that borrow a `&str` without allocating.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FormattedMac([u8; TEXT_LEN]);

impl From<MacAddr> for FormattedMac {
    fn from(mac: MacAddr) -> Self {
        let mut text = [b':'; TEXT_LEN];
        for (idx, octet) in mac.octets().into_iter().enumerate() {
            let start = idx * 3;
            text[start..start + 2].copy_from_slice(&crate::hex::byte(octet));
        }
        Self(text)
    }
}

impl FormattedMac {
    #[inline]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl fmt::Display for FormattedMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for FormattedMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FormattedMac").field(&self.as_str()).finish()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::string::ToString;

    #[test]
    fn canonical_text_matches_cached_text_and_preserves_wire_order() {
        let mac = MacAddr::new(0x02, 0, 1, 0xab, 0xcd, 0xef);
        assert_eq!(mac.octets(), [2, 0, 1, 0xab, 0xcd, 0xef]);
        assert_eq!("02:00:01:Ab:cD:EF".parse(), Ok(mac));
        assert_eq!(mac.to_string(), "02:00:01:ab:cd:ef");
        assert_eq!(FormattedMac::from(mac).as_str(), "02:00:01:ab:cd:ef");
        for value in 0..=u8::MAX {
            let octets = [value; 6];
            let addr = MacAddr::from(octets);
            assert_eq!(<[u8; 6]>::from(addr), octets);
            assert_eq!(addr.to_string().parse(), Ok(addr));
            assert_eq!(addr.is_multicast(), value & 1 != 0);
            assert_eq!(addr.is_broadcast(), value == 0xff);
        }
    }

    #[test]
    fn only_the_first_octet_controls_the_group_bit() {
        assert!(!MacAddr::ZERO.is_multicast());
        assert!(!MacAddr::new(0x02, 1, 1, 1, 1, 1).is_multicast());
        let group = MacAddr::new(0x33, 0x33, 0, 0, 0, 1);
        assert!(group.is_multicast());
        assert!(!group.is_broadcast());
        assert!(MacAddr::BROADCAST.is_multicast());
        assert!(MacAddr::BROADCAST.is_broadcast());
    }

    #[test]
    fn accepts_only_ascii_hex_digits_and_colons_in_their_rfc_positions() {
        let canonical = *b"02:00:01:ab:cd:ef";
        for index in 0..canonical.len() {
            for ch in 0..=127 {
                let mut input = canonical;
                input[index] = ch;
                let text = core::str::from_utf8(&input).unwrap();
                let valid = if canonical[index] == b':' { ch == b':' } else { b"0123456789abcdefABCDEF".contains(&ch) };
                assert_eq!(text.parse::<MacAddr>().is_ok(), valid, "{text:?}");
            }
        }
    }

    #[test]
    fn rejects_malformed_octets_and_trailing_input() {
        for text in [
            "",
            "00:11:22:33:44",
            "00:11:22:33:44:55:",
            "00:11:22:33:44:55:66",
            "00:11:22:33:44:5",
            "00:11:22:33:44:555",
            "00:11:22:33:44:+5",
            "00:11:22:33:44:gg",
            "00:11:22:33:44:é",
            "00:11:22:33:44:55 ",
            " 00:11:22:33:44:55",
            "00-11-22-33-44-55",
            "001122334455",
            "00::22:33:44:55",
        ] {
            assert_eq!(text.parse::<MacAddr>(), Err(MacAddrParseError), "{text:?}");
        }
    }
}
