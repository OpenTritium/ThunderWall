//! Fixed `ICMPv6` Neighbor Discovery headers from [RFC 4861 §4](https://www.rfc-editor.org/rfc/rfc4861#section-4).
//! Consumers receive the option bytes separately and decide how to interpret them.

use core::net::Ipv6Addr;

/// Neighbor Discovery message types supported by the packet and policy parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NdpType {
    /// Router Solicitation.
    Rs = 133,
    /// Router Advertisement.
    Ra = 134,
    /// Neighbor Solicitation.
    Ns = 135,
    /// Neighbor Advertisement.
    Na = 136,
    /// Redirect.
    Redirect = 137,
}

impl NdpType {
    /// Returns `None` for `ICMPv6` messages outside this set.
    #[inline]
    pub fn from_raw(raw: u8) -> Option<Self> {
        [Self::Rs, Self::Ra, Self::Ns, Self::Na, Self::Redirect].into_iter().find(|kind| kind.raw() == raw)
    }

    pub const fn raw(self) -> u8 {
        self as u8
    }

    /// Bytes before the first option, including the `ICMPv6` type, code and checksum.
    pub const fn header_len(self) -> usize {
        match self {
            Self::Rs => 8,
            Self::Ra => 16,
            Self::Ns | Self::Na => 24,
            Self::Redirect => 40,
        }
    }
}

/// Fields extracted from the fixed part of a Neighbor Discovery message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NdpMessage {
    Rs,
    Ra {
        router_lifetime: u16,
        managed: bool,
        other: bool,
    },
    Ns {
        target_ip: Ipv6Addr,
    },
    Na {
        router: bool,
        is_override: bool,
        target_ip: Ipv6Addr,
    },
    Redirect {
        target_ip: Ipv6Addr,
    },
    /// The `ICMPv6` prefix is present but the type-specific header is incomplete.
    Truncated {
        msg_type: NdpType,
    },
}

impl NdpMessage {
    pub const fn msg_type(&self) -> NdpType {
        match *self {
            Self::Rs => NdpType::Rs,
            Self::Ra { .. } => NdpType::Ra,
            Self::Ns { .. } => NdpType::Ns,
            Self::Na { .. } => NdpType::Na,
            Self::Redirect { .. } => NdpType::Redirect,
            Self::Truncated { msg_type } => msg_type,
        }
    }

    /// Target Address in a Neighbor Solicitation, Neighbor Advertisement or Redirect.
    /// In a [Redirect](https://www.rfc-editor.org/rfc/rfc4861.html#section-4.5), this is the next hop
    /// for the separate Destination Address.
    pub const fn target_ip(&self) -> Option<Ipv6Addr> {
        match *self {
            Self::Ns { target_ip } | Self::Na { target_ip, .. } | Self::Redirect { target_ip } => Some(target_ip),
            Self::Rs | Self::Ra { .. } | Self::Truncated { .. } => None,
        }
    }
}

/// The fixed header and its unparsed option tail, borrowing the original `ICMPv6` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NdpHeader<'a> {
    pub code: u8,
    pub msg: NdpMessage,
    pub options: &'a [u8],
}

impl<'a> NdpHeader<'a> {
    /// Recognizes NDP once the four-byte `ICMPv6` prefix is present. A short fixed header
    /// retains its message type and never exposes partial fields as options.
    #[inline]
    pub fn parse(payload: &'a [u8]) -> Option<Self> {
        let &[kind, code, _, _, ..] = payload else { return None };
        let msg_type = NdpType::from_raw(kind)?;
        let Some((header, options)) = payload.split_at_checked(msg_type.header_len()) else {
            return Some(Self { code, msg: NdpMessage::Truncated { msg_type }, options: &[] });
        };
        // All three target-bearing headers include the same 16-byte field at offset 8.
        let target = || {
            let mut octets = [0; 16];
            octets.copy_from_slice(&header[8..24]);
            Ipv6Addr::from(octets)
        };
        let msg = match msg_type {
            NdpType::Rs => NdpMessage::Rs,
            NdpType::Ra => NdpMessage::Ra {
                router_lifetime: u16::from_be_bytes([header[6], header[7]]),
                managed: header[5] & 0x80 != 0,
                other: header[5] & 0x40 != 0,
            },
            NdpType::Ns => NdpMessage::Ns { target_ip: target() },
            NdpType::Na => NdpMessage::Na {
                router: header[4] & 0x80 != 0,
                is_override: header[4] & 0x20 != 0,
                target_ip: target(),
            },
            NdpType::Redirect => NdpMessage::Redirect { target_ip: target() },
        };
        Some(Self { code, msg, options })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_only_supported_icmpv6_types() {
        for raw in 0..=u8::MAX {
            let parsed = NdpType::from_raw(raw);
            assert_eq!(parsed.map(NdpType::raw), (133..=137).contains(&raw).then_some(raw));
            assert_eq!(NdpHeader::parse(&[raw; 40]).map(|h| h.msg.msg_type()), parsed);
        }
    }

    #[test]
    fn options_start_only_after_a_complete_fixed_header() {
        for (kind, raw, len) in [
            (NdpType::Rs, 133, 8),
            (NdpType::Ra, 134, 16),
            (NdpType::Ns, 135, 24),
            (NdpType::Na, 136, 24),
            (NdpType::Redirect, 137, 40),
        ] {
            let mut payload = [0; 48];
            payload[0] = raw;
            payload[1] = 7;
            payload[len..len + 8].copy_from_slice(&[1, 1, 2, 3, 4, 5, 6, 7]);
            for end in 0..4 {
                assert_eq!(NdpHeader::parse(&payload[..end]), None);
            }
            for end in 4..len {
                let short = NdpHeader::parse(&payload[..end]).unwrap();
                assert_eq!(short.msg, NdpMessage::Truncated { msg_type: kind });
                assert_eq!(short.options, []);
            }
            let full = NdpHeader::parse(&payload[..len]).unwrap();
            assert_eq!(full.code, 7);
            assert_eq!(full.msg.msg_type(), kind);
            assert!(!matches!(full.msg, NdpMessage::Truncated { .. }));
            assert_eq!(full.options, []);
            let with_options = NdpHeader::parse(&payload[..len + 8]).unwrap();
            assert_eq!(with_options.msg, full.msg);
            assert_eq!(with_options.options, &payload[len..len + 8]);
        }
    }

    #[test]
    fn redirect_keeps_target_distinct_from_destination() {
        let mut redirect = [0; 40];
        redirect[0] = 137;
        let target = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9);
        redirect[8..24].copy_from_slice(&target.octets());
        redirect[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        assert_eq!(NdpHeader::parse(&redirect).unwrap().msg.target_ip(), Some(target));
    }
}
