//! Disjoint mask types for packet processing, policy evaluation and telemetry.
//! Keep each bit assignment next to its owner. Only raw ABI boundaries use integers.

use core::ops::{BitOr, BitOrAssign};

// The masks have identical set operations, but no conversion between domains.
macro_rules! impl_mask {
    ($name:ident) => {
        impl $name {
            pub const EMPTY: Self = Self(0);

            #[inline]
            pub const fn is_empty(self) -> bool {
                self.0 == 0
            }

            #[inline]
            pub const fn intersects(self, other: Self) -> bool {
                self.0 & other.0 != 0
            }

            #[inline]
            #[must_use]
            pub const fn union(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }

            #[inline]
            pub const fn bits(self) -> u32 {
                self.0
            }
        }

        impl BitOr for $name {
            type Output = Self;

            #[inline]
            fn bitor(self, rhs: Self) -> Self {
                self.union(rhs)
            }
        }

        impl BitOrAssign for $name {
            #[inline]
            fn bitor_assign(&mut self, rhs: Self) {
                *self = self.union(rhs);
            }
        }
    };
}

/// Facts requested or provided during lazy policy evaluation.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FactMask(u32);

impl FactMask {
    pub const L3_L4: Self = Self(1 << 0);
    // Bit 1 is reserved. Fragment handling precedes fact extraction.
    pub const DNS: Self = Self(1 << 2);
    pub const HTTP: Self = Self(1 << 3);
    pub const TLS: Self = Self(1 << 4);
    pub const FET: Self = Self(1 << 5);
    pub const TCP_OVERLAP: Self = Self(1 << 6);
    pub const DPI_TRUNCATED: Self = Self(1 << 7);
    pub const DNS_CACHE_HIT: Self = Self(1 << 8);
    pub const DNS_MISMATCH: Self = Self(1 << 9);
    pub const QUIC: Self = Self(1 << 10);
    pub const SSH: Self = Self(1 << 11);
    pub const WIREGUARD: Self = Self(1 << 12);
    pub const OPENVPN: Self = Self(1 << 13);
    pub const PLUGIN: Self = Self(1 << 14);
    pub const JA4T: Self = Self(1 << 15);
    pub const NDP: Self = Self(1 << 16);
    pub const TUNNEL: Self = Self(1 << 17);
}

impl_mask!(FactMask);

impl FactMask {
    /// Removes attempted facts, preserving only bits present in the original set.
    #[inline]
    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// Protocol anomalies carried by `FlowVerdict.evasion_signals`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvasionSignals(u32);

impl EvasionSignals {
    pub const TCP_OVERLAP: Self = Self(1 << 0);
    pub const DPI_TRUNCATED: Self = Self(1 << 1);
    pub const DNS_MISMATCH: Self = Self(1 << 2);
    pub const NDP_MAC_MISMATCH: Self = Self(1 << 3);
    pub const HTTP_HOST_CONFLICT: Self = Self(1 << 4);
    pub const HTTP_CL_TE_CONFLICT: Self = Self(1 << 5);
    pub const HTTP_INVALID_CTL: Self = Self(1 << 6);
    pub const HTTP_PATH_TRAVERSAL: Self = Self(1 << 7);
    pub const DNS_INVALID_PROTO: Self = Self(1 << 8);
}

impl_mask!(EvasionSignals);

impl EvasionSignals {
    /// Retains unknown bits received from newer telemetry producers.
    #[inline]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }
}

/// Link-local forwarding switches and optional Stage 0 lookups in `GlobalCfg.flags`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConfigFlags(u32);

impl ConfigFlags {
    pub const ALLOW_STP_A: Self = Self(1 << 0);
    pub const ALLOW_LLDP_A: Self = Self(1 << 1);
    pub const ALLOW_STP_B: Self = Self(1 << 2);
    pub const ALLOW_LLDP_B: Self = Self(1 << 3);
    pub const IP_TAG_ACTIVE: Self = Self(1 << 4);
    pub const STAGE0_BYPASS_ACTIVE: Self = Self(1 << 5);
    pub const RATE_LIMIT_ACTIVE: Self = Self(1 << 6);

    /// Changes only the selected switches, preserving all unrelated bits on restart.
    #[inline]
    pub fn set(&mut self, flags: Self, active: bool) {
        if active {
            self.0 |= flags.0;
        } else {
            self.0 &= !flags.0;
        }
    }
}

impl_mask!(ConfigFlags);

/// Slot and bit index for each override map family. Both CIDR tries share one switch.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverrideMap {
    Flow = 0,
    Ipv4 = 1,
    Ipv6 = 2,
    Cidr = 3,
}

impl OverrideMap {
    pub const ALL: [Self; 4] = [Self::Flow, Self::Ipv4, Self::Ipv6, Self::Cidr];

    #[inline]
    pub const fn mask(self) -> OverrideMask {
        OverrideMask(1 << (self as u8))
    }
}

/// Non-empty override map families that XDP must consult before its flow cache.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OverrideMask(u32);

impl_mask!(OverrideMask);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fact_bits_keep_the_reserved_fragment_gap() {
        let fields = [
            FactMask::DNS,
            FactMask::HTTP,
            FactMask::TLS,
            FactMask::FET,
            FactMask::TCP_OVERLAP,
            FactMask::DPI_TRUNCATED,
            FactMask::DNS_CACHE_HIT,
            FactMask::DNS_MISMATCH,
            FactMask::QUIC,
            FactMask::SSH,
            FactMask::WIREGUARD,
            FactMask::OPENVPN,
            FactMask::PLUGIN,
            FactMask::JA4T,
            FactMask::NDP,
            FactMask::TUNNEL,
        ];
        assert_eq!(FactMask::L3_L4.bits(), 1);
        for (index, field) in fields.into_iter().enumerate() {
            assert_eq!(field.bits(), 1 << (index + 2));
        }
        let requested = FactMask::TLS | FactMask::DNS;
        assert_eq!(requested.without(FactMask::DNS), FactMask::TLS);
    }

    #[test]
    fn signal_wire_bits_preserve_unknown_flags() {
        let flags = [
            EvasionSignals::TCP_OVERLAP,
            EvasionSignals::DPI_TRUNCATED,
            EvasionSignals::DNS_MISMATCH,
            EvasionSignals::NDP_MAC_MISMATCH,
            EvasionSignals::HTTP_HOST_CONFLICT,
            EvasionSignals::HTTP_CL_TE_CONFLICT,
            EvasionSignals::HTTP_INVALID_CTL,
            EvasionSignals::HTTP_PATH_TRAVERSAL,
            EvasionSignals::DNS_INVALID_PROTO,
        ];
        for (index, flag) in flags.into_iter().enumerate() {
            assert_eq!(flag.bits(), 1 << index);
        }
        let raw = (1 << 31) | 0x04;
        let received = EvasionSignals::from_bits(raw);
        assert!(received.intersects(EvasionSignals::DNS_MISMATCH));
        assert_eq!(received.bits(), raw);
    }

    #[test]
    fn override_slots_and_config_bits_match_xdp() {
        for (slot, map) in OverrideMap::ALL.into_iter().enumerate() {
            assert_eq!(map as usize, slot);
            assert_eq!(map.mask().bits(), 1 << slot);
        }
        let flags = [
            ConfigFlags::ALLOW_STP_A,
            ConfigFlags::ALLOW_LLDP_A,
            ConfigFlags::ALLOW_STP_B,
            ConfigFlags::ALLOW_LLDP_B,
            ConfigFlags::IP_TAG_ACTIVE,
            ConfigFlags::STAGE0_BYPASS_ACTIVE,
            ConfigFlags::RATE_LIMIT_ACTIVE,
        ];
        for (index, flag) in flags.into_iter().enumerate() {
            assert_eq!(flag.bits(), 1 << index);
        }
        let mut current = ConfigFlags::ALLOW_STP_B | ConfigFlags::IP_TAG_ACTIVE;
        current.set(ConfigFlags::RATE_LIMIT_ACTIVE, true);
        current.set(ConfigFlags::IP_TAG_ACTIVE, false);
        assert_eq!(current.bits(), 0x44);
    }
}
