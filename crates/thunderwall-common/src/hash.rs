//! Pure-Rust `#![no_std]` hashing and registrable-domain (`eTLD+1`) helpers.
//!
//! Single source of truth shared across L1 data plane, policy eviction, LKG checksums,
//! file watching, TLS credential fingerprinting, and Tier C sidecar heuristics.

/// Standard FNV-1a 32-bit offset basis.
const FNV1A_32_OFFSET: u32 = 0x811c_9dc5;
/// Standard FNV-1a 32-bit prime.
const FNV1A_32_PRIME: u32 = 0x0100_0193;
/// Standard FNV-1a 64-bit offset basis.
const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
/// Standard FNV-1a 64-bit prime.
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Common two-part public suffixes handled by [`extract_etld1`].
const TWO_PART_SUFFIXES: [&str; 16] = [
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.au", "co.jp", "co.kr", "com.br", "com.hk", "com.tw", "com.sg",
];

/// Computes the 32-bit FNV-1a hash of `bytes`.
#[inline]
pub const fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash = FNV1A_32_OFFSET;
    let mut idx = 0;
    while idx < bytes.len() {
        hash ^= bytes[idx] as u32;
        hash = hash.wrapping_mul(FNV1A_32_PRIME);
        idx += 1;
    }
    hash
}

/// Incremental FNV-1a for non-contiguous input such as files and flow keys.
#[derive(Clone, Copy, Debug)]
pub struct Fnv1a64(u64);

impl Default for Fnv1a64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Fnv1a64 {
    pub const fn new() -> Self {
        Self(FNV1A_64_OFFSET)
    }

    #[inline]
    const fn push(&mut self, byte: u8) {
        self.0 = (self.0 ^ byte as u64).wrapping_mul(FNV1A_64_PRIME);
    }

    #[inline]
    pub const fn update(&mut self, bytes: &[u8]) {
        let mut idx = 0;
        while idx < bytes.len() {
            self.push(bytes[idx]);
            idx += 1;
        }
    }

    #[inline]
    pub const fn finish(self) -> u64 {
        self.0
    }
}

/// Computes the 64-bit FNV-1a hash of `bytes`.
#[inline]
pub const fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = Fnv1a64::new();
    hash.update(bytes);
    hash.finish()
}

/// Computes the 64-bit FNV-1a hash over ASCII-lowercased `bytes` (e.g., DNS names / SNI).
///
/// Trailing dots are hashed verbatim; callers that normalize FQDNs should trim `.` first.
#[inline]
pub const fn fnv1a_64_ascii_lower(bytes: &[u8]) -> u64 {
    let mut hash = Fnv1a64::new();
    let mut idx = 0;
    while idx < bytes.len() {
        hash.push(bytes[idx].to_ascii_lowercase());
        idx += 1;
    }
    hash.finish()
}

/// Returns `true` when `suffix` matches a supported two-part public suffix, ignoring ASCII case.
#[inline]
pub fn is_two_part_suffix(suffix: &str) -> bool {
    TWO_PART_SUFFIXES
        .iter()
        .any(|candidate| suffix.eq_ignore_ascii_case(candidate))
}

/// Extracts the registrable domain (`eTLD+1`) as a subslice of `domain`.
///
/// Trims trailing `.` characters, uses [`is_two_part_suffix`], and
/// preserves the original casing of the returned subslice.
pub fn extract_etld1(domain: &str) -> &str {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() {
        return "";
    }

    let bytes = trimmed.as_bytes();
    let Some(dot1) = bytes.iter().rposition(|&b| b == b'.') else {
        return trimmed;
    };
    let Some(dot2) = bytes[..dot1].iter().rposition(|&b| b == b'.') else {
        return trimmed;
    };

    let last_two = &trimmed[dot2 + 1..];
    if is_two_part_suffix(last_two) {
        if let Some(dot3) = bytes[..dot2].iter().rposition(|&b| b == b'.') {
            return &trimmed[dot3 + 1..];
        }
        return trimmed;
    }

    last_two
}

/// Stable, direction-independent tunnel identity. Zero is reserved for an absent tunnel.
/// Address fields use the same right-padded encoding as the pinned flow key.
pub fn tunnel_identity(
    ips: crate::IpAddrPair,
    proto: crate::IpProto,
    depth: u8,
    gre_key: Option<u32>,
) -> u64 {
    use crate::ip::FlowIpBytes;
    if depth == 0 {
        return 0;
    }
    let ordered = if ips.src() <= ips.dst() {
        ips
    } else {
        ips.reversed()
    };
    let mut hash = Fnv1a64::new();
    hash.update(&[
        depth,
        proto.raw(),
        ips.version().as_u8(),
        u8::from(gre_key.is_some()),
    ]);
    hash.update(FlowIpBytes::encode(ordered.src()).octets());
    hash.update(FlowIpBytes::encode(ordered.dst()).octets());
    hash.update(&gre_key.unwrap_or_default().to_be_bytes());
    hash.finish() | 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_ids_preserve_direction_independence_and_gre_key_presence() {
        use crate::{IpAddrPair, IpProto};
        let ips = IpAddrPair::V6(
            "2001:db8::1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
        );
        assert_eq!(tunnel_identity(ips, IpProto::GRE, 0, None), 0);
        for (gre_key, expected) in [
            (None, 0x4716_c0f7_64d2_4891),
            (Some(0), 0xcaf9_a748_de86_d5ef),
            (Some(0x1234_5678), 0xf212_0fbd_cfdd_c38f),
        ] {
            for pair in [ips, ips.reversed()] {
                assert_eq!(tunnel_identity(pair, IpProto::GRE, 2, gre_key), expected);
            }
        }
    }

    #[test]
    fn fnv1a_vectors_and_streaming_update() {
        assert_eq!(fnv1a_32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a_32(b"foobar"), 0xbf9c_f968);
        assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a_64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a_64(b"foobar"), 0x8594_4171_f739_67e8);
        let mut inc = Fnv1a64::new();
        inc.update(b"foo");
        inc.update(b"bar");
        assert_eq!(inc.finish(), fnv1a_64(b"foobar"));
        assert_eq!(
            fnv1a_64_ascii_lower(b"Example.COM"),
            fnv1a_64(b"example.com")
        );
        assert_ne!(fnv1a_64(b"Example.COM"), fnv1a_64(b"example.com"));
    }

    #[test]
    fn extract_etld1_handles_standard_and_two_part_suffixes() {
        assert_eq!(extract_etld1("sub.evil.com"), "evil.com");
        assert_eq!(extract_etld1("a.b.co.uk"), "b.co.uk");
        assert_eq!(extract_etld1("EXAMPLE.COM."), "EXAMPLE.COM");
        assert_eq!(extract_etld1("x.y.COM.CN."), "y.COM.CN");
        assert_eq!(extract_etld1("a.notco.uk"), "notco.uk");
        assert_eq!(extract_etld1("b.co.uk"), "b.co.uk");
        assert_eq!(extract_etld1("co.uk"), "co.uk");
        assert_eq!(extract_etld1("localhost"), "localhost");
        assert_eq!(extract_etld1(""), "");
        assert_eq!(extract_etld1("."), "");
    }
}
