//! Pure-Rust `#![no_std]` hashing and registrable-domain (`eTLD+1`) helpers.
//!
//! Single source of truth shared across L1 data plane, policy eviction, LKG checksums,
//! file watching, TLS credential fingerprinting, and Tier C sidecar heuristics.

/// Standard FNV-1a 32-bit offset basis.
pub const FNV1A_32_OFFSET: u32 = 0x811c_9dc5;
/// Standard FNV-1a 32-bit prime.
pub const FNV1A_32_PRIME: u32 = 0x0100_0193;
/// Standard FNV-1a 64-bit offset basis.
pub const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
/// Standard FNV-1a 64-bit prime.
pub const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Common two-part public suffixes handled by [`extract_etld1`].
pub const TWO_PART_SUFFIXES: [&str; 16] = [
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

/// Extends an existing 64-bit FNV-1a hash state with `bytes`.
#[inline]
pub const fn fnv1a_64_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut idx = 0;
    while idx < bytes.len() {
        hash ^= bytes[idx] as u64;
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
        idx += 1;
    }
    hash
}

/// Computes the 64-bit FNV-1a hash of `bytes`.
#[inline]
pub const fn fnv1a_64(bytes: &[u8]) -> u64 {
    fnv1a_64_update(FNV1A_64_OFFSET, bytes)
}

/// Computes the 64-bit FNV-1a hash over ASCII-lowercased `bytes` (e.g., DNS names / SNI).
///
/// Trailing dots are hashed verbatim; callers that normalize FQDNs should trim `.` first.
#[inline]
pub const fn fnv1a_64_ascii_lower(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET;
    let mut idx = 0;
    while idx < bytes.len() {
        hash ^= bytes[idx].to_ascii_lowercase() as u64;
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
        idx += 1;
    }
    hash
}

/// Returns `true` when `suffix` matches one of [`TWO_PART_SUFFIXES`] ASCII case-insensitively.
#[inline]
pub fn is_two_part_suffix(suffix: &str) -> bool {
    TWO_PART_SUFFIXES
        .iter()
        .any(|candidate| suffix.eq_ignore_ascii_case(candidate))
}

/// Extracts the registrable domain (`eTLD+1`) as a subslice of `domain`.
///
/// Trims trailing `.` characters, matches [`TWO_PART_SUFFIXES`] case-insensitively, and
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a_vectors_and_streaming_update() {
        assert_eq!(fnv1a_32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a_32(b"foobar"), 0xbf9c_f968);
        assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a_64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a_64(b"foobar"), 0x8594_4171_f739_67e8);
        let inc = fnv1a_64_update(fnv1a_64_update(FNV1A_64_OFFSET, b"foo"), b"bar");
        assert_eq!(inc, fnv1a_64(b"foobar"));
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
