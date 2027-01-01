//! `#![no_std]` XXH3-64 (default seed `0` / secret) hashing and registrable-domain (`eTLD+1`) helpers.
//!
//! Single source of truth shared across L1 data plane, policy eviction, LKG checksums,
//! file watching, TLS credential fingerprinting, and Tier C sidecar heuristics.

pub use xxhash_rust::xxh3::{Xxh3Default, xxh3_64};

/// Common two-part public suffixes handled by [`extract_etld1`].
const TWO_PART_SUFFIXES: [&str; 16] = [
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.au", "co.jp", "co.kr",
    "com.br", "com.hk", "com.tw", "com.sg",
];

#[inline]
const fn swar_upper_mask(word: u64) -> u64 {
    // Carry-free bytewise test for `0x41..=0x5a` (`'A'..='Z'`).
    let masked = word & 0x7f7f_7f7f_7f7f_7f7f;
    let ge_a = masked.wrapping_add(0x3f3f_3f3f_3f3f_3f3f);
    let le_z = masked.wrapping_add(0x2525_2525_2525_2525);
    !word & ge_a & !le_z & 0x8080_8080_8080_8080
}

#[inline]
fn has_ascii_upper_swar(bytes: &[u8]) -> bool {
    let (chunks, rem) = bytes.as_chunks::<8>();
    let mut acc = 0u64;
    for chunk in chunks {
        acc |= swar_upper_mask(u64::from_ne_bytes(*chunk));
    }
    acc != 0 || rem.iter().any(u8::is_ascii_uppercase)
}

#[inline]
fn lower_into(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    let (src_chunks, src_rem) = src.as_chunks::<8>();
    let (dst_chunks, dst_rem) = dst.as_chunks_mut::<8>();
    for (out, chunk) in dst_chunks.iter_mut().zip(src_chunks) {
        let word = u64::from_ne_bytes(*chunk);
        *out = (word | (swar_upper_mask(word) >> 2)).to_ne_bytes();
    }
    for (out, &byte) in dst_rem.iter_mut().zip(src_rem) {
        *out = byte.to_ascii_lowercase();
    }
}

#[inline(never)]
fn xxh3_64_ascii_lower_slow(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 256];
    if bytes.len() <= buf.len() {
        let dst = &mut buf[..bytes.len()];
        lower_into(dst, bytes);
        return xxh3_64(dst);
    }
    let mut hasher = Xxh3Default::new();
    let (chunks, rem) = bytes.as_chunks::<256>();
    for chunk in chunks {
        lower_into(&mut buf, chunk);
        hasher.update(&buf);
    }
    if !rem.is_empty() {
        let dst = &mut buf[..rem.len()];
        lower_into(dst, rem);
        hasher.update(dst);
    }
    hasher.digest()
}

/// Computes the 64-bit XXH3 hash (default seed `0`) over ASCII-lowercased `bytes` (e.g., DNS names / SNI).
///
/// Uses a zero-copy 8-byte SWAR scan so already-lowercase inputs hash directly without a stack copy.
/// Trailing dots are hashed verbatim; callers that normalize FQDNs should trim `.` first.
#[inline]
pub fn xxh3_64_ascii_lower(bytes: &[u8]) -> u64 {
    if !has_ascii_upper_swar(bytes) {
        return xxh3_64(bytes);
    }
    xxh3_64_ascii_lower_slow(bytes)
}

/// Returns `true` when `suffix` matches a supported two-part public suffix, ignoring ASCII case.
#[inline]
pub fn is_two_part_suffix(suffix: &str) -> bool {
    TWO_PART_SUFFIXES.iter().any(|candidate| suffix.eq_ignore_ascii_case(candidate))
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
pub fn tunnel_identity(ips: crate::IpAddrPair, proto: crate::IpProto, depth: u8, gre_key: Option<u32>) -> u64 {
    use crate::ip::FlowIpBytes;
    if depth == 0 {
        return 0;
    }
    let ordered = if ips.src() <= ips.dst() { ips } else { ips.reversed() };
    let mut buf = [0u8; 40];
    buf[0..4].copy_from_slice(&[depth, proto.raw(), ips.version().as_u8(), u8::from(gre_key.is_some())]);
    buf[4..20].copy_from_slice(FlowIpBytes::encode(ordered.src()).octets());
    buf[20..36].copy_from_slice(FlowIpBytes::encode(ordered.dst()).octets());
    buf[36..40].copy_from_slice(&gre_key.unwrap_or_default().to_be_bytes());
    xxh3_64(&buf) | 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_ids_preserve_direction_independence_and_gre_key_presence() {
        use crate::{IpAddrPair, IpProto};
        let ips = IpAddrPair::V6("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap());
        assert_eq!(tunnel_identity(ips, IpProto::GRE, 0, None), 0);
        for (gre_key, expected) in [
            (None, 0x2cc7_3f28_1bc8_45f5),
            (Some(0), 0x1d5c_6266_88ae_bd35),
            (Some(0x1234_5678), 0xf5b8_5d25_9756_b9a1),
        ] {
            for pair in [ips, ips.reversed()] {
                assert_eq!(tunnel_identity(pair, IpProto::GRE, 2, gre_key), expected);
            }
        }
    }

    #[test]
    fn xxh3_vectors_and_streaming_update() {
        assert_eq!(xxh3_64(b""), 0x2d06_8005_38d3_94c2);
        assert_eq!(xxh3_64(b"abc"), 0x78af_5f94_892f_3950);

        let payload = [0x5au8; 2048];
        for len in [0, 1, 3, 16, 17, 64, 65, 128, 129, 240, 241, 1024, 1025, payload.len()] {
            let input = &payload[..len];
            let expected = xxh3_64(input);
            for chunk_size in [1, 7, 31, 64, 128, 257] {
                let mut inc = Xxh3Default::new();
                for chunk in input.chunks(chunk_size) {
                    inc.update(chunk);
                }
                assert_eq!(inc.digest(), expected, "len={len} chunk={chunk_size}");
            }
        }

        assert_eq!(xxh3_64_ascii_lower(b"Example.COM"), xxh3_64(b"example.com"));
        assert_ne!(xxh3_64(b"Example.COM"), xxh3_64(b"example.com"));
        let long_upper =
            b"Sub.DOMAIN-0123456789.Example.COM.Internal.Test.Extra-Labels-To-Cross-The-64-Byte-Stack-Buffer";
        let long_lower =
            b"sub.domain-0123456789.example.com.internal.test.extra-labels-to-cross-the-64-byte-stack-buffer";
        assert_eq!(xxh3_64_ascii_lower(long_upper), xxh3_64(long_lower));
        let over_256_upper = [b'A'; 300];
        let over_256_lower = [b'a'; 300];
        assert_eq!(xxh3_64_ascii_lower(&over_256_upper), xxh3_64(&over_256_lower));
        assert_eq!(xxh3_64_ascii_lower(&over_256_lower), xxh3_64(&over_256_lower));
    }

    #[test]
    fn swar_ascii_lower_matches_stdlib_for_all_bytes_and_tail_lengths() {
        for b in 0u8..=255 {
            let word = u64::from_ne_bytes([b; 8]);
            assert_eq!(swar_upper_mask(word) != 0, b.is_ascii_uppercase(), "byte={b:#04x}");
            let mut dst = [0u8; 8];
            lower_into(&mut dst, &[b; 8]);
            assert_eq!(dst, [b.to_ascii_lowercase(); 8], "byte={b:#04x}");
        }
        // Verify non-aligned lengths across the 8B and 256B boundaries, including late uppercase bytes.
        for len in [0usize, 1, 7, 8, 9, 15, 255, 256, 257, 300] {
            let mut input = [b'x'; 300];
            let mut expected = [b'x'; 300];
            if len > 0 {
                input[len - 1] = b'Z';
                expected[len - 1] = b'z';
            }
            assert_eq!(xxh3_64_ascii_lower(&input[..len]), xxh3_64(&expected[..len]), "len={len}");
        }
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
