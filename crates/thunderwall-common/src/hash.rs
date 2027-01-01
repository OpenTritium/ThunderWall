//! Pure-Rust `#![no_std]` XXH64 (seed `0`) hashing and registrable-domain (`eTLD+1`) helpers.
//!
//! Single source of truth shared across L1 data plane, policy eviction, LKG checksums,
//! file watching, TLS credential fingerprinting, and Tier C sidecar heuristics.

/// Standard XXH64 prime constants (official xxHash specification, seed `0`).
const PRIME64_1: u64 = 0x9e37_79b1_85eb_ca87;
const PRIME64_2: u64 = 0xc2b2_ae3d_27d4_eb4f;
const PRIME64_3: u64 = 0x1656_67b1_9e37_79f9;
const PRIME64_4: u64 = 0x85eb_ca77_c2b2_ae63;
const PRIME64_5: u64 = 0x27d4_eb2f_1656_67c5;

/// Common two-part public suffixes handled by [`extract_etld1`].
const TWO_PART_SUFFIXES: [&str; 16] = [
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.au", "co.jp", "co.kr",
    "com.br", "com.hk", "com.tw", "com.sg",
];

#[inline]
const fn xxh_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(PRIME64_2)).rotate_left(31).wrapping_mul(PRIME64_1)
}

#[inline]
const fn xxh_merge_round(mut acc: u64, val: u64) -> u64 {
    acc ^= xxh_round(0, val);
    acc.wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4)
}

#[inline]
fn consume_stripe(v: &mut [u64; 4], chunk: &[u8; 32]) {
    let (lanes, _) = chunk.as_chunks::<8>();
    v[0] = xxh_round(v[0], u64::from_le_bytes(lanes[0]));
    v[1] = xxh_round(v[1], u64::from_le_bytes(lanes[1]));
    v[2] = xxh_round(v[2], u64::from_le_bytes(lanes[2]));
    v[3] = xxh_round(v[3], u64::from_le_bytes(lanes[3]));
}

#[inline]
const fn merge_accumulators(v: [u64; 4]) -> u64 {
    let h = v[0]
        .rotate_left(1)
        .wrapping_add(v[1].rotate_left(7))
        .wrapping_add(v[2].rotate_left(12))
        .wrapping_add(v[3].rotate_left(18));
    let h = xxh_merge_round(h, v[0]);
    let h = xxh_merge_round(h, v[1]);
    let h = xxh_merge_round(h, v[2]);
    xxh_merge_round(h, v[3])
}

#[inline]
fn finalize_tail(mut h64: u64, tail: &[u8]) -> u64 {
    let (words, mut rem) = tail.as_chunks::<8>();
    for word in words {
        h64 ^= xxh_round(0, u64::from_le_bytes(*word));
        h64 = h64.rotate_left(27).wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4);
    }
    if let Some((&[b0, b1, b2, b3], rest)) = rem.split_first_chunk::<4>() {
        h64 ^= u64::from(u32::from_le_bytes([b0, b1, b2, b3])).wrapping_mul(PRIME64_1);
        h64 = h64.rotate_left(23).wrapping_mul(PRIME64_2).wrapping_add(PRIME64_3);
        rem = rest;
    }
    for &b in rem {
        h64 ^= u64::from(b).wrapping_mul(PRIME64_5);
        h64 = h64.rotate_left(11).wrapping_mul(PRIME64_1);
    }
    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(PRIME64_2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(PRIME64_3);
    h64 ^ (h64 >> 32)
}

/// Incremental 64-bit XXH64 hasher (seed `0`) for streamed inputs such as watched files.
#[derive(Clone, Copy, Debug)]
pub struct Xxh64 {
    total_len: u64,
    v: [u64; 4],
    buf: [u8; 32],
    buf_len: usize,
}

impl Default for Xxh64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Xxh64 {
    pub const fn new() -> Self {
        Self {
            total_len: 0,
            v: [PRIME64_1.wrapping_add(PRIME64_2), PRIME64_2, 0, 0u64.wrapping_sub(PRIME64_1)],
            buf: [0u8; 32],
            buf_len: 0,
        }
    }

    #[inline]
    pub fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        if self.buf_len > 0 {
            let need = 32 - self.buf_len;
            if input.len() < need {
                self.buf[self.buf_len..self.buf_len + input.len()].copy_from_slice(input);
                self.buf_len += input.len();
                return;
            }
            let (head, rest) = input.split_at(need);
            self.buf[self.buf_len..32].copy_from_slice(head);
            consume_stripe(&mut self.v, &self.buf);
            self.buf_len = 0;
            input = rest;
        }
        let (stripes, rem) = input.as_chunks::<32>();
        for stripe in stripes {
            consume_stripe(&mut self.v, stripe);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    #[inline]
    pub fn finish(self) -> u64 {
        let h64 = if self.total_len >= 32 { merge_accumulators(self.v) } else { PRIME64_5 };
        finalize_tail(h64.wrapping_add(self.total_len), &self.buf[..self.buf_len])
    }
}

/// Computes the 64-bit XXH64 hash (seed `0`) of `bytes`.
#[inline]
pub fn xxh64(bytes: &[u8]) -> u64 {
    let (stripes, rem) = bytes.as_chunks::<32>();
    let h64 = if stripes.is_empty() {
        PRIME64_5
    } else {
        let mut v = [PRIME64_1.wrapping_add(PRIME64_2), PRIME64_2, 0, 0u64.wrapping_sub(PRIME64_1)];
        for stripe in stripes {
            consume_stripe(&mut v, stripe);
        }
        merge_accumulators(v)
    };
    finalize_tail(h64.wrapping_add(bytes.len() as u64), rem)
}

/// Computes the 64-bit XXH64 hash (seed `0`) over ASCII-lowercased `bytes` (e.g., DNS names / SNI).
///
/// Trailing dots are hashed verbatim; callers that normalize FQDNs should trim `.` first.
#[inline]
pub fn xxh64_ascii_lower(bytes: &[u8]) -> u64 {
    let (chunks, rem) = bytes.as_chunks::<32>();
    let mut buf = [0u8; 32];
    if chunks.is_empty() {
        for (dst, &src) in buf[..rem.len()].iter_mut().zip(rem) {
            *dst = src.to_ascii_lowercase();
        }
        return xxh64(&buf[..rem.len()]);
    }
    let mut hasher = Xxh64::new();
    for chunk in chunks {
        for (dst, &src) in buf.iter_mut().zip(chunk) {
            *dst = src.to_ascii_lowercase();
        }
        hasher.update(&buf);
    }
    if !rem.is_empty() {
        for (dst, &src) in buf[..rem.len()].iter_mut().zip(rem) {
            *dst = src.to_ascii_lowercase();
        }
        hasher.update(&buf[..rem.len()]);
    }
    hasher.finish()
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
    xxh64(&buf) | 1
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
            (None, 0x1e92_9e93_db0f_4c33),
            (Some(0), 0x1805_c206_97d0_a5bf),
            (Some(0x1234_5678), 0x840a_7097_aaf5_5a53),
        ] {
            for pair in [ips, ips.reversed()] {
                assert_eq!(tunnel_identity(pair, IpProto::GRE, 2, gre_key), expected);
            }
        }
    }

    #[test]
    fn xxh64_vectors_and_streaming_update() {
        assert_eq!(xxh64(b""), 0xef46_db37_51d8_e999);
        assert_eq!(xxh64(b"abc"), 0x44bc_2cf5_ad77_0999);
        assert_eq!(xxh64(b"Nobody inspects the spammish repetition"), 0xfbce_a83c_8a37_8bf1);

        let payload: [u8; 101] = core::array::from_fn(|i| ((i * 37 + 13) & 0xff) as u8);
        for len in [0, 1, 3, 4, 7, 8, 15, 31, 32, 33, 63, 64, 65, payload.len()] {
            let input = &payload[..len];
            let expected = xxh64(input);
            for chunk_size in [1, 3, 7, 16, 31, 32, 33] {
                let mut inc = Xxh64::new();
                for chunk in input.chunks(chunk_size) {
                    inc.update(chunk);
                }
                assert_eq!(inc.finish(), expected, "len={len} chunk={chunk_size}");
            }
        }

        assert_eq!(xxh64_ascii_lower(b"Example.COM"), xxh64(b"example.com"));
        assert_ne!(xxh64(b"Example.COM"), xxh64(b"example.com"));
        let long_upper = b"Sub.DOMAIN-0123456789.Example.COM.Internal.Test";
        let long_lower = b"sub.domain-0123456789.example.com.internal.test";
        assert_eq!(xxh64_ascii_lower(long_upper), xxh64(long_lower));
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
