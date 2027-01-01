//! `#![no_std]` XXH3-64 (default seed `0` / secret) hashing helpers.
//!
//! Single source of truth shared across L1 data plane, policy eviction, LKG checksums,
//! file watching, TLS credential fingerprinting, and Tier C sidecar heuristics.

pub use xxhash_rust::xxh3::{Xxh3Default, xxh3_64};

#[inline]
const fn swar_upper_mask(word: u64) -> u64 {
    // Carry-free bytewise test for `0x41..=0x5a` (`'A'..='Z'`).
    let masked = word & 0x7f7f_7f7f_7f7f_7f7f;
    let ge_a = masked.wrapping_add(0x3f3f_3f3f_3f3f_3f3f);
    let le_z = masked.wrapping_add(0x2525_2525_2525_2525);
    !word & ge_a & !le_z & 0x8080_8080_8080_8080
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
    let (chunks, rem) = bytes.as_chunks::<8>();
    let mut upper = 0u64;
    for chunk in chunks {
        upper |= swar_upper_mask(u64::from_ne_bytes(*chunk));
    }
    if upper == 0 && !rem.iter().any(u8::is_ascii_uppercase) {
        return xxh3_64(bytes);
    }
    xxh3_64_ascii_lower_slow(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
