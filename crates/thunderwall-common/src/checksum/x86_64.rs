//! Sum network-order words with SSE2 for common headers and AVX2 for long slices.

extern crate std;

use core::{
    arch::x86_64::{
        __m128i, __m256i, _mm_add_epi64, _mm_and_si128, _mm_loadu_si128, _mm_packus_epi16, _mm_sad_epu8,
        _mm_set1_epi16, _mm_setzero_si128, _mm_srli_epi16, _mm_storeu_si128, _mm256_add_epi64, _mm256_and_si256,
        _mm256_loadu_si256, _mm256_sad_epu8, _mm256_set_epi64x, _mm256_set1_epi16, _mm256_setzero_si256,
        _mm256_slli_epi64, _mm256_storeu_si256,
    },
    mem::size_of,
};

const BLOCK_BYTES: usize = size_of::<__m256i>();
// Defer AVX2 detection until there are at least three full vectors.
const MIN_BLOCKS: usize = 3;
const MIN_BYTES: usize = MIN_BLOCKS * BLOCK_BYTES;

// A 32-byte window starting at n keeps the first, third, ... bytes of an n-byte suffix.
// Starting one byte earlier selects the second, fourth, ... bytes, even for odd lengths.
const TAIL_MASK: [u8; BLOCK_BYTES * 2] = {
    let mut mask = [0; BLOCK_BYTES * 2];
    let mut i = BLOCK_BYTES;
    while i < mask.len() {
        mask[i] = u8::MAX;
        i += 2;
    }
    mask
};

#[inline]
pub fn try_sum(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < MIN_BYTES {
        // Specialize by slice length only. The contents need not be a parsed IP or TCP header.
        return try_header::<20>(bytes).or_else(|| try_header::<40>(bytes));
    }
    if !std::is_x86_feature_detected!("avx2") {
        return None;
    }
    // SAFETY: Rust's cached feature detection above includes OS support for AVX register state.
    Some(unsafe { sum_avx2(bytes) })
}

#[inline]
fn try_header<const N: usize>(bytes: &[u8]) -> Option<u64> {
    const WIDTH: usize = size_of::<__m128i>();
    let header: &[u8; N] = bytes.try_into().ok()?;
    let (blocks, tail) = header.as_chunks::<WIDTH>();
    let mut last = [0; WIDTH];
    last[..tail.len()].copy_from_slice(tail);
    let mut lanes = [0u64; 2];
    // SAFETY: SSE2 is part of the x86-64 baseline. Each unaligned load and store spans exactly 16 bytes.
    unsafe {
        let sum = |block: &[u8; WIDTH]| {
            let words = _mm_loadu_si128(block.as_ptr().cast());
            // Pack the low and high bytes of the network-order words into separate halves for SAD.
            let low = _mm_srli_epi16::<8>(words);
            let high = _mm_and_si128(words, _mm_set1_epi16(0xff));
            _mm_sad_epu8(_mm_packus_epi16(low, high), _mm_setzero_si128())
        };
        let mut sums = sum(&last);
        for block in blocks {
            sums = _mm_add_epi64(sums, sum(block));
        }
        _mm_storeu_si128(lanes.as_mut_ptr().cast(), sums);
    }
    let [low, high] = lanes;
    Some((high << 8) + low)
}

#[inline]
#[target_feature(enable = "avx2")]
fn load(bytes: &[u8]) -> __m256i {
    assert!(bytes.len() >= BLOCK_BYTES);
    // SAFETY: The slice contains a full vector. Packet and mask offsets need no alignment.
    unsafe { _mm256_loadu_si256(bytes.as_ptr().cast()) }
}

#[target_feature(enable = "avx2")]
fn sum_avx2(bytes: &[u8]) -> u64 {
    let (blocks, tail) = bytes.as_chunks::<BLOCK_BYTES>();
    let zero = _mm256_setzero_si256();
    let (mut high, mut low) = match tail {
        [] => (zero, zero),
        [last] => (_mm256_set_epi64x(0, 0, 0, i64::from(*last)), zero),
        _ => {
            // The last vector ends exactly at the slice boundary. Mask out already counted bytes.
            let last = load(&bytes[bytes.len() - BLOCK_BYTES..]);
            let partial = |offset: usize| _mm256_sad_epu8(_mm256_and_si256(last, load(&TAIL_MASK[offset..])), zero);
            (partial(tail.len()), partial(tail.len() - 1))
        }
    };

    let first_byte = _mm256_set1_epi16(0x00ff);
    let mut add_block = |block: &[u8; BLOCK_BYTES]| {
        let data = load(block);
        let even = _mm256_and_si256(data, first_byte);
        // SAD against zero sums the high bytes. Against the masked data it sums the low bytes.
        high = _mm256_add_epi64(high, _mm256_sad_epu8(even, zero));
        low = _mm256_add_epi64(low, _mm256_sad_epu8(data, even));
    };
    // Unroll the guaranteed prefix and the optional fourth block before the variable-length loop.
    let (first, rest) = blocks.split_at(MIN_BLOCKS);
    for block in first {
        add_block(block);
    }
    if let Some((block, rest)) = rest.split_first() {
        add_block(block);
        for block in rest {
            add_block(block);
        }
    }

    let weighted = _mm256_add_epi64(_mm256_slli_epi64::<8>(high), low);
    let mut lanes = [0u64; 4];
    // SAFETY: Four u64s provide exactly 32 writable bytes for this unaligned store.
    unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast(), weighted) };
    lanes.into_iter().sum()
}

#[cfg(test)]
mod tests {
    use super::{BLOCK_BYTES, MIN_BYTES, std, try_sum};
    use crate::checksum::{self, sum_portable};

    #[test]
    fn dispatch_matches_portable_for_every_alignment_and_tail() {
        let data: [u8; 1501 + BLOCK_BYTES] = core::array::from_fn(|i| (i * 37 + (i >> 3)) as u8);
        let avx2 = std::is_x86_feature_detected!("avx2");
        for offset in 0..BLOCK_BYTES {
            let lengths = (0..MIN_BYTES + 3 * BLOCK_BYTES).chain([512, 1500, 1501]);
            for len in lengths {
                let bytes = &data[offset..offset + len];
                let expected = sum_portable(bytes);
                let accelerated = matches!(len, 20 | 40) || (avx2 && len >= MIN_BYTES);
                assert_eq!(try_sum(bytes), accelerated.then_some(expected), "offset={offset}, len={len}");
                assert_eq!(checksum::sum(bytes), expected, "offset={offset}, len={len}");
            }
        }
    }
}
