//! Sum network-order words with SSSE3 and AVX2, selected by slice length.

extern crate std;

use core::{
    arch::x86_64::{
        __m128i, __m256i, _mm_add_epi64, _mm_loadu_si128, _mm_sad_epu8, _mm_setzero_si128, _mm_shuffle_epi8,
        _mm_storeu_si128, _mm256_add_epi64, _mm256_and_si256, _mm256_loadu_si256, _mm256_sad_epu8, _mm256_set_epi64x,
        _mm256_set1_epi16, _mm256_setzero_si256, _mm256_slli_epi64, _mm256_storeu_si256,
    },
    mem::size_of,
};

const SSE_BYTES: usize = size_of::<__m128i>();
const AVX_BYTES: usize = size_of::<__m256i>();
const AVX2_PREFIX_BLOCKS: usize = 4;
const AVX2_MIN: usize = AVX2_PREFIX_BLOCKS * AVX_BYTES;
const MAX_INLINE_BLOCKS: usize = (AVX2_MIN - 1) / SSE_BYTES;

// PSHUFB puts the last n bytes of a vector into two groups for SAD. The first lane sums
// low bytes, the second sums high bytes. A mask byte with its top bit set emits zero.
const SHUFFLE: [[u8; SSE_BYTES]; SSE_BYTES + 1] = {
    let mut masks = [[0x80; SSE_BYTES]; SSE_BYTES + 1];
    let mut n = 1;
    while n <= SSE_BYTES {
        let mut i = 0usize;
        while i < n {
            let lane = if i.is_multiple_of(2) { SSE_BYTES / 2 } else { 0 };
            masks[n][lane + i / 2] = (SSE_BYTES - n + i) as u8;
            i += 1;
        }
        n += 1;
    }
    masks
};

// A 32-byte window starting at n keeps the first, third, ... bytes of an n-byte suffix.
// Starting one byte earlier selects the second, fourth, ... bytes, even for odd lengths.
const TAIL_MASK: [u8; AVX_BYTES * 2] = {
    let mut mask = [0; AVX_BYTES * 2];
    let mut i = AVX_BYTES;
    while i < mask.len() {
        mask[i] = u8::MAX;
        i += 2;
    }
    mask
};

#[inline]
pub fn try_sum(bytes: &[u8]) -> Option<u64> {
    // SSSE3 detection folds to true on the Linux x86-64-v2 baseline.
    if bytes.len() < SSE_BYTES || !std::is_x86_feature_detected!("ssse3") {
        return None;
    }
    if bytes.len() >= AVX2_MIN && std::is_x86_feature_detected!("avx2") {
        // SAFETY: Runtime detection includes OS support for AVX state. Four vectors fit.
        return Some(unsafe { sum_avx2(bytes) });
    }
    // SAFETY: SSSE3 is available and even the shortest input contains a complete vector.
    Some(unsafe { sum_ssse3(bytes) })
}

#[inline]
fn load128(block: &[u8; SSE_BYTES]) -> __m128i {
    // SAFETY: SSE2 is part of x86-64 and the array holds one full unaligned vector.
    unsafe { _mm_loadu_si128(block.as_ptr().cast()) }
}

#[inline]
fn combine(sums: __m128i) -> u64 {
    let mut lanes = [0u64; 2];
    // SAFETY: SSE2 is part of x86-64 and two u64s hold one full vector.
    unsafe { _mm_storeu_si128(lanes.as_mut_ptr().cast(), sums) };
    let [low, high] = lanes;
    (high << 8) + low
}

#[inline]
#[target_feature(enable = "ssse3")]
fn sum_block(block: &[u8; SSE_BYTES], len: usize) -> __m128i {
    let packed = _mm_shuffle_epi8(load128(block), load128(&SHUFFLE[len]));
    _mm_sad_epu8(packed, _mm_setzero_si128())
}

#[inline]
#[target_feature(enable = "ssse3")]
fn sum_ssse3(bytes: &[u8]) -> u64 {
    let (blocks, tail) = bytes.as_chunks::<SSE_BYTES>();
    let mut sums = if bytes.len() >= AVX2_MIN {
        sum_long_ssse3(blocks)
    } else {
        let mut total = _mm_setzero_si128();
        // Bound the loop for LLVM to unroll without specializing individual packet lengths.
        for block in blocks.iter().take(MAX_INLINE_BLOCKS) {
            total = _mm_add_epi64(total, sum_block(block, SSE_BYTES));
        }
        total
    };
    if !tail.is_empty() {
        // Reload the last vector. The shuffle masks bytes already included in full blocks.
        sums = _mm_add_epi64(sums, sum_block(bytes.last_chunk().unwrap(), tail.len()));
    }
    combine(sums)
}

// Keep the long loop for hosts without AVX2 out of the inlined packet parser.
#[inline(never)]
#[target_feature(enable = "ssse3")]
fn sum_long_ssse3(blocks: &[[u8; SSE_BYTES]]) -> __m128i {
    let mut sums = _mm_setzero_si128();
    for block in blocks {
        sums = _mm_add_epi64(sums, sum_block(block, SSE_BYTES));
    }
    sums
}

#[inline]
#[target_feature(enable = "avx2")]
fn load256(bytes: &[u8]) -> __m256i {
    assert!(bytes.len() >= AVX_BYTES);
    // SAFETY: The slice contains a full vector. Packet and mask offsets need no alignment.
    unsafe { _mm256_loadu_si256(bytes.as_ptr().cast()) }
}

#[target_feature(enable = "avx2")]
fn sum_avx2(bytes: &[u8]) -> u64 {
    let (blocks, tail) = bytes.as_chunks::<AVX_BYTES>();
    let zero = _mm256_setzero_si256();
    let (mut high, mut low) = match tail {
        [] => (zero, zero),
        [last] => (_mm256_set_epi64x(0, 0, 0, i64::from(*last)), zero),
        _ => {
            // The last vector ends exactly at the slice boundary. Mask out already counted bytes.
            let last = load256(&bytes[bytes.len() - AVX_BYTES..]);
            let partial = |offset: usize| _mm256_sad_epu8(_mm256_and_si256(last, load256(&TAIL_MASK[offset..])), zero);
            (partial(tail.len()), partial(tail.len() - 1))
        }
    };

    let first_byte = _mm256_set1_epi16(0x00ff);
    let mut add_block = |block: &[u8; AVX_BYTES]| {
        let data = load256(block);
        let even = _mm256_and_si256(data, first_byte);
        // SAD against zero sums the high bytes. Against the masked data it sums the low bytes.
        high = _mm256_add_epi64(high, _mm256_sad_epu8(even, zero));
        low = _mm256_add_epi64(low, _mm256_sad_epu8(data, even));
    };
    // Unroll the four guaranteed vectors before the variable-length loop.
    let (first, rest) = blocks.split_at(AVX2_PREFIX_BLOCKS);
    for block in first {
        add_block(block);
    }
    for block in rest {
        add_block(block);
    }

    let weighted = _mm256_add_epi64(_mm256_slli_epi64::<8>(high), low);
    let mut lanes = [0u64; 4];
    // SAFETY: Four u64s provide exactly 32 writable bytes for this unaligned store.
    unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast(), weighted) };
    lanes.into_iter().sum()
}

#[cfg(test)]
mod tests {
    use super::{AVX_BYTES, AVX2_MIN, SSE_BYTES, std, sum_ssse3, try_sum};
    use crate::checksum::{self, sum_portable};

    #[test]
    fn dispatch_matches_portable_for_every_alignment_and_tail() {
        let data: [u8; 1501 + AVX_BYTES] = core::array::from_fn(|i| (i * 37 + (i >> 3)) as u8);
        let ssse3 = std::is_x86_feature_detected!("ssse3");
        for offset in 0..AVX_BYTES {
            let lengths = (0..AVX2_MIN + 3 * AVX_BYTES).chain([512, 1500, 1501]);
            for len in lengths {
                let bytes = &data[offset..offset + len];
                let expected = sum_portable(bytes);
                let accelerated = ssse3 && len >= SSE_BYTES;
                if accelerated && len >= AVX2_MIN {
                    // SAFETY: Exercise the v2 fallback on AVX2 hosts too.
                    assert_eq!(unsafe { sum_ssse3(bytes) }, expected, "offset={offset}, len={len}");
                }
                assert_eq!(try_sum(bytes), accelerated.then_some(expected), "offset={offset}, len={len}");
                assert_eq!(checksum::sum(bytes), expected, "offset={offset}, len={len}");
            }
        }
    }
}
