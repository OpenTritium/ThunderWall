//! Sum network-order words with AVX2, leaving carry folding to the caller.

extern crate std;

use super::sum_portable;
use core::{
    arch::x86_64::{
        __m256i, _mm256_add_epi64, _mm256_and_si256, _mm256_loadu_si256, _mm256_sad_epu8, _mm256_set1_epi16,
        _mm256_setzero_si256, _mm256_slli_epi64, _mm256_storeu_si256,
    },
    mem::size_of,
};

const BLOCK_BYTES: usize = size_of::<__m256i>();
// Keep short headers and pseudo-header addresses off the dispatch path.
const MIN_BYTES: usize = 4 * BLOCK_BYTES;

#[inline]
pub fn try_sum(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < MIN_BYTES || !std::is_x86_feature_detected!("avx2") {
        return None;
    }
    let (blocks, tail) = bytes.as_chunks::<BLOCK_BYTES>();
    // SAFETY: Rust's cached feature detection above includes OS support for AVX register state.
    let total = unsafe { sum_blocks(blocks) };
    Some(total + sum_portable(tail))
}

#[target_feature(enable = "avx2")]
fn sum_blocks(blocks: &[[u8; BLOCK_BYTES]]) -> u64 {
    let zero = _mm256_setzero_si256();
    // On little-endian x86 the first byte of each network word occupies the low byte of an i16 lane.
    let first_byte = _mm256_set1_epi16(0x00ff);
    let mut high = zero;
    let mut low = zero;
    for block in blocks {
        // SAFETY: Each block contains exactly 32 readable bytes. Packet starts need no alignment.
        let data = unsafe { _mm256_loadu_si256(block.as_ptr().cast()) };
        let even = _mm256_and_si256(data, first_byte);
        // SAD sums eight absolute byte differences per lane. Comparing data with even cancels
        // the high bytes and leaves just the low bytes. Both accumulators use 64-bit lanes.
        high = _mm256_add_epi64(high, _mm256_sad_epu8(even, zero));
        low = _mm256_add_epi64(low, _mm256_sad_epu8(data, even));
    }
    let weighted = _mm256_add_epi64(_mm256_slli_epi64::<8>(high), low);
    let mut lanes = [0u64; 4];
    // SAFETY: Four u64s provide exactly 32 writable bytes for this unaligned store.
    unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast(), weighted) };
    lanes.into_iter().sum()
}

#[cfg(test)]
mod tests {
    use super::{BLOCK_BYTES, MIN_BYTES, std, sum_portable, try_sum};
    use crate::checksum;

    #[test]
    fn dispatch_matches_portable_for_every_alignment_and_tail() {
        let data: [u8; 1501 + BLOCK_BYTES] = core::array::from_fn(|i| (i * 37 + (i >> 3)) as u8);
        let avx2 = std::is_x86_feature_detected!("avx2");
        for offset in 0..BLOCK_BYTES {
            let lengths = (MIN_BYTES..MIN_BYTES + BLOCK_BYTES).chain([0, 1, 20, 60, MIN_BYTES - 1, 512, 1500, 1501]);
            for len in lengths {
                let bytes = &data[offset..offset + len];
                let expected = sum_portable(bytes);
                assert_eq!(try_sum(bytes), (avx2 && len >= MIN_BYTES).then_some(expected));
                assert_eq!(checksum::sum(bytes), expected, "offset={offset}, len={len}");
            }
        }
    }
}
