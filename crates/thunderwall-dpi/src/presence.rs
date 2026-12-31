//! Byte presence maps shared by IP, TCP and QUIC reassembly. Each bit marks
//! one byte. Callers own the backing storage and decide how to handle overlap.

const BITS: usize = u64::BITS as usize;

pub const fn words_for(bytes: usize) -> usize {
    bytes.div_ceil(BITS)
}

#[inline]
pub const fn location(offset: usize) -> (usize, u64) {
    (offset / BITS, 1 << (offset % BITS))
}

/// Extend a fully present prefix from `start` to `end`. No bytes may be present after `start`.
#[inline]
pub fn mark_appended(words: &mut [u64], start: usize, end: usize) {
    words[start / BITS..end / BITS].fill(u64::MAX);
    if !end.is_multiple_of(BITS) {
        words[end / BITS] = (1 << (end % BITS)) - 1;
    }
}

/// Return the first missing byte in `start..end`, or `end` if the range is complete.
#[inline]
pub fn first_gap(words: &[u64], mut start: usize, end: usize) -> usize {
    while start < end {
        let shift = start % BITS;
        let present = (words[start / BITS] >> shift).trailing_ones() as usize;
        let width = (BITS - shift).min(end - start);
        if present < width {
            return start + present;
        }
        start += width;
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_and_scan_match_byte_positions_across_partial_words() {
        const LEN: usize = 2 * BITS + 5;
        let mut words = [0; words_for(LEN)];
        for end in 0..=LEN {
            mark_appended(&mut words, end.saturating_sub(1), end);
            for start in 0..=end {
                assert_eq!(first_gap(&words, start, LEN), end);
                assert_eq!(first_gap(&words, 0, start), start);
            }
        }

        for gap in 0..LEN {
            let (index, bit) = location(gap);
            words[index] &= !bit;
            assert_eq!(first_gap(&words, 0, LEN), gap);
            assert_eq!(first_gap(&words, gap + 1, LEN), LEN);
            words[index] |= bit;
        }
    }
}
