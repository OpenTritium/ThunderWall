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

/// Mark every byte in `start..end` without disturbing neighboring bits.
#[inline]
pub fn mark_range(words: &mut [u64], start: usize, end: usize) {
    debug_assert!(start <= end);
    if start == end {
        return;
    }
    let first = start / BITS;
    let last = (end - 1) / BITS;
    let head = u64::MAX << (start % BITS);
    let tail = u64::MAX >> ((last + 1) * BITS - end);
    if first == last {
        words[first] |= head & tail;
    } else {
        words[first] |= head;
        words[first + 1..last].fill(u64::MAX);
        words[last] |= tail;
    }
}

/// Extend a fully present prefix from `start` to `end`. No bytes may be present after `start`.
#[inline]
pub fn mark_appended(words: &mut [u64], start: usize, end: usize) {
    words[start / BITS..end / BITS].fill(u64::MAX);
    if !end.is_multiple_of(BITS) {
        words[end / BITS] = (1 << (end % BITS)) - 1;
    }
}

/// Return the first present byte in `start..end`, or `end` if the range is empty.
#[inline]
pub fn first_present(words: &[u64], start: usize, end: usize) -> usize {
    if start >= end {
        return end;
    }
    let first = start / BITS;
    let occupied = words[first] & (u64::MAX << (start % BITS));
    if occupied != 0 {
        return (first * BITS + occupied.trailing_zeros() as usize).min(end);
    }
    let Some(i) = words[first + 1..words_for(end)].iter().position(|&word| word != 0) else {
        return end;
    };
    let index = first + 1 + i;
    (index * BITS + words[index].trailing_zeros() as usize).min(end)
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
    fn range_marks_only_requested_bytes_across_word_boundaries() {
        const LEN: usize = 3 * BITS;
        for start in 0..=LEN {
            let mut expected = [0; words_for(LEN)];
            for end in start..=LEN {
                if end > start {
                    let (index, bit) = location(end - 1);
                    expected[index] |= bit;
                }
                let mut empty = [0; words_for(LEN)];
                mark_range(&mut empty, start, end);
                assert_eq!(empty, expected, "{start}..{end}");

                let mut neighbors = expected.map(|word| !word);
                assert_eq!(first_present(&neighbors, start, end), end);
                mark_range(&mut neighbors, start, end);
                assert_eq!(neighbors, [u64::MAX; words_for(LEN)], "{start}..{end}");
            }
        }
    }

    #[test]
    fn first_present_skips_earlier_bits_and_stops_at_end() {
        const LEN: usize = 3 * BITS;
        for offset in 0..LEN {
            let mut words = [0; words_for(LEN)];
            let (index, bit) = location(offset);
            words[index] = bit;
            for start in 0..=LEN {
                let expected = if start <= offset { offset } else { LEN };
                assert_eq!(first_present(&words, start, LEN), expected);
            }
            assert_eq!(first_present(&words, 0, offset), offset);
        }
    }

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
