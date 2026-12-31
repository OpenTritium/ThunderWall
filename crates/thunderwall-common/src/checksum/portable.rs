//! Portable accumulation for short packets and targets without AVX2.

// Even an all-ones batch fits exactly in u32. Narrower lanes let LLVM sum more words per vector.
const MAX_BATCH_WORDS: usize = u32::MAX as usize / u16::MAX as usize;

#[inline]
pub fn sum_portable(bytes: &[u8]) -> u64 {
    let (words, tail) = bytes.as_chunks::<2>();
    let mut total = if words.len() <= MAX_BATCH_WORDS { sum_batch(words) } else { sum_large(words) };
    if let [last] = tail {
        total += u64::from(*last) << u8::BITS;
    }
    total
}

#[inline]
fn sum_batch(words: &[[u8; 2]]) -> u64 {
    u64::from(words.iter().map(|word| u32::from(u16::from_be_bytes(*word))).sum::<u32>())
}

// Keep the extra loop for jumbo payloads out of the inlined packet path.
#[cold]
#[inline(never)]
fn sum_large(words: &[[u8; 2]]) -> u64 {
    words.chunks(MAX_BATCH_WORDS).map(sum_batch).sum()
}
