//! Pure-Rust hashing and public-suffix helpers (zero external dependencies, zero heap allocation).

/// Standard FNV-1a 32-bit offset basis.
const FNV1A_32_OFFSET: u32 = 0x811c_9dc5;
/// Standard FNV-1a 32-bit prime.
const FNV1A_32_PRIME: u32 = 0x0100_0193;
/// Standard FNV-1a 64-bit offset basis.
const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
/// Standard FNV-1a 64-bit prime.
const FNV1A_64_PRIME: u64 = 0x0100_0000_01b3;

/// FIPS 180-4 SHA-256 initial hash values.
const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// FIPS 180-4 SHA-256 round constants.
const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Common two-part public suffixes handled by [`extract_etld1`].
const TWO_PART_SUFFIXES: [&str; 16] = [
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.au", "co.jp", "co.kr", "com.br", "com.hk", "com.tw", "com.sg",
];

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Computes the 32-bit FNV-1a hash of `bytes`.
#[inline]
pub fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash = FNV1A_32_OFFSET;
    for &byte in bytes {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(FNV1A_32_PRIME);
    }
    hash
}

/// Computes the 64-bit FNV-1a hash of `bytes`.
#[inline]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

/// Computes the 64-bit FNV-1a hash over ASCII-lowercased `bytes` (e.g., DNS names / SNI).
///
/// Trailing dots are hashed verbatim; callers that normalize FQDNs should trim `.` first.
#[inline]
pub fn fnv1a_64_ascii_lower(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET;
    for &byte in bytes {
        hash ^= u64::from(byte.to_ascii_lowercase());
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

#[inline]
fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut schedule = [0u32; 64];
    for (idx, word) in schedule[..16].iter_mut().enumerate() {
        let base = idx * 4;
        *word = u32::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
    }
    for idx in 16..64 {
        let w15 = schedule[idx - 15];
        let w2 = schedule[idx - 2];
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        schedule[idx] = schedule[idx - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[idx - 7])
            .wrapping_add(s1);
    }

    let mut reg_a = state[0];
    let mut reg_b = state[1];
    let mut reg_c = state[2];
    let mut reg_d = state[3];
    let mut reg_e = state[4];
    let mut reg_f = state[5];
    let mut reg_g = state[6];
    let mut reg_h = state[7];

    for idx in 0..64 {
        let big_s1 = reg_e.rotate_right(6) ^ reg_e.rotate_right(11) ^ reg_e.rotate_right(25);
        let choice = (reg_e & reg_f) ^ ((!reg_e) & reg_g);
        let temp1 = reg_h
            .wrapping_add(big_s1)
            .wrapping_add(choice)
            .wrapping_add(SHA256_K[idx])
            .wrapping_add(schedule[idx]);
        let big_s0 = reg_a.rotate_right(2) ^ reg_a.rotate_right(13) ^ reg_a.rotate_right(22);
        let majority = (reg_a & reg_b) ^ (reg_a & reg_c) ^ (reg_b & reg_c);
        let temp2 = big_s0.wrapping_add(majority);

        reg_h = reg_g;
        reg_g = reg_f;
        reg_f = reg_e;
        reg_e = reg_d.wrapping_add(temp1);
        reg_d = reg_c;
        reg_c = reg_b;
        reg_b = reg_a;
        reg_a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(reg_a);
    state[1] = state[1].wrapping_add(reg_b);
    state[2] = state[2].wrapping_add(reg_c);
    state[3] = state[3].wrapping_add(reg_d);
    state[4] = state[4].wrapping_add(reg_e);
    state[5] = state[5].wrapping_add(reg_f);
    state[6] = state[6].wrapping_add(reg_g);
    state[7] = state[7].wrapping_add(reg_h);
}

/// Streaming pure-Rust FIPS 180-4 SHA-256 hasher with zero heap allocation.
pub(crate) struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            state: SHA256_INIT,
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                compress_block(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }

        let (chunks, remainder) = data.as_chunks::<64>();
        for chunk in chunks {
            compress_block(&mut self.state, chunk);
        }

        if !remainder.is_empty() {
            self.buf[..remainder.len()].copy_from_slice(remainder);
            self.buf_len = remainder.len();
        }
    }

    pub(crate) fn finalize(mut self) -> [u8; 32] {
        let mut tail = [0u8; 64];
        tail[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        tail[self.buf_len] = 0x80;

        if self.buf_len >= 56 {
            compress_block(&mut self.state, &tail);
            tail = [0u8; 64];
        }

        let bit_len = self.total_len.wrapping_mul(8);
        tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress_block(&mut self.state, &tail);

        let mut digest = [0u8; 32];
        for (idx, word) in self.state.iter().enumerate() {
            let base = idx * 4;
            digest[base..base + 4].copy_from_slice(&word.to_be_bytes());
        }
        digest
    }
}

/// Computes a pure-Rust FIPS 180-4 SHA-256 digest without allocating.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes the first 12 lowercase ASCII hex characters (first 6 bytes) of `sha256(data)`.
pub fn sha256_trunc12_hex(data: &[u8]) -> [u8; 12] {
    let digest = sha256(data);
    let mut out = [0u8; 12];
    for idx in 0..6 {
        let byte = digest[idx];
        out[idx * 2] = HEX_LOWER[usize::from(byte >> 4)];
        out[idx * 2 + 1] = HEX_LOWER[usize::from(byte & 0x0f)];
    }
    out
}

#[inline]
fn is_two_part_suffix(suffix: &str) -> bool {
    TWO_PART_SUFFIXES
        .iter()
        .any(|candidate| suffix.eq_ignore_ascii_case(candidate))
}

/// Extracts the registrable domain (`eTLD+1`) as a subslice of `domain`.
///
/// Trims trailing `.` characters, matches a compact table of common two-part public suffixes
/// case-insensitively, and preserves the original casing of the returned subslice.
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

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX_LOWER[usize::from(b >> 4)] as char);
            out.push(HEX_LOWER[usize::from(b & 0x0f)] as char);
        }
        out
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            core::str::from_utf8(&sha256_trunc12_hex(b"abc")).unwrap(),
            "ba7816bf8f01"
        );
        // 55-byte single-block boundary, 56-byte two-block boundary, 64-byte exact block.
        assert_eq!(
            hex_encode(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let fifty_five = [b'a'; 55];
        let fifty_six = [b'a'; 56];
        let sixty_four = [b'a'; 64];
        assert_eq!(
            hex_encode(&sha256(&fifty_five)),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            hex_encode(&sha256(&fifty_six)),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );
        assert_eq!(
            hex_encode(&sha256(&sixty_four)),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
    }

    #[test]
    fn fnv1a_vectors_and_case_folding() {
        assert_eq!(fnv1a_32(b""), 0x811c_9dc5);
        assert_eq!(fnv1a_32(b"foobar"), 0xbf9c_f968);
        assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a_64(b"foobar"), 0x8594_4171_f739_67e8);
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
