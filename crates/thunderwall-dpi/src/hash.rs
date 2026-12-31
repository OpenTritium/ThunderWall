//! Digest helpers for application fingerprints.

use crate::sha256::Sha256;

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
    for (pair, byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(digest) {
        *pair = crate::hex::byte(byte);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::hex::encode as hex_encode;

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
}
