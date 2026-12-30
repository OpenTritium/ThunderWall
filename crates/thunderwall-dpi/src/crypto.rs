//! Pure-Rust, zero-dependency cryptographic primitives strictly for passive QUIC Initial
//! packet decryption (`HMAC-SHA256`, `HKDF`, `AES-128`, and `AES-128-GCM`).
//!
//! No `unsafe` code and no heap allocation.

use core::fmt;

use crate::hash::{Sha256, sha256};

const SHA256_BLOCK_LEN: usize = 64;
const SHA256_DIGEST_LEN: usize = 32;
const GHASH_R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
const SBOX: [u8; 256] = build_sbox();

#[inline]
const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut prod = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            prod ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        i += 1;
    }
    prod
}

#[inline]
const fn gf256_inv(a: u8) -> u8 {
    // a^254 in GF(2^8) (0 maps to 0 per FIPS 197 §5.1.1).
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf256_mul(res, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    res
}

const fn build_sbox() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let inv = gf256_inv(i as u8);
        table[i] = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
        i += 1;
    }
    table
}

/// Computes `HMAC-SHA256(key, data)` per RFC 2104 without heap allocation.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    hmac_sha256_parts(key, &[data])
}

pub(crate) fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_DIGEST_LEN] {
    let mut key_block = [0u8; SHA256_BLOCK_LEN];
    if key.len() > SHA256_BLOCK_LEN {
        let hashed = sha256(key);
        key_block[..SHA256_DIGEST_LEN].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; SHA256_BLOCK_LEN];
    let mut opad = [0u8; SHA256_BLOCK_LEN];
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest = inner.finalize();

    let mut outer = [0u8; SHA256_BLOCK_LEN + SHA256_DIGEST_LEN];
    outer[..SHA256_BLOCK_LEN].copy_from_slice(&opad);
    outer[SHA256_BLOCK_LEN..].copy_from_slice(&inner_digest);
    sha256(&outer)
}

/// Computes `HKDF-Extract(salt, ikm)` using `HMAC-SHA256` per RFC 5869 §2.2.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    if salt.is_empty() {
        hmac_sha256(&[0u8; SHA256_DIGEST_LEN], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// Computes `HKDF-Expand(prk, info, out)` using `HMAC-SHA256` per RFC 5869 §2.3.
///
/// # Panics
///
/// Panics if `out.len() > 255 * 32`.
pub(crate) fn hkdf_expand(prk: &[u8; SHA256_DIGEST_LEN], info: &[u8], out: &mut [u8]) {
    assert!(
        out.len() <= 255 * SHA256_DIGEST_LEN,
        "HKDF-Expand output exceeds 255 hash blocks"
    );
    let mut prev = [0u8; SHA256_DIGEST_LEN];
    let mut prev_len = 0usize;
    let mut counter = 1u8;
    let mut offset = 0usize;

    while offset < out.len() {
        let block = hmac_sha256_parts(prk, &[&prev[..prev_len], info, &[counter]]);
        let take = (out.len() - offset).min(SHA256_DIGEST_LEN);
        out[offset..offset + take].copy_from_slice(&block[..take]);
        prev = block;
        prev_len = SHA256_DIGEST_LEN;
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

/// Computes TLS 1.3 `HKDF-Expand-Label(secret, label, "", out.len())` per RFC 8446 §7.1
/// and RFC 9001 §5.1, prefixing `label` with `"tls13 "` and using an empty context.
///
/// # Panics
///
/// Panics if `6 + label.len() > 255` or `out.len() > 255 * 32`.
pub fn hkdf_expand_label(secret: &[u8; SHA256_DIGEST_LEN], label: &[u8], out: &mut [u8]) {
    const PREFIX: &[u8] = b"tls13 ";
    let full_label_len = PREFIX.len() + label.len();
    assert!(
        u8::try_from(full_label_len).is_ok(),
        "HKDF label exceeds 255 bytes"
    );
    assert!(
        out.len() <= 255 * SHA256_DIGEST_LEN,
        "HKDF-Expand-Label output exceeds 255 hash blocks"
    );

    let mut info = [0u8; 2 + 1 + 255 + 1];
    let out_len_bytes = (out.len() as u16).to_be_bytes();
    info[0] = out_len_bytes[0];
    info[1] = out_len_bytes[1];
    info[2] = full_label_len as u8;
    info[3..3 + PREFIX.len()].copy_from_slice(PREFIX);
    info[3 + PREFIX.len()..3 + full_label_len].copy_from_slice(label);
    info[3 + full_label_len] = 0; // empty context
    hkdf_expand(secret, &info[..4 + full_label_len], out);
}

/// Pure-Rust FIPS 197 AES-128 block cipher (encryption only, zero heap allocation).
#[derive(Clone)]
pub struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl fmt::Debug for Aes128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aes128").finish_non_exhaustive()
    }
}

impl Aes128 {
    /// Expands a 128-bit key into 11 round keys per FIPS 197 §5.2.
    pub const fn new(key: &[u8; 16]) -> Self {
        let mut words = [0u32; 44];
        let mut i = 0usize;
        while i < 4 {
            let base = i * 4;
            words[i] = u32::from_be_bytes([key[base], key[base + 1], key[base + 2], key[base + 3]]);
            i += 1;
        }
        while i < 44 {
            let mut temp = words[i - 1];
            if i.is_multiple_of(4) {
                let rot = temp.rotate_left(8);
                let b = rot.to_be_bytes();
                let sub = u32::from_be_bytes([
                    SBOX[b[0] as usize],
                    SBOX[b[1] as usize],
                    SBOX[b[2] as usize],
                    SBOX[b[3] as usize],
                ]);
                temp = sub ^ ((RCON[i / 4 - 1] as u32) << 24);
            }
            words[i] = words[i - 4] ^ temp;
            i += 1;
        }

        let mut round_keys = [[0u8; 16]; 11];
        let mut r = 0usize;
        while r < 11 {
            let mut c = 0usize;
            while c < 4 {
                let bytes = words[r * 4 + c].to_be_bytes();
                let off = c * 4;
                round_keys[r][off] = bytes[0];
                round_keys[r][off + 1] = bytes[1];
                round_keys[r][off + 2] = bytes[2];
                round_keys[r][off + 3] = bytes[3];
                c += 1;
            }
            r += 1;
        }

        Self { round_keys }
    }

    /// Encrypts a single 16-byte block per FIPS 197 §5.1.
    pub fn encrypt_block(&self, mut state: [u8; 16]) -> [u8; 16] {
        add_round_key(&mut state, &self.round_keys[0]);
        for round_key in &self.round_keys[1..10] {
            sub_bytes(&mut state);
            shift_rows(&mut state);
            mix_columns(&mut state);
            add_round_key(&mut state, round_key);
        }
        sub_bytes(&mut state);
        shift_rows(&mut state);
        add_round_key(&mut state, &self.round_keys[10]);
        state
    }
}

#[inline]
fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for (s, &k) in state.iter_mut().zip(rk.iter()) {
        *s ^= k;
    }
}

#[inline]
fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = SBOX[usize::from(*byte)];
    }
}

#[inline]
fn shift_rows(state: &mut [u8; 16]) {
    let orig = *state;
    // Row 1 shifted left by 1
    state[1] = orig[5];
    state[5] = orig[9];
    state[9] = orig[13];
    state[13] = orig[1];
    // Row 2 shifted left by 2
    state[2] = orig[10];
    state[6] = orig[14];
    state[10] = orig[2];
    state[14] = orig[6];
    // Row 3 shifted left by 3
    state[3] = orig[15];
    state[7] = orig[3];
    state[11] = orig[7];
    state[15] = orig[11];
}

#[inline]
const fn xtime(byte: u8) -> u8 {
    let shifted = byte << 1;
    let mask = 0u8.wrapping_sub(byte >> 7);
    shifted ^ (0x1b & mask)
}

#[inline]
fn mix_columns(state: &mut [u8; 16]) {
    for col in 0..4 {
        let base = col * 4;
        let s0 = state[base];
        let s1 = state[base + 1];
        let s2 = state[base + 2];
        let s3 = state[base + 3];
        let parity = s0 ^ s1 ^ s2 ^ s3;
        state[base] = s0 ^ parity ^ xtime(s0 ^ s1);
        state[base + 1] = s1 ^ parity ^ xtime(s1 ^ s2);
        state[base + 2] = s2 ^ parity ^ xtime(s2 ^ s3);
        state[base + 3] = s3 ^ parity ^ xtime(s3 ^ s0);
    }
}

#[inline]
fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        let bit = (x >> (127 - i)) & 1;
        let mask = 0u128.wrapping_sub(bit);
        z ^= v & mask;
        let lsb = v & 1;
        let r_mask = 0u128.wrapping_sub(lsb);
        v = (v >> 1) ^ (GHASH_R & r_mask);
    }
    z
}

fn ghash_update_padded(acc: &mut u128, subkey: u128, data: &[u8]) {
    let (chunks, remainder) = data.as_chunks::<16>();
    for chunk in chunks {
        *acc ^= u128::from_be_bytes(*chunk);
        *acc = gf128_mul(*acc, subkey);
    }
    if !remainder.is_empty() {
        let mut block = [0u8; 16];
        block[..remainder.len()].copy_from_slice(remainder);
        *acc ^= u128::from_be_bytes(block);
        *acc = gf128_mul(*acc, subkey);
    }
}

fn compute_ghash(subkey: u128, aad: &[u8], ciphertext: &[u8]) -> Option<u128> {
    let aad_bits = (aad.len() as u64).checked_mul(8)?;
    let ct_bits = (ciphertext.len() as u64).checked_mul(8)?;

    let mut acc = 0u128;
    ghash_update_padded(&mut acc, subkey, aad);
    ghash_update_padded(&mut acc, subkey, ciphertext);

    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&aad_bits.to_be_bytes());
    len_block[8..].copy_from_slice(&ct_bits.to_be_bytes());
    acc ^= u128::from_be_bytes(len_block);
    acc = gf128_mul(acc, subkey);
    Some(acc)
}

#[inline]
fn inc32(block: &mut [u8; 16]) {
    let ctr = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
    let next = ctr.wrapping_add(1).to_be_bytes();
    block[12..16].copy_from_slice(&next);
}

fn gctr_in_place(cipher: &Aes128, icb: &[u8; 16], buf: &mut [u8]) {
    let mut counter = *icb;
    let (chunks, remainder) = buf.as_chunks_mut::<16>();
    for chunk in chunks {
        let keystream = cipher.encrypt_block(counter);
        for (byte, &ks) in chunk.iter_mut().zip(keystream.iter()) {
            *byte ^= ks;
        }
        inc32(&mut counter);
    }
    if !remainder.is_empty() {
        let keystream = cipher.encrypt_block(counter);
        for (byte, &ks) in remainder.iter_mut().zip(keystream.iter()) {
            *byte ^= ks;
        }
    }
}

#[inline]
fn constant_time_eq_16(lhs: &[u8; 16], rhs: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[inline]
fn make_j0(nonce: &[u8; 12]) -> [u8; 16] {
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    j0
}

/// Verifies `tag` and decrypts `buf` in place using `AES-128-GCM` (NIST SP 800-38D).
///
/// Returns `true` if authentication succeeded and `buf` now holds plaintext.
/// Returns `false` without modifying `buf` if authentication fails.
pub fn aes128_gcm_decrypt_in_place(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let cipher = Aes128::new(key);
    let subkey = u128::from_be_bytes(cipher.encrypt_block([0u8; 16]));
    let Some(s) = compute_ghash(subkey, aad, buf) else {
        return false;
    };

    let j0 = make_j0(nonce);
    let mut expected_tag = s.to_be_bytes();
    let j0_mask = cipher.encrypt_block(j0);
    for (t, &m) in expected_tag.iter_mut().zip(j0_mask.iter()) {
        *t ^= m;
    }
    if !constant_time_eq_16(&expected_tag, tag) {
        return false;
    }

    let mut ctr = j0;
    inc32(&mut ctr);
    gctr_in_place(&cipher, &ctr, buf);
    true
}

#[cfg(test)]
pub(crate) fn aes128_gcm_encrypt_in_place(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    let cipher = Aes128::new(key);
    let subkey = u128::from_be_bytes(cipher.encrypt_block([0u8; 16]));
    let j0 = make_j0(nonce);
    let mut ctr = j0;
    inc32(&mut ctr);
    gctr_in_place(&cipher, &ctr, buf);

    let s = compute_ghash(subkey, aad, buf).expect("input fits in u64 bit length");
    let mut tag = s.to_be_bytes();
    let j0_mask = cipher.encrypt_block(j0);
    for (t, &m) in tag.iter_mut().zip(j0_mask.iter()) {
        *t ^= m;
    }
    tag
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        let bytes = hex.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for chunk in bytes.as_chunks::<2>().0 {
            let hi = hex_nibble(chunk[0]);
            let lo = hex_nibble(chunk[1]);
            out.push((hi << 4) | lo);
        }
        out
    }

    fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex char: {b}"),
        }
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
        out
    }

    #[test]
    fn fips_197_appendix_b_aes128_vector() {
        let key: [u8; 16] = hex_decode("2b7e151628aed2a6abf7158809cf4f3c")
            .try_into()
            .unwrap();
        let pt: [u8; 16] = hex_decode("3243f6a8885a308d313198a2e0370734")
            .try_into()
            .unwrap();
        let expected = "3925841d02dc09fbdc118597196a0b32";

        let cipher = Aes128::new(&key);
        let ct = cipher.encrypt_block(pt);
        assert_eq!(hex_encode(&ct), expected);
        // Debug representation must not expose round key bytes.
        assert!(!format!("{cipher:?}").contains("43"));
    }

    #[test]
    fn rfc_5869_hkdf_sha256_test_case_1_and_long_hmac_key() {
        let ikm = hex_decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex_decode("000102030405060708090a0b0c");
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9");

        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            hex_encode(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );

        let mut okm = [0u8; 42];
        hkdf_expand(&prk, &info, &mut okm);
        assert_eq!(
            hex_encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        // RFC 2104: keys longer than the 64-byte block size are hashed first.
        let long_key = [0xaau8; 131];
        let hashed_key = sha256(&long_key);
        let msg = [0x55u8; 140];
        assert_eq!(hmac_sha256(&long_key, &msg), hmac_sha256(&hashed_key, &msg));
        // Empty salt equals 32 zero bytes in HKDF-Extract.
        assert_eq!(hkdf_extract(&[], &ikm), hkdf_extract(&[0u8; 32], &ikm));
    }

    #[test]
    fn nist_sp_800_38d_gcm_vectors_and_tamper_rejection() {
        // Test Case 3: empty AAD, 64-byte plaintext.
        let key: [u8; 16] = hex_decode("feffe9928665731c6d6a8f9467308308")
            .try_into()
            .unwrap();
        let nonce: [u8; 12] = hex_decode("cafebabefacedbaddecaf888").try_into().unwrap();
        let pt3 = hex_decode(
            "d9313225f88406e5a55909c5aff5269a\
             86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525\
             b16aedf5aa0de657ba637b391aafd255",
        );
        let ct3 = hex_decode(
            "42831ec2217774244b7221b784d0d49c\
             e3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa05\
             1ba30b396a0aac973d58e091473f5985",
        );
        let tag3: [u8; 16] = hex_decode("4d5c2af327cd64a62cf35abd2ba6fab4")
            .try_into()
            .unwrap();

        let mut buf = ct3.clone();
        assert!(aes128_gcm_decrypt_in_place(
            &key,
            &nonce,
            &[],
            &mut buf,
            &tag3
        ));
        assert_eq!(buf, pt3);

        // Test Case 4: non-aligned 20-byte AAD, non-aligned 60-byte plaintext.
        let aad4 = hex_decode("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let pt4 = hex_decode(
            "d9313225f88406e5a55909c5aff5269a\
             86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525\
             b16aedf5aa0de657ba637b39",
        );
        let ct4 = hex_decode(
            "42831ec2217774244b7221b784d0d49c\
             e3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa05\
             1ba30b396a0aac973d58e091",
        );
        let tag4: [u8; 16] = hex_decode("5bc94fbc3221a5db94fae95ae7121a47")
            .try_into()
            .unwrap();

        let mut enc_buf = pt4.clone();
        let enc_tag = aes128_gcm_encrypt_in_place(&key, &nonce, &aad4, &mut enc_buf);
        assert_eq!(enc_buf, ct4);
        assert_eq!(enc_tag, tag4);

        let mut dec_buf = ct4.clone();
        assert!(aes128_gcm_decrypt_in_place(
            &key,
            &nonce,
            &aad4,
            &mut dec_buf,
            &tag4
        ));
        assert_eq!(dec_buf, pt4);

        // 1-bit flip in tag must fail and leave ciphertext untouched.
        let mut bad_tag = tag4;
        bad_tag[15] ^= 0x01;
        let mut untouched = ct4.clone();
        assert!(!aes128_gcm_decrypt_in_place(
            &key,
            &nonce,
            &aad4,
            &mut untouched,
            &bad_tag
        ));
        assert_eq!(untouched, ct4);

        // 1-bit flip in ciphertext must fail and leave buffer untouched.
        let mut bad_ct = ct4.clone();
        bad_ct[0] ^= 0x01;
        let snapshot = bad_ct.clone();
        assert!(!aes128_gcm_decrypt_in_place(
            &key,
            &nonce,
            &aad4,
            &mut bad_ct,
            &tag4
        ));
        assert_eq!(bad_ct, snapshot);

        // 1-bit flip in AAD must fail and leave buffer untouched.
        let mut bad_aad = aad4;
        bad_aad[0] ^= 0x01;
        let mut aad_check = ct4.clone();
        assert!(!aes128_gcm_decrypt_in_place(
            &key,
            &nonce,
            &bad_aad,
            &mut aad_check,
            &tag4
        ));
        assert_eq!(aad_check, ct4);
    }

    #[test]
    fn gcm_handles_empty_plaintext_and_aad() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 12];
        let mut empty = [];
        let tag = aes128_gcm_encrypt_in_place(&key, &nonce, &[], &mut empty);
        assert!(aes128_gcm_decrypt_in_place(
            &key,
            &nonce,
            &[],
            &mut empty,
            &tag
        ));
        let mut bad_tag = tag;
        bad_tag[0] ^= 0x80;
        assert!(!aes128_gcm_decrypt_in_place(
            &key,
            &nonce,
            &[],
            &mut empty,
            &bad_tag
        ));
    }
}
