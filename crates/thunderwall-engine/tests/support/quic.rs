//! Shared client and server Initial fixtures for the pipeline integration tests.

use thunderwall_dpi::{Aes128, QuicCid, QuicInitialKeys, QuicVersion};

const GHASH_R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
const AEAD_TAG_LEN: usize = 16;
const HP_SAMPLE_LEN: usize = 16;
const HP_SAMPLE_OFFSET: usize = 4;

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

fn inc32(block: &mut [u8; 16]) {
    let ctr = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
    block[12..16].copy_from_slice(&ctr.wrapping_add(1).to_be_bytes());
}

fn aes128_gcm_encrypt_in_place(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    let cipher = Aes128::new(key);
    let subkey = u128::from_be_bytes(cipher.encrypt_block([0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut ctr = j0;
    inc32(&mut ctr);
    let (chunks, remainder) = buf.as_chunks_mut::<16>();
    for chunk in chunks {
        let ks = cipher.encrypt_block(ctr);
        for (b, &k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
        inc32(&mut ctr);
    }
    if !remainder.is_empty() {
        let ks = cipher.encrypt_block(ctr);
        for (b, &k) in remainder.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
    }

    let mut acc = 0u128;
    ghash_update_padded(&mut acc, subkey, aad);
    ghash_update_padded(&mut acc, subkey, buf);
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..].copy_from_slice(&((buf.len() as u64) * 8).to_be_bytes());
    acc ^= u128::from_be_bytes(len_block);
    acc = gf128_mul(acc, subkey);

    let mut tag = acc.to_be_bytes();
    let j0_mask = cipher.encrypt_block(j0);
    for (t, &m) in tag.iter_mut().zip(j0_mask.iter()) {
        *t ^= m;
    }
    tag
}

fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        out.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
    } else if val < (1 << 30) {
        out.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(val | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

pub fn crypto_frame(offset: usize, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x06];
    encode_varint(offset as u64, &mut out);
    encode_varint(data.len() as u64, &mut out);
    out.extend_from_slice(data);
    out
}

/// Builds a padded test Initial with the specified packet number and frames.
///
/// # Panics
/// Panics for an oversized destination CID or an invalid packet-number length.
pub fn seal_initial_packet(
    version: QuicVersion,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    pn_len: usize,
    frames: &[u8],
) -> Vec<u8> {
    let type_bits = match version {
        QuicVersion::V1 => 0u8,
        QuicVersion::V2 => 1u8,
    };
    let keys = QuicInitialKeys::derive(version, QuicCid::parse(dcid).expect("valid dcid"));
    let first = 0xc0 | (type_bits << 4) | ((pn_len as u8) - 1);

    let mut payload = frames.to_vec();
    let mut hdr_prefix = vec![first];
    hdr_prefix.extend_from_slice(&version.as_u32().to_be_bytes());
    hdr_prefix.push(dcid.len() as u8);
    hdr_prefix.extend_from_slice(dcid);
    hdr_prefix.push(scid.len() as u8);
    hdr_prefix.extend_from_slice(scid);
    encode_varint(0, &mut hdr_prefix); // token_len = 0

    let min_pkt = hdr_prefix.len() + 2 + pn_len + payload.len() + AEAD_TAG_LEN;
    if min_pkt < 1200 {
        payload.resize(payload.len() + (1200 - min_pkt), 0x00);
    }
    let length = (pn_len + payload.len() + AEAD_TAG_LEN) as u64;
    hdr_prefix.extend_from_slice(&((length as u16) | 0x4000).to_be_bytes());

    let pn_offset = hdr_prefix.len();
    let pn_be = pn.to_be_bytes();
    hdr_prefix.extend_from_slice(&pn_be[8 - pn_len..]);

    let mut nonce = keys.iv;
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let tag = aes128_gcm_encrypt_in_place(&keys.key, &nonce, &hdr_prefix, &mut payload);
    let mut packet = hdr_prefix;
    packet.extend_from_slice(&payload);
    packet.extend_from_slice(&tag);

    let sample: [u8; HP_SAMPLE_LEN] = packet
        [pn_offset + HP_SAMPLE_OFFSET..pn_offset + HP_SAMPLE_OFFSET + HP_SAMPLE_LEN]
        .try_into()
        .expect("sample len");
    let mask = Aes128::new(&keys.hp).encrypt_block(sample);
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    packet
}
