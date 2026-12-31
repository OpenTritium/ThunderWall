use crate::crypto::{Aes128, aes128_gcm_decrypt_in_place, hkdf_expand_label, hkdf_extract};

use super::{
    AEAD_TAG_LEN, HP_SAMPLE_LEN, HP_SAMPLE_OFFSET, MAX_CID_LEN, MAX_INITIAL_PACKET_BYTES,
    MIN_QUIC_SHORT_HEADER_BYTES, QUIC_V1_INITIAL_SALT, QUIC_V2_INITIAL_SALT, QUIC_VERSION_1,
    QUIC_VERSION_2, QuicInitialKeys, QuicInitialOutcome, QuicLongHeader, QuicPacketKind,
};

const LABEL_CLIENT_IN: &[u8] = b"client in";
const LABEL_V1_KEY: &[u8] = b"quic key";
const LABEL_V1_IV: &[u8] = b"quic iv";
const LABEL_V1_HP: &[u8] = b"quic hp";
const LABEL_V2_KEY: &[u8] = b"quicv2 key";
const LABEL_V2_IV: &[u8] = b"quicv2 iv";
const LABEL_V2_HP: &[u8] = b"quicv2 hp";

impl QuicInitialKeys {
    /// Derives client Initial AEAD key, IV, and header-protection key for QUIC v1 or v2.
    pub fn derive(version: u32, dcid: &[u8]) -> Option<Self> {
        let (salt, key_label, iv_label, hp_label) = match version {
            QUIC_VERSION_1 => (
                &QUIC_V1_INITIAL_SALT,
                LABEL_V1_KEY,
                LABEL_V1_IV,
                LABEL_V1_HP,
            ),
            QUIC_VERSION_2 => (
                &QUIC_V2_INITIAL_SALT,
                LABEL_V2_KEY,
                LABEL_V2_IV,
                LABEL_V2_HP,
            ),
            _ => return None,
        };

        let initial_secret = hkdf_extract(salt, dcid);
        let mut client_secret = [0u8; 32];
        hkdf_expand_label(&initial_secret, LABEL_CLIENT_IN, &mut client_secret);

        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp = [0u8; 16];
        hkdf_expand_label(&client_secret, key_label, &mut key);
        hkdf_expand_label(&client_secret, iv_label, &mut iv);
        hkdf_expand_label(&client_secret, hp_label, &mut hp);
        Some(Self { key, iv, hp })
    }
}

/// Classifies a UDP payload's QUIC header type without decrypting.
///
/// Strictly handles version-dependent long-header packet types:
/// - QUIC v1 (`0x0000_0001`): `0=Initial`, `1=0-RTT`, `2=Handshake`, `3=Retry`
/// - QUIC v2 (`0x6b33_43cf`): `0=Retry`, `1=Initial`, `2=0-RTT`, `3=Handshake`
pub fn classify_quic_packet(packet: &[u8]) -> QuicPacketKind {
    let Some(&first) = packet.first() else {
        return QuicPacketKind::NotQuic;
    };

    if (first & 0x80) == 0 {
        return if (first & 0x40) != 0 {
            QuicPacketKind::ShortOrOther
        } else {
            QuicPacketKind::NotQuic
        };
    }

    if packet.len() < 5 {
        return QuicPacketKind::NotQuic;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    if version == 0 {
        return QuicPacketKind::ShortOrOther;
    }
    if (first & 0x40) == 0 {
        return QuicPacketKind::NotQuic;
    }

    let pkt_type = (first >> 4) & 0x03;
    match version {
        QUIC_VERSION_1 => match pkt_type {
            0 => QuicPacketKind::Initial,
            1 => QuicPacketKind::ZeroRtt,
            2 => QuicPacketKind::Handshake,
            3 => QuicPacketKind::Retry,
            _ => unreachable!("2-bit mask"),
        },
        QUIC_VERSION_2 => match pkt_type {
            0 => QuicPacketKind::Retry,
            1 => QuicPacketKind::Initial,
            2 => QuicPacketKind::ZeroRtt,
            3 => QuicPacketKind::Handshake,
            _ => unreachable!("2-bit mask"),
        },
        _ => QuicPacketKind::ShortOrOther,
    }
}

/// Returns `true` when `packet` matches the QUIC 1-RTT short-header framing (`form=0, fixed=1`)
/// and is long enough to hold a header-protection sample.
#[inline]
pub fn is_quic_short_header(packet: &[u8]) -> bool {
    packet.len() >= MIN_QUIC_SHORT_HEADER_BYTES && (packet[0] & 0xc0) == 0x40
}

/// Parses the unencrypted long-header prefix (`kind`, `version`, `dcid`, `scid`) for QUIC v1/v2
/// `Initial`, `ZeroRtt`, `Handshake`, and `Retry` packets.
pub fn parse_quic_long_header(packet: &[u8]) -> Option<QuicLongHeader<'_>> {
    let kind = classify_quic_packet(packet);
    if !matches!(
        kind,
        QuicPacketKind::Initial
            | QuicPacketKind::ZeroRtt
            | QuicPacketKind::Handshake
            | QuicPacketKind::Retry
    ) {
        return None;
    }
    let version = u32::from_be_bytes([
        *packet.get(1)?,
        *packet.get(2)?,
        *packet.get(3)?,
        *packet.get(4)?,
    ]);
    let dcid_len = usize::from(*packet.get(5)?);
    if dcid_len > MAX_CID_LEN {
        return None;
    }
    let scid_len_off = 6usize.checked_add(dcid_len)?;
    let dcid = packet.get(6..scid_len_off)?;
    let scid_len = usize::from(*packet.get(scid_len_off)?);
    if scid_len > MAX_CID_LEN {
        return None;
    }
    let scid_start = scid_len_off.checked_add(1)?;
    let scid_end = scid_start.checked_add(scid_len)?;
    let scid = packet.get(scid_start..scid_end)?;
    Some(QuicLongHeader {
        kind,
        version,
        dcid,
        scid,
    })
}

/// Decodes a QUIC variable-length integer (RFC 9000 §16), returning `(value, bytes_consumed)`.
pub fn decode_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let &first = bytes.first()?;
    let len = 1usize << (first >> 6);
    if bytes.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &bytes[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

pub(super) struct InitialHeader<'a> {
    pub(super) version: u32,
    pub(super) dcid: &'a [u8],
    pub(super) pn_offset: usize,
    pub(super) packet_end: usize,
}

pub(super) fn parse_initial_header<'s>(
    packet: &[u8],
) -> Result<InitialHeader<'_>, QuicInitialOutcome<'s>> {
    if packet.len() < 7 {
        return Err(QuicInitialOutcome::Truncated);
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let dcid_len = usize::from(packet[5]);
    if dcid_len > MAX_CID_LEN {
        return Err(QuicInitialOutcome::NotQuic);
    }
    let Some(scid_len_off) = 6usize.checked_add(dcid_len) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    if scid_len_off >= packet.len() {
        return Err(QuicInitialOutcome::Truncated);
    }
    let dcid = &packet[6..scid_len_off];

    let scid_len = usize::from(packet[scid_len_off]);
    if scid_len > MAX_CID_LEN {
        return Err(QuicInitialOutcome::NotQuic);
    }
    let Some(token_len_off) = scid_len_off.checked_add(1 + scid_len) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let Some((token_len_u64, tok_varint_len)) = decode_varint(&packet[token_len_off..]) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let Ok(token_len) = usize::try_from(token_len_u64) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let Some(pkt_len_off) = token_len_off
        .checked_add(tok_varint_len)
        .and_then(|off| off.checked_add(token_len))
    else {
        return Err(QuicInitialOutcome::Truncated);
    };
    if pkt_len_off >= packet.len() {
        return Err(QuicInitialOutcome::Truncated);
    }

    let Some((pkt_len_u64, pkt_varint_len)) = decode_varint(&packet[pkt_len_off..]) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let Ok(pkt_len) = usize::try_from(pkt_len_u64) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let Some(pn_offset) = pkt_len_off.checked_add(pkt_varint_len) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    // RFC 9001 §5.4.2: header-protection sample requires pn_offset + 4 + 16 bytes inside packet.
    if pkt_len < HP_SAMPLE_OFFSET + HP_SAMPLE_LEN {
        return Err(QuicInitialOutcome::DecryptFailed);
    }
    let Some(packet_end) = pn_offset.checked_add(pkt_len) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    if packet_end > packet.len() {
        return Err(QuicInitialOutcome::Truncated);
    }

    Ok(InitialHeader {
        version,
        dcid,
        pn_offset,
        packet_end,
    })
}

pub(super) fn decrypt_initial_packet<'a, 'p>(
    packet: &[u8],
    header: &InitialHeader<'_>,
    keys: &QuicInitialKeys,
    pkt_buf: &'p mut [u8; MAX_INITIAL_PACKET_BYTES],
) -> Result<&'p mut [u8], QuicInitialOutcome<'a>> {
    let pkt = &mut pkt_buf[..header.packet_end];
    pkt.copy_from_slice(&packet[..header.packet_end]);

    let sample_start = header.pn_offset + HP_SAMPLE_OFFSET;
    let sample: [u8; HP_SAMPLE_LEN] = pkt[sample_start..sample_start + HP_SAMPLE_LEN]
        .try_into()
        .map_err(|_| QuicInitialOutcome::DecryptFailed)?;
    let mask = Aes128::new(&keys.hp).encrypt_block(sample);

    pkt[0] ^= mask[0] & 0x0f;
    let unprotected_first = pkt[0];
    let pn_len = usize::from(unprotected_first & 0x03) + 1;
    let header_len = header.pn_offset + pn_len;
    if header_len + AEAD_TAG_LEN > header.packet_end {
        return Err(QuicInitialOutcome::DecryptFailed);
    }

    let mut pn_val = 0u64;
    for i in 0..pn_len {
        let unmasked = pkt[header.pn_offset + i] ^ mask[1 + i];
        pkt[header.pn_offset + i] = unmasked;
        pn_val = (pn_val << 8) | u64::from(unmasked);
    }

    let mut nonce = keys.iv;
    let pn_be = pn_val.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let (aad, rest) = pkt.split_at_mut(header_len);
    let ct_len = rest.len() - AEAD_TAG_LEN;
    let (payload_buf, tag_slice) = rest.split_at_mut(ct_len);
    let tag: [u8; AEAD_TAG_LEN] = tag_slice
        .try_into()
        .map_err(|_| QuicInitialOutcome::DecryptFailed)?;

    if !aes128_gcm_decrypt_in_place(&keys.key, &nonce, aad, payload_buf, &tag) {
        return Err(QuicInitialOutcome::DecryptFailed);
    }
    // RFC 9001 §5.4.1: validate reserved bits only after removing packet protection.
    if (unprotected_first & 0x0c) != 0 {
        return Err(QuicInitialOutcome::DecryptFailed);
    }
    Ok(payload_buf)
}
