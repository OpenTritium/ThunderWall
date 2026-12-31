use crate::crypto::{Aes128, aes128_gcm_decrypt_in_place, hkdf_expand_label, hkdf_extract};
use crate::quic_cid::QUIC_MAX_CID_LEN;

use super::{
    AEAD_TAG_LEN, HP_SAMPLE_LEN, HP_SAMPLE_OFFSET, MAX_INITIAL_PACKET_BYTES,
    MIN_QUIC_SHORT_HEADER_BYTES, QuicCid, QuicInitialKeys, QuicInitialOutcome, QuicLongHeader,
    QuicLongKind, QuicPacketClass, QuicVersion,
};

const LABEL_CLIENT_IN: &[u8] = b"client in";
const LABEL_V1_KEY: &[u8] = b"quic key";
const LABEL_V1_IV: &[u8] = b"quic iv";
const LABEL_V1_HP: &[u8] = b"quic hp";
const LABEL_V2_KEY: &[u8] = b"quicv2 key";
const LABEL_V2_IV: &[u8] = b"quicv2 iv";
const LABEL_V2_HP: &[u8] = b"quicv2 hp";

impl QuicInitialKeys {
    /// Derives client Initial AEAD key, IV, and header-protection key for a supported
    /// [`QuicVersion`] and validated [`QuicCid`].
    pub fn derive(version: QuicVersion, dcid: QuicCid) -> Self {
        let (key_label, iv_label, hp_label) = match version {
            QuicVersion::V1 => (LABEL_V1_KEY, LABEL_V1_IV, LABEL_V1_HP),
            QuicVersion::V2 => (LABEL_V2_KEY, LABEL_V2_IV, LABEL_V2_HP),
        };

        let initial_secret = hkdf_extract(version.initial_salt(), dcid.as_bytes());
        let mut client_secret = [0u8; 32];
        hkdf_expand_label(&initial_secret, LABEL_CLIENT_IN, &mut client_secret);

        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp = [0u8; 16];
        hkdf_expand_label(&client_secret, key_label, &mut key);
        hkdf_expand_label(&client_secret, iv_label, &mut iv);
        hkdf_expand_label(&client_secret, hp_label, &mut hp);
        Self { key, iv, hp }
    }
}

/// Classifies a UDP payload's QUIC header type without decrypting.
///
/// Strictly handles version-dependent long-header packet types:
/// - QUIC v1 (`0x0000_0001`): `0=Initial`, `1=0-RTT`, `2=Handshake`, `3=Retry`
/// - QUIC v2 (`0x6b33_43cf`): `0=Retry`, `1=Initial`, `2=0-RTT`, `3=Handshake`
pub fn classify_quic_packet(packet: &[u8]) -> QuicPacketClass {
    let Some(&first) = packet.first() else {
        return QuicPacketClass::NotQuic;
    };

    if (first & 0x80) == 0 {
        return if (first & 0x40) != 0 {
            QuicPacketClass::ShortOrOther
        } else {
            QuicPacketClass::NotQuic
        };
    }

    if packet.len() < 5 {
        return QuicPacketClass::NotQuic;
    }
    let raw_version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    if raw_version == 0 {
        return QuicPacketClass::ShortOrOther;
    }
    if (first & 0x40) == 0 {
        return QuicPacketClass::NotQuic;
    }

    let Some(version) = QuicVersion::from_raw(raw_version) else {
        return QuicPacketClass::ShortOrOther;
    };
    let pkt_type = (first >> 4) & 0x03;
    let kind = match (version, pkt_type) {
        (QuicVersion::V1, 0) | (QuicVersion::V2, 1) => QuicLongKind::Initial,
        (QuicVersion::V1, 1) | (QuicVersion::V2, 2) => QuicLongKind::ZeroRtt,
        (QuicVersion::V1, 2) | (QuicVersion::V2, 3) => QuicLongKind::Handshake,
        (QuicVersion::V1, 3) | (QuicVersion::V2, 0) => QuicLongKind::Retry,
        _ => unreachable!("2-bit mask"),
    };
    QuicPacketClass::Long { kind, version }
}

/// Returns `true` when `packet` matches the QUIC 1-RTT short-header framing (`form=0, fixed=1`)
/// and is long enough to hold a header-protection sample.
#[inline]
pub fn is_quic_short_header(packet: &[u8]) -> bool {
    packet.len() >= MIN_QUIC_SHORT_HEADER_BYTES && (packet[0] & 0xc0) == 0x40
}

/// Parses the unencrypted long-header prefix (`kind`, `version`, `dcid`, `scid`) for QUIC v1/v2
/// `Initial`, `ZeroRtt`, `Handshake`, and `Retry` packets.
pub fn parse_quic_long_header(packet: &[u8]) -> Option<QuicLongHeader> {
    let QuicPacketClass::Long { kind, version } = classify_quic_packet(packet) else {
        return None;
    };
    let (dcid, rest) = QuicCid::parse_prefixed(packet.get(5..)?)?;
    let (scid, _) = QuicCid::parse_prefixed(rest)?;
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

pub struct InitialHeader {
    pub version: QuicVersion,
    pub dcid: QuicCid,
    pn_offset: usize,
    pub packet_end: usize,
}

pub fn parse_initial_header<'s>(packet: &[u8]) -> Result<InitialHeader, QuicInitialOutcome<'s>> {
    if packet.len() < 7 {
        return Err(QuicInitialOutcome::Truncated);
    }
    let Some(version) = QuicVersion::from_raw(u32::from_be_bytes([
        packet[1], packet[2], packet[3], packet[4],
    ])) else {
        return Err(QuicInitialOutcome::NotQuic);
    };
    let dcid_len = usize::from(packet[5]);
    if dcid_len > QUIC_MAX_CID_LEN {
        return Err(QuicInitialOutcome::NotQuic);
    }
    let Some((dcid, after_dcid)) = QuicCid::parse_prefixed(&packet[5..]) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let Some(&scid_len_u8) = after_dcid.first() else {
        return Err(QuicInitialOutcome::Truncated);
    };
    if usize::from(scid_len_u8) > QUIC_MAX_CID_LEN {
        return Err(QuicInitialOutcome::NotQuic);
    }
    let Some((_src_cid, after_src)) = QuicCid::parse_prefixed(after_dcid) else {
        return Err(QuicInitialOutcome::Truncated);
    };
    let token_len_off = packet.len() - after_src.len();
    let Some((token_len_u64, tok_varint_len)) = decode_varint(after_src) else {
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

pub fn decrypt_initial_packet<'a, 'p>(
    packet: &[u8],
    header: &InitialHeader,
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
