use super::*;
use crate::crypto::{Aes128, aes128_gcm_encrypt_in_place, hkdf_expand_label, hkdf_extract};
use crate::parsers::tls::{
    Ja4Transport, TlsParseStatus, TlsScratch, parse_client_hello_body,
    parse_tls_client_hello_buffered,
};

use crate::hex::encode as hex_encode;

fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let b = ((val as u16) | 0x4000).to_be_bytes();
        out.extend_from_slice(&b);
    } else if val < (1 << 30) {
        let b = ((val as u32) | 0x8000_0000).to_be_bytes();
        out.extend_from_slice(&b);
    } else {
        let b = (val | 0xc000_0000_0000_0000).to_be_bytes();
        out.extend_from_slice(&b);
    }
}

fn ext(ext_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn sni_ext(host: &str) -> Vec<u8> {
    let mut list = vec![0u8];
    list.extend_from_slice(&(host.len() as u16).to_be_bytes());
    list.extend_from_slice(host.as_bytes());
    let mut payload = Vec::new();
    payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
    payload.extend_from_slice(&list);
    ext(0x0000, &payload)
}

fn alpn_ext(protos: &[&str]) -> Vec<u8> {
    let mut list = Vec::new();
    for p in protos {
        list.push(p.len() as u8);
        list.extend_from_slice(p.as_bytes());
    }
    let mut payload = Vec::new();
    payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
    payload.extend_from_slice(&list);
    ext(0x0010, &payload)
}

fn supported_versions_ext(versions: &[u16]) -> Vec<u8> {
    let mut payload = vec![(versions.len() * 2) as u8];
    for &v in versions {
        payload.extend_from_slice(&v.to_be_bytes());
    }
    ext(0x002b, &payload)
}

fn sigalgs_ext(algs: &[u16]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
    for &a in algs {
        payload.extend_from_slice(&a.to_be_bytes());
    }
    ext(0x000d, &payload)
}

fn build_client_hello(host: &str, key_share_len: usize, with_ech: bool) -> Vec<u8> {
    let mut exts = vec![
        sni_ext(host),
        alpn_ext(&["h3"]),
        supported_versions_ext(&[0x0304]),
        sigalgs_ext(&[0x0403, 0x0804]),
    ];
    if with_ech {
        exts.push(ext(0xfe0d, &[0x00, 0x01, 0x02, 0x03]));
    }
    if key_share_len > 0 {
        exts.push(ext(0x0033, &vec![0xab; key_share_len]));
    }

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x55u8; 32]);
    body.push(0); // session_id_len
    let ciphers = [0x1301u16, 0x1302, 0x1303];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // null compression
    let mut ext_buf = Vec::new();
    for e in exts {
        ext_buf.extend_from_slice(&e);
    }
    body.extend_from_slice(&(ext_buf.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext_buf);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn crypto_frame(offset: usize, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x06];
    encode_varint(offset as u64, &mut out);
    encode_varint(data.len() as u64, &mut out);
    out.extend_from_slice(data);
    out
}

#[allow(clippy::too_many_arguments)]
fn seal_initial_packet(
    version: QuicVersion,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn: u64,
    pn_len: usize,
    frames: &[u8],
    pad_to_1200: bool,
) -> Vec<u8> {
    let type_bits = match version {
        QuicVersion::V1 => 0u8,
        QuicVersion::V2 => 1u8,
    };
    let dcid_cid = QuicCid::parse(dcid).expect("valid DCID");
    let keys = QuicInitialKeys::derive(version, dcid_cid);
    let first = 0xc0 | (type_bits << 4) | ((pn_len as u8) - 1);

    let mut payload = frames.to_vec();
    let mut hdr_prefix = vec![first];
    hdr_prefix.extend_from_slice(&version.as_u32().to_be_bytes());
    hdr_prefix.push(dcid.len() as u8);
    hdr_prefix.extend_from_slice(dcid);
    hdr_prefix.push(scid.len() as u8);
    hdr_prefix.extend_from_slice(scid);
    encode_varint(token.len() as u64, &mut hdr_prefix);
    hdr_prefix.extend_from_slice(token);

    if pad_to_1200 {
        let min_pkt = hdr_prefix.len() + 2 + pn_len + payload.len() + AEAD_TAG_LEN;
        if min_pkt < 1200 {
            payload.resize(payload.len() + (1200 - min_pkt), 0x00);
        }
    }
    // Ensure sample (4 + 16 = 20 bytes from pn_offset) exists even for tiny packets.
    if pn_len + payload.len() + AEAD_TAG_LEN < HP_SAMPLE_OFFSET + HP_SAMPLE_LEN {
        let need = HP_SAMPLE_OFFSET + HP_SAMPLE_LEN - (pn_len + payload.len() + AEAD_TAG_LEN);
        payload.resize(payload.len() + need, 0x00);
    }

    let length = (pn_len + payload.len() + AEAD_TAG_LEN) as u64;
    // Encode length as 2-byte varint matching QUIC initial convention when small.
    if pad_to_1200 && length < (1 << 14) {
        hdr_prefix.extend_from_slice(&((length as u16) | 0x4000).to_be_bytes());
    } else {
        encode_varint(length, &mut hdr_prefix);
    }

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
        .unwrap();
    let mask = Aes128::new(&keys.hp).encrypt_block(sample);
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    packet
}

#[test]
fn rfc_9001_and_rfc_9369_appendix_a1_key_derivation() {
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let dcid_cid = QuicCid::parse(&dcid).unwrap();

    let initial_v1 = hkdf_extract(&QUIC_V1_INITIAL_SALT, &dcid);
    assert_eq!(
        hex_encode(&initial_v1),
        "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
    );
    let mut client_v1 = [0u8; 32];
    hkdf_expand_label(&initial_v1, b"client in", &mut client_v1);
    assert_eq!(
        hex_encode(&client_v1),
        "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
    );
    let keys_v1 = QuicInitialKeys::derive(QuicVersion::V1, dcid_cid);
    assert_eq!(hex_encode(&keys_v1.key), "1f369613dd76d5467730efcbe3b1a22d");
    assert_eq!(hex_encode(&keys_v1.iv), "fa044b2f42a3fd3b46fb255c");
    assert_eq!(hex_encode(&keys_v1.hp), "9f50449e04a0e810283a1e9933adedd2");

    let initial_v2 = hkdf_extract(&QUIC_V2_INITIAL_SALT, &dcid);
    assert_eq!(
        hex_encode(&initial_v2),
        "2062e8b3cd8d52092614b8071d0aa1fb7c2e3ac193f78b280e72d8f5751f6aba"
    );
    let mut client_v2 = [0u8; 32];
    hkdf_expand_label(&initial_v2, b"client in", &mut client_v2);
    assert_eq!(
        hex_encode(&client_v2),
        "14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b"
    );
    let keys_v2 = QuicInitialKeys::derive(QuicVersion::V2, dcid_cid);
    assert_eq!(hex_encode(&keys_v2.key), "8b1a0bc121284290a29e0971b5cd045d");
    assert_eq!(hex_encode(&keys_v2.iv), "91f73e2351d8fa91660e909f");
    assert_eq!(hex_encode(&keys_v2.hp), "45b95e15235d6f45a6b19cbcb0294ba9");
    assert_eq!(QuicVersion::from_raw(1), Some(QuicVersion::V1));
    assert_eq!(QuicVersion::from_raw(0x6b33_43cf), Some(QuicVersion::V2));
    assert_eq!(QuicVersion::from_raw(0xdead_beef), None);
}

#[test]
fn classifies_v1_and_v2_long_headers_and_zero_rtt() {
    for (pkt_type, expected_v1, expected_v2) in [
        (0u8, QuicLongKind::Initial, QuicLongKind::Retry),
        (1u8, QuicLongKind::ZeroRtt, QuicLongKind::Initial),
        (2u8, QuicLongKind::Handshake, QuicLongKind::ZeroRtt),
        (3u8, QuicLongKind::Retry, QuicLongKind::Handshake),
    ] {
        let mut p1 = vec![0xc0 | (pkt_type << 4)];
        p1.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
        assert_eq!(
            classify_quic_packet(&p1),
            QuicPacketClass::Long {
                kind: expected_v1,
                version: QuicVersion::V1,
            }
        );

        let mut p2 = vec![0xc0 | (pkt_type << 4)];
        p2.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
        assert_eq!(
            classify_quic_packet(&p2),
            QuicPacketClass::Long {
                kind: expected_v2,
                version: QuicVersion::V2,
            }
        );
    }

    // Verify process_initial surfaces ZeroRtt for both v1 (type=1) and v2 (type=2).
    let mut reasm = QuicCryptoReasm::new();
    let mut scratch = TlsScratch::new();
    let v1_0rtt = [0xd0, 0x00, 0x00, 0x00, 0x01, 0x00];
    let v2_0rtt = [0xe0, 0x6b, 0x33, 0x43, 0xcf, 0x00];
    assert_eq!(
        reasm.process_initial(&v1_0rtt, &mut scratch),
        QuicInitialOutcome::ZeroRtt
    );
    assert_eq!(
        reasm.process_initial(&v2_0rtt, &mut scratch),
        QuicInitialOutcome::ZeroRtt
    );

    assert_eq!(classify_quic_packet(&[]), QuicPacketClass::NotQuic);
    assert_eq!(
        classify_quic_packet(&[0x00, 0x01]),
        QuicPacketClass::NotQuic
    );
    assert_eq!(classify_quic_packet(&[0x40]), QuicPacketClass::ShortOrOther);
    assert_eq!(
        classify_quic_packet(&[0x80, 0x00, 0x00, 0x00, 0x00]),
        QuicPacketClass::ShortOrOther
    );
    assert_eq!(
        classify_quic_packet(&[0xc0, 0xde, 0xad, 0xbe, 0xef]),
        QuicPacketClass::ShortOrOther
    );
}

#[test]
fn decodes_varints_across_all_widths_and_rejects_truncated() {
    assert_eq!(decode_varint(&[0x25]), Some((37, 1)));
    assert_eq!(decode_varint(&[0x7b, 0xbd]), Some((15_293, 2)));
    assert_eq!(
        decode_varint(&[0x9d, 0x7f, 0x3e, 0x7d]),
        Some((494_878_333, 4))
    );
    assert_eq!(
        decode_varint(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]),
        Some((151_288_809_941_952_652, 8))
    );
    assert_eq!(decode_varint(&[]), None);
    assert_eq!(decode_varint(&[0x40]), None);
    assert_eq!(decode_varint(&[0x80, 0x00, 0x00]), None);
    assert_eq!(decode_varint(&[0xc0, 0x00, 0x00, 0x00]), None);
}

#[test]
fn decrypts_v1_rfc9001_dcid_and_v2_initial_packets_with_all_pn_lengths() {
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let hs = build_client_hello("www.example.co.uk", 0, false);

    // Compute reference TLS JA4 so we assert exact 't' -> 'q' conversion.
    let mut tls_rec = vec![0x16, 0x03, 0x01];
    tls_rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    tls_rec.extend_from_slice(&hs);
    let mut tls_scratch = TlsScratch::default();
    let TlsParseStatus::Complete(tls_facts) =
        parse_tls_client_hello_buffered(&tls_rec, &mut tls_scratch)
    else {
        panic!("expected Complete TLS");
    };
    let mut expected_ja4 = *tls_facts.ja4.as_bytes();
    expected_ja4[0] = b'q';

    // Direct handshake-body parse with Quic transport matches without a record wrapper.
    let TlsParseStatus::Complete(direct_facts) =
        parse_client_hello_body(&hs, Ja4Transport::Quic, &mut tls_scratch)
    else {
        panic!("expected Complete direct body parse");
    };
    assert_eq!(direct_facts.ja4.as_bytes(), &expected_ja4);
    assert_eq!(direct_facts.sni, Some("www.example.co.uk"));
    assert_eq!(direct_facts.alpn, Some("h3"));

    // Include PADDING, PING, ACK (0x02), ECN-ACK (0x03), and CRYPTO (0x06).
    let mut frames = vec![0x00, 0x01, 0x02, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00];
    frames.extend_from_slice(&[0x03, 0x02, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03]);
    frames.extend_from_slice(&crypto_frame(0, &hs));

    for (version, pn_len, pn) in [
        (QuicVersion::V1, 4, 2u64),
        (QuicVersion::V1, 1, 0u64),
        (QuicVersion::V1, 2, 1u64),
        (QuicVersion::V1, 3, 5u64),
        (QuicVersion::V2, 2, 7u64),
    ] {
        let pkt = seal_initial_packet(version, &dcid, &[], &[], pn, pn_len, &frames, true);
        assert_eq!(pkt.len(), 1200);
        let mut reasm = QuicCryptoReasm::new();
        let mut scratch = TlsScratch::new();
        let QuicInitialOutcome::Complete(facts) = reasm.process_initial(&pkt, &mut scratch) else {
            panic!("expected Complete for version={version:?}, pn_len={pn_len}");
        };
        assert_eq!(facts.version, version);
        assert_eq!(facts.tls_version, 0x0304);
        assert_eq!(facts.sni, Some("www.example.co.uk"));
        assert_eq!(facts.etld1, Some("example.co.uk"));
        assert!(facts.has_sni);
        assert!(!facts.has_ech);
        assert_eq!(facts.alpn, Some("h3"));
        assert_eq!(facts.ja4.as_bytes(), &expected_ja4);
        assert!(facts.ja4.as_str().starts_with("q13d0304h3_"));
    }

    // Tampering a ciphertext byte yields DecryptFailed.
    let mut bad = seal_initial_packet(QuicVersion::V1, &dcid, &[], &[], 2, 4, &frames, true);
    bad[800] ^= 0x01;
    let mut reasm = QuicCryptoReasm::new();
    let mut scratch = TlsScratch::new();
    assert_eq!(
        reasm.process_initial(&bad, &mut scratch),
        QuicInitialOutcome::DecryptFailed
    );
}

#[test]
fn reassembles_oversized_pq_client_hello_across_two_initial_packets_out_of_order() {
    let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];
    let hs = build_client_hello("pq.example.com", 1800, true);
    assert!(hs.len() > 1800);

    let split = 980usize;
    let pkt1 = seal_initial_packet(
        QuicVersion::V1,
        &dcid,
        &[1, 2, 3, 4],
        &[],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
        true,
    );
    let pkt2 = seal_initial_packet(
        QuicVersion::V1,
        &dcid,
        &[1, 2, 3, 4],
        &[],
        1,
        2,
        &crypto_frame(split, &hs[split..]),
        true,
    );

    let mut reasm = QuicCryptoReasm::new();
    let mut scratch = TlsScratch::new();

    // Out-of-order: second fragment arrives first -> NeedMore.
    assert_eq!(
        reasm.process_initial(&pkt2, &mut scratch),
        QuicInitialOutcome::NeedMore
    );
    assert_eq!(reasm.contiguous_len(), 0);

    // First fragment arrives second -> Complete with exact facts and q13d JA4.
    let QuicInitialOutcome::Complete(facts) = reasm.process_initial(&pkt1, &mut scratch) else {
        panic!("expected Complete after receiving both out-of-order PQ Initial packets");
    };
    assert_eq!(facts.sni, Some("pq.example.com"));
    assert_eq!(facts.etld1, Some("example.com"));
    assert_eq!(facts.alpn, Some("h3"));
    assert!(facts.has_ech);
    assert!(facts.ja4.as_str().starts_with("q13d0306h3_"));
    assert_eq!(reasm.packet_count(), 2);
    let first_ja4 = facts.ja4;

    // Coalesced datagram carrying both fragments in one UDP payload also succeeds.
    let mut coalesced = pkt1;
    coalesced.extend_from_slice(&pkt2);
    reasm.reset();
    let QuicInitialOutcome::Complete(cfacts) = reasm.process_initial(&coalesced, &mut scratch)
    else {
        panic!("expected Complete for coalesced Initial packets");
    };
    assert_eq!(cfacts.ja4, first_ja4);
}

#[test]
fn detects_conflicting_crypto_overlap_and_allows_identical_retransmit() {
    let mut reasm = QuicCryptoReasm::new();
    assert_eq!(reasm.push_crypto(0, b"hello world"), Ok(11));
    // Identical overlapping retransmission is allowed.
    assert_eq!(reasm.push_crypto(6, b"world!"), Ok(12));
    // Conflicting byte at offset 10 triggers OverlapDetected and latches.
    assert_eq!(
        reasm.push_crypto(8, b"rlX!"),
        Err(QuicError::OverlapDetected)
    );
    assert!(reasm.has_overlap());
    assert_eq!(
        reasm.push_crypto(20, b"more"),
        Err(QuicError::OverlapDetected)
    );

    // End-to-end encrypted conflicting overlap across two Initial packets.
    let dcid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let hs = build_client_hello("evil.example.com", 0, false);
    let mut tampered_hs = hs.clone();
    tampered_hs[20] ^= 0xff;
    let pkt1 = seal_initial_packet(
        QuicVersion::V1,
        &dcid,
        &[],
        &[],
        0,
        2,
        &crypto_frame(0, &hs[..100]),
        true,
    );
    let pkt2 = seal_initial_packet(
        QuicVersion::V1,
        &dcid,
        &[],
        &[],
        1,
        2,
        &crypto_frame(10, &tampered_hs[10..100]),
        true,
    );
    reasm.reset();
    let mut scratch = TlsScratch::new();
    assert_eq!(
        reasm.process_initial(&pkt1, &mut scratch),
        QuicInitialOutcome::NeedMore
    );
    assert_eq!(
        reasm.process_initial(&pkt2, &mut scratch),
        QuicInitialOutcome::OverlapDetected
    );
}

#[test]
fn enforces_packet_and_buffer_limits_and_rejects_malformed_frames() {
    let mut reasm = QuicCryptoReasm::new();
    assert_eq!(
        reasm.push_crypto(QuicCryptoReasm::MAX_BYTES - 2, b"abcd"),
        Err(QuicError::Truncated)
    );
    assert!(reasm.is_truncated());

    // 5th Initial packet must return Truncated.
    let dcid = [0x10; 8];
    let pkt = seal_initial_packet(QuicVersion::V1, &dcid, &[], &[], 0, 1, &[0x01], true);
    reasm.reset();
    let mut scratch = TlsScratch::new();
    for _ in 0..QuicCryptoReasm::MAX_PACKETS {
        assert_eq!(
            reasm.process_initial(&pkt, &mut scratch),
            QuicInitialOutcome::NeedMore
        );
    }
    assert_eq!(
        reasm.process_initial(&pkt, &mut scratch),
        QuicInitialOutcome::Truncated
    );

    // Malformed ACK with absurd range count must fail cleanly without looping.
    let mut bad_ack = vec![0x02, 0x00, 0x00];
    encode_varint(100_000, &mut bad_ack);
    bad_ack.push(0x00);
    let bad_ack_pkt = seal_initial_packet(QuicVersion::V1, &dcid, &[], &[], 0, 1, &bad_ack, true);
    reasm.reset();
    assert_eq!(
        reasm.process_initial(&bad_ack_pkt, &mut scratch),
        QuicInitialOutcome::DecryptFailed
    );

    // Malformed CRYPTO frame claiming 2048 bytes beyond the 1200B padded payload.
    let bad_crypto = [0x06, 0x00, 0x48, 0x00];
    let bad_crypto_pkt =
        seal_initial_packet(QuicVersion::V1, &dcid, &[], &[], 0, 1, &bad_crypto, true);
    reasm.reset();
    assert_eq!(
        reasm.process_initial(&bad_crypto_pkt, &mut scratch),
        QuicInitialOutcome::DecryptFailed
    );

    // Unknown frame type inside Initial payload must be rejected cleanly.
    let bad_frame_pkt = seal_initial_packet(QuicVersion::V1, &dcid, &[], &[], 0, 1, &[0x1e], true);
    reasm.reset();
    assert_eq!(
        reasm.process_initial(&bad_frame_pkt, &mut scratch),
        QuicInitialOutcome::DecryptFailed
    );

    // Non-empty Retry token is properly accounted for in header parsing and AAD.
    let hs = build_client_hello("retry.example.com", 0, false);
    let token = [0x7eu8; 32];
    let retry_pkt = seal_initial_packet(
        QuicVersion::V1,
        &dcid,
        &[0x01, 0x02],
        &token,
        3,
        2,
        &crypto_frame(0, &hs),
        true,
    );
    reasm.reset();
    let QuicInitialOutcome::Complete(rfacts) = reasm.process_initial(&retry_pkt, &mut scratch)
    else {
        panic!("expected Complete for Initial packet carrying Retry token");
    };
    assert_eq!(rfacts.sni, Some("retry.example.com"));
    assert_eq!(rfacts.etld1, Some("example.com"));
}

#[test]
fn short_header_and_long_header_prefix_validation() {
    assert_eq!(TrackedQuicCid::NUM_LEN_BUCKETS, 17);
    assert_eq!(QuicCid::EMPTY.len(), 0);
    assert!(QuicCid::EMPTY.is_empty());
    assert!(QuicCid::parse(&[0; 21]).is_none());
    assert!(
        QuicCid::parse(&[1, 2, 3])
            .unwrap()
            .try_into_tracked()
            .is_none()
    );
    let tracked = TrackedQuicCid::parse(&[1, 2, 3, 4]).unwrap();
    assert_eq!(tracked.len(), 4);
    assert!(!tracked.is_empty());
    assert_eq!(tracked.len_bucket(), 0);
    let tracked_max = TrackedQuicCid::parse(&[9; 20]).unwrap();
    assert_eq!(
        tracked_max.len_bucket(),
        TrackedQuicCid::NUM_LEN_BUCKETS - 1
    );

    // Short header requires form=0, fixed=1 (0x40..=0x7f) and >= 21 bytes.
    let mut short_ok = vec![0x40u8; MIN_QUIC_SHORT_HEADER_BYTES];
    short_ok[0] = 0x5f;
    assert!(is_quic_short_header(&short_ok));
    assert!(!is_quic_short_header(
        &short_ok[..MIN_QUIC_SHORT_HEADER_BYTES - 1]
    ));

    let mut bad_fixed = vec![0x00u8; MIN_QUIC_SHORT_HEADER_BYTES];
    assert!(!is_quic_short_header(&bad_fixed));
    bad_fixed[0] = 0xc0; // long header form=1
    assert!(!is_quic_short_header(&bad_fixed));

    // Long header v1 Initial with DCID and SCID.
    let mut pkt = vec![0xc0];
    pkt.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    pkt.push(4);
    pkt.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    pkt.push(6);
    pkt.extend_from_slice(&[1, 2, 3, 4, 5, 6]);
    pkt.extend_from_slice(&[0x00, 0x00]); // trailing bytes ignored
    let hdr = parse_quic_long_header(&pkt).expect("v1 Initial header");
    assert_eq!(hdr.kind, QuicLongKind::Initial);
    assert_eq!(hdr.version, QuicVersion::V1);
    assert_eq!(hdr.dcid.as_bytes(), &[0xaa, 0xbb, 0xcc, 0xdd]);
    assert_eq!(hdr.scid.as_bytes(), &[1, 2, 3, 4, 5, 6]);

    // v2 Handshake (type=3).
    let mut v2_hs = vec![0xf0];
    v2_hs.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
    v2_hs.push(0);
    v2_hs.push(8);
    v2_hs.extend_from_slice(&[0x11; 8]);
    let hs = parse_quic_long_header(&v2_hs).expect("v2 Handshake header");
    assert_eq!(hs.kind, QuicLongKind::Handshake);
    assert_eq!(hs.version, QuicVersion::V2);
    assert!(hs.dcid.is_empty());
    assert_eq!(hs.scid.as_bytes(), &[0x11; 8]);

    // v1 Retry (type=3) and ZeroRtt (type=1) parse cleanly.
    let mut v1_retry = vec![0xf0];
    v1_retry.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    v1_retry.extend_from_slice(&[0, 0]);
    assert_eq!(
        parse_quic_long_header(&v1_retry).expect("v1 Retry").kind,
        QuicLongKind::Retry
    );
    let mut v1_0rtt = vec![0xd0];
    v1_0rtt.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    v1_0rtt.extend_from_slice(&[0, 0]);
    assert_eq!(
        parse_quic_long_header(&v1_0rtt).expect("v1 0-RTT").kind,
        QuicLongKind::ZeroRtt
    );

    // Negative cases: unknown version, version negotiation (0), CID len > 20, truncated.
    let mut unknown_ver = vec![0xc0, 0xde, 0xad, 0xbe, 0xef, 0, 0];
    assert_eq!(parse_quic_long_header(&unknown_ver), None);
    unknown_ver[1..5].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(parse_quic_long_header(&unknown_ver), None);

    let mut dcid_too_long = vec![0xc0];
    dcid_too_long.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    dcid_too_long.push(21);
    dcid_too_long.extend_from_slice(&[0; 22]);
    assert_eq!(parse_quic_long_header(&dcid_too_long), None);

    let mut scid_too_long = vec![0xc0];
    scid_too_long.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    scid_too_long.push(0);
    scid_too_long.push(21);
    scid_too_long.extend_from_slice(&[0; 21]);
    assert_eq!(parse_quic_long_header(&scid_too_long), None);

    assert_eq!(parse_quic_long_header(&pkt[..pkt.len() - 3]), None);
    assert_eq!(parse_quic_long_header(&short_ok), None);
    assert_eq!(parse_quic_long_header(&[]), None);
}

#[test]
fn retry_dcid_change_resets_crypto_only_after_authentication_and_at_most_once() {
    let dcid1 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let dcid2 = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];
    let hs1 = build_client_hello("first.example.com", 1600, false);
    let hs2 = build_client_hello("retry-ok.example.com", 1600, false);
    let split = 900usize;

    let frag1_d1 = seal_initial_packet(
        QuicVersion::V1,
        &dcid1,
        &[1, 2, 3, 4],
        &[],
        0,
        2,
        &crypto_frame(0, &hs1[..split]),
        true,
    );
    let frag2_d1 = seal_initial_packet(
        QuicVersion::V1,
        &dcid1,
        &[1, 2, 3, 4],
        &[],
        1,
        2,
        &crypto_frame(split, &hs1[split..]),
        true,
    );
    let mut forged_d2 = seal_initial_packet(
        QuicVersion::V1,
        &dcid2,
        &[1, 2, 3, 4],
        &[0x99; 8],
        0,
        2,
        &crypto_frame(0, &hs2[..split]),
        true,
    );
    forged_d2[700] ^= 0xff;

    let mut reasm = QuicCryptoReasm::new();
    let mut scratch = TlsScratch::new();

    // Negative (anti-spoof): forged Initial with a new DCID must NOT wipe buffered state.
    assert_eq!(
        reasm.process_initial(&frag1_d1, &mut scratch),
        QuicInitialOutcome::NeedMore
    );
    assert_eq!(
        reasm.process_initial(&forged_d2, &mut scratch),
        QuicInitialOutcome::DecryptFailed
    );
    let QuicInitialOutcome::Complete(orig_facts) = reasm.process_initial(&frag2_d1, &mut scratch)
    else {
        panic!("expected original DCID1 handshake to survive forged DCID2 packet");
    };
    assert_eq!(orig_facts.sni, Some("first.example.com"));

    // Positive: authenticated DCID1 -> DCID2 Retry resets CRYPTO cleanly with no overlap error.
    let frag1_d2 = seal_initial_packet(
        QuicVersion::V1,
        &dcid2,
        &[1, 2, 3, 4],
        &[0x77; 16],
        0,
        2,
        &crypto_frame(0, &hs2[..split]),
        true,
    );
    let frag2_d2 = seal_initial_packet(
        QuicVersion::V1,
        &dcid2,
        &[1, 2, 3, 4],
        &[0x77; 16],
        1,
        2,
        &crypto_frame(split, &hs2[split..]),
        true,
    );
    reasm.reset();
    assert_eq!(
        reasm.process_initial(&frag1_d1, &mut scratch),
        QuicInitialOutcome::NeedMore
    );
    assert_eq!(
        reasm.process_initial(&frag1_d2, &mut scratch),
        QuicInitialOutcome::NeedMore
    );
    assert!(!reasm.has_overlap());
    assert_eq!(reasm.packet_count(), 1);
    let QuicInitialOutcome::Complete(retry_facts) = reasm.process_initial(&frag2_d2, &mut scratch)
    else {
        panic!("expected Complete after authenticated Retry DCID2 ClientHello");
    };
    assert_eq!(retry_facts.sni, Some("retry-ok.example.com"));
    assert!(retry_facts.ja4.as_str().starts_with('q'));
}

#[test]
fn retry_dcid_change_rejects_second_dcid_change() {
    let dcid1 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let dcid2 = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];
    let dcid3 = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
    let hs = build_client_hello("retry-cap.example.com", 1600, false);
    let split = 900usize;
    let frag1_d1 = seal_initial_packet(
        QuicVersion::V1,
        &dcid1,
        &[1, 2, 3, 4],
        &[],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
        true,
    );
    let frag1_d2 = seal_initial_packet(
        QuicVersion::V1,
        &dcid2,
        &[1, 2, 3, 4],
        &[0x77; 16],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
        true,
    );
    let frag1_d3 = seal_initial_packet(
        QuicVersion::V1,
        &dcid3,
        &[1, 2, 3, 4],
        &[0x55; 8],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
        true,
    );
    let mut reasm = QuicCryptoReasm::new();
    let mut scratch = TlsScratch::new();
    assert_eq!(
        reasm.process_initial(&frag1_d1, &mut scratch),
        QuicInitialOutcome::NeedMore
    );
    assert_eq!(
        reasm.process_initial(&frag1_d2, &mut scratch),
        QuicInitialOutcome::NeedMore
    );
    assert_eq!(
        reasm.process_initial(&frag1_d3, &mut scratch),
        QuicInitialOutcome::DecryptFailed
    );
}

#[test]
fn push_crypto_reports_overlap_before_truncated() {
    let mut reasm = QuicCryptoReasm::new();
    assert_eq!(
        reasm.push_crypto(QuicCryptoReasm::MAX_BYTES - 4, b"abcd"),
        Ok(0)
    );
    // Conflicting byte inside QuicCryptoReasm::MAX_BYTES padded past the limit must still surface OverlapDetected.
    assert_eq!(
        reasm.push_crypto(QuicCryptoReasm::MAX_BYTES - 4, b"abXdYYYY"),
        Err(QuicError::OverlapDetected)
    );
    assert!(reasm.has_overlap());
    assert!(!reasm.is_truncated());

    // Non-conflicting oversized write still reports Truncated.
    reasm.reset();
    assert_eq!(
        reasm.push_crypto(QuicCryptoReasm::MAX_BYTES - 4, b"abcd"),
        Ok(0)
    );
    assert_eq!(
        reasm.push_crypto(QuicCryptoReasm::MAX_BYTES - 4, b"abcdYYYY"),
        Err(QuicError::Truncated)
    );
    assert!(reasm.is_truncated());
    assert!(!reasm.has_overlap());
}

#[test]
fn coalesced_partial_initial_plus_zero_rtt_returns_zero_rtt() {
    let dcid = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];
    let hs = build_client_hello("coalesced.example.com", 1600, false);
    let split = 900usize;
    let partial_initial = seal_initial_packet(
        QuicVersion::V1,
        &dcid,
        &[1, 2, 3, 4],
        &[],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
        true,
    );
    let mut coalesced = partial_initial;
    coalesced.extend_from_slice(&[0xd0, 0x00, 0x00, 0x00, 0x01, 0x00]);

    let mut reasm = QuicCryptoReasm::new();
    let mut scratch = TlsScratch::new();
    assert_eq!(
        reasm.process_initial(&coalesced, &mut scratch),
        QuicInitialOutcome::ZeroRtt
    );

    // Complete Initial coalesced with 0-RTT still yields Complete.
    let complete_hs = build_client_hello("done.example.com", 0, false);
    let mut complete_coalesced = seal_initial_packet(
        QuicVersion::V1,
        &dcid,
        &[],
        &[],
        0,
        2,
        &crypto_frame(0, &complete_hs),
        true,
    );
    complete_coalesced.extend_from_slice(&[0xd0, 0x00, 0x00, 0x00, 0x01, 0x00]);
    reasm.reset();
    let QuicInitialOutcome::Complete(facts) =
        reasm.process_initial(&complete_coalesced, &mut scratch)
    else {
        panic!("expected Complete when Initial already holds full ClientHello");
    };
    assert_eq!(facts.sni, Some("done.example.com"));
}

#[test]
fn accepts_connection_close_frame_and_rejects_truncated_close() {
    let dcid = [0x33; 8];
    // CONNECTION_CLOSE (0x1c): error_code=0x0a (2-byte varint), frame_type=0x06, reason="nope"
    let close_frame = [0x1c, 0x40, 0x0a, 0x06, 0x04, b'n', b'o', b'p', b'e'];
    let pkt = seal_initial_packet(QuicVersion::V1, &dcid, &[], &[], 0, 1, &close_frame, true);
    let mut reasm = QuicCryptoReasm::new();
    let mut scratch = TlsScratch::new();
    assert_eq!(
        reasm.process_initial(&pkt, &mut scratch),
        QuicInitialOutcome::NeedMore
    );

    // Truncated reason phrase (unpadded) must still return DecryptFailed.
    let bad_close = [0x1c, 0x01, 0x06, 0x32, b'x', b'y'];
    let bad_pkt = seal_initial_packet(QuicVersion::V1, &dcid, &[], &[], 1, 1, &bad_close, false);
    reasm.reset();
    assert_eq!(
        reasm.process_initial(&bad_pkt, &mut scratch),
        QuicInitialOutcome::DecryptFailed
    );
}

#[test]
fn malformed_trailing_frame_with_changed_dcid_preserves_state_and_retry_budget() {
    let dcid1 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let dcid2 = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];
    let hs1 = build_client_hello("orig.example.com", 1600, false);
    let hs2 = build_client_hello("retry-valid.example.com", 1600, false);
    let split = 900usize;

    let frag1_d1 = seal_initial_packet(
        QuicVersion::V1,
        &dcid1,
        &[1, 2, 3, 4],
        &[],
        0,
        2,
        &crypto_frame(0, &hs1[..split]),
        true,
    );
    let frag2_d1 = seal_initial_packet(
        QuicVersion::V1,
        &dcid1,
        &[1, 2, 3, 4],
        &[],
        1,
        2,
        &crypto_frame(split, &hs1[split..]),
        true,
    );
    let mut bad_retry_frames = crypto_frame(0, &hs2[..100]);
    bad_retry_frames.push(0x1e); // malformed/unknown trailing frame
    let bad_retry_d2 = seal_initial_packet(
        QuicVersion::V1,
        &dcid2,
        &[1, 2, 3, 4],
        &[0x77; 8],
        0,
        2,
        &bad_retry_frames,
        true,
    );
    let frag1_d2 = seal_initial_packet(
        QuicVersion::V1,
        &dcid2,
        &[1, 2, 3, 4],
        &[0x77; 8],
        0,
        2,
        &crypto_frame(0, &hs2[..split]),
        true,
    );
    let frag2_d2 = seal_initial_packet(
        QuicVersion::V1,
        &dcid2,
        &[1, 2, 3, 4],
        &[0x77; 8],
        1,
        2,
        &crypto_frame(split, &hs2[split..]),
        true,
    );

    let mut reasm = QuicCryptoReasm::new();
    let mut scratch = TlsScratch::new();

    // Case 1: malformed DCID2 packet leaves DCID1 in-progress handshake intact.
    assert_eq!(
        reasm.process_initial(&frag1_d1, &mut scratch),
        QuicInitialOutcome::NeedMore
    );
    assert_eq!(
        reasm.process_initial(&bad_retry_d2, &mut scratch),
        QuicInitialOutcome::DecryptFailed
    );
    assert_eq!(reasm.packet_count(), 1);
    let QuicInitialOutcome::Complete(orig) = reasm.process_initial(&frag2_d1, &mut scratch) else {
        panic!("expected original DCID1 handshake to survive malformed DCID2 frame");
    };
    assert_eq!(orig.sni, Some("orig.example.com"));

    // Case 2: malformed DCID2 packet does NOT burn retry_reset_done.
    reasm.reset();
    assert_eq!(
        reasm.process_initial(&frag1_d1, &mut scratch),
        QuicInitialOutcome::NeedMore
    );
    assert_eq!(
        reasm.process_initial(&bad_retry_d2, &mut scratch),
        QuicInitialOutcome::DecryptFailed
    );
    assert_eq!(
        reasm.process_initial(&frag1_d2, &mut scratch),
        QuicInitialOutcome::NeedMore
    );
    let QuicInitialOutcome::Complete(retried) = reasm.process_initial(&frag2_d2, &mut scratch)
    else {
        panic!("expected valid Retry DCID2 to succeed after rejected malformed DCID2");
    };
    assert_eq!(retried.sni, Some("retry-valid.example.com"));
}

#[test]
fn ordered_crypto_appends_preserve_overlap_checks_and_out_of_order_gaps() {
    let mut reasm = QuicCryptoReasm::new();
    let bytes: Vec<_> = (0..QuicCryptoReasm::MAX_BYTES).map(|i| i as u8).collect();
    let mut start = 0;
    for end in [1, 63, 64, 65, 191, 192, 195] {
        assert_eq!(reasm.push_crypto(start, &bytes[start..end]), Ok(end));
        start = end;
    }
    assert_eq!(reasm.push_crypto(256, &bytes[256..300]), Ok(195));
    assert_eq!(reasm.push_crypto(195, &bytes[195..256]), Ok(300));
    assert_eq!(reasm.push_crypto(300, &bytes[300..]), Ok(bytes.len()));
    assert_eq!(reasm.contiguous_bytes(), &bytes);
    assert_eq!(reasm.push_crypto(0, &bytes), Ok(bytes.len()));
    assert_eq!(
        reasm.push_crypto(bytes.len(), b"x"),
        Err(QuicError::Truncated)
    );
    assert_eq!(
        reasm.push_crypto(64, &[bytes[64] ^ 1]),
        Err(QuicError::OverlapDetected)
    );
}
