#![forbid(unsafe_code)]
//! Generates verified Ethernet + IPv4 + UDP QUIC v1/v2 Initial and short-header frames as
//! lowercase hex for live `XDP/AF_XDP` testing.
//!
//! Usage:
//! - `quic_frame_gen initial <v1|v2> <src_ip> <dst_ip> <sport> <sni> [dcid_hex] [scid_hex]`
//! - `quic_frame_gen server-initial <v1|v2> <server_ip> <client_ip> <client_port> <client_scid_hex> <server_scid_hex> [odcid_hex]`
//! - `quic_frame_gen short <src_ip> <dst_ip> <sport> <marker_ascii> [dcid_hex]`

use std::env;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::process::ExitCode;

use thunderwall_dpi::{
    Aes128, QUIC_V1_INITIAL_SALT, QUIC_V2_INITIAL_SALT, QUIC_VERSION_1, QUIC_VERSION_2,
    QuicCryptoReasm, QuicInitialKeys, QuicInitialOutcome, QuicPacketKind, TlsParseStatus,
    TlsScratch, classify_quic_packet, hkdf_expand_label, hkdf_extract, parse_quic_long_header,
    parse_tls_client_hello_buffered,
};

const SRC_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x01, 0x01];
const DST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x01, 0x02];
const ETH_TYPE_IPV4: u16 = 0x0800;
const IP_PROTO_UDP: u8 = 17;
const QUIC_DST_PORT: u16 = 443;
const DEFAULT_DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
const INITIAL_PN: u64 = 0;
const INITIAL_PN_LEN: usize = 2;

const GHASH_R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
const AEAD_TAG_LEN: usize = 16;
const HP_SAMPLE_LEN: usize = 16;
const HP_SAMPLE_OFFSET: usize = 4;
const MIN_INITIAL_UDP_LEN: usize = 1200;
const MAX_CID_LEN: usize = 20;
const MAX_SNI_LEN: usize = 255;
const MAX_SHORT_MARKER_LEN: usize = 1400;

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
) -> [u8; AEAD_TAG_LEN] {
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

fn tlv_ext(ext_type: u16, data: &[u8]) -> Result<Vec<u8>, String> {
    let data_len = u16::try_from(data.len()).map_err(|_| "TLS extension too large".to_owned())?;
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&data_len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

fn build_client_hello(host: &str) -> Result<Vec<u8>, String> {
    let host_len = u16::try_from(host.len()).map_err(|_| "SNI too long".to_owned())?;
    let mut sni_list = vec![0u8];
    sni_list.extend_from_slice(&host_len.to_be_bytes());
    sni_list.extend_from_slice(host.as_bytes());
    let sni_list_len = u16::try_from(sni_list.len()).map_err(|_| "SNI list too long".to_owned())?;
    let mut sni_payload = Vec::with_capacity(2 + sni_list.len());
    sni_payload.extend_from_slice(&sni_list_len.to_be_bytes());
    sni_payload.extend_from_slice(&sni_list);

    let alpn_list = [2u8, b'h', b'3'];
    let alpn_list_len = u16::try_from(alpn_list.len()).map_err(|_| "ALPN too long".to_owned())?;
    let mut alpn_payload = Vec::with_capacity(2 + alpn_list.len());
    alpn_payload.extend_from_slice(&alpn_list_len.to_be_bytes());
    alpn_payload.extend_from_slice(&alpn_list);

    let exts = [
        tlv_ext(0x0000, &sni_payload)?,
        tlv_ext(0x0010, &alpn_payload)?,
        tlv_ext(0x002b, &[2, 0x03, 0x04])?,
        tlv_ext(0x000d, &[0x00, 0x04, 0x04, 0x03, 0x08, 0x04])?,
    ];

    let mut ext_buf = Vec::new();
    for ext in &exts {
        ext_buf.extend_from_slice(ext);
    }
    let ext_len =
        u16::try_from(ext_buf.len()).map_err(|_| "TLS extensions too large".to_owned())?;

    let mut body = Vec::with_capacity(48 + ext_buf.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x55u8; 32]);
    body.push(0); // session_id_len
    body.extend_from_slice(&6u16.to_be_bytes());
    for cipher in [0x1301u16, 0x1302, 0x1303] {
        body.extend_from_slice(&cipher.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compression methods: null
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend_from_slice(&ext_buf);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    Ok(hs)
}

fn crypto_frame(offset: usize, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x06];
    encode_varint(offset as u64, &mut out);
    encode_varint(data.len() as u64, &mut out);
    out.extend_from_slice(data);
    out
}

fn derive_initial_keys_for_label(
    version: u32,
    odcid: &[u8],
    dir_label: &[u8],
) -> Result<QuicInitialKeys, String> {
    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_VERSION_1 => (
            &QUIC_V1_INITIAL_SALT,
            b"quic key".as_slice(),
            b"quic iv".as_slice(),
            b"quic hp".as_slice(),
        ),
        QUIC_VERSION_2 => (
            &QUIC_V2_INITIAL_SALT,
            b"quicv2 key".as_slice(),
            b"quicv2 iv".as_slice(),
            b"quicv2 hp".as_slice(),
        ),
        _ => return Err(format!("unsupported QUIC version: {version:#010x}")),
    };
    let initial_secret = hkdf_extract(salt, odcid);
    let mut dir_secret = [0u8; 32];
    hkdf_expand_label(&initial_secret, dir_label, &mut dir_secret);
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&dir_secret, key_label, &mut key);
    hkdf_expand_label(&dir_secret, iv_label, &mut iv);
    hkdf_expand_label(&dir_secret, hp_label, &mut hp);
    Ok(QuicInitialKeys { key, iv, hp })
}

fn seal_initial_packet_with_keys(
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    keys: &QuicInitialKeys,
    pn: u64,
    pn_len: usize,
    frames: &[u8],
) -> Result<Vec<u8>, String> {
    let type_bits = match version {
        QUIC_VERSION_1 => 0u8,
        QUIC_VERSION_2 => 1u8,
        _ => return Err(format!("unsupported QUIC version: {version:#010x}")),
    };
    if dcid.len() > MAX_CID_LEN {
        return Err(format!(
            "DCID length must be 0..={MAX_CID_LEN}, got {}",
            dcid.len()
        ));
    }
    if scid.len() > MAX_CID_LEN {
        return Err(format!(
            "SCID length must be 0..={MAX_CID_LEN}, got {}",
            scid.len()
        ));
    }
    if !(1..=4).contains(&pn_len) {
        return Err(format!("packet number length must be 1..=4, got {pn_len}"));
    }

    let first = 0xc0 | (type_bits << 4) | ((pn_len as u8) - 1);

    let mut payload = frames.to_vec();
    let mut hdr_prefix = vec![first];
    hdr_prefix.extend_from_slice(&version.to_be_bytes());
    hdr_prefix.push(dcid.len() as u8);
    hdr_prefix.extend_from_slice(dcid);
    hdr_prefix.push(scid.len() as u8);
    hdr_prefix.extend_from_slice(scid);
    encode_varint(0, &mut hdr_prefix); // token_len = 0

    let min_pkt = hdr_prefix.len() + 2 + pn_len + payload.len() + AEAD_TAG_LEN;
    if min_pkt < MIN_INITIAL_UDP_LEN {
        payload.resize(payload.len() + (MIN_INITIAL_UDP_LEN - min_pkt), 0x00);
    }
    let length = pn_len + payload.len() + AEAD_TAG_LEN;
    if length >= (1 << 14) {
        return Err(format!(
            "QUIC Initial length field exceeds 2-byte varint: {length}"
        ));
    }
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

    let sample_start = pn_offset + HP_SAMPLE_OFFSET;
    let sample: [u8; HP_SAMPLE_LEN] = packet
        .get(sample_start..sample_start + HP_SAMPLE_LEN)
        .ok_or_else(|| "QUIC packet too short for header-protection sample".to_owned())?
        .try_into()
        .map_err(|_| "invalid header-protection sample length".to_owned())?;
    let mask = Aes128::new(&keys.hp).encrypt_block(sample);
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    Ok(packet)
}

fn seal_initial_packet(
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    pn_len: usize,
    frames: &[u8],
) -> Result<Vec<u8>, String> {
    if dcid.is_empty() || dcid.len() > MAX_CID_LEN {
        return Err(format!(
            "DCID length must be 1..={MAX_CID_LEN}, got {}",
            dcid.len()
        ));
    }
    let keys = QuicInitialKeys::derive(version, dcid)
        .ok_or_else(|| format!("failed to derive Initial keys for version {version:#010x}"))?;
    seal_initial_packet_with_keys(version, dcid, scid, &keys, pn, pn_len, frames)
}

fn ones_complement_sum(mut sum: u32, bytes: &[u8]) -> u32 {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(last) << 8;
    }
    sum
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_header_checksum(header: &[u8]) -> u16 {
    finish_checksum(ones_complement_sum(0, header))
}

fn udp_ipv4_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], udp_segment: &[u8]) -> u16 {
    let udp_len = (udp_segment.len() as u16).to_be_bytes();
    let pseudo_hdr = [
        src_ip[0],
        src_ip[1],
        src_ip[2],
        src_ip[3],
        dst_ip[0],
        dst_ip[1],
        dst_ip[2],
        dst_ip[3],
        0,
        IP_PROTO_UDP,
        udp_len[0],
        udp_len[1],
    ];
    let sum = ones_complement_sum(ones_complement_sum(0, &pseudo_hdr), udp_segment);
    let csum = finish_checksum(sum);
    if csum == 0 { 0xffff } else { csum }
}

fn build_eth_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    build_eth_ipv4_udp_macs(
        SRC_MAC, DST_MAC, src_ip, dst_ip, src_port, dst_port, payload,
    )
}

fn build_eth_ipv4_udp_macs(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let udp_len = u16::try_from(8 + payload.len())
        .map_err(|_| "UDP payload exceeds u16 length".to_owned())?;
    let ip_len = u16::try_from(20 + usize::from(udp_len))
        .map_err(|_| "IPv4 packet exceeds u16 length".to_owned())?;

    let mut frame = Vec::with_capacity(14 + usize::from(ip_len));
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());

    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = IP_PROTO_UDP;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = ipv4_header_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&ip);

    let mut udp = vec![0u8; usize::from(udp_len)];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let udp_csum = udp_ipv4_checksum(src_ip, dst_ip, &udp);
    udp[6..8].copy_from_slice(&udp_csum.to_be_bytes());
    frame.extend_from_slice(&udp);
    Ok(frame)
}

fn verify_initial_payload(
    expected_version: u32,
    expected_sni: &str,
    quic_payload: &[u8],
) -> Result<(), String> {
    let mut reasm = QuicCryptoReasm::new();
    let mut ja4_out = [0u8; 36];
    let mut scratch = TlsScratch::new();
    match reasm.process_initial(quic_payload, &mut ja4_out, &mut scratch) {
        QuicInitialOutcome::Complete(facts) => {
            if facts.version != expected_version {
                return Err(format!(
                    "QUIC version mismatch: expected {expected_version:#010x}, got {:#010x}",
                    facts.version
                ));
            }
            if facts.sni != Some(expected_sni) {
                return Err(format!(
                    "QUIC SNI mismatch: expected {expected_sni:?}, got {:?}",
                    facts.sni
                ));
            }
            if facts.alpn != Some("h3") {
                return Err(format!(
                    "QUIC ALPN mismatch: expected \"h3\", got {:?}",
                    facts.alpn
                ));
            }
            if facts.ja4[0] != b'q' {
                return Err("QUIC JA4 fingerprint did not start with 'q'".to_owned());
            }
        }
        other => {
            return Err(format!("QUIC Initial self-verification failed: {other:?}"));
        }
    }

    let crypto = reasm.contiguous_bytes();
    let rec_len =
        u16::try_from(crypto.len()).map_err(|_| "reassembled ClientHello too large".to_owned())?;
    let mut tls_record = Vec::with_capacity(5 + crypto.len());
    tls_record.extend_from_slice(&[0x16, 0x03, 0x01]);
    tls_record.extend_from_slice(&rec_len.to_be_bytes());
    tls_record.extend_from_slice(crypto);

    let mut tls_ja4 = [0u8; 36];
    let mut tls_scratch = TlsScratch::default();
    match parse_tls_client_hello_buffered(&tls_record, &mut tls_ja4, &mut tls_scratch) {
        TlsParseStatus::Complete(tls) => {
            if tls.sni != Some(expected_sni) {
                return Err(format!(
                    "TLS ClientHello SNI mismatch: expected {expected_sni:?}, got {:?}",
                    tls.sni
                ));
            }
            if tls.alpn != Some("h3") {
                return Err(format!(
                    "TLS ClientHello ALPN mismatch: expected \"h3\", got {:?}",
                    tls.alpn
                ));
            }
        }
        other => {
            return Err(format!(
                "TLS ClientHello self-verification failed: {other:?}"
            ));
        }
    }
    Ok(())
}

fn parse_ipv4(raw: &str) -> Result<[u8; 4], String> {
    raw.parse::<Ipv4Addr>()
        .map(|ip| ip.octets())
        .map_err(|_| format!("invalid IPv4 address: {raw}"))
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| format!("invalid UDP source port: {raw}"))?;
    if port == 0 {
        return Err("UDP source port must be 1..=65535".to_owned());
    }
    Ok(port)
}

fn parse_sni(raw: &str) -> Result<&str, String> {
    if raw.is_empty() || raw.len() > MAX_SNI_LEN {
        return Err(format!("SNI length must be 1..={MAX_SNI_LEN}"));
    }
    if !raw.is_ascii() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("SNI must be printable ASCII without whitespace".to_owned());
    }
    Ok(raw)
}

fn parse_cid_hex(raw: &str, label: &str, allow_empty_dash: bool) -> Result<Vec<u8>, String> {
    if allow_empty_dash && raw == "-" {
        return Ok(Vec::new());
    }
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(format!("{label} must be non-empty even-length hex"));
    }
    let byte_len = raw.len() / 2;
    if byte_len > MAX_CID_LEN {
        return Err(format!(
            "{label} must decode to 1..={MAX_CID_LEN} bytes, got {byte_len}"
        ));
    }
    let mut out = Vec::with_capacity(byte_len);
    let (pairs, _) = raw.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let s = std::str::from_utf8(pair).map_err(|_| format!("{label} must be ASCII hex"))?;
        let byte =
            u8::from_str_radix(s, 16).map_err(|_| format!("invalid hex byte in {label}: {s}"))?;
        out.push(byte);
    }
    Ok(out)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn parse_version(raw: &str) -> Result<u32, String> {
    match raw {
        "v1" => Ok(QUIC_VERSION_1),
        "v2" => Ok(QUIC_VERSION_2),
        other => Err(format!(
            "unsupported QUIC version selector: {other} (expected v1 or v2)"
        )),
    }
}

fn run_initial(args: &[String]) -> Result<String, String> {
    if !(5..=7).contains(&args.len()) {
        return Err(
            "usage: quic_frame_gen initial <v1|v2> <src_ip> <dst_ip> <sport> <sni> [dcid_hex] [scid_hex]"
                .to_owned(),
        );
    }
    let version = parse_version(&args[0])?;
    let src_ip = parse_ipv4(&args[1])?;
    let dst_ip = parse_ipv4(&args[2])?;
    let sport = parse_port(&args[3])?;
    let sni = parse_sni(&args[4])?;
    let dcid = if let Some(raw_dcid) = args.get(5) {
        parse_cid_hex(raw_dcid, "dcid_hex", false)?
    } else {
        DEFAULT_DCID.to_vec()
    };
    let scid = if let Some(raw_scid) = args.get(6) {
        parse_cid_hex(raw_scid, "scid_hex", true)?
    } else {
        Vec::new()
    };

    let ch = build_client_hello(sni)?;
    let frames = crypto_frame(0, &ch);
    let quic_payload =
        seal_initial_packet(version, &dcid, &scid, INITIAL_PN, INITIAL_PN_LEN, &frames)?;
    verify_initial_payload(version, sni, &quic_payload)?;
    let frame = build_eth_ipv4_udp(src_ip, dst_ip, sport, QUIC_DST_PORT, &quic_payload)?;
    Ok(encode_hex_lower(&frame))
}

fn run_server_initial(args: &[String]) -> Result<String, String> {
    if args.len() != 6 && args.len() != 7 {
        return Err(
            "usage: quic_frame_gen server-initial <v1|v2> <server_ip> <client_ip> <client_port> <client_scid_hex> <server_scid_hex> [odcid_hex]"
                .to_owned(),
        );
    }
    let version = parse_version(&args[0])?;
    let server_ip = parse_ipv4(&args[1])?;
    let client_ip = parse_ipv4(&args[2])?;
    let client_port = parse_port(&args[3])?;
    let client_scid = parse_cid_hex(&args[4], "client_scid_hex", true)?;
    let server_scid = parse_cid_hex(&args[5], "server_scid_hex", false)?;
    let odcid = if let Some(raw_odcid) = args.get(6) {
        parse_cid_hex(raw_odcid, "odcid_hex", false)?
    } else {
        DEFAULT_DCID.to_vec()
    };

    let keys = derive_initial_keys_for_label(version, &odcid, b"server in")?;
    let ack_frame = [0x02u8, 0x00, 0x00, 0x00, 0x00];
    let quic_payload = seal_initial_packet_with_keys(
        version,
        &client_scid,
        &server_scid,
        &keys,
        INITIAL_PN,
        INITIAL_PN_LEN,
        &ack_frame,
    )?;
    let hdr = parse_quic_long_header(&quic_payload)
        .ok_or_else(|| "server Initial self-verification failed: unparseable header".to_owned())?;
    if hdr.kind != QuicPacketKind::Initial
        || hdr.version != version
        || hdr.dcid != client_scid.as_slice()
        || hdr.scid != server_scid.as_slice()
    {
        return Err("server Initial self-verification failed: header mismatch".to_owned());
    }
    let frame = build_eth_ipv4_udp_macs(
        DST_MAC,
        SRC_MAC,
        server_ip,
        client_ip,
        QUIC_DST_PORT,
        client_port,
        &quic_payload,
    )?;
    Ok(encode_hex_lower(&frame))
}

fn run_short(args: &[String]) -> Result<String, String> {
    if args.len() != 4 && args.len() != 5 {
        return Err(
            "usage: quic_frame_gen short <src_ip> <dst_ip> <sport> <marker_ascii> [dcid_hex]"
                .to_owned(),
        );
    }
    let src_ip = parse_ipv4(&args[0])?;
    let dst_ip = parse_ipv4(&args[1])?;
    let sport = parse_port(&args[2])?;
    let marker = args[3].as_str();
    if marker.is_empty() || !marker.is_ascii() || marker.len() > MAX_SHORT_MARKER_LEN {
        return Err(format!(
            "marker_ascii must be non-empty ASCII up to {MAX_SHORT_MARKER_LEN} bytes"
        ));
    }
    let dcid = if let Some(raw_dcid) = args.get(4) {
        parse_cid_hex(raw_dcid, "dcid_hex", false)?
    } else {
        DEFAULT_DCID.to_vec()
    };

    let mut quic_payload = Vec::with_capacity(1 + dcid.len() + marker.len());
    quic_payload.push(0x40);
    quic_payload.extend_from_slice(&dcid);
    quic_payload.extend_from_slice(marker.as_bytes());
    if classify_quic_packet(&quic_payload) != QuicPacketKind::ShortOrOther {
        return Err("short-header QUIC self-verification failed".to_owned());
    }

    let frame = build_eth_ipv4_udp(src_ip, dst_ip, sport, QUIC_DST_PORT, &quic_payload)?;
    Ok(encode_hex_lower(&frame))
}

fn run(args: &[String]) -> Result<String, String> {
    let Some((mode, rest)) = args.split_first() else {
        return Err(
            "usage:\n  quic_frame_gen initial <v1|v2> <src_ip> <dst_ip> <sport> <sni> [dcid_hex] [scid_hex]\n  quic_frame_gen server-initial <v1|v2> <server_ip> <client_ip> <client_port> <client_scid_hex> <server_scid_hex> [odcid_hex]\n  quic_frame_gen short <src_ip> <dst_ip> <sport> <marker_ascii> [dcid_hex]"
                .to_owned(),
        );
    };
    match mode.as_str() {
        "initial" => run_initial(rest),
        "server-initial" => run_server_initial(rest),
        "short" => run_short(rest),
        other => Err(format!(
            "unknown mode: {other} (expected initial, server-initial, or short)"
        )),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(hex) => {
            println!("{hex}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
