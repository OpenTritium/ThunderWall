//! Wave 5 Slice A tests:
//! - P0.1: bidirectional peer confirmation before offloading TCP `ALLOW` to L0
//! - P0.2: never offload plaintext `http.*` flows to L0 `ALLOW_FLOW_MAP` (keep-alive inspection)

use thunderwall_common::{CanonicalFlowKey, PortRange};
use thunderwall_dpi::{
    Aes128, QUIC_VERSION_1, QUIC_VERSION_2, QuicCid, QuicInitialKeys, QuicVersion,
};
use thunderwall_engine::{InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport};
use thunderwall_io::parse::{TCP_ACK, TCP_PSH, TCP_RST};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

const CLIENT: [u8; 4] = [10, 0, 0, 10];
const SERVER: [u8; 4] = [93, 184, 216, 34];
const HIGH_CLIENT: [u8; 4] = [198, 51, 100, 20];
const LOW_SERVER: [u8; 4] = [10, 10, 0, 1];

const GHASH_R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
const AEAD_TAG_LEN: usize = 16;
const HP_SAMPLE_LEN: usize = 16;
const HP_SAMPLE_OFFSET: usize = 4;

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < bytes.len() {
        sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    if i < bytes.len() {
        sum += u32::from(bytes[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[expect(clippy::too_many_arguments)]
fn tcp_frame(
    src: [u8; 4],
    dst: [u8; 4],
    sp: u16,
    dp: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let ip_len = 20 + 20 + payload.len();
    let mut f = Vec::with_capacity(14 + ip_len);
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    f.extend_from_slice(&ip);

    let tcp_len = 20 + payload.len();
    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&sp.to_be_bytes());
    tcp[2..4].copy_from_slice(&dp.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&src);
    pseudo.extend_from_slice(&dst);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let csum = internet_checksum(&pseudo);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(&tcp);
    f
}

fn udp_frame(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let mut f = Vec::with_capacity(14 + ip_len);
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    f.extend_from_slice(&ip);

    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&sp.to_be_bytes());
    udp[2..4].copy_from_slice(&dp.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    f.extend_from_slice(&udp);
    f
}

fn client_hello_handshake(sni: &str) -> Vec<u8> {
    let mut sni_body = Vec::new();
    sni_body.extend_from_slice(&((1 + 2 + sni.len()) as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(sni.as_bytes());
    let mut exts = Vec::new();
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_body);
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&0x0304u16.to_be_bytes());
    let mut ch = Vec::new();
    ch.extend_from_slice(&0x0303u16.to_be_bytes());
    ch.extend_from_slice(&[0x22; 32]);
    ch.push(0);
    ch.extend_from_slice(&2u16.to_be_bytes());
    ch.extend_from_slice(&0x1301u16.to_be_bytes());
    ch.push(1);
    ch.push(0);
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);
    let mut hs = vec![0x01];
    let len = ch.len();
    hs.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    hs.extend_from_slice(&ch);
    hs
}

fn client_hello_record(sni: &str) -> Vec<u8> {
    let hs = client_hello_handshake(sni);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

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
    } else {
        panic!("test varint out of range");
    }
}

fn seal_quic_initial_custom(
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    frames: &[u8],
    pkt_type_bits: u8,
) -> Vec<u8> {
    let keys = QuicInitialKeys::derive(
        QuicVersion::from_raw(version).expect("valid version"),
        QuicCid::parse(dcid).expect("valid dcid"),
    );
    let pn_len = 2usize;
    let pn = 1u64;

    let mut payload = frames.to_vec();
    let mut hdr_prefix = vec![0xc0 | (pkt_type_bits << 4) | ((pn_len as u8) - 1)];
    hdr_prefix.extend_from_slice(&version.to_be_bytes());
    hdr_prefix.push(dcid.len() as u8);
    hdr_prefix.extend_from_slice(dcid);
    hdr_prefix.push(scid.len() as u8);
    hdr_prefix.extend_from_slice(scid);
    encode_varint(0, &mut hdr_prefix);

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

fn seal_quic_initial(sni: &str) -> Vec<u8> {
    let hs = client_hello_handshake(sni);
    let mut frames = vec![0x06];
    encode_varint(0, &mut frames);
    encode_varint(hs.len() as u64, &mut frames);
    frames.extend_from_slice(&hs);

    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let scid = [0x01, 0x02, 0x03, 0x04];
    seal_quic_initial_custom(QUIC_VERSION_1, &dcid, &scid, &frames, 0)
}

fn rule(id: &str, dst_port: u16, proto: u8, cel: &str) -> RuleSpec {
    RuleSpec {
        priority: 10,
        id: id.to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![proto],
        dst_ports: vec![PortRange::single(dst_port)],
        cel_expr: cel.to_string(),
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn pipeline(rules: &[RuleSpec], config: &PipelineConfig) -> InspectionPipeline {
    let policy = PolicyCompiler::compile(rules, RuleAction::Allow).expect("compile");
    InspectionPipeline::new(policy, config)
}

#[test]
#[expect(clippy::too_many_lines)]
fn tcp_allow_requires_peer_ack_before_single_offload() {
    let mut p = pipeline(
        &[rule("deny", 443, 6, "tls.sni == 'blocked.example'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();
    let hello = client_hello_record("allowed.example");
    let expected_ack = 1u32.wrapping_add(hello.len() as u32);
    let flow_key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 51001, 443, 6, 0).0;

    // 1. Single-direction ClientHello must forward without offloading.
    let out1 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51001, 443, 1, 0, TCP_PSH | TCP_ACK, &hello),
        10,
        &mut rep,
    );
    assert_eq!(out1.verdict, PacketVerdict::Forward);
    assert!(out1.offload.is_none());
    assert_eq!(rep.decisions.len(), 1);

    // 2. Duplicate/spoofed client packet must never self-confirm.
    let dup = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            51001,
            443,
            1,
            expected_ack.wrapping_add(100),
            TCP_PSH | TCP_ACK,
            &hello,
        ),
        10,
        &mut rep,
    );
    assert_eq!(dup.verdict, PacketVerdict::Forward);
    assert!(dup.offload.is_none());

    // 3. Peer empty ACK strictly below expected_ack must not confirm.
    let short_ack = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            51001,
            100,
            expected_ack - 1,
            TCP_ACK,
            b"",
        ),
        10,
        &mut rep,
    );
    assert_eq!(short_ack.verdict, PacketVerdict::Forward);
    assert!(short_ack.offload.is_none());

    // 4. Peer RST (empty or carrying payload) must never confirm ALLOW offload.
    let rst_ack = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            51001,
            100,
            expected_ack,
            TCP_RST | TCP_ACK,
            b"",
        ),
        10,
        &mut rep,
    );
    assert_eq!(rst_ack.verdict, PacketVerdict::Forward);
    assert!(rst_ack.offload.is_none());

    let rst_payload = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            51001,
            100,
            expected_ack,
            TCP_RST | TCP_ACK,
            b"reset",
        ),
        10,
        &mut rep,
    );
    assert_eq!(rst_payload.verdict, PacketVerdict::Forward);
    assert!(rst_payload.offload.is_none());

    // 5. Peer empty ACK covering expected_ack confirms and emits offload once.
    let confirm = p.inspect_frame(
        &tcp_frame(SERVER, CLIENT, 443, 51001, 100, expected_ack, TCP_ACK, b""),
        10,
        &mut rep,
    );
    assert_eq!(confirm.verdict, PacketVerdict::Forward);
    let off = confirm
        .offload
        .expect("peer ACK must trigger ALLOW offload");
    assert_eq!(off.action, RuleAction::Allow);
    assert_eq!(off.flow_key, flow_key);
    assert_ne!(off.decision.sni_hash, 0);
    assert_eq!(
        rep.decisions.len(),
        1,
        "confirming ACK must not duplicate decision"
    );

    // 6. Subsequent packets on confirmed flow emit no second offload.
    let after = p.inspect_frame(
        &tcp_frame(SERVER, CLIENT, 443, 51001, 100, expected_ack, TCP_ACK, b""),
        10,
        &mut rep,
    );
    assert_eq!(after.verdict, PacketVerdict::Forward);
    assert!(after.offload.is_none());
}

#[test]
#[expect(clippy::too_many_lines)]
fn tcp_allow_confirms_on_server_payload_and_seq_wraparound() {
    let mut p = pipeline(
        &[rule("deny", 443, 6, "tls.sni == 'blocked.example'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();
    let hello = client_hello_record("allowed.example");
    let start_seq = u32::MAX - 10;
    let expected_ack = start_seq.wrapping_add(hello.len() as u32);
    assert!(expected_ack < start_seq, "test must wrap past u32::MAX");

    // Flow A: wraparound confirmed by ServerHello (non-empty reverse payload).
    let out1 = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            51002,
            443,
            start_seq,
            0,
            TCP_PSH | TCP_ACK,
            &hello,
        ),
        20,
        &mut rep,
    );
    assert_eq!(out1.verdict, PacketVerdict::Forward);
    assert!(out1.offload.is_none());

    // Pre-wraparound ACK must NOT confirm.
    let pre_wrap = p.inspect_frame(
        &tcp_frame(SERVER, CLIENT, 443, 51002, 500, u32::MAX - 5, TCP_ACK, b""),
        20,
        &mut rep,
    );
    assert!(pre_wrap.offload.is_none());

    let server_hello = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            51002,
            500,
            expected_ack,
            TCP_PSH | TCP_ACK,
            b"\x16\x03\x03\x00\x04test",
        ),
        20,
        &mut rep,
    );
    assert_eq!(server_hello.verdict, PacketVerdict::Forward);
    assert_eq!(
        server_hello.offload.expect("ServerHello confirms").action,
        RuleAction::Allow
    );
    let next = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            51002,
            443,
            expected_ack,
            509,
            TCP_PSH | TCP_ACK,
            b"app",
        ),
        20,
        &mut rep,
    );
    assert!(next.offload.is_none());

    // Flow B: initiator has is_forward == false (HIGH_CLIENT > LOW_SERVER) + wraparound empty ACK.
    let out_rev = p.inspect_frame(
        &tcp_frame(
            HIGH_CLIENT,
            LOW_SERVER,
            51003,
            443,
            start_seq,
            0,
            TCP_PSH | TCP_ACK,
            &hello,
        ),
        20,
        &mut rep,
    );
    assert!(out_rev.offload.is_none());
    let wrong_ack = p.inspect_frame(
        &tcp_frame(
            LOW_SERVER,
            HIGH_CLIENT,
            443,
            51003,
            700,
            expected_ack.wrapping_sub(1),
            TCP_ACK,
            b"",
        ),
        20,
        &mut rep,
    );
    assert!(wrong_ack.offload.is_none());
    let confirm_rev = p.inspect_frame(
        &tcp_frame(
            LOW_SERVER,
            HIGH_CLIENT,
            443,
            51003,
            700,
            expected_ack,
            TCP_ACK,
            b"",
        ),
        20,
        &mut rep,
    );
    assert_eq!(
        confirm_rev.offload.expect("wrapped ACK confirms").action,
        RuleAction::Allow
    );
}

#[test]
fn enforced_drop_offloads_immediately_without_peer_confirmation() {
    let mut p = pipeline(
        &[rule("deny", 443, 6, "tls.sni == 'blocked.example'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();
    let hello = client_hello_record("blocked.example");

    let out = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51004, 443, 1, 0, TCP_PSH | TCP_ACK, &hello),
        30,
        &mut rep,
    );
    assert_eq!(out.verdict, PacketVerdict::Drop);
    assert_eq!(
        out.offload.expect("immediate block offload").action,
        RuleAction::Drop
    );

    let out2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51004, 443, 1, 0, TCP_PSH | TCP_ACK, &hello),
        30,
        &mut rep,
    );
    assert_eq!(out2.verdict, PacketVerdict::Drop);
    assert!(out2.offload.is_none());
}

#[test]
#[expect(clippy::too_many_lines)]
fn http1_keepalive_never_offloads_allow_and_drops_admin_request_two() {
    let mut p = pipeline(
        &[rule("deny-admin", 80, 6, "http.uri == '/admin'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();

    let req1 = b"GET /ok HTTP/1.1\r\nHost: ex\r\n\r\n";
    let seq1 = 1u32;
    let out1 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 52001, 80, seq1, 0, TCP_PSH | TCP_ACK, req1),
        40,
        &mut rep,
    );
    assert_eq!(out1.verdict, PacketVerdict::Forward);
    assert!(out1.offload.is_none(), "HTTP keep-alive must never offload");

    let seq2 = seq1.wrapping_add(req1.len() as u32);
    // Peer empty ACK and HTTP response must never trigger ALLOW offload.
    let ack1 = p.inspect_frame(
        &tcp_frame(SERVER, CLIENT, 80, 52001, 10, seq2, TCP_ACK, b""),
        40,
        &mut rep,
    );
    assert_eq!(ack1.verdict, PacketVerdict::Forward);
    assert!(ack1.offload.is_none());

    let resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let out_resp = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            80,
            52001,
            10,
            seq2,
            TCP_PSH | TCP_ACK,
            resp1,
        ),
        40,
        &mut rep,
    );
    assert_eq!(out_resp.verdict, PacketVerdict::Forward);
    assert!(out_resp.offload.is_none());

    // Non-HTTP body bytes between keep-alive requests pass without false drop or offload.
    let non_http = b"body-fragment";
    let out_body = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52001,
            80,
            seq2,
            10 + resp1.len() as u32,
            TCP_PSH | TCP_ACK,
            non_http,
        ),
        40,
        &mut rep,
    );
    assert_eq!(out_body.verdict, PacketVerdict::Forward);
    assert!(out_body.offload.is_none());

    // Request #2 (/admin) on the same flow drops and offloads Block immediately.
    let seq3 = seq2.wrapping_add(non_http.len() as u32);
    let req2 = b"GET /admin HTTP/1.1\r\nHost: ex\r\n\r\n";
    let split = 7usize;
    let req2_head = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52001,
            80,
            seq3,
            10 + resp1.len() as u32,
            TCP_PSH | TCP_ACK,
            &req2[..split],
        ),
        40,
        &mut rep,
    );
    assert_eq!(req2_head.verdict, PacketVerdict::Forward);
    assert!(req2_head.offload.is_none());

    let req2_tail = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52001,
            80,
            seq3.wrapping_add(split as u32),
            10 + resp1.len() as u32,
            TCP_PSH | TCP_ACK,
            &req2[split..],
        ),
        40,
        &mut rep,
    );
    assert_eq!(req2_tail.verdict, PacketVerdict::Drop);
    assert_eq!(
        req2_tail
            .offload
            .expect("Request #2 drop must offload Block")
            .action,
        RuleAction::Drop
    );

    // Retransmission stays dropped without re-offloading.
    let retrans = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52001,
            80,
            seq3,
            10 + resp1.len() as u32,
            TCP_PSH | TCP_ACK,
            req2,
        ),
        40,
        &mut rep,
    );
    assert_eq!(retrans.verdict, PacketVerdict::Drop);
    assert!(retrans.offload.is_none());

    // Also verify reversed canonical direction (HIGH_CLIENT > LOW_SERVER).
    let rev_out1 = p.inspect_frame(
        &tcp_frame(
            HIGH_CLIENT,
            LOW_SERVER,
            52002,
            80,
            1,
            0,
            TCP_PSH | TCP_ACK,
            req1,
        ),
        41,
        &mut rep,
    );
    assert_eq!(rev_out1.verdict, PacketVerdict::Forward);
    assert!(rev_out1.offload.is_none());
    let rev_ack = p.inspect_frame(
        &tcp_frame(
            LOW_SERVER,
            HIGH_CLIENT,
            80,
            52002,
            1,
            1 + req1.len() as u32,
            TCP_ACK,
            b"",
        ),
        41,
        &mut rep,
    );
    assert!(rev_ack.offload.is_none());
    let rev_out2 = p.inspect_frame(
        &tcp_frame(
            HIGH_CLIENT,
            LOW_SERVER,
            52002,
            80,
            1 + req1.len() as u32,
            1,
            TCP_PSH | TCP_ACK,
            req2,
        ),
        41,
        &mut rep,
    );
    assert_eq!(rev_out2.verdict, PacketVerdict::Drop);
    assert_eq!(
        rev_out2.offload.expect("reversed keep-alive drop").action,
        RuleAction::Drop
    );
}

#[test]
#[expect(clippy::too_many_lines)]
fn reset_flow_and_lru_eviction_clear_pending_allow_state() {
    // Part A: explicit reset_flow clears pending confirmation.
    let mut p = pipeline(
        &[rule("deny", 443, 6, "tls.sni == 'blocked.example'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();
    let allowed = client_hello_record("allowed.example");
    let blocked = client_hello_record("blocked.example");
    let key_a = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 53001, 443, 6, 0).0;

    let out = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            53001,
            443,
            1,
            0,
            TCP_PSH | TCP_ACK,
            &allowed,
        ),
        50,
        &mut rep,
    );
    assert!(out.offload.is_none());
    assert!(p.reset_flow(&key_a));

    let ghost_ack = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            53001,
            10,
            1 + allowed.len() as u32,
            TCP_ACK,
            b"",
        ),
        50,
        &mut rep,
    );
    assert_eq!(ghost_ack.verdict, PacketVerdict::Forward);
    assert!(
        ghost_ack.offload.is_none(),
        "reset flow must not ghost-offload"
    );

    let reuse = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            53001,
            443,
            1,
            0,
            TCP_PSH | TCP_ACK,
            &blocked,
        ),
        51,
        &mut rep,
    );
    assert_eq!(reuse.verdict, PacketVerdict::Drop);
    assert_eq!(reuse.offload.expect("reuse drop").action, RuleAction::Drop);

    // Part B: FlowSlab LRU eviction clears victim's PendingAllow slot.
    let cfg = PipelineConfig {
        flow_capacity: 2,
        stage2_capacity: 4,
        ..PipelineConfig::default()
    };
    let mut small = pipeline(
        &[rule("deny", 443, 6, "tls.sni == 'blocked.example'")],
        &cfg,
    );
    let mut rep2 = PipelineReport::default();
    let ack = 1 + allowed.len() as u32;

    assert!(
        small
            .inspect_frame(
                &tcp_frame(
                    CLIENT,
                    SERVER,
                    53010,
                    443,
                    1,
                    0,
                    TCP_PSH | TCP_ACK,
                    &allowed
                ),
                60,
                &mut rep2,
            )
            .offload
            .is_none()
    );
    assert!(
        small
            .inspect_frame(
                &tcp_frame(
                    CLIENT,
                    SERVER,
                    53011,
                    443,
                    1,
                    0,
                    TCP_PSH | TCP_ACK,
                    &allowed
                ),
                61,
                &mut rep2,
            )
            .offload
            .is_none()
    );
    // Inserting flow 53012 evicts LRU flow 53010.
    assert!(
        small
            .inspect_frame(
                &tcp_frame(
                    CLIENT,
                    SERVER,
                    53012,
                    443,
                    1,
                    0,
                    TCP_PSH | TCP_ACK,
                    &allowed
                ),
                62,
                &mut rep2,
            )
            .offload
            .is_none()
    );
    assert_eq!(rep2.flow_evictions, 1);

    // Evicted flow 53010 ACK must not confirm or offload.
    assert!(
        small
            .inspect_frame(
                &tcp_frame(SERVER, CLIENT, 443, 53010, 10, ack, TCP_ACK, b""),
                63,
                &mut rep2,
            )
            .offload
            .is_none()
    );
    // Live flow 53011 ACK must still confirm and offload ALLOW.
    let live_confirm = small.inspect_frame(
        &tcp_frame(SERVER, CLIENT, 443, 53011, 10, ack, TCP_ACK, b""),
        63,
        &mut rep2,
    );
    assert_eq!(
        live_confirm.offload.expect("live flow confirms").action,
        RuleAction::Allow
    );
}

#[test]
fn quic_initial_requires_server_confirmation_and_pure_l4_udp_stays_stateless() {
    let mut p = pipeline(
        &[rule("deny-quic", 443, 17, "tls.sni == 'blocked.example'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();

    // Pure L3/L4 UDP outside port 443 stays out of FlowSlab (preserving wave4 stateless contract).
    let udp_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 54001, 9999, b"hello"),
        70,
        &mut rep,
    );
    assert_eq!(udp_out.verdict, PacketVerdict::Forward);
    assert!(udp_out.offload.is_none());
    assert_eq!(p.active_flows(), 0);
    let decisions_before_quic = rep.decisions.len();

    // Unilateral QUIC v1 Client Initial must forward without offloading until server confirms.
    let client_scid = [0x01, 0x02, 0x03, 0x04];
    let server_scid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let quic_pkt = seal_quic_initial("allowed.example");
    let quic_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 54002, 443, &quic_pkt),
        70,
        &mut rep,
    );
    assert_eq!(quic_out.verdict, PacketVerdict::Forward);
    assert!(quic_out.offload.is_none());
    assert_eq!(rep.decisions.len(), decisions_before_quic + 1);

    // Duplicate Client Initial must never self-confirm.
    let dup = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 54002, 443, &quic_pkt),
        70,
        &mut rep,
    );
    assert_eq!(dup.verdict, PacketVerdict::Forward);
    assert!(dup.offload.is_none());

    // Server Retry must not confirm.
    let mut retry = vec![0xf0];
    retry.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    retry.push(client_scid.len() as u8);
    retry.extend_from_slice(&client_scid);
    retry.push(server_scid.len() as u8);
    retry.extend_from_slice(&server_scid);
    retry.resize(retry.len() + 16, 0xaa);
    assert!(
        p.inspect_frame(&udp_frame(SERVER, CLIENT, 443, 54002, &retry), 70, &mut rep)
            .offload
            .is_none()
    );

    // Server Initial with wrong version or wrong DCID must not confirm.
    let wrong_ver =
        seal_quic_initial_custom(QUIC_VERSION_2, &client_scid, &server_scid, &[0x01], 1);
    assert!(
        p.inspect_frame(
            &udp_frame(SERVER, CLIENT, 443, 54002, &wrong_ver),
            70,
            &mut rep
        )
        .offload
        .is_none()
    );
    let wrong_dcid = seal_quic_initial_custom(
        QUIC_VERSION_1,
        &[0x99, 0x99, 0x99, 0x99],
        &server_scid,
        &[0x01],
        0,
    );
    assert!(
        p.inspect_frame(
            &udp_frame(SERVER, CLIENT, 443, 54002, &wrong_dcid),
            70,
            &mut rep
        )
        .offload
        .is_none()
    );

    // Matching Server Initial confirms and offloads ALLOW exactly once.
    let server_init =
        seal_quic_initial_custom(QUIC_VERSION_1, &client_scid, &server_scid, &[0x01], 0);
    let confirm = p.inspect_frame(
        &udp_frame(SERVER, CLIENT, 443, 54002, &server_init),
        70,
        &mut rep,
    );
    assert_eq!(confirm.verdict, PacketVerdict::Forward);
    let off = confirm.offload.expect("QUIC server confirm offload");
    assert_eq!(off.action, RuleAction::Allow);
    assert_ne!(off.decision.sni_hash, 0);
    assert_eq!(rep.decisions.len(), decisions_before_quic + 1);

    // Subsequent packet emits no second offload.
    let after = p.inspect_frame(
        &udp_frame(SERVER, CLIENT, 443, 54002, &server_init),
        70,
        &mut rep,
    );
    assert_eq!(after.verdict, PacketVerdict::Forward);
    assert!(after.offload.is_none());
}
