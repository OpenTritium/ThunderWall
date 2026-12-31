//! Wave 4 Slice A integration tests:
//! - Multi-packet PQ QUIC v1 Initial reassembly, `tls.*` parity, `q...` JA4, and hash persistence
//! - QUIC `0-RTT` hold-until-Initial and explicit `quic.is_0rtt == true` drop policy
//! - QUIC conflicting `CRYPTO` overlap fail-closed re-evaluation (`evasion.tcp_overlap`)
//! - QUIC `dns.mismatch` correlation via SNI extracted from QUIC Initial
//! - Pure L3/L4 rule skipping QUIC decryption (`facts_requested == 0`)
//! - Lazy `SSH`, `WireGuard`, and `OpenVPN` (UDP + TCP framed + negative) rule evaluation
//! - Fixed-capacity `PendingDnsTable` flooding, oldest eviction, expiry cleanup, and resolution
//! - QUIC `Stage2Slab` slot recycling, LRU eviction, exhaustion fail-closed, and decrypt failure

use std::io::Cursor;

use thunderwall_common::{FACT_OPENVPN, FACT_QUIC, FACT_SSH, FACT_WIREGUARD, PortRange};
use thunderwall_dpi::hash::{extract_etld1, fnv1a_64_ascii_lower};
use thunderwall_dpi::{
    Aes128, QUIC_VERSION_1, QUIC_VERSION_2, QuicCid, QuicInitialKeys, QuicVersion,
};
use thunderwall_engine::{InspectionPipeline, PipelineConfig, PipelineReport};
use thunderwall_io::{PcapIo, write_pcap};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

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

fn ext(ext_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn build_client_hello(host: &str, key_share_len: usize, with_ech: bool) -> Vec<u8> {
    let mut sni_list = vec![0u8];
    sni_list.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(host.as_bytes());
    let mut sni_payload = Vec::new();
    sni_payload.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    sni_payload.extend_from_slice(&sni_list);

    let mut alpn_list = vec![2u8];
    alpn_list.extend_from_slice(b"h3");
    let mut alpn_payload = Vec::new();
    alpn_payload.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
    alpn_payload.extend_from_slice(&alpn_list);

    let mut exts = vec![
        ext(0x0000, &sni_payload),
        ext(0x0010, &alpn_payload),
        ext(0x002b, &[2, 0x03, 0x04]),
        ext(0x000d, &[0x00, 0x04, 0x04, 0x03, 0x08, 0x04]),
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
    body.push(0);
    body.extend_from_slice(&6u16.to_be_bytes());
    for c in [0x1301u16, 0x1302, 0x1303] {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]);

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

fn seal_initial_packet(
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    pn_len: usize,
    frames: &[u8],
) -> Vec<u8> {
    let type_bits = match version {
        QUIC_VERSION_1 => 0u8,
        QUIC_VERSION_2 => 1u8,
        _ => panic!("unsupported QUIC version"),
    };
    let keys = QuicInitialKeys::derive(
        QuicVersion::from_raw(version).expect("valid version"),
        QuicCid::parse(dcid).expect("valid dcid"),
    );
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

fn build_eth_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let mut frame = Vec::with_capacity(14 + ip_len);
    frame.extend_from_slice(&[0xaa; 6]);
    frame.extend_from_slice(&[0xbb; 6]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&ip);

    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    frame.extend_from_slice(&udp);
    frame
}

fn build_eth_ipv4_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ip_len = 20 + 20 + payload.len();
    let mut frame = Vec::with_capacity(14 + ip_len);
    frame.extend_from_slice(&[0xaa; 6]);
    frame.extend_from_slice(&[0xbb; 6]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&ip);

    let tcp_len = 20 + payload.len();
    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x18;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let csum = internet_checksum(&pseudo);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&tcp);
    frame
}

fn build_dns_query(txid: u16, qname: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&[0; 6]);
    for label in qname.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf
}

fn build_dns_a_response(txid: u16, qname: &str, ip: [u8; 4], ttl: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x8180u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&[0; 4]);
    for label in qname.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0xc00cu16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&ttl.to_be_bytes());
    buf.extend_from_slice(&4u16.to_be_bytes());
    buf.extend_from_slice(&ip);
    buf
}

fn rule(
    priority: u32,
    id: &str,
    ip_protos: Vec<u8>,
    dst_ports: Vec<PortRange>,
    cel: &str,
    action: RuleAction,
) -> RuleSpec {
    RuleSpec {
        priority,
        id: id.to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos,
        dst_ports,
        cel_expr: cel.to_string(),
        action,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn run_batch(pipeline: &mut InspectionPipeline, packets: &[(u64, Vec<u8>)]) -> PipelineReport {
    let mut pcap_bytes = Vec::new();
    let refs: Vec<(u64, &[u8])> = packets.iter().map(|(ts, b)| (*ts, b.as_slice())).collect();
    write_pcap(&mut pcap_bytes, &refs).expect("write pcap");
    let mut io = PcapIo::from_reader(Cursor::new(pcap_bytes)).expect("open pcap");
    pipeline.run_io(&mut io).expect("run pipeline")
}

#[test]
#[expect(clippy::too_many_lines)]
fn multi_packet_pq_quic_v1_initial_blocked_by_sni_and_ja4_and_persists_hashes() {
    let rules = vec![
        rule(
            10,
            "drop-quic-sni",
            vec![17],
            vec![PortRange::single(443)],
            "tls.sni == 'pq.blocked.example'",
            RuleAction::Drop,
        ),
        rule(
            20,
            "drop-quic-ja4",
            vec![17],
            vec![PortRange::single(443)],
            "quic.is_quic && quic.version == 1 && tls.ja4.startsWith('q13d') && tls.etld1 == 'ja4target.example'",
            RuleAction::Drop,
        ),
    ];
    let snapshot = PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile");
    let config = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 4,
        ..PipelineConfig::default()
    };
    let mut pipeline = InspectionPipeline::new(snapshot, &config);

    let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];
    let hs = build_client_hello("pq.blocked.example", 1800, true);
    assert!(hs.len() > 1800);
    let split = 980usize;
    let pkt1 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid,
        &[1, 2, 3, 4],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
    );
    let pkt2 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid,
        &[1, 2, 3, 4],
        1,
        2,
        &crypto_frame(split, &hs[split..]),
    );

    // Out-of-order: second fragment arrives first and must NOT emit an Allow decision.
    let f2 = build_eth_ipv4_udp([10, 0, 0, 1], [1, 1, 1, 1], 50_001, 443, &pkt2);
    let r1 = run_batch(&mut pipeline, &[(1_000_000_000, f2)]);
    assert_eq!(r1.decisions, []);
    assert_eq!(r1.pending_segments, 1);
    assert_eq!(pipeline.free_stage2_slots(), config.stage2_capacity - 1);

    // First fragment completes reassembly, drops by `tls.sni`, persists hashes, and frees slot.
    let f1 = build_eth_ipv4_udp([10, 0, 0, 1], [1, 1, 1, 1], 50_001, 443, &pkt1);
    let r2 = run_batch(&mut pipeline, &[(1_001_000_000, f1)]);
    assert_eq!(r2.decisions.len(), 1);
    let d = &r2.decisions[0];
    assert_eq!(d.action, RuleAction::Drop);
    assert_eq!(d.matched_rule_id, Some(0));
    assert!(d.flags.tls_has_ech());
    assert_eq!(d.sni_hash, fnv1a_64_ascii_lower(b"pq.blocked.example"));
    assert_eq!(
        d.etld1_hash,
        fnv1a_64_ascii_lower(extract_etld1("pq.blocked.example").as_bytes())
    );
    assert_ne!(d.ja4_hash, 0);
    assert_eq!(pipeline.free_stage2_slots(), config.stage2_capacity);

    let entry = pipeline
        .flow_entry(&d.flow_key)
        .expect("decided QUIC flow stored in FlowSlab");
    assert_eq!(entry.meta.sni_hash.raw(), d.sni_hash);
    assert_eq!(entry.meta.etld1_hash.raw(), d.etld1_hash);
    assert_eq!(entry.meta.ja4_hash.raw(), d.ja4_hash);

    // Subsequent 0-RTT on an already-decided flow short-circuits without holding or duplicating.
    let post_0rtt = [0xd0, 0x00, 0x00, 0x00, 0x01, 0x00, 0xaa];
    let r3 = run_batch(
        &mut pipeline,
        &[(
            1_002_000_000,
            build_eth_ipv4_udp([10, 0, 0, 1], [1, 1, 1, 1], 50_001, 443, &post_0rtt),
        )],
    );
    assert_eq!(r3.decisions, []);
    assert_eq!(r3.quic_0rtt_held, 0);

    // Second QUIC flow matched via `quic.is_quic`, `quic.version`, `tls.ja4` ('q' prefix), and `tls.etld1`.
    let hs2 = build_client_hello("api.ja4target.example", 0, false);
    let q2 = seal_initial_packet(
        QUIC_VERSION_1,
        &[0x11; 8],
        &[],
        0,
        2,
        &crypto_frame(0, &hs2),
    );
    let r4 = run_batch(
        &mut pipeline,
        &[(
            2_000_000_000,
            build_eth_ipv4_udp([10, 0, 0, 2], [1, 1, 1, 1], 50_002, 443, &q2),
        )],
    );
    assert_eq!(r4.decisions.len(), 1);
    assert_eq!(r4.decisions[0].action, RuleAction::Drop);
    assert_eq!(r4.decisions[0].matched_rule_id, Some(1));
    assert_ne!(r4.decisions[0].ja4_hash, 0);
    assert_eq!(pipeline.free_stage2_slots(), config.stage2_capacity);
}

#[test]
#[expect(clippy::too_many_lines)]
fn quic_0rtt_held_before_initial_and_explicitly_dropped_by_policy() {
    let v1_0rtt = [0xd0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
    let v2_0rtt = [0xe0, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x00];

    // Case A: no `quic.is_0rtt` rule, even with `!tls.has_sni -> Allow` present.
    // 0-RTT MUST be held (never allowed) and consume zero Stage2 slots.
    let hold_rules = vec![
        rule(
            10,
            "drop-evil",
            vec![17],
            vec![PortRange::single(443)],
            "tls.sni == 'evil.example'",
            RuleAction::Drop,
        ),
        rule(
            20,
            "allow-no-sni",
            vec![17],
            vec![PortRange::single(443)],
            "!tls.has_sni",
            RuleAction::Allow,
        ),
    ];
    let cfg = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 4,
        ..PipelineConfig::default()
    };
    let mut hold_pipe = InspectionPipeline::new(
        PolicyCompiler::compile(&hold_rules, RuleAction::Allow).expect("compile"),
        &cfg,
    );
    let r_hold = run_batch(
        &mut hold_pipe,
        &[(
            1_000_000_000,
            build_eth_ipv4_udp([10, 0, 1, 1], [1, 1, 1, 1], 51_001, 443, &v1_0rtt),
        )],
    );
    assert_eq!(r_hold.decisions, []);
    assert_eq!(r_hold.quic_0rtt_held, 1);
    assert_eq!(hold_pipe.free_stage2_slots(), cfg.stage2_capacity);

    // 0-RTT arriving between Initial #1 and Initial #2 must not disrupt reassembly.
    let dcid = [0x42; 8];
    let hs = build_client_hello("evil.example", 1800, false);
    let split = 980usize;
    let init1 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid,
        &[],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
    );
    let init2 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid,
        &[],
        1,
        2,
        &crypto_frame(split, &hs[split..]),
    );
    let r_mid = run_batch(
        &mut hold_pipe,
        &[
            (
                2_000_000_000,
                build_eth_ipv4_udp([10, 0, 1, 1], [1, 1, 1, 1], 51_001, 443, &init1),
            ),
            (
                2_001_000_000,
                build_eth_ipv4_udp([10, 0, 1, 1], [1, 1, 1, 1], 51_001, 443, &v1_0rtt),
            ),
            (
                2_002_000_000,
                build_eth_ipv4_udp([10, 0, 1, 1], [1, 1, 1, 1], 51_001, 443, &init2),
            ),
        ],
    );
    assert_eq!(r_mid.quic_0rtt_held, 1);
    assert_eq!(r_mid.decisions.len(), 1);
    assert_eq!(r_mid.decisions[0].action, RuleAction::Drop);
    assert_eq!(r_mid.decisions[0].matched_rule_id, Some(0));
    assert_eq!(hold_pipe.free_stage2_slots(), cfg.stage2_capacity);

    // Case B: explicit `quic.is_0rtt == true -> Drop` rule drops both v1 and v2 0-RTT immediately.
    let drop_0rtt_rules = vec![rule(
        10,
        "drop-0rtt",
        vec![17],
        vec![PortRange::single(443)],
        "quic.is_0rtt == true",
        RuleAction::Drop,
    )];
    let mut drop_pipe = InspectionPipeline::new(
        PolicyCompiler::compile(&drop_0rtt_rules, RuleAction::Allow).expect("compile"),
        &cfg,
    );
    let r_drop = run_batch(
        &mut drop_pipe,
        &[
            (
                1_000_000_000,
                build_eth_ipv4_udp([10, 0, 1, 2], [1, 1, 1, 1], 51_002, 443, &v1_0rtt),
            ),
            (
                1_001_000_000,
                build_eth_ipv4_udp([10, 0, 1, 3], [1, 1, 1, 1], 51_003, 443, &v2_0rtt),
            ),
        ],
    );
    assert_eq!(r_drop.quic_0rtt_held, 2);
    assert_eq!(r_drop.decisions.len(), 2);
    for d in &r_drop.decisions {
        assert_eq!(d.action, RuleAction::Drop);
        assert_eq!(d.matched_rule_id, Some(0));
        assert_ne!(d.facts_requested & FACT_QUIC, 0);
    }

    // Case C: even an explicit `quic.is_0rtt == true -> Allow` must NOT emit Allow on 0-RTT.
    let allow_0rtt_rules = vec![rule(
        10,
        "allow-0rtt",
        vec![17],
        vec![PortRange::single(443)],
        "quic.is_0rtt == true",
        RuleAction::Allow,
    )];
    let mut allow_pipe = InspectionPipeline::new(
        PolicyCompiler::compile(&allow_0rtt_rules, RuleAction::Allow).expect("compile"),
        &cfg,
    );
    let r_allow = run_batch(
        &mut allow_pipe,
        &[(
            1_000_000_000,
            build_eth_ipv4_udp([10, 0, 1, 4], [1, 1, 1, 1], 51_004, 443, &v1_0rtt),
        )],
    );
    assert_eq!(r_allow.decisions, []);
    assert_eq!(r_allow.quic_0rtt_held, 1);
}

#[test]
fn quic_conflicting_crypto_overlap_sets_tcp_overlap_and_drops() {
    let rules = vec![
        rule(
            10,
            "drop-overlap",
            vec![17],
            vec![PortRange::single(443)],
            "evasion.tcp_overlap",
            RuleAction::Drop,
        ),
        rule(
            20,
            "drop-sni",
            vec![17],
            vec![PortRange::single(443)],
            "tls.sni == 'evil.example'",
            RuleAction::Drop,
        ),
    ];
    let cfg = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 4,
        ..PipelineConfig::default()
    };
    let mut pipeline = InspectionPipeline::new(
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile"),
        &cfg,
    );

    let dcid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let hs = build_client_hello("safe.example.com", 0, false);
    let mut tampered = hs.clone();
    tampered[20] ^= 0xff;
    let pkt1 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid,
        &[],
        0,
        2,
        &crypto_frame(0, &hs[..100]),
    );
    let pkt2 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid,
        &[],
        1,
        2,
        &crypto_frame(10, &tampered[10..100]),
    );

    let report = run_batch(
        &mut pipeline,
        &[
            (
                1_000_000_000,
                build_eth_ipv4_udp([10, 0, 2, 1], [1, 1, 1, 1], 52_001, 443, &pkt1),
            ),
            (
                1_001_000_000,
                build_eth_ipv4_udp([10, 0, 2, 1], [1, 1, 1, 1], 52_001, 443, &pkt2),
            ),
        ],
    );
    assert_eq!(report.decisions.len(), 1);
    let d = &report.decisions[0];
    assert_eq!(d.action, RuleAction::Drop);
    assert_eq!(d.matched_rule_id, Some(0));
    assert!(d.flags.tcp_overlap());
    assert_eq!(pipeline.free_stage2_slots(), cfg.stage2_capacity);
}

#[test]
fn quic_dns_mismatch_uses_sni_from_quic_initial() {
    let rules = vec![rule(
        10,
        "drop-dns-mismatch",
        vec![17],
        vec![PortRange::single(443)],
        "dns.mismatch && tls.has_sni",
        RuleAction::Drop,
    )];
    let mut pipeline = InspectionPipeline::new(
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile"),
        &PipelineConfig::default(),
    );

    let dns_q = build_eth_ipv4_udp(
        [10, 0, 3, 1],
        [8, 8, 8, 8],
        53_000,
        53,
        &build_dns_query(0x7777, "cdn.safe.example"),
    );
    let dns_r = build_eth_ipv4_udp(
        [8, 8, 8, 8],
        [10, 0, 3, 1],
        53,
        53_000,
        &build_dns_a_response(0x7777, "cdn.safe.example", [203, 0, 113, 9], 120),
    );
    let bad_sni = seal_initial_packet(
        QUIC_VERSION_1,
        &[0x21; 8],
        &[],
        0,
        2,
        &crypto_frame(0, &build_client_hello("imposter.other.org", 0, false)),
    );
    let good_sni = seal_initial_packet(
        QUIC_VERSION_1,
        &[0x22; 8],
        &[],
        0,
        2,
        &crypto_frame(0, &build_client_hello("cdn.safe.example", 0, false)),
    );

    let report = run_batch(
        &mut pipeline,
        &[
            (1_000_000_000, dns_q),
            (1_001_000_000, dns_r),
            (
                1_002_000_000,
                build_eth_ipv4_udp([10, 0, 3, 1], [203, 0, 113, 9], 53_001, 443, &bad_sni),
            ),
            (
                1_003_000_000,
                build_eth_ipv4_udp([10, 0, 3, 1], [203, 0, 113, 9], 53_002, 443, &good_sni),
            ),
        ],
    );
    assert_eq!(report.dns_cache_inserts, 1);
    let by_port = |port: u16| {
        report
            .decisions
            .iter()
            .find(|d| d.flow_key.ep0_port == port || d.flow_key.ep1_port == port)
            .expect("decision")
    };
    assert_eq!(by_port(53_001).action, RuleAction::Drop);
    assert_eq!(by_port(53_001).matched_rule_id, Some(0));
    assert_eq!(by_port(53_002).action, RuleAction::Allow);
}

#[test]
fn pure_l3_l4_rule_on_quic_skips_decryption() {
    let rules = vec![rule(
        10,
        "drop-udp-443",
        vec![17],
        vec![PortRange::single(443)],
        "",
        RuleAction::Drop,
    )];
    let cfg = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 4,
        ..PipelineConfig::default()
    };
    let mut pipeline = InspectionPipeline::new(
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile"),
        &cfg,
    );

    let init = seal_initial_packet(
        QUIC_VERSION_1,
        &[0x33; 8],
        &[],
        0,
        2,
        &crypto_frame(0, &build_client_hello("blocked.example", 0, false)),
    );
    let v1_0rtt = [0xd0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
    let report = run_batch(
        &mut pipeline,
        &[
            (
                1_000_000_000,
                build_eth_ipv4_udp([10, 0, 4, 1], [1, 1, 1, 1], 54_001, 443, &init),
            ),
            (
                1_001_000_000,
                build_eth_ipv4_udp([10, 0, 4, 2], [1, 1, 1, 1], 54_002, 443, &v1_0rtt),
            ),
        ],
    );
    assert_eq!(report.decisions.len(), 2);
    assert_eq!(report.quic_0rtt_held, 0);
    assert_eq!(pipeline.active_flows(), 0);
    assert_eq!(pipeline.free_stage2_slots(), cfg.stage2_capacity);
    for d in &report.decisions {
        assert_eq!(d.action, RuleAction::Drop);
        assert_eq!(d.facts_requested, 0);
    }
}

#[test]
#[expect(clippy::too_many_lines)]
fn tunnel_rules_ssh_wireguard_and_openvpn_lazy_eval() {
    let rules = vec![
        rule(
            10,
            "drop-ssh",
            vec![6],
            vec![PortRange::single(22)],
            "ssh.present && ssh.version == '2.0' && ssh.software == 'OpenSSH_9.6p1'",
            RuleAction::Drop,
        ),
        rule(
            20,
            "drop-wg-init",
            vec![17],
            vec![PortRange::single(51_820)],
            "wg.present && wg.kind == 1",
            RuleAction::Drop,
        ),
        rule(
            30,
            "drop-ovpn-reset",
            vec![],
            vec![PortRange::single(1_194)],
            "ovpn.present && ovpn.opcode == 7 && ovpn.is_control_reset",
            RuleAction::Drop,
        ),
        rule(
            40,
            "drop-ovpn-data-v2",
            vec![17],
            vec![PortRange::single(1_195)],
            "quic.is_quic == false && ovpn.present && ovpn.opcode == 9 && !ovpn.is_control_reset",
            RuleAction::Drop,
        ),
    ];
    let mut pipeline = InspectionPipeline::new(
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile"),
        &PipelineConfig::default(),
    );

    let mut wg_init = [0u8; 148];
    wg_init[0] = 1;
    let mut wg_bad_reserved = wg_init;
    wg_bad_reserved[2] = 1;

    let mut ovpn_udp = [0u8; 14];
    ovpn_udp[0] = 0x38; // opcode=7, key_id=0
    let mut ovpn_tcp = vec![0x00, 14];
    ovpn_tcp.extend_from_slice(&ovpn_udp);
    let mut ovpn_data_v2 = [0u8; 24];
    ovpn_data_v2[0] = 0x48; // opcode=9 (also has QUIC short-header fixed bit set!)
    let http_decoy = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

    let report = run_batch(
        &mut pipeline,
        &[
            (
                1_000_000_000,
                build_eth_ipv4_tcp(
                    [10, 0, 5, 1],
                    [2, 2, 2, 2],
                    55_001,
                    22,
                    b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n",
                ),
            ),
            (
                1_001_000_000,
                build_eth_ipv4_tcp([10, 0, 5, 1], [2, 2, 2, 2], 55_002, 22, http_decoy),
            ),
            (
                1_002_000_000,
                build_eth_ipv4_udp([10, 0, 5, 2], [2, 2, 2, 3], 55_003, 51_820, &wg_init),
            ),
            (
                1_003_000_000,
                build_eth_ipv4_udp(
                    [10, 0, 5, 2],
                    [2, 2, 2, 3],
                    55_004,
                    51_820,
                    &wg_bad_reserved,
                ),
            ),
            (
                1_004_000_000,
                build_eth_ipv4_udp([10, 0, 5, 3], [2, 2, 2, 4], 55_005, 1_194, &ovpn_udp),
            ),
            (
                1_005_000_000,
                build_eth_ipv4_tcp([10, 0, 5, 3], [2, 2, 2, 4], 55_006, 1_194, &ovpn_tcp),
            ),
            (
                1_006_000_000,
                build_eth_ipv4_udp([10, 0, 5, 3], [2, 2, 2, 4], 55_007, 1_194, http_decoy),
            ),
            (
                1_007_000_000,
                build_eth_ipv4_tcp([10, 0, 5, 3], [2, 2, 2, 4], 55_008, 1_194, http_decoy),
            ),
            (
                1_008_000_000,
                build_eth_ipv4_udp([10, 0, 5, 3], [2, 2, 2, 4], 55_009, 1_195, &ovpn_data_v2),
            ),
        ],
    );

    let by_port = |port: u16| {
        report
            .decisions
            .iter()
            .find(|d| d.flow_key.ep0_port == port || d.flow_key.ep1_port == port)
            .expect("decision")
    };

    assert_eq!(by_port(55_001).action, RuleAction::Drop);
    assert_eq!(by_port(55_001).facts_requested, FACT_SSH);
    assert_eq!(by_port(55_002).action, RuleAction::Allow);

    assert_eq!(by_port(55_003).action, RuleAction::Drop);
    assert_eq!(by_port(55_003).facts_requested, FACT_WIREGUARD);
    assert_eq!(by_port(55_004).action, RuleAction::Allow);

    assert_eq!(by_port(55_005).action, RuleAction::Drop);
    assert_eq!(by_port(55_005).facts_requested, FACT_OPENVPN);
    assert_eq!(by_port(55_006).action, RuleAction::Drop);
    assert_eq!(by_port(55_006).facts_requested, FACT_OPENVPN);
    assert_eq!(by_port(55_007).action, RuleAction::Allow);
    assert_eq!(by_port(55_008).action, RuleAction::Allow);

    assert_eq!(by_port(55_009).action, RuleAction::Drop);
    assert_eq!(by_port(55_009).matched_rule_id, Some(3));
}

#[test]
fn pending_dns_table_bounds_flood_evicts_oldest_and_resolves_recent() {
    let cfg = PipelineConfig {
        pending_dns_capacity: 4,
        ..PipelineConfig::default()
    };
    let mut pipeline = InspectionPipeline::new(
        PolicyCompiler::compile(&[], RuleAction::Allow).expect("compile"),
        &cfg,
    );

    // Flood 10 live queries at t=10s into capacity=4 -> 6 live evictions, table stays bounded at 4.
    let flood: Vec<(u64, Vec<u8>)> = (1u16..=10)
        .map(|i| {
            let name = format!("h{i}.example");
            (
                10_000_000_000 + u64::from(i) * 1_000,
                build_eth_ipv4_udp(
                    [10, 0, 6, 1],
                    [8, 8, 8, 8],
                    56_000 + i,
                    53,
                    &build_dns_query(i, &name),
                ),
            )
        })
        .collect();
    let r_flood = run_batch(&mut pipeline, &flood);
    assert_eq!(pipeline.pending_dns_len(), 4);
    assert_eq!(r_flood.pending_dns_evictions, 6);

    // Evicted txid=1 must NOT populate DnsCache; recent txid=10 MUST resolve into DnsCache.
    let r_resp = run_batch(
        &mut pipeline,
        &[
            (
                11_000_000_000,
                build_eth_ipv4_udp(
                    [8, 8, 8, 8],
                    [10, 0, 6, 1],
                    53,
                    56_001,
                    &build_dns_a_response(1, "h1.example", [198, 51, 100, 1], 60),
                ),
            ),
            (
                11_001_000_000,
                build_eth_ipv4_udp(
                    [8, 8, 8, 8],
                    [10, 0, 6, 1],
                    53,
                    56_010,
                    &build_dns_a_response(10, "h10.example", [198, 51, 100, 10], 60),
                ),
            ),
        ],
    );
    assert_eq!(r_resp.dns_cache_inserts, 1);
    assert_eq!(pipeline.pending_dns_len(), 3);

    // Advance past expiry (10 + 10 = 20s -> 30s): reclaiming expired slots is not a live eviction.
    let r_exp = run_batch(
        &mut pipeline,
        &[
            (
                30_000_000_000,
                build_eth_ipv4_udp(
                    [10, 0, 6, 1],
                    [8, 8, 8, 8],
                    56_011,
                    53,
                    &build_dns_query(11, "h11.example"),
                ),
            ),
            (
                30_001_000_000,
                build_eth_ipv4_udp(
                    [10, 0, 6, 1],
                    [8, 8, 8, 8],
                    56_012,
                    53,
                    &build_dns_query(12, "h12.example"),
                ),
            ),
            (
                30_002_000_000,
                build_eth_ipv4_udp(
                    [10, 0, 6, 1],
                    [8, 8, 8, 8],
                    56_013,
                    53,
                    &build_dns_query(13, "h13.example"),
                ),
            ),
            (
                30_003_000_000,
                build_eth_ipv4_udp(
                    [10, 0, 6, 1],
                    [8, 8, 8, 8],
                    56_014,
                    53,
                    &build_dns_query(14, "h14.example"),
                ),
            ),
        ],
    );
    assert_eq!(pipeline.pending_dns_len(), 4);
    assert_eq!(r_exp.pending_dns_evictions, 0);
}

#[test]
#[expect(clippy::too_many_lines)]
fn quic_slot_recycling_and_exhaustion_zero_leak() {
    let rules = vec![
        rule(
            10,
            "drop-truncated",
            vec![17],
            vec![PortRange::single(443)],
            "dpi.truncated",
            RuleAction::Drop,
        ),
        rule(
            20,
            "inspect-sni",
            vec![17],
            vec![PortRange::single(443)],
            "tls.sni == 'blocked.example'",
            RuleAction::Drop,
        ),
    ];

    // Part 1: FlowSlab LRU eviction recycles QUIC slots cleanly across 10 flows with capacity=4.
    let lru_cfg = PipelineConfig {
        flow_capacity: 4,
        stage2_capacity: 4,
        ..PipelineConfig::default()
    };
    let mut lru_pipe = InspectionPipeline::new(
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile"),
        &lru_cfg,
    );
    let hs = build_client_hello("ok.example", 1800, false);
    let split = 980usize;

    let flood: Vec<(u64, Vec<u8>)> = (0u16..10)
        .map(|i| {
            let dcid = [i as u8; 8];
            let pkt1 = seal_initial_packet(
                QUIC_VERSION_1,
                &dcid,
                &[],
                0,
                2,
                &crypto_frame(0, &hs[..split]),
            );
            (
                1_000_000_000 + u64::from(i) * 1_000,
                build_eth_ipv4_udp(
                    [10, 0, 7, (i as u8) + 1],
                    [1, 1, 1, 1],
                    57_000 + i,
                    443,
                    &pkt1,
                ),
            )
        })
        .collect();
    let r_flood = run_batch(&mut lru_pipe, &flood);
    assert_eq!(r_flood.flow_evictions, 6);
    assert_eq!(r_flood.reasm_pool_exhausted, 0);
    assert_eq!(lru_pipe.active_flows(), 4);
    assert_eq!(lru_pipe.free_stage2_slots(), 0);

    let tail: Vec<(u64, Vec<u8>)> = (6u16..10)
        .map(|i| {
            let dcid = [i as u8; 8];
            let pkt2 = seal_initial_packet(
                QUIC_VERSION_1,
                &dcid,
                &[],
                1,
                2,
                &crypto_frame(split, &hs[split..]),
            );
            (
                2_000_000_000 + u64::from(i) * 1_000,
                build_eth_ipv4_udp(
                    [10, 0, 7, (i as u8) + 1],
                    [1, 1, 1, 1],
                    57_000 + i,
                    443,
                    &pkt2,
                ),
            )
        })
        .collect();
    let r_tail = run_batch(&mut lru_pipe, &tail);
    assert_eq!(r_tail.decisions.len(), 4);
    assert!(
        r_tail
            .decisions
            .iter()
            .all(|d| d.action == RuleAction::Allow && !d.flags.dpi_truncated())
    );
    assert_eq!(lru_pipe.free_stage2_slots(), lru_cfg.stage2_capacity);

    // Part 2: Stage2Slab exhaustion fails closed with `dpi.truncated` and releases zero-leak.
    let exh_cfg = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 1,
        ..PipelineConfig::default()
    };
    let mut exh_pipe = InspectionPipeline::new(
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile"),
        &exh_cfg,
    );
    let p1 = seal_initial_packet(
        QUIC_VERSION_1,
        &[0xaa; 8],
        &[],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
    );
    let p2 = seal_initial_packet(
        QUIC_VERSION_1,
        &[0xbb; 8],
        &[],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
    );
    let r_exh = run_batch(
        &mut exh_pipe,
        &[
            (
                1_000_000_000,
                build_eth_ipv4_udp([10, 0, 8, 1], [1, 1, 1, 1], 58_001, 443, &p1),
            ),
            (
                1_001_000_000,
                build_eth_ipv4_udp([10, 0, 8, 2], [1, 1, 1, 1], 58_002, 443, &p2),
            ),
        ],
    );
    assert_eq!(r_exh.reasm_pool_exhausted, 1);
    assert_eq!(r_exh.decisions.len(), 1);
    assert_eq!(r_exh.decisions[0].action, RuleAction::Drop);
    assert_eq!(r_exh.decisions[0].matched_rule_id, Some(0));
    assert!(r_exh.decisions[0].flags.dpi_truncated());
    assert_eq!(exh_pipe.free_stage2_slots(), 0);

    // Completing flow 1 returns the sole Stage2 slot.
    let p1_cont = seal_initial_packet(
        QUIC_VERSION_1,
        &[0xaa; 8],
        &[],
        1,
        2,
        &crypto_frame(split, &hs[split..]),
    );
    let r_done = run_batch(
        &mut exh_pipe,
        &[(
            2_000_000_000,
            build_eth_ipv4_udp([10, 0, 8, 1], [1, 1, 1, 1], 58_001, 443, &p1_cont),
        )],
    );
    assert_eq!(r_done.decisions.len(), 1);
    assert_eq!(r_done.decisions[0].action, RuleAction::Allow);
    assert_eq!(exh_pipe.free_stage2_slots(), 1);

    // Part 3: DecryptFailed on first Initial packet must release its slot with zero leak.
    let mut tampered = seal_initial_packet(
        QUIC_VERSION_1,
        &[0xcc; 8],
        &[],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
    );
    tampered[800] ^= 0x01;
    let r_bad = run_batch(
        &mut exh_pipe,
        &[(
            3_000_000_000,
            build_eth_ipv4_udp([10, 0, 8, 3], [1, 1, 1, 1], 58_003, 443, &tampered),
        )],
    );
    assert_eq!(r_bad.decisions.len(), 1);
    assert_eq!(exh_pipe.free_stage2_slots(), 1);

    // Part 4: Mid-handshake DecryptFailed after an authenticated Initial #1 must NOT prematurely
    // allow/close the flow; the genuine Initial #2 must still complete and release the slot.
    let dcid4 = [0xdd; 8];
    let ok1 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid4,
        &[],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
    );
    let ok2 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid4,
        &[],
        1,
        2,
        &crypto_frame(split, &hs[split..]),
    );
    let mut spoof2 = ok2.clone();
    spoof2[800] ^= 0x01;
    let r_mid = run_batch(
        &mut exh_pipe,
        &[
            (
                4_000_000_000,
                build_eth_ipv4_udp([10, 0, 8, 4], [1, 1, 1, 1], 58_004, 443, &ok1),
            ),
            (
                4_001_000_000,
                build_eth_ipv4_udp([10, 0, 8, 4], [1, 1, 1, 1], 58_004, 443, &spoof2),
            ),
        ],
    );
    assert_eq!(r_mid.decisions, []);
    assert_eq!(exh_pipe.free_stage2_slots(), 0);
    let r_mid_done = run_batch(
        &mut exh_pipe,
        &[(
            4_002_000_000,
            build_eth_ipv4_udp([10, 0, 8, 4], [1, 1, 1, 1], 58_004, 443, &ok2),
        )],
    );
    assert_eq!(r_mid_done.decisions.len(), 1);
    assert_eq!(r_mid_done.decisions[0].action, RuleAction::Allow);
    assert_eq!(exh_pipe.free_stage2_slots(), 1);
}

#[test]
fn quic_retry_dcid_change_resets_crypto_buffer_in_pipeline() {
    let rules = vec![RuleSpec {
        priority: 1,
        id: "block-retry-evil".to_owned(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![17],
        dst_ports: vec![PortRange::single(443)],
        cel_expr: "tls.sni == 'retry-evil.example'".to_owned(),
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }];
    let cfg = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 2,
        ..PipelineConfig::default()
    };
    let mut pipe = InspectionPipeline::new(
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile"),
        &cfg,
    );

    let dcid1 = [0x21u8; 8];
    let dcid2 = [0x42u8; 8];
    let hs1 = build_client_hello("first.example", 1600, false);
    let hs2 = build_client_hello("retry-evil.example", 1600, false);
    let split = 900usize;

    let p1 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid1,
        &[1, 2, 3, 4],
        0,
        2,
        &crypto_frame(0, &hs1[..split]),
    );
    let mut forged = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid2,
        &[1, 2, 3, 4],
        0,
        2,
        &crypto_frame(0, &hs2[..split]),
    );
    forged[700] ^= 0x55;
    let r1 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid2,
        &[1, 2, 3, 4],
        0,
        2,
        &crypto_frame(0, &hs2[..split]),
    );
    let r2 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid2,
        &[1, 2, 3, 4],
        1,
        2,
        &crypto_frame(split, &hs2[split..]),
    );

    let frames = vec![
        (
            1_000_000_000,
            build_eth_ipv4_udp([10, 0, 9, 1], [1, 1, 1, 1], 59_001, 443, &p1),
        ),
        (
            1_001_000_000,
            build_eth_ipv4_udp([10, 0, 9, 1], [1, 1, 1, 1], 59_001, 443, &forged),
        ),
        (
            1_002_000_000,
            build_eth_ipv4_udp([10, 0, 9, 1], [1, 1, 1, 1], 59_001, 443, &r1),
        ),
        (
            1_003_000_000,
            build_eth_ipv4_udp([10, 0, 9, 1], [1, 1, 1, 1], 59_001, 443, &r2),
        ),
    ];
    let report = run_batch(&mut pipe, &frames);
    assert_eq!(report.decisions.len(), 1);
    assert_eq!(report.decisions[0].action, RuleAction::Drop);
    assert_eq!(report.decisions[0].matched_rule_id, Some(0));
    assert!(!report.decisions[0].flags.tcp_overlap());
    assert_eq!(pipe.free_stage2_slots(), cfg.stage2_capacity);
}

#[test]
fn quic_stage2_independent_timeout_reaps_stalled_initial_and_fails_closed() {
    let rules = vec![RuleSpec {
        priority: 1,
        id: "allow-tls".to_owned(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![17],
        dst_ports: vec![PortRange::single(443)],
        cel_expr: "tls.has_sni".to_owned(),
        action: RuleAction::Allow,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }];
    let cfg = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 2,
        stage2_reasm_timeout_sec: 2,
        ..PipelineConfig::default()
    };
    let mut pipe = InspectionPipeline::new(
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile"),
        &cfg,
    );
    let dcid = [0x61u8; 8];
    let hs = build_client_hello("stalled-quic.example", 1600, false);
    let split = 900usize;
    let p1 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid,
        &[1, 2, 3, 4],
        0,
        2,
        &crypto_frame(0, &hs[..split]),
    );
    let p2 = seal_initial_packet(
        QUIC_VERSION_1,
        &dcid,
        &[1, 2, 3, 4],
        1,
        2,
        &crypto_frame(split, &hs[split..]),
    );
    let f1 = build_eth_ipv4_udp([10, 0, 9, 5], [1, 1, 1, 1], 59_005, 443, &p1);
    let f2 = build_eth_ipv4_udp([10, 0, 9, 5], [1, 1, 1, 1], 59_005, 443, &p2);
    let mut report = PipelineReport::default();

    let o1 = pipe.inspect_frame(&f1, 10, &mut report);
    assert_eq!(o1.verdict, thunderwall_engine::PacketVerdict::Forward);
    assert_eq!(pipe.active_stage2_slots(), 1);

    assert_eq!(pipe.reap_expired_flows(12, 300, 8), 0);
    assert_eq!(pipe.active_stage2_slots(), 1);

    assert_eq!(pipe.reap_expired_flows(13, 300, 8), 0);
    assert_eq!(pipe.active_stage2_slots(), 0);
    assert_eq!(pipe.free_stage2_slots(), cfg.stage2_capacity);
    assert_eq!(pipe.active_flows(), 1);

    let o2 = pipe.inspect_frame(&f2, 14, &mut report);
    assert_eq!(o2.verdict, thunderwall_engine::PacketVerdict::Drop);
}
