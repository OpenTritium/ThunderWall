//! Wave 16 integration tests:
//! - Bidirectional QUIC v1/v2 Server Initial / Handshake confirmation before `FlowOffload::Allow`
//! - Passive NAT rebinding / same-CID migration inheriting `sni_hash`, `etld1_hash`, `ja4_hash`
//! - Hot-swapped policy (`install_snapshot`) and `domain_deny` dataset blocking migrated short headers
//! - `install_snapshot`, `reset_flow`, and LRU eviction clearing `PendingAllow::Quic`
//! - Blocked Client Initial caching `odcid` to stop port-hopped short headers
//! - Stateless drop of orphan 1-RTT short headers (`quic.is_short_header && !quic.migrated`)
//!   without poisoning `BLOCK_FLOW_MAP`, allowing same-port re-handshake

pub mod support;

use support::internet_checksum;
use thunderwall_common::{CanonicalFlowKey, PortRange};
use thunderwall_dpi::hash::{extract_etld1, fnv1a_64_ascii_lower};
use thunderwall_dpi::{
    Aes128, QUIC_VERSION_1, QUIC_VERSION_2, QuicCid, QuicInitialKeys, QuicVersion,
};
use thunderwall_engine::{
    FlowInvalidation, InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport,
};
use thunderwall_policy::{
    LiveDataSetKind, LiveDataSetStore, PolicyCompiler, RuleAction, RuleMode, RuleSpec,
};

const CLIENT_A: [u8; 4] = [10, 0, 0, 10];
const CLIENT_NAT: [u8; 4] = [10, 0, 0, 99];
const SERVER: [u8; 4] = [10, 0, 0, 2];
const OTHER_SERVER: [u8; 4] = [10, 0, 0, 3];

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
    } else {
        panic!("test varint out of range");
    }
}

fn udp_frame(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut frame = vec![0u8; 14 + usize::from(total_len)];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&total_len.to_be_bytes());
    frame[22] = 64;
    frame[23] = 17;
    frame[26..30].copy_from_slice(&src_ip);
    frame[30..34].copy_from_slice(&dst_ip);
    let csum = internet_checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&csum.to_be_bytes());
    frame[34..36].copy_from_slice(&src_port.to_be_bytes());
    frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
    frame[38..40].copy_from_slice(&udp_len.to_be_bytes());
    // Leave UDP checksum 0 (valid optional checksum for IPv4).
    frame[42..].copy_from_slice(payload);
    frame
}

fn client_hello_handshake(sni: &str) -> Vec<u8> {
    let mut sni_list = vec![0u8];
    sni_list.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(sni.as_bytes());
    let mut sni_payload = Vec::new();
    sni_payload.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    sni_payload.extend_from_slice(&sni_list);

    let alpn = [0x00, 0x03, 0x02, b'h', b'3'];
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_payload.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_payload);
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    exts.extend_from_slice(&alpn);
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x44u8; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = vec![0x01, 0x00];
    hs.extend_from_slice(&(body.len() as u16).to_be_bytes());
    hs.extend_from_slice(&body);
    hs
}

fn seal_client_initial(version: u32, dcid: &[u8], scid: &[u8], sni: &str) -> Vec<u8> {
    let hs = client_hello_handshake(sni);
    let mut frames = vec![0x06];
    encode_varint(0, &mut frames);
    encode_varint(hs.len() as u64, &mut frames);
    frames.extend_from_slice(&hs);

    let type_bits = match version {
        QUIC_VERSION_1 => 0u8,
        QUIC_VERSION_2 => 1u8,
        _ => panic!("unsupported version"),
    };
    let keys = QuicInitialKeys::derive(
        QuicVersion::from_raw(version).expect("valid version"),
        QuicCid::parse(dcid).expect("valid dcid"),
    );
    let pn_len = 2usize;
    let pn = 1u64;

    let mut payload = frames;
    let mut hdr_prefix = vec![0xc0 | (type_bits << 4) | ((pn_len as u8) - 1)];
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
        .expect("sample");
    let mask = Aes128::new(&keys.hp).encrypt_block(sample);
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    packet
}

fn server_long_hdr(version: u32, is_handshake: bool, dcid: &[u8], scid: &[u8]) -> Vec<u8> {
    let type_bits = match (version, is_handshake) {
        (QUIC_VERSION_1, false) => 0u8,
        (QUIC_VERSION_1, true) => 2u8,
        (QUIC_VERSION_2, false) => 1u8,
        (QUIC_VERSION_2, true) => 3u8,
        _ => panic!("unsupported version"),
    };
    let mut pkt = vec![0xc0 | (type_bits << 4)];
    pkt.extend_from_slice(&version.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);
    pkt.resize(pkt.len() + 32, 0xaa);
    pkt
}

fn short_hdr(dcid: &[u8], marker: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0x42];
    pkt.extend_from_slice(dcid);
    pkt.extend_from_slice(marker);
    if pkt.len() < 21 {
        pkt.resize(21, 0x55);
    }
    pkt
}

fn rule(id: &str, cel: &str, action: RuleAction) -> RuleSpec {
    RuleSpec {
        priority: 10,
        id: id.to_owned(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![17],
        dst_ports: vec![PortRange::single(443)],
        cel_expr: cel.to_owned(),
        action,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn pipeline(rules: &[RuleSpec], cfg: &PipelineConfig) -> InspectionPipeline {
    let policy = PolicyCompiler::compile(rules, RuleAction::Allow).expect("compile");
    InspectionPipeline::new(policy, cfg)
}

#[test]
fn quic_bidirectional_confirm_and_nat_rebinding_preserves_hashes() {
    let mut p = pipeline(
        &[rule(
            "deny-sni",
            "tls.sni == 'blocked.example'",
            RuleAction::Drop,
        )],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();
    let odcid = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17];
    let cscid = [0x01, 0x02, 0x03, 0x04];
    let sscid = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02];

    let init = seal_client_initial(QUIC_VERSION_1, &odcid, &cscid, "cdn.example.com");
    let o1 = p.inspect_frame(
        &udp_frame(CLIENT_A, SERVER, 50_001, 443, &init),
        10,
        &mut rep,
    );
    assert_eq!(o1.verdict(), PacketVerdict::Forward);
    assert!(o1.offload().is_none());

    let srv_hs = server_long_hdr(QUIC_VERSION_1, true, &cscid, &sscid);
    let o2 = p.inspect_frame(
        &udp_frame(SERVER, CLIENT_A, 443, 50_001, &srv_hs),
        10,
        &mut rep,
    );
    assert_eq!(o2.verdict(), PacketVerdict::Forward);
    let orig_off = o2.offload().expect("server Handshake confirms QUIC allow");
    assert_eq!(orig_off.decision().action, RuleAction::Allow);
    assert_eq!(
        orig_off.decision().sni_hash,
        fnv1a_64_ascii_lower(b"cdn.example.com")
    );
    assert_eq!(
        orig_off.decision().etld1_hash,
        fnv1a_64_ascii_lower(extract_etld1("cdn.example.com").as_bytes())
    );
    assert_ne!(orig_off.decision().ja4_hash, 0);

    // Client migrates to new NAT IP and port using the confirmed server SCID.
    let mig_pkt = short_hdr(&sscid, b"after-nat-rebind");
    let o3 = p.inspect_frame(
        &udp_frame(CLIENT_NAT, SERVER, 61_234, 443, &mig_pkt),
        12,
        &mut rep,
    );
    assert_eq!(o3.verdict(), PacketVerdict::Forward);
    let mig_off = o3.offload().expect("migrated short header offloads allow");
    assert_eq!(mig_off.decision().action, RuleAction::Allow);
    assert_eq!(mig_off.decision().sni_hash, orig_off.decision().sni_hash);
    assert_eq!(
        mig_off.decision().etld1_hash,
        orig_off.decision().etld1_hash
    );
    assert_eq!(mig_off.decision().ja4_hash, orig_off.decision().ja4_hash);

    // Same CID toward a different server IP or port must NOT match.
    let wrong_srv = p.inspect_frame(
        &udp_frame(CLIENT_NAT, OTHER_SERVER, 61_235, 443, &mig_pkt),
        12,
        &mut rep,
    );
    assert_eq!(wrong_srv.verdict(), PacketVerdict::Forward);
    assert!(wrong_srv.offload().is_none());
}

#[test]
#[expect(clippy::too_many_lines)]
fn quic_hotswap_policy_and_domain_deny_block_migrated_short_header() {
    // Part A: eager_tls_fingerprints on an empty allow-all policy + install_snapshot blocking migrated flow.
    let cfg = PipelineConfig {
        eager_tls_fingerprints: true,
        ..PipelineConfig::default()
    };
    let mut p = pipeline(&[], &cfg);
    let mut rep = PipelineReport::default();

    let odcid = [0x21; 8];
    let cscid = [0x22; 4];
    let sscid = [0x23; 8];
    let init = seal_client_initial(QUIC_VERSION_1, &odcid, &cscid, "retro-q.example");
    let o1 = p.inspect_frame(
        &udp_frame(CLIENT_A, SERVER, 51_001, 443, &init),
        20,
        &mut rep,
    );
    assert_eq!(o1.verdict(), PacketVerdict::Forward);
    assert!(
        o1.offload().is_none(),
        "eager QUIC initial still confirms bidirectionally"
    );

    let srv = server_long_hdr(QUIC_VERSION_1, false, &cscid, &sscid);
    let o2 = p.inspect_frame(
        &udp_frame(SERVER, CLIENT_A, 443, 51_001, &srv),
        20,
        &mut rep,
    );
    assert_eq!(
        o2.offload().expect("confirm").decision().action,
        RuleAction::Allow
    );

    let new_policy = PolicyCompiler::compile(
        &[rule(
            "block-migrated-sni",
            "tls.sni == 'retro-q.example' && quic.migrated",
            RuleAction::Drop,
        )],
        RuleAction::Allow,
    )
    .expect("new policy");
    p.install_snapshot(
        p.snapshot().with_policy(new_policy),
        FlowInvalidation::PendingAllows,
    );

    let mig = short_hdr(&sscid, b"hotswap-blocked");
    let o3 = p.inspect_frame(
        &udp_frame(CLIENT_NAT, SERVER, 61_001, 443, &mig),
        21,
        &mut rep,
    );
    assert_eq!(o3.verdict(), PacketVerdict::Drop);
    let drop_off = o3.offload().expect("hot-swap block offload");
    assert_eq!(drop_off.decision().action, RuleAction::Drop);
    assert_eq!(
        drop_off.decision().sni_hash,
        fnv1a_64_ascii_lower(b"retro-q.example")
    );

    // Part B: Stage 1 domain_deny dataset blocks migrated short header without recompiling rules.
    let mut p2 = pipeline(&[], &cfg);
    let mut rep2 = PipelineReport::default();
    let odcid2 = [0x31; 8];
    let cscid2 = [0x32; 4];
    let sscid2 = [0x33; 8];
    let init2 = seal_client_initial(QUIC_VERSION_1, &odcid2, &cscid2, "ds-blocked.example");
    assert!(
        p2.inspect_frame(
            &udp_frame(CLIENT_A, SERVER, 51_002, 443, &init2),
            20,
            &mut rep2
        )
        .offload()
        .is_none()
    );
    let srv2 = server_long_hdr(QUIC_VERSION_1, true, &cscid2, &sscid2);
    assert_eq!(
        p2.inspect_frame(
            &udp_frame(SERVER, CLIENT_A, 443, 51_002, &srv2),
            20,
            &mut rep2
        )
        .offload()
        .expect("confirm ds flow")
        .decision()
        .action,
        RuleAction::Allow
    );
    let mut ds = LiveDataSetStore::new();
    ds.apply_patch(
        "domain_deny",
        LiveDataSetKind::Domain,
        &["ds-blocked.example".to_owned()],
        &[],
        true,
    )
    .expect("patch");
    p2.install_snapshot(
        p2.snapshot().with_datasets(ds),
        FlowInvalidation::PendingAllows,
    );
    let o_ds = p2.inspect_frame(
        &udp_frame(
            CLIENT_NAT,
            SERVER,
            61_002,
            443,
            &short_hdr(&sscid2, b"ds-mig"),
        ),
        22,
        &mut rep2,
    );
    assert_eq!(o_ds.verdict(), PacketVerdict::Drop);
    assert_eq!(
        o_ds.offload().expect("ds block offload").decision().action,
        RuleAction::Drop
    );
}

#[test]
#[expect(clippy::too_many_lines)]
fn install_snapshot_reset_flow_and_lru_eviction_clear_pending_quic_allow() {
    let mut p = pipeline(
        &[rule(
            "deny-bad",
            "tls.sni == 'blocked.example'",
            RuleAction::Drop,
        )],
        &PipelineConfig {
            flow_capacity: 2,
            ..PipelineConfig::default()
        },
    );
    let mut rep = PipelineReport::default();

    let odcid = [0x41; 8];
    let cscid = [0x42; 4];
    let sscid = [0x43; 8];
    let init = seal_client_initial(QUIC_VERSION_1, &odcid, &cscid, "switch.example");
    assert!(
        p.inspect_frame(
            &udp_frame(CLIENT_A, SERVER, 52_001, 443, &init),
            30,
            &mut rep
        )
        .offload()
        .is_none()
    );

    // Hot-swap clears PendingAllow::Quic so stale Server Initial never emits Allow.
    let stricter = PolicyCompiler::compile(
        &[rule(
            "deny-switch",
            "tls.sni == 'switch.example'",
            RuleAction::Drop,
        )],
        RuleAction::Allow,
    )
    .expect("stricter");
    p.install_snapshot(
        p.snapshot().with_policy(stricter),
        FlowInvalidation::PendingAllows,
    );
    let srv = server_long_hdr(QUIC_VERSION_1, false, &cscid, &sscid);
    assert!(
        p.inspect_frame(
            &udp_frame(SERVER, CLIENT_A, 443, 52_001, &srv),
            30,
            &mut rep
        )
        .offload()
        .is_none()
    );
    let retry_init = p.inspect_frame(
        &udp_frame(CLIENT_A, SERVER, 52_001, 443, &init),
        31,
        &mut rep,
    );
    assert_eq!(retry_init.verdict(), PacketVerdict::Drop);
    assert_eq!(
        retry_init
            .offload()
            .expect("re-eval drop")
            .decision()
            .action,
        RuleAction::Drop
    );

    // reset_flow clears pending QUIC allow.
    let mut p2 = pipeline(
        &[rule(
            "deny-bad",
            "tls.sni == 'blocked.example'",
            RuleAction::Drop,
        )],
        &PipelineConfig {
            flow_capacity: 2,
            ..PipelineConfig::default()
        },
    );
    let mut rep2 = PipelineReport::default();
    let key_a = CanonicalFlowKey::from_ipv4(CLIENT_A, SERVER, 52_010, 443, 17, 0).0;
    assert!(
        p2.inspect_frame(
            &udp_frame(CLIENT_A, SERVER, 52_010, 443, &init),
            40,
            &mut rep2
        )
        .offload()
        .is_none()
    );
    assert!(p2.reset_flow(&key_a));
    assert!(
        p2.inspect_frame(
            &udp_frame(SERVER, CLIENT_A, 443, 52_010, &srv),
            40,
            &mut rep2
        )
        .offload()
        .is_none()
    );

    // LRU eviction clears victim's pending QUIC allow while preserving live flow.
    assert!(
        p2.inspect_frame(
            &udp_frame(CLIENT_A, SERVER, 52_011, 443, &init),
            41,
            &mut rep2
        )
        .offload()
        .is_none()
    );
    assert!(
        p2.inspect_frame(
            &udp_frame(CLIENT_A, SERVER, 52_012, 443, &init),
            42,
            &mut rep2
        )
        .offload()
        .is_none()
    );
    assert!(
        p2.inspect_frame(
            &udp_frame(CLIENT_A, SERVER, 52_013, 443, &init),
            43,
            &mut rep2
        )
        .offload()
        .is_none()
    );
    assert!(
        p2.inspect_frame(
            &udp_frame(SERVER, CLIENT_A, 443, 52_011, &srv),
            43,
            &mut rep2
        )
        .offload()
        .is_none()
    );
    assert_eq!(
        p2.inspect_frame(
            &udp_frame(SERVER, CLIENT_A, 443, 52_012, &srv),
            43,
            &mut rep2
        )
        .offload()
        .expect("live flow confirms")
        .decision()
        .action,
        RuleAction::Allow
    );
}

#[test]
fn blocked_client_initial_caches_odcid_and_drops_port_hopped_short_header() {
    let mut p = pipeline(
        &[rule(
            "deny-bad",
            "tls.sni == 'blocked.example'",
            RuleAction::Drop,
        )],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();
    let odcid = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
    let cscid = [0x55; 4];
    let init = seal_client_initial(QUIC_VERSION_1, &odcid, &cscid, "blocked.example");

    let o1 = p.inspect_frame(
        &udp_frame(CLIENT_A, SERVER, 53_001, 443, &init),
        50,
        &mut rep,
    );
    assert_eq!(o1.verdict(), PacketVerdict::Drop);
    assert_eq!(
        o1.offload()
            .expect("initial drop offload")
            .decision()
            .action,
        RuleAction::Drop
    );

    // Port-hopped 1-RTT short header carrying the blocked ODCID is caught and blocked.
    let hop = short_hdr(&odcid, b"port-hop-bypass");
    let o2 = p.inspect_frame(
        &udp_frame(CLIENT_NAT, SERVER, 63_001, 443, &hop),
        51,
        &mut rep,
    );
    assert_eq!(o2.verdict(), PacketVerdict::Drop);
    assert_eq!(
        o2.offload()
            .expect("port-hop block offload")
            .decision()
            .action,
        RuleAction::Drop
    );

    // A subsequent shadow rule cannot downgrade the enforced CID block.
    let mut shadow = rule("shadow", "tls.sni == 'blocked.example'", RuleAction::Drop);
    shadow.mode = RuleMode::Shadow;
    let next = PolicyCompiler::compile(&[shadow], RuleAction::Allow).unwrap();
    p.install_snapshot(
        p.snapshot().with_policy(next),
        FlowInvalidation::PendingAllows,
    );
    let again = p.inspect_frame(
        &udp_frame(CLIENT_NAT, SERVER, 63_002, 443, &hop),
        52,
        &mut rep,
    );
    assert_eq!(again.verdict(), PacketVerdict::Drop);
    assert_eq!(again.decision().unwrap().mode, RuleMode::Enforce);
}

#[test]
fn orphan_short_header_drops_statelessly_and_allows_same_port_rehandshake() {
    let mut p = pipeline(
        &[rule(
            "drop-orphan-1rtt",
            "quic.is_short_header && !quic.migrated",
            RuleAction::Drop,
        )],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();
    let odcid = [0x61; 8];
    let cscid = [0x62; 4];
    let sscid = [0x63; 8];

    // 1. Unknown orphan 1-RTT short header drops statelessly without polluting FlowSlab/BLOCK_FLOW_MAP.
    let orphan = short_hdr(&[0x77; 8], b"unknown-1rtt-payload");
    let o_orphan = p.inspect_frame(
        &udp_frame(CLIENT_A, SERVER, 54_321, 443, &orphan),
        60,
        &mut rep,
    );
    assert_eq!(o_orphan.verdict(), PacketVerdict::Drop);
    assert!(
        o_orphan.offload().is_none(),
        "orphan drop must NOT poison BLOCK_FLOW_MAP"
    );
    assert_eq!(p.active_flows(), 0);

    // 2. Negative cases: <21B UDP and non-QUIC fixed-bit=0 UDP pass untouched.
    let too_short = vec![0x42u8; 20];
    assert_eq!(
        p.inspect_frame(
            &udp_frame(CLIENT_A, SERVER, 54_321, 443, &too_short),
            60,
            &mut rep
        )
        .verdict(),
        PacketVerdict::Forward
    );
    let non_quic = vec![0x00u8; 32];
    assert_eq!(
        p.inspect_frame(
            &udp_frame(CLIENT_A, SERVER, 54_321, 443, &non_quic),
            60,
            &mut rep
        )
        .verdict(),
        PacketVerdict::Forward
    );

    // 3. Same-port re-handshake Initial succeeds and confirms bidirectionally.
    let init = seal_client_initial(QUIC_VERSION_1, &odcid, &cscid, "rehandshake.example");
    let o_init = p.inspect_frame(
        &udp_frame(CLIENT_A, SERVER, 54_321, 443, &init),
        61,
        &mut rep,
    );
    assert_eq!(o_init.verdict(), PacketVerdict::Forward);
    assert!(o_init.offload().is_none());

    let srv = server_long_hdr(QUIC_VERSION_1, false, &cscid, &sscid);
    let o_srv = p.inspect_frame(
        &udp_frame(SERVER, CLIENT_A, 443, 54_321, &srv),
        61,
        &mut rep,
    );
    assert_eq!(o_srv.verdict(), PacketVerdict::Forward);
    assert_eq!(
        o_srv
            .offload()
            .expect("re-handshake allow")
            .decision()
            .action,
        RuleAction::Allow
    );

    // 4. Migrated 1-RTT short header on a new NAT IP/port passes because quic.migrated == true.
    let mig = short_hdr(&sscid, b"migrated-legit-1rtt");
    let o_mig = p.inspect_frame(
        &udp_frame(CLIENT_NAT, SERVER, 64_321, 443, &mig),
        62,
        &mut rep,
    );
    assert_eq!(o_mig.verdict(), PacketVerdict::Forward);
    assert_eq!(
        o_mig.offload().expect("migrated allow").decision().action,
        RuleAction::Allow
    );
}

#[test]
fn quic_v2_bidirectional_confirm_and_migration() {
    let mut p = pipeline(
        &[rule(
            "deny-bad",
            "tls.sni == 'blocked.example'",
            RuleAction::Drop,
        )],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();
    let odcid = [0x81; 8];
    let cscid = [0x82; 4];
    let sscid = [0x83; 8];

    let init = seal_client_initial(QUIC_VERSION_2, &odcid, &cscid, "v2.example.org");
    assert!(
        p.inspect_frame(
            &udp_frame(CLIENT_A, SERVER, 55_001, 443, &init),
            70,
            &mut rep
        )
        .offload()
        .is_none()
    );
    // v2 Handshake uses long-header type 3.
    let srv_hs = server_long_hdr(QUIC_VERSION_2, true, &cscid, &sscid);
    let o_srv = p.inspect_frame(
        &udp_frame(SERVER, CLIENT_A, 443, 55_001, &srv_hs),
        70,
        &mut rep,
    );
    let orig = o_srv.offload().expect("v2 Handshake confirm");
    assert_eq!(orig.decision().action, RuleAction::Allow);

    let mig = short_hdr(&sscid, b"v2-migrated-1rtt");
    let o_mig = p.inspect_frame(
        &udp_frame(CLIENT_NAT, SERVER, 65_001, 443, &mig),
        71,
        &mut rep,
    );
    assert_eq!(o_mig.verdict(), PacketVerdict::Forward);
    let mig_off = o_mig.offload().expect("v2 migrated allow");
    assert_eq!(mig_off.decision().sni_hash, orig.decision().sni_hash);
    assert_eq!(mig_off.decision().ja4_hash, orig.decision().ja4_hash);
}

#[test]
fn dataset_only_refresh_prevents_pending_quic_confirmation() {
    let mut p = pipeline(
        &[rule(
            "deny-bad",
            "tls.sni == 'blocked.example'",
            RuleAction::Drop,
        )],
        &PipelineConfig::default(),
    );
    let mut report = PipelineReport::default();
    let scid = [0x42; 4];
    let client = udp_frame(
        CLIENT_A,
        SERVER,
        52001,
        443,
        &seal_client_initial(QUIC_VERSION_1, &[0x41; 8], &scid, "switch.example"),
    );
    let first = p.inspect_frame(&client, 30, &mut report);
    assert_eq!(first.verdict(), PacketVerdict::Forward);
    assert!(first.offload().is_none());
    let mut next = p.snapshot().clone();
    next.datasets
        .apply_patch(
            "domain_deny",
            LiveDataSetKind::Domain,
            &["switch.example".to_string()],
            &[],
            false,
        )
        .unwrap();
    p.install_snapshot(next, FlowInvalidation::PendingAllows);
    let peer = udp_frame(
        SERVER,
        CLIENT_A,
        443,
        52001,
        &server_long_hdr(QUIC_VERSION_1, false, &scid, &[0x43; 8]),
    );
    let response = p.inspect_frame(&peer, 31, &mut report);
    assert!(response.offload().is_none(), "{response:?}");
    let mut fresh = InspectionPipeline::new(p.snapshot().clone(), &PipelineConfig::default());
    let peer_first = fresh.inspect_frame(&peer, 31, &mut report);
    assert!(peer_first.offload().is_none());
    assert_eq!(
        fresh.inspect_frame(&client, 32, &mut report).verdict(),
        PacketVerdict::Drop
    );
    let retry = p.inspect_frame(&client, 32, &mut report);
    assert_eq!(retry.verdict(), PacketVerdict::Drop);
    assert_eq!(retry.offload().unwrap().decision().action, RuleAction::Drop);
}
