//! Live-path contract of `Phase0Pipeline::inspect_frame`: per-frame verdict + L0 offload hint.

use thunderwall_common::CanonicalFlowKey;
use thunderwall_engine::{PacketVerdict, Phase0Pipeline, PipelineConfig, PipelineReport};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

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

const CLIENT: [u8; 4] = [10, 0, 0, 10];
const SERVER: [u8; 4] = [93, 184, 216, 34];

fn tcp_frame(
    src: [u8; 4],
    dst: [u8; 4],
    sp: u16,
    dp: u16,
    seq: u32,
    payload: &[u8],
    corrupt_csum: bool,
) -> Vec<u8> {
    let ip_len = 20 + 20 + payload.len();
    let mut f = Vec::new();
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
    let c = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&ip);
    let tcp_len = 20 + payload.len();
    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&sp.to_be_bytes());
    tcp[2..4].copy_from_slice(&dp.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x18;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src);
    pseudo.extend_from_slice(&dst);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let mut csum = internet_checksum(&pseudo);
    if corrupt_csum {
        csum ^= 0xffff;
    }
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(&tcp);
    f
}

fn arp_frame() -> Vec<u8> {
    let mut f = vec![0xff; 6];
    f.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    f.extend_from_slice(&0x0806u16.to_be_bytes());
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.extend_from_slice(&[6, 4]);
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    f.extend_from_slice(&[10, 0, 0, 9]);
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&[10, 0, 0, 1]);
    f.resize(60, 0);
    f
}

fn client_hello_record(sni: &str) -> Vec<u8> {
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
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn spec(id: &str, dst_port: u16, proto: u8, cel: &str, mode: RuleMode) -> RuleSpec {
    RuleSpec {
        priority: 10,
        id: id.to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![proto],
        dst_ports: vec![(dst_port, dst_port)],
        cel_expr: cel.to_string(),
        action: RuleAction::Drop,
        mode,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn pipeline(rules: &[RuleSpec]) -> Phase0Pipeline {
    let policy = PolicyCompiler::compile(rules, RuleAction::Allow).expect("compile");
    Phase0Pipeline::new(policy, &PipelineConfig::default())
}

fn key(sp: u16, dp: u16) -> CanonicalFlowKey {
    CanonicalFlowKey::from_ipv4(CLIENT, SERVER, sp, dp, 6, 0).0
}

#[test]
fn denied_sni_drops_and_offloads_block_then_later_packets_drop_without_reoffload() {
    let mut p = pipeline(&[spec(
        "deny",
        443,
        6,
        "tls.sni == 'blocked.example'",
        RuleMode::Enforce,
    )]);
    let mut rep = PipelineReport::default();
    let hello = client_hello_record("blocked.example");

    let out = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50000, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out.verdict, PacketVerdict::Drop);
    let off = out.offload.expect("first decision must request L0 offload");
    assert_eq!(off.action, RuleAction::Drop);
    assert_eq!(off.flow_key, key(50000, 443));

    // Retransmission on the decided flow: still dropped by L1, but no second offload.
    let out2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50000, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out2.verdict, PacketVerdict::Drop);
    assert!(out2.offload.is_none());
}

#[expect(clippy::too_many_arguments)]
fn tcp_ack_frame(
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
    let mut f = Vec::new();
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
    let c = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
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
    let mut pseudo = Vec::new();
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

#[test]
fn allowed_flow_forwards_and_offloads_allow_once() {
    let mut p = pipeline(&[spec(
        "deny",
        443,
        6,
        "tls.sni == 'blocked.example'",
        RuleMode::Enforce,
    )]);
    let mut rep = PipelineReport::default();
    let hello = client_hello_record("allowed.example");
    // Initiating packet must forward WITHOUT offloading until the peer confirms.
    let out = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50001, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out.verdict, PacketVerdict::Forward);
    assert!(out.offload.is_none());

    let confirm = p.inspect_frame(
        &tcp_ack_frame(
            SERVER,
            CLIENT,
            443,
            50001,
            10,
            1 + hello.len() as u32,
            0x10,
            b"",
        ),
        100,
        &mut rep,
    );
    assert_eq!(confirm.verdict, PacketVerdict::Forward);
    assert_eq!(confirm.offload.expect("offload").action, RuleAction::Allow);

    // Subsequent packet after confirmation must not emit a second offload.
    let after = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            50001,
            443,
            1 + hello.len() as u32,
            b"data",
            false,
        ),
        100,
        &mut rep,
    );
    assert_eq!(after.verdict, PacketVerdict::Forward);
    assert!(after.offload.is_none());

    // Port 80 never matches the 443-only rule: allowed after peer ACK confirms.
    let req = b"GET / HTTP/1.1\r\n\r\n";
    let out80 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50002, 80, 1, req, false),
        100,
        &mut rep,
    );
    assert_eq!(out80.verdict, PacketVerdict::Forward);
    assert!(out80.offload.is_none());

    let confirm80 = p.inspect_frame(
        &tcp_ack_frame(
            SERVER,
            CLIENT,
            80,
            50002,
            10,
            1 + req.len() as u32,
            0x10,
            b"",
        ),
        100,
        &mut rep,
    );
    assert_eq!(confirm80.verdict, PacketVerdict::Forward);
    assert_eq!(
        confirm80.offload.expect("offload").action,
        RuleAction::Allow
    );
}

#[test]
fn tls_client_hello_split_across_tcp_segments_forwards_first_then_drops_on_completion() {
    let mut p = pipeline(&[spec(
        "deny",
        443,
        6,
        "tls.sni == 'blocked.example'",
        RuleMode::Enforce,
    )]);
    let mut rep = PipelineReport::default();
    let rec = client_hello_record("blocked.example");
    let split = rec
        .windows(b"blocked.example".len())
        .position(|w| w == b"blocked.example")
        .unwrap()
        + 4; // mid-SNI
    let out1 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50003, 443, 1, &rec[..split], false),
        100,
        &mut rep,
    );
    assert_eq!(
        out1.verdict,
        PacketVerdict::Forward,
        "undecided handshake prefix must pass"
    );
    assert!(
        out1.offload.is_none(),
        "no offload before a decision exists"
    );

    let out2 = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            50003,
            443,
            1 + split as u32,
            &rec[split..],
            false,
        ),
        100,
        &mut rep,
    );
    assert_eq!(out2.verdict, PacketVerdict::Drop);
    assert_eq!(out2.offload.expect("offload").action, RuleAction::Drop);
}

#[test]
fn shadow_mode_drop_rule_forwards_and_never_offloads() {
    let mut p = pipeline(&[spec(
        "shadow",
        443,
        6,
        "tls.sni == 'blocked.example'",
        RuleMode::Shadow,
    )]);
    let mut rep = PipelineReport::default();
    let hello = client_hello_record("blocked.example");
    let out = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50004, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out.verdict, PacketVerdict::Forward);
    assert!(out.offload.is_none());
    assert_eq!(rep.decisions.len(), 1, "shadow decision is still reported");
    // Next packet of the same flow stays forwarded.
    let out2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50004, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out2.verdict, PacketVerdict::Forward);
}

#[test]
fn malformed_and_bad_checksum_drop_but_arp_forwards() {
    let mut p = pipeline(&[]);
    let mut rep = PipelineReport::default();
    assert_eq!(
        p.inspect_frame(&[0xaa; 5], 1, &mut rep).verdict,
        PacketVerdict::Drop
    );
    assert_eq!(rep.dropped_malformed, 1);
    let bad = tcp_frame(CLIENT, SERVER, 1, 2, 1, b"x", true);
    assert_eq!(
        p.inspect_frame(&bad, 1, &mut rep).verdict,
        PacketVerdict::Drop
    );
    assert_eq!(rep.dropped_bad_csum, 1);
    assert_eq!(
        p.inspect_frame(&arp_frame(), 1, &mut rep).verdict,
        PacketVerdict::Forward
    );
    assert_eq!(rep.arp_frames, 1);
    assert_eq!(rep.total_packets, 3);
}

#[test]
fn ssh_banner_rule_drops_via_tunnel_parser_on_live_path() {
    let mut p = pipeline(&[spec("no-ssh", 22, 6, "ssh.present", RuleMode::Enforce)]);
    let mut rep = PipelineReport::default();
    let out = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            50005,
            22,
            1,
            b"SSH-2.0-OpenSSH_9.6\r\n",
            false,
        ),
        100,
        &mut rep,
    );
    assert_eq!(out.verdict, PacketVerdict::Drop);
    assert_eq!(out.offload.expect("offload").action, RuleAction::Drop);
    // Non-SSH bytes on port 22 do not match and are allowed.
    let out2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50006, 22, 1, b"hello world\r\n", false),
        100,
        &mut rep,
    );
    assert_eq!(out2.verdict, PacketVerdict::Forward);
}

fn udp_frame(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let mut f = Vec::new();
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
    let c = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&ip);
    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&sp.to_be_bytes());
    udp[2..4].copy_from_slice(&dp.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src);
    pseudo.extend_from_slice(&dst);
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let mut csum = internet_checksum(&pseudo);
    if csum == 0 {
        csum = 0xffff;
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(&udp);
    f
}

fn pseudo_random_bytes(len: usize) -> Vec<u8> {
    let mut x = 0x1234_5678_9abc_def0u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x & 0xff) as u8
        })
        .collect()
}

#[test]
fn non_quic_udp_enforced_drops_record_decision_and_offload_block() {
    let mut p = pipeline(&[
        spec(
            "drop-wg-init",
            5353,
            17,
            "wg.present && wg.kind == 1",
            RuleMode::Enforce,
        ),
        spec(
            "drop-ovpn-reset",
            8444,
            17,
            "ovpn.present && ovpn.is_control_reset",
            RuleMode::Enforce,
        ),
        spec(
            "drop-fet-udp",
            9999,
            17,
            "dst.port == 9999 && fet.yes",
            RuleMode::Enforce,
        ),
        spec(
            "shadow-wg",
            5355,
            17,
            "wg.present && wg.kind == 1",
            RuleMode::Shadow,
        ),
    ]);
    let mut rep = PipelineReport::default();

    // WireGuard Handshake Initiation (148B).
    let mut wg_init = [0u8; 148];
    wg_init[0] = 1;
    let wg_pkt = udp_frame(CLIENT, SERVER, 40001, 5353, &wg_init);
    let out = p.inspect_frame(&wg_pkt, 100, &mut rep);
    assert_eq!(out.verdict, PacketVerdict::Drop);
    assert_eq!(out.offload.expect("wg offload").action, RuleAction::Drop);
    let out_repeat = p.inspect_frame(&wg_pkt, 101, &mut rep);
    assert_eq!(out_repeat.verdict, PacketVerdict::Drop);
    assert!(out_repeat.offload.is_none());

    // Real OpenVPN UDP P_CONTROL_HARD_RESET_CLIENT_V2 (14B).
    let ovpn_reset = [
        0x38, 0xe3, 0x40, 0x90, 0x71, 0x2f, 0xb9, 0xa8, 0xc9, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let ovpn_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 40002, 8444, &ovpn_reset),
        100,
        &mut rep,
    );
    assert_eq!(ovpn_out.verdict, PacketVerdict::Drop);
    assert_eq!(
        ovpn_out.offload.expect("ovpn offload").action,
        RuleAction::Drop
    );

    // Random 256B UDP triggering FET on port 9999.
    let rand_buf = pseudo_random_bytes(256);
    let fet_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 40003, 9999, &rand_buf),
        100,
        &mut rep,
    );
    assert_eq!(fet_out.verdict, PacketVerdict::Drop);
    assert_eq!(
        fet_out.offload.expect("fet offload").action,
        RuleAction::Drop
    );

    // Shadow rule must forward without offloading.
    let shadow_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 40004, 5355, &wg_init),
        100,
        &mut rep,
    );
    assert_eq!(shadow_out.verdict, PacketVerdict::Forward);
    assert!(shadow_out.offload.is_none());

    // Benign non-matching UDP must forward without allocating/offloading unconfirmed ALLOW.
    let benign_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 40005, 12345, b"hello udp"),
        100,
        &mut rep,
    );
    assert_eq!(benign_out.verdict, PacketVerdict::Forward);
    assert!(benign_out.offload.is_none());
}

fn build_dns_query(txid: u16, qname: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in qname.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes()); // A
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

fn build_dns_a_response(txid: u16, qname: &str, ip: [u8; 4], ttl: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in qname.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip);
    out
}

#[test]
fn standalone_dns_mismatch_rule_extracts_tls_and_http_domains() {
    let mut p = pipeline(&[spec(
        "dns-mismatch",
        443,
        6,
        "dns.cache_hit == true && dns.mismatch == true",
        RuleMode::Enforce,
    )]);
    let mut rep = PipelineReport::default();

    // Populate DnsCache: CLIENT queried good.corp.test -> SERVER.
    let q = build_dns_query(0x4242, "good.corp.test");
    let r = build_dns_a_response(0x4242, "good.corp.test", SERVER, 60);
    assert_eq!(
        p.inspect_frame(&udp_frame(CLIENT, SERVER, 53000, 53, &q), 100, &mut rep)
            .verdict,
        PacketVerdict::Forward
    );
    assert_eq!(
        p.inspect_frame(&udp_frame(SERVER, CLIENT, 53, 53000, &r), 100, &mut rep)
            .verdict,
        PacketVerdict::Forward
    );
    assert_eq!(rep.dns_cache_inserts, 1);

    // 1. Matching TLS ClientHello -> Forward.
    let good_ch = client_hello_record("good.corp.test");
    let out_good = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51001, 443, 1, &good_ch, false),
        101,
        &mut rep,
    );
    assert_eq!(out_good.verdict, PacketVerdict::Forward);

    // 2. Mismatched TLS ClientHello -> Drop + offload Drop.
    let bad_ch = client_hello_record("fronting.evil.test");
    let out_bad = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51002, 443, 1, &bad_ch, false),
        101,
        &mut rep,
    );
    assert_eq!(out_bad.verdict, PacketVerdict::Drop);
    assert_eq!(
        out_bad.offload.expect("tls offload").action,
        RuleAction::Drop
    );

    // 3. Split 2-segment mismatched TLS ClientHello -> seg1 Forward (Pending), seg2 Drop.
    let split = bad_ch.len() / 2;
    let s1 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51003, 443, 1, &bad_ch[..split], false),
        101,
        &mut rep,
    );
    assert_eq!(s1.verdict, PacketVerdict::Forward);
    assert!(s1.offload.is_none());
    let s2 = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            51003,
            443,
            1 + split as u32,
            &bad_ch[split..],
            false,
        ),
        101,
        &mut rep,
    );
    assert_eq!(s2.verdict, PacketVerdict::Drop);
    assert_eq!(
        s2.offload.expect("split tls offload").action,
        RuleAction::Drop
    );

    // 4. Mismatched HTTP/1.1 Host -> Drop + offload Drop.
    let bad_http = b"GET / HTTP/1.1\r\nHost: fronting.evil.test\r\n\r\n";
    let out_http = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51004, 443, 1, bad_http, false),
        101,
        &mut rep,
    );
    assert_eq!(out_http.verdict, PacketVerdict::Drop);
    assert_eq!(
        out_http.offload.expect("http offload").action,
        RuleAction::Drop
    );

    // 5. Non-TLS/non-HTTP SSH banner -> Forward (must not stall or false-positive).
    let out_ssh = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            51005,
            443,
            1,
            b"SSH-2.0-OpenSSH_9.9\r\n",
            false,
        ),
        101,
        &mut rep,
    );
    assert_eq!(out_ssh.verdict, PacketVerdict::Forward);
}

fn push_dnssec_opt(buf: &mut Vec<u8>, do_bit: bool) {
    buf.push(0); // root owner
    buf.extend_from_slice(&41u16.to_be_bytes()); // OPT
    buf.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
    let ttl: u32 = if do_bit { 0x0000_8000 } else { 0 };
    buf.extend_from_slice(&ttl.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
}

fn build_dnssec_query(txid: u16, qname: &str, qtype: u16, cd: bool, do_bit: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let flags: u16 = 0x0100 | if cd { 0x0010 } else { 0 };
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1
    for label in qname.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    push_dnssec_opt(&mut out, do_bit);
    out
}

fn build_dnssec_a_response(
    txid: u16,
    qname: &str,
    ip: [u8; 4],
    ad: bool,
    with_rrsig: bool,
    do_bit: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    let flags: u16 = 0x8180 | if ad { 0x0020 } else { 0 };
    let ancount: u16 = if with_rrsig { 2 } else { 1 };
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    for label in qname.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    // A record
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&120u32.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip);
    if with_rrsig {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&46u16.to_be_bytes()); // RRSIG
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&120u32.to_be_bytes());
        out.extend_from_slice(&18u16.to_be_bytes());
        out.extend_from_slice(&[0xaa; 18]);
    }
    push_dnssec_opt(&mut out, do_bit);
    out
}

#[test]
#[expect(clippy::too_many_lines)]
fn dnssec_metadata_and_symbolic_qtypes_work_end_to_end_on_udp_and_tcp() {
    let rules = vec![
        spec(
            "drop-cd",
            53,
            17,
            "dst.port == 53 && dns.cd",
            RuleMode::Enforce,
        ),
        spec(
            "drop-dnssec-qtypes",
            53,
            17,
            "dst.port == 53 && dns.qtype in ['DNSKEY', 'RRSIG', 'NSEC', 'NSEC3']",
            RuleMode::Enforce,
        ),
        RuleSpec {
            priority: 20,
            id: "match-validated-response".to_string(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6, 17],
            dst_ports: Vec::new(),
            cel_expr: "src.port == 53 && dns.ad && dns.do && dns.has_rrsig".to_string(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
    ];
    let mut p = pipeline(&rules);
    let mut rep = PipelineReport::default();

    // 1. CD=1 query is dropped; DO=1 CD=0 query is forwarded (and seeds pending_dns).
    let q_cd = build_dnssec_query(0x1001, "sec.corp.test", 1, true, true);
    assert_eq!(
        p.inspect_frame(&udp_frame(CLIENT, SERVER, 53101, 53, &q_cd), 100, &mut rep)
            .verdict,
        PacketVerdict::Drop
    );
    let q_ok = build_dnssec_query(0x1002, "sec.corp.test", 1, false, true);
    assert_eq!(
        p.inspect_frame(&udp_frame(CLIENT, SERVER, 53102, 53, &q_ok), 100, &mut rep)
            .verdict,
        PacketVerdict::Forward
    );

    // 2. Explicit DNSKEY query (48) matches symbolic list and drops; A+DO=1 already forwarded above.
    let q_dnskey = build_dnssec_query(0x1003, "sec.corp.test", 48, false, true);
    assert_eq!(
        p.inspect_frame(
            &udp_frame(CLIENT, SERVER, 53103, 53, &q_dnskey),
            100,
            &mut rep
        )
        .verdict,
        PacketVerdict::Drop
    );

    // 3. Signed UDP/53 response (AD=1, DO=1, RRSIG) matches rule and still inserts A into DnsCache.
    let r_signed = build_dnssec_a_response(0x1002, "sec.corp.test", SERVER, true, true, true);
    assert_eq!(
        p.inspect_frame(
            &udp_frame(SERVER, CLIENT, 53, 53102, &r_signed),
            100,
            &mut rep
        )
        .verdict,
        PacketVerdict::Drop
    );
    assert_eq!(rep.dns_cache_inserts, 1);

    // Unsigned UDP/53 response (AD=0) does NOT match.
    let r_unsigned = build_dnssec_a_response(0x1002, "sec.corp.test", SERVER, false, false, true);
    assert_eq!(
        p.inspect_frame(
            &udp_frame(SERVER, CLIENT, 53, 53104, &r_unsigned),
            100,
            &mut rep
        )
        .verdict,
        PacketVerdict::Forward
    );

    // Signed TCP/53 response after a non-matching client query on the same flow
    // must still be inspected and dropped (with Drop offload) rather than bypassed by Allow.
    let mut tcp_query = Vec::with_capacity(2 + q_ok.len());
    tcp_query.extend_from_slice(&(q_ok.len() as u16).to_be_bytes());
    tcp_query.extend_from_slice(&q_ok);
    let q_tcp_signed = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 53105, 53, 1, &tcp_query, false),
        101,
        &mut rep,
    );
    assert_eq!(q_tcp_signed.verdict, PacketVerdict::Forward);
    assert!(q_tcp_signed.offload.is_none());

    let mut tcp_signed = Vec::with_capacity(2 + r_signed.len());
    tcp_signed.extend_from_slice(&(r_signed.len() as u16).to_be_bytes());
    tcp_signed.extend_from_slice(&r_signed);
    let r_tcp_signed = p.inspect_frame(
        &tcp_frame(SERVER, CLIENT, 53, 53105, 1, &tcp_signed, false),
        101,
        &mut rep,
    );
    assert_eq!(r_tcp_signed.verdict, PacketVerdict::Drop);
    assert_eq!(
        r_tcp_signed
            .offload
            .expect("tcp signed drop offload")
            .action,
        RuleAction::Drop
    );

    // Unsigned TCP/53 response after a client query on the same flow stays Forward.
    let q_tcp_unsigned = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 53106, 53, 1, &tcp_query, false),
        101,
        &mut rep,
    );
    assert_eq!(q_tcp_unsigned.verdict, PacketVerdict::Forward);
    assert!(q_tcp_unsigned.offload.is_none());

    let mut tcp_unsigned = Vec::with_capacity(2 + r_unsigned.len());
    tcp_unsigned.extend_from_slice(&(r_unsigned.len() as u16).to_be_bytes());
    tcp_unsigned.extend_from_slice(&r_unsigned);
    let r_tcp_unsigned = p.inspect_frame(
        &tcp_frame(SERVER, CLIENT, 53, 53106, 1, &tcp_unsigned, false),
        101,
        &mut rep,
    );
    assert_eq!(r_tcp_unsigned.verdict, PacketVerdict::Forward);
    assert!(r_tcp_unsigned.offload.is_none());
}

#[test]
#[expect(clippy::too_many_lines)]
fn plugin_dispatcher_is_lazy_supports_udp_drop_tcp_need_more_and_reset_flow() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use thunderwall_dpi::{AppPluginDispatcher, AppPluginFacts, AppPluginInput, AppPluginStatus};

    #[derive(Debug)]
    struct MockPlugin {
        calls: Arc<AtomicUsize>,
        resets: Arc<AtomicUsize>,
        tcp_seen: Vec<usize>,
    }

    impl AppPluginDispatcher for MockPlugin {
        fn inspect_packet(
            &mut self,
            flow_slot: Option<usize>,
            input: &AppPluginInput,
            payload: &[u8],
        ) -> (AppPluginStatus, AppPluginFacts) {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if input.ip_proto == 17 && payload.starts_with(b"ZT") {
                let mut f = AppPluginFacts {
                    matched: true,
                    done: true,
                    tag_id: 1,
                    aux_u32: 42,
                    ..AppPluginFacts::default()
                };
                f.proto_name_buf[..8].copy_from_slice(b"zerotier");
                f.proto_name_len = 8;
                return (AppPluginStatus::Matched, f);
            }
            if input.ip_proto == 6 {
                let slot = flow_slot.expect("tcp flow slot");
                if self.tcp_seen.contains(&slot) && payload.starts_with(b"BAD12") {
                    let mut f = AppPluginFacts {
                        matched: true,
                        done: true,
                        tag_id: 2,
                        ..AppPluginFacts::default()
                    };
                    f.proto_name_buf[..4].copy_from_slice(b"demo");
                    f.proto_name_len = 4;
                    return (AppPluginStatus::Matched, f);
                }
                if payload.starts_with(b"BAD1") {
                    self.tcp_seen.push(slot);
                    return (AppPluginStatus::NeedMore, AppPluginFacts::default());
                }
            }
            (AppPluginStatus::NotMatched, AppPluginFacts::default())
        }

        fn reset_flow(&mut self, flow_slot: usize) {
            self.resets.fetch_add(1, Ordering::Relaxed);
            self.tcp_seen.retain(|&s| s != flow_slot);
        }
    }

    // 1. Lazy DPI: zero calls when policy does not reference plugin.* fields.
    let calls = Arc::new(AtomicUsize::new(0));
    let resets = Arc::new(AtomicUsize::new(0));
    let mut lazy_p = pipeline(&[spec(
        "deny-tls",
        443,
        6,
        "tls.sni == 'blocked.example'",
        RuleMode::Enforce,
    )]);
    lazy_p.set_plugin_dispatcher(Some(Box::new(MockPlugin {
        calls: Arc::clone(&calls),
        resets: Arc::clone(&resets),
        tcp_seen: Vec::new(),
    })));
    let mut rep = PipelineReport::default();
    let _ = lazy_p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 40001, 41234, b"ZT!!"),
        10,
        &mut rep,
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    // 2. UDP plugin match -> Drop + offload Drop; TCP NeedMore -> Matched on seg2; reset_flow fires.
    let calls2 = Arc::new(AtomicUsize::new(0));
    let resets2 = Arc::new(AtomicUsize::new(0));
    let mut p = pipeline(&[RuleSpec {
        priority: 10,
        id: "drop-plugin".to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: Vec::new(),
        dst_ports: Vec::new(),
        cel_expr: "plugin.matched && plugin.proto in ['zerotier', 'demo']".to_string(),
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }]);
    p.set_plugin_dispatcher(Some(Box::new(MockPlugin {
        calls: Arc::clone(&calls2),
        resets: Arc::clone(&resets2),
        tcp_seen: Vec::new(),
    })));
    let out_udp = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 40002, 41234, b"ZT!!"),
        10,
        &mut rep,
    );
    assert_eq!(out_udp.verdict, PacketVerdict::Drop);
    assert_eq!(
        out_udp.offload.expect("udp plugin offload").action,
        RuleAction::Drop
    );

    let seg1 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 52001, 9000, 1, b"BAD1", false),
        10,
        &mut rep,
    );
    assert_eq!(seg1.verdict, PacketVerdict::Forward);
    assert!(seg1.offload.is_none());
    let seg2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 52001, 9000, 5, b"2", false),
        10,
        &mut rep,
    );
    assert_eq!(seg2.verdict, PacketVerdict::Drop);
    assert_eq!(
        seg2.offload.expect("tcp plugin offload").action,
        RuleAction::Drop
    );

    // Reset flow 52001 and verify reset_flow callback ran; then verify BAD1 -> BAD12 drops again.
    assert!(p.reset_flow(&key(52001, 9000)));
    assert_eq!(resets2.load(Ordering::Relaxed), 1);
    let _ = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 52002, 9000, 1, b"BAD1", false),
        10,
        &mut rep,
    );
    let seg2_bad = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 52002, 9000, 5, b"2", false),
        10,
        &mut rep,
    );
    assert_eq!(seg2_bad.verdict, PacketVerdict::Drop);
    assert_eq!(
        seg2_bad.offload.expect("tcp plugin offload").action,
        RuleAction::Drop
    );
}
