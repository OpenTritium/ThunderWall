//! Live-path contract of `InspectionPipeline::inspect_frame`: per-frame verdict + L0 offload hint.

pub mod support;

use std::net::{Ipv4Addr, Ipv6Addr};
use support::{client_hello_record, internet_checksum};
use thunderwall_common::{CanonicalFlowKey, PortRange};
use thunderwall_engine::{
    FlowInvalidation, InspectionPipeline, NormalizationConfig, PacketVerdict, PipelineConfig,
    PipelineReport,
};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

use support::{CLIENT, SERVER};

fn tcp_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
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
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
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
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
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

fn spec(id: &str, dst_port: u16, proto: u8, cel: &str, mode: RuleMode) -> RuleSpec {
    RuleSpec {
        priority: 10,
        id: id.to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![proto],
        dst_ports: vec![PortRange::single(dst_port)],
        cel_expr: cel.to_string(),
        action: RuleAction::Drop,
        mode,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn pipeline(rules: &[RuleSpec]) -> InspectionPipeline {
    let policy = PolicyCompiler::compile(rules, RuleAction::Allow).expect("compile");
    InspectionPipeline::new(policy, &PipelineConfig::default())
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
    assert_eq!(out.verdict(), PacketVerdict::Drop);
    let off = out
        .offload()
        .expect("first decision must request L0 offload");
    assert_eq!(off.decision().action, RuleAction::Drop);
    assert_eq!(off.decision().flow_key, key(50000, 443));

    // Retransmission on the decided flow: still dropped by L1, but no second offload.
    let out2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50000, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out2.verdict(), PacketVerdict::Drop);
    assert!(out2.offload().is_none());
}

#[expect(clippy::too_many_arguments)]
fn tcp_ack_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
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
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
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
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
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
    assert_eq!(out.verdict(), PacketVerdict::Forward);
    assert!(out.offload().is_none());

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
    assert_eq!(confirm.verdict(), PacketVerdict::Forward);
    assert_eq!(
        confirm.offload().expect("offload").decision().action,
        RuleAction::Allow
    );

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
    assert_eq!(after.verdict(), PacketVerdict::Forward);
    assert!(after.offload().is_none());

    // Port 80 never matches the 443-only rule: allowed after peer ACK confirms.
    let req = b"GET / HTTP/1.1\r\n\r\n";
    let out80 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50002, 80, 1, req, false),
        100,
        &mut rep,
    );
    assert_eq!(out80.verdict(), PacketVerdict::Forward);
    assert!(out80.offload().is_none());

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
    assert_eq!(confirm80.verdict(), PacketVerdict::Forward);
    assert_eq!(
        confirm80.offload().expect("offload").decision().action,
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
        out1.verdict(),
        PacketVerdict::Forward,
        "undecided handshake prefix must pass"
    );
    assert!(
        out1.offload().is_none(),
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
    assert_eq!(out2.verdict(), PacketVerdict::Drop);
    assert_eq!(
        out2.offload().expect("offload").decision().action,
        RuleAction::Drop
    );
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
    let mut rep = PipelineReport::recording();
    let hello = client_hello_record("blocked.example");
    let out = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50004, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out.verdict(), PacketVerdict::Forward);
    assert!(out.offload().is_none());
    assert_eq!(
        rep.decisions().len(),
        1,
        "shadow decision is still reported"
    );
    // Next packet of the same flow stays forwarded.
    let out2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50004, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out2.verdict(), PacketVerdict::Forward);
}

#[test]
fn malformed_and_bad_checksum_drop_but_arp_forwards() {
    let mut p = pipeline(&[]);
    let mut rep = PipelineReport::default();
    assert_eq!(
        p.inspect_frame(&[0xaa; 5], 1, &mut rep).verdict(),
        PacketVerdict::Drop
    );
    assert_eq!(rep.dropped_malformed, 1);
    let bad = tcp_frame(CLIENT, SERVER, 1, 2, 1, b"x", true);
    assert_eq!(
        p.inspect_frame(&bad, 1, &mut rep).verdict(),
        PacketVerdict::Drop
    );
    assert_eq!(rep.dropped_bad_csum, 1);
    assert_eq!(
        p.inspect_frame(&arp_frame(), 1, &mut rep).verdict(),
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
    assert_eq!(out.verdict(), PacketVerdict::Drop);
    assert_eq!(
        out.offload().expect("offload").decision().action,
        RuleAction::Drop
    );
    // Non-SSH bytes on port 22 do not match and are allowed.
    let out2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50006, 22, 1, b"hello world\r\n", false),
        100,
        &mut rep,
    );
    assert_eq!(out2.verdict(), PacketVerdict::Forward);
}

fn udp_frame(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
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
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let c = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&ip);
    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&sp.to_be_bytes());
    udp[2..4].copy_from_slice(&dp.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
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
    assert_eq!(out.verdict(), PacketVerdict::Drop);
    assert_eq!(
        out.offload().expect("wg offload").decision().action,
        RuleAction::Drop
    );
    let out_repeat = p.inspect_frame(&wg_pkt, 101, &mut rep);
    assert_eq!(out_repeat.verdict(), PacketVerdict::Drop);
    assert!(out_repeat.offload().is_none());

    // Real OpenVPN UDP P_CONTROL_HARD_RESET_CLIENT_V2 (14B).
    let ovpn_reset = [
        0x38, 0xe3, 0x40, 0x90, 0x71, 0x2f, 0xb9, 0xa8, 0xc9, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let ovpn_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 40002, 8444, &ovpn_reset),
        100,
        &mut rep,
    );
    assert_eq!(ovpn_out.verdict(), PacketVerdict::Drop);
    assert_eq!(
        ovpn_out.offload().expect("ovpn offload").decision().action,
        RuleAction::Drop
    );

    // Random 256B UDP triggering FET on port 9999.
    let rand_buf = pseudo_random_bytes(256);
    let fet_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 40003, 9999, &rand_buf),
        100,
        &mut rep,
    );
    assert_eq!(fet_out.verdict(), PacketVerdict::Drop);
    assert_eq!(
        fet_out.offload().expect("fet offload").decision().action,
        RuleAction::Drop
    );

    // Shadow rule must forward without offloading.
    let shadow_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 40004, 5355, &wg_init),
        100,
        &mut rep,
    );
    assert_eq!(shadow_out.verdict(), PacketVerdict::Forward);
    assert!(shadow_out.offload().is_none());

    // Benign non-matching UDP must forward without allocating/offloading unconfirmed ALLOW.
    let benign_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 40005, 12345, b"hello udp"),
        100,
        &mut rep,
    );
    assert_eq!(benign_out.verdict(), PacketVerdict::Forward);
    assert!(benign_out.offload().is_none());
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

fn build_dns_a_response(txid: u16, qname: &str, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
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
    out.extend_from_slice(&ip.octets());
    out
}

#[test]
fn trusted_dns_servers_distinguish_ipv4_from_ipv6_with_the_same_prefix() {
    use std::net::IpAddr;

    let query = udp_frame(
        CLIENT,
        SERVER,
        53000,
        53,
        &build_dns_query(0x4242, "corp.test"),
    );
    let response = udp_frame(
        SERVER,
        CLIENT,
        53,
        53000,
        &build_dns_a_response(0x4242, "corp.test", SERVER, 60),
    );
    let policy = PolicyCompiler::compile(&[], RuleAction::Allow).unwrap();
    // 5db8:d822:: shares its first four octets with 93.184.216.34.
    let v4 = SERVER;
    for (resolver, expected) in [
        (IpAddr::V4(v4), 1),
        ("5db8:d822::".parse().unwrap(), 0),
        (IpAddr::V6(v4.to_ipv6_mapped()), 0),
    ] {
        let config = PipelineConfig {
            trusted_dns_servers: [resolver].into(),
            ..PipelineConfig::default()
        };
        let mut pipeline = InspectionPipeline::new(policy.clone(), &config);
        let mut report = PipelineReport::default();
        for frame in [&query, &response] {
            assert_eq!(
                pipeline.inspect_frame(frame, 100, &mut report).verdict(),
                PacketVerdict::Forward
            );
        }
        assert_eq!(
            report.dns_cache_inserts, expected,
            "trusted resolver {resolver}"
        );
    }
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
            .verdict(),
        PacketVerdict::Forward
    );
    assert_eq!(
        p.inspect_frame(&udp_frame(SERVER, CLIENT, 53, 53000, &r), 100, &mut rep)
            .verdict(),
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
    assert_eq!(out_good.verdict(), PacketVerdict::Forward);

    // 2. Mismatched TLS ClientHello -> Drop + offload Drop.
    let bad_ch = client_hello_record("fronting.evil.test");
    let out_bad = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51002, 443, 1, &bad_ch, false),
        101,
        &mut rep,
    );
    assert_eq!(out_bad.verdict(), PacketVerdict::Drop);
    assert_eq!(
        out_bad.offload().expect("tls offload").decision().action,
        RuleAction::Drop
    );

    // 3. Split 2-segment mismatched TLS ClientHello -> seg1 Forward (Pending), seg2 Drop.
    let split = bad_ch.len() / 2;
    let s1 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51003, 443, 1, &bad_ch[..split], false),
        101,
        &mut rep,
    );
    assert_eq!(s1.verdict(), PacketVerdict::Forward);
    assert!(s1.offload().is_none());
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
    assert_eq!(s2.verdict(), PacketVerdict::Drop);
    assert_eq!(
        s2.offload().expect("split tls offload").decision().action,
        RuleAction::Drop
    );

    // 4. Mismatched HTTP/1.1 Host -> Drop + offload Drop.
    let bad_http = b"GET / HTTP/1.1\r\nHost: fronting.evil.test\r\n\r\n";
    let out_http = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51004, 443, 1, bad_http, false),
        101,
        &mut rep,
    );
    assert_eq!(out_http.verdict(), PacketVerdict::Drop);
    assert_eq!(
        out_http.offload().expect("http offload").decision().action,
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
    assert_eq!(out_ssh.verdict(), PacketVerdict::Forward);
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
    ip: Ipv4Addr,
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
    out.extend_from_slice(&ip.octets());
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
            .verdict(),
        PacketVerdict::Drop
    );
    let q_ok = build_dnssec_query(0x1002, "sec.corp.test", 1, false, true);
    assert_eq!(
        p.inspect_frame(&udp_frame(CLIENT, SERVER, 53102, 53, &q_ok), 100, &mut rep)
            .verdict(),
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
        .verdict(),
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
        .verdict(),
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
        .verdict(),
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
    assert_eq!(q_tcp_signed.verdict(), PacketVerdict::Forward);
    assert!(q_tcp_signed.offload().is_none());

    let mut tcp_signed = Vec::with_capacity(2 + r_signed.len());
    tcp_signed.extend_from_slice(&(r_signed.len() as u16).to_be_bytes());
    tcp_signed.extend_from_slice(&r_signed);
    let r_tcp_signed = p.inspect_frame(
        &tcp_frame(SERVER, CLIENT, 53, 53105, 1, &tcp_signed, false),
        101,
        &mut rep,
    );
    assert_eq!(r_tcp_signed.verdict(), PacketVerdict::Drop);
    assert_eq!(
        r_tcp_signed
            .offload()
            .expect("tcp signed drop offload")
            .decision()
            .action,
        RuleAction::Drop
    );

    // Unsigned TCP/53 response after a client query on the same flow stays Forward.
    let q_tcp_unsigned = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 53106, 53, 1, &tcp_query, false),
        101,
        &mut rep,
    );
    assert_eq!(q_tcp_unsigned.verdict(), PacketVerdict::Forward);
    assert!(q_tcp_unsigned.offload().is_none());

    let mut tcp_unsigned = Vec::with_capacity(2 + r_unsigned.len());
    tcp_unsigned.extend_from_slice(&(r_unsigned.len() as u16).to_be_bytes());
    tcp_unsigned.extend_from_slice(&r_unsigned);
    let r_tcp_unsigned = p.inspect_frame(
        &tcp_frame(SERVER, CLIENT, 53, 53106, 1, &tcp_unsigned, false),
        101,
        &mut rep,
    );
    assert_eq!(r_tcp_unsigned.verdict(), PacketVerdict::Forward);
    assert!(r_tcp_unsigned.offload().is_none());
}

#[test]
#[expect(clippy::too_many_lines)]
fn plugin_dispatcher_is_lazy_supports_udp_drop_tcp_need_more_and_reset_flow() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use thunderwall_dpi::{
        AppPluginDispatcher, AppPluginFacts, AppPluginInput, AppPluginStatus, InlineStr,
    };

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
                let f = AppPluginFacts {
                    matched: true,
                    done: true,
                    tag_id: 1,
                    aux_u32: 42,
                    proto_name: InlineStr::try_from_printable_ascii(b"zerotier")
                        .expect("valid proto"),
                    ..AppPluginFacts::default()
                };
                return (AppPluginStatus::Matched, f);
            }
            if input.ip_proto == 6 {
                let slot = flow_slot.expect("tcp flow slot");
                if self.tcp_seen.contains(&slot) && payload.starts_with(b"BAD12") {
                    let f = AppPluginFacts {
                        matched: true,
                        done: true,
                        tag_id: 2,
                        proto_name: InlineStr::try_from_printable_ascii(b"demo")
                            .expect("valid proto"),
                        ..AppPluginFacts::default()
                    };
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
    assert_eq!(out_udp.verdict(), PacketVerdict::Drop);
    assert_eq!(
        out_udp
            .offload()
            .expect("udp plugin offload")
            .decision()
            .action,
        RuleAction::Drop
    );

    let seg1 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 52001, 9000, 1, b"BAD1", false),
        10,
        &mut rep,
    );
    assert_eq!(seg1.verdict(), PacketVerdict::Forward);
    assert!(seg1.offload().is_none());
    let seg2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 52001, 9000, 5, b"2", false),
        10,
        &mut rep,
    );
    assert_eq!(seg2.verdict(), PacketVerdict::Drop);
    assert_eq!(
        seg2.offload()
            .expect("tcp plugin offload")
            .decision()
            .action,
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
    assert_eq!(seg2_bad.verdict(), PacketVerdict::Drop);
    assert_eq!(
        seg2_bad
            .offload()
            .expect("tcp plugin offload")
            .decision()
            .action,
        RuleAction::Drop
    );
}

#[expect(clippy::too_many_arguments)]
fn tcp_syn_frame_with_opts(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sp: u16,
    dp: u16,
    seq: u32,
    window: u16,
    opts: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    assert_eq!(opts.len() % 4, 0);
    let tcp_len = 20 + opts.len() + payload.len();
    let ip_len = 20 + tcp_len;
    let mut f = Vec::new();
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let c = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&ip);
    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&sp.to_be_bytes());
    tcp[2..4].copy_from_slice(&dp.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = (((20 + opts.len()) / 4) as u8) << 4;
    tcp[13] = 0x02; // SYN
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
    tcp[20..20 + opts.len()].copy_from_slice(opts);
    tcp[20 + opts.len()..].copy_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let csum = internet_checksum(&pseudo);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(&tcp);
    f
}

fn ipv6_icmpv6_frame(
    src_mac: [u8; 6],
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    hop_limit: u8,
    mut icmp_msg: Vec<u8>,
) -> Vec<u8> {
    icmp_msg[2] = 0;
    icmp_msg[3] = 0;
    let len = icmp_msg.len() as u32;
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.extend_from_slice(&len.to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&icmp_msg);
    let csum = internet_checksum(&pseudo);
    icmp_msg[2..4].copy_from_slice(&csum.to_be_bytes());

    let mut f = Vec::new();
    f.extend_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&0x86DDu16.to_be_bytes());
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&(icmp_msg.len() as u16).to_be_bytes());
    f.push(58);
    f.push(hop_limit);
    f.extend_from_slice(&src_ip.octets());
    f.extend_from_slice(&dst_ip.octets());
    f.extend_from_slice(&icmp_msg);
    f
}

fn wrap_ipv4_tunnel(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let ip_len = 20 + payload.len();
    let mut f = Vec::new();
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let c = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(payload);
    f
}

fn gre_wrap_ip(key: Option<u32>, inner_ip: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + inner_ip.len());
    out.push(if key.is_some() { 0x20 } else { 0x00 });
    out.push(0x00);
    out.extend_from_slice(&0x0800u16.to_be_bytes());
    if let Some(k) = key {
        out.extend_from_slice(&k.to_be_bytes());
    }
    out.extend_from_slice(inner_ip);
    out
}

#[test]
#[expect(clippy::too_many_lines)]
fn ja4t_syn_drop_priority_inversion_guard_negation_dataset_and_flood_skip() {
    let linux_opts = [
        2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
    ];
    let linux_fp = "64240_2-4-8-1-3_1460_7";
    let mac_opts = [
        2, 4, 0x05, 0xb4, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 4, 2, 0, 0,
    ];

    // 1. Single-packet SYN drop + offload + ja4t_hash recorded; non-matching SYN passes.
    let mut p = pipeline(&[spec(
        "drop-linux-ja4t",
        443,
        6,
        &format!("tcp.ja4t == '{linux_fp}'"),
        RuleMode::Enforce,
    )]);
    let mut rep = PipelineReport::default();
    let syn_bad = tcp_syn_frame_with_opts(CLIENT, SERVER, 51001, 443, 1, 64240, &linux_opts, &[]);
    let out_bad = p.inspect_frame(&syn_bad, 10, &mut rep);
    assert_eq!(out_bad.verdict(), PacketVerdict::Drop);
    let off = out_bad.offload().expect("SYN JA4T drop must offload");
    assert_eq!(off.decision().action, RuleAction::Drop);
    assert_ne!(off.decision().ja4t_hash, 0);
    assert_eq!(
        p.flow_entry(&key(51001, 443)).unwrap().meta.ja4t_hash,
        off.decision().ja4t_hash
    );

    let syn_good = tcp_syn_frame_with_opts(CLIENT, SERVER, 51002, 443, 1, 65535, &mac_opts, &[]);
    let out_good = p.inspect_frame(&syn_good, 10, &mut rep);
    assert_eq!(out_good.verdict(), PacketVerdict::Forward);
    assert!(out_good.offload().is_none());

    // 2. Priority inversion guard: p10 allows vip.test (FactMask::TLS), p20 drops linux JA4T.
    // On bare SYN, p10 cannot be decided yet => MUST stay Pending instead of matching p20 DROP!
    let mut p_prio = pipeline(&[
        RuleSpec {
            priority: 10,
            id: "allow-vip".to_string(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![PortRange::single(443)],
            cel_expr: "tls.sni == 'vip.test'".to_string(),
            action: RuleAction::Allow,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
        RuleSpec {
            priority: 20,
            id: "drop-linux".to_string(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![PortRange::single(443)],
            cel_expr: format!("tcp.ja4t == '{linux_fp}'"),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
    ]);
    let syn_vip = tcp_syn_frame_with_opts(CLIENT, SERVER, 51003, 443, 1, 64240, &linux_opts, &[]);
    let o_syn_vip = p_prio.inspect_frame(&syn_vip, 10, &mut rep);
    assert_eq!(o_syn_vip.verdict(), PacketVerdict::Forward);
    assert!(o_syn_vip.offload().is_none());

    let vip_ch = client_hello_record("vip.test");
    let o_vip_ch = p_prio.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51003, 443, 2, &vip_ch, false),
        10,
        &mut rep,
    );
    assert_eq!(o_vip_ch.verdict(), PacketVerdict::Forward);
    // Confirm ACK triggers ALLOW offload
    let o_vip_ack = p_prio.inspect_frame(
        &tcp_ack_frame(
            SERVER,
            CLIENT,
            443,
            51003,
            10,
            2 + vip_ch.len() as u32,
            0x10,
            &[],
        ),
        10,
        &mut rep,
    );
    assert_eq!(
        o_vip_ack
            .offload()
            .expect("vip allow offload")
            .decision()
            .action,
        RuleAction::Allow
    );

    // Non-VIP with linux JA4T still drops when ClientHello arrives.
    let syn_nonvip =
        tcp_syn_frame_with_opts(CLIENT, SERVER, 51004, 443, 1, 64240, &linux_opts, &[]);
    assert_eq!(
        p_prio.inspect_frame(&syn_nonvip, 10, &mut rep).verdict(),
        PacketVerdict::Forward
    );
    let other_ch = client_hello_record("other.test");
    assert_eq!(
        p_prio
            .inspect_frame(
                &tcp_frame(CLIENT, SERVER, 51004, 443, 2, &other_ch, false),
                10,
                &mut rep
            )
            .verdict(),
        PacketVerdict::Drop
    );

    // 3. Cached JA4T persists onto payload segment for negated rule + lower-priority TLS rule.
    let mut p_neg = pipeline(&[
        RuleSpec {
            priority: 10,
            id: "drop-not-mac".to_string(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![PortRange::single(443)],
            cel_expr: "tcp.ja4t != '65535_2-1-3-1-1-8-4_1460_6'".to_string(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
        RuleSpec {
            priority: 20,
            id: "drop-evil-sni".to_string(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![PortRange::single(443)],
            cel_expr: "tls.sni == 'evil.test'".to_string(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
    ]);
    let syn_mac = tcp_syn_frame_with_opts(CLIENT, SERVER, 51005, 443, 1, 65535, &mac_opts, &[]);
    assert_eq!(
        p_neg.inspect_frame(&syn_mac, 10, &mut rep).verdict(),
        PacketVerdict::Forward
    );
    let good_ch = client_hello_record("good.test");
    assert_eq!(
        p_neg
            .inspect_frame(
                &tcp_frame(CLIENT, SERVER, 51005, 443, 2, &good_ch, false),
                10,
                &mut rep
            )
            .verdict(),
        PacketVerdict::Forward
    );
    let syn_mac2 = tcp_syn_frame_with_opts(CLIENT, SERVER, 51006, 443, 1, 65535, &mac_opts, &[]);
    assert_eq!(
        p_neg.inspect_frame(&syn_mac2, 10, &mut rep).verdict(),
        PacketVerdict::Forward
    );
    let evil_ch = client_hello_record("evil.test");
    assert_eq!(
        p_neg
            .inspect_frame(
                &tcp_frame(CLIENT, SERVER, 51006, 443, 2, &evil_ch, false),
                10,
                &mut rep
            )
            .verdict(),
        PacketVerdict::Drop
    );

    // 4. Live dataset tcp.ja4t.inDataSet("ja4t_deny")
    let mut p_ds = pipeline(&[spec(
        "drop-ja4t-ds",
        443,
        6,
        "tcp.ja4t.inDataSet('ja4t_deny')",
        RuleMode::Enforce,
    )]);
    let mut store = thunderwall_policy::LiveDataSetStore::new();
    store
        .apply_patch(
            "ja4t_deny",
            thunderwall_policy::LiveDataSetKind::Ja4,
            &[linux_fp.to_string()],
            &[],
            true,
        )
        .expect("insert ja4t dataset");
    p_ds.install_snapshot(
        p_ds.snapshot().with_datasets(store),
        FlowInvalidation::PendingAllows,
    );
    assert_eq!(
        p_ds.inspect_frame(&syn_bad, 10, &mut rep).verdict(),
        PacketVerdict::Drop
    );
    assert_eq!(
        p_ds.inspect_frame(&syn_good, 10, &mut rep).verdict(),
        PacketVerdict::Forward
    );

    // 5. SYN flood skip when policy does NOT reference FactMask::JA4T: 0 FlowSlab allocations.
    let mut p_no_ja4t = pipeline(&[spec(
        "deny-sni",
        443,
        6,
        "tls.sni == 'blocked.example'",
        RuleMode::Enforce,
    )]);
    for port in 52000u16..52100 {
        let syn = tcp_syn_frame_with_opts(CLIENT, SERVER, port, 443, 1, 64240, &linux_opts, &[]);
        assert_eq!(
            p_no_ja4t.inspect_frame(&syn, 10, &mut rep).verdict(),
            PacketVerdict::Forward
        );
    }
    assert_eq!(p_no_ja4t.active_flows(), 0);
}

#[test]
#[expect(clippy::too_many_lines)]
fn ndp_rogue_ra_mac_spoof_slaac_rdnss_target_ip_and_redirect() {
    let auth_mac = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
    let rogue_mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x99];
    let router_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let all_nodes = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let target_ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x55];
    let dns_ip = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53,
    ];

    let rule_v6 = |prio: u32, id: &str, expr: &str| RuleSpec {
        priority: prio,
        id: id.to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![58],
        dst_ports: Vec::new(),
        cel_expr: expr.to_string(),
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    };
    let mut p = pipeline(&[
        rule_v6(10, "bad-ndp", "ndp.present && !ndp.valid_proto"),
        rule_v6(20, "mac-spoof", "ndp.mac_mismatch"),
        rule_v6(
            30,
            "rogue-ra",
            "ndp.type == 'RA' && ndp.link_mac != '52:54:00:00:00:01'",
        ),
        rule_v6(
            40,
            "redir-ll",
            "ndp.type == 'REDIRECT' && ndp.target_ip in ['fe80::/64']",
        ),
        rule_v6(50, "drop-rdnss", "ndp.has_slaac && ndp.has_rdnss"),
    ]);
    let mut rep = PipelineReport::default();

    let mut auth_ra = vec![
        134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
    ];
    auth_ra.extend_from_slice(&auth_mac);
    assert_eq!(
        p.inspect_frame(
            &ipv6_icmpv6_frame(auth_mac, router_ip, all_nodes, 255, auth_ra.clone()),
            10,
            &mut rep
        )
        .verdict(),
        PacketVerdict::Forward
    );

    // Rogue RA (different MAC)
    let mut rogue_ra = vec![
        134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
    ];
    rogue_ra.extend_from_slice(&rogue_mac);
    assert_eq!(
        p.inspect_frame(
            &ipv6_icmpv6_frame(rogue_mac, router_ip, all_nodes, 255, rogue_ra),
            10,
            &mut rep
        )
        .verdict(),
        PacketVerdict::Drop
    );

    // Spoofed hop_limit=64 RA caught by !ndp.valid_proto
    assert_eq!(
        p.inspect_frame(
            &ipv6_icmpv6_frame(auth_mac, router_ip, all_nodes, 64, auth_ra.clone()),
            10,
            &mut rep
        )
        .verdict(),
        PacketVerdict::Drop
    );

    // Ethernet/SLLA mismatch caught by ndp.mac_mismatch
    assert_eq!(
        p.inspect_frame(
            &ipv6_icmpv6_frame(rogue_mac, router_ip, all_nodes, 255, auth_ra),
            10,
            &mut rep
        )
        .verdict(),
        PacketVerdict::Drop
    );

    // Redirect targeting fe80::55 dropped
    let mut redir = vec![137, 0, 0, 0, 0, 0, 0, 0];
    redir.extend_from_slice(&target_ll);
    redir.extend_from_slice(&dns_ip);
    redir.extend_from_slice(&[2, 1]);
    redir.extend_from_slice(&auth_mac);
    assert_eq!(
        p.inspect_frame(
            &ipv6_icmpv6_frame(auth_mac, router_ip, all_nodes, 255, redir),
            10,
            &mut rep
        )
        .verdict(),
        PacketVerdict::Drop
    );

    // RA with SLAAC + RDNSS dropped
    let mut slaac_rdnss = vec![
        134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
    ];
    slaac_rdnss.extend_from_slice(&auth_mac);
    let mut pio = [0u8; 32];
    pio[0] = 3;
    pio[1] = 4;
    pio[3] = 0xC0;
    slaac_rdnss.extend_from_slice(&pio);
    let mut rdnss = [0u8; 24];
    rdnss[0] = 25;
    rdnss[1] = 3;
    rdnss[8..24].copy_from_slice(&dns_ip);
    slaac_rdnss.extend_from_slice(&rdnss);
    assert_eq!(
        p.inspect_frame(
            &ipv6_icmpv6_frame(auth_mac, router_ip, all_nodes, 255, slaac_rdnss),
            10,
            &mut rep
        )
        .verdict(),
        PacketVerdict::Drop
    );
}

#[test]
#[expect(clippy::too_many_lines)]
fn gre_ipip_decapsulation_suppresses_l0_offload_and_drops_three_layer_tunnels() {
    let outer_a = Ipv4Addr::new(172, 16, 0, 1);
    let outer_b = Ipv4Addr::new(172, 16, 0, 2);
    let rule_any = |prio: u32, id: &str, expr: &str| RuleSpec {
        priority: prio,
        id: id.to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: Vec::new(),
        dst_ports: Vec::new(),
        cel_expr: expr.to_string(),
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    };
    let mut p = pipeline(&[
        rule_any(10, "drop-deep", "tunnel.depth > 1"),
        rule_any(
            20,
            "drop-gre-key",
            "tunnel.proto == 'GRE' && tunnel.gre_key == 42",
        ),
        rule_any(
            30,
            "drop-outer",
            "tunnel.present && tunnel.outer_src_ip in ['198.51.100.0/24']",
        ),
        rule_any(40, "drop-evil-sni", "tls.sni == 'evil.test'"),
    ]);
    let mut rep = PipelineReport::default();

    let evil_eth = tcp_frame(
        CLIENT,
        SERVER,
        55001,
        443,
        1,
        &client_hello_record("evil.test"),
        false,
    );
    let good_eth = tcp_frame(
        CLIENT,
        SERVER,
        55002,
        443,
        1,
        &client_hello_record("good.test"),
        false,
    );
    let evil_ip = &evil_eth[14..];
    let good_ip = &good_eth[14..];

    // Inner evil.test inside GRE dropped with offload == None
    let gre_evil = wrap_ipv4_tunnel(outer_a, outer_b, 47, &gre_wrap_ip(None, evil_ip));
    let o_evil = p.inspect_frame(&gre_evil, 10, &mut rep);
    assert_eq!(o_evil.verdict(), PacketVerdict::Drop);
    assert!(o_evil.offload().is_none());

    // Inner good.test inside same GRE passes with offload == None (even after peer ACK!)
    let gre_good = wrap_ipv4_tunnel(outer_a, outer_b, 47, &gre_wrap_ip(None, good_ip));
    let o_good = p.inspect_frame(&gre_good, 10, &mut rep);
    assert_eq!(o_good.verdict(), PacketVerdict::Forward);
    assert!(o_good.offload().is_none());
    let ack_eth = tcp_ack_frame(
        SERVER,
        CLIENT,
        443,
        55002,
        1,
        1 + client_hello_record("good.test").len() as u32,
        0x10,
        &[],
    );
    let gre_ack = wrap_ipv4_tunnel(outer_b, outer_a, 47, &gre_wrap_ip(None, &ack_eth[14..]));
    let o_ack = p.inspect_frame(&gre_ack, 10, &mut rep);
    assert_eq!(o_ack.verdict(), PacketVerdict::Forward);
    assert!(o_ack.offload().is_none());

    // GRE with key == 42 dropped
    let gre_k42 = wrap_ipv4_tunnel(outer_a, outer_b, 47, &gre_wrap_ip(Some(42), good_ip));
    assert_eq!(
        p.inspect_frame(&gre_k42, 10, &mut rep).verdict(),
        PacketVerdict::Drop
    );

    // Outer source CIDR match dropped
    let ipip_bad_src = wrap_ipv4_tunnel([198, 51, 100, 9].into(), outer_b, 4, good_ip);
    assert_eq!(
        p.inspect_frame(&ipip_bad_src, 10, &mut rep).verdict(),
        PacketVerdict::Drop
    );

    // 2-layer GRE-in-IPIP caught by tunnel.depth > 1
    let inner_gre = gre_wrap_ip(None, good_ip);
    let mid = wrap_ipv4_tunnel([10, 9, 0, 1].into(), [10, 9, 0, 2].into(), 47, &inner_gre);
    let two_layer = wrap_ipv4_tunnel(outer_a, outer_b, 4, &mid[14..]);
    assert_eq!(
        p.inspect_frame(&two_layer, 10, &mut rep).verdict(),
        PacketVerdict::Drop
    );

    // 3-layer tunnel fails closed even under allow-all policy
    let mut p_allow = pipeline(&[]);
    let l2 = wrap_ipv4_tunnel([10, 8, 0, 1].into(), [10, 8, 0, 2].into(), 4, &mid[14..]);
    let l3 = wrap_ipv4_tunnel(outer_a, outer_b, 4, &l2[14..]);
    let o_l3 = p_allow.inspect_frame(&l3, 10, &mut rep);
    assert_eq!(o_l3.verdict(), PacketVerdict::Drop);
    assert!(o_l3.offload().is_none());
    assert_eq!(rep.dropped_malformed, 1);

    // Untunneled allowed flow must NOT let a colliding inner 5-tuple in GRE(key=42) bypass,
    // and the colliding tunnel packet must NOT corrupt the untunneled FlowSlab entry.
    let untun_eth = tcp_frame(
        CLIENT,
        SERVER,
        55009,
        443,
        1,
        &client_hello_record("good.test"),
        false,
    );
    let o_untun = p.inspect_frame(&untun_eth, 10, &mut rep);
    assert_eq!(o_untun.verdict(), PacketVerdict::Forward);
    let untun_ack = tcp_ack_frame(
        SERVER,
        CLIENT,
        443,
        55009,
        1,
        1 + client_hello_record("good.test").len() as u32,
        0x10,
        &[],
    );
    let o_untun_ack = p.inspect_frame(&untun_ack, 10, &mut rep);
    assert_eq!(
        o_untun_ack
            .offload()
            .expect("untunneled allow offload")
            .decision()
            .action,
        RuleAction::Allow
    );
    let colliding_gre_k42 = wrap_ipv4_tunnel(
        outer_a,
        outer_b,
        47,
        &gre_wrap_ip(Some(42), &untun_eth[14..]),
    );
    let o_col = p.inspect_frame(&colliding_gre_k42, 10, &mut rep);
    assert_eq!(o_col.verdict(), PacketVerdict::Drop);
    assert!(o_col.offload().is_none());
    let o_untun_after = p.inspect_frame(&untun_eth, 10, &mut rep);
    assert_eq!(o_untun_after.verdict(), PacketVerdict::Forward);
    assert!(o_untun_after.offload().is_none());
}

#[test]
fn http_smuggling_signals_keepalive_req2_and_directional_endpoints() {
    use thunderwall_common::EvasionSignals;

    let mut p = pipeline(&[spec(
        "drop-http-smuggling",
        80,
        6,
        "http.host_conflict || http.cl_te_conflict || http.invalid_ctl || http.path_traversal",
        RuleMode::Enforce,
    )]);
    let mut rep = PipelineReport::recording();

    // 1. Benign /api/v1/../v2 passes without evasion signals.
    let benign = b"GET /api/v1/../v2 HTTP/1.1\r\nHost: app.test\r\n\r\n";
    let o_benign = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 56001, 80, 1, benign, false),
        10,
        &mut rep,
    );
    assert_eq!(o_benign.verdict(), PacketVerdict::Forward);
    assert!(o_benign.offload().is_none());
    let d_benign = rep.decisions().last().expect("benign decision");
    assert!(d_benign.evasion_signals.is_empty());

    // 2. HTTP/1.1 Keep-Alive Request #2 CL.TE smuggling is caught on the same TCP flow.
    let smuggle_clte = b"POST /x HTTP/1.1\r\nHost: app.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let o_req2 = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            56001,
            80,
            1 + benign.len() as u32,
            smuggle_clte,
            false,
        ),
        10,
        &mut rep,
    );
    assert_eq!(o_req2.verdict(), PacketVerdict::Drop);
    let d_req2 = rep.decisions().last().expect("req2 decision");
    assert!(
        d_req2
            .evasion_signals
            .intersects(EvasionSignals::HTTP_CL_TE_CONFLICT)
    );

    // 3. Host conflict, invalid CTL, and path traversal signals all drop with exact bitmasks.
    let cases: [(&[u8], EvasionSignals, u16); 3] = [
        (
            b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n",
            EvasionSignals::HTTP_HOST_CONFLICT,
            56002,
        ),
        (
            b"GET /ok HTTP/1.1\r\nHost: a.test\r\nX-Fold: a\r\n b\r\n\r\n",
            EvasionSignals::HTTP_INVALID_CTL,
            56003,
        ),
        (
            b"GET /api/%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: a.test\r\n\r\n",
            EvasionSignals::HTTP_PATH_TRAVERSAL,
            56004,
        ),
    ];
    for (req, expected_bit, sp) in cases {
        let out = p.inspect_frame(
            &tcp_frame(CLIENT, SERVER, sp, 80, 1, req, false),
            10,
            &mut rep,
        );
        assert_eq!(out.verdict(), PacketVerdict::Drop);
        let d = rep.decisions().last().expect("smuggle decision");
        assert!(d.evasion_signals.intersects(expected_bit));
    }

    // 4. Reverse endpoint ordering (src_ip > dst_ip): directional_endpoints() preserves attacker.
    let rev_src = Ipv4Addr::new(198, 51, 100, 77);
    let rev_dst = Ipv4Addr::new(10, 0, 0, 5);
    let rev_req = b"GET /../secret HTTP/1.1\r\nHost: srv.test\r\n\r\n";
    let out_rev = p.inspect_frame(
        &tcp_frame(rev_src, rev_dst, 49000, 80, 1, rev_req, false),
        10,
        &mut rep,
    );
    assert_eq!(out_rev.verdict(), PacketVerdict::Drop);
    let d_rev = rep.decisions().last().expect("reverse decision");
    assert!(!d_rev.src_is_ep0);
    let meta = d_rev.packet_meta();
    assert_eq!(meta.ips.src(), std::net::IpAddr::from(rev_src));
    assert_eq!(meta.ips.dst(), std::net::IpAddr::from(rev_dst));
    assert_eq!(meta.src_port, 49000);
    assert_eq!(meta.dst_port, 80);
    assert!(
        d_rev
            .evasion_signals
            .intersects(EvasionSignals::HTTP_PATH_TRAVERSAL)
    );
}

fn icmpv4_echo_frame(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut icmp = [8u8, 0, 0, 0, 0, 1, 0, 1];
    let csum = internet_checksum(&icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    let ip_len = 20 + icmp.len();
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 1;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ip_sum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let mut f = Vec::with_capacity(14 + ip_len);
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&icmp);
    f
}

#[test]
#[expect(clippy::too_many_lines)]
fn default_deny_and_default_shadow_enforce_expected_syn_udp_icmp_and_offload_contracts() {
    let allow_sni = RuleSpec {
        priority: 10,
        id: "allow-good-sni".to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![6],
        dst_ports: vec![PortRange::single(443)],
        cel_expr: "tls.sni == 'good.example'".to_string(),
        action: RuleAction::Allow,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    };
    let allow_src_80 = RuleSpec {
        priority: 15,
        id: "allow-src-80".to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![6],
        dst_ports: vec![PortRange::single(80)],
        cel_expr: "src.ip == '10.0.0.10'".to_string(),
        action: RuleAction::Allow,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    };
    let allow_dns = RuleSpec {
        priority: 20,
        id: "allow-dns".to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![17],
        dst_ports: vec![PortRange::single(53)],
        cel_expr: "dns.valid_proto == true".to_string(),
        action: RuleAction::Allow,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    };
    let drop_pol = PolicyCompiler::compile(
        &[allow_sni.clone(), allow_src_80, allow_dns.clone()],
        RuleAction::Drop,
    )
    .expect("compile default-deny");
    let mut p_drop = InspectionPipeline::new(drop_pol, &PipelineConfig::default());
    let mut rep = PipelineReport::recording();

    // 1. Bare SYN to disallowed port 23 drops immediately with zero FlowSlab allocation or offload.
    let syn_23 = tcp_syn_frame_with_opts(CLIENT, SERVER, 50001, 23, 1, 64240, &[], &[]);
    let out_23 = p_drop.inspect_frame(&syn_23, 10, &mut rep);
    assert_eq!(out_23.verdict(), PacketVerdict::Drop);
    assert!(out_23.offload().is_none());
    assert_eq!(p_drop.active_flows(), 0);
    let d_23 = rep.decisions().last().expect("syn 23 decision");
    assert_eq!(d_23.action, RuleAction::Drop);
    assert_eq!(d_23.mode, RuleMode::Enforce);
    assert_eq!(d_23.matched_rule_index, None);

    // 2. Bare SYN to port 80 from unauthorized src.ip drops immediately on pure L3/L4 evaluation.
    let syn_80_bad =
        tcp_syn_frame_with_opts([10, 0, 0, 99].into(), SERVER, 50002, 80, 1, 64240, &[], &[]);
    let out_80_bad = p_drop.inspect_frame(&syn_80_bad, 10, &mut rep);
    assert_eq!(out_80_bad.verdict(), PacketVerdict::Drop);
    assert!(out_80_bad.offload().is_none());
    assert_eq!(p_drop.active_flows(), 0);

    // 3. Bare SYN to port 443 forwards without FlowSlab allocation; ClientHello decides allow/drop.
    let syn_443 = tcp_syn_frame_with_opts(CLIENT, SERVER, 50003, 443, 1, 64240, &[], &[]);
    let out_syn_443 = p_drop.inspect_frame(&syn_443, 10, &mut rep);
    assert_eq!(out_syn_443.verdict(), PacketVerdict::Forward);
    assert_eq!(p_drop.active_flows(), 0);

    let good_ch = client_hello_record("good.example");
    let ch_good_f = tcp_frame(CLIENT, SERVER, 50003, 443, 2, &good_ch, false);
    let o_good = p_drop.inspect_frame(&ch_good_f, 10, &mut rep);
    assert_eq!(o_good.verdict(), PacketVerdict::Forward);
    assert!(o_good.offload().is_none()); // deferred until peer confirms
    let confirm = tcp_ack_frame(
        SERVER,
        CLIENT,
        443,
        50003,
        100,
        2 + good_ch.len() as u32,
        0x10,
        &[],
    );
    let o_confirm = p_drop.inspect_frame(&confirm, 10, &mut rep);
    assert_eq!(o_confirm.verdict(), PacketVerdict::Forward);
    assert_eq!(
        o_confirm.offload().unwrap().decision().action,
        RuleAction::Allow
    );

    let bad_ch = client_hello_record("bad.example");
    let ch_bad_f = tcp_frame(CLIENT, SERVER, 50004, 443, 2, &bad_ch, false);
    let o_bad = p_drop.inspect_frame(&ch_bad_f, 10, &mut rep);
    assert_eq!(o_bad.verdict(), PacketVerdict::Drop);
    assert_eq!(o_bad.offload().unwrap().decision().action, RuleAction::Drop);

    // 4. Disallowed UDP/9999 and ICMP drop; valid UDP/53 DNS and ARP forward.
    assert_eq!(
        p_drop
            .inspect_frame(&udp_frame(CLIENT, SERVER, 50005, 9999, b"hi"), 10, &mut rep)
            .verdict(),
        PacketVerdict::Drop
    );
    assert_eq!(
        p_drop
            .inspect_frame(&icmpv4_echo_frame(CLIENT, SERVER), 10, &mut rep)
            .verdict(),
        PacketVerdict::Drop
    );
    let dns_q = build_dns_query(0x1234, "example.com");
    assert_eq!(
        p_drop
            .inspect_frame(
                &udp_frame(CLIENT, [8, 8, 8, 8].into(), 50006, 53, &dns_q),
                10,
                &mut rep
            )
            .verdict(),
        PacketVerdict::Forward
    );
    assert_eq!(
        p_drop.inspect_frame(&arp_frame(), 10, &mut rep).verdict(),
        PacketVerdict::Forward
    );

    // 5. Default-shadow forwards unmatched traffic with ShadowLog+Shadow and never offloads.
    let shadow_pol = PolicyCompiler::compile(&[allow_sni, allow_dns], RuleAction::ShadowLog)
        .expect("compile default-shadow");
    let mut p_shadow = InspectionPipeline::new(shadow_pol, &PipelineConfig::default());
    rep.clear_decisions();
    let o_sh_tcp = p_shadow.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51001, 23, 1, b"USER root\r\n", false),
        10,
        &mut rep,
    );
    assert_eq!(o_sh_tcp.verdict(), PacketVerdict::Forward);
    assert!(o_sh_tcp.offload().is_none());
    let d_sh = rep.decisions().last().expect("shadow decision");
    assert_eq!(d_sh.action, RuleAction::ShadowLog);
    assert_eq!(d_sh.mode, RuleMode::Shadow);
    assert_eq!(d_sh.matched_rule_index, None);

    rep.clear_decisions();
    let o_sh_udp =
        p_shadow.inspect_frame(&udp_frame(CLIENT, SERVER, 51002, 9999, b"hi"), 10, &mut rep);
    assert_eq!(o_sh_udp.verdict(), PacketVerdict::Forward);
    assert!(o_sh_udp.offload().is_none());
    let d_sh_u = rep.decisions().last().expect("shadow udp decision");
    assert_eq!(d_sh_u.action, RuleAction::ShadowLog);
    assert_eq!(d_sh_u.mode, RuleMode::Shadow);

    // Explicitly allowed rule under default-shadow still offloads after peer confirmation.
    let o_sh_good = p_shadow.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 51003, 443, 2, &good_ch, false),
        10,
        &mut rep,
    );
    assert_eq!(o_sh_good.verdict(), PacketVerdict::Forward);
    let o_sh_conf = p_shadow.inspect_frame(
        &tcp_ack_frame(
            SERVER,
            CLIENT,
            443,
            51003,
            100,
            2 + good_ch.len() as u32,
            0x10,
            &[],
        ),
        10,
        &mut rep,
    );
    assert_eq!(
        o_sh_conf.offload().unwrap().decision().action,
        RuleAction::Allow
    );
}

#[test]
fn inspect_ip_packet_mirrors_frame_verdicts_and_partial_l4_csum() {
    let deny_sni = spec(
        "deny-evil",
        443,
        6,
        r#"tls.sni == "blocked.example""#,
        RuleMode::Enforce,
    );
    let mut deny_ssh = spec("deny-ssh", 0, 6, "ssh.present", RuleMode::Enforce);
    deny_ssh.dst_ports.clear();
    let mut p = pipeline(&[deny_sni, deny_ssh]);
    let mut rep = PipelineReport::default();

    // 1. Denied TLS SNI drops and emits Block offload.
    let bad_ch = client_hello_record("blocked.example");
    let bad_ip = &tcp_frame(CLIENT, SERVER, 52001, 443, 1, &bad_ch, false)[14..];
    let o_bad = p.inspect_ip_packet(bad_ip, false, 10, &mut rep);
    assert_eq!(o_bad.verdict(), PacketVerdict::Drop);
    assert_eq!(o_bad.offload().unwrap().decision().action, RuleAction::Drop);

    // 2. Allowed TLS SNI forwards and offloads Allow after peer confirmation ACK.
    let good_ch = client_hello_record("allowed.example");
    let good_ip = &tcp_frame(CLIENT, SERVER, 52002, 443, 1, &good_ch, false)[14..];
    let o_good = p.inspect_ip_packet(good_ip, false, 10, &mut rep);
    assert_eq!(o_good.verdict(), PacketVerdict::Forward);
    assert!(o_good.offload().is_none());
    let ack_ip = &tcp_ack_frame(
        SERVER,
        CLIENT,
        443,
        52002,
        10,
        1 + good_ch.len() as u32,
        0x10,
        &[],
    )[14..];
    let o_conf = p.inspect_ip_packet(ack_ip, false, 10, &mut rep);
    assert_eq!(o_conf.verdict(), PacketVerdict::Forward);
    assert_eq!(
        o_conf.offload().unwrap().decision().action,
        RuleAction::Allow
    );

    // 3. SSH on non-standard port drops via raw L3 path.
    let ssh_ip = &tcp_frame(
        CLIENT,
        SERVER,
        52003,
        2222,
        1,
        b"SSH-2.0-OpenSSH_9.9\r\n",
        false,
    )[14..];
    let o_ssh = p.inspect_ip_packet(ssh_ip, false, 10, &mut rep);
    assert_eq!(o_ssh.verdict(), PacketVerdict::Drop);
    assert_eq!(o_ssh.offload().unwrap().decision().action, RuleAction::Drop);

    // 4. Partial L4 checksum (NFQA_SKB_CSUMNOTREADY) rejected if trust_l4_csum=false, allowed if true.
    let mut bad_l4 = tcp_frame(CLIENT, SERVER, 52004, 443, 1, &good_ch, true)[14..].to_vec();
    let dropped_before = rep.dropped_bad_csum;
    assert_eq!(
        p.inspect_ip_packet(&bad_l4, false, 10, &mut rep).verdict(),
        PacketVerdict::Drop
    );
    assert_eq!(rep.dropped_bad_csum, dropped_before + 1);
    assert_eq!(
        p.inspect_ip_packet(&bad_l4, true, 10, &mut rep).verdict(),
        PacketVerdict::Forward
    );

    // 5. Corrupt IPv4 header checksum still drops even when trust_l4_csum=true.
    bad_l4[10] ^= 0xff;
    let dropped_hdr = rep.dropped_bad_csum;
    assert_eq!(
        p.inspect_ip_packet(&bad_l4, true, 10, &mut rep).verdict(),
        PacketVerdict::Drop
    );
    assert_eq!(rep.dropped_bad_csum, dropped_hdr + 1);
}

fn custom_tcp_frame(
    addrs: (Ipv4Addr, Ipv4Addr),
    ports: (u16, u16),
    ttl: u8,
    ip_opts: &[u8],
    tcp_hdr: (u8, u8, &[u8]),
    payload: &[u8],
) -> Vec<u8> {
    let (src, dst) = addrs;
    let (data_offset_lo, flags, tcp_opts) = tcp_hdr;
    assert_eq!(ip_opts.len() % 4, 0);
    assert_eq!(tcp_opts.len() % 4, 0);
    let (sp, dp) = ports;
    let tcp_hdr_len = 20 + tcp_opts.len();
    let mut tcp = vec![0u8; tcp_hdr_len + payload.len()];
    tcp[0..2].copy_from_slice(&sp.to_be_bytes());
    tcp[2..4].copy_from_slice(&dp.to_be_bytes());
    tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
    tcp[8..12].copy_from_slice(&1u32.to_be_bytes());
    tcp[12] = (((tcp_hdr_len / 4) as u8) << 4) | (data_offset_lo & 0x0F);
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..tcp_hdr_len].copy_from_slice(tcp_opts);
    tcp[tcp_hdr_len..].copy_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let tcp_csum = internet_checksum(&pseudo);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

    let ip_hdr_len = 20 + ip_opts.len();
    let ip_len = ip_hdr_len + tcp.len();
    let mut ip = vec![0u8; ip_hdr_len];
    ip[0] = 0x40 | ((ip_hdr_len / 4) as u8);
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = ttl;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    ip[20..ip_hdr_len].copy_from_slice(ip_opts);
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let mut f = Vec::with_capacity(14 + ip_len);
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&tcp);
    f
}

#[test]
fn strict_normalization_blocks_low_ttl_decoy_and_anomalies_without_poisoning_slabs() {
    let deny = spec(
        "deny-sni",
        443,
        6,
        r#"tls.sni == "blocked.example""#,
        RuleMode::Enforce,
    );
    let mut p = pipeline(&[deny]);
    let mut rep = PipelineReport::default();

    // 1. Low-TTL fake allowed ClientHello decoy must drop before FlowSlab/ReasmSlab allocation,
    //    then the real TTL=64 blocked ClientHello at seq=1 must still be blocked by deny-sni.
    let decoy = custom_tcp_frame(
        (CLIENT, SERVER),
        (53001, 443),
        1,
        &[],
        (0, 0x18, &[]),
        &client_hello_record("allowed.example"),
    );
    let real = custom_tcp_frame(
        (CLIENT, SERVER),
        (53001, 443),
        64,
        &[],
        (0, 0x18, &[]),
        &client_hello_record("blocked.example"),
    );
    assert_eq!(
        p.inspect_frame(&decoy, 10, &mut rep).verdict(),
        PacketVerdict::Drop
    );
    assert_eq!(rep.dropped_normalized, 1);
    assert_eq!(p.active_flows(), 0);
    assert_eq!(p.active_stage2_slots(), 0);
    let real_out = p.inspect_frame(&real, 10, &mut rep);
    assert_eq!(real_out.verdict(), PacketVerdict::Drop);
    assert_eq!(
        real_out.offload().unwrap().decision().action,
        RuleAction::Drop
    );

    // 2. Bare TTL=1 TCP SYN (empty payload, e.g., tcptraceroute) is NOT dropped.
    let syn_ttl1 = custom_tcp_frame((CLIENT, SERVER), (53002, 443), 1, &[], (0, 0x02, &[]), &[]);
    assert_eq!(
        p.inspect_frame(&syn_ttl1, 10, &mut rep).verdict(),
        PacketVerdict::Forward
    );
    assert_eq!(rep.dropped_normalized, 1);

    // 3. Invalid flags (SYN|FIN, Xmas), reserved bit 0x02, malformed TCP option, and IPv4 LSRR.
    let anomalies = [
        custom_tcp_frame((CLIENT, SERVER), (53003, 443), 64, &[], (0, 0x03, &[]), &[]),
        custom_tcp_frame((CLIENT, SERVER), (53004, 443), 64, &[], (0, 0x29, &[]), &[]),
        custom_tcp_frame(
            (CLIENT, SERVER),
            (53005, 443),
            64,
            &[],
            (0x02, 0x10, &[]),
            &[],
        ),
        custom_tcp_frame(
            (CLIENT, SERVER),
            (53006, 443),
            64,
            &[],
            (0, 0x02, &[2, 6, 0, 0]),
            &[],
        ),
        custom_tcp_frame(
            (CLIENT, SERVER),
            (53007, 443),
            64,
            &[0x83, 7, 4, 1, 2, 3, 4, 0],
            (0, 0x10, &[]),
            &[],
        ),
    ];
    let flows_before = p.active_flows();
    for (idx, frame) in anomalies.iter().enumerate() {
        assert_eq!(
            p.inspect_frame(frame, 10, &mut rep).verdict(),
            PacketVerdict::Drop,
            "anomaly idx={idx}"
        );
    }
    assert_eq!(rep.dropped_normalized, 1 + anomalies.len() as u64);
    assert_eq!(p.active_flows(), flows_before);

    // 4. AccECN bit 0x01 and RFC 3168 SYN|ECE|CWR (0xC2) pass normalization cleanly.
    let accecn = custom_tcp_frame(
        (CLIENT, SERVER),
        (53008, 443),
        64,
        &[],
        (0x01, 0xC2, &[]),
        &[],
    );
    assert_eq!(
        p.inspect_frame(&accecn, 10, &mut rep).verdict(),
        PacketVerdict::Forward
    );
    assert_eq!(rep.dropped_normalized, 1 + anomalies.len() as u64);
}

#[test]
fn strict_normalization_tfo_and_disable_knobs() {
    let allow_all = PolicyCompiler::compile(&[], RuleAction::Allow).expect("compile");
    let tfo = custom_tcp_frame(
        (CLIENT, SERVER),
        (53010, 443),
        64,
        &[],
        (0, 0x02, &[]),
        b"hi",
    );

    // Default: drop_syn_with_payload is false, so TFO passes normalization.
    let mut p_default = InspectionPipeline::new(allow_all.clone(), &PipelineConfig::default());
    let mut rep_default = PipelineReport::default();
    assert_eq!(
        p_default
            .inspect_frame(&tfo, 10, &mut rep_default)
            .verdict(),
        PacketVerdict::Forward
    );
    assert_eq!(rep_default.dropped_normalized, 0);

    // Opt-in drop_syn_with_payload rejects TFO SYN+payload.
    let mut p_drop_tfo = InspectionPipeline::new(
        allow_all.clone(),
        &PipelineConfig {
            normalization: NormalizationConfig {
                drop_syn_with_payload: true,
                ..NormalizationConfig::default()
            },
            ..PipelineConfig::default()
        },
    );
    let mut rep_tfo = PipelineReport::default();
    assert_eq!(
        p_drop_tfo.inspect_frame(&tfo, 10, &mut rep_tfo).verdict(),
        PacketVerdict::Drop
    );
    assert_eq!(rep_tfo.dropped_normalized, 1);

    // normalization.strict = false bypasses all normalization checks (including invalid flags).
    let syn_fin = custom_tcp_frame((CLIENT, SERVER), (53011, 443), 64, &[], (0, 0x03, &[]), &[]);
    let mut p_off = InspectionPipeline::new(
        allow_all,
        &PipelineConfig {
            normalization: NormalizationConfig {
                strict: false,
                drop_syn_with_payload: true,
                ..NormalizationConfig::default()
            },
            ..PipelineConfig::default()
        },
    );
    let mut rep_off = PipelineReport::default();
    assert_eq!(
        p_off.inspect_frame(&syn_fin, 10, &mut rep_off).verdict(),
        PacketVerdict::Forward
    );
    assert_eq!(rep_off.dropped_normalized, 0);
}
