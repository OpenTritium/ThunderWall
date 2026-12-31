//! Tests for Wave 18 L1 -> Core 0 telemetry enrichment (`app_proto_id`, DNS hashes/qtype/rcode,
//! `is_flow_allow_pending`, and opt-in `eager_fet_telemetry`).

pub mod support;

use std::net::Ipv4Addr;
use support::internet_checksum;
use thunderwall_common::PortRange;
use thunderwall_common::hash::fnv1a_64_ascii_lower;
use thunderwall_engine::{InspectionPipeline, PipelineConfig, PipelineReport};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

fn l4_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> u16 {
    let mut sum = 0u32;
    for &[hi, lo] in src
        .octets()
        .as_chunks::<2>()
        .0
        .iter()
        .chain(dst.octets().as_chunks::<2>().0.iter())
    {
        sum += u32::from(u16::from_be_bytes([hi, lo]));
    }
    sum += u32::from(proto);
    sum += l4.len() as u32;
    for chunk in l4.chunks(2) {
        let hi = u16::from(chunk[0]);
        let lo = u16::from(chunk.get(1).copied().unwrap_or(0));
        sum += u32::from((hi << 8) | lo);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let out = !(sum as u16);
    if out == 0 && proto == 17 { 0xffff } else { out }
}

fn build_eth_ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + 20 + l4.len());
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00]);
    let total_len = (20 + l4.len()) as u16;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(l4);
    frame
}

fn build_udp_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(payload);
    let csum = l4_checksum(src, dst, 17, &udp);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    build_eth_ipv4(src, dst, 17, &udp)
}

#[expect(clippy::too_many_arguments)]
fn build_tcp_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20 + payload.len());
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(0x50);
    tcp.push(flags);
    tcp.extend_from_slice(&64_240u16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(payload);
    let csum = l4_checksum(src, dst, 6, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    build_eth_ipv4(src, dst, 6, &tcp)
}

fn build_dns_msg(txid: u16, is_response: bool, rcode: u8, qname: &str, qtype: u16) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&txid.to_be_bytes());
    let flags = if is_response {
        0x8180 | u16::from(rcode & 0x0f)
    } else {
        0x0100
    };
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    for label in qname.split('.') {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg
}

fn pseudo_random(len: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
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
fn dns_query_and_nxdomain_response_enrich_decision_telemetry() {
    let policy = PolicyCompiler::compile(&[], RuleAction::Allow).expect("empty policy compiles");
    let cfg = PipelineConfig {
        eager_fet_telemetry: true,
        ..PipelineConfig::default()
    };
    let mut pipe = InspectionPipeline::new(policy, &cfg);
    let mut report = PipelineReport::recording();

    let sub = "0123456789abcdef0123456789abcdef";
    let fqdn = format!("{sub}.tun.evil.test");
    let q_pkt = build_udp_frame(
        [10, 1, 0, 20].into(),
        [10, 1, 0, 2].into(),
        51_000,
        53,
        &build_dns_msg(0x1234, false, 0, &fqdn, 16),
    );
    let _ = pipe.inspect_frame(&q_pkt, 10, &mut report);
    let q_dec = report.decisions().last().expect("DNS query decision");
    assert_eq!(q_dec.app_proto_id, 4);
    assert!(q_dec.flags.dns_valid_proto());
    assert_eq!(q_dec.dns_qname_hash, fnv1a_64_ascii_lower(fqdn.as_bytes()));
    assert_eq!(q_dec.dns_etld1_hash, fnv1a_64_ascii_lower(b"evil.test"));
    assert_eq!(q_dec.etld1_hash, 0);
    assert_eq!(q_dec.dns_qtype, 16);
    assert_eq!(q_dec.dns_label_max_len, 32);
    assert_eq!(q_dec.dns_rcode, 0);
    assert!(!q_dec.flags.fet_yes());

    report.clear_decisions();
    let r_pkt = build_udp_frame(
        [10, 1, 0, 2].into(),
        [10, 1, 0, 20].into(),
        53,
        51_000,
        &build_dns_msg(0x1234, true, 3, &fqdn, 16),
    );
    let _ = pipe.inspect_frame(&r_pkt, 11, &mut report);
    let r_dec = report.decisions().last().expect("DNS response decision");
    assert_eq!(r_dec.app_proto_id, 5);
    assert!(r_dec.flags.dns_valid_proto());
    assert_eq!(r_dec.dns_qname_hash, fnv1a_64_ascii_lower(fqdn.as_bytes()));
    assert_eq!(r_dec.dns_etld1_hash, fnv1a_64_ascii_lower(b"evil.test"));
    assert_eq!(r_dec.dns_rcode, 3);
    assert!(!r_dec.flags.fet_yes());
}

#[test]
fn eager_fet_telemetry_flags_opaque_encrypted_and_tags_clear_http_and_pending_allow() {
    let policy = PolicyCompiler::compile(&[], RuleAction::Allow).expect("empty policy compiles");
    let mut eager_pipe = InspectionPipeline::new(
        policy.clone(),
        &PipelineConfig {
            eager_fet_telemetry: true,
            ..PipelineConfig::default()
        },
    );
    let mut lazy_pipe = InspectionPipeline::new(policy, &PipelineConfig::default());
    let mut report = PipelineReport::recording();

    let rand_payload = pseudo_random(180);
    let udp_pkt = build_udp_frame(
        [10, 1, 0, 21].into(),
        [10, 1, 0, 2].into(),
        42_000,
        20_001,
        &rand_payload,
    );
    let _ = eager_pipe.inspect_frame(&udp_pkt, 20, &mut report);
    let udp_dec = report.decisions().last().expect("UDP decision");
    assert!(udp_dec.flags.fet_yes());
    assert_eq!(udp_dec.app_proto_id, 0);

    report.clear_decisions();
    let _ = lazy_pipe.inspect_frame(&udp_pkt, 20, &mut report);
    let lazy_dec = report.decisions().last().expect("lazy UDP decision");
    assert!(!lazy_dec.flags.fet_yes());

    // Random encrypted TCP flow sets fet_yes=true and enters PendingAllow until peer ACK.
    report.clear_decisions();
    let tcp_enc = build_tcp_frame(
        [10, 1, 0, 22].into(),
        [10, 1, 0, 2].into(),
        50_001,
        443,
        100,
        1,
        0x18,
        &rand_payload,
    );
    let _ = eager_pipe.inspect_frame(&tcp_enc, 21, &mut report);
    let tcp_dec = report.decisions().last().expect("TCP encrypted decision");
    assert!(tcp_dec.flags.fet_yes());
    assert_eq!(tcp_dec.app_proto_id, 0);
    assert!(eager_pipe.is_flow_allow_pending(&tcp_dec.flow_key));

    // Plain HTTP request on Stratum port 3333 tags app_proto_id=3 and fet_yes=false.
    report.clear_decisions();
    let http_pkt = build_tcp_frame(
        [10, 1, 0, 34].into(),
        [10, 1, 0, 2].into(),
        50_002,
        3333,
        100,
        1,
        0x18,
        b"GET /status HTTP/1.1\r\nHost: pool.test\r\n\r\n",
    );
    let _ = eager_pipe.inspect_frame(&http_pkt, 22, &mut report);
    let http_dec = report.decisions().last().expect("HTTP decision");
    assert!(!http_dec.flags.fet_yes());
    assert_eq!(http_dec.app_proto_id, 3);

    // Ensure explicit drop rule with shadow mode does not trigger eager FET override of valid facts.
    let drop_policy = PolicyCompiler::compile(
        &[RuleSpec {
            priority: 10,
            id: "shadow-any".to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![17],
            dst_ports: vec![PortRange::single(20_002)],
            cel_expr: "true".to_owned(),
            action: RuleAction::Drop,
            mode: RuleMode::Shadow,
            max_packets: 16,
            max_bytes: 16_384,
        }],
        RuleAction::Allow,
    )
    .expect("shadow policy compiles");
    let mut shadow_pipe = InspectionPipeline::new(
        drop_policy,
        &PipelineConfig {
            eager_fet_telemetry: true,
            ..PipelineConfig::default()
        },
    );
    report.clear_decisions();
    let udp2 = build_udp_frame(
        [10, 1, 0, 21].into(),
        [10, 1, 0, 2].into(),
        42_001,
        20_002,
        &rand_payload,
    );
    let _ = shadow_pipe.inspect_frame(&udp2, 23, &mut report);
    assert!(report.decisions().last().unwrap().flags.fet_yes());
}
