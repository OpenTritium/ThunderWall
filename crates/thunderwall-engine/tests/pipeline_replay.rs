//! End-to-end Phase 0 regression suite replaying synthesized PCAP frames through:
//! `PcapIo` -> `parse_frame` -> `ReasmSlab` + `DnsCache` + lazy DPI -> `PolicySnapshot`.

pub mod support;

use std::io::Cursor;
use std::net::Ipv4Addr;
use support::internet_checksum;

use thunderwall_common::{FactMask, PortRange};
use thunderwall_engine::{InspectionPipeline, PipelineConfig};
use thunderwall_io::{PcapIo, write_pcap};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

#[expect(clippy::too_many_arguments)]
fn build_eth_ipv4_tcp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
    corrupt_tcp_csum: bool,
) -> Vec<u8> {
    let ip_len = 20 + 20 + payload.len();
    let mut frame = Vec::with_capacity(14 + ip_len);
    frame.extend_from_slice(&[0xaa; 6]); // dst mac
    frame.extend_from_slice(&[0xbb; 6]); // src mac
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 6; // TCP
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&ip);

    let tcp_len = 20 + payload.len();
    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 0x50; // data offset = 5 (20 bytes)
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let mut tcp_csum = internet_checksum(&pseudo);
    if corrupt_tcp_csum {
        tcp_csum ^= 0xffff;
    }
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
    frame.extend_from_slice(&tcp);
    frame
}

fn build_eth_ipv4_udp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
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
    ip[9] = 17; // UDP
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&ip);

    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    // IPv4 UDP checksum = 0 is valid per RFC 768.
    frame.extend_from_slice(&udp);
    frame
}

fn build_tls_client_hello(sni: &str, padding_len: usize, include_ech: bool) -> Vec<u8> {
    let mut exts = Vec::new();
    // server_name extension (0x0000)
    let mut sni_body = Vec::new();
    let list_len = 1 + 2 + sni.len();
    sni_body.extend_from_slice(&(list_len as u16).to_be_bytes());
    sni_body.push(0); // host_name
    sni_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(sni.as_bytes());
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_body);

    // supported_versions (0x002b) advertising TLS 1.3
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&0x0304u16.to_be_bytes());

    if include_ech {
        exts.extend_from_slice(&0xfe0du16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    }

    if padding_len > 0 {
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        exts.extend_from_slice(&(padding_len as u16).to_be_bytes());
        exts.resize(exts.len() + padding_len, 0x41);
    }

    let mut ch = Vec::new();
    ch.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version TLS 1.2
    ch.extend_from_slice(&[0x11; 32]); // random
    ch.push(0); // session_id_len
    ch.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
    ch.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    ch.push(1); // compression_methods_len
    ch.push(0); // null compression
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + ch.len());
    hs.push(0x01); // ClientHello
    let len = ch.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&ch);

    // Emit across valid <=16 KiB TLS records.
    let mut records = Vec::new();
    for chunk in hs.chunks(16_384) {
        records.push(0x16);
        records.extend_from_slice(&0x0301u16.to_be_bytes());
        records.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        records.extend_from_slice(chunk);
    }
    records
}

fn build_dns_query(txid: u16, qname: &str, qtype: u16) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&[0; 6]);
    for label in qname.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    buf
}

fn build_dns_a_response(txid: u16, qname: &str, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, NOERROR
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    buf.extend_from_slice(&[0; 4]);
    for label in qname.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&1u16.to_be_bytes()); // A
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    buf.extend_from_slice(&0xc00cu16.to_be_bytes()); // pointer to offset 12
    buf.extend_from_slice(&1u16.to_be_bytes()); // A
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    buf.extend_from_slice(&ttl.to_be_bytes());
    buf.extend_from_slice(&4u16.to_be_bytes());
    buf.extend_from_slice(&ip.octets());
    buf
}

fn pseudo_random(len: usize) -> Vec<u8> {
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

fn rule(
    priority: u32,
    id: &str,
    dst_ports: Vec<PortRange>,
    ip_protos: Vec<u8>,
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

fn replay(rules: &[RuleSpec], packets: &[(u64, Vec<u8>)]) -> thunderwall_engine::PipelineReport {
    let snapshot = PolicyCompiler::compile(rules, RuleAction::Allow).expect("rules must compile");
    let mut pcap_bytes = Vec::new();
    let refs: Vec<(u64, &[u8])> = packets.iter().map(|(ts, b)| (*ts, b.as_slice())).collect();
    write_pcap(&mut pcap_bytes, &refs).expect("write pcap");
    let mut io = PcapIo::from_reader(Cursor::new(pcap_bytes)).expect("open pcap");
    let mut pipeline = InspectionPipeline::new(snapshot, &PipelineConfig::default());
    pipeline.run_io(&mut io).expect("run pipeline")
}

#[test]
#[expect(clippy::too_many_lines)]
fn end_to_end_phase0_security_and_evasion_scenarios() {
    let rules = vec![
        rule(
            10,
            "drop-overlap",
            vec![],
            vec![6],
            "evasion.tcp_overlap",
            RuleAction::Drop,
        ),
        rule(
            20,
            "drop-truncated",
            vec![],
            vec![6],
            "dpi.truncated",
            RuleAction::Drop,
        ),
        rule(
            30,
            "drop-port53-non-dns",
            vec![PortRange::single(53)],
            vec![17],
            "!dns.valid_proto || fet.yes",
            RuleAction::Drop,
        ),
        rule(
            40,
            "drop-evil-sni",
            vec![PortRange::single(443)],
            vec![6],
            "tls.sni.endsWith('.evil.com')",
            RuleAction::Drop,
        ),
        rule(
            50,
            "drop-dns-mismatch",
            vec![PortRange::single(443)],
            vec![6],
            "dns.mismatch && tls.has_sni",
            RuleAction::Drop,
        ),
        rule(
            60,
            "drop-blocked-http",
            vec![PortRange::single(80)],
            vec![6],
            "http.host == 'blocked.local'",
            RuleAction::Drop,
        ),
        rule(
            70,
            "drop-admin-port",
            vec![PortRange::single(2222)],
            vec![6],
            "",
            RuleAction::Drop,
        ),
    ];

    // 1. Bad-checksum TLS decoy targeting evil.com must be rejected before DPI.
    let bad_csum_pkt = build_eth_ipv4_tcp(
        [10, 0, 0, 1].into(),
        [93, 184, 216, 34].into(),
        50001,
        443,
        1,
        0x18,
        &build_tls_client_hello("a.evil.com", 0, false),
        true,
    );

    // 2. Normal HTTPS flow (allowed.example.com) -> ALLOW, only TLS requested (no DNS/HTTP).
    let benign_tls = build_eth_ipv4_tcp(
        [10, 0, 0, 1].into(),
        [93, 184, 216, 34].into(),
        50002,
        443,
        1,
        0x18,
        &build_tls_client_hello("allowed.example.com", 0, true),
        false,
    );

    // 3. Oversized post-quantum-style TLS ClientHello (>1800B) split across two TCP segments.
    let pq_ch = build_tls_client_hello("sub.evil.com", 1900, false);
    assert!(pq_ch.len() > 1900);
    let pq_seg1 = build_eth_ipv4_tcp(
        [10, 0, 0, 2].into(),
        [1, 2, 3, 4].into(),
        50003,
        443,
        100,
        0x10,
        &pq_ch[..900],
        false,
    );
    let pq_seg2 = build_eth_ipv4_tcp(
        [10, 0, 0, 2].into(),
        [1, 2, 3, 4].into(),
        50003,
        443,
        1000,
        0x18,
        &pq_ch[900..],
        false,
    );

    // 4. Port-53 non-DNS encrypted tunnel packet -> DROP.
    let port53_fet = build_eth_ipv4_udp(
        [10, 0, 0, 3].into(),
        [8, 8, 8, 8].into(),
        51000,
        53,
        &pseudo_random(180),
    );

    // 5. Normal DNS query + response -> populates DnsCache; subsequent mismatched SNI -> DROP.
    let dns_q = build_eth_ipv4_udp(
        [10, 0, 0, 4].into(),
        [8, 8, 8, 8].into(),
        52000,
        53,
        &build_dns_query(0x4242, "cdn.safe.example", 1),
    );
    let dns_r = build_eth_ipv4_udp(
        [8, 8, 8, 8].into(),
        [10, 0, 0, 4].into(),
        53,
        52000,
        &build_dns_a_response(0x4242, "cdn.safe.example", [203, 0, 113, 9].into(), 120),
    );
    let mismatch_tls = build_eth_ipv4_tcp(
        [10, 0, 0, 4].into(),
        [203, 0, 113, 9].into(),
        52001,
        443,
        1,
        0x18,
        &build_tls_client_hello("imposter.other.org", 0, false),
        false,
    );

    // 6. Conflicting overlapping TCP segment evasion inside an incomplete TLS ClientHello -> DROP.
    let ov_ch = build_tls_client_hello("safe.example.com", 0, false);
    let mut ov_conflict = ov_ch[10..40].to_vec();
    ov_conflict[4] ^= 0xff;
    let ov_seg1 = build_eth_ipv4_tcp(
        [10, 0, 0, 5].into(),
        [1, 1, 1, 1].into(),
        53000,
        443,
        1,
        0x10,
        &ov_ch[..24],
        false,
    );
    let ov_seg2 = build_eth_ipv4_tcp(
        [10, 0, 0, 5].into(),
        [1, 1, 1, 1].into(),
        53000,
        443,
        11,
        0x18,
        &ov_conflict,
        false,
    );

    // 7. HTTP/1.1 blocked Host -> DROP.
    let http_req = build_eth_ipv4_tcp(
        [10, 0, 0, 6].into(),
        [192, 0, 2, 1].into(),
        54000,
        80,
        1,
        0x18,
        b"GET /secret HTTP/1.1\r\nHost: blocked.local\r\nConnection: keep-alive\r\n\r\n",
        false,
    );

    // 8. >32 KiB padding extension TLS ClientHello -> FactMask::DPI_TRUNCATED -> DROP.
    let huge_ch = build_tls_client_hello("allowed.example.com", 33_000, false);
    let mut packets = vec![
        (1_000_000_000, bad_csum_pkt),
        (2_000_000_000, benign_tls),
        (3_000_000_000, pq_seg1),
        (3_001_000_000, pq_seg2),
        (4_000_000_000, port53_fet),
        (5_000_000_000, dns_q),
        (5_001_000_000, dns_r),
        (5_002_000_000, mismatch_tls),
        (6_000_000_000, ov_seg1),
        (6_001_000_000, ov_seg2),
        (7_000_000_000, http_req),
    ];
    let mut seq = 1u32;
    for (idx, chunk) in huge_ch.chunks(1400).enumerate() {
        packets.push((
            8_000_000_000 + (idx as u64) * 1_000,
            build_eth_ipv4_tcp(
                [10, 0, 0, 7].into(),
                [1, 2, 3, 5].into(),
                55000,
                443,
                seq,
                0x10,
                chunk,
                false,
            ),
        ));
        seq = seq.wrapping_add(chunk.len() as u32);
    }
    // 9. Pure L3/L4 blocked port 2222 -> DROP with zero DPI facts requested.
    packets.push((
        9_000_000_000,
        build_eth_ipv4_tcp(
            [10, 0, 0, 8].into(),
            [1, 2, 3, 6].into(),
            56000,
            2222,
            1,
            0x18,
            b"hello",
            false,
        ),
    ));

    let report = replay(&rules, &packets);
    assert_eq!(report.dropped_bad_csum, 1);
    assert_eq!(report.dns_cache_inserts, 1);
    assert!(
        report.pending_segments >= 2,
        "first PQ and overlap TLS segments should wait for continuation"
    );

    let by_port = |port: u16| {
        report
            .decisions()
            .iter()
            .find(|d| d.flow_key.ports().contains(&port))
            .unwrap_or_else(|| panic!("missing decision for port {port}: {:?}", report.decisions()))
    };

    let d_benign = by_port(50002);
    assert_eq!(d_benign.action, RuleAction::Allow);
    assert!(d_benign.flags.tls_has_ech());
    assert!(d_benign.facts_requested.intersects(FactMask::TLS));
    assert!(!d_benign.facts_requested.intersects(FactMask::DNS));

    let d_pq = by_port(50003);
    assert_eq!(d_pq.action, RuleAction::Drop);
    assert_eq!(d_pq.matched_rule_index, Some(3));

    let d_port53 = by_port(51000);
    assert_eq!(d_port53.action, RuleAction::Drop);
    assert!(!d_port53.flags.dns_valid_proto());
    assert!(d_port53.flags.fet_yes());
    assert!(d_port53.facts_requested.intersects(FactMask::FET));

    let d_mismatch = by_port(52001);
    assert_eq!(d_mismatch.action, RuleAction::Drop);
    assert_eq!(d_mismatch.matched_rule_index, Some(4));

    let d_overlap = by_port(53000);
    assert_eq!(d_overlap.action, RuleAction::Drop);
    assert!(d_overlap.flags.tcp_overlap());

    let d_http = by_port(54000);
    assert_eq!(d_http.action, RuleAction::Drop);
    assert_eq!(d_http.matched_rule_index, Some(5));

    let d_trunc = by_port(55000);
    assert_eq!(d_trunc.action, RuleAction::Drop);
    assert!(d_trunc.flags.dpi_truncated());

    let d_l4 = by_port(56000);
    assert_eq!(d_l4.action, RuleAction::Drop);
    assert_eq!(d_l4.matched_rule_index, Some(6));
    assert!(
        d_l4.facts_requested.is_empty(),
        "pure L3/L4 rule must skip all DPI"
    );
}

#[test]
fn invalid_policy_triggers_compile_nack() {
    let bad = vec![rule(
        1,
        "bad",
        vec![PortRange::single(443)],
        vec![6],
        "tls.sni > 123",
        RuleAction::Drop,
    )];
    assert!(PolicyCompiler::compile(&bad, RuleAction::Allow).is_err());
}
