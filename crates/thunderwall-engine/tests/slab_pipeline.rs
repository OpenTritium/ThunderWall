//! Integration tests for fixed-capacity `FlowSlab`, `Stage2Slab`, and `ReasmSlab` wiring in
//! [`InspectionPipeline`].

pub mod support;

use std::io::Cursor;
use std::net::Ipv4Addr;
use support::internet_checksum;

use thunderwall_common::PortRange;
use thunderwall_engine::{InspectionPipeline, PipelineConfig};
use thunderwall_io::{PcapIo, write_pcap};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

fn build_eth_ipv4_tcp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    flags: u8,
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
    tcp[12] = 0x50;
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
    let tcp_csum = internet_checksum(&pseudo);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
    frame.extend_from_slice(&tcp);
    frame
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let mut sni_body = Vec::new();
    let list_len = 1 + 2 + sni.len();
    sni_body.extend_from_slice(&(list_len as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(sni.as_bytes());

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_body);

    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&0x0304u16.to_be_bytes());

    let mut ch = Vec::new();
    ch.extend_from_slice(&0x0303u16.to_be_bytes());
    ch.extend_from_slice(&[0x33; 32]);
    ch.push(0);
    ch.extend_from_slice(&2u16.to_be_bytes());
    ch.extend_from_slice(&0x1301u16.to_be_bytes());
    ch.push(1);
    ch.push(0);
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + ch.len());
    hs.push(0x01);
    let len = ch.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&ch);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.push(0x16);
    record.extend_from_slice(&0x0301u16.to_be_bytes());
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn rule(priority: u32, id: &str, cel: &str, action: RuleAction) -> RuleSpec {
    RuleSpec {
        priority,
        id: id.to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![6],
        dst_ports: vec![PortRange::single(443)],
        cel_expr: cel.to_string(),
        action,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn run_batch(
    pipeline: &mut InspectionPipeline,
    packets: &[(u64, Vec<u8>)],
) -> thunderwall_engine::PipelineReport {
    let mut pcap_bytes = Vec::new();
    let refs: Vec<(u64, &[u8])> = packets.iter().map(|(ts, b)| (*ts, b.as_slice())).collect();
    write_pcap(&mut pcap_bytes, &refs).expect("write pcap");
    let mut io = PcapIo::from_reader(Cursor::new(pcap_bytes)).expect("open pcap");
    pipeline.run_io(&mut io).expect("run pipeline")
}

#[test]
fn flow_slab_flood_lru_eviction_releases_stage2_and_reasm_without_leaks() {
    let rules = vec![
        rule(10, "drop-truncated", "dpi.truncated", RuleAction::Drop),
        rule(
            20,
            "drop-evil-sni",
            "tls.sni.endsWith('.evil.com')",
            RuleAction::Drop,
        ),
    ];
    let snapshot = PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile");
    let config = PipelineConfig {
        flow_capacity: 4,
        stage2_capacity: 4,
        reasm_pages: 16,
        max_pages_per_source: Some(4),
        ..PipelineConfig::default()
    };
    let mut pipeline = InspectionPipeline::new(snapshot, &config);

    let ch = build_tls_client_hello("allowed.example.com");
    let split = 24;

    let flood: Vec<(u64, Vec<u8>)> = (0u16..10)
        .map(|i| {
            (
                1_000_000_000 + u64::from(i) * 1_000,
                build_eth_ipv4_tcp(
                    [10, 0, 0, (i as u8) + 1].into(),
                    [93, 184, 216, 34].into(),
                    40_000 + i,
                    443,
                    1,
                    0x10,
                    &ch[..split],
                ),
            )
        })
        .collect();

    let report = run_batch(&mut pipeline, &flood);
    assert!(report.flow_evictions >= 6);
    assert_eq!(report.flow_evictions, 6);
    assert_eq!(report.reasm_pool_exhausted, 0);
    assert_eq!(report.decisions(), []);
    assert!(pipeline.active_flows() <= 4);
    assert_eq!(pipeline.active_flows(), 4);
    // All 6 evicted flows returned both Stage2Slab slots and ReasmSlab pages cleanly.
    assert_eq!(pipeline.free_stage2_slots(), 0);
    assert_eq!(pipeline.free_reasm_pages(), 16 - 4);

    // Completing the 4 surviving MRU flows (6..=9) returns every remaining slot and page.
    let tail: Vec<(u64, Vec<u8>)> = (6u16..10)
        .map(|i| {
            (
                2_000_000_000 + u64::from(i) * 1_000,
                build_eth_ipv4_tcp(
                    [10, 0, 0, (i as u8) + 1].into(),
                    [93, 184, 216, 34].into(),
                    40_000 + i,
                    443,
                    1 + split as u32,
                    0x18,
                    &ch[split..],
                ),
            )
        })
        .collect();
    let tail_report = run_batch(&mut pipeline, &tail);
    assert_eq!(tail_report.flow_evictions, 0);
    assert_eq!(tail_report.decisions().len(), 4);
    assert!(
        tail_report
            .decisions()
            .iter()
            .all(|d| d.action == RuleAction::Allow && !d.flags.dpi_truncated())
    );
    assert_eq!(pipeline.free_stage2_slots(), config.stage2_capacity);
    assert_eq!(pipeline.free_reasm_pages(), config.reasm_pages);
}

#[test]
fn stage2_slab_exhaustion_fails_closed_with_truncated_drop() {
    let rules = vec![
        rule(10, "drop-truncated", "dpi.truncated", RuleAction::Drop),
        rule(20, "inspect-tls", "tls.has_sni", RuleAction::Allow),
    ];
    let snapshot = PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile");
    let config = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 1,
        reasm_pages: 8,
        ..PipelineConfig::default()
    };
    let mut pipeline = InspectionPipeline::new(snapshot, &config);

    let ch = build_tls_client_hello("pending.example.com");
    let split = 24;
    let pkt1 = build_eth_ipv4_tcp(
        [10, 0, 1, 1].into(),
        [1, 1, 1, 1].into(),
        50_001,
        443,
        1,
        0x10,
        &ch[..split],
    );
    let pkt2 = build_eth_ipv4_tcp(
        [10, 0, 1, 2].into(),
        [1, 1, 1, 1].into(),
        50_002,
        443,
        1,
        0x10,
        &ch[..split],
    );

    let report = run_batch(
        &mut pipeline,
        &[(1_000_000_000, pkt1), (1_000_001_000, pkt2)],
    );
    assert_eq!(report.pending_segments, 1);
    assert_eq!(report.reasm_pool_exhausted, 1);
    assert_eq!(report.decisions().len(), 1);
    assert_eq!(report.decisions()[0].action, RuleAction::Drop);
    assert!(report.decisions()[0].flags.dpi_truncated());
    assert_eq!(report.decisions()[0].matched_rule_index, Some(0));
    assert_eq!(report.decisions()[0].flow_key.ports()[1], 50_002);
    assert_eq!(pipeline.active_flows(), 2);
    assert_eq!(pipeline.free_stage2_slots(), 0);
    assert_eq!(pipeline.free_reasm_pages(), config.reasm_pages - 1);

    // Follow-up segment on already-decided flow #2 must short-circuit without re-evaluating.
    let pkt2_cont = build_eth_ipv4_tcp(
        [10, 0, 1, 2].into(),
        [1, 1, 1, 1].into(),
        50_002,
        443,
        1 + split as u32,
        0x18,
        &ch[split..],
    );
    let cont_report = run_batch(&mut pipeline, &[(2_000_000_000, pkt2_cont)]);
    assert_eq!(cont_report.decisions(), []);
    assert_eq!(cont_report.reasm_pool_exhausted, 0);

    // Finishing flow #1 releases the sole Stage2Slab slot and ReasmSlab page.
    let pkt1_cont = build_eth_ipv4_tcp(
        [10, 0, 1, 1].into(),
        [1, 1, 1, 1].into(),
        50_001,
        443,
        1 + split as u32,
        0x18,
        &ch[split..],
    );
    let done_report = run_batch(&mut pipeline, &[(3_000_000_000, pkt1_cont)]);
    assert_eq!(done_report.decisions().len(), 1);
    assert_eq!(done_report.decisions()[0].action, RuleAction::Allow);
    assert_eq!(pipeline.free_stage2_slots(), config.stage2_capacity);
    assert_eq!(pipeline.free_reasm_pages(), config.reasm_pages);
}

#[test]
fn reasm_pool_exhaustion_fails_closed_and_frees_stage2() {
    let rules = vec![
        rule(10, "drop-truncated", "dpi.truncated", RuleAction::Drop),
        rule(20, "inspect-tls", "tls.has_sni", RuleAction::Allow),
    ];
    let ch = build_tls_client_hello("quota.example.com");
    let split = 24;

    let pool_cfg = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 8,
        reasm_pages: 1,
        max_pages_per_source: None,
        ..PipelineConfig::default()
    };
    let mut pool_pipe = InspectionPipeline::new(
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile"),
        &pool_cfg,
    );
    let pool_report = run_batch(
        &mut pool_pipe,
        &[
            (
                1_000_000_000,
                build_eth_ipv4_tcp(
                    [10, 0, 2, 1].into(),
                    [1, 1, 1, 1].into(),
                    51_001,
                    443,
                    1,
                    0x10,
                    &ch[..split],
                ),
            ),
            (
                1_000_001_000,
                build_eth_ipv4_tcp(
                    [10, 0, 2, 2].into(),
                    [1, 1, 1, 1].into(),
                    51_002,
                    443,
                    1,
                    0x10,
                    &ch[..split],
                ),
            ),
        ],
    );
    assert_eq!(pool_report.reasm_pool_exhausted, 1);
    assert_eq!(pool_report.decisions().len(), 1);
    assert_eq!(pool_report.decisions()[0].action, RuleAction::Drop);
    assert!(pool_report.decisions()[0].flags.dpi_truncated());
    assert_eq!(pool_pipe.free_stage2_slots(), pool_cfg.stage2_capacity - 1);
    assert_eq!(pool_pipe.free_reasm_pages(), 0);
}

#[test]
fn reasm_source_quota_exhaustion_fails_closed_and_frees_stage2() {
    let rules = vec![
        rule(10, "drop-truncated", "dpi.truncated", RuleAction::Drop),
        rule(20, "inspect-tls", "tls.has_sni", RuleAction::Allow),
    ];
    let ch = build_tls_client_hello("quota.example.com");
    let split = 24;

    let quota_cfg = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 8,
        reasm_pages: 2,
        max_pages_per_source: Some(1),
        ..PipelineConfig::default()
    };
    let mut quota_pipe = InspectionPipeline::new(
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile"),
        &quota_cfg,
    );
    let quota_report = run_batch(
        &mut quota_pipe,
        &[
            (
                1_000_000_000,
                build_eth_ipv4_tcp(
                    [10, 0, 3, 1].into(),
                    [1, 1, 1, 1].into(),
                    52_001,
                    443,
                    1,
                    0x10,
                    &ch[..split],
                ),
            ),
            (
                1_000_001_000,
                build_eth_ipv4_tcp(
                    [10, 0, 3, 1].into(),
                    [1, 1, 1, 1].into(),
                    52_002,
                    443,
                    1,
                    0x10,
                    &ch[..split],
                ),
            ),
        ],
    );
    assert_eq!(quota_report.reasm_pool_exhausted, 1);
    assert_eq!(quota_report.decisions().len(), 1);
    assert_eq!(quota_report.decisions()[0].action, RuleAction::Drop);
    assert!(quota_report.decisions()[0].flags.dpi_truncated());
    assert_eq!(
        quota_pipe.free_stage2_slots(),
        quota_cfg.stage2_capacity - 1
    );
    assert_eq!(quota_pipe.free_reasm_pages(), 1);
}

#[test]
fn decided_benign_tls_flow_releases_stage2_and_reasm_with_zero_leak() {
    let rules = vec![rule(
        10,
        "drop-evil-sni",
        "tls.sni.endsWith('.evil.com')",
        RuleAction::Drop,
    )];
    let snapshot = PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile");
    let config = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 4,
        reasm_pages: 16,
        ..PipelineConfig::default()
    };
    let mut pipeline = InspectionPipeline::new(snapshot, &config);

    let ch = build_tls_client_hello("benign.example.com");
    let pkt1 = build_eth_ipv4_tcp(
        [10, 0, 4, 1].into(),
        [93, 184, 216, 34].into(),
        53_001,
        443,
        1,
        0x18,
        &ch,
    );
    let pkt2 = build_eth_ipv4_tcp(
        [10, 0, 4, 1].into(),
        [93, 184, 216, 34].into(),
        53_001,
        443,
        1 + ch.len() as u32,
        0x18,
        b"application-data",
    );

    let report = run_batch(
        &mut pipeline,
        &[(1_000_000_000, pkt1), (1_001_000_000, pkt2)],
    );
    assert_eq!(report.decisions().len(), 1);
    let d = &report.decisions()[0];
    assert_eq!(d.action, RuleAction::Allow);
    assert_ne!(d.sni_hash, 0);
    assert_ne!(d.etld1_hash, 0);
    assert_ne!(d.ja4_hash, 0);
    assert_eq!(pipeline.active_flows(), 1);
    assert_eq!(pipeline.free_stage2_slots(), config.stage2_capacity);
    assert_eq!(pipeline.free_reasm_pages(), config.reasm_pages);
}

fn build_eth_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = vec![0u8; 8 + payload.len()];
    udp[0..2].copy_from_slice(&sp.to_be_bytes());
    udp[2..4].copy_from_slice(&dp.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[8..].copy_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + udp.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let csum = internet_checksum(&pseudo);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());

    let ip_len = (20 + udp.len()) as u16;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ip_sum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + ip_len as usize);
    frame.extend_from_slice(&[0xaa; 6]);
    frame.extend_from_slice(&[0xbb; 6]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&udp);
    frame
}

#[test]
fn reap_expired_flows_releases_stage2_reasm_pending_dns_and_bounds_steps() {
    let rules = vec![rule(10, "inspect-tls", "tls.has_sni", RuleAction::Allow)];
    let snapshot = PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile");
    let config = PipelineConfig {
        flow_capacity: 16,
        stage2_capacity: 8,
        reasm_pages: 16,
        stage2_reasm_timeout_sec: 0,
        ..PipelineConfig::default()
    };
    let mut pipeline = InspectionPipeline::new(snapshot, &config);
    let ch = build_tls_client_hello("idle-reap.example.com");
    let split = 20;
    let mut report = thunderwall_engine::PipelineReport::default();

    // Open 5 half-open undecided TCP flows at t=10..14 (each pinning Stage2 + Reasm page).
    for i in 0u8..5 {
        let pkt = build_eth_ipv4_tcp(
            [10, 0, 5, 1 + i].into(),
            [1, 1, 1, 1].into(),
            54_000 + u16::from(i),
            443,
            1,
            0x10,
            &ch[..split],
        );
        let _ = pipeline.inspect_frame(&pkt, 10 + u32::from(i), &mut report);
    }
    // Insert 1 fresh half-open TCP flow at t=80 that must survive reaping at t=100 with ttl=30.
    let fresh_pkt = build_eth_ipv4_tcp(
        [10, 0, 5, 99].into(),
        [1, 1, 1, 1].into(),
        54_099,
        443,
        1,
        0x10,
        &ch[..split],
    );
    let _ = pipeline.inspect_frame(&fresh_pkt, 80, &mut report);

    // Record 1 DNS query at t=10 (pending_dns expires at t=20).
    let dns_query =
        b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let dns_frame = build_eth_ipv4_udp(
        [10, 0, 5, 1].into(),
        [8, 8, 8, 8].into(),
        55_001,
        53,
        dns_query,
    );
    let _ = pipeline.inspect_frame(&dns_frame, 10, &mut report);

    assert_eq!(pipeline.active_flows(), 6);
    assert_eq!(pipeline.free_stage2_slots(), config.stage2_capacity - 6);
    assert_eq!(pipeline.free_reasm_pages(), config.reasm_pages - 6);
    assert_eq!(pipeline.pending_dns_len(), 1);

    // Backwards clock must reap nothing.
    assert_eq!(pipeline.reap_expired_flows(5, 30, 8), 0);
    assert_eq!(pipeline.active_flows(), 6);

    // Bounded max_steps=2 reaps 2, then 2, then 1, leaving only the fresh flow and freeing DNS.
    assert_eq!(pipeline.reap_expired_flows(100, 30, 2), 2);
    assert_eq!(pipeline.active_flows(), 4);
    assert_eq!(pipeline.pending_dns_len(), 0);
    assert_eq!(pipeline.reap_expired_flows(100, 30, 2), 2);
    assert_eq!(pipeline.active_flows(), 2);
    assert_eq!(pipeline.reap_expired_flows(100, 30, 2), 1);
    assert_eq!(pipeline.active_flows(), 1);
    assert_eq!(pipeline.reap_expired_flows(100, 30, 2), 0);

    assert_eq!(pipeline.free_stage2_slots(), config.stage2_capacity - 1);
    assert_eq!(pipeline.free_reasm_pages(), config.reasm_pages - 1);
}

#[test]
fn stage2_independent_timeout_reaps_stalled_tcp_and_fails_closed() {
    let rules = vec![rule(10, "inspect-tls", "tls.has_sni", RuleAction::Allow)];
    let snapshot = PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile");
    let config = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 4,
        reasm_pages: 8,
        stage2_reasm_timeout_sec: 2,
        ..PipelineConfig::default()
    };
    let mut pipeline = InspectionPipeline::new(snapshot, &config);
    let ch = build_tls_client_hello("slow.example.com");
    let split = 20;
    let mut report = thunderwall_engine::PipelineReport::recording();

    let seg1 = build_eth_ipv4_tcp(
        [10, 0, 9, 1].into(),
        [1, 1, 1, 1].into(),
        56_001,
        443,
        1,
        0x10,
        &ch[..split],
    );
    let seg2 = build_eth_ipv4_tcp(
        [10, 0, 9, 1].into(),
        [1, 1, 1, 1].into(),
        56_001,
        443,
        1 + split as u32,
        0x18,
        &ch[split..],
    );
    let o1 = pipeline.inspect_frame(&seg1, 10, &mut report);
    assert_eq!(o1.verdict(), thunderwall_engine::PacketVerdict::Forward);
    assert_eq!(pipeline.active_stage2_slots(), 1);
    assert_eq!(pipeline.free_reasm_pages(), config.reasm_pages - 1);

    // At elapsed == 2 (<= timeout 2), weak-network RTO window keeps the Stage2 slot alive.
    assert_eq!(pipeline.reap_stale_stage2(12, 8), 0);
    assert_eq!(pipeline.active_stage2_slots(), 1);

    // At elapsed == 3 (> timeout 2), Stage2 + Reasm are reclaimed and flow is fail-closed.
    assert_eq!(pipeline.reap_stale_stage2(13, 8), 1);
    assert_eq!(pipeline.active_stage2_slots(), 0);
    assert_eq!(pipeline.free_stage2_slots(), config.stage2_capacity);
    assert_eq!(pipeline.free_reasm_pages(), config.reasm_pages);
    assert_eq!(pipeline.active_flows(), 1);

    // Late segment 2 arriving after timeout must be dropped rather than bypassing TLS inspection.
    report.clear_decisions();
    let o2 = pipeline.inspect_frame(&seg2, 14, &mut report);
    assert_eq!(o2.verdict(), thunderwall_engine::PacketVerdict::Drop);
    assert_eq!(report.decisions(), []);

    // Disabled timeout (0) never reaps even long-stalled Stage2 slots.
    let disabled_cfg = PipelineConfig {
        stage2_reasm_timeout_sec: 0,
        ..config.clone()
    };
    let mut disabled = InspectionPipeline::new(
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile"),
        &disabled_cfg,
    );
    let _ = disabled.inspect_frame(&seg1, 10, &mut report);
    assert_eq!(disabled.reap_stale_stage2(1_000, 8), 0);
    assert_eq!(disabled.active_stage2_slots(), 1);

    // Already-decided flow is unaffected by Stage2 timeout reaping.
    let full = build_eth_ipv4_tcp(
        [10, 0, 9, 2].into(),
        [1, 1, 1, 1].into(),
        56_002,
        443,
        1,
        0x18,
        &ch,
    );
    let o_full = pipeline.inspect_frame(&full, 20, &mut report);
    assert_eq!(o_full.verdict(), thunderwall_engine::PacketVerdict::Forward);
    assert_eq!(pipeline.active_stage2_slots(), 0);
    assert_eq!(pipeline.reap_stale_stage2(100, 8), 0);
}

#[test]
fn reassembly_quota_distinguishes_binary_ip_octets_and_still_limits_one_host() {
    let policy = PolicyCompiler::compile(
        &[
            rule(10, "drop-truncated", "dpi.truncated", RuleAction::Drop),
            rule(20, "inspect-tls", "tls.has_sni", RuleAction::Allow),
        ],
        RuleAction::Allow,
    )
    .unwrap();
    let mut p = InspectionPipeline::new(
        policy,
        &PipelineConfig {
            flow_capacity: 8,
            stage2_capacity: 8,
            reasm_pages: 4,
            max_pages_per_source: Some(1),
            ..PipelineConfig::default()
        },
    );
    let hello = build_tls_client_hello("quota.example.com");
    let partial = |octet, port| {
        build_eth_ipv4_tcp(
            [10, 0, 0, octet].into(),
            [192, 0, 2, 1].into(),
            port,
            443,
            1,
            0x10,
            &hello[..24],
        )
    };
    let report = run_batch(
        &mut p,
        &[
            (1_000_000_000, partial(65, 52_001)),
            (1_000_001_000, partial(97, 52_002)),
            (1_000_002_000, partial(65, 52_003)),
        ],
    );
    assert_eq!(report.reasm_pool_exhausted, 1);
    assert_eq!(report.decisions().len(), 1);
    assert_eq!(report.decisions()[0].action, RuleAction::Drop);
    assert!(report.decisions()[0].flags.dpi_truncated());
    assert_eq!(p.free_reasm_pages(), 2);
}

#[test]
fn cached_decisions_do_not_hold_overload_after_reassembly_drains() {
    use thunderwall_engine::{BackpressureMonitor, PipelineReport};
    let config = PipelineConfig {
        flow_capacity: 8,
        stage2_capacity: 4,
        reasm_pages: 8,
        ..PipelineConfig::default()
    };
    let policy = PolicyCompiler::compile(
        &[rule(10, "inspect", "tls.has_sni", RuleAction::Drop)],
        RuleAction::Allow,
    )
    .unwrap();
    let mut p = InspectionPipeline::new(policy, &config);
    let mut report = PipelineReport::default();
    let hello = build_tls_client_hello("cached.example");
    let frame = |port, payload: &[u8], seq| {
        build_eth_ipv4_tcp(
            [10, 0, 0, 1].into(),
            [192, 0, 2, 1].into(),
            port,
            443,
            seq,
            0x10,
            payload,
        )
    };
    let mut pressure = BackpressureMonitor::new();
    for port in 52_001..=52_008 {
        let _ = p.inspect_frame(&frame(port, &hello, 1), 1, &mut report);
    }
    assert_eq!(p.active_flows(), 8);
    assert_eq!(p.active_stage2_slots(), 0);
    assert!(!pressure.update(&p.inspection_pressure()));
    for port in 53_001..=53_004 {
        let _ = p.inspect_frame(&frame(port, &hello[..24], 1), 2, &mut report);
    }
    assert!(pressure.update(&p.inspection_pressure()));
    for port in 53_001..=53_004 {
        let _ = p.inspect_frame(&frame(port, &hello[24..], 25), 3, &mut report);
    }
    assert_eq!(p.active_flows(), 8);
    assert!(!pressure.update(&p.inspection_pressure()));
    assert_eq!(p.free_reasm_pages(), 8);
}

#[test]
fn page_pressure_triggers_independently_and_releases_on_expiry() {
    use thunderwall_engine::{BackpressureMonitor, PipelineReport};
    let policy = PolicyCompiler::compile(
        &[rule(10, "inspect", "tls.has_sni", RuleAction::Drop)],
        RuleAction::Allow,
    )
    .unwrap();
    let mut p = InspectionPipeline::new(
        policy,
        &PipelineConfig {
            flow_capacity: 8,
            stage2_capacity: 8,
            reasm_pages: 1,
            stage2_reasm_timeout_sec: 2,
            ..PipelineConfig::default()
        },
    );
    let hello = build_tls_client_hello("pending.example");
    let frame = build_eth_ipv4_tcp(
        [10, 0, 0, 1].into(),
        [192, 0, 2, 1].into(),
        52001,
        443,
        1,
        0x10,
        &hello[..24],
    );
    let _ = p.inspect_frame(&frame, 1, &mut PipelineReport::default());
    let mut pressure = BackpressureMonitor::new();
    assert_eq!(p.active_stage2_slots(), 1);
    assert!(pressure.update(&p.inspection_pressure()));
    assert_eq!(p.reap_stale_stage2(4, 8), 1);
    assert!(!pressure.update(&p.inspection_pressure()));
}
