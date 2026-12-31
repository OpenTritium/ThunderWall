use std::net::Ipv4Addr;
use thunderwall_common::{
    CanonicalFlowKey, DomainHash, Etld1Hash, FactMask, Ja4Hash, MonotonicSec, PortRange, TcpFlags,
};
use thunderwall_policy::{PolicyCompiler, PolicySnapshot, RuleAction, RuleMode, RuleSpec};

use super::super::PacketVerdict;
use super::super::types::DecisionFlags;
use super::super::{InspectionPipeline, PipelineConfig, PipelineReport};
use super::{FlowDecision, FlowFlags, record_flow_decision};

#[test]
fn record_flow_decision_persists_metadata_and_clears_stage2_idx() {
    let key =
        CanonicalFlowKey::from_ipv4([10, 0, 0, 1].into(), [1, 1, 1, 1].into(), 50000, 443, 6, 0).0;
    let mut rule = RuleSpec::new(
        10,
        "drop-sni".into(),
        "tls.sni == 'blocked.example'".into(),
        RuleAction::Drop,
        RuleMode::Enforce,
    );
    rule.ip_protos = vec![6];
    rule.dst_ports = vec![PortRange::single(443)];
    let policy = PolicyCompiler::compile(&[rule], RuleAction::Allow).expect("policy compiles");
    let mut pipeline = InspectionPipeline::new(policy, &PipelineConfig::default());
    let (idx, _) = pipeline
        .store
        .flows
        .insert_or_evict(key, MonotonicSec::new(1));
    let s2 = pipeline
        .store
        .alloc_quic(idx, MonotonicSec::new(1))
        .expect("stage2 slot");

    let decision = FlowDecision {
        flow_key: key,
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        matched_rule_index: Some(0),
        facts_requested: FactMask::TLS,
        flags: DecisionFlags::EMPTY,
        sni_hash: 0x11,
        etld1_hash: 0x22,
        dns_qname_hash: 0,
        dns_etld1_hash: 0,
        ja4_hash: 0x33,
        ja4t_hash: 0x44,
        app_proto_id: 0,
        dns_qtype: 0,
        dns_label_max_len: 0,
        dns_rcode: 0,
        src_is_ep0: true,
        evasion_signals: thunderwall_common::EvasionSignals::EMPTY,
    };
    pipeline.store.release_stage2_slot(s2);
    assert!(
        pipeline
            .store
            .flows
            .get(&key)
            .unwrap()
            .hot
            .stage2_idx
            .is_none()
    );
    record_flow_decision(pipeline.store.flows.get_by_idx_mut(idx).unwrap(), &decision);

    let entry = pipeline
        .store
        .flows
        .get(&key)
        .expect("flow remains in slab");
    assert_eq!(entry.hot.stage2_idx, None);
    let drop_flags = FlowFlags::from_raw(entry.hot.flags);
    assert!(drop_flags.is_decided());
    assert!(drop_flags.is_enforce());
    assert!(drop_flags.is_drop());
    assert!(!drop_flags.is_allow());
    assert_eq!(entry.hot.flags, FlowFlags::fail_closed_drop().raw());
    assert_eq!(entry.hot.matched_rule_index, Some(0));
    assert_eq!(entry.meta.sni_hash, DomainHash::new(0x11));
    assert_eq!(entry.meta.etld1_hash, Etld1Hash::new(0x22));
    assert_eq!(entry.meta.ja4_hash, Ja4Hash::new(0x33));
    assert_eq!(pipeline.free_stage2_slots(), 1_024);

    let allow_decision = FlowDecision {
        action: RuleAction::Allow,
        matched_rule_index: None,
        ..decision
    };
    record_flow_decision(
        pipeline.store.flows.get_by_idx_mut(idx).unwrap(),
        &allow_decision,
    );
    let entry = pipeline
        .store
        .flows
        .get(&key)
        .expect("flow remains in slab");
    let allow_flags = FlowFlags::from_raw(entry.hot.flags);
    assert!(allow_flags.is_decided());
    assert!(allow_flags.is_enforce());
    assert!(allow_flags.is_allow());
    assert!(!allow_flags.is_drop());
    assert_eq!(
        entry.hot.flags,
        FlowFlags::from_decision(&allow_decision).raw()
    );
    assert_eq!(entry.hot.matched_rule_index, None);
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

fn build_ipv4_tcp_frame(
    reverse: bool,
    sp: u16,
    dp: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let client = Ipv4Addr::new(10, 0, 0, 1);
    let server = Ipv4Addr::new(1, 1, 1, 1);
    let (src, dst) = if reverse {
        (server, client)
    } else {
        (client, server)
    };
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
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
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

fn build_ipv4_udp_frame(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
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
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    f.extend_from_slice(&ip);

    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&sp.to_be_bytes());
    udp[2..4].copy_from_slice(&dp.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let csum = internet_checksum(&pseudo);
    udp[6..8].copy_from_slice(&if csum == 0 { 0xffff } else { csum }.to_be_bytes());
    f.extend_from_slice(&udp);
    f
}

fn build_dns_query(txid: u16, name: &str) -> Vec<u8> {
    let mut msg = vec![
        (txid >> 8) as u8,
        txid as u8,
        0x01,
        0x00,
        0x00,
        0x01,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    for label in name.split('.') {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.extend_from_slice(&[0, 0, 1, 0, 1]);
    msg
}

fn build_tls_client_hello_record(sni: &str) -> Vec<u8> {
    let mut sni_body = Vec::new();
    sni_body.extend_from_slice(&((1 + 2 + sni.len()) as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(sni.as_bytes());
    let mut exts = Vec::new();
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_body);
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    let mut ch = Vec::new();
    ch.extend_from_slice(&0x0303u16.to_be_bytes());
    ch.extend_from_slice(&[0x33; 32]);
    ch.push(0);
    ch.extend_from_slice(&2u16.to_be_bytes());
    ch.extend_from_slice(&0x1301u16.to_be_bytes());
    ch.extend_from_slice(&[1, 0]);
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

fn sentinel_decision(action: RuleAction) -> FlowDecision {
    FlowDecision {
        flow_key: CanonicalFlowKey::from_ipv4(
            [192, 0, 2, 1].into(),
            [192, 0, 2, 2].into(),
            1,
            2,
            6,
            0,
        )
        .0,
        action,
        mode: RuleMode::Enforce,
        matched_rule_index: Some(999),
        facts_requested: thunderwall_common::FactMask::EMPTY,
        flags: DecisionFlags::EMPTY,
        sni_hash: 0,
        etld1_hash: 0,
        dns_qname_hash: 0,
        dns_etld1_hash: 0,
        ja4_hash: 0,
        ja4t_hash: 0,
        app_proto_id: 0,
        dns_qtype: 0,
        dns_label_max_len: 0,
        dns_rcode: 0,
        src_is_ep0: true,
        evasion_signals: thunderwall_common::EvasionSignals::EMPTY,
    }
}

fn tcp_and_dns_policy() -> PolicySnapshot {
    PolicyCompiler::compile(
        &[
            RuleSpec {
                priority: 10,
                id: "drop-sni".to_string(),
                src_cidrs: Vec::new(),
                dst_cidrs: Vec::new(),
                ip_protos: vec![6],
                dst_ports: vec![PortRange::single(443)],
                cel_expr: "tls.sni == 'blocked.example'".to_string(),
                action: RuleAction::Drop,
                mode: RuleMode::Enforce,
                max_packets: 16,
                max_bytes: 16_384,
            },
            RuleSpec {
                priority: 20,
                id: "drop-dns".to_string(),
                src_cidrs: Vec::new(),
                dst_cidrs: Vec::new(),
                ip_protos: vec![17],
                dst_ports: vec![PortRange::single(53)],
                cel_expr: "dns.qname == 'bad.example'".to_string(),
                action: RuleAction::Drop,
                mode: RuleMode::Enforce,
                max_packets: 4,
                max_bytes: 4_096,
            },
        ],
        RuleAction::Allow,
    )
    .expect("policy compiles")
}

#[test]
fn outcome_decision_matches_emitted_tcp_and_dns_decisions() {
    let mut pipeline = InspectionPipeline::new(tcp_and_dns_policy(), &PipelineConfig::default());
    let mut report = PipelineReport::recording();

    // Pre-seed report.decisions() with a bogus Drop sentinel; undecided TCP packet must NOT see it.
    report.observe(&super::super::PacketOutcome::Decided(sentinel_decision(
        RuleAction::Drop,
    )));
    let hello_blocked = build_tls_client_hello_record("blocked.example");
    let partial = build_ipv4_tcp_frame(false, 51001, 443, 1, 0, 0x18, &hello_blocked[..16]);
    let partial_out = pipeline.inspect_frame(&partial, 10, &mut report);
    assert_eq!(partial_out.verdict(), PacketVerdict::Forward);
    assert_eq!(partial_out.offload(), None);
    assert_eq!(partial_out.decision(), None);

    // Clearing report.decisions() before completing the ClientHello still returns exact decision + offload.
    report.clear_decisions();
    let rest = build_ipv4_tcp_frame(false, 51001, 443, 17, 0, 0x18, &hello_blocked[16..]);
    let drop_out = pipeline.inspect_frame(&rest, 10, &mut report);
    assert_eq!(drop_out.verdict(), PacketVerdict::Drop);
    let emitted = drop_out
        .decision()
        .expect("enforced drop decision returned");
    assert_eq!(emitted.action, RuleAction::Drop);
    assert_eq!(emitted.matched_rule_index, Some(0));
    assert_eq!(report.decisions(), std::slice::from_ref(emitted));
    assert_eq!(
        drop_out.offload().map(crate::FlowOffload::decision),
        Some(emitted)
    );

    // Untracked UDP/53 DNS drop ignores a stale Allow sentinel and returns its own Drop decision.
    report.clear_decisions();
    report.observe(&super::super::PacketOutcome::Decided(sentinel_decision(
        RuleAction::Allow,
    )));
    let dns_bad = build_ipv4_udp_frame(
        [10, 0, 0, 1].into(),
        [8, 8, 8, 8].into(),
        53000,
        53,
        &build_dns_query(0x1234, "bad.example"),
    );
    let dns_out = pipeline.inspect_frame(&dns_bad, 11, &mut report);
    assert_eq!(dns_out.verdict(), PacketVerdict::Drop);
    assert_eq!(dns_out.offload(), None);
    let dns_dec = dns_out.decision().expect("DNS drop decision returned");
    assert_eq!(dns_dec.action, RuleAction::Drop);
    assert_eq!(dns_dec.matched_rule_index, Some(1));
    assert_eq!(report.decisions().last(), Some(dns_dec));
}

#[test]
fn default_deny_syn_and_stage2_exhaustion_return_committed_decisions_only() {
    let deny_with_allow = PolicyCompiler::compile(
        &[RuleSpec {
            priority: 10,
            id: "allow-443".to_string(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![PortRange::single(443)],
            cel_expr: "true".to_string(),
            action: RuleAction::Allow,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        }],
        RuleAction::Drop,
    )
    .expect("default-deny policy compiles");
    let mut deny_pipe = InspectionPipeline::new(deny_with_allow, &PipelineConfig::default());
    let mut deny_rep = PipelineReport::recording();

    // Speculative SYN that can pass must NOT push to report.decisions().
    let syn_443 = build_ipv4_tcp_frame(false, 52000, 443, 1, 0, TcpFlags::SYN.bits(), b"");
    let syn_pass_out = deny_pipe.inspect_frame(&syn_443, 1, &mut deny_rep);
    assert_eq!(syn_pass_out.verdict(), PacketVerdict::Forward);
    assert_eq!(syn_pass_out.decision(), None);
    assert_eq!(deny_rep.decisions(), []);

    // SYN matching no passing rule emits Drop in both outcome and report.
    let syn_80 = build_ipv4_tcp_frame(false, 52001, 80, 1, 0, TcpFlags::SYN.bits(), b"");
    let syn_drop_out = deny_pipe.inspect_frame(&syn_80, 2, &mut deny_rep);
    assert_eq!(syn_drop_out.verdict(), PacketVerdict::Drop);
    assert_eq!(syn_drop_out.offload(), None);
    let syn_dec = syn_drop_out.decision().expect("default-deny SYN decision");
    assert_eq!(syn_dec.action, RuleAction::Drop);
    assert_eq!(deny_rep.decisions(), std::slice::from_ref(syn_dec));

    // Stage2Slab exhaustion returns fail-closed decision directly.
    let exhaust_policy = PolicyCompiler::compile(
        &[RuleSpec {
            priority: 10,
            id: "drop-trunc".to_string(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![PortRange::single(443)],
            cel_expr: "dpi.truncated".to_string(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        }],
        RuleAction::Allow,
    )
    .expect("truncation policy compiles");
    let exhaust_cfg = PipelineConfig {
        stage2_capacity: 0,
        ..PipelineConfig::default()
    };
    let mut exhaust_pipe = InspectionPipeline::new(exhaust_policy, &exhaust_cfg);
    let mut exhaust_rep = PipelineReport::recording();
    let hello = build_tls_client_hello_record("blocked.example");
    let seg = build_ipv4_tcp_frame(false, 52002, 443, 1, 0, 0x18, &hello[..16]);
    let ex_out = exhaust_pipe.inspect_frame(&seg, 5, &mut exhaust_rep);
    assert_eq!(ex_out.verdict(), PacketVerdict::Drop);
    let ex_dec = ex_out
        .decision()
        .expect("stage2 exhaustion decision returned");
    assert!(ex_dec.flags.dpi_truncated());
    assert_eq!(
        ex_out.offload().map(crate::FlowOffload::decision),
        Some(ex_dec)
    );
    assert_eq!(exhaust_rep.decisions(), std::slice::from_ref(ex_dec));
}

#[test]
fn inspect_parsed_matches_inspect_frame_parity() {
    use thunderwall_io::parse::{ParsedFrame, parse_frame};

    let hello_blocked = build_tls_client_hello_record("blocked.example");
    let hello_ok = build_tls_client_hello_record("ok.example");
    let ack_ok = 1u32.wrapping_add(hello_ok.len() as u32);
    let frames = [
        (
            10,
            build_ipv4_tcp_frame(false, 53001, 443, 1, 0, 0x18, &hello_blocked),
        ),
        (
            11,
            build_ipv4_tcp_frame(false, 53002, 443, 1, 0, 0x18, &hello_ok),
        ),
        (
            12,
            build_ipv4_tcp_frame(true, 443, 53002, 100, ack_ok, TcpFlags::ACK.bits(), b""),
        ),
        (
            13,
            build_ipv4_udp_frame(
                [10, 0, 0, 1].into(),
                [8, 8, 8, 8].into(),
                53003,
                53,
                &build_dns_query(0xabcd, "bad.example"),
            ),
        ),
    ];

    let cfg = PipelineConfig::default();
    let mut pipe_frame = InspectionPipeline::new(tcp_and_dns_policy(), &cfg);
    let mut pipe_parsed = InspectionPipeline::new(tcp_and_dns_policy(), &cfg);
    let mut rep_frame = PipelineReport::recording();
    let mut rep_parsed = PipelineReport::recording();

    for (ts, frame) in &frames {
        let out_frame = pipe_frame.inspect_frame(frame, *ts, &mut rep_frame);
        let ParsedFrame::Ip(parsed) = parse_frame(frame).expect("valid frame") else {
            panic!("expected IP frame");
        };
        let out_parsed = pipe_parsed.inspect_parsed(parsed, *ts, &mut rep_parsed);
        assert_eq!(out_parsed, out_frame);
    }
    assert_eq!(rep_parsed, rep_frame);
}
