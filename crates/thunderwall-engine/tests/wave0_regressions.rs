//! Wave 0 Slice 3 regression tests:
//! - P0: `NeedMore` pending barrier prevents lower-priority rules from preempting split-TCP DPI
//! - P0: `domain_deny` / `ja4_deny` overrides clear `matched_rule_id` so drops aren't misattributed

use std::sync::Arc;

use thunderwall_common::PortRange;
use thunderwall_engine::{InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport};
use thunderwall_io::parse::{TCP_ACK, TCP_PSH};
use thunderwall_policy::{
    LiveDataSetKind, LiveDataSetStore, PolicyCompiler, RuleAction, RuleMode, RuleSpec,
};

const CLIENT: [u8; 4] = [10, 0, 0, 10];
const SERVER: [u8; 4] = [93, 184, 216, 34];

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

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(1);
    let len_bytes = (body.len() as u32).to_be_bytes();
    hs.extend_from_slice(&len_bytes[1..4]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.push(0x16);
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn rule(priority: u32, id: &str, port: u16, cel_expr: &str, action: RuleAction) -> RuleSpec {
    RuleSpec {
        priority,
        id: id.to_owned(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![6],
        dst_ports: vec![PortRange::single(port)],
        cel_expr: cel_expr.to_owned(),
        action,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

#[test]
fn split_tcp_tls_need_more_blocks_lower_priority_allow_rule() {
    let policy = PolicyCompiler::compile(
        &[
            rule(
                10,
                "drop-sni",
                443,
                r#"tls.sni == "blocked.example""#,
                RuleAction::Drop,
            ),
            rule(20, "allow-443", 443, "", RuleAction::Allow),
        ],
        RuleAction::Allow,
    )
    .expect("compile policy");
    let mut pipeline = InspectionPipeline::new(policy, &PipelineConfig::default());
    let mut report = PipelineReport::default();

    let hello = client_hello_record("blocked.example");
    let (seg1, seg2) = hello.split_at(5);

    let f1 = tcp_frame(CLIENT, SERVER, 51001, 443, 1, 1, TCP_PSH | TCP_ACK, seg1);
    let out1 = pipeline.inspect_frame(&f1, 1, &mut report);
    assert!(
        report.decisions.is_empty(),
        "segment 1 must hold pending TLS ClientHello instead of committing rule #1"
    );
    assert_eq!(report.pending_segments, 1);
    assert!(out1.offload.is_none());

    let f2 = tcp_frame(
        CLIENT,
        SERVER,
        51001,
        443,
        1 + seg1.len() as u32,
        1,
        TCP_PSH | TCP_ACK,
        seg2,
    );
    let out2 = pipeline.inspect_frame(&f2, 1, &mut report);
    assert_eq!(out2.verdict, PacketVerdict::Drop);
    assert_eq!(report.decisions.len(), 1);
    assert_eq!(report.decisions[0].action, RuleAction::Drop);
    assert_eq!(report.decisions[0].matched_rule_id, Some(0));
}

#[test]
fn split_tcp_http_and_ssh_need_more_block_lower_priority_allow_rules() {
    // HTTP split across headers before terminating CRLFCRLF.
    let http_policy = PolicyCompiler::compile(
        &[
            rule(
                10,
                "drop-http-host",
                80,
                r#"http.host == "blocked.example""#,
                RuleAction::Drop,
            ),
            rule(20, "allow-80", 80, "", RuleAction::Allow),
        ],
        RuleAction::Allow,
    )
    .expect("compile http policy");
    let mut http_pipe = InspectionPipeline::new(http_policy, &PipelineConfig::default());
    let mut http_rep = PipelineReport::default();

    let req = b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
    let (h1, h2) = req.split_at(22);
    let hp1 = tcp_frame(CLIENT, SERVER, 51002, 80, 1, 1, TCP_PSH | TCP_ACK, h1);
    let ho1 = http_pipe.inspect_frame(&hp1, 1, &mut http_rep);
    assert!(
        http_rep.decisions.is_empty(),
        "partial HTTP request must hold pending instead of matching allow-80"
    );
    assert_eq!(http_rep.pending_segments, 1);
    assert!(ho1.offload.is_none());

    let hp2 = tcp_frame(
        CLIENT,
        SERVER,
        51002,
        80,
        1 + h1.len() as u32,
        1,
        TCP_PSH | TCP_ACK,
        h2,
    );
    let ho2 = http_pipe.inspect_frame(&hp2, 1, &mut http_rep);
    assert_eq!(ho2.verdict, PacketVerdict::Drop);
    assert_eq!(http_rep.decisions.len(), 1);
    assert_eq!(http_rep.decisions[0].action, RuleAction::Drop);
    assert_eq!(http_rep.decisions[0].matched_rule_id, Some(0));

    // SSH banner split mid-prefix before newline.
    let ssh_policy = PolicyCompiler::compile(
        &[
            rule(10, "drop-ssh", 22, "ssh.present", RuleAction::Drop),
            rule(20, "allow-22", 22, "", RuleAction::Allow),
        ],
        RuleAction::Allow,
    )
    .expect("compile ssh policy");
    let mut ssh_pipe = InspectionPipeline::new(ssh_policy, &PipelineConfig::default());
    let mut ssh_rep = PipelineReport::default();

    let banner = b"SSH-2.0-OpenSSH_9.6\r\n";
    let (s1, s2) = banner.split_at(5);
    let sp1 = tcp_frame(CLIENT, SERVER, 51003, 22, 1, 1, TCP_PSH | TCP_ACK, s1);
    let so1 = ssh_pipe.inspect_frame(&sp1, 1, &mut ssh_rep);
    assert!(
        ssh_rep.decisions.is_empty(),
        "partial SSH banner must hold pending instead of matching allow-22"
    );
    assert_eq!(ssh_rep.pending_segments, 1);
    assert!(so1.offload.is_none());

    let sp2 = tcp_frame(
        CLIENT,
        SERVER,
        51003,
        22,
        1 + s1.len() as u32,
        1,
        TCP_PSH | TCP_ACK,
        s2,
    );
    let so2 = ssh_pipe.inspect_frame(&sp2, 1, &mut ssh_rep);
    assert_eq!(so2.verdict, PacketVerdict::Drop);
    assert_eq!(ssh_rep.decisions.len(), 1);
    assert_eq!(ssh_rep.decisions[0].action, RuleAction::Drop);
    assert_eq!(ssh_rep.decisions[0].matched_rule_id, Some(0));
}

#[test]
fn domain_deny_override_clears_allow_matched_rule_id() {
    let policy = PolicyCompiler::compile(
        &[rule(10, "allow-443", 443, "", RuleAction::Allow)],
        RuleAction::Allow,
    )
    .expect("compile policy");
    let mut pipeline = InspectionPipeline::new(policy, &PipelineConfig::default());

    let mut ds = LiveDataSetStore::new();
    ds.apply_patch(
        "domain_deny",
        LiveDataSetKind::Domain,
        &["blocked.example".to_owned()],
        &[],
        false,
    )
    .expect("seed domain_deny");
    pipeline.replace_datasets(Arc::new(ds));

    let mut report = PipelineReport::default();
    let frame = tcp_frame(
        CLIENT,
        SERVER,
        51004,
        443,
        1,
        1,
        TCP_PSH | TCP_ACK,
        &client_hello_record("blocked.example"),
    );
    let out = pipeline.inspect_frame(&frame, 1, &mut report);
    assert_eq!(out.verdict, PacketVerdict::Drop);
    let offload = out.offload.expect("drop offload");
    assert_eq!(offload.decision.action, RuleAction::Drop);
    assert_eq!(offload.decision.mode, RuleMode::Enforce);
    assert_eq!(
        offload.decision.matched_rule_id, None,
        "dataset override drop must not be misattributed to allow-443"
    );
}
