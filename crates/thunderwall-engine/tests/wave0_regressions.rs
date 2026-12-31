//! Wave 0 Slice 3 regression tests:
//! - P0: `NeedMore` pending barrier prevents lower-priority rules from preempting split-TCP DPI
//! - P0: `domain_deny` / `ja4_deny` overrides clear `matched_rule_index` so drops aren't misattributed

pub mod support;

use support::tcp_frame;
use thunderwall_common::{PortRange, TcpFlags};
use thunderwall_engine::{
    FlowInvalidation, InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport,
};
use thunderwall_policy::{
    LiveDataSetKind, LiveDataSetStore, PolicyCompiler, RuleAction, RuleMode, RuleSpec,
};

use support::{CLIENT, SERVER};

fn client_hello_record(sni: &str) -> Vec<u8> {
    support::client_hello_record_with_random(sni, 0x42)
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
    let mut report = PipelineReport::recording();

    let hello = client_hello_record("blocked.example");
    let (seg1, seg2) = hello.split_at(5);

    let f1 = tcp_frame(
        CLIENT,
        SERVER,
        51001,
        443,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        seg1,
    );
    let out1 = pipeline.inspect_frame(&f1, 1, &mut report);
    assert!(
        report.decisions().is_empty(),
        "segment 1 must hold pending TLS ClientHello instead of committing rule #1"
    );
    assert_eq!(report.pending_segments, 1);
    assert!(out1.offload().is_none());

    let f2 = tcp_frame(
        CLIENT,
        SERVER,
        51001,
        443,
        1 + seg1.len() as u32,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        seg2,
    );
    let out2 = pipeline.inspect_frame(&f2, 1, &mut report);
    assert_eq!(out2.verdict(), PacketVerdict::Drop);
    assert_eq!(report.decisions().len(), 1);
    assert_eq!(report.decisions()[0].action, RuleAction::Drop);
    assert_eq!(report.decisions()[0].matched_rule_index, Some(0));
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
    let mut http_rep = PipelineReport::recording();

    let req = b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
    let (h1, h2) = req.split_at(22);
    let hp1 = tcp_frame(
        CLIENT,
        SERVER,
        51002,
        80,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        h1,
    );
    let ho1 = http_pipe.inspect_frame(&hp1, 1, &mut http_rep);
    assert!(
        http_rep.decisions().is_empty(),
        "partial HTTP request must hold pending instead of matching allow-80"
    );
    assert_eq!(http_rep.pending_segments, 1);
    assert!(ho1.offload().is_none());

    let hp2 = tcp_frame(
        CLIENT,
        SERVER,
        51002,
        80,
        1 + h1.len() as u32,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        h2,
    );
    let ho2 = http_pipe.inspect_frame(&hp2, 1, &mut http_rep);
    assert_eq!(ho2.verdict(), PacketVerdict::Drop);
    assert_eq!(http_rep.decisions().len(), 1);
    assert_eq!(http_rep.decisions()[0].action, RuleAction::Drop);
    assert_eq!(http_rep.decisions()[0].matched_rule_index, Some(0));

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
    let mut ssh_rep = PipelineReport::recording();

    let banner = b"SSH-2.0-OpenSSH_9.6\r\n";
    let (s1, s2) = banner.split_at(5);
    let sp1 = tcp_frame(
        CLIENT,
        SERVER,
        51003,
        22,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        s1,
    );
    let so1 = ssh_pipe.inspect_frame(&sp1, 1, &mut ssh_rep);
    assert!(
        ssh_rep.decisions().is_empty(),
        "partial SSH banner must hold pending instead of matching allow-22"
    );
    assert_eq!(ssh_rep.pending_segments, 1);
    assert!(so1.offload().is_none());

    let sp2 = tcp_frame(
        CLIENT,
        SERVER,
        51003,
        22,
        1 + s1.len() as u32,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        s2,
    );
    let so2 = ssh_pipe.inspect_frame(&sp2, 1, &mut ssh_rep);
    assert_eq!(so2.verdict(), PacketVerdict::Drop);
    assert_eq!(ssh_rep.decisions().len(), 1);
    assert_eq!(ssh_rep.decisions()[0].action, RuleAction::Drop);
    assert_eq!(ssh_rep.decisions()[0].matched_rule_index, Some(0));
}

#[test]
fn domain_deny_override_clears_allow_matched_rule_index() {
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
    pipeline.install_snapshot(
        pipeline.snapshot().with_datasets(ds),
        FlowInvalidation::PendingAllows,
    );

    let mut report = PipelineReport::default();
    let frame = tcp_frame(
        CLIENT,
        SERVER,
        51004,
        443,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        &client_hello_record("blocked.example"),
    );
    let out = pipeline.inspect_frame(&frame, 1, &mut report);
    assert_eq!(out.verdict(), PacketVerdict::Drop);
    let offload = out.offload().expect("drop offload");
    assert_eq!(offload.decision().action, RuleAction::Drop);
    assert_eq!(offload.decision().mode, RuleMode::Enforce);
    assert_eq!(
        offload.decision().matched_rule_index,
        None,
        "dataset override drop must not be misattributed to allow-443"
    );
}
