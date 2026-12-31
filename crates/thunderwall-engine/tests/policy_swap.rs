//! Wave 9 Slice A tests: atomic policy swap on `InspectionPipeline` and invalidation of
//! in-flight pre-ACK `pending_allows` decisions.

use thunderwall_common::{CanonicalFlowKey, PortRange};
use thunderwall_engine::{InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport};
use thunderwall_io::parse::{TCP_ACK, TCP_PSH};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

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

fn tls_rule(priority: u32, id: &str, cel: &str, action: RuleAction) -> RuleSpec {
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

fn policy_v1() -> thunderwall_policy::PolicySnapshot {
    PolicyCompiler::compile(
        &[tls_rule(
            10,
            "deny-blocked-v1",
            "tls.sni == 'blocked.example'",
            RuleAction::Drop,
        )],
        RuleAction::Allow,
    )
    .expect("policy v1 compiles")
}

fn policy_v2() -> thunderwall_policy::PolicySnapshot {
    PolicyCompiler::compile(
        &[
            tls_rule(
                5,
                "allow-ok-v2",
                "tls.sni == 'ok.example'",
                RuleAction::Allow,
            ),
            tls_rule(
                10,
                "deny-allowed-v2",
                "tls.sni == 'allowed.example'",
                RuleAction::Drop,
            ),
            tls_rule(
                20,
                "deny-blocked-v2",
                "tls.sni == 'blocked.example'",
                RuleAction::Drop,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("policy v2 compiles")
}

#[test]
#[expect(clippy::too_many_lines)]
fn replace_policy_invalidates_stale_pending_allows_and_enforces_new_snapshot() {
    let config = PipelineConfig::default();
    let initial_stage2 = config.stage2_capacity;
    let mut pipeline = InspectionPipeline::new(policy_v1(), &config);
    assert_eq!(pipeline.policy().rule_count(), 1);
    let mut rep = PipelineReport::default();

    // Flow 1 sends an allowed TLS ClientHello under v1 and parks in pending_allows.
    let flow1_key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 52001, 443, 6, 0).0;
    let hello_allowed = client_hello_record("allowed.example");
    let expected_ack_1 = 1u32.wrapping_add(hello_allowed.len() as u32);
    let out1 = pipeline.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52001,
            443,
            1,
            0,
            TCP_PSH | TCP_ACK,
            &hello_allowed,
        ),
        10,
        &mut rep,
    );
    assert_eq!(out1.verdict, PacketVerdict::Forward);
    assert!(out1.offload.is_none());

    let pre_swap = *pipeline.flow_entry(&flow1_key).expect("flow 1 tracked");
    assert_ne!(pre_swap.hot.flags, 0);
    assert!(!pre_swap.meta.sni_hash.is_zero());

    // Swap in stricter Policy v2 that denies allowed.example.
    let old = pipeline.replace_policy(policy_v2());
    assert_eq!(old.rule_count(), 1);
    assert_eq!(pipeline.policy().rule_count(), 3);
    assert_eq!(pipeline.policy().rules()[0].action, RuleAction::Allow);
    assert_eq!(pipeline.policy().rules()[1].action, RuleAction::Drop);

    let post_swap = *pipeline.flow_entry(&flow1_key).expect("flow 1 remains");
    assert_eq!(post_swap.hot.flags, 0);
    assert_eq!(post_swap.hot.matched_rule_id, 0);
    assert!(post_swap.meta.sni_hash.is_zero());
    assert!(post_swap.meta.etld1_hash.is_zero());
    assert!(post_swap.meta.ja4_hash.is_zero());
    assert_eq!(pipeline.free_stage2_slots(), initial_stage2);

    // Peer reverse empty ACK on Flow 1 must NOT promote the stale v1 ALLOW to FlowOffload::Allow.
    let ack_out = pipeline.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            52001,
            100,
            expected_ack_1,
            TCP_ACK,
            b"",
        ),
        11,
        &mut rep,
    );
    assert_eq!(ack_out.verdict, PacketVerdict::Forward);
    assert!(
        ack_out.offload.is_none(),
        "stale pre-ACK allow must never offload after replace_policy"
    );

    // Subsequent forward packet on Flow 1 is re-evaluated against v2 and dropped immediately.
    let reeval_out = pipeline.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52001,
            443,
            1,
            0,
            TCP_PSH | TCP_ACK,
            &hello_allowed,
        ),
        12,
        &mut rep,
    );
    assert_eq!(reeval_out.verdict, PacketVerdict::Drop);
    let drop1 = reeval_out
        .offload
        .expect("flow 1 must offload DROP under v2");
    assert_eq!(drop1.flow_key, flow1_key);
    assert_eq!(drop1.action, RuleAction::Drop);
    assert_eq!(drop1.decision.matched_rule_id, Some(1));

    // Flow 2 (new flow matching blocked.example) is dropped immediately under v2.
    let flow2_key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 52002, 443, 6, 0).0;
    let hello_blocked = client_hello_record("blocked.example");
    let out2 = pipeline.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52002,
            443,
            1,
            0,
            TCP_PSH | TCP_ACK,
            &hello_blocked,
        ),
        13,
        &mut rep,
    );
    assert_eq!(out2.verdict, PacketVerdict::Drop);
    let drop2 = out2.offload.expect("flow 2 must offload DROP under v2");
    assert_eq!(drop2.flow_key, flow2_key);
    assert_eq!(drop2.action, RuleAction::Drop);
    assert_eq!(drop2.decision.matched_rule_id, Some(2));

    // Flow 3 (new flow matching v2's explicit allow-ok-v2 rule) still forwards and promotes on ACK.
    let flow3_key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 52003, 443, 6, 0).0;
    let hello_ok = client_hello_record("ok.example");
    let expected_ack_3 = 1u32.wrapping_add(hello_ok.len() as u32);
    let out3 = pipeline.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52003,
            443,
            1,
            0,
            TCP_PSH | TCP_ACK,
            &hello_ok,
        ),
        14,
        &mut rep,
    );
    assert_eq!(out3.verdict, PacketVerdict::Forward);
    assert!(out3.offload.is_none());

    let ack3 = pipeline.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            52003,
            200,
            expected_ack_3,
            TCP_ACK,
            b"",
        ),
        15,
        &mut rep,
    );
    assert_eq!(ack3.verdict, PacketVerdict::Forward);
    let allow3 = ack3
        .offload
        .expect("flow 3 must offload ALLOW after peer ACK");
    assert_eq!(allow3.flow_key, flow3_key);
    assert_eq!(allow3.action, RuleAction::Allow);
    assert_eq!(allow3.decision.matched_rule_id, Some(0));
    assert_eq!(pipeline.free_stage2_slots(), initial_stage2);
}

#[test]
#[expect(clippy::too_many_lines)]
fn replace_policy_with_no_pending_allows_preserves_existing_flows() {
    let config = PipelineConfig::default();
    let initial_stage2 = config.stage2_capacity;
    let mut pipeline = InspectionPipeline::new(policy_v1(), &config);
    let mut rep = PipelineReport::default();

    // Flow A: confirmed ALLOW flow (not in pending_allows).
    let allow_flow_key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 53001, 443, 6, 0).0;
    let hello_allowed = client_hello_record("allowed.example");
    let expected_ack_a = 1u32.wrapping_add(hello_allowed.len() as u32);
    let _ = pipeline.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            53001,
            443,
            1,
            0,
            TCP_PSH | TCP_ACK,
            &hello_allowed,
        ),
        10,
        &mut rep,
    );
    let confirm_a = pipeline.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            53001,
            100,
            expected_ack_a,
            TCP_ACK,
            b"",
        ),
        10,
        &mut rep,
    );
    assert_eq!(confirm_a.offload.map(|o| o.action), Some(RuleAction::Allow));

    // Flow B: decided DROP flow.
    let drop_flow_key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 53002, 443, 6, 0).0;
    let hello_blocked = client_hello_record("blocked.example");
    let out_b = pipeline.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            53002,
            443,
            1,
            0,
            TCP_PSH | TCP_ACK,
            &hello_blocked,
        ),
        10,
        &mut rep,
    );
    assert_eq!(out_b.offload.map(|o| o.action), Some(RuleAction::Drop));

    // Flow C: undecided partial ClientHello holding one Stage2Slab slot.
    let partial_flow_key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 53003, 443, 6, 0).0;
    let split = hello_allowed.len() / 2;
    let out_c1 = pipeline.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            53003,
            443,
            1,
            0,
            TCP_PSH | TCP_ACK,
            &hello_allowed[..split],
        ),
        10,
        &mut rep,
    );
    assert_eq!(out_c1.verdict, PacketVerdict::Forward);
    assert!(out_c1.offload.is_none());
    assert_eq!(pipeline.free_stage2_slots(), initial_stage2 - 1);

    let allow_before = *pipeline
        .flow_entry(&allow_flow_key)
        .expect("flow A present");
    let drop_before = *pipeline.flow_entry(&drop_flow_key).expect("flow B present");
    let partial_before = *pipeline
        .flow_entry(&partial_flow_key)
        .expect("flow C present");
    let active_before = pipeline.active_flows();

    // Swapping policy with empty pending_allows leaves all existing flow entries untouched.
    let _old = pipeline.replace_policy(policy_v2());
    assert_eq!(pipeline.policy().rule_count(), 3);
    assert_eq!(pipeline.active_flows(), active_before);
    assert_eq!(pipeline.free_stage2_slots(), initial_stage2 - 1);
    assert_eq!(pipeline.flow_entry(&allow_flow_key), Some(&allow_before));
    assert_eq!(pipeline.flow_entry(&drop_flow_key), Some(&drop_before));
    assert_eq!(
        pipeline.flow_entry(&partial_flow_key),
        Some(&partial_before)
    );

    // Completing Flow C evaluates the reassembled ClientHello against Policy v2 and drops it.
    let out_c2 = pipeline.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            53003,
            443,
            1u32.wrapping_add(split as u32),
            0,
            TCP_PSH | TCP_ACK,
            &hello_allowed[split..],
        ),
        11,
        &mut rep,
    );
    assert_eq!(out_c2.verdict, PacketVerdict::Drop);
    let drop_c = out_c2.offload.expect("flow C must drop under v2");
    assert_eq!(drop_c.flow_key, partial_flow_key);
    assert_eq!(drop_c.action, RuleAction::Drop);
    assert_eq!(drop_c.decision.matched_rule_id, Some(1));
    assert_eq!(pipeline.free_stage2_slots(), initial_stage2);
}

#[test]
#[expect(clippy::too_many_lines)]
fn replace_policy_invalidates_multiple_pending_allows() {
    let mut pipeline = InspectionPipeline::new(policy_v1(), &PipelineConfig::default());
    let mut rep = PipelineReport::default();

    let flow_deny_key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 54001, 443, 6, 0).0;
    let flow_ok_key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 54002, 443, 6, 0).0;
    let hello_allowed = client_hello_record("allowed.example");
    let hello_ok = client_hello_record("ok.example");
    let ack_deny = 1u32.wrapping_add(hello_allowed.len() as u32);
    let ack_ok = 1u32.wrapping_add(hello_ok.len() as u32);

    assert!(
        pipeline
            .inspect_frame(
                &tcp_frame(
                    CLIENT,
                    SERVER,
                    54001,
                    443,
                    1,
                    0,
                    TCP_PSH | TCP_ACK,
                    &hello_allowed,
                ),
                10,
                &mut rep,
            )
            .offload
            .is_none()
    );
    assert!(
        pipeline
            .inspect_frame(
                &tcp_frame(
                    CLIENT,
                    SERVER,
                    54002,
                    443,
                    1,
                    0,
                    TCP_PSH | TCP_ACK,
                    &hello_ok
                ),
                10,
                &mut rep,
            )
            .offload
            .is_none()
    );

    let _old = pipeline.replace_policy(policy_v2());

    // Both stale pending allows are rejected on reverse ACK.
    assert!(
        pipeline
            .inspect_frame(
                &tcp_frame(SERVER, CLIENT, 443, 54001, 100, ack_deny, TCP_ACK, b""),
                11,
                &mut rep,
            )
            .offload
            .is_none()
    );
    assert!(
        pipeline
            .inspect_frame(
                &tcp_frame(SERVER, CLIENT, 443, 54002, 100, ack_ok, TCP_ACK, b""),
                11,
                &mut rep,
            )
            .offload
            .is_none()
    );

    // Re-sending ClientHello on both flows evaluates under v2 (deny rule 1 vs allow rule 0).
    let out_deny = pipeline.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            54001,
            443,
            1,
            0,
            TCP_PSH | TCP_ACK,
            &hello_allowed,
        ),
        12,
        &mut rep,
    );
    assert_eq!(out_deny.verdict, PacketVerdict::Drop);
    let off_deny = out_deny.offload.expect("denied flow offloads DROP");
    assert_eq!(off_deny.flow_key, flow_deny_key);
    assert_eq!(off_deny.action, RuleAction::Drop);

    let out_ok = pipeline.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            54002,
            443,
            1,
            0,
            TCP_PSH | TCP_ACK,
            &hello_ok,
        ),
        12,
        &mut rep,
    );
    assert_eq!(out_ok.verdict, PacketVerdict::Forward);
    assert!(out_ok.offload.is_none());
    let off_ok = pipeline
        .inspect_frame(
            &tcp_frame(SERVER, CLIENT, 443, 54002, 100, ack_ok, TCP_ACK, b""),
            12,
            &mut rep,
        )
        .offload
        .expect("ok flow promotes under v2 after re-evaluation");
    assert_eq!(off_ok.flow_key, flow_ok_key);
    assert_eq!(off_ok.action, RuleAction::Allow);
    assert_eq!(off_ok.decision.matched_rule_id, Some(0));
}
