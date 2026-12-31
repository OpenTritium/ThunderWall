//! Wave 9 Slice A tests: atomic policy swap on `InspectionPipeline` and invalidation of
//! in-flight pre-ACK `pending_allows` decisions.

pub mod support;

use support::{client_hello_record, tcp_frame};
use thunderwall_common::{CanonicalFlowKey, PortRange, TcpFlags};
use thunderwall_engine::{
    FlowInvalidation, InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport,
};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

use support::{CLIENT, SERVER};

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
fn install_snapshot_invalidates_stale_pending_allows_and_enforces_new_snapshot() {
    let config = PipelineConfig::default();
    let initial_stage2 = config.stage2_capacity;
    let mut pipeline = InspectionPipeline::new(policy_v1(), &config);
    assert_eq!(pipeline.snapshot().policy.rule_count(), 1);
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
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello_allowed,
        ),
        10,
        &mut rep,
    );
    assert_eq!(out1.verdict(), PacketVerdict::Forward);
    assert!(out1.offload().is_none());

    let pre_swap = *pipeline.flow_entry(&flow1_key).expect("flow 1 tracked");
    assert_ne!(pre_swap.hot.flags, 0);
    assert!(!pre_swap.meta.sni_hash.is_zero());

    // Swap in stricter Policy v2 that denies allowed.example.
    let old = pipeline.snapshot().policy.clone();
    assert!(std::ptr::eq(
        old.index(),
        pipeline.snapshot().policy.index()
    ));
    pipeline.install_snapshot(
        pipeline.snapshot().with_policy(policy_v2()),
        FlowInvalidation::PendingAllows,
    );
    assert_eq!(old.rule_count(), 1);
    assert_eq!(pipeline.snapshot().policy.rule_count(), 3);
    assert_eq!(
        pipeline.snapshot().policy.rules()[0].action,
        RuleAction::Allow
    );
    assert_eq!(
        pipeline.snapshot().policy.rules()[1].action,
        RuleAction::Drop
    );

    let post_swap = *pipeline.flow_entry(&flow1_key).expect("flow 1 remains");
    assert!(!pipeline.is_flow_allow_pending(&flow1_key));
    assert_eq!(post_swap.hot.matched_rule_index, None);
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
            TcpFlags::ACK,
            b"",
        ),
        11,
        &mut rep,
    );
    assert_eq!(ack_out.verdict(), PacketVerdict::Forward);
    assert!(
        ack_out.offload().is_none(),
        "stale pre-ACK allow must never offload after install_snapshot"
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
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello_allowed,
        ),
        12,
        &mut rep,
    );
    assert_eq!(reeval_out.verdict(), PacketVerdict::Drop);
    let drop1 = reeval_out
        .offload()
        .expect("flow 1 must offload DROP under v2");
    assert_eq!(drop1.decision().flow_key, flow1_key);
    assert_eq!(drop1.decision().action, RuleAction::Drop);
    assert_eq!(drop1.decision().matched_rule_index, Some(1));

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
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello_blocked,
        ),
        13,
        &mut rep,
    );
    assert_eq!(out2.verdict(), PacketVerdict::Drop);
    let drop2 = out2.offload().expect("flow 2 must offload DROP under v2");
    assert_eq!(drop2.decision().flow_key, flow2_key);
    assert_eq!(drop2.decision().action, RuleAction::Drop);
    assert_eq!(drop2.decision().matched_rule_index, Some(2));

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
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello_ok,
        ),
        14,
        &mut rep,
    );
    assert_eq!(out3.verdict(), PacketVerdict::Forward);
    assert!(out3.offload().is_none());

    let ack3 = pipeline.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            52003,
            200,
            expected_ack_3,
            TcpFlags::ACK,
            b"",
        ),
        15,
        &mut rep,
    );
    assert_eq!(ack3.verdict(), PacketVerdict::Forward);
    let allow3 = ack3
        .offload()
        .expect("flow 3 must offload ALLOW after peer ACK");
    assert_eq!(allow3.decision().flow_key, flow3_key);
    assert_eq!(allow3.decision().action, RuleAction::Allow);
    assert_eq!(allow3.decision().matched_rule_index, Some(0));
    assert_eq!(pipeline.free_stage2_slots(), initial_stage2);
}

#[test]
#[expect(clippy::too_many_lines)]
fn install_snapshot_with_no_pending_allows_preserves_existing_flows() {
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
            TcpFlags::PSH.with(TcpFlags::ACK),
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
            TcpFlags::ACK,
            b"",
        ),
        10,
        &mut rep,
    );
    assert_eq!(
        confirm_a.offload().map(|o| o.decision().action),
        Some(RuleAction::Allow)
    );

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
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello_blocked,
        ),
        10,
        &mut rep,
    );
    assert_eq!(
        out_b.offload().map(|o| o.decision().action),
        Some(RuleAction::Drop)
    );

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
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello_allowed[..split],
        ),
        10,
        &mut rep,
    );
    assert_eq!(out_c1.verdict(), PacketVerdict::Forward);
    assert!(out_c1.offload().is_none());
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
    pipeline.install_snapshot(
        pipeline.snapshot().with_policy(policy_v2()),
        FlowInvalidation::PendingAllows,
    );
    assert_eq!(pipeline.snapshot().policy.rule_count(), 3);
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
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello_allowed[split..],
        ),
        11,
        &mut rep,
    );
    assert_eq!(out_c2.verdict(), PacketVerdict::Drop);
    let drop_c = out_c2.offload().expect("flow C must drop under v2");
    assert_eq!(drop_c.decision().flow_key, partial_flow_key);
    assert_eq!(drop_c.decision().action, RuleAction::Drop);
    assert_eq!(drop_c.decision().matched_rule_index, Some(1));
    assert_eq!(pipeline.free_stage2_slots(), initial_stage2);
}

#[test]
#[expect(clippy::too_many_lines)]
fn install_snapshot_invalidates_multiple_pending_allows() {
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
                    TcpFlags::PSH.with(TcpFlags::ACK),
                    &hello_allowed,
                ),
                10,
                &mut rep,
            )
            .offload()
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
                    TcpFlags::PSH.with(TcpFlags::ACK),
                    &hello_ok
                ),
                10,
                &mut rep,
            )
            .offload()
            .is_none()
    );

    pipeline.install_snapshot(
        pipeline.snapshot().with_policy(policy_v2()),
        FlowInvalidation::PendingAllows,
    );

    // Both stale pending allows are rejected on reverse ACK.
    assert!(
        pipeline
            .inspect_frame(
                &tcp_frame(
                    SERVER,
                    CLIENT,
                    443,
                    54001,
                    100,
                    ack_deny,
                    TcpFlags::ACK,
                    b""
                ),
                11,
                &mut rep,
            )
            .offload()
            .is_none()
    );
    assert!(
        pipeline
            .inspect_frame(
                &tcp_frame(SERVER, CLIENT, 443, 54002, 100, ack_ok, TcpFlags::ACK, b""),
                11,
                &mut rep,
            )
            .offload()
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
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello_allowed,
        ),
        12,
        &mut rep,
    );
    assert_eq!(out_deny.verdict(), PacketVerdict::Drop);
    let off_deny = out_deny.offload().expect("denied flow offloads DROP");
    assert_eq!(off_deny.decision().flow_key, flow_deny_key);
    assert_eq!(off_deny.decision().action, RuleAction::Drop);

    let out_ok = pipeline.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            54002,
            443,
            1,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello_ok,
        ),
        12,
        &mut rep,
    );
    assert_eq!(out_ok.verdict(), PacketVerdict::Forward);
    assert!(out_ok.offload().is_none());
    let off_ok = pipeline
        .inspect_frame(
            &tcp_frame(SERVER, CLIENT, 443, 54002, 100, ack_ok, TcpFlags::ACK, b""),
            12,
            &mut rep,
        )
        .offload()
        .copied()
        .expect("ok flow promotes under v2 after re-evaluation");
    assert_eq!(off_ok.decision().flow_key, flow_ok_key);
    assert_eq!(off_ok.decision().action, RuleAction::Allow);
    assert_eq!(off_ok.decision().matched_rule_index, Some(0));
}

#[test]
fn dataset_refresh_cancels_pending_tcp_and_generation_rollover_clears_confirmed_allow() {
    for confirmed in [false, true] {
        let mut pipeline = InspectionPipeline::new(policy_v1(), &PipelineConfig::default());
        let mut report = PipelineReport::default();
        let hello = client_hello_record("allowed.example");
        let client = tcp_frame(
            CLIENT,
            SERVER,
            54001,
            443,
            1,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello,
        );
        let peer = tcp_frame(
            SERVER,
            CLIENT,
            443,
            54001,
            100,
            1 + hello.len() as u32,
            TcpFlags::ACK,
            b"",
        );
        let first = pipeline.inspect_frame(&client, 10, &mut report);
        assert_eq!(first.verdict(), PacketVerdict::Forward);
        assert!(first.offload().is_none());
        if confirmed {
            let ack = pipeline.inspect_frame(&peer, 11, &mut report);
            assert_eq!(ack.offload().unwrap().decision().action, RuleAction::Allow);
        }
        let old = pipeline.snapshot().clone();
        let mut next = old.clone();
        next.datasets
            .apply_patch(
                "domain_deny",
                thunderwall_policy::LiveDataSetKind::Domain,
                &["allowed.example".to_owned()],
                &[],
                false,
            )
            .unwrap();
        let invalidate = if confirmed {
            FlowInvalidation::AllAllows
        } else {
            FlowInvalidation::PendingAllows
        };
        pipeline.install_snapshot(next, invalidate);
        assert!(!old.datasets.has_entries("domain_deny"));
        assert!(std::ptr::eq(
            old.policy.index(),
            pipeline.snapshot().policy.index()
        ));
        assert!(
            pipeline
                .inspect_frame(&peer, 12, &mut report)
                .offload()
                .is_none()
        );
        let reply = tcp_frame(
            SERVER,
            CLIENT,
            443,
            54001,
            100,
            1 + hello.len() as u32,
            TcpFlags::PSH.with(TcpFlags::ACK),
            b"response",
        );
        assert!(
            pipeline
                .inspect_frame(&reply, 12, &mut report)
                .offload()
                .is_none()
        );
        let retry = pipeline.inspect_frame(&client, 13, &mut report);
        assert_eq!(
            retry.verdict(),
            PacketVerdict::Drop,
            "confirmed={confirmed}"
        );
        assert_eq!(retry.offload().unwrap().decision().action, RuleAction::Drop);
    }
}

#[test]
fn pending_index_handles_multiple_words_eviction_reset_and_repeated_publication() {
    let mut p = InspectionPipeline::new(
        policy_v1(),
        &PipelineConfig {
            flow_capacity: 130,
            ..PipelineConfig::default()
        },
    );
    let mut report = PipelineReport::default();
    let hello = client_hello_record("allowed.example");
    for port in 50000..50140 {
        let client = tcp_frame(
            CLIENT,
            SERVER,
            port,
            443,
            1,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello,
        );
        let _ = p.inspect_frame(&client, 1, &mut report);
    }
    assert_eq!(p.pending_allow_count(), 130);
    assert_eq!(report.flow_evictions, 10);
    for port in [50063, 50064, 50127, 50128] {
        let key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, port, 443, 6, 0).0;
        assert!(p.reset_flow(&key));
        assert!(!p.reset_flow(&key));
    }
    assert_eq!(p.pending_allow_count(), 126);
    let peer = tcp_frame(
        SERVER,
        CLIENT,
        443,
        50129,
        100,
        1 + hello.len() as u32,
        TcpFlags::ACK,
        b"",
    );
    assert_eq!(
        p.inspect_frame(&peer, 2, &mut report)
            .offload()
            .unwrap()
            .decision()
            .action,
        RuleAction::Allow
    );
    assert_eq!(p.pending_allow_count(), 125);
    for policy in [policy_v2(), policy_v1()] {
        p.install_snapshot(
            p.snapshot().with_policy(policy),
            FlowInvalidation::PendingAllows,
        );
        assert_eq!(p.pending_allow_count(), 0);
        for port in 50000..50140 {
            let key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, port, 443, 6, 0).0;
            assert!(!p.is_flow_allow_pending(&key));
        }
    }
}

#[test]
fn aborted_grants_require_a_new_client_decision_and_a_new_confirmation() {
    for confirmed in [false, true] {
        let mut pipeline = InspectionPipeline::new(policy_v1(), &PipelineConfig::default());
        let mut report = PipelineReport::default();
        let hello = client_hello_record("allowed.example");
        let client = tcp_frame(
            CLIENT,
            SERVER,
            54001,
            443,
            1,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello,
        );
        let peer = tcp_frame(
            SERVER,
            CLIENT,
            443,
            54001,
            100,
            1 + hello.len() as u32,
            TcpFlags::ACK,
            b"",
        );
        let first = pipeline.inspect_frame(&client, 10, &mut report);
        assert_eq!(pipeline.pending_allow_count(), 1);
        let aborted = if confirmed {
            let ack = pipeline.inspect_frame(&peer, 11, &mut report);
            assert_eq!(ack.offload().unwrap().decision().action, RuleAction::Allow);
            ack
        } else {
            first
        };
        pipeline.abort_delivery(&aborted);
        assert_eq!(pipeline.pending_allow_count(), 0);
        assert!(
            pipeline
                .inspect_frame(&peer, 12, &mut report)
                .offload()
                .is_none()
        );
        let retry = pipeline.inspect_frame(&client, 13, &mut report);
        assert_eq!(retry.decision().unwrap().action, RuleAction::Allow);
        assert_eq!(pipeline.pending_allow_count(), 1);
        assert_eq!(
            pipeline
                .inspect_frame(&peer, 14, &mut report)
                .offload()
                .unwrap()
                .decision()
                .action,
            RuleAction::Allow
        );
    }
}

#[test]
fn delivery_is_bound_to_the_exact_pipeline_flow_instance_and_snapshot() {
    use std::num::NonZeroUsize;
    let mut pipe = InspectionPipeline::new(policy_v1(), &PipelineConfig::default());
    let mut other = InspectionPipeline::new(policy_v1(), &PipelineConfig::default());
    let mut report = PipelineReport::default();
    let hello = client_hello_record("allowed.example");
    let client = tcp_frame(
        CLIENT,
        SERVER,
        54001,
        443,
        1,
        0,
        TcpFlags::PSH.with(TcpFlags::ACK),
        &hello,
    );
    let peer = tcp_frame(
        SERVER,
        CLIENT,
        443,
        54001,
        100,
        1 + hello.len() as u32,
        TcpFlags::ACK,
        b"",
    );
    let mut submit = |pipeline: &mut InspectionPipeline| {
        pipeline.inspect_frame(&client, 10, &mut report);
        let off = pipeline
            .inspect_frame(&peer, 11, &mut report)
            .offload()
            .copied()
            .unwrap();
        let receipts = pipeline
            .defer_delivery(&off, NonZeroUsize::new(3).unwrap())
            .unwrap()
            .collect::<Vec<_>>();
        assert!(pipeline.defer_delivery(&off, NonZeroUsize::MIN).is_none());
        assert_eq!(pipeline.pending_allow_count(), 1);
        (off, receipts)
    };
    let (_, mut foreign) = submit(&mut other);
    let (off, mut stale) = submit(&mut pipe);
    assert!(pipe.complete_delivery(foreign.remove(0)).is_none());
    assert!(pipe.complete_delivery(stale.remove(0)).is_none());
    assert!(pipe.complete_delivery(stale.remove(0)).is_none());
    pipe.install_snapshot(pipe.snapshot().clone(), FlowInvalidation::PendingAllows);
    assert_eq!(pipe.pending_allow_count(), 0);
    assert!(
        pipe.inspect_frame(&peer, 12, &mut PipelineReport::default())
            .offload()
            .is_none()
    );
    let (_, mut reset) = submit(&mut pipe);
    assert!(pipe.reset_flow(&off.decision().flow_key));
    assert_eq!(pipe.pending_allow_count(), 0);
    let (fresh, mut current) = submit(&mut pipe);
    for obsolete in stale.drain(..).chain(reset.drain(..)) {
        assert!(pipe.complete_delivery(obsolete).is_none());
    }
    assert!(pipe.complete_delivery(current.remove(1)).is_none());
    assert!(pipe.complete_delivery(current.remove(0)).is_none());
    assert_eq!(pipe.complete_delivery(current.remove(0)), Some(fresh));
    assert_eq!(pipe.pending_allow_count(), 0);
}

#[test]
fn selective_revocation_uses_saved_facts_and_preserves_unrelated_flows() {
    use thunderwall_policy::LiveDataSetKind;

    for set_id in [None, Some("revoked"), Some("domain_deny")] {
        let mut pipeline = InspectionPipeline::new(policy_v1(), &PipelineConfig::default());
        let mut report = PipelineReport::recording();
        let mut probes = Vec::new();
        for (sport, name) in [(52001, "allowed.example"), (52002, "ok.example")] {
            let hello = client_hello_record(name);
            let client = tcp_frame(
                CLIENT,
                SERVER,
                sport,
                443,
                1,
                0,
                TcpFlags::PSH.with(TcpFlags::ACK),
                &hello,
            );
            let peer = tcp_frame(
                SERVER,
                CLIENT,
                443,
                sport,
                100,
                1 + hello.len() as u32,
                TcpFlags::ACK,
                b"",
            );
            let first = pipeline.inspect_frame(&client, 1, &mut report);
            let decision = first.decision().unwrap();
            let confirmed = pipeline.inspect_frame(&peer, 2, &mut report);
            assert!(confirmed.offload().is_some());
            let entry = pipeline.flow_entry(&decision.flow_key).unwrap();
            assert_eq!(entry.hot.app_proto_id, decision.app_proto_id);
            probes.push((peer, decision.flow_key));
        }
        let mut next = pipeline.snapshot().with_policy(policy_v2());
        if set_id == Some("domain_deny") {
            // No CEL references. A reserved deny still overrides the original allow.
            next.policy = PolicyCompiler::compile(&[], RuleAction::Allow).unwrap();
            next.datasets
                .apply_patch(
                    "domain_deny",
                    LiveDataSetKind::Domain,
                    &["allowed.example".into()],
                    &[],
                    true,
                )
                .unwrap();
        } else if set_id == Some("revoked") {
            next.policy = PolicyCompiler::compile(
                &[
                    tls_rule(5, "exception", "tls.sni == 'ok.example'", RuleAction::Allow),
                    tls_rule(10, "deny", "tls.sni.inDataSet('revoked')", RuleAction::Drop),
                ],
                RuleAction::Allow,
            )
            .unwrap();
            next.datasets
                .apply_patch(
                    "revoked",
                    LiveDataSetKind::Domain,
                    &["allowed.example".into(), "ok.example".into()],
                    &[],
                    true,
                )
                .unwrap();
        }
        pipeline.install_snapshot(next, FlowInvalidation::MatchingAllows);
        let before = report.decisions().len();
        let blocked = pipeline.inspect_frame(&probes[0].0, 3, &mut report);
        assert_eq!(blocked.verdict(), PacketVerdict::Drop);
        assert!(blocked.offload().is_none());
        assert_eq!(
            pipeline
                .flow_entry(&probes[0].1)
                .unwrap()
                .hot
                .matched_rule_index,
            (set_id != Some("domain_deny")).then_some(1)
        );
        let untouched = pipeline.inspect_frame(&probes[1].0, 3, &mut report);
        assert_eq!(untouched.verdict(), PacketVerdict::Forward);
        assert!(untouched.offload().is_none());
        assert_eq!(report.decisions().len(), before);
    }
}

#[test]
fn live_reports_keep_counters_and_replay_records_each_decision_once() {
    let hello = client_hello_record("allowed.example");
    let client = tcp_frame(
        CLIENT,
        SERVER,
        54002,
        443,
        1,
        0,
        TcpFlags::PSH.with(TcpFlags::ACK),
        &hello,
    );
    let peer = tcp_frame(
        SERVER,
        CLIENT,
        443,
        54002,
        100,
        1 + hello.len() as u32,
        TcpFlags::ACK,
        b"",
    );
    for (mut report, recording) in [
        (PipelineReport::default(), false),
        (PipelineReport::recording(), true),
    ] {
        let mut pipe = InspectionPipeline::new(policy_v1(), &PipelineConfig::default());
        let first = pipe.inspect_frame(&client, 1, &mut report);
        let decision = first.decision().unwrap();
        assert!(
            pipe.inspect_frame(&peer, 2, &mut report)
                .offload()
                .is_some()
        );
        assert!(
            pipe.inspect_frame(&peer, 3, &mut report)
                .decision()
                .is_none()
        );
        assert_eq!(report.total_packets, 3);
        if recording {
            assert_eq!(report.decisions(), std::slice::from_ref(decision));
        } else {
            assert_eq!(report.decisions(), []);
        }
        report.clear_decisions();
        assert_eq!(report.decisions(), []);
        assert_eq!(report.total_packets, 3);
    }
}
