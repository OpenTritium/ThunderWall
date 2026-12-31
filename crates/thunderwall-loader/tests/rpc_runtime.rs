#![cfg(feature = "rpc")]

use std::io;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use buffa::EnumValue;
use thunderwall_api::{
    Action as ApiAction, CloseReason, FlowEventBatch as ApiFlowEventBatch, FlowEventKind,
    FlowEventRecord, OverrideOp, OverrideTarget, OverrideTtl, TelemetryFlowKey, TelemetryHub,
    ValidatedOverride,
};
use thunderwall_common::{CanonicalFlowKey, IpCidr};
use thunderwall_policy::{LiveDataSetKind, PolicyCompiler, RuleAction};
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use thunderwall_rpc::reverse::{ControllerEndpoint, ReverseAgentId};
use thunderwall_rpc::{
    Action as RpcAction, ApplyHookResult, BindMode, ControlPlaneHook, DataSetDelta, DataSetEntry,
    DataSetKind, DataSetPatchPayload, EngineState, HookError, HookErrorCode, PatchHookResult,
};

use thunderwall_api::{PatchMode, Stage0Patch};
use thunderwall_loader::rpc_runtime::{
    ChannelControlHook, ControlCmd, DEFAULT_CMD_QUEUE_CAPACITY, RpcRuntimeConfig,
    convert_event_batch, spawn_rpc_runtime,
};

fn make_hook(timeout: Duration) -> (ChannelControlHook, mpsc::Receiver<ControlCmd>) {
    let (tx, rx) = mpsc::sync_channel(DEFAULT_CMD_QUEUE_CAPACITY);
    (ChannelControlHook::new(tx, timeout), rx)
}

fn ttl(sec: u32) -> OverrideTtl {
    OverrideTtl::new(sec).expect("non-zero ttl")
}

fn validated_override(target: OverrideTarget, op: OverrideOp, priority: u32) -> ValidatedOverride {
    ValidatedOverride {
        target,
        op,
        priority,
        reason: String::new(),
        source_id: String::new(),
    }
}

type RecordedOverride = (u64, OverrideTarget, OverrideOp, u32, u32);
type RecordedPatch = (DataSetPatchPayload, bool);

fn spawn_override_consumer(
    rx: mpsc::Receiver<ControlCmd>,
) -> std::thread::JoinHandle<Vec<RecordedOverride>> {
    std::thread::spawn(move || {
        let mut cmds = Vec::new();
        while let Ok(cmd) = rx.recv() {
            let ControlCmd::UpsertOverride {
                override_id,
                target,
                op,
                rule_id,
                priority,
                reply,
            } = cmd
            else {
                panic!("unexpected cmd: {cmd:?}");
            };
            let _ = reply.send(Ok(()));
            cmds.push((override_id, target, op, rule_id, priority));
        }
        cmds
    })
}

fn spawn_dataset_consumer(
    rx: mpsc::Receiver<ControlCmd>,
) -> std::thread::JoinHandle<Vec<RecordedPatch>> {
    std::thread::spawn(move || {
        let mut cmds = Vec::new();
        while let Ok(cmd) = rx.recv() {
            let ControlCmd::PatchDataSet {
                revision,
                patch,
                reply,
            } = cmd
            else {
                panic!("unexpected cmd: {cmd:?}");
            };
            assert_eq!(revision, cmds.len() as u64 + 1);
            let counts = PatchHookResult {
                applied_upserts: 1,
                applied_deletes: u32::from(cmds.is_empty()),
                ..PatchHookResult::default()
            };
            let _ = reply.send(Ok(counts));
            cmds.push((patch.payload, patch.mode == PatchMode::Replace));
        }
        cmds
    })
}

#[test]
fn override_forwarding_preserves_all_targets_ops_and_clamps_rule_id() {
    let (hook, rx) = make_hook(Duration::from_millis(200));
    let worker = spawn_override_consumer(rx);
    let v6_hi: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
    let v6_lo: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let big_id = u64::from(u32::MAX) + 50;
    let exp_v4 = CanonicalFlowKey::from_ipv4([10, 0, 0, 1], [198, 51, 100, 20], 54321, 443, 6, 7).0;
    let exp_v6 =
        CanonicalFlowKey::from_endpoints(v6_lo.octets(), v6_hi.octets(), 50000, 8443, 17, 6, 9).0;

    let cases = [
        (
            10,
            OverrideTarget::parse_ip("198.51.100.7").unwrap(),
            OverrideOp::Allow { ttl: ttl(30) },
            10,
            1,
        ),
        (
            11,
            OverrideTarget::parse_ip("2001:db8::42").unwrap(),
            OverrideOp::Drop {
                ttl: ttl(60),
                send_rst: true,
            },
            11,
            2,
        ),
        (
            12,
            OverrideTarget::parse_cidr("192.0.2.199/24").unwrap(),
            OverrideOp::Drop {
                ttl: ttl(90),
                send_rst: false,
            },
            12,
            3,
        ),
        (
            13,
            OverrideTarget::parse_cidr("2001:db8:abcd::ffff/48").unwrap(),
            OverrideOp::Allow { ttl: ttl(120) },
            13,
            4,
        ),
        (
            14,
            OverrideTarget::Flow(exp_v4),
            OverrideOp::Drop {
                ttl: ttl(45),
                send_rst: true,
            },
            14,
            5,
        ),
        (15, OverrideTarget::Flow(exp_v6), OverrideOp::Revoke, 15, 6),
        (
            big_id,
            OverrideTarget::parse_ip("10.1.2.3").unwrap(),
            OverrideOp::Drop {
                ttl: ttl(15),
                send_rst: false,
            },
            u32::MAX,
            7,
        ),
    ];
    let expected: Vec<_> = cases
        .iter()
        .map(|(id, target, op, rule_id, priority)| (*id, *target, *op, *rule_id, *priority))
        .collect();
    for (id, target, op, _, priority) in &cases {
        hook.on_upsert_override(*id, &validated_override(*target, *op, *priority))
            .expect("valid override");
    }
    drop(hook);
    assert_eq!(worker.join().unwrap(), expected);
}

#[test]
fn on_upsert_override_returns_unavailable_when_channel_closed() {
    let (hook, rx) = make_hook(Duration::from_millis(50));
    drop(rx);
    let err = hook
        .on_upsert_override(
            99,
            &validated_override(
                OverrideTarget::parse_ip("10.0.0.1").unwrap(),
                OverrideOp::Drop {
                    ttl: ttl(30),
                    send_rst: false,
                },
                1,
            ),
        )
        .expect_err("closed channel must fail");
    assert_eq!(
        err,
        HookError::new(
            HookErrorCode::Unavailable,
            "data plane control channel closed"
        )
    );
}

#[test]
#[expect(clippy::too_many_lines)]
fn dataset_patch_conversions_accept_supported_targets() {
    let (hook, rx) = make_hook(Duration::from_millis(200));
    let worker = spawn_dataset_consumer(rx);

    let entry = |key: &str, tag_bits: u64| DataSetEntry {
        key: key.to_owned(),
        tag_bits,
        ..DataSetEntry::default()
    };
    let delta = |set_id: &str, kind: DataSetKind, upserts, deletes: Vec<&str>| DataSetDelta {
        set_id: set_id.to_owned(),
        kind: EnumValue::Known(kind),
        upserts,
        deletes: deletes.into_iter().map(str::to_owned).collect(),
        ..DataSetDelta::default()
    };

    let p1 = delta(
        "ip_tag_v4",
        DataSetKind::DATA_SET_KIND_ENTITY_TAG,
        vec![entry("198.51.100.1", 0x05)],
        vec!["198.51.100.2"],
    );
    let p2 = delta(
        "stage0_deny",
        DataSetKind::DATA_SET_KIND_CIDR,
        vec![entry("203.0.113.0/24", 0)],
        vec![],
    );
    let p3 = delta(
        "stage0_bypass",
        DataSetKind::DATA_SET_KIND_CIDR,
        vec![entry("10.20.0.0/16", u64::from(u32::MAX))],
        vec![],
    );
    let mut p4 = delta(
        "ip_tag_v4",
        DataSetKind::DATA_SET_KIND_ENTITY_TAG,
        vec![entry("198.51.100.9", 0x09)],
        vec![],
    );
    p4.replace_all = true;
    let p5 = delta(
        "domain_deny",
        DataSetKind::DATA_SET_KIND_DOMAIN,
        vec![entry("evil.example", 0)],
        vec![],
    );
    let p6 = delta(
        "ja4_deny",
        DataSetKind::DATA_SET_KIND_JA4,
        vec![entry("t13d1516h2_8daaf6152771_e5627efa2ab1", 0)],
        vec![],
    );
    for (i, delta) in [p1, p2, p3, p4, p5, p6].into_iter().enumerate() {
        let applied = hook
            .on_patch_dataset(delta.try_into().unwrap(), i as u64 + 1)
            .expect("apply delta");
        assert_eq!(
            applied,
            PatchHookResult {
                applied_upserts: 1,
                applied_deletes: u32::from(i == 0),
                ..PatchHookResult::default()
            }
        );
    }

    drop(hook);
    assert_eq!(
        worker.join().unwrap(),
        vec![
            (
                DataSetPatchPayload::Stage0(Stage0Patch::IpTagV4 {
                    upserts: vec![([198, 51, 100, 1], NonZeroU32::new(0x05).unwrap())],
                    deletes: vec![[198, 51, 100, 2]],
                }),
                false,
            ),
            (
                DataSetPatchPayload::Stage0(Stage0Patch::Deny {
                    upserts: vec![IpCidr::parse("203.0.113.0/24").unwrap()],
                    deletes: Vec::new(),
                }),
                false,
            ),
            (
                DataSetPatchPayload::Stage0(Stage0Patch::Bypass {
                    upserts: vec![(
                        IpCidr::parse("10.20.0.0/16").unwrap(),
                        NonZeroU32::new(u32::MAX).unwrap(),
                    )],
                    deletes: Vec::new(),
                }),
                false,
            ),
            (
                DataSetPatchPayload::Stage0(Stage0Patch::IpTagV4 {
                    upserts: vec![([198, 51, 100, 9], NonZeroU32::new(0x09).unwrap())],
                    deletes: Vec::new(),
                }),
                true,
            ),
            (
                DataSetPatchPayload::Live(
                    thunderwall_policy::LiveDataSetPatch::new(
                        "domain_deny",
                        LiveDataSetKind::Domain,
                        ["evil.example".to_owned()],
                        []
                    )
                    .unwrap()
                ),
                false,
            ),
            (
                DataSetPatchPayload::Live(
                    thunderwall_policy::LiveDataSetPatch::new(
                        "ja4_deny",
                        LiveDataSetKind::Ja4,
                        ["t13d1516h2_8daaf6152771_e5627efa2ab1".to_owned()],
                        []
                    )
                    .unwrap()
                ),
                false,
            ),
        ]
    );
}

#[test]
fn apply_policy_forwards_snapshot_and_handles_closed_and_timeout_channels() {
    let snapshot = PolicyCompiler::compile(&[], RuleAction::Allow).expect("compile empty");
    let (hook, rx) = make_hook(Duration::from_millis(50));

    let expected_snapshot = snapshot.clone();
    let consumer = std::thread::spawn(move || {
        let cmd = rx.recv().expect("receive ApplyPolicy");
        match cmd {
            ControlCmd::ApplyPolicy {
                version,
                generation,
                snapshot,
                evict_existing,
                reply,
            } => {
                assert_eq!(version, "2026.12.30-r2");
                assert_eq!(generation, 4);
                assert!(std::ptr::eq(snapshot.index(), expected_snapshot.index()));
                assert!(evict_existing);
                reply.gate().commit().unwrap();
                reply
                    .send(Ok(ApplyHookResult {
                        evicted_flows: 17,
                        warnings: vec![],
                    }))
                    .unwrap();
            }
            other => panic!("unexpected cmd: {other:?}"),
        }
        // Hold `rx` open for the next command without replying so timeout triggers.
        let ControlCmd::ApplyPolicy { reply, .. } = rx.recv().expect("receive stalled command")
        else {
            panic!("expected policy");
        };
        std::thread::sleep(Duration::from_millis(120));
        assert!(
            reply.gate().commit().is_err(),
            "a timed-out operation must not commit late"
        );
    });

    assert_eq!(
        hook.on_apply_policy("2026.12.30-r2", 4, &snapshot, true),
        Ok(ApplyHookResult {
            evicted_flows: 17,
            warnings: vec![]
        })
    );

    let timeout_err = hook
        .on_apply_policy("2026.12.30-r3", 5, &snapshot, false)
        .expect_err("stalled consumer must time out");
    assert_eq!(timeout_err.code, HookErrorCode::DeadlineExceeded);

    consumer.join().unwrap();

    // Consumer dropped `rx` -> UNAVAILABLE
    let closed_err = hook
        .on_apply_policy("2026.12.30-r4", 6, &snapshot, false)
        .expect_err("closed receiver must fail with UNAVAILABLE");
    assert_eq!(
        closed_err,
        HookError::new(
            HookErrorCode::Unavailable,
            "data plane control channel closed"
        )
    );
}

#[test]
#[expect(clippy::too_many_lines)]
fn convert_event_batch_preserves_all_variants_and_drop_counters() {
    let api_batch = ApiFlowEventBatch {
        sequence: 42,
        dropped_low_prio_since_last: 7,
        dropped_high_prio_since_last: 3,
        events: vec![
            FlowEventRecord {
                flow_id: 101,
                timestamp_unix_ms: 1_700_000_000_100,
                kind: FlowEventKind::Verdict {
                    policy_version: None,
                    key: Some(TelemetryFlowKey {
                        src_ip: [198, 51, 100, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        dst_ip: [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        src_port: 51_234,
                        dst_port: 80,
                        vlan_id: 7,
                        ip_proto: 6,
                        ip_version: 4,
                    }),
                    action: ApiAction::Drop,
                    rule_index: Some(12),
                    app_proto_id: 443,
                    sni_hash: 0x0102_0304_0506_0708,
                    etld1_hash: 0,
                    dns_qname_hash: 0xfeed_face_cafe_babe,
                    ja4_hash: 0xdead_beef,
                    tls_has_ech: true,
                    dns_valid_proto: true,
                    dns_qtype: 16,
                    dns_label_max_len: 42,
                    dns_rcode: 3,
                    fet_yes: true,
                    evasion_confidence: 0.75,
                    evasion_signals: 0b1011,
                },
            },
            FlowEventRecord {
                flow_id: 104,
                timestamp_unix_ms: 1_700_000_000_150,
                kind: FlowEventKind::Verdict {
                    policy_version: None,
                    key: Some(TelemetryFlowKey {
                        src_ip: [
                            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20,
                        ],
                        dst_ip: [
                            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
                        ],
                        src_port: 40_000,
                        dst_port: 443,
                        vlan_id: 0,
                        ip_proto: 6,
                        ip_version: 6,
                    }),
                    action: ApiAction::ShadowLog,
                    rule_index: Some(9),
                    app_proto_id: 0,
                    sni_hash: 0,
                    etld1_hash: 0,
                    dns_qname_hash: 0,
                    ja4_hash: 0,
                    tls_has_ech: false,
                    dns_valid_proto: false,
                    dns_qtype: 0,
                    dns_label_max_len: 0,
                    dns_rcode: 0,
                    fet_yes: false,
                    evasion_confidence: 0.0,
                    evasion_signals: 0x20,
                },
            },
            FlowEventRecord {
                flow_id: 102,
                timestamp_unix_ms: 1_700_000_000_200,
                kind: FlowEventKind::InterimUpdate {
                    total_packets: 90,
                    total_bytes: 102_400,
                    duration_sec: 61,
                },
            },
            FlowEventRecord {
                flow_id: 103,
                timestamp_unix_ms: 1_700_000_000_300,
                kind: FlowEventKind::Summary {
                    final_action: ApiAction::ShadowLog,
                    total_packets: 120,
                    total_bytes: 204_800,
                    duration_sec: 180,
                    close_reason: CloseReason::OverrideBlocked,
                },
            },
        ],
    };

    let rpc = convert_event_batch(api_batch);
    assert_eq!(rpc.sequence, 42);
    assert_eq!(rpc.dropped_low_prio_since_last, 7);
    assert_eq!(rpc.dropped_high_prio_since_last, 3);
    assert_eq!(rpc.events.len(), 4);

    assert_eq!(rpc.events[0].flow_id, 101);
    assert_eq!(rpc.events[0].timestamp_unix_ms, 1_700_000_000_100);
    match rpc.events[0].payload.as_ref() {
        Some(EventPayload::Verdict(v)) => {
            let k = v.key.as_option().expect("IPv4 FlowKey populated");
            assert_eq!(k.src_ip, vec![198, 51, 100, 10]);
            assert_eq!(k.dst_ip, vec![10, 0, 0, 2]);
            assert_eq!(k.src_port, 51_234);
            assert_eq!(k.dst_port, 80);
            assert_eq!(k.vlan_id, 7);
            assert_eq!(k.ip_proto, 6);
            assert_eq!(v.action, EnumValue::Known(RpcAction::ACTION_DROP));
            assert_eq!(v.rule_index, Some(12));
            assert_eq!(v.app_proto, "443");
            assert_eq!(v.tls_sni, "hash:0102030405060708");
            assert_eq!(v.dns_qname, "hash:feedfacecafebabe");
            assert_eq!(v.dns_etld1, "");
            assert_eq!(v.tls_ja4, "hash:00000000deadbeef");
            assert!(v.tls_has_ech);
            assert!(v.dns_valid_proto);
            assert_eq!(v.dns_qtype, 16);
            assert_eq!(v.dns_label_max_len, 42);
            assert_eq!(v.dns_rcode, 3);
            assert!(v.fet_yes);
            assert!((v.evasion_confidence - 0.75).abs() < f32::EPSILON);
            assert_eq!(v.evasion_signals, 0b1011);
        }
        other => panic!("expected Verdict, got {other:?}"),
    }

    assert_eq!(rpc.events[1].flow_id, 104);
    match rpc.events[1].payload.as_ref() {
        Some(EventPayload::Verdict(v)) => {
            let k = v.key.as_option().expect("IPv6 FlowKey populated");
            assert_eq!(
                k.src_ip,
                vec![
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20
                ]
            );
            assert_eq!(
                k.dst_ip,
                vec![
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01
                ]
            );
            assert_eq!(v.action, EnumValue::Known(RpcAction::ACTION_SHADOW_LOG));
            assert_eq!(v.evasion_signals, 0x20);
        }
        other => panic!("expected IPv6 Verdict, got {other:?}"),
    }

    assert_eq!(rpc.events[2].flow_id, 102);
    match rpc.events[2].payload.as_ref() {
        Some(EventPayload::InterimUpdate(u)) => {
            assert_eq!(u.total_packets, 90);
            assert_eq!(u.total_bytes, 102_400);
            assert_eq!(u.duration_sec, 61);
        }
        other => panic!("expected InterimUpdate, got {other:?}"),
    }

    assert_eq!(rpc.events[3].flow_id, 103);
    match rpc.events[3].payload.as_ref() {
        Some(EventPayload::Summary(s)) => {
            assert_eq!(
                s.final_action,
                EnumValue::Known(RpcAction::ACTION_SHADOW_LOG)
            );
            assert_eq!(s.total_packets, 120);
            assert_eq!(s.total_bytes, 204_800);
            assert_eq!(s.duration_sec, 180);
            assert_eq!(s.close_reason, "override_blocked");
        }
        other => panic!("expected Summary, got {other:?}"),
    }
}

#[test]
#[expect(clippy::too_many_lines)]
fn spawn_rpc_runtime_refuses_non_loopback_plaintext_and_manages_uds_and_tcp_lifecycle() {
    let state = Arc::new(EngineState::default());
    let ring = Arc::new(TelemetryHub::new(1, 8));

    // Unsafe non-loopback plaintext bind fails loudly before spawning any thread.
    let err = spawn_rpc_runtime(
        RpcRuntimeConfig {
            bind_mode: Some(BindMode::TcpPlaintext {
                bind: "0.0.0.0:9443".parse().unwrap(),
                unsafe_allow_plaintext_bind: false,
            }),
            authorizer: None,
            metrics: None,
            reverse: None,
        },
        Arc::clone(&state),
        Arc::clone(&ring),
    )
    .expect_err("non-loopback plaintext must be refused");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // Unsafe non-loopback metrics bind fails loudly before spawning any thread.
    let m_err = spawn_rpc_runtime(
        RpcRuntimeConfig {
            bind_mode: None,
            authorizer: None,
            metrics: Some(thunderwall_rpc::metrics::MetricsConfig {
                bind: "0.0.0.0:19100".parse().unwrap(),
                unsafe_allow_non_loopback: false,
            }),
            reverse: None,
        },
        Arc::clone(&state),
        Arc::clone(&ring),
    )
    .expect_err("non-loopback metrics bind must be refused");
    assert_eq!(m_err.kind(), io::ErrorKind::InvalidInput);

    // Missing TLS cert fails loudly before spawning any thread.
    let tls_err = spawn_rpc_runtime(
        RpcRuntimeConfig {
            bind_mode: Some(BindMode::TcpTls {
                bind: "127.0.0.1:0".parse().unwrap(),
                tls: thunderwall_rpc::tls::TlsServerConfig {
                    cert_path: "/nonexistent-thunderwall-dir/server.crt".into(),
                    key_path: "/nonexistent-thunderwall-dir/server.key".into(),
                    client_ca_path: None,
                    reload_interval: Duration::from_secs(1),
                },
            }),
            authorizer: None,
            metrics: None,
            reverse: None,
        },
        Arc::clone(&state),
        Arc::clone(&ring),
    )
    .expect_err("missing TLS cert must fail fast");
    assert_eq!(tls_err.kind(), io::ErrorKind::InvalidInput);

    // Remote plaintext reverse connect fails loudly before spawning any thread.
    let rev_err = spawn_rpc_runtime(
        RpcRuntimeConfig {
            bind_mode: None,
            authorizer: None,
            metrics: None,
            reverse: Some(thunderwall_rpc::reverse::ReverseAgentConfig {
                controller: ControllerEndpoint::parse("203.0.113.10:443").unwrap(),
                agent_id: ReverseAgentId::try_new("edge-test").unwrap(),
                tls: None,
                unsafe_allow_plaintext_remote: false,
                keepalive_interval: Duration::from_secs(15),
                keepalive_timeout: Duration::from_secs(10),
            }),
        },
        Arc::clone(&state),
        Arc::clone(&ring),
    )
    .expect_err("remote plaintext reverse must be refused");
    assert_eq!(rev_err.kind(), io::ErrorKind::InvalidInput);

    // Missing UDS parent directory fails loudly before spawning any thread.
    let missing_err = spawn_rpc_runtime(
        RpcRuntimeConfig {
            bind_mode: Some(BindMode::Uds {
                socket_path: "/nonexistent-thunderwall-dir/control.sock".into(),
            }),
            authorizer: None,
            metrics: None,
            reverse: None,
        },
        Arc::clone(&state),
        Arc::clone(&ring),
    )
    .expect_err("missing UDS parent dir must fail");
    assert_eq!(missing_err.kind(), io::ErrorKind::NotFound);

    // Push a verdict event so we verify the live telemetry pump drains `ring`.
    assert!(ring.workers()[0].push_high(FlowEventRecord {
        flow_id: 777,
        timestamp_unix_ms: 1_700_000_000_777,
        kind: FlowEventKind::Verdict {
            policy_version: None,
            key: None,
            action: ApiAction::Drop,
            rule_index: Some(1),
            app_proto_id: 0,
            sni_hash: 0,
            etld1_hash: 0,
            dns_qname_hash: 0,
            ja4_hash: 0,
            tls_has_ech: false,
            dns_valid_proto: false,
            dns_qtype: 0,
            dns_label_max_len: 0,
            dns_rcode: 0,
            fet_yes: false,
            evasion_confidence: 0.0,
            evasion_signals: 0,
        },
    }));

    // Pre-create a stale file to confirm startup replaces it cleanly.
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let socket_path = temp_dir.path().join("control.sock");
    std::fs::write(&socket_path, b"stale").expect("write stale file");

    let handle = spawn_rpc_runtime(
        RpcRuntimeConfig {
            bind_mode: Some(BindMode::Uds {
                socket_path: socket_path.clone(),
            }),
            authorizer: None,
            metrics: None,
            reverse: None,
        },
        Arc::clone(&state),
        Arc::clone(&ring),
    )
    .expect("spawn UDS runtime");

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if socket_path.exists()
            && std::fs::metadata(&socket_path)
                .is_ok_and(|m| m.permissions().mode() & 0o777 == 0o600)
            && ring.workers()[0].high_len() == 0
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for 0o600 UDS socket and telemetry drain (exists={}, high_len={})",
            socket_path.exists(),
            ring.workers()[0].high_len()
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    handle.shutdown();
    assert!(
        !socket_path.exists(),
        "UDS socket file should be deleted on graceful shutdown"
    );

    // Loopback TCP plaintext starts and shuts down cleanly.
    let tcp_handle = spawn_rpc_runtime(
        RpcRuntimeConfig {
            bind_mode: Some(BindMode::TcpPlaintext {
                bind: "127.0.0.1:0".parse().unwrap(),
                unsafe_allow_plaintext_bind: false,
            }),
            authorizer: None,
            metrics: None,
            reverse: None,
        },
        state,
        ring,
    )
    .expect("spawn loopback TCP runtime");
    tcp_handle.shutdown();
}

#[test]
fn queued_policy_version_and_rule_zero_survive_wire_roundtrip() {
    use buffa::Message;
    let mut batch = ApiFlowEventBatch {
        sequence: 1,
        events: vec![FlowEventRecord {
            flow_id: 42,
            timestamp_unix_ms: 1000,
            kind: FlowEventKind::Verdict {
                policy_version: Some(Arc::from("v2026-12-31")),
                key: Some(TelemetryFlowKey {
                    src_ip: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    dst_ip: [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    src_port: 12345,
                    dst_port: 443,
                    vlan_id: 0,
                    ip_proto: 6,
                    ip_version: 4,
                }),
                action: ApiAction::Drop,
                rule_index: Some(0),
                app_proto_id: 1,
                sni_hash: 0,
                etld1_hash: 0,
                dns_qname_hash: 0,
                ja4_hash: 0,
                tls_has_ech: false,
                dns_valid_proto: false,
                dns_qtype: 0,
                dns_label_max_len: 0,
                dns_rcode: 0,
                fet_yes: false,
                evasion_confidence: 0.0,
                evasion_signals: 0,
            },
        }],
        dropped_low_prio_since_last: 0,
        dropped_high_prio_since_last: 0,
    };
    let mut earlier = batch.events[0].clone();
    let FlowEventKind::Verdict {
        policy_version,
        rule_index,
        ..
    } = &mut earlier.kind
    else {
        unreachable!()
    };
    *policy_version = Some(Arc::from("earlier"));
    *rule_index = None;
    batch.events.push(earlier);
    let bytes = convert_event_batch(batch).encode_to_vec();
    let wire = thunderwall_rpc::FlowEventBatch::decode_from_slice(&bytes).unwrap();
    let Some(EventPayload::Verdict(old)) = &wire.events[1].payload else {
        unreachable!()
    };
    assert_eq!(old.policy_version, "earlier");
    assert_eq!(old.rule_index, None);
    let Some(EventPayload::Verdict(v)) = &wire.events[0].payload else {
        panic!("expected Verdict");
    };
    assert_eq!(v.policy_version, "v2026-12-31");
    assert_eq!(v.rule_index, Some(0));
}

#[test]
fn hook_forwards_revoke_priority_and_dataset_evict() {
    let (hook, rx) = make_hook(Duration::from_millis(200));
    let worker = std::thread::spawn(move || {
        let mut saw_revoke = false;
        let mut saw_evict = false;
        while let Ok(cmd) = rx.recv() {
            match cmd {
                ControlCmd::UpsertOverride {
                    op,
                    priority,
                    reply,
                    ..
                } => {
                    saw_revoke = op.is_revoke() && priority == 99;
                    let _ = reply.send(Ok(()));
                }
                ControlCmd::PatchDataSet { patch, reply, .. } => {
                    saw_evict = patch.evict_existing;
                    let _ = reply.send(Ok(PatchHookResult {
                        applied_upserts: 1,
                        applied_deletes: 0,
                        evicted_flows: 4,
                        set_len: Some(1),
                        warnings: vec![],
                    }));
                }
                ControlCmd::ApplyPolicy { reply, .. } => {
                    let _ = reply.send(Ok(ApplyHookResult::default()));
                }
            }
        }
        (saw_revoke, saw_evict)
    });

    let revoke = validated_override(
        OverrideTarget::parse_ip("203.0.113.10").unwrap(),
        OverrideOp::Revoke,
        99,
    );
    hook.on_upsert_override(0, &revoke)
        .expect("revoke forwarded");

    let patch = DataSetDelta {
        set_id: "domain_deny".to_owned(),
        kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_DOMAIN),
        upserts: vec![DataSetEntry {
            key: "evil.example".to_owned(),
            ..DataSetEntry::default()
        }],
        evict_existing: true,
        ..DataSetDelta::default()
    };
    assert_eq!(
        hook.on_patch_dataset(patch.try_into().unwrap(), 1)
            .expect("patch"),
        PatchHookResult {
            applied_upserts: 1,
            applied_deletes: 0,
            evicted_flows: 4,
            set_len: Some(1),
            warnings: vec![],
        }
    );
    drop(hook);
    assert_eq!(worker.join().unwrap(), (true, true));
}

#[test]
fn full_control_queue_returns_unavailable_and_expired_command_is_not_reusable() {
    let (tx, rx) = mpsc::sync_channel(1);
    let hook = ChannelControlHook::new(tx, Duration::ZERO);
    let policy = PolicyCompiler::compile(&[], RuleAction::Drop).unwrap();
    let first = hook.on_apply_policy("a", 1, &policy, false).unwrap_err();
    assert_eq!(first.code, HookErrorCode::DeadlineExceeded);
    let second = hook.on_apply_policy("b", 1, &policy, false).unwrap_err();
    assert_eq!(second.code, HookErrorCode::Unavailable);
    let ControlCmd::ApplyPolicy { reply, .. } = rx.try_recv().unwrap() else {
        panic!("expected policy");
    };
    assert!(reply.gate().commit().is_err());
}

#[test]
fn a_commit_before_the_deadline_cannot_turn_into_a_false_rejection() {
    let (hook, rx) = make_hook(Duration::from_millis(100));
    let policy = PolicyCompiler::compile(&[], RuleAction::Drop).unwrap();
    let consumer = std::thread::spawn(move || {
        let ControlCmd::ApplyPolicy { reply, .. } = rx.recv().unwrap() else {
            panic!("expected policy");
        };
        reply.gate().commit().unwrap();
        std::thread::sleep(Duration::from_millis(140));
        reply
            .send(Ok(ApplyHookResult {
                evicted_flows: 3,
                warnings: vec!["waiting for worker 2".to_owned()],
            }))
            .unwrap();
    });
    let result = hook.on_apply_policy("done", 1, &policy, true).unwrap();
    assert_eq!(result.evicted_flows, 3);
    assert_eq!(result.warnings, ["waiting for worker 2"]);
    consumer.join().unwrap();
}
