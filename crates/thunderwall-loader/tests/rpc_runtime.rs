#![cfg(feature = "rpc")]

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use buffa::EnumValue;
use thunderwall_api::{
    Action as ApiAction, CloseReason, DualTelemetryRing, FlowEventBatch as ApiFlowEventBatch,
    FlowEventKind, FlowEventRecord, TelemetryFlowKey,
};
use thunderwall_common::CanonicalFlowKey;
use thunderwall_policy::{PolicyCompiler, RuleAction};
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target as OverrideTarget;
use thunderwall_rpc::{
    Action as RpcAction, BindMode, ControlPlaneHook, DataSetDelta, DataSetEntry, DataSetKind,
    EngineState, FlowKey, FlowOverrideRequest, HookError, PatchHookResult,
};

use thunderwall_loader::control_bridge::OverrideTargetSpec;
use thunderwall_loader::rpc_runtime::{
    ChannelControlHook, ControlCmd, DEFAULT_CMD_QUEUE_CAPACITY, DataSetPatchKind, RpcRuntimeConfig,
    convert_event_batch, convert_event_batch_with_policy_version, spawn_rpc_runtime,
};

fn make_hook(timeout: Duration) -> (ChannelControlHook, mpsc::Receiver<ControlCmd>) {
    let (tx, rx) = mpsc::sync_channel(DEFAULT_CMD_QUEUE_CAPACITY);
    (ChannelControlHook::new(tx, timeout), rx)
}

fn temp_socket_path(label: &str) -> std::path::PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "tw-loader-rpc-{label}-{}-{nonce}.sock",
        std::process::id()
    ))
}

fn override_req(
    target: Option<OverrideTarget>,
    action: EnumValue<RpcAction>,
    ttl_sec: u32,
) -> FlowOverrideRequest {
    FlowOverrideRequest {
        target,
        action,
        ttl_sec,
        ..FlowOverrideRequest::default()
    }
}

fn flow_target(
    src_ip: Vec<u8>,
    dst_ip: Vec<u8>,
    src_port: u32,
    dst_port: u32,
    ip_proto: u32,
    vlan_id: u32,
) -> OverrideTarget {
    OverrideTarget::Flow(Box::new(FlowKey {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        ip_proto,
        vlan_id,
        ..FlowKey::default()
    }))
}

type RecordedOverride = (u64, OverrideTargetSpec, bool, u32, u32);
type RecordedPatch = (DataSetPatchKind, Vec<(String, u32)>, Vec<String>, bool);

fn spawn_override_consumer(
    rx: mpsc::Receiver<ControlCmd>,
) -> std::thread::JoinHandle<Vec<RecordedOverride>> {
    std::thread::spawn(move || {
        let mut cmds = Vec::new();
        while let Ok(cmd) = rx.recv() {
            let ControlCmd::UpsertOverride {
                override_id,
                target,
                bypass,
                ttl_sec,
                rule_id,
                send_rst: _,
                priority: _,
                reply,
            } = cmd
            else {
                panic!("unexpected cmd: {cmd:?}");
            };
            let _ = reply.send(Ok(()));
            cmds.push((override_id, target, bypass, ttl_sec, rule_id));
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
                kind,
                upserts,
                deletes,
                replace_all,
                evict_existing: _,
                reply,
            } = cmd
            else {
                panic!("unexpected cmd: {cmd:?}");
            };
            let counts = PatchHookResult {
                applied_upserts: u32::try_from(upserts.len()).unwrap(),
                applied_deletes: u32::try_from(deletes.len()).unwrap(),
                evicted_flows: 0,
            };
            let _ = reply.send(Ok(counts));
            cmds.push((kind, upserts, deletes, replace_all));
        }
        cmds
    })
}

#[test]
fn override_conversions_accept_all_targets_and_actions() {
    use OverrideTarget::{Cidr, Ip};
    let (hook, rx) = make_hook(Duration::from_millis(200));
    let worker = spawn_override_consumer(rx);
    let v6: std::net::Ipv6Addr = "2001:db8::42".parse().unwrap();
    let v6_hi: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
    let v6_lo: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let cidr_v6: std::net::Ipv6Addr = "2001:db8:abcd::".parse().unwrap();
    let allow = EnumValue::Known(RpcAction::ACTION_ALLOW);
    let drop_a = EnumValue::Known(RpcAction::ACTION_DROP);
    let big_id = u64::from(u32::MAX) + 50;
    let flow_v4 = flow_target(vec![198, 51, 100, 20], vec![10, 0, 0, 1], 443, 54321, 6, 7);
    let flow_v6 = flow_target(
        v6_hi.octets().to_vec(),
        v6_lo.octets().to_vec(),
        8443,
        50000,
        17,
        9,
    );
    let exp_v4 = CanonicalFlowKey::from_ipv4([10, 0, 0, 1], [198, 51, 100, 20], 54321, 443, 6, 7).0;
    let exp_v6 =
        CanonicalFlowKey::from_endpoints(v6_lo.octets(), v6_hi.octets(), 50000, 8443, 17, 6, 9).0;

    let cases = [
        (
            10,
            override_req(Some(Ip("198.51.100.7".into())), allow, 30),
            OverrideTargetSpec::Ipv4([198, 51, 100, 7]),
            true,
            30,
            10,
        ),
        (
            11,
            override_req(Some(Ip("2001:db8::42".into())), drop_a, 60),
            OverrideTargetSpec::Ipv6(v6.octets()),
            false,
            60,
            11,
        ),
        (
            12,
            override_req(Some(Cidr("192.0.2.199/24".into())), drop_a, 90),
            OverrideTargetSpec::CidrV4 {
                prefix_len: 24,
                addr: [192, 0, 2, 0],
            },
            false,
            90,
            12,
        ),
        (
            13,
            override_req(Some(Cidr("2001:db8:abcd::ffff/48".into())), allow, 120),
            OverrideTargetSpec::CidrV6 {
                prefix_len: 48,
                addr: cidr_v6.octets(),
            },
            true,
            120,
            13,
        ),
        (
            14,
            override_req(Some(flow_v4), drop_a, 45),
            OverrideTargetSpec::Flow(exp_v4),
            false,
            45,
            14,
        ),
        (
            15,
            override_req(Some(flow_v6), allow, 55),
            OverrideTargetSpec::Flow(exp_v6),
            true,
            55,
            15,
        ),
        (
            big_id,
            override_req(Some(Ip("10.1.2.3".into())), drop_a, 15),
            OverrideTargetSpec::Ipv4([10, 1, 2, 3]),
            false,
            15,
            u32::MAX,
        ),
    ];
    let expected: Vec<_> = cases
        .iter()
        .map(|(id, _, target, bypass, ttl, rule_id)| (*id, *target, *bypass, *ttl, *rule_id))
        .collect();
    for (id, req, ..) in &cases {
        hook.on_upsert_override(*id, req).expect("valid override");
    }
    drop(hook);
    assert_eq!(worker.join().unwrap(), expected);
}

#[test]
fn override_conversions_reject_invalid_requests_before_enqueue() {
    let (hook, rx) = make_hook(Duration::from_millis(50));
    let v6_lo: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let drop_action = EnumValue::Known(RpcAction::ACTION_DROP);
    let ip_ok = || Some(OverrideTarget::Ip("10.0.0.1".into()));

    let rejected = [
        override_req(ip_ok(), EnumValue::Known(RpcAction::ACTION_SHADOW_LOG), 30),
        override_req(ip_ok(), EnumValue::Known(RpcAction::ACTION_UNSPECIFIED), 30),
        override_req(ip_ok(), EnumValue::Unknown(99), 30),
        FlowOverrideRequest {
            send_rst: true,
            ..override_req(ip_ok(), drop_action, 0)
        },
        FlowOverrideRequest {
            send_rst: true,
            ..override_req(ip_ok(), EnumValue::Known(RpcAction::ACTION_ALLOW), 30)
        },
        override_req(None, drop_action, 30),
        override_req(
            Some(OverrideTarget::Ip("not-an-ip".into())),
            drop_action,
            30,
        ),
        override_req(
            Some(OverrideTarget::Cidr("192.0.2.1/33".into())),
            drop_action,
            30,
        ),
        override_req(
            Some(OverrideTarget::Cidr("2001:db8::1/129".into())),
            drop_action,
            30,
        ),
        override_req(
            Some(flow_target(
                vec![10, 0, 0, 1],
                v6_lo.octets().to_vec(),
                1234,
                443,
                6,
                0,
            )),
            drop_action,
            30,
        ),
        override_req(
            Some(flow_target(vec![1; 8], vec![2; 8], 1234, 443, 6, 0)),
            drop_action,
            30,
        ),
        override_req(
            Some(flow_target(
                vec![10, 0, 0, 1],
                vec![10, 0, 0, 2],
                65_536,
                443,
                6,
                0,
            )),
            drop_action,
            30,
        ),
        override_req(
            Some(flow_target(
                vec![10, 0, 0, 1],
                vec![10, 0, 0, 2],
                1234,
                443,
                256,
                0,
            )),
            drop_action,
            30,
        ),
        override_req(
            Some(flow_target(
                vec![10, 0, 0, 1],
                vec![10, 0, 0, 2],
                1234,
                443,
                6,
                70_000,
            )),
            drop_action,
            30,
        ),
    ];
    for req in &rejected {
        let err = hook
            .on_upsert_override(99, req)
            .expect_err("invalid override must be rejected");
        assert_eq!(err.code, "INVALID_ARGUMENT", "req={req:?} err={err:?}");
    }
    assert!(
        rx.try_recv().is_err(),
        "rejected overrides must not enqueue any command"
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
    assert_eq!(hook.on_patch_dataset(&p1, 1).expect("ip_tag_v4"), (1, 1));
    assert_eq!(hook.on_patch_dataset(&p2, 2).expect("stage0_deny"), (1, 0));
    assert_eq!(
        hook.on_patch_dataset(&p3, 3).expect("stage0_bypass"),
        (1, 0)
    );
    assert_eq!(
        hook.on_patch_dataset(&p4, 4)
            .expect("ip_tag_v4 replace_all"),
        (1, 0)
    );
    assert_eq!(hook.on_patch_dataset(&p5, 5).expect("domain_deny"), (1, 0));
    assert_eq!(hook.on_patch_dataset(&p6, 6).expect("ja4_deny"), (1, 0));

    drop(hook);
    assert_eq!(
        worker.join().unwrap(),
        vec![
            (
                DataSetPatchKind::IpTagV4,
                vec![("198.51.100.1".to_owned(), 0x05)],
                vec!["198.51.100.2".to_owned()],
                false,
            ),
            (
                DataSetPatchKind::Stage0DenyCidr,
                vec![("203.0.113.0/24".to_owned(), 0)],
                Vec::new(),
                false,
            ),
            (
                DataSetPatchKind::Stage0BypassCidr,
                vec![("10.20.0.0/16".to_owned(), u32::MAX)],
                Vec::new(),
                false,
            ),
            (
                DataSetPatchKind::IpTagV4,
                vec![("198.51.100.9".to_owned(), 0x09)],
                Vec::new(),
                true,
            ),
            (
                DataSetPatchKind::Domain {
                    set_id: "domain_deny".to_owned(),
                },
                vec![("evil.example".to_owned(), 0)],
                Vec::new(),
                false,
            ),
            (
                DataSetPatchKind::Ja4 {
                    set_id: "ja4_deny".to_owned(),
                },
                vec![("t13d1516h2_8daaf6152771_e5627efa2ab1".to_owned(), 0)],
                Vec::new(),
                false,
            ),
        ]
    );
}

#[test]
fn dataset_patch_conversions_reject_unsupported_and_bad_tags() {
    let (hook, rx) = make_hook(Duration::from_millis(50));

    for req in [
        DataSetDelta {
            set_id: "unknown_set".to_owned(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR),
            ..DataSetDelta::default()
        },
        DataSetDelta {
            set_id: "stage0_deny".to_owned(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_ENTITY_TAG),
            ..DataSetDelta::default()
        },
        DataSetDelta {
            set_id: String::new(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_DOMAIN),
            ..DataSetDelta::default()
        },
    ] {
        let err = hook
            .on_patch_dataset(&req, 1)
            .expect_err("unsupported patch must fail");
        assert_eq!(err.code, "UNIMPLEMENTED", "req={req:?} err={err:?}");
    }

    for (set_id, kind, tag_bits) in [
        ("ip_tag_v4", DataSetKind::DATA_SET_KIND_ENTITY_TAG, 0),
        (
            "ip_tag_v4",
            DataSetKind::DATA_SET_KIND_ENTITY_TAG,
            u64::from(u32::MAX) + 1,
        ),
        ("stage0_bypass", DataSetKind::DATA_SET_KIND_CIDR, 0),
        (
            "stage0_bypass",
            DataSetKind::DATA_SET_KIND_CIDR,
            u64::from(u32::MAX) + 1,
        ),
    ] {
        let err = hook
            .on_patch_dataset(
                &DataSetDelta {
                    set_id: set_id.to_owned(),
                    kind: EnumValue::Known(kind),
                    replace_all: true,
                    upserts: vec![
                        DataSetEntry {
                            key: "10.0.0.1".to_owned(),
                            tag_bits: 1,
                            ..DataSetEntry::default()
                        },
                        DataSetEntry {
                            key: "10.0.0.2".to_owned(),
                            tag_bits,
                            ..DataSetEntry::default()
                        },
                    ],
                    ..DataSetDelta::default()
                },
                2,
            )
            .expect_err("invalid tag_bits must fail atomically");
        assert_eq!(err.code, "INVALID_ARGUMENT");
    }

    assert!(
        rx.try_recv().is_err(),
        "rejected dataset patches must not enqueue any command"
    );
}

#[test]
fn apply_policy_forwards_snapshot_and_handles_closed_and_timeout_channels() {
    let snapshot =
        Arc::new(PolicyCompiler::compile(&[], RuleAction::Allow).expect("compile empty"));
    let (hook, rx) = make_hook(Duration::from_millis(50));

    let expected_snapshot = Arc::clone(&snapshot);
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
                assert!(Arc::ptr_eq(&snapshot, &expected_snapshot));
                assert!(evict_existing);
                reply.send(Ok(17)).unwrap();
            }
            other => panic!("unexpected cmd: {other:?}"),
        }
        // Hold `rx` open for the next command without replying so timeout triggers.
        let _stalled = rx.recv().expect("receive stalled command");
        std::thread::sleep(Duration::from_millis(120));
    });

    assert_eq!(
        hook.on_apply_policy("2026.12.30-r2", 4, &snapshot, true),
        Ok(17)
    );

    let timeout_err = hook
        .on_apply_policy("2026.12.30-r3", 5, &snapshot, false)
        .expect_err("stalled consumer must time out");
    assert_eq!(timeout_err.code, "DEADLINE_EXCEEDED");

    consumer.join().unwrap();

    // Consumer dropped `rx` -> UNAVAILABLE
    let closed_err = hook
        .on_apply_policy("2026.12.30-r4", 6, &snapshot, false)
        .expect_err("closed receiver must fail with UNAVAILABLE");
    assert_eq!(
        closed_err,
        HookError::new("UNAVAILABLE", "data plane control channel closed")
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
                    rule_id: 12,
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
                    rule_id: 9,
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
            assert_eq!(v.rule_id, 12);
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
    let ring = Arc::new(DualTelemetryRing::new(8, 8));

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
                controller_addr: "203.0.113.10:443".to_owned(),
                agent_id: "edge-test".to_owned(),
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
    assert!(ring.push_high(FlowEventRecord {
        flow_id: 777,
        timestamp_unix_ms: 1_700_000_000_777,
        kind: FlowEventKind::Verdict {
            key: None,
            action: ApiAction::Drop,
            rule_id: 1,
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
    let socket_path = temp_socket_path("lifecycle");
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
            && ring.high_len() == 0
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for 0o600 UDS socket and telemetry drain (exists={}, high_len={})",
            socket_path.exists(),
            ring.high_len()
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
fn convert_event_batch_stamps_policy_version() {
    let batch = ApiFlowEventBatch {
        sequence: 1,
        events: vec![FlowEventRecord {
            flow_id: 42,
            timestamp_unix_ms: 1000,
            kind: FlowEventKind::Verdict {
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
                rule_id: 7,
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
    let wire = convert_event_batch_with_policy_version(batch, "v2026-12-31");
    let Some(EventPayload::Verdict(v)) = &wire.events[0].payload else {
        panic!("expected Verdict");
    };
    assert_eq!(v.policy_version, "v2026-12-31");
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
                    ttl_sec,
                    priority,
                    reply,
                    ..
                } => {
                    saw_revoke = ttl_sec == 0 && priority == 99;
                    let _ = reply.send(Ok(()));
                }
                ControlCmd::PatchDataSet {
                    evict_existing,
                    reply,
                    ..
                } => {
                    saw_evict = evict_existing;
                    let _ = reply.send(Ok(PatchHookResult {
                        applied_upserts: 1,
                        applied_deletes: 0,
                        evicted_flows: 4,
                    }));
                }
                ControlCmd::ApplyPolicy { reply, .. } => {
                    let _ = reply.send(Ok(0));
                }
            }
        }
        (saw_revoke, saw_evict)
    });

    let mut revoke = override_req(
        Some(OverrideTarget::Ip("203.0.113.10".into())),
        EnumValue::Known(RpcAction::ACTION_UNSPECIFIED),
        0,
    );
    revoke.priority = 99;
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
        hook.on_patch_dataset_ex(&patch, 1).expect("patch ex"),
        PatchHookResult {
            applied_upserts: 1,
            applied_deletes: 0,
            evicted_flows: 4,
        }
    );
    drop(hook);
    assert_eq!(worker.join().unwrap(), (true, true));
}
