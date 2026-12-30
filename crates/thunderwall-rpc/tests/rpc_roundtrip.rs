//! End-to-end wire roundtrip tests for `thunderwall-rpc` over `ConnectRPC` (HTTP/2, JSON, gRPC, UDS).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use buffa::EnumValue;
use connectrpc::Protocol;
use connectrpc::client::{ClientConfig, Http2Connection, HttpClient};
use connectrpc::http::Uri;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target as OverrideTarget;
use thunderwall_rpc::{
    Action, BindMode, BindValidationError, DEFAULT_ENGINE_VERSION, DataSetDelta, DataSetEntry,
    DataSetKind, FirewallControlClient, FirewallTelemetryClient, FlowEvent, FlowEventBatch,
    FlowKey, FlowOverrideRequest, FlowSummary, FlowVerdict, MAX_OVERRIDE_TTL_SEC, PortRange, Rule,
    RuleMode, RuleSetSnapshot, StatusRequest, TelemetrySubscribe, build_router, serve_uds,
};
use tokio::sync::oneshot;

struct RunningServer {
    addr: SocketAddr,
    state: Arc<thunderwall_rpc::EngineState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
}

impl RunningServer {
    async fn start() -> Self {
        let state = Arc::new(thunderwall_rpc::EngineState::default());
        let router = build_router(Arc::clone(&state));
        let bound = connectrpc::Server::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral loopback port");
        let addr = bound.local_addr().expect("read bound local_addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            bound
                .serve_with_graceful_shutdown(router, async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            task,
        }
    }

    fn base_uri(&self) -> Uri {
        format!("http://{}", self.addr)
            .parse()
            .expect("valid base URI")
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let res = tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .expect("server shutdown timed out")
            .expect("server task panicked");
        res.expect("server returned error");
    }
}

#[tokio::test]
async fn rpc_roundtrip_unary_and_streaming() {
    let server = RunningServer::start().await;
    let uri = server.base_uri();

    let conn = Http2Connection::connect_plaintext(uri.clone())
        .await
        .expect("connect HTTP/2 plaintext to test server")
        .shared(64);
    let control = FirewallControlClient::new(conn.clone(), ClientConfig::new(uri.clone()));
    let telemetry = FirewallTelemetryClient::new(conn, ClientConfig::new(uri));

    assert_apply_rule_set(&control).await;
    assert_patch_data_set(&control, &server.state).await;
    assert_upsert_flow_override(&control, &server.state).await;
    assert_engine_status(&control).await;
    assert_stream_flow_events(&telemetry, &server.state).await;

    server.shutdown().await;
}

type SharedControlClient = FirewallControlClient<connectrpc::client::SharedHttp2Connection>;
type SharedTelemetryClient = FirewallTelemetryClient<connectrpc::client::SharedHttp2Connection>;

async fn assert_apply_rule_set(control: &SharedControlClient) {
    let nack_empty = control
        .apply_rule_set(RuleSetSnapshot {
            version: "   ".to_owned(),
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("empty version RPC call")
        .into_owned();
    assert!(!nack_empty.accepted);
    assert_eq!(nack_empty.error_code, "INVALID_ARGUMENT");
    assert_eq!(nack_empty.generation, 0);

    let nack_port = control
        .apply_rule_set(RuleSetSnapshot {
            version: "v1".to_owned(),
            rules: vec![Rule {
                id: "bad-port".to_owned(),
                dst_ports: vec![PortRange {
                    start: 443,
                    end: 80,
                    ..PortRange::default()
                }],
                ..Rule::default()
            }],
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("inverted port RPC call")
        .into_owned();
    assert!(!nack_port.accepted);
    assert_eq!(nack_port.error_code, "INVALID_ARGUMENT");
    assert_eq!(nack_port.generation, 0);

    let nack_port_overflow = control
        .apply_rule_set(RuleSetSnapshot {
            version: "v1".to_owned(),
            rules: vec![Rule {
                id: "overflow-port".to_owned(),
                dst_ports: vec![PortRange {
                    start: 80,
                    end: 70_000,
                    ..PortRange::default()
                }],
                ..Rule::default()
            }],
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("overflow port RPC call")
        .into_owned();
    assert!(!nack_port_overflow.accepted);
    assert_eq!(nack_port_overflow.error_code, "INVALID_ARGUMENT");

    let ack = control
        .apply_rule_set(RuleSetSnapshot {
            version: "2026.12.30-r1".to_owned(),
            rules: vec![Rule {
                priority: 10,
                id: "deny-quic".to_owned(),
                dst_ports: vec![PortRange {
                    start: 443,
                    end: 443,
                    ..PortRange::default()
                }],
                action: EnumValue::Known(Action::ACTION_DROP),
                mode: EnumValue::Known(RuleMode::RULE_MODE_ENFORCE),
                ..Rule::default()
            }],
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("valid apply_rule_set RPC call")
        .into_owned();
    assert!(ack.accepted);
    assert_eq!(ack.active_version, "2026.12.30-r1");
    assert_eq!(ack.generation, 1);
    assert_eq!(ack.error_code, "");
}

async fn assert_patch_data_set(
    control: &SharedControlClient,
    state: &thunderwall_rpc::EngineState,
) {
    let patch_empty_id = control
        .patch_data_set(DataSetDelta {
            set_id: String::new(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR),
            ..DataSetDelta::default()
        })
        .await
        .expect("patch empty set_id")
        .into_owned();
    assert!(!patch_empty_id.accepted);
    assert_eq!(patch_empty_id.revision, 0);

    let patch_unspec = control
        .patch_data_set(DataSetDelta {
            set_id: "block-cidrs".to_owned(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_UNSPECIFIED),
            ..DataSetDelta::default()
        })
        .await
        .expect("patch unspecified kind")
        .into_owned();
    assert!(!patch_unspec.accepted);
    assert_eq!(patch_unspec.revision, 0);

    let patch_ok = control
        .patch_data_set(DataSetDelta {
            set_id: "block-cidrs".to_owned(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR),
            upserts: vec![
                DataSetEntry {
                    key: "198.51.100.0/24".to_owned(),
                    tag_bits: 1,
                    ttl_sec: 300,
                    ..DataSetEntry::default()
                },
                DataSetEntry {
                    key: "203.0.113.0/24".to_owned(),
                    tag_bits: 2,
                    ttl_sec: 300,
                    ..DataSetEntry::default()
                },
            ],
            ..DataSetDelta::default()
        })
        .await
        .expect("patch upsert")
        .into_owned();
    assert!(patch_ok.accepted);
    assert_eq!(patch_ok.revision, 1);
    assert_eq!(patch_ok.applied_upserts, 2);
    assert_eq!(patch_ok.applied_deletes, 0);

    let patch_del = control
        .patch_data_set(DataSetDelta {
            set_id: "block-cidrs".to_owned(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR),
            deletes: vec!["198.51.100.0/24".to_owned(), "missing".to_owned()],
            ..DataSetDelta::default()
        })
        .await
        .expect("patch delete")
        .into_owned();
    assert!(patch_del.accepted);
    assert_eq!(patch_del.revision, 2);
    assert_eq!(patch_del.applied_deletes, 1);
    assert_eq!(state.dataset_len("block-cidrs"), Some(1));

    let patch_mismatch = control
        .patch_data_set(DataSetDelta {
            set_id: "block-cidrs".to_owned(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_DOMAIN),
            ..DataSetDelta::default()
        })
        .await
        .expect("patch kind mismatch")
        .into_owned();
    assert!(!patch_mismatch.accepted);
    assert_eq!(patch_mismatch.revision, 2);

    let patch_replace = control
        .patch_data_set(DataSetDelta {
            set_id: "block-cidrs".to_owned(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR),
            replace_all: true,
            upserts: vec![DataSetEntry {
                key: "192.0.2.0/24".to_owned(),
                ..DataSetEntry::default()
            }],
            ..DataSetDelta::default()
        })
        .await
        .expect("patch replace_all")
        .into_owned();
    assert!(patch_replace.accepted);
    assert_eq!(patch_replace.revision, 3);
    assert_eq!(state.dataset_len("block-cidrs"), Some(1));
}

async fn assert_upsert_flow_override(
    control: &SharedControlClient,
    state: &thunderwall_rpc::EngineState,
) {
    assert_upsert_flow_override_rejects(control).await;
    assert_upsert_flow_override_accepts(control, state).await;
}

async fn assert_upsert_flow_override_rejects(control: &SharedControlClient) {
    for (ttl, target, label) in [
        (
            0,
            Some(OverrideTarget::Ip("192.0.2.1".to_owned())),
            "zero ttl",
        ),
        (
            MAX_OVERRIDE_TTL_SEC + 1,
            Some(OverrideTarget::Ip("192.0.2.1".to_owned())),
            "ttl too large",
        ),
        (60, None, "missing target"),
        (
            60,
            Some(OverrideTarget::Ip("not-an-ip".to_owned())),
            "invalid ip",
        ),
        (
            60,
            Some(OverrideTarget::Cidr("192.0.2.0/33".to_owned())),
            "ipv4 prefix > 32",
        ),
        (
            60,
            Some(OverrideTarget::Cidr("2001:db8::/129".to_owned())),
            "ipv6 prefix > 128",
        ),
        (
            60,
            Some(OverrideTarget::Cidr("192.0.2.0/+24".to_owned())),
            "signed prefix",
        ),
        (
            60,
            Some(OverrideTarget::Flow(Box::new(FlowKey {
                src_ip: vec![1, 2, 3],
                dst_ip: vec![192, 0, 2, 1],
                ..FlowKey::default()
            }))),
            "invalid flow src_ip len",
        ),
    ] {
        let resp = control
            .upsert_flow_override(FlowOverrideRequest {
                target,
                action: EnumValue::Known(Action::ACTION_DROP),
                ttl_sec: ttl,
                ..FlowOverrideRequest::default()
            })
            .await
            .expect("override validation RPC")
            .into_owned();
        assert!(!resp.accepted, "expected rejection for {label}");
        assert_eq!(resp.override_id, 0, "expected override_id=0 for {label}");
    }
}

async fn assert_upsert_flow_override_accepts(
    control: &SharedControlClient,
    state: &thunderwall_rpc::EngineState,
) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs();
    let ov1 = control
        .upsert_flow_override(FlowOverrideRequest {
            target: Some(OverrideTarget::Ip("192.0.2.42".to_owned())),
            action: EnumValue::Known(Action::ACTION_DROP),
            ttl_sec: 120,
            reason: "incident-1".to_owned(),
            ..FlowOverrideRequest::default()
        })
        .await
        .expect("valid IPv4 override")
        .into_owned();
    assert!(ov1.accepted);
    assert_eq!(ov1.override_id, 1);
    assert!(ov1.expire_unix_sec >= now + 120);

    let ov2 = control
        .upsert_flow_override(FlowOverrideRequest {
            target: Some(OverrideTarget::Cidr("2001:db8::/32".to_owned())),
            action: EnumValue::Known(Action::ACTION_DROP),
            ttl_sec: MAX_OVERRIDE_TTL_SEC,
            ..FlowOverrideRequest::default()
        })
        .await
        .expect("valid IPv6 CIDR override")
        .into_owned();
    assert!(ov2.accepted);
    assert_eq!(ov2.override_id, 2);

    let ov3 = control
        .upsert_flow_override(FlowOverrideRequest {
            target: Some(OverrideTarget::Flow(Box::new(FlowKey {
                src_ip: vec![192, 0, 2, 10],
                dst_ip: vec![198, 51, 100, 20],
                src_port: 54321,
                dst_port: 443,
                ip_proto: 6,
                ..FlowKey::default()
            }))),
            action: EnumValue::Known(Action::ACTION_DROP),
            ttl_sec: 60,
            ..FlowOverrideRequest::default()
        })
        .await
        .expect("valid FlowKey override")
        .into_owned();
    assert!(ov3.accepted);
    assert_eq!(ov3.override_id, 3);
    assert_eq!(state.override_count(), 3);
}

async fn assert_engine_status(control: &SharedControlClient) {
    let status = control
        .get_engine_status(StatusRequest::default())
        .await
        .expect("get_engine_status RPC")
        .into_owned();
    assert_eq!(status.engine_version, DEFAULT_ENGINE_VERSION);
    assert_eq!(status.active_policy_version, "2026.12.30-r1");
    assert_eq!(status.policy_generation, 1);
    assert!(!status.degraded);
    assert_eq!(status.workers.len(), 1);
}

async fn assert_stream_flow_events(
    telemetry: &SharedTelemetryClient,
    state: &thunderwall_rpc::EngineState,
) {
    let mut stream = telemetry
        .stream_flow_events(TelemetrySubscribe {
            include_allow_verdicts: false,
            include_interim_updates: false,
            include_summaries: true,
            max_batch_size: 16,
            ..TelemetrySubscribe::default()
        })
        .await
        .expect("subscribe StreamFlowEvents");

    let ready = tokio::time::timeout(Duration::from_secs(2), async {
        while state.subscriber_count() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(ready.is_ok(), "subscriber did not register on server");

    let sent = state.publish_event_batch(FlowEventBatch {
        sequence: 7,
        events: vec![
            FlowEvent {
                flow_id: 1001,
                timestamp_unix_ms: 1_767_000_000_000,
                payload: Some(EventPayload::Verdict(Box::new(FlowVerdict {
                    action: EnumValue::Known(Action::ACTION_ALLOW),
                    tls_sni: "filtered-allow.example".to_owned(),
                    ..FlowVerdict::default()
                }))),
                ..FlowEvent::default()
            },
            FlowEvent {
                flow_id: 1002,
                timestamp_unix_ms: 1_767_000_000_001,
                payload: Some(EventPayload::Verdict(Box::new(FlowVerdict {
                    action: EnumValue::Known(Action::ACTION_DROP),
                    tls_sni: "blocked.example".to_owned(),
                    ..FlowVerdict::default()
                }))),
                ..FlowEvent::default()
            },
            FlowEvent {
                flow_id: 1002,
                timestamp_unix_ms: 1_767_000_000_500,
                payload: Some(EventPayload::Summary(Box::new(FlowSummary {
                    final_action: EnumValue::Known(Action::ACTION_DROP),
                    total_packets: 12,
                    total_bytes: 1_440,
                    close_reason: "policy_drop".to_owned(),
                    ..FlowSummary::default()
                }))),
                ..FlowEvent::default()
            },
        ],
        ..FlowEventBatch::default()
    });
    assert_eq!(sent, 1);

    let received = tokio::time::timeout(Duration::from_secs(2), stream.message::<FlowEventBatch>())
        .await
        .expect("timed out waiting for streamed FlowEventBatch")
        .expect("stream returned RPC error")
        .expect("stream ended unexpectedly")
        .to_owned_message();
    assert_eq!(received.sequence, 7);
    assert_eq!(received.events.len(), 2);
    assert_eq!(received.events[0].flow_id, 1002);
    match received.events[0].payload.as_ref() {
        Some(EventPayload::Verdict(v)) => assert_eq!(v.tls_sni, "blocked.example"),
        other => panic!("expected Verdict payload, got {other:?}"),
    }
    match received.events[1].payload.as_ref() {
        Some(EventPayload::Summary(s)) => assert_eq!(s.close_reason, "policy_drop"),
        other => panic!("expected Summary payload, got {other:?}"),
    }

    drop(stream);
}

#[tokio::test]
async fn rpc_supports_connect_json_and_grpc_protocols() {
    let server = RunningServer::start().await;
    let uri = server.base_uri();

    // Connect JSON over HTTP/1.1
    let http1 = HttpClient::plaintext();
    let json_client = FirewallControlClient::new(http1, ClientConfig::new(uri.clone()).json());
    let applied = json_client
        .apply_rule_set(RuleSetSnapshot {
            version: "json-v1".to_owned(),
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("Connect JSON ApplyRuleSet")
        .into_owned();
    assert!(applied.accepted);
    assert_eq!(applied.active_version, "json-v1");
    assert_eq!(applied.generation, 1);

    // gRPC (protobuf) over HTTP/2
    let h2 = Http2Connection::connect_plaintext(uri.clone())
        .await
        .expect("connect HTTP/2 for gRPC")
        .shared(16);
    let grpc_client = FirewallControlClient::new(
        h2,
        ClientConfig::new(uri).with_protocol(Protocol::Grpc).proto(),
    );
    let status = grpc_client
        .get_engine_status(StatusRequest::default())
        .await
        .expect("gRPC GetEngineStatus")
        .into_owned();
    assert_eq!(status.active_policy_version, "json-v1");
    assert_eq!(status.policy_generation, 1);

    server.shutdown().await;
}

#[tokio::test]
async fn uds_server_roundtrip_and_cleanup() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let socket_path = std::env::temp_dir().join(format!(
        "thunderwall-rpc-test-{}-{nonce}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&socket_path);

    let state = Arc::new(thunderwall_rpc::EngineState::default());
    let router = build_router(state);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let serve_path = socket_path.clone();
    let task = tokio::spawn(async move {
        serve_uds(&serve_path, router, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        while !socket_path.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("UDS socket did not appear");

    let authority: Uri = "http://localhost".parse().expect("valid authority URI");
    let conn = Http2Connection::connect_unix(&socket_path, authority.clone())
        .await
        .expect("connect over UDS")
        .shared(16);
    let client = FirewallControlClient::new(conn, ClientConfig::new(authority));
    let status = client
        .get_engine_status(StatusRequest::default())
        .await
        .expect("UDS GetEngineStatus")
        .into_owned();
    assert_eq!(status.engine_version, DEFAULT_ENGINE_VERSION);

    let _ = shutdown_tx.send(());
    task.await
        .expect("UDS task panicked")
        .expect("UDS server error");
    assert!(
        !socket_path.exists(),
        "UDS socket file should be removed on graceful shutdown"
    );
}

#[test]
fn publish_event_batch_never_blocks_without_subscribers() {
    let state = thunderwall_rpc::EngineState::new("0.1.0-test", 4);
    for _ in 0..100 {
        assert_eq!(state.publish_event_batch(FlowEventBatch::default()), 0);
    }
}

#[test]
fn bind_mode_refuses_non_loopback_plaintext_by_default() {
    let lo_v4 = BindMode::TcpPlaintext {
        bind: "127.0.0.1:9443".parse().expect("valid addr"),
        unsafe_allow_plaintext_bind: false,
    };
    assert!(lo_v4.validate_bind().is_ok());

    let lo_v6 = BindMode::TcpPlaintext {
        bind: "[::1]:9443".parse().expect("valid addr"),
        unsafe_allow_plaintext_bind: false,
    };
    assert!(lo_v6.validate_bind().is_ok());

    let lan = BindMode::TcpPlaintext {
        bind: "0.0.0.0:9443".parse().expect("valid addr"),
        unsafe_allow_plaintext_bind: false,
    };
    assert_eq!(
        lan.validate_bind(),
        Err(BindValidationError::NonLoopbackPlaintextRefused {
            bind: "0.0.0.0:9443".parse().expect("valid addr")
        })
    );

    let any_v6 = BindMode::TcpPlaintext {
        bind: "[::]:9443".parse().expect("valid addr"),
        unsafe_allow_plaintext_bind: false,
    };
    assert!(any_v6.validate_bind().is_err());

    let override_ok = BindMode::TcpPlaintext {
        bind: "192.168.1.10:9443".parse().expect("valid addr"),
        unsafe_allow_plaintext_bind: true,
    };
    assert!(override_ok.validate_bind().is_ok());

    let uds = BindMode::Uds {
        socket_path: "/run/thunderwall/control.sock".into(),
    };
    assert!(uds.validate_bind().is_ok());
}
