//! End-to-end wire roundtrip tests for `thunderwall-rpc` over `ConnectRPC` (HTTP/2, JSON, gRPC, UDS).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use buffa::EnumValue;
use connectrpc::client::{ClientConfig, Http2Connection, HttpClient};
use connectrpc::http::Uri;
use connectrpc::{ErrorCode, Protocol};
use thunderwall_api::{Scope, TokenAuthorizer, TokenEntry};
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target as OverrideTarget;
use thunderwall_rpc::{
    Action, BindMode, BindValidationError, DEFAULT_ENGINE_VERSION, DataSetDelta, DataSetEntry,
    DataSetKind, FirewallControlClient, FirewallTelemetryClient, FlowEvent, FlowEventBatch,
    FlowKey, FlowOverrideRequest, FlowSummary, FlowVerdict, MAX_OVERRIDE_TTL_SEC, PortRange, Rule,
    RuleMode, RuleSetSnapshot, StatusRequest, TelemetrySubscribe, ThunderwallRpcService,
    build_router, build_router_for_service, serve_uds,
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
        Self::start_with_authorizer(None).await
    }

    async fn start_with_authorizer(authorizer: Option<TokenAuthorizer>) -> Self {
        let state = Arc::new(thunderwall_rpc::EngineState::default());
        let mut service = ThunderwallRpcService::new(Arc::clone(&state));
        if let Some(auth) = authorizer {
            service = service.with_authorizer(auth);
        }
        let router = build_router_for_service(service);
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
    for (ttl, send_rst, target, label) in [
        (
            0,
            true,
            Some(OverrideTarget::Ip("192.0.2.1".to_owned())),
            "revoke with send_rst",
        ),
        (
            MAX_OVERRIDE_TTL_SEC + 1,
            false,
            Some(OverrideTarget::Ip("192.0.2.1".to_owned())),
            "ttl too large",
        ),
        (60, false, None, "missing target"),
        (
            60,
            false,
            Some(OverrideTarget::Ip("not-an-ip".to_owned())),
            "invalid ip",
        ),
        (
            60,
            false,
            Some(OverrideTarget::Cidr("192.0.2.0/33".to_owned())),
            "ipv4 prefix > 32",
        ),
        (
            60,
            false,
            Some(OverrideTarget::Cidr("2001:db8::/129".to_owned())),
            "ipv6 prefix > 128",
        ),
        (
            60,
            false,
            Some(OverrideTarget::Cidr("192.0.2.0/+24".to_owned())),
            "signed prefix",
        ),
        (
            60,
            false,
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
                send_rst,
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
    let dir = tempfile::tempdir().expect("tempdir");
    let socket_path = dir.path().join("control.sock");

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

    let override_ok =
        BindMode::tcp_plaintext("192.168.1.10:9443".parse().expect("valid addr"), true)
            .expect("override allows non-loopback");
    assert!(override_ok.validate_bind().is_ok());

    assert_eq!(
        BindMode::tcp_plaintext("0.0.0.0:9443".parse().expect("valid addr"), false),
        Err(BindValidationError::NonLoopbackPlaintextRefused {
            bind: "0.0.0.0:9443".parse().expect("valid addr")
        })
    );

    let uds = BindMode::Uds {
        socket_path: "/run/thunderwall/control.sock".into(),
    };
    assert!(uds.validate_bind().is_ok());
}

fn valid_rule(id: &str, cel_expr: &str) -> Rule {
    Rule {
        priority: 10,
        id: id.to_owned(),
        dst_ports: vec![PortRange {
            start: 443,
            end: 443,
            ..PortRange::default()
        }],
        cel_expr: cel_expr.to_owned(),
        action: EnumValue::Known(Action::ACTION_DROP),
        mode: EnumValue::Known(RuleMode::RULE_MODE_ENFORCE),
        ..Rule::default()
    }
}

#[tokio::test]
async fn apply_rule_set_compiles_cel_and_preserves_previous_snapshot_on_failure() {
    let server = RunningServer::start().await;
    let uri = server.base_uri();
    let conn = Http2Connection::connect_plaintext(uri.clone())
        .await
        .expect("connect HTTP/2")
        .shared(32);
    let control = FirewallControlClient::new(conn, ClientConfig::new(uri));

    assert!(server.state.active_policy().is_none());

    let accepted = control
        .apply_rule_set(RuleSetSnapshot {
            version: "cel-v1".to_owned(),
            rules: vec![valid_rule("block-sni", "tls.sni == 'blocked.example'")],
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("apply valid CEL rule")
        .into_owned();
    assert!(accepted.accepted);
    assert_eq!(accepted.active_version, "cel-v1");
    assert_eq!(accepted.generation, 1);
    assert_eq!(accepted.error_code, "");

    let initial_snapshot = server
        .state
        .active_policy()
        .expect("compiled policy snapshot should be stored");
    assert_eq!(initial_snapshot.rule_count(), 1);
    assert_ne!(initial_snapshot.all_needed_facts(), 0);

    assert_invalid_cel_preserves_snapshot(&control, &server.state, &initial_snapshot).await;
    assert_invalid_argument_rules_rejected(&control).await;

    let next_ok = control
        .apply_rule_set(RuleSetSnapshot {
            version: "cel-v2".to_owned(),
            rules: vec![
                valid_rule("block-sni", "tls.sni == 'blocked.example'"),
                valid_rule("block-sni-2", "tls.sni == 'other.example'"),
            ],
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("apply second valid rule set")
        .into_owned();
    assert!(next_ok.accepted);
    assert_eq!(next_ok.active_version, "cel-v2");
    assert_eq!(next_ok.generation, 2);
    assert_eq!(server.state.active_rule_count(), 2);

    server.shutdown().await;
}

async fn assert_invalid_cel_preserves_snapshot(
    control: &SharedControlClient,
    state: &thunderwall_rpc::EngineState,
    initial_snapshot: &Arc<thunderwall_policy::PolicySnapshot>,
) {
    for (label, rule) in [
        ("type mismatch", valid_rule("bad-type", "tls.sni == 123")),
        (
            "unknown field",
            valid_rule("bad-field", "unknown.field == 'x'"),
        ),
        ("syntax error", valid_rule("bad-syntax", "(((")),
        (
            "invalid CIDR",
            Rule {
                src_cidrs: vec!["not-a-cidr".to_owned()],
                ..valid_rule("bad-cidr", "")
            },
        ),
    ] {
        let nack = control
            .apply_rule_set(RuleSetSnapshot {
                version: "cel-v2-bad".to_owned(),
                rules: vec![rule],
                ..RuleSetSnapshot::default()
            })
            .await
            .expect("apply invalid CEL rule")
            .into_owned();
        assert!(!nack.accepted, "expected NACK for {label}");
        assert_eq!(
            nack.error_code, "INVALID_CEL",
            "wrong error_code for {label}"
        );
        assert!(!nack.error_detail.is_empty(), "expected detail for {label}");
        assert_eq!(nack.active_version, "cel-v1", "version changed for {label}");
        assert_eq!(nack.generation, 1, "generation changed for {label}");

        let current = state
            .active_policy()
            .expect("previous snapshot must stay active");
        assert!(
            Arc::ptr_eq(initial_snapshot, &current),
            "snapshot replaced on failure for {label}"
        );
    }
}

async fn assert_invalid_argument_rules_rejected(control: &SharedControlClient) {
    for (label, rule) in [
        ("empty id", valid_rule("  ", "")),
        (
            "ip_proto overflow",
            Rule {
                ip_protos: vec![256],
                ..valid_rule("bad-proto", "")
            },
        ),
        (
            "unspecified action",
            Rule {
                action: EnumValue::Known(Action::ACTION_UNSPECIFIED),
                ..valid_rule("bad-action", "")
            },
        ),
        (
            "unspecified mode",
            Rule {
                mode: EnumValue::Known(RuleMode::RULE_MODE_UNSPECIFIED),
                ..valid_rule("bad-mode", "")
            },
        ),
    ] {
        let nack = control
            .apply_rule_set(RuleSetSnapshot {
                version: "arg-bad".to_owned(),
                rules: vec![rule],
                ..RuleSetSnapshot::default()
            })
            .await
            .expect("apply invalid argument rule")
            .into_owned();
        assert!(!nack.accepted, "expected NACK for {label}");
        assert_eq!(
            nack.error_code, "INVALID_ARGUMENT",
            "wrong code for {label}"
        );
        assert_eq!(nack.active_version, "cel-v1");
        assert_eq!(nack.generation, 1);
    }
}

fn sample_rule_req() -> RuleSetSnapshot {
    RuleSetSnapshot {
        version: "auth-v1".to_owned(),
        rules: vec![valid_rule("allow-sni", "tls.sni == 'ok.example'")],
        ..RuleSetSnapshot::default()
    }
}

fn sample_dataset_req() -> DataSetDelta {
    DataSetDelta {
        set_id: "intel-set".to_owned(),
        kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR),
        upserts: vec![DataSetEntry {
            key: "203.0.113.0/24".to_owned(),
            ..DataSetEntry::default()
        }],
        ..DataSetDelta::default()
    }
}

fn sample_override_req() -> FlowOverrideRequest {
    FlowOverrideRequest {
        target: Some(OverrideTarget::Ip("192.0.2.9".to_owned())),
        action: EnumValue::Known(Action::ACTION_DROP),
        ttl_sec: 60,
        ..FlowOverrideRequest::default()
    }
}

#[tokio::test]
async fn bearer_token_authorizer_enforces_rbac_over_http() {
    let authorizer = TokenAuthorizer::new([
        TokenEntry {
            token: "admin-tok".to_owned(),
            scope: Scope::Admin,
        },
        TokenEntry {
            token: "intel-tok".to_owned(),
            scope: Scope::Intel,
        },
        TokenEntry {
            token: "readonly-tok".to_owned(),
            scope: Scope::ReadOnly,
        },
    ]);
    let server = RunningServer::start_with_authorizer(Some(authorizer)).await;
    let uri = server.base_uri();
    let conn = Http2Connection::connect_plaintext(uri.clone())
        .await
        .expect("connect HTTP/2")
        .shared(32);

    let client_with = |auth_header: Option<&str>| {
        let mut cfg = ClientConfig::new(uri.clone());
        if let Some(val) = auth_header {
            cfg = cfg.with_default_header("authorization", val);
        }
        (
            FirewallControlClient::new(conn.clone(), cfg.clone()),
            FirewallTelemetryClient::new(conn.clone(), cfg),
        )
    };

    let (unauth_ctrl, unauth_tel) = client_with(None);
    let (bad_ctrl, _) = client_with(Some("Bearer wrong-tok"));
    let (malformed_ctrl, _) = client_with(Some("Basic admin-tok"));
    assert_unauthenticated_calls(
        &unauth_ctrl,
        &unauth_tel,
        &bad_ctrl,
        &malformed_ctrl,
        &server.state,
    )
    .await;

    let (ro_ctrl, ro_tel) = client_with(Some("Bearer readonly-tok"));
    assert_readonly_rbac(&ro_ctrl, &ro_tel, &server.state).await;

    let (intel_ctrl, intel_tel) = client_with(Some("Bearer intel-tok"));
    assert_intel_rbac(&intel_ctrl, &intel_tel, &server.state).await;

    let (admin_ctrl, admin_tel) = client_with(Some("Bearer admin-tok"));
    assert_admin_rbac(&admin_ctrl, &admin_tel, &server.state).await;

    server.shutdown().await;
}

async fn assert_unauthenticated_calls(
    unauth_ctrl: &SharedControlClient,
    unauth_tel: &SharedTelemetryClient,
    bad_ctrl: &SharedControlClient,
    malformed_ctrl: &SharedControlClient,
    state: &thunderwall_rpc::EngineState,
) {
    assert_eq!(
        unauth_ctrl
            .get_engine_status(StatusRequest::default())
            .await
            .expect_err("missing token must fail")
            .code,
        ErrorCode::Unauthenticated
    );
    let mut tel_stream = unauth_tel
        .stream_flow_events(TelemetrySubscribe::default())
        .await
        .expect("connect server stream envelope");
    assert_eq!(
        tel_stream
            .message::<FlowEventBatch>()
            .await
            .expect_err("missing token must fail telemetry stream")
            .code,
        ErrorCode::Unauthenticated
    );
    assert_eq!(state.subscriber_count(), 0);
    assert_eq!(
        bad_ctrl
            .get_engine_status(StatusRequest::default())
            .await
            .expect_err("wrong token must fail")
            .code,
        ErrorCode::Unauthenticated
    );
    assert_eq!(
        malformed_ctrl
            .get_engine_status(StatusRequest::default())
            .await
            .expect_err("malformed header must fail")
            .code,
        ErrorCode::Unauthenticated
    );
}

async fn assert_readonly_rbac(
    ctrl: &SharedControlClient,
    tel: &SharedTelemetryClient,
    state: &thunderwall_rpc::EngineState,
) {
    assert_eq!(
        ctrl.apply_rule_set(sample_rule_req())
            .await
            .expect_err("readonly ApplyRuleSet")
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        ctrl.patch_data_set(sample_dataset_req())
            .await
            .expect_err("readonly PatchDataSet")
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        ctrl.upsert_flow_override(sample_override_req())
            .await
            .expect_err("readonly UpsertFlowOverride")
            .code,
        ErrorCode::PermissionDenied
    );
    assert!(
        ctrl.get_engine_status(StatusRequest::default())
            .await
            .is_ok()
    );
    assert_stream_authorized(tel, state, "readonly").await;
}

async fn assert_intel_rbac(
    ctrl: &SharedControlClient,
    tel: &SharedTelemetryClient,
    state: &thunderwall_rpc::EngineState,
) {
    // Per `thunderwall_api::Scope::Intel`: PatchDataSet, UpsertFlowOverride,
    // GetEngineStatus, and StreamFlowEvents are allowed; ApplyRuleSet is denied.
    assert_eq!(
        ctrl.apply_rule_set(sample_rule_req())
            .await
            .expect_err("intel ApplyRuleSet")
            .code,
        ErrorCode::PermissionDenied
    );
    assert!(
        ctrl.patch_data_set(sample_dataset_req())
            .await
            .expect("intel PatchDataSet")
            .into_owned()
            .accepted
    );
    assert!(
        ctrl.upsert_flow_override(sample_override_req())
            .await
            .expect("intel UpsertFlowOverride per Scope::Intel")
            .into_owned()
            .accepted
    );
    assert!(
        ctrl.get_engine_status(StatusRequest::default())
            .await
            .is_ok()
    );
    assert_stream_authorized(tel, state, "intel").await;
}

async fn assert_admin_rbac(
    ctrl: &SharedControlClient,
    tel: &SharedTelemetryClient,
    state: &thunderwall_rpc::EngineState,
) {
    assert!(
        ctrl.apply_rule_set(sample_rule_req())
            .await
            .expect("admin ApplyRuleSet")
            .into_owned()
            .accepted
    );
    assert!(
        ctrl.patch_data_set(sample_dataset_req())
            .await
            .expect("admin PatchDataSet")
            .into_owned()
            .accepted
    );
    assert!(
        ctrl.upsert_flow_override(sample_override_req())
            .await
            .expect("admin UpsertFlowOverride")
            .into_owned()
            .accepted
    );
    let status = ctrl
        .get_engine_status(StatusRequest::default())
        .await
        .expect("admin GetEngineStatus")
        .into_owned();
    assert_eq!(status.active_policy_version, "auth-v1");
    assert_eq!(status.policy_generation, 1);
    assert_stream_authorized(tel, state, "admin").await;
}

async fn assert_stream_authorized(
    telemetry: &SharedTelemetryClient,
    state: &thunderwall_rpc::EngineState,
    label: &str,
) {
    let mut stream = telemetry
        .stream_flow_events(TelemetrySubscribe::default())
        .await
        .unwrap_or_else(|err| panic!("{label} stream open failed: {err:?}"));
    tokio::time::timeout(Duration::from_secs(2), async {
        while state.subscriber_count() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} stream did not subscribe"));
    assert_eq!(
        state.publish_event_batch(FlowEventBatch {
            events: vec![FlowEvent {
                flow_id: 77,
                payload: Some(EventPayload::Verdict(Box::new(FlowVerdict {
                    action: EnumValue::Known(Action::ACTION_DROP),
                    ..FlowVerdict::default()
                }))),
                ..FlowEvent::default()
            }],
            ..FlowEventBatch::default()
        }),
        1
    );
    let msg = tokio::time::timeout(Duration::from_secs(2), stream.message::<FlowEventBatch>())
        .await
        .unwrap_or_else(|_| panic!("{label} stream timed out"))
        .unwrap_or_else(|err| panic!("{label} stream returned error: {err:?}"))
        .unwrap_or_else(|| panic!("{label} stream ended early"))
        .to_owned_message();
    assert_eq!(msg.events.len(), 1);
    drop(stream);
    tokio::time::timeout(Duration::from_secs(2), async {
        while state.subscriber_count() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} stream did not unsubscribe"));
}

#[tokio::test]
async fn stream_flow_events_chunks_batches_by_max_batch_size_without_double_counting_drops() {
    let server = RunningServer::start().await;
    let uri = server.base_uri();
    let conn = Http2Connection::connect_plaintext(uri.clone())
        .await
        .expect("connect HTTP/2")
        .shared(16);
    let telemetry = FirewallTelemetryClient::new(conn, ClientConfig::new(uri));

    let mut stream = telemetry
        .stream_flow_events(TelemetrySubscribe {
            include_allow_verdicts: false,
            include_interim_updates: false,
            include_summaries: true,
            max_batch_size: 2,
            ..TelemetrySubscribe::default()
        })
        .await
        .expect("subscribe StreamFlowEvents");

    tokio::time::timeout(Duration::from_secs(2), async {
        while server.state.subscriber_count() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("subscriber did not register");

    let mut events = Vec::new();
    // Filtered out before chunking so remaining event count is 5.
    events.push(FlowEvent {
        flow_id: 999,
        payload: Some(EventPayload::Verdict(Box::new(FlowVerdict {
            action: EnumValue::Known(Action::ACTION_ALLOW),
            ..FlowVerdict::default()
        }))),
        ..FlowEvent::default()
    });
    for flow_id in 1..=5u64 {
        events.push(FlowEvent {
            flow_id,
            payload: Some(EventPayload::Verdict(Box::new(FlowVerdict {
                action: EnumValue::Known(Action::ACTION_DROP),
                ..FlowVerdict::default()
            }))),
            ..FlowEvent::default()
        });
    }

    assert_eq!(
        server.state.publish_event_batch(FlowEventBatch {
            sequence: 42,
            events,
            dropped_low_prio_since_last: 11,
            dropped_high_prio_since_last: 3,
            ..FlowEventBatch::default()
        }),
        1
    );

    let mut chunks = Vec::new();
    for _ in 0..3 {
        let batch =
            tokio::time::timeout(Duration::from_secs(2), stream.message::<FlowEventBatch>())
                .await
                .expect("timed out waiting for chunk")
                .expect("stream error")
                .expect("stream ended early")
                .to_owned_message();
        chunks.push(batch);
    }

    let lengths: Vec<usize> = chunks.iter().map(|b| b.events.len()).collect();
    assert_eq!(lengths, vec![2, 2, 1]);
    let flow_ids: Vec<u64> = chunks
        .iter()
        .flat_map(|b| b.events.iter().map(|e| e.flow_id))
        .collect();
    assert_eq!(flow_ids, vec![1, 2, 3, 4, 5]);
    assert!(chunks.iter().all(|b| b.sequence == 42));
    assert_eq!(chunks[0].dropped_low_prio_since_last, 11);
    assert_eq!(chunks[0].dropped_high_prio_since_last, 3);
    assert_eq!(chunks[1].dropped_low_prio_since_last, 0);
    assert_eq!(chunks[1].dropped_high_prio_since_last, 0);
    assert_eq!(chunks[2].dropped_low_prio_since_last, 0);
    assert_eq!(chunks[2].dropped_high_prio_since_last, 0);

    drop(stream);
    server.shutdown().await;
}
