//! Integration tests for Wave 19 ops hardening:
//! Prometheus `/metrics`, mTLS certificate hot-rotation (zero dropped live sessions + LKG guard),
//! and outbound reverse `ConnectRPC` tunnel (plaintext + mTLS, RBAC, telemetry, auto-reconnect).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use buffa::EnumValue;
use connectrpc::client::ClientConfig;
use connectrpc::http::Uri;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType};
use thunderwall_api::{Scope, TokenAuthorizer, TokenEntry, ValidatedOverride};
use thunderwall_policy::PolicySnapshot;
use thunderwall_rpc::metrics::{MetricsConfig, render_prometheus_metrics, serve_metrics_listener};
use thunderwall_rpc::reverse::{
    ControllerEndpoint, ReverseAgentConfig, ReverseAgentId, ReverseTunnelAcceptor,
    run_reverse_agent,
};
use thunderwall_rpc::tls::{
    ClientCertKeyPair, HotReloadClientTls, HotReloadServerTls, TlsClientConfig, TlsServerConfig,
    connect_h2_tls, serve_tls_listener,
};
use thunderwall_rpc::{
    Action, ApplyHookResult, ControlPlaneHook, DataSetPatch, EngineState, FirewallControlClient,
    FirewallTelemetryClient, FlowEvent, FlowEventBatch, FlowOverrideRequest, HookError,
    PatchHookResult, StatusRequest, TelemetrySubscribe, ThunderwallRpcService, WorkerStatus,
    build_router_for_service,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot, watch};

#[derive(Debug, Default)]
struct RecordingHook {
    overrides: Mutex<Vec<ValidatedOverride>>,
}

impl ControlPlaneHook for RecordingHook {
    fn on_apply_policy(
        &self,
        _version: &str,
        _generation: u32,
        _snapshot: &PolicySnapshot,
        _evict_existing: bool,
    ) -> Result<ApplyHookResult, HookError> {
        Ok(ApplyHookResult::default())
    }

    fn on_upsert_override(
        &self,
        _override_id: u64,
        req: &ValidatedOverride,
    ) -> Result<(), HookError> {
        self.overrides.lock().expect("lock").push(req.clone());
        Ok(())
    }

    fn on_patch_dataset(
        &self,
        _req: DataSetPatch,
        _next_revision: u64,
    ) -> Result<PatchHookResult, HookError> {
        Ok(PatchHookResult::default())
    }
}

fn generate_ca_and_leaves(cn_suffix: &str) -> (String, String, String, String, String) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, format!("tw-ca-{cn_suffix}"));
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).expect("srv params");
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().expect("ip")));
    srv_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, format!("tw-srv-{cn_suffix}"));
    let srv_key = KeyPair::generate().expect("srv key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .expect("srv cert");

    let mut cli_params = CertificateParams::new(vec![format!("tw-cli-{cn_suffix}")]).expect("cli");
    cli_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, format!("tw-cli-{cn_suffix}"));
    let cli_key = KeyPair::generate().expect("cli key");
    let cli_cert = cli_params
        .signed_by(&cli_key, &ca_issuer)
        .expect("cli cert");

    (
        ca_cert.pem(),
        srv_cert.pem(),
        srv_key.serialize_pem(),
        cli_cert.pem(),
        cli_key.serialize_pem(),
    )
}

async fn send_http(addr: std::net::SocketAddr, req: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    let text = String::from_utf8(buf).expect("utf8");
    let (head, body) = text.split_once("\r\n\r\n").expect("http split");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status");
    (status, head.to_owned(), body.to_owned())
}

fn metrics_fixture() -> Arc<EngineState> {
    let state = Arc::new(EngineState::new("0.1.0\"test\\\n", 16));
    state.record_tls_cert_loaded(2, true);
    state.set_reverse_tunnel_connected(true);
    state.inc_reverse_tunnel_reconnects();
    state.set_runtime_status(thunderwall_rpc::RuntimeStatus {
        degraded: true,
        rss_bytes: 12_345,
        snapshot_generation: 6,
        flow_stats: Some(thunderwall_rpc::FlowStatsStatus {
            tracked: 123,
            overflow: 7,
            scan_errors: 2,
            reaped: 8,
            last_scan_us: 404,
            dropped_events: 9,
            ..Default::default()
        }),
        active_overrides: None,
        workers: vec![WorkerStatus {
            worker_id: 1,
            last_heartbeat_age_ms: 17,
            overloaded: false,
            rx_packets: 99,
            tx_packets: 20,
            drop_packets: 21,
            verdict_errors: 22,
            tx_errors: 23,
            offload_errors: 24,
            rst_requested: 25,
            rst_submitted: 26,
            fragments_buffered: 27,
            fragment_drops: 28,
            active_flows: 5,
            stage2_flows: 2,
            snapshot_generation: 5,
            pending_allows: 12,
            reassembly_pages: 4,
            dropped_low_prio_events: 3,
            dropped_high_prio_events: 1,
            ..WorkerStatus::default()
        }],
    });

    state
}

#[tokio::test]
async fn prometheus_metrics_validates_bind_and_serves_text_exposition() {
    let non_lo = MetricsConfig {
        bind: "0.0.0.0:19100".parse().unwrap(),
        unsafe_allow_non_loopback: false,
    };
    assert!(non_lo.validate().is_err());
    let non_lo_ok = MetricsConfig {
        unsafe_allow_non_loopback: true,
        ..non_lo
    };
    assert!(non_lo_ok.validate().is_ok());

    let state = metrics_fixture();
    let direct = render_prometheus_metrics(&state);
    assert!(direct.contains(r#"thunderwall_build_info{version="0.1.0\"test\\\n"} 1"#));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (sd_tx, sd_rx) = oneshot::channel::<()>();
    let srv_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        serve_metrics_listener(listener, srv_state, async move {
            let _ = sd_rx.await;
        })
        .await
    });

    let (code, head, body) =
        send_http(addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(code, 200);
    assert!(
        head.to_ascii_lowercase()
            .contains("text/plain; version=0.0.4; charset=utf-8")
    );
    assert!(head.to_ascii_lowercase().contains("connection: close"));
    for expected in [
        "thunderwall_process_resident_memory_bytes 12345",
        "thunderwall_engine_degraded 1",
        "thunderwall_snapshot_generation 6",
        "thunderwall_stats_tracked 123",
        "thunderwall_stats_overflow_total 7",
        "thunderwall_stats_scan_errors_total 2",
        "thunderwall_stats_reaped_total 8",
        "thunderwall_stats_last_scan_microseconds 404",
        "thunderwall_stats_dropped_events_total 9",
        r#"thunderwall_worker_snapshot_generation{worker_id="1"} 5"#,
        r#"thunderwall_worker_pending_allows{worker_id="1"} 12"#,
        r#"thunderwall_worker_reassembly_pages{worker_id="1"} 4"#,
        r#"thunderwall_worker_tx_packets_total{worker_id="1"} 20"#,
        r#"thunderwall_worker_drop_packets_total{worker_id="1"} 21"#,
        r#"thunderwall_worker_verdict_errors_total{worker_id="1"} 22"#,
        r#"thunderwall_worker_tx_errors_total{worker_id="1"} 23"#,
        r#"thunderwall_worker_offload_errors_total{worker_id="1"} 24"#,
        r#"thunderwall_worker_rst_requested_total{worker_id="1"} 25"#,
        r#"thunderwall_worker_rst_submitted_total{worker_id="1"} 26"#,
        r#"thunderwall_worker_fragments_buffered_total{worker_id="1"} 27"#,
        r#"thunderwall_worker_fragment_drops_total{worker_id="1"} 28"#,
        "thunderwall_tls_cert_generation 2",
        "thunderwall_tls_cert_reload_total 1",
        "thunderwall_reverse_tunnel_connected 1",
        "thunderwall_reverse_tunnel_reconnects_total 1",
        r#"thunderwall_worker_rx_packets_total{worker_id="1"} 99"#,
        r#"thunderwall_worker_active_flows{worker_id="1"} 5"#,
        r#"thunderwall_worker_dropped_low_prio_events_total{worker_id="1"} 3"#,
        r#"thunderwall_worker_dropped_high_prio_events_total{worker_id="1"} 1"#,
    ] {
        assert!(body.contains(expected), "missing {expected} in:\n{body}");
    }

    let (code, head, body) = send_http(
        addr,
        "GET /metrics?ignored=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(code, 200);
    assert!(head.to_ascii_lowercase().contains("connection: close"));
    assert!(body.contains("thunderwall_build_info"));

    let (code, head, body) =
        send_http(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(code, 200);
    assert!(
        head.to_ascii_lowercase()
            .contains("text/plain; charset=utf-8")
    );
    assert!(head.to_ascii_lowercase().contains("connection: close"));
    assert_eq!(body, "ok\n");

    let (code, _, body) =
        send_http(addr, "POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(code, 405);
    assert_eq!(body, "method not allowed\n");

    let (code, _, body) = send_http(addr, "GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(code, 404);
    assert_eq!(body, "not found\n");

    let big_hdr = "a".repeat(9 * 1024);
    let oversized_req =
        format!("GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Pad: {big_hdr}\r\n\r\n");
    let (code, _, _) = send_http(addr, &oversized_req).await;
    assert!(matches!(code, 400 | 431), "unexpected status {code}");

    let _ = sd_tx.send(());
    task.await.expect("join").expect("ok");
}

#[tokio::test]
#[expect(clippy::too_many_lines)]
async fn mtls_hot_rotation_preserves_live_session_guards_lkg_and_swaps_ca() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    let (ca1, srv1_c, srv1_k, cli1_c, cli1_k) = generate_ca_and_leaves("1");
    let (ca2, srv2_c, srv2_k, cli2_c, cli2_k) = generate_ca_and_leaves("2");

    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    let ca_path = dir.join("client-ca.crt");
    let c1_cert = dir.join("cli1.crt");
    let c1_key = dir.join("cli1.key");
    let c2_cert = dir.join("cli2.crt");
    let c2_key = dir.join("cli2.key");
    let s_ca1 = dir.join("ca1.crt");
    let s_ca2 = dir.join("ca2.crt");
    std::fs::write(&cert_path, &srv1_c).unwrap();
    std::fs::write(&key_path, &srv1_k).unwrap();
    std::fs::write(&ca_path, &ca1).unwrap();
    std::fs::write(&c1_cert, &cli1_c).unwrap();
    std::fs::write(&c1_key, &cli1_k).unwrap();
    std::fs::write(&c2_cert, &cli2_c).unwrap();
    std::fs::write(&c2_key, &cli2_k).unwrap();
    std::fs::write(&s_ca1, &ca1).unwrap();
    std::fs::write(&s_ca2, &ca2).unwrap();

    let state = Arc::new(EngineState::default());
    let router = build_router_for_service(ThunderwallRpcService::new(Arc::clone(&state)));
    let tls_cfg = TlsServerConfig {
        cert_path: cert_path.clone(),
        key_path: key_path.clone(),
        client_ca_path: Some(ca_path.clone()),
        reload_interval: Duration::from_secs(60),
    };
    let hot_tls = Arc::new(HotReloadServerTls::load(&tls_cfg).expect("load tls1"));
    state.record_tls_cert_loaded(hot_tls.generation(), false);
    let reload_notify = Arc::new(Notify::new());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (sd_tx, sd_rx) = oneshot::channel::<()>();
    let srv_tls = Arc::clone(&hot_tls);
    let srv_notify = Arc::clone(&reload_notify);
    let srv_state = Arc::clone(&state);
    let srv_task = tokio::spawn(async move {
        serve_tls_listener(
            listener,
            router,
            srv_tls,
            srv_notify,
            Some(srv_state),
            async move {
                let _ = sd_rx.await;
            },
        )
        .await
    });

    let authority: Uri = format!("https://localhost:{}", addr.port())
        .parse()
        .unwrap();

    // Untrusted CA2 client must be rejected by server configured with CA1 (in TLS 1.3 the alert
    // may arrive either during handshake or on the first RPC read after Finished).
    let cli2_cfg = HotReloadClientTls::load(&TlsClientConfig {
        ca_path: s_ca1.clone(),
        server_name: Some("localhost".to_owned()),
        client_auth: Some(ClientCertKeyPair::new(c2_cert.clone(), c2_key.clone())),
    })
    .expect("cli2 cfg");
    let bad_ok =
        match connect_h2_tls(addr, "localhost", cli2_cfg.current(), authority.clone()).await {
            Err(_) => false,
            Ok(c) => FirewallControlClient::new(c, ClientConfig::new(authority.clone()))
                .get_engine_status(StatusRequest::default())
                .await
                .is_ok(),
        };
    assert!(!bad_ok, "untrusted CA2 client must fail");

    // Open long-lived mTLS session with client1.
    let cli1_cfg = HotReloadClientTls::load(&TlsClientConfig {
        ca_path: s_ca1.clone(),
        server_name: Some("localhost".to_owned()),
        client_auth: Some(ClientCertKeyPair::new(c1_cert.clone(), c1_key.clone())),
    })
    .expect("cli1 cfg");
    let live_conn = connect_h2_tls(addr, "localhost", cli1_cfg.current(), authority.clone())
        .await
        .expect("client1 connects");
    let live_ctrl =
        FirewallControlClient::new(live_conn.clone(), ClientConfig::new(authority.clone()));
    let live_tel = FirewallTelemetryClient::new(live_conn, ClientConfig::new(authority.clone()));
    let st1 = live_ctrl
        .get_engine_status(StatusRequest::default())
        .await
        .expect("status before rotate");
    assert_eq!(st1.into_owned().engine_version, env!("CARGO_PKG_VERSION"));
    let mut stream = live_tel
        .stream_flow_events(TelemetrySubscribe::default())
        .await
        .expect("subscribe before rotate");

    // Corrupt cert PEM -> reload fails, LKG preserved, generation stays 1.
    std::fs::write(&cert_path, b"NOT A VALID PEM").unwrap();
    assert!(hot_tls.reload_if_changed().is_err());
    assert_eq!(state.tls_cert_generation(), 1);
    assert_eq!(state.tls_cert_reload_total(), 0);

    // Atomically rotate server cert/key AND client CA to set 2.
    std::fs::write(&cert_path, &srv2_c).unwrap();
    std::fs::write(&key_path, &srv2_k).unwrap();
    std::fs::write(&ca_path, &ca2).unwrap();
    let new_gen = hot_tls
        .reload_if_changed()
        .expect("reload succeeds")
        .expect("generation changed");
    assert_eq!(new_gen, 2);
    state.record_tls_cert_loaded(new_gen, true);
    assert_eq!(state.tls_cert_generation(), 2);
    assert_eq!(state.tls_cert_reload_total(), 1);

    // Existing live session on cert1 must continue working with ZERO drop!
    state.publish_event_batch(FlowEventBatch {
        sequence: 7,
        events: vec![FlowEvent {
            flow_id: 999,
            ..FlowEvent::default()
        }],
        ..FlowEventBatch::default()
    });
    let batch = tokio::time::timeout(Duration::from_secs(2), stream.message::<FlowEventBatch>())
        .await
        .expect("event timeout")
        .expect("stream ok")
        .expect("batch present");
    assert_eq!(batch.to_owned_message().sequence, 7);
    assert!(
        live_ctrl
            .get_engine_status(StatusRequest::default())
            .await
            .is_ok()
    );

    // Fresh connection with old CA1 client must now be rejected.
    let old_ok =
        match connect_h2_tls(addr, "localhost", cli1_cfg.current(), authority.clone()).await {
            Err(_) => false,
            Ok(c) => FirewallControlClient::new(c, ClientConfig::new(authority.clone()))
                .get_engine_status(StatusRequest::default())
                .await
                .is_ok(),
        };
    assert!(!old_ok, "CA1 client must be rejected after CA2 rotation");

    // Fresh connection with new CA2 client trusting CA2 succeeds.
    let cli2_new_cfg = HotReloadClientTls::load(&TlsClientConfig {
        ca_path: s_ca2,
        server_name: Some("localhost".to_owned()),
        client_auth: Some(ClientCertKeyPair::new(c2_cert, c2_key)),
    })
    .expect("cli2 new cfg");
    let new_conn = connect_h2_tls(addr, "localhost", cli2_new_cfg.current(), authority.clone())
        .await
        .expect("client2 connects after rotation");
    let new_ctrl = FirewallControlClient::new(new_conn, ClientConfig::new(authority));
    assert!(
        new_ctrl
            .get_engine_status(StatusRequest::default())
            .await
            .is_ok()
    );

    let _ = sd_tx.send(());
    srv_task.await.expect("join").expect("ok");
}

#[tokio::test]
#[expect(clippy::too_many_lines)]
async fn reverse_connectrpc_tunnel_works_over_mtls_and_reconnects_after_drop() {
    let bad_remote = ReverseAgentConfig {
        controller: ControllerEndpoint::parse("203.0.113.10:443").expect("valid controller"),
        agent_id: ReverseAgentId::try_new("edge-1").expect("valid agent id"),
        tls: None,
        unsafe_allow_plaintext_remote: false,
        keepalive_interval: Duration::from_secs(15),
        keepalive_timeout: Duration::from_secs(10),
    };
    assert!(bad_remote.validate().is_err());

    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    let (ca, srv_c, srv_k, cli_c, cli_k) = generate_ca_and_leaves("rev");
    let ca_p = dir.join("ca.crt");
    let srv_cert_path = dir.join("srv.crt");
    let srv_key_path = dir.join("srv.key");
    let cli_cert_path = dir.join("cli.crt");
    let cli_key_path = dir.join("cli.key");
    std::fs::write(&ca_p, &ca).unwrap();
    std::fs::write(&srv_cert_path, &srv_c).unwrap();
    std::fs::write(&srv_key_path, &srv_k).unwrap();
    std::fs::write(&cli_cert_path, &cli_c).unwrap();
    std::fs::write(&cli_key_path, &cli_k).unwrap();

    let hook = Arc::new(RecordingHook::default());
    let state =
        Arc::new(EngineState::default().with_hook(Arc::clone(&hook) as Arc<dyn ControlPlaneHook>));
    let auth = TokenAuthorizer::new(vec![TokenEntry {
        token: "rev-admin".to_owned(),
        scope: Scope::Admin,
    }]);
    let router = build_router_for_service(
        ThunderwallRpcService::new(Arc::clone(&state)).with_authorizer(auth),
    );

    let acceptor_tls = Arc::new(
        HotReloadServerTls::load(&TlsServerConfig {
            cert_path: srv_cert_path,
            key_path: srv_key_path,
            client_ca_path: Some(ca_p.clone()),
            reload_interval: Duration::from_secs(60),
        })
        .expect("acceptor tls"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let ctrl_addr = listener.local_addr().expect("addr");
    let acceptor = ReverseTunnelAcceptor::new(listener, Some(acceptor_tls));

    let (sd_tx, sd_rx) = watch::channel(false);
    let agent_cfg = ReverseAgentConfig {
        controller: ControllerEndpoint::parse(&ctrl_addr.to_string()).expect("valid ctrl addr"),
        agent_id: ReverseAgentId::try_new("branch-nat-1").expect("valid agent id"),
        tls: Some(TlsClientConfig {
            ca_path: ca_p,
            server_name: Some("localhost".to_owned()),
            client_auth: Some(ClientCertKeyPair::new(cli_cert_path, cli_key_path)),
        }),
        unsafe_allow_plaintext_remote: false,
        keepalive_interval: Duration::from_secs(10),
        keepalive_timeout: Duration::from_secs(5),
    };
    let agent_task = tokio::spawn(run_reverse_agent(
        agent_cfg,
        router,
        Arc::clone(&state),
        Arc::new(Notify::new()),
        sd_rx,
    ));

    let uri: Uri = "https://localhost".parse().unwrap();
    let accepted1 = acceptor
        .accept(uri.clone(), Duration::from_secs(10), Duration::from_secs(5))
        .await
        .expect("accept1");
    assert_eq!(accepted1.agent_id.as_str(), "branch-nat-1");
    tokio::time::timeout(Duration::from_secs(2), async {
        while state.reverse_tunnel_connected() != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("agent marks reverse tunnel connected");

    // Wrong token must be rejected over reverse tunnel.
    let bad_client = FirewallControlClient::new(
        accepted1.conn.clone(),
        ClientConfig::new(uri.clone()).with_default_header("authorization", "Bearer wrong"),
    );
    assert!(
        bad_client
            .get_engine_status(StatusRequest::default())
            .await
            .is_err()
    );

    // Valid Admin token invokes control & telemetry RPCs over the outbound tunnel.
    let ok_cfg =
        ClientConfig::new(uri.clone()).with_default_header("authorization", "Bearer rev-admin");
    let ctrl = FirewallControlClient::new(accepted1.conn.clone(), ok_cfg.clone());
    let tel = FirewallTelemetryClient::new(accepted1.conn.clone(), ok_cfg);
    assert!(
        ctrl.get_engine_status(StatusRequest::default())
            .await
            .is_ok()
    );
    let receipt = ctrl
        .upsert_flow_override(FlowOverrideRequest {
            target: Some(
                thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target::Ip(
                    "198.51.100.55".to_owned(),
                ),
            ),
            action: EnumValue::Known(Action::ACTION_DROP),
            ttl_sec: 60,
            ..FlowOverrideRequest::default()
        })
        .await
        .expect("override over reverse")
        .into_owned();
    assert!(receipt.accepted);
    assert_eq!(hook.captured_len(), 1);

    let mut stream = tel
        .stream_flow_events(TelemetrySubscribe::default())
        .await
        .expect("reverse telemetry");
    tokio::time::timeout(Duration::from_secs(2), async {
        while state.subscriber_count() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("sub ready");
    state.publish_event_batch(FlowEventBatch {
        sequence: 11,
        events: vec![FlowEvent {
            flow_id: 42,
            ..FlowEvent::default()
        }],
        ..FlowEventBatch::default()
    });
    let batch = tokio::time::timeout(Duration::from_secs(2), stream.message::<FlowEventBatch>())
        .await
        .expect("batch timeout")
        .expect("stream ok")
        .expect("batch");
    assert_eq!(batch.to_owned_message().sequence, 11);

    // Drop first connection -> edge reconnects automatically.
    drop(stream);
    drop(tel);
    drop(ctrl);
    drop(bad_client);
    drop(accepted1);

    let accepted2 = tokio::time::timeout(
        Duration::from_secs(5),
        acceptor.accept(uri.clone(), Duration::from_secs(10), Duration::from_secs(5)),
    )
    .await
    .expect("reconnect timeout")
    .expect("accept2");
    assert_eq!(accepted2.agent_id.as_str(), "branch-nat-1");
    tokio::time::timeout(Duration::from_secs(2), async {
        while state.reverse_tunnel_reconnects() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("agent increments reconnect counter");
    let ctrl2 = FirewallControlClient::new(
        accepted2.conn,
        ClientConfig::new(uri).with_default_header("authorization", "Bearer rev-admin"),
    );
    assert!(
        ctrl2
            .get_engine_status(StatusRequest::default())
            .await
            .is_ok()
    );

    let _ = sd_tx.send(true);
    let _ = agent_task.await;
}

trait CapturedLen {
    fn captured_len(&self) -> usize;
}

impl CapturedLen for Arc<RecordingHook> {
    fn captured_len(&self) -> usize {
        self.overrides.lock().expect("lock").len()
    }
}

#[tokio::test]
async fn rpc_override_rejects_unspecified_action_and_invalid_vlan() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = tmp.path().join("control.sock");
    let state = Arc::new(EngineState::default());
    let router = build_router_for_service(ThunderwallRpcService::new(Arc::clone(&state)));
    let (sd_tx, sd_rx) = oneshot::channel::<()>();
    let serve_sock = sock_path.clone();
    let srv_task = tokio::spawn(async move {
        thunderwall_rpc::serve_uds(&serve_sock, router, async move {
            let _ = sd_rx.await;
        })
        .await
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        while !sock_path.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("uds bound");

    let conn = connectrpc::client::Http2Connection::connect_with_connector(
        tower::service_fn(move |_uri: Uri| {
            let path = sock_path.clone();
            async move {
                let s = tokio::net::UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(s))
            }
        }),
        "http://localhost".parse().unwrap(),
    )
    .await
    .expect("connect uds")
    .shared(16);
    let ctrl =
        FirewallControlClient::new(conn, ClientConfig::new("http://localhost".parse().unwrap()));

    let unspec = ctrl
        .upsert_flow_override(FlowOverrideRequest {
            target: Some(
                thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target::Ip(
                    "198.51.100.10".to_owned(),
                ),
            ),
            action: EnumValue::Known(Action::ACTION_UNSPECIFIED),
            ttl_sec: 60,
            ..FlowOverrideRequest::default()
        })
        .await
        .expect("rpc ok")
        .into_owned();
    assert!(!unspec.accepted);
    assert_eq!(
        unspec.error_detail,
        "action must be ACTION_ALLOW or ACTION_DROP when ttl_sec > 0"
    );

    let bad_vlan = ctrl
        .upsert_flow_override(FlowOverrideRequest {
            target: Some(
                thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target::Flow(
                    Box::new(thunderwall_rpc::FlowKey {
                        src_ip: vec![192, 0, 2, 10],
                        dst_ip: vec![198, 51, 100, 20],
                        src_port: 12345,
                        dst_port: 443,
                        ip_proto: 6,
                        vlan_id: 4096,
                        ..thunderwall_rpc::FlowKey::default()
                    }),
                ),
            ),
            action: EnumValue::Known(Action::ACTION_DROP),
            ttl_sec: 60,
            ..FlowOverrideRequest::default()
        })
        .await
        .expect("rpc ok")
        .into_owned();
    assert!(!bad_vlan.accepted);
    assert!(bad_vlan.error_detail.contains("4095"));

    let _ = sd_tx.send(());
    srv_task.await.expect("join").expect("ok");
}

#[test]
fn hot_reload_server_and_client_tls_reload_cleanly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    let (ca1, srv1_c, srv1_k, cli1_c, cli1_k) = generate_ca_and_leaves("sr1");
    let (ca2, srv2_c, srv2_k, cli2_c, cli2_k) = generate_ca_and_leaves("sr2");

    let srv_cert = dir.join("srv.crt");
    let srv_key = dir.join("srv.key");
    let ca = dir.join("ca.crt");
    let cli_cert = dir.join("cli.crt");
    let cli_key = dir.join("cli.key");
    std::fs::write(&srv_cert, &srv1_c).unwrap();
    std::fs::write(&srv_key, &srv1_k).unwrap();
    std::fs::write(&ca, &ca1).unwrap();
    std::fs::write(&cli_cert, &cli1_c).unwrap();
    std::fs::write(&cli_key, &cli1_k).unwrap();

    let server_tls = HotReloadServerTls::load(&TlsServerConfig {
        cert_path: srv_cert.clone(),
        key_path: srv_key.clone(),
        client_ca_path: Some(ca.clone()),
        reload_interval: Duration::from_secs(60),
    })
    .expect("load server tls");
    let client_tls = HotReloadClientTls::load(&TlsClientConfig {
        ca_path: ca.clone(),
        server_name: Some("localhost".to_owned()),
        client_auth: Some(ClientCertKeyPair::new(cli_cert.clone(), cli_key.clone())),
    })
    .expect("load client tls");

    assert_eq!(server_tls.reload_if_changed().expect("unchanged"), None);
    assert!(!client_tls.reload_if_changed().expect("unchanged"));

    std::fs::write(&srv_cert, &srv2_c).unwrap();
    std::fs::write(&srv_key, &srv2_k).unwrap();
    std::fs::write(&ca, &ca2).unwrap();
    std::fs::write(&cli_cert, &cli2_c).unwrap();
    std::fs::write(&cli_key, &cli2_k).unwrap();

    assert_eq!(server_tls.reload_if_changed().expect("reloaded"), Some(2));
    assert_eq!(server_tls.generation(), 2);
    assert!(client_tls.reload_if_changed().expect("reloaded"));

    // Corrupt client cert keeps LKG.
    std::fs::write(&cli_cert, b"invalid").unwrap();
    assert!(client_tls.reload_if_changed().is_err());
}
