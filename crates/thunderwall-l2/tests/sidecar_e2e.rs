//! Unit and end-to-end integration tests for `thunderwall-l2`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use buffa::EnumValue;
use thunderwall_api::{
    Action as ApiAction, OverrideOp, OverrideTarget, OverrideTtl, Scope, TokenAuthorizer,
    TokenEntry, ValidatedOverride,
};
use thunderwall_common::{EvasionSignals, IpCidr, PacketMeta};
use thunderwall_l2::webhook::serve_webhook_listener;
use thunderwall_l2::{
    AutoEscalator, ConnectRpcClient, ControlClient, EscalatorConfig, IpAllowlist, RpcClientConfig,
    RpcEndpoint, VerdictSignal, WebhookConfig, run_telemetry_loop,
};
use thunderwall_policy::PolicySnapshot;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use thunderwall_rpc::{
    Action, ApplyHookResult, ControlPlaneHook, DataSetPatch, EngineState, FlowEvent,
    FlowEventBatch, FlowKey, FlowVerdict, HookError, PatchHookResult, ThunderwallRpcService,
    build_router_for_service, serve_uds,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};

#[derive(Debug, Default)]
struct RecordingHook {
    overrides: Mutex<Vec<ValidatedOverride>>,
}

impl RecordingHook {
    fn captured(&self) -> Vec<ValidatedOverride> {
        self.overrides.lock().expect("lock").clone()
    }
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

#[test]
fn allowlist_protects_cidrs_bare_ips_unspecified_and_multicast() {
    let al = IpAllowlist::from_strings(["10.1.0.0/24", "192.0.2.5", "2001:db8::/32"])
        .expect("allowlist parses");

    assert!(al.is_protected_ip(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 99))));
    assert!(al.is_protected_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))));
    assert!(al.is_protected_ip("2001:db8::1".parse().unwrap()));
    assert!(al.is_protected_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert!(al.is_protected_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert!(al.is_protected_ip(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))));
    assert!(al.is_protected_ip("ff02::1".parse().unwrap()));

    assert!(!al.is_protected_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))));
    assert!(!al.is_protected_ip("2001:db9::1".parse().unwrap()));

    // CIDR overlap checks (supernet, subnet, exact, /0, multicast, disjoint)
    assert!(al.is_protected_cidr(IpCidr::parse("10.1.0.0/16").unwrap()));
    assert!(al.is_protected_cidr(IpCidr::parse("10.1.0.128/25").unwrap()));
    assert!(al.is_protected_cidr(IpCidr::parse("0.0.0.0/0").unwrap()));
    assert!(al.is_protected_cidr(IpCidr::parse("224.0.0.0/8").unwrap()));
    assert!(al.is_protected_cidr(IpCidr::parse("192.0.0.0/2").unwrap()));
    assert!(al.is_protected_cidr(IpCidr::parse("fe00::/7").unwrap()));
    assert!(al.is_protected_cidr(IpCidr::parse("0.0.0.1/24").unwrap()));
    assert!(al.is_protected_cidr(IpCidr::parse("::/0").unwrap()));
    assert!(!al.is_protected_cidr(IpCidr::parse("198.51.100.0/24").unwrap()));
    assert!(IpCidr::parse("not-a-cidr").is_err());
}

#[test]
fn escalator_scores_window_decay_cooldown_shadow_port_scan_and_capacity() {
    let al = IpAllowlist::from_strings(["10.1.0.99/32"]).expect("allowlist");
    let cfg = EscalatorConfig {
        threshold: 10,
        window_sec: 60,
        cooldown_sec: 60,
        ban_ttl_sec: 300,
        send_rst: true,
        drop_weight: 2,
        evasion_bit_weight: 5,
        shadow_weight: 0,
        port_scan_threshold: 4,
        port_scan_bonus: 10,
        max_tracked_ips: 2,
    };
    let mut esc = AutoEscalator::new(cfg, al);
    let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let safe = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 99));

    // Shadow events default to zero weight even with evasion_signals set across many ports.
    for port in 1000u16..1006 {
        assert!(
            esc.observe(
                VerdictSignal {
                    src_ip: attacker,
                    dst_port: Some(port),
                    action: ApiAction::ShadowLog,
                    evasion_signals: EvasionSignals::HTTP_CL_TE_CONFLICT,
                },
                100
            )
            .is_none()
        );
    }

    // Allowlisted source never escalates.
    for _ in 0..5 {
        assert!(
            esc.observe(
                VerdictSignal {
                    src_ip: safe,
                    dst_port: Some(80),
                    action: ApiAction::Drop,
                    evasion_signals: EvasionSignals::HTTP_CL_TE_CONFLICT
                        | EvasionSignals::HTTP_HOST_CONFLICT,
                },
                100
            )
            .is_none()
        );
    }

    // Drop (+2) + 1 evasion bit (+5) = 7 (< 10); second hit = 14 (>= 10) -> escalates.
    let hit = VerdictSignal {
        src_ip: attacker,
        dst_port: Some(80),
        action: ApiAction::Drop,
        evasion_signals: EvasionSignals::HTTP_CL_TE_CONFLICT,
    };
    assert!(esc.observe(hit, 100).is_none());
    let act = esc.observe(hit, 101).expect("second hit escalates");
    assert_eq!(act.ip, attacker);
    assert_eq!(act.ttl_sec, 300);
    assert!(act.send_rst);
    assert_eq!(act.score, 14);
    assert!(act.reason.contains("evasion=0x20"));

    // Cooldown suppresses repeated escalations until t=161.
    assert!(esc.observe(hit, 120).is_none());
    assert!(esc.observe(hit, 160).is_none());

    // After cooldown + full window decay, one hit (7) does not re-trigger.
    assert!(esc.observe(hit, 200).is_none());
    // Decayed across boundary: at t=240 (40s into next bucket), remaining = 20s => 7*20/60 = 2.
    // Adding one drop (+2) -> 4 (< 10).
    let plain_drop = VerdictSignal {
        src_ip: attacker,
        dst_port: Some(80),
        action: ApiAction::Drop,
        evasion_signals: EvasionSignals::EMPTY,
    };
    assert!(esc.observe(plain_drop, 240).is_none());

    // Port scan across 4 distinct dst_ports triggers bonus (+10) -> escalates.
    let scanner = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 30));
    let mut scan_hit = None;
    for port in [22u16, 80, 443, 8080] {
        scan_hit = esc.observe(
            VerdictSignal {
                src_ip: scanner,
                dst_port: Some(port),
                action: ApiAction::Drop,
                evasion_signals: EvasionSignals::EMPTY,
            },
            300,
        );
    }
    let scan_act = scan_hit.expect("port scan escalates");
    assert_eq!(scan_act.ip, scanner);
    assert!(scan_act.reason.contains("port_scan=4"));

    // Capacity cap (max_tracked_ips = 2) evicts oldest IP (`attacker` at t=240).
    let third = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 40));
    let _ = esc.observe(
        VerdictSignal {
            src_ip: third,
            dst_port: Some(443),
            action: ApiAction::Drop,
            evasion_signals: EvasionSignals::EMPTY,
        },
        305,
    );
    assert_eq!(esc.tracked_ips(), 2);
}

#[test]
fn webhook_config_refuses_unsafe_non_loopback_binds() {
    let bind = "0.0.0.0:18080".parse().unwrap();
    assert!(WebhookConfig::new(bind, false, Some("secret".to_owned()), 600, 86_400).is_err());
    assert!(WebhookConfig::new(bind, true, None, 600, 86_400).is_err());
    assert!(WebhookConfig::new(bind, true, Some(String::new()), 600, 86_400).is_err());
    assert!(WebhookConfig::new("127.0.0.1:0".parse().unwrap(), false, None, 0, 86_400).is_err());
    assert!(WebhookConfig::new("127.0.0.1:0".parse().unwrap(), false, None, 600, 0).is_err());
    let ok = WebhookConfig::new(bind, true, Some("secret".to_owned()), 600, 86_400)
        .expect("explicit opt-in with non-empty token must succeed");
    assert_eq!(ok.bind(), bind);
    assert!(ok.unsafe_allow_non_loopback());
    assert_eq!(ok.token(), Some("secret"));
    assert_eq!(ok.default_ttl_sec(), 600);
    assert_eq!(ok.max_ttl_sec(), 86_400);
}

async fn send_raw_http(addr: std::net::SocketAddr, req: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect webhook");
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read resp");
    let text = String::from_utf8(resp).expect("utf8 resp");
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status code");
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_owned();
    (status, body)
}

#[tokio::test]
#[expect(clippy::too_many_lines)]
async fn end_to_end_telemetry_escalation_and_webhook_bridge_over_uds_and_tcp() {
    let hook = Arc::new(RecordingHook::default());
    let state =
        Arc::new(EngineState::default().with_hook(Arc::clone(&hook) as Arc<dyn ControlPlaneHook>));
    let auth = TokenAuthorizer::new(vec![TokenEntry {
        token: "l2-tok".to_owned(),
        scope: Scope::Admin,
    }]);
    let router = build_router_for_service(
        ThunderwallRpcService::new(Arc::clone(&state)).with_authorizer(auth),
    );

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("epoch")
        .as_nanos();
    let sock_path = std::env::temp_dir().join(format!(
        "thunderwall-l2-e2e-{}-{nonce}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_path);

    let (rpc_sd_tx, rpc_sd_rx) = oneshot::channel::<()>();
    let serve_sock = sock_path.clone();
    let rpc_task = tokio::spawn(async move {
        serve_uds(&serve_sock, router, async move {
            let _ = rpc_sd_rx.await;
        })
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while !sock_path.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("UDS appeared");

    let client = Arc::new(
        ConnectRpcClient::new(RpcClientConfig {
            endpoint: RpcEndpoint::Uds(sock_path.clone()),
            token: Some("l2-tok".to_owned()),
        })
        .expect("client"),
    );
    let allowlist = Arc::new(IpAllowlist::from_strings(["10.1.0.99/32"]).expect("allowlist"));

    // 1. Start telemetry auto-escalation loop.
    let (l2_sd_tx, l2_sd_rx) = watch::channel(false);
    let esc = AutoEscalator::new(
        EscalatorConfig {
            threshold: 6,
            ban_ttl_sec: 120,
            ..EscalatorConfig::default()
        },
        (*allowlist).clone(),
    );
    let tel_task = tokio::spawn(run_telemetry_loop(
        Arc::clone(&client),
        esc,
        None,
        l2_sd_rx.clone(),
    ));

    tokio::time::timeout(Duration::from_secs(2), async {
        while state.subscriber_count() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("telemetry subscriber registered");

    let mk_verdict = |ip: Ipv4Addr, sig: u32| {
        let mut v = FlowVerdict {
            action: EnumValue::Known(Action::ACTION_DROP),
            evasion_signals: sig,
            ..FlowVerdict::default()
        };
        *v.key.get_or_insert_default() = FlowKey::from(PacketMeta::from_ipv4(
            ip,
            Ipv4Addr::new(10, 1, 0, 2),
            50_000,
            80,
            6,
            0,
        ));
        FlowEvent {
            flow_id: 1,
            payload: Some(EventPayload::Verdict(Box::new(v))),
            ..FlowEvent::default()
        }
    };

    state.publish_event_batch(FlowEventBatch {
        sequence: 1,
        events: vec![
            mk_verdict([10, 1, 0, 99].into(), 0x20),
            mk_verdict([198, 51, 100, 20].into(), 0x20),
        ],
        ..FlowEventBatch::default()
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        while hook.captured().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("auto-escalation override received");

    let captured = hook.captured();
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0].target,
        OverrideTarget::Ip("198.51.100.20".parse().unwrap())
    );
    assert_eq!(
        captured[0].op,
        OverrideOp::Drop {
            ttl: OverrideTtl::new(120).unwrap(),
            send_rst: false,
        }
    );

    // 2. Start HTTP/1.1 webhook bridge on ephemeral loopback port.
    let wh_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook");
    let wh_addr = wh_listener.local_addr().expect("webhook local_addr");
    let mut wh_rx = l2_sd_rx;
    let wh_client: Arc<dyn ControlClient> = client;
    let wh_task = tokio::spawn(async move {
        serve_webhook_listener(
            wh_listener,
            WebhookConfig::new(wh_addr, false, Some("wh-secret".to_owned()), 600, 86_400)
                .expect("valid webhook config"),
            allowlist,
            wh_client,
            async move {
                if !*wh_rx.borrow() {
                    let _ = wh_rx.changed().await;
                }
            },
        )
        .await
    });

    // Health check
    let (code, body) =
        send_raw_http(wh_addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(code, 200);
    assert!(body.contains("ok"));

    // Unauthorized
    let unauth_body = r#"{"src_ip":"198.51.100.21"}"#;
    let (code, _) = send_raw_http(
        wh_addr,
        &format!(
            "POST /v1/ban HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{unauth_body}",
            unauth_body.len()
        ),
    )
    .await;
    assert_eq!(code, 401);

    // Allowlisted IP -> 403
    let safe_body = r#"{"src_ip":"10.1.0.99","source":"safeline"}"#;
    let (code, _) = send_raw_http(
        wh_addr,
        &format!(
            "POST /v1/ban HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wh-secret\r\nContent-Length: {}\r\n\r\n{safe_body}",
            safe_body.len()
        ),
    )
    .await;
    assert_eq!(code, 403);

    // Invalid body (bad IP, ttl=0, both ip+cidr) -> 400
    for bad in [
        r#"{"ip":"bad"}"#,
        r#"{"ip":"198.51.100.21","ttl_sec":0}"#,
        r#"{"ip":"198.51.100.21","cidr":"198.51.100.0/24"}"#,
    ] {
        let (code, _) = send_raw_http(
            wh_addr,
            &format!(
                "POST /v1/ban HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wh-secret\r\nContent-Length: {}\r\n\r\n{bad}",
                bad.len()
            ),
        )
        .await;
        assert_eq!(code, 400, "expected 400 for {bad}");
    }

    // Valid SafeLine-style IPv4 ban
    let sl_body = r#"{"src_ip":"198.51.100.21","source":"safeline","reason":"sqli"}"#;
    let (code, body) = send_raw_http(
        wh_addr,
        &format!(
            "POST /v1/ban HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wh-secret\r\nContent-Length: {}\r\n\r\n{sl_body}",
            sl_body.len()
        ),
    )
    .await;
    assert_eq!(code, 200, "body={body}");
    assert!(body.contains("\"accepted\":true"));

    // Valid IPv6 ban via X-ThunderWall-Token and client_ip alias
    let v6_body = r#"{"client_ip":"2001:db8::99","ttl_sec":120,"source":"nginx","reason":"l7"}"#;
    let (code, _) = send_raw_http(
        wh_addr,
        &format!(
            "POST /v1/ban HTTP/1.1\r\nHost: localhost\r\nX-ThunderWall-Token: wh-secret\r\nContent-Length: {}\r\n\r\n{v6_body}",
            v6_body.len()
        ),
    )
    .await;
    assert_eq!(code, 200);

    let all = hook.captured();
    assert_eq!(all.len(), 3);
    assert_eq!(
        all[1].target,
        OverrideTarget::Ip("198.51.100.21".parse().unwrap())
    );
    assert_eq!(all[1].op.ttl_sec(), 600);
    assert_eq!(all[1].reason, "tw-l2:webhook:safeline:sqli");
    assert_eq!(
        all[2].target,
        OverrideTarget::Ip("2001:db8::99".parse().unwrap())
    );
    assert_eq!(all[2].op.ttl_sec(), 120);

    let _ = l2_sd_tx.send(true);
    let _ = tel_task.await;
    wh_task.await.expect("wh join").expect("wh ok");
    let _ = rpc_sd_tx.send(());
    rpc_task.await.expect("rpc join").expect("rpc ok");
    let _ = std::fs::remove_file(&sock_path);
}
