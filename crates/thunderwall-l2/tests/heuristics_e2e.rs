//! Unit and end-to-end tests for Tier C `thunderwall-l2` cross-flow heuristics.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use buffa::EnumValue;
use thunderwall_api::{OverrideTarget, Scope, TokenAuthorizer, TokenEntry, ValidatedOverride};
use thunderwall_common::PacketMeta;
use thunderwall_l2::heuristics::{
    ExactSetThreshold, HeuristicConfig, HeuristicEngine, HeuristicKind, HeuristicMode, Hll64,
};
use thunderwall_l2::{
    AutoEscalator, ConnectRpcClient, EscalatorConfig, IpAllowlist, RpcClientConfig, RpcEndpoint,
    run_telemetry_loop,
};
use thunderwall_policy::PolicySnapshot;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use thunderwall_rpc::{
    Action, ApplyHookResult, ControlPlaneHook, DataSetPatch, EngineState, FlowEvent,
    FlowEventBatch, FlowKey, FlowVerdict, HookError, PatchHookResult, ThunderwallRpcService,
    build_router_for_service, serve_uds,
};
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

fn host(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 1, 0, last)
}

fn make_verdict_event(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    ip_proto: u8,
    mut customize: impl FnMut(&mut FlowVerdict),
) -> FlowEvent {
    let mut v = FlowVerdict {
        action: EnumValue::Known(Action::ACTION_ALLOW),
        ..FlowVerdict::default()
    };
    *v.key.get_or_insert_default() = FlowKey::from(PacketMeta::from_ipv4(
        src_ip, dst_ip, src_port, dst_port, ip_proto, 0,
    ));
    customize(&mut v);
    FlowEvent {
        flow_id: 1,
        payload: Some(EventPayload::Verdict(Box::new(v))),
        ..FlowEvent::default()
    }
}

#[test]
fn sidecar_consumers_agree_on_invalid_flow_keys() {
    use thunderwall_l2::{extract_heuristic_signal, extract_verdict_signal};

    let valid = make_verdict_event(host(1), host(2), 1234, 443, 6, |_| {});
    assert!(extract_verdict_signal(&valid).is_some());
    assert!(extract_heuristic_signal(&valid).is_some());
    for event in [
        make_verdict_event(host(1), host(2), 1234, 443, 6, |v| {
            v.key.get_or_insert_default().dst_ip = std::net::Ipv6Addr::LOCALHOST.octets().to_vec();
        }),
        make_verdict_event(host(1), host(2), 1234, 443, 6, |v| {
            v.key.get_or_insert_default().vlan_id = 4096;
        }),
    ] {
        assert!(extract_verdict_signal(&event).is_none());
        assert!(extract_heuristic_signal(&event).is_none());
    }
}

fn enabled_cfg() -> HeuristicConfig {
    HeuristicConfig {
        mode: HeuristicMode::Enforce,
        ..HeuristicConfig::default()
    }
}

#[test]
fn hll64_estimates_cardinality_and_unions_registers() {
    let mut empty = Hll64::new();
    assert_eq!(empty.estimate(), 0);
    empty.add_str("same.example");
    for _ in 0..50 {
        empty.add_str("same.example");
    }
    assert!((1..=2).contains(&empty.estimate()));

    let mut a = Hll64::new();
    let mut b = Hll64::new();
    for i in 0..10 {
        a.add_str(&format!("sub-{i}.evil.test"));
    }
    for i in 10..25 {
        b.add_str(&format!("sub-{i}.evil.test"));
    }
    let est_a = a.estimate();
    assert!((7..=14).contains(&est_a), "est_a={est_a}");
    let merged = a.merge(&b);
    let est_m = merged.estimate();
    assert!((18..=34).contains(&est_m), "est_m={est_m}");

    let mut c = Hll64::new();
    for i in 0..100 {
        c.add_str(&format!("node-{i:04}.tun.example"));
    }
    let est_c = c.estimate();
    assert!((70..=135).contains(&est_c), "est_c={est_c}");
}

#[test]
fn dns_tunnel_detects_slow_queries_and_nxdomain_without_banning_resolver_or_cdn() {
    let al = IpAllowlist::from_strings(["10.1.0.99/32"]).expect("allowlist");
    let mut eng = HeuristicEngine::new(enabled_cfg(), al);

    // Benign repeated DNS queries (50x www.example.com) must never trigger.
    for i in 0..50u16 {
        let ev = make_verdict_event(host(30), host(2), 40_000 + i, 53, 17, |v| {
            v.app_proto = "4".to_owned();
            v.dns_valid_proto = true;
            v.dns_qname = "hash:0000000000000001".to_owned();
            v.dns_etld1 = "hash:00000000000000aa".to_owned();
            v.dns_qtype = 1;
            v.dns_label_max_len = 3;
        });
        assert_eq!(eng.observe_event(&ev, 100 + u64::from(i)), []);
    }

    // Benign CDN unique short-label A queries must never trigger.
    for i in 0..25u16 {
        let ev = make_verdict_event(host(31), host(2), 41_000 + i, 53, 17, |v| {
            v.app_proto = "4".to_owned();
            v.dns_valid_proto = true;
            v.dns_qname = format!("hash:{i:016x}");
            v.dns_etld1 = "hash:00000000000000bb".to_owned();
            v.dns_qtype = 1;
            v.dns_label_max_len = 8;
        });
        assert_eq!(eng.observe_event(&ev, 100 + u64::from(i)), []);
    }

    // Slow DNS tunnel: 24 unique 32-char subdomain queries to same etld1 -> triggers.
    let mut triggered = None;
    for i in 1..=24u16 {
        let ev = make_verdict_event(host(20), host(2), 42_000 + i, 53, 17, |v| {
            v.app_proto = "4".to_owned();
            v.dns_valid_proto = true;
            v.dns_qname = format!("hash:aabbccdd{i:08x}");
            v.dns_etld1 = "hash:1122334455667788".to_owned();
            v.dns_qtype = 1;
            v.dns_label_max_len = 32;
        });
        if let Some(act) = eng
            .observe_event(&ev, 200 + u64::from(i))
            .into_iter()
            .next()
        {
            triggered = Some(act);
            break;
        }
    }
    let act = triggered.expect("slow DNS tunnel should trigger");
    assert_eq!(act.kind, HeuristicKind::DnsTunnel);
    assert_eq!(act.ip, IpAddr::V4(host(20)));
    assert!(!act.shadow_only);

    // Cooldown suppresses immediate re-trigger on same (ip, kind).
    let ev_cd = make_verdict_event(host(20), host(2), 43_000, 53, 17, |v| {
        v.app_proto = "4".to_owned();
        v.dns_valid_proto = true;
        v.dns_qname = "hash:ffffffffffffffff".to_owned();
        v.dns_etld1 = "hash:1122334455667788".to_owned();
        v.dns_qtype = 16;
        v.dns_label_max_len = 40;
    });
    assert_eq!(eng.observe_event(&ev_cd, 250), []);

    // NXDOMAIN responses must attribute to client `dst_ip` (10.1.0.25), NEVER resolver `src_ip` (10.1.0.2)!
    let mut nx_triggered = None;
    for i in 1..=26u16 {
        let q = make_verdict_event(host(25), host(2), 44_000 + i, 53, 17, |v| {
            v.app_proto = "4".to_owned();
            v.dns_valid_proto = true;
            v.dns_qname = format!("hash:deadbeef{i:08x}");
            v.dns_etld1 = "hash:9988776655443322".to_owned();
            v.dns_qtype = 1;
            v.dns_label_max_len = 10;
        });
        let r = make_verdict_event(host(2), host(25), 53, 44_000 + i, 17, |v| {
            v.app_proto = "5".to_owned();
            v.dns_valid_proto = true;
            v.dns_qname = format!("hash:deadbeef{i:08x}");
            v.dns_etld1 = "hash:9988776655443322".to_owned();
            v.dns_qtype = 1;
            v.dns_rcode = 3;
            v.dns_label_max_len = 10;
        });
        if let Some(act) = eng.observe_event(&q, 300 + u64::from(i)).into_iter().next() {
            nx_triggered = Some(act);
            break;
        }
        if let Some(act) = eng.observe_event(&r, 300 + u64::from(i)).into_iter().next() {
            nx_triggered = Some(act);
            break;
        }
    }
    let nx_act = nx_triggered.expect("NXDOMAIN DNS tunnel should trigger");
    assert_eq!(nx_act.kind, HeuristicKind::DnsTunnel);
    assert_eq!(nx_act.ip, IpAddr::V4(host(25)));

    // Allowlisted source never triggers.
    for i in 1..=30u16 {
        let ev = make_verdict_event(host(99), host(2), 45_000 + i, 53, 17, |v| {
            v.app_proto = "4".to_owned();
            v.dns_valid_proto = true;
            v.dns_qname = format!("hash:beefcafe{i:08x}");
            v.dns_etld1 = "hash:1122334455667788".to_owned();
            v.dns_qtype = 16;
            v.dns_label_max_len = 40;
        });
        assert_eq!(eng.observe_event(&ev, 400 + u64::from(i)), []);
    }
}

#[test]
fn hysteria2_pt_vless_mtproto_and_stratum_detectors_separate_attack_from_benign() {
    let mut eng = HeuristicEngine::new(enabled_cfg(), IpAllowlist::default());

    // Benign QUIC with SNI across 20 UDP ports must NOT trigger Hysteria2.
    for p in 20_000..20_020u16 {
        let ev = make_verdict_event(host(40), host(2), 50_000, p, 17, |v| {
            v.fet_yes = true;
            v.tls_sni = "hash:1234".to_owned();
        });
        assert_eq!(eng.observe_event(&ev, 100), []);
    }
    // Benign WebRTC on 2 UDP ports must NOT trigger Hysteria2.
    for p in [3478u16, 19_302] {
        let ev = make_verdict_event(host(41), host(2), 50_001, p, 17, |v| {
            v.fet_yes = true;
        });
        assert_eq!(eng.observe_event(&ev, 100), []);
    }

    // Hysteria2: 8 distinct high UDP fet_yes ports to same dst_ip -> triggers.
    let mut hy2 = None;
    for p in 20_001..=20_008u16 {
        let ev = make_verdict_event(host(21), host(2), 40_000, p, 17, |v| {
            v.fet_yes = true;
        });
        if let Some(a) = eng.observe_event(&ev, 100).into_iter().next() {
            hy2 = Some(a);
            break;
        }
    }
    assert_eq!(hy2.expect("hy2").kind, HeuristicKind::Hysteria2);

    // PT: 12 distinct peers & >=8 distinct high ports -> triggers.
    let mut pt = None;
    for i in 1..=12u8 {
        let ev = make_verdict_event(
            host(23),
            [10, 2, 0, i].into(),
            45_000,
            30_000 + u16::from(i),
            17,
            |v| {
                v.fet_yes = true;
            },
        );
        if let Some(a) = eng
            .observe_event(&ev, 100)
            .into_iter()
            .find(|a| a.kind == HeuristicKind::Pt)
        {
            pt = Some(a);
            break;
        }
    }
    assert_eq!(pt.expect("pt").ip, IpAddr::V4(host(23)));

    // Genuine TLS on 443 across 20 flows must NOT trigger VLESS/MTProto.
    for sp in 50_000..50_020u16 {
        let ev = make_verdict_event(host(42), host(2), sp, 443, 6, |v| {
            v.fet_yes = true;
            v.app_proto = "1".to_owned();
            v.tls_ja4 = "hash:5678".to_owned();
        });
        assert_eq!(eng.observe_event(&ev, 100), []);
    }
    // VLESS/MTProto: 10 distinct src_ports opaque TCP fet_yes to same dst_ip:443 -> triggers.
    let mut vless = None;
    for sp in 51_000..51_010u16 {
        let ev = make_verdict_event(host(22), host(2), sp, 443, 6, |v| {
            v.fet_yes = true;
        });
        if let Some(a) = eng.observe_event(&ev, 100).into_iter().next() {
            vless = Some(a);
            break;
        }
    }
    assert_eq!(vless.expect("vless").kind, HeuristicKind::VlessMtproto);

    // Plain HTTP on Stratum port 3333 must NOT trigger Stratum.
    for sp in 52_000..52_010u16 {
        let ev = make_verdict_event(host(34), host(2), sp, 3333, 6, |v| {
            v.app_proto = "3".to_owned();
        });
        assert_eq!(eng.observe_event(&ev, 100), []);
    }
    // Stratum: 5 distinct non-HTTP/non-TLS TCP flows to dst_ip:3333 -> triggers.
    let mut stratum = None;
    for sp in 53_000..53_005u16 {
        let ev = make_verdict_event(host(24), host(2), sp, 3333, 6, |_v| {});
        if let Some(a) = eng.observe_event(&ev, 100).into_iter().next() {
            stratum = Some(a);
            break;
        }
    }
    assert_eq!(stratum.expect("stratum").kind, HeuristicKind::Stratum);
}

#[test]
fn heuristic_engine_enforces_capacity_and_shadow_flag() {
    let cfg = HeuristicConfig {
        mode: HeuristicMode::Shadow,
        max_entries: 2,
        stratum_min_flows: ExactSetThreshold::try_new(2).expect("valid threshold"),
        ..HeuristicConfig::default()
    };
    let mut eng = HeuristicEngine::new(cfg, IpAllowlist::default());
    for last in [1u8, 2, 3] {
        let ev = make_verdict_event(host(last), host(2), 40_000, 3333, 6, |_| {});
        let _ = eng.observe_event(&ev, 100 + u64::from(last));
    }
    assert_eq!(eng.tracked_stratum(), 2);

    let ev2 = make_verdict_event(host(3), host(2), 40_001, 3333, 6, |_| {});
    let actions = eng.observe_event(&ev2, 104);
    assert_eq!(actions.len(), 1);
    assert!(actions[0].shadow_only);
    assert_eq!(actions[0].kind, HeuristicKind::Stratum);
}

#[tokio::test]
#[expect(clippy::too_many_lines)]
async fn end_to_end_heuristics_subscribe_allow_verdicts_and_respect_shadow_mode() {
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
        "thunderwall-l2-heur-{}-{nonce}.sock",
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

    // Shadow loop must emit zero overrides even when Stratum threshold is crossed.
    let (sh_tx, sh_rx) = watch::channel(false);
    let sh_engine = HeuristicEngine::new(
        HeuristicConfig {
            mode: HeuristicMode::Shadow,
            stratum_min_flows: ExactSetThreshold::try_new(2).expect("valid threshold"),
            ..HeuristicConfig::default()
        },
        IpAllowlist::default(),
    );
    let sh_task = tokio::spawn(run_telemetry_loop(
        Arc::clone(&client),
        AutoEscalator::new(EscalatorConfig::default(), IpAllowlist::default()),
        Some(sh_engine),
        sh_rx,
    ));
    tokio::time::timeout(Duration::from_secs(2), async {
        while state.subscriber_count() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("shadow subscriber ready");

    let batch: Vec<FlowEvent> = (0..3u16)
        .map(|i| make_verdict_event(host(50), host(2), 50_000 + i, 3333, 6, |_| {}))
        .collect();
    state.publish_event_batch(FlowEventBatch {
        sequence: 1,
        events: batch.clone(),
        ..FlowEventBatch::default()
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(hook.captured().is_empty(), "shadow mode must not ban");
    let _ = sh_tx.send(true);
    let _ = sh_task.await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while state.subscriber_count() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("shadow subscriber disconnected");

    // Enforce loop receives ALLOW verdicts and escalates Stratum attacker.
    let (en_tx, en_rx) = watch::channel(false);
    let en_engine = HeuristicEngine::new(
        HeuristicConfig {
            mode: HeuristicMode::Enforce,
            stratum_min_flows: ExactSetThreshold::try_new(2).expect("valid threshold"),
            ban_ttl_sec: 90,
            ..HeuristicConfig::default()
        },
        IpAllowlist::default(),
    );
    let en_task = tokio::spawn(run_telemetry_loop(
        Arc::clone(&client),
        AutoEscalator::new(EscalatorConfig::default(), IpAllowlist::default()),
        Some(en_engine),
        en_rx,
    ));
    tokio::time::timeout(Duration::from_secs(2), async {
        while state.subscriber_count() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("enforce subscriber ready");

    state.publish_event_batch(FlowEventBatch {
        sequence: 2,
        events: batch,
        ..FlowEventBatch::default()
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while hook.captured().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("enforce heuristic ban received");

    let captured = hook.captured();
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0].target,
        OverrideTarget::Ip("10.1.0.50".parse().unwrap())
    );
    assert_eq!(captured[0].op.ttl_sec(), 90);
    assert!(captured[0].reason.starts_with("tw-l2:heuristic:stratum:"));

    let _ = en_tx.send(true);
    let _ = en_task.await;
    let _ = rpc_sd_tx.send(());
    rpc_task.await.expect("rpc join").expect("rpc ok");
    let _ = std::fs::remove_file(&sock_path);
}
