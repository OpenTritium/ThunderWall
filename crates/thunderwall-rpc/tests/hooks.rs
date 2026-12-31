//! Tests for `ControlPlaneHook` integration, LKG atomicity, lock safety, and `EngineState` helpers.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::Duration;

use buffa::EnumValue;
use connectrpc::client::{ClientConfig, Http2Connection};
use connectrpc::http::Uri;
use thunderwall_api::{OverrideTarget as ApiOverrideTarget, ValidatedOverride};
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target as OverrideTarget;
use thunderwall_rpc::{
    Action, ApplyHookResult, ControlPlaneHook, DataSetDelta, DataSetEntry, DataSetKind,
    DataSetPatch, EngineState, FirewallControlClient, FlowOverrideRequest, HookError,
    HookErrorCode, PatchHookResult, PortRange, Rule, RuleMode, RuleSetSnapshot, StatusRequest,
    ThunderwallRpcService, build_router_for_service,
};
use tokio::sync::oneshot;

type SharedControlClient = FirewallControlClient<connectrpc::client::SharedHttp2Connection>;

struct RunningServer {
    addr: SocketAddr,
    state: Arc<EngineState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
}

impl RunningServer {
    async fn start(state: Arc<EngineState>) -> Self {
        let router = build_router_for_service(ThunderwallRpcService::new(Arc::clone(&state)));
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

    async fn client(&self) -> SharedControlClient {
        let uri: Uri = format!("http://{}", self.addr)
            .parse()
            .expect("valid base URI");
        let conn = Http2Connection::connect_plaintext(uri.clone())
            .await
            .expect("connect HTTP/2 plaintext to test server")
            .shared(64);
        FirewallControlClient::new(conn, ClientConfig::new(uri))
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct PolicyCall {
    version: String,
    generation: u32,
    rule_count: usize,
    evict_existing: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OverrideCall {
    override_id: u64,
    ttl_sec: u32,
    target_ip: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PatchCall {
    patch: DataSetPatch,
    next_revision: u64,
}

#[derive(Debug, Default)]
struct RecordingHook {
    policy_calls: Mutex<Vec<PolicyCall>>,
    override_calls: Mutex<Vec<OverrideCall>>,
    patch_calls: Mutex<Vec<PatchCall>>,
    policy_result: Mutex<Option<Result<u64, HookError>>>,
    override_result: Mutex<Option<Result<(), HookError>>>,
    patch_result: Mutex<Option<Result<PatchHookResult, HookError>>>,
}

impl RecordingHook {
    fn set_policy_result(&self, result: Result<u64, HookError>) {
        *self.policy_result.lock().unwrap() = Some(result);
    }

    fn set_override_result(&self, result: Result<(), HookError>) {
        *self.override_result.lock().unwrap() = Some(result);
    }

    fn set_patch_result(&self, result: Result<PatchHookResult, HookError>) {
        *self.patch_result.lock().unwrap() = Some(result);
    }
}

impl ControlPlaneHook for RecordingHook {
    fn on_apply_policy(
        &self,
        version: &str,
        generation: u32,
        snapshot: &thunderwall_policy::PolicySnapshot,
        evict_existing: bool,
    ) -> Result<ApplyHookResult, HookError> {
        self.policy_calls.lock().unwrap().push(PolicyCall {
            version: version.to_owned(),
            generation,
            rule_count: snapshot.rule_count(),
            evict_existing,
        });
        self.policy_result
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(Ok(0))
            .map(|evicted_flows| ApplyHookResult {
                evicted_flows,
                ..ApplyHookResult::default()
            })
    }

    fn on_upsert_override(
        &self,
        override_id: u64,
        req: &ValidatedOverride,
    ) -> Result<(), HookError> {
        let target_ip = match req.target {
            ApiOverrideTarget::Ip(ip) => Some(ip.to_string()),
            ApiOverrideTarget::Flow(_) | ApiOverrideTarget::Cidr(_) => None,
        };
        self.override_calls.lock().unwrap().push(OverrideCall {
            override_id,
            ttl_sec: req.op.ttl_sec(),
            target_ip,
        });
        self.override_result
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(Ok(()))
    }

    fn on_patch_dataset(
        &self,
        req: DataSetPatch,
        next_revision: u64,
    ) -> Result<PatchHookResult, HookError> {
        self.patch_calls.lock().unwrap().push(PatchCall {
            patch: req,
            next_revision,
        });
        self.patch_result
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| Ok(PatchHookResult::default()))
    }
}

fn sample_rule(id: &str, port: u32) -> Rule {
    Rule {
        priority: 10,
        id: id.to_owned(),
        dst_ports: vec![PortRange {
            start: port,
            end: port,
            ..PortRange::default()
        }],
        action: EnumValue::Known(Action::ACTION_DROP),
        mode: EnumValue::Known(RuleMode::RULE_MODE_ENFORCE),
        ..Rule::default()
    }
}

fn sample_override(ip: &str, ttl_sec: u32) -> FlowOverrideRequest {
    FlowOverrideRequest {
        target: Some(OverrideTarget::Ip(ip.to_owned())),
        action: EnumValue::Known(Action::ACTION_DROP),
        ttl_sec,
        reason: "incident".to_owned(),
        ..FlowOverrideRequest::default()
    }
}

fn sample_delta(set_id: &str, keys: &[&str], deletes: &[&str]) -> DataSetDelta {
    DataSetDelta {
        set_id: set_id.to_owned(),
        kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR),
        upserts: keys
            .iter()
            .map(|k| DataSetEntry {
                key: (*k).to_owned(),
                tag_bits: u64::from(set_id == "stage0_bypass"),
                ..DataSetEntry::default()
            })
            .collect(),
        deletes: deletes.iter().map(|k| (*k).to_owned()).collect(),
        ..DataSetDelta::default()
    }
}

#[test]
fn hook_error_display_and_error_trait() {
    let both = HookError::new(HookErrorCode::DataPlaneError, "hash map exhausted");
    assert_eq!(both.code, HookErrorCode::DataPlaneError);
    assert_eq!(both.code.as_str(), "DATA_PLANE_ERROR");
    assert_eq!(both.detail, "hash map exhausted");
    assert_eq!(both.to_string(), "DATA_PLANE_ERROR: hash map exhausted");
    let _: &dyn std::error::Error = &both;

    assert_eq!(
        HookError::new(HookErrorCode::Unavailable, "").to_string(),
        "UNAVAILABLE"
    );
    for (code, wire) in [
        (HookErrorCode::InvalidArgument, "INVALID_ARGUMENT"),
        (HookErrorCode::DataPlaneError, "DATA_PLANE_ERROR"),
        (HookErrorCode::Unavailable, "UNAVAILABLE"),
        (HookErrorCode::DeadlineExceeded, "DEADLINE_EXCEEDED"),
        (HookErrorCode::Unimplemented, "UNIMPLEMENTED"),
        (HookErrorCode::FailedPrecondition, "FAILED_PRECONDITION"),
        (HookErrorCode::PermissionDenied, "PERMISSION_DENIED"),
        (HookErrorCode::Internal, "INTERNAL"),
    ] {
        assert_eq!(code.as_str(), wire);
        assert_eq!(code.to_string(), wire);
    }
}

#[tokio::test]
async fn hook_receives_exact_args_propagates_counts_and_rss_status() {
    let hook = Arc::new(RecordingHook::default());
    hook.set_policy_result(Ok(17));
    hook.set_patch_result(Ok(PatchHookResult {
        applied_upserts: 9,
        applied_deletes: 4,
        set_len: Some(12),
        ..Default::default()
    }));
    hook.set_override_result(Ok(()));

    let state = Arc::new(EngineState::default().with_hook(Arc::clone(&hook) as _));
    let server = RunningServer::start(Arc::clone(&state)).await;
    let control = server.client().await;

    let policy_ack = control
        .apply_rule_set(RuleSetSnapshot {
            version: "v1".to_owned(),
            rules: vec![sample_rule("deny-443", 443), sample_rule("deny-8443", 8443)],
            evict_existing: true,
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("apply_rule_set")
        .into_owned();
    assert!(policy_ack.accepted);
    assert_eq!(policy_ack.active_version, "v1");
    assert_eq!(policy_ack.generation, 1);
    assert_eq!(policy_ack.evicted_flows, 17);
    assert_eq!(server.state.active_policy_version(), "v1");
    assert_eq!(server.state.policy_generation(), 1);
    assert_eq!(server.state.active_rule_count(), 2);

    assert_eq!(
        *hook.policy_calls.lock().unwrap(),
        vec![PolicyCall {
            version: "v1".to_owned(),
            generation: 1,
            rule_count: 2,
            evict_existing: true,
        }]
    );

    let patch_ack = control
        .patch_data_set(sample_delta(
            "stage0_deny",
            &["198.51.100.0/24"],
            &["203.0.113.0/24"],
        ))
        .await
        .expect("patch_data_set")
        .into_owned();
    assert!(patch_ack.accepted);
    assert_eq!(patch_ack.revision, 1);
    // Counts come from the hook return value rather than the in-memory delta counts (1, 0).
    assert_eq!(patch_ack.applied_upserts, 9);
    assert_eq!(patch_ack.applied_deletes, 4);
    assert_eq!(server.state.dataset_len("stage0_deny"), Some(12));

    assert_eq!(
        *hook.patch_calls.lock().unwrap(),
        vec![PatchCall {
            patch: sample_delta("stage0_deny", &["198.51.100.0/24"], &["203.0.113.0/24"])
                .try_into()
                .unwrap(),
            next_revision: 1,
        }]
    );

    let override_ack = control
        .upsert_flow_override(sample_override("203.0.113.10", 120))
        .await
        .expect("upsert_flow_override")
        .into_owned();
    assert!(override_ack.accepted);
    assert_eq!(override_ack.override_id, 1);
    assert_eq!(server.state.override_count(), 1);
    assert_eq!(
        *hook.override_calls.lock().unwrap(),
        vec![OverrideCall {
            override_id: 1,
            ttl_sec: 120,
            target_ip: Some("203.0.113.10".to_owned()),
        }]
    );

    server
        .state
        .set_runtime_status(thunderwall_rpc::RuntimeStatus {
            rss_bytes: 134_217_728,
            ..Default::default()
        });
    let status = control
        .get_engine_status(StatusRequest::default())
        .await
        .expect("get_engine_status")
        .into_owned();
    assert_eq!(status.active_policy_version, "v1");
    assert_eq!(status.policy_generation, 1);
    assert_eq!(status.rss_bytes, 134_217_728);

    server.shutdown().await;
}

async fn seed_lkg_state(
    control: &SharedControlClient,
    state: &EngineState,
) -> thunderwall_policy::PolicySnapshot {
    let seed_policy = control
        .apply_rule_set(RuleSetSnapshot {
            version: "lkg-v1".to_owned(),
            rules: vec![sample_rule("allow-seed", 80)],
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("seed policy")
        .into_owned();
    assert!(seed_policy.accepted);

    let seed_patch = control
        .patch_data_set(sample_delta(
            "stage0_deny",
            &["198.51.100.0/24", "203.0.113.0/24"],
            &[],
        ))
        .await
        .expect("seed dataset")
        .into_owned();
    assert!(seed_patch.accepted);
    assert_eq!(seed_patch.revision, 1);

    let seed_override = control
        .upsert_flow_override(sample_override("192.0.2.1", 60))
        .await
        .expect("seed override")
        .into_owned();
    assert!(seed_override.accepted);
    assert_eq!(seed_override.override_id, 1);

    state.active_policy().expect("LKG snapshot must exist")
}

async fn assert_invalid_inputs_skip_hook(control: &SharedControlClient, hook: &RecordingHook) {
    let calls_before = (
        hook.policy_calls.lock().unwrap().len(),
        hook.patch_calls.lock().unwrap().len(),
        hook.override_calls.lock().unwrap().len(),
    );

    let bad_policy = control
        .apply_rule_set(RuleSetSnapshot {
            version: "   ".to_owned(),
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("empty version")
        .into_owned();
    assert!(!bad_policy.accepted);

    let bad_patch_kind = control
        .patch_data_set(DataSetDelta {
            set_id: "stage0_deny".to_owned(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_DOMAIN),
            ..DataSetDelta::default()
        })
        .await
        .expect("mismatched dataset kind")
        .into_owned();
    assert!(!bad_patch_kind.accepted);

    let mut bad_override_req = sample_override("192.0.2.2", 0);
    bad_override_req.send_rst = true;
    let bad_override = control
        .upsert_flow_override(bad_override_req)
        .await
        .expect("revoke with send_rst")
        .into_owned();
    assert!(!bad_override.accepted);

    assert_eq!(
        calls_before,
        (
            hook.policy_calls.lock().unwrap().len(),
            hook.patch_calls.lock().unwrap().len(),
            hook.override_calls.lock().unwrap().len(),
        )
    );
}

async fn assert_next_success_reuses_ids(
    control: &SharedControlClient,
    state: &EngineState,
    hook: &RecordingHook,
) {
    // Subsequent successes reuse uncommitted IDs; evicted_flows > u32::MAX saturates.
    hook.set_policy_result(Ok(u64::from(u32::MAX) + 5));
    hook.set_patch_result(Ok(PatchHookResult {
        applied_upserts: 1,
        applied_deletes: 0,
        set_len: Some(3),
        ..Default::default()
    }));
    hook.set_override_result(Ok(()));

    let next_policy = control
        .apply_rule_set(RuleSetSnapshot {
            version: "good-v2".to_owned(),
            rules: vec![sample_rule("r1", 80)],
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("next valid policy")
        .into_owned();
    assert!(next_policy.accepted);
    assert_eq!(next_policy.generation, 2);
    assert_eq!(next_policy.evicted_flows, u32::MAX);

    let next_patch = control
        .patch_data_set(sample_delta("stage0_deny", &["192.0.2.0/24"], &[]))
        .await
        .expect("next valid patch")
        .into_owned();
    assert!(next_patch.accepted);
    assert_eq!(next_patch.revision, 2);
    assert_eq!(state.dataset_len("stage0_deny"), Some(3));

    let next_override = control
        .upsert_flow_override(sample_override("192.0.2.10", 300))
        .await
        .expect("next valid override")
        .into_owned();
    assert!(next_override.accepted);
    assert_eq!(next_override.override_id, 2);
    assert_eq!(state.override_count(), 2);
}

#[tokio::test]
async fn hook_errors_preserve_lkg_state_and_validation_skips_hook() {
    let hook = Arc::new(RecordingHook::default());
    hook.set_policy_result(Ok(3));
    hook.set_patch_result(Ok(PatchHookResult {
        applied_upserts: 2,
        applied_deletes: 0,
        set_len: Some(2),
        ..Default::default()
    }));
    hook.set_override_result(Ok(()));

    let state = Arc::new(EngineState::default().with_hook(Arc::clone(&hook) as _));
    let server = RunningServer::start(Arc::clone(&state)).await;
    let control = server.client().await;

    let lkg_snapshot = seed_lkg_state(&control, &server.state).await;
    assert_invalid_inputs_skip_hook(&control, &hook).await;

    hook.set_policy_result(Err(HookError::new(
        HookErrorCode::DataPlaneError,
        "verifier failure",
    )));
    hook.set_patch_result(Err(HookError::new(
        HookErrorCode::Unavailable,
        "dataset map capacity",
    )));
    hook.set_override_result(Err(HookError::new(
        HookErrorCode::DeadlineExceeded,
        "override map busy",
    )));

    let nack_policy = control
        .apply_rule_set(RuleSetSnapshot {
            version: "bad-v2".to_owned(),
            rules: vec![sample_rule("r1", 80), sample_rule("r2", 443)],
            evict_existing: true,
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("failed apply_rule_set")
        .into_owned();
    assert!(!nack_policy.accepted);
    assert_eq!(nack_policy.active_version, "lkg-v1");
    assert_eq!(nack_policy.generation, 1);
    assert_eq!(nack_policy.error_code, "DATA_PLANE_ERROR");
    assert_eq!(nack_policy.error_detail, "verifier failure");
    assert_eq!(nack_policy.evicted_flows, 0);
    assert_eq!(server.state.active_policy_version(), "lkg-v1");
    assert_eq!(server.state.policy_generation(), 1);
    assert_eq!(server.state.active_rule_count(), 1);
    assert!(std::ptr::eq(
        lkg_snapshot.index(),
        server.state.active_policy().expect("LKG preserved").index(),
    ));

    let nack_patch_existing = control
        .patch_data_set(sample_delta(
            "stage0_deny",
            &["192.0.2.0/24"],
            &["198.51.100.0/24"],
        ))
        .await
        .expect("failed patch existing")
        .into_owned();
    assert!(!nack_patch_existing.accepted);
    assert_eq!(nack_patch_existing.revision, 1);
    assert_eq!(nack_patch_existing.applied_upserts, 0);
    assert_eq!(nack_patch_existing.applied_deletes, 0);
    assert!(nack_patch_existing.error_detail.contains("UNAVAILABLE"));
    assert!(
        nack_patch_existing
            .error_detail
            .contains("dataset map capacity")
    );
    assert_eq!(server.state.dataset_len("stage0_deny"), Some(2));

    let nack_patch_new = control
        .patch_data_set(sample_delta("stage0_bypass", &["192.0.2.0/24"], &[]))
        .await
        .expect("failed patch new")
        .into_owned();
    assert!(!nack_patch_new.accepted);
    assert_eq!(nack_patch_new.revision, 1);
    assert_eq!(server.state.dataset_len("stage0_bypass"), None);

    let nack_override = control
        .upsert_flow_override(sample_override("192.0.2.9", 300))
        .await
        .expect("failed override")
        .into_owned();
    assert!(!nack_override.accepted);
    assert_eq!(nack_override.override_id, 0);
    assert_eq!(nack_override.expire_unix_sec, 0);
    assert!(nack_override.error_detail.contains("DEADLINE_EXCEEDED"));
    assert!(nack_override.error_detail.contains("override map busy"));
    assert_eq!(server.state.override_count(), 1);

    assert_next_success_reuses_ids(&control, &server.state, &hook).await;
    server.shutdown().await;
}

#[derive(Debug)]
struct ReentrantHook {
    state: OnceLock<Arc<EngineState>>,
    policy_entered: AtomicBool,
    override_entered: AtomicBool,
    patch_entered: AtomicBool,
    pause_policy_tx: Mutex<Option<mpsc::Sender<()>>>,
    resume_policy_rx: Mutex<Option<mpsc::Receiver<()>>>,
}

impl ReentrantHook {
    fn new(pause_tx: mpsc::Sender<()>, resume_rx: mpsc::Receiver<()>) -> Self {
        Self {
            state: OnceLock::new(),
            policy_entered: AtomicBool::new(false),
            override_entered: AtomicBool::new(false),
            patch_entered: AtomicBool::new(false),
            pause_policy_tx: Mutex::new(Some(pause_tx)),
            resume_policy_rx: Mutex::new(Some(resume_rx)),
        }
    }

    fn read_all_getters(&self, rss: u64) {
        let state = self.state.get().expect("state initialized");
        let _ = state.active_policy();
        let _ = state.active_rule_count();
        let _ = state.active_policy_version();
        let _ = state.policy_generation();
        let _ = state.dataset_len("stage0_deny");
        let _ = state.override_count();
        state.set_runtime_status(thunderwall_rpc::RuntimeStatus {
            rss_bytes: rss,
            ..Default::default()
        });
    }
}

impl ControlPlaneHook for ReentrantHook {
    fn on_apply_policy(
        &self,
        _version: &str,
        generation: u32,
        _snapshot: &thunderwall_policy::PolicySnapshot,
        _evict_existing: bool,
    ) -> Result<ApplyHookResult, HookError> {
        let state = self.state.get().expect("state initialized");
        // Commit must not happen before the hook returns Ok.
        assert_eq!(state.policy_generation(), generation - 1);
        self.read_all_getters(4096);
        self.policy_entered.store(true, Ordering::SeqCst);
        if let Some(tx) = self.pause_policy_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(rx) = self.resume_policy_rx.lock().unwrap().take() {
            rx.recv_timeout(Duration::from_secs(2))
                .expect("timed out waiting to resume policy hook");
        }
        Ok(ApplyHookResult {
            evicted_flows: 5,
            ..ApplyHookResult::default()
        })
    }

    fn on_upsert_override(
        &self,
        override_id: u64,
        _req: &ValidatedOverride,
    ) -> Result<(), HookError> {
        let state = self.state.get().expect("state initialized");
        assert_eq!(state.override_count() as u64, override_id - 1);
        self.read_all_getters(8192);
        self.override_entered.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn on_patch_dataset(
        &self,
        _req: DataSetPatch,
        _next_revision: u64,
    ) -> Result<PatchHookResult, HookError> {
        self.read_all_getters(16_384);
        self.patch_entered.store(true, Ordering::SeqCst);
        Ok(PatchHookResult {
            applied_upserts: 1,
            ..PatchHookResult::default()
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hooks_allow_reentrant_reads_and_concurrent_engine_status() {
    let (pause_tx, pause_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let hook = Arc::new(ReentrantHook::new(pause_tx, resume_rx));
    let state = Arc::new(EngineState::default().with_hook(Arc::clone(&hook) as _));
    hook.state
        .set(Arc::clone(&state))
        .expect("set hook state handle");

    let server = RunningServer::start(Arc::clone(&state)).await;
    let control = server.client().await;
    let control_for_apply = control.clone();

    let apply_task = tokio::spawn(async move {
        control_for_apply
            .apply_rule_set(RuleSetSnapshot {
                version: "reentrant-v1".to_owned(),
                rules: vec![sample_rule("r1", 443)],
                ..RuleSetSnapshot::default()
            })
            .await
            .expect("apply_rule_set")
            .into_owned()
    });

    tokio::task::spawn_blocking(move || {
        pause_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("policy hook did not start");
    })
    .await
    .expect("join pause waiter");

    // While on_apply_policy is paused mid-flight, GetEngineStatus must succeed immediately
    // with the pre-commit policy and the rss_bytes updated inside the hook.
    let status = tokio::time::timeout(
        Duration::from_secs(2),
        control.get_engine_status(StatusRequest::default()),
    )
    .await
    .expect("GetEngineStatus deadlocked while policy hook was executing")
    .expect("GetEngineStatus RPC error")
    .into_owned();
    assert_eq!(status.policy_generation, 0);
    assert_eq!(status.active_policy_version, "");
    assert_eq!(status.rss_bytes, 4096);

    resume_tx.send(()).expect("resume policy hook");
    let apply_ack = tokio::time::timeout(Duration::from_secs(2), apply_task)
        .await
        .expect("apply_rule_set timed out")
        .expect("apply task panicked");
    assert!(apply_ack.accepted);
    assert_eq!(apply_ack.generation, 1);
    assert_eq!(apply_ack.evicted_flows, 5);

    let override_ack = tokio::time::timeout(
        Duration::from_secs(2),
        control.upsert_flow_override(sample_override("203.0.113.5", 60)),
    )
    .await
    .expect("override deadlocked")
    .expect("override RPC")
    .into_owned();
    assert!(override_ack.accepted);

    let patch_ack = tokio::time::timeout(
        Duration::from_secs(2),
        control.patch_data_set(sample_delta("stage0_deny", &["198.51.100.0/24"], &[])),
    )
    .await
    .expect("patch deadlocked")
    .expect("patch RPC")
    .into_owned();
    assert!(patch_ack.accepted);

    assert!(hook.policy_entered.load(Ordering::SeqCst));
    assert!(hook.override_entered.load(Ordering::SeqCst));
    assert!(hook.patch_entered.load(Ordering::SeqCst));

    let final_status = control
        .get_engine_status(StatusRequest::default())
        .await
        .expect("final status")
        .into_owned();
    assert_eq!(final_status.policy_generation, 1);
    assert_eq!(final_status.active_policy_version, "reentrant-v1");
    assert_eq!(final_status.rss_bytes, 16_384);

    server.shutdown().await;
}

#[derive(Debug, Default)]
struct SerializingHook {
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    generations: Mutex<Vec<u32>>,
}

impl ControlPlaneHook for SerializingHook {
    fn on_apply_policy(
        &self,
        _version: &str,
        generation: u32,
        _snapshot: &thunderwall_policy::PolicySnapshot,
        _evict_existing: bool,
    ) -> Result<ApplyHookResult, HookError> {
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(20));
        self.generations.lock().unwrap().push(generation);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        Ok(ApplyHookResult::default())
    }

    fn on_upsert_override(
        &self,
        _override_id: u64,
        _req: &ValidatedOverride,
    ) -> Result<(), HookError> {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_apply_rule_set_calls_serialize_with_monotonic_generations() {
    let hook = Arc::new(SerializingHook::default());
    let state = Arc::new(EngineState::default().with_hook(Arc::clone(&hook) as _));
    let server = RunningServer::start(Arc::clone(&state)).await;
    let control = server.client().await;

    let mut handles = Vec::new();
    for idx in 1..=3 {
        let client = control.clone();
        handles.push(tokio::spawn(async move {
            client
                .apply_rule_set(RuleSetSnapshot {
                    version: format!("v{idx}"),
                    rules: vec![sample_rule(&format!("r{idx}"), 443)],
                    ..RuleSetSnapshot::default()
                })
                .await
                .expect("concurrent apply_rule_set")
                .into_owned()
        }));
    }

    let mut ack_gens = Vec::new();
    for handle in handles {
        let ack = handle.await.expect("apply task panicked");
        assert!(ack.accepted);
        ack_gens.push(ack.generation);
    }
    ack_gens.sort_unstable();

    assert_eq!(hook.max_in_flight.load(Ordering::SeqCst), 1);
    assert_eq!(*hook.generations.lock().unwrap(), vec![1, 2, 3]);
    assert_eq!(ack_gens, vec![1, 2, 3]);
    assert_eq!(server.state.policy_generation(), 3);

    server.shutdown().await;
}

#[tokio::test]
async fn apply_rule_set_honors_engine_state_default_action() {
    use thunderwall_policy::RuleAction;

    let state = Arc::new(EngineState::default().with_default_action(RuleAction::Drop));
    let server = RunningServer::start(Arc::clone(&state)).await;
    let control = server.client().await;

    let ack = control
        .apply_rule_set(RuleSetSnapshot {
            version: "v-deny".to_owned(),
            rules: vec![sample_rule("deny-23", 23)],
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("apply_rule_set")
        .into_owned();
    assert!(ack.accepted);
    let snap = state.active_policy().expect("active policy");
    assert_eq!(snap.default_action(), RuleAction::Drop);

    server.shutdown().await;
}

#[tokio::test]
#[expect(clippy::too_many_lines)]
async fn dry_run_dataset_optimistic_lock_override_revoke_priority_and_status_fields() {
    let hook = Arc::new(RecordingHook::default());
    let state = Arc::new(EngineState::default().with_hook(Arc::clone(&hook) as _));
    let server = RunningServer::start(Arc::clone(&state)).await;
    let control = server.client().await;

    // 1) dry_run validates without mutating state or calling hook; invalid CEL still fails.
    let dry_ok = control
        .apply_rule_set(RuleSetSnapshot {
            version: "dry-v1".to_owned(),
            rules: vec![sample_rule("r-dry", 443)],
            dry_run: true,
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("dry_run apply")
        .into_owned();
    assert!(dry_ok.accepted);
    assert_eq!(dry_ok.generation, 0);
    assert_eq!(state.policy_generation(), 0);
    assert_eq!(state.active_policy_version(), "");
    assert!(hook.policy_calls.lock().unwrap().is_empty());

    let mut bad_rule = sample_rule("r-bad", 443);
    bad_rule.cel_expr = "invalid ((( syntax".to_owned();
    let dry_bad = control
        .apply_rule_set(RuleSetSnapshot {
            version: "dry-bad".to_owned(),
            rules: vec![bad_rule],
            dry_run: true,
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("dry_run invalid cel")
        .into_owned();
    assert!(!dry_bad.accepted);
    assert_eq!(dry_bad.error_code, "INVALID_CEL");

    let mut r_broad = sample_rule("r-broad", 443);
    r_broad.priority = 10;
    r_broad.cel_expr = String::new();
    let mut r_shadowed = sample_rule("r-shadowed", 443);
    r_shadowed.priority = 20;
    let dry_warn = control
        .apply_rule_set(RuleSetSnapshot {
            version: "dry-warn".to_owned(),
            rules: vec![r_broad.clone(), r_shadowed.clone()],
            dry_run: true,
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("dry_run shadowed warning")
        .into_owned();
    assert!(dry_warn.accepted);
    assert_eq!(dry_warn.error_detail, "");
    assert_eq!(
        dry_warn.warnings,
        ["WARN POLICY_SHADOWED count=1 rules=r-shadowed"]
    );
    assert_eq!(state.policy_generation(), 0);
    assert!(hook.policy_calls.lock().unwrap().is_empty());

    let applied = control
        .apply_rule_set(RuleSetSnapshot {
            version: "applied-warn".to_owned(),
            rules: vec![r_broad, r_shadowed],
            ..RuleSetSnapshot::default()
        })
        .await
        .expect("apply after preview")
        .into_owned();
    assert!(applied.accepted);
    assert_eq!(applied.warnings, dry_warn.warnings);
    assert_eq!(state.policy_generation(), 1);

    // 2) Dataset optimistic lock: NEED_FULL_SYNC on base mismatch, replace_all bypasses check.
    let p1 = control
        .patch_data_set(sample_delta("stage0_deny", &["198.51.100.0/24"], &[]))
        .await
        .expect("patch 1")
        .into_owned();
    assert!(p1.accepted);
    assert_eq!(p1.revision, 1);

    let mut outdated = sample_delta("stage0_deny", &["203.0.113.0/24"], &[]);
    outdated.expected_base_revision = 99;
    let p_stale = control
        .patch_data_set(outdated)
        .await
        .expect("stale patch")
        .into_owned();
    assert!(!p_stale.accepted);
    assert!(p_stale.error_detail.contains("NEED_FULL_SYNC"));
    assert_eq!(p_stale.revision, 1);

    let mut matched = sample_delta("stage0_deny", &["203.0.113.0/24"], &[]);
    matched.expected_base_revision = 1;
    let p2 = control
        .patch_data_set(matched)
        .await
        .expect("matched patch")
        .into_owned();
    assert!(p2.accepted);
    assert_eq!(p2.revision, 2);

    let mut full = sample_delta("stage0_deny", &["192.0.2.0/24"], &[]);
    full.replace_all = true;
    full.expected_base_revision = 999;
    let p3 = control
        .patch_data_set(full)
        .await
        .expect("replace_all bypasses base check")
        .into_owned();
    assert!(p3.accepted);
    assert_eq!(p3.revision, 3);

    // 3) Override priority guard & ttl_sec=0 revoke, plus EngineStatus counters.
    let mut manual = sample_override("203.0.113.77", 120);
    manual.priority = 100;
    assert!(
        control
            .upsert_flow_override(manual)
            .await
            .expect("manual override")
            .into_owned()
            .accepted
    );

    let st_mid = control
        .get_engine_status(StatusRequest::default())
        .await
        .expect("status mid")
        .into_owned();
    assert_eq!(st_mid.active_overrides, 1);
    assert_eq!(st_mid.dataset_revision, 3);

    // Lower-priority overwrite and revoke must be refused.
    let low_overwrite = control
        .upsert_flow_override(sample_override("203.0.113.77", 60))
        .await
        .expect("low overwrite")
        .into_owned();
    assert!(!low_overwrite.accepted);
    assert!(low_overwrite.error_detail.contains("PERMISSION_DENIED"));

    let low_revoke = control
        .upsert_flow_override(sample_override("203.0.113.77", 0))
        .await
        .expect("low revoke")
        .into_owned();
    assert!(!low_revoke.accepted);
    assert!(low_revoke.error_detail.contains("PERMISSION_DENIED"));

    // Equal/higher-priority revoke succeeds and clears active_overrides.
    let mut high_revoke = sample_override("203.0.113.77", 0);
    high_revoke.priority = 100;
    let revoked = control
        .upsert_flow_override(high_revoke)
        .await
        .expect("high revoke")
        .into_owned();
    assert!(revoked.accepted);
    assert_eq!(revoked.override_id, 0);

    let st_end = control
        .get_engine_status(StatusRequest::default())
        .await
        .expect("status end")
        .into_owned();
    assert_eq!(st_end.active_overrides, 0);
    assert_eq!(st_end.dataset_revision, 3);

    server.shutdown().await;
}
