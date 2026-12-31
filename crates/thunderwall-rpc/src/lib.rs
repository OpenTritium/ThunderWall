//! `ConnectRPC` + `buffa` control-plane and telemetry server for `ThunderWall`.
//!
//! Service stubs and wire types are generated directly from
//! `proto/thunderwall/v1/engine.proto` at build time via `connectrpc-build`.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use buffa::EnumValue;
use connectrpc::http::HeaderMap;
use connectrpc::http::header::AUTHORIZATION;
use connectrpc::{
    ConnectError, ErrorCode, RequestContext, Response, Router, Server, ServiceRequest,
    ServiceResult, ServiceStream,
};
use thunderwall_api::{AuthError, ControlMethod, TokenAuthorizer};
use thunderwall_policy::{
    PolicyCompiler, PolicySnapshot, RuleAction, RuleMode as PolicyRuleMode, RuleSpec,
    WILDCARD_RULE_WARN_THRESHOLD,
};
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, broadcast, watch};
use tokio_stream::Stream;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

pub mod metrics;
pub mod reverse;
pub mod tls;

#[allow(
    clippy::all,
    clippy::pedantic,
    missing_debug_implementations,
    unreachable_pub,
    unused_qualifications
)]
pub mod proto {
    connectrpc::include_generated!();
}

pub use proto::thunderwall::engine::v1::{
    Action, ApplyReceipt, DataSetDelta, DataSetEntry, DataSetKind, EngineStatus, FailMode,
    FirewallControl, FirewallControlClient, FirewallControlExt, FirewallTelemetry,
    FirewallTelemetryClient, FirewallTelemetryExt, FlowEvent, FlowEventBatch, FlowInterimUpdate,
    FlowKey, FlowOverrideRequest, FlowSummary, FlowVerdict, OverrideReceipt, PatchReceipt,
    PortRange, Rule, RuleMode, RuleSetSnapshot, StatusRequest, TelemetrySubscribe, WorkerStatus,
};

use proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target as OverrideTarget;

/// Default engine version reported by `GetEngineStatus`.
pub const DEFAULT_ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum allowed TTL (in seconds) for an emergency flow override (24 hours).
pub const MAX_OVERRIDE_TTL_SEC: u32 = 86_400;

/// Default bounded capacity of the telemetry broadcast channel.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 256;

const OVERRIDE_PRUNE_THRESHOLD: usize = 256;
const MAX_TRACKED_OVERRIDES: usize = 65_536;
const MAX_CONCURRENT_CONNS: usize = 128;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Selectable RPC listener mode.
///
/// Mirrors the loopback safety policy in `thunderwall-api::TransportAuthMode`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindMode {
    /// Local Unix domain socket with owner-only filesystem permissions.
    Uds { socket_path: PathBuf },
    /// Plaintext TCP HTTP/1.1 + HTTP/2 (loopback only unless explicitly overridden).
    TcpPlaintext {
        bind: SocketAddr,
        unsafe_allow_plaintext_bind: bool,
    },
    /// TLS / optional mTLS TCP HTTP/2 + HTTP/1.1 with hot certificate rotation.
    TcpTls {
        bind: SocketAddr,
        tls: tls::TlsServerConfig,
    },
}

/// Bind safety validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindValidationError {
    /// Refused to bind plaintext TCP on a non-loopback address without explicit opt-in.
    NonLoopbackPlaintextRefused { bind: SocketAddr },
}

impl fmt::Display for BindValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackPlaintextRefused { bind } => write!(
                f,
                "refusing plaintext bind on non-loopback address {bind}; \
                 pass --unsafe-allow-plaintext-bind to override"
            ),
        }
    }
}

impl std::error::Error for BindValidationError {}

impl BindMode {
    /// Validates bind safety before opening the control listener.
    ///
    /// # Errors
    /// Returns [`BindValidationError::NonLoopbackPlaintextRefused`] when `TcpPlaintext`
    /// targets a non-loopback IP without `unsafe_allow_plaintext_bind = true`.
    pub fn validate_bind(&self) -> Result<(), BindValidationError> {
        if let Self::TcpPlaintext {
            bind,
            unsafe_allow_plaintext_bind: false,
        } = self
            && !bind.ip().is_loopback()
        {
            return Err(BindValidationError::NonLoopbackPlaintextRefused { bind: *bind });
        }
        Ok(())
    }
}

/// Error returned by a [`ControlPlaneHook`] when a data-plane update fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookError {
    /// Machine-readable error code (should be non-empty, for example `"DATA_PLANE_ERROR"`).
    pub code: String,
    /// Human-readable error detail explaining the failure.
    pub detail: String,
}

impl HookError {
    /// Creates a new hook error from a machine-readable code and detail message.
    pub fn new(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
        }
    }
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.code.is_empty() {
            f.write_str(&self.detail)
        } else if self.detail.is_empty() {
            f.write_str(&self.code)
        } else {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }
}

impl std::error::Error for HookError {}

/// Result returned by [`ControlPlaneHook::on_patch_dataset_ex`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PatchHookResult {
    pub applied_upserts: u32,
    pub applied_deletes: u32,
    pub evicted_flows: u64,
}

/// Synchronous hook invoked when [`EngineState`] applies control-plane mutations.
///
/// The internal state mutex is never held while a hook method runs, so hooks may safely call
/// [`EngineState`] getters and status setters (such as [`EngineState::set_rss_bytes`],
/// [`EngineState::set_workers`], or [`EngineState::set_degraded`]) without deadlocking.
///
/// Hooks must **not** re-entrantly call mutating control-plane RPCs on the same [`EngineState`],
/// because mutations are serialized behind an internal operation lock to preserve monotonic
/// generations, dataset revisions, and override IDs.
pub trait ControlPlaneHook: Send + Sync + fmt::Debug {
    /// Propagates a newly compiled policy snapshot to the backing data plane.
    ///
    /// Returns the number of existing flows evicted during activation. Values exceeding
    /// `u32::MAX` are saturatingly clamped when written to `ApplyReceipt::evicted_flows`.
    ///
    /// # Errors
    /// Returns [`HookError`] to reject the update and keep the last-known-good snapshot active.
    fn on_apply_policy(
        &self,
        version: &str,
        generation: u32,
        snapshot: &Arc<PolicySnapshot>,
        evict_existing: bool,
    ) -> Result<u64, HookError>;

    /// Propagates an emergency flow override to the backing data plane.
    ///
    /// # Errors
    /// Returns [`HookError`] to reject the override without modifying stored overrides.
    fn on_upsert_override(
        &self,
        override_id: u64,
        req: &FlowOverrideRequest,
    ) -> Result<(), HookError>;

    /// Propagates a dataset delta to the backing data plane.
    ///
    /// Returns `(applied_upserts, applied_deletes)` reported by the data plane.
    ///
    /// # Errors
    /// Returns [`HookError`] to reject the patch without modifying stored datasets or revision.
    fn on_patch_dataset(
        &self,
        req: &DataSetDelta,
        next_revision: u64,
    ) -> Result<(u32, u32), HookError>;

    /// Extended dataset patch hook reporting evicted established flows as well as patch counts.
    ///
    /// Defaults to delegating to [`Self::on_patch_dataset`] with `evicted_flows = 0`.
    ///
    /// # Errors
    /// Returns [`HookError`] to reject the patch without modifying stored datasets or revision.
    fn on_patch_dataset_ex(
        &self,
        req: &DataSetDelta,
        next_revision: u64,
    ) -> Result<PatchHookResult, HookError> {
        self.on_patch_dataset(req, next_revision)
            .map(|(applied_upserts, applied_deletes)| PatchHookResult {
                applied_upserts,
                applied_deletes,
                evicted_flows: 0,
            })
    }
}

#[derive(Debug)]
struct DataSetState {
    kind: DataSetKind,
    entries: HashMap<String, DataSetEntry>,
}

#[derive(Debug)]
struct StoredOverride {
    priority: u32,
    expire_unix_sec: u64,
}

#[derive(Debug)]
struct InnerState {
    engine_version: String,
    active_policy_version: String,
    policy_generation: u32,
    active_policy: Option<Arc<PolicySnapshot>>,
    degraded: bool,
    rss_bytes: u64,
    workers: Vec<WorkerStatus>,
    datasets: HashMap<String, DataSetState>,
    dataset_revision: u64,
    next_override_id: u64,
    overrides: HashMap<String, StoredOverride>,
    active_overrides_synced: Option<u32>,
}

/// Shared in-memory control-plane and telemetry state backing the RPC services.
#[derive(Debug)]
pub struct EngineState {
    /// Serializes mutating control RPCs across hook invocations without blocking readers.
    control_op_lock: Mutex<()>,
    inner: Mutex<InnerState>,
    hook: Option<Arc<dyn ControlPlaneHook>>,
    default_action: RuleAction,
    event_tx: broadcast::Sender<FlowEventBatch>,
    next_batch_sequence: AtomicU64,
    tls_cert_generation: AtomicU64,
    tls_cert_reload_total: AtomicU64,
    reverse_tunnel_connected: AtomicU64,
    reverse_tunnel_reconnects: AtomicU64,
}

impl Default for EngineState {
    fn default() -> Self {
        Self::new(DEFAULT_ENGINE_VERSION, DEFAULT_EVENT_CHANNEL_CAPACITY)
    }
}

impl EngineState {
    /// Creates a new in-memory engine state with the given version and telemetry buffer capacity.
    ///
    /// A zero capacity is clamped to 1 so the underlying bounded broadcast channel is always valid.
    pub fn new(engine_version: impl Into<String>, event_channel_capacity: usize) -> Self {
        let capacity = event_channel_capacity.max(1);
        let (event_tx, _rx) = broadcast::channel(capacity);
        let default_worker = WorkerStatus {
            worker_id: 0,
            last_heartbeat_age_ms: 0,
            overloaded: false,
            rx_packets: 0,
            active_flows: 0,
            stage2_flows: 0,
            dropped_low_prio_events: 0,
            dropped_high_prio_events: 0,
            ..WorkerStatus::default()
        };
        Self {
            control_op_lock: Mutex::new(()),
            inner: Mutex::new(InnerState {
                engine_version: engine_version.into(),
                active_policy_version: String::new(),
                policy_generation: 0,
                active_policy: None,
                degraded: false,
                rss_bytes: 0,
                workers: vec![default_worker],
                datasets: HashMap::new(),
                dataset_revision: 0,
                next_override_id: 1,
                overrides: HashMap::new(),
                active_overrides_synced: None,
            }),
            hook: None,
            default_action: RuleAction::Allow,
            event_tx,
            next_batch_sequence: AtomicU64::new(1),
            tls_cert_generation: AtomicU64::new(0),
            tls_cert_reload_total: AtomicU64::new(0),
            reverse_tunnel_connected: AtomicU64::new(0),
            reverse_tunnel_reconnects: AtomicU64::new(0),
        }
    }

    /// Attaches a [`ControlPlaneHook`] invoked outside the internal state lock on mutations.
    #[must_use]
    pub fn with_hook(mut self, hook: Arc<dyn ControlPlaneHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// Sets the fallback [`RuleAction`] used when compiling snapshots received via `ApplyRuleSet`.
    #[must_use]
    pub const fn with_default_action(mut self, default_action: RuleAction) -> Self {
        self.default_action = default_action;
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, InnerState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_control_op(&self) -> std::sync::MutexGuard<'_, ()> {
        self.control_op_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Publishes a flow event batch to all active telemetry subscribers without blocking.
    ///
    /// If `batch.sequence == 0`, assigns the next monotonic sequence number.
    /// Returns the number of subscribers that received the batch at the moment of sending.
    pub fn publish_event_batch(&self, mut batch: FlowEventBatch) -> usize {
        if batch.sequence == 0 {
            batch.sequence = self.next_batch_sequence.fetch_add(1, Ordering::Relaxed);
        }
        self.event_tx.send(batch).unwrap_or(0)
    }

    /// Returns the current number of active telemetry stream subscribers.
    pub fn subscriber_count(&self) -> usize {
        self.event_tx.receiver_count()
    }

    /// Returns the currently active compiled policy snapshot, if any.
    pub fn active_policy(&self) -> Option<Arc<PolicySnapshot>> {
        self.lock().active_policy.clone()
    }

    /// Returns the number of stored rules in the active snapshot.
    pub fn active_rule_count(&self) -> usize {
        self.lock()
            .active_policy
            .as_ref()
            .map_or(0, |snapshot| snapshot.rule_count())
    }

    /// Returns the number of entries stored in the given dataset, if present.
    pub fn dataset_len(&self, set_id: &str) -> Option<usize> {
        self.lock()
            .datasets
            .get(set_id)
            .map(|dataset| dataset.entries.len())
    }

    /// Returns the number of active (unexpired) flow overrides stored in memory.
    pub fn override_count(&self) -> usize {
        let now = now_unix_sec();
        let state = self.lock();
        state
            .overrides
            .values()
            .filter(|ov| ov.expire_unix_sec > now)
            .count()
    }

    /// Overrides `EngineStatus.active_overrides` with the count synced from Core 0.
    pub fn set_active_overrides(&self, count: u32) {
        self.lock().active_overrides_synced = Some(count);
    }

    /// Sets the initial active policy version string (for example when loaded from LKG).
    pub fn set_initial_policy_version(&self, version: impl Into<String>) {
        self.lock().active_policy_version = version.into();
    }

    /// Returns the currently active policy version string (empty before the first apply).
    pub fn active_policy_version(&self) -> String {
        self.lock().active_policy_version.clone()
    }

    /// Returns the generation of the currently active policy snapshot (0 before the first apply).
    pub fn policy_generation(&self) -> u32 {
        self.lock().policy_generation
    }

    /// Replaces the worker status list reported by `GetEngineStatus`.
    pub fn set_workers(&self, workers: Vec<WorkerStatus>) {
        self.lock().workers = workers;
    }

    /// Updates the degraded health flag reported by `GetEngineStatus`.
    pub fn set_degraded(&self, degraded: bool) {
        self.lock().degraded = degraded;
    }

    /// Updates the resident set size (in bytes) reported by `GetEngineStatus`.
    pub fn set_rss_bytes(&self, rss_bytes: u64) {
        self.lock().rss_bytes = rss_bytes;
    }

    /// Records the active server TLS certificate generation and optionally increments reloads.
    pub fn record_tls_cert_loaded(&self, generation: u64, is_reload: bool) {
        self.tls_cert_generation
            .store(generation, Ordering::Release);
        if is_reload {
            self.tls_cert_reload_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns the active server TLS certificate generation (`0` when TLS is inactive).
    pub fn tls_cert_generation(&self) -> u64 {
        self.tls_cert_generation.load(Ordering::Acquire)
    }

    /// Returns cumulative successful hot reloads of server TLS credentials.
    pub fn tls_cert_reload_total(&self) -> u64 {
        self.tls_cert_reload_total.load(Ordering::Acquire)
    }

    /// Updates outbound reverse management tunnel connectivity state (`0` or `1`).
    pub fn set_reverse_tunnel_connected(&self, connected: bool) {
        self.reverse_tunnel_connected
            .store(u64::from(connected), Ordering::Release);
    }

    /// Returns `1` when the outbound reverse tunnel is connected, else `0`.
    pub fn reverse_tunnel_connected(&self) -> u64 {
        self.reverse_tunnel_connected.load(Ordering::Acquire)
    }

    /// Increments the outbound reverse tunnel reconnect counter.
    pub fn inc_reverse_tunnel_reconnects(&self) {
        self.reverse_tunnel_reconnects
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Returns cumulative outbound reverse tunnel reconnect count.
    pub fn reverse_tunnel_reconnects(&self) -> u64 {
        self.reverse_tunnel_reconnects.load(Ordering::Acquire)
    }

    /// Returns a read-only snapshot matching `GetEngineStatus`.
    pub fn status_snapshot(&self) -> EngineStatus {
        self.engine_status()
    }

    fn apply_rule_set_nack(&self, error_code: &str, error_detail: String) -> ApplyReceipt {
        let state = self.lock();
        ApplyReceipt {
            accepted: false,
            active_version: state.active_policy_version.clone(),
            generation: state.policy_generation,
            error_code: error_code.to_owned(),
            error_detail,
            evicted_flows: 0,
            ..ApplyReceipt::default()
        }
    }

    fn apply_rule_set(&self, req: RuleSetSnapshot) -> ApplyReceipt {
        if req.version.trim().is_empty() {
            return self
                .apply_rule_set_nack("INVALID_ARGUMENT", "version must not be empty".to_owned());
        }

        let specs = match convert_rules(&req.rules) {
            Ok(specs) => specs,
            Err(detail) => return self.apply_rule_set_nack("INVALID_ARGUMENT", detail),
        };

        let compiled = match PolicyCompiler::compile(&specs, self.default_action) {
            Ok(snapshot) => Arc::new(snapshot),
            Err(err) => return self.apply_rule_set_nack("INVALID_CEL", err.to_string()),
        };

        if req.dry_run {
            let analysis = compiled.analyze();
            let mut warnings = Vec::new();
            if !analysis.shadowed.is_empty() {
                let ids: Vec<&str> = analysis
                    .shadowed
                    .iter()
                    .take(8)
                    .map(|item| item.rule_id.as_str())
                    .collect();
                warnings.push(format!(
                    "WARN shadowed_rules={}: {}",
                    analysis.shadowed.len(),
                    ids.join(",")
                ));
            }
            if analysis.wildcard_l3_l4_rules > WILDCARD_RULE_WARN_THRESHOLD {
                warnings.push(format!(
                    "WARN wildcard_rules={}",
                    analysis.wildcard_l3_l4_rules
                ));
            }
            let state = self.lock();
            return ApplyReceipt {
                accepted: true,
                active_version: state.active_policy_version.clone(),
                generation: state.policy_generation,
                error_code: String::new(),
                error_detail: warnings.join("; "),
                evicted_flows: 0,
                ..ApplyReceipt::default()
            };
        }

        let _op_guard = self.lock_control_op();
        let (active_version, active_generation, next_generation) = {
            let state = self.lock();
            let Some(next_generation) = state.policy_generation.checked_add(1) else {
                return ApplyReceipt {
                    accepted: false,
                    active_version: state.active_policy_version.clone(),
                    generation: state.policy_generation,
                    error_code: "RESOURCE_EXHAUSTED".to_owned(),
                    error_detail: "policy generation exhausted".to_owned(),
                    evicted_flows: 0,
                    ..ApplyReceipt::default()
                };
            };
            (
                state.active_policy_version.clone(),
                state.policy_generation,
                next_generation,
            )
        };

        let evicted_flows = if let Some(hook) = &self.hook {
            match hook.on_apply_policy(&req.version, next_generation, &compiled, req.evict_existing)
            {
                Ok(evicted) => u32::try_from(evicted).unwrap_or(u32::MAX),
                Err(err) => {
                    return ApplyReceipt {
                        accepted: false,
                        active_version,
                        generation: active_generation,
                        error_code: err.code,
                        error_detail: err.detail,
                        evicted_flows: 0,
                        ..ApplyReceipt::default()
                    };
                }
            }
        } else {
            0
        };

        let mut state = self.lock();
        state.policy_generation = next_generation;
        state.active_policy_version = req.version;
        state.active_policy = Some(compiled);

        ApplyReceipt {
            accepted: true,
            active_version: state.active_policy_version.clone(),
            generation: state.policy_generation,
            error_code: String::new(),
            error_detail: String::new(),
            evicted_flows,
            ..ApplyReceipt::default()
        }
    }

    fn patch_data_set_nack(revision: u64, error_detail: String) -> PatchReceipt {
        PatchReceipt {
            accepted: false,
            revision,
            applied_upserts: 0,
            applied_deletes: 0,
            error_detail,
            ..PatchReceipt::default()
        }
    }

    fn override_nack(error_detail: String) -> OverrideReceipt {
        OverrideReceipt {
            accepted: false,
            override_id: 0,
            expire_unix_sec: 0,
            error_detail,
            ..OverrideReceipt::default()
        }
    }

    fn validate_dataset_kind(&self, req: &DataSetDelta) -> Result<DataSetKind, PatchReceipt> {
        match req.kind {
            EnumValue::Known(DataSetKind::DATA_SET_KIND_UNSPECIFIED) => {
                Err(Self::patch_data_set_nack(
                    self.lock().dataset_revision,
                    "kind must be specified".to_owned(),
                ))
            }
            EnumValue::Unknown(raw) => Err(Self::patch_data_set_nack(
                self.lock().dataset_revision,
                format!("unknown DataSetKind value {raw}"),
            )),
            EnumValue::Known(k) => Ok(k),
        }
    }

    fn patch_data_set(&self, req: DataSetDelta) -> PatchReceipt {
        if req.set_id.trim().is_empty() {
            return Self::patch_data_set_nack(
                self.lock().dataset_revision,
                "set_id must not be empty".to_owned(),
            );
        }
        let kind = match self.validate_dataset_kind(&req) {
            Ok(k) => k,
            Err(nack) => return nack,
        };

        let _op_guard = self.lock_control_op();
        let (current_revision, next_revision) = {
            let state = self.lock();
            if !req.replace_all
                && req.expected_base_revision != 0
                && state.dataset_revision != req.expected_base_revision
            {
                return Self::patch_data_set_nack(
                    state.dataset_revision,
                    format!(
                        "NEED_FULL_SYNC: expected base revision {}, current revision is {}",
                        req.expected_base_revision, state.dataset_revision
                    ),
                );
            }
            if let Some(existing) = state.datasets.get(&req.set_id)
                && existing.kind != kind
            {
                return Self::patch_data_set_nack(
                    state.dataset_revision,
                    format!(
                        "dataset {:?} already exists with kind {:?}, cannot patch as {:?}",
                        req.set_id, existing.kind, kind
                    ),
                );
            }

            let Some(next_revision) = state.dataset_revision.checked_add(1) else {
                return Self::patch_data_set_nack(
                    state.dataset_revision,
                    "dataset revision exhausted".to_owned(),
                );
            };
            (state.dataset_revision, next_revision)
        };

        let hook_result = if let Some(hook) = &self.hook {
            match hook.on_patch_dataset_ex(&req, next_revision) {
                Ok(res) => Some(res),
                Err(err) => return Self::patch_data_set_nack(current_revision, err.to_string()),
            }
        } else {
            None
        };

        let mut state = self.lock();
        let dataset = state
            .datasets
            .entry(req.set_id)
            .or_insert_with(|| DataSetState {
                kind,
                entries: HashMap::new(),
            });

        if req.replace_all {
            dataset.entries.clear();
        }

        let mut in_memory_upserts: u32 = 0;
        for entry in req.upserts {
            dataset.entries.insert(entry.key.clone(), entry);
            in_memory_upserts = in_memory_upserts.saturating_add(1);
        }

        let mut in_memory_deletes: u32 = 0;
        for key in req.deletes {
            if dataset.entries.remove(&key).is_some() {
                in_memory_deletes = in_memory_deletes.saturating_add(1);
            }
        }

        state.dataset_revision = next_revision;
        let (applied_upserts, applied_deletes, evicted_flows) =
            hook_result.map_or((in_memory_upserts, in_memory_deletes, 0), |res| {
                (
                    res.applied_upserts,
                    res.applied_deletes,
                    u32::try_from(res.evicted_flows).unwrap_or(u32::MAX),
                )
            });

        PatchReceipt {
            accepted: true,
            revision: next_revision,
            applied_upserts,
            applied_deletes,
            error_detail: String::new(),
            evicted_flows,
            ..PatchReceipt::default()
        }
    }

    fn upsert_flow_override(&self, req: &FlowOverrideRequest) -> OverrideReceipt {
        if req.ttl_sec > MAX_OVERRIDE_TTL_SEC {
            return Self::override_nack(format!("ttl_sec must be in 0..={MAX_OVERRIDE_TTL_SEC}"));
        }
        if req.ttl_sec == 0 && req.send_rst {
            return Self::override_nack(
                "send_rst cannot be set when revoking an override (ttl_sec == 0)".to_owned(),
            );
        }
        if req.ttl_sec > 0
            && !matches!(
                req.action,
                EnumValue::Known(Action::ACTION_ALLOW | Action::ACTION_DROP)
            )
        {
            return Self::override_nack(
                "action must be ACTION_ALLOW or ACTION_DROP when ttl_sec > 0".to_owned(),
            );
        }
        if let Err(detail) = validate_override_target(req.target.as_ref()) {
            return Self::override_nack(detail);
        }

        let target_key = canonical_override_target_key(req.target.as_ref());
        let _op_guard = self.lock_control_op();
        let now = now_unix_sec();
        let (override_id, next_id) = match self.prepare_override_slot(&target_key, req, now) {
            Ok(pair) => pair,
            Err(nack) => return nack,
        };

        if let Some(hook) = &self.hook
            && let Err(err) = hook.on_upsert_override(override_id, req)
        {
            return Self::override_nack(err.to_string());
        }

        let mut state = self.lock();
        if req.ttl_sec == 0 {
            state.overrides.remove(&target_key);
            return OverrideReceipt {
                accepted: true,
                override_id: 0,
                expire_unix_sec: 0,
                error_detail: String::new(),
                ..OverrideReceipt::default()
            };
        }

        let expire_unix_sec = now.saturating_add(u64::from(req.ttl_sec));
        state.next_override_id = next_id;
        state.overrides.insert(
            target_key,
            StoredOverride {
                priority: req.priority,
                expire_unix_sec,
            },
        );
        OverrideReceipt {
            accepted: true,
            override_id,
            expire_unix_sec,
            error_detail: String::new(),
            ..OverrideReceipt::default()
        }
    }

    fn prepare_override_slot(
        &self,
        target_key: &str,
        req: &FlowOverrideRequest,
        now: u64,
    ) -> Result<(u64, u64), OverrideReceipt> {
        let mut state = self.lock();
        if state.overrides.len() >= OVERRIDE_PRUNE_THRESHOLD {
            state.overrides.retain(|_, v| v.expire_unix_sec > now);
        }
        if let Some(existing) = state.overrides.get(target_key) {
            if existing.expire_unix_sec <= now {
                state.overrides.remove(target_key);
            } else if existing.priority > req.priority {
                return Err(Self::override_nack(
                    "PERMISSION_DENIED: cannot overwrite or revoke higher-priority override"
                        .to_owned(),
                ));
            }
        }
        if req.ttl_sec == 0 {
            return Ok((0, state.next_override_id));
        }
        if !state.overrides.contains_key(target_key)
            && state.overrides.len() >= MAX_TRACKED_OVERRIDES
        {
            return Err(Self::override_nack(format!(
                "too many active overrides (limit {MAX_TRACKED_OVERRIDES})"
            )));
        }
        let override_id = state.next_override_id;
        let next_id = override_id
            .checked_add(1)
            .ok_or_else(|| Self::override_nack("override id exhausted".to_owned()))?;
        Ok((override_id, next_id))
    }

    fn engine_status(&self) -> EngineStatus {
        let now = now_unix_sec();
        let state = self.lock();
        let active_overrides = state.active_overrides_synced.unwrap_or_else(|| {
            let count = state
                .overrides
                .values()
                .filter(|ov| ov.expire_unix_sec > now)
                .count();
            u32::try_from(count).unwrap_or(u32::MAX)
        });
        EngineStatus {
            engine_version: state.engine_version.clone(),
            active_policy_version: state.active_policy_version.clone(),
            policy_generation: state.policy_generation,
            degraded: state.degraded,
            rss_bytes: state.rss_bytes,
            workers: state.workers.clone(),
            active_overrides,
            dataset_revision: state.dataset_revision,
            ..EngineStatus::default()
        }
    }
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn canonical_override_target_key(target: Option<&OverrideTarget>) -> String {
    match target {
        None => String::new(),
        Some(OverrideTarget::Ip(raw)) => match raw.parse::<IpAddr>() {
            Ok(ip) => format!("ip:{ip}"),
            Err(_) => format!("ip:{raw}"),
        },
        Some(OverrideTarget::Cidr(raw)) => {
            if let Some((addr_part, prefix_part)) = raw.split_once('/')
                && let (Ok(ip), Ok(prefix)) =
                    (addr_part.parse::<IpAddr>(), prefix_part.parse::<u8>())
            {
                let masked = match ip {
                    IpAddr::V4(v4) if prefix <= 32 => {
                        let mask = if prefix == 0 {
                            0
                        } else {
                            u32::MAX << (32 - prefix)
                        };
                        IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask))
                    }
                    IpAddr::V6(v6) if prefix <= 128 => {
                        let mask = if prefix == 0 {
                            0
                        } else {
                            u128::MAX << (128 - prefix)
                        };
                        IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
                    }
                    _ => ip,
                };
                format!("cidr:{masked}/{prefix}")
            } else {
                format!("cidr:{raw}")
            }
        }
        Some(OverrideTarget::Flow(flow)) => {
            let a = (&flow.src_ip, flow.src_port);
            let b = (&flow.dst_ip, flow.dst_port);
            let (ep0, ep1) = if a <= b { (a, b) } else { (b, a) };
            format!(
                "flow:{:x?}:{}:{:x?}:{}:{}:{}",
                ep0.0, ep0.1, ep1.0, ep1.1, flow.ip_proto, flow.vlan_id
            )
        }
    }
}

fn convert_rules(rules: &[Rule]) -> Result<Vec<RuleSpec>, String> {
    let mut specs = Vec::with_capacity(rules.len());
    for (rule_idx, rule) in rules.iter().enumerate() {
        if rule.id.trim().is_empty() {
            return Err(format!("rule {rule_idx} id must not be empty"));
        }

        let action = match rule.action {
            EnumValue::Known(Action::ACTION_ALLOW) => RuleAction::Allow,
            EnumValue::Known(Action::ACTION_DROP) => RuleAction::Drop,
            EnumValue::Known(Action::ACTION_SHADOW_LOG) => RuleAction::ShadowLog,
            EnumValue::Known(Action::ACTION_UNSPECIFIED) => {
                return Err(format!(
                    "rule {rule_idx} ({:?}) action must be specified",
                    rule.id
                ));
            }
            EnumValue::Unknown(raw) => {
                return Err(format!(
                    "rule {rule_idx} ({:?}) has unknown action value {raw}",
                    rule.id
                ));
            }
        };

        let mode = match rule.mode {
            EnumValue::Known(RuleMode::RULE_MODE_ENFORCE) => PolicyRuleMode::Enforce,
            EnumValue::Known(RuleMode::RULE_MODE_SHADOW) => PolicyRuleMode::Shadow,
            EnumValue::Known(RuleMode::RULE_MODE_UNSPECIFIED) => {
                return Err(format!(
                    "rule {rule_idx} ({:?}) mode must be specified",
                    rule.id
                ));
            }
            EnumValue::Unknown(raw) => {
                return Err(format!(
                    "rule {rule_idx} ({:?}) has unknown mode value {raw}",
                    rule.id
                ));
            }
        };

        let mut ip_protos = Vec::with_capacity(rule.ip_protos.len());
        for &proto in &rule.ip_protos {
            let proto_u8 = u8::try_from(proto).map_err(|_| {
                format!(
                    "rule {rule_idx} ({:?}) has ip_proto {proto} exceeding 255",
                    rule.id
                )
            })?;
            ip_protos.push(proto_u8);
        }

        let mut dst_ports = Vec::with_capacity(rule.dst_ports.len());
        for range in &rule.dst_ports {
            let start = u16::try_from(range.start).map_err(|_| {
                format!(
                    "rule {rule_idx} ({:?}) has port {} exceeding {}",
                    rule.id,
                    range.start,
                    u16::MAX
                )
            })?;
            let end = u16::try_from(range.end).map_err(|_| {
                format!(
                    "rule {rule_idx} ({:?}) has port {} exceeding {}",
                    rule.id,
                    range.end,
                    u16::MAX
                )
            })?;
            if start > end {
                return Err(format!(
                    "rule {rule_idx} ({:?}) has inverted port range {start}..={end}",
                    rule.id
                ));
            }
            dst_ports.push((start, end));
        }

        specs.push(RuleSpec {
            priority: rule.priority,
            id: rule.id.clone(),
            src_cidrs: rule.src_cidrs.clone(),
            dst_cidrs: rule.dst_cidrs.clone(),
            ip_protos,
            dst_ports,
            cel_expr: rule.cel_expr.clone(),
            action,
            mode,
            max_packets: rule.max_packets,
            max_bytes: rule.max_bytes,
        });
    }
    Ok(specs)
}

fn validate_override_target(target: Option<&OverrideTarget>) -> Result<(), String> {
    match target {
        None => Err("target must be specified".to_owned()),
        Some(OverrideTarget::Ip(ip)) => ip
            .parse::<IpAddr>()
            .map(|_| ())
            .map_err(|err| format!("invalid IP address {ip:?}: {err}")),
        Some(OverrideTarget::Cidr(cidr)) => validate_cidr(cidr),
        Some(OverrideTarget::Flow(flow)) => validate_flow_key(flow),
    }
}

fn validate_cidr(cidr: &str) -> Result<(), String> {
    let Some((addr_part, prefix_part)) = cidr.split_once('/') else {
        return Err(format!("invalid CIDR {cidr:?}: missing '/' prefix length"));
    };
    let addr = addr_part
        .parse::<IpAddr>()
        .map_err(|err| format!("invalid CIDR address {addr_part:?}: {err}"))?;
    if prefix_part.is_empty() || !prefix_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid CIDR prefix length {prefix_part:?}"));
    }
    let prefix = prefix_part
        .parse::<u8>()
        .map_err(|err| format!("invalid CIDR prefix length {prefix_part:?}: {err}"))?;
    let max_prefix = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(format!(
            "CIDR prefix length {prefix} exceeds maximum {max_prefix} for {addr}"
        ));
    }
    Ok(())
}

fn validate_flow_key(flow: &FlowKey) -> Result<(), String> {
    if flow.src_ip.len() != 4 && flow.src_ip.len() != 16 {
        return Err(format!(
            "flow.src_ip must be 4 or 16 bytes, got {}",
            flow.src_ip.len()
        ));
    }
    if flow.dst_ip.len() != 4 && flow.dst_ip.len() != 16 {
        return Err(format!(
            "flow.dst_ip must be 4 or 16 bytes, got {}",
            flow.dst_ip.len()
        ));
    }
    let max_port = u32::from(u16::MAX);
    if flow.src_port > max_port || flow.dst_port > max_port {
        return Err(format!(
            "flow ports must be in 0..={max_port}, got {}:{}",
            flow.src_port, flow.dst_port
        ));
    }
    if flow.ip_proto > u32::from(u8::MAX) {
        return Err(format!(
            "flow.ip_proto must be in 0..=255, got {}",
            flow.ip_proto
        ));
    }
    if flow.vlan_id > 4095 {
        return Err(format!(
            "flow.vlan_id must be in 0..=4095, got {}",
            flow.vlan_id
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct SubscriptionFilter {
    include_allow_verdicts: bool,
    include_interim_updates: bool,
    include_summaries: bool,
}

impl SubscriptionFilter {
    fn from_request(req: &TelemetrySubscribe) -> Self {
        Self {
            include_allow_verdicts: req.include_allow_verdicts,
            include_interim_updates: req.include_interim_updates,
            include_summaries: req.include_summaries,
        }
    }

    fn allows_event(self, event: &FlowEvent) -> bool {
        match event.payload.as_ref() {
            Some(EventPayload::Verdict(verdict)) => {
                self.include_allow_verdicts
                    || verdict.action != EnumValue::Known(Action::ACTION_ALLOW)
            }
            Some(EventPayload::InterimUpdate(_)) => self.include_interim_updates,
            Some(EventPayload::Summary(_)) => self.include_summaries,
            None => true,
        }
    }
}

struct EventBatchStream {
    inner: BroadcastStream<FlowEventBatch>,
    filter: SubscriptionFilter,
    max_batch_size: usize,
    pending_chunks: VecDeque<FlowEventBatch>,
    pending_lagged: u64,
}

impl EventBatchStream {
    fn new(
        rx: broadcast::Receiver<FlowEventBatch>,
        filter: SubscriptionFilter,
        max_batch_size: u32,
    ) -> Self {
        Self {
            inner: BroadcastStream::new(rx),
            filter,
            max_batch_size: usize::try_from(max_batch_size).unwrap_or(usize::MAX),
            pending_chunks: VecDeque::new(),
            pending_lagged: 0,
        }
    }
}

impl Stream for EventBatchStream {
    type Item = Result<FlowEventBatch, ConnectError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(chunk) = self.pending_chunks.pop_front() {
            return Poll::Ready(Some(Ok(chunk)));
        }

        loop {
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(BroadcastStreamRecvError::Lagged(skipped)))) => {
                    self.pending_lagged = self.pending_lagged.saturating_add(skipped);
                }
                Poll::Ready(Some(Ok(mut batch))) => {
                    let was_non_empty = !batch.events.is_empty();
                    batch.events.retain(|ev| self.filter.allows_event(ev));
                    if was_non_empty && batch.events.is_empty() {
                        continue;
                    }
                    if self.pending_lagged > 0 {
                        batch.dropped_low_prio_since_last = batch
                            .dropped_low_prio_since_last
                            .saturating_add(self.pending_lagged);
                        self.pending_lagged = 0;
                    }
                    if self.max_batch_size > 0 && batch.events.len() > self.max_batch_size {
                        let mut iter = batch.events.into_iter();
                        let mut first_chunk = true;
                        loop {
                            let chunk_events: Vec<FlowEvent> =
                                iter.by_ref().take(self.max_batch_size).collect();
                            if chunk_events.is_empty() {
                                break;
                            }
                            let chunk = FlowEventBatch {
                                sequence: batch.sequence,
                                events: chunk_events,
                                dropped_low_prio_since_last: if first_chunk {
                                    batch.dropped_low_prio_since_last
                                } else {
                                    0
                                },
                                dropped_high_prio_since_last: if first_chunk {
                                    batch.dropped_high_prio_since_last
                                } else {
                                    0
                                },
                                ..FlowEventBatch::default()
                            };
                            first_chunk = false;
                            self.pending_chunks.push_back(chunk);
                        }
                        let Some(first) = self.pending_chunks.pop_front() else {
                            continue;
                        };
                        return Poll::Ready(Some(Ok(first)));
                    }
                    return Poll::Ready(Some(Ok(batch)));
                }
            }
        }
    }
}

fn authorize_request(
    authorizer: Option<&TokenAuthorizer>,
    headers: &HeaderMap,
    method: ControlMethod,
) -> Result<(), ConnectError> {
    let Some(authorizer) = authorizer else {
        return Ok(());
    };

    let mut values = headers.get_all(AUTHORIZATION).iter();
    let header_value = match (values.next(), values.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => {
            return Err(ConnectError::new(
                ErrorCode::Unauthenticated,
                "multiple authorization headers",
            ));
        }
        (Some(val), None) => Some(val.to_str().map_err(|_| {
            ConnectError::new(
                ErrorCode::Unauthenticated,
                "malformed bearer authorization header",
            )
        })?),
    };

    authorizer
        .authorize_bearer(header_value, method)
        .map(|_| ())
        .map_err(|err| {
            let code = match err {
                AuthError::MissingToken | AuthError::MalformedHeader | AuthError::InvalidToken => {
                    ErrorCode::Unauthenticated
                }
                AuthError::InsufficientScope { .. } => ErrorCode::PermissionDenied,
            };
            ConnectError::new(code, err.to_string())
        })
}

/// Service handler implementing `FirewallControl` and `FirewallTelemetry`.
#[derive(Clone, Debug)]
pub struct ThunderwallRpcService {
    state: Arc<EngineState>,
    authorizer: Option<Arc<TokenAuthorizer>>,
}

impl ThunderwallRpcService {
    /// Wraps shared engine state in a `ConnectRPC` service handler.
    pub fn new(state: Arc<EngineState>) -> Self {
        Self {
            state,
            authorizer: None,
        }
    }

    /// Enables Bearer token RBAC enforcement on all control and telemetry RPC methods.
    #[must_use]
    pub fn with_authorizer(mut self, authorizer: TokenAuthorizer) -> Self {
        self.authorizer = Some(Arc::new(authorizer));
        self
    }

    /// Returns a clone of the backing engine state handle.
    pub fn state(&self) -> Arc<EngineState> {
        Arc::clone(&self.state)
    }

    fn check_auth(&self, ctx: &RequestContext, method: ControlMethod) -> Result<(), ConnectError> {
        authorize_request(self.authorizer.as_deref(), ctx.headers(), method)
    }
}

async fn run_control_op<T, F>(op: F) -> ServiceResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(op)
        .await
        .map(Response::new)
        .map_err(|err| ConnectError::new(ErrorCode::Internal, format!("control op failed: {err}")))
}

#[allow(refining_impl_trait)]
impl FirewallControl for ThunderwallRpcService {
    fn apply_rule_set(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RuleSetSnapshot>,
    ) -> impl Future<Output = ServiceResult<ApplyReceipt>> + Send {
        let prepared = self
            .check_auth(&ctx, ControlMethod::ApplyRuleSet)
            .map(|()| (Arc::clone(&self.state), request.to_owned_message()));
        async move {
            let (state, req) = prepared?;
            run_control_op(move || state.apply_rule_set(req)).await
        }
    }

    fn patch_data_set(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DataSetDelta>,
    ) -> impl Future<Output = ServiceResult<PatchReceipt>> + Send {
        let prepared = self
            .check_auth(&ctx, ControlMethod::PatchDataSet)
            .map(|()| (Arc::clone(&self.state), request.to_owned_message()));
        async move {
            let (state, req) = prepared?;
            run_control_op(move || state.patch_data_set(req)).await
        }
    }

    fn upsert_flow_override(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, FlowOverrideRequest>,
    ) -> impl Future<Output = ServiceResult<OverrideReceipt>> + Send {
        let prepared = self
            .check_auth(&ctx, ControlMethod::UpsertFlowOverride)
            .map(|()| (Arc::clone(&self.state), request.to_owned_message()));
        async move {
            let (state, req) = prepared?;
            run_control_op(move || state.upsert_flow_override(&req)).await
        }
    }

    fn get_engine_status(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, StatusRequest>,
    ) -> impl Future<Output = ServiceResult<EngineStatus>> + Send {
        let result = self
            .check_auth(&ctx, ControlMethod::GetEngineStatus)
            .map(|()| Response::new(self.state.engine_status()));
        std::future::ready(result)
    }
}

#[allow(refining_impl_trait)]
impl FirewallTelemetry for ThunderwallRpcService {
    fn stream_flow_events(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, TelemetrySubscribe>,
    ) -> impl Future<Output = ServiceResult<ServiceStream<FlowEventBatch>>> + Send {
        let result = self
            .check_auth(&ctx, ControlMethod::StreamFlowEvents)
            .map(|()| {
                let sub = request.to_owned_message();
                let filter = SubscriptionFilter::from_request(&sub);
                let rx = self.state.event_tx.subscribe();
                let stream: ServiceStream<FlowEventBatch> =
                    Box::pin(EventBatchStream::new(rx, filter, sub.max_batch_size));
                Response::new(stream)
            });
        std::future::ready(result)
    }
}

/// Builds a `ConnectRPC` [`Router`] serving both `FirewallControl` and `FirewallTelemetry`
/// from the supplied service handler.
pub fn build_router_for_service(service: ThunderwallRpcService) -> Router {
    let svc = Arc::new(service);
    let router = FirewallControlExt::register(Arc::clone(&svc), Router::new());
    FirewallTelemetryExt::register(svc, router)
}

/// Builds a `ConnectRPC` [`Router`] serving both `FirewallControl` and `FirewallTelemetry`.
pub fn build_router(state: Arc<EngineState>) -> Router {
    build_router_for_service(ThunderwallRpcService::new(state))
}

/// Serves `router` over a Unix domain socket until `shutdown` resolves.
///
/// Sets mode `0o600` on the socket on Unix platforms and removes the socket file on exit.
///
/// # Errors
/// Returns an error if binding the Unix socket, updating permissions, or accepting connections fails.
pub async fn serve_uds<F>(socket_path: &Path, router: Router, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let server = Server::new(router);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let shutdown_task = tokio::spawn(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    });

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let mut accept_shutdown = shutdown_rx.clone();
    let result = loop {
        tokio::select! {
            res = accept_shutdown.changed() => {
                if res.is_err() || *accept_shutdown.borrow() {
                    break Ok(());
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            eprintln!(
                                "WARN RPC_UDS max concurrent connections ({MAX_CONCURRENT_CONNS}) reached; dropping connection"
                            );
                            continue;
                        };
                        let mut conn_shutdown = shutdown_rx.clone();
                        let fut = server.serve_connection(
                            stream,
                            connectrpc::ConnectionInfo::new(),
                            async move {
                                if !*conn_shutdown.borrow() {
                                    let _ = conn_shutdown.changed().await;
                                }
                            },
                        );
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = fut.await;
                        });
                    }
                    Err(err) => {
                        eprintln!(
                            "WARN RPC_UDS accept err={err}; retrying in {}ms",
                            ACCEPT_ERROR_BACKOFF.as_millis()
                        );
                        tokio::select! {
                            res = accept_shutdown.changed() => {
                                if res.is_err() || *accept_shutdown.borrow() {
                                    break Ok(());
                                }
                            }
                            () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                        }
                    }
                }
            }
        }
    };

    shutdown_task.abort();
    let _ = std::fs::remove_file(socket_path);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip_override_req(ip: &str, action: EnumValue<Action>, ttl_sec: u32) -> FlowOverrideRequest {
        FlowOverrideRequest {
            target: Some(OverrideTarget::Ip(ip.to_owned())),
            action,
            ttl_sec,
            ..FlowOverrideRequest::default()
        }
    }

    #[test]
    fn expired_overrides_are_pruned_and_cap_enforced() {
        let state = EngineState::default();
        let now = now_unix_sec();
        {
            let mut inner = state.lock();
            for i in 0..300u32 {
                inner.overrides.insert(
                    format!("ip:198.51.100.{i}"),
                    StoredOverride {
                        priority: 0,
                        expire_unix_sec: now.saturating_sub(1),
                    },
                );
            }
        }
        assert_eq!(state.lock().overrides.len(), 300);

        let inserted = state.upsert_flow_override(&ip_override_req(
            "203.0.113.1",
            EnumValue::Known(Action::ACTION_DROP),
            60,
        ));
        assert!(inserted.accepted, "{}", inserted.error_detail);
        assert_eq!(
            state.lock().overrides.len(),
            1,
            "expired overrides must be pruned when map reaches 256 entries"
        );

        let cap = 65_536usize;
        {
            let mut inner = state.lock();
            for i in 1..cap {
                inner.overrides.insert(
                    format!("ip:cap:{i}"),
                    StoredOverride {
                        priority: 0,
                        expire_unix_sec: now.saturating_add(3600),
                    },
                );
            }
        }
        assert_eq!(state.lock().overrides.len(), cap);

        let rejected = state.upsert_flow_override(&ip_override_req(
            "203.0.113.2",
            EnumValue::Known(Action::ACTION_DROP),
            60,
        ));
        assert!(
            !rejected.accepted,
            "new override must be rejected once active override cap is reached"
        );

        let updated = state.upsert_flow_override(&ip_override_req(
            "203.0.113.1",
            EnumValue::Known(Action::ACTION_ALLOW),
            120,
        ));
        assert!(
            updated.accepted,
            "updating an existing override must still succeed at cap: {}",
            updated.error_detail
        );

        let revoked = state.upsert_flow_override(&ip_override_req(
            "203.0.113.1",
            EnumValue::Known(Action::ACTION_UNSPECIFIED),
            0,
        ));
        assert!(
            revoked.accepted,
            "revoking an existing override with ACTION_UNSPECIFIED must succeed: {}",
            revoked.error_detail
        );

        let room_freed = state.upsert_flow_override(&ip_override_req(
            "203.0.113.2",
            EnumValue::Known(Action::ACTION_DROP),
            60,
        ));
        assert!(
            room_freed.accepted,
            "new override must succeed after freeing one slot: {}",
            room_freed.error_detail
        );
    }

    #[test]
    fn flow_override_rejects_invalid_action_when_ttl_positive() {
        let state = EngineState::default();
        for action in [
            EnumValue::Known(Action::ACTION_UNSPECIFIED),
            EnumValue::Known(Action::ACTION_SHADOW_LOG),
            EnumValue::Unknown(99),
        ] {
            let nack = state.upsert_flow_override(&ip_override_req("192.0.2.5", action, 60));
            assert!(!nack.accepted, "expected NACK for action={action:?}");
            assert_eq!(
                nack.error_detail,
                "action must be ACTION_ALLOW or ACTION_DROP when ttl_sec > 0"
            );
        }

        for action in [
            EnumValue::Known(Action::ACTION_ALLOW),
            EnumValue::Known(Action::ACTION_DROP),
        ] {
            let ack = state.upsert_flow_override(&ip_override_req("192.0.2.5", action, 60));
            assert!(
                ack.accepted,
                "expected ACK for action={action:?}: {}",
                ack.error_detail
            );
        }
    }

    #[test]
    fn validate_flow_key_rejects_vlan_above_4095() {
        let base = FlowKey {
            src_ip: vec![192, 0, 2, 1],
            dst_ip: vec![198, 51, 100, 1],
            src_port: 1234,
            dst_port: 443,
            ip_proto: 6,
            vlan_id: 4096,
            ..FlowKey::default()
        };
        let err = validate_flow_key(&base).expect_err("vlan_id 4096 must be rejected");
        assert!(err.contains("4095"), "unexpected error: {err}");

        let ok = FlowKey {
            vlan_id: 4095,
            ..base
        };
        assert!(validate_flow_key(&ok).is_ok());
    }
}
