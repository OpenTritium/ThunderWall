//! `ConnectRPC` + `buffa` control-plane and telemetry server for `ThunderWall`.
//!
//! Service stubs and wire types are generated directly from
//! `proto/thunderwall/v1/engine.proto` at build time via `connectrpc-build`.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use buffa::EnumValue;
use connectrpc::{
    RequestContext, Response, Router, Server, ServiceRequest, ServiceResult, ServiceStream,
};
use tokio::net::UnixListener;
use tokio::sync::{broadcast, watch};
use tokio_stream::Stream;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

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

/// Selectable plaintext RPC listener mode.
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

#[derive(Debug)]
struct DataSetState {
    kind: DataSetKind,
    entries: HashMap<String, DataSetEntry>,
}

#[derive(Debug)]
struct InnerState {
    engine_version: String,
    active_policy_version: String,
    policy_generation: u32,
    degraded: bool,
    rss_bytes: u64,
    workers: Vec<WorkerStatus>,
    active_rules: Vec<Rule>,
    datasets: HashMap<String, DataSetState>,
    dataset_revision: u64,
    next_override_id: u64,
    overrides: HashMap<u64, FlowOverrideRequest>,
}

/// Shared in-memory control-plane and telemetry state backing the RPC services.
#[derive(Debug)]
pub struct EngineState {
    inner: Mutex<InnerState>,
    event_tx: broadcast::Sender<FlowEventBatch>,
    next_batch_sequence: AtomicU64,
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
            inner: Mutex::new(InnerState {
                engine_version: engine_version.into(),
                active_policy_version: String::new(),
                policy_generation: 0,
                degraded: false,
                rss_bytes: 0,
                workers: vec![default_worker],
                active_rules: Vec::new(),
                datasets: HashMap::new(),
                dataset_revision: 0,
                next_override_id: 1,
                overrides: HashMap::new(),
            }),
            event_tx,
            next_batch_sequence: AtomicU64::new(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, InnerState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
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

    /// Returns the currently active policy version and generation.
    pub fn active_policy(&self) -> (String, u32) {
        let state = self.lock();
        (state.active_policy_version.clone(), state.policy_generation)
    }

    /// Returns the number of stored rules in the active snapshot.
    pub fn active_rule_count(&self) -> usize {
        self.lock().active_rules.len()
    }

    /// Returns the number of entries stored in the given dataset, if present.
    pub fn dataset_len(&self, set_id: &str) -> Option<usize> {
        self.lock()
            .datasets
            .get(set_id)
            .map(|dataset| dataset.entries.len())
    }

    /// Returns the number of active flow overrides stored in memory.
    pub fn override_count(&self) -> usize {
        self.lock().overrides.len()
    }

    /// Replaces the worker status list reported by `GetEngineStatus`.
    pub fn set_workers(&self, workers: Vec<WorkerStatus>) {
        self.lock().workers = workers;
    }

    /// Updates the degraded health flag reported by `GetEngineStatus`.
    pub fn set_degraded(&self, degraded: bool) {
        self.lock().degraded = degraded;
    }

    fn apply_rule_set(&self, req: RuleSetSnapshot) -> ApplyReceipt {
        if req.version.trim().is_empty() {
            let state = self.lock();
            return ApplyReceipt {
                accepted: false,
                active_version: state.active_policy_version.clone(),
                generation: state.policy_generation,
                error_code: "INVALID_ARGUMENT".to_owned(),
                error_detail: "version must not be empty".to_owned(),
                evicted_flows: 0,
                ..ApplyReceipt::default()
            };
        }

        if let Err(detail) = validate_rules(&req.rules) {
            let state = self.lock();
            return ApplyReceipt {
                accepted: false,
                active_version: state.active_policy_version.clone(),
                generation: state.policy_generation,
                error_code: "INVALID_ARGUMENT".to_owned(),
                error_detail: detail,
                evicted_flows: 0,
                ..ApplyReceipt::default()
            };
        }

        let mut state = self.lock();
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

        state.policy_generation = next_generation;
        state.active_policy_version = req.version;
        state.active_rules = req.rules;

        ApplyReceipt {
            accepted: true,
            active_version: state.active_policy_version.clone(),
            generation: state.policy_generation,
            error_code: String::new(),
            error_detail: String::new(),
            evicted_flows: 0,
            ..ApplyReceipt::default()
        }
    }

    fn patch_data_set(&self, req: DataSetDelta) -> PatchReceipt {
        if req.set_id.trim().is_empty() {
            return PatchReceipt {
                accepted: false,
                revision: self.lock().dataset_revision,
                applied_upserts: 0,
                applied_deletes: 0,
                error_detail: "set_id must not be empty".to_owned(),
                ..PatchReceipt::default()
            };
        }

        let kind = match req.kind {
            EnumValue::Known(DataSetKind::DATA_SET_KIND_UNSPECIFIED) => {
                return PatchReceipt {
                    accepted: false,
                    revision: self.lock().dataset_revision,
                    applied_upserts: 0,
                    applied_deletes: 0,
                    error_detail: "kind must be specified".to_owned(),
                    ..PatchReceipt::default()
                };
            }
            EnumValue::Unknown(raw) => {
                return PatchReceipt {
                    accepted: false,
                    revision: self.lock().dataset_revision,
                    applied_upserts: 0,
                    applied_deletes: 0,
                    error_detail: format!("unknown DataSetKind value {raw}"),
                    ..PatchReceipt::default()
                };
            }
            EnumValue::Known(k) => k,
        };

        let mut state = self.lock();
        if let Some(existing) = state.datasets.get(&req.set_id)
            && existing.kind != kind
        {
            return PatchReceipt {
                accepted: false,
                revision: state.dataset_revision,
                applied_upserts: 0,
                applied_deletes: 0,
                error_detail: format!(
                    "dataset {:?} already exists with kind {:?}, cannot patch as {:?}",
                    req.set_id, existing.kind, kind
                ),
                ..PatchReceipt::default()
            };
        }

        let Some(next_revision) = state.dataset_revision.checked_add(1) else {
            return PatchReceipt {
                accepted: false,
                revision: state.dataset_revision,
                applied_upserts: 0,
                applied_deletes: 0,
                error_detail: "dataset revision exhausted".to_owned(),
                ..PatchReceipt::default()
            };
        };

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

        let mut applied_upserts: u32 = 0;
        for entry in req.upserts {
            dataset.entries.insert(entry.key.clone(), entry);
            applied_upserts = applied_upserts.saturating_add(1);
        }

        let mut applied_deletes: u32 = 0;
        for key in req.deletes {
            if dataset.entries.remove(&key).is_some() {
                applied_deletes = applied_deletes.saturating_add(1);
            }
        }

        state.dataset_revision = next_revision;

        PatchReceipt {
            accepted: true,
            revision: next_revision,
            applied_upserts,
            applied_deletes,
            error_detail: String::new(),
            ..PatchReceipt::default()
        }
    }

    fn upsert_flow_override(&self, req: FlowOverrideRequest) -> OverrideReceipt {
        if req.ttl_sec == 0 || req.ttl_sec > MAX_OVERRIDE_TTL_SEC {
            return OverrideReceipt {
                accepted: false,
                override_id: 0,
                expire_unix_sec: 0,
                error_detail: format!("ttl_sec must be in 1..={MAX_OVERRIDE_TTL_SEC}"),
                ..OverrideReceipt::default()
            };
        }

        if let Err(detail) = validate_override_target(req.target.as_ref()) {
            return OverrideReceipt {
                accepted: false,
                override_id: 0,
                expire_unix_sec: 0,
                error_detail: detail,
                ..OverrideReceipt::default()
            };
        }

        let mut state = self.lock();
        let override_id = state.next_override_id;
        let Some(next_id) = override_id.checked_add(1) else {
            return OverrideReceipt {
                accepted: false,
                override_id: 0,
                expire_unix_sec: 0,
                error_detail: "override id exhausted".to_owned(),
                ..OverrideReceipt::default()
            };
        };

        let now_unix_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let expire_unix_sec = now_unix_sec.saturating_add(u64::from(req.ttl_sec));

        state.next_override_id = next_id;
        state.overrides.insert(override_id, req);

        OverrideReceipt {
            accepted: true,
            override_id,
            expire_unix_sec,
            error_detail: String::new(),
            ..OverrideReceipt::default()
        }
    }

    fn engine_status(&self) -> EngineStatus {
        let state = self.lock();
        EngineStatus {
            engine_version: state.engine_version.clone(),
            active_policy_version: state.active_policy_version.clone(),
            policy_generation: state.policy_generation,
            degraded: state.degraded,
            rss_bytes: state.rss_bytes,
            workers: state.workers.clone(),
            ..EngineStatus::default()
        }
    }
}

fn validate_rules(rules: &[Rule]) -> Result<(), String> {
    let max_port = u32::from(u16::MAX);
    for (rule_idx, rule) in rules.iter().enumerate() {
        for range in &rule.dst_ports {
            if range.start > range.end {
                return Err(format!(
                    "rule {rule_idx} ({:?}) has inverted port range {}..={}",
                    rule.id, range.start, range.end
                ));
            }
            if range.end > max_port {
                return Err(format!(
                    "rule {rule_idx} ({:?}) has port {} exceeding {max_port}",
                    rule.id, range.end
                ));
            }
        }
    }
    Ok(())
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
    pending_lagged: u64,
}

impl EventBatchStream {
    fn new(rx: broadcast::Receiver<FlowEventBatch>, filter: SubscriptionFilter) -> Self {
        Self {
            inner: BroadcastStream::new(rx),
            filter,
            pending_lagged: 0,
        }
    }
}

impl Stream for EventBatchStream {
    type Item = Result<FlowEventBatch, connectrpc::ConnectError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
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
                    return Poll::Ready(Some(Ok(batch)));
                }
            }
        }
    }
}

/// Service handler implementing `FirewallControl` and `FirewallTelemetry`.
#[derive(Clone, Debug)]
pub struct ThunderwallRpcService {
    state: Arc<EngineState>,
}

impl ThunderwallRpcService {
    /// Wraps shared engine state in a `ConnectRPC` service handler.
    pub fn new(state: Arc<EngineState>) -> Self {
        Self { state }
    }

    /// Returns a clone of the backing engine state handle.
    pub fn state(&self) -> Arc<EngineState> {
        Arc::clone(&self.state)
    }
}

#[allow(refining_impl_trait)]
impl FirewallControl for ThunderwallRpcService {
    fn apply_rule_set(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, RuleSetSnapshot>,
    ) -> impl Future<Output = ServiceResult<ApplyReceipt>> + Send {
        std::future::ready(Ok(Response::new(
            self.state.apply_rule_set(request.to_owned_message()),
        )))
    }

    fn patch_data_set(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, DataSetDelta>,
    ) -> impl Future<Output = ServiceResult<PatchReceipt>> + Send {
        std::future::ready(Ok(Response::new(
            self.state.patch_data_set(request.to_owned_message()),
        )))
    }

    fn upsert_flow_override(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, FlowOverrideRequest>,
    ) -> impl Future<Output = ServiceResult<OverrideReceipt>> + Send {
        std::future::ready(Ok(Response::new(
            self.state.upsert_flow_override(request.to_owned_message()),
        )))
    }

    fn get_engine_status(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, StatusRequest>,
    ) -> impl Future<Output = ServiceResult<EngineStatus>> + Send {
        std::future::ready(Ok(Response::new(self.state.engine_status())))
    }
}

#[allow(refining_impl_trait)]
impl FirewallTelemetry for ThunderwallRpcService {
    fn stream_flow_events(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, TelemetrySubscribe>,
    ) -> impl Future<Output = ServiceResult<ServiceStream<FlowEventBatch>>> + Send {
        let sub = request.to_owned_message();
        let filter = SubscriptionFilter::from_request(&sub);
        let rx = self.state.event_tx.subscribe();
        let stream: ServiceStream<FlowEventBatch> = Box::pin(EventBatchStream::new(rx, filter));
        std::future::ready(Ok(Response::new(stream)))
    }
}

/// Builds a `ConnectRPC` [`Router`] serving both `FirewallControl` and `FirewallTelemetry`.
pub fn build_router(state: Arc<EngineState>) -> Router {
    let svc = Arc::new(ThunderwallRpcService::new(state));
    let router = FirewallControlExt::register(Arc::clone(&svc), Router::new());
    FirewallTelemetryExt::register(svc, router)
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
                        tokio::spawn(fut);
                    }
                    Err(err) => break Err(err),
                }
            }
        }
    };

    shutdown_task.abort();
    let _ = std::fs::remove_file(socket_path);
    result
}
