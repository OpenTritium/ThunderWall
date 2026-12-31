//! Shared in-memory control-plane and telemetry state backing the RPC services.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use thunderwall_api::{OverrideTarget, ValidatedOverride};
use thunderwall_policy::{PolicyCompiler, PolicySnapshot, RuleAction};
use tokio::sync::broadcast;

use crate::dataset::ControlWriter;
use crate::service::{convert_rules, parse_override_request};
use crate::types::{ControlPlaneHook, DEFAULT_ENGINE_VERSION, DEFAULT_EVENT_CHANNEL_CAPACITY};
use crate::{
    ApplyReceipt, DataSetDelta, DataSetKind, DataSetPatch, EngineStatus, FlowEventBatch,
    FlowOverrideRequest, FlowStatsStatus, OverrideReceipt, PatchReceipt, RuleSetSnapshot,
    WorkerStatus,
};

const OVERRIDE_PRUNE_THRESHOLD: usize = 256;
const MAX_TRACKED_OVERRIDES: usize = 65_536;

#[derive(Debug)]
struct DataSetState {
    kind: DataSetKind,
    len: Option<usize>,
}

#[derive(Debug)]
pub struct StoredOverride {
    pub priority: u32,
    pub expire_unix_sec: u64,
}

/// One coherent status sample from the daemon. Process-level counters
/// and per-worker counters have distinct owners.
#[derive(Debug, Default)]
pub struct RuntimeStatus {
    pub workers: Vec<WorkerStatus>,
    pub active_overrides: Option<u32>,
    pub degraded: bool,
    pub rss_bytes: u64,
    pub snapshot_generation: u64,
    pub flow_stats: Option<FlowStatsStatus>,
}

#[derive(Debug)]
pub struct InnerState {
    engine_version: String,
    active_policy_version: String,
    policy_generation: u32,
    active_policy: Option<PolicySnapshot>,
    runtime: RuntimeStatus,
    datasets: HashMap<String, DataSetState>,
    dataset_revision: u64,
    next_override_id: u64,
    pub overrides: HashMap<OverrideTarget, StoredOverride>,
}

/// Shared in-memory control-plane and telemetry state backing the RPC services.
#[derive(Debug)]
pub struct EngineState {
    /// Serializes mutating control RPCs across hook invocations without blocking readers.
    writer: Mutex<ControlWriter>,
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
        Self {
            writer: Mutex::default(),
            inner: Mutex::new(InnerState {
                engine_version: engine_version.into(),
                active_policy_version: String::new(),
                policy_generation: 0,
                active_policy: None,
                runtime: RuntimeStatus::default(),
                datasets: HashMap::new(),
                dataset_revision: 0,
                next_override_id: 1,
                overrides: HashMap::new(),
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

    fn lock(&self) -> MutexGuard<'_, InnerState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_control_op(&self) -> MutexGuard<'_, ControlWriter> {
        self.writer.lock().unwrap_or_else(PoisonError::into_inner)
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
    pub fn active_policy(&self) -> Option<PolicySnapshot> {
        self.lock().active_policy.clone()
    }

    /// Returns the number of stored rules in the active snapshot.
    pub fn active_rule_count(&self) -> usize {
        self.lock()
            .active_policy
            .as_ref()
            .map_or(0, PolicySnapshot::rule_count)
    }

    /// Exact normalized size after the latest RPC mutation, if the backend reported it.
    pub fn dataset_len(&self, set_id: &str) -> Option<usize> {
        self.lock()
            .datasets
            .get(set_id)
            .and_then(|dataset| dataset.len)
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

    /// Publish all runtime metrics together so readers see a single generation.
    pub fn set_runtime_status(&self, status: RuntimeStatus) {
        self.lock().runtime = status;
    }

    /// Mirrors a policy installed outside RPC at startup or by the file owner.
    /// The RPC generation remains independent of the worker snapshot sequence.
    pub fn set_external_policy(&self, version: &str, policy: &PolicySnapshot) {
        let mut state = self.lock();
        version.clone_into(&mut state.active_policy_version);
        state.active_policy = Some(policy.clone());
    }

    /// Returns the currently active policy version string (empty before the first apply).
    pub fn active_policy_version(&self) -> String {
        self.lock().active_policy_version.clone()
    }

    /// Returns the number of committed RPC policy publications since startup.
    pub fn policy_generation(&self) -> u32 {
        self.lock().policy_generation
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
        engine_status(self)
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

    fn prepare_override_slot(
        &self,
        req: &ValidatedOverride,
        now: u64,
    ) -> Result<(u64, u64), OverrideReceipt> {
        let mut state = self.lock();
        if state.overrides.len() >= OVERRIDE_PRUNE_THRESHOLD {
            state.overrides.retain(|_, v| v.expire_unix_sec > now);
        }
        if let Some(existing) = state.overrides.get(&req.target) {
            if existing.expire_unix_sec <= now {
                state.overrides.remove(&req.target);
            } else if existing.priority > req.priority {
                return Err(Self::override_nack(
                    "PERMISSION_DENIED: cannot overwrite or revoke higher-priority override"
                        .to_owned(),
                ));
            }
        }
        if req.op.is_revoke() {
            return Ok((0, state.next_override_id));
        }
        if !state.overrides.contains_key(&req.target)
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
}

#[cfg(test)]
pub fn lock_inner(state: &EngineState) -> MutexGuard<'_, InnerState> {
    state.lock()
}

pub fn subscribe_events(state: &EngineState) -> broadcast::Receiver<FlowEventBatch> {
    state.event_tx.subscribe()
}

pub fn apply_rule_set(state: &EngineState, req: RuleSetSnapshot) -> ApplyReceipt {
    if req.version.trim().is_empty() {
        return state
            .apply_rule_set_nack("INVALID_ARGUMENT", "version must not be empty".to_owned());
    }

    let specs = match convert_rules(&req.rules) {
        Ok(specs) => specs,
        Err(detail) => return state.apply_rule_set_nack("INVALID_ARGUMENT", detail),
    };

    let compiled = match PolicyCompiler::compile(&specs, state.default_action) {
        Ok(snapshot) => snapshot,
        Err(err) => return state.apply_rule_set_nack("INVALID_CEL", err.to_string()),
    };

    // Analyze before serializing mutations. The hook only reports operational
    // warnings, so preview and apply share exactly the same policy diagnostics.
    let mut warnings = compiled.analyze().warnings();
    if req.dry_run {
        let inner = state.lock();
        return ApplyReceipt {
            accepted: true,
            active_version: inner.active_policy_version.clone(),
            generation: inner.policy_generation,
            error_code: String::new(),
            warnings,
            evicted_flows: 0,
            ..ApplyReceipt::default()
        };
    }

    let _op_guard = state.lock_control_op();
    let (active_version, active_generation, next_generation) = {
        let inner = state.lock();
        let Some(next_generation) = inner.policy_generation.checked_add(1) else {
            return ApplyReceipt {
                accepted: false,
                active_version: inner.active_policy_version.clone(),
                generation: inner.policy_generation,
                error_code: "RESOURCE_EXHAUSTED".to_owned(),
                error_detail: "policy generation exhausted".to_owned(),
                evicted_flows: 0,
                ..ApplyReceipt::default()
            };
        };
        (
            inner.active_policy_version.clone(),
            inner.policy_generation,
            next_generation,
        )
    };

    let result = if let Some(hook) = &state.hook {
        match hook.on_apply_policy(&req.version, next_generation, &compiled, req.evict_existing) {
            Ok(result) => result,
            Err(err) => {
                return ApplyReceipt {
                    accepted: false,
                    active_version,
                    generation: active_generation,
                    error_code: err.code.as_str().to_owned(),
                    error_detail: err.detail,
                    evicted_flows: 0,
                    ..ApplyReceipt::default()
                };
            }
        }
    } else {
        crate::ApplyHookResult::default()
    };

    warnings.extend(result.warnings);
    let mut inner = state.lock();
    inner.policy_generation = next_generation;
    inner.active_policy_version = req.version;
    inner.active_policy = Some(compiled);

    ApplyReceipt {
        accepted: true,
        active_version: inner.active_policy_version.clone(),
        generation: inner.policy_generation,
        error_code: String::new(),
        error_detail: String::new(),
        evicted_flows: u32::try_from(result.evicted_flows).unwrap_or(u32::MAX),
        warnings,
        ..ApplyReceipt::default()
    }
}

pub fn patch_data_set(state: &EngineState, req: DataSetDelta) -> PatchReceipt {
    let expected_base_revision = req.expected_base_revision;
    let patch = match DataSetPatch::try_from(req) {
        Ok(patch) => patch,
        Err(err) => {
            return EngineState::patch_data_set_nack(
                state.lock().dataset_revision,
                err.to_string(),
            );
        }
    };
    let id = patch.set_id().to_owned();
    let kind = patch.kind();

    let mut writer = state.lock_control_op();
    let (current_revision, next_revision) = {
        let inner = state.lock();
        if patch.mode == thunderwall_api::PatchMode::Merge
            && expected_base_revision != 0
            && inner.dataset_revision != expected_base_revision
        {
            return EngineState::patch_data_set_nack(
                inner.dataset_revision,
                format!(
                    "NEED_FULL_SYNC: expected base revision {}, current revision is {}",
                    expected_base_revision, inner.dataset_revision
                ),
            );
        }
        if let Some(existing) = inner.datasets.get(&id)
            && existing.kind != kind
        {
            return EngineState::patch_data_set_nack(
                inner.dataset_revision,
                format!(
                    "dataset {:?} already exists with kind {:?}, cannot patch as {:?}",
                    id, existing.kind, kind
                ),
            );
        }

        let Some(next_revision) = inner.dataset_revision.checked_add(1) else {
            return EngineState::patch_data_set_nack(
                inner.dataset_revision,
                "dataset revision exhausted".to_owned(),
            );
        };
        (inner.dataset_revision, next_revision)
    };

    let result = if let Some(hook) = &state.hook {
        hook.on_patch_dataset(patch, next_revision)
            .map_err(|err| err.to_string())
    } else {
        writer.patch(patch)
    };
    let result = match result {
        Ok(applied) => applied,
        Err(err) => return EngineState::patch_data_set_nack(current_revision, err),
    };
    let mut inner = state.lock();
    inner.datasets.insert(
        id,
        DataSetState {
            kind,
            len: result.set_len,
        },
    );
    inner.dataset_revision = next_revision;

    PatchReceipt {
        accepted: true,
        revision: next_revision,
        applied_upserts: result.applied_upserts,
        applied_deletes: result.applied_deletes,
        evicted_flows: u32::try_from(result.evicted_flows).unwrap_or(u32::MAX),
        warnings: result.warnings,
        ..PatchReceipt::default()
    }
}

pub fn upsert_flow_override(state: &EngineState, req: &FlowOverrideRequest) -> OverrideReceipt {
    let parsed = match parse_override_request(req) {
        Ok(parsed) => parsed,
        Err(detail) => return EngineState::override_nack(detail),
    };

    let _op_guard = state.lock_control_op();
    let now = now_unix_sec();
    let (override_id, next_id) = match state.prepare_override_slot(&parsed, now) {
        Ok(pair) => pair,
        Err(nack) => return nack,
    };

    if let Some(hook) = &state.hook
        && let Err(err) = hook.on_upsert_override(override_id, &parsed)
    {
        return EngineState::override_nack(err.to_string());
    }

    let mut inner = state.lock();
    if parsed.op.is_revoke() {
        inner.overrides.remove(&parsed.target);
        return OverrideReceipt {
            accepted: true,
            override_id: 0,
            expire_unix_sec: 0,
            error_detail: String::new(),
            ..OverrideReceipt::default()
        };
    }

    let expire_unix_sec = now.saturating_add(u64::from(parsed.op.ttl_sec()));
    inner.next_override_id = next_id;
    inner.overrides.insert(
        parsed.target,
        StoredOverride {
            priority: parsed.priority,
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

pub fn engine_status(state: &EngineState) -> EngineStatus {
    let now = now_unix_sec();
    let inner = state.lock();
    let active_overrides = inner.runtime.active_overrides.unwrap_or_else(|| {
        let count = inner
            .overrides
            .values()
            .filter(|ov| ov.expire_unix_sec > now)
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    });
    EngineStatus {
        engine_version: inner.engine_version.clone(),
        active_policy_version: inner.active_policy_version.clone(),
        policy_generation: inner.policy_generation,
        degraded: inner.runtime.degraded,
        rss_bytes: inner.runtime.rss_bytes,
        workers: inner.runtime.workers.clone(),
        snapshot_generation: inner.runtime.snapshot_generation,
        flow_stats: inner.runtime.flow_stats.clone().into(),
        active_overrides,
        dataset_revision: inner.dataset_revision,
        ..EngineStatus::default()
    }
}

pub fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
