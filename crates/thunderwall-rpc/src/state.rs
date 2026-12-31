//! Shared in-memory control-plane and telemetry state backing the RPC services.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use buffa::EnumValue;
use thunderwall_policy::{
    PolicyCompiler, PolicySnapshot, RuleAction, WILDCARD_RULE_WARN_THRESHOLD,
};
use tokio::sync::broadcast;

use crate::service::{canonical_override_target_key, convert_rules, validate_override_target};
use crate::types::{
    ControlPlaneHook, DEFAULT_ENGINE_VERSION, DEFAULT_EVENT_CHANNEL_CAPACITY, MAX_OVERRIDE_TTL_SEC,
};
use crate::{
    Action, ApplyReceipt, DataSetDelta, DataSetEntry, DataSetKind, EngineStatus, FlowEventBatch,
    FlowOverrideRequest, OverrideReceipt, PatchReceipt, RuleSetSnapshot, WorkerStatus,
};

const OVERRIDE_PRUNE_THRESHOLD: usize = 256;
const MAX_TRACKED_OVERRIDES: usize = 65_536;

#[derive(Debug)]
struct DataSetState {
    kind: DataSetKind,
    entries: HashMap<String, DataSetEntry>,
}

#[derive(Debug)]
pub(crate) struct StoredOverride {
    pub(crate) priority: u32,
    pub(crate) expire_unix_sec: u64,
}

#[derive(Debug)]
pub(crate) struct InnerState {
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
    pub(crate) overrides: HashMap<String, StoredOverride>,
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

    pub(crate) fn lock(&self) -> MutexGuard<'_, InnerState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_control_op(&self) -> MutexGuard<'_, ()> {
        self.control_op_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn subscribe_events(&self) -> broadcast::Receiver<FlowEventBatch> {
        self.event_tx.subscribe()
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

    pub(crate) fn apply_rule_set(&self, req: RuleSetSnapshot) -> ApplyReceipt {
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

    pub(crate) fn patch_data_set(&self, req: DataSetDelta) -> PatchReceipt {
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

    pub(crate) fn upsert_flow_override(&self, req: &FlowOverrideRequest) -> OverrideReceipt {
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

    pub(crate) fn engine_status(&self) -> EngineStatus {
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

pub(crate) fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
