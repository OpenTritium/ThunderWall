//! One publication path for RPC and file updates, independent of packet I/O.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use thunderwall_engine::{EvictionError, FlowInvalidation, InspectionSnapshot};
#[cfg(feature = "rpc")]
use thunderwall_policy::save_datasets_lkg_atomic;
use thunderwall_policy::{PolicySnapshot, RuleAction, save_lkg_atomic};
#[cfg(feature = "rpc")]
use thunderwall_rpc::{
    ApplyHookResult, DataSetPatch, DataSetPatchPayload, HookError, HookErrorCode, PatchHookResult,
};

use crate::file_reload::{FileReloadEvent, ReloadAck};
#[cfg(feature = "rpc")]
use crate::rpc_runtime::ControlCmd;
use crate::worker::{PublishError, SnapshotPublisher, UpdateGate, WorkerHandle};
#[cfg(feature = "rpc")]
use thunderwall_api::PatchMode;
use thunderwall_api::{DeltaSummary, Stage0Patch};

const RETRY_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(feature = "rpc")]
#[derive(Debug)]
pub struct OverrideCommand {
    pub override_id: u64,
    pub target: thunderwall_api::OverrideTarget,
    pub op: thunderwall_api::OverrideOp,
    pub rule_id: u32,
    pub priority: u32,
}

/// Packet backends supply their own offload invalidation and optional map
/// operations. They never publish policies, update revisions or write LKG.
pub trait ControlBackend {
    const INVALIDATE_ON_EVICTION: FlowInvalidation;

    /// # Errors
    /// On error the coordinator retains the pending eviction for retry.
    fn evict(
        &mut self,
        active: &InspectionSnapshot,
        now_sec: u32,
    ) -> Result<CommitReport, EvictionError>;

    #[cfg(feature = "rpc")]
    fn active_overrides(&self) -> Option<u32> {
        None
    }

    /// Returns None for a backend without file-driven map support.
    ///
    /// # Errors
    /// A failed map update remains unacknowledged and will be retried.
    fn watch_dataset(&mut self, _change: &Stage0Patch) -> Result<Option<DeltaSummary>, String> {
        Ok(None)
    }

    /// # Errors
    /// Returns an unsupported operation or map error to the caller.
    #[cfg(feature = "rpc")]
    fn patch_stage0(
        &mut self,
        _patch: &Stage0Patch,
        _mode: PatchMode,
        _evict_existing: bool,
        _now_sec: u32,
    ) -> Result<PatchHookResult, HookError> {
        Err(HookError::new(
            HookErrorCode::Unimplemented,
            "Stage 0 eBPF dataset patches are unavailable in this mode",
        ))
    }

    /// # Errors
    /// Returns an unsupported operation or override error to the caller.
    #[cfg(feature = "rpc")]
    fn apply_override(&mut self, _cmd: &OverrideCommand, _now_sec: u32) -> Result<(), HookError> {
        Err(HookError::new(
            HookErrorCode::Unimplemented,
            "UpsertFlowOverride is unavailable in this mode",
        ))
    }
}

#[derive(Clone, Copy, Debug)]
enum Update {
    Policy,
    #[cfg(feature = "rpc")]
    Datasets,
}

/// Effects observed before returning a committed update. Warnings can
/// describe external work even after local reconciliation has finished.
#[derive(Debug, Default)]
pub struct CommitReport {
    pub evicted_flows: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug)]
struct Pending {
    evict: bool,
}

#[derive(Debug, Default)]
struct DirtyFiles {
    policy: bool,
    #[cfg(feature = "rpc")]
    datasets: bool,
}

impl DirtyFiles {
    fn mark(&mut self, update: Update) {
        match update {
            Update::Policy => self.policy = true,
            #[cfg(feature = "rpc")]
            Update::Datasets => self.datasets = true,
        }
    }

    fn any(&self) -> bool {
        #[cfg(feature = "rpc")]
        if self.datasets {
            return true;
        }
        self.policy
    }

    fn flush(
        &mut self,
        dir: &std::path::Path,
        snapshot: &InspectionSnapshot,
        warnings: &mut Vec<String>,
    ) {
        if self.policy {
            let version = snapshot.policy_version.as_deref().unwrap_or_default();
            let policy = &snapshot.policy;
            match save_lkg_atomic(
                &dir.join("policy.lkg"),
                version,
                policy.default_action(),
                policy.source_rules(),
            ) {
                Ok(()) => self.policy = false,
                Err(err) => warnings.push(format!("policy LKG save pending: {err}")),
            }
        }
        #[cfg(feature = "rpc")]
        if self.datasets {
            match save_datasets_lkg_atomic(&dir.join("datasets.lkg"), &snapshot.datasets) {
                Ok(()) => self.datasets = false,
                Err(err) => warnings.push(format!("dataset LKG save pending: {err}")),
            }
        }
    }
}

/// A committed generation can still be waiting for installation, eviction or
/// persistence. A failed LKG write is retried with the latest committed data
/// and does not prevent a newer policy from replacing it.
#[derive(Debug)]
pub struct Coordinator<B> {
    pub backend: B,
    pub workers: Vec<WorkerHandle>,
    publisher: SnapshotPublisher,
    #[cfg(feature = "rpc")]
    watch_dir_owns_policy: bool,
    lkg_dir: Option<PathBuf>,
    pending: Option<Pending>,
    dirty: DirtyFiles,
    retry_at: Instant,
}

impl<B: ControlBackend> Coordinator<B> {
    pub fn new(
        backend: B,
        workers: Vec<WorkerHandle>,
        initial: InspectionSnapshot,
        watch_dir_owns_policy: bool,
        lkg_dir: Option<PathBuf>,
    ) -> Self {
        #[cfg(not(feature = "rpc"))]
        let _ = watch_dir_owns_policy;
        Self {
            backend,
            workers,
            publisher: SnapshotPublisher::new(initial),
            #[cfg(feature = "rpc")]
            watch_dir_owns_policy,
            lkg_dir,
            pending: None,
            dirty: DirtyFiles::default(),
            retry_at: Instant::now(),
        }
    }

    pub const fn current(&self) -> &InspectionSnapshot {
        self.publisher.current()
    }

    pub const fn generation(&self) -> u64 {
        self.publisher.generation()
    }

    pub fn installation_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub fn is_degraded(&self) -> bool {
        self.pending.is_some() || self.dirty.any()
    }

    /// Retry only post-commit work. A retry must never allocate a generation
    /// or cause a successfully completed eviction to run again.
    pub fn reconcile(&mut self, now_sec: u32) {
        if !self.is_degraded() || Instant::now() < self.retry_at {
            return;
        }
        let result = self.finish(now_sec);
        if !self.is_degraded() {
            tracing::info!(
                generation = self.publisher.generation(),
                evicted = result.evicted_flows,
                "snapshot synchronized"
            );
        }
    }

    fn finish(&mut self, now_sec: u32) -> CommitReport {
        let mut result = CommitReport::default();
        let active = self.publisher.current();
        if let Some(pending) = &self.pending {
            let lagging = self.publisher.lagging(&self.workers);
            if !lagging.is_empty() {
                result.warnings.push(format!(
                    "snapshot committed; waiting for workers {lagging:?}"
                ));
            } else if !pending.evict {
                self.pending = None;
            } else {
                match self.backend.evict(active, now_sec) {
                    Ok(report) => {
                        self.pending = None;
                        result = report;
                    }
                    Err(err) => {
                        result.evicted_flows = err.progress.evicted;
                        result
                            .warnings
                            .push(format!("snapshot committed; eviction pending: {err}"));
                    }
                }
            }
        }
        if self.pending.is_none()
            && let Some(dir) = &self.lkg_dir
        {
            self.dirty.flush(dir, active, &mut result.warnings);
        }
        if self.is_degraded() {
            self.retry_at = Instant::now() + RETRY_INTERVAL;
        }
        for warning in &result.warnings {
            tracing::warn!(generation = self.publisher.generation(), "{warning}");
        }
        result
    }

    fn publish(
        &mut self,
        next: InspectionSnapshot,
        update: Update,
        evict: bool,
        gate: &UpdateGate,
        now_sec: u32,
    ) -> Result<CommitReport, PublishError> {
        if self.pending.is_some() {
            return Err(PublishError::Reconciling);
        }
        let invalidate = if evict {
            B::INVALIDATE_ON_EVICTION
        } else {
            FlowInvalidation::PendingAllows
        };
        self.publisher
            .publish(&self.workers, next, invalidate, gate)?;
        self.pending = Some(Pending { evict });
        if self.lkg_dir.is_some() {
            self.dirty.mark(update);
        }
        Ok(self.finish(now_sec))
    }

    fn apply_policy(
        &mut self,
        policy: PolicySnapshot,
        version: String,
        evict: bool,
        gate: &UpdateGate,
        now_sec: u32,
    ) -> Result<CommitReport, PublishError> {
        let next = self
            .publisher
            .current()
            .with_policy(policy)
            .versioned(version);
        self.publish(next, Update::Policy, evict, gate, now_sec)
    }

    /// Returns an acknowledgement per source. Errors before commit must
    /// leave that source pending even when other files applied successfully.
    pub fn apply_file_reload_event(&mut self, event: &FileReloadEvent, now_sec: u32) -> ReloadAck {
        for warning in &event.warnings {
            tracing::warn!("WARN WATCH_RELOAD {warning}");
        }
        let mut ack = ReloadAck::default();
        if let Some(parsed) = &event.rules {
            let gate = UpdateGate::new(Duration::from_secs(2));
            match self.apply_policy(
                parsed.snapshot.clone(),
                "watch-dir".to_owned(),
                parsed.evict_existing,
                &gate,
                now_sec,
            ) {
                Ok(status) => {
                    super::warn_policy_diagnostics(&parsed.snapshot);
                    ack.rules = true;
                    let default_label = match parsed.snapshot.default_action() {
                        RuleAction::Allow => "allow",
                        RuleAction::Drop => "drop",
                        RuleAction::ShadowLog => "shadow",
                    };
                    println!(
                        "WATCH_POLICY rules={} default={default_label} evict={} evicted={}",
                        parsed.snapshot.rule_count(),
                        parsed.evict_existing,
                        status.evicted_flows
                    );
                }
                Err(err) => tracing::warn!(%err,"WARN WATCH_POLICY"),
            }
        }
        for patch in &event.datasets {
            match patch {
                Stage0Patch::IpTagV4 { .. } => ack.ip_tag_v4 = self.watch_dataset(patch),
                Stage0Patch::Deny { .. } => ack.stage0_deny = self.watch_dataset(patch),
                Stage0Patch::Bypass { .. } => tracing::warn!("bypass patches require RPC"),
            }
        }
        let _ = std::io::Write::flush(&mut std::io::stdout());
        ack
    }

    fn watch_dataset(&mut self, change: &Stage0Patch) -> bool {
        let kind = change.kind_label();
        match self.backend.watch_dataset(change) {
            Ok(Some(summary)) => println!(
                "WATCH_DATASET kind={kind} upserts={} deletes={}",
                summary.applied_upserts, summary.applied_deletes
            ),
            Ok(None) => tracing::warn!(
                kind,
                "WARN WATCH_DATASET unsupported; encode IP/CIDR rules in rules.conf"
            ),
            Err(err) => {
                tracing::warn!(kind,%err,"WARN WATCH_DATASET");
                return false;
            }
        }
        true
    }
}

#[cfg(feature = "rpc")]
impl<B: ControlBackend> Coordinator<B> {
    /// Bound each drain so a busy client cannot starve file reloads or heartbeats.
    pub fn drain_control_cmds(&mut self, rx: &std::sync::mpsc::Receiver<ControlCmd>, now_sec: u32) {
        for cmd in rx
            .try_iter()
            .take(crate::rpc_runtime::ChannelControlHook::QUEUE_CAPACITY)
        {
            match cmd {
                ControlCmd::ApplyPolicy {
                    version,
                    generation,
                    snapshot,
                    evict_existing,
                    reply,
                } => {
                    let result = if self.watch_dir_owns_policy {
                        Err(HookError::new(
                            HookErrorCode::FailedPrecondition,
                            "ApplyRuleSet is disabled while --watch-dir owns policy",
                        ))
                    } else {
                        self.apply_policy(snapshot, version, evict_existing, reply.gate(), now_sec)
                            .map(|status| {
                                tracing::info!(
                                    generation,
                                    evict = evict_existing,
                                    evicted = status.evicted_flows,
                                    "RPC_POLICY"
                                );
                                ApplyHookResult {
                                    evicted_flows: status.evicted_flows,
                                    warnings: status.warnings,
                                }
                            })
                            .map_err(HookError::from)
                    };
                    let _ = reply.send(result);
                }
                ControlCmd::PatchDataSet {
                    revision,
                    patch,
                    reply,
                } => {
                    let (kind, mode) = (patch.kind(), patch.mode);
                    let result = self.patch(patch, reply.gate(), now_sec);
                    if let Ok(status) = &result {
                        tracing::info!(
                            revision,
                            ?kind,
                            ?mode,
                            upserts = status.applied_upserts,
                            deletes = status.applied_deletes,
                            "RPC_DATASET"
                        );
                    }
                    let _ = reply.send(result);
                }
                ControlCmd::UpsertOverride {
                    override_id,
                    target,
                    op,
                    rule_id,
                    priority,
                    reply,
                } => {
                    let cmd = OverrideCommand {
                        override_id,
                        target,
                        op,
                        rule_id,
                        priority,
                    };
                    let result = reply
                        .gate()
                        .commit()
                        .map_err(HookError::from)
                        .and_then(|()| self.backend.apply_override(&cmd, now_sec));
                    if result.is_ok() && op.send_rst() {
                        crate::worker::broadcast_inject_rst(&self.workers, target);
                    }
                    let _ = reply.send(result);
                }
            }
        }
    }

    fn patch(
        &mut self,
        patch: DataSetPatch,
        gate: &UpdateGate,
        now_sec: u32,
    ) -> Result<PatchHookResult, HookError> {
        let DataSetPatch {
            payload,
            mode,
            evict_existing,
        } = patch;
        match payload {
            DataSetPatchPayload::Stage0(change) => {
                gate.commit()?;
                self.backend
                    .patch_stage0(&change, mode, evict_existing, now_sec)
            }
            DataSetPatchPayload::Live(change) => {
                let mut next = self.publisher.current().clone();
                let summary = next
                    .datasets
                    .apply_prepared(change, mode == PatchMode::Replace)
                    .map_err(|err| HookError::new(HookErrorCode::InvalidArgument, err))?;
                let status = self.publish(next, Update::Datasets, evict_existing, gate, now_sec)?;
                Ok(PatchHookResult {
                    set_len: Some(summary.set_len),
                    applied_upserts: summary.applied_upserts,
                    applied_deletes: summary.applied_deletes,
                    evicted_flows: status.evicted_flows,
                    warnings: status.warnings,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests;
