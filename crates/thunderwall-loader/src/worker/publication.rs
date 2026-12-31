//! One coordinator, one in-flight publication. Workers keep processing packets
//! while a candidate is staged. Only the coordinator may commit a candidate.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use thunderwall_api::OverrideTarget;
use thunderwall_engine::{FlowInvalidation, InspectionPipeline, InspectionSnapshot};

use super::{WorkerCounters, WorkerHandle};

const PENDING: u8 = 0;
const COMMITTED: u8 = 1;
const CANCELLED: u8 = 2;
const WORKER_BUDGET: Duration = Duration::from_secs(2);

/// Deadline and one-shot decision shared by the queue, coordinator and workers.
/// Dropping the sole owner before commitment cancels all staged copies.
#[derive(Debug)]
pub struct UpdateGate {
    deadline: Instant,
    decision: Arc<AtomicU8>,
}

impl UpdateGate {
    pub fn new(timeout: Duration) -> Self {
        Self {
            deadline: Instant::now() + timeout,
            decision: Arc::new(AtomicU8::new(PENDING)),
        }
    }

    #[cfg(feature = "rpc")]
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Used by the RPC caller if no reply arrived before its deadline.
    #[cfg(feature = "rpc")]
    pub(crate) fn cancellation(&self) -> impl FnOnce() -> bool + use<> {
        let decision = Arc::clone(&self.decision);
        move || cancel(&decision)
    }

    /// Claims the mutation immediately before its first irreversible effect.
    /// A concurrent RPC timeout can cancel only a still-pending update.
    ///
    /// # Errors
    /// Returns an error if the request expired or was previously decided.
    pub fn commit(&self) -> Result<(), PublishError> {
        if Instant::now() >= self.deadline {
            cancel(&self.decision);
            return Err(PublishError::Expired);
        }
        self.decision
            .compare_exchange(PENDING, COMMITTED, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| PublishError::Expired)
    }
}

fn cancel(decision: &AtomicU8) -> bool {
    decision.compare_exchange(PENDING, CANCELLED, Ordering::AcqRel, Ordering::Acquire)
        != Err(COMMITTED)
}

impl Drop for UpdateGate {
    fn drop(&mut self) {
        cancel(&self.decision);
    }
}

/// Failures before commit leave both the coordinator and all workers unchanged.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublishError {
    #[error("no inspection workers")]
    NoWorkers,
    #[error("previous snapshot is still awaiting installation or eviction")]
    Reconciling,
    #[error("worker {0} has not installed the previous snapshot")]
    Behind(u32),
    #[error("worker {0} control queue is full")]
    Full(u32),
    #[error("worker {0} disconnected")]
    Disconnected(u32),
    #[error("worker {0} did not prepare in time")]
    Timeout(u32),
    #[error("control update expired or cancelled before commit")]
    Expired,
    #[error("snapshot generation exhausted")]
    Exhausted,
}

#[derive(Debug)]
pub(crate) enum WorkerControlMsg {
    Prepare(StagedSnapshot),
    #[cfg_attr(not(feature = "rpc"), allow(dead_code))]
    InjectRst(OverrideTarget),
}

/// The channel is specific to this (publication, worker) pair. No response
/// from an abandoned attempt can acknowledge a retry, even with the same ID.
#[derive(Debug)]
pub(crate) struct StagedSnapshot {
    generation: u64,
    next: InspectionSnapshot,
    invalidate: FlowInvalidation,
    decision: Arc<AtomicU8>,
    ack: mpsc::SyncSender<Ack>,
}

#[derive(Debug, PartialEq, Eq)]
enum Ack {
    Ready,
    Installed,
}

pub(crate) struct WorkerInbox {
    rx: mpsc::Receiver<WorkerControlMsg>,
    staged: Option<StagedSnapshot>,
}

impl WorkerInbox {
    pub(crate) fn new(rx: mpsc::Receiver<WorkerControlMsg>) -> Self {
        Self { rx, staged: None }
    }

    /// Called only between batches. No locks, waiting or reference count
    /// operations when no command is pending.
    pub(crate) fn drain(
        &mut self,
        pipeline: &mut InspectionPipeline,
        counters: &WorkerCounters,
        mut inject_rst: impl FnMut(OverrideTarget),
    ) {
        if let Some(staged) = self.staged.take() {
            match staged.decision.load(Ordering::Acquire) {
                PENDING => {
                    self.staged = Some(staged);
                    return;
                }
                COMMITTED => {
                    pipeline.install_snapshot(staged.next, staged.invalidate);
                    counters
                        .snapshot_generation
                        .store(staged.generation, Ordering::Release);
                    let _ = staged.ack.try_send(Ack::Installed);
                }
                _ => {}
            }
        }

        while let Ok(command) = self.rx.try_recv() {
            match command {
                WorkerControlMsg::Prepare(staged) => {
                    if staged.decision.load(Ordering::Acquire) == PENDING
                        && staged.ack.try_send(Ack::Ready).is_ok()
                    {
                        self.staged = Some(staged);
                        break;
                    }
                }
                WorkerControlMsg::InjectRst(target) => inject_rst(target),
            }
        }
    }
}

/// Sole writer of the current inspection snapshot. Its generation spans file
/// updates, RPC policies and live datasets, independent of wire revisions.
#[derive(Debug)]
pub(crate) struct SnapshotPublisher {
    current: InspectionSnapshot,
    generation: u64,
}

impl SnapshotPublisher {
    pub const fn new(current: InspectionSnapshot) -> Self {
        Self {
            current,
            generation: 0,
        }
    }

    pub const fn current(&self) -> &InspectionSnapshot {
        &self.current
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub fn lagging(&self, workers: &[WorkerHandle]) -> Vec<u32> {
        workers
            .iter()
            .filter(|w| w.counters.snapshot_generation.load(Ordering::Acquire) != self.generation)
            .map(|w| w.worker_id)
            .collect()
    }

    /// Fan out before waiting. A successful commit cannot be rolled back.
    /// Success means committed. Check lagging workers before eviction or
    /// attempting another publication.
    ///
    /// # Errors
    /// Any preparation failure cancels all issued tickets, including unread ones.
    pub fn publish(
        &mut self,
        workers: &[WorkerHandle],
        next: InspectionSnapshot,
        invalidate: FlowInvalidation,
        gate: &UpdateGate,
    ) -> Result<(), PublishError> {
        let deadline = gate.deadline.min(Instant::now() + WORKER_BUDGET);
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(PublishError::Exhausted)?;
        let prepared = self.prepare(workers, &next, invalidate, gate, generation, deadline);
        let receipts = match prepared {
            Ok(receipts) => receipts,
            Err(err) => {
                cancel(&gate.decision);
                return Err(err);
            }
        };
        if Instant::now() >= deadline {
            cancel(&gate.decision);
            return Err(PublishError::Expired);
        }
        gate.commit()?;
        self.generation = generation;
        self.current = next;
        for (_, rx) in receipts {
            let _ = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        }
        Ok(())
    }

    fn prepare(
        &self,
        workers: &[WorkerHandle],
        next: &InspectionSnapshot,
        invalidate: FlowInvalidation,
        gate: &UpdateGate,
        generation: u64,
        deadline: Instant,
    ) -> Result<Vec<(u32, mpsc::Receiver<Ack>)>, PublishError> {
        if workers.is_empty() {
            return Err(PublishError::NoWorkers);
        }
        let mut receipts = Vec::with_capacity(workers.len());
        for w in workers {
            if w.counters.snapshot_generation.load(Ordering::Acquire) != self.generation {
                return Err(PublishError::Behind(w.worker_id));
            }
            if Instant::now() >= deadline || gate.decision.load(Ordering::Acquire) != PENDING {
                return Err(PublishError::Expired);
            }
            let (ack, rx) = mpsc::sync_channel(2);
            let msg = StagedSnapshot {
                generation,
                next: next.clone(),
                invalidate,
                decision: Arc::clone(&gate.decision),
                ack,
            };
            w.ctrl_tx
                .try_send(WorkerControlMsg::Prepare(msg))
                .map_err(|err| match err {
                    mpsc::TrySendError::Full(_) => PublishError::Full(w.worker_id),
                    mpsc::TrySendError::Disconnected(_) => PublishError::Disconnected(w.worker_id),
                })?;
            receipts.push((w.worker_id, rx));
        }
        for (id, rx) in &receipts {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(Ack::Ready) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(PublishError::Timeout(*id)),
                _ => return Err(PublishError::Disconnected(*id)),
            }
        }
        Ok(receipts)
    }
}

/// One-shot reset commands are best effort. They never delay snapshot delivery.
#[cfg(feature = "rpc")]
pub(crate) fn broadcast_inject_rst(workers: &[WorkerHandle], target: OverrideTarget) {
    for worker in workers {
        if let Err(err) = worker.ctrl_tx.try_send(WorkerControlMsg::InjectRst(target)) {
            tracing::warn!(worker = worker.worker_id, %err, "RST command not queued");
        }
    }
}

#[cfg(test)]
mod tests;
