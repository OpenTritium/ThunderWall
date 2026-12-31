//! Spawning an OS thread does not make its queue ready. Each worker reports
//! successful initialization once. All inspection queues share one wait budget.

use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::{WorkerControlMsg, WorkerCounters, WorkerHandle, WorkerInbox};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_QUEUE_CAPACITY: usize = 64;
type WorkerResult = Result<(), String>;

/// A worker can acknowledge initialization once, after fallible setup.
pub(crate) struct ReadySignal<'a>(&'a mpsc::SyncSender<WorkerResult>);

impl ReadySignal<'_> {
    pub(crate) fn send(self) -> WorkerResult {
        self.0
            .send(Ok(()))
            .map_err(|_| "startup cancelled".to_owned())
    }
}

#[derive(Debug)]
pub(super) struct StartingThread {
    started: mpsc::Receiver<WorkerResult>,
    thread: JoinHandle<WorkerResult>,
}

impl StartingThread {
    pub(super) fn spawn(
        name: &str,
        run: impl FnOnce(ReadySignal<'_>) -> WorkerResult + Send + 'static,
    ) -> Result<Self, String> {
        let (signal, started) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let result = run(ReadySignal(&signal));
                // On an initialization error, preserve the cause for the caller.
                // An error after signaling is reported by the regular join path.
                if let Err(err) = &result {
                    let _ = signal.try_send(Err(err.clone()));
                }
                result
            })
            .map_err(|err| format!("spawn {name}: {err}"))?;
        Ok(Self { started, thread })
    }

    fn wait_until(self, deadline: Instant) -> Result<JoinHandle<WorkerResult>, String> {
        let name = self.thread.thread().name().unwrap_or("worker");
        let remaining = deadline.saturating_duration_since(Instant::now());
        match self.started.recv_timeout(remaining) {
            Ok(Ok(())) if !self.thread.is_finished() => Ok(self.thread),
            Ok(Err(err)) => Err(format!("{name} initialization: {err}")),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(format!("{name} initialization timed out")),
            _ => Err(format!("{name} exited during initialization")),
        }
    }

    pub(super) fn wait(self) -> Result<JoinHandle<WorkerResult>, String> {
        self.wait_until(Instant::now() + STARTUP_TIMEOUT)
    }
}

/// A pending worker has no usable control handle until its queue is ready.
#[must_use]
#[derive(Debug)]
pub struct StartingWorker {
    worker_id: u32,
    ctrl_tx: mpsc::SyncSender<WorkerControlMsg>,
    counters: Arc<WorkerCounters>,
    startup: StartingThread,
}

impl StartingWorker {
    pub(crate) fn spawn(
        name: &str,
        worker_id: u32,
        run: impl FnOnce(WorkerInbox, &WorkerCounters, ReadySignal<'_>) -> WorkerResult + Send + 'static,
    ) -> Result<Self, String> {
        let (ctrl_tx, ctrl_rx) = mpsc::sync_channel(CONTROL_QUEUE_CAPACITY);
        let counters = Arc::new(WorkerCounters::default());
        let shared = Arc::clone(&counters);
        let startup = StartingThread::spawn(name, move |ready| {
            run(WorkerInbox::new(ctrl_rx), &shared, ready)
        })?;
        Ok(Self {
            worker_id,
            ctrl_tx,
            counters,
            startup,
        })
    }

    /// Wait for queue initialization in parallel before publishing daemon readiness.
    ///
    /// # Errors
    /// Returns the failed thread's name and reason on error, early exit or timeout.
    pub fn wait_all(workers: Vec<Self>) -> Result<Vec<WorkerHandle>, String> {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        let mut handles = Vec::with_capacity(workers.len());
        for w in workers {
            handles.push(WorkerHandle {
                worker_id: w.worker_id,
                ctrl_tx: w.ctrl_tx,
                counters: w.counters,
                join: w.startup.wait_until(deadline)?,
            });
        }
        if let Some(w) = handles.iter().find(|w| w.join.is_finished()) {
            return Err(format!(
                "worker {} exited during initialization",
                w.worker_id
            ));
        }
        Ok(handles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn worker_group_returns_only_initialized_handles() {
        let (stop, shutdown) = mpsc::channel();
        let worker = StartingWorker::spawn("test", 7, move |_, counters, ready| {
            counters.last_heartbeat_ns.store(19, Ordering::Relaxed);
            ready.send()?;
            shutdown.recv().map_err(|err| err.to_string())
        })
        .unwrap();
        let mut handles = StartingWorker::wait_all(vec![worker]).unwrap();
        let w = handles.pop().unwrap();
        assert_eq!(w.worker_id, 7);
        assert_eq!(w.counters.last_heartbeat_ns.load(Ordering::Relaxed), 19);
        stop.send(()).unwrap();
        w.join.join().unwrap().unwrap();
    }

    #[test]
    fn a_failed_queue_preserves_its_initialization_error() {
        let worker =
            StartingWorker::spawn("test-nfq", 0, |_, _, _| Err("affinity failed".to_owned()))
                .unwrap();
        let err = StartingWorker::wait_all(vec![worker]).unwrap_err();
        assert!(
            err.contains("test-nfq") && err.contains("affinity failed"),
            "{err}"
        );
    }

    #[test]
    fn early_exit_without_a_signal_is_not_ready() {
        let worker = StartingThread::spawn("test", |_| Ok(())).unwrap();
        let err = worker.wait().unwrap_err();
        assert!(err.contains("exited during initialization"), "{err}");
    }

    #[test]
    fn timed_out_initialization_cannot_enter_the_packet_loop() {
        let (release, blocked) = mpsc::channel();
        let (sent, signal_result) = mpsc::channel();
        let worker = StartingThread::spawn("test", move |ready| {
            blocked.recv().unwrap();
            sent.send(ready.send()).unwrap();
            Ok(())
        })
        .unwrap();
        let err = worker.wait_until(Instant::now()).unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        release.send(()).unwrap();
        assert!(
            signal_result
                .recv_timeout(STARTUP_TIMEOUT)
                .unwrap()
                .is_err()
        );
    }
}
