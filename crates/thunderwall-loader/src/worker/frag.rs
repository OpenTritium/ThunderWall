//! Fragment transport only. No policy, flow state or map handles live on tw-frag.
//! A completed datagram is inspected by the TX owner using its current snapshot.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use thunderwall_common::MonotonicNs;
use thunderwall_io::afxdp_linux::{clock_monotonic_ns, pin_current_thread};

use super::WorkerCounters;
use super::startup::StartingThread;
use crate::frag_bridge::{FragBridge, FragBridgeResult, is_ip_fragment};

const INPUT_CAPACITY: usize = 512;
const OUTPUT_CAPACITY: usize = 256;
const IDLE_SLEEP: Duration = Duration::from_millis(2);

struct Fragment {
    ingress_is_a: bool,
    bytes: Vec<u8>,
}

pub(super) struct Datagram<T> {
    pub ingress_is_a: bool,
    pub ipv6_frag_id: u32,
    pub bytes: T,
}

pub(super) enum Ingress<'a> {
    Original,
    Consumed,
    Complete(Datagram<&'a [u8]>),
}

#[derive(Debug)]
enum Route {
    Local(FragBridge),
    Shared {
        input: mpsc::SyncSender<Fragment>,
        output: Option<mpsc::Receiver<Datagram<Vec<u8>>>>,
    },
}

/// Exclusive reassembly endpoint for one RX queue pair.
#[derive(Debug)]
pub struct FragmentPort(Route);

impl FragmentPort {
    pub fn local() -> Self {
        Self(Route::Local(FragBridge::new()))
    }

    pub(super) fn ingest(
        &mut self,
        frame: &[u8],
        ingress_is_a: bool,
        tick_ns: MonotonicNs,
        counters: &WorkerCounters,
    ) -> Ingress<'_> {
        match &mut self.0 {
            Route::Local(bridge) => reassemble(bridge, frame, ingress_is_a, tick_ns, counters),
            Route::Shared { input, .. } => {
                if !is_ip_fragment(frame) {
                    return Ingress::Original;
                }
                if input
                    .try_send(Fragment {
                        ingress_is_a,
                        bytes: frame.to_vec(),
                    })
                    .is_err()
                {
                    counters.fragment_drops.fetch_add(1, Ordering::Relaxed);
                }
                Ingress::Consumed
            }
        }
    }

    pub(super) fn reap(&mut self, tick_ns: MonotonicNs, counters: &WorkerCounters) {
        if let Route::Local(bridge) = &mut self.0 {
            reap(bridge, tick_ns, counters);
        }
    }

    pub(super) fn try_datagram(&self) -> Option<Datagram<Vec<u8>>> {
        match &self.0 {
            Route::Shared {
                output: Some(output),
                ..
            } => output.try_recv().ok(),
            _ => None,
        }
    }
}

fn reap(bridge: &mut FragBridge, tick_ns: MonotonicNs, counters: &WorkerCounters) {
    let reaped = bridge.reap_expired(tick_ns);
    if reaped > 0 {
        counters
            .fragment_drops
            .fetch_add(reaped as u64, Ordering::Relaxed);
    }
}

fn reassemble<'a>(
    bridge: &'a mut FragBridge,
    frame: &[u8],
    ingress_is_a: bool,
    tick_ns: MonotonicNs,
    counters: &WorkerCounters,
) -> Ingress<'a> {
    match bridge.process_frame(frame, tick_ns) {
        FragBridgeResult::NotFragment => Ingress::Original,
        FragBridgeResult::Pending => {
            counters.fragments_buffered.fetch_add(1, Ordering::Relaxed);
            Ingress::Consumed
        }
        FragBridgeResult::Dropped(_) => {
            counters.fragment_drops.fetch_add(1, Ordering::Relaxed);
            Ingress::Consumed
        }
        FragBridgeResult::Reassembled { len } => Ingress::Complete(Datagram {
            ingress_is_a,
            ipv6_frag_id: bridge.last_ipv6_frag_id(),
            bytes: &bridge.out_frame()[..len],
        }),
    }
}

/// One bounded fan-in and one return queue. The first port (queue zero) owns
/// the return path. Other queues cannot inspect or submit completed datagrams.
#[derive(Debug)]
pub struct FragmentRouter {
    input: mpsc::SyncSender<Fragment>,
    jobs: mpsc::Receiver<Fragment>,
    completed: mpsc::SyncSender<Datagram<Vec<u8>>>,
    output: Option<mpsc::Receiver<Datagram<Vec<u8>>>>,
}

impl Default for FragmentRouter {
    fn default() -> Self {
        let (input, jobs) = mpsc::sync_channel(INPUT_CAPACITY);
        let (completed, output) = mpsc::sync_channel(OUTPUT_CAPACITY);
        Self {
            input,
            jobs,
            completed,
            output: Some(output),
        }
    }
}

impl FragmentRouter {
    pub fn port(&mut self) -> FragmentPort {
        FragmentPort(Route::Shared {
            input: self.input.clone(),
            output: self.output.take(),
        })
    }

    /// Starts the optional reassembler after every worker has its endpoint.
    /// # Errors
    /// Returns an error if the OS cannot start or pin the thread.
    pub fn spawn(
        self,
        worker_id: u32,
        cpu_id: Option<usize>,
        counters: Arc<WorkerCounters>,
    ) -> Result<FragmentWorker, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::clone(&stop);
        let thread = StartingThread::spawn("tw-frag", move |ready| {
            if let Some(cpu) = cpu_id {
                pin_current_thread(cpu)
                    .map_err(|err| format!("pin frag worker {worker_id}: {err}"))?;
            }
            let mut bridge = FragBridge::new();
            println!("FRAG_WORKER worker={worker_id} status=ready");
            ready.send()?;
            while !shutdown.load(Ordering::Relaxed) {
                let next = self.jobs.recv_timeout(IDLE_SLEEP);
                let tick = clock_monotonic_ns().map_err(|err| format!("frag clock: {err}"))?;
                reap(&mut bridge, tick, &counters);
                match next {
                    Ok(job) => handle_job(job, &mut bridge, tick, &self.completed, &counters),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            Ok(())
        })?
        .wait()?;
        Ok(FragmentWorker {
            stop,
            thread: Some(thread),
        })
    }
}

fn handle_job(
    mut job: Fragment,
    bridge: &mut FragBridge,
    tick: MonotonicNs,
    completed: &mpsc::SyncSender<Datagram<Vec<u8>>>,
    counters: &WorkerCounters,
) {
    match reassemble(bridge, &job.bytes, job.ingress_is_a, tick, counters) {
        Ingress::Original => {
            // Only fragments may cross the handoff.
            counters.fragment_drops.fetch_add(1, Ordering::Relaxed);
        }
        Ingress::Consumed => {}
        Ingress::Complete(datagram) => {
            // Reuse the last input allocation. Re-fragment directly into the
            // destination UMEM after inspection instead of allocating per frame.
            job.bytes.clear();
            job.bytes.extend_from_slice(datagram.bytes);
            if completed
                .try_send(Datagram {
                    ingress_is_a: datagram.ingress_is_a,
                    ipv6_frag_id: datagram.ipv6_frag_id,
                    bytes: job.bytes,
                })
                .is_err()
            {
                counters.fragment_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// The control plane never publishes policies or allocates a pipeline to this thread.
#[derive(Debug)]
pub struct FragmentWorker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), String>>>,
}

impl FragmentWorker {
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

impl Drop for FragmentWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            match thread.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => tracing::error!(%err, "fragment worker failed"),
                Err(_) => tracing::error!("fragment worker panicked"),
            }
        }
    }
}
