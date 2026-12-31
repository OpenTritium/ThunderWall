//! Fragment transport only. No policy, flow state or map handles live on tw-frag.
//! A completed datagram is inspected by the TX owner using its current snapshot.

use super::{WorkerCounters, startup::StartingThread};
use crate::frag_bridge::{FragBridge, FragBridgeResult, Fragment, parse_fragment};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::Duration,
};
use thunderwall_common::MonotonicNs;
use thunderwall_io::afxdp_linux::{clock_monotonic_ns, pin_current_thread};

const INPUT_CAPACITY: usize = 512;
const OUTPUT_CAPACITY: usize = 256;
const IDLE_SLEEP: Duration = Duration::from_millis(2);

struct FragmentJob {
    ingress_is_a: bool,
    fragment: Fragment<Vec<u8>>,
}

pub struct Datagram<T> {
    pub ingress_is_a: bool,
    pub ipv6_frag_id: u32,
    pub bytes: T,
}

pub enum Ingress<'a> {
    Original,
    Consumed,
    Complete(Datagram<&'a [u8]>),
}

#[derive(Debug)]
enum Route {
    Local(FragBridge),
    Shared { input: mpsc::SyncSender<FragmentJob>, output: Option<mpsc::Receiver<Datagram<Vec<u8>>>> },
}

/// Exclusive reassembly endpoint for one RX queue pair.
#[derive(Debug)]
pub struct FragmentPort(Route);

impl FragmentPort {
    pub fn local() -> Self {
        Self(Route::Local(FragBridge::new()))
    }
}

pub fn ingest<'a>(
    port: &'a mut FragmentPort, frame: &[u8], ingress_is_a: bool, tick_ns: MonotonicNs, counters: &WorkerCounters,
) -> Ingress<'a> {
    let fragment = match parse_fragment(frame) {
        Ok(None) => return Ingress::Original,
        Ok(Some(fragment)) => fragment,
        Err(_) => {
            counters.fragment_drops.fetch_add(1, Ordering::Relaxed);
            return Ingress::Consumed;
        }
    };
    match &mut port.0 {
        Route::Local(bridge) => {
            reassemble(bridge, &fragment, ingress_is_a, tick_ns, counters).map_or(Ingress::Consumed, Ingress::Complete)
        }
        Route::Shared { input, .. } => {
            if input.try_send(FragmentJob { ingress_is_a, fragment: fragment.into_owned() }).is_err() {
                counters.fragment_drops.fetch_add(1, Ordering::Relaxed);
            }
            Ingress::Consumed
        }
    }
}

pub fn reap(port: &mut FragmentPort, tick_ns: MonotonicNs, counters: &WorkerCounters) {
    if let Route::Local(bridge) = &mut port.0 {
        reap_bridge(bridge, tick_ns, counters);
    }
}

pub fn try_datagram(port: &FragmentPort) -> Option<Datagram<Vec<u8>>> {
    match &port.0 {
        Route::Shared { output: Some(output), .. } => output.try_recv().ok(),
        _ => None,
    }
}

fn reap_bridge(bridge: &mut FragBridge, tick_ns: MonotonicNs, counters: &WorkerCounters) {
    let reaped = bridge.reap_expired(tick_ns);
    if reaped > 0 {
        counters.fragment_drops.fetch_add(reaped as u64, Ordering::Relaxed);
    }
}

fn reassemble<'a>(
    bridge: &'a mut FragBridge, fragment: &Fragment<impl AsRef<[u8]>>, ingress_is_a: bool, tick_ns: MonotonicNs,
    counters: &WorkerCounters,
) -> Option<Datagram<&'a [u8]>> {
    match bridge.push(fragment, tick_ns) {
        FragBridgeResult::Pending => {
            counters.fragments_buffered.fetch_add(1, Ordering::Relaxed);
            None
        }
        FragBridgeResult::Dropped(_) => {
            counters.fragment_drops.fetch_add(1, Ordering::Relaxed);
            None
        }
        FragBridgeResult::Reassembled { len } => {
            Some(Datagram { ingress_is_a, ipv6_frag_id: bridge.last_ipv6_frag_id(), bytes: &bridge.out_frame()[..len] })
        }
    }
}

/// One bounded fan-in and one return queue. The first port (queue zero) owns
/// the return path. Other queues cannot inspect or submit completed datagrams.
#[derive(Debug)]
pub struct FragmentRouter {
    input: mpsc::SyncSender<FragmentJob>,
    jobs: mpsc::Receiver<FragmentJob>,
    completed: mpsc::SyncSender<Datagram<Vec<u8>>>,
    output: Option<mpsc::Receiver<Datagram<Vec<u8>>>>,
}

impl Default for FragmentRouter {
    fn default() -> Self {
        let (input, jobs) = mpsc::sync_channel(INPUT_CAPACITY);
        let (completed, output) = mpsc::sync_channel(OUTPUT_CAPACITY);
        Self { input, jobs, completed, output: Some(output) }
    }
}

impl FragmentRouter {
    pub fn port(&mut self) -> FragmentPort {
        FragmentPort(Route::Shared { input: self.input.clone(), output: self.output.take() })
    }

    /// Starts the optional reassembler after every worker has its endpoint.
    /// # Errors
    /// Returns an error if the OS cannot start or pin the thread.
    pub fn spawn(
        self, worker_id: u32, cpu_id: Option<usize>, counters: Arc<WorkerCounters>,
    ) -> Result<FragmentWorker, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::clone(&stop);
        let thread = StartingThread::spawn("tw-frag", move |ready| {
            if let Some(cpu) = cpu_id {
                pin_current_thread(cpu).map_err(|err| format!("pin frag worker {worker_id}: {err}"))?;
            }
            let mut bridge = FragBridge::new();
            println!("FRAG_WORKER worker={worker_id} status=ready");
            ready.send()?;
            while !shutdown.load(Ordering::Relaxed) {
                let next = self.jobs.recv_timeout(IDLE_SLEEP);
                let tick = clock_monotonic_ns().map_err(|err| format!("frag clock: {err}"))?;
                reap_bridge(&mut bridge, tick, &counters);
                match next {
                    Ok(job) => handle_job(job, &mut bridge, tick, &self.completed, &counters),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            Ok(())
        })?
        .wait()?;
        Ok(FragmentWorker { stop, thread: Some(thread) })
    }
}

fn handle_job(
    job: FragmentJob, bridge: &mut FragBridge, tick: MonotonicNs, completed: &mpsc::SyncSender<Datagram<Vec<u8>>>,
    counters: &WorkerCounters,
) {
    let Some(datagram) = reassemble(bridge, &job.fragment, job.ingress_is_a, tick, counters) else {
        return;
    };
    // Reuse the last input allocation for the reassembled datagram.
    let mut bytes = job.fragment.into_bytes();
    bytes.clear();
    bytes.extend_from_slice(datagram.bytes);
    let output = Datagram { ingress_is_a: datagram.ingress_is_a, ipv6_frag_id: datagram.ipv6_frag_id, bytes };
    if completed.try_send(output).is_err() {
        counters.fragment_drops.fetch_add(1, Ordering::Relaxed);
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
