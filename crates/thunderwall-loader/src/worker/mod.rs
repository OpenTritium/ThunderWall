//! Multi-queue thread-per-core L1 `AF_XDP` workers and dedicated cross-queue fragment worker.
//!
//! Each L1 worker owns its own `UmemRegion`, `FramePool`, `sock_a`/`sock_b` pair,
//! `InspectionPipeline`, `LifecycleTracker`, `RstMetaCache`, and pinned eBPF map handles — zero
//! cross-worker locks on the packet hot path. When `--frag-worker` is enabled, fragmented IPv4/IPv6
//! frames from all queues are routed to the dedicated `"tw-frag"` thread so cross-queue fragment
//! pairs reassemble cleanly despite `net/xdp/xsk.c:xsk_rcv_check` requiring per-queue sockets.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;

use aya::Pod;
use aya::maps::{Array, HashMap, Map, MapData};
#[cfg(feature = "rpc")]
use thunderwall_api::DualTelemetryRing;
use thunderwall_common::{L3Mtu, WorkerState, XdpDeployMode};
use thunderwall_engine::InspectionSnapshot;
use thunderwall_io::afxdp_linux::AfXdpSocket;
use thunderwall_io::umem::FramePool;

mod frag;
pub use frag::{FragmentPort, FragmentRouter, FragmentWorker};
mod l1;
mod publication;
mod startup;
pub(crate) use startup::ReadySignal;
pub use startup::StartingWorker;
mod tx;
#[cfg(feature = "rpc")]
pub(crate) use publication::broadcast_inject_rst;
pub use publication::{PublishError, UpdateGate};
pub(crate) use publication::{SnapshotPublisher, WorkerControlMsg, WorkerInbox};
mod shared;
#[cfg(test)]
mod tests;

/// Lock-free per-worker telemetry counters polled by Core 0.
#[derive(Debug, Default)]
pub struct WorkerCounters {
    pub rx_packets: AtomicU64,
    pub tx_packets: AtomicU64,
    pub drop_packets: AtomicU64,
    pub active_flows: AtomicU64,
    pub stage2_flows: AtomicU64,
    pub pending_allows: AtomicU64,
    pub reassembly_pages: AtomicU64,
    pub last_heartbeat_ns: AtomicU64,
    pub overloaded: AtomicBool,
    pub rst_submitted: AtomicU64,
    pub rst_requested: AtomicU64,
    pub verdict_errors: AtomicU64,
    pub tx_errors: AtomicU64,
    pub offload_errors: AtomicU64,
    pub fragments_buffered: AtomicU64,
    pub fragment_drops: AtomicU64,
    pub snapshot_generation: AtomicU64,
}

impl WorkerCounters {
    pub(crate) fn record_pipeline(&self, pipeline: &thunderwall_engine::InspectionPipeline) {
        use std::sync::atomic::Ordering;
        let [stage2, pages] = pipeline.inspection_pressure();
        self.active_flows
            .store(pipeline.active_flows() as u64, Ordering::Relaxed);
        self.pending_allows
            .store(pipeline.pending_allow_count() as u64, Ordering::Relaxed);
        self.stage2_flows
            .store(stage2.used as u64, Ordering::Relaxed);
        self.reassembly_pages
            .store(pages.used as u64, Ordering::Relaxed);
    }
}

/// Final totals are sampled only after joining the thread that owns them.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WorkerTotals {
    pub rx: u64,
    pub tx: u64,
    pub dropped: u64,
    pub verdict_errors: u64,
    pub tx_errors: u64,
    pub offload_errors: u64,
    pub fragments_buffered: u64,
    pub fragment_drops: u64,
}

impl std::fmt::Display for WorkerTotals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "rx={} tx={} drop={} verdict_errors={} tx_errors={} offload_errors={} fragments_buffered={} fragment_drops={}",
            self.rx,
            self.tx,
            self.dropped,
            self.verdict_errors,
            self.tx_errors,
            self.offload_errors,
            self.fragments_buffered,
            self.fragment_drops
        )
    }
}

pub fn join_workers(workers: Vec<WorkerHandle>) -> WorkerTotals {
    use std::sync::atomic::Ordering;
    let mut totals = WorkerTotals::default();
    for w in workers {
        drop(w.ctrl_tx);
        match w.join.join() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::error!(worker = w.worker_id, exit_err = %err, "worker exit error");
            }
            Err(_) => tracing::error!(worker = w.worker_id, "worker panicked"),
        }
        totals.rx += w.counters.rx_packets.load(Ordering::Relaxed);
        totals.tx += w.counters.tx_packets.load(Ordering::Relaxed);
        totals.dropped += w.counters.drop_packets.load(Ordering::Relaxed);
        totals.verdict_errors += w.counters.verdict_errors.load(Ordering::Relaxed);
        totals.tx_errors += w.counters.tx_errors.load(Ordering::Relaxed);
        totals.offload_errors += w.counters.offload_errors.load(Ordering::Relaxed);
        totals.fragments_buffered += w.counters.fragments_buffered.load(Ordering::Relaxed);
        totals.fragment_drops += w.counters.fragment_drops.load(Ordering::Relaxed);
    }
    totals
}

/// Handle retained by Core 0 for broadcasting control updates and joining a worker on exit.
#[derive(Debug)]
pub struct WorkerHandle {
    pub worker_id: u32,
    pub(crate) ctrl_tx: mpsc::SyncSender<WorkerControlMsg>,
    pub counters: Arc<WorkerCounters>,
    pub join: JoinHandle<Result<(), String>>,
}

/// `Pod` wrapper for `WorkerState` (16 bytes).
#[repr(transparent)]
#[derive(Clone, Copy, Debug)]
pub struct PodWorkerState(pub WorkerState);
// SAFETY: `WorkerState` is `#[repr(C)]` 16 bytes with fixed integer fields and no padding.
unsafe impl Pod for PodWorkerState {}

/// Opens a pinned eBPF `Array` map handle by full bpffs path.
///
/// # Errors
/// Returns an error if the pin path cannot be opened or does not match an `Array` map.
pub fn open_pinned_array<T: Pod>(path: &Path) -> Result<Array<MapData, T>, String> {
    let data = MapData::from_pin(path).map_err(|e| format!("from_pin {}: {e}", path.display()))?;
    let map =
        Map::from_map_data(data).map_err(|e| format!("from_map_data {}: {e}", path.display()))?;
    Array::try_from(map).map_err(|e| format!("Array {}: {e}", path.display()))
}

/// Opens a pinned eBPF `HashMap` or `LruHashMap` handle by full bpffs path.
///
/// # Errors
/// Returns an error if the pin path cannot be opened or does not match a hash/LRU-hash map.
pub fn open_pinned_hash_map<K: Pod, V: Pod>(path: &Path) -> Result<HashMap<MapData, K, V>, String> {
    let data = MapData::from_pin(path).map_err(|e| format!("from_pin {}: {e}", path.display()))?;
    let map =
        Map::from_map_data(data).map_err(|e| format!("from_map_data {}: {e}", path.display()))?;
    HashMap::try_from(map).map_err(|e| format!("HashMap {}: {e}", path.display()))
}

/// Configuration fields shared across L1 `AF_XDP`, fragment, and `NFQUEUE` workers.
pub struct CommonWorkerConfig {
    pub worker_id: u32,
    pub cpu_id: Option<usize>,
    pub send_rst: bool,
    pub eager_tls_fingerprints: bool,
    pub shutdown: Arc<AtomicBool>,
    #[cfg(feature = "rpc")]
    pub telemetry_ring: Option<Arc<DualTelemetryRing>>,
    #[cfg(feature = "wasm-aot")]
    pub wasm_plugins: Option<Arc<crate::wasm_bridge::WasmPluginBundle>>,
}

impl std::fmt::Debug for CommonWorkerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommonWorkerConfig")
            .field("worker_id", &self.worker_id)
            .field("cpu_id", &self.cpu_id)
            .field("send_rst", &self.send_rst)
            .field("eager_tls_fingerprints", &self.eager_tls_fingerprints)
            .finish_non_exhaustive()
    }
}

/// Parameters for spawning one thread-per-core L1 `AF_XDP` worker.
pub struct L1WorkerParams {
    pub common: CommonWorkerConfig,
    pub maps_dir: PathBuf,
    pub deploy_mode: XdpDeployMode,
    pub egress_l3_mtu: L3Mtu,
    pub sock_a: AfXdpSocket,
    pub sock_b: AfXdpSocket,
    pub pool: FramePool,
    pub fragments: FragmentPort,
}

impl std::fmt::Debug for L1WorkerParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L1WorkerParams")
            .field("common", &self.common)
            .field("maps_dir", &self.maps_dir)
            .field("deploy_mode", &self.deploy_mode)
            .finish_non_exhaustive()
    }
}

/// Spawns one lock-free L1 `AF_XDP` worker thread owning its sockets, UMEM pool, and pipeline.
///
/// # Errors
/// Returns an error if the OS refuses to spawn the worker thread.
pub fn spawn_l1_worker(
    params: L1WorkerParams,
    initial: InspectionSnapshot,
) -> Result<StartingWorker, String> {
    let worker_id = params.common.worker_id;
    StartingWorker::spawn(
        &format!("tw-w{worker_id}"),
        worker_id,
        move |inbox, counters, ready| l1::run_l1_worker(params, initial, inbox, counters, ready),
    )
}

#[cfg(test)]
pub(crate) fn test_worker(
    worker_id: u32,
    run: impl FnOnce(WorkerInbox, Arc<WorkerCounters>) + Send + 'static,
) -> WorkerHandle {
    let (ctrl_tx, rx) = mpsc::sync_channel(1);
    let counters = Arc::new(WorkerCounters::default());
    let worker_counters = Arc::clone(&counters);
    let join = std::thread::spawn(move || {
        run(WorkerInbox::new(rx), worker_counters);
        Ok(())
    });
    WorkerHandle {
        worker_id,
        ctrl_tx,
        counters,
        join,
    }
}
