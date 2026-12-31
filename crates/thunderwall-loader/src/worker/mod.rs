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
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aya::Pod;
use aya::maps::{Array, HashMap, Map, MapData};
#[cfg(feature = "rpc")]
use thunderwall_api::DualTelemetryRing;
use thunderwall_common::WorkerState;
use thunderwall_io::afxdp_linux::AfXdpSocket;
use thunderwall_io::umem::FramePool;
use thunderwall_policy::{LiveDataSetStore, PolicySnapshot};

use crate::control_bridge::OverrideTargetSpec;

mod core;
mod frag;
mod l1;
#[cfg(test)]
mod tests;

pub(crate) use self::core::{
    drain_worker_control, emit_allow_verdict_if_enabled, emit_verdict_if_enabled,
    init_worker_pipeline, reap_worker_pipeline,
};

/// Bounded control message broadcast from Core 0 to each L1 / fragment worker.
#[derive(Debug)]
pub enum WorkerControlMsg {
    SwapPolicy {
        snapshot: Arc<PolicySnapshot>,
        ack: mpsc::SyncSender<()>,
    },
    #[cfg_attr(not(feature = "rpc"), allow(dead_code))]
    SwapDataSets {
        datasets: Arc<LiveDataSetStore>,
        ack: mpsc::SyncSender<()>,
    },
    #[cfg_attr(not(feature = "rpc"), allow(dead_code))]
    InjectRst {
        target: OverrideTargetSpec,
        ack: mpsc::SyncSender<usize>,
    },
}

/// Cross-queue raw IP fragment handed from an L1 worker to `"tw-frag"`.
#[derive(Debug)]
pub struct FragJob {
    pub ingress_is_a: bool,
    pub data: Vec<u8>,
}

/// Atomic egress frame batch sent from `"tw-frag"` to Worker 0's TX rings.
#[derive(Debug)]
pub struct TxInjectJob {
    pub to_b: bool,
    pub frames: Vec<Vec<u8>>,
}

/// Lock-free per-worker telemetry counters polled by Core 0.
#[derive(Debug, Default)]
pub struct WorkerCounters {
    pub rx_packets: AtomicU64,
    pub tx_packets: AtomicU64,
    pub drop_packets: AtomicU64,
    pub active_flows: AtomicU64,
    pub stage2_flows: AtomicU64,
    pub last_heartbeat_ns: AtomicU64,
    pub overloaded: AtomicBool,
    pub rst_sent: AtomicU64,
}

/// Handle retained by Core 0 for broadcasting control updates and joining a worker on exit.
#[derive(Debug)]
pub struct WorkerHandle {
    pub worker_id: u32,
    pub ctrl_tx: mpsc::SyncSender<WorkerControlMsg>,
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

fn broadcast_control<R>(
    workers: &[WorkerHandle],
    timeout: Duration,
    mut build_msg: impl FnMut(mpsc::SyncSender<R>) -> WorkerControlMsg,
    mut on_ack: impl FnMut(R),
) {
    for w in workers {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if w.ctrl_tx.send(build_msg(ack_tx)).is_ok()
            && let Ok(reply) = ack_rx.recv_timeout(timeout)
        {
            on_ack(reply);
        }
    }
}

/// Broadcasts a compiled policy snapshot to all workers and waits up to `timeout` per worker.
pub fn broadcast_policy(
    workers: &[WorkerHandle],
    snapshot: &Arc<PolicySnapshot>,
    timeout: Duration,
) {
    broadcast_control(
        workers,
        timeout,
        |ack| WorkerControlMsg::SwapPolicy {
            snapshot: Arc::clone(snapshot),
            ack,
        },
        |()| {},
    );
}

/// Broadcasts a live `DOMAIN`/`JA4` dataset snapshot to all workers.
#[cfg_attr(not(feature = "rpc"), allow(dead_code))]
pub fn broadcast_datasets(
    workers: &[WorkerHandle],
    datasets: &Arc<LiveDataSetStore>,
    timeout: Duration,
) {
    broadcast_control(
        workers,
        timeout,
        |ack| WorkerControlMsg::SwapDataSets {
            datasets: Arc::clone(datasets),
            ack,
        },
        |()| {},
    );
}

/// Broadcasts an active TCP `RST|ACK` teardown command to all workers, returning total sent.
#[cfg_attr(not(feature = "rpc"), allow(dead_code))]
pub fn broadcast_inject_rst(
    workers: &[WorkerHandle],
    target: OverrideTargetSpec,
    timeout: Duration,
) -> usize {
    let mut total = 0usize;
    broadcast_control(
        workers,
        timeout,
        |ack| WorkerControlMsg::InjectRst { target, ack },
        |n| total = total.saturating_add(n),
    );
    total
}

/// Configuration fields shared across L1 `AF_XDP`, fragment, and `NFQUEUE` workers.
pub struct CommonWorkerConfig {
    pub worker_id: u32,
    pub cpu_id: Option<usize>,
    pub send_rst: bool,
    pub eager_tls_fingerprints: bool,
    pub initial_policy: Arc<PolicySnapshot>,
    pub initial_datasets: Arc<LiveDataSetStore>,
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
    pub deploy_mode: u32,
    pub egress_l3_mtu: usize,
    pub sock_a: AfXdpSocket,
    pub sock_b: AfXdpSocket,
    pub pool: FramePool,
    pub frag_tx: Option<mpsc::SyncSender<FragJob>>,
    pub tx_inject_rx: Option<mpsc::Receiver<TxInjectJob>>,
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

/// Parameters for spawning the dedicated cross-queue fragment-reassembly worker.
pub struct FragWorkerParams {
    pub common: CommonWorkerConfig,
    pub maps_dir: PathBuf,
    pub deploy_mode: u32,
    pub egress_l3_mtu: usize,
    pub frag_rx: mpsc::Receiver<FragJob>,
    pub tx_inject_tx: mpsc::SyncSender<TxInjectJob>,
}

impl std::fmt::Debug for FragWorkerParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FragWorkerParams")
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
pub fn spawn_l1_worker(params: L1WorkerParams) -> Result<WorkerHandle, String> {
    let worker_id = params.common.worker_id;
    let (ctrl_tx, ctrl_rx) = mpsc::sync_channel(64);
    let counters = Arc::new(WorkerCounters::default());
    let counters_worker = Arc::clone(&counters);
    let name = format!("tw-w{worker_id}");
    let join = thread::Builder::new()
        .name(name)
        .spawn(move || l1::run_l1_worker(params, &ctrl_rx, &counters_worker))
        .map_err(|e| format!("spawn worker {worker_id}: {e}"))?;
    Ok(WorkerHandle {
        worker_id,
        ctrl_tx,
        counters,
        join,
    })
}

/// Spawns the dedicated cross-queue fragment-reassembly worker thread (`"tw-frag"`).
///
/// # Errors
/// Returns an error if the OS refuses to spawn the fragment worker thread.
pub fn spawn_frag_worker(params: FragWorkerParams) -> Result<WorkerHandle, String> {
    let worker_id = params.common.worker_id;
    let (ctrl_tx, ctrl_rx) = mpsc::sync_channel(64);
    let counters = Arc::new(WorkerCounters::default());
    let counters_worker = Arc::clone(&counters);
    let join = thread::Builder::new()
        .name("tw-frag".to_owned())
        .spawn(move || frag::run_frag_worker(&params, &ctrl_rx, &counters_worker))
        .map_err(|e| format!("spawn frag worker {worker_id}: {e}"))?;
    Ok(WorkerHandle {
        worker_id,
        ctrl_tx,
        counters,
        join,
    })
}
