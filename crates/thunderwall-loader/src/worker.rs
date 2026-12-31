//! Multi-queue thread-per-core L1 `AF_XDP` workers and dedicated cross-queue fragment worker.
//!
//! Each L1 worker owns its own `UmemRegion`, `FramePool`, `sock_a`/`sock_b` pair,
//! `InspectionPipeline`, `LifecycleTracker`, `RstMetaCache`, and pinned eBPF map handles — zero
//! cross-worker locks on the packet hot path. When `--frag-worker` is enabled, fragmented IPv4/IPv6
//! frames from all queues are routed to the dedicated `"tw-frag"` thread so cross-queue fragment
//! pairs reassemble cleanly despite `net/xdp/xsk.c:xsk_rcv_check` requiring per-queue sockets.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aya::Pod;
use aya::maps::{Array, HashMap, Map, MapData};
#[cfg(feature = "rpc")]
use thunderwall_api::DualTelemetryRing;
use thunderwall_common::{
    AllowFlowVal, BlockFlowVal, FLOW_STATE_ALLOW, FLOW_STATE_CLOSING, WorkerState,
};
use thunderwall_engine::{
    BackpressureMonitor, FlowDecision, FlowOffload, InspectionPipeline, Occupancy, PacketOutcome,
    PacketVerdict, PipelineConfig, PipelineReport,
};
use thunderwall_io::afxdp_abi::XdpDesc;
use thunderwall_io::afxdp_linux::{AfXdpSocket, clock_monotonic_ns, pin_current_thread, poll_fds};
use thunderwall_io::parse::{IP_PROTO_TCP, ParsedFrame, ParsedIp, parse_frame};
use thunderwall_io::poller::{AdaptivePoller, POLLIN_BIT, PollAction};
use thunderwall_io::umem::FramePool;
#[cfg(feature = "rpc")]
use thunderwall_policy::RuleMode;
use thunderwall_policy::{LiveDataSetStore, PolicySnapshot, RuleAction};

use crate::control_bridge::{OverrideTargetSpec, PodAllow, PodBlock, PodKey};
use crate::frag_bridge::{
    FragBridge, FragBridgeResult, MAX_EGRESS_FRAGS, fragment_egress_frame, is_ip_fragment,
};
use crate::lifecycle::{LifecycleAction, LifecycleTracker, TCP_FIN, TCP_RST, TCP_SYN};
#[cfg(feature = "rpc")]
use crate::live_control;
use crate::rst_inject::{RstFlowMeta, RstMetaCache, build_tcp_rst_pair};

const FILL_TARGET: usize = 128;
const BURST: usize = 32;
const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(25);
pub(crate) const FLOW_IDLE_TIMEOUT_SEC: u32 = 300;
const FLOW_REAP_INTERVAL: Duration = Duration::from_secs(1);
const FLOW_REAP_MAX_STEPS: usize = 32;
const LIFECYCLE_CAPACITY: usize = 4_096;
const RST_CACHE_CAPACITY: usize = 4_096;
const MAX_OVERRIDE_RST_MATCHES: usize = 64;
const FRAG_WORKER_IDLE_SLEEP: Duration = Duration::from_millis(2);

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
        .spawn(move || run_l1_worker(params, &ctrl_rx, &counters_worker))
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
        .spawn(move || run_frag_worker(&params, &ctrl_rx, &counters_worker))
        .map_err(|e| format!("spawn frag worker {worker_id}: {e}"))?;
    Ok(WorkerHandle {
        worker_id,
        ctrl_tx,
        counters,
        join,
    })
}

fn pipeline_config(eager_tls_fingerprints: bool, eager_fet_telemetry: bool) -> PipelineConfig {
    PipelineConfig {
        eager_tls_fingerprints,
        eager_fet_telemetry,
        ..PipelineConfig::default()
    }
}

pub(crate) fn init_worker_pipeline(
    common: &CommonWorkerConfig,
    pin_err_prefix: &str,
) -> Result<(InspectionPipeline, usize), String> {
    if let Some(cpu_id) = common.cpu_id {
        pin_current_thread(cpu_id)
            .map_err(|e| format!("{pin_err_prefix} {}: {e}", common.worker_id))?;
        println!("CPU_PIN worker={} cpu={cpu_id}", common.worker_id);
        let _ = std::io::stdout().flush();
    }

    #[cfg(feature = "rpc")]
    let eager_fet = common.telemetry_ring.is_some();
    #[cfg(not(feature = "rpc"))]
    let eager_fet = false;
    let pipe_cfg = pipeline_config(common.eager_tls_fingerprints, eager_fet);
    let mut pipeline = InspectionPipeline::new((*common.initial_policy).clone(), &pipe_cfg);
    pipeline.replace_datasets(Arc::clone(&common.initial_datasets));
    #[cfg(feature = "wasm-aot")]
    if let Some(bundle) = &common.wasm_plugins {
        let dispatcher = bundle.instantiate_for_worker(pipe_cfg.flow_capacity)?;
        let count = dispatcher.len();
        pipeline.set_plugin_dispatcher(Some(Box::new(dispatcher)));
        println!("WASM_PLUGINS loaded={count} worker={}", common.worker_id);
        let _ = std::io::stdout().flush();
    }
    Ok((pipeline, pipe_cfg.flow_capacity))
}

pub(crate) fn drain_worker_control<F>(
    pipeline: &mut InspectionPipeline,
    ctrl_rx: &mpsc::Receiver<WorkerControlMsg>,
    mut on_inject_rst: F,
) where
    F: FnMut(OverrideTargetSpec) -> usize,
{
    while let Ok(msg) = ctrl_rx.try_recv() {
        match msg {
            WorkerControlMsg::SwapPolicy { snapshot, ack } => {
                let _ = pipeline.replace_policy((*snapshot).clone());
                let _ = ack.send(());
            }
            WorkerControlMsg::SwapDataSets { datasets, ack } => {
                pipeline.replace_datasets(datasets);
                let _ = ack.send(());
            }
            WorkerControlMsg::InjectRst { target, ack } => {
                let sent = on_inject_rst(target);
                let _ = ack.send(sent);
            }
        }
    }
}

pub(crate) fn reap_worker_pipeline(
    pipeline: &mut InspectionPipeline,
    last_reap: &mut Instant,
    now_sec: u32,
) {
    if last_reap.elapsed() >= FLOW_REAP_INTERVAL {
        let _ = pipeline.reap_expired_flows(now_sec, FLOW_IDLE_TIMEOUT_SEC, FLOW_REAP_MAX_STEPS);
        let _ = pipeline.reap_stale_stage2(now_sec, 256);
        *last_reap = Instant::now();
    }
}

fn refill_fill_queue(sock: &mut AfXdpSocket, pool: &mut FramePool, in_flight: &mut usize) {
    if *in_flight >= FILL_TARGET {
        return;
    }
    let need = (FILL_TARGET - *in_flight).min(BURST);
    let mut addrs = [0u64; BURST];
    let got = pool.alloc_batch(&mut addrs[..need]);
    if got == 0 {
        return;
    }
    let pushed = sock.fill_push(&addrs[..got]);
    for &addr in &addrs[pushed..got] {
        let _ = pool.release_cq_addr(addr);
    }
    *in_flight += pushed;
    sock.wakeup_rx_if_needed();
}

fn drain_tx_cq(sock: &mut AfXdpSocket, pool: &mut FramePool) -> usize {
    let mut cq = [0u64; BURST];
    let n = sock.drain_completion(&mut cq);
    for &addr in &cq[..n] {
        let _ = pool.release_cq_addr(addr);
    }
    n
}

fn inject_raw_batch(sock_tx: &mut AfXdpSocket, pool: &mut FramePool, frames: &[Vec<u8>]) -> usize {
    if frames.is_empty() || frames.len() > MAX_EGRESS_FRAGS {
        return 0;
    }
    let mut alloc_addrs = [0u64; MAX_EGRESS_FRAGS];
    let mut tx_descs = [XdpDesc::default(); MAX_EGRESS_FRAGS];
    let mut count = 0usize;
    let mut ok = true;
    for frame in frames {
        if frame.len() > sock_tx.umem().max_frame_len() {
            ok = false;
            break;
        }
        let Some(base_addr) = pool.alloc() else {
            ok = false;
            break;
        };
        // SAFETY: `base_addr` was freshly allocated from this worker's exclusive `FramePool`.
        let Some(tx_desc) = (unsafe { sock_tx.umem().write_chunk(base_addr, frame) }) else {
            let _ = pool.release_cq_addr(base_addr);
            ok = false;
            break;
        };
        alloc_addrs[count] = base_addr;
        tx_descs[count] = tx_desc;
        count += 1;
    }
    if ok && sock_tx.tx_enqueue_batch(&tx_descs[..count]) {
        sock_tx.wakeup_tx_if_needed();
        count
    } else {
        for &addr in &alloc_addrs[..count] {
            let _ = pool.release_cq_addr(addr);
        }
        0
    }
}

fn inject_single_frame(sock_tx: &mut AfXdpSocket, pool: &mut FramePool, frame: &[u8]) -> bool {
    if frame.len() > sock_tx.umem().max_frame_len() {
        return false;
    }
    let Some(base_addr) = pool.alloc() else {
        return false;
    };
    // SAFETY: `base_addr` was freshly allocated from this worker's exclusive `FramePool`.
    let Some(tx_desc) = (unsafe { sock_tx.umem().write_chunk(base_addr, frame) }) else {
        let _ = pool.release_cq_addr(base_addr);
        return false;
    };
    if sock_tx.tx_enqueue(tx_desc) {
        sock_tx.wakeup_tx_if_needed();
        true
    } else {
        let _ = pool.release_cq_addr(base_addr);
        false
    }
}

fn emit_rst_pair_direct(
    meta: &RstFlowMeta,
    sock_a: &mut AfXdpSocket,
    sock_b: &mut AfXdpSocket,
    pool: &mut FramePool,
) -> usize {
    let (to_b, len_b, to_a, len_a) = build_tcp_rst_pair(meta);
    let mut sent = 0usize;
    if inject_single_frame(sock_b, pool, &to_b[..len_b]) {
        sent += 1;
    }
    if inject_single_frame(sock_a, pool, &to_a[..len_a]) {
        sent += 1;
    }
    sent
}

fn apply_offload(
    off: &FlowOffload,
    now_sec: u32,
    allow_map: &mut HashMap<MapData, PodKey, PodAllow>,
    block_map: &mut HashMap<MapData, PodKey, PodBlock>,
) {
    let rule_id = off.decision.matched_rule_id.map_or(0, |id| id as u32);
    let key = PodKey(off.flow_key);
    if off.action == RuleAction::Drop {
        let val = BlockFlowVal {
            flow_id: off.decision.sni_hash,
            expire_sec: now_sec.saturating_add(FLOW_IDLE_TIMEOUT_SEC),
            rule_id,
            flow_gen: 1,
            reason: 1,
            flags: 0,
        };
        let _ = block_map.insert(&key, &PodBlock(val), 0);
    } else {
        let val = AllowFlowVal {
            sni_hash: off.decision.sni_hash,
            etld1_hash: off.decision.etld1_hash,
            ja4_hash: off.decision.ja4_hash,
            flow_gen: 1,
            rule_id,
            first_seen_sec: now_sec,
            last_seen_sec: now_sec,
            timeout_sec: FLOW_IDLE_TIMEOUT_SEC,
            app_proto_id: 0,
            state: FLOW_STATE_ALLOW,
            flags: 0,
            reserved: [0; 16],
        };
        let _ = allow_map.insert(&key, &PodAllow(val), 0);
    }
}

fn resolve_outcome(
    outcome: &PacketOutcome,
    now_sec: u32,
    allow_map: &mut HashMap<MapData, PodKey, PodAllow>,
    block_map: &mut HashMap<MapData, PodKey, PodBlock>,
) -> (bool, &'static str, Option<FlowOffload>) {
    let mut deferred_allow = None;
    let mut offloaded = false;
    if let Some(off) = outcome.offload {
        if off.action == RuleAction::Drop {
            apply_offload(&off, now_sec, allow_map, block_map);
            offloaded = true;
        } else {
            deferred_allow = Some(off);
        }
    }
    let (forward, label) = match (outcome.verdict, offloaded || deferred_allow.is_some()) {
        (PacketVerdict::Forward, true) => (true, "allow_offload"),
        (PacketVerdict::Forward, false) => (true, "forward"),
        (PacketVerdict::Drop, true) => (false, "drop_block_offload"),
        (PacketVerdict::Drop, false) => (false, "drop"),
        (PacketVerdict::Hold, _) => (false, "hold"),
    };
    (forward, label, deferred_allow)
}

fn handle_lifecycle_ctrl(
    pkt: &ParsedIp<'_>,
    was_offloaded_before: bool,
    tracker: &mut LifecycleTracker,
    pipeline: &mut InspectionPipeline,
    allow_map: &mut HashMap<MapData, PodKey, PodAllow>,
    now_sec: u32,
    trace_packets: bool,
) {
    if !was_offloaded_before {
        return;
    }
    if pkt.ip_proto != IP_PROTO_TCP || !pkt.csum_valid || pkt.tunnel.depth > 0 {
        return;
    }
    if (pkt.tcp_flags & (TCP_SYN | TCP_FIN | TCP_RST)) == 0 {
        return;
    }
    let key = PodKey(pkt.flow_key);
    let Ok(mut entry) = allow_map.get(&key, 0) else {
        return;
    };
    match tracker.on_tcp_ctrl(pkt.flow_key, pkt.is_forward, pkt.tcp_flags, now_sec) {
        LifecycleAction::None => {}
        LifecycleAction::MarkClosing { ttl_sec, .. } => {
            entry.0.state = FLOW_STATE_CLOSING;
            entry.0.last_seen_sec = now_sec;
            entry.0.timeout_sec = ttl_sec;
            let _ = allow_map.insert(&key, &entry, 0);
            if trace_packets {
                println!("LIFECYCLE action=closing ttl={ttl_sec}");
                let _ = std::io::stdout().flush();
            }
        }
        LifecycleAction::ResetToProbing { flow_key } => {
            let _ = allow_map.remove(&key);
            let _ = pipeline.reset_flow(&flow_key);
            if trace_packets {
                println!("LIFECYCLE action=reset_to_probing");
                let _ = std::io::stdout().flush();
            }
        }
    }
}

pub(crate) fn emit_verdict_if_enabled(
    outcome: &PacketOutcome,
    last_decision: Option<&FlowDecision>,
    allow_pending: bool,
    #[cfg(feature = "rpc")] telemetry_ring: Option<&DualTelemetryRing>,
) {
    #[cfg(feature = "rpc")]
    if let Some(ring) = telemetry_ring {
        if let Some(off) = outcome.offload
            && off.action == RuleAction::Drop
        {
            live_control::emit_decision_verdict(ring, &off.decision);
        } else if let Some(decision) = last_decision
            && (decision.action == RuleAction::Drop
                || decision.mode == RuleMode::Shadow
                || decision.evasion_signals != 0
                || (!allow_pending && outcome.offload.is_none()))
        {
            live_control::emit_decision_verdict(ring, decision);
        }
    }
    #[cfg(not(feature = "rpc"))]
    let _ = (outcome, last_decision, allow_pending);
}

pub(crate) fn emit_allow_verdict_if_enabled(
    off: &FlowOffload,
    #[cfg(feature = "rpc")] telemetry_ring: Option<&DualTelemetryRing>,
) {
    #[cfg(feature = "rpc")]
    if let Some(ring) = telemetry_ring {
        live_control::emit_offload_verdict(ring, off);
    }
    #[cfg(not(feature = "rpc"))]
    let _ = off;
}

fn update_heartbeat(
    ws_map: &mut Array<MapData, PodWorkerState>,
    worker_id: u32,
    overloaded: bool,
    counters: &WorkerCounters,
) -> Result<(), String> {
    let hb = clock_monotonic_ns().map_err(|e| format!("clock_monotonic_ns: {e}"))?;
    ws_map
        .set(
            worker_id,
            &PodWorkerState(WorkerState {
                heartbeat_ns: hb,
                overloaded: u32::from(overloaded),
                reserved: 0,
            }),
            0,
        )
        .map_err(|e| format!("update WORKER_STATE_MAP[{worker_id}]: {e}"))?;
    counters.last_heartbeat_ns.store(hb, Ordering::Relaxed);
    counters.overloaded.store(overloaded, Ordering::Relaxed);
    Ok(())
}

trait RstEmitter {
    fn emit_rst_pair(&mut self, meta: &RstFlowMeta) -> usize;
}

struct DirectSocketRstEmitter<'a> {
    sock_a: &'a mut AfXdpSocket,
    sock_b: &'a mut AfXdpSocket,
    pool: &'a mut FramePool,
}

impl RstEmitter for DirectSocketRstEmitter<'_> {
    fn emit_rst_pair(&mut self, meta: &RstFlowMeta) -> usize {
        emit_rst_pair_direct(meta, self.sock_a, self.sock_b, self.pool)
    }
}

struct ChannelRstEmitter<'a> {
    tx_inject_tx: &'a mpsc::SyncSender<TxInjectJob>,
}

impl RstEmitter for ChannelRstEmitter<'_> {
    fn emit_rst_pair(&mut self, meta: &RstFlowMeta) -> usize {
        let (to_b, len_b, to_a, len_a) = build_tcp_rst_pair(meta);
        let mut sent = 0usize;
        if self
            .tx_inject_tx
            .try_send(TxInjectJob {
                to_b: true,
                frames: vec![to_b[..len_b].to_vec()],
            })
            .is_ok()
        {
            sent += 1;
        }
        if self
            .tx_inject_tx
            .try_send(TxInjectJob {
                to_b: false,
                frames: vec![to_a[..len_a].to_vec()],
            })
            .is_ok()
        {
            sent += 1;
        }
        sent
    }
}

struct InspectedFrame {
    outcome: PacketOutcome,
    should_forward: bool,
    label: &'static str,
    deferred_allow: Option<FlowOffload>,
    rst_meta: Option<RstFlowMeta>,
}

struct WorkerCore {
    worker_id: u32,
    deploy_mode: u32,
    send_rst: bool,
    trace_packets: bool,
    egress_l3_mtu: usize,
    flow_capacity: usize,
    ws_map: Array<MapData, PodWorkerState>,
    allow_map: HashMap<MapData, PodKey, PodAllow>,
    block_map: HashMap<MapData, PodKey, PodBlock>,
    pipeline: InspectionPipeline,
    frag_bridge: FragBridge,
    lifecycle: LifecycleTracker,
    rst_cache: RstMetaCache,
    report: PipelineReport,
    last_hb: Instant,
    last_reap: Instant,
    rx_total: u64,
    tx_total: u64,
    drop_total: u64,
    #[cfg(feature = "rpc")]
    telemetry_ring: Option<Arc<DualTelemetryRing>>,
}

impl WorkerCore {
    fn init(
        common: &CommonWorkerConfig,
        maps_dir: &Path,
        deploy_mode: u32,
        egress_l3_mtu: usize,
        pin_err_prefix: &str,
        counters: &WorkerCounters,
    ) -> Result<Self, String> {
        let (pipeline, flow_capacity) = init_worker_pipeline(common, pin_err_prefix)?;
        let mut ws_map: Array<MapData, PodWorkerState> =
            open_pinned_array(&maps_dir.join("WORKER_STATE_MAP"))?;
        let allow_map: HashMap<MapData, PodKey, PodAllow> =
            open_pinned_hash_map(&maps_dir.join("ALLOW_FLOW_MAP"))?;
        let block_map: HashMap<MapData, PodKey, PodBlock> =
            open_pinned_hash_map(&maps_dir.join("BLOCK_FLOW_MAP"))?;
        update_heartbeat(&mut ws_map, common.worker_id, false, counters)?;
        let now = Instant::now();
        Ok(Self {
            worker_id: common.worker_id,
            deploy_mode,
            send_rst: common.send_rst,
            trace_packets: parse_trace_packets_flag(
                std::env::var_os("THUNDERWALL_TRACE_PKT").as_deref(),
            ),
            egress_l3_mtu,
            flow_capacity,
            ws_map,
            allow_map,
            block_map,
            pipeline,
            frag_bridge: FragBridge::new(),
            lifecycle: LifecycleTracker::new(LIFECYCLE_CAPACITY),
            rst_cache: RstMetaCache::new(RST_CACHE_CAPACITY),
            report: PipelineReport::default(),
            last_hb: now,
            last_reap: now,
            rx_total: 0,
            tx_total: 0,
            drop_total: 0,
            #[cfg(feature = "rpc")]
            telemetry_ring: common.telemetry_ring.clone(),
        })
    }

    fn maybe_heartbeat(
        &mut self,
        overloaded: bool,
        force: bool,
        counters: &WorkerCounters,
    ) -> Result<(), String> {
        if force || self.last_hb.elapsed() >= HEARTBEAT_INTERVAL {
            update_heartbeat(&mut self.ws_map, self.worker_id, overloaded, counters)?;
            self.last_hb = Instant::now();
        }
        Ok(())
    }

    fn drain_control<E: RstEmitter>(
        &mut self,
        ctrl_rx: &mpsc::Receiver<WorkerControlMsg>,
        counters: &WorkerCounters,
        emitter: &mut E,
    ) {
        let rst_cache = &self.rst_cache;
        drain_worker_control(&mut self.pipeline, ctrl_rx, |target| {
            let matches = rst_cache.matching_target(&target, MAX_OVERRIDE_RST_MATCHES);
            let mut sent = 0usize;
            for meta in &matches {
                sent += emitter.emit_rst_pair(meta);
            }
            if sent > 0 {
                counters.rst_sent.fetch_add(sent as u64, Ordering::Relaxed);
                println!("RST_INJECT sent={sent} reason=override");
                let _ = std::io::stdout().flush();
            }
            sent
        });
    }

    fn maybe_reap_flows(&mut self, now_sec: u32) {
        reap_worker_pipeline(&mut self.pipeline, &mut self.last_reap, now_sec);
    }

    fn reap_expired_frags(&mut self, tick_ns: u64) {
        let reaped = self.frag_bridge.reap_expired(tick_ns / 1_000_000);
        if self.trace_packets && reaped > 0 {
            println!("L1_FRAG status=drop reason=timeout reaped={reaped}");
            let _ = std::io::stdout().flush();
        }
    }

    fn inspect_frame_common(
        &mut self,
        raw_frame: Option<&[u8]>,
        reasm_len: usize,
        now_sec: u32,
        observe_rst_dir: Option<bool>,
    ) -> InspectedFrame {
        let frame = raw_frame.unwrap_or_else(|| &self.frag_bridge.out_frame()[..reasm_len]);
        // Keep report.decisions bounded in long-running workers; verdict emission reads outcome.decision.
        self.report.decisions.clear();
        let pkt = match parse_frame(frame) {
            Ok(ParsedFrame::Ip(pkt)) => pkt,
            Ok(ParsedFrame::Arp(_)) => {
                self.report.total_packets += 1;
                self.report.arp_frames += 1;
                return InspectedFrame {
                    outcome: PacketOutcome {
                        verdict: PacketVerdict::Forward,
                        offload: None,
                        decision: None,
                    },
                    should_forward: true,
                    label: "pass",
                    deferred_allow: None,
                    rst_meta: None,
                };
            }
            Err(_) => {
                self.report.total_packets += 1;
                self.report.dropped_malformed += 1;
                return InspectedFrame {
                    outcome: PacketOutcome {
                        verdict: PacketVerdict::Drop,
                        offload: None,
                        decision: None,
                    },
                    should_forward: false,
                    label: "drop",
                    deferred_allow: None,
                    rst_meta: None,
                };
            }
        };
        let rst_meta = frame.first_chunk::<12>().and_then(|eth_addrs| {
            observe_rst_parsed_if_enabled(
                self.send_rst,
                &mut self.rst_cache,
                eth_addrs,
                &pkt,
                observe_rst_dir,
            )
        });
        let outcome = self.pipeline.inspect_parsed(pkt, now_sec, &mut self.report);
        let (should_forward, label, deferred_allow) =
            resolve_outcome(&outcome, now_sec, &mut self.allow_map, &mut self.block_map);
        let decision = outcome.decision.as_ref();
        let allow_pending =
            decision.is_some_and(|d| self.pipeline.is_flow_allow_pending(&d.flow_key));
        emit_verdict_if_enabled(
            &outcome,
            decision,
            allow_pending,
            #[cfg(feature = "rpc")]
            self.telemetry_ring.as_deref(),
        );
        let already_allowed = matches!(
            outcome,
            PacketOutcome {
                verdict: PacketVerdict::Forward,
                offload: None,
                ..
            }
        );
        handle_lifecycle_ctrl(
            &pkt,
            already_allowed,
            &mut self.lifecycle,
            &mut self.pipeline,
            &mut self.allow_map,
            now_sec,
            self.trace_packets,
        );
        InspectedFrame {
            outcome,
            should_forward,
            label,
            deferred_allow,
            rst_meta,
        }
    }

    fn inspect_and_classify(
        &mut self,
        frame: &[u8],
        now_sec: u32,
        observe_rst_dir: Option<bool>,
    ) -> InspectedFrame {
        self.inspect_frame_common(Some(frame), 0, now_sec, observe_rst_dir)
    }

    fn inspect_reassembled(
        &mut self,
        len: usize,
        now_sec: u32,
        observe_rst_dir: Option<bool>,
    ) -> InspectedFrame {
        self.inspect_frame_common(None, len, now_sec, observe_rst_dir)
    }

    fn commit_deferred_allow(&mut self, off: &FlowOffload, now_sec: u32) {
        apply_offload(off, now_sec, &mut self.allow_map, &mut self.block_map);
        emit_allow_verdict_if_enabled(
            off,
            #[cfg(feature = "rpc")]
            self.telemetry_ring.as_deref(),
        );
    }

    fn maybe_emit_policy_rst<E: RstEmitter>(
        &self,
        outcome: &PacketOutcome,
        rst_meta: Option<RstFlowMeta>,
        emitter: &mut E,
        counters: &WorkerCounters,
    ) {
        if self.send_rst
            && outcome.verdict == PacketVerdict::Drop
            && let Some(meta) = rst_meta
        {
            let sent = emitter.emit_rst_pair(&meta);
            if sent > 0 {
                counters.rst_sent.fetch_add(sent as u64, Ordering::Relaxed);
                if self.trace_packets {
                    println!("RST_INJECT sent={sent} reason=policy");
                }
            }
        }
    }

    fn publish_counters(&self, counters: &WorkerCounters) {
        counters.rx_packets.store(self.rx_total, Ordering::Relaxed);
        counters.tx_packets.store(self.tx_total, Ordering::Relaxed);
        counters
            .drop_packets
            .store(self.drop_total, Ordering::Relaxed);
        counters
            .active_flows
            .store(self.pipeline.active_flows() as u64, Ordering::Relaxed);
        counters.stage2_flows.store(
            self.pipeline.active_stage2_slots() as u64,
            Ordering::Relaxed,
        );
    }
}

struct BurstTxState {
    tx_enqueued: bool,
    deferred_allows: [Option<FlowOffload>; BURST],
    deferred_len: usize,
}

impl BurstTxState {
    const fn new() -> Self {
        Self {
            tx_enqueued: false,
            deferred_allows: [None; BURST],
            deferred_len: 0,
        }
    }

    fn record_allow(&mut self, off: FlowOffload) -> Option<FlowOffload> {
        if self.deferred_len < BURST {
            self.deferred_allows[self.deferred_len] = Some(off);
            self.deferred_len += 1;
            None
        } else {
            Some(off)
        }
    }
}

fn forward_reassembled_l1(
    core: &mut WorkerCore,
    len: usize,
    dir: &str,
    now_sec: u32,
    sock_tx: &mut AfXdpSocket,
    pool: &mut FramePool,
    burst: &mut BurstTxState,
) {
    let ipv6_frag_id = core.frag_bridge.last_ipv6_frag_id();
    let inspected = core.inspect_reassembled(len, now_sec, None);
    if inspected.should_forward && core.deploy_mode == 0 {
        let mut alloc_addrs = [0u64; MAX_EGRESS_FRAGS];
        let mut tx_descs = [XdpDesc::default(); MAX_EGRESS_FRAGS];
        let mut frag_count = 0usize;
        let mut write_failed = false;
        let reasm_frame = &core.frag_bridge.out_frame()[..len];
        let frag_res =
            fragment_egress_frame(reasm_frame, core.egress_l3_mtu, ipv6_frag_id, |frag| {
                if write_failed || frag_count >= MAX_EGRESS_FRAGS {
                    write_failed = true;
                    return;
                }
                if frag.len() > sock_tx.umem().max_frame_len() {
                    write_failed = true;
                    return;
                }
                let Some(base_addr) = pool.alloc() else {
                    write_failed = true;
                    return;
                };
                // SAFETY: freshly allocated exclusive chunk from this worker's pool.
                let Some(tx_desc) = (unsafe { sock_tx.umem().write_chunk(base_addr, frag) }) else {
                    let _ = pool.release_cq_addr(base_addr);
                    write_failed = true;
                    return;
                };
                alloc_addrs[frag_count] = base_addr;
                tx_descs[frag_count] = tx_desc;
                frag_count += 1;
            });
        if frag_res.is_ok()
            && !write_failed
            && frag_count > 0
            && sock_tx.tx_enqueue_batch(&tx_descs[..frag_count])
        {
            core.tx_total += frag_count as u64;
            burst.tx_enqueued = true;
            if let Some(off) = inspected.deferred_allow
                && let Some(overflow) = burst.record_allow(off)
            {
                core.commit_deferred_allow(&overflow, now_sec);
            }
            if core.trace_packets {
                let label = inspected.label;
                println!(
                    "L1_FRAG status=reassembled_forward len={len} frags={frag_count} dir={dir} verdict={label}"
                );
            }
            return;
        }
        for &addr in &alloc_addrs[..frag_count] {
            let _ = pool.release_cq_addr(addr);
        }
    }
    core.drop_total += 1;
    if core.trace_packets {
        let label = if inspected.deferred_allow.is_some() {
            "drop"
        } else {
            inspected.label
        };
        println!("L1_FRAG status=reassembled_drop len={len} dir={dir} verdict={label}");
    }
}

fn try_offload_l1_frag(
    core: &mut WorkerCore,
    frag_tx: &mpsc::SyncSender<FragJob>,
    pool: &mut FramePool,
    frame: &[u8],
    dir_is_a: bool,
    desc: XdpDesc,
) -> bool {
    if !is_ip_fragment(frame) {
        return false;
    }
    let job = FragJob {
        ingress_is_a: dir_is_a,
        data: frame.to_vec(),
    };
    if frag_tx.try_send(job).is_err() {
        core.drop_total += 1;
        if core.trace_packets {
            let dir = if dir_is_a { "A->B" } else { "B->A" };
            println!(
                "L1_FRAG status=drop reason=queue_full dir={dir} len={}",
                desc.len
            );
            let _ = std::io::stdout().flush();
        }
    }
    let _ = pool.release_cq_addr(desc.addr);
    true
}

fn process_l1_rx_desc(
    core: &mut WorkerCore,
    params: &mut L1WorkerParams,
    dir_is_a: bool,
    desc: XdpDesc,
    tick_ns: u64,
    counters: &WorkerCounters,
    burst: &mut BurstTxState,
) {
    let now_sec = (tick_ns / 1_000_000_000) as u32;
    let dir = if dir_is_a { "A->B" } else { "B->A" };
    let (sock_rx, sock_tx) = if dir_is_a {
        (&mut params.sock_a, &mut params.sock_b)
    } else {
        (&mut params.sock_b, &mut params.sock_a)
    };
    // SAFETY: `desc` was just dequeued from this worker's RX ring and is exclusively owned here
    // until handed back via `tx_enqueue` or `release_cq_addr` (after the last use of `frame`).
    let Some(frame) = (unsafe { sock_rx.umem().slice(desc.addr, desc.len) }) else {
        core.drop_total += 1;
        let _ = params.pool.release_cq_addr(desc.addr);
        if core.trace_packets {
            println!("L1_PKT dir={dir} len={} verdict=oob", desc.len);
            let _ = std::io::stdout().flush();
        }
        return;
    };

    if let Some(frag_tx) = params.frag_tx.as_ref()
        && try_offload_l1_frag(core, frag_tx, &mut params.pool, frame, dir_is_a, desc)
    {
        return;
    }

    let frag_res = if params.frag_tx.is_some() {
        FragBridgeResult::NotFragment
    } else {
        core.frag_bridge.process_frame(frame, tick_ns)
    };
    match frag_res {
        FragBridgeResult::NotFragment => {
            let inspected = core.inspect_and_classify(frame, now_sec, Some(dir_is_a));
            let mut deferred_dropped = false;
            if inspected.should_forward && core.deploy_mode == 0 && sock_tx.tx_enqueue(desc) {
                core.tx_total += 1;
                burst.tx_enqueued = true;
                if let Some(off) = inspected.deferred_allow
                    && let Some(overflow) = burst.record_allow(off)
                {
                    core.commit_deferred_allow(&overflow, now_sec);
                }
            } else {
                deferred_dropped = inspected.deferred_allow.is_some();
                core.drop_total += 1;
                let _ = params.pool.release_cq_addr(desc.addr);
                let mut emitter = DirectSocketRstEmitter {
                    sock_a: &mut params.sock_a,
                    sock_b: &mut params.sock_b,
                    pool: &mut params.pool,
                };
                core.maybe_emit_policy_rst(
                    &inspected.outcome,
                    inspected.rst_meta,
                    &mut emitter,
                    counters,
                );
            }
            if core.trace_packets {
                let label = if deferred_dropped {
                    "drop"
                } else {
                    inspected.label
                };
                println!("L1_PKT dir={dir} len={} verdict={label}", desc.len);
            }
        }
        FragBridgeResult::Pending => {
            core.drop_total += 1;
            let _ = params.pool.release_cq_addr(desc.addr);
            if core.trace_packets {
                println!("L1_FRAG status=pending dir={dir} len={}", desc.len);
            }
        }
        FragBridgeResult::Dropped(reason) => {
            core.drop_total += 1;
            let _ = params.pool.release_cq_addr(desc.addr);
            if core.trace_packets {
                println!(
                    "L1_FRAG status=drop reason={reason} dir={dir} len={}",
                    desc.len
                );
            }
        }
        FragBridgeResult::Reassembled { len } => {
            let _ = params.pool.release_cq_addr(desc.addr);
            forward_reassembled_l1(core, len, dir, now_sec, sock_tx, &mut params.pool, burst);
        }
    }
    if core.trace_packets {
        let _ = std::io::stdout().flush();
    }
}

fn drain_tx_inject_jobs(core: &mut WorkerCore, params: &mut L1WorkerParams) -> usize {
    let Some(tx_inject_rx) = params.tx_inject_rx.as_ref() else {
        return 0;
    };
    let mut work = 0usize;
    while let Ok(job) = tx_inject_rx.try_recv() {
        work += 1;
        let sock_tx = if job.to_b {
            &mut params.sock_b
        } else {
            &mut params.sock_a
        };
        let sent = inject_raw_batch(sock_tx, &mut params.pool, &job.frames);
        if sent > 0 {
            core.tx_total += sent as u64;
        } else {
            core.drop_total += 1;
        }
    }
    work
}

fn run_l1_worker(
    mut params: L1WorkerParams,
    ctrl_rx: &mpsc::Receiver<WorkerControlMsg>,
    counters: &WorkerCounters,
) -> Result<(), String> {
    let mut core = WorkerCore::init(
        &params.common,
        &params.maps_dir,
        params.deploy_mode,
        params.egress_l3_mtu,
        "pin worker",
        counters,
    )?;
    let mut bp_monitor = BackpressureMonitor::new();
    let mut poller = AdaptivePoller::new(256, 10);
    let mut inflight_a = 0usize;
    let mut inflight_b = 0usize;
    refill_fill_queue(&mut params.sock_a, &mut params.pool, &mut inflight_a);
    refill_fill_queue(&mut params.sock_b, &mut params.pool, &mut inflight_b);
    let mut rx_buf = [XdpDesc::default(); BURST];

    while !params.common.shutdown.load(Ordering::Relaxed) {
        let prev_overloaded = bp_monitor.is_overloaded();
        let now_overloaded = bp_monitor.update(&[
            Occupancy {
                used: params
                    .pool
                    .total_frames()
                    .saturating_sub(params.pool.free_count()),
                capacity: params.pool.total_frames(),
            },
            Occupancy {
                used: core.pipeline.active_flows(),
                capacity: core.flow_capacity,
            },
        ]);
        core.maybe_heartbeat(now_overloaded, now_overloaded != prev_overloaded, counters)?;
        let mut emitter = DirectSocketRstEmitter {
            sock_a: &mut params.sock_a,
            sock_b: &mut params.sock_b,
            pool: &mut params.pool,
        };
        core.drain_control(ctrl_rx, counters, &mut emitter);

        let mut work = drain_tx_cq(&mut params.sock_a, &mut params.pool)
            + drain_tx_cq(&mut params.sock_b, &mut params.pool)
            + drain_tx_inject_jobs(&mut core, &mut params);
        let tick_ns = clock_monotonic_ns().map_err(|e| format!("clock_monotonic_ns: {e}"))?;
        let now_sec = (tick_ns / 1_000_000_000) as u32;
        core.maybe_reap_flows(now_sec);
        if params.frag_tx.is_none() {
            core.reap_expired_frags(tick_ns);
        }

        for dir_is_a in [true, false] {
            let n = if dir_is_a {
                params.sock_a.rx_burst(&mut rx_buf)
            } else {
                params.sock_b.rx_burst(&mut rx_buf)
            };
            if n == 0 {
                continue;
            }
            let inflight = if dir_is_a {
                &mut inflight_a
            } else {
                &mut inflight_b
            };
            *inflight = inflight.saturating_sub(n);
            core.rx_total += n as u64;
            work += n;
            let mut burst = BurstTxState::new();
            for &desc in &rx_buf[..n] {
                process_l1_rx_desc(
                    &mut core,
                    &mut params,
                    dir_is_a,
                    desc,
                    tick_ns,
                    counters,
                    &mut burst,
                );
            }
            flush_burst_tx(&mut core, &mut params, dir_is_a, &burst, now_sec);
        }

        core.publish_counters(counters);
        refill_fill_queue(&mut params.sock_a, &mut params.pool, &mut inflight_a);
        refill_fill_queue(&mut params.sock_b, &mut params.pool, &mut inflight_b);
        maybe_sleep_l1_worker(&mut params, &mut poller, work)?;
    }
    Ok(())
}

fn maybe_sleep_l1_worker(
    params: &mut L1WorkerParams,
    poller: &mut AdaptivePoller,
    work: usize,
) -> Result<(), String> {
    let tx_full = params.sock_a.tx_is_full() || params.sock_b.tx_is_full();
    if let PollAction::Sleep { events, timeout_ms } = poller.on_iteration(work, tx_full) {
        let ev = if events == 0 { POLLIN_BIT } else { events };
        let _ = poll_fds(
            &[(params.sock_a.raw_fd(), ev), (params.sock_b.raw_fd(), ev)],
            timeout_ms,
        )
        .map_err(|e| format!("poll worker {}: {e}", params.common.worker_id))?;
    }
    Ok(())
}

fn flush_burst_tx(
    core: &mut WorkerCore,
    params: &mut L1WorkerParams,
    dir_is_a: bool,
    burst: &BurstTxState,
    now_sec: u32,
) {
    if burst.tx_enqueued {
        if dir_is_a {
            params.sock_b.wakeup_tx_if_needed();
        } else {
            params.sock_a.wakeup_tx_if_needed();
        }
    }
    for off in burst.deferred_allows[..burst.deferred_len].iter().flatten() {
        core.commit_deferred_allow(off, now_sec);
    }
}

fn process_frag_job(
    core: &mut WorkerCore,
    job: &FragJob,
    tx_inject_tx: &mpsc::SyncSender<TxInjectJob>,
    tick_ns: u64,
    now_sec: u32,
    counters: &WorkerCounters,
) {
    core.rx_total += 1;
    let dir = if job.ingress_is_a { "A->B" } else { "B->A" };
    match core.frag_bridge.process_frame(&job.data, tick_ns) {
        FragBridgeResult::Pending => {
            core.drop_total += 1;
            if core.trace_packets {
                println!("L1_FRAG status=pending dir={dir} len={}", job.data.len());
            }
        }
        FragBridgeResult::Dropped(reason) => {
            core.drop_total += 1;
            if core.trace_packets {
                println!(
                    "L1_FRAG status=drop reason={reason} dir={dir} len={}",
                    job.data.len()
                );
            }
        }
        FragBridgeResult::NotFragment => {
            core.drop_total += 1;
        }
        FragBridgeResult::Reassembled { len } => {
            let ipv6_frag_id = core.frag_bridge.last_ipv6_frag_id();
            let inspected = core.inspect_reassembled(len, now_sec, Some(job.ingress_is_a));
            let mut forwarded = false;
            if inspected.should_forward && core.deploy_mode == 0 {
                let mut frames = Vec::new();
                let reasm_frame = &core.frag_bridge.out_frame()[..len];
                let ok =
                    fragment_egress_frame(reasm_frame, core.egress_l3_mtu, ipv6_frag_id, |frag| {
                        frames.push(frag.to_vec());
                    });
                if let Ok(frags) = ok
                    && frags > 0
                    && tx_inject_tx
                        .try_send(TxInjectJob {
                            to_b: job.ingress_is_a,
                            frames,
                        })
                        .is_ok()
                {
                    core.tx_total += frags as u64;
                    if let Some(off) = &inspected.deferred_allow {
                        core.commit_deferred_allow(off, now_sec);
                    }
                    if core.trace_packets {
                        let label = inspected.label;
                        println!(
                            "L1_FRAG status=reassembled_forward len={len} frags={frags} dir={dir} verdict={label}"
                        );
                    }
                    forwarded = true;
                }
            }
            if !forwarded {
                core.drop_total += 1;
                if !inspected.should_forward || core.deploy_mode != 0 {
                    let mut emitter = ChannelRstEmitter { tx_inject_tx };
                    core.maybe_emit_policy_rst(
                        &inspected.outcome,
                        inspected.rst_meta,
                        &mut emitter,
                        counters,
                    );
                }
                if core.trace_packets {
                    let label = if inspected.deferred_allow.is_some() {
                        "drop"
                    } else {
                        inspected.label
                    };
                    println!("L1_FRAG status=reassembled_drop len={len} dir={dir} verdict={label}");
                }
            }
        }
    }
    if core.trace_packets {
        let _ = std::io::stdout().flush();
    }
    core.publish_counters(counters);
}

fn parse_trace_packets_flag(val: Option<&std::ffi::OsStr>) -> bool {
    val.is_some_and(|v| v == "1")
}

fn observe_rst_parsed_if_enabled(
    send_rst: bool,
    rst_cache: &mut RstMetaCache,
    eth_addrs: &[u8; 12],
    pkt: &ParsedIp<'_>,
    observe_rst_dir: Option<bool>,
) -> Option<RstFlowMeta> {
    if !(send_rst || cfg!(feature = "rpc")) {
        return None;
    }
    observe_rst_dir.and_then(|is_a| {
        rst_cache
            .observe_parsed(eth_addrs, pkt, is_a)
            .and_then(|k| rst_cache.get(&k))
    })
}

#[cfg(test)]
fn observe_rst_if_enabled(
    send_rst: bool,
    rst_cache: &mut RstMetaCache,
    frame: &[u8],
    observe_rst_dir: Option<bool>,
) -> Option<RstFlowMeta> {
    if !(send_rst || cfg!(feature = "rpc")) {
        return None;
    }
    observe_rst_dir.and_then(|is_a| {
        rst_cache
            .observe_frame(frame, is_a)
            .and_then(|k| rst_cache.get(&k))
    })
}

fn run_frag_worker(
    params: &FragWorkerParams,
    ctrl_rx: &mpsc::Receiver<WorkerControlMsg>,
    counters: &WorkerCounters,
) -> Result<(), String> {
    let mut core = WorkerCore::init(
        &params.common,
        &params.maps_dir,
        params.deploy_mode,
        params.egress_l3_mtu,
        "pin frag worker",
        counters,
    )?;
    println!(
        "FRAG_WORKER worker={} status=ready",
        params.common.worker_id
    );
    let _ = std::io::stdout().flush();

    while !params.common.shutdown.load(Ordering::Relaxed) {
        core.maybe_heartbeat(false, false, counters)?;
        let mut emitter = ChannelRstEmitter {
            tx_inject_tx: &params.tx_inject_tx,
        };
        core.drain_control(ctrl_rx, counters, &mut emitter);
        let tick_ns = clock_monotonic_ns().map_err(|e| format!("clock_monotonic_ns: {e}"))?;
        let now_sec = (tick_ns / 1_000_000_000) as u32;
        core.maybe_reap_flows(now_sec);
        core.reap_expired_frags(tick_ns);

        match params.frag_rx.recv_timeout(FRAG_WORKER_IDLE_SLEEP) {
            Ok(job) => {
                process_frag_job(
                    &mut core,
                    &job,
                    &params.tx_inject_tx,
                    tick_ns,
                    now_sec,
                    counters,
                );
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    use thunderwall_common::checksum::{ipv4_pseudo_sum, ones_complement_checksum};

    fn build_valid_tcp_v4_frame() -> Vec<u8> {
        let src_ip = [10, 0, 0, 1];
        let dst_ip = [10, 0, 0, 2];
        let mut frame = Vec::with_capacity(54);
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x01, 0x02]);
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x01, 0x01]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());

        let mut tcp = [0u8; 20];
        tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&2u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x10;
        let pseudo = ipv4_pseudo_sum(src_ip, dst_ip, IP_PROTO_TCP, tcp.len() as u32);
        let tcp_csum = ones_complement_checksum(pseudo, &tcp);
        tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = IP_PROTO_TCP;
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);
        let ip_csum = ones_complement_checksum(0, &ip);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&tcp);
        frame
    }

    #[test]
    fn parse_trace_packets_flag_matches_only_one() {
        assert!(!parse_trace_packets_flag(None));
        assert!(!parse_trace_packets_flag(Some(OsStr::new(""))));
        assert!(!parse_trace_packets_flag(Some(OsStr::new("0"))));
        assert!(!parse_trace_packets_flag(Some(OsStr::new("true"))));
        assert!(!parse_trace_packets_flag(Some(OsStr::new("1 "))));
        assert!(parse_trace_packets_flag(Some(OsStr::new("1"))));
    }

    #[test]
    fn observe_rst_gated_by_send_rst_or_rpc_feature() {
        let frame = build_valid_tcp_v4_frame();
        let mut cache_disabled = RstMetaCache::new(16);
        let disabled = observe_rst_if_enabled(false, &mut cache_disabled, &frame, Some(true));
        assert_eq!(disabled.is_some(), cfg!(feature = "rpc"));

        let mut cache_enabled = RstMetaCache::new(16);
        let enabled = observe_rst_if_enabled(true, &mut cache_enabled, &frame, Some(true));
        assert!(enabled.is_some());
    }
}
