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
use thunderwall_io::parse::{IP_PROTO_TCP, ParsedFrame, parse_frame};
use thunderwall_io::poller::{AdaptivePoller, POLLIN_BIT, PollAction};
use thunderwall_io::umem::FramePool;
#[cfg(feature = "rpc")]
use thunderwall_policy::RuleMode;
use thunderwall_policy::{LiveDataSetStore, PolicySnapshot, RuleAction};

use crate::control_bridge::{OverrideTargetSpec, PodAllow, PodBlock, PodKey};
use crate::frag_bridge::{
    DEFAULT_EGRESS_L3_MTU, FragBridge, FragBridgeResult, MAX_EGRESS_FRAGS, fragment_egress_frame,
    is_ip_fragment,
};
use crate::lifecycle::{LifecycleAction, LifecycleTracker, TCP_FIN, TCP_RST, TCP_SYN};
#[cfg(feature = "rpc")]
use crate::live_control;
use crate::rst_inject::{RstFlowMeta, RstMetaCache, build_tcp_rst_pair};

const FILL_TARGET: usize = 128;
const BURST: usize = 32;
const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(25);
const FLOW_IDLE_TIMEOUT_SEC: u32 = 300;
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

/// Broadcasts a compiled policy snapshot to all workers and waits up to `timeout` per worker.
pub fn broadcast_policy(
    workers: &[WorkerHandle],
    snapshot: &Arc<PolicySnapshot>,
    timeout: Duration,
) {
    for w in workers {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if w.ctrl_tx
            .send(WorkerControlMsg::SwapPolicy {
                snapshot: Arc::clone(snapshot),
                ack: ack_tx,
            })
            .is_ok()
        {
            let _ = ack_rx.recv_timeout(timeout);
        }
    }
}

/// Broadcasts a live `DOMAIN`/`JA4` dataset snapshot to all workers.
#[cfg_attr(not(feature = "rpc"), allow(dead_code))]
pub fn broadcast_datasets(
    workers: &[WorkerHandle],
    datasets: &Arc<LiveDataSetStore>,
    timeout: Duration,
) {
    for w in workers {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if w.ctrl_tx
            .send(WorkerControlMsg::SwapDataSets {
                datasets: Arc::clone(datasets),
                ack: ack_tx,
            })
            .is_ok()
        {
            let _ = ack_rx.recv_timeout(timeout);
        }
    }
}

/// Broadcasts an active TCP `RST|ACK` teardown command to all workers, returning total sent.
#[cfg_attr(not(feature = "rpc"), allow(dead_code))]
pub fn broadcast_inject_rst(
    workers: &[WorkerHandle],
    target: OverrideTargetSpec,
    timeout: Duration,
) -> usize {
    let mut total = 0usize;
    for w in workers {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if w.ctrl_tx
            .send(WorkerControlMsg::InjectRst {
                target,
                ack: ack_tx,
            })
            .is_ok()
            && let Ok(n) = ack_rx.recv_timeout(timeout)
        {
            total = total.saturating_add(n);
        }
    }
    total
}

/// Parameters for spawning one thread-per-core L1 `AF_XDP` worker.
pub struct L1WorkerParams {
    pub worker_id: u32,
    pub cpu_id: Option<usize>,
    pub maps_dir: PathBuf,
    pub deploy_mode: u32,
    pub send_rst: bool,
    pub eager_tls_fingerprints: bool,
    pub initial_policy: Arc<PolicySnapshot>,
    pub initial_datasets: Arc<LiveDataSetStore>,
    pub sock_a: AfXdpSocket,
    pub sock_b: AfXdpSocket,
    pub pool: FramePool,
    pub shutdown: Arc<AtomicBool>,
    pub frag_tx: Option<mpsc::SyncSender<FragJob>>,
    pub tx_inject_rx: Option<mpsc::Receiver<TxInjectJob>>,
    #[cfg(feature = "rpc")]
    pub telemetry_ring: Option<Arc<DualTelemetryRing>>,
    #[cfg(feature = "wasm-aot")]
    pub wasm_plugins: Option<Arc<crate::wasm_bridge::WasmPluginBundle>>,
}

impl std::fmt::Debug for L1WorkerParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L1WorkerParams")
            .field("worker_id", &self.worker_id)
            .field("cpu_id", &self.cpu_id)
            .field("maps_dir", &self.maps_dir)
            .field("deploy_mode", &self.deploy_mode)
            .field("send_rst", &self.send_rst)
            .field("eager_tls_fingerprints", &self.eager_tls_fingerprints)
            .finish_non_exhaustive()
    }
}

/// Parameters for spawning the dedicated cross-queue fragment-reassembly worker.
pub struct FragWorkerParams {
    pub worker_id: u32,
    pub cpu_id: Option<usize>,
    pub maps_dir: PathBuf,
    pub deploy_mode: u32,
    pub send_rst: bool,
    pub eager_tls_fingerprints: bool,
    pub initial_policy: Arc<PolicySnapshot>,
    pub initial_datasets: Arc<LiveDataSetStore>,
    pub shutdown: Arc<AtomicBool>,
    pub frag_rx: mpsc::Receiver<FragJob>,
    pub tx_inject_tx: mpsc::SyncSender<TxInjectJob>,
    #[cfg(feature = "rpc")]
    pub telemetry_ring: Option<Arc<DualTelemetryRing>>,
    #[cfg(feature = "wasm-aot")]
    pub wasm_plugins: Option<Arc<crate::wasm_bridge::WasmPluginBundle>>,
}

impl std::fmt::Debug for FragWorkerParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FragWorkerParams")
            .field("worker_id", &self.worker_id)
            .field("cpu_id", &self.cpu_id)
            .field("maps_dir", &self.maps_dir)
            .field("deploy_mode", &self.deploy_mode)
            .field("send_rst", &self.send_rst)
            .field("eager_tls_fingerprints", &self.eager_tls_fingerprints)
            .finish_non_exhaustive()
    }
}

/// Spawns one lock-free L1 `AF_XDP` worker thread owning its sockets, UMEM pool, and pipeline.
///
/// # Errors
/// Returns an error if the OS refuses to spawn the worker thread.
pub fn spawn_l1_worker(params: L1WorkerParams) -> Result<WorkerHandle, String> {
    let worker_id = params.worker_id;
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
    let worker_id = params.worker_id;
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
    outcome: Option<PacketOutcome>,
    now_sec: u32,
    allow_map: &mut HashMap<MapData, PodKey, PodAllow>,
    block_map: &mut HashMap<MapData, PodKey, PodBlock>,
) -> (bool, &'static str, Option<FlowOffload>) {
    let Some(outcome) = outcome else {
        return (false, "oob", None);
    };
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
    frame: &[u8],
    was_offloaded_before: bool,
    tracker: &mut LifecycleTracker,
    pipeline: &mut InspectionPipeline,
    allow_map: &mut HashMap<MapData, PodKey, PodAllow>,
    now_sec: u32,
) {
    if !was_offloaded_before {
        return;
    }
    let Ok(ParsedFrame::Ip(pkt)) = parse_frame(frame) else {
        return;
    };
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
            println!("LIFECYCLE action=closing ttl={ttl_sec}");
            let _ = std::io::stdout().flush();
        }
        LifecycleAction::ResetToProbing { flow_key } => {
            let _ = allow_map.remove(&key);
            let _ = pipeline.reset_flow(&flow_key);
            println!("LIFECYCLE action=reset_to_probing");
            let _ = std::io::stdout().flush();
        }
    }
}

fn emit_verdict_if_enabled(
    outcome: Option<PacketOutcome>,
    last_decision: Option<&FlowDecision>,
    allow_pending: bool,
    #[cfg(feature = "rpc")] telemetry_ring: Option<&DualTelemetryRing>,
) {
    #[cfg(feature = "rpc")]
    if let Some(ring) = telemetry_ring {
        if let Some(PacketOutcome {
            offload: Some(off), ..
        }) = outcome
            && off.action == RuleAction::Drop
        {
            live_control::emit_decision_verdict(ring, &off.decision);
        } else if let Some(decision) = last_decision
            && (decision.action == RuleAction::Drop
                || decision.mode == RuleMode::Shadow
                || decision.evasion_signals != 0
                || (!allow_pending && outcome.is_none_or(|o| o.offload.is_none())))
        {
            live_control::emit_decision_verdict(ring, decision);
        }
    }
    #[cfg(not(feature = "rpc"))]
    let _ = (outcome, last_decision, allow_pending);
}

fn emit_allow_verdict_if_enabled(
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

#[expect(clippy::too_many_lines)]
fn run_l1_worker(
    mut params: L1WorkerParams,
    ctrl_rx: &mpsc::Receiver<WorkerControlMsg>,
    counters: &WorkerCounters,
) -> Result<(), String> {
    if let Some(cpu_id) = params.cpu_id {
        pin_current_thread(cpu_id).map_err(|e| format!("pin worker {}: {e}", params.worker_id))?;
        println!("CPU_PIN worker={} cpu={cpu_id}", params.worker_id);
        let _ = std::io::stdout().flush();
    }

    let mut ws_map: Array<MapData, PodWorkerState> =
        open_pinned_array(&params.maps_dir.join("WORKER_STATE_MAP"))?;
    let mut allow_map: HashMap<MapData, PodKey, PodAllow> =
        open_pinned_hash_map(&params.maps_dir.join("ALLOW_FLOW_MAP"))?;
    let mut block_map: HashMap<MapData, PodKey, PodBlock> =
        open_pinned_hash_map(&params.maps_dir.join("BLOCK_FLOW_MAP"))?;

    #[cfg(feature = "rpc")]
    let eager_fet = params.telemetry_ring.is_some();
    #[cfg(not(feature = "rpc"))]
    let eager_fet = false;
    let pipe_cfg = pipeline_config(params.eager_tls_fingerprints, eager_fet);
    let mut pipeline = InspectionPipeline::new((*params.initial_policy).clone(), &pipe_cfg);
    pipeline.replace_datasets(Arc::clone(&params.initial_datasets));
    #[cfg(feature = "wasm-aot")]
    if let Some(bundle) = params.wasm_plugins.as_ref() {
        let dispatcher = bundle.instantiate_for_worker(pipe_cfg.flow_capacity)?;
        let count = dispatcher.len();
        pipeline.set_plugin_dispatcher(Some(Box::new(dispatcher)));
        println!("WASM_PLUGINS loaded={count} worker={}", params.worker_id);
        let _ = std::io::stdout().flush();
    }
    let mut frag_bridge = FragBridge::new();
    let mut lifecycle = LifecycleTracker::new(LIFECYCLE_CAPACITY);
    let mut rst_cache = RstMetaCache::new(RST_CACHE_CAPACITY);
    let mut bp_monitor = BackpressureMonitor::new();
    let mut poller = AdaptivePoller::new(256, 10);
    let mut report = PipelineReport::default();

    let mut inflight_a = 0usize;
    let mut inflight_b = 0usize;
    refill_fill_queue(&mut params.sock_a, &mut params.pool, &mut inflight_a);
    refill_fill_queue(&mut params.sock_b, &mut params.pool, &mut inflight_b);
    update_heartbeat(&mut ws_map, params.worker_id, false, counters)?;
    let mut last_hb = Instant::now();
    let mut last_reap = Instant::now();
    let mut rx_buf = [XdpDesc::default(); BURST];

    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    let mut drop_total = 0u64;

    loop {
        if params.shutdown.load(Ordering::Relaxed) {
            break;
        }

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
                used: pipeline.active_flows(),
                capacity: pipe_cfg.flow_capacity,
            },
        ]);
        if now_overloaded != prev_overloaded || last_hb.elapsed() >= HEARTBEAT_INTERVAL {
            update_heartbeat(&mut ws_map, params.worker_id, now_overloaded, counters)?;
            last_hb = Instant::now();
        }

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
                    let matches = rst_cache.matching_target(&target, MAX_OVERRIDE_RST_MATCHES);
                    let mut sent = 0usize;
                    for meta in &matches {
                        sent += emit_rst_pair_direct(
                            meta,
                            &mut params.sock_a,
                            &mut params.sock_b,
                            &mut params.pool,
                        );
                    }
                    if sent > 0 {
                        counters.rst_sent.fetch_add(sent as u64, Ordering::Relaxed);
                        println!("RST_INJECT sent={sent} reason=override");
                        let _ = std::io::stdout().flush();
                    }
                    let _ = ack.send(sent);
                }
            }
        }

        let mut work = 0usize;
        work += drain_tx_cq(&mut params.sock_a, &mut params.pool);
        work += drain_tx_cq(&mut params.sock_b, &mut params.pool);

        if let Some(tx_inject_rx) = params.tx_inject_rx.as_ref() {
            while let Ok(job) = tx_inject_rx.try_recv() {
                work += 1;
                let sock_tx = if job.to_b {
                    &mut params.sock_b
                } else {
                    &mut params.sock_a
                };
                let sent = inject_raw_batch(sock_tx, &mut params.pool, &job.frames);
                if sent > 0 {
                    tx_total += sent as u64;
                } else {
                    drop_total += 1;
                }
            }
        }

        let tick_ns = clock_monotonic_ns().map_err(|e| format!("clock_monotonic_ns: {e}"))?;
        let now_sec = (tick_ns / 1_000_000_000) as u32;
        if last_reap.elapsed() >= FLOW_REAP_INTERVAL {
            let _ =
                pipeline.reap_expired_flows(now_sec, FLOW_IDLE_TIMEOUT_SEC, FLOW_REAP_MAX_STEPS);
            last_reap = Instant::now();
        }
        if params.frag_tx.is_none() {
            let reaped = frag_bridge.reap_expired(tick_ns / 1_000_000);
            if reaped > 0 {
                println!("L1_FRAG status=drop reason=timeout reaped={reaped}");
                let _ = std::io::stdout().flush();
            }
        }

        for dir_is_a in [true, false] {
            let (sock_rx, sock_tx, inflight, dir) = if dir_is_a {
                (
                    &mut params.sock_a,
                    &mut params.sock_b,
                    &mut inflight_a,
                    "A->B",
                )
            } else {
                (
                    &mut params.sock_b,
                    &mut params.sock_a,
                    &mut inflight_b,
                    "B->A",
                )
            };
            let n = sock_rx.rx_burst(&mut rx_buf);
            if n == 0 {
                continue;
            }
            *inflight = inflight.saturating_sub(n);
            rx_total += n as u64;
            work += n;
            for &desc in &rx_buf[..n] {
                report.decisions.clear();
                let Some(frame) = sock_rx.umem().slice(desc.addr, desc.len) else {
                    drop_total += 1;
                    let _ = params.pool.release_cq_addr(desc.addr);
                    println!("L1_PKT dir={dir} len={} verdict=oob", desc.len);
                    let _ = std::io::stdout().flush();
                    continue;
                };

                if let Some(frag_tx) = params.frag_tx.as_ref()
                    && is_ip_fragment(frame)
                {
                    let job = FragJob {
                        ingress_is_a: dir_is_a,
                        data: frame.to_vec(),
                    };
                    if frag_tx.try_send(job).is_err() {
                        drop_total += 1;
                        println!(
                            "L1_FRAG status=drop reason=queue_full dir={dir} len={}",
                            desc.len
                        );
                        let _ = std::io::stdout().flush();
                    }
                    let _ = params.pool.release_cq_addr(desc.addr);
                    continue;
                }

                let mut rst_meta = None;
                let frag_res = if params.frag_tx.is_some() {
                    FragBridgeResult::NotFragment
                } else {
                    frag_bridge.process_frame(frame, tick_ns)
                };
                match frag_res {
                    FragBridgeResult::NotFragment => {
                        if let Some(key) = rst_cache.observe_frame(frame, dir_is_a) {
                            rst_meta = rst_cache.get(&key);
                        }
                        let outcome = Some(pipeline.inspect_frame(frame, now_sec, &mut report));
                        let (should_forward, mut label, deferred_allow) =
                            resolve_outcome(outcome, now_sec, &mut allow_map, &mut block_map);
                        let allow_pending = report
                            .decisions
                            .last()
                            .is_some_and(|d| pipeline.is_flow_allow_pending(&d.flow_key));
                        emit_verdict_if_enabled(
                            outcome,
                            report.decisions.last(),
                            allow_pending,
                            #[cfg(feature = "rpc")]
                            params.telemetry_ring.as_deref(),
                        );
                        let already_allowed = matches!(
                            outcome,
                            Some(PacketOutcome {
                                verdict: PacketVerdict::Forward,
                                offload: None,
                            })
                        );
                        handle_lifecycle_ctrl(
                            frame,
                            already_allowed,
                            &mut lifecycle,
                            &mut pipeline,
                            &mut allow_map,
                            now_sec,
                        );
                        if should_forward && params.deploy_mode == 0 && sock_tx.tx_enqueue(desc) {
                            tx_total += 1;
                            sock_tx.wakeup_tx_if_needed();
                            if let Some(off) = deferred_allow {
                                apply_offload(&off, now_sec, &mut allow_map, &mut block_map);
                                emit_allow_verdict_if_enabled(
                                    &off,
                                    #[cfg(feature = "rpc")]
                                    params.telemetry_ring.as_deref(),
                                );
                            }
                        } else {
                            if deferred_allow.is_some() {
                                label = "drop";
                            }
                            drop_total += 1;
                            let _ = params.pool.release_cq_addr(desc.addr);
                            if params.send_rst
                                && matches!(
                                    outcome,
                                    Some(PacketOutcome {
                                        verdict: PacketVerdict::Drop,
                                        ..
                                    })
                                )
                                && let Some(meta) = rst_meta
                            {
                                let (to_b, len_b, to_a, len_a) = build_tcp_rst_pair(&meta);
                                let mut sent = 0usize;
                                if inject_single_frame(
                                    sock_tx,
                                    &mut params.pool,
                                    if dir_is_a {
                                        &to_b[..len_b]
                                    } else {
                                        &to_a[..len_a]
                                    },
                                ) {
                                    sent += 1;
                                }
                                if inject_single_frame(
                                    sock_rx,
                                    &mut params.pool,
                                    if dir_is_a {
                                        &to_a[..len_a]
                                    } else {
                                        &to_b[..len_b]
                                    },
                                ) {
                                    sent += 1;
                                }
                                if sent > 0 {
                                    counters.rst_sent.fetch_add(sent as u64, Ordering::Relaxed);
                                    println!("RST_INJECT sent={sent} reason=policy");
                                }
                            }
                        }
                        println!("L1_PKT dir={dir} len={} verdict={label}", desc.len);
                    }
                    FragBridgeResult::Pending => {
                        drop_total += 1;
                        let _ = params.pool.release_cq_addr(desc.addr);
                        println!("L1_FRAG status=pending dir={dir} len={}", desc.len);
                    }
                    FragBridgeResult::Dropped(reason) => {
                        drop_total += 1;
                        let _ = params.pool.release_cq_addr(desc.addr);
                        println!(
                            "L1_FRAG status=drop reason={reason} dir={dir} len={}",
                            desc.len
                        );
                    }
                    FragBridgeResult::Reassembled { len } => {
                        let _ = params.pool.release_cq_addr(desc.addr);
                        let ipv6_frag_id = frag_bridge.last_ipv6_frag_id();
                        let reasm_frame = &frag_bridge.out_frame()[..len];
                        let outcome =
                            Some(pipeline.inspect_frame(reasm_frame, now_sec, &mut report));
                        let (should_forward, mut label, deferred_allow) =
                            resolve_outcome(outcome, now_sec, &mut allow_map, &mut block_map);
                        let allow_pending = report
                            .decisions
                            .last()
                            .is_some_and(|d| pipeline.is_flow_allow_pending(&d.flow_key));
                        emit_verdict_if_enabled(
                            outcome,
                            report.decisions.last(),
                            allow_pending,
                            #[cfg(feature = "rpc")]
                            params.telemetry_ring.as_deref(),
                        );
                        let already_allowed = matches!(
                            outcome,
                            Some(PacketOutcome {
                                verdict: PacketVerdict::Forward,
                                offload: None,
                            })
                        );
                        handle_lifecycle_ctrl(
                            reasm_frame,
                            already_allowed,
                            &mut lifecycle,
                            &mut pipeline,
                            &mut allow_map,
                            now_sec,
                        );
                        if should_forward && params.deploy_mode == 0 {
                            let mut alloc_addrs = [0u64; MAX_EGRESS_FRAGS];
                            let mut tx_descs = [XdpDesc::default(); MAX_EGRESS_FRAGS];
                            let mut frag_count = 0usize;
                            let mut write_failed = false;
                            let frag_res = fragment_egress_frame(
                                reasm_frame,
                                DEFAULT_EGRESS_L3_MTU,
                                ipv6_frag_id,
                                |frag| {
                                    if write_failed || frag_count >= MAX_EGRESS_FRAGS {
                                        write_failed = true;
                                        return;
                                    }
                                    if frag.len() > sock_tx.umem().max_frame_len() {
                                        write_failed = true;
                                        return;
                                    }
                                    let Some(base_addr) = params.pool.alloc() else {
                                        write_failed = true;
                                        return;
                                    };
                                    // SAFETY: freshly allocated exclusive chunk from this worker's pool.
                                    let Some(tx_desc) =
                                        (unsafe { sock_tx.umem().write_chunk(base_addr, frag) })
                                    else {
                                        let _ = params.pool.release_cq_addr(base_addr);
                                        write_failed = true;
                                        return;
                                    };
                                    alloc_addrs[frag_count] = base_addr;
                                    tx_descs[frag_count] = tx_desc;
                                    frag_count += 1;
                                },
                            );
                            if frag_res.is_ok()
                                && !write_failed
                                && frag_count > 0
                                && sock_tx.tx_enqueue_batch(&tx_descs[..frag_count])
                            {
                                tx_total += frag_count as u64;
                                sock_tx.wakeup_tx_if_needed();
                                if let Some(off) = &deferred_allow {
                                    apply_offload(off, now_sec, &mut allow_map, &mut block_map);
                                    emit_allow_verdict_if_enabled(
                                        off,
                                        #[cfg(feature = "rpc")]
                                        params.telemetry_ring.as_deref(),
                                    );
                                }
                                println!(
                                    "L1_FRAG status=reassembled_forward len={len} frags={frag_count} dir={dir} verdict={label}"
                                );
                            } else {
                                for &addr in &alloc_addrs[..frag_count] {
                                    let _ = params.pool.release_cq_addr(addr);
                                }
                                drop_total += 1;
                                if deferred_allow.is_some() {
                                    label = "drop";
                                }
                                println!(
                                    "L1_FRAG status=reassembled_drop len={len} dir={dir} verdict={label}"
                                );
                            }
                        } else {
                            drop_total += 1;
                            if deferred_allow.is_some() {
                                label = "drop";
                            }
                            println!(
                                "L1_FRAG status=reassembled_drop len={len} dir={dir} verdict={label}"
                            );
                        }
                    }
                }
                let _ = std::io::stdout().flush();
            }
        }

        counters.rx_packets.store(rx_total, Ordering::Relaxed);
        counters.tx_packets.store(tx_total, Ordering::Relaxed);
        counters.drop_packets.store(drop_total, Ordering::Relaxed);
        counters
            .active_flows
            .store(pipeline.active_flows() as u64, Ordering::Relaxed);

        refill_fill_queue(&mut params.sock_a, &mut params.pool, &mut inflight_a);
        refill_fill_queue(&mut params.sock_b, &mut params.pool, &mut inflight_b);

        let tx_full = params.sock_a.tx_is_full() || params.sock_b.tx_is_full();
        if let PollAction::Sleep { events, timeout_ms } = poller.on_iteration(work, tx_full) {
            let _ = poll_fds(
                &[
                    (
                        params.sock_a.raw_fd(),
                        if events == 0 { POLLIN_BIT } else { events },
                    ),
                    (
                        params.sock_b.raw_fd(),
                        if events == 0 { POLLIN_BIT } else { events },
                    ),
                ],
                timeout_ms,
            )
            .map_err(|e| format!("poll worker {}: {e}", params.worker_id))?;
        }
    }

    Ok(())
}

#[expect(clippy::too_many_lines)]
fn run_frag_worker(
    params: &FragWorkerParams,
    ctrl_rx: &mpsc::Receiver<WorkerControlMsg>,
    counters: &WorkerCounters,
) -> Result<(), String> {
    if let Some(cpu_id) = params.cpu_id {
        pin_current_thread(cpu_id)
            .map_err(|e| format!("pin frag worker {}: {e}", params.worker_id))?;
        println!("CPU_PIN worker={} cpu={cpu_id}", params.worker_id);
    }

    let mut ws_map: Array<MapData, PodWorkerState> =
        open_pinned_array(&params.maps_dir.join("WORKER_STATE_MAP"))?;
    let mut allow_map: HashMap<MapData, PodKey, PodAllow> =
        open_pinned_hash_map(&params.maps_dir.join("ALLOW_FLOW_MAP"))?;
    let mut block_map: HashMap<MapData, PodKey, PodBlock> =
        open_pinned_hash_map(&params.maps_dir.join("BLOCK_FLOW_MAP"))?;

    #[cfg(feature = "rpc")]
    let eager_fet = params.telemetry_ring.is_some();
    #[cfg(not(feature = "rpc"))]
    let eager_fet = false;
    let pipe_cfg = pipeline_config(params.eager_tls_fingerprints, eager_fet);
    let mut pipeline = InspectionPipeline::new((*params.initial_policy).clone(), &pipe_cfg);
    pipeline.replace_datasets(Arc::clone(&params.initial_datasets));
    #[cfg(feature = "wasm-aot")]
    if let Some(bundle) = params.wasm_plugins.as_ref() {
        let dispatcher = bundle.instantiate_for_worker(pipe_cfg.flow_capacity)?;
        let count = dispatcher.len();
        pipeline.set_plugin_dispatcher(Some(Box::new(dispatcher)));
        println!("WASM_PLUGINS loaded={count} worker={}", params.worker_id);
        let _ = std::io::stdout().flush();
    }
    let mut frag_bridge = FragBridge::new();
    let mut lifecycle = LifecycleTracker::new(LIFECYCLE_CAPACITY);
    let mut rst_cache = RstMetaCache::new(RST_CACHE_CAPACITY);
    let mut report = PipelineReport::default();

    update_heartbeat(&mut ws_map, params.worker_id, false, counters)?;
    let mut last_hb = Instant::now();
    let mut last_reap = Instant::now();
    println!("FRAG_WORKER worker={} status=ready", params.worker_id);
    let _ = std::io::stdout().flush();

    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    let mut drop_total = 0u64;

    loop {
        if params.shutdown.load(Ordering::Relaxed) {
            break;
        }
        if last_hb.elapsed() >= HEARTBEAT_INTERVAL {
            update_heartbeat(&mut ws_map, params.worker_id, false, counters)?;
            last_hb = Instant::now();
        }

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
                    let matches = rst_cache.matching_target(&target, MAX_OVERRIDE_RST_MATCHES);
                    let mut sent = 0usize;
                    for meta in &matches {
                        let (to_b, len_b, to_a, len_a) = build_tcp_rst_pair(meta);
                        if params
                            .tx_inject_tx
                            .try_send(TxInjectJob {
                                to_b: true,
                                frames: vec![to_b[..len_b].to_vec()],
                            })
                            .is_ok()
                        {
                            sent += 1;
                        }
                        if params
                            .tx_inject_tx
                            .try_send(TxInjectJob {
                                to_b: false,
                                frames: vec![to_a[..len_a].to_vec()],
                            })
                            .is_ok()
                        {
                            sent += 1;
                        }
                    }
                    if sent > 0 {
                        counters.rst_sent.fetch_add(sent as u64, Ordering::Relaxed);
                        println!("RST_INJECT sent={sent} reason=override");
                        let _ = std::io::stdout().flush();
                    }
                    let _ = ack.send(sent);
                }
            }
        }

        let tick_ns = clock_monotonic_ns().map_err(|e| format!("clock_monotonic_ns: {e}"))?;
        let now_sec = (tick_ns / 1_000_000_000) as u32;
        if last_reap.elapsed() >= FLOW_REAP_INTERVAL {
            let _ =
                pipeline.reap_expired_flows(now_sec, FLOW_IDLE_TIMEOUT_SEC, FLOW_REAP_MAX_STEPS);
            last_reap = Instant::now();
        }
        let reaped = frag_bridge.reap_expired(tick_ns / 1_000_000);
        if reaped > 0 {
            println!("L1_FRAG status=drop reason=timeout reaped={reaped}");
            let _ = std::io::stdout().flush();
        }

        match params.frag_rx.recv_timeout(FRAG_WORKER_IDLE_SLEEP) {
            Ok(job) => {
                rx_total += 1;
                let dir = if job.ingress_is_a { "A->B" } else { "B->A" };
                match frag_bridge.process_frame(&job.data, tick_ns) {
                    FragBridgeResult::Pending => {
                        drop_total += 1;
                        println!("L1_FRAG status=pending dir={dir} len={}", job.data.len());
                    }
                    FragBridgeResult::Dropped(reason) => {
                        drop_total += 1;
                        println!(
                            "L1_FRAG status=drop reason={reason} dir={dir} len={}",
                            job.data.len()
                        );
                    }
                    FragBridgeResult::NotFragment => {
                        drop_total += 1;
                    }
                    FragBridgeResult::Reassembled { len } => {
                        report.decisions.clear();
                        let ipv6_frag_id = frag_bridge.last_ipv6_frag_id();
                        let reasm_frame = &frag_bridge.out_frame()[..len];
                        let rst_meta = rst_cache
                            .observe_frame(reasm_frame, job.ingress_is_a)
                            .and_then(|k| rst_cache.get(&k));
                        let outcome =
                            Some(pipeline.inspect_frame(reasm_frame, now_sec, &mut report));
                        let (should_forward, mut label, deferred_allow) =
                            resolve_outcome(outcome, now_sec, &mut allow_map, &mut block_map);
                        let allow_pending = report
                            .decisions
                            .last()
                            .is_some_and(|d| pipeline.is_flow_allow_pending(&d.flow_key));
                        emit_verdict_if_enabled(
                            outcome,
                            report.decisions.last(),
                            allow_pending,
                            #[cfg(feature = "rpc")]
                            params.telemetry_ring.as_deref(),
                        );
                        let already_allowed = matches!(
                            outcome,
                            Some(PacketOutcome {
                                verdict: PacketVerdict::Forward,
                                offload: None,
                            })
                        );
                        handle_lifecycle_ctrl(
                            reasm_frame,
                            already_allowed,
                            &mut lifecycle,
                            &mut pipeline,
                            &mut allow_map,
                            now_sec,
                        );
                        if should_forward && params.deploy_mode == 0 {
                            let mut frames = Vec::new();
                            let ok = fragment_egress_frame(
                                reasm_frame,
                                DEFAULT_EGRESS_L3_MTU,
                                ipv6_frag_id,
                                |frag| frames.push(frag.to_vec()),
                            );
                            if let Ok(frags) = ok
                                && frags > 0
                                && params
                                    .tx_inject_tx
                                    .try_send(TxInjectJob {
                                        to_b: job.ingress_is_a,
                                        frames,
                                    })
                                    .is_ok()
                            {
                                tx_total += frags as u64;
                                if let Some(off) = &deferred_allow {
                                    apply_offload(off, now_sec, &mut allow_map, &mut block_map);
                                    emit_allow_verdict_if_enabled(
                                        off,
                                        #[cfg(feature = "rpc")]
                                        params.telemetry_ring.as_deref(),
                                    );
                                }
                                println!(
                                    "L1_FRAG status=reassembled_forward len={len} frags={frags} dir={dir} verdict={label}"
                                );
                            } else {
                                drop_total += 1;
                                if deferred_allow.is_some() {
                                    label = "drop";
                                }
                                println!(
                                    "L1_FRAG status=reassembled_drop len={len} dir={dir} verdict={label}"
                                );
                            }
                        } else {
                            drop_total += 1;
                            if deferred_allow.is_some() {
                                label = "drop";
                            }
                            if params.send_rst
                                && matches!(
                                    outcome,
                                    Some(PacketOutcome {
                                        verdict: PacketVerdict::Drop,
                                        ..
                                    })
                                )
                                && let Some(meta) = rst_meta
                            {
                                let (to_b, len_b, to_a, len_a) = build_tcp_rst_pair(&meta);
                                let mut sent = 0usize;
                                if params
                                    .tx_inject_tx
                                    .try_send(TxInjectJob {
                                        to_b: true,
                                        frames: vec![to_b[..len_b].to_vec()],
                                    })
                                    .is_ok()
                                {
                                    sent += 1;
                                }
                                if params
                                    .tx_inject_tx
                                    .try_send(TxInjectJob {
                                        to_b: false,
                                        frames: vec![to_a[..len_a].to_vec()],
                                    })
                                    .is_ok()
                                {
                                    sent += 1;
                                }
                                if sent > 0 {
                                    counters.rst_sent.fetch_add(sent as u64, Ordering::Relaxed);
                                    println!("RST_INJECT sent={sent} reason=policy");
                                }
                            }
                            println!(
                                "L1_FRAG status=reassembled_drop len={len} dir={dir} verdict={label}"
                            );
                        }
                    }
                }
                let _ = std::io::stdout().flush();
                counters.rx_packets.store(rx_total, Ordering::Relaxed);
                counters.tx_packets.store(tx_total, Ordering::Relaxed);
                counters.drop_packets.store(drop_total, Ordering::Relaxed);
                counters
                    .active_flows
                    .store(pipeline.active_flows() as u64, Ordering::Relaxed);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    Ok(())
}
