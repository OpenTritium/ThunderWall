//! Live `thunderwall-ebpf` loader + multi-queue TPC `AF_XDP` coordinator daemon.
//!
//! Loads the Aya eBPF ELF (`thunderwall_xdp`), pins/reuses all 23 maps and XDP `bpf_link`s under
//! bpffs, spawns lock-free per-queue L1 workers (plus an optional dedicated cross-queue fragment
//! worker), loads the `BPF_PROG_TYPE_SYSCALL` atomic eviction helper, and drives Core 0 control
//! plane / telemetry / `--watch-dir` coordination.

use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use aya::Ebpf;
use aya::maps::lpm_trie::Key as LpmKey;
use aya::maps::{Array, DevMap, HashMap, LpmTrie, RingBuf, XskMap};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::xdp::XdpLink;
use aya::programs::{Xdp, XdpMode};
#[cfg(feature = "rpc")]
use thunderwall_api::{DualTelemetryRing, StatsDeltaTracker};
use thunderwall_common::{
    FRAG_SLOT_INGRESS, GlobalCfg, L2_FLAG_ALLOW_LLDP_A, L2_FLAG_ALLOW_LLDP_B, L2_FLAG_ALLOW_STP_A,
    L2_FLAG_ALLOW_STP_B, WorkerState,
};
use thunderwall_io::afxdp_abi::{AfXdpConfig, MAX_MTU, XdpBindMode};
use thunderwall_io::afxdp_linux::{
    AfXdpSocket, PromiscGuard, UmemRegion, clock_monotonic_ns, if_nametoindex, iface_mtu,
};
use thunderwall_io::parse::{IP_PROTO_TCP, IP_PROTO_UDP};
use thunderwall_io::umem::FramePool;
use thunderwall_loader::cli::{self, Config, DeployMode, MAX_QUEUES_PER_PORT};
use thunderwall_loader::control_bridge::{
    OverrideTracker, ParsedCidr, PodGlobalCfg, PodKey, parse_cidr,
};
use thunderwall_loader::file_reload::DirReloader;
#[cfg(feature = "rpc")]
use thunderwall_loader::live_control::PatchCmdArgs;
use thunderwall_loader::live_control::{self, Core0ControlCtx, LiveControlMaps};
use thunderwall_loader::map_pin::{self, required_map, required_map_mut, take_required_map};
use thunderwall_loader::nfq_worker::{NfqWorkerParams, spawn_nfq_worker};
use thunderwall_loader::nft::{
    NftMode, NftRenderConfig, apply_nft_ruleset, check_side_router_sysctls, delete_nft_table,
    next_allow_gen, render_nft_ruleset,
};
#[cfg(feature = "rpc")]
use thunderwall_loader::rpc_runtime::{
    ChannelControlHook, ControlCmd, DEFAULT_CMD_QUEUE_CAPACITY, DEFAULT_CMD_TIMEOUT,
    DataSetPatchKind, RpcRuntimeConfig, RpcRuntimeHandle, spawn_rpc_runtime,
};
use thunderwall_loader::syscall_evict::SyscallEvictProg;
#[cfg(feature = "wasm-aot")]
use thunderwall_loader::wasm_bridge::WasmPluginBundle;
use thunderwall_loader::worker::{
    self, CommonWorkerConfig, FragWorkerParams, L1WorkerParams, PodWorkerState, WorkerHandle,
};
#[cfg(feature = "rpc")]
use thunderwall_policy::{LiveDataSetKind, save_datasets_lkg_atomic};
use thunderwall_policy::{
    LiveDataSetStore, PolicyCompiler, PolicySnapshot, RuleAction, RuleMode, RuleSpec,
    load_datasets_lkg_file, load_lkg_file, save_lkg_atomic,
};
#[cfg(feature = "rpc")]
use thunderwall_rpc::{BindMode, EngineState, HookError, PatchHookResult, WorkerStatus};

const RING_DEPTH: u32 = 256;
const UMEM_FRAMES: u32 = 2048; // 4 * 2 * 256
const CONTROL_TICK_INTERVAL: Duration = Duration::from_millis(250);
const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(500);
const COORDINATOR_SLEEP: Duration = Duration::from_millis(10);
const FRAG_JOB_CAPACITY: usize = 512;
const TX_INJECT_CAPACITY: usize = 256;
#[cfg(feature = "rpc")]
const TELEMETRY_RING_CAPACITY: usize = 1024;
#[cfg(feature = "rpc")]
const STATS_TRACKER_CAPACITY: usize = 16_384;
const FLOW_IDLE_TIMEOUT_SEC: u32 = 300;

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

fn register_shutdown_signals(
    shutdown: &Arc<AtomicBool>,
    signals: &[libc::c_int],
) -> std::io::Result<Vec<signal_hook::SigId>> {
    let mut ids = Vec::with_capacity(signals.len());
    for &sig in signals {
        ids.push(signal_hook::flag::register(sig, Arc::clone(shutdown))?);
    }
    Ok(ids)
}

fn install_shutdown_handlers(shutdown: &Arc<AtomicBool>) -> std::io::Result<()> {
    let _ = register_shutdown_signals(
        shutdown,
        &[signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT],
    )?;
    Ok(())
}

fn deny_rule(
    priority: u32,
    id: String,
    ip_protos: Vec<u8>,
    dst_ports: Vec<(u16, u16)>,
    cel_expr: String,
) -> RuleSpec {
    RuleSpec {
        priority,
        id,
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos,
        dst_ports,
        cel_expr,
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn compile_policy(
    deny_snis: &[String],
    deny_cidrs: &[String],
    deny_tag_ips: &[std::net::Ipv4Addr],
    deny_ssh: bool,
    default_action: RuleAction,
) -> Result<PolicySnapshot, Box<dyn std::error::Error>> {
    let mut rules =
        Vec::with_capacity(deny_snis.len() + deny_cidrs.len() * 2 + deny_tag_ips.len() * 2 + 1);
    for (idx, cidr) in deny_cidrs.iter().enumerate() {
        rules.push(RuleSpec {
            priority: 1,
            id: format!("deny-cidr-src-{idx}"),
            src_cidrs: vec![cidr.clone()],
            dst_cidrs: Vec::new(),
            ip_protos: Vec::new(),
            dst_ports: Vec::new(),
            cel_expr: String::new(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 1,
            max_bytes: 0,
        });
        rules.push(RuleSpec {
            priority: 1,
            id: format!("deny-cidr-dst-{idx}"),
            src_cidrs: Vec::new(),
            dst_cidrs: vec![cidr.clone()],
            ip_protos: Vec::new(),
            dst_ports: Vec::new(),
            cel_expr: String::new(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 1,
            max_bytes: 0,
        });
    }
    for (idx, ip) in deny_tag_ips.iter().enumerate() {
        let cidr = format!("{ip}/32");
        rules.push(RuleSpec {
            priority: 1,
            id: format!("deny-tag-src-{idx}"),
            src_cidrs: vec![cidr.clone()],
            dst_cidrs: Vec::new(),
            ip_protos: Vec::new(),
            dst_ports: Vec::new(),
            cel_expr: String::new(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 1,
            max_bytes: 0,
        });
        rules.push(RuleSpec {
            priority: 1,
            id: format!("deny-tag-dst-{idx}"),
            src_cidrs: Vec::new(),
            dst_cidrs: vec![cidr],
            ip_protos: Vec::new(),
            dst_ports: Vec::new(),
            cel_expr: String::new(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 1,
            max_bytes: 0,
        });
    }
    for (idx, sni) in deny_snis.iter().enumerate() {
        rules.push(deny_rule(
            (idx as u32) + 10,
            format!("deny-sni-{idx}"),
            vec![IP_PROTO_TCP, IP_PROTO_UDP],
            vec![(443, 443)],
            format!("tls.sni == '{sni}'"),
        ));
    }
    if deny_ssh {
        rules.push(deny_rule(
            1_000,
            "deny-ssh".to_string(),
            vec![IP_PROTO_TCP],
            Vec::new(),
            "ssh.present".to_string(),
        ));
    }
    Ok(PolicyCompiler::compile(&rules, default_action)?)
}

fn enable_promisc_guard(iface: &str, no_promisc: bool) -> std::io::Result<Option<PromiscGuard>> {
    if no_promisc {
        return Ok(None);
    }
    let guard = PromiscGuard::enable(iface)?;
    println!(
        "PROMISC iface={iface} enabled={} already={}",
        guard.changed(),
        guard.was_already_promisc()
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());
    Ok(Some(guard))
}

fn restore_promisc_guard(iface: &str, guard: Option<PromiscGuard>) {
    if let Some(guard) = guard
        && let Err(err) = guard.restore()
    {
        tracing::warn!(iface, %err, "WARN promisc restore");
    }
}

fn attach_and_pin(
    prog: &mut Xdp,
    iface: &str,
    mode: XdpMode,
    pin_dir: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let links_dir = pin_dir.join("links");
    std::fs::create_dir_all(&links_dir)?;
    let pin = links_dir.join(format!("xdp_{iface}"));
    if pin.exists() {
        match PinnedLink::from_pin(&pin) {
            Ok(pinned) => {
                let fd_link: FdLink = pinned.into();
                let xdp_link: XdpLink = fd_link.try_into()?;
                let link_id = prog.attach_to_link(xdp_link)?;
                drop(prog.take_link(link_id)?);
                println!(
                    "XDP_LINK iface={iface} action=replaced pin={}",
                    pin.display()
                );
                let _ = std::io::Write::flush(&mut std::io::stdout());
                return Ok(pin);
            }
            Err(err) => {
                tracing::warn!(iface, stale_pin_err = %err, "WARN XDP_LINK");
                let _ = std::fs::remove_file(&pin);
            }
        }
    }
    let c_iface = CString::new(iface)?;
    let link_id = prog.attach(c_iface.as_c_str(), mode)?;
    let link: FdLink = prog.take_link(link_id)?.try_into()?;
    link.pin(&pin)?;
    println!(
        "XDP_LINK iface={iface} action=attached mode={mode:?} pin={}",
        pin.display()
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());
    Ok(pin)
}

fn prepopulate_stage0_maps(
    bpf: &mut Ebpf,
    cfg: &Config,
    ifindex_a: u32,
    ifindex_b: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut devmap: DevMap<_> = DevMap::try_from(required_map_mut(bpf, "DEVMAP")?)?;
    devmap.set(0, ifindex_a, None, 0)?;
    devmap.set(1, ifindex_b, None, 0)?;

    let mut q2w: Array<_, u32> = Array::try_from(required_map_mut(bpf, "QUEUE_TO_WORKER_MAP")?)?;
    for q in 0..cfg.queues {
        q2w.set(q, &q, 0)?;
        q2w.set(MAX_QUEUES_PER_PORT + q, &q, 0)?;
    }

    if !cfg.deny_cidrs.is_empty() {
        let mut deny_v4 = Vec::new();
        let mut deny_v6 = Vec::new();
        for cidr in &cfg.deny_cidrs {
            match parse_cidr(cidr)? {
                ParsedCidr::V4(plen, octets) => deny_v4.push((u32::from(plen), octets)),
                ParsedCidr::V6(plen, octets) => deny_v6.push((u32::from(plen), octets)),
            }
        }
        if !deny_v4.is_empty() {
            let mut lpm4: LpmTrie<_, [u8; 4], u32> =
                LpmTrie::try_from(required_map_mut(bpf, "STAGE0_DENY_V4")?)?;
            for (plen, octets) in deny_v4 {
                lpm4.insert(&LpmKey::new(plen, octets), &1, 0)?;
            }
        }
        if !deny_v6.is_empty() {
            let mut lpm6: LpmTrie<_, [u8; 16], u32> =
                LpmTrie::try_from(required_map_mut(bpf, "STAGE0_DENY_V6")?)?;
            for (plen, octets) in deny_v6 {
                lpm6.insert(&LpmKey::new(plen, octets), &1, 0)?;
            }
        }
    }

    if !cfg.deny_tag_ips.is_empty() {
        let mut tag_map: HashMap<_, [u8; 4], u32> =
            HashMap::try_from(required_map_mut(bpf, "IP_TAG_V4_MAP")?)?;
        for ip in &cfg.deny_tag_ips {
            tag_map.insert(&ip.octets(), &1, 0)?;
        }
    }
    Ok(())
}

type QueuePair = (AfXdpSocket, AfXdpSocket, FramePool);

fn bind_queue_pairs(
    bpf: &mut Ebpf,
    cfg: &Config,
    mtu: u16,
) -> Result<Vec<QueuePair>, Box<dyn std::error::Error>> {
    let xdp_cfg = AfXdpConfig {
        mtu_a: mtu,
        mtu_b: mtu,
        chunk_size: 4096,
        ring_depth: RING_DEPTH,
        total_rx_rings: 2,
        umem_frames: UMEM_FRAMES,
        bind_mode: XdpBindMode::Copy,
    };
    let mut queue_pairs = Vec::with_capacity(cfg.queues as usize);
    let mut xskmap: XskMap<_> = XskMap::try_from(required_map_mut(bpf, "XSKMAP")?)?;
    for q in 0..cfg.queues {
        let umem = UmemRegion::allocate(&xdp_cfg)?;
        let pool = FramePool::new(UMEM_FRAMES as usize, u64::from(xdp_cfg.chunk_size))?;
        let sock_a = AfXdpSocket::bind(&cfg.iface_a, q, &xdp_cfg, Arc::clone(&umem), None)?;
        let sock_b = AfXdpSocket::bind(
            &cfg.iface_b,
            q,
            &xdp_cfg,
            Arc::clone(&umem),
            Some(sock_a.raw_fd()),
        )?;
        xskmap.set(q, sock_a.raw_fd(), 0)?;
        xskmap.set(MAX_QUEUES_PER_PORT + q, sock_b.raw_fd(), 0)?;
        queue_pairs.push((sock_a, sock_b, pool));
    }
    Ok(queue_pairs)
}

#[cfg(feature = "rpc")]
struct RpcSession {
    handle: RpcRuntimeHandle,
    state: Arc<EngineState>,
    ring: Arc<DualTelemetryRing>,
    cmd_rx: mpsc::Receiver<ControlCmd>,
    stats_tracker: StatsDeltaTracker,
}

#[cfg(feature = "rpc")]
fn start_rpc_session(
    rpc_cfg: RpcRuntimeConfig,
    default_action: RuleAction,
) -> Result<RpcSession, Box<dyn std::error::Error>> {
    let (cmd_tx, cmd_rx) = mpsc::sync_channel(DEFAULT_CMD_QUEUE_CAPACITY);
    let hook = Arc::new(ChannelControlHook::new(cmd_tx, DEFAULT_CMD_TIMEOUT));
    let ring = Arc::new(DualTelemetryRing::new(
        TELEMETRY_RING_CAPACITY,
        TELEMETRY_RING_CAPACITY,
    ));
    let state = Arc::new(
        EngineState::default()
            .with_default_action(default_action)
            .with_hook(hook),
    );
    let bind_label = rpc_cfg.bind_mode.as_ref().map(|bm| match bm {
        BindMode::Uds { socket_path } => format!("unix://{}", socket_path.display()),
        BindMode::TcpPlaintext { bind, .. } => format!("http://{bind}"),
        BindMode::TcpTls { bind, .. } => format!("https://{bind}"),
    });
    let metrics_label = rpc_cfg
        .metrics
        .as_ref()
        .map(|m| format!("http://{}", m.bind));
    let reverse_label = rpc_cfg.reverse.as_ref().map(|r| {
        format!(
            "addr={} agent={} tls={}",
            r.controller_addr,
            r.agent_id,
            r.tls.is_some()
        )
    });
    let handle = spawn_rpc_runtime(rpc_cfg, Arc::clone(&state), Arc::clone(&ring))?;
    if let Some(addr) = bind_label {
        println!("RPC_READY addr={addr}");
    }
    if let Some(addr) = metrics_label {
        println!("METRICS_READY addr={addr}");
    }
    if let Some(info) = reverse_label {
        println!("REVERSE_READY {info}");
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());
    Ok(RpcSession {
        handle,
        state,
        ring,
        cmd_rx,
        stats_tracker: StatsDeltaTracker::new(STATS_TRACKER_CAPACITY),
    })
}

#[cfg(feature = "rpc")]
fn maybe_start_rpc_session(
    rpc_cfg: Option<RpcRuntimeConfig>,
    default_action: RuleAction,
    lkg_version: Option<&str>,
) -> Result<Option<RpcSession>, Box<dyn std::error::Error>> {
    let Some(rpc_cfg) = rpc_cfg else {
        return Ok(None);
    };
    let session = start_rpc_session(rpc_cfg, default_action)?;
    if let Some(ver) = lkg_version {
        session.state.set_initial_policy_version(ver);
    }
    Ok(Some(session))
}

fn build_cli_global_cfg(cfg: &Config, ifindex_a: u32, ifindex_b: u32) -> PodGlobalCfg {
    let mut l2_flags = 0u32;
    if cfg.allow_stp {
        l2_flags |= L2_FLAG_ALLOW_STP_A | L2_FLAG_ALLOW_STP_B;
    }
    if cfg.allow_lldp {
        l2_flags |= L2_FLAG_ALLOW_LLDP_A | L2_FLAG_ALLOW_LLDP_B;
    }
    PodGlobalCfg(GlobalCfg {
        override_active_mask: 0,
        default_fail_mode: cfg.fail_mode as u32,
        ifindex_a,
        ifindex_b,
        deploy_mode: cfg.mode.as_ebpf_u32(),
        l2_flags,
        frag_xsk_slot: FRAG_SLOT_INGRESS,
        reserved: 0,
    })
}

#[cfg(feature = "wasm-aot")]
fn load_wasm_bundle(
    cfg: &Config,
) -> Result<Option<Arc<WasmPluginBundle>>, Box<dyn std::error::Error>> {
    if cfg.wasm_plugins.is_empty() {
        return Ok(None);
    }
    // SAFETY: Operator-provided `.cwasm` paths must come from a trusted compatible build.
    Ok(Some(unsafe {
        WasmPluginBundle::load_bundle(&cfg.wasm_plugins, cfg.wasm_max_mem_bytes, cfg.wasm_fuel)?
    }))
}

struct SharedWorkerCtx<'a> {
    maps_dir: &'a Path,
    egress_l3_mtu: usize,
    policy_arc: &'a Arc<PolicySnapshot>,
    datasets_arc: &'a Arc<LiveDataSetStore>,
    shutdown: &'a Arc<AtomicBool>,
}

fn spawn_all_workers(
    cfg: &Config,
    queue_pairs: Vec<QueuePair>,
    shared: &SharedWorkerCtx<'_>,
    #[cfg(feature = "rpc")] telemetry_ring_shared: Option<&Arc<DualTelemetryRing>>,
) -> Result<Vec<WorkerHandle>, Box<dyn std::error::Error>> {
    let maps_dir = shared.maps_dir;
    let egress_l3_mtu = shared.egress_l3_mtu;
    let policy_arc = shared.policy_arc;
    let datasets_arc = shared.datasets_arc;
    let shutdown = shared.shutdown;
    let deploy_mode = cfg.mode.as_ebpf_u32();
    let total_workers = cfg.queues + u32::from(cfg.frag_worker);
    let (frag_sender, frag_receiver, inject_sender, inject_receiver) = if cfg.frag_worker {
        let (ftx, frx) = mpsc::sync_channel(FRAG_JOB_CAPACITY);
        let (ttx, trx) = mpsc::sync_channel(TX_INJECT_CAPACITY);
        (Some(ftx), Some(frx), Some(ttx), Some(trx))
    } else {
        (None, None, None, None)
    };

    #[cfg(feature = "wasm-aot")]
    let wasm_bundle = load_wasm_bundle(cfg)?;

    let mut workers = Vec::with_capacity(total_workers as usize);
    let mut inject_receiver_slot = inject_receiver;
    for (q, (sock_a, sock_b, pool)) in queue_pairs.into_iter().enumerate() {
        let cpu_id = cfg.cpus.as_ref().and_then(|list| list.get(q).copied());
        workers.push(worker::spawn_l1_worker(L1WorkerParams {
            common: CommonWorkerConfig {
                worker_id: q as u32,
                cpu_id,
                send_rst: cfg.send_rst,
                eager_tls_fingerprints: cfg.eager_tls_fingerprints,
                initial_policy: Arc::clone(policy_arc),
                initial_datasets: Arc::clone(datasets_arc),
                shutdown: Arc::clone(shutdown),
                #[cfg(feature = "rpc")]
                telemetry_ring: telemetry_ring_shared.cloned(),
                #[cfg(feature = "wasm-aot")]
                wasm_plugins: wasm_bundle.clone(),
            },
            maps_dir: maps_dir.to_path_buf(),
            deploy_mode,
            egress_l3_mtu,
            sock_a,
            sock_b,
            pool,
            frag_tx: frag_sender.clone(),
            tx_inject_rx: (q == 0).then(|| inject_receiver_slot.take()).flatten(),
        })?);
    }
    drop(frag_sender);

    if let (Some(frag_rx), Some(tx_inject_tx)) = (frag_receiver, inject_sender) {
        let frag_worker_id = cfg.queues;
        let cpu_id = cfg
            .cpus
            .as_ref()
            .and_then(|list| list.get(frag_worker_id as usize).copied());
        workers.push(worker::spawn_frag_worker(FragWorkerParams {
            common: CommonWorkerConfig {
                worker_id: frag_worker_id,
                cpu_id,
                send_rst: cfg.send_rst,
                eager_tls_fingerprints: cfg.eager_tls_fingerprints,
                initial_policy: Arc::clone(policy_arc),
                initial_datasets: Arc::clone(datasets_arc),
                shutdown: Arc::clone(shutdown),
                #[cfg(feature = "rpc")]
                telemetry_ring: telemetry_ring_shared.cloned(),
                #[cfg(feature = "wasm-aot")]
                wasm_plugins: wasm_bundle,
            },
            maps_dir: maps_dir.to_path_buf(),
            deploy_mode,
            egress_l3_mtu,
            frag_rx,
            tx_inject_tx,
        })?);
    }
    Ok(workers)
}

#[cfg(feature = "rpc")]
fn build_worker_statuses(
    session: &RpcSession,
    workers: &[WorkerHandle],
    tick_ns: u64,
) -> Vec<WorkerStatus> {
    let drop_low = session.ring.dropped_low_total();
    let drop_high = session.ring.dropped_high_total();
    workers
        .iter()
        .map(|w| {
            let hb = w.counters.last_heartbeat_ns.load(Ordering::Relaxed);
            WorkerStatus {
                worker_id: w.worker_id,
                last_heartbeat_age_ms: tick_ns.saturating_sub(hb) / 1_000_000,
                overloaded: w.counters.overloaded.load(Ordering::Relaxed),
                rx_packets: w.counters.rx_packets.load(Ordering::Relaxed),
                active_flows: w.counters.active_flows.load(Ordering::Relaxed),
                stage2_flows: w.counters.stage2_flows.load(Ordering::Relaxed),
                dropped_low_prio_events: drop_low,
                dropped_high_prio_events: drop_high,
                ..WorkerStatus::default()
            }
        })
        .collect()
}

#[cfg(feature = "rpc")]
fn update_rpc_metrics(
    rpc_session: &mut RpcSession,
    control_maps: &mut LiveControlMaps,
    override_tracker: &OverrideTracker,
    workers: &[WorkerHandle],
    tick_ns: u64,
    now_sec: u32,
) {
    let _ = control_maps.poll_stats(&mut rpc_session.stats_tracker, &rpc_session.ring, now_sec);
    rpc_session
        .state
        .set_rss_bytes(live_control::read_rss_bytes());
    rpc_session
        .state
        .set_active_overrides(u32::try_from(override_tracker.len()).unwrap_or(u32::MAX));
    let statuses = build_worker_statuses(rpc_session, workers, tick_ns);
    rpc_session.state.set_workers(statuses);
}

fn init_dir_reloader(
    watch_dir: Option<PathBuf>,
    ctrl: &mut Core0ControlCtx<'_>,
) -> Result<Option<DirReloader>, Box<dyn std::error::Error>> {
    let Some(dir) = watch_dir else {
        return Ok(None);
    };
    let mut reloader = DirReloader::new(dir, WATCH_POLL_INTERVAL)?;
    if let Some(event) = reloader.poll()? {
        let watch_sec = (clock_monotonic_ns()? / 1_000_000_000) as u32;
        ctrl.apply_file_reload_event(event, watch_sec);
    }
    Ok(Some(reloader))
}

fn attach_dir_reloader(
    watch_dir: Option<PathBuf>,
    ctx: &mut CoordinatorCtx,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut ctrl = ctx.control_ctx();
    let reloader = init_dir_reloader(watch_dir, &mut ctrl)?;
    ctx.dir_reloader = reloader;
    Ok(())
}

struct LiveMaps {
    control_maps: LiveControlMaps,
    allow_map: HashMap<aya::maps::MapData, PodKey, thunderwall_loader::control_bridge::PodAllow>,
    block_map: HashMap<aya::maps::MapData, PodKey, thunderwall_loader::control_bridge::PodBlock>,
    arp_rb: RingBuf<aya::maps::MapData>,
}

fn prepare_live_maps(
    bpf: &mut Ebpf,
    cfg: &Config,
    existing_global_cfg: Option<PodGlobalCfg>,
    has_bypass_flow: bool,
    ifindex_a: u32,
    ifindex_b: u32,
) -> Result<(LiveMaps, OverrideTracker), Box<dyn std::error::Error>> {
    let mut ws_map: Array<_, PodWorkerState> =
        Array::try_from(take_required_map(bpf, "WORKER_STATE_MAP")?)?;
    let allow_map = HashMap::try_from(take_required_map(bpf, "ALLOW_FLOW_MAP")?)?;
    let block_map = HashMap::try_from(take_required_map(bpf, "BLOCK_FLOW_MAP")?)?;
    let arp_rb = RingBuf::try_from(take_required_map(bpf, "ARP_RINGBUF")?)?;
    let mut control_maps = LiveControlMaps::take_from(bpf)?;

    let mut override_tracker = OverrideTracker::new();
    let _rehydrated = control_maps.rehydrate_overrides(&mut override_tracker)?;
    let init_ns = clock_monotonic_ns()?;
    let init_sec = (init_ns / 1_000_000_000) as u32;
    let (init_reaped, init_override_mask) =
        override_tracker.reap_expired(&mut control_maps, init_sec)?;
    if init_reaped > 0 {
        println!("RPC_OVERRIDE_REAP count={init_reaped} mask=0x{init_override_mask:x}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
    let merged_cfg = map_pin::merge_global_cfg(
        existing_global_cfg,
        build_cli_global_cfg(cfg, ifindex_a, ifindex_b),
        override_tracker.active_mask(),
        control_maps.has_ip_tag_v4(),
        control_maps.has_bypass_cidrs(),
        has_bypass_flow,
    );
    control_maps.write_merged_global_cfg(&merged_cfg)?;

    let total_workers = cfg.queues + u32::from(cfg.frag_worker);
    for w in 0..total_workers {
        ws_map.set(
            w,
            &PodWorkerState(WorkerState {
                heartbeat_ns: init_ns,
                overloaded: 0,
                reserved: 0,
            }),
            0,
        )?;
    }
    Ok((
        LiveMaps {
            control_maps,
            allow_map,
            block_map,
            arp_rb,
        },
        override_tracker,
    ))
}

fn load_and_attach_xdp(
    bpf: &mut Ebpf,
    cfg: &Config,
    promisc_a: &mut Option<PromiscGuard>,
    promisc_b: &mut Option<PromiscGuard>,
) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let prog: &mut Xdp = bpf
        .program_mut("thunderwall_xdp")
        .ok_or("missing required eBPF program 'thunderwall_xdp'")?
        .try_into()?;
    prog.load()?;
    let pin_a = attach_and_pin(prog, &cfg.iface_a, cfg.xdp_mode, &cfg.pin_dir)?;
    let pin_b = attach_and_pin(prog, &cfg.iface_b, cfg.xdp_mode, &cfg.pin_dir)?;
    if !cfg.unpin_on_exit {
        if let Some(guard) = promisc_b.as_mut() {
            guard.disarm();
        }
        if let Some(guard) = promisc_a.as_mut() {
            guard.disarm();
        }
    }
    Ok((pin_a, pin_b))
}

struct CoordinatorCtx {
    max_seconds: Option<u64>,
    live: LiveMaps,
    override_tracker: OverrideTracker,
    evict_policy: PolicySnapshot,
    dir_reloader: Option<DirReloader>,
    syscall_evict: Option<SyscallEvictProg>,
    workers: Vec<WorkerHandle>,
    watch_dir_owns_policy: bool,
    lkg_dir: Option<PathBuf>,
    #[cfg(feature = "rpc")]
    datasets_store: LiveDataSetStore,
    #[cfg(feature = "rpc")]
    rpc_session: Option<RpcSession>,
}

impl CoordinatorCtx {
    fn control_ctx(&mut self) -> Core0ControlCtx<'_> {
        Core0ControlCtx {
            maps: &mut self.live.control_maps,
            evict_policy: &mut self.evict_policy,
            workers: &self.workers,
            syscall_prog: self.syscall_evict.as_ref(),
            allow_map: &mut self.live.allow_map,
            block_map: &mut self.live.block_map,
            block_ttl_sec: FLOW_IDLE_TIMEOUT_SEC,
            watch_dir_owns_policy: self.watch_dir_owns_policy,
            lkg_dir: self.lkg_dir.as_deref(),
        }
    }
}

fn run_coordinator_loop(
    ctx: &mut CoordinatorCtx,
    shutdown: &AtomicBool,
) -> Result<(&'static str, u64), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let mut last_ctrl_tick = Instant::now();
    let mut last_watch_poll = Instant::now();
    let mut arp_total = 0u64;

    let stop_reason = loop {
        if shutdown.load(Ordering::Relaxed) {
            break "signal";
        }
        if let Some(secs) = ctx.max_seconds
            && start.elapsed() >= Duration::from_secs(secs)
        {
            break "timeout";
        }

        while let Some(item) = ctx.live.arp_rb.next() {
            arp_total += 1;
            tracing::info!(len = item.len(), "ARP_EVENT");
        }

        let tick_ns = clock_monotonic_ns()?;
        let now_sec = (tick_ns / 1_000_000_000) as u32;

        #[cfg(feature = "rpc")]
        if let Some(session) = ctx.rpc_session.take() {
            let mut override_tracker = std::mem::take(&mut ctx.override_tracker);
            let mut datasets_store = std::mem::take(&mut ctx.datasets_store);
            let _ = ctx.control_ctx().drain_control_cmds(
                &session.cmd_rx,
                &mut override_tracker,
                &mut datasets_store,
                now_sec,
            );
            ctx.override_tracker = override_tracker;
            ctx.datasets_store = datasets_store;
            ctx.rpc_session = Some(session);
        }

        if let Some(mut reloader) = ctx.dir_reloader.take() {
            if last_watch_poll.elapsed() >= reloader.poll_interval() {
                match reloader.poll() {
                    Ok(Some(event)) => ctx.control_ctx().apply_file_reload_event(event, now_sec),
                    Ok(None) => {}
                    Err(err) => tracing::warn!(%err, "WARN WATCH_POLL"),
                }
                last_watch_poll = Instant::now();
            }
            ctx.dir_reloader = Some(reloader);
        }

        if last_ctrl_tick.elapsed() >= CONTROL_TICK_INTERVAL {
            match ctx
                .override_tracker
                .reap_expired(&mut ctx.live.control_maps, now_sec)
            {
                Ok((reaped, mask)) if reaped > 0 => {
                    println!("RPC_OVERRIDE_REAP count={reaped} mask=0x{mask:x}");
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
                Ok(_) => {}
                Err(err) => tracing::warn!(%err, "WARN RPC_OVERRIDE_REAP"),
            }
            #[cfg(feature = "rpc")]
            if let Some(session) = ctx.rpc_session.as_mut() {
                update_rpc_metrics(
                    session,
                    &mut ctx.live.control_maps,
                    &ctx.override_tracker,
                    &ctx.workers,
                    tick_ns,
                    now_sec,
                );
            }
            last_ctrl_tick = Instant::now();
        }

        std::thread::sleep(COORDINATOR_SLEEP);
    };

    Ok((stop_reason, arp_total))
}

struct CleanupTargets<'a> {
    pin_dir: &'a Path,
    pin_a: &'a Path,
    pin_b: &'a Path,
    iface_a: &'a str,
    iface_b: &'a str,
    promisc_a: Option<PromiscGuard>,
    promisc_b: Option<PromiscGuard>,
    unpin_on_exit: bool,
}

fn shutdown_and_cleanup(
    ctx: CoordinatorCtx,
    shutdown: &AtomicBool,
    stop_reason: &str,
    arp_total: u64,
    targets: CleanupTargets<'_>,
) {
    shutdown.store(true, Ordering::Relaxed);
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    let mut drop_total = 0u64;
    for w in ctx.workers {
        rx_total += w.counters.rx_packets.load(Ordering::Relaxed);
        tx_total += w.counters.tx_packets.load(Ordering::Relaxed);
        drop_total += w.counters.drop_packets.load(Ordering::Relaxed);
        match w.join.join() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::error!(worker = w.worker_id, exit_err = %err, "WARN worker exit error");
            }
            Err(_) => tracing::error!(worker = w.worker_id, "WARN worker panicked"),
        }
    }

    #[cfg(feature = "rpc")]
    if let Some(session) = ctx.rpc_session {
        session.handle.shutdown();
    }

    println!(
        "STOP reason={stop_reason} rx={rx_total} tx={tx_total} drop={drop_total} arp={arp_total}"
    );
    if targets.unpin_on_exit {
        let _ = std::fs::remove_file(targets.pin_a);
        let _ = std::fs::remove_file(targets.pin_b);
        let _ = map_pin::unpin_all_maps(targets.pin_dir);
        restore_promisc_guard(targets.iface_b, targets.promisc_b);
        restore_promisc_guard(targets.iface_a, targets.promisc_a);
    }
}

struct LoadedBpf {
    bpf: Ebpf,
    existing_global_cfg: Option<PodGlobalCfg>,
    has_bypass_flow: bool,
}

fn load_pinned_bpf(cfg: &Config, maps_dir: &Path) -> Result<LoadedBpf, Box<dyn std::error::Error>> {
    let obj_bytes = std::fs::read(&cfg.bpf_obj)?;
    let (bpf, pin_stats) = map_pin::load_ebpf_with_pinned_maps(&obj_bytes, &cfg.pin_dir)?;
    println!(
        "BPF_MAPS dir={} pinned={} reused={} created={}",
        maps_dir.display(),
        pin_stats.pinned,
        pin_stats.reused,
        pin_stats.created
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());

    let existing_global_cfg = if pin_stats.reused > 0 {
        let gcfg: Array<_, PodGlobalCfg> = Array::try_from(required_map(&bpf, "GLOBAL_CFG")?)?;
        Some(gcfg.get(&0, 0)?)
    } else {
        None
    };
    let has_bypass_flow = {
        let bypass_flow: HashMap<_, PodKey, u32> =
            HashMap::try_from(required_map(&bpf, "STAGE0_BYPASS_FLOW")?)?;
        bypass_flow.keys().next().transpose()?.is_some()
    };
    Ok(LoadedBpf {
        bpf,
        existing_global_cfg,
        has_bypass_flow,
    })
}

fn load_syscall_evict(maps_dir: &Path) -> Option<SyscallEvictProg> {
    match SyscallEvictProg::load_from_pinned_maps(maps_dir) {
        Ok(prog) => {
            println!("EVICT_PROG mode=bpf_syscall");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            Some(prog)
        }
        Err(err) => {
            tracing::warn!(fallback = "userspace", %err, "WARN EVICT_PROG");
            None
        }
    }
}

fn print_ready(cfg: &Config, ifindex_a: u32, ifindex_b: u32, pin_a: &Path, pin_b: &Path) {
    let mode = cfg.mode.as_str();
    println!(
        "READY iface_a={}({ifindex_a}) iface_b={}({ifindex_b}) mode={mode} fail_mode={:?} default_action={:?} queues={} frag_worker={} pin_a={} pin_b={}",
        cfg.iface_a,
        cfg.iface_b,
        cfg.fail_mode,
        cfg.default_action,
        cfg.queues,
        cfg.frag_worker,
        pin_a.display(),
        pin_b.display()
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());
}

fn check_iface_mtu_parity(iface_a: &str, iface_b: &str) -> Result<u16, String> {
    let mtu_a = iface_mtu(iface_a).map_err(|e| format!("read MTU for '{iface_a}': {e}"))?;
    let mtu_b = iface_mtu(iface_b).map_err(|e| format!("read MTU for '{iface_b}': {e}"))?;
    if mtu_a != mtu_b {
        return Err(format!(
            "interface MTU mismatch: '{iface_a}'={mtu_a} != '{iface_b}'={mtu_b}"
        ));
    }
    if !(68..=u32::from(MAX_MTU)).contains(&mtu_a) {
        return Err(format!(
            "interface MTU {mtu_a} on '{iface_a}'/'{iface_b}' is outside supported range 68..={MAX_MTU}"
        ));
    }
    Ok(mtu_a as u16)
}

struct InitialState {
    #[cfg_attr(not(feature = "rpc"), allow(dead_code))]
    lkg_version: Option<String>,
    policy: PolicySnapshot,
    datasets: LiveDataSetStore,
}

fn load_cold_start_lkg(cfg: &Config) -> Result<InitialState, Box<dyn std::error::Error>> {
    let mut lkg_version = None;
    let mut lkg_policy = None;
    let mut loaded_datasets = LiveDataSetStore::new();
    let include_stage0_rules = cfg.mode.is_nfqueue();
    let has_cli_rules = !cfg.deny_snis.is_empty()
        || cfg.deny_ssh
        || (include_stage0_rules && (!cfg.deny_cidrs.is_empty() || !cfg.deny_tag_ips.is_empty()));
    if let Some(dir) = &cfg.lkg_dir {
        std::fs::create_dir_all(dir)?;
        if !has_cli_rules && cfg.watch_dir.is_none() {
            let policy_path = dir.join("policy.lkg");
            match load_lkg_file(&policy_path) {
                Ok(lkg) => match PolicyCompiler::compile(&lkg.rules, lkg.default_action) {
                    Ok(snap) => {
                        tracing::info!(
                            kind = "policy",
                            version = %lkg.version,
                            rules = snap.rule_count(),
                            "LKG_LOADED"
                        );
                        lkg_version = Some(lkg.version);
                        lkg_policy = Some(snap);
                    }
                    Err(err) => {
                        tracing::warn!(kind = "policy", compile_err = %err, "WARN LKG_LOAD");
                    }
                },
                Err(thunderwall_policy::LkgError::Io(err))
                    if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => tracing::warn!(kind = "policy", %err, "WARN LKG_LOAD"),
            }
        }
        let datasets_path = dir.join("datasets.lkg");
        match load_datasets_lkg_file(&datasets_path) {
            Ok(ds) => {
                tracing::info!(
                    kind = "datasets",
                    entries = ds.total_entries(),
                    "LKG_LOADED"
                );
                loaded_datasets = ds;
            }
            Err(thunderwall_policy::LkgError::Io(err))
                if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => tracing::warn!(kind = "datasets", %err, "WARN LKG_LOAD"),
        }
    }
    let policy = if let Some(snap) = lkg_policy {
        snap
    } else {
        let cidrs: &[String] = if include_stage0_rules {
            &cfg.deny_cidrs
        } else {
            &[]
        };
        let tags: &[std::net::Ipv4Addr] = if include_stage0_rules {
            &cfg.deny_tag_ips
        } else {
            &[]
        };
        compile_policy(
            &cfg.deny_snis,
            cidrs,
            tags,
            cfg.deny_ssh,
            cfg.default_action,
        )?
    };
    live_control::warn_policy_diagnostics(&policy);
    Ok(InitialState {
        lkg_version,
        policy,
        datasets: loaded_datasets,
    })
}

fn build_nft_render_config(cfg: &Config, allow_gen: u32) -> Result<NftRenderConfig, String> {
    let mode = match cfg.mode {
        DeployMode::Host => NftMode::Host {
            iface: cfg.iface.clone(),
            mgmt_tcp_ports: cfg.allow_mgmt_ports.clone(),
        },
        DeployMode::SideRouter => NftMode::SideRouter {
            iface: cfg
                .iface
                .clone()
                .ok_or_else(|| "--mode side-router requires --iface".to_owned())?,
            snat_ipv4: !cfg.no_snat,
        },
        DeployMode::Inline | DeployMode::Span => {
            return Err("nftables config is only valid in host or side-router mode".to_owned());
        }
    };
    Ok(NftRenderConfig {
        table_name: cfg.nft_table.clone(),
        mode,
        nfq_base: cfg.nfq_base,
        queues: cfg.queues,
        fail_mode: cfg.fail_mode,
        allow_gen,
    })
}

fn bump_nfq_allow_gen(
    cfg: &Config,
    allow_gen: &std::sync::atomic::AtomicU32,
) -> Result<(), String> {
    let next = next_allow_gen(allow_gen.load(Ordering::Relaxed));
    allow_gen.store(next, Ordering::Relaxed);
    if cfg.manage_nft {
        let script = render_nft_ruleset(&build_nft_render_config(cfg, next)?)?;
        apply_nft_ruleset(&script)?;
    }
    Ok(())
}

fn spawn_all_nfq_workers(
    cfg: &Config,
    policy_arc: &Arc<PolicySnapshot>,
    datasets_arc: &Arc<LiveDataSetStore>,
    allow_gen: &Arc<std::sync::atomic::AtomicU32>,
    shutdown: &Arc<AtomicBool>,
    #[cfg(feature = "rpc")] telemetry_ring_shared: Option<&Arc<DualTelemetryRing>>,
) -> Result<Vec<WorkerHandle>, Box<dyn std::error::Error>> {
    #[cfg(feature = "wasm-aot")]
    let wasm_bundle = load_wasm_bundle(cfg)?;

    let mut workers = Vec::with_capacity(cfg.queues as usize);
    for q in 0..cfg.queues {
        let cpu_id = cfg
            .cpus
            .as_ref()
            .and_then(|list| list.get(q as usize).copied());
        workers.push(spawn_nfq_worker(NfqWorkerParams {
            common: CommonWorkerConfig {
                worker_id: q,
                cpu_id,
                send_rst: cfg.send_rst,
                eager_tls_fingerprints: cfg.eager_tls_fingerprints,
                initial_policy: Arc::clone(policy_arc),
                initial_datasets: Arc::clone(datasets_arc),
                shutdown: Arc::clone(shutdown),
                #[cfg(feature = "rpc")]
                telemetry_ring: telemetry_ring_shared.cloned(),
                #[cfg(feature = "wasm-aot")]
                wasm_plugins: wasm_bundle.clone(),
            },
            queue_num: cfg.nfq_base + q as u16,
            fail_mode: cfg.fail_mode,
            allow_gen: Arc::clone(allow_gen),
        })?);
    }
    Ok(workers)
}

fn apply_nfq_watch_event(
    cfg: &Config,
    workers: &[WorkerHandle],
    allow_gen: &std::sync::atomic::AtomicU32,
    event: thunderwall_loader::file_reload::FileReloadEvent,
) {
    for warning in event.warnings {
        tracing::warn!("WARN WATCH_RELOAD {warning}");
    }
    if let Some(parsed) = event.rules {
        let rule_count = parsed.snapshot.rule_count();
        let default_action = parsed.snapshot.default_action();
        let snap_arc = Arc::new(parsed.snapshot);
        live_control::warn_policy_diagnostics(&snap_arc);
        worker::broadcast_policy(workers, &snap_arc, Duration::from_secs(2));
        if parsed.evict_existing
            && let Err(err) = bump_nfq_allow_gen(cfg, allow_gen)
        {
            tracing::warn!(%err, "WARN NFQ_EVICT");
        }
        if let Some(dir) = cfg.lkg_dir.as_deref()
            && let Err(err) = save_lkg_atomic(
                &dir.join("policy.lkg"),
                "watch-dir",
                default_action,
                snap_arc.source_rules(),
            )
        {
            tracing::warn!(kind = "policy", %err, "WARN LKG_SAVE");
        }
        println!(
            "WATCH_POLICY rules={rule_count} evict={}",
            parsed.evict_existing
        );
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
    if event.ip_tag_v4.is_some() || event.stage0_deny.is_some() {
        tracing::warn!(
            mode = cfg.mode.as_str(),
            "WARN WATCH_DATASET unsupported; encode IP/CIDR rules in rules.conf"
        );
    }
}

#[cfg(feature = "rpc")]
fn handle_nfq_patch_dataset_cmd(
    cfg: &Config,
    workers: &[WorkerHandle],
    allow_gen: &std::sync::atomic::AtomicU32,
    datasets: &mut LiveDataSetStore,
    cmd: &PatchCmdArgs,
) -> Result<PatchHookResult, HookError> {
    let ds_kind = match &cmd.kind {
        DataSetPatchKind::Domain { set_id } => (LiveDataSetKind::Domain, set_id),
        DataSetPatchKind::Ja4 { set_id } => (LiveDataSetKind::Ja4, set_id),
        _ => {
            return Err(HookError::new(
                "UNIMPLEMENTED",
                "Stage 0 eBPF dataset patches are unavailable in NFQUEUE modes",
            ));
        }
    };
    let up: Vec<String> = cmd.upserts.iter().map(|(k, _)| k.clone()).collect();
    datasets
        .apply_patch(ds_kind.1, ds_kind.0, &up, &cmd.deletes, cmd.replace_all)
        .map_err(|e| HookError::new("INVALID_ARGUMENT", e))?;
    worker::broadcast_datasets(workers, &Arc::new(datasets.clone()), Duration::from_secs(2));
    if cmd.evict_existing
        && let Err(err) = bump_nfq_allow_gen(cfg, allow_gen)
    {
        tracing::warn!(%err, "WARN NFQ_EVICT");
    }
    if let Some(dir) = cfg.lkg_dir.as_deref()
        && let Err(err) = save_datasets_lkg_atomic(&dir.join("datasets.lkg"), datasets)
    {
        tracing::warn!(kind = "datasets", %err, "WARN LKG_SAVE");
    }
    Ok(PatchHookResult {
        applied_upserts: u32::try_from(up.len()).unwrap_or(u32::MAX),
        applied_deletes: u32::try_from(cmd.deletes.len()).unwrap_or(u32::MAX),
        evicted_flows: 0,
    })
}

#[cfg(feature = "rpc")]
fn drain_nfq_rpc_cmds(
    cfg: &Config,
    session: &RpcSession,
    workers: &[WorkerHandle],
    allow_gen: &std::sync::atomic::AtomicU32,
    datasets: &mut LiveDataSetStore,
) {
    let watch_dir_owns_policy = cfg.watch_dir.is_some();
    while let Ok(cmd) = session.cmd_rx.try_recv() {
        match cmd {
            ControlCmd::ApplyPolicy {
                version,
                snapshot,
                evict_existing,
                reply,
                ..
            } => {
                if watch_dir_owns_policy {
                    let _ = reply.send(Err(HookError::new(
                        "FAILED_PRECONDITION",
                        "ApplyRuleSet is disabled while --watch-dir owns policy",
                    )));
                    continue;
                }
                live_control::warn_policy_diagnostics(&snapshot);
                worker::broadcast_policy(workers, &snapshot, Duration::from_secs(2));
                if evict_existing && let Err(err) = bump_nfq_allow_gen(cfg, allow_gen) {
                    tracing::warn!(%err, "WARN NFQ_EVICT");
                }
                if let Some(dir) = cfg.lkg_dir.as_deref()
                    && let Err(err) = save_lkg_atomic(
                        &dir.join("policy.lkg"),
                        &version,
                        snapshot.default_action(),
                        snapshot.source_rules(),
                    )
                {
                    tracing::warn!(kind = "policy", %err, "WARN LKG_SAVE");
                }
                let _ = reply.send(Ok(0));
            }
            ControlCmd::UpsertOverride { reply, .. } => {
                let _ = reply.send(Err(HookError::new(
                    "UNIMPLEMENTED",
                    "UpsertFlowOverride is unavailable in NFQUEUE modes",
                )));
            }
            ControlCmd::PatchDataSet {
                kind,
                upserts,
                deletes,
                replace_all,
                evict_existing,
                reply,
            } => {
                let res = handle_nfq_patch_dataset_cmd(
                    cfg,
                    workers,
                    allow_gen,
                    datasets,
                    &PatchCmdArgs {
                        kind,
                        upserts,
                        deletes,
                        replace_all,
                        evict_existing,
                    },
                );
                let _ = reply.send(res);
            }
        }
    }
}

#[cfg(feature = "rpc")]
fn update_nfq_rpc_metrics(session: &RpcSession, workers: &[WorkerHandle], tick_ns: u64) {
    session.state.set_rss_bytes(live_control::read_rss_bytes());
    let statuses = build_worker_statuses(session, workers, tick_ns);
    session.state.set_workers(statuses);
}

fn shutdown_nfq_daemon(
    cfg: &Config,
    shutdown: &AtomicBool,
    workers: Vec<WorkerHandle>,
    #[cfg(feature = "rpc")] rpc_session: Option<RpcSession>,
    stop_reason: &str,
) {
    shutdown.store(true, Ordering::Relaxed);
    let (mut rx_total, mut tx_total, mut drop_total) = (0u64, 0u64, 0u64);
    for w in workers {
        rx_total += w.counters.rx_packets.load(Ordering::Relaxed);
        tx_total += w.counters.tx_packets.load(Ordering::Relaxed);
        drop_total += w.counters.drop_packets.load(Ordering::Relaxed);
        match w.join.join() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::error!(nfq_worker = w.worker_id, exit_err = %err, "WARN nfq_worker exit error");
            }
            Err(_) => tracing::error!(nfq_worker = w.worker_id, "WARN nfq_worker panicked"),
        }
    }
    #[cfg(feature = "rpc")]
    if let Some(session) = rpc_session {
        session.handle.shutdown();
    }
    if cfg.manage_nft
        && !cfg.keep_nft_on_exit
        && let Err(err) = delete_nft_table(&cfg.nft_table)
    {
        tracing::warn!(table = %cfg.nft_table, %err, "WARN NFT_DELETE");
    }
    println!("STOP reason={stop_reason} rx={rx_total} tx={tx_total} drop={drop_total}");
}

struct NftTableGuard {
    table: String,
    armed: bool,
}

impl NftTableGuard {
    fn new(table: String, armed: bool) -> Self {
        Self { table, armed }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for NftTableGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = delete_nft_table(&self.table);
        }
    }
}

struct WorkerShutdownGuard {
    shutdown: Arc<AtomicBool>,
}

impl Drop for WorkerShutdownGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
    }
}

struct BpfUnpinGuard<'a> {
    pin_dir: &'a Path,
    pin_a: &'a Path,
    pin_b: &'a Path,
    armed: bool,
}

impl BpfUnpinGuard<'_> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for BpfUnpinGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(self.pin_a);
            let _ = std::fs::remove_file(self.pin_b);
            let _ = map_pin::unpin_all_maps(self.pin_dir);
        }
    }
}

fn install_nfq_nft_guard(
    cfg: &Config,
) -> Result<Option<NftTableGuard>, Box<dyn std::error::Error>> {
    if !cfg.manage_nft {
        return Ok(None);
    }
    let script = render_nft_ruleset(&build_nft_render_config(cfg, 1)?)?;
    apply_nft_ruleset(&script)?;
    Ok(Some(NftTableGuard::new(
        cfg.nft_table.clone(),
        !cfg.keep_nft_on_exit,
    )))
}

fn init_nfq_reloader(
    cfg: &Config,
    workers: &[WorkerHandle],
    allow_gen: &std::sync::atomic::AtomicU32,
) -> Result<Option<DirReloader>, Box<dyn std::error::Error>> {
    match cfg.watch_dir.clone() {
        Some(dir) => {
            let mut r = DirReloader::new(dir, WATCH_POLL_INTERVAL)?;
            if let Some(ev) = r.poll()? {
                apply_nfq_watch_event(cfg, workers, allow_gen, ev);
            }
            Ok(Some(r))
        }
        None => Ok(None),
    }
}

fn run_nfqueue_daemon(
    #[cfg(feature = "rpc")] cfg: &mut Config,
    #[cfg(not(feature = "rpc"))] cfg: &Config,
    shutdown: &Arc<AtomicBool>,
) -> Result<(), Box<dyn std::error::Error>> {
    if cfg.mode == DeployMode::SideRouter
        && let Some(iface) = cfg.iface.as_deref()
    {
        for warning in check_side_router_sysctls(iface)? {
            tracing::warn!("WARN SYSCTL {warning}");
        }
    }
    let init = load_cold_start_lkg(cfg)?;
    #[cfg(feature = "rpc")]
    let lkg_version = init.lkg_version;
    let policy_arc = Arc::new(init.policy);
    #[cfg(feature = "rpc")]
    let mut datasets_store = init.datasets.clone();
    let datasets_arc = Arc::new(init.datasets);
    let allow_gen = Arc::new(std::sync::atomic::AtomicU32::new(1));

    #[cfg(feature = "rpc")]
    let rpc_session =
        maybe_start_rpc_session(cfg.rpc.take(), cfg.default_action, lkg_version.as_deref())?;
    let workers = spawn_all_nfq_workers(
        cfg,
        &policy_arc,
        &datasets_arc,
        &allow_gen,
        shutdown,
        #[cfg(feature = "rpc")]
        rpc_session.as_ref().map(|s| &s.ring),
    )?;
    let _shutdown_guard = WorkerShutdownGuard {
        shutdown: Arc::clone(shutdown),
    };

    let mut nft_guard = install_nfq_nft_guard(cfg)?;
    let mut reloader = init_nfq_reloader(cfg, &workers, &allow_gen)?;

    println!(
        "READY mode={} iface={} queues={} nfq_base={} nft_table={} manage_nft={}",
        cfg.mode.as_str(),
        cfg.iface.as_deref().unwrap_or("any"),
        cfg.queues,
        cfg.nfq_base,
        cfg.nft_table,
        cfg.manage_nft
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());

    let start = Instant::now();
    let mut last_watch_poll = Instant::now();
    let mut last_ctrl_tick = Instant::now();
    let stop_reason = loop {
        if shutdown.load(Ordering::Relaxed) {
            break "signal";
        }
        if let Some(secs) = cfg.max_seconds
            && start.elapsed() >= Duration::from_secs(secs)
        {
            break "timeout";
        }
        #[cfg(feature = "rpc")]
        if let Some(session) = rpc_session.as_ref() {
            drain_nfq_rpc_cmds(cfg, session, &workers, &allow_gen, &mut datasets_store);
        }
        if let Some(r) = reloader.as_mut()
            && last_watch_poll.elapsed() >= r.poll_interval()
        {
            match r.poll() {
                Ok(Some(ev)) => apply_nfq_watch_event(cfg, &workers, &allow_gen, ev),
                Ok(None) => {}
                Err(err) => tracing::warn!(%err, "WARN WATCH_POLL"),
            }
            last_watch_poll = Instant::now();
        }
        #[cfg(feature = "rpc")]
        if last_ctrl_tick.elapsed() >= CONTROL_TICK_INTERVAL {
            if let Some(session) = rpc_session.as_ref() {
                let tick_ns = clock_monotonic_ns()?;
                update_nfq_rpc_metrics(session, &workers, tick_ns);
            }
            last_ctrl_tick = Instant::now();
        }
        #[cfg(not(feature = "rpc"))]
        let _ = &mut last_ctrl_tick;
        std::thread::sleep(COORDINATOR_SLEEP);
    };

    if let Some(guard) = nft_guard.as_mut() {
        guard.disarm();
    }
    shutdown_nfq_daemon(
        cfg,
        shutdown,
        workers,
        #[cfg(feature = "rpc")]
        rpc_session,
        stop_reason,
    );
    Ok(())
}

fn run_xdp_daemon(
    #[cfg(feature = "rpc")] mut cfg: Config,
    #[cfg(not(feature = "rpc"))] cfg: Config,
    shutdown: &Arc<AtomicBool>,
) -> Result<(), Box<dyn std::error::Error>> {
    let init = load_cold_start_lkg(&cfg)?;
    #[cfg(feature = "rpc")]
    let lkg_version = init.lkg_version;
    let initial_policy = init.policy;
    let initial_datasets = init.datasets;
    let evict_policy = initial_policy.clone();
    let policy_arc = Arc::new(initial_policy);
    #[cfg(feature = "rpc")]
    let datasets_store = initial_datasets.clone();
    let datasets_arc = Arc::new(initial_datasets);

    let ifindex_a = if_nametoindex(&cfg.iface_a)?;
    let ifindex_b = if_nametoindex(&cfg.iface_b)?;
    let mtu = check_iface_mtu_parity(&cfg.iface_a, &cfg.iface_b)?;
    let maps_dir = map_pin::maps_pin_dir(&cfg.pin_dir);
    let mut loaded = load_pinned_bpf(&cfg, &maps_dir)?;

    prepopulate_stage0_maps(&mut loaded.bpf, &cfg, ifindex_a, ifindex_b)?;
    let mut promisc_a = enable_promisc_guard(&cfg.iface_a, cfg.no_promisc)?;
    let mut promisc_b = enable_promisc_guard(&cfg.iface_b, cfg.no_promisc)?;
    let queue_pairs = bind_queue_pairs(&mut loaded.bpf, &cfg, mtu)?;
    let (live, override_tracker) = prepare_live_maps(
        &mut loaded.bpf,
        &cfg,
        loaded.existing_global_cfg,
        loaded.has_bypass_flow,
        ifindex_a,
        ifindex_b,
    )?;

    let syscall_evict = load_syscall_evict(&maps_dir);
    let (pin_a, pin_b) =
        load_and_attach_xdp(&mut loaded.bpf, &cfg, &mut promisc_a, &mut promisc_b)?;
    let mut bpf_unpin_guard = BpfUnpinGuard {
        pin_dir: &cfg.pin_dir,
        pin_a: &pin_a,
        pin_b: &pin_b,
        armed: cfg.unpin_on_exit,
    };

    #[cfg(feature = "rpc")]
    let rpc_session =
        maybe_start_rpc_session(cfg.rpc.take(), cfg.default_action, lkg_version.as_deref())?;
    let shared = SharedWorkerCtx {
        maps_dir: &maps_dir,
        egress_l3_mtu: usize::from(mtu),
        policy_arc: &policy_arc,
        datasets_arc: &datasets_arc,
        shutdown,
    };
    let workers = spawn_all_workers(
        &cfg,
        queue_pairs,
        &shared,
        #[cfg(feature = "rpc")]
        rpc_session.as_ref().map(|s| &s.ring),
    )?;
    let _shutdown_guard = WorkerShutdownGuard {
        shutdown: Arc::clone(shutdown),
    };

    print_ready(&cfg, ifindex_a, ifindex_b, &pin_a, &pin_b);

    let watch_dir_owns_policy = cfg.watch_dir.is_some();
    let lkg_dir = cfg.lkg_dir.clone();
    let mut ctx = CoordinatorCtx {
        max_seconds: cfg.max_seconds,
        live,
        override_tracker,
        evict_policy,
        dir_reloader: None,
        syscall_evict,
        workers,
        watch_dir_owns_policy,
        lkg_dir,
        #[cfg(feature = "rpc")]
        datasets_store,
        #[cfg(feature = "rpc")]
        rpc_session,
    };
    attach_dir_reloader(cfg.watch_dir, &mut ctx)?;
    let (stop_reason, arp_total) = run_coordinator_loop(&mut ctx, shutdown)?;
    bpf_unpin_guard.disarm();
    shutdown_and_cleanup(
        ctx,
        shutdown,
        stop_reason,
        arp_total,
        CleanupTargets {
            pin_dir: &cfg.pin_dir,
            pin_a: &pin_a,
            pin_b: &pin_b,
            iface_a: &cfg.iface_a,
            iface_b: &cfg.iface_b,
            promisc_a,
            promisc_b,
            unpin_on_exit: cfg.unpin_on_exit,
        },
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();
    #[cfg(feature = "rpc")]
    let mut cfg = cli::parse_args()?;
    #[cfg(not(feature = "rpc"))]
    let cfg = cli::parse_args()?;
    if cfg.print_nft {
        print!(
            "{}",
            render_nft_ruleset(&build_nft_render_config(&cfg, 1)?)?
        );
        return Ok(());
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    install_shutdown_handlers(&shutdown)?;
    if cfg.mode.is_nfqueue() {
        #[cfg(feature = "rpc")]
        return run_nfqueue_daemon(&mut cfg, &shutdown);
        #[cfg(not(feature = "rpc"))]
        return run_nfqueue_daemon(&cfg, &shutdown);
    }
    run_xdp_daemon(cfg, &shutdown)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wildcard_rule(priority: u32, id: &str, action: RuleAction) -> RuleSpec {
        RuleSpec {
            priority,
            id: id.to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: Vec::new(),
            dst_ports: Vec::new(),
            cel_expr: "true".to_owned(),
            action,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        }
    }

    #[test]
    fn shutdown_signal_handler_sets_atomic_flag() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let ids = register_shutdown_signals(&shutdown, &[signal_hook::consts::SIGUSR1])
            .expect("register SIGUSR1");
        assert!(!shutdown.load(Ordering::Relaxed));
        // SAFETY: `SIGUSR1` is registered above to set `shutdown` via `signal_hook::flag::register`.
        assert_eq!(unsafe { libc::raise(signal_hook::consts::SIGUSR1) }, 0);
        assert!(shutdown.load(Ordering::Relaxed));
        for id in ids {
            signal_hook::low_level::unregister(id);
        }
    }

    #[test]
    fn worker_shutdown_guard_sets_flag_on_drop() {
        let shutdown = Arc::new(AtomicBool::new(false));
        {
            let _guard = WorkerShutdownGuard {
                shutdown: Arc::clone(&shutdown),
            };
            assert!(!shutdown.load(Ordering::Acquire));
        }
        assert!(shutdown.load(Ordering::Acquire));
    }

    #[test]
    fn nft_table_guard_disarms_cleanly() {
        let mut guard = NftTableGuard::new("thunderwall_test_guard".to_owned(), true);
        assert!(guard.armed);
        guard.disarm();
        assert!(!guard.armed);
    }

    #[test]
    fn bpf_unpin_guard_removes_pins_and_maps_only_when_armed() {
        let base = std::env::temp_dir().join(format!("tw-bpf-unpin-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let maps_dir = map_pin::maps_pin_dir(&base);
        std::fs::create_dir_all(&maps_dir).unwrap();
        let pin_a = base.join("xdp_a");
        let pin_b = base.join("xdp_b");
        let map_file = maps_dir.join("GLOBAL_CFG");
        std::fs::write(&pin_a, b"a").unwrap();
        std::fs::write(&pin_b, b"b").unwrap();
        std::fs::write(&map_file, b"m").unwrap();

        {
            let _guard = BpfUnpinGuard {
                pin_dir: &base,
                pin_a: &pin_a,
                pin_b: &pin_b,
                armed: false,
            };
        }
        assert!(pin_a.exists() && pin_b.exists() && map_file.exists());

        {
            let mut guard = BpfUnpinGuard {
                pin_dir: &base,
                pin_a: &pin_a,
                pin_b: &pin_b,
                armed: true,
            };
            guard.disarm();
        }
        assert!(pin_a.exists() && pin_b.exists() && map_file.exists());

        {
            let _guard = BpfUnpinGuard {
                pin_dir: &base,
                pin_a: &pin_a,
                pin_b: &pin_b,
                armed: true,
            };
        }
        assert!(!pin_a.exists() && !pin_b.exists() && !map_file.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn policy_diagnostic_warnings_reports_wildcard_and_shadowed() {
        let rules: Vec<RuleSpec> = (0..=thunderwall_policy::WILDCARD_RULE_WARN_THRESHOLD)
            .map(|i| wildcard_rule(i as u32 + 1, &format!("r{i}"), RuleAction::Allow))
            .collect();
        let snap = PolicyCompiler::compile(&rules, RuleAction::Allow).unwrap();
        let warnings = live_control::policy_diagnostic_warnings(&snap);
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with("WARN POLICY_WILDCARD "))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with("WARN POLICY_SHADOWED "))
        );
    }
}
