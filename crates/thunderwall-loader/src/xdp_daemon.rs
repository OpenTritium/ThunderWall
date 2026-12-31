//! XDP / `AF_XDP` multi-queue coordinator daemon for `inline` and `span` deployment modes.

use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use aya::Ebpf;
use aya::maps::lpm_trie::Key as LpmKey;
use aya::maps::{Array, DevMap, HashMap, LpmTrie, RingBuf, XskMap};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::xdp::XdpLink;
use aya::programs::{Xdp, XdpMode};
#[cfg(feature = "rpc")]
use thunderwall_api::TelemetryHub;
use thunderwall_common::{
    FRAG_SLOT_INGRESS, GlobalCfg, IpCidr, L2_FLAG_ALLOW_LLDP_A, L2_FLAG_ALLOW_LLDP_B,
    L2_FLAG_ALLOW_STP_A, L2_FLAG_ALLOW_STP_B, L3Mtu, WorkerState, XdpDeployMode,
};
use thunderwall_engine::InspectionSnapshot;
use thunderwall_io::afxdp_abi::{AfXdpConfig, MAX_MTU, ValidatedAfXdpConfig, XdpBindMode};
use thunderwall_io::afxdp_linux::{
    AfXdpSocket, PromiscGuard, UmemRegion, clock_monotonic_ns, if_nametoindex, iface_mtu,
};
use thunderwall_io::umem::FramePool;
use thunderwall_loader::cli::{Config, MAX_QUEUES_PER_PORT, XdpConfig};
use thunderwall_loader::control_bridge::{
    OverrideTracker, PodAllow, PodBlock, PodGlobalCfg, PodKey,
};
use thunderwall_loader::live_control::{Coordinator, LiveControlMaps, XdpBackend};
use thunderwall_loader::map_pin::{self, required_map, required_map_mut, take_required_map};
#[cfg(feature = "rpc")]
use thunderwall_loader::rpc_runtime::RpcRuntimeConfig;
use thunderwall_loader::syscall_evict::SyscallEvictProg;
use thunderwall_loader::worker::{
    self, CommonWorkerConfig, FragmentPort, FragmentRouter, FragmentWorker, L1WorkerParams,
    PodWorkerState, WorkerHandle,
};

#[cfg(feature = "wasm-aot")]
use crate::daemon_common::load_wasm_bundle;
use crate::daemon_common::{
    BpfUnpinGuard, CONTROL_TICK_INTERVAL, COORDINATOR_SLEEP, FLOW_IDLE_TIMEOUT_SEC, RING_DEPTH,
    UMEM_FRAMES, WatchLoop, WorkerShutdownGuard, drive_control, init_dir_reloader,
    load_cold_start_lkg,
};
#[cfg(feature = "rpc")]
use crate::daemon_common::{RpcSession, maybe_start_rpc_session};

const fn xdp_deploy_mode_str(mode: XdpDeployMode) -> &'static str {
    match mode {
        XdpDeployMode::Inline => "inline",
        XdpDeployMode::PassiveSpan => "span",
    }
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
    for q in 0..cfg.queues.get() {
        q2w.set(q, &q, 0)?;
        q2w.set(MAX_QUEUES_PER_PORT + q, &q, 0)?;
    }

    if !cfg.deny_cidrs.is_empty() {
        let mut deny_v4 = Vec::new();
        let mut deny_v6 = Vec::new();
        for &cidr in &cfg.deny_cidrs {
            match cidr {
                IpCidr::V4(c) => deny_v4.push((u32::from(c.prefix_len()), c.octets())),
                IpCidr::V6(c) => deny_v6.push((u32::from(c.prefix_len()), c.octets())),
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
    xdp: &XdpConfig,
    mtu: L3Mtu,
) -> Result<Vec<QueuePair>, Box<dyn std::error::Error>> {
    let xdp_cfg = ValidatedAfXdpConfig::new(AfXdpConfig {
        mtu_a: mtu.get(),
        mtu_b: mtu.get(),
        chunk_size: 4096,
        ring_depth: RING_DEPTH,
        total_rx_rings: 2,
        umem_frames: UMEM_FRAMES,
        bind_mode: XdpBindMode::Copy,
    })?;
    let queues = cfg.queues.get();
    let mut queue_pairs = Vec::with_capacity(queues as usize);
    let mut xskmap: XskMap<_> = XskMap::try_from(required_map_mut(bpf, "XSKMAP")?)?;
    for q in 0..queues {
        let umem = UmemRegion::allocate(&xdp_cfg)?;
        let pool = FramePool::new(UMEM_FRAMES as usize, xdp_cfg.chunk_size())?;
        let sock_a = AfXdpSocket::bind(xdp.iface_a.as_str(), q, &xdp_cfg, Arc::clone(&umem), None)?;
        let sock_b = AfXdpSocket::bind(
            xdp.iface_b.as_str(),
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

fn build_cli_global_cfg(
    cfg: &Config,
    xdp: &XdpConfig,
    ifindex_a: u32,
    ifindex_b: u32,
) -> PodGlobalCfg {
    let mut l2_flags = 0u32;
    if xdp.allow_stp {
        l2_flags |= L2_FLAG_ALLOW_STP_A | L2_FLAG_ALLOW_STP_B;
    }
    if xdp.allow_lldp {
        l2_flags |= L2_FLAG_ALLOW_LLDP_A | L2_FLAG_ALLOW_LLDP_B;
    }
    PodGlobalCfg(GlobalCfg {
        override_active_mask: 0,
        default_fail_mode: cfg.fail_mode as u32,
        ifindex_a,
        ifindex_b,
        deploy_mode: xdp.deploy_mode as u32,
        l2_flags,
        frag_xsk_slot: FRAG_SLOT_INGRESS,
        reserved: 0,
    })
}

struct SharedWorkerCtx<'a> {
    maps_dir: &'a Path,
    egress_l3_mtu: L3Mtu,
    initial: &'a InspectionSnapshot,
    shutdown: &'a Arc<AtomicBool>,
}

struct XdpWorkers {
    inspection: Vec<WorkerHandle>,
    reassembly: Option<FragmentWorker>,
}

fn spawn_all_workers(
    cfg: &Config,
    xdp: &XdpConfig,
    queue_pairs: Vec<QueuePair>,
    shared: &SharedWorkerCtx<'_>,
    #[cfg(feature = "rpc")] telemetry: Option<&TelemetryHub>,
) -> Result<XdpWorkers, Box<dyn std::error::Error>> {
    let maps_dir = shared.maps_dir;
    let egress_l3_mtu = shared.egress_l3_mtu;
    let shutdown = shared.shutdown;
    let deploy_mode = xdp.deploy_mode;
    let queues = cfg.queues.get();
    let mut router = xdp.frag_worker.then(FragmentRouter::default);

    #[cfg(feature = "wasm-aot")]
    let wasm_bundle = load_wasm_bundle(cfg)?;

    let mut workers = Vec::with_capacity(queues as usize);
    for (q, (sock_a, sock_b, pool)) in queue_pairs.into_iter().enumerate() {
        let cpu_id = cfg.cpus.as_ref().and_then(|list| list.get(q).copied());
        workers.push(worker::spawn_l1_worker(
            L1WorkerParams {
                common: CommonWorkerConfig {
                    worker_id: q as u32,
                    cpu_id,
                    send_rst: cfg.send_rst,
                    eager_tls_fingerprints: cfg.eager_tls_fingerprints,
                    shutdown: Arc::clone(shutdown),
                    #[cfg(feature = "rpc")]
                    telemetry_ring: telemetry.map(|hub| Arc::clone(&hub.workers()[q])),
                    #[cfg(feature = "wasm-aot")]
                    wasm_plugins: wasm_bundle.clone(),
                },
                maps_dir: maps_dir.to_path_buf(),
                deploy_mode,
                egress_l3_mtu,
                sock_a,
                sock_b,
                pool,
                fragments: router
                    .as_mut()
                    .map_or_else(FragmentPort::local, FragmentRouter::port),
            },
            shared.initial.clone(),
        )?);
    }
    let workers = worker::StartingWorker::wait_all(workers)?;
    let reassembly = if let Some(router) = router {
        let cpu_id = cfg
            .cpus
            .as_ref()
            .and_then(|list| list.get(queues as usize).copied());
        Some(router.spawn(queues, cpu_id, Arc::clone(&workers[0].counters))?)
    } else {
        None
    };
    Ok(XdpWorkers {
        inspection: workers,
        reassembly,
    })
}

struct LiveMaps {
    control_maps: LiveControlMaps,
    allow_map: HashMap<aya::maps::MapData, PodKey, PodAllow>,
    block_map: HashMap<aya::maps::MapData, PodKey, PodBlock>,
    arp_rb: RingBuf<aya::maps::MapData>,
}

fn prepare_live_maps(
    bpf: &mut Ebpf,
    cfg: &Config,
    xdp: &XdpConfig,
    existing_global_cfg: Option<PodGlobalCfg>,
    has_bypass_flow: bool,
    ifindex_a: u32,
    ifindex_b: u32,
) -> Result<(LiveMaps, OverrideTracker), Box<dyn std::error::Error>> {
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
        build_cli_global_cfg(cfg, xdp, ifindex_a, ifindex_b),
        override_tracker.active_mask(),
        control_maps.has_ip_tag_v4(),
        control_maps.has_bypass_cidrs(),
        has_bypass_flow,
    );
    control_maps.write_merged_global_cfg(&merged_cfg)?;

    let mut ws_map: Array<_, PodWorkerState> =
        Array::try_from(required_map_mut(bpf, "WORKER_STATE_MAP")?)?;
    for w in 0..cfg.queues.get() {
        ws_map.set(
            w,
            &PodWorkerState(WorkerState {
                // A reused map may still contain the previous daemon's heartbeat.
                // Only the owner can make its queue live after filling both rings.
                heartbeat_ns: 0,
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

/// Loads `thunderwall_xdp` into the kernel while `Ebpf` still owns all 23 relocated map FDs.
///
/// `aya` bakes raw integer map FDs into program bytecode during `EbpfLoader::load`, so calling
/// `prog.load()` before any map handle is taken and dropped prevents FD closure and reuse before
/// `BPF_PROG_LOAD`.
fn load_xdp_program(bpf: &mut Ebpf) -> Result<(), Box<dyn std::error::Error>> {
    let prog: &mut Xdp = bpf
        .program_mut("thunderwall_xdp")
        .ok_or("missing required eBPF program 'thunderwall_xdp'")?
        .try_into()?;
    prog.load()?;
    Ok(())
}

fn attach_xdp_program(
    bpf: &mut Ebpf,
    cfg: &Config,
    xdp: &XdpConfig,
    promisc_a: &mut Option<PromiscGuard>,
    promisc_b: &mut Option<PromiscGuard>,
) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let prog: &mut Xdp = bpf
        .program_mut("thunderwall_xdp")
        .ok_or("missing required eBPF program 'thunderwall_xdp'")?
        .try_into()?;
    let pin_a = attach_and_pin(prog, xdp.iface_a.as_str(), xdp.xdp_mode, &cfg.pin_dir)?;
    let pin_b = attach_and_pin(prog, xdp.iface_b.as_str(), xdp.xdp_mode, &cfg.pin_dir)?;
    if !xdp.unpin_on_exit {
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
    control: Coordinator<XdpBackend>,
    reassembly: Option<FragmentWorker>,
    arp_rb: RingBuf<aya::maps::MapData>,
    dir_reloader: Option<WatchLoop>,
    #[cfg(feature = "rpc")]
    rpc_session: Option<RpcSession>,
}

fn run_coordinator_loop(
    ctx: &mut CoordinatorCtx,
    shutdown: &AtomicBool,
) -> Result<(&'static str, u64), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let mut last_ctrl_tick = Instant::now();
    let mut arp_total = 0u64;

    let stop_reason = loop {
        if shutdown.load(Ordering::Relaxed) {
            break "signal";
        }
        if ctx
            .reassembly
            .as_ref()
            .is_some_and(FragmentWorker::is_finished)
        {
            break "fragment_worker_failed";
        }
        if let Some(secs) = ctx.max_seconds
            && start.elapsed() >= Duration::from_secs(secs)
        {
            break "timeout";
        }

        while let Some(item) = ctx.arp_rb.next() {
            arp_total += 1;
            tracing::info!(len = item.len(), "ARP_EVENT");
        }

        let tick_ns = clock_monotonic_ns()?;
        let now_sec = (tick_ns / 1_000_000_000) as u32;

        drive_control(
            &mut ctx.control,
            &mut ctx.dir_reloader,
            #[cfg(feature = "rpc")]
            ctx.rpc_session.as_mut(),
            tick_ns,
        );

        if last_ctrl_tick.elapsed() >= CONTROL_TICK_INTERVAL {
            let backend = &mut ctx.control.backend;
            match backend
                .override_tracker
                .reap_expired(&mut backend.maps, now_sec)
            {
                Ok((reaped, mask)) if reaped > 0 => {
                    println!("RPC_OVERRIDE_REAP count={reaped} mask=0x{mask:x}");
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
                Ok(_) => {}
                Err(err) => tracing::warn!(%err, "WARN RPC_OVERRIDE_REAP"),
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
    drop(ctx.reassembly);
    let totals = worker::join_workers(ctx.control.workers);
    #[cfg(feature = "rpc")]
    drop(ctx.rpc_session);
    println!("STOP reason={stop_reason} {totals} arp={arp_total}");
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

fn load_pinned_bpf(
    cfg: &Config,
    xdp: &XdpConfig,
    maps_dir: &Path,
) -> Result<LoadedBpf, Box<dyn std::error::Error>> {
    let obj_bytes = std::fs::read(&xdp.bpf_obj)?;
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

fn print_ready(
    cfg: &Config,
    xdp: &XdpConfig,
    ifindex_a: u32,
    ifindex_b: u32,
    pin_a: &Path,
    pin_b: &Path,
) {
    let mode = xdp_deploy_mode_str(xdp.deploy_mode);
    println!(
        "READY iface_a={}({ifindex_a}) iface_b={}({ifindex_b}) mode={mode} fail_mode={:?} default_action={:?} queues={} frag_worker={} pin_a={} pin_b={}",
        xdp.iface_a,
        xdp.iface_b,
        cfg.fail_mode,
        cfg.default_action,
        cfg.queues,
        xdp.frag_worker,
        pin_a.display(),
        pin_b.display()
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());
}

fn check_iface_mtu_parity(iface_a: &str, iface_b: &str) -> Result<L3Mtu, String> {
    let mtu_a = iface_mtu(iface_a).map_err(|e| format!("read MTU for '{iface_a}': {e}"))?;
    let mtu_b = iface_mtu(iface_b).map_err(|e| format!("read MTU for '{iface_b}': {e}"))?;
    if mtu_a != mtu_b {
        return Err(format!(
            "interface MTU mismatch: '{iface_a}'={mtu_a} != '{iface_b}'={mtu_b}"
        ));
    }
    if !(u32::from(L3Mtu::MIN)..=u32::from(MAX_MTU)).contains(&mtu_a) {
        return Err(format!(
            "interface MTU {mtu_a} on '{iface_a}'/'{iface_b}' is outside supported range {}..={MAX_MTU}",
            L3Mtu::MIN
        ));
    }
    L3Mtu::new(mtu_a as u16).ok_or_else(|| {
        format!(
            "interface MTU {mtu_a} on '{iface_a}'/'{iface_b}' is below minimum {}",
            L3Mtu::MIN
        )
    })
}

pub fn run_xdp_daemon(
    cfg: &Config,
    xdp: &XdpConfig,
    #[cfg(feature = "rpc")] rpc: Option<RpcRuntimeConfig>,
    shutdown: &Arc<AtomicBool>,
) -> Result<(), Box<dyn std::error::Error>> {
    let initial = load_cold_start_lkg(cfg)?;

    let ifindex_a = if_nametoindex(xdp.iface_a.as_str())?;
    let ifindex_b = if_nametoindex(xdp.iface_b.as_str())?;
    let mtu = check_iface_mtu_parity(xdp.iface_a.as_str(), xdp.iface_b.as_str())?;
    let maps_dir = map_pin::maps_pin_dir(&cfg.pin_dir);
    let mut loaded = load_pinned_bpf(cfg, xdp, &maps_dir)?;
    load_xdp_program(&mut loaded.bpf)?;

    prepopulate_stage0_maps(&mut loaded.bpf, cfg, ifindex_a, ifindex_b)?;
    let mut promisc_a = enable_promisc_guard(xdp.iface_a.as_str(), xdp.no_promisc)?;
    let mut promisc_b = enable_promisc_guard(xdp.iface_b.as_str(), xdp.no_promisc)?;
    let queue_pairs = bind_queue_pairs(&mut loaded.bpf, cfg, xdp, mtu)?;
    let (live, override_tracker) = prepare_live_maps(
        &mut loaded.bpf,
        cfg,
        xdp,
        loaded.existing_global_cfg,
        loaded.has_bypass_flow,
        ifindex_a,
        ifindex_b,
    )?;

    let syscall_evict = load_syscall_evict(&maps_dir);
    let (pin_a, pin_b) =
        attach_xdp_program(&mut loaded.bpf, cfg, xdp, &mut promisc_a, &mut promisc_b)?;
    let mut bpf_unpin_guard = BpfUnpinGuard {
        pin_dir: &cfg.pin_dir,
        pin_a: &pin_a,
        pin_b: &pin_b,
        armed: xdp.unpin_on_exit,
    };

    #[cfg(feature = "rpc")]
    let rpc_session = maybe_start_rpc_session(
        rpc,
        cfg.default_action,
        &initial,
        cfg.queues.get() as usize,
        Some(&live.control_maps),
    )?;
    let shared = SharedWorkerCtx {
        maps_dir: &maps_dir,
        egress_l3_mtu: mtu,
        initial: &initial,
        shutdown,
    };
    let _shutdown_guard = WorkerShutdownGuard {
        shutdown: Arc::clone(shutdown),
    };
    let workers = spawn_all_workers(
        cfg,
        xdp,
        queue_pairs,
        &shared,
        #[cfg(feature = "rpc")]
        rpc_session.as_ref().map(|s| s.ring.as_ref()),
    )?;
    let backend = XdpBackend {
        maps: live.control_maps,
        override_tracker,
        syscall_prog: syscall_evict,
        allow_map: live.allow_map,
        block_map: live.block_map,
        block_ttl_sec: FLOW_IDLE_TIMEOUT_SEC,
    };
    let mut control = Coordinator::new(
        backend,
        workers.inspection,
        initial,
        cfg.watch_dir.is_some(),
        cfg.lkg_dir.clone(),
    );
    let dir_reloader = init_dir_reloader(cfg.watch_dir.clone(), &mut control)?;
    let mut ctx = CoordinatorCtx {
        max_seconds: cfg.max_seconds,
        control,
        reassembly: workers.reassembly,
        arp_rb: live.arp_rb,
        dir_reloader,
        #[cfg(feature = "rpc")]
        rpc_session,
    };
    print_ready(cfg, xdp, ifindex_a, ifindex_b, &pin_a, &pin_b);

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
            iface_a: xdp.iface_a.as_str(),
            iface_b: xdp.iface_b.as_str(),
            promisc_a,
            promisc_b,
            unpin_on_exit: xdp.unpin_on_exit,
        },
    );
    Ok(())
}
