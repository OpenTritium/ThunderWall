//! Shared daemon startup, policy/LKG loading, RPC session wiring, and RAII cleanup guards.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "rpc")]
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[cfg(feature = "rpc")]
use thunderwall_api::TelemetryHub;
use thunderwall_engine::InspectionSnapshot;
use thunderwall_io::afxdp_linux::clock_monotonic_ns;
use thunderwall_io::parse::{IP_PROTO_TCP, IP_PROTO_UDP};
use thunderwall_loader::cli::Config;
use thunderwall_loader::file_reload::DirReloader;
use thunderwall_loader::live_control::{self, ControlBackend, Coordinator};
#[cfg(feature = "rpc")]
use thunderwall_loader::live_control::{LiveControlMaps, StatsSampler};
use thunderwall_loader::map_pin;
use thunderwall_loader::nft::{NftTableName, delete_nft_table};
#[cfg(feature = "rpc")]
use thunderwall_loader::rpc_runtime::{
    ChannelControlHook, ControlCmd, DEFAULT_CMD_QUEUE_CAPACITY, DEFAULT_CMD_TIMEOUT,
    RpcRuntimeConfig, RpcRuntimeHandle, spawn_rpc_runtime,
};
#[cfg(feature = "wasm-aot")]
use thunderwall_loader::wasm_bridge::WasmPluginBundle;
#[cfg(feature = "rpc")]
use thunderwall_loader::worker::WorkerHandle;
use thunderwall_policy::{
    IpCidr, LiveDataSetStore, PolicyCompiler, PolicySnapshot, PortRange, RuleAction, RuleMode,
    RuleSpec, load_datasets_lkg_file, load_lkg_file,
};
#[cfg(feature = "rpc")]
use thunderwall_rpc::{BindMode, EngineState, FlowStatsStatus, RuntimeStatus, WorkerStatus};

pub const RING_DEPTH: u32 = 256;
pub const UMEM_FRAMES: u32 = 2048; // 4 * 2 * 256
pub const CONTROL_TICK_INTERVAL: Duration = Duration::from_millis(250);
pub const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(500);
pub const COORDINATOR_SLEEP: Duration = Duration::from_millis(10);
#[cfg(feature = "rpc")]
const TELEMETRY_RING_CAPACITY: usize = 1024;
pub const FLOW_IDLE_TIMEOUT_SEC: u32 = 300;

pub fn init_tracing() {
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

pub fn install_shutdown_handlers(shutdown: &Arc<AtomicBool>) -> std::io::Result<()> {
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
    dst_ports: Vec<PortRange>,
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
    deny_cidrs: &[IpCidr],
    deny_tag_ips: &[std::net::Ipv4Addr],
    deny_ssh: bool,
    default_action: RuleAction,
) -> Result<PolicySnapshot, Box<dyn std::error::Error>> {
    let mut rules =
        Vec::with_capacity(deny_snis.len() + deny_cidrs.len() * 2 + deny_tag_ips.len() * 2 + 1);
    for (idx, cidr) in deny_cidrs.iter().enumerate() {
        let cidr_str = cidr.to_string();
        rules.push(RuleSpec {
            priority: 1,
            id: format!("deny-cidr-src-{idx}"),
            src_cidrs: vec![cidr_str.clone()],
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
            dst_cidrs: vec![cidr_str],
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
            vec![PortRange::single(443)],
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

#[cfg(feature = "rpc")]
pub struct RpcSession {
    // Rust drops fields in declaration order. Disconnect command senders
    // before joining the RPC runtime, including on early startup failures.
    pub cmd_rx: mpsc::Receiver<ControlCmd>,
    _handle: RpcRuntimeHandle,
    pub state: Arc<EngineState>,
    pub ring: Arc<TelemetryHub>,
    stats: Option<StatsSampler>,
    last_sample: Option<(Instant, u64, bool)>,
}

#[cfg(feature = "rpc")]
fn start_rpc_session(
    rpc_cfg: RpcRuntimeConfig,
    default_action: RuleAction,
    worker_count: usize,
    initial: &InspectionSnapshot,
    maps: Option<&LiveControlMaps>,
) -> Result<RpcSession, Box<dyn std::error::Error>> {
    let (cmd_tx, cmd_rx) = mpsc::sync_channel(DEFAULT_CMD_QUEUE_CAPACITY);
    let hook = Arc::new(ChannelControlHook::new(cmd_tx, DEFAULT_CMD_TIMEOUT));
    let ring = Arc::new(TelemetryHub::new(worker_count, TELEMETRY_RING_CAPACITY));
    let state = Arc::new(
        EngineState::default()
            .with_default_action(default_action)
            .with_hook(hook),
    );
    state.set_external_policy(
        initial.policy_version.as_deref().unwrap_or_default(),
        &initial.policy,
    );
    let sampler = maps
        .map(|maps| StatsSampler::spawn(maps, Arc::clone(&ring)))
        .transpose()?;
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
            r.controller,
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
        _handle: handle,
        state,
        ring,
        cmd_rx,
        stats: sampler,
        last_sample: None,
    })
}

#[cfg(feature = "rpc")]
pub fn maybe_start_rpc_session(
    rpc_cfg: Option<RpcRuntimeConfig>,
    default_action: RuleAction,
    initial: &InspectionSnapshot,
    worker_count: usize,
    maps: Option<&LiveControlMaps>,
) -> Result<Option<RpcSession>, Box<dyn std::error::Error>> {
    let Some(rpc_cfg) = rpc_cfg else {
        return Ok(None);
    };
    let session = start_rpc_session(rpc_cfg, default_action, worker_count, initial, maps)?;
    Ok(Some(session))
}

#[cfg(feature = "wasm-aot")]
pub fn load_wasm_bundle(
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

#[cfg(feature = "rpc")]
fn build_worker_statuses(
    session: &RpcSession,
    workers: &[WorkerHandle],
    tick_ns: u64,
) -> Vec<WorkerStatus> {
    workers
        .iter()
        .map(|w| {
            let ring = &session.ring.workers()[w.worker_id as usize];
            let hb = w.counters.last_heartbeat_ns.load(Ordering::Relaxed);
            WorkerStatus {
                worker_id: w.worker_id,
                snapshot_generation: w.counters.snapshot_generation.load(Ordering::Acquire),
                last_heartbeat_age_ms: tick_ns.saturating_sub(hb) / 1_000_000,
                overloaded: w.counters.overloaded.load(Ordering::Relaxed),
                rx_packets: w.counters.rx_packets.load(Ordering::Relaxed),
                tx_packets: w.counters.tx_packets.load(Ordering::Relaxed),
                drop_packets: w.counters.drop_packets.load(Ordering::Relaxed),
                verdict_errors: w.counters.verdict_errors.load(Ordering::Relaxed),
                tx_errors: w.counters.tx_errors.load(Ordering::Relaxed),
                offload_errors: w.counters.offload_errors.load(Ordering::Relaxed),
                rst_requested: w.counters.rst_requested.load(Ordering::Relaxed),
                rst_submitted: w.counters.rst_submitted.load(Ordering::Relaxed),
                fragments_buffered: w.counters.fragments_buffered.load(Ordering::Relaxed),
                fragment_drops: w.counters.fragment_drops.load(Ordering::Relaxed),
                active_flows: w.counters.active_flows.load(Ordering::Relaxed),
                stage2_flows: w.counters.stage2_flows.load(Ordering::Relaxed),
                pending_allows: w.counters.pending_allows.load(Ordering::Relaxed),
                reassembly_pages: w.counters.reassembly_pages.load(Ordering::Relaxed),
                dropped_low_prio_events: ring.dropped_low_total(),
                dropped_high_prio_events: ring.dropped_high_total(),
                ..WorkerStatus::default()
            }
        })
        .collect()
}

#[cfg(feature = "rpc")]
impl RpcSession {
    fn publish_runtime(
        &mut self,
        control: &Coordinator<impl ControlBackend>,
        watch: Option<&WatchLoop>,
        tick_ns: u64,
    ) {
        let generation = control.generation();
        let degraded = control.is_degraded()
            || watch.is_some_and(|watch| watch.failed)
            || control.workers.iter().any(|w| w.join.is_finished());
        if let Some((last, previous, was_degraded)) = self.last_sample
            && previous == generation
            && was_degraded == degraded
            && last.elapsed() < CONTROL_TICK_INTERVAL
        {
            return;
        }
        if watch.is_some()
            && self
                .last_sample
                .is_none_or(|(_, previous, _)| previous != generation)
        {
            let current = control.current();
            self.state.set_external_policy(
                current.policy_version.as_deref().unwrap_or_default(),
                &current.policy,
            );
        }
        let flow_stats = self.stats.as_ref().map(|sampler| {
            let stats = sampler.health();
            FlowStatsStatus {
                tracked: stats.tracked,
                overflow: stats.overflow,
                scan_errors: stats.errors,
                reaped: stats.reaped,
                last_scan_us: stats.scan_us,
                dropped_events: self.ring.control().dropped_low_total(),
                ..FlowStatsStatus::default()
            }
        });
        self.state.set_runtime_status(RuntimeStatus {
            workers: build_worker_statuses(self, &control.workers, tick_ns),
            active_overrides: control.backend.active_overrides(),
            degraded,
            snapshot_generation: generation,
            rss_bytes: live_control::read_rss_bytes(),
            flow_stats,
        });
        self.last_sample = Some((Instant::now(), generation, degraded));
    }
}

pub struct WatchLoop {
    reloader: DirReloader,
    last_poll: Instant,
    failed: bool,
}

impl WatchLoop {
    fn apply(
        &mut self,
        control: &mut Coordinator<impl ControlBackend>,
        now_sec: u32,
    ) -> std::io::Result<()> {
        let Some(pending) = self.reloader.poll()? else {
            return Ok(());
        };
        let event = pending.event();
        let ack = control.apply_file_reload_event(event, now_sec);
        if !pending.acknowledge(ack) {
            return Err(std::io::Error::other("watch changes not applied"));
        }
        Ok(())
    }
}

pub fn init_dir_reloader(
    watch_dir: Option<PathBuf>,
    control: &mut Coordinator<impl ControlBackend>,
) -> Result<Option<WatchLoop>, Box<dyn std::error::Error>> {
    let Some(dir) = watch_dir else {
        return Ok(None);
    };
    let mut watch = WatchLoop {
        reloader: DirReloader::new(dir, WATCH_POLL_INTERVAL)?,
        last_poll: Instant::now(),
        failed: false,
    };
    let now_sec = (clock_monotonic_ns()? / 1_000_000_000) as u32;
    watch.apply(control, now_sec)?;
    if control.installation_pending() {
        return Err("initial file policy is still awaiting installation or eviction".into());
    }
    Ok(Some(watch))
}

pub fn drive_control(
    control: &mut Coordinator<impl ControlBackend>,
    watch: &mut Option<WatchLoop>,
    #[cfg(feature = "rpc")] session: Option<&mut RpcSession>,
    tick_ns: u64,
) {
    let now_sec = (tick_ns / 1_000_000_000) as u32;
    control.reconcile(now_sec);
    #[cfg(feature = "rpc")]
    if let Some(session) = session.as_deref() {
        control.drain_control_cmds(&session.cmd_rx, now_sec);
    }
    if let Some(watch) = watch
        && watch.last_poll.elapsed() >= watch.reloader.poll_interval()
    {
        watch.failed = match watch.apply(control, now_sec) {
            Ok(()) => false,
            Err(err) => {
                tracing::warn!(%err,"WARN WATCH_POLL");
                true
            }
        };
        watch.last_poll = Instant::now();
    }
    #[cfg(feature = "rpc")]
    if let Some(session) = session {
        session.publish_runtime(control, watch.as_ref(), tick_ns);
    }
}

pub fn load_cold_start_lkg(cfg: &Config) -> Result<InspectionSnapshot, Box<dyn std::error::Error>> {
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
        let cidrs: &[IpCidr] = if include_stage0_rules {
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
    Ok(InspectionSnapshot {
        policy,
        datasets: loaded_datasets,
        policy_version: lkg_version.map(Arc::from),
    })
}

pub struct NftTableGuard {
    table: NftTableName,
    armed: bool,
}

impl NftTableGuard {
    pub fn new(table: NftTableName, armed: bool) -> Self {
        Self { table, armed }
    }

    pub fn disarm(&mut self) {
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

pub struct WorkerShutdownGuard {
    pub shutdown: Arc<AtomicBool>,
}

impl Drop for WorkerShutdownGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
    }
}

pub struct BpfUnpinGuard<'a> {
    pub pin_dir: &'a Path,
    pub pin_a: &'a Path,
    pub pin_b: &'a Path,
    pub armed: bool,
}

impl BpfUnpinGuard<'_> {
    pub fn disarm(&mut self) {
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
        let mut guard =
            NftTableGuard::new(NftTableName::parse("thunderwall_test_guard").unwrap(), true);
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
        let warnings = snap.analyze().warnings();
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
