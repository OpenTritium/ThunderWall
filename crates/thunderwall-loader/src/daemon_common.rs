//! Shared daemon startup, policy/LKG loading, RPC session wiring, and RAII cleanup guards.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "rpc")]
use std::sync::mpsc;
use std::time::Duration;

#[cfg(feature = "rpc")]
use thunderwall_api::{DualTelemetryRing, StatsDeltaTracker};
use thunderwall_io::afxdp_linux::clock_monotonic_ns;
use thunderwall_io::parse::{IP_PROTO_TCP, IP_PROTO_UDP};
use thunderwall_loader::cli::Config;
#[cfg(feature = "rpc")]
use thunderwall_loader::control_bridge::OverrideTracker;
use thunderwall_loader::file_reload::DirReloader;
#[cfg(feature = "rpc")]
use thunderwall_loader::live_control::LiveControlMaps;
use thunderwall_loader::live_control::{self, Core0ControlCtx};
use thunderwall_loader::map_pin;
use thunderwall_loader::nft::delete_nft_table;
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
    LiveDataSetStore, PolicyCompiler, PolicySnapshot, RuleAction, RuleMode, RuleSpec,
    load_datasets_lkg_file, load_lkg_file,
};
#[cfg(feature = "rpc")]
use thunderwall_rpc::{BindMode, EngineState, WorkerStatus};

pub(crate) const RING_DEPTH: u32 = 256;
pub(crate) const UMEM_FRAMES: u32 = 2048; // 4 * 2 * 256
pub(crate) const CONTROL_TICK_INTERVAL: Duration = Duration::from_millis(250);
pub(crate) const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(500);
pub(crate) const COORDINATOR_SLEEP: Duration = Duration::from_millis(10);
pub(crate) const FRAG_JOB_CAPACITY: usize = 512;
pub(crate) const TX_INJECT_CAPACITY: usize = 256;
#[cfg(feature = "rpc")]
const TELEMETRY_RING_CAPACITY: usize = 1024;
#[cfg(feature = "rpc")]
const STATS_TRACKER_CAPACITY: usize = 16_384;
pub(crate) const FLOW_IDLE_TIMEOUT_SEC: u32 = 300;

pub(crate) fn init_tracing() {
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

pub(crate) fn install_shutdown_handlers(shutdown: &Arc<AtomicBool>) -> std::io::Result<()> {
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

#[cfg(feature = "rpc")]
pub(crate) struct RpcSession {
    pub(crate) handle: RpcRuntimeHandle,
    pub(crate) state: Arc<EngineState>,
    pub(crate) ring: Arc<DualTelemetryRing>,
    pub(crate) cmd_rx: mpsc::Receiver<ControlCmd>,
    pub(crate) stats_tracker: StatsDeltaTracker,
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
pub(crate) fn maybe_start_rpc_session(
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

#[cfg(feature = "wasm-aot")]
pub(crate) fn load_wasm_bundle(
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
pub(crate) fn build_worker_statuses(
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
pub(crate) fn update_rpc_metrics(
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

pub(crate) fn init_dir_reloader(
    watch_dir: Option<PathBuf>,
    ctrl: &mut Core0ControlCtx<'_>,
    datasets: &LiveDataSetStore,
) -> Result<Option<DirReloader>, Box<dyn std::error::Error>> {
    let Some(dir) = watch_dir else {
        return Ok(None);
    };
    let mut reloader = DirReloader::new(dir, WATCH_POLL_INTERVAL)?;
    if let Some(event) = reloader.poll()? {
        let watch_sec = (clock_monotonic_ns()? / 1_000_000_000) as u32;
        ctrl.apply_file_reload_event(event, Some(datasets), watch_sec);
    }
    Ok(Some(reloader))
}

pub(crate) struct InitialState {
    #[cfg_attr(not(feature = "rpc"), allow(dead_code))]
    pub(crate) lkg_version: Option<String>,
    pub(crate) policy: PolicySnapshot,
    pub(crate) datasets: LiveDataSetStore,
}

pub(crate) fn load_cold_start_lkg(
    cfg: &Config,
) -> Result<InitialState, Box<dyn std::error::Error>> {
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

pub(crate) struct NftTableGuard {
    table: String,
    armed: bool,
}

impl NftTableGuard {
    pub(crate) fn new(table: String, armed: bool) -> Self {
        Self { table, armed }
    }

    pub(crate) fn disarm(&mut self) {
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

pub(crate) struct WorkerShutdownGuard {
    pub(crate) shutdown: Arc<AtomicBool>,
}

impl Drop for WorkerShutdownGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
    }
}

pub(crate) struct BpfUnpinGuard<'a> {
    pub(crate) pin_dir: &'a Path,
    pub(crate) pin_a: &'a Path,
    pub(crate) pin_b: &'a Path,
    pub(crate) armed: bool,
}

impl BpfUnpinGuard<'_> {
    pub(crate) fn disarm(&mut self) {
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
