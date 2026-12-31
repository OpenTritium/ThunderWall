//! `NFQUEUE` + `nftables` daemon for single-interface `host` and `side-router` modes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

#[cfg(feature = "rpc")]
use thunderwall_api::DualTelemetryRing;
#[cfg(feature = "rpc")]
use thunderwall_io::afxdp_linux::clock_monotonic_ns;
use thunderwall_loader::cli::{Config, DeployMode};
use thunderwall_loader::file_reload::{DirReloader, FileReloadEvent};
use thunderwall_loader::live_control;
#[cfg(feature = "rpc")]
use thunderwall_loader::live_control::PatchCmdArgs;
use thunderwall_loader::nfq_worker::{NfqWorkerParams, spawn_nfq_worker};
use thunderwall_loader::nft::{
    NftMode, NftRenderConfig, apply_nft_ruleset, check_side_router_sysctls, delete_nft_table,
    next_allow_gen, render_nft_ruleset,
};
#[cfg(feature = "rpc")]
use thunderwall_loader::rpc_runtime::{ControlCmd, DataSetPatchKind};
use thunderwall_loader::worker::{self, CommonWorkerConfig, WorkerHandle};
#[cfg(feature = "rpc")]
use thunderwall_policy::{LiveDataSetKind, save_datasets_lkg_atomic};
use thunderwall_policy::{LiveDataSetStore, PolicySnapshot, save_lkg_atomic};
#[cfg(feature = "rpc")]
use thunderwall_rpc::{HookError, PatchHookResult};

#[cfg(feature = "wasm-aot")]
use crate::daemon_common::load_wasm_bundle;
#[cfg(feature = "rpc")]
use crate::daemon_common::{
    CONTROL_TICK_INTERVAL, RpcSession, build_worker_statuses, maybe_start_rpc_session,
};
use crate::daemon_common::{
    COORDINATOR_SLEEP, NftTableGuard, WATCH_POLL_INTERVAL, WorkerShutdownGuard, load_cold_start_lkg,
};

pub(crate) fn build_nft_render_config(
    cfg: &Config,
    allow_gen: u32,
) -> Result<NftRenderConfig, String> {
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

fn bump_nfq_allow_gen(cfg: &Config, allow_gen: &AtomicU32) -> Result<(), String> {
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
    allow_gen: &Arc<AtomicU32>,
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
    allow_gen: &AtomicU32,
    event: FileReloadEvent,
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
    allow_gen: &AtomicU32,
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
    allow_gen: &AtomicU32,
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
    allow_gen: &AtomicU32,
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

pub(crate) fn run_nfqueue_daemon(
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
    let allow_gen = Arc::new(AtomicU32::new(1));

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
