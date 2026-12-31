//! `NFQUEUE` + `nftables` daemon for single-interface `host` and `side-router` modes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(feature = "rpc")]
use thunderwall_api::TelemetryHub;
use thunderwall_common::FailMode;
use thunderwall_engine::{EvictionError, EvictionReport, FlowInvalidation, InspectionSnapshot};
use thunderwall_io::afxdp_linux::clock_monotonic_ns;
use thunderwall_loader::cli::{Config, NfqTopology, NfqueueConfig};
use thunderwall_loader::live_control::{CommitReport, ControlBackend, Coordinator};
use thunderwall_loader::nfq_worker::{NfqWorkerParams, spawn_nfq_worker};
use thunderwall_loader::nft::{
    AllowGen, AtomicAllowGen, NftMode, NftRenderConfig, NonLoopbackIface, apply_nft_ruleset,
    check_side_router_sysctls, delete_nft_table, render_nft_ruleset,
};
#[cfg(feature = "rpc")]
use thunderwall_loader::rpc_runtime::RpcRuntimeConfig;
use thunderwall_loader::worker::{CommonWorkerConfig, StartingWorker, WorkerHandle};

#[cfg(feature = "wasm-aot")]
use crate::daemon_common::load_wasm_bundle;
use crate::daemon_common::{
    COORDINATOR_SLEEP, NftTableGuard, WorkerShutdownGuard, drive_control, init_dir_reloader,
    load_cold_start_lkg,
};
#[cfg(feature = "rpc")]
use crate::daemon_common::{RpcSession, maybe_start_rpc_session};

pub fn build_nft_render_config(
    cfg: &NfqueueConfig,
    fail_mode: FailMode,
    allow_gen: AllowGen,
) -> NftRenderConfig {
    let mode = match &cfg.topology {
        NfqTopology::Host {
            iface,
            mgmt_tcp_ports,
            ..
        } => NftMode::Host {
            iface: iface.clone(),
            mgmt_tcp_ports: mgmt_tcp_ports.clone(),
        },
        NfqTopology::SideRouter { iface, snat_ipv4 } => NftMode::SideRouter {
            iface: iface.clone(),
            snat_ipv4: *snat_ipv4,
        },
    };
    NftRenderConfig {
        table_name: cfg.nft_table.clone(),
        mode,
        queue_range: cfg.queue_range,
        fail_mode,
        allow_gen,
    }
}

struct NfqBackend<'a> {
    nfq: &'a NfqueueConfig,
    fail_mode: FailMode,
    allow_gen: &'a AtomicAllowGen,
}

impl ControlBackend for NfqBackend<'_> {
    const INVALIDATE_ON_EVICTION: FlowInvalidation = FlowInvalidation::AllAllows;

    fn evict(
        &mut self,
        _active: &InspectionSnapshot,
        _now_sec: u32,
    ) -> Result<CommitReport, EvictionError> {
        // This coordinator is the only writer. A failed nft update leaves
        // the workers using the previous mark until the next retry.
        let next = self.allow_gen.load().next();
        if self.nfq.manage_nft {
            let script =
                render_nft_ruleset(&build_nft_render_config(self.nfq, self.fail_mode, next));
            apply_nft_ruleset(&script).map_err(|reason| EvictionError {
                progress: EvictionReport::default(),
                reason,
            })?;
        }
        let installed = self.allow_gen.advance();
        debug_assert_eq!(next, installed);
        // A generation rollover is not a count of individual conntrack entries.
        let mut report = CommitReport::default();
        if !self.nfq.manage_nft {
            report.warnings.push(format!(
                "external nftables rules must use allow mark 0x{:08x} for inspection and commit. Previous conntrack allows may still bypass inspection until updated",
                installed.mark()
            ));
        }
        Ok(report)
    }
}

fn spawn_all_nfq_workers(
    cfg: &Config,
    nfq: &NfqueueConfig,
    initial: &InspectionSnapshot,
    allow_gen: &Arc<AtomicAllowGen>,
    shutdown: &Arc<AtomicBool>,
    #[cfg(feature = "rpc")] telemetry: Option<&TelemetryHub>,
) -> Result<Vec<WorkerHandle>, Box<dyn std::error::Error>> {
    #[cfg(feature = "wasm-aot")]
    let wasm_bundle = load_wasm_bundle(cfg)?;

    let queues = nfq.queue_range.queues().get();
    let mut workers = Vec::with_capacity(queues as usize);
    for q in 0..queues {
        let cpu_id = cfg
            .cpus
            .as_ref()
            .and_then(|list| list.get(q as usize).copied());
        let queue_num = nfq
            .queue_range
            .queue_num(q)
            .ok_or_else(|| format!("NFQUEUE queue offset {q} out of range"))?;
        workers.push(spawn_nfq_worker(
            NfqWorkerParams {
                common: CommonWorkerConfig {
                    worker_id: q,
                    cpu_id,
                    send_rst: cfg.send_rst,
                    eager_tls_fingerprints: cfg.eager_tls_fingerprints,
                    shutdown: Arc::clone(shutdown),
                    #[cfg(feature = "rpc")]
                    telemetry_ring: telemetry.map(|hub| Arc::clone(&hub.workers()[q as usize])),
                    #[cfg(feature = "wasm-aot")]
                    wasm_plugins: wasm_bundle.clone(),
                },
                queue_num,
                fail_mode: cfg.fail_mode,
                allow_gen: Arc::clone(allow_gen),
            },
            initial.clone(),
        )?);
    }
    Ok(StartingWorker::wait_all(workers)?)
}

fn shutdown_nfq_daemon(
    nfq: &NfqueueConfig,
    shutdown: &AtomicBool,
    workers: Vec<WorkerHandle>,
    #[cfg(feature = "rpc")] rpc_session: Option<RpcSession>,
    stop_reason: &str,
) {
    shutdown.store(true, Ordering::Relaxed);
    let totals = thunderwall_loader::worker::join_workers(workers);
    #[cfg(feature = "rpc")]
    drop(rpc_session);
    if nfq.manage_nft
        && !nfq.keep_nft_on_exit
        && let Err(err) = delete_nft_table(&nfq.nft_table)
    {
        tracing::warn!(table = %nfq.nft_table, %err, "WARN NFT_DELETE");
    }
    println!("STOP reason={stop_reason} {totals}");
}

fn install_nfq_nft_guard(
    nfq: &NfqueueConfig,
    fail_mode: FailMode,
) -> Result<Option<NftTableGuard>, Box<dyn std::error::Error>> {
    if !nfq.manage_nft {
        return Ok(None);
    }
    let script = render_nft_ruleset(&build_nft_render_config(nfq, fail_mode, AllowGen::INITIAL));
    apply_nft_ruleset(&script)?;
    Ok(Some(NftTableGuard::new(
        nfq.nft_table.clone(),
        !nfq.keep_nft_on_exit,
    )))
}

pub fn run_nfqueue_daemon(
    cfg: &Config,
    nfq: &NfqueueConfig,
    #[cfg(feature = "rpc")] rpc: Option<RpcRuntimeConfig>,
    shutdown: &Arc<AtomicBool>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let NfqTopology::SideRouter { iface, .. } = &nfq.topology {
        for warning in check_side_router_sysctls(iface)? {
            tracing::warn!("WARN SYSCTL {warning}");
        }
    }
    let initial = load_cold_start_lkg(cfg)?;
    let allow_gen = Arc::new(AtomicAllowGen::new(AllowGen::INITIAL));

    #[cfg(feature = "rpc")]
    let mut rpc_session = maybe_start_rpc_session(
        rpc,
        cfg.default_action,
        &initial,
        nfq.queue_range.queues().get() as usize,
        None,
    )?;
    let _shutdown_guard = WorkerShutdownGuard {
        shutdown: Arc::clone(shutdown),
    };
    let workers = spawn_all_nfq_workers(
        cfg,
        nfq,
        &initial,
        &allow_gen,
        shutdown,
        #[cfg(feature = "rpc")]
        rpc_session.as_ref().map(|s| s.ring.as_ref()),
    )?;

    let mut nft_guard = install_nfq_nft_guard(nfq, cfg.fail_mode)?;
    let backend = NfqBackend {
        nfq,
        fail_mode: cfg.fail_mode,
        allow_gen: &allow_gen,
    };
    let mut control = Coordinator::new(
        backend,
        workers,
        initial,
        cfg.watch_dir.is_some(),
        cfg.lkg_dir.clone(),
    );
    let mut reloader = init_dir_reloader(cfg.watch_dir.clone(), &mut control)?;

    println!(
        "READY mode={} iface={} queues={} nfq_base={} nft_table={} manage_nft={}",
        nfq.topology.as_str(),
        nfq.topology.iface().map_or("any", NonLoopbackIface::as_str),
        nfq.queue_range.queues(),
        nfq.queue_range.base(),
        nfq.nft_table,
        nfq.manage_nft
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());

    let start = Instant::now();
    let stop_reason = loop {
        if shutdown.load(Ordering::Relaxed) {
            break "signal";
        }
        if let Some(secs) = cfg.max_seconds
            && start.elapsed() >= Duration::from_secs(secs)
        {
            break "timeout";
        }
        let tick_ns = clock_monotonic_ns()?;
        drive_control(
            &mut control,
            &mut reloader,
            #[cfg(feature = "rpc")]
            rpc_session.as_mut(),
            tick_ns,
        );
        std::thread::sleep(COORDINATOR_SLEEP);
    };

    if let Some(guard) = nft_guard.as_mut() {
        guard.disarm();
    }
    shutdown_nfq_daemon(
        nfq,
        shutdown,
        control.workers,
        #[cfg(feature = "rpc")]
        rpc_session,
        stop_reason,
    );
    Ok(())
}
