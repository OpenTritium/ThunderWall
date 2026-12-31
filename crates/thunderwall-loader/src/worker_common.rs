//! Helpers shared between `worker` (`AF_XDP` / fragment) and `nfq_worker` (`NFQUEUE`).

use std::io::Write;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

#[cfg(feature = "rpc")]
use thunderwall_api::DualTelemetryRing;
use thunderwall_engine::{
    FlowDecision, FlowOffload, InspectionPipeline, PacketOutcome, PipelineConfig,
};
use thunderwall_io::afxdp_linux::pin_current_thread;
#[cfg(feature = "rpc")]
use thunderwall_policy::{RuleAction, RuleMode};

use crate::control_bridge::OverrideTargetSpec;
#[cfg(feature = "rpc")]
use crate::live_control;
use crate::worker::{CommonWorkerConfig, WorkerControlMsg};

pub const FLOW_IDLE_TIMEOUT_SEC: u32 = 300;
const FLOW_REAP_INTERVAL: Duration = Duration::from_secs(1);
const FLOW_REAP_MAX_STEPS: usize = 32;

fn pipeline_config(eager_tls_fingerprints: bool, eager_fet_telemetry: bool) -> PipelineConfig {
    PipelineConfig {
        eager_tls_fingerprints,
        eager_fet_telemetry,
        ..PipelineConfig::default()
    }
}

pub fn init_worker_pipeline(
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

pub fn drain_worker_control<F>(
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

pub fn reap_worker_pipeline(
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

pub fn emit_verdict_if_enabled(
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

pub fn emit_allow_verdict_if_enabled(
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
