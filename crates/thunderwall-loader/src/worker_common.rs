//! Helpers shared between `worker` (`AF_XDP` / fragment) and `nfq_worker` (`NFQUEUE`).

use std::io::Write;
use std::time::{Duration, Instant};

#[cfg(feature = "rpc")]
use thunderwall_api::DualTelemetryRing;
use thunderwall_engine::{
    FlowOffload, InspectionPipeline, InspectionSnapshot, PacketOutcome, PipelineConfig,
};
use thunderwall_io::afxdp_linux::pin_current_thread;
#[cfg(feature = "rpc")]
use thunderwall_policy::{RuleAction, RuleMode};

#[cfg(feature = "rpc")]
use crate::live_control;
use crate::worker::CommonWorkerConfig;

/// Common lifetime for flow reaping, refreshable allow entries and fixed-expiry blocks.
/// Both direct verdicts and control-plane eviction must use the same block lifetime.
pub(crate) const FLOW_TIMEOUT_SEC: u32 = 300;
const FLOW_REAP_INTERVAL: Duration = Duration::from_secs(1);
const FLOW_REAP_MAX_STEPS: usize = 32;
const STAGE2_REAP_MAX_STEPS: usize = 320;

fn pipeline_config(eager_tls_fingerprints: bool, eager_fet_telemetry: bool) -> PipelineConfig {
    PipelineConfig {
        eager_tls_fingerprints,
        eager_fet_telemetry,
        ..PipelineConfig::default()
    }
}

pub fn init_worker_pipeline(
    common: &CommonWorkerConfig,
    initial: InspectionSnapshot,
    pin_err_prefix: &str,
) -> Result<InspectionPipeline, String> {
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
    let pipeline = InspectionPipeline::new(initial, &pipe_cfg);
    #[cfg(feature = "wasm-aot")]
    let mut pipeline = pipeline;
    #[cfg(feature = "wasm-aot")]
    if let Some(bundle) = &common.wasm_plugins {
        let dispatcher = bundle.instantiate_for_worker(pipe_cfg.flow_capacity)?;
        let count = dispatcher.len();
        pipeline.set_plugin_dispatcher(Some(Box::new(dispatcher)));
        println!("WASM_PLUGINS loaded={count} worker={}", common.worker_id);
        let _ = std::io::stdout().flush();
    }
    Ok(pipeline)
}

pub fn reap_worker_pipeline(
    pipeline: &mut InspectionPipeline,
    last_reap: &mut Instant,
    now_sec: u32,
) {
    if last_reap.elapsed() >= FLOW_REAP_INTERVAL {
        let _ = pipeline.reap_expired_flows(now_sec, FLOW_TIMEOUT_SEC, FLOW_REAP_MAX_STEPS);
        let _ = pipeline.reap_stale_stage2(now_sec, STAGE2_REAP_MAX_STEPS);
        *last_reap = Instant::now();
    }
}

pub fn emit_verdict_if_enabled(
    pipeline: &InspectionPipeline,
    outcome: &PacketOutcome,
    #[cfg(feature = "rpc")] telemetry_ring: Option<&DualTelemetryRing>,
) {
    #[cfg(feature = "rpc")]
    if let Some(ring) = telemetry_ring
        && let Some(decision) = outcome.decision()
        && (decision.action == RuleAction::Drop
            || decision.mode == RuleMode::Shadow
            || !decision.evasion_signals.is_empty()
            || (outcome.offload().is_none() && !pipeline.is_flow_allow_pending(&decision.flow_key)))
    {
        live_control::emit_decision_verdict(ring, decision, pipeline.snapshot());
    }
    #[cfg(not(feature = "rpc"))]
    let _ = (pipeline, outcome);
}

pub fn emit_allow_verdict_if_enabled(
    pipeline: &InspectionPipeline,
    off: &FlowOffload,
    #[cfg(feature = "rpc")] telemetry_ring: Option<&DualTelemetryRing>,
) {
    #[cfg(feature = "rpc")]
    if let Some(ring) = telemetry_ring {
        live_control::emit_decision_verdict(ring, off.decision(), pipeline.snapshot());
    }
    #[cfg(not(feature = "rpc"))]
    let _ = (pipeline, off);
}
