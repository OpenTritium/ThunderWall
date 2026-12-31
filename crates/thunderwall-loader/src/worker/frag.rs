//! Dedicated cross-queue fragment-reassembly worker (`"tw-frag"`).

use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

use thunderwall_common::XdpDeployMode;
use thunderwall_io::afxdp_linux::clock_monotonic_ns;

use crate::frag_bridge::{FragBridgeResult, fragment_egress_frame};

use super::shared::{ChannelRstEmitter, WorkerCore};
use super::{FragJob, FragWorkerParams, TxInjectJob, WorkerControlMsg, WorkerCounters};

const FRAG_WORKER_IDLE_SLEEP: Duration = Duration::from_millis(2);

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
            if inspected.should_forward && core.deploy_mode == XdpDeployMode::Inline {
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
                if !inspected.should_forward || core.deploy_mode != XdpDeployMode::Inline {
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

pub fn run_frag_worker(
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
