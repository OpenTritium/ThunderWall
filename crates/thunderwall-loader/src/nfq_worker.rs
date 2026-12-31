//! Multi-queue thread-per-core `NFQUEUE` workers for single-interface `host` and `side-router` modes.
//!
//! Each worker binds one Linux `NETLINK_NETFILTER` queue (`nfq_base + worker_id`), runs its own
//! `InspectionPipeline` with zero cross-worker locks on the packet hot path, and commits offload
//! verdicts via `NFQA_MARK` for `nftables` `ct mark` fast-path bypass.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(feature = "rpc")]
use thunderwall_api::DualTelemetryRing;
use thunderwall_common::FailMode;
use thunderwall_engine::{
    FlowOffload, InspectionPipeline, PacketOutcome, PacketVerdict, PipelineReport,
};
use thunderwall_io::afxdp_linux::{clock_monotonic_ns, pin_current_thread};
use thunderwall_io::nfqueue_abi::{
    NetlinkEvent, NfqueueConfig, NfqueuePacket, parse_netlink_messages,
};
use thunderwall_io::nfqueue_linux::NfqueueSocket;
use thunderwall_io::parse::IP_PROTO_TCP;
use thunderwall_policy::{LiveDataSetStore, PolicySnapshot};

use crate::nft::{NFQ_MARK_BLOCK, NFQ_MARK_BLOCK_RST, allow_mark};
use crate::worker::{
    WorkerControlMsg, WorkerCounters, WorkerHandle, emit_allow_verdict_if_enabled,
    emit_verdict_if_enabled, pipeline_config,
};

const NFQ_RECV_BUF_LEN: usize = 65_536;
const NFQ_POLL_TIMEOUT_MS: i32 = 5;
const NFQ_DRAIN_BURST: usize = 64;
const FLOW_IDLE_TIMEOUT_SEC: u32 = 300;
const FLOW_REAP_INTERVAL: Duration = Duration::from_secs(1);
const FLOW_REAP_MAX_STEPS: usize = 32;

/// Parameters for spawning one `NFQUEUE` worker thread.
pub struct NfqWorkerParams {
    pub worker_id: u32,
    pub queue_num: u16,
    pub cpu_id: Option<usize>,
    pub fail_mode: FailMode,
    pub send_rst: bool,
    pub eager_tls_fingerprints: bool,
    pub allow_gen: Arc<AtomicU32>,
    pub initial_policy: Arc<PolicySnapshot>,
    pub initial_datasets: Arc<LiveDataSetStore>,
    pub shutdown: Arc<AtomicBool>,
    #[cfg(feature = "rpc")]
    pub telemetry_ring: Option<Arc<DualTelemetryRing>>,
    #[cfg(feature = "wasm-aot")]
    pub wasm_plugins: Option<Arc<crate::wasm_bridge::WasmPluginBundle>>,
}

impl std::fmt::Debug for NfqWorkerParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NfqWorkerParams")
            .field("worker_id", &self.worker_id)
            .field("queue_num", &self.queue_num)
            .field("cpu_id", &self.cpu_id)
            .field("fail_mode", &self.fail_mode)
            .field("send_rst", &self.send_rst)
            .field("eager_tls_fingerprints", &self.eager_tls_fingerprints)
            .finish_non_exhaustive()
    }
}

/// Spawns one lock-free `NFQUEUE` worker thread owning its netlink socket and `InspectionPipeline`.
///
/// The queue is bound synchronously before returning so callers can safely install `nftables`
/// rules immediately after all workers spawn without dropping early packets.
///
/// # Errors
/// Returns an error if binding the netlink queue or spawning the OS thread fails.
pub fn spawn_nfq_worker(params: NfqWorkerParams) -> Result<WorkerHandle, String> {
    let worker_id = params.worker_id;
    let queue_num = params.queue_num;
    let fail_open = params.fail_mode == FailMode::Open;
    let sock = NfqueueSocket::open(&NfqueueConfig::new(queue_num, fail_open))
        .map_err(|e| format!("open NFQUEUE queue {queue_num}: {e}"))?;

    let (ctrl_tx, ctrl_rx) = mpsc::sync_channel(64);
    let counters = Arc::new(WorkerCounters::default());
    let counters_worker = Arc::clone(&counters);
    let name = format!("tw-nfq{worker_id}");
    let join = thread::Builder::new()
        .name(name)
        .spawn(move || run_nfq_worker(&params, sock, &ctrl_rx, &counters_worker))
        .map_err(|e| format!("spawn nfq worker {worker_id}: {e}"))?;
    Ok(WorkerHandle {
        worker_id,
        ctrl_tx,
        counters,
        join,
    })
}

fn resolve_nfq_verdict(
    outcome: PacketOutcome,
    send_rst: bool,
    allow_gen: u32,
) -> (bool, Option<u32>) {
    match (outcome.verdict, outcome.offload) {
        (
            PacketVerdict::Drop,
            Some(
                off @ FlowOffload {
                    action: thunderwall_policy::RuleAction::Drop,
                    ..
                },
            ),
        ) => {
            let mark = if send_rst && off.flow_key.ip_proto == IP_PROTO_TCP {
                NFQ_MARK_BLOCK_RST
            } else {
                NFQ_MARK_BLOCK
            };
            // Accept into the priority-5 commit chain so ct mark is saved before reject/drop.
            (true, Some(mark))
        }
        (PacketVerdict::Drop | PacketVerdict::Hold, _) => (false, None),
        (PacketVerdict::Forward, Some(_)) => (true, Some(allow_mark(allow_gen))),
        (PacketVerdict::Forward, None) => (true, None),
    }
}

fn drain_nfq_control(
    pipeline: &mut InspectionPipeline,
    ctrl_rx: &mpsc::Receiver<WorkerControlMsg>,
) {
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
            WorkerControlMsg::InjectRst { ack, .. } => {
                let _ = ack.send(0);
            }
        }
    }
}

fn record_nfq_counters(counters: &WorkerCounters, verdict: PacketVerdict, mark: Option<u32>) {
    counters.rx_packets.fetch_add(1, Ordering::Relaxed);
    if matches!(verdict, PacketVerdict::Drop | PacketVerdict::Hold) {
        counters.drop_packets.fetch_add(1, Ordering::Relaxed);
        if mark == Some(NFQ_MARK_BLOCK_RST) {
            counters.rst_sent.fetch_add(1, Ordering::Relaxed);
        }
    } else {
        counters.tx_packets.fetch_add(1, Ordering::Relaxed);
    }
}

fn handle_nfq_packet(
    pkt: &NfqueuePacket<'_>,
    params: &NfqWorkerParams,
    pipeline: &mut InspectionPipeline,
    report: &mut PipelineReport,
    now_sec: u32,
    counters: &WorkerCounters,
) -> (bool, Option<u32>) {
    report.decisions.clear();
    let outcome = pipeline.inspect_ip_packet(pkt.payload, pkt.csum_not_ready(), now_sec, report);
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
    if outcome.verdict == PacketVerdict::Forward
        && let Some(off) = outcome.offload.as_ref()
    {
        emit_allow_verdict_if_enabled(
            off,
            #[cfg(feature = "rpc")]
            params.telemetry_ring.as_deref(),
        );
    }

    let (accept, mark) = resolve_nfq_verdict(
        outcome,
        params.send_rst,
        params.allow_gen.load(Ordering::Relaxed),
    );
    record_nfq_counters(counters, outcome.verdict, mark);
    (accept, mark)
}

fn run_nfq_worker(
    params: &NfqWorkerParams,
    mut sock: NfqueueSocket,
    ctrl_rx: &mpsc::Receiver<WorkerControlMsg>,
    counters: &WorkerCounters,
) -> Result<(), String> {
    if let Some(cpu_id) = params.cpu_id {
        pin_current_thread(cpu_id)
            .map_err(|e| format!("pin nfq worker {}: {e}", params.worker_id))?;
        println!("CPU_PIN worker={} cpu={cpu_id}", params.worker_id);
        let _ = std::io::stdout().flush();
    }

    #[cfg(feature = "rpc")]
    let eager_fet = params.telemetry_ring.is_some();
    #[cfg(not(feature = "rpc"))]
    let eager_fet = false;
    let pipe_cfg = pipeline_config(params.eager_tls_fingerprints, eager_fet);
    let mut pipeline = InspectionPipeline::new((*params.initial_policy).clone(), &pipe_cfg);
    pipeline.replace_datasets(Arc::clone(&params.initial_datasets));
    #[cfg(feature = "wasm-aot")]
    if let Some(bundle) = &params.wasm_plugins {
        let dispatcher = bundle.instantiate_for_worker(pipe_cfg.flow_capacity)?;
        let count = dispatcher.len();
        pipeline.set_plugin_dispatcher(Some(Box::new(dispatcher)));
        println!("WASM_PLUGINS loaded={count} worker={}", params.worker_id);
        let _ = std::io::stdout().flush();
    }

    let mut report = PipelineReport::default();
    let mut recv_buf = vec![0u8; NFQ_RECV_BUF_LEN];
    let mut last_reap = Instant::now();

    while !params.shutdown.load(Ordering::Relaxed) {
        drain_nfq_control(&mut pipeline, ctrl_rx);
        let tick_ns = clock_monotonic_ns().map_err(|e| format!("clock_monotonic_ns: {e}"))?;
        let now_sec = (tick_ns / 1_000_000_000) as u32;
        counters.last_heartbeat_ns.store(tick_ns, Ordering::Relaxed);

        if last_reap.elapsed() >= FLOW_REAP_INTERVAL {
            let _ =
                pipeline.reap_expired_flows(now_sec, FLOW_IDLE_TIMEOUT_SEC, FLOW_REAP_MAX_STEPS);
            let _ = pipeline.reap_stale_stage2(now_sec, 256);
            last_reap = Instant::now();
        }
        counters
            .active_flows
            .store(pipeline.active_flows() as u64, Ordering::Relaxed);
        counters
            .stage2_flows
            .store(pipeline.active_stage2_slots() as u64, Ordering::Relaxed);

        if !sock
            .poll_readable(NFQ_POLL_TIMEOUT_MS)
            .map_err(|e| format!("nfq poll queue {}: {e}", params.queue_num))?
        {
            continue;
        }
        for _ in 0..NFQ_DRAIN_BURST {
            let Some(data) = sock
                .recv_raw(&mut recv_buf)
                .map_err(|e| format!("nfq recv queue {}: {e}", params.queue_num))?
            else {
                break;
            };
            let mut verdict_err = None;
            parse_netlink_messages(data, |ev| {
                if verdict_err.is_some() {
                    return;
                }
                if let NetlinkEvent::Packet(pkt) = ev {
                    let (accept, mark) = handle_nfq_packet(
                        &pkt,
                        params,
                        &mut pipeline,
                        &mut report,
                        now_sec,
                        counters,
                    );
                    if let Err(err) = sock.send_verdict(pkt.packet_id, accept, mark) {
                        verdict_err = Some(err);
                    }
                }
            });
            if let Some(err) = verdict_err {
                eprintln!("WARN NFQ_VERDICT queue={} err={err}", params.queue_num);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use thunderwall_engine::{FlowDecision, FlowOffload};
    use thunderwall_policy::{RuleAction, RuleMode};

    fn dummy_offload(action: RuleAction, ip_proto: u8) -> FlowOffload {
        let flow_key = thunderwall_common::CanonicalFlowKey {
            ip_proto,
            ..thunderwall_common::CanonicalFlowKey::default()
        };
        FlowOffload {
            flow_key,
            action,
            decision: FlowDecision {
                flow_key,
                action,
                mode: RuleMode::Enforce,
                matched_rule_id: Some(1),
                facts_requested: 0,
                tls_has_ech: false,
                dns_valid_proto: false,
                fet_yes: false,
                tcp_overlap: false,
                dpi_truncated: false,
                sni_hash: 0,
                etld1_hash: 0,
                dns_qname_hash: 0,
                dns_etld1_hash: 0,
                ja4_hash: 0,
                ja4t_hash: 0,
                app_proto_id: 0,
                dns_qtype: 0,
                dns_label_max_len: 0,
                dns_rcode: 0,
                src_is_ep0: true,
                evasion_signals: 0,
            },
        }
    }

    #[test]
    fn resolve_nfq_verdict_maps_all_outcomes() {
        assert_eq!(
            resolve_nfq_verdict(
                PacketOutcome {
                    verdict: PacketVerdict::Forward,
                    offload: None,
                },
                true,
                5
            ),
            (true, None)
        );
        assert_eq!(
            resolve_nfq_verdict(
                PacketOutcome {
                    verdict: PacketVerdict::Drop,
                    offload: None,
                },
                true,
                5
            ),
            (false, None)
        );
        assert_eq!(
            resolve_nfq_verdict(
                PacketOutcome {
                    verdict: PacketVerdict::Hold,
                    offload: None,
                },
                true,
                5
            ),
            (false, None)
        );
        let allow_out = PacketOutcome {
            verdict: PacketVerdict::Forward,
            offload: Some(dummy_offload(RuleAction::Allow, IP_PROTO_TCP)),
        };
        assert_eq!(
            resolve_nfq_verdict(allow_out, true, 5),
            (true, Some(0xA000_0005))
        );
        let block_out = PacketOutcome {
            verdict: PacketVerdict::Drop,
            offload: Some(dummy_offload(RuleAction::Drop, IP_PROTO_TCP)),
        };
        assert_eq!(
            resolve_nfq_verdict(block_out, false, 5),
            (true, Some(NFQ_MARK_BLOCK))
        );
        assert_eq!(
            resolve_nfq_verdict(block_out, true, 5),
            (true, Some(NFQ_MARK_BLOCK_RST))
        );

        // Non-TCP drops with NFQ_MARK_BLOCK even when send_rst=true.
        let udp_block_out = PacketOutcome {
            verdict: PacketVerdict::Drop,
            offload: Some(dummy_offload(RuleAction::Drop, 17)),
        };
        assert_eq!(
            resolve_nfq_verdict(udp_block_out, true, 5),
            (true, Some(NFQ_MARK_BLOCK))
        );
    }

    #[test]
    fn resolve_nfq_verdict_trusts_offload_flow_key_without_parsing_payload() {
        let tcp_block = PacketOutcome {
            verdict: PacketVerdict::Drop,
            offload: Some(dummy_offload(RuleAction::Drop, IP_PROTO_TCP)),
        };
        assert_eq!(
            resolve_nfq_verdict(tcp_block, true, 5),
            (true, Some(NFQ_MARK_BLOCK_RST))
        );

        let udp_block = PacketOutcome {
            verdict: PacketVerdict::Drop,
            offload: Some(dummy_offload(RuleAction::Drop, 17)),
        };
        assert_eq!(
            resolve_nfq_verdict(udp_block, true, 5),
            (true, Some(NFQ_MARK_BLOCK))
        );
    }

    #[test]
    fn hold_verdict_increments_drop_not_tx() {
        let counters = WorkerCounters::default();
        record_nfq_counters(&counters, PacketVerdict::Hold, None);
        assert_eq!(counters.rx_packets.load(Ordering::Relaxed), 1);
        assert_eq!(counters.drop_packets.load(Ordering::Relaxed), 1);
        assert_eq!(counters.tx_packets.load(Ordering::Relaxed), 0);
        assert_eq!(counters.rst_sent.load(Ordering::Relaxed), 0);

        record_nfq_counters(&counters, PacketVerdict::Drop, Some(NFQ_MARK_BLOCK_RST));
        assert_eq!(counters.rx_packets.load(Ordering::Relaxed), 2);
        assert_eq!(counters.drop_packets.load(Ordering::Relaxed), 2);
        assert_eq!(counters.tx_packets.load(Ordering::Relaxed), 0);
        assert_eq!(counters.rst_sent.load(Ordering::Relaxed), 1);

        record_nfq_counters(&counters, PacketVerdict::Forward, Some(0xA000_0001));
        assert_eq!(counters.rx_packets.load(Ordering::Relaxed), 3);
        assert_eq!(counters.drop_packets.load(Ordering::Relaxed), 2);
        assert_eq!(counters.tx_packets.load(Ordering::Relaxed), 1);
        assert_eq!(counters.rst_sent.load(Ordering::Relaxed), 1);
    }
}
