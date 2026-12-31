//! Multi-queue thread-per-core `NFQUEUE` workers for single-interface `host` and `side-router` modes.
//!
//! Each worker binds one Linux `NETLINK_NETFILTER` queue (`nfq_base + worker_id`), runs its own
//! `InspectionPipeline` with zero cross-worker locks on the packet hot path, and commits offload
//! verdicts via `NFQA_MARK` for `nftables` `ct mark` fast-path bypass.

use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use thunderwall_common::{FailMode, IpProto};
use thunderwall_engine::{InspectionPipeline, PacketOutcome, PacketVerdict, PipelineReport};
use thunderwall_io::afxdp_linux::clock_monotonic_ns;
use thunderwall_io::nfqueue_abi::{NetlinkEvent, NfqueueConfig, parse_netlink_messages};
use thunderwall_io::nfqueue_linux::NfqueueSocket;

use crate::nft::{AllowGen, AtomicAllowGen, NFQ_MARK_BLOCK, NFQ_MARK_BLOCK_RST};
use crate::worker::{CommonWorkerConfig, ReadySignal, StartingWorker, WorkerCounters, WorkerInbox};
use crate::worker_common::{
    emit_allow_verdict_if_enabled, emit_verdict_if_enabled, init_worker_pipeline,
    reap_worker_pipeline,
};

const NFQ_RECV_BUF_LEN: usize = 65_536;
const NFQ_POLL_TIMEOUT_MS: i32 = 5;
const NFQ_DRAIN_BURST: usize = 64;

/// Parameters for spawning one `NFQUEUE` worker thread.
pub struct NfqWorkerParams {
    pub common: CommonWorkerConfig,
    pub queue_num: u16,
    pub fail_mode: FailMode,
    pub allow_gen: Arc<AtomicAllowGen>,
}

impl std::fmt::Debug for NfqWorkerParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NfqWorkerParams")
            .field("common", &self.common)
            .field("queue_num", &self.queue_num)
            .field("fail_mode", &self.fail_mode)
            .finish_non_exhaustive()
    }
}

/// Spawns one lock-free `NFQUEUE` worker thread owning its netlink socket and `InspectionPipeline`.
///
/// The queue is bound synchronously. Wait for the pipeline and first heartbeat
/// with [`StartingWorker::wait_all`] before installing nftables rules.
///
/// # Errors
/// Returns an error if binding the netlink queue or spawning the OS thread fails.
pub fn spawn_nfq_worker(
    params: NfqWorkerParams,
    initial: thunderwall_engine::InspectionSnapshot,
) -> Result<StartingWorker, String> {
    let worker_id = params.common.worker_id;
    let queue_num = params.queue_num;
    let fail_open = params.fail_mode == FailMode::Open;
    let sock = NfqueueSocket::open(NfqueueConfig::new(queue_num, fail_open))
        .map_err(|e| format!("open NFQUEUE queue {queue_num}: {e}"))?;

    StartingWorker::spawn(
        &format!("tw-nfq{worker_id}"),
        worker_id,
        move |inbox, counters, ready| {
            run_nfq_worker(&params, sock, initial, inbox, counters, ready)
        },
    )
}

fn resolve_nfq_verdict(
    outcome: &PacketOutcome,
    send_rst: bool,
    allow_gen: AllowGen,
) -> (bool, Option<u32>) {
    match (outcome.verdict(), outcome.offload()) {
        (PacketVerdict::Drop, Some(off)) => {
            let mark = if send_rst && off.decision().flow_key.ip_proto() == IpProto::TCP.raw() {
                NFQ_MARK_BLOCK_RST
            } else {
                NFQ_MARK_BLOCK
            };
            // Accept into the priority-5 commit chain so ct mark is saved before reject/drop.
            (true, Some(mark))
        }
        (PacketVerdict::Drop | PacketVerdict::Hold, _) => (false, None),
        (PacketVerdict::Forward, Some(_)) => (true, Some(allow_gen.mark())),
        (PacketVerdict::Forward, None) => (true, None),
    }
}

/// A successful send is the NFQUEUE commit boundary. Netlink submission does
/// not guarantee that nftables has delivered the packet or generated a reset.
fn submit_nfq_verdict(
    pipeline: &mut InspectionPipeline,
    outcome: &PacketOutcome,
    params: &NfqWorkerParams,
    counters: &WorkerCounters,
    send: impl FnOnce(bool, Option<u32>) -> io::Result<()>,
) -> io::Result<()> {
    counters.rx_packets.fetch_add(1, Ordering::Relaxed);
    let (accept, mark) =
        resolve_nfq_verdict(outcome, params.common.send_rst, params.allow_gen.load());
    if let Err(err) = send(accept, mark) {
        counters.verdict_errors.fetch_add(1, Ordering::Relaxed);
        pipeline.abort_delivery(outcome);
        return Err(err);
    }
    if outcome.verdict() == PacketVerdict::Forward {
        counters.tx_packets.fetch_add(1, Ordering::Relaxed);
    } else {
        counters.drop_packets.fetch_add(1, Ordering::Relaxed);
        if mark == Some(NFQ_MARK_BLOCK_RST) {
            counters.rst_requested.fetch_add(1, Ordering::Relaxed);
        }
    }
    emit_verdict_if_enabled(
        pipeline,
        outcome,
        #[cfg(feature = "rpc")]
        params.common.telemetry_ring.as_deref(),
    );
    if outcome.verdict() == PacketVerdict::Forward
        && let Some(off) = outcome.offload()
    {
        emit_allow_verdict_if_enabled(
            pipeline,
            off,
            #[cfg(feature = "rpc")]
            params.common.telemetry_ring.as_deref(),
        );
    }

    Ok(())
}

fn run_nfq_worker(
    params: &NfqWorkerParams,
    mut sock: NfqueueSocket,
    initial: thunderwall_engine::InspectionSnapshot,
    mut inbox: WorkerInbox,
    counters: &WorkerCounters,
    ready: ReadySignal<'_>,
) -> Result<(), String> {
    let mut pipeline = init_worker_pipeline(&params.common, initial, "pin nfq worker")?;

    let mut report = PipelineReport::default();
    let mut recv_buf = vec![0u8; NFQ_RECV_BUF_LEN];
    let mut last_reap = Instant::now();
    let started_ns = clock_monotonic_ns().map_err(|e| format!("clock_monotonic_ns: {e}"))?;
    counters
        .last_heartbeat_ns
        .store(started_ns.raw(), Ordering::Relaxed);
    ready.send()?;

    while !params.common.shutdown.load(Ordering::Relaxed) {
        inbox.drain(&mut pipeline, counters, |_| {});
        let tick_ns = clock_monotonic_ns().map_err(|e| format!("clock_monotonic_ns: {e}"))?;
        let now_sec = tick_ns.as_sec().raw();
        counters
            .last_heartbeat_ns
            .store(tick_ns.raw(), Ordering::Relaxed);

        reap_worker_pipeline(&mut pipeline, &mut last_reap, now_sec);
        counters.record_pipeline(&pipeline);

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
                if let NetlinkEvent::Packet(pkt) = ev {
                    let outcome = pipeline.inspect_ip_packet(
                        pkt.payload,
                        pkt.csum_not_ready(),
                        now_sec,
                        &mut report,
                    );
                    if let Err(err) = submit_nfq_verdict(
                        &mut pipeline,
                        &outcome,
                        params,
                        counters,
                        |accept, mark| sock.send_verdict(pkt.packet_id, accept, mark),
                    ) {
                        // Each message needs its own verdict even when another
                        // message in the same datagram could not be submitted.
                        verdict_err.get_or_insert(err);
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
        let (flow_key, _) = thunderwall_common::CanonicalFlowKey::from_ipv4(
            [192, 0, 2, 1].into(),
            [198, 51, 100, 2].into(),
            1234,
            443,
            ip_proto,
            0,
        );
        FlowOffload::new(FlowDecision {
            flow_key,
            action,
            mode: RuleMode::Enforce,
            matched_rule_index: Some(1),
            facts_requested: thunderwall_common::FactMask::EMPTY,
            flags: thunderwall_engine::DecisionFlags::EMPTY,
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
            evasion_signals: thunderwall_common::EvasionSignals::EMPTY,
        })
        .unwrap()
    }

    #[test]
    fn resolve_nfq_verdict_maps_all_outcomes() {
        let gen5 = AllowGen::new(5).unwrap();
        assert_eq!(
            resolve_nfq_verdict(&PacketOutcome::Forward, true, gen5),
            (true, None)
        );
        assert_eq!(
            resolve_nfq_verdict(&PacketOutcome::Drop, true, gen5),
            (false, None)
        );
        assert_eq!(
            resolve_nfq_verdict(&PacketOutcome::Hold, true, gen5),
            (false, None)
        );
        let allow_out =
            PacketOutcome::Offload(dummy_offload(RuleAction::Allow, IpProto::TCP.raw()));
        assert_eq!(
            resolve_nfq_verdict(&allow_out, true, gen5),
            (true, Some(0xA000_0005))
        );
        let block_out = PacketOutcome::Offload(dummy_offload(RuleAction::Drop, IpProto::TCP.raw()));
        assert_eq!(
            resolve_nfq_verdict(&block_out, false, gen5),
            (true, Some(NFQ_MARK_BLOCK))
        );
        assert_eq!(
            resolve_nfq_verdict(&block_out, true, gen5),
            (true, Some(NFQ_MARK_BLOCK_RST))
        );

        // Non-TCP drops with NFQ_MARK_BLOCK even when send_rst=true.
        let udp_block_out = PacketOutcome::Offload(dummy_offload(RuleAction::Drop, 17));
        assert_eq!(
            resolve_nfq_verdict(&udp_block_out, true, gen5),
            (true, Some(NFQ_MARK_BLOCK))
        );
    }

    #[test]
    fn resolve_nfq_verdict_trusts_offload_flow_key_without_parsing_payload() {
        let gen5 = AllowGen::new(5).unwrap();
        let tcp_block = PacketOutcome::Offload(dummy_offload(RuleAction::Drop, IpProto::TCP.raw()));
        assert_eq!(
            resolve_nfq_verdict(&tcp_block, true, gen5),
            (true, Some(NFQ_MARK_BLOCK_RST))
        );

        let udp_block = PacketOutcome::Offload(dummy_offload(RuleAction::Drop, 17));
        assert_eq!(
            resolve_nfq_verdict(&udp_block, true, gen5),
            (true, Some(NFQ_MARK_BLOCK))
        );
    }

    #[test]
    fn only_submitted_verdicts_update_delivery_counters_and_events() {
        let counters = WorkerCounters::default();
        let params = NfqWorkerParams {
            queue_num: 1,
            fail_mode: FailMode::Closed,
            allow_gen: Arc::new(AtomicAllowGen::new(AllowGen::INITIAL)),
            common: CommonWorkerConfig {
                worker_id: 0,
                cpu_id: None,
                send_rst: true,
                eager_tls_fingerprints: false,
                shutdown: Arc::default(),
                #[cfg(feature = "rpc")]
                telemetry_ring: Some(Arc::new(thunderwall_api::DualTelemetryRing::new(8, 8))),
                #[cfg(feature = "wasm-aot")]
                wasm_plugins: None,
            },
        };
        let policy = thunderwall_policy::PolicyCompiler::compile(&[], RuleAction::Allow).unwrap();
        let mut pipeline =
            InspectionPipeline::new(policy, &thunderwall_engine::PipelineConfig::default());
        let drop = PacketOutcome::Offload(dummy_offload(RuleAction::Drop, IpProto::TCP.raw()));
        let allow = PacketOutcome::Offload(dummy_offload(RuleAction::Allow, IpProto::TCP.raw()));
        let hold = PacketOutcome::Hold;
        for outcome in [&drop, &allow, &hold] {
            submit_nfq_verdict(&mut pipeline, outcome, &params, &counters, |_, _| {
                Err(io::ErrorKind::BrokenPipe.into())
            })
            .unwrap_err();
        }
        assert_eq!(counters.rx_packets.load(Ordering::Relaxed), 3);
        assert_eq!(counters.verdict_errors.load(Ordering::Relaxed), 3);
        assert_eq!(counters.tx_packets.load(Ordering::Relaxed), 0);
        assert_eq!(counters.drop_packets.load(Ordering::Relaxed), 0);
        assert_eq!(counters.rst_requested.load(Ordering::Relaxed), 0);
        #[cfg(feature = "rpc")]
        let ring = params.common.telemetry_ring.as_ref().unwrap();
        #[cfg(feature = "rpc")]
        assert_eq!(ring.low_len() + ring.high_len(), 0);
        for (outcome, expected) in [
            (&hold, (false, None)),
            (&drop, (true, Some(NFQ_MARK_BLOCK_RST))),
            (&allow, (true, Some(AllowGen::INITIAL.mark()))),
        ] {
            submit_nfq_verdict(
                &mut pipeline,
                outcome,
                &params,
                &counters,
                |accept, mark| {
                    assert_eq!((accept, mark), expected);
                    Ok(())
                },
            )
            .unwrap();
        }
        assert_eq!(counters.rx_packets.load(Ordering::Relaxed), 6);
        assert_eq!(counters.verdict_errors.load(Ordering::Relaxed), 3);
        assert_eq!(counters.drop_packets.load(Ordering::Relaxed), 2);
        assert_eq!(counters.tx_packets.load(Ordering::Relaxed), 1);
        assert_eq!(counters.rst_requested.load(Ordering::Relaxed), 1);
        assert_eq!(counters.rst_submitted.load(Ordering::Relaxed), 0);
        #[cfg(feature = "rpc")]
        assert_eq!(ring.low_len() + ring.high_len(), 2);
    }
}
