//! Shared worker pipeline lifecycle, offload resolution, telemetry, and RST emitters.

use std::io::Write;
use std::path::Path;
#[cfg(feature = "rpc")]
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use aya::maps::{Array, HashMap, MapData};
#[cfg(feature = "rpc")]
use thunderwall_api::DualTelemetryRing;
use thunderwall_common::{
    AllowFlowVal, BlockFlowVal, FLOW_STATE_ALLOW, FLOW_STATE_CLOSING, IpProto, L3Mtu, WorkerState,
    XdpDeployMode,
};
use thunderwall_engine::{
    FlowOffload, InspectionPipeline, PacketOutcome, PacketVerdict, PipelineReport,
};
use thunderwall_io::afxdp_linux::{AfXdpSocket, clock_monotonic_ns};
use thunderwall_io::parse::{ParsedFrame, ParsedIp, parse_frame};
use thunderwall_io::umem::FramePool;
use thunderwall_policy::RuleAction;

use crate::control_bridge::{PodAllow, PodBlock, PodKey};
use crate::frag_bridge::FragBridge;
use crate::lifecycle::{LifecycleAction, LifecycleTracker};
use crate::rst_inject::{RstFlowMeta, RstMetaCache, build_tcp_rst_pair};
use crate::worker_common::{
    FLOW_IDLE_TIMEOUT_SEC, drain_worker_control, emit_allow_verdict_if_enabled,
    emit_verdict_if_enabled, init_worker_pipeline, reap_worker_pipeline,
};

use super::l1::emit_rst_pair_direct;
use super::{
    CommonWorkerConfig, PodWorkerState, TxInjectJob, WorkerControlMsg, WorkerCounters,
    open_pinned_array, open_pinned_hash_map,
};

const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(25);
const LIFECYCLE_CAPACITY: usize = 4_096;
const RST_CACHE_CAPACITY: usize = 4_096;
const MAX_OVERRIDE_RST_MATCHES: usize = 64;

fn apply_offload(
    off: &FlowOffload,
    now_sec: u32,
    allow_map: &mut HashMap<MapData, PodKey, PodAllow>,
    block_map: &mut HashMap<MapData, PodKey, PodBlock>,
) {
    let rule_id = off.decision.matched_rule_id.map_or(0, |id| id as u32);
    let key = PodKey(off.flow_key);
    if off.action == RuleAction::Drop {
        let val = BlockFlowVal {
            flow_id: off.decision.sni_hash,
            expire_sec: now_sec.saturating_add(FLOW_IDLE_TIMEOUT_SEC),
            rule_id,
            flow_gen: 1,
            reason: 1,
            flags: 0,
        };
        let _ = block_map.insert(&key, &PodBlock(val), 0);
    } else {
        let val = AllowFlowVal {
            sni_hash: off.decision.sni_hash,
            etld1_hash: off.decision.etld1_hash,
            ja4_hash: off.decision.ja4_hash,
            flow_gen: 1,
            rule_id,
            first_seen_sec: now_sec,
            last_seen_sec: now_sec,
            timeout_sec: FLOW_IDLE_TIMEOUT_SEC,
            app_proto_id: 0,
            state: FLOW_STATE_ALLOW,
            flags: 0,
            reserved: [0; 16],
        };
        let _ = allow_map.insert(&key, &PodAllow(val), 0);
    }
}

fn resolve_outcome(
    outcome: &PacketOutcome,
    now_sec: u32,
    allow_map: &mut HashMap<MapData, PodKey, PodAllow>,
    block_map: &mut HashMap<MapData, PodKey, PodBlock>,
) -> (bool, &'static str, Option<FlowOffload>) {
    let mut deferred_allow = None;
    let mut offloaded = false;
    if let Some(off) = outcome.offload {
        if off.action == RuleAction::Drop {
            apply_offload(&off, now_sec, allow_map, block_map);
            offloaded = true;
        } else {
            deferred_allow = Some(off);
        }
    }
    let (forward, label) = match (outcome.verdict, offloaded || deferred_allow.is_some()) {
        (PacketVerdict::Forward, true) => (true, "allow_offload"),
        (PacketVerdict::Forward, false) => (true, "forward"),
        (PacketVerdict::Drop, true) => (false, "drop_block_offload"),
        (PacketVerdict::Drop, false) => (false, "drop"),
        (PacketVerdict::Hold, _) => (false, "hold"),
    };
    (forward, label, deferred_allow)
}

fn handle_lifecycle_ctrl(
    pkt: &ParsedIp<'_>,
    was_offloaded_before: bool,
    tracker: &mut LifecycleTracker,
    pipeline: &mut InspectionPipeline,
    allow_map: &mut HashMap<MapData, PodKey, PodAllow>,
    now_sec: u32,
    trace_packets: bool,
) {
    if !was_offloaded_before {
        return;
    }
    let flags = pkt.tcp_flags();
    if pkt.ip_proto != IpProto::TCP || !pkt.csum_valid || pkt.tunnel.is_some() {
        return;
    }
    if !(flags.is_syn() || flags.is_fin() || flags.is_rst()) {
        return;
    }
    let key = PodKey(pkt.flow_key);
    let Ok(mut entry) = allow_map.get(&key, 0) else {
        return;
    };
    match tracker.on_tcp_ctrl(pkt.flow_key, pkt.is_forward, flags, now_sec) {
        LifecycleAction::None => {}
        LifecycleAction::MarkClosing { ttl_sec, .. } => {
            entry.0.state = FLOW_STATE_CLOSING;
            entry.0.last_seen_sec = now_sec;
            entry.0.timeout_sec = ttl_sec;
            let _ = allow_map.insert(&key, &entry, 0);
            if trace_packets {
                println!("LIFECYCLE action=closing ttl={ttl_sec}");
                let _ = std::io::stdout().flush();
            }
        }
        LifecycleAction::ResetToProbing { flow_key } => {
            let _ = allow_map.remove(&key);
            let _ = pipeline.reset_flow(&flow_key);
            if trace_packets {
                println!("LIFECYCLE action=reset_to_probing");
                let _ = std::io::stdout().flush();
            }
        }
    }
}

fn update_heartbeat(
    ws_map: &mut Array<MapData, PodWorkerState>,
    worker_id: u32,
    overloaded: bool,
    counters: &WorkerCounters,
) -> Result<(), String> {
    let hb = clock_monotonic_ns().map_err(|e| format!("clock_monotonic_ns: {e}"))?;
    ws_map
        .set(
            worker_id,
            &PodWorkerState(WorkerState {
                heartbeat_ns: hb,
                overloaded: u32::from(overloaded),
                reserved: 0,
            }),
            0,
        )
        .map_err(|e| format!("update WORKER_STATE_MAP[{worker_id}]: {e}"))?;
    counters.last_heartbeat_ns.store(hb, Ordering::Relaxed);
    counters.overloaded.store(overloaded, Ordering::Relaxed);
    Ok(())
}

pub trait RstEmitter {
    fn emit_rst_pair(&mut self, meta: &RstFlowMeta) -> usize;
}

pub struct DirectSocketRstEmitter<'a> {
    pub sock_a: &'a mut AfXdpSocket,
    pub sock_b: &'a mut AfXdpSocket,
    pub pool: &'a mut FramePool,
}

impl RstEmitter for DirectSocketRstEmitter<'_> {
    fn emit_rst_pair(&mut self, meta: &RstFlowMeta) -> usize {
        emit_rst_pair_direct(meta, self.sock_a, self.sock_b, self.pool)
    }
}

pub struct ChannelRstEmitter<'a> {
    pub tx_inject_tx: &'a mpsc::SyncSender<TxInjectJob>,
}

impl RstEmitter for ChannelRstEmitter<'_> {
    fn emit_rst_pair(&mut self, meta: &RstFlowMeta) -> usize {
        let (to_b, len_b, to_a, len_a) = build_tcp_rst_pair(meta);
        let mut sent = 0usize;
        if self
            .tx_inject_tx
            .try_send(TxInjectJob {
                to_b: true,
                frames: vec![to_b[..len_b].to_vec()],
            })
            .is_ok()
        {
            sent += 1;
        }
        if self
            .tx_inject_tx
            .try_send(TxInjectJob {
                to_b: false,
                frames: vec![to_a[..len_a].to_vec()],
            })
            .is_ok()
        {
            sent += 1;
        }
        sent
    }
}

pub struct InspectedFrame {
    pub outcome: PacketOutcome,
    pub should_forward: bool,
    pub label: &'static str,
    pub deferred_allow: Option<FlowOffload>,
    pub rst_meta: Option<RstFlowMeta>,
}

pub struct WorkerCore {
    worker_id: u32,
    pub deploy_mode: XdpDeployMode,
    send_rst: bool,
    pub trace_packets: bool,
    pub egress_l3_mtu: L3Mtu,
    pub flow_capacity: usize,
    ws_map: Array<MapData, PodWorkerState>,
    allow_map: HashMap<MapData, PodKey, PodAllow>,
    block_map: HashMap<MapData, PodKey, PodBlock>,
    pub pipeline: InspectionPipeline,
    pub frag_bridge: FragBridge,
    lifecycle: LifecycleTracker,
    rst_cache: RstMetaCache,
    report: PipelineReport,
    last_hb: Instant,
    last_reap: Instant,
    pub rx_total: u64,
    pub tx_total: u64,
    pub drop_total: u64,
    #[cfg(feature = "rpc")]
    telemetry_ring: Option<Arc<DualTelemetryRing>>,
}

impl WorkerCore {
    pub fn init(
        common: &CommonWorkerConfig,
        maps_dir: &Path,
        deploy_mode: XdpDeployMode,
        egress_l3_mtu: L3Mtu,
        pin_err_prefix: &str,
        counters: &WorkerCounters,
    ) -> Result<Self, String> {
        let (pipeline, flow_capacity) = init_worker_pipeline(common, pin_err_prefix)?;
        let mut ws_map: Array<MapData, PodWorkerState> =
            open_pinned_array(&maps_dir.join("WORKER_STATE_MAP"))?;
        let allow_map: HashMap<MapData, PodKey, PodAllow> =
            open_pinned_hash_map(&maps_dir.join("ALLOW_FLOW_MAP"))?;
        let block_map: HashMap<MapData, PodKey, PodBlock> =
            open_pinned_hash_map(&maps_dir.join("BLOCK_FLOW_MAP"))?;
        update_heartbeat(&mut ws_map, common.worker_id, false, counters)?;
        let now = Instant::now();
        Ok(Self {
            worker_id: common.worker_id,
            deploy_mode,
            send_rst: common.send_rst,
            trace_packets: parse_trace_packets_flag(
                std::env::var_os("THUNDERWALL_TRACE_PKT").as_deref(),
            ),
            egress_l3_mtu,
            flow_capacity,
            ws_map,
            allow_map,
            block_map,
            pipeline,
            frag_bridge: FragBridge::new(),
            lifecycle: LifecycleTracker::new(LIFECYCLE_CAPACITY),
            rst_cache: RstMetaCache::new(RST_CACHE_CAPACITY),
            report: PipelineReport::default(),
            last_hb: now,
            last_reap: now,
            rx_total: 0,
            tx_total: 0,
            drop_total: 0,
            #[cfg(feature = "rpc")]
            telemetry_ring: common.telemetry_ring.clone(),
        })
    }

    pub fn maybe_heartbeat(
        &mut self,
        overloaded: bool,
        force: bool,
        counters: &WorkerCounters,
    ) -> Result<(), String> {
        if force || self.last_hb.elapsed() >= HEARTBEAT_INTERVAL {
            update_heartbeat(&mut self.ws_map, self.worker_id, overloaded, counters)?;
            self.last_hb = Instant::now();
        }
        Ok(())
    }

    pub fn drain_control<E: RstEmitter>(
        &mut self,
        ctrl_rx: &mpsc::Receiver<WorkerControlMsg>,
        counters: &WorkerCounters,
        emitter: &mut E,
    ) {
        let rst_cache = &self.rst_cache;
        drain_worker_control(&mut self.pipeline, ctrl_rx, |target| {
            let matches = rst_cache.matching_target(&target, MAX_OVERRIDE_RST_MATCHES);
            let mut sent = 0usize;
            for meta in &matches {
                sent += emitter.emit_rst_pair(meta);
            }
            if sent > 0 {
                counters.rst_sent.fetch_add(sent as u64, Ordering::Relaxed);
                println!("RST_INJECT sent={sent} reason=override");
                let _ = std::io::stdout().flush();
            }
            sent
        });
    }

    pub fn maybe_reap_flows(&mut self, now_sec: u32) {
        reap_worker_pipeline(&mut self.pipeline, &mut self.last_reap, now_sec);
    }

    pub fn reap_expired_frags(&mut self, tick_ns: u64) {
        let reaped = self.frag_bridge.reap_expired(tick_ns / 1_000_000);
        if self.trace_packets && reaped > 0 {
            println!("L1_FRAG status=drop reason=timeout reaped={reaped}");
            let _ = std::io::stdout().flush();
        }
    }

    fn inspect_frame_common(
        &mut self,
        raw_frame: Option<&[u8]>,
        reasm_len: usize,
        now_sec: u32,
        observe_rst_dir: Option<bool>,
    ) -> InspectedFrame {
        let frame = raw_frame.unwrap_or_else(|| &self.frag_bridge.out_frame()[..reasm_len]);
        // Keep report.decisions bounded in long-running workers; verdict emission reads outcome.decision.
        self.report.decisions.clear();
        let pkt = match parse_frame(frame) {
            Ok(ParsedFrame::Ip(pkt)) => pkt,
            Ok(ParsedFrame::Arp(_)) => {
                self.report.total_packets += 1;
                self.report.arp_frames += 1;
                return InspectedFrame {
                    outcome: PacketOutcome {
                        verdict: PacketVerdict::Forward,
                        offload: None,
                        decision: None,
                    },
                    should_forward: true,
                    label: "pass",
                    deferred_allow: None,
                    rst_meta: None,
                };
            }
            Err(_) => {
                self.report.total_packets += 1;
                self.report.dropped_malformed += 1;
                return InspectedFrame {
                    outcome: PacketOutcome {
                        verdict: PacketVerdict::Drop,
                        offload: None,
                        decision: None,
                    },
                    should_forward: false,
                    label: "drop",
                    deferred_allow: None,
                    rst_meta: None,
                };
            }
        };
        let rst_meta = frame.first_chunk::<12>().and_then(|eth_addrs| {
            observe_rst_parsed_if_enabled(
                self.send_rst,
                &mut self.rst_cache,
                eth_addrs,
                &pkt,
                observe_rst_dir,
            )
        });
        let outcome = self.pipeline.inspect_parsed(pkt, now_sec, &mut self.report);
        let (should_forward, label, deferred_allow) =
            resolve_outcome(&outcome, now_sec, &mut self.allow_map, &mut self.block_map);
        let decision = outcome.decision.as_ref();
        let allow_pending =
            decision.is_some_and(|d| self.pipeline.is_flow_allow_pending(&d.flow_key));
        emit_verdict_if_enabled(
            &outcome,
            decision,
            allow_pending,
            #[cfg(feature = "rpc")]
            self.telemetry_ring.as_deref(),
        );
        let already_allowed = matches!(
            outcome,
            PacketOutcome {
                verdict: PacketVerdict::Forward,
                offload: None,
                ..
            }
        );
        handle_lifecycle_ctrl(
            &pkt,
            already_allowed,
            &mut self.lifecycle,
            &mut self.pipeline,
            &mut self.allow_map,
            now_sec,
            self.trace_packets,
        );
        InspectedFrame {
            outcome,
            should_forward,
            label,
            deferred_allow,
            rst_meta,
        }
    }

    pub fn inspect_and_classify(
        &mut self,
        frame: &[u8],
        now_sec: u32,
        observe_rst_dir: Option<bool>,
    ) -> InspectedFrame {
        self.inspect_frame_common(Some(frame), 0, now_sec, observe_rst_dir)
    }

    pub fn inspect_reassembled(
        &mut self,
        len: usize,
        now_sec: u32,
        observe_rst_dir: Option<bool>,
    ) -> InspectedFrame {
        self.inspect_frame_common(None, len, now_sec, observe_rst_dir)
    }

    pub fn commit_deferred_allow(&mut self, off: &FlowOffload, now_sec: u32) {
        apply_offload(off, now_sec, &mut self.allow_map, &mut self.block_map);
        emit_allow_verdict_if_enabled(
            off,
            #[cfg(feature = "rpc")]
            self.telemetry_ring.as_deref(),
        );
    }

    pub fn maybe_emit_policy_rst<E: RstEmitter>(
        &self,
        outcome: &PacketOutcome,
        rst_meta: Option<RstFlowMeta>,
        emitter: &mut E,
        counters: &WorkerCounters,
    ) {
        if self.send_rst
            && outcome.verdict == PacketVerdict::Drop
            && let Some(meta) = rst_meta
        {
            let sent = emitter.emit_rst_pair(&meta);
            if sent > 0 {
                counters.rst_sent.fetch_add(sent as u64, Ordering::Relaxed);
                if self.trace_packets {
                    println!("RST_INJECT sent={sent} reason=policy");
                }
            }
        }
    }

    pub fn publish_counters(&self, counters: &WorkerCounters) {
        counters.rx_packets.store(self.rx_total, Ordering::Relaxed);
        counters.tx_packets.store(self.tx_total, Ordering::Relaxed);
        counters
            .drop_packets
            .store(self.drop_total, Ordering::Relaxed);
        counters
            .active_flows
            .store(self.pipeline.active_flows() as u64, Ordering::Relaxed);
        counters.stage2_flows.store(
            self.pipeline.active_stage2_slots() as u64,
            Ordering::Relaxed,
        );
    }
}

pub fn parse_trace_packets_flag(val: Option<&std::ffi::OsStr>) -> bool {
    val.is_some_and(|v| v == "1")
}

fn observe_rst_parsed_if_enabled(
    send_rst: bool,
    rst_cache: &mut RstMetaCache,
    eth_addrs: &[u8; 12],
    pkt: &ParsedIp<'_>,
    observe_rst_dir: Option<bool>,
) -> Option<RstFlowMeta> {
    if !(send_rst || cfg!(feature = "rpc")) {
        return None;
    }
    observe_rst_dir.and_then(|is_a| {
        rst_cache
            .observe_parsed(eth_addrs, pkt, is_a)
            .and_then(|k| rst_cache.get(&k))
    })
}

#[cfg(test)]
pub fn observe_rst_if_enabled(
    send_rst: bool,
    rst_cache: &mut RstMetaCache,
    frame: &[u8],
    observe_rst_dir: Option<bool>,
) -> Option<RstFlowMeta> {
    if !(send_rst || cfg!(feature = "rpc")) {
        return None;
    }
    observe_rst_dir.and_then(|is_a| {
        rst_cache
            .observe_frame(frame, is_a)
            .and_then(|k| rst_cache.get(&k))
    })
}
