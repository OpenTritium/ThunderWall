//! `AF_XDP` inspection, delivery and offload lifecycle.

use std::io::Write;
#[cfg(feature = "rpc")]
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::{OnceLock, atomic::AtomicU32};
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
use crate::lifecycle::{LifecycleAction, LifecycleTracker};
use crate::rst_inject::{RstFlowMeta, RstMetaCache};
use crate::worker_common::{
    FLOW_IDLE_TIMEOUT_SEC, emit_allow_verdict_if_enabled, emit_verdict_if_enabled,
    init_worker_pipeline, reap_worker_pipeline,
};

use super::l1::emit_rst_pair_direct;
use super::{
    L1WorkerParams, PodWorkerState, WorkerCounters, WorkerInbox, open_pinned_array,
    open_pinned_hash_map, tx::Completions,
};

const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(25);
const LIFECYCLE_CAPACITY: usize = 4_096;
const RST_CACHE_CAPACITY: usize = 4_096;
const MAX_OVERRIDE_RST_MATCHES: usize = 64;

/// Reserve disjoint blocks across workers. A fresh process starts at a random
/// offset because pinned ALLOW values can outlive the loader. The 32-bit map ABI
/// still permits wraparound, so this guard is scoped to a single eviction scan.
#[derive(Default)]
struct FlowGenerations(u32);

impl FlowGenerations {
    fn next(&mut self) -> u32 {
        use std::hash::{BuildHasher, RandomState};
        const BLOCK: u32 = 4096;
        static NEXT: OnceLock<AtomicU32> = OnceLock::new();
        if self.0.is_multiple_of(BLOCK) {
            let allocator = NEXT.get_or_init(|| {
                let seed = RandomState::new().hash_one(()) as u32;
                AtomicU32::new(seed & !(BLOCK - 1))
            });
            self.0 = allocator.fetch_add(BLOCK, Ordering::Relaxed).max(1);
        }
        let generation = self.0;
        self.0 = self.0.wrapping_add(1);
        generation
    }
}

fn apply_offload(
    off: &FlowOffload,
    now_sec: u32,
    flow_gen: u32,
    allow_map: &mut HashMap<MapData, PodKey, PodAllow>,
    block_map: &mut HashMap<MapData, PodKey, PodBlock>,
) -> Result<(), aya::maps::MapError> {
    let decision = off.decision();
    let rule_id = decision
        .matched_rule_index
        .unwrap_or(thunderwall_common::NO_MATCHED_RULE);
    let key = PodKey(decision.flow_key);
    if decision.action == RuleAction::Drop {
        let val = BlockFlowVal {
            flow_id: decision.sni_hash,
            expire_sec: now_sec.saturating_add(FLOW_IDLE_TIMEOUT_SEC),
            rule_id,
            flow_gen,
            reason: 1,
            flags: 0,
        };
        block_map.insert(&key, &PodBlock(val), 0)
    } else {
        let val = AllowFlowVal {
            sni_hash: decision.sni_hash,
            etld1_hash: decision.etld1_hash,
            ja4_hash: decision.ja4_hash,
            flow_gen,
            rule_id,
            first_seen_sec: now_sec,
            last_seen_sec: now_sec,
            timeout_sec: FLOW_IDLE_TIMEOUT_SEC,
            app_proto_id: decision.app_proto_id,
            state: FLOW_STATE_ALLOW,
            flags: 0,
            reserved: [0; 16],
        };
        allow_map.insert(&key, &PodAllow(val), 0)
    }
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

pub struct PortPair<'a> {
    pub sock_a: &'a mut AfXdpSocket,
    pub sock_b: &'a mut AfXdpSocket,
    pub pool: &'a mut FramePool,
}

impl PortPair<'_> {
    fn emit_rst_pair(&mut self, meta: &RstFlowMeta) -> usize {
        emit_rst_pair_direct(meta, self.sock_a, self.sock_b, self.pool)
    }
}

pub struct InspectedFrame {
    pub outcome: PacketOutcome,
    pub rst_meta: Option<RstFlowMeta>,
}

pub struct WorkerCore {
    worker_id: u32,
    pub deploy_mode: XdpDeployMode,
    send_rst: bool,
    pub trace_packets: bool,
    pub egress_l3_mtu: L3Mtu,
    ws_map: Array<MapData, PodWorkerState>,
    allow_map: HashMap<MapData, PodKey, PodAllow>,
    block_map: HashMap<MapData, PodKey, PodBlock>,
    pub pipeline: InspectionPipeline,
    completions: Completions,
    generations: FlowGenerations,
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
        params: &L1WorkerParams,
        initial: thunderwall_engine::InspectionSnapshot,
    ) -> Result<Self, String> {
        let common = &params.common;
        let maps_dir = &params.maps_dir;
        let pipeline = init_worker_pipeline(common, initial, "pin worker")?;
        let ws_map: Array<MapData, PodWorkerState> =
            open_pinned_array(&maps_dir.join("WORKER_STATE_MAP"))?;
        let allow_map: HashMap<MapData, PodKey, PodAllow> =
            open_pinned_hash_map(&maps_dir.join("ALLOW_FLOW_MAP"))?;
        let block_map: HashMap<MapData, PodKey, PodBlock> =
            open_pinned_hash_map(&maps_dir.join("BLOCK_FLOW_MAP"))?;
        let now = Instant::now();
        Ok(Self {
            worker_id: common.worker_id,
            deploy_mode: params.deploy_mode,
            send_rst: common.send_rst,
            trace_packets: parse_trace_packets_flag(
                std::env::var_os("THUNDERWALL_TRACE_PKT").as_deref(),
            ),
            egress_l3_mtu: params.egress_l3_mtu,
            ws_map,
            allow_map,
            block_map,
            pipeline,
            completions: Completions::new(&params.pool),
            generations: FlowGenerations::default(),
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

    pub fn drain_control(
        &mut self,
        inbox: &mut WorkerInbox,
        counters: &WorkerCounters,
        emitter: &mut PortPair<'_>,
    ) {
        let rst_cache = &self.rst_cache;
        inbox.drain(&mut self.pipeline, counters, |target| {
            let matches = rst_cache.matching_target(&target, MAX_OVERRIDE_RST_MATCHES);
            let mut sent = 0usize;
            for meta in &matches {
                sent += emitter.emit_rst_pair(meta);
            }
            if sent > 0 {
                counters
                    .rst_submitted
                    .fetch_add(sent as u64, Ordering::Relaxed);
                println!("RST_INJECT sent={sent} reason=override");
                let _ = std::io::stdout().flush();
            }
        });
    }

    pub fn maybe_reap_flows(&mut self, now_sec: u32) {
        reap_worker_pipeline(&mut self.pipeline, &mut self.last_reap, now_sec);
    }

    pub fn inspect(
        &mut self,
        frame: &[u8],
        now_sec: u32,
        ingress_is_a: bool,
        counters: &WorkerCounters,
    ) -> InspectedFrame {
        let pkt = match parse_frame(frame) {
            Ok(ParsedFrame::Ip(pkt)) => pkt,
            Ok(ParsedFrame::Arp(_)) => {
                self.report.total_packets += 1;
                self.report.arp_frames += 1;
                return InspectedFrame {
                    outcome: PacketOutcome::Forward,
                    rst_meta: None,
                };
            }
            Err(_) => {
                self.report.total_packets += 1;
                self.report.dropped_malformed += 1;
                return InspectedFrame {
                    outcome: PacketOutcome::Drop,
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
                Some(ingress_is_a),
            )
        });
        let outcome = self.pipeline.inspect_parsed(pkt, now_sec, &mut self.report);
        if let Some(off) = outcome.offload()
            && off.decision().action == RuleAction::Drop
        {
            self.offload(off, now_sec, counters);
        }
        let already_allowed =
            outcome.verdict() == PacketVerdict::Forward && outcome.offload().is_none();
        handle_lifecycle_ctrl(
            &pkt,
            already_allowed,
            &mut self.lifecycle,
            &mut self.pipeline,
            &mut self.allow_map,
            now_sec,
            self.trace_packets,
        );
        InspectedFrame { outcome, rst_meta }
    }

    fn offload(&mut self, off: &FlowOffload, now_sec: u32, counters: &WorkerCounters) {
        let generation = self.generations.next();
        if let Err(err) = apply_offload(
            off,
            now_sec,
            generation,
            &mut self.allow_map,
            &mut self.block_map,
        ) {
            let previous = counters.offload_errors.fetch_add(1, Ordering::Relaxed);
            if previous == 0 || previous.is_power_of_two() {
                tracing::warn!(worker = self.worker_id, %err, "offload map update failed");
            }
        }
    }

    pub fn submitted(
        &mut self,
        outcome: &PacketOutcome,
        descs: &[thunderwall_io::afxdp_abi::XdpDesc],
    ) {
        self.tx_total += descs.len() as u64;
        if let Some(off) = outcome.offload() {
            self.completions.record(&mut self.pipeline, off, descs);
        }
        self.emit_decision(outcome);
    }

    pub fn complete(
        &mut self,
        addr: thunderwall_io::umem::CqFrameAddr,
        now_sec: u32,
        counters: &WorkerCounters,
    ) {
        if let Some(receipt) = self.completions.take(addr)
            && let Some(off) = self.pipeline.complete_delivery(receipt)
        {
            self.offload(&off, now_sec, counters);
            emit_allow_verdict_if_enabled(
                &self.pipeline,
                &off,
                #[cfg(feature = "rpc")]
                self.telemetry_ring.as_deref(),
            );
        }
    }

    pub fn emit_decision(&self, outcome: &PacketOutcome) {
        emit_verdict_if_enabled(
            &self.pipeline,
            outcome,
            #[cfg(feature = "rpc")]
            self.telemetry_ring.as_deref(),
        );
        if self.deploy_mode == XdpDeployMode::PassiveSpan
            && outcome.verdict() == PacketVerdict::Forward
            && let Some(off) = outcome.offload()
        {
            emit_allow_verdict_if_enabled(
                &self.pipeline,
                off,
                #[cfg(feature = "rpc")]
                self.telemetry_ring.as_deref(),
            );
        }
    }

    pub fn maybe_emit_policy_rst(
        &self,
        outcome: &PacketOutcome,
        rst_meta: Option<RstFlowMeta>,
        emitter: &mut PortPair<'_>,
        counters: &WorkerCounters,
    ) {
        if self.send_rst
            && outcome.verdict() == PacketVerdict::Drop
            && let Some(meta) = rst_meta
        {
            let sent = emitter.emit_rst_pair(&meta);
            if sent > 0 {
                counters
                    .rst_submitted
                    .fetch_add(sent as u64, Ordering::Relaxed);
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
        counters.record_pipeline(&self.pipeline);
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

#[cfg(test)]
#[test]
fn flow_generations_are_nonzero_disjoint_across_workers_and_wrap() {
    use std::collections::HashSet;
    let mut seen = HashSet::new();
    let mut a = FlowGenerations::default();
    let mut b = FlowGenerations::default();
    for _ in 0..9000 {
        for generation in [a.next(), b.next()] {
            assert_ne!(generation, 0);
            assert!(seen.insert(generation));
        }
    }
    let mut end = FlowGenerations(u32::MAX);
    assert_eq!(end.next(), u32::MAX);
    assert_ne!(end.next(), 0);
}
