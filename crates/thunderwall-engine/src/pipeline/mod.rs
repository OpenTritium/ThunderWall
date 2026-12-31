//! Deterministic L1 packet inspection pipeline shared by offline replay and live workers.

use std::collections::HashSet;
use std::sync::Arc;

use thunderwall_common::{
    CanonicalFlowKey, DomainHash, Etld1Hash, FACT_JA4T, Ja4Hash, MonotonicSec,
};
use thunderwall_dpi::flow::FlowEntry;
use thunderwall_dpi::flow_slab::{EvictedFlow, FlowSlab, Stage2Slab};
use thunderwall_dpi::parsers::ja4t::{Ja4tFacts, parse_ja4t};
use thunderwall_dpi::parsers::quic::QuicCryptoReasm;
use thunderwall_dpi::quic_cid::QuicCidTable;
use thunderwall_dpi::reasm::{DEFAULT_MAX_FLOW_BYTES, ReasmSlab, ReasmStream};
use thunderwall_dpi::{
    AppPluginDispatcher, DnsCache, FlowIdx, Stage2Idx, parsers::tls::TlsScratch,
};
use thunderwall_io::parse::{
    IP_PROTO_TCP, IP_PROTO_UDP, NORM_STRICT_REJECT_MASK, ParsedFrame, ParsedIp, TCP_ACK, TCP_RST,
    TCP_SYN, parse_frame, parse_ip_packet_with_l4_csum,
};
use thunderwall_io::{IoError, PacketIo};
use thunderwall_policy::{LiveDataSetStore, PolicySnapshot, RuleAction, RuleMode};

use eval::{
    EvalCtx, EvalInput, evaluate_packet, packet_meta_from_parsed, release_stage2_slot_parts,
    tracked_outcome, tunnel_identity_hash,
};

macro_rules! eval_ctx {
    ($self:expr, $now:expr) => {
        EvalCtx {
            policy: &$self.policy,
            datasets: &$self.datasets,
            eager_tls_fingerprints: $self.eager_tls_fingerprints,
            eager_fet_telemetry: $self.eager_fet_telemetry,
            eager_quic: &mut $self.eager_quic,
            dns_cache: &$self.dns_cache,
            tls_scratch: &mut $self.tls_scratch,
            plugin_dispatcher: $self.plugin_dispatcher.as_deref_mut(),
            now_sec: $now,
        }
    };
}

mod eval;
mod fact_view;
mod pending_dns;
mod quic;
mod track;
mod types;

use pending_dns::PendingDnsTable;
use track::{track_other, track_tcp, track_udp};
use types::{EvalResult, FlowFlags, PendingAllow, drop_outcome, forward_outcome};

pub use types::{
    FlowDecision, FlowOffload, PacketOutcome, PacketVerdict, PipelineConfig, PipelineReport,
};

/// Single-worker L1 packet inspection pipeline.
#[expect(clippy::struct_excessive_bools)]
pub struct InspectionPipeline {
    policy: PolicySnapshot,
    datasets: Arc<LiveDataSetStore>,
    eager_tls_fingerprints: bool,
    eager_fet_telemetry: bool,
    strict_normalization: bool,
    min_tcp_payload_ttl: u8,
    drop_syn_with_payload: bool,
    eager_quic: QuicCryptoReasm,
    quic_cids: QuicCidTable,
    flows: FlowSlab,
    pending_allows: Box<[Option<PendingAllow>]>,
    flow_ja4t: Box<[Option<Ja4tFacts>]>,
    flow_tunnel_hash: Box<[u64]>,
    stage2: Stage2Slab,
    stage2_owner: Box<[FlowIdx]>,
    stage2_alloc_sec: Box<[MonotonicSec]>,
    stage2_reasm_timeout_sec: u32,
    stage2_reap_cursor: usize,
    reasm: ReasmSlab,
    reasm_streams: Box<[ReasmStream]>,
    quic_reasms: Box<[QuicCryptoReasm]>,
    quic_active: Box<[bool]>,
    dns_cache: DnsCache,
    trusted_dns_servers: HashSet<[u8; 16]>,
    pending_dns: PendingDnsTable,
    scratch: Box<[u8]>,
    tls_scratch: TlsScratch,
    plugin_dispatcher: Option<Box<dyn AppPluginDispatcher>>,
}

impl std::fmt::Debug for InspectionPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectionPipeline")
            .field("rules", &self.policy.rule_count())
            .field("active_flows", &self.flows.len())
            .field("free_stage2_slots", &self.stage2.free_count())
            .field("free_reasm_pages", &self.reasm.free_pages())
            .field("pending_dns_len", &self.pending_dns.len())
            .field("dns_cache", &self.dns_cache)
            .finish_non_exhaustive()
    }
}

impl InspectionPipeline {
    /// Creates a new offline pipeline backed by `policy` and `config`.
    pub fn new(policy: PolicySnapshot, config: &PipelineConfig) -> Self {
        let flows = FlowSlab::new(config.flow_capacity);
        let pending_allows = vec![None; config.flow_capacity].into_boxed_slice();
        let flow_ja4t = vec![None; config.flow_capacity].into_boxed_slice();
        let flow_tunnel_hash = vec![0u64; config.flow_capacity].into_boxed_slice();
        let stage2 = Stage2Slab::new(config.stage2_capacity);
        let stage2_owner = vec![FlowIdx::NONE; config.stage2_capacity].into_boxed_slice();
        let stage2_alloc_sec =
            vec![MonotonicSec::new(0); config.stage2_capacity].into_boxed_slice();
        let reasm = ReasmSlab::with_limits(
            config.reasm_pages,
            DEFAULT_MAX_FLOW_BYTES,
            config.max_pages_per_source,
        );
        let reasm_streams = vec![ReasmStream::new(); config.stage2_capacity].into_boxed_slice();
        let quic_reasms = vec![QuicCryptoReasm::new(); config.stage2_capacity].into_boxed_slice();
        let quic_active = vec![false; config.stage2_capacity].into_boxed_slice();
        let dns_cache = DnsCache::new(config.dns_cache_sets, config.dns_cache_seed);
        let pending_dns = PendingDnsTable::new(config.pending_dns_capacity);
        Self {
            policy,
            datasets: Arc::new(LiveDataSetStore::default()),
            eager_tls_fingerprints: config.eager_tls_fingerprints,
            eager_fet_telemetry: config.eager_fet_telemetry,
            strict_normalization: config.strict_normalization,
            min_tcp_payload_ttl: config.min_tcp_payload_ttl,
            drop_syn_with_payload: config.drop_syn_with_payload,
            eager_quic: QuicCryptoReasm::new(),
            quic_cids: QuicCidTable::new(config.quic_cid_capacity, config.quic_cid_ttl_sec),
            flows,
            pending_allows,
            flow_ja4t,
            flow_tunnel_hash,
            stage2,
            stage2_owner,
            stage2_alloc_sec,
            stage2_reasm_timeout_sec: config.stage2_reasm_timeout_sec,
            stage2_reap_cursor: 0,
            reasm,
            reasm_streams,
            quic_reasms,
            quic_active,
            dns_cache,
            trusted_dns_servers: config.trusted_dns_servers.clone(),
            pending_dns,
            scratch: vec![0u8; DEFAULT_MAX_FLOW_BYTES].into_boxed_slice(),
            tls_scratch: TlsScratch::new(),
            plugin_dispatcher: None,
        }
    }

    /// Installs or removes an optional zero-dep [`AppPluginDispatcher`] (e.g., `thunderwall-wasm`).
    pub fn set_plugin_dispatcher(&mut self, dispatcher: Option<Box<dyn AppPluginDispatcher>>) {
        self.plugin_dispatcher = dispatcher;
    }

    fn cleanup_evicted_flow(&mut self, flow_idx: FlowIdx, evicted: EvictedFlow) {
        self.release_stage2_slot(evicted.stage2_idx);
        let slot = flow_idx.as_usize();
        self.pending_allows[slot] = None;
        self.flow_ja4t[slot] = None;
        self.flow_tunnel_hash[slot] = 0;
        if let Some(dispatcher) = self.plugin_dispatcher.as_deref_mut() {
            dispatcher.reset_flow(slot);
        }
    }

    /// Removes `key` from `FlowSlab` and releases any attached `Stage2Slab` / QUIC slot so a
    /// confirmed TCP 5-tuple reuse undergoes fresh DPI inspection.
    pub fn reset_flow(&mut self, key: &CanonicalFlowKey) -> bool {
        let removed_slot = self.flows.index_of(key);
        let Some(removed) = self.flows.remove(key) else {
            return false;
        };
        if let Some(slot) = removed_slot {
            self.cleanup_evicted_flow(
                slot,
                EvictedFlow {
                    key: *key,
                    stage2_idx: removed.hot.stage2_idx,
                },
            );
            return true;
        }
        self.release_stage2_slot(removed.hot.stage2_idx);
        true
    }

    /// Incrementally reaps up to `max_steps` idle flows from the `FlowSlab` LRU tail whose
    /// `last_seen_tick` is strictly older than `idle_ttl_sec`, releasing attached `Stage2Slab`,
    /// `ReasmSlab`, QUIC reassembly, pending-allow, `JA4T`, tunnel-hash, and plugin state.
    ///
    /// Also opportunistically reaps up to `max_steps` expired tail entries from
    /// `PendingDnsTable` and `QuicCidTable`. Returns the number of expired flows removed from
    /// `FlowSlab`.
    pub fn reap_expired_flows(
        &mut self,
        now_sec: u32,
        idle_ttl_sec: u32,
        max_steps: usize,
    ) -> usize {
        let now = MonotonicSec::new(now_sec);
        let mut reaped = 0usize;
        while reaped < max_steps {
            let Some((flow_idx, evicted)) = self.flows.pop_expired_tail(now, idle_ttl_sec) else {
                break;
            };
            self.cleanup_evicted_flow(flow_idx, evicted);
            reaped += 1;
        }
        let _ = self.pending_dns.reap_expired(now, max_steps);
        let _ = self.quic_cids.reap_expired(now, max_steps);
        let _ = self.reap_stale_stage2(now_sec, max_steps.max(64));
        reaped
    }

    /// Incrementally reaps up to `max_steps` stalled undecided `Stage2` reassembly slots whose
    /// allocation timestamp is strictly older than `stage2_reasm_timeout_sec`.
    ///
    /// Timed-out slots release their `Stage2Slab`, `ReasmSlab`, and `QuicCryptoReasm` state and
    /// mark the owning undecided flow fail-closed (`FLOW_DECIDED | FLOW_ACTION_DROP`) so a slow
    /// sender cannot bypass DPI after timeout. Returns the number of slots reaped.
    pub fn reap_stale_stage2(&mut self, now_sec: u32, max_steps: usize) -> usize {
        let cap = self.stage2_owner.len();
        if self.stage2_reasm_timeout_sec == 0 || cap == 0 || max_steps == 0 {
            return 0;
        }
        let now = MonotonicSec::new(now_sec);
        let timeout = self.stage2_reasm_timeout_sec;
        let steps = max_steps.min(cap);
        let mut cursor = self.stage2_reap_cursor % cap;
        let mut reaped = 0usize;
        for _ in 0..steps {
            let slot = cursor;
            cursor = (cursor + 1) % cap;
            let owner = self.stage2_owner[slot];
            if owner.is_none() || now.elapsed_since(self.stage2_alloc_sec[slot]) <= timeout {
                continue;
            }
            let s2_idx = Stage2Idx::new(slot as u32);
            self.release_stage2_slot(s2_idx);
            if let Some(entry) = self.flows.get_by_idx_mut(owner)
                && entry.hot.stage2_idx == s2_idx
            {
                entry.hot.stage2_idx = Stage2Idx::NONE;
                if !FlowFlags::from_raw(entry.hot.flags).is_decided() {
                    entry.hot.flags = FlowFlags::fail_closed_drop().raw();
                    self.pending_allows[owner.as_usize()] = None;
                }
            }
            reaped += 1;
        }
        self.stage2_reap_cursor = cursor;
        reaped
    }

    /// Returns a reference to the currently active [`PolicySnapshot`].
    #[inline]
    pub const fn policy(&self) -> &PolicySnapshot {
        &self.policy
    }

    /// Returns a reference to the currently active [`LiveDataSetStore`].
    #[inline]
    pub const fn datasets(&self) -> &Arc<LiveDataSetStore> {
        &self.datasets
    }

    /// Replaces the active Stage 1 live `DOMAIN`/`JA4` dataset snapshot without recompiling rules.
    pub fn replace_datasets(&mut self, datasets: Arc<LiveDataSetStore>) {
        self.datasets = datasets;
    }

    /// Atomically replaces the active [`PolicySnapshot`] and invalidates all in-flight pre-ACK
    /// `ALLOW` decisions computed under the previous snapshot.
    ///
    /// Returns the superseded [`PolicySnapshot`]. Clearing both `pending_allows` and the matching
    /// `FlowSlab` decision flags guarantees a stale pre-ACK `ALLOW` can never be promoted to
    /// `FlowOffload::Allow` after a stricter policy is installed, and ensures subsequent packets
    /// on those flows are re-evaluated against the new snapshot. Already-confirmed flows are left
    /// untouched so Core 0 eviction handles them without a thundering herd.
    pub fn replace_policy(&mut self, policy: PolicySnapshot) -> PolicySnapshot {
        let old = std::mem::replace(&mut self.policy, policy);
        for slot in &mut *self.pending_allows {
            let Some(pending) = slot.take() else {
                continue;
            };
            let stage2_to_release = self
                .flows
                .get_mut(&pending.decision().flow_key)
                .map(|entry| {
                    let flags = FlowFlags::from_raw(entry.hot.flags);
                    if !flags.is_allow_pending() {
                        return Stage2Idx::NONE;
                    }
                    // Clear decision and pending-allow flags alongside metadata so subsequent
                    // packets re-evaluate under the new snapshot instead of inheriting the
                    // superseded ALLOW decision.
                    entry.hot.flags = flags.clear_decision().raw();
                    entry.hot.matched_rule_id = 0;
                    entry.meta.sni_hash = DomainHash::ZERO;
                    entry.meta.etld1_hash = Etld1Hash::ZERO;
                    entry.meta.ja4_hash = Ja4Hash::ZERO;
                    std::mem::replace(&mut entry.hot.stage2_idx, Stage2Idx::NONE)
                });
            if let Some(stage2_idx) = stage2_to_release {
                release_stage2_slot_parts(
                    stage2_idx,
                    &mut self.stage2,
                    &mut self.stage2_owner,
                    &mut self.reasm,
                    &mut self.reasm_streams,
                    &mut self.quic_reasms,
                    &mut self.quic_active,
                );
            }
        }
        old
    }

    /// Returns the number of live flows currently stored in `FlowSlab`.
    #[inline]
    pub const fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Returns a live `FlowEntry` by canonical flow key for inspection/tests.
    #[inline]
    pub fn flow_entry(&self, key: &CanonicalFlowKey) -> Option<&FlowEntry> {
        self.flows.get(key)
    }

    /// Returns `true` when `key` currently holds a deferred `PendingAllow` awaiting peer confirmation.
    #[inline]
    pub fn is_flow_allow_pending(&self, key: &CanonicalFlowKey) -> bool {
        self.flows
            .get(key)
            .is_some_and(|e| FlowFlags::from_raw(e.hot.flags).is_allow_pending())
    }

    /// Returns the number of in-flight DNS queries currently tracked in `PendingDnsTable`.
    #[inline]
    pub const fn pending_dns_len(&self) -> usize {
        self.pending_dns.len()
    }

    /// Returns the number of free `Stage2Slab` slots available for pending TCP flows.
    #[inline]
    pub const fn free_stage2_slots(&self) -> usize {
        self.stage2.free_count()
    }

    /// Returns the number of currently allocated `Stage2Slab` slots.
    #[inline]
    pub fn active_stage2_slots(&self) -> usize {
        self.stage2_owner
            .len()
            .saturating_sub(self.stage2.free_count())
    }

    /// Returns the number of free 1 KiB pages available in `ReasmSlab`.
    #[inline]
    pub const fn free_reasm_pages(&self) -> usize {
        self.reasm.free_pages()
    }

    /// Replays all packets from `io` until EOF and returns the deterministic report.
    ///
    /// # Errors
    /// Propagates [`IoError`] returned by `io.next_packet()`.
    pub fn run_io<I: PacketIo>(&mut self, io: &mut I) -> Result<PipelineReport, IoError> {
        let mut report = PipelineReport::default();
        while let Some(view) = io.next_packet()? {
            report.total_packets += 1;
            let now_sec = (view.timestamp_ns / 1_000_000_000) as u32;
            let _ = self.process_frame(view.frame, now_sec, &mut report);
        }
        Ok(report)
    }

    /// Inspects one live frame and returns its forwarding verdict, optional L0 offload hint,
    /// and any newly emitted [`FlowDecision`].
    ///
    /// Callers may `report.decisions.clear()` between frames: every committed decision is also
    /// returned directly in [`PacketOutcome::decision`].
    pub fn inspect_frame(
        &mut self,
        frame: &[u8],
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        report.total_packets += 1;
        self.process_frame(frame, now_sec, report)
    }

    /// Inspects an already-parsed L3 packet and returns its forwarding verdict, optional L0
    /// offload hint, and any newly emitted [`FlowDecision`].
    pub fn inspect_parsed(
        &mut self,
        pkt: ParsedIp<'_>,
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        report.total_packets += 1;
        self.process_parsed_ip(pkt, now_sec, report)
    }

    /// Inspects one raw L3 `IPv4`/`IPv6` packet (without Ethernet header) and returns its
    /// forwarding verdict plus an optional L0 offload hint.
    ///
    /// Pass `trust_l4_csum = true` when the kernel reports `NFQA_SKB_CSUMNOTREADY`
    /// (`CHECKSUM_PARTIAL` on locally originated packets); `IPv4` header checksum validation
    /// remains enforced.
    pub fn inspect_ip_packet(
        &mut self,
        ip_packet: &[u8],
        trust_l4_csum: bool,
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        report.total_packets += 1;
        let Ok(pkt) = parse_ip_packet_with_l4_csum(ip_packet, trust_l4_csum) else {
            report.dropped_malformed += 1;
            return drop_outcome();
        };
        self.process_parsed_ip(pkt, now_sec, report)
    }

    #[inline]
    fn flow_flags(&self, key: &CanonicalFlowKey) -> FlowFlags {
        self.flows
            .get(key)
            .map_or(FlowFlags::EMPTY, |e| FlowFlags::from_raw(e.hot.flags))
    }

    fn process_frame(
        &mut self,
        frame: &[u8],
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        let Ok(parsed) = parse_frame(frame) else {
            report.dropped_malformed += 1;
            return drop_outcome();
        };

        let pkt = match parsed {
            ParsedFrame::Arp(_) => {
                report.arp_frames += 1;
                return forward_outcome();
            }
            ParsedFrame::Ip(ip) => ip,
        };
        self.process_parsed_ip(pkt, now_sec, report)
    }

    fn should_drop_normalized(&self, pkt: &ParsedIp<'_>) -> bool {
        (pkt.norm_flags & NORM_STRICT_REJECT_MASK) != 0
            || (self.min_tcp_payload_ttl > 0
                && !pkt.is_fragment
                && pkt.ip_proto == IP_PROTO_TCP
                && !pkt.l4_payload.is_empty()
                && pkt.hop_limit < self.min_tcp_payload_ttl)
            || (self.drop_syn_with_payload && pkt.syn_with_payload)
    }

    #[expect(clippy::too_many_lines)]
    fn process_parsed_ip(
        &mut self,
        pkt: ParsedIp<'_>,
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        // Drop desync / bad-checksum decoys before any DPI or AllowFlowMap insertion.
        if !pkt.csum_valid {
            report.dropped_bad_csum += 1;
            return drop_outcome();
        }
        if self.strict_normalization && self.should_drop_normalized(&pkt) {
            report.dropped_normalized += 1;
            return drop_outcome();
        }
        if pkt.is_fragment {
            report.ip_fragments += 1;
            return drop_outcome();
        }

        let meta = packet_meta_from_parsed(&pkt);
        let is_dns = pkt.ip_proto == IP_PROTO_UDP && (pkt.dst_port == 53 || pkt.src_port == 53);
        let tracked = pkt.ip_proto == IP_PROTO_TCP || (pkt.ip_proto == IP_PROTO_UDP && !is_dns);
        let now = MonotonicSec::new(now_sec);
        let cur_tunnel_hash = tunnel_identity_hash(&pkt.tunnel);

        let tunnel_collision = tracked
            && self
                .flows
                .index_of(&pkt.flow_key)
                .is_some_and(|idx| self.flow_tunnel_hash[idx.as_usize()] != cur_tunnel_hash);
        if tunnel_collision {
            // Do not read or mutate the cached FlowSlab entry owned by a different outer tunnel
            // context (or untunneled flow); evaluate this frame statelessly without L0 offload.
            let is_tcp = pkt.ip_proto == IP_PROTO_TCP;
            let pre_ja4t = if is_tcp
                && (pkt.tcp_flags & (TCP_SYN | TCP_ACK | TCP_RST)) == TCP_SYN
                && (self.policy.all_needed_facts() & FACT_JA4T) != 0
            {
                parse_ja4t(pkt.tcp_flags, pkt.tcp_window, pkt.tcp_options)
            } else {
                None
            };
            let input = if is_tcp {
                if pkt.l4_payload.is_empty() {
                    EvalInput::TcpNoPayload {
                        flow_slot: None,
                        ja4t: pre_ja4t,
                    }
                } else {
                    EvalInput::TcpStream {
                        payload: pkt.l4_payload,
                        flow_slot: None,
                        overlap: false,
                        truncated: false,
                        ja4t: pre_ja4t,
                    }
                }
            } else {
                EvalInput::OtherL3 {
                    payload: pkt.l4_payload,
                }
            };
            let mut ctx = eval_ctx!(self, now);
            let decision = match evaluate_packet(&mut ctx, &pkt, &meta, input, report) {
                EvalResult::Decided { decision, .. } => {
                    report.decisions.push(decision);
                    Some(decision)
                }
                EvalResult::Pending { .. } => None,
            };
            let enforced_drop = decision
                .is_some_and(|d| d.action == RuleAction::Drop && d.mode == RuleMode::Enforce);
            return PacketOutcome {
                verdict: if enforced_drop {
                    PacketVerdict::Drop
                } else {
                    PacketVerdict::Forward
                },
                offload: None,
                decision,
            };
        }

        let flags_before = if tracked {
            self.flow_flags(&pkt.flow_key)
        } else {
            FlowFlags::EMPTY
        };

        let track = if pkt.ip_proto == IP_PROTO_UDP {
            track_udp(self, &pkt, &meta, cur_tunnel_hash, now, report)
        } else if pkt.ip_proto == IP_PROTO_TCP {
            track_tcp(self, &pkt, &meta, cur_tunnel_hash, now, report)
        } else {
            track_other(self, &pkt, &meta, now, report)
        };

        if tracked {
            let flags_after = self.flow_flags(&pkt.flow_key);
            let mut outcome = tracked_outcome(flags_before, flags_after, &track);
            if pkt.tunnel.depth > 0 {
                // Keep decapsulated L3 tunnel traffic in L1 so outer/inner flows cannot hijack
                // or smuggle past L0 maps.
                outcome.offload = None;
            }
            outcome
        } else {
            let enforced_drop = track
                .decision
                .is_some_and(|d| d.action == RuleAction::Drop && d.mode == RuleMode::Enforce);
            PacketOutcome {
                verdict: if enforced_drop {
                    PacketVerdict::Drop
                } else {
                    PacketVerdict::Forward
                },
                offload: None,
                decision: track.decision,
            }
        }
    }

    fn release_stage2_slot(&mut self, stage2_idx: Stage2Idx) {
        release_stage2_slot_parts(
            stage2_idx,
            &mut self.stage2,
            &mut self.stage2_owner,
            &mut self.reasm,
            &mut self.reasm_streams,
            &mut self.quic_reasms,
            &mut self.quic_active,
        );
    }
}
