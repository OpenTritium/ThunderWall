//! Deterministic L1 packet inspection pipeline shared by offline replay and live workers.

mod eval;
mod fact_view;
mod pending_dns;
mod quic;
mod types;

use std::collections::HashSet;
use std::sync::Arc;

use thunderwall_common::{
    CanonicalFlowKey, DomainHash, Etld1Hash, FACT_DNS, FACT_HTTP, FACT_JA4T, Ja4Hash, MonotonicSec,
};
use thunderwall_dpi::flow::FlowEntry;
use thunderwall_dpi::flow_slab::{EvictedFlow, FlowSlab, Stage2Slab};
use thunderwall_dpi::hash::fnv1a_64_ascii_lower;
use thunderwall_dpi::parsers::dns::{DnsFacts, parse_dns};
use thunderwall_dpi::parsers::ja4t::{Ja4tFacts, parse_ja4t};
use thunderwall_dpi::parsers::quic::{
    QuicCryptoReasm, is_quic_short_header, parse_quic_long_header,
};
use thunderwall_dpi::quic_cid::{QuicCidKey, QuicCidTable};
use thunderwall_dpi::reasm::{DEFAULT_MAX_FLOW_BYTES, ReasmError, ReasmSlab, ReasmStream};
use thunderwall_dpi::{
    AppPluginDispatcher, DnsCache, DnsEntry, FlowIdx, Stage2Idx, parsers::tls::TlsScratch,
};
use thunderwall_io::parse::{
    IP_PROTO_TCP, IP_PROTO_UDP, NORM_STRICT_REJECT_MASK, ParsedFrame, ParsedIp, TCP_ACK, TCP_RST,
    TCP_SYN, parse_frame, parse_ip_packet_with_l4_csum,
};
use thunderwall_io::{IoError, PacketIo};
use thunderwall_policy::{LiveDataSetStore, PacketMeta, PolicySnapshot, RuleAction, RuleMode};

use eval::{
    EvalCtx, EvalInput, evaluate_packet, expected_ack_for, packet_meta_from_parsed,
    peer_confirms_allow, record_flow_decision, release_stage2_slot_parts, tracked_outcome,
    tunnel_identity_hash,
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
use pending_dns::{PendingDnsKey, PendingDnsTable};
use quic::{UdpQuicCtx, peer_confirms_quic_allow};
use types::{
    EvalResult, FLOW_ACTION_ALLOW, FLOW_ACTION_DROP, FLOW_ALLOW_PENDING, FLOW_DECIDED,
    FLOW_HTTP_INIT_FWD, FLOW_KEEPALIVE_HTTP, FLOW_MODE_SHADOW, NO_MATCHED_RULE, PendingAllow,
    PendingTcpAllow, TrackOutcome,
};

pub use types::{
    DEFAULT_STAGE2_REASM_TIMEOUT_SEC, FlowDecision, FlowOffload, PacketOutcome, PacketVerdict,
    PipelineConfig, PipelineReport,
};

enum Stage2Slot {
    Ready(Stage2Idx),
    Exhausted(FlowDecision),
}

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
                if (entry.hot.flags & FLOW_DECIDED) == 0 {
                    entry.hot.flags = FLOW_DECIDED | FLOW_ACTION_DROP;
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
                    if (entry.hot.flags & FLOW_ALLOW_PENDING) == 0 {
                        return Stage2Idx::NONE;
                    }
                    // Clear FLOW_DECIDED and decision metadata alongside FLOW_ALLOW_PENDING so
                    // subsequent packets re-evaluate under the new snapshot instead of inheriting
                    // the superseded ALLOW decision.
                    entry.hot.flags &= !(FLOW_ALLOW_PENDING
                        | FLOW_DECIDED
                        | FLOW_ACTION_ALLOW
                        | FLOW_ACTION_DROP
                        | FLOW_MODE_SHADOW);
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
            .is_some_and(|e| (e.hot.flags & FLOW_ALLOW_PENDING) != 0)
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
            return PacketOutcome::drop();
        };
        self.process_parsed_ip(pkt, now_sec, report)
    }

    #[inline]
    fn flow_flags(&self, key: &CanonicalFlowKey) -> u32 {
        self.flows.get(key).map_or(0, |e| e.hot.flags)
    }

    fn process_frame(
        &mut self,
        frame: &[u8],
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        let Ok(parsed) = parse_frame(frame) else {
            report.dropped_malformed += 1;
            return PacketOutcome::drop();
        };

        let pkt = match parsed {
            ParsedFrame::Arp(_) => {
                report.arp_frames += 1;
                return PacketOutcome::forward();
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
            return PacketOutcome::drop();
        }
        if self.strict_normalization && self.should_drop_normalized(&pkt) {
            report.dropped_normalized += 1;
            return PacketOutcome::drop();
        }
        if pkt.is_fragment {
            report.ip_fragments += 1;
            return PacketOutcome::drop();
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
            0
        };

        let track = if pkt.ip_proto == IP_PROTO_UDP {
            self.process_udp(&pkt, &meta, cur_tunnel_hash, now, report)
        } else if pkt.ip_proto == IP_PROTO_TCP {
            self.process_tcp(&pkt, &meta, cur_tunnel_hash, now, report)
        } else {
            let mut ctx = eval_ctx!(self, now);
            let decision = match evaluate_packet(
                &mut ctx,
                &pkt,
                &meta,
                EvalInput::OtherL3 {
                    payload: pkt.l4_payload,
                },
                report,
            ) {
                EvalResult::Decided { decision, .. } => {
                    report.decisions.push(decision);
                    Some(decision)
                }
                EvalResult::Pending { .. } => None,
            };
            TrackOutcome {
                decision,
                ..TrackOutcome::none()
            }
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

    fn process_udp(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        cur_tunnel_hash: u64,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> TrackOutcome {
        if pkt.dst_port == 53 || pkt.src_port == 53 {
            let decision = self.process_udp_dns(pkt, meta, now_sec, report);
            return TrackOutcome {
                decision,
                ..TrackOutcome::none()
            };
        }

        if let Some(flow_idx) = self.flows.index_of(&pkt.flow_key) {
            self.flows.touch(flow_idx, now_sec);
            let flags = self
                .flows
                .get_by_idx(flow_idx)
                .expect("indexed flow slot must remain live")
                .hot
                .flags;
            if (flags & FLOW_ALLOW_PENDING) != 0 {
                return TrackOutcome {
                    confirmed_allow: self.try_confirm_pending_quic_allow(flow_idx, pkt, now_sec),
                    ..TrackOutcome::none()
                };
            }
            if (flags & FLOW_DECIDED) != 0 {
                return TrackOutcome::none();
            }
        }

        let short_hdr = is_quic_short_header(pkt.l4_payload);
        let migrated_entry = if short_hdr && pkt.tunnel.depth == 0 {
            self.quic_cids.lookup_short_header(
                meta.dst_ip,
                meta.dst_port,
                meta.ip_version,
                pkt.l4_payload,
                now_sec,
            )
        } else {
            None
        };

        let mut quic_ctx = UdpQuicCtx {
            flows: &mut self.flows,
            pending_allows: &mut self.pending_allows,
            flow_ja4t: &mut self.flow_ja4t,
            flow_tunnel_hash: &mut self.flow_tunnel_hash,
            quic_cids: &mut self.quic_cids,
            meta: *meta,
            tunnel_depth: pkt.tunnel.depth,
            initiator_is_forward: pkt.is_forward,
            cur_tunnel_hash,
            stage2: &mut self.stage2,
            stage2_owner: &mut self.stage2_owner,
            stage2_alloc_sec: &mut self.stage2_alloc_sec,
            reasm: &mut self.reasm,
            reasm_streams: &mut self.reasm_streams,
            quic_reasms: &mut self.quic_reasms,
            quic_active: &mut self.quic_active,
            evicted_slots: [None; 2],
            evicted_len: 0,
        };
        let mut ctx = eval_ctx!(self, now_sec);
        let eval = evaluate_packet(
            &mut ctx,
            pkt,
            meta,
            EvalInput::UdpQuic {
                payload: pkt.l4_payload,
                quic_ctx: &mut quic_ctx,
                is_short_header: short_hdr,
                migrated: migrated_entry.as_ref(),
            },
            report,
        );
        let stateless_drop = quic_ctx.apply_eval(pkt.flow_key, now_sec, &eval, report);
        let evicted_slots = quic_ctx.evicted_slots;
        let evicted_len = quic_ctx.evicted_len;
        if let Some(dispatcher) = self.plugin_dispatcher.as_deref_mut() {
            for slot in evicted_slots.into_iter().take(evicted_len).flatten() {
                dispatcher.reset_flow(slot.as_usize());
            }
        }
        let (decision, held_0rtt) = match eval {
            EvalResult::Decided { decision, .. } => {
                report.decisions.push(decision);
                (Some(decision), false)
            }
            EvalResult::Pending { held_0rtt, .. } => (None, held_0rtt),
        };
        TrackOutcome {
            confirmed_allow: None,
            decision,
            stateless_drop,
            held_0rtt,
        }
    }

    fn process_udp_dns(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> Option<FlowDecision> {
        let dns = parse_dns(pkt.l4_payload);
        if dns.valid_proto {
            if dns.is_response {
                self.record_dns_response(meta, &dns, now_sec, report);
            } else {
                let qname_hash = DomainHash::from_domain(dns.qname());
                let key = PendingDnsKey {
                    client_ip: meta.src_ip,
                    src_port: pkt.src_port,
                    txid: dns.txid,
                };
                if self
                    .pending_dns
                    .insert(key, qname_hash, now_sec.saturating_add(10), now_sec)
                {
                    report.pending_dns_evictions += 1;
                }
            }
        }
        let mut ctx = eval_ctx!(self, now_sec);
        match evaluate_packet(
            &mut ctx,
            pkt,
            meta,
            EvalInput::UdpDns {
                payload: pkt.l4_payload,
                dns: &dns,
            },
            report,
        ) {
            EvalResult::Decided { decision, .. } => {
                report.decisions.push(decision);
                Some(decision)
            }
            EvalResult::Pending { .. } => None,
        }
    }

    fn record_dns_response(
        &mut self,
        meta: &PacketMeta,
        dns: &DnsFacts,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) {
        if !self.trusted_dns_servers.is_empty() && !self.trusted_dns_servers.contains(&meta.src_ip)
        {
            return;
        }
        let key = PendingDnsKey {
            client_ip: meta.dst_ip,
            src_port: meta.dst_port,
            txid: dns.txid,
        };
        let Some(pending) = self.pending_dns.remove(&key) else {
            return;
        };
        if pending.expire_sec < now_sec {
            return;
        }
        let qname_hash = DomainHash::from_domain(dns.qname());
        if qname_hash != pending.qname_hash {
            return;
        }
        let etld1_hash = Etld1Hash::from_etld1(dns.etld1());
        let max_records = usize::from(dns.answer_count).min(8);
        for ans in &dns.answers[..max_records] {
            let ttl = ans.ttl.max(1);
            let entry = DnsEntry {
                client_ip: meta.dst_ip,
                resolved_ip: ans.ip,
                domain_hash: qname_hash,
                etld1_hash,
                expire_sec: now_sec.saturating_add(ttl),
                flags: 0,
            };
            if self.dns_cache.insert(entry, now_sec, ttl) {
                report.dns_cache_inserts += 1;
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

    fn apply_tcp_decision(
        &mut self,
        flow_idx: FlowIdx,
        pkt: &ParsedIp<'_>,
        decision: &FlowDecision,
    ) {
        let keepalive_http = decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Allow
            && (decision.facts_requested & FACT_HTTP) != 0;
        if keepalive_http {
            // Keep plaintext HTTP/1.x flows in L1 with FLOW_DECIDED cleared and stage2 released
            // so Request #2 begins a fresh head parse instead of smuggling past ALLOW_FLOW_MAP.
            // Limitation: Content-Length / Transfer-Encoding body framing and pipelined requests
            // sharing one TCP segment are not parsed; non-HTTP body segments yield NotHttp and
            // pass without dropping or offloading.
            self.pending_allows[flow_idx.as_usize()] = None;
            let entry = self
                .flows
                .get_by_idx_mut(flow_idx)
                .expect("flow slot must remain live");
            entry.hot.stage2_idx = Stage2Idx::NONE;
            entry.hot.flags = FLOW_KEEPALIVE_HTTP
                | if pkt.is_forward {
                    FLOW_HTTP_INIT_FWD
                } else {
                    0
                };
            entry.hot.matched_rule_id = decision
                .matched_rule_id
                .and_then(|id| u32::try_from(id).ok())
                .unwrap_or(NO_MATCHED_RULE);
            return;
        }

        let keepalive_tcp_dns = decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Allow
            && (pkt.dst_port == 53 || pkt.src_port == 53)
            && (self.policy.all_needed_facts() & FACT_DNS) != 0;
        if keepalive_tcp_dns {
            // Keep TCP/53 DNS flows in L1 with FLOW_DECIDED cleared and stage2 released so
            // server->client responses (e.g., DNSSEC TC=1 TCP fallback) and follow-up queries
            // are each inspected rather than bypassed by bidirectional ALLOW_FLOW_MAP.
            self.pending_allows[flow_idx.as_usize()] = None;
            let entry = self
                .flows
                .get_by_idx_mut(flow_idx)
                .expect("flow slot must remain live");
            entry.hot.stage2_idx = Stage2Idx::NONE;
            entry.hot.flags = 0;
            entry.hot.matched_rule_id = decision
                .matched_rule_id
                .and_then(|id| u32::try_from(id).ok())
                .unwrap_or(NO_MATCHED_RULE);
            return;
        }

        let entry = self
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("flow slot must remain live");
        record_flow_decision(entry, decision);

        if decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Allow
            && pkt.tunnel.depth == 0
        {
            // Iron rule #1: defer TCP ALLOW offload until a valid opposite-direction segment
            // acknowledges this deciding packet (or sends reverse payload) without RST.
            entry.hot.flags |= FLOW_ALLOW_PENDING;
            self.pending_allows[flow_idx.as_usize()] = Some(PendingAllow::Tcp(PendingTcpAllow {
                decision: *decision,
                expected_ack: expected_ack_for(pkt),
                initiator_is_forward: pkt.is_forward,
            }));
        } else {
            self.pending_allows[flow_idx.as_usize()] = None;
        }
    }

    fn try_confirm_pending_allow(
        &mut self,
        flow_idx: FlowIdx,
        pkt: &ParsedIp<'_>,
    ) -> Option<FlowOffload> {
        let Some(PendingAllow::Tcp(pending)) = self.pending_allows[flow_idx.as_usize()] else {
            return None;
        };
        debug_assert_eq!(pending.decision.flow_key, pkt.flow_key);
        if pending.decision.flow_key != pkt.flow_key || !peer_confirms_allow(pkt, &pending) {
            return None;
        }
        self.pending_allows[flow_idx.as_usize()] = None;
        let entry = self
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("pending allow flow slot must remain live");
        entry.hot.flags &= !FLOW_ALLOW_PENDING;
        Some(FlowOffload {
            flow_key: pending.decision.flow_key,
            action: RuleAction::Allow,
            decision: pending.decision,
        })
    }

    fn try_confirm_pending_quic_allow(
        &mut self,
        flow_idx: FlowIdx,
        pkt: &ParsedIp<'_>,
        now_sec: MonotonicSec,
    ) -> Option<FlowOffload> {
        let Some(PendingAllow::Quic(pending)) = self.pending_allows[flow_idx.as_usize()] else {
            return None;
        };
        debug_assert_eq!(pending.decision.flow_key, pkt.flow_key);
        if pending.decision.flow_key != pkt.flow_key || !peer_confirms_quic_allow(pkt, &pending) {
            return None;
        }
        self.pending_allows[flow_idx.as_usize()] = None;
        let entry = self
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("pending QUIC allow flow slot must remain live");
        entry.hot.flags &= !FLOW_ALLOW_PENDING;
        if let Some(hdr) = parse_quic_long_header(pkt.l4_payload)
            && let Some(key) = QuicCidKey::new(
                pending.server_ip,
                pending.server_port,
                pending.ip_version,
                hdr.scid,
            )
        {
            let mut saved = pending.saved;
            saved.blocked = false;
            saved.last_seen_sec = now_sec;
            let _ = self.quic_cids.insert(key, saved);
        }
        Some(FlowOffload {
            flow_key: pending.decision.flow_key,
            action: RuleAction::Allow,
            decision: pending.decision,
        })
    }

    fn ensure_tcp_stage2_slot(
        &mut self,
        flow_idx: FlowIdx,
        existing_stage2_idx: Stage2Idx,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> Stage2Slot {
        if existing_stage2_idx.is_some() {
            return Stage2Slot::Ready(existing_stage2_idx);
        }
        let Some(new_idx) = self.stage2.alloc() else {
            // Stage2Slab exhausted: fail-closed immediately without buffering.
            report.reasm_pool_exhausted += 1;
            let mut ctx = eval_ctx!(self, now_sec);
            let EvalResult::Decided { decision, .. } = evaluate_packet(
                &mut ctx,
                pkt,
                meta,
                EvalInput::TcpStream {
                    payload: pkt.l4_payload,
                    flow_slot: Some(flow_idx.as_usize()),
                    overlap: false,
                    truncated: true,
                    ja4t: self.flow_ja4t[flow_idx.as_usize()],
                },
                report,
            ) else {
                panic!("truncated evaluation must always emit a decision");
            };
            report.decisions.push(decision);
            self.apply_tcp_decision(flow_idx, pkt, &decision);
            return Stage2Slot::Exhausted(decision);
        };
        let src_id = fnv1a_64_ascii_lower(&meta.src_ip);
        self.reasm_streams[new_idx.as_usize()] = ReasmStream::for_source(src_id);
        self.stage2_owner[new_idx.as_usize()] = flow_idx;
        self.stage2_alloc_sec[new_idx.as_usize()] = now_sec;
        let entry = self
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("flow slot must remain live");
        entry.hot.stage2_idx = new_idx;
        Stage2Slot::Ready(new_idx)
    }

    #[expect(clippy::too_many_lines)]
    fn process_tcp(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        cur_tunnel_hash: u64,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> TrackOutcome {
        let is_pure_syn = (pkt.tcp_flags & (TCP_SYN | TCP_ACK | TCP_RST)) == TCP_SYN;
        let wants_ja4t = (self.policy.all_needed_facts() & FACT_JA4T) != 0;

        if pkt.l4_payload.is_empty() {
            // Empty ACKs may confirm an already-tracked pending ALLOW flow, but unknown empty
            // segments (e.g., bare SYNs) must not allocate or evict FlowSlab entries unless the
            // active policy references FACT_JA4T.
            let is_pending_allow = self
                .flows
                .get(&pkt.flow_key)
                .is_some_and(|e| (e.hot.flags & FLOW_ALLOW_PENDING) != 0);
            if !is_pending_allow {
                if !is_pure_syn || !wants_ja4t {
                    if is_pure_syn
                        && !wants_ja4t
                        && self.policy.default_action() == RuleAction::Drop
                    {
                        return self.eval_syn_default_deny(pkt, meta, now_sec, report);
                    }
                    return TrackOutcome::none();
                }
                let ja4t = parse_ja4t(pkt.tcp_flags, pkt.tcp_window, pkt.tcp_options);
                let (flow_idx, evicted) = self.flows.insert_or_evict(pkt.flow_key, now_sec);
                if let Some(evicted) = evicted {
                    report.flow_evictions += 1;
                    self.cleanup_evicted_flow(flow_idx, evicted);
                }
                let existing_flags = self
                    .flows
                    .get_by_idx(flow_idx)
                    .expect("inserted flow slot must be live")
                    .hot
                    .flags;
                if existing_flags == 0 && self.flow_tunnel_hash[flow_idx.as_usize()] == 0 {
                    self.flow_tunnel_hash[flow_idx.as_usize()] = cur_tunnel_hash;
                }
                if (existing_flags & FLOW_ALLOW_PENDING) != 0 {
                    return TrackOutcome {
                        confirmed_allow: self.try_confirm_pending_allow(flow_idx, pkt),
                        ..TrackOutcome::none()
                    };
                }
                if (existing_flags & FLOW_DECIDED) != 0 {
                    return TrackOutcome::none();
                }
                self.flow_ja4t[flow_idx.as_usize()] = ja4t;
                if let Some(entry) = self.flows.get_by_idx_mut(flow_idx) {
                    entry.meta.ja4t_hash = ja4t.map_or(0, |j| j.hash);
                }
                let mut ctx = eval_ctx!(self, now_sec);
                let outcome = evaluate_packet(
                    &mut ctx,
                    pkt,
                    meta,
                    EvalInput::TcpNoPayload {
                        flow_slot: Some(flow_idx.as_usize()),
                        ja4t,
                    },
                    report,
                );
                if let EvalResult::Decided { decision, .. } = outcome {
                    report.decisions.push(decision);
                    self.apply_tcp_decision(flow_idx, pkt, &decision);
                    return TrackOutcome {
                        decision: Some(decision),
                        ..TrackOutcome::none()
                    };
                }
                return TrackOutcome::none();
            }
        }

        let (flow_idx, evicted) = self.flows.insert_or_evict(pkt.flow_key, now_sec);
        if let Some(evicted) = evicted {
            report.flow_evictions += 1;
            self.cleanup_evicted_flow(flow_idx, evicted);
        }

        let (existing_flags, existing_stage2_idx) = {
            let existing = self
                .flows
                .get_by_idx(flow_idx)
                .expect("inserted flow slot must be live");
            (existing.hot.flags, existing.hot.stage2_idx)
        };
        if existing_flags == 0 && self.flow_tunnel_hash[flow_idx.as_usize()] == 0 {
            self.flow_tunnel_hash[flow_idx.as_usize()] = cur_tunnel_hash;
        }
        if (existing_flags & FLOW_ALLOW_PENDING) != 0 {
            return TrackOutcome {
                confirmed_allow: self.try_confirm_pending_allow(flow_idx, pkt),
                ..TrackOutcome::none()
            };
        }
        if (existing_flags & FLOW_DECIDED) != 0 {
            return TrackOutcome::none();
        }
        if (existing_flags & FLOW_KEEPALIVE_HTTP) != 0 {
            let init_fwd = (existing_flags & FLOW_HTTP_INIT_FWD) != 0;
            if pkt.is_forward != init_fwd {
                // Skip reverse-direction server responses on HTTP keep-alive flows so they do
                // not corrupt the client reassembly stream or trigger a non-HTTP ALLOW offload.
                return TrackOutcome::none();
            }
        }
        if is_pure_syn && wants_ja4t && self.flow_ja4t[flow_idx.as_usize()].is_none() {
            let ja4t = parse_ja4t(pkt.tcp_flags, pkt.tcp_window, pkt.tcp_options);
            self.flow_ja4t[flow_idx.as_usize()] = ja4t;
            if let Some(entry) = self.flows.get_by_idx_mut(flow_idx) {
                entry.meta.ja4t_hash = ja4t.map_or(0, |j| j.hash);
            }
        }

        let stage2_idx = match self.ensure_tcp_stage2_slot(
            flow_idx,
            existing_stage2_idx,
            pkt,
            meta,
            now_sec,
            report,
        ) {
            Stage2Slot::Ready(idx) => idx,
            Stage2Slot::Exhausted(decision) => {
                return TrackOutcome {
                    decision: Some(decision),
                    ..TrackOutcome::none()
                };
            }
        };

        let mut overlap = false;
        let mut truncated = false;
        let mut pool_failed = false;
        let copied = {
            let stream = &mut self.reasm_streams[stage2_idx.as_usize()];
            match self.reasm.push(stream, pkt.seq, pkt.l4_payload) {
                Ok(_) => {}
                Err(ReasmError::OverlapDetected) => overlap = true,
                Err(ReasmError::Truncated) => truncated = true,
                Err(ReasmError::PoolExhausted | ReasmError::SourceQuotaExceeded) => {
                    report.reasm_pool_exhausted += 1;
                    truncated = true;
                    pool_failed = true;
                }
            }
            self.reasm.copy_contiguous(stream, &mut self.scratch)
        };

        let eval_payload = if pool_failed && copied == 0 {
            pkt.l4_payload
        } else {
            &self.scratch[..copied]
        };

        let mut ctx = eval_ctx!(self, now_sec);
        let outcome = evaluate_packet(
            &mut ctx,
            pkt,
            meta,
            EvalInput::TcpStream {
                payload: eval_payload,
                flow_slot: Some(flow_idx.as_usize()),
                overlap,
                truncated,
                ja4t: self.flow_ja4t[flow_idx.as_usize()],
            },
            report,
        );

        if let EvalResult::Decided { decision, .. } = outcome {
            report.decisions.push(decision);
            self.release_stage2_slot(stage2_idx);
            self.apply_tcp_decision(flow_idx, pkt, &decision);
            TrackOutcome {
                decision: Some(decision),
                ..TrackOutcome::none()
            }
        } else {
            report.pending_segments += 1;
            TrackOutcome::none()
        }
    }

    fn eval_syn_default_deny(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> TrackOutcome {
        let mut candidates = self.policy.index().candidates(meta);
        let mut can_pass = false;
        while let Some(idx) = candidates.pop_next() {
            let rule = &self.policy.rules()[idx];
            if rule.action != RuleAction::Drop || rule.mode == RuleMode::Shadow {
                can_pass = true;
                break;
            }
        }
        if !can_pass {
            let decision = FlowDecision {
                flow_key: pkt.flow_key,
                action: RuleAction::Drop,
                mode: RuleMode::Enforce,
                matched_rule_id: None,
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
                src_is_ep0: pkt.is_forward,
                evasion_signals: 0,
            };
            report.decisions.push(decision);
            return TrackOutcome {
                decision: Some(decision),
                stateless_drop: true,
                ..TrackOutcome::none()
            };
        }
        let mut ctx = eval_ctx!(self, now_sec);
        let eval = evaluate_packet(
            &mut ctx,
            pkt,
            meta,
            EvalInput::TcpNoPayload {
                flow_slot: None,
                ja4t: None,
            },
            report,
        );
        if let EvalResult::Decided { decision, .. } = eval
            && decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Drop
        {
            report.decisions.push(decision);
            return TrackOutcome {
                decision: Some(decision),
                stateless_drop: true,
                ..TrackOutcome::none()
            };
        }
        TrackOutcome::none()
    }
}
