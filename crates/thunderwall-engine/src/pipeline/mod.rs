//! Deterministic L1 packet inspection pipeline shared by offline replay and live workers.

use std::collections::HashSet;
use std::sync::Arc;

use thunderwall_common::{
    CanonicalFlowKey, DomainHash, Etld1Hash, FactMask, IpProto, Ja4Hash, MonotonicNs, MonotonicSec,
};
use thunderwall_dpi::flow::FlowEntry;
use thunderwall_dpi::flow_slab::EvictedFlow;
use thunderwall_dpi::parsers::ja4t::parse_ja4t;
use thunderwall_dpi::parsers::quic::QuicCryptoReasm;
use thunderwall_dpi::reasm::ReasmStream;
use thunderwall_dpi::{AppPluginDispatcher, DnsCache, FlowIdx, parsers::tls::TlsScratch};
use thunderwall_io::parse::{
    L4Header, ParsedFrame, ParsedIp, parse_frame, parse_ip_packet_with_l4_csum,
};
use thunderwall_io::{IoError, PacketIo};
use thunderwall_policy::{LiveDataSetStore, PolicySnapshot, RuleAction, RuleMode};

use eval::{EvalCtx, EvalInput, evaluate_packet, tunnel_identity_hash};

macro_rules! eval_ctx {
    ($self:expr, $now:expr) => {
        EvalCtx {
            policy: &$self.snapshot.policy,
            datasets: &$self.snapshot.datasets,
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
mod flow_store;
mod pending_allow;
mod pending_dns;
mod quic;
mod track;
mod types;

use crate::Occupancy;
use flow_store::{FlowStore, TrackedFlow};
pub use pending_allow::DeliveryReceipt;
use pending_dns::PendingDnsTable;
use track::{track_other, track_tcp, track_udp};
use types::{EvalResult, FlowFlags};

pub use types::{
    DecisionFlags, FlowDecision, FlowOffload, NormalizationConfig, PacketOutcome, PacketVerdict,
    PipelineConfig, PipelineReport,
};

/// The complete immutable input to a worker. Both fields are shared handles:
/// cloning a snapshot never walks rules or dataset entries.
#[derive(Clone, Debug)]
pub struct InspectionSnapshot {
    pub policy: PolicySnapshot,
    pub datasets: LiveDataSetStore,
    /// Label captured with each verdict, even if the RPC pump drains it later.
    pub policy_version: Option<Arc<str>>,
}

impl InspectionSnapshot {
    pub fn new(policy: PolicySnapshot, datasets: LiveDataSetStore) -> Self {
        Self {
            policy,
            datasets,
            policy_version: None,
        }
    }

    #[must_use]
    pub fn versioned(mut self, version: impl Into<Arc<str>>) -> Self {
        self.policy_version = Some(version.into());
        self
    }

    /// Build a candidate without changing the live dataset directory.
    #[must_use]
    pub fn with_policy(&self, policy: PolicySnapshot) -> Self {
        Self::new(policy, self.datasets.clone())
    }

    /// Build a candidate without recompiling or copying the active indexes.
    #[must_use]
    pub fn with_datasets(&self, datasets: LiveDataSetStore) -> Self {
        Self {
            policy: self.policy.clone(),
            datasets,
            policy_version: self.policy_version.clone(),
        }
    }
}

impl From<PolicySnapshot> for InspectionSnapshot {
    fn from(policy: PolicySnapshot) -> Self {
        Self::new(policy, LiveDataSetStore::default())
    }
}

/// Which cached L1 decisions must be reconsidered on the next packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowInvalidation {
    /// Regular refresh. Unconfirmed allows must never survive a snapshot change.
    PendingAllows,
    /// Revoke matching established allows using the same evidence and rule
    /// priority as the XDP map walk. Unrelated cached flows stay resolved.
    MatchingAllows,
    /// Also invalidate confirmed enforce-allow decisions when an entire
    /// offload generation is retired, as in NFQUEUE mode.
    AllAllows,
}

/// Single-worker L1 packet inspection pipeline.
pub struct InspectionPipeline {
    snapshot: InspectionSnapshot,
    eager_tls_fingerprints: bool,
    eager_fet_telemetry: bool,
    normalization: NormalizationConfig,
    eager_quic: QuicCryptoReasm,
    store: FlowStore,
    dns_cache: DnsCache,
    trusted_dns_servers: HashSet<std::net::IpAddr>,
    pending_dns: PendingDnsTable,
    scratch: Box<[u8]>,
    tls_scratch: TlsScratch,
    plugin_dispatcher: Option<Box<dyn AppPluginDispatcher>>,
}

impl std::fmt::Debug for InspectionPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectionPipeline")
            .field("rules", &self.snapshot.policy.rule_count())
            .field("active_flows", &self.store.flows.len())
            .field("free_stage2_slots", &self.store.stage2.free_count())
            .field("free_reasm_pages", &self.store.reasm.free_pages())
            .field("pending_dns_len", &self.pending_dns.len())
            .field("dns_cache", &self.dns_cache)
            .finish_non_exhaustive()
    }
}

impl InspectionPipeline {
    /// Creates a pipeline from one complete snapshot. Passing just a compiled
    /// policy starts with an empty dataset store, useful for offline replay.
    pub fn new(snapshot: impl Into<InspectionSnapshot>, config: &PipelineConfig) -> Self {
        let dns_cache = DnsCache::new(config.dns_cache_sets, config.dns_cache_seed);
        let pending_dns = PendingDnsTable::new(config.pending_dns_capacity);
        Self {
            snapshot: snapshot.into(),
            eager_tls_fingerprints: config.eager_tls_fingerprints,
            eager_fet_telemetry: config.eager_fet_telemetry,
            normalization: config.normalization,
            eager_quic: QuicCryptoReasm::new(),
            store: FlowStore::new(config),
            dns_cache,
            trusted_dns_servers: config.trusted_dns_servers.clone(),
            pending_dns,
            scratch: vec![0u8; ReasmStream::MAX_BYTES].into_boxed_slice(),
            tls_scratch: TlsScratch::new(),
            plugin_dispatcher: None,
        }
    }

    /// Installs or removes an optional zero-dep [`AppPluginDispatcher`] (e.g., `thunderwall-wasm`).
    pub fn set_plugin_dispatcher(&mut self, dispatcher: Option<Box<dyn AppPluginDispatcher>>) {
        self.plugin_dispatcher = dispatcher;
    }

    fn reset_plugin(&mut self, idx: FlowIdx) {
        if let Some(dispatcher) = self.plugin_dispatcher.as_deref_mut() {
            dispatcher.reset_flow(idx.as_usize());
        }
    }

    fn track_flow(
        &mut self,
        key: CanonicalFlowKey,
        now: MonotonicSec,
        tunnel_hash: u64,
        report: &mut PipelineReport,
    ) -> TrackedFlow {
        let flow = self.store.track(key, now, tunnel_hash, report);
        if flow.evicted {
            self.reset_plugin(flow.idx);
        }
        flow
    }

    fn cleanup_evicted_flow(&mut self, idx: FlowIdx, old: EvictedFlow) {
        self.store.retire(idx, old);
        self.reset_plugin(idx);
    }

    /// Removes `key` from `FlowSlab` and releases any attached `Stage2Slab` / QUIC slot so a
    /// confirmed TCP 5-tuple reuse undergoes fresh DPI inspection.
    pub fn reset_flow(&mut self, key: &CanonicalFlowKey) -> bool {
        let Some((idx, old)) = self.store.flows.remove(key) else {
            return false;
        };
        self.cleanup_evicted_flow(idx, old);
        true
    }

    /// Incrementally reaps up to `max_steps` idle flows from the `FlowSlab` LRU tail whose
    /// `last_seen_tick` is strictly older than `idle_ttl_sec`, releasing attached `Stage2Slab`,
    /// `ReasmSlab`, QUIC reassembly, pending-allow, `JA4T`, tunnel-hash, and plugin state.
    ///
    /// Also opportunistically reaps up to `max_steps` expired tail entries from
    /// `PendingDnsTable` and `QuicCidTable`. Returns the number of expired flows removed from
    /// `FlowSlab`. Independently budget pending reassembly via [`Self::reap_stale_stage2`].
    pub fn reap_expired_flows(
        &mut self,
        now_sec: u32,
        idle_ttl_sec: u32,
        max_steps: usize,
    ) -> usize {
        let now = MonotonicSec::new(now_sec);
        let mut reaped = 0usize;
        while reaped < max_steps {
            let Some((flow_idx, evicted)) = self.store.flows.pop_expired_tail(now, idle_ttl_sec)
            else {
                break;
            };
            self.cleanup_evicted_flow(flow_idx, evicted);
            reaped += 1;
        }
        let _ = self.pending_dns.reap_expired(now, max_steps);
        let _ = self.store.quic_cids.reap_expired(now, max_steps);
        reaped
    }

    /// Incrementally reaps up to `max_steps` stalled undecided `Stage2` reassembly slots whose
    /// allocation timestamp is strictly older than `stage2_reasm_timeout_sec`.
    ///
    /// Timed-out slots release their `Stage2Slab`, `ReasmSlab`, and `QuicCryptoReasm` state and
    /// mark the owning undecided flow fail-closed (`FLOW_DECIDED | FLOW_ACTION_DROP`) so a slow
    /// sender cannot bypass DPI after timeout. Returns the number of slots reaped.
    pub fn reap_stale_stage2(&mut self, now_sec: u32, max_steps: usize) -> usize {
        self.store
            .reap_stale_stage2(MonotonicSec::new(now_sec), max_steps)
    }

    /// Returns the exact pair of rule and dataset handles used by this worker.
    pub const fn snapshot(&self) -> &InspectionSnapshot {
        &self.snapshot
    }

    /// Installs rules and datasets at a packet boundary. Pending TCP and QUIC
    /// decisions are bound to the old snapshot, including on dataset-only updates.
    /// Undecided reassembly, tunnel identity, JA4T and the LRU survive the swap.
    pub fn install_snapshot(&mut self, next: InspectionSnapshot, invalidate: FlowInvalidation) {
        self.snapshot = next;
        // Pending decisions belong exclusively to the old snapshot, even
        // when they are still awaiting a local transmit completion.
        let mut cursor = 0;
        while let Some(idx) = self.store.pending_allows.next_from(cursor) {
            self.invalidate_allow(idx);
            cursor = idx.as_usize() + 1;
        }
        debug_assert_eq!(self.store.pending_allows.len(), 0);
        match invalidate {
            FlowInvalidation::PendingAllows => {}
            FlowInvalidation::MatchingAllows => self.revoke_matching_allows(),
            FlowInvalidation::AllAllows => {
                for slot in 0..self.store.flows.capacity() {
                    if let Some(idx) = FlowIdx::new(slot as u32) {
                        self.invalidate_allow(idx);
                    }
                }
            }
        }
    }

    fn revoke_matching_allows(&mut self) {
        let Some(matcher) = crate::evict_batch::EvictionMatcher::new(&self.snapshot) else {
            return;
        };
        for slot in 0..self.store.flows.capacity() {
            let Some(idx) = FlowIdx::new(slot as u32) else {
                continue;
            };
            let Some(entry) = self.store.flows.get_by_idx_mut(idx) else {
                continue;
            };
            let flags = FlowFlags::from_raw(entry.hot.flags);
            if !(flags.is_decided() && flags.is_allow() && flags.is_enforce()) {
                continue;
            }
            let fp = crate::evict_batch::fingerprint(
                &entry.hot.key,
                entry.meta.sni_hash,
                entry.meta.etld1_hash,
                entry.meta.ja4_hash,
                entry.hot.app_proto_id,
            );
            if let Some(revocation) = matcher.matching_drop(fp) {
                // The next packet can already be encrypted. Keep the proven
                // drop locally even if L0 insertion failed or its entry aged out.
                entry.hot.flags = FlowFlags::fail_closed_drop().raw();
                entry.hot.matched_rule_index = revocation.rule_index;
                if let Some(dispatcher) = self.plugin_dispatcher.as_deref_mut() {
                    dispatcher.reset_flow(slot);
                }
            }
        }
    }

    /// Aborts an ALLOW produced by the immediately preceding inspection if its
    /// packet could not be submitted to the kernel. Run before the next packet.
    /// Preserve initiator direction so a late peer reply cannot recreate the grant.
    pub fn abort_delivery(&mut self, outcome: &PacketOutcome) {
        if outcome.verdict() != PacketVerdict::Forward {
            return;
        }
        let decision = outcome
            .offload()
            .map(FlowOffload::decision)
            .or_else(|| outcome.decision());
        if let Some(decision) = decision
            && decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Allow
            && let Some(idx) = self.store.flows.index_of(&decision.flow_key)
        {
            self.invalidate_allow(idx);
        }
    }

    fn invalidate_allow(&mut self, idx: FlowIdx) {
        let Some(entry) = self.store.flows.get_by_idx_mut(idx) else {
            self.store.pending_allows.clear(idx);
            return;
        };
        let flags = FlowFlags::from_raw(entry.hot.flags);
        if !(flags.is_allow_pending() || flags.is_enforce() && flags.is_allow()) {
            return;
        }
        if let Some(old) = self.store.pending_allows.get(idx) {
            debug_assert_eq!(old.decision().flow_key, entry.hot.key);
        }
        self.store.pending_allows.clear(idx);
        entry.hot.flags = flags.invalidate_allow().raw();
        entry.hot.matched_rule_index = None;
        entry.hot.app_proto_id = 0;
        entry.meta.sni_hash = DomainHash::ZERO;
        entry.meta.etld1_hash = Etld1Hash::ZERO;
        entry.meta.ja4_hash = Ja4Hash::ZERO;
        if let Some(stage2_idx) = entry.hot.stage2_idx {
            self.store.release_stage2_slot(stage2_idx);
        }
        self.reset_plugin(idx);
    }

    /// Number of allows awaiting peer confirmation or local TX completion.
    #[inline]
    pub const fn pending_allow_count(&self) -> usize {
        self.store.pending_allows.len()
    }

    /// Pressure comes from bounded, non-evictable inspection resources.
    /// LRU entries and waiting-for-peer decisions are tracked separately.
    #[inline]
    pub fn inspection_pressure(&self) -> [Occupancy; 2] {
        let pages = self.store.reasm.total_pages();
        [
            Occupancy {
                used: self.active_stage2_slots(),
                capacity: self.store.stage2.capacity(),
            },
            Occupancy {
                used: pages - self.store.reasm.free_pages(),
                capacity: pages,
            },
        ]
    }

    /// Returns the number of live flows currently stored in `FlowSlab`.
    #[inline]
    pub const fn active_flows(&self) -> usize {
        self.store.flows.len()
    }

    /// Returns a live `FlowEntry` by canonical flow key for inspection/tests.
    #[inline]
    pub fn flow_entry(&self, key: &CanonicalFlowKey) -> Option<&FlowEntry> {
        self.store.flows.get(key)
    }

    /// Returns `true` when `key` currently holds a deferred `PendingAllow` awaiting peer confirmation.
    #[inline]
    pub fn is_flow_allow_pending(&self, key: &CanonicalFlowKey) -> bool {
        self.store
            .flows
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
        self.store.stage2.free_count()
    }

    /// Returns the number of currently allocated `Stage2Slab` slots.
    #[inline]
    pub fn active_stage2_slots(&self) -> usize {
        self.store
            .stage2_slots
            .len()
            .saturating_sub(self.store.stage2.free_count())
    }

    /// Returns the number of free 1 KiB pages available in `ReasmSlab`.
    #[inline]
    pub const fn free_reasm_pages(&self) -> usize {
        self.store.reasm.free_pages()
    }

    /// Replays all packets from `io` until EOF and returns the deterministic report.
    ///
    /// # Errors
    /// Propagates [`IoError`] returned by `io.next_packet()`.
    pub fn run_io<I: PacketIo>(&mut self, io: &mut I) -> Result<PipelineReport, IoError> {
        let mut report = PipelineReport::recording();
        while let Some(view) = io.next_packet()? {
            report.total_packets += 1;
            let now_sec = MonotonicNs::new(view.timestamp_ns).as_sec();
            let _ = self.process_frame(view.frame, now_sec, &mut report);
        }
        Ok(report)
    }

    /// Inspects one live frame and returns its forwarding verdict, optional L0 offload hint,
    /// and any newly emitted [`FlowDecision`].
    ///
    /// [`PacketOutcome::decision`] is independent of history collection.
    /// Pass [`PipelineReport::default`] for constant-space live counters.
    pub fn inspect_frame(
        &mut self,
        frame: &[u8],
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        report.total_packets += 1;
        self.process_frame(frame, MonotonicSec::new(now_sec), report)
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
        self.process_parsed_ip(pkt, MonotonicSec::new(now_sec), report)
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
            return PacketOutcome::Drop;
        };
        self.process_parsed_ip(pkt, MonotonicSec::new(now_sec), report)
    }

    fn process_frame(
        &mut self,
        frame: &[u8],
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        let Ok(parsed) = parse_frame(frame) else {
            report.dropped_malformed += 1;
            return PacketOutcome::Drop;
        };

        let pkt = match parsed {
            ParsedFrame::Arp(_) => {
                report.arp_frames += 1;
                return PacketOutcome::Forward;
            }
            ParsedFrame::Ip(ip) => ip,
        };
        self.process_parsed_ip(pkt, now_sec, report)
    }

    fn should_drop_normalized(&self, pkt: &ParsedIp<'_>) -> bool {
        pkt.norm_flags.has_strict_violation()
            || (self.normalization.min_tcp_payload_ttl > 0
                && !pkt.is_fragment()
                && pkt.ip_proto == IpProto::TCP
                && !pkt.l4_payload.is_empty()
                && pkt.hop_limit < self.normalization.min_tcp_payload_ttl)
            || (self.normalization.drop_syn_with_payload && pkt.syn_with_payload())
    }

    fn process_parsed_ip(
        &mut self,
        pkt: ParsedIp<'_>,
        now: MonotonicSec,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        // Drop desync / bad-checksum decoys before any DPI or AllowFlowMap insertion.
        if !pkt.csum_valid {
            report.dropped_bad_csum += 1;
            return PacketOutcome::Drop;
        }
        if self.normalization.strict && self.should_drop_normalized(&pkt) {
            report.dropped_normalized += 1;
            return PacketOutcome::Drop;
        }
        if pkt.is_fragment() {
            report.ip_fragments += 1;
            return PacketOutcome::Drop;
        }

        let outcome = self.inspect_flow(&pkt, now, report);
        report.observe(&outcome);
        outcome
    }

    fn inspect_flow(
        &mut self,
        pkt: &ParsedIp<'_>,
        now: MonotonicSec,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        let is_dns = pkt.ip_proto == IpProto::UDP && (pkt.dst_port() == 53 || pkt.src_port() == 53);
        let tracked = pkt.ip_proto == IpProto::TCP || (pkt.ip_proto == IpProto::UDP && !is_dns);
        let cur_tunnel_hash = tunnel_identity_hash(pkt.tunnel.as_ref());

        let flow = if tracked {
            self.store.flows.index_of(&pkt.flow_key)
        } else {
            None
        };
        let flags_before = flow
            .and_then(|idx| self.store.flows.get_by_idx(idx))
            .map_or(FlowFlags::EMPTY, |entry| {
                FlowFlags::from_raw(entry.hot.flags)
            });
        let tunnel_collision =
            flow.is_some_and(|idx| self.store.flow_tunnel_hash[idx.as_usize()] != cur_tunnel_hash);
        let bypass = tunnel_collision || flags_before.is_reverse_during_recheck(pkt.is_forward);
        // The first lookup is authoritative for a resolved flow. Reuse the
        // slot for the LRU and peer confirmation without probing again.
        if let Some(idx) = flow
            && !bypass
        {
            if flags_before.is_decided() {
                return self.reuse_decision(idx, flags_before, pkt, now);
            }
            if pkt.ip_proto == IpProto::UDP {
                self.store.flows.touch(idx, now);
            }
        }
        let meta = pkt.packet_meta();
        if bypass {
            // A different tunnel or the peer of an invalidated allow must
            // not seed reassembly, decide the flow, or populate the L0 maps.
            let is_tcp = pkt.ip_proto == IpProto::TCP;
            let pre_ja4t = if let L4Header::Tcp {
                flags,
                window,
                options,
                ..
            } = pkt.l4
                && flags.is_syn()
                && !flags.is_ack()
                && !flags.is_rst()
                && self
                    .snapshot
                    .policy
                    .all_needed_facts()
                    .intersects(FactMask::JA4T)
            {
                parse_ja4t(flags, window, options)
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
            let decision = match evaluate_packet(&mut ctx, pkt, &meta, input, report) {
                EvalResult::Decided { decision, .. } => Some(decision),
                EvalResult::Pending { .. } => None,
            };
            return decision.map_or(PacketOutcome::Forward, PacketOutcome::Decided);
        }

        let outcome = match pkt.ip_proto {
            IpProto::UDP => track_udp(self, pkt, &meta, cur_tunnel_hash, now, report),
            IpProto::TCP => track_tcp(self, pkt, &meta, cur_tunnel_hash, now, report),
            _ => track_other(self, pkt, &meta, now, report),
        };
        // Decapsulated traffic stays in L1. Its key cannot identify a
        // tunnel in the kernel maps.
        match outcome {
            PacketOutcome::Offload(off) if pkt.tunnel.is_some() => {
                PacketOutcome::Decided(*off.decision())
            }
            _ => outcome,
        }
    }
}
