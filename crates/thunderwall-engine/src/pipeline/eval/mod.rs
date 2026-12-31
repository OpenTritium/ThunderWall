//! Lazy DPI orchestration, policy evaluation, decision tracking, and helpers.

mod decision;
mod providers;

#[cfg(test)]
mod tests;

use thunderwall_common::{
    DomainHash, Etld1Hash, FACT_DPI_TRUNCATED, FACT_TCP_OVERLAP, Ja4Hash, MonotonicSec,
};
use thunderwall_dpi::flow::FlowEntry;
use thunderwall_dpi::flow_slab::Stage2Slab;
use thunderwall_dpi::hash::fnv1a_64;
use thunderwall_dpi::parsers::dns::DnsFacts;
use thunderwall_dpi::parsers::ja4t::Ja4tFacts;
use thunderwall_dpi::parsers::quic::QuicCryptoReasm;
use thunderwall_dpi::parsers::tls::TlsScratch;
use thunderwall_dpi::quic_cid::QuicCidEntry;
use thunderwall_dpi::reasm::{ReasmSlab, ReasmStream};
use thunderwall_dpi::{AppPluginDispatcher, DnsCache, FlowIdx, Stage2Idx};
use thunderwall_io::parse::{ParsedIp, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, TunnelMeta};
use thunderwall_policy::{LiveDataSetStore, PacketMeta, PolicySnapshot, RuleAction, RuleMode};

use super::quic::{QuicEvalMeta, UdpQuicCtx};
use super::types::{
    EvalResult, FlowDecision, FlowFlags, FlowOffload, NO_MATCHED_RULE, PacketOutcome,
    PacketVerdict, PendingTcpAllow, PipelineReport, TrackOutcome,
};
use decision::init_eval_view;

pub(super) fn release_stage2_slot_parts(
    stage2_idx: Stage2Idx,
    stage2: &mut Stage2Slab,
    stage2_owner: &mut [FlowIdx],
    reasm: &mut ReasmSlab,
    reasm_streams: &mut [ReasmStream],
    quic_reasms: &mut [QuicCryptoReasm],
    quic_active: &mut [bool],
) {
    if stage2_idx.is_none() {
        return;
    }
    let idx = stage2_idx.as_usize();
    if let Some(owner) = stage2_owner.get_mut(idx) {
        *owner = FlowIdx::NONE;
    }
    if let Some(active) = quic_active.get_mut(idx)
        && *active
    {
        if let Some(quic) = quic_reasms.get_mut(idx) {
            quic.reset();
        }
        *active = false;
    } else if let Some(stream) = reasm_streams.get_mut(idx) {
        reasm.release(stream);
    }
    let _ = stage2.release(stage2_idx);
}

#[inline]
pub(super) fn expected_ack_for(pkt: &ParsedIp<'_>) -> u32 {
    if pkt.l4_payload.is_empty() {
        pkt.seq
            .wrapping_add(u32::from((pkt.tcp_flags & (TCP_SYN | TCP_FIN)) != 0))
    } else {
        pkt.seq.wrapping_add(pkt.l4_payload.len() as u32)
    }
}

#[inline]
pub(super) const fn peer_confirms_allow(pkt: &ParsedIp<'_>, pending: &PendingTcpAllow) -> bool {
    if !pkt.csum_valid || pkt.is_forward == pending.initiator_is_forward {
        return false;
    }
    if (pkt.tcp_flags & TCP_RST) != 0 {
        return false;
    }
    let ack_covers = (pkt.tcp_flags & TCP_ACK) != 0
        && pkt.ack.wrapping_sub(pending.expected_ack).cast_signed() >= 0;
    ack_covers || !pkt.l4_payload.is_empty()
}

pub(super) const fn tracked_outcome(
    before: FlowFlags,
    after: FlowFlags,
    outcome: &TrackOutcome,
) -> PacketOutcome {
    if outcome.stateless_drop {
        return PacketOutcome {
            verdict: PacketVerdict::Drop,
            offload: None,
            decision: outcome.decision,
        };
    }
    if !after.is_decided() {
        if let Some(decision) = outcome.decision
            && matches!(decision.mode, RuleMode::Enforce)
            && matches!(decision.action, RuleAction::Drop)
        {
            return PacketOutcome {
                verdict: PacketVerdict::Drop,
                offload: Some(FlowOffload {
                    flow_key: decision.flow_key,
                    action: RuleAction::Drop,
                    decision,
                }),
                decision: Some(decision),
            };
        }
        let verdict = if outcome.held_0rtt {
            PacketVerdict::Hold
        } else {
            PacketVerdict::Forward
        };
        return PacketOutcome {
            verdict,
            offload: None,
            decision: outcome.decision,
        };
    }
    let enforce = after.is_enforce();
    let drop = enforce && after.is_drop();
    // TCP and QUIC Initial ALLOW decisions set FLOW_ALLOW_PENDING until confirmed by the peer;
    // migrated QUIC short headers (whose CID was previously confirmed) offload immediately.
    let offload = if let Some(off) = outcome.confirmed_allow {
        Some(off)
    } else if enforce && !before.is_decided() && !after.is_allow_pending() {
        match outcome.decision {
            Some(decision) => Some(FlowOffload {
                flow_key: decision.flow_key,
                action: if drop {
                    RuleAction::Drop
                } else {
                    RuleAction::Allow
                },
                decision,
            }),
            None => None,
        }
    } else {
        None
    };
    PacketOutcome {
        verdict: if drop {
            PacketVerdict::Drop
        } else {
            PacketVerdict::Forward
        },
        offload,
        decision: outcome.decision,
    }
}

pub(super) fn record_flow_decision(entry: &mut FlowEntry, decision: &FlowDecision) {
    entry.hot.stage2_idx = Stage2Idx::NONE;
    entry.hot.flags = FlowFlags::from_decision(decision).raw();
    entry.hot.matched_rule_id = decision
        .matched_rule_id
        .and_then(|id| u32::try_from(id).ok())
        .unwrap_or(NO_MATCHED_RULE);
    entry.meta.sni_hash = DomainHash::new(decision.sni_hash);
    entry.meta.etld1_hash = Etld1Hash::new(decision.etld1_hash);
    entry.meta.ja4_hash = Ja4Hash::new(decision.ja4_hash);
    entry.meta.ja4t_hash = decision.ja4t_hash;
}

pub(super) fn classify_clear_proto_prefix(data: &[u8]) -> u16 {
    if data.len() >= 3 && (0x14..=0x17).contains(&data[0]) && data[1] == 0x03 && data[2] <= 0x04 {
        return 1; // TLS record
    }
    if data.starts_with(b"GET ")
        || data.starts_with(b"POST ")
        || data.starts_with(b"HEAD ")
        || data.starts_with(b"PUT ")
        || data.starts_with(b"OPTIONS ")
        || data.starts_with(b"HTTP/")
    {
        return 3; // HTTP
    }
    if data.starts_with(b"SSH-") {
        return 6; // SSH
    }
    0
}

pub(super) struct EvalCtx<'a> {
    pub(super) policy: &'a PolicySnapshot,
    pub(super) datasets: &'a LiveDataSetStore,
    pub(super) eager_tls_fingerprints: bool,
    pub(super) eager_fet_telemetry: bool,
    pub(super) eager_quic: &'a mut QuicCryptoReasm,
    pub(super) dns_cache: &'a DnsCache,
    pub(super) tls_scratch: &'a mut TlsScratch,
    pub(super) plugin_dispatcher: Option<&'a mut (dyn AppPluginDispatcher + 'static)>,
    pub(super) now_sec: MonotonicSec,
}

pub(super) enum EvalInput<'a, 'q> {
    TcpNoPayload {
        flow_slot: Option<usize>,
        ja4t: Option<Ja4tFacts>,
    },
    TcpStream {
        payload: &'a [u8],
        flow_slot: Option<usize>,
        overlap: bool,
        truncated: bool,
        ja4t: Option<Ja4tFacts>,
    },
    UdpDns {
        payload: &'a [u8],
        dns: &'a DnsFacts,
    },
    UdpQuic {
        payload: &'a [u8],
        quic_ctx: &'a mut UdpQuicCtx<'q>,
        is_short_header: bool,
        migrated: Option<&'a QuicCidEntry>,
    },
    OtherL3 {
        payload: &'a [u8],
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TransportKind {
    TcpNoPayload,
    TcpStream,
    Udp,
}

impl TransportKind {
    const fn is_tcp(self) -> bool {
        matches!(self, Self::TcpNoPayload | Self::TcpStream)
    }

    const fn is_syn_no_payload(self) -> bool {
        matches!(self, Self::TcpNoPayload)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuicPhase {
    Uninspected,
    Done,
    NeedMore,
    ZeroRtt,
}

#[derive(Clone, Copy)]
struct EvalSpec<'a> {
    transport: TransportKind,
    payload: &'a [u8],
    flow_slot: Option<usize>,
    overlap: bool,
    truncated: bool,
    pre_dns: Option<&'a DnsFacts>,
    pre_ja4t: Option<Ja4tFacts>,
    is_short_hint: bool,
    migrated_entry: Option<&'a QuicCidEntry>,
}

impl<'a, 'q> EvalInput<'a, 'q> {
    fn into_parts(self) -> (EvalSpec<'a>, Option<&'a mut UdpQuicCtx<'q>>) {
        match self {
            Self::TcpNoPayload { flow_slot, ja4t } => (
                EvalSpec {
                    transport: TransportKind::TcpNoPayload,
                    payload: &[],
                    flow_slot,
                    overlap: false,
                    truncated: false,
                    pre_dns: None,
                    pre_ja4t: ja4t,
                    is_short_hint: false,
                    migrated_entry: None,
                },
                None,
            ),
            Self::TcpStream {
                payload,
                flow_slot,
                overlap,
                truncated,
                ja4t,
            } => (
                EvalSpec {
                    transport: TransportKind::TcpStream,
                    payload,
                    flow_slot,
                    overlap,
                    truncated,
                    pre_dns: None,
                    pre_ja4t: ja4t,
                    is_short_hint: false,
                    migrated_entry: None,
                },
                None,
            ),
            Self::UdpDns { payload, dns } => (
                EvalSpec {
                    transport: TransportKind::Udp,
                    payload,
                    flow_slot: None,
                    overlap: false,
                    truncated: false,
                    pre_dns: Some(dns),
                    pre_ja4t: None,
                    is_short_hint: false,
                    migrated_entry: None,
                },
                None,
            ),
            Self::UdpQuic {
                payload,
                quic_ctx,
                is_short_header,
                migrated,
            } => (
                EvalSpec {
                    transport: TransportKind::Udp,
                    payload,
                    flow_slot: None,
                    overlap: false,
                    truncated: false,
                    pre_dns: None,
                    pre_ja4t: None,
                    is_short_hint: is_short_header,
                    migrated_entry: migrated,
                },
                Some(quic_ctx),
            ),
            Self::OtherL3 { payload } => (
                EvalSpec {
                    transport: TransportKind::Udp,
                    payload,
                    flow_slot: None,
                    overlap: false,
                    truncated: false,
                    pre_dns: None,
                    pre_ja4t: None,
                    is_short_hint: false,
                    migrated_entry: None,
                },
                None,
            ),
        }
    }
}

struct EvalState {
    cur_overlap: bool,
    cur_truncated: bool,
    quic_phase: QuicPhase,
    quic_slot: Option<(FlowIdx, Option<Stage2Idx>)>,
    quic_meta: Option<QuicEvalMeta>,
    total_facts_requested: u32,
}

#[derive(Default)]
struct PassFlags {
    need_more: bool,
    pending_facts: u32,
    newly_flagged_overlap: bool,
    newly_flagged_truncated: bool,
    pass_attempted: u32,
}

struct EvalRunner<'r, 'p, 'd, 'a, 'q> {
    pkt: &'r ParsedIp<'p>,
    meta: &'r PacketMeta,
    datasets: &'d LiveDataSetStore,
    spec: EvalSpec<'a>,
    dns_cache: &'r DnsCache,
    tls_scratch: &'r mut TlsScratch,
    eager_quic: &'r mut QuicCryptoReasm,
    quic_ctx: Option<&'a mut UdpQuicCtx<'q>>,
    plugin_dispatcher: Option<&'r mut (dyn AppPluginDispatcher + 'static)>,
    now_sec: MonotonicSec,
    state: EvalState,
    report: &'r mut PipelineReport,
}

impl EvalRunner<'_, '_, '_, '_, '_> {
    const fn pending_suppressed(&self, pass: &PassFlags) -> bool {
        self.state.cur_overlap
            || self.state.cur_truncated
            || pass.newly_flagged_overlap
            || pass.newly_flagged_truncated
    }

    const fn mark_need_more(&self, pass: &mut PassFlags, facts: u32) {
        pass.need_more = true;
        if !self.pending_suppressed(pass) {
            pass.pending_facts |= facts;
        }
    }
}

pub(super) fn evaluate_packet(
    ctx: &mut EvalCtx<'_>,
    pkt: &ParsedIp<'_>,
    meta: &PacketMeta,
    input: EvalInput<'_, '_>,
    report: &mut PipelineReport,
) -> EvalResult {
    let (spec, quic_ctx) = input.into_parts();
    let mut state = EvalState {
        cur_overlap: spec.overlap,
        cur_truncated: spec.truncated,
        quic_phase: QuicPhase::Uninspected,
        quic_slot: None,
        quic_meta: None,
        total_facts_requested: 0,
    };
    let (mut view, mut initial_bits) = init_eval_view(ctx.datasets, pkt, spec, &mut state);
    let mut runner = EvalRunner {
        pkt,
        meta,
        datasets: ctx.datasets,
        spec,
        dns_cache: ctx.dns_cache,
        tls_scratch: ctx.tls_scratch,
        eager_quic: ctx.eager_quic,
        quic_ctx,
        plugin_dispatcher: ctx.plugin_dispatcher.as_deref_mut(),
        now_sec: ctx.now_sec,
        state,
        report,
    };

    let (mut outcome, mut need_more) = loop {
        let mut pass = PassFlags::default();
        let outcome = ctx
            .policy
            .eval_lazy_checked(meta, &mut view, initial_bits, |missing, v| {
                runner.provide_missing(missing, initial_bits, v, &mut pass)
            });
        runner.state.total_facts_requested |= outcome.facts_requested;
        initial_bits |= pass.pass_attempted;

        // If a lower-priority parser newly discovered overlap or truncation after a higher-priority
        // rule already ran as false, re-evaluate once iteratively so First-Match stays exact.
        if (pass.newly_flagged_truncated && !runner.state.cur_truncated)
            || (pass.newly_flagged_overlap && !runner.state.cur_overlap)
        {
            if pass.newly_flagged_truncated {
                runner.state.cur_truncated = true;
                initial_bits |= FACT_DPI_TRUNCATED;
            }
            if pass.newly_flagged_overlap {
                runner.state.cur_overlap = true;
                initial_bits |= FACT_TCP_OVERLAP;
            }
            continue;
        }
        break (outcome, pass.need_more);
    };

    runner.apply_datasets_and_eager_tls(
        ctx.eager_tls_fingerprints,
        &mut view,
        &mut outcome.action,
        &mut outcome.mode,
        &mut outcome.matched_rule_id,
        &mut need_more,
    );
    runner.finish(
        ctx.policy,
        ctx.eager_fet_telemetry,
        &mut view,
        outcome,
        need_more,
    )
}

pub(super) fn tunnel_identity_hash(tunnel: &TunnelMeta) -> u64 {
    if tunnel.depth == 0 {
        return 0;
    }
    let (ep0, ep1) = if tunnel.outer_src_ip <= tunnel.outer_dst_ip {
        (&tunnel.outer_src_ip, &tunnel.outer_dst_ip)
    } else {
        (&tunnel.outer_dst_ip, &tunnel.outer_src_ip)
    };
    let mut buf = [0u8; 40];
    buf[0] = tunnel.depth;
    buf[1] = tunnel.outer_proto;
    buf[2] = tunnel.outer_ip_version;
    buf[3] = u8::from(tunnel.has_gre_key);
    buf[4..20].copy_from_slice(ep0);
    buf[20..36].copy_from_slice(ep1);
    buf[36..40].copy_from_slice(&tunnel.gre_key.to_be_bytes());
    fnv1a_64(&buf) | 1
}

pub(super) fn packet_meta_from_parsed(pkt: &ParsedIp<'_>) -> PacketMeta {
    let (src_ip, dst_ip, src_port, dst_port) = if pkt.is_forward {
        (
            pkt.flow_key.ep0_ip,
            pkt.flow_key.ep1_ip,
            pkt.flow_key.ep0_port,
            pkt.flow_key.ep1_port,
        )
    } else {
        (
            pkt.flow_key.ep1_ip,
            pkt.flow_key.ep0_ip,
            pkt.flow_key.ep1_port,
            pkt.flow_key.ep0_port,
        )
    };
    PacketMeta {
        src_ip,
        dst_ip,
        ip_version: pkt.ip_version,
        ip_proto: pkt.ip_proto,
        src_port,
        dst_port,
        vlan_id: pkt.vlan_id,
    }
}
