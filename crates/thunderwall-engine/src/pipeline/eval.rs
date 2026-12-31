//! Lazy DPI orchestration, policy evaluation, decision tracking, and helpers.

use thunderwall_common::{
    AppProtoId, DomainHash, EVASION_SIGNAL_DNS_INVALID_PROTO, EVASION_SIGNAL_DNS_MISMATCH,
    EVASION_SIGNAL_DPI_TRUNCATED, EVASION_SIGNAL_HTTP_CL_TE_CONFLICT,
    EVASION_SIGNAL_HTTP_HOST_CONFLICT, EVASION_SIGNAL_HTTP_INVALID_CTL,
    EVASION_SIGNAL_HTTP_PATH_TRAVERSAL, EVASION_SIGNAL_NDP_MAC_MISMATCH,
    EVASION_SIGNAL_TCP_OVERLAP, Etld1Hash, FACT_DNS, FACT_DNS_CACHE_HIT, FACT_DNS_MISMATCH,
    FACT_DPI_TRUNCATED, FACT_FET, FACT_HTTP, FACT_JA4T, FACT_L3_L4, FACT_NDP, FACT_OPENVPN,
    FACT_PLUGIN, FACT_QUIC, FACT_SSH, FACT_TCP_OVERLAP, FACT_TLS, FACT_TUNNEL, FACT_WIREGUARD,
    Ja4Hash, MonotonicSec,
};
use thunderwall_dpi::flow::FlowEntry;
use thunderwall_dpi::flow_slab::Stage2Slab;
use thunderwall_dpi::hash::{extract_etld1, fnv1a_64, fnv1a_64_ascii_lower};
use thunderwall_dpi::parsers::dns::{DnsFacts, parse_dns, parse_dns_tcp};
use thunderwall_dpi::parsers::http::{HttpParseStatus, parse_http1_request};
use thunderwall_dpi::parsers::ja4t::Ja4tFacts;
use thunderwall_dpi::parsers::ndp::parse_ndp;
use thunderwall_dpi::parsers::quic::{
    QuicCryptoReasm, QuicInitialOutcome, QuicPacketKind, classify_quic_packet,
    parse_quic_long_header,
};
use thunderwall_dpi::parsers::tls::{TlsParseStatus, TlsScratch, parse_tls_client_hello_buffered};
use thunderwall_dpi::parsers::tunnels::{
    parse_openvpn_outer, parse_ssh_banner, parse_wireguard_outer,
};
use thunderwall_dpi::quic_cid::QuicCidEntry;
use thunderwall_dpi::reasm::{ReasmSlab, ReasmStream};
use thunderwall_dpi::{
    AppPluginDispatcher, AppPluginInput, AppPluginStatus, DnsCache, FlowIdx, Stage2Idx,
    classify_fet,
};
use thunderwall_io::parse::{ParsedIp, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, TunnelMeta};
use thunderwall_policy::{
    FactEnsureOutcome, LiveDataSetStore, PacketMeta, PolicySnapshot, RuleAction, RuleMode,
};

use super::fact_view::{LiveFactView, copy_tls_fields_to_view};
use super::quic::{QuicEvalMeta, UdpQuicCtx, capture_client_initial_meta, read_quic_version};
use super::types::{
    EvalResult, FLOW_ACTION_ALLOW, FLOW_ACTION_DROP, FLOW_ALLOW_PENDING, FLOW_DECIDED,
    FLOW_MODE_SHADOW, FlowDecision, FlowOffload, NO_MATCHED_RULE, PacketOutcome, PacketVerdict,
    PendingTcpAllow, PipelineReport, TrackOutcome,
};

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
    before: u32,
    after: u32,
    outcome: &TrackOutcome,
) -> PacketOutcome {
    if outcome.stateless_drop {
        return PacketOutcome {
            verdict: PacketVerdict::Drop,
            offload: None,
            decision: outcome.decision,
        };
    }
    if after & FLOW_DECIDED == 0 {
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
    let enforce = after & FLOW_MODE_SHADOW == 0;
    let drop = enforce && after & FLOW_ACTION_DROP != 0;
    // TCP and QUIC Initial ALLOW decisions set FLOW_ALLOW_PENDING until confirmed by the peer;
    // migrated QUIC short headers (whose CID was previously confirmed) offload immediately.
    let offload = if let Some(off) = outcome.confirmed_allow {
        Some(off)
    } else if enforce && before & FLOW_DECIDED == 0 && after & FLOW_ALLOW_PENDING == 0 {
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
    let mut flags = FLOW_DECIDED;
    if decision.mode == RuleMode::Shadow || decision.action == RuleAction::ShadowLog {
        flags |= FLOW_MODE_SHADOW;
    }
    match decision.action {
        RuleAction::Allow => flags |= FLOW_ACTION_ALLOW,
        RuleAction::Drop => flags |= FLOW_ACTION_DROP,
        RuleAction::ShadowLog => {}
    }
    entry.hot.stage2_idx = Stage2Idx::NONE;
    entry.hot.flags = flags;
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

fn init_eval_view<'a, 'd>(
    datasets: &'d LiveDataSetStore,
    pkt: &ParsedIp<'_>,
    spec: EvalSpec<'a>,
    state: &mut EvalState,
) -> (LiveFactView<'a, 'd>, u32) {
    let mut view = LiveFactView {
        datasets: Some(datasets),
        tcp_overlap: spec.overlap,
        dpi_truncated: spec.truncated,
        ja4t: spec.pre_ja4t,
        tunnel: pkt.tunnel,
        quic_is_short_header: spec.is_short_hint,
        quic_migrated: spec.migrated_entry.is_some(),
        ..LiveFactView::default()
    };
    let mut initial_bits = FACT_L3_L4 | FACT_TUNNEL;
    if spec.transport.is_tcp() {
        // TCP reassembly has already run, so overlap/truncation booleans are ready at zero extra cost.
        initial_bits |= FACT_TCP_OVERLAP | FACT_DPI_TRUNCATED;
    } else {
        if spec.overlap {
            initial_bits |= FACT_TCP_OVERLAP;
        }
        if spec.truncated {
            initial_bits |= FACT_DPI_TRUNCATED;
        }
    }
    if let Some(dns) = spec.pre_dns {
        view.dns = Some(*dns);
        initial_bits |= FACT_DNS;
    }
    if let Some(entry) = spec.migrated_entry {
        view.quic_is_quic = true;
        view.quic_version = entry.version;
        view.quic_is_short_header = true;
        view.quic_migrated = true;
        view.tls_has_sni = entry.has_sni;
        view.tls_has_ech = entry.has_ech;
        let sni_n = usize::from(entry.sni_len).min(view.tls_sni_buf.len());
        view.tls_sni_buf[..sni_n].copy_from_slice(&entry.sni_buf[..sni_n]);
        view.tls_sni_len = sni_n;
        let alpn_n = usize::from(entry.alpn_len).min(view.tls_alpn_buf.len());
        view.tls_alpn_buf[..alpn_n].copy_from_slice(&entry.alpn_buf[..alpn_n]);
        view.tls_alpn_len = alpn_n;
        if entry.has_ja4 {
            view.tls_ja4_buf = entry.ja4;
            view.has_ja4 = true;
        }
        initial_bits |= FACT_TLS | FACT_QUIC;
        state.quic_phase = QuicPhase::Done;
        state.quic_meta = Some(QuicEvalMeta {
            version: entry.version,
            saved: *entry,
            is_migrated: true,
            ..QuicEvalMeta::default()
        });
    }
    (view, initial_bits)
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

impl<'a> EvalRunner<'_, '_, '_, 'a, '_> {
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

    fn provide_missing(
        &mut self,
        missing: u32,
        initial_bits: u32,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> FactEnsureOutcome {
        const SYN_ALLOWED_FACTS: u32 = FACT_L3_L4 | FACT_JA4T | FACT_TUNNEL;

        let pending_before = pass.pending_facts;
        let mut provided = 0u32;
        if self.spec.transport.is_syn_no_payload() {
            if (missing & FACT_JA4T) != 0 {
                v.ja4t = self.spec.pre_ja4t;
                provided |= FACT_JA4T;
            }
            if (missing & !SYN_ALLOWED_FACTS) != 0 {
                self.mark_need_more(pass, missing & !SYN_ALLOWED_FACTS);
            }
            pass.pass_attempted |= missing | provided;
            let pending = if self.pending_suppressed(pass) {
                pass.pending_facts = 0;
                0
            } else {
                pass.pending_facts & !pending_before
            };
            return FactEnsureOutcome { provided, pending };
        }
        if (missing & FACT_JA4T) != 0 {
            v.ja4t = self.spec.pre_ja4t;
            provided |= FACT_JA4T;
        }
        if (missing & FACT_NDP) != 0 {
            v.ndp = parse_ndp(
                self.pkt.ip_version,
                self.pkt.ip_proto,
                self.meta.src_ip,
                self.meta.dst_ip,
                self.pkt.hop_limit,
                self.pkt.src_mac,
                self.pkt.l4_payload,
            );
            provided |= FACT_NDP;
        }
        let dns_entry = if (missing & (FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH)) != 0 {
            self.dns_cache
                .lookup(self.meta.src_ip, self.meta.dst_ip, self.now_sec)
        } else {
            None
        };
        let mut want = missing;
        if (missing & FACT_DNS_MISMATCH) != 0
            && dns_entry.is_some()
            && v.tls_sni().is_none()
            && v.http.is_none()
        {
            if self.spec.transport.is_tcp() {
                want |= (FACT_TLS | FACT_HTTP) & !(initial_bits | pass.pass_attempted);
            } else if self.state.quic_phase == QuicPhase::Uninspected {
                want |= FACT_TLS | FACT_QUIC;
            }
        }
        if (want & FACT_DNS) != 0 {
            v.dns = Some(if self.spec.transport.is_tcp() {
                parse_dns_tcp(self.spec.payload)
            } else {
                parse_dns(self.spec.payload)
            });
            provided |= FACT_DNS;
        }
        if self.spec.transport.is_tcp() {
            provided |= self.provide_tcp_tls_quic(want, v, pass);
        } else if (want & (FACT_TLS | FACT_QUIC)) != 0
            && self.state.quic_phase == QuicPhase::Uninspected
        {
            provided |= self.provide_udp_quic(missing, v, pass);
        }
        provided |= self.provide_aux_facts(missing, want, dns_entry, v, pass);
        pass.pass_attempted |= if pass.need_more {
            (missing & !FACT_DNS_MISMATCH) | provided
        } else {
            missing | provided
        };
        let pending = if self.pending_suppressed(pass) {
            pass.pending_facts = 0;
            0
        } else {
            pass.pending_facts & !pending_before
        };
        FactEnsureOutcome { provided, pending }
    }

    fn provide_tcp_tls_quic(
        &mut self,
        want: u32,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> u32 {
        let mut provided = 0u32;
        if (want & FACT_TLS) != 0 {
            let mut ja4 = [0u8; 36];
            match parse_tls_client_hello_buffered(self.spec.payload, &mut ja4, self.tls_scratch) {
                TlsParseStatus::Complete(tls) => {
                    copy_tls_fields_to_view(
                        v,
                        tls.has_sni,
                        tls.has_ech,
                        tls.sni,
                        tls.alpn,
                        tls.ja4,
                    );
                    provided |= FACT_TLS;
                }
                TlsParseStatus::NeedMore => self.mark_need_more(pass, FACT_TLS),
                TlsParseStatus::Truncated => {
                    v.dpi_truncated = true;
                    pass.newly_flagged_truncated = true;
                    provided |= FACT_DPI_TRUNCATED | FACT_TLS;
                }
                TlsParseStatus::NotTls => {}
            }
        }
        if (want & FACT_QUIC) != 0 {
            v.quic_is_quic = false;
            v.quic_version = 0;
            v.quic_is_0rtt = false;
            provided |= FACT_QUIC;
        }
        provided
    }

    fn provide_udp_quic(
        &mut self,
        missing: u32,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> u32 {
        self.state.quic_phase = QuicPhase::Done;
        if self.quic_ctx.is_none() {
            if (missing & FACT_QUIC) != 0 {
                v.quic_is_quic = false;
                v.quic_version = 0;
                v.quic_is_0rtt = false;
                return FACT_QUIC;
            }
            return 0;
        }
        let payload = self.spec.payload;
        match classify_quic_packet(payload) {
            QuicPacketKind::Initial => self.handle_quic_initial(v, pass),
            QuicPacketKind::ZeroRtt => {
                v.quic_is_quic = true;
                v.quic_version = read_quic_version(payload);
                v.quic_is_0rtt = true;
                self.state.quic_phase = QuicPhase::ZeroRtt;
                pass.need_more = true;
                self.report.quic_0rtt_held += 1;
                FACT_QUIC
            }
            QuicPacketKind::Handshake | QuicPacketKind::Retry => {
                v.quic_is_quic = true;
                v.quic_version = read_quic_version(payload);
                v.quic_is_0rtt = false;
                FACT_QUIC
            }
            QuicPacketKind::ShortOrOther | QuicPacketKind::NotQuic => {
                v.quic_is_quic = false;
                v.quic_version = 0;
                v.quic_is_0rtt = false;
                FACT_QUIC
            }
        }
    }

    fn handle_quic_initial(&mut self, v: &mut LiveFactView<'a, '_>, pass: &mut PassFlags) -> u32 {
        let payload = self.spec.payload;
        let ctx = self
            .quic_ctx
            .as_deref_mut()
            .expect("checked Some before handle_quic_initial");
        v.quic_is_quic = true;
        v.quic_version = read_quic_version(payload);
        v.quic_is_0rtt = false;
        match ctx.ensure_quic_slot(self.pkt.flow_key, self.now_sec, self.report) {
            Ok((flow_idx, stage2_idx)) => {
                self.state.quic_slot = Some((flow_idx, Some(stage2_idx)));
                let mut ja4 = [0u8; 36];
                let reasm = &mut ctx.quic_reasms[stage2_idx.as_usize()];
                match reasm.process_initial(payload, &mut ja4, self.tls_scratch) {
                    QuicInitialOutcome::Complete(quic) => {
                        v.quic_version = quic.version;
                        copy_tls_fields_to_view(
                            v,
                            quic.has_sni,
                            quic.has_ech,
                            quic.sni,
                            quic.alpn,
                            quic.ja4,
                        );
                        if let Some(hdr) = parse_quic_long_header(payload) {
                            self.state.quic_meta = Some(capture_client_initial_meta(hdr, v));
                        }
                        FACT_TLS | FACT_QUIC
                    }
                    QuicInitialOutcome::NeedMore => {
                        self.mark_need_more(pass, FACT_TLS);
                        self.state.quic_phase = QuicPhase::NeedMore;
                        FACT_QUIC
                    }
                    QuicInitialOutcome::ZeroRtt => {
                        v.quic_is_0rtt = true;
                        self.state.quic_phase = QuicPhase::ZeroRtt;
                        pass.need_more = true;
                        self.report.quic_0rtt_held += 1;
                        FACT_QUIC
                    }
                    QuicInitialOutcome::OverlapDetected => {
                        v.tcp_overlap = true;
                        pass.newly_flagged_overlap = true;
                        if let Some(hdr) = parse_quic_long_header(payload) {
                            self.state.quic_meta = Some(capture_client_initial_meta(hdr, v));
                        }
                        FACT_TCP_OVERLAP | FACT_TLS | FACT_QUIC
                    }
                    QuicInitialOutcome::Truncated => {
                        v.dpi_truncated = true;
                        pass.newly_flagged_truncated = true;
                        if let Some(hdr) = parse_quic_long_header(payload) {
                            self.state.quic_meta = Some(capture_client_initial_meta(hdr, v));
                        }
                        FACT_DPI_TRUNCATED | FACT_TLS | FACT_QUIC
                    }
                    QuicInitialOutcome::DecryptFailed => {
                        // Keep waiting if an authenticated Initial fragment is already buffered so
                        // a spoofed bad-tag datagram cannot short-circuit an in-progress handshake.
                        if reasm.packet_count() > 0 {
                            self.mark_need_more(pass, FACT_TLS);
                            self.state.quic_phase = QuicPhase::NeedMore;
                        }
                        FACT_QUIC
                    }
                    QuicInitialOutcome::NotQuic => {
                        v.quic_is_quic = false;
                        v.quic_version = 0;
                        FACT_QUIC
                    }
                }
            }
            Err(flow_idx) => {
                self.state.quic_slot = Some((flow_idx, None));
                v.dpi_truncated = true;
                pass.newly_flagged_truncated = true;
                FACT_DPI_TRUNCATED | FACT_TLS | FACT_QUIC
            }
        }
    }

    fn provide_aux_facts(
        &mut self,
        missing: u32,
        want: u32,
        dns_entry: Option<thunderwall_dpi::DnsEntry>,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> u32 {
        let mut provided = 0u32;
        let is_tcp = self.spec.transport.is_tcp();
        let payload = self.spec.payload;
        if (want & FACT_HTTP) != 0 && (v.tls_sni().is_none() || (missing & FACT_HTTP) != 0) {
            match parse_http1_request(payload) {
                HttpParseStatus::Complete(http) => {
                    v.http = Some(http);
                    provided |= FACT_HTTP;
                }
                HttpParseStatus::NeedMore => self.mark_need_more(pass, FACT_HTTP),
                HttpParseStatus::Truncated => {
                    v.dpi_truncated = true;
                    pass.newly_flagged_truncated = true;
                    provided |= FACT_DPI_TRUNCATED | FACT_HTTP;
                }
                HttpParseStatus::NotHttp => {}
            }
        }
        if (missing & FACT_FET) != 0 {
            v.fet_yes = classify_fet(payload).is_fully_encrypted;
            provided |= FACT_FET;
        }
        if (missing & FACT_SSH) != 0 {
            match parse_ssh_banner(payload) {
                Some(ssh) => {
                    v.ssh = Some(ssh);
                    provided |= FACT_SSH;
                }
                None if is_tcp && !self.spec.truncated && ssh_banner_needs_more(payload) => {
                    self.mark_need_more(pass, FACT_SSH);
                }
                None => {
                    v.ssh = None;
                    provided |= FACT_SSH;
                }
            }
        }
        if (missing & FACT_WIREGUARD) != 0 {
            v.wg_kind = if is_tcp {
                None
            } else {
                parse_wireguard_outer(payload)
            };
            provided |= FACT_WIREGUARD;
        }
        if (missing & FACT_OPENVPN) != 0 {
            v.ovpn = parse_openvpn_outer(payload, is_tcp);
            provided |= FACT_OPENVPN;
        }
        if (missing & FACT_PLUGIN) != 0 {
            if let Some(dispatcher) = self.plugin_dispatcher.as_deref_mut() {
                let input = AppPluginInput {
                    src_port: self.meta.src_port,
                    dst_port: self.meta.dst_port,
                    ip_proto: self.meta.ip_proto,
                    ip_version: self.meta.ip_version,
                    is_reverse: !self.pkt.is_forward,
                    call_index: 0,
                };
                match dispatcher.inspect_packet(self.spec.flow_slot, &input, payload) {
                    (AppPluginStatus::Matched, facts) => {
                        v.plugin = Some(facts);
                        provided |= FACT_PLUGIN;
                    }
                    (AppPluginStatus::NeedMore, _) if is_tcp && !self.spec.truncated => {
                        self.mark_need_more(pass, FACT_PLUGIN);
                    }
                    _ => {
                        v.plugin = None;
                        provided |= FACT_PLUGIN;
                    }
                }
            } else {
                v.plugin = None;
                provided |= FACT_PLUGIN;
            }
        }
        if (missing & (FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH)) != 0 {
            if let Some(entry) = dns_entry {
                v.dns_cache_hit = true;
                provided |= FACT_DNS_CACHE_HIT;
                let domain = v.tls_sni().or_else(|| v.http.and_then(|h| h.host));
                if let Some(dom) = domain {
                    let d_hash = DomainHash::from_domain(dom);
                    let e_hash = Etld1Hash::from_domain(dom);
                    v.dns_mismatch = d_hash != entry.domain_hash && e_hash != entry.etld1_hash;
                    provided |= FACT_DNS_MISMATCH;
                } else if !pass.need_more {
                    v.dns_mismatch = false;
                    provided |= FACT_DNS_MISMATCH;
                } else if !self.pending_suppressed(pass) {
                    pass.pending_facts |= FACT_DNS_MISMATCH;
                }
            } else {
                v.dns_cache_hit = false;
                v.dns_mismatch = false;
                provided |= FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH;
            }
        }
        provided
    }

    fn apply_eager_tls(
        &mut self,
        view: &mut LiveFactView<'a, '_>,
        need_dataset_tls: bool,
        want_eager_tls: bool,
        need_more: &mut bool,
    ) {
        if !(need_dataset_tls || want_eager_tls) || view.has_ja4 {
            return;
        }
        let payload = self.spec.payload;
        if self.spec.transport.is_tcp()
            && payload.len() >= 5
            && payload[0] == 0x16
            && payload[1] == 0x03
        {
            let mut ja4 = [0u8; 36];
            match parse_tls_client_hello_buffered(payload, &mut ja4, self.tls_scratch) {
                TlsParseStatus::Complete(tls) => {
                    copy_tls_fields_to_view(
                        view,
                        tls.has_sni,
                        tls.has_ech,
                        tls.sni,
                        tls.alpn,
                        tls.ja4,
                    );
                }
                TlsParseStatus::NeedMore if need_dataset_tls => {
                    *need_more = true;
                }
                TlsParseStatus::NeedMore | TlsParseStatus::Truncated | TlsParseStatus::NotTls => {}
            }
        } else if !self.spec.transport.is_tcp()
            && self.state.quic_phase == QuicPhase::Uninspected
            && classify_quic_packet(payload) == QuicPacketKind::Initial
        {
            if need_dataset_tls
                && let Some(qctx) = self.quic_ctx.as_deref_mut()
                && let Ok((flow_idx, stage2_idx)) =
                    qctx.ensure_quic_slot(self.pkt.flow_key, self.now_sec, self.report)
            {
                self.state.quic_slot = Some((flow_idx, Some(stage2_idx)));
                let mut ja4 = [0u8; 36];
                let reasm = &mut qctx.quic_reasms[stage2_idx.as_usize()];
                match reasm.process_initial(payload, &mut ja4, self.tls_scratch) {
                    QuicInitialOutcome::Complete(quic) => {
                        view.quic_is_quic = true;
                        view.quic_version = quic.version;
                        copy_tls_fields_to_view(
                            view,
                            quic.has_sni,
                            quic.has_ech,
                            quic.sni,
                            quic.alpn,
                            quic.ja4,
                        );
                        if let Some(hdr) = parse_quic_long_header(payload) {
                            self.state.quic_meta = Some(capture_client_initial_meta(hdr, view));
                        }
                    }
                    QuicInitialOutcome::NeedMore => {
                        *need_more = true;
                        self.state.quic_phase = QuicPhase::NeedMore;
                    }
                    _ => {}
                }
            } else if want_eager_tls {
                let mut ja4 = [0u8; 36];
                self.eager_quic.reset();
                if let QuicInitialOutcome::Complete(quic) =
                    self.eager_quic
                        .process_initial(payload, &mut ja4, self.tls_scratch)
                {
                    view.quic_is_quic = true;
                    view.quic_version = quic.version;
                    copy_tls_fields_to_view(
                        view,
                        quic.has_sni,
                        quic.has_ech,
                        quic.sni,
                        quic.alpn,
                        quic.ja4,
                    );
                    if let Some(hdr) = parse_quic_long_header(payload) {
                        self.state.quic_meta = Some(capture_client_initial_meta(hdr, view));
                    }
                }
            }
        }
    }

    fn apply_datasets_and_eager_tls(
        &mut self,
        eager_tls_fingerprints: bool,
        view: &mut LiveFactView<'a, '_>,
        action: &mut RuleAction,
        mode: &mut RuleMode,
        matched_rule_id: &mut Option<usize>,
        need_more: &mut bool,
    ) {
        let has_domain_deny = self.datasets.has_entries("domain_deny");
        let has_ja4_deny = self.datasets.has_entries("ja4_deny");
        if self.spec.transport.is_syn_no_payload() {
            if (has_domain_deny || has_ja4_deny) && *action != RuleAction::Drop {
                *need_more = true;
            }
            return;
        }
        let need_dataset_tls =
            (has_domain_deny || has_ja4_deny) && !view.has_ja4 && self.spec.pre_dns.is_none();
        let want_eager_tls = eager_tls_fingerprints
            && !*need_more
            && !matches!(
                self.state.quic_phase,
                QuicPhase::NeedMore | QuicPhase::ZeroRtt
            )
            && !view.has_ja4
            && *action != RuleAction::Drop;
        self.apply_eager_tls(view, need_dataset_tls, want_eager_tls, need_more);

        let dataset_hit = (has_domain_deny
            && (view
                .tls_sni()
                .is_some_and(|s| self.datasets.matches_domain("domain_deny", s))
                || view
                    .dns
                    .as_ref()
                    .is_some_and(|d| self.datasets.matches_domain("domain_deny", d.qname()))))
            || (has_ja4_deny
                && view.has_ja4
                && self.datasets.matches_ja4(
                    "ja4_deny",
                    core::str::from_utf8(&view.tls_ja4_buf).unwrap_or(""),
                ));
        if dataset_hit && *action != RuleAction::Drop {
            *action = RuleAction::Drop;
            *mode = RuleMode::Enforce;
            *matched_rule_id = None;
        }
        if let Some(entry) = self.spec.migrated_entry
            && entry.blocked
            && *action != RuleAction::Drop
        {
            *action = RuleAction::Drop;
            *mode = RuleMode::Enforce;
            *matched_rule_id = None;
        }
    }

    fn build_flow_decision(
        &self,
        view: &mut LiveFactView<'_, '_>,
        eager_fet_telemetry: bool,
        action: RuleAction,
        mode: RuleMode,
        matched_rule_id: Option<usize>,
    ) -> FlowDecision {
        let (sni_hash, etld1_hash) = view.tls_sni().map_or((0, 0), |sni| {
            (
                fnv1a_64_ascii_lower(sni.as_bytes()),
                fnv1a_64_ascii_lower(extract_etld1(sni).as_bytes()),
            )
        });
        let ja4_hash = if view.has_ja4 {
            fnv1a_64_ascii_lower(&view.tls_ja4_buf)
        } else {
            0
        };
        let (dns_qname_hash, dns_etld1_hash, dns_qtype, dns_label_max_len, dns_rcode) =
            view.dns.as_ref().map_or((0, 0, 0, 0, 0), |dns| {
                let (qname_hash, etld1_hash) = if dns.valid_proto {
                    let q = dns.qname();
                    let e = dns.etld1();
                    (
                        if q.is_empty() {
                            0
                        } else {
                            fnv1a_64_ascii_lower(q.as_bytes())
                        },
                        if e.is_empty() {
                            0
                        } else {
                            fnv1a_64_ascii_lower(e.as_bytes())
                        },
                    )
                } else {
                    (0, 0)
                };
                (
                    qname_hash,
                    etld1_hash,
                    dns.qtype,
                    dns.label_max_len,
                    dns.rcode,
                )
            });
        let mut app_proto_id = classify_app_proto_id(view);
        if eager_fet_telemetry
            && !self.spec.transport.is_syn_no_payload()
            && !self.spec.payload.is_empty()
        {
            if app_proto_id == 0 {
                app_proto_id = classify_clear_proto_prefix(self.spec.payload);
            }
            if (self.state.total_facts_requested & FACT_FET) == 0
                && app_proto_id == 0
                && view.dns.is_none()
            {
                let sample = &self.spec.payload[..self.spec.payload.len().min(256)];
                view.fet_yes = classify_fet(sample).is_fully_encrypted;
            }
        }
        FlowDecision {
            flow_key: self.pkt.flow_key,
            action,
            mode,
            matched_rule_id,
            facts_requested: self.state.total_facts_requested,
            tls_has_ech: view.tls_has_ech,
            dns_valid_proto: view.dns.is_some_and(|d| d.valid_proto),
            fet_yes: view.fet_yes,
            tcp_overlap: view.tcp_overlap,
            dpi_truncated: view.dpi_truncated,
            sni_hash,
            etld1_hash,
            dns_qname_hash,
            dns_etld1_hash,
            ja4_hash,
            ja4t_hash: self.spec.pre_ja4t.map_or(0, |j| j.hash),
            app_proto_id,
            dns_qtype,
            dns_label_max_len,
            dns_rcode,
            src_is_ep0: self.pkt.is_forward,
            evasion_signals: collect_evasion_signals(view),
        }
    }
    fn finish(
        self,
        policy: &PolicySnapshot,
        eager_fet_telemetry: bool,
        view: &mut LiveFactView<'_, '_>,
        outcome: thunderwall_policy::EvalOutcome,
        need_more: bool,
    ) -> EvalResult {
        if self.spec.transport.is_syn_no_payload() && need_more {
            return EvalResult::Pending {
                quic_buffered: false,
                held_0rtt: false,
            };
        }
        let mut explicit_zero_rtt_drop = false;
        if self.state.quic_phase == QuicPhase::ZeroRtt {
            let is_explicit_drop = outcome.action == RuleAction::Drop
                && outcome
                    .matched_rule_id
                    .is_some_and(|id| (policy.rules()[id].needed_facts & FACT_QUIC) != 0);
            if !is_explicit_drop {
                return EvalResult::Pending {
                    quic_buffered: false,
                    held_0rtt: true,
                };
            }
            explicit_zero_rtt_drop = true;
        } else if (need_more
            || outcome.pending_facts != 0
            || self.state.quic_phase == QuicPhase::NeedMore)
            && !self.state.cur_overlap
            && !self.state.cur_truncated
        {
            let should_hold = outcome.matched_rule_id.is_none()
                || (self.state.quic_phase == QuicPhase::NeedMore
                    && outcome
                        .matched_rule_id
                        .is_some_and(|id| (policy.rules()[id].needed_facts & FACT_TLS) != 0));
            if should_hold {
                return EvalResult::Pending {
                    quic_buffered: matches!(self.state.quic_slot, Some((_, Some(_)))),
                    held_0rtt: false,
                };
            }
        }
        let decision = self.build_flow_decision(
            view,
            eager_fet_telemetry,
            outcome.action,
            outcome.mode,
            outcome.matched_rule_id,
        );
        let stateless_drop = !self.spec.transport.is_tcp()
            && self.spec.is_short_hint
            && self.spec.migrated_entry.is_none()
            && outcome.mode == RuleMode::Enforce
            && outcome.action == RuleAction::Drop
            && (self.state.total_facts_requested & FACT_QUIC) != 0;
        EvalResult::Decided {
            decision,
            quic_slot: self.state.quic_slot,
            quic_meta: self.state.quic_meta,
            explicit_zero_rtt_drop,
            stateless_drop,
        }
    }
}

fn collect_evasion_signals(view: &LiveFactView<'_, '_>) -> u32 {
    let mut signals = 0u32;
    if view.tcp_overlap {
        signals |= EVASION_SIGNAL_TCP_OVERLAP;
    }
    if view.dpi_truncated {
        signals |= EVASION_SIGNAL_DPI_TRUNCATED;
    }
    if view.dns_mismatch {
        signals |= EVASION_SIGNAL_DNS_MISMATCH;
    }
    if view.ndp.mac_mismatch {
        signals |= EVASION_SIGNAL_NDP_MAC_MISMATCH;
    }
    if let Some(http) = view.http {
        if http.host_conflict {
            signals |= EVASION_SIGNAL_HTTP_HOST_CONFLICT;
        }
        if http.cl_te_conflict {
            signals |= EVASION_SIGNAL_HTTP_CL_TE_CONFLICT;
        }
        if http.invalid_ctl {
            signals |= EVASION_SIGNAL_HTTP_INVALID_CTL;
        }
        if http.path_traversal {
            signals |= EVASION_SIGNAL_HTTP_PATH_TRAVERSAL;
        }
    }
    if view.dns.is_some_and(|d| !d.valid_proto) {
        signals |= EVASION_SIGNAL_DNS_INVALID_PROTO;
    }
    signals
}

fn classify_app_proto_id(view: &LiveFactView<'_, '_>) -> u16 {
    let proto = if let Some(dns) = view.dns.as_ref()
        && dns.valid_proto
    {
        if dns.is_response {
            AppProtoId::DnsResponse
        } else {
            AppProtoId::DnsQuery
        }
    } else if view.quic_is_quic {
        AppProtoId::Quic
    } else if view.has_ja4 {
        AppProtoId::Tls
    } else if view.http.is_some() {
        AppProtoId::Http
    } else if view.ssh.is_some() {
        AppProtoId::Ssh
    } else if view.wg_kind.is_some() {
        AppProtoId::WireGuard
    } else if view.ovpn.is_some() {
        AppProtoId::OpenVpn
    } else {
        AppProtoId::Unknown
    };
    proto.as_u16()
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

fn ssh_banner_needs_more(payload: &[u8]) -> bool {
    if payload.is_empty() || b"SSH-2.0-".starts_with(payload) || b"SSH-1.99-".starts_with(payload) {
        return true;
    }
    (payload.starts_with(b"SSH-2.0-") || payload.starts_with(b"SSH-1.99-"))
        && payload.len() < 255
        && !payload.contains(&b'\n')
}

#[cfg(test)]
mod tests {
    use thunderwall_common::CanonicalFlowKey;
    use thunderwall_policy::{PolicyCompiler, RuleSpec};

    use super::super::{InspectionPipeline, PipelineConfig};
    use super::*;

    #[test]
    fn record_flow_decision_persists_metadata_and_clears_stage2_idx() {
        let key = CanonicalFlowKey::from_ipv4([10, 0, 0, 1], [1, 1, 1, 1], 50000, 443, 6, 0).0;
        let policy = PolicyCompiler::compile(
            &[RuleSpec {
                priority: 10,
                id: "drop-sni".to_string(),
                src_cidrs: Vec::new(),
                dst_cidrs: Vec::new(),
                ip_protos: vec![6],
                dst_ports: vec![(443, 443)],
                cel_expr: "tls.sni == 'blocked.example'".to_string(),
                action: RuleAction::Drop,
                mode: RuleMode::Enforce,
                max_packets: 16,
                max_bytes: 16_384,
            }],
            RuleAction::Allow,
        )
        .expect("policy compiles");
        let mut pipeline = InspectionPipeline::new(policy, &PipelineConfig::default());
        let (idx, _) = pipeline.flows.insert_or_evict(key, MonotonicSec::new(1));
        let s2 = pipeline.stage2.alloc().expect("stage2 slot");
        pipeline.flows.get_by_idx_mut(idx).unwrap().hot.stage2_idx = s2;

        let decision = FlowDecision {
            flow_key: key,
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            matched_rule_id: Some(0),
            facts_requested: FACT_TLS,
            tls_has_ech: false,
            dns_valid_proto: false,
            fet_yes: false,
            tcp_overlap: false,
            dpi_truncated: false,
            sni_hash: 0x11,
            etld1_hash: 0x22,
            dns_qname_hash: 0,
            dns_etld1_hash: 0,
            ja4_hash: 0x33,
            ja4t_hash: 0x44,
            app_proto_id: 0,
            dns_qtype: 0,
            dns_label_max_len: 0,
            dns_rcode: 0,
            src_is_ep0: true,
            evasion_signals: 0,
        };
        pipeline.release_stage2_slot(s2);
        record_flow_decision(pipeline.flows.get_by_idx_mut(idx).unwrap(), &decision);

        let entry = pipeline.flows.get(&key).expect("flow remains in slab");
        assert_eq!(entry.hot.stage2_idx, Stage2Idx::NONE);
        assert_eq!(entry.hot.flags, FLOW_DECIDED | FLOW_ACTION_DROP);
        assert_eq!(entry.hot.matched_rule_id, 0);
        assert_eq!(entry.meta.sni_hash, DomainHash::new(0x11));
        assert_eq!(entry.meta.etld1_hash, Etld1Hash::new(0x22));
        assert_eq!(entry.meta.ja4_hash, Ja4Hash::new(0x33));
        assert_eq!(pipeline.free_stage2_slots(), 1_024);

        let allow_decision = FlowDecision {
            action: RuleAction::Allow,
            matched_rule_id: None,
            ..decision
        };
        record_flow_decision(pipeline.flows.get_by_idx_mut(idx).unwrap(), &allow_decision);
        let entry = pipeline.flows.get(&key).expect("flow remains in slab");
        assert_eq!(entry.hot.flags, FLOW_DECIDED | FLOW_ACTION_ALLOW);
        assert_eq!(entry.hot.matched_rule_id, NO_MATCHED_RULE);
    }

    fn internet_checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut i = 0;
        while i + 1 < bytes.len() {
            sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
            i += 2;
        }
        if i < bytes.len() {
            sum += u32::from(bytes[i]) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_ipv4_tcp_frame(
        reverse: bool,
        sp: u16,
        dp: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let (src, dst) = if reverse {
            ([1, 1, 1, 1], [10, 0, 0, 1])
        } else {
            ([10, 0, 0, 1], [1, 1, 1, 1])
        };
        let ip_len = 20 + 20 + payload.len();
        let mut f = Vec::with_capacity(14 + ip_len);
        f.extend_from_slice(&[0xaa; 6]);
        f.extend_from_slice(&[0xbb; 6]);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        let ip_csum = internet_checksum(&ip);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        f.extend_from_slice(&ip);

        let tcp_len = 20 + payload.len();
        let mut tcp = vec![0u8; tcp_len];
        tcp[0..2].copy_from_slice(&sp.to_be_bytes());
        tcp[2..4].copy_from_slice(&dp.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);

        let mut pseudo = Vec::with_capacity(12 + tcp_len);
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&tcp);
        let csum = internet_checksum(&pseudo);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        f.extend_from_slice(&tcp);
        f
    }

    fn build_ipv4_udp_frame(
        src: [u8; 4],
        dst: [u8; 4],
        sp: u16,
        dp: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let ip_len = 20 + udp_len;
        let mut f = Vec::with_capacity(14 + ip_len);
        f.extend_from_slice(&[0xaa; 6]);
        f.extend_from_slice(&[0xbb; 6]);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        let ip_csum = internet_checksum(&ip);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        f.extend_from_slice(&ip);

        let mut udp = vec![0u8; udp_len];
        udp[0..2].copy_from_slice(&sp.to_be_bytes());
        udp[2..4].copy_from_slice(&dp.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp[8..].copy_from_slice(payload);
        let mut pseudo = Vec::with_capacity(12 + udp_len);
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.push(0);
        pseudo.push(17);
        pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&udp);
        let csum = internet_checksum(&pseudo);
        udp[6..8].copy_from_slice(&if csum == 0 { 0xffff } else { csum }.to_be_bytes());
        f.extend_from_slice(&udp);
        f
    }

    fn build_dns_query(txid: u16, name: &str) -> Vec<u8> {
        let mut msg = vec![
            (txid >> 8) as u8,
            txid as u8,
            0x01,
            0x00,
            0x00,
            0x01,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.extend_from_slice(&[0, 0, 1, 0, 1]);
        msg
    }

    fn build_tls_client_hello_record(sni: &str) -> Vec<u8> {
        let mut sni_body = Vec::new();
        sni_body.extend_from_slice(&((1 + 2 + sni.len()) as u16).to_be_bytes());
        sni_body.push(0);
        sni_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_body.extend_from_slice(sni.as_bytes());
        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_body);
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        let mut ch = Vec::new();
        ch.extend_from_slice(&0x0303u16.to_be_bytes());
        ch.extend_from_slice(&[0x33; 32]);
        ch.push(0);
        ch.extend_from_slice(&2u16.to_be_bytes());
        ch.extend_from_slice(&0x1301u16.to_be_bytes());
        ch.extend_from_slice(&[1, 0]);
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);
        let mut hs = vec![0x01];
        let len = ch.len();
        hs.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        hs.extend_from_slice(&ch);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn sentinel_decision(action: RuleAction) -> FlowDecision {
        FlowDecision {
            flow_key: CanonicalFlowKey::from_ipv4([192, 0, 2, 1], [192, 0, 2, 2], 1, 2, 6, 0).0,
            action,
            mode: RuleMode::Enforce,
            matched_rule_id: Some(999),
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
        }
    }

    fn tcp_and_dns_policy() -> PolicySnapshot {
        PolicyCompiler::compile(
            &[
                RuleSpec {
                    priority: 10,
                    id: "drop-sni".to_string(),
                    src_cidrs: Vec::new(),
                    dst_cidrs: Vec::new(),
                    ip_protos: vec![6],
                    dst_ports: vec![(443, 443)],
                    cel_expr: "tls.sni == 'blocked.example'".to_string(),
                    action: RuleAction::Drop,
                    mode: RuleMode::Enforce,
                    max_packets: 16,
                    max_bytes: 16_384,
                },
                RuleSpec {
                    priority: 20,
                    id: "drop-dns".to_string(),
                    src_cidrs: Vec::new(),
                    dst_cidrs: Vec::new(),
                    ip_protos: vec![17],
                    dst_ports: vec![(53, 53)],
                    cel_expr: "dns.qname == 'bad.example'".to_string(),
                    action: RuleAction::Drop,
                    mode: RuleMode::Enforce,
                    max_packets: 4,
                    max_bytes: 4_096,
                },
            ],
            RuleAction::Allow,
        )
        .expect("policy compiles")
    }

    #[test]
    fn outcome_decision_matches_emitted_tcp_and_dns_decisions() {
        let mut pipeline =
            InspectionPipeline::new(tcp_and_dns_policy(), &PipelineConfig::default());
        let mut report = PipelineReport::default();

        // Pre-seed report.decisions with a bogus Drop sentinel; undecided TCP packet must NOT see it.
        report.decisions.push(sentinel_decision(RuleAction::Drop));
        let hello_blocked = build_tls_client_hello_record("blocked.example");
        let partial = build_ipv4_tcp_frame(false, 51001, 443, 1, 0, 0x18, &hello_blocked[..16]);
        let partial_out = pipeline.inspect_frame(&partial, 10, &mut report);
        assert_eq!(partial_out.verdict, PacketVerdict::Forward);
        assert_eq!(partial_out.offload, None);
        assert_eq!(partial_out.decision, None);

        // Clearing report.decisions before completing the ClientHello still returns exact decision + offload.
        report.decisions.clear();
        let rest = build_ipv4_tcp_frame(false, 51001, 443, 17, 0, 0x18, &hello_blocked[16..]);
        let drop_out = pipeline.inspect_frame(&rest, 10, &mut report);
        assert_eq!(drop_out.verdict, PacketVerdict::Drop);
        let emitted = drop_out.decision.expect("enforced drop decision returned");
        assert_eq!(emitted.action, RuleAction::Drop);
        assert_eq!(emitted.matched_rule_id, Some(0));
        assert_eq!(report.decisions.as_slice(), &[emitted]);
        assert_eq!(drop_out.offload.map(|o| o.decision), Some(emitted));

        // Untracked UDP/53 DNS drop ignores a stale Allow sentinel and returns its own Drop decision.
        report.decisions.clear();
        report.decisions.push(sentinel_decision(RuleAction::Allow));
        let dns_bad = build_ipv4_udp_frame(
            [10, 0, 0, 1],
            [8, 8, 8, 8],
            53000,
            53,
            &build_dns_query(0x1234, "bad.example"),
        );
        let dns_out = pipeline.inspect_frame(&dns_bad, 11, &mut report);
        assert_eq!(dns_out.verdict, PacketVerdict::Drop);
        assert_eq!(dns_out.offload, None);
        let dns_dec = dns_out.decision.expect("DNS drop decision returned");
        assert_eq!(dns_dec.action, RuleAction::Drop);
        assert_eq!(dns_dec.matched_rule_id, Some(1));
        assert_eq!(report.decisions.last().copied(), Some(dns_dec));
    }

    #[test]
    fn default_deny_syn_and_stage2_exhaustion_return_committed_decisions_only() {
        let deny_with_allow = PolicyCompiler::compile(
            &[RuleSpec {
                priority: 10,
                id: "allow-443".to_string(),
                src_cidrs: Vec::new(),
                dst_cidrs: Vec::new(),
                ip_protos: vec![6],
                dst_ports: vec![(443, 443)],
                cel_expr: "true".to_string(),
                action: RuleAction::Allow,
                mode: RuleMode::Enforce,
                max_packets: 16,
                max_bytes: 16_384,
            }],
            RuleAction::Drop,
        )
        .expect("default-deny policy compiles");
        let mut deny_pipe = InspectionPipeline::new(deny_with_allow, &PipelineConfig::default());
        let mut deny_rep = PipelineReport::default();

        // Speculative SYN that can pass must NOT push to report.decisions.
        let syn_443 = build_ipv4_tcp_frame(false, 52000, 443, 1, 0, TCP_SYN, b"");
        let syn_pass_out = deny_pipe.inspect_frame(&syn_443, 1, &mut deny_rep);
        assert_eq!(syn_pass_out.verdict, PacketVerdict::Forward);
        assert_eq!(syn_pass_out.decision, None);
        assert_eq!(deny_rep.decisions, []);

        // SYN matching no passing rule emits Drop in both outcome and report.
        let syn_80 = build_ipv4_tcp_frame(false, 52001, 80, 1, 0, TCP_SYN, b"");
        let syn_drop_out = deny_pipe.inspect_frame(&syn_80, 2, &mut deny_rep);
        assert_eq!(syn_drop_out.verdict, PacketVerdict::Drop);
        assert_eq!(syn_drop_out.offload, None);
        let syn_dec = syn_drop_out.decision.expect("default-deny SYN decision");
        assert_eq!(syn_dec.action, RuleAction::Drop);
        assert_eq!(deny_rep.decisions.as_slice(), &[syn_dec]);

        // Stage2Slab exhaustion returns fail-closed decision directly.
        let exhaust_policy = PolicyCompiler::compile(
            &[RuleSpec {
                priority: 10,
                id: "drop-trunc".to_string(),
                src_cidrs: Vec::new(),
                dst_cidrs: Vec::new(),
                ip_protos: vec![6],
                dst_ports: vec![(443, 443)],
                cel_expr: "dpi.truncated".to_string(),
                action: RuleAction::Drop,
                mode: RuleMode::Enforce,
                max_packets: 16,
                max_bytes: 16_384,
            }],
            RuleAction::Allow,
        )
        .expect("truncation policy compiles");
        let exhaust_cfg = PipelineConfig {
            stage2_capacity: 0,
            ..PipelineConfig::default()
        };
        let mut exhaust_pipe = InspectionPipeline::new(exhaust_policy, &exhaust_cfg);
        let mut exhaust_rep = PipelineReport::default();
        let hello = build_tls_client_hello_record("blocked.example");
        let seg = build_ipv4_tcp_frame(false, 52002, 443, 1, 0, 0x18, &hello[..16]);
        let ex_out = exhaust_pipe.inspect_frame(&seg, 5, &mut exhaust_rep);
        assert_eq!(ex_out.verdict, PacketVerdict::Drop);
        let ex_dec = ex_out
            .decision
            .expect("stage2 exhaustion decision returned");
        assert!(ex_dec.dpi_truncated);
        assert_eq!(ex_out.offload.map(|o| o.decision), Some(ex_dec));
        assert_eq!(exhaust_rep.decisions.as_slice(), &[ex_dec]);
    }

    #[test]
    fn inspect_parsed_matches_inspect_frame_parity() {
        use thunderwall_io::parse::{ParsedFrame, parse_frame};

        let hello_blocked = build_tls_client_hello_record("blocked.example");
        let hello_ok = build_tls_client_hello_record("ok.example");
        let ack_ok = 1u32.wrapping_add(hello_ok.len() as u32);
        let frames = [
            (
                10,
                build_ipv4_tcp_frame(false, 53001, 443, 1, 0, 0x18, &hello_blocked),
            ),
            (
                11,
                build_ipv4_tcp_frame(false, 53002, 443, 1, 0, 0x18, &hello_ok),
            ),
            (
                12,
                build_ipv4_tcp_frame(true, 443, 53002, 100, ack_ok, TCP_ACK, b""),
            ),
            (
                13,
                build_ipv4_udp_frame(
                    [10, 0, 0, 1],
                    [8, 8, 8, 8],
                    53003,
                    53,
                    &build_dns_query(0xabcd, "bad.example"),
                ),
            ),
        ];

        let cfg = PipelineConfig::default();
        let mut pipe_frame = InspectionPipeline::new(tcp_and_dns_policy(), &cfg);
        let mut pipe_parsed = InspectionPipeline::new(tcp_and_dns_policy(), &cfg);
        let mut rep_frame = PipelineReport::default();
        let mut rep_parsed = PipelineReport::default();

        for (ts, frame) in &frames {
            let out_frame = pipe_frame.inspect_frame(frame, *ts, &mut rep_frame);
            let ParsedFrame::Ip(parsed) = parse_frame(frame).expect("valid frame") else {
                panic!("expected IP frame");
            };
            let out_parsed = pipe_parsed.inspect_parsed(parsed, *ts, &mut rep_parsed);
            assert_eq!(out_parsed, out_frame);
        }
        assert_eq!(rep_parsed, rep_frame);
    }
}
