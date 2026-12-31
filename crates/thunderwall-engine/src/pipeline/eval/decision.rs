//! Post-evaluation dataset overrides, eager TLS/FET enrichment, and decision construction.

use thunderwall_common::{
    AppProtoId, EVASION_SIGNAL_DNS_INVALID_PROTO, EVASION_SIGNAL_DNS_MISMATCH,
    EVASION_SIGNAL_DPI_TRUNCATED, EVASION_SIGNAL_HTTP_CL_TE_CONFLICT,
    EVASION_SIGNAL_HTTP_HOST_CONFLICT, EVASION_SIGNAL_HTTP_INVALID_CTL,
    EVASION_SIGNAL_HTTP_PATH_TRAVERSAL, EVASION_SIGNAL_NDP_MAC_MISMATCH,
    EVASION_SIGNAL_TCP_OVERLAP, FACT_DNS, FACT_DPI_TRUNCATED, FACT_FET, FACT_L3_L4, FACT_QUIC,
    FACT_TCP_OVERLAP, FACT_TLS, FACT_TUNNEL,
};
use thunderwall_dpi::classify_fet;
use thunderwall_dpi::hash::{extract_etld1, fnv1a_64_ascii_lower};
use thunderwall_dpi::parsers::quic::{
    QuicInitialOutcome, QuicPacketKind, classify_quic_packet, parse_quic_long_header,
};
use thunderwall_dpi::parsers::tls::{TlsParseStatus, parse_tls_client_hello_buffered};
use thunderwall_io::parse::ParsedIp;
use thunderwall_policy::{EvalOutcome, LiveDataSetStore, PolicySnapshot, RuleAction, RuleMode};

use super::{EvalRunner, EvalSpec, EvalState, QuicPhase, classify_clear_proto_prefix};
use crate::pipeline::fact_view::{LiveFactView, copy_tls_fields_to_view};
use crate::pipeline::quic::{QuicEvalMeta, capture_client_initial_meta};
use crate::pipeline::types::{EvalResult, FlowDecision};

pub(super) fn init_eval_view<'a, 'd>(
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

impl<'a> EvalRunner<'_, '_, '_, 'a, '_> {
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

    pub(super) fn apply_datasets_and_eager_tls(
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

    pub(super) fn finish(
        self,
        policy: &PolicySnapshot,
        eager_fet_telemetry: bool,
        view: &mut LiveFactView<'_, '_>,
        outcome: EvalOutcome,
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
