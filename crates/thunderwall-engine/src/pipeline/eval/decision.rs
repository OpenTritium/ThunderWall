//! Post-evaluation dataset overrides, eager TLS/FET enrichment, and decision construction.

use thunderwall_common::{
    AppProtoId, DomainHash, EVASION_SIGNAL_DNS_INVALID_PROTO, EVASION_SIGNAL_DNS_MISMATCH,
    EVASION_SIGNAL_DPI_TRUNCATED, EVASION_SIGNAL_HTTP_CL_TE_CONFLICT,
    EVASION_SIGNAL_HTTP_HOST_CONFLICT, EVASION_SIGNAL_HTTP_INVALID_CTL,
    EVASION_SIGNAL_HTTP_PATH_TRAVERSAL, EVASION_SIGNAL_NDP_MAC_MISMATCH,
    EVASION_SIGNAL_TCP_OVERLAP, Etld1Hash, FACT_DNS, FACT_DPI_TRUNCATED, FACT_FET, FACT_L3_L4,
    FACT_QUIC, FACT_TCP_OVERLAP, FACT_TLS, FACT_TUNNEL, Ja4Hash,
};
use thunderwall_dpi::classify_fet;
use thunderwall_dpi::parsers::quic::{
    QuicInitialOutcome, QuicLongKind, QuicPacketClass, classify_quic_packet, parse_quic_long_header,
};
use thunderwall_dpi::parsers::tls::{TlsParseStatus, parse_tls_client_hello_buffered};
use thunderwall_io::parse::ParsedIp;
use thunderwall_policy::{EvalOutcome, LiveDataSetStore, PolicySnapshot, RuleAction, RuleMode};

use super::{EvalRunner, EvalSpec, EvalState, QuicPhase, classify_clear_proto_prefix};
use crate::pipeline::fact_view::{FactFlags, LiveFactView, QuicFlags, copy_tls_fields_to_view};
use crate::pipeline::quic::{QuicEvalMeta, capture_client_initial_meta};
use crate::pipeline::types::{DecisionFlags, EvalResult, FlowDecision};

pub fn init_eval_view<'a, 'd>(
    datasets: &'d LiveDataSetStore,
    pkt: &ParsedIp<'_>,
    spec: EvalSpec<'a>,
    state: &mut EvalState,
) -> (LiveFactView<'a, 'd>, u32) {
    let mut view = LiveFactView {
        datasets: Some(datasets),
        ja4t: spec.pre_ja4t,
        tunnel: pkt.tunnel,
        ..LiveFactView::default()
    };
    view.flags.set(FactFlags::TCP_OVERLAP, spec.overlap);
    view.flags.set(FactFlags::DPI_TRUNCATED, spec.truncated);
    view.quic
        .flags
        .set(QuicFlags::IS_SHORT_HEADER, spec.is_short_hint);
    view.quic
        .flags
        .set(QuicFlags::MIGRATED, spec.migrated_entry.is_some());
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
        view.dns = *dns;
        initial_bits |= FACT_DNS;
    }
    if let Some(entry) = spec.migrated_entry {
        view.quic.set_quic(entry.version, false);
        view.quic.flags.set(QuicFlags::IS_SHORT_HEADER, true);
        view.quic.flags.set(QuicFlags::MIGRATED, true);
        view.tls_sni = entry.sni;
        view.flags.set(FactFlags::TLS_HAS_ECH, entry.has_ech);
        view.tls_alpn = entry.alpn;
        view.tls_ja4 = entry.ja4;
        initial_bits |= FACT_TLS | FACT_QUIC;
        state.quic_phase = QuicPhase::Done;
        state.quic_meta = Some(QuicEvalMeta::Migrated);
    }
    (view, initial_bits)
}

/// An implicit deny list or a cached CID block can override the rule result.
/// A pending TLS lookup must not be treated as a negative lookup.
enum DatasetCheck {
    Unchanged,
    Pending,
    Blocked,
}

impl<'a> EvalRunner<'_, '_, '_, 'a, '_> {
    fn apply_eager_tls(
        &mut self,
        view: &mut LiveFactView<'a, '_>,
        need_dataset_tls: bool,
        want_eager_tls: bool,
        need_more: &mut bool,
    ) {
        if !(need_dataset_tls || want_eager_tls) || view.tls_ja4.is_some() {
            return;
        }
        let payload = self.spec.payload;
        if self.spec.transport.is_tcp() && payload.first() == Some(&0x16) {
            match parse_tls_client_hello_buffered(payload, self.tls_scratch) {
                TlsParseStatus::Complete(tls) => {
                    copy_tls_fields_to_view(
                        view,
                        tls.has_sni,
                        tls.sni,
                        tls.has_ech,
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
            && matches!(
                classify_quic_packet(payload),
                QuicPacketClass::Long {
                    kind: QuicLongKind::Initial,
                    ..
                }
            )
        {
            if need_dataset_tls
                && let Some(qctx) = self.quic_ctx.as_deref_mut()
                && let Ok((flow_idx, stage2_idx)) =
                    qctx.ensure_quic_slot(self.pkt.flow_key, self.now_sec, self.report)
            {
                self.state.quic_slot = Some((flow_idx, Some(stage2_idx)));
                let reasm = &mut qctx.store.stage2_slots[stage2_idx.as_usize()].quic_reasm;
                match reasm.process_initial(payload, self.tls_scratch) {
                    QuicInitialOutcome::Complete(quic) => {
                        view.quic.set_quic(quic.version.as_u32(), false);
                        copy_tls_fields_to_view(
                            view,
                            quic.has_sni,
                            quic.sni,
                            quic.has_ech,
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
                self.eager_quic.reset();
                if let QuicInitialOutcome::Complete(quic) =
                    self.eager_quic.process_initial(payload, self.tls_scratch)
                {
                    view.quic.set_quic(quic.version.as_u32(), false);
                    copy_tls_fields_to_view(
                        view,
                        quic.has_sni,
                        quic.sni,
                        quic.has_ech,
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

    fn check_datasets(
        &mut self,
        eager_tls_fingerprints: bool,
        view: &mut LiveFactView<'a, '_>,
        enforced_drop: bool,
        need_more: bool,
    ) -> DatasetCheck {
        let deny = self.datasets.deny_lists();
        if self.spec.transport.is_syn_no_payload() {
            return if !deny.is_empty() && !enforced_drop {
                DatasetCheck::Pending
            } else {
                DatasetCheck::Unchanged
            };
        }
        let need_dataset_tls =
            !deny.is_empty() && view.tls_ja4.is_none() && self.spec.pre_dns.is_none();
        let want_eager_tls = eager_tls_fingerprints
            && !need_more
            && !matches!(
                self.state.quic_phase,
                QuicPhase::NeedMore | QuicPhase::ZeroRtt
            )
            && view.tls_ja4.is_none()
            && !enforced_drop;
        let mut pending = need_dataset_tls && self.state.quic_phase == QuicPhase::NeedMore;
        self.apply_eager_tls(view, need_dataset_tls, want_eager_tls, &mut pending);
        if enforced_drop {
            return DatasetCheck::Unchanged;
        }

        let dataset_hit = !deny.is_empty()
            && (view.tls_sni().is_some_and(|name| deny.matches_domain(name))
                || view
                    .dns
                    .as_valid()
                    .is_some_and(|dns| deny.matches_domain(dns.qname()))
                || view.tls_ja4().is_some_and(|ja4| deny.matches_ja4(ja4)));
        if dataset_hit || self.spec.migrated_entry.is_some_and(|entry| entry.blocked) {
            DatasetCheck::Blocked
        } else if pending {
            DatasetCheck::Pending
        } else {
            DatasetCheck::Unchanged
        }
    }

    fn build_flow_decision(
        &self,
        view: &mut LiveFactView<'_, '_>,
        eager_fet_telemetry: bool,
        outcome: &EvalOutcome,
    ) -> FlowDecision {
        let (sni_hash, etld1_hash) = view
            .tls_sni()
            .map_or((DomainHash::ZERO, Etld1Hash::ZERO), |sni| {
                (DomainHash::from_domain(sni), Etld1Hash::from_domain(sni))
            });
        let ja4_hash = view
            .tls_ja4
            .map_or(Ja4Hash::ZERO, |ja4| Ja4Hash::from_ja4_bytes(ja4.as_bytes()));
        let (dns_qname_hash, dns_etld1_hash, dns_qtype, dns_label_max_len, dns_rcode) = view
            .dns
            .as_valid()
            .map_or((DomainHash::ZERO, Etld1Hash::ZERO, 0, 0, 0), |dns| {
                let q = dns.qname();
                let e = dns.etld1();
                let qname_hash = if q.is_empty() {
                    DomainHash::ZERO
                } else {
                    DomainHash::from_domain(q)
                };
                let etld1_hash = if e.is_empty() {
                    Etld1Hash::ZERO
                } else {
                    Etld1Hash::from_etld1(e)
                };
                (
                    qname_hash,
                    etld1_hash,
                    dns.qtype,
                    dns.label_max_len,
                    dns.rcode,
                )
            });
        let mut app_proto = classify_app_proto_id(view);
        if eager_fet_telemetry
            && !self.spec.transport.is_syn_no_payload()
            && !self.spec.payload.is_empty()
        {
            if app_proto == AppProtoId::Unknown {
                app_proto = classify_clear_proto_prefix(self.spec.payload);
            }
            if (self.state.total_facts_requested & FACT_FET) == 0
                && app_proto == AppProtoId::Unknown
                && !view.dns.is_inspected()
            {
                let sample = &self.spec.payload[..self.spec.payload.len().min(256)];
                view.flags
                    .set(FactFlags::FET_YES, classify_fet(sample).is_fully_encrypted);
            }
        }
        let flags = DecisionFlags::EMPTY
            .with_flag(DecisionFlags::TLS_HAS_ECH, view.flags.tls_has_ech())
            .with_flag(DecisionFlags::DNS_VALID_PROTO, view.dns.is_valid())
            .with_flag(DecisionFlags::FET_YES, view.flags.fet_yes())
            .with_flag(DecisionFlags::TCP_OVERLAP, view.flags.tcp_overlap())
            .with_flag(DecisionFlags::DPI_TRUNCATED, view.flags.dpi_truncated());
        FlowDecision {
            flow_key: self.pkt.flow_key,
            action: outcome.action,
            mode: outcome.mode,
            matched_rule_index: outcome
                .matched_rule_index
                .and_then(|idx| u32::try_from(idx).ok()),
            facts_requested: self.state.total_facts_requested,
            flags,
            sni_hash: sni_hash.raw(),
            etld1_hash: etld1_hash.raw(),
            dns_qname_hash: dns_qname_hash.raw(),
            dns_etld1_hash: dns_etld1_hash.raw(),
            ja4_hash: ja4_hash.raw(),
            ja4t_hash: self.spec.pre_ja4t.map_or(0, |j| j.hash),
            app_proto_id: app_proto.as_u16(),
            dns_qtype,
            dns_label_max_len,
            dns_rcode,
            src_is_ep0: self.pkt.is_forward,
            evasion_signals: collect_evasion_signals(view),
        }
    }

    /// While facts are pending the policy result can be a provisional default.
    /// It must neither suppress an implicit deny nor delay a confirmed one.
    fn rule_pending(
        &self,
        policy: &PolicySnapshot,
        outcome: &EvalOutcome,
        need_more: bool,
    ) -> bool {
        if self.spec.transport.is_syn_no_payload() && need_more {
            return true;
        }
        if self.state.quic_phase == QuicPhase::ZeroRtt {
            return !(outcome.is_enforced_drop()
                && outcome
                    .matched_rule_index
                    .is_some_and(|id| (policy.rules()[id].needed_facts & FACT_QUIC) != 0));
        }
        let quic_pending = self.state.quic_phase == QuicPhase::NeedMore;
        if self.state.cur_overlap
            || self.state.cur_truncated
            || !(need_more || outcome.pending_facts != 0 || quic_pending)
        {
            return false;
        }
        outcome
            .matched_rule_index
            .is_none_or(|id| quic_pending && (policy.rules()[id].needed_facts & FACT_TLS) != 0)
    }

    pub fn finish(
        mut self,
        policy: &PolicySnapshot,
        eager_tls_fingerprints: bool,
        eager_fet_telemetry: bool,
        view: &mut LiveFactView<'a, '_>,
        mut outcome: EvalOutcome,
        need_more: bool,
    ) -> EvalResult {
        let rule_pending = self.rule_pending(policy, &outcome, need_more);
        let dataset = self.check_datasets(
            eager_tls_fingerprints,
            view,
            !rule_pending && outcome.is_enforced_drop(),
            need_more,
        );
        let zero_rtt = self.state.quic_phase == QuicPhase::ZeroRtt;
        if matches!(dataset, DatasetCheck::Blocked) {
            outcome.action = RuleAction::Drop;
            outcome.mode = RuleMode::Enforce;
            outcome.matched_rule_index = None;
        } else if rule_pending
            || (matches!(dataset, DatasetCheck::Pending)
                && !self.state.cur_overlap
                && !self.state.cur_truncated)
        {
            return EvalResult::Pending {
                quic_buffered: matches!(self.state.quic_slot, Some((_, Some(_)))),
                held_0rtt: zero_rtt,
            };
        }
        let decision = self.build_flow_decision(view, eager_fet_telemetry, &outcome);
        let stateless_drop = !self.spec.transport.is_tcp()
            && self.spec.is_short_hint
            && self.spec.migrated_entry.is_none()
            && outcome.is_enforced_drop()
            && (self.state.total_facts_requested & FACT_QUIC) != 0;
        EvalResult::Decided {
            decision,
            quic_slot: self.state.quic_slot,
            quic_meta: self.state.quic_meta,
            explicit_zero_rtt_drop: zero_rtt && !rule_pending,
            stateless_drop,
        }
    }
}

fn collect_evasion_signals(view: &LiveFactView<'_, '_>) -> u32 {
    let mut signals = 0u32;
    if view.flags.tcp_overlap() {
        signals |= EVASION_SIGNAL_TCP_OVERLAP;
    }
    if view.flags.dpi_truncated() {
        signals |= EVASION_SIGNAL_DPI_TRUNCATED;
    }
    if view.flags.dns_mismatch() {
        signals |= EVASION_SIGNAL_DNS_MISMATCH;
    }
    if view.ndp.is_some_and(|n| n.mac_mismatch) {
        signals |= EVASION_SIGNAL_NDP_MAC_MISMATCH;
    }
    if let Some(http) = view.http {
        if http.anomalies.has_host_conflict() {
            signals |= EVASION_SIGNAL_HTTP_HOST_CONFLICT;
        }
        if http.anomalies.has_cl_te_conflict() {
            signals |= EVASION_SIGNAL_HTTP_CL_TE_CONFLICT;
        }
        if http.anomalies.has_invalid_ctl() {
            signals |= EVASION_SIGNAL_HTTP_INVALID_CTL;
        }
        if http.anomalies.has_path_traversal() {
            signals |= EVASION_SIGNAL_HTTP_PATH_TRAVERSAL;
        }
    }
    if view.dns.is_invalid_proto() {
        signals |= EVASION_SIGNAL_DNS_INVALID_PROTO;
    }
    signals
}

fn classify_app_proto_id(view: &LiveFactView<'_, '_>) -> AppProtoId {
    if let Some(dns) = view.dns.as_valid() {
        if dns.is_response() {
            AppProtoId::DnsResponse
        } else {
            AppProtoId::DnsQuery
        }
    } else if view.quic.is_quic() {
        AppProtoId::Quic
    } else if view.tls_ja4.is_some() {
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
    }
}
