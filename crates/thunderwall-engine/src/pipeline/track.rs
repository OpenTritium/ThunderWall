//! Per-protocol packet tracking, reassembly, DNS caching, and allow-confirmation lifecycle.

use thunderwall_common::PacketMeta;
use thunderwall_common::{DomainHash, Etld1Hash, FactMask, MonotonicSec};
use thunderwall_dpi::parsers::dns::{DnsFacts, parse_dns};
use thunderwall_dpi::parsers::ja4t::parse_ja4t;
use thunderwall_dpi::parsers::quic::{is_quic_short_header, parse_quic_long_header};
use thunderwall_dpi::quic_cid::QuicCidKey;
use thunderwall_dpi::reasm::ReasmError;
use thunderwall_dpi::{DnsEntry, FlowIdx, Stage2Idx};
use thunderwall_io::parse::{L4Header, ParsedIp};
use thunderwall_policy::{RuleAction, RuleMode};

use super::InspectionPipeline;
use super::eval::{
    EvalCtx, EvalInput, evaluate_packet, expected_ack_for, peer_confirms_allow,
    record_flow_decision,
};
use super::fact_view::DnsView;
use super::pending_dns::PendingDnsKey;
use super::quic::{UdpQuicCtx, peer_confirms_quic_allow};
use super::types::{
    DecisionFlags, EvalResult, FlowDecision, FlowFlags, FlowOffload, PacketOutcome, PendingAllow,
    PendingTcpAllow, PipelineReport, server_endpoint_from_meta,
};

enum Stage2Acquire {
    Ready(Stage2Idx),
    Exhausted(FlowDecision),
}

pub fn track_other(
    pipeline: &mut InspectionPipeline,
    pkt: &ParsedIp<'_>,
    meta: &PacketMeta,
    now_sec: MonotonicSec,
    report: &mut PipelineReport,
) -> PacketOutcome {
    let mut ctx = eval_ctx!(pipeline, now_sec);
    let decision = match evaluate_packet(
        &mut ctx,
        pkt,
        meta,
        EvalInput::OtherL3 {
            payload: pkt.l4_payload,
        },
        report,
    ) {
        EvalResult::Decided { decision, .. } => Some(decision),
        EvalResult::Pending { .. } => None,
    };
    decision.map_or(PacketOutcome::Forward, PacketOutcome::Decided)
}

pub fn track_udp(
    pipeline: &mut InspectionPipeline,
    pkt: &ParsedIp<'_>,
    meta: &PacketMeta,
    cur_tunnel_hash: u64,
    now_sec: MonotonicSec,
    report: &mut PipelineReport,
) -> PacketOutcome {
    if pkt.dst_port() == 53 || pkt.src_port() == 53 {
        let decision = pipeline.process_udp_dns(pkt, meta, now_sec, report);
        return decision.map_or(PacketOutcome::Forward, PacketOutcome::Decided);
    }

    let short_hdr = is_quic_short_header(pkt.l4_payload);
    let migrated_entry = if short_hdr && pkt.tunnel.is_none() {
        pipeline.store.quic_cids.lookup_short_header(
            server_endpoint_from_meta(meta),
            pkt.l4_payload,
            now_sec,
        )
    } else {
        None
    };

    let mut quic_ctx = UdpQuicCtx {
        store: &mut pipeline.store,
        meta: *meta,
        tunnel_depth: pkt.tunnel.map_or(0, |t| t.depth),
        initiator_is_forward: pkt.is_forward,
        cur_tunnel_hash,
        evicted_slot: None,
    };
    let mut ctx = eval_ctx!(pipeline, now_sec);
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
    let outcome = quic_ctx.apply_eval(pkt.flow_key, now_sec, &eval, report);
    if let Some(idx) = quic_ctx.evicted_slot {
        pipeline.reset_plugin(idx);
    }
    outcome
}

#[expect(clippy::too_many_lines)]
pub fn track_tcp(
    pipeline: &mut InspectionPipeline,
    pkt: &ParsedIp<'_>,
    meta: &PacketMeta,
    cur_tunnel_hash: u64,
    now_sec: MonotonicSec,
    report: &mut PipelineReport,
) -> PacketOutcome {
    let L4Header::Tcp {
        flags: tcp_flags,
        window: tcp_window,
        options: tcp_options,
        seq: tcp_seq,
        ..
    } = pkt.l4
    else {
        return PacketOutcome::Forward;
    };
    let is_pure_syn = tcp_flags.is_syn() && !tcp_flags.is_ack() && !tcp_flags.is_rst();
    let wants_ja4t = pipeline
        .snapshot
        .policy
        .all_needed_facts()
        .intersects(FactMask::JA4T);

    // Existing decisions (including peer confirmations) were handled by
    // reuse_decision. Never allocate for an empty segment unless JA4T needs a SYN.
    let empty = pkt.l4_payload.is_empty();
    if empty && !(is_pure_syn && wants_ja4t) {
        if is_pure_syn && pipeline.snapshot.policy.default_action() == RuleAction::Drop {
            return pipeline.eval_syn_default_deny(pkt, meta, now_sec, report);
        }
        return PacketOutcome::Forward;
    }

    let flow = pipeline.track_flow(pkt.flow_key, now_sec, cur_tunnel_hash, report);
    let flow_idx = flow.idx;
    let existing_flags = flow.flags;
    let existing_stage2_idx = flow.stage2_idx;
    debug_assert!(!existing_flags.is_decided());
    if let Some(init_fwd) = existing_flags.keepalive_http_init_forward()
        && pkt.is_forward != init_fwd
    {
        // Skip reverse-direction server responses on HTTP keep-alive flows so they do
        // not corrupt the client reassembly stream or trigger a non-HTTP ALLOW offload.
        return PacketOutcome::Forward;
    }
    if is_pure_syn && wants_ja4t && pipeline.store.flow_ja4t[flow_idx.as_usize()].is_none() {
        let ja4t = parse_ja4t(tcp_flags, tcp_window, tcp_options);
        pipeline.store.flow_ja4t[flow_idx.as_usize()] = ja4t;
        if let Some(entry) = pipeline.store.flows.get_by_idx_mut(flow_idx) {
            entry.meta.ja4t_hash = ja4t.map_or(0, |j| j.hash);
        }
    }

    if empty {
        let mut ctx = eval_ctx!(pipeline, now_sec);
        let outcome = evaluate_packet(
            &mut ctx,
            pkt,
            meta,
            EvalInput::TcpNoPayload {
                flow_slot: Some(flow_idx.as_usize()),
                ja4t: pipeline.store.flow_ja4t[flow_idx.as_usize()],
            },
            report,
        );
        if let EvalResult::Decided { decision, .. } = outcome {
            pipeline.apply_tcp_decision(flow_idx, pkt, &decision);
            return PacketOutcome::tracked(decision);
        }
        return PacketOutcome::Forward;
    }

    let stage2_idx = match pipeline.ensure_tcp_stage2_slot(
        flow_idx,
        existing_stage2_idx,
        pkt,
        meta,
        now_sec,
        report,
    ) {
        Stage2Acquire::Ready(idx) => idx,
        Stage2Acquire::Exhausted(decision) => {
            return PacketOutcome::tracked(decision);
        }
    };

    let mut overlap = false;
    let mut truncated = false;
    let mut pool_failed = false;
    let copied = {
        let stream = &mut pipeline.store.stage2_slots[stage2_idx.as_usize()].reasm_stream;
        match pipeline.store.reasm.push(stream, tcp_seq, pkt.l4_payload) {
            Ok(_) => {}
            Err(ReasmError::OverlapDetected) => overlap = true,
            Err(ReasmError::Truncated) => truncated = true,
            Err(ReasmError::PoolExhausted | ReasmError::SourceQuotaExceeded) => {
                report.reasm_pool_exhausted += 1;
                truncated = true;
                pool_failed = true;
            }
        }
        pipeline
            .store
            .reasm
            .copy_contiguous(stream, &mut pipeline.scratch)
    };

    let eval_payload = if pool_failed && copied == 0 {
        pkt.l4_payload
    } else {
        &pipeline.scratch[..copied]
    };

    let mut ctx = eval_ctx!(pipeline, now_sec);
    let outcome = evaluate_packet(
        &mut ctx,
        pkt,
        meta,
        EvalInput::TcpStream {
            payload: eval_payload,
            flow_slot: Some(flow_idx.as_usize()),
            overlap,
            truncated,
            ja4t: pipeline.store.flow_ja4t[flow_idx.as_usize()],
        },
        report,
    );

    if let EvalResult::Decided { decision, .. } = outcome {
        pipeline.apply_tcp_decision(flow_idx, pkt, &decision);
        PacketOutcome::tracked(decision)
    } else {
        report.pending_segments += 1;
        PacketOutcome::Forward
    }
}

impl InspectionPipeline {
    fn process_udp_dns(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> Option<FlowDecision> {
        let dns_view = DnsView::from_parsed(parse_dns(pkt.l4_payload));
        if let Some(dns) = dns_view.as_valid() {
            if dns.is_response() {
                self.record_dns_response(meta, dns, now_sec, report);
            } else {
                let key = PendingDnsKey {
                    client_ip: meta.ips.src(),
                    src_port: meta.src_port,
                    txid: dns.txid,
                };
                let qname_hash = DomainHash::from_domain(dns.qname());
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
                dns: &dns_view,
            },
            report,
        ) {
            EvalResult::Decided { decision, .. } => Some(decision),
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
        if !self.trusted_dns_servers.is_empty()
            && !self.trusted_dns_servers.contains(&meta.ips.src())
        {
            return;
        }
        let key = PendingDnsKey {
            client_ip: meta.ips.dst(),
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
        for ans in dns.answers.as_slice() {
            let ttl = ans.ttl.max(1);
            let entry = DnsEntry {
                client_ip: meta.ips.dst(),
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

    fn apply_tcp_decision(
        &mut self,
        flow_idx: FlowIdx,
        pkt: &ParsedIp<'_>,
        decision: &FlowDecision,
    ) {
        self.store.finish_reassembly(flow_idx);
        let entry = self
            .store
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("flow slot must remain live");
        let allow = decision.mode == RuleMode::Enforce && decision.action == RuleAction::Allow;
        let keepalive_http = decision.facts_requested.intersects(FactMask::HTTP);
        let keepalive_dns = (pkt.dst_port() == 53 || pkt.src_port() == 53)
            && self
                .snapshot
                .policy
                .all_needed_facts()
                .intersects(FactMask::DNS);
        if allow && (keepalive_http || keepalive_dns) {
            // Inspect subsequent requests in L1. HTTP/1.x inspects only the
            // initiator, TCP DNS also needs responses. Pipelined HTTP requests
            // within a segment and body framing remain outside the head parser.
            self.store.pending_allows.clear(flow_idx);
            entry.hot.flags = if keepalive_http {
                FlowFlags::keepalive_http(pkt.is_forward)
            } else {
                FlowFlags::EMPTY
            }
            .raw();
            entry.hot.matched_rule_index = decision.matched_rule_index;
            return;
        }

        record_flow_decision(entry, decision);
        if allow && pkt.tunnel.is_none() {
            // Iron rule #1: defer TCP ALLOW offload until a valid opposite-direction segment
            // acknowledges this deciding packet (or sends reverse payload) without RST.
            entry.hot.flags = FlowFlags::from_raw(entry.hot.flags)
                .with_allow_pending()
                .raw();
            self.store.pending_allows.set(
                flow_idx,
                &PendingAllow::Tcp(PendingTcpAllow {
                    decision: *decision,
                    expected_ack: expected_ack_for(pkt),
                    initiator_is_forward: pkt.is_forward,
                }),
            );
        } else {
            self.store.pending_allows.clear(flow_idx);
        }
    }

    /// Reuse a resolved flow by slot. The matching tunnel and direction
    /// were checked before dispatch. Only a pending grant can emit a new hint.
    pub(super) fn reuse_decision(
        &mut self,
        idx: FlowIdx,
        flags: FlowFlags,
        pkt: &ParsedIp<'_>,
        now: MonotonicSec,
    ) -> PacketOutcome {
        self.store.flows.touch(idx, now);
        if flags.is_enforce() && flags.is_drop() {
            return PacketOutcome::Drop;
        }
        if !flags.is_allow_pending() {
            return PacketOutcome::Forward;
        }
        let Some(pending) = self.store.pending_allows.get(idx) else {
            return PacketOutcome::Forward;
        };
        debug_assert_eq!(pending.decision().flow_key, pkt.flow_key);
        if pending.decision().flow_key != pkt.flow_key {
            return PacketOutcome::Forward;
        }
        match pending {
            PendingAllow::Tcp(tcp) if peer_confirms_allow(pkt, tcp) => {}
            PendingAllow::Quic(quic) if peer_confirms_quic_allow(pkt, quic) => {
                if let Some(hdr) = parse_quic_long_header(pkt.l4_payload)
                    && let Some(cid) = hdr.scid.try_into_tracked()
                {
                    let key = QuicCidKey::new(quic.server, cid);
                    let mut saved = quic.saved;
                    saved.blocked = false;
                    saved.last_seen_sec = now;
                    let _ = self.store.quic_cids.insert(key, saved);
                }
            }
            _ => return PacketOutcome::Forward,
        }
        let decision = *pending.decision();
        self.store.pending_allows.clear(idx);
        let entry = self
            .store
            .flows
            .get_by_idx_mut(idx)
            .expect("pending flow must remain live");
        entry.hot.flags = flags.without_allow_pending().raw();
        PacketOutcome::Offload(FlowOffload::confirmed(decision))
    }

    fn ensure_tcp_stage2_slot(
        &mut self,
        flow_idx: FlowIdx,
        existing_stage2_idx: Option<Stage2Idx>,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> Stage2Acquire {
        if let Some(s2_idx) = existing_stage2_idx {
            return Stage2Acquire::Ready(s2_idx);
        }
        let source = meta.ips.src();
        let Some(new_idx) = self.store.alloc_tcp(flow_idx, now_sec, source) else {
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
                    ja4t: self.store.flow_ja4t[flow_idx.as_usize()],
                },
                report,
            ) else {
                panic!("truncated evaluation must always emit a decision");
            };
            self.apply_tcp_decision(flow_idx, pkt, &decision);
            return Stage2Acquire::Exhausted(decision);
        };
        Stage2Acquire::Ready(new_idx)
    }

    fn eval_syn_default_deny(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        let mut candidates = self.snapshot.policy.index().candidates(meta);
        let mut can_pass = false;
        while let Some(idx) = candidates.pop_next() {
            let rule = &self.snapshot.policy.rules()[idx];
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
                matched_rule_index: None,
                facts_requested: thunderwall_common::FactMask::EMPTY,
                flags: DecisionFlags::EMPTY,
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
                evasion_signals: thunderwall_common::EvasionSignals::EMPTY,
            };
            return PacketOutcome::Decided(decision);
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
            return PacketOutcome::Decided(decision);
        }
        PacketOutcome::Forward
    }
}
