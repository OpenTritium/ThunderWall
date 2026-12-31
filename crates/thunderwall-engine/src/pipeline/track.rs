//! Per-protocol packet tracking, reassembly, DNS caching, and allow-confirmation lifecycle.

use thunderwall_common::{DomainHash, Etld1Hash, FACT_DNS, FACT_HTTP, FACT_JA4T, MonotonicSec};
use thunderwall_dpi::hash::fnv1a_64_ascii_lower;
use thunderwall_dpi::parsers::dns::{DnsFacts, parse_dns};
use thunderwall_dpi::parsers::ja4t::parse_ja4t;
use thunderwall_dpi::parsers::quic::{is_quic_short_header, parse_quic_long_header};
use thunderwall_dpi::quic_cid::QuicCidKey;
use thunderwall_dpi::reasm::{ReasmError, ReasmStream};
use thunderwall_dpi::{DnsEntry, FlowIdx, Stage2Idx};
use thunderwall_io::parse::{ParsedIp, TCP_ACK, TCP_RST, TCP_SYN};
use thunderwall_policy::{PacketMeta, RuleAction, RuleMode};

use super::InspectionPipeline;
use super::eval::{
    EvalCtx, EvalInput, evaluate_packet, expected_ack_for, peer_confirms_allow,
    record_flow_decision,
};
use super::pending_dns::PendingDnsKey;
use super::quic::{UdpQuicCtx, peer_confirms_quic_allow};
use super::types::{
    EvalResult, FlowDecision, FlowFlags, FlowOffload, NO_MATCHED_RULE, PendingAllow,
    PendingTcpAllow, PipelineReport, TrackOutcome,
};

enum Stage2Slot {
    Ready(Stage2Idx),
    Exhausted(FlowDecision),
}

impl InspectionPipeline {
    pub(super) fn track_other(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> TrackOutcome {
        let mut ctx = eval_ctx!(self, now_sec);
        let decision = match evaluate_packet(
            &mut ctx,
            pkt,
            meta,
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
    }

    pub(super) fn track_udp(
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
            let flags = FlowFlags::from_raw(
                self.flows
                    .get_by_idx(flow_idx)
                    .expect("indexed flow slot must remain live")
                    .hot
                    .flags,
            );
            if flags.is_allow_pending() {
                return TrackOutcome {
                    confirmed_allow: self.try_confirm_pending_quic_allow(flow_idx, pkt, now_sec),
                    ..TrackOutcome::none()
                };
            }
            if flags.is_decided() {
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
            entry.hot.flags = FlowFlags::keepalive_http(pkt.is_forward).raw();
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
            entry.hot.flags = FlowFlags::EMPTY.raw();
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
            entry.hot.flags = FlowFlags::from_raw(entry.hot.flags)
                .with_allow_pending()
                .raw();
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
        entry.hot.flags = FlowFlags::from_raw(entry.hot.flags)
            .without_allow_pending()
            .raw();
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
        entry.hot.flags = FlowFlags::from_raw(entry.hot.flags)
            .without_allow_pending()
            .raw();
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
    pub(super) fn track_tcp(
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
                .is_some_and(|e| FlowFlags::from_raw(e.hot.flags).is_allow_pending());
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
                let existing_flags = FlowFlags::from_raw(
                    self.flows
                        .get_by_idx(flow_idx)
                        .expect("inserted flow slot must be live")
                        .hot
                        .flags,
                );
                if existing_flags.is_empty() && self.flow_tunnel_hash[flow_idx.as_usize()] == 0 {
                    self.flow_tunnel_hash[flow_idx.as_usize()] = cur_tunnel_hash;
                }
                if existing_flags.is_allow_pending() {
                    return TrackOutcome {
                        confirmed_allow: self.try_confirm_pending_allow(flow_idx, pkt),
                        ..TrackOutcome::none()
                    };
                }
                if existing_flags.is_decided() {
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
            (
                FlowFlags::from_raw(existing.hot.flags),
                existing.hot.stage2_idx,
            )
        };
        if existing_flags.is_empty() && self.flow_tunnel_hash[flow_idx.as_usize()] == 0 {
            self.flow_tunnel_hash[flow_idx.as_usize()] = cur_tunnel_hash;
        }
        if existing_flags.is_allow_pending() {
            return TrackOutcome {
                confirmed_allow: self.try_confirm_pending_allow(flow_idx, pkt),
                ..TrackOutcome::none()
            };
        }
        if existing_flags.is_decided() {
            return TrackOutcome::none();
        }
        if let Some(init_fwd) = existing_flags.keepalive_http_init_forward()
            && pkt.is_forward != init_fwd
        {
            // Skip reverse-direction server responses on HTTP keep-alive flows so they do
            // not corrupt the client reassembly stream or trigger a non-HTTP ALLOW offload.
            return TrackOutcome::none();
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
