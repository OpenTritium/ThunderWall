//! QUIC bidirectional confirmation, CID migration table, and `0-RTT` handling.

use thunderwall_common::{
    CanonicalFlowKey, DomainHash, Etld1Hash, InlineVec, Ja4Hash, MonotonicSec,
};
use thunderwall_dpi::flow_slab::{FlowSlab, Stage2Slab};
use thunderwall_dpi::parsers::ja4t::Ja4tFacts;
use thunderwall_dpi::parsers::quic::{
    QuicCid, QuicLongHeader, QuicLongKind, QuicVersion, parse_quic_long_header,
};
use thunderwall_dpi::quic_cid::{QuicCidEntry, QuicCidKey, QuicCidTable};
use thunderwall_dpi::reasm::ReasmSlab;
use thunderwall_dpi::{FlowIdx, Stage2Idx};
use thunderwall_io::parse::ParsedIp;
use thunderwall_policy::{PacketMeta, RuleAction, RuleMode};

use super::eval::{record_flow_decision, release_stage2_slot_parts};
use super::fact_view::LiveFactView;
use super::types::{
    EvalResult, FlowDecision, FlowFlags, PendingAllow, PendingQuicAllow, PipelineReport,
    Stage2Owner, Stage2Slot, server_endpoint_from_meta,
};

pub struct UdpQuicCtx<'a> {
    pub flows: &'a mut FlowSlab,
    pub pending_allows: &'a mut [Option<PendingAllow>],
    pub flow_ja4t: &'a mut [Option<Ja4tFacts>],
    pub flow_tunnel_hash: &'a mut [u64],
    pub quic_cids: &'a mut QuicCidTable,
    pub meta: PacketMeta,
    pub tunnel_depth: u8,
    pub initiator_is_forward: bool,
    pub cur_tunnel_hash: u64,
    pub stage2: &'a mut Stage2Slab,
    pub stage2_slots: &'a mut [Stage2Slot],
    pub reasm: &'a mut ReasmSlab,
    pub evicted_slots: InlineVec<Option<FlowIdx>, 2>,
}

impl UdpQuicCtx<'_> {
    pub fn release_stage2_slot(&mut self, stage2_idx: Stage2Idx) {
        release_stage2_slot_parts(stage2_idx, self.stage2, self.stage2_slots, self.reasm);
    }

    pub fn ensure_quic_slot(
        &mut self,
        flow_key: CanonicalFlowKey,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> Result<(FlowIdx, Stage2Idx), FlowIdx> {
        let (flow_idx, evicted) = self.flows.insert_or_evict(flow_key, now_sec);
        if let Some(evicted) = evicted {
            report.flow_evictions += 1;
            if let Some(s2_idx) = evicted.stage2_idx {
                self.release_stage2_slot(s2_idx);
            }
            self.pending_allows[flow_idx.as_usize()] = None;
            self.flow_ja4t[flow_idx.as_usize()] = None;
            self.flow_tunnel_hash[flow_idx.as_usize()] = 0;
            let _ = self.evicted_slots.push(Some(flow_idx));
        }
        let (existing_flags, existing_s2) = {
            let entry = self
                .flows
                .get_by_idx(flow_idx)
                .expect("inserted QUIC flow slot must be live");
            (FlowFlags::from_raw(entry.hot.flags), entry.hot.stage2_idx)
        };
        if existing_flags.is_empty() && self.flow_tunnel_hash[flow_idx.as_usize()] == 0 {
            self.flow_tunnel_hash[flow_idx.as_usize()] = self.cur_tunnel_hash;
        }
        if let Some(s2_idx) = existing_s2 {
            if self
                .stage2_slots
                .get(s2_idx.as_usize())
                .is_some_and(|slot| slot.state.is_quic())
            {
                return Ok((flow_idx, s2_idx));
            }
            report.reasm_pool_exhausted += 1;
            return Err(flow_idx);
        }

        let Some(new_idx) = self.stage2.alloc() else {
            report.reasm_pool_exhausted += 1;
            return Err(flow_idx);
        };
        let slot = &mut self.stage2_slots[new_idx.as_usize()];
        slot.quic_reasm.reset();
        slot.state = Stage2Owner::Quic {
            flow_idx,
            alloc_sec: now_sec,
        };
        let entry = self
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("QUIC flow slot must remain live");
        entry.hot.stage2_idx = Some(new_idx);
        Ok((flow_idx, new_idx))
    }

    fn finish_quic_flow_decision(
        &mut self,
        flow_idx: FlowIdx,
        now_sec: MonotonicSec,
        decision: &FlowDecision,
        quic_meta: Option<&QuicEvalMeta>,
    ) {
        let Some(QuicEvalMeta::ClientInitial {
            version,
            odcid,
            client_scid,
            saved,
        }) = quic_meta
        else {
            return;
        };
        let mut saved = *saved;
        saved.sni_hash = DomainHash::new(decision.sni_hash);
        saved.etld1_hash = Etld1Hash::new(decision.etld1_hash);
        saved.ja4_hash = Ja4Hash::new(decision.ja4_hash);
        saved.last_seen_sec = now_sec;

        if decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Allow
            && self.tunnel_depth == 0
        {
            let Some(server) = server_endpoint_from_meta(&self.meta) else {
                return;
            };
            saved.blocked = false;
            let entry = self
                .flows
                .get_by_idx_mut(flow_idx)
                .expect("QUIC flow slot must remain live");
            entry.hot.flags = FlowFlags::from_raw(entry.hot.flags)
                .with_allow_pending()
                .raw();
            self.pending_allows[flow_idx.as_usize()] = Some(PendingAllow::Quic(PendingQuicAllow {
                decision: *decision,
                initiator_is_forward: self.initiator_is_forward,
                version: *version,
                server,
                client_scid: *client_scid,
                saved,
            }));
        } else if decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Drop
            && self.tunnel_depth == 0
        {
            self.pending_allows[flow_idx.as_usize()] = None;
            saved.blocked = true;
            if let Some(server) = server_endpoint_from_meta(&self.meta)
                && let Some(cid) = odcid.try_into_tracked()
            {
                let key = QuicCidKey::new(server, cid);
                let _ = self.quic_cids.insert(key, saved);
            }
        }
    }

    pub fn apply_eval(
        &mut self,
        flow_key: CanonicalFlowKey,
        now_sec: MonotonicSec,
        eval: &EvalResult,
        report: &mut PipelineReport,
    ) -> bool {
        match eval {
            EvalResult::Decided {
                decision,
                quic_slot,
                quic_meta,
                explicit_zero_rtt_drop,
                stateless_drop,
            } => {
                if *stateless_drop {
                    if let Some((_, Some(idx))) = *quic_slot {
                        self.release_stage2_slot(idx);
                    }
                    return true;
                }
                let is_migrated = matches!(quic_meta, Some(QuicEvalMeta::Migrated));
                let is_enforced_initial =
                    matches!(quic_meta, Some(QuicEvalMeta::ClientInitial { .. }))
                        && decision.mode == RuleMode::Enforce
                        && ((decision.action == RuleAction::Allow && self.tunnel_depth == 0)
                            || decision.action == RuleAction::Drop);
                if let Some((flow_idx, stage2_idx)) = *quic_slot {
                    if let Some(idx) = stage2_idx {
                        self.release_stage2_slot(idx);
                    }
                    let entry = self
                        .flows
                        .get_by_idx_mut(flow_idx)
                        .expect("QUIC flow slot must remain live");
                    record_flow_decision(entry, decision);
                    self.finish_quic_flow_decision(flow_idx, now_sec, decision, quic_meta.as_ref());
                } else if *explicit_zero_rtt_drop
                    || is_migrated
                    || is_enforced_initial
                    || (decision.mode == RuleMode::Enforce
                        && decision.action == RuleAction::Drop
                        && decision.facts_requested != 0)
                {
                    let (flow_idx, evicted) = self.flows.insert_or_evict(flow_key, now_sec);
                    if let Some(evicted) = evicted {
                        report.flow_evictions += 1;
                        if let Some(s2_idx) = evicted.stage2_idx {
                            self.release_stage2_slot(s2_idx);
                        }
                        self.pending_allows[flow_idx.as_usize()] = None;
                        self.flow_ja4t[flow_idx.as_usize()] = None;
                        self.flow_tunnel_hash[flow_idx.as_usize()] = 0;
                        let _ = self.evicted_slots.push(Some(flow_idx));
                    }
                    let (existing_flags, existing_s2) = {
                        let entry = self
                            .flows
                            .get_by_idx(flow_idx)
                            .expect("flow slot must remain live");
                        (FlowFlags::from_raw(entry.hot.flags), entry.hot.stage2_idx)
                    };
                    if existing_flags.is_empty() && self.flow_tunnel_hash[flow_idx.as_usize()] == 0
                    {
                        self.flow_tunnel_hash[flow_idx.as_usize()] = self.cur_tunnel_hash;
                    }
                    if let Some(s2_idx) = existing_s2 {
                        self.release_stage2_slot(s2_idx);
                    }
                    let entry = self
                        .flows
                        .get_by_idx_mut(flow_idx)
                        .expect("flow slot must remain live");
                    record_flow_decision(entry, decision);
                    self.finish_quic_flow_decision(flow_idx, now_sec, decision, quic_meta.as_ref());
                }
                false
            }
            EvalResult::Pending { quic_buffered, .. } => {
                if *quic_buffered {
                    report.pending_segments += 1;
                }
                false
            }
        }
    }
}

#[derive(Clone, Copy)]
#[expect(
    clippy::large_enum_variant,
    reason = "stack-only return value keeps QuicCidEntry inline with zero heap allocation on the hot path"
)]
pub enum QuicEvalMeta {
    ClientInitial {
        version: QuicVersion,
        odcid: QuicCid,
        client_scid: QuicCid,
        saved: QuicCidEntry,
    },
    Migrated,
}

pub fn capture_client_initial_meta(
    hdr: QuicLongHeader,
    view: &LiveFactView<'_, '_>,
) -> QuicEvalMeta {
    let saved = QuicCidEntry {
        version: hdr.version.as_u32(),
        sni: view.tls_sni,
        has_ech: view.flags.tls_has_ech(),
        alpn: view.tls_alpn,
        ja4: view.tls_ja4,
        ..QuicCidEntry::default()
    };
    QuicEvalMeta::ClientInitial {
        version: hdr.version,
        odcid: hdr.dcid,
        client_scid: hdr.scid,
        saved,
    }
}

#[inline]
pub fn peer_confirms_quic_allow(pkt: &ParsedIp<'_>, pending: &PendingQuicAllow) -> bool {
    if !pkt.csum_valid || pkt.is_forward == pending.initiator_is_forward {
        return false;
    }
    let Some(hdr) = parse_quic_long_header(pkt.l4_payload) else {
        return false;
    };
    if !matches!(hdr.kind, QuicLongKind::Initial | QuicLongKind::Handshake) {
        return false;
    }
    if hdr.version != pending.version {
        return false;
    }
    pending.client_scid.is_empty() || hdr.dcid == pending.client_scid
}
