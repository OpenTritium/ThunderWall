//! QUIC bidirectional confirmation, CID migration table, and `0-RTT` handling.

use thunderwall_common::{
    CanonicalFlowKey, DomainHash, Etld1Hash, InlineVec, Ja4Hash, MonotonicSec,
};
use thunderwall_dpi::flow_slab::{FlowSlab, Stage2Slab};
use thunderwall_dpi::parsers::ja4t::Ja4tFacts;
use thunderwall_dpi::parsers::quic::{
    QuicCid, QuicCryptoReasm, QuicLongHeader, QuicLongKind, QuicVersion, parse_quic_long_header,
};
use thunderwall_dpi::quic_cid::{QuicCidEntry, QuicCidKey, QuicCidTable};
use thunderwall_dpi::reasm::{ReasmSlab, ReasmStream};
use thunderwall_dpi::{FlowIdx, Stage2Idx};
use thunderwall_io::parse::ParsedIp;
use thunderwall_policy::{PacketMeta, RuleAction, RuleMode};

use super::eval::{record_flow_decision, release_stage2_slot_parts};
use super::fact_view::LiveFactView;
use super::types::{
    EvalResult, FlowDecision, FlowFlags, PendingAllow, PendingQuicAllow, PipelineReport,
    server_endpoint_from_meta,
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
    pub stage2_owner: &'a mut [FlowIdx],
    pub stage2_alloc_sec: &'a mut [MonotonicSec],
    pub reasm: &'a mut ReasmSlab,
    pub reasm_streams: &'a mut [ReasmStream],
    pub quic_reasms: &'a mut [QuicCryptoReasm],
    pub quic_active: &'a mut [bool],
    pub evicted_slots: InlineVec<FlowIdx, 2>,
}

impl UdpQuicCtx<'_> {
    pub fn release_stage2_slot(&mut self, stage2_idx: Stage2Idx) {
        release_stage2_slot_parts(
            stage2_idx,
            self.stage2,
            self.stage2_owner,
            self.reasm,
            self.reasm_streams,
            self.quic_reasms,
            self.quic_active,
        );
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
            self.release_stage2_slot(evicted.stage2_idx);
            self.pending_allows[flow_idx.as_usize()] = None;
            self.flow_ja4t[flow_idx.as_usize()] = None;
            self.flow_tunnel_hash[flow_idx.as_usize()] = 0;
            let _ = self.evicted_slots.push(flow_idx);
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
        if existing_s2.is_some() {
            if self
                .quic_active
                .get(existing_s2.as_usize())
                .copied()
                .unwrap_or(false)
            {
                return Ok((flow_idx, existing_s2));
            }
            report.reasm_pool_exhausted += 1;
            return Err(flow_idx);
        }

        let Some(new_idx) = self.stage2.alloc() else {
            report.reasm_pool_exhausted += 1;
            return Err(flow_idx);
        };
        self.quic_reasms[new_idx.as_usize()].reset();
        self.quic_active[new_idx.as_usize()] = true;
        self.stage2_owner[new_idx.as_usize()] = flow_idx;
        self.stage2_alloc_sec[new_idx.as_usize()] = now_sec;
        let entry = self
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("QUIC flow slot must remain live");
        entry.hot.stage2_idx = new_idx;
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
                        self.release_stage2_slot(evicted.stage2_idx);
                        self.pending_allows[flow_idx.as_usize()] = None;
                        self.flow_ja4t[flow_idx.as_usize()] = None;
                        self.flow_tunnel_hash[flow_idx.as_usize()] = 0;
                        let _ = self.evicted_slots.push(flow_idx);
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
                    if existing_s2.is_some() {
                        self.release_stage2_slot(existing_s2);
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
        has_ech: view.tls_has_ech,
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
