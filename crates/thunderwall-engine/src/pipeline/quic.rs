//! QUIC bidirectional confirmation, CID migration table, and `0-RTT` handling.

use thunderwall_common::{CanonicalFlowKey, DomainHash, Etld1Hash, Ja4Hash, MonotonicSec};
use thunderwall_dpi::parsers::quic::{
    QuicCid, QuicLongHeader, QuicLongKind, QuicVersion, parse_quic_long_header,
};
use thunderwall_dpi::quic_cid::{QuicCidEntry, QuicCidKey};
use thunderwall_dpi::{FlowIdx, Stage2Idx};
use thunderwall_io::parse::ParsedIp;
use thunderwall_policy::{PacketMeta, RuleAction, RuleMode};

use super::eval::record_flow_decision;
use super::fact_view::LiveFactView;
use super::types::{
    EvalResult, FlowDecision, FlowFlags, PacketOutcome, PendingAllow, PendingQuicAllow,
    PipelineReport, server_endpoint_from_meta,
};

pub struct UdpQuicCtx<'a> {
    pub store: &'a mut super::FlowStore,
    pub meta: PacketMeta,
    pub tunnel_depth: u8,
    pub initiator_is_forward: bool,
    pub cur_tunnel_hash: u64,
    pub evicted_slot: Option<FlowIdx>,
}

impl UdpQuicCtx<'_> {
    fn track(
        &mut self,
        key: CanonicalFlowKey,
        now: MonotonicSec,
        report: &mut PipelineReport,
    ) -> super::TrackedFlow {
        let flow = self.store.track(key, now, self.cur_tunnel_hash, report);
        // One evaluation can acquire its own key only. The dispatcher is
        // borrowed by EvalCtx until the evaluation has finished.
        if flow.evicted {
            debug_assert!(self.evicted_slot.is_none());
            self.evicted_slot = Some(flow.idx);
        }
        flow
    }

    pub fn ensure_quic_slot(
        &mut self,
        flow_key: CanonicalFlowKey,
        now_sec: MonotonicSec,
        report: &mut PipelineReport,
    ) -> Result<(FlowIdx, Stage2Idx), FlowIdx> {
        let flow = self.track(flow_key, now_sec, report);
        let flow_idx = flow.idx;
        let existing_s2 = flow.stage2_idx;
        if let Some(s2_idx) = existing_s2 {
            if self
                .store
                .stage2_slots
                .get(s2_idx.as_usize())
                .is_some_and(|slot| slot.state.is_quic())
            {
                return Ok((flow_idx, s2_idx));
            }
            report.reasm_pool_exhausted += 1;
            return Err(flow_idx);
        }

        let Some(new_idx) = self.store.alloc_quic(flow_idx, now_sec) else {
            report.reasm_pool_exhausted += 1;
            return Err(flow_idx);
        };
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
                .store
                .flows
                .get_by_idx_mut(flow_idx)
                .expect("QUIC flow slot must remain live");
            entry.hot.flags = FlowFlags::from_raw(entry.hot.flags)
                .with_allow_pending()
                .raw();
            self.store.pending_allows.set(
                flow_idx,
                &PendingAllow::Quic(PendingQuicAllow {
                    decision: *decision,
                    initiator_is_forward: self.initiator_is_forward,
                    version: *version,
                    server,
                    client_scid: *client_scid,
                    saved,
                }),
            );
        } else if decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Drop
            && self.tunnel_depth == 0
        {
            self.store.pending_allows.clear(flow_idx);
            saved.blocked = true;
            if let Some(server) = server_endpoint_from_meta(&self.meta)
                && let Some(cid) = odcid.try_into_tracked()
            {
                let key = QuicCidKey::new(server, cid);
                let _ = self.store.quic_cids.insert(key, saved);
            }
        }
    }

    pub fn apply_eval(
        &mut self,
        flow_key: CanonicalFlowKey,
        now_sec: MonotonicSec,
        eval: &EvalResult,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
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
                        self.store.release_stage2_slot(idx);
                    }
                    return PacketOutcome::Decided(*decision);
                }
                let is_migrated = matches!(quic_meta, Some(QuicEvalMeta::Migrated));
                let is_enforced_initial =
                    matches!(quic_meta, Some(QuicEvalMeta::ClientInitial { .. }))
                        && decision.mode == RuleMode::Enforce
                        && ((decision.action == RuleAction::Allow && self.tunnel_depth == 0)
                            || decision.action == RuleAction::Drop);
                let flow_idx = if let Some((flow_idx, _)) = *quic_slot {
                    // A reassembly slot alone is no proof of a valid Client
                    // Initial. Ignore a peer Initial seen first.
                    if quic_meta.is_none() && decision.action == RuleAction::Allow {
                        self.store.finish_reassembly(flow_idx);
                        return PacketOutcome::tracked(*decision);
                    }
                    flow_idx
                } else if *explicit_zero_rtt_drop
                    || is_migrated
                    || is_enforced_initial
                    || (decision.mode == RuleMode::Enforce
                        && decision.action == RuleAction::Drop
                        && decision.facts_requested != 0)
                {
                    self.track(flow_key, now_sec, report).idx
                } else {
                    return PacketOutcome::tracked(*decision);
                };
                self.store.finish_reassembly(flow_idx);
                let entry = self
                    .store
                    .flows
                    .get_by_idx_mut(flow_idx)
                    .expect("QUIC flow slot must remain live");
                record_flow_decision(entry, decision);
                self.finish_quic_flow_decision(flow_idx, now_sec, decision, quic_meta.as_ref());
                if is_migrated {
                    PacketOutcome::eligible(*decision)
                } else {
                    PacketOutcome::tracked(*decision)
                }
            }
            EvalResult::Pending {
                quic_buffered,
                held_0rtt,
            } => {
                if *quic_buffered {
                    report.pending_segments += 1;
                }
                if *held_0rtt {
                    PacketOutcome::Hold
                } else {
                    PacketOutcome::Forward
                }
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
