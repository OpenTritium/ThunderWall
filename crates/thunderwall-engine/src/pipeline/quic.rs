//! QUIC bidirectional confirmation, CID migration table, and `0-RTT` handling.

use thunderwall_common::{CanonicalFlowKey, DomainHash, Etld1Hash, Ja4Hash, MonotonicSec};
use thunderwall_dpi::flow_slab::{FlowSlab, Stage2Slab};
use thunderwall_dpi::parsers::ja4t::Ja4tFacts;
use thunderwall_dpi::parsers::quic::{
    QuicCryptoReasm, QuicLongHeader, QuicPacketKind, parse_quic_long_header,
};
use thunderwall_dpi::quic_cid::{QUIC_MAX_CID_LEN, QuicCidEntry, QuicCidKey, QuicCidTable};
use thunderwall_dpi::reasm::{ReasmSlab, ReasmStream};
use thunderwall_dpi::{FlowIdx, Stage2Idx};
use thunderwall_io::parse::ParsedIp;
use thunderwall_policy::{PacketMeta, RuleAction, RuleMode};

use super::eval::{record_flow_decision, release_stage2_slot_parts};
use super::fact_view::LiveFactView;
use super::types::{
    EvalResult, FlowDecision, FlowFlags, PendingAllow, PendingQuicAllow, PipelineReport,
};

pub(super) struct UdpQuicCtx<'a> {
    pub(super) flows: &'a mut FlowSlab,
    pub(super) pending_allows: &'a mut [Option<PendingAllow>],
    pub(super) flow_ja4t: &'a mut [Option<Ja4tFacts>],
    pub(super) flow_tunnel_hash: &'a mut [u64],
    pub(super) quic_cids: &'a mut QuicCidTable,
    pub(super) meta: PacketMeta,
    pub(super) tunnel_depth: u8,
    pub(super) initiator_is_forward: bool,
    pub(super) cur_tunnel_hash: u64,
    pub(super) stage2: &'a mut Stage2Slab,
    pub(super) stage2_owner: &'a mut [FlowIdx],
    pub(super) stage2_alloc_sec: &'a mut [MonotonicSec],
    pub(super) reasm: &'a mut ReasmSlab,
    pub(super) reasm_streams: &'a mut [ReasmStream],
    pub(super) quic_reasms: &'a mut [QuicCryptoReasm],
    pub(super) quic_active: &'a mut [bool],
    pub(super) evicted_slots: [Option<FlowIdx>; 2],
    pub(super) evicted_len: usize,
}

impl UdpQuicCtx<'_> {
    pub(super) fn record_evicted(&mut self, flow_idx: FlowIdx) {
        if self.evicted_len < self.evicted_slots.len() {
            self.evicted_slots[self.evicted_len] = Some(flow_idx);
            self.evicted_len += 1;
        }
    }
    pub(super) fn release_stage2_slot(&mut self, stage2_idx: Stage2Idx) {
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

    pub(super) fn ensure_quic_slot(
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
            self.record_evicted(flow_idx);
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

    pub(super) fn finish_quic_flow_decision(
        &mut self,
        flow_idx: FlowIdx,
        now_sec: MonotonicSec,
        decision: &FlowDecision,
        quic_meta: Option<&QuicEvalMeta>,
    ) {
        let Some(meta) = quic_meta else {
            return;
        };
        if !meta.is_client_initial {
            return;
        }
        let mut saved = meta.saved;
        saved.sni_hash = DomainHash::new(decision.sni_hash);
        saved.etld1_hash = Etld1Hash::new(decision.etld1_hash);
        saved.ja4_hash = Ja4Hash::new(decision.ja4_hash);
        saved.last_seen_sec = now_sec;

        if decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Allow
            && self.tunnel_depth == 0
        {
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
                version: meta.version,
                server_ip: self.meta.dst_ip,
                server_port: self.meta.dst_port,
                ip_version: self.meta.ip_version,
                client_scid: meta.client_scid,
                client_scid_len: meta.client_scid_len,
                saved,
            }));
        } else if decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Drop
            && self.tunnel_depth == 0
        {
            self.pending_allows[flow_idx.as_usize()] = None;
            saved.blocked = true;
            let odcid_len = usize::from(meta.odcid_len);
            if let Some(key) = QuicCidKey::new(
                self.meta.dst_ip,
                self.meta.dst_port,
                self.meta.ip_version,
                &meta.odcid[..odcid_len],
            ) {
                let _ = self.quic_cids.insert(key, saved);
            }
        }
    }

    pub(super) fn apply_eval(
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
                let is_migrated = quic_meta.as_ref().is_some_and(|m| m.is_migrated);
                let is_enforced_initial = quic_meta.as_ref().is_some_and(|m| {
                    m.is_client_initial
                        && decision.mode == RuleMode::Enforce
                        && ((decision.action == RuleAction::Allow && self.tunnel_depth == 0)
                            || decision.action == RuleAction::Drop)
                });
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
                        self.record_evicted(flow_idx);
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

#[derive(Clone, Copy, Default)]
pub(super) struct QuicEvalMeta {
    pub(super) version: u32,
    pub(super) odcid: [u8; QUIC_MAX_CID_LEN],
    pub(super) odcid_len: u8,
    pub(super) client_scid: [u8; QUIC_MAX_CID_LEN],
    pub(super) client_scid_len: u8,
    pub(super) saved: QuicCidEntry,
    pub(super) is_client_initial: bool,
    pub(super) is_migrated: bool,
}

pub(super) fn capture_client_initial_meta(
    hdr: QuicLongHeader<'_>,
    view: &LiveFactView<'_, '_>,
) -> QuicEvalMeta {
    let mut odcid = [0u8; QUIC_MAX_CID_LEN];
    let odcid_len = hdr.dcid.len().min(QUIC_MAX_CID_LEN);
    odcid[..odcid_len].copy_from_slice(&hdr.dcid[..odcid_len]);
    let mut client_scid = [0u8; QUIC_MAX_CID_LEN];
    let client_scid_len = hdr.scid.len().min(QUIC_MAX_CID_LEN);
    client_scid[..client_scid_len].copy_from_slice(&hdr.scid[..client_scid_len]);
    let mut saved = QuicCidEntry {
        version: hdr.version,
        has_sni: view.tls_has_sni,
        has_ech: view.tls_has_ech,
        has_ja4: view.has_ja4,
        ja4: view.tls_ja4_buf,
        ..QuicCidEntry::default()
    };
    let sni_len = view.tls_sni_len.min(saved.sni_buf.len());
    saved.sni_buf[..sni_len].copy_from_slice(&view.tls_sni_buf[..sni_len]);
    #[expect(clippy::cast_possible_truncation)]
    {
        saved.sni_len = sni_len as u8;
    }
    let alpn_len = view.tls_alpn_len.min(saved.alpn_buf.len());
    saved.alpn_buf[..alpn_len].copy_from_slice(&view.tls_alpn_buf[..alpn_len]);
    #[expect(clippy::cast_possible_truncation)]
    {
        saved.alpn_len = alpn_len as u8;
    }
    #[expect(clippy::cast_possible_truncation)]
    let (odcid_len_u8, client_scid_len_u8) = (odcid_len as u8, client_scid_len as u8);
    QuicEvalMeta {
        version: hdr.version,
        odcid,
        odcid_len: odcid_len_u8,
        client_scid,
        client_scid_len: client_scid_len_u8,
        saved,
        is_client_initial: true,
        is_migrated: false,
    }
}

#[inline]
pub(super) fn read_quic_version(payload: &[u8]) -> u32 {
    if let Some(bytes) = payload.get(1..5) {
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        0
    }
}

#[inline]
pub(super) fn peer_confirms_quic_allow(pkt: &ParsedIp<'_>, pending: &PendingQuicAllow) -> bool {
    if !pkt.csum_valid || pkt.is_forward == pending.initiator_is_forward {
        return false;
    }
    let Some(hdr) = parse_quic_long_header(pkt.l4_payload) else {
        return false;
    };
    if !matches!(
        hdr.kind,
        QuicPacketKind::Initial | QuicPacketKind::Handshake
    ) {
        return false;
    }
    if hdr.version != pending.version {
        return false;
    }
    let scid_len = usize::from(pending.client_scid_len);
    scid_len == 0 || hdr.dcid == &pending.client_scid[..scid_len]
}
