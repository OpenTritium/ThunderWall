//! Worker-local storage. Slot reuse, explicit removal and idle expiry must
//! retire the same side tables before a new occupant can observe them.

use std::net::IpAddr;

use thunderwall_common::{CanonicalFlowKey, MonotonicSec};
use thunderwall_dpi::flow_slab::{EvictedFlow, FlowSlab, Stage2Slab};
use thunderwall_dpi::parsers::ja4t::Ja4tFacts;
use thunderwall_dpi::quic_cid::QuicCidTable;
use thunderwall_dpi::reasm::{ReasmSlab, ReasmStream};
use thunderwall_dpi::{FlowIdx, Stage2Idx};

use super::pending_allow::PendingAllows;
use super::types::{FlowFlags, PipelineConfig, PipelineReport, Stage2Owner, Stage2Slot};

pub(super) struct FlowStore {
    pub(super) flows: FlowSlab,
    pub(super) pending_allows: PendingAllows,
    pub(super) flow_ja4t: Box<[Option<Ja4tFacts>]>,
    pub(super) flow_tunnel_hash: Box<[u64]>,
    pub(super) quic_cids: QuicCidTable,
    pub(super) stage2: Stage2Slab,
    pub(super) stage2_slots: Box<[Stage2Slot]>,
    pub(super) reasm: ReasmSlab,
    stage2_reasm_timeout_sec: u32,
    stage2_reap_cursor: usize,
}

/// Snapshot of a slot at acquisition. Plugins own their own per-slot state
/// and are reset by the caller when a live slot was reused.
pub(super) struct TrackedFlow {
    pub idx: FlowIdx,
    pub flags: FlowFlags,
    pub stage2_idx: Option<Stage2Idx>,
    pub evicted: bool,
}

impl FlowStore {
    pub(super) fn new(config: &PipelineConfig) -> Self {
        Self {
            flows: FlowSlab::new(config.flow_capacity),
            pending_allows: PendingAllows::new(config.flow_capacity),
            flow_ja4t: vec![None; config.flow_capacity].into_boxed_slice(),
            flow_tunnel_hash: vec![0; config.flow_capacity].into_boxed_slice(),
            quic_cids: QuicCidTable::new(config.quic_cid_capacity, config.quic_cid_ttl_sec),
            stage2: Stage2Slab::new(config.stage2_capacity),
            stage2_slots: vec![Stage2Slot::new(); config.stage2_capacity].into_boxed_slice(),
            reasm: ReasmSlab::with_limits(
                config.reasm_pages,
                ReasmStream::MAX_BYTES,
                config.max_pages_per_source,
            ),
            stage2_reasm_timeout_sec: config.stage2_reasm_timeout_sec,
            stage2_reap_cursor: 0,
        }
    }

    #[inline]
    pub(super) fn track(
        &mut self,
        key: CanonicalFlowKey,
        now: MonotonicSec,
        tunnel_hash: u64,
        report: &mut PipelineReport,
    ) -> TrackedFlow {
        let (idx, evicted) = self.flows.insert_or_evict(key, now);
        if let Some(old) = evicted {
            report.flow_evictions += 1;
            self.retire(idx, old);
        }
        let entry = self
            .flows
            .get_by_idx(idx)
            .expect("inserted slot must be live");
        let flags = FlowFlags::from_raw(entry.hot.flags);
        if flags.is_empty() && self.flow_tunnel_hash[idx.as_usize()] == 0 {
            self.flow_tunnel_hash[idx.as_usize()] = tunnel_hash;
        }
        TrackedFlow {
            idx,
            flags,
            stage2_idx: entry.hot.stage2_idx,
            evicted: evicted.is_some(),
        }
    }

    pub(super) fn retire(&mut self, idx: FlowIdx, old: EvictedFlow) {
        if let Some(stage2_idx) = old.stage2_idx {
            self.release_stage2_slot(stage2_idx);
        }
        self.pending_allows.clear(idx);
        self.flow_ja4t[idx.as_usize()] = None;
        self.flow_tunnel_hash[idx.as_usize()] = 0;
    }

    fn attach(&mut self, idx: FlowIdx, owner: Stage2Owner) -> Option<Stage2Idx> {
        let entry = self
            .flows
            .get_by_idx_mut(idx)
            .expect("stage 2 requires a live flow");
        debug_assert!(entry.hot.stage2_idx.is_none());
        let s2 = self.stage2.alloc()?;
        self.stage2_slots[s2.as_usize()].state = owner;
        entry.hot.stage2_idx = Some(s2);
        Some(s2)
    }

    pub(super) fn alloc_tcp(
        &mut self,
        flow_idx: FlowIdx,
        alloc_sec: MonotonicSec,
        source: IpAddr,
    ) -> Option<Stage2Idx> {
        let idx = self.attach(
            flow_idx,
            Stage2Owner::Tcp {
                flow_idx,
                alloc_sec,
            },
        )?;
        self.stage2_slots[idx.as_usize()].reasm_stream = ReasmStream::for_source(source);
        Some(idx)
    }

    pub(super) fn alloc_quic(
        &mut self,
        flow_idx: FlowIdx,
        alloc_sec: MonotonicSec,
    ) -> Option<Stage2Idx> {
        let idx = self.attach(
            flow_idx,
            Stage2Owner::Quic {
                flow_idx,
                alloc_sec,
            },
        )?;
        self.stage2_slots[idx.as_usize()].quic_reasm.reset();
        Some(idx)
    }

    pub(super) fn finish_reassembly(&mut self, owner: FlowIdx) {
        if let Some(idx) = self
            .flows
            .get_by_idx(owner)
            .and_then(|entry| entry.hot.stage2_idx)
        {
            self.release_stage2_slot(idx);
        }
    }

    /// Detach both directions of the association, including stateless
    /// decisions. During eviction the owner may have already left the slab.
    pub(super) fn release_stage2_slot(&mut self, idx: Stage2Idx) {
        let slot = &mut self.stage2_slots[idx.as_usize()];
        let owner = match std::mem::take(&mut slot.state) {
            Stage2Owner::Free => return,
            Stage2Owner::Tcp { flow_idx, .. } => {
                self.reasm.release(&mut slot.reasm_stream);
                flow_idx
            }
            Stage2Owner::Quic { flow_idx, .. } => {
                slot.quic_reasm.reset();
                flow_idx
            }
        };
        if let Some(entry) = self.flows.get_by_idx_mut(owner)
            && entry.hot.stage2_idx == Some(idx)
        {
            entry.hot.stage2_idx = None;
        }
        let released = self.stage2.release(idx);
        debug_assert!(released);
    }

    pub(super) fn reap_stale_stage2(&mut self, now: MonotonicSec, max_steps: usize) -> usize {
        let cap = self.stage2_slots.len();
        let timeout = self.stage2_reasm_timeout_sec;
        if timeout == 0 {
            return 0;
        }
        let mut reaped = 0;
        for _ in 0..max_steps.min(cap) {
            let slot = self.stage2_reap_cursor;
            self.stage2_reap_cursor = if slot + 1 == cap { 0 } else { slot + 1 };
            let (owner, alloc_sec) = match self.stage2_slots[slot].state {
                Stage2Owner::Free => continue,
                Stage2Owner::Tcp {
                    flow_idx,
                    alloc_sec,
                }
                | Stage2Owner::Quic {
                    flow_idx,
                    alloc_sec,
                } => (flow_idx, alloc_sec),
            };
            if now.elapsed_since(alloc_sec) <= timeout {
                continue;
            }
            let idx = Stage2Idx::new(slot as u32).expect("allocated stage 2 slot");
            if let Some(entry) = self.flows.get_by_idx_mut(owner)
                && entry.hot.stage2_idx == Some(idx)
                && !FlowFlags::from_raw(entry.hot.flags).is_decided()
            {
                entry.hot.flags = FlowFlags::fail_closed_drop().raw();
                self.pending_allows.clear(owner);
            }
            self.release_stage2_slot(idx);
            reaped += 1;
        }
        reaped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retiring_a_former_owner_cannot_release_a_reused_slot() {
        let mut store = FlowStore::new(&PipelineConfig {
            flow_capacity: 2,
            stage2_capacity: 1,
            ..PipelineConfig::default()
        });
        let key = |proto| {
            CanonicalFlowKey::from_ipv4(
                [10, 0, 0, 1].into(),
                [1, 1, 1, 1].into(),
                50000,
                443,
                proto,
                0,
            )
            .0
        };
        let mut report = PipelineReport::default();
        let now = MonotonicSec::new(1);
        let udp = store.track(key(17), now, 3, &mut report);
        let idx = store.alloc_quic(udp.idx, now).unwrap();
        // Stateless completion can free the slot without recording a decision.
        store.release_stage2_slot(idx);
        assert!(store.flows.get(&key(17)).unwrap().hot.stage2_idx.is_none());
        let tcp = store.track(key(6), now, 4, &mut report);
        assert_eq!(
            store.alloc_tcp(tcp.idx, now, "10.0.0.1".parse().unwrap()),
            Some(idx)
        );
        let (slot, old) = store.flows.remove(&key(17)).unwrap();
        store.retire(slot, old);
        assert_eq!(store.stage2.free_count(), 0);
        assert_eq!(store.flows.get(&key(6)).unwrap().hot.stage2_idx, Some(idx));
        store.finish_reassembly(tcp.idx);
        assert_eq!(store.stage2.free_count(), 1);
        assert!(store.flows.get(&key(6)).unwrap().hot.stage2_idx.is_none());
    }
}
