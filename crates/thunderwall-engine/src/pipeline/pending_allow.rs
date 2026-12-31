//! A sparse index over preallocated per-flow TCP and QUIC confirmations.
//! The bitmap avoids touching large, empty QUIC records during publication.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};

use thunderwall_dpi::FlowIdx;
use thunderwall_policy::RuleAction;

use super::{FlowFlags, FlowOffload, InspectionPipeline};

use super::types::PendingAllow;

pub(super) struct PendingAllows {
    slots: Box<[Option<PendingAllow>]>,
    occupied: Box<[u64]>,
    len: usize,
    next_delivery: u64,
}

impl PendingAllows {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            slots: vec![None; capacity].into_boxed_slice(),
            occupied: vec![0; capacity.div_ceil(64)].into_boxed_slice(),
            len: 0,
            next_delivery: 0,
        }
    }

    pub(super) const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(super) fn get(&self, idx: FlowIdx) -> Option<&PendingAllow> {
        self.slots[idx.as_usize()].as_ref()
    }

    #[inline]
    pub(super) fn set(&mut self, idx: FlowIdx, value: &PendingAllow) {
        let slot = idx.as_usize();
        let bit = 1u64 << (slot % 64);
        let word = &mut self.occupied[slot / 64];
        self.len += usize::from(*word & bit == 0);
        *word |= bit;
        self.slots[slot] = Some(*value);
    }

    #[inline]
    pub(super) fn clear(&mut self, idx: FlowIdx) {
        let slot = idx.as_usize();
        let bit = 1u64 << (slot % 64);
        let word = &mut self.occupied[slot / 64];
        if *word & bit != 0 {
            *word &= !bit;
            self.len -= 1;
            self.slots[slot] = None;
        }
    }

    /// Find the next occupied slot without scanning the payload array.
    pub(super) fn next_from(&self, start: usize) -> Option<FlowIdx> {
        if self.len == 0 {
            return None;
        }
        let mut word = start / 64;
        let mut bits = *self.occupied.get(word)? & (u64::MAX << (start % 64));
        while bits == 0 {
            word += 1;
            bits = *self.occupied.get(word)?;
        }
        FlowIdx::new((word * 64 + bits.trailing_zeros() as usize) as u32)
    }
}

/// One outstanding descriptor of a peer-confirmed ALLOW. Only the originating
/// pipeline can consume this receipt. It cannot be copied or issued twice.
#[derive(Debug)]
#[must_use]
pub struct DeliveryReceipt {
    slot: FlowIdx,
    id: u64,
}

impl PendingAllows {
    fn next_id(&mut self) -> u64 {
        // Reserve disjoint ranges across pipelines. No shared atomic per packet.
        const RANGE: u64 = 4096;
        static NEXT: AtomicU64 = AtomicU64::new(RANGE);
        if self.next_delivery.is_multiple_of(RANGE) {
            self.next_delivery = NEXT.fetch_add(RANGE, Ordering::Relaxed);
        }
        let id = self.next_delivery;
        self.next_delivery = id.wrapping_add(1);
        id
    }
}

impl InspectionPipeline {
    /// After atomically submitting the deciding batch, retain one receipt per
    /// descriptor until it returns on the completion ring. Call immediately
    /// after inspection, before processing another packet of the same flow.
    /// No payload or policy reference crosses the asynchronous boundary.
    pub fn defer_delivery(
        &mut self,
        offload: &FlowOffload,
        count: NonZeroUsize,
    ) -> Option<impl ExactSizeIterator<Item = DeliveryReceipt> + use<>> {
        if offload.decision().action != RuleAction::Allow {
            return None;
        }
        let slot = self.store.flows.index_of(&offload.decision().flow_key)?;
        let flags = FlowFlags::from_raw(self.store.flows.get_by_idx(slot)?.hot.flags);
        if !flags.is_enforce() || !flags.is_allow() || self.store.pending_allows.get(slot).is_some()
        {
            return None;
        }
        let id = self.store.pending_allows.next_id();
        self.store.pending_allows.set(
            slot,
            &PendingAllow::Delivery {
                id,
                outstanding: count.get(),
                offload: *offload,
            },
        );
        Some((0..count.get()).map(move |_| DeliveryReceipt { slot, id }))
    }

    /// Return a single ALLOW once all descriptors complete. Receipts surviving a
    /// reset, eviction, snapshot swap or same-key reuse no longer match.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "consume each non-cloneable receipt exactly once"
    )]
    pub fn complete_delivery(&mut self, receipt: DeliveryReceipt) -> Option<FlowOffload> {
        let pending = self
            .store
            .pending_allows
            .slots
            .get_mut(receipt.slot.as_usize())?;
        let PendingAllow::Delivery {
            id,
            outstanding,
            offload,
        } = pending.as_mut()?
        else {
            return None;
        };
        if *id != receipt.id {
            return None;
        }
        *outstanding -= 1;
        if *outstanding != 0 {
            return None;
        }
        let offload = *offload;
        self.store.pending_allows.clear(receipt.slot);
        Some(offload)
    }
}
