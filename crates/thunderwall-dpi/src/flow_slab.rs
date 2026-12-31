//! Fixed-capacity L1 flow and auxiliary metadata slabs with zero post-init heap allocation.
//!
//! Includes:
//! - [`FlowSlab`]: open-addressing hash index (seeded `foldhash::fast::RandomState` +
//!   backward-shift deletion, zero tombstones) paired with an intrusive doubly-linked LRU list
//!   in [`crate::flow::FlowEntryMeta`]
//! - [`Stage2Slab`]: O(1) zero-payload index free-list pool for lazily allocated Stage 2 slots

use core::fmt;
use core::hash::BuildHasher;

use foldhash::fast::RandomState;
use thunderwall_common::{CanonicalFlowKey, MonotonicSec};

use crate::flow::FlowEntry;
use crate::types::{FlowIdx, Stage2Idx};

const MAX_CAPACITY: usize = (u32::MAX - 1) as usize;

/// Metadata returned when [`FlowSlab::insert_or_evict`] evicts the least-recently-used flow
/// or a caller retires a slot via [`FlowSlab::remove`] or [`FlowSlab::pop_expired_tail`].
///
/// Callers MUST release any `Some(stage2_idx)` back to [`Stage2Slab`] and enforce fail-closed
/// eviction handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvictedFlow {
    pub key: CanonicalFlowKey,
    pub stage2_idx: Option<Stage2Idx>,
}

/// Fixed-capacity slab managing 128-byte [`FlowEntry`] records with O(1) LRU eviction.
///
/// All backing storage is allocated once inside [`FlowSlab::new`]; subsequent lookups,
/// touches, insertions, evictions, and removals perform zero heap allocation.
pub struct FlowSlab {
    entries: Box<[FlowEntry]>,
    in_use: Box<[bool]>,
    index_slots: Box<[Option<FlowIdx>]>,
    index_mask: usize,
    free_list: Box<[FlowIdx]>,
    free_top: usize,
    len: usize,
    lru_head: Option<FlowIdx>,
    lru_tail: Option<FlowIdx>,
    hasher: RandomState,
}

impl fmt::Debug for FlowSlab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowSlab")
            .field("capacity", &self.entries.len())
            .field("len", &self.len)
            .field("free_slots", &self.free_top)
            .field("lru_head", &self.lru_head)
            .field("lru_tail", &self.lru_tail)
            .finish_non_exhaustive()
    }
}

impl FlowSlab {
    /// Creates a fixed-capacity flow slab with `capacity` pre-allocated 128-byte entries.
    ///
    /// # Panics
    /// Panics if `capacity == 0`, `capacity >= u32::MAX as usize`, or the power-of-two
    /// open-addressing index table size overflows `usize`.
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "FlowSlab capacity must be at least 1");
        assert!(
            capacity <= MAX_CAPACITY,
            "FlowSlab capacity exceeds u32 index space"
        );

        // Keep load factor <= 0.5 so linear probing always encounters an empty slot.
        let index_len = capacity
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .expect("FlowSlab index table size overflow");

        let entries = vec![FlowEntry::default(); capacity].into_boxed_slice();
        let in_use = vec![false; capacity].into_boxed_slice();
        let index_slots = vec![None; index_len].into_boxed_slice();
        let free_list: Box<[FlowIdx]> = (0..capacity)
            .rev()
            .map(|idx| FlowIdx::new(idx as u32).expect("capacity bounded by MAX_CAPACITY"))
            .collect();

        Self {
            entries,
            in_use,
            index_slots,
            index_mask: index_len - 1,
            free_list,
            free_top: capacity,
            len: 0,
            lru_head: None,
            lru_tail: None,
            hasher: RandomState::default(),
        }
    }

    /// Returns the fixed maximum number of concurrent flows held by this slab.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.entries.len()
    }

    /// Returns the number of live flows currently stored in this slab.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no flows are currently stored in this slab.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Looks up a live flow entry by its canonical bidirectional key.
    #[inline]
    pub fn get(&self, key: &CanonicalFlowKey) -> Option<&FlowEntry> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos]?;
        Some(&self.entries[idx.as_usize()])
    }

    /// Looks up a live flow entry mutably by its canonical bidirectional key.
    ///
    /// Callers MUST NOT modify `hot.key`, `meta.lru_prev`, or `meta.lru_next`.
    #[inline]
    pub fn get_mut(&mut self, key: &CanonicalFlowKey) -> Option<&mut FlowEntry> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos]?;
        Some(&mut self.entries[idx.as_usize()])
    }

    /// Returns a reference to a live entry by slot index, or `None` if free or out of range.
    #[inline]
    pub fn get_by_idx(&self, idx: FlowIdx) -> Option<&FlowEntry> {
        if !self.is_slot_live(idx) {
            return None;
        }
        Some(&self.entries[idx.as_usize()])
    }

    /// Returns a mutable reference to a live entry by slot index, or `None` if free or out of range.
    ///
    /// Callers MUST NOT modify `hot.key`, `meta.lru_prev`, or `meta.lru_next`.
    #[inline]
    pub fn get_by_idx_mut(&mut self, idx: FlowIdx) -> Option<&mut FlowEntry> {
        if !self.is_slot_live(idx) {
            return None;
        }
        Some(&mut self.entries[idx.as_usize()])
    }

    /// Updates `last_seen_tick` and moves a live slot to the MRU head of the intrusive LRU list.
    ///
    /// Out-of-range or free slot indices are ignored without mutating slab state.
    pub fn touch(&mut self, idx: FlowIdx, now_tick: MonotonicSec) {
        if !self.is_slot_live(idx) {
            return;
        }
        self.entries[idx.as_usize()].hot.last_seen_tick = now_tick;
        if self.lru_head != Some(idx) {
            self.lru_unlink(idx);
            self.lru_push_front(idx);
        }
    }

    /// Looks up `key`, promoting it to MRU if present, or inserts a new entry.
    ///
    /// When the slab is full, the least-recently-used entry is evicted and returned in
    /// [`EvictedFlow`] so the caller can release its `stage2_idx` slot.
    ///
    /// # Panics
    /// Panics if the internal index invariant was violated (for example, if a caller mutated
    /// `hot.key` through [`FlowSlab::get_mut`] or [`FlowSlab::get_by_idx_mut`]).
    pub fn insert_or_evict(
        &mut self,
        key: CanonicalFlowKey,
        now_tick: MonotonicSec,
    ) -> (FlowIdx, Option<EvictedFlow>) {
        if let Some(pos) = self.find_index_pos(&key) {
            let idx = self.index_slots[pos].expect("matched FlowSlab index slot must be occupied");
            self.touch(idx, now_tick);
            return (idx, None);
        }

        let (idx, evicted) = if self.free_top > 0 {
            self.free_top -= 1;
            (self.free_list[self.free_top], None)
        } else {
            let victim_idx = self
                .lru_tail
                .expect("full FlowSlab must have a non-empty LRU tail");
            let victim_pos = self
                .find_index_pos(&self.entries[victim_idx.as_usize()].hot.key)
                .expect("evicted LRU slot missing from FlowSlab index");
            let evicted = self.unlink(victim_idx, victim_pos);
            (victim_idx, Some(evicted))
        };

        let mut entry = FlowEntry::default();
        entry.hot.key = key;
        entry.hot.last_seen_tick = now_tick;
        self.entries[idx.as_usize()] = entry;
        self.in_use[idx.as_usize()] = true;
        self.len += 1;
        self.insert_into_index(idx, &key);
        self.lru_push_front(idx);

        (idx, evicted)
    }

    /// Returns the slab slot index currently holding `key`, if live.
    #[inline]
    pub fn index_of(&self, key: &CanonicalFlowKey) -> Option<FlowIdx> {
        let pos = self.find_index_pos(key)?;
        self.index_slots[pos]
    }

    /// Unlinks a live slot. The caller either reuses it immediately or
    /// returns it to the free list. The old entry is never exposed again.
    fn unlink(&mut self, idx: FlowIdx, pos: usize) -> EvictedFlow {
        debug_assert_eq!(self.index_slots[pos], Some(idx));
        let hot = &self.entries[idx.as_usize()].hot;
        let evicted = EvictedFlow {
            key: hot.key,
            stage2_idx: hot.stage2_idx,
        };
        self.remove_from_index(pos);
        self.lru_unlink(idx);
        self.in_use[idx.as_usize()] = false;
        self.len -= 1;
        evicted
    }

    /// Returns both the vacated slot and its cleanup metadata in one lookup.
    pub fn remove(&mut self, key: &CanonicalFlowKey) -> Option<(FlowIdx, EvictedFlow)> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos]?;
        let evicted = self.unlink(idx, pos);
        self.entries[idx.as_usize()] = FlowEntry::default();
        self.free_list[self.free_top] = idx;
        self.free_top += 1;
        Some((idx, evicted))
    }

    /// Pops and frees the LRU tail entry when `now_sec.elapsed_since(last_seen_tick) > idle_ttl_sec`.
    ///
    /// Returns `None` in `O(1)` when the slab is empty, the tail is still fresh, or the clock
    /// moved backwards.
    ///
    /// # Panics
    /// Panics only if the internal open-addressing index invariant is violated.
    pub fn pop_expired_tail(
        &mut self,
        now_sec: MonotonicSec,
        idle_ttl_sec: u32,
    ) -> Option<(FlowIdx, EvictedFlow)> {
        let victim_idx = self.lru_tail?;
        let victim = &self.entries[victim_idx.as_usize()];
        if now_sec.elapsed_since(victim.hot.last_seen_tick) <= idle_ttl_sec {
            return None;
        }
        let key = victim.hot.key;
        let removed = self
            .remove(&key)
            .expect("expired LRU tail slot missing from FlowSlab index");
        debug_assert_eq!(removed.0, victim_idx);
        Some(removed)
    }

    #[inline]
    fn is_slot_live(&self, idx: FlowIdx) -> bool {
        self.in_use.get(idx.as_usize()).copied().unwrap_or(false)
    }

    #[inline]
    fn bucket_for_key(&self, key: &CanonicalFlowKey) -> usize {
        #[expect(clippy::cast_possible_truncation)]
        let bucket = (self.hasher.hash_one(key) as usize) & self.index_mask;
        bucket
    }

    fn find_index_pos(&self, key: &CanonicalFlowKey) -> Option<usize> {
        let mut pos = self.bucket_for_key(key);
        loop {
            let slot_idx = self.index_slots[pos]?;
            if &self.entries[slot_idx.as_usize()].hot.key == key {
                return Some(pos);
            }
            pos = (pos + 1) & self.index_mask;
        }
    }

    fn insert_into_index(&mut self, slot_idx: FlowIdx, key: &CanonicalFlowKey) {
        let mut pos = self.bucket_for_key(key);
        loop {
            if self.index_slots[pos].is_none() {
                self.index_slots[pos] = Some(slot_idx);
                return;
            }
            pos = (pos + 1) & self.index_mask;
        }
    }

    // Backward-shift deletion avoids tombstones so probe chains stay short under endless churn.
    fn remove_from_index(&mut self, mut hole: usize) {
        let mask = self.index_mask;
        let mut next = (hole + 1) & mask;
        loop {
            let Some(slot_idx) = self.index_slots[next] else {
                self.index_slots[hole] = None;
                return;
            };
            let ideal = self.bucket_for_key(&self.entries[slot_idx.as_usize()].hot.key);
            let dist_next = next.wrapping_sub(ideal) & mask;
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            if dist_hole < dist_next {
                self.index_slots[hole] = Some(slot_idx);
                hole = next;
            }
            next = (next + 1) & mask;
        }
    }

    fn lru_push_front(&mut self, idx: FlowIdx) {
        let slot = &mut self.entries[idx.as_usize()];
        slot.meta.lru_prev = None;
        slot.meta.lru_next = self.lru_head;
        if let Some(head) = self.lru_head {
            self.entries[head.as_usize()].meta.lru_prev = Some(idx);
        } else {
            self.lru_tail = Some(idx);
        }
        self.lru_head = Some(idx);
    }

    fn lru_unlink(&mut self, idx: FlowIdx) {
        let prev = self.entries[idx.as_usize()].meta.lru_prev;
        let next = self.entries[idx.as_usize()].meta.lru_next;
        if let Some(prev_idx) = prev {
            self.entries[prev_idx.as_usize()].meta.lru_next = next;
        } else {
            self.lru_head = next;
        }
        if let Some(next_idx) = next {
            self.entries[next_idx.as_usize()].meta.lru_prev = prev;
        } else {
            self.lru_tail = prev;
        }
        let slot = &mut self.entries[idx.as_usize()];
        slot.meta.lru_prev = None;
        slot.meta.lru_next = None;
    }
}

/// Fixed-capacity O(1) zero-payload index free-list pool for lazily allocated Stage 2 slots.
pub struct Stage2Slab {
    free_list: Box<[u32]>,
    free_top: usize,
    allocated: Box<[u64]>,
}

impl fmt::Debug for Stage2Slab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stage2Slab")
            .field("capacity", &self.capacity())
            .field("free_count", &self.free_count())
            .finish_non_exhaustive()
    }
}

impl Stage2Slab {
    /// Creates a pre-allocated index pool tracking `capacity` Stage 2 slots.
    ///
    /// # Panics
    /// Panics if `capacity >= u32::MAX as usize`.
    pub fn new(capacity: usize) -> Self {
        assert!(
            capacity <= MAX_CAPACITY,
            "slab pool capacity exceeds u32 index space"
        );
        let free_list: Box<[u32]> = (0..capacity).rev().map(|idx| idx as u32).collect();
        let allocated = vec![0u64; capacity.div_ceil(64)].into_boxed_slice();
        Self {
            free_list,
            free_top: capacity,
            allocated,
        }
    }

    /// Returns the total number of slots in this pool.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.free_list.len()
    }

    /// Returns the number of currently unallocated slots.
    #[inline]
    pub const fn free_count(&self) -> usize {
        self.free_top
    }

    #[inline]
    fn is_allocated(&self, idx: Stage2Idx) -> bool {
        let index = idx.as_usize();
        if index >= self.free_list.len() {
            return false;
        }
        (self.allocated[index / 64] & (1u64 << (index % 64))) != 0
    }

    /// Allocates a Stage 2 slot index, returning `None` when exhausted.
    pub fn alloc(&mut self) -> Option<Stage2Idx> {
        if self.free_top == 0 {
            return None;
        }
        let raw = self.free_list[self.free_top - 1];
        let idx = Stage2Idx::new(raw)?;
        self.free_top -= 1;
        let index = idx.as_usize();
        self.allocated[index / 64] |= 1u64 << (index % 64);
        Some(idx)
    }

    /// Releases an allocated slot index back to the free list.
    ///
    /// Returns `false` if `idx` is out of range or already free (double-free guard).
    pub fn release(&mut self, idx: Stage2Idx) -> bool {
        if !self.is_allocated(idx) {
            return false;
        }
        let raw = idx.raw();
        let index = idx.as_usize();
        self.allocated[index / 64] &= !(1u64 << (index % 64));
        self.free_list[self.free_top] = raw;
        self.free_top += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn key(id: u32) -> CanonicalFlowKey {
        let port = 1024 + (id & 0x7fff) as u16;
        let octet2 = ((id >> 8) & 0xff) as u8;
        let octet3 = (id & 0xff) as u8;
        let (k, _) =
            CanonicalFlowKey::from_ipv4([10, 0, octet2, octet3], [1, 1, 1, 1], port, 443, 6, 0);
        k
    }

    fn assert_slab_invariants(slab: &FlowSlab) {
        let occupied = slab.index_slots.iter().filter(|s| s.is_some()).count();
        assert_eq!(occupied, slab.len);
        assert_eq!(slab.free_top + slab.len, slab.capacity());

        let live_flags = slab.in_use.iter().filter(|&&used| used).count();
        assert_eq!(live_flags, slab.len);

        // Verify forward and backward intrusive LRU chains visit exact `len` unique live slots.
        let mut forward = Vec::with_capacity(slab.len);
        let mut cur = slab.lru_head;
        let mut prev = None;
        while let Some(slot_idx) = cur {
            assert!(slab.in_use[slot_idx.as_usize()]);
            assert_eq!(slab.entries[slot_idx.as_usize()].meta.lru_prev, prev);
            forward.push(slot_idx);
            assert!(forward.len() <= slab.len);
            prev = Some(slot_idx);
            cur = slab.entries[slot_idx.as_usize()].meta.lru_next;
        }
        assert_eq!(prev, slab.lru_tail);
        assert_eq!(forward.len(), slab.len);

        let mut backward = Vec::with_capacity(slab.len);
        let mut cur = slab.lru_tail;
        let mut next = None;
        while let Some(slot_idx) = cur {
            assert_eq!(slab.entries[slot_idx.as_usize()].meta.lru_next, next);
            backward.push(slot_idx);
            assert!(backward.len() <= slab.len);
            next = Some(slot_idx);
            cur = slab.entries[slot_idx.as_usize()].meta.lru_prev;
        }
        assert_eq!(next, slab.lru_head);
        backward.reverse();
        assert_eq!(forward, backward);

        // Every live slot must resolve to itself via the open-addressing index table.
        for &slot_idx in &forward {
            let entry_key = slab.entries[slot_idx.as_usize()].hot.key;
            let pos = slab.find_index_pos(&entry_key).expect("live key missing");
            assert_eq!(slab.index_slots[pos], Some(slot_idx));
        }
    }

    #[test]
    fn insert_get_touch_updates_lru_and_evicts_oldest() {
        let mut slab = FlowSlab::new(3);
        assert!(slab.is_empty());
        assert_eq!(slab.capacity(), 3);

        let k1 = key(1);
        let k2 = key(2);
        let k3 = key(3);
        let k4 = key(4);

        let (i1, e1) = slab.insert_or_evict(k1, MonotonicSec::new(10));
        let (i2, e2) = slab.insert_or_evict(k2, MonotonicSec::new(11));
        let (i3, e3) = slab.insert_or_evict(k3, MonotonicSec::new(12));
        assert!(e1.is_none() && e2.is_none() && e3.is_none());
        assert_eq!(slab.len(), 3);
        assert!(!slab.is_empty());

        // Fresh entries initialize auxiliary slab pointers to None.
        let entry1 = slab.get(&k1).unwrap();
        assert_eq!(entry1.hot.stage2_idx, None);
        assert_eq!(entry1.hot.last_seen_tick, MonotonicSec::new(10));

        // Attach auxiliary indices to verify they are returned verbatim on eviction.
        slab.get_mut(&k1).unwrap().hot.stage2_idx = Stage2Idx::new(11);
        slab.get_mut(&k2).unwrap().hot.stage2_idx = Stage2Idx::new(12);

        // Touch k1 so LRU order becomes [MRU: k1, k3, LRU: k2].
        slab.touch(i1, MonotonicSec::new(20));
        assert_eq!(
            slab.get(&k1).unwrap().hot.last_seen_tick,
            MonotonicSec::new(20)
        );

        // Re-inserting existing k3 promotes it to MRU without evicting anyone.
        let (i3_again, ev_dup) = slab.insert_or_evict(k3, MonotonicSec::new(25));
        assert_eq!(i3_again, i3);
        assert!(ev_dup.is_none());
        assert_eq!(
            slab.get(&k3).unwrap().hot.last_seen_tick,
            MonotonicSec::new(25)
        );

        // Inserting k4 at exact capacity must evict k2 (the oldest untouched slot).
        let (i4, evicted) = slab.insert_or_evict(k4, MonotonicSec::new(30));
        assert_eq!(i4, i2);
        assert_eq!(
            evicted,
            Some(EvictedFlow {
                key: k2,
                stage2_idx: Stage2Idx::new(12),
            })
        );
        assert!(slab.get(&k2).is_none());
        assert_eq!(slab.get(&k4).unwrap().hot.stage2_idx, None);
        assert_eq!(slab.get(&k1).unwrap().hot.stage2_idx, Stage2Idx::new(11));

        // Touching a removed or out-of-range index must be a safe no-op.
        assert!(slab.remove(&k1).is_some());
        assert!(slab.remove(&k1).is_none());
        slab.touch(i1, MonotonicSec::new(999));
        slab.touch(FlowIdx::new(999).unwrap(), MonotonicSec::new(999));
        assert_eq!(slab.get_by_idx(i1), None);
        assert_eq!(slab.get_by_idx(FlowIdx::new(999).unwrap()), None);
        assert_eq!(slab.len(), 2);
        assert_slab_invariants(&slab);
    }

    #[test]
    fn capacity_one_and_delete_probe_chains_stay_intact() {
        let mut single = FlowSlab::new(1);
        let k1 = key(10);
        let k2 = key(20);
        let (s1, ev1) = single.insert_or_evict(k1, MonotonicSec::new(1));
        assert_eq!(s1, FlowIdx::new(0).unwrap());
        assert!(ev1.is_none());
        single.get_mut(&k1).unwrap().hot.stage2_idx = Stage2Idx::new(7);
        let (s2, ev2) = single.insert_or_evict(k2, MonotonicSec::new(2));
        assert_eq!(s2, FlowIdx::new(0).unwrap());
        assert_eq!(
            ev2,
            Some(EvictedFlow {
                key: k1,
                stage2_idx: Stage2Idx::new(7),
            })
        );
        assert!(single.remove(&k2).is_some());
        assert!(single.remove(&k2).is_none());
        assert!(single.is_empty());
        assert_slab_invariants(&single);

        // Exercise heavy insertion/deletion across a small slab to test backward-shift deletion.
        let mut slab = FlowSlab::new(8);
        let mut live = Vec::new();
        for id in 0..8 {
            let k = key(id);
            slab.insert_or_evict(k, MonotonicSec::new(id));
            live.push(k);
        }
        for id in (0..8).step_by(2) {
            let idx = slab.index_of(&key(id)).unwrap();
            let (slot, removed) = slab.remove(&key(id)).expect("even key must exist");
            assert_eq!(slot, idx);
            assert_eq!(removed.key, key(id));
            assert!(slab.remove(&key(id)).is_none());
        }
        for id in (1..8).step_by(2) {
            assert_eq!(
                slab.get(&key(id)).unwrap().hot.last_seen_tick,
                MonotonicSec::new(id)
            );
        }
        assert_slab_invariants(&slab);
    }

    #[test]
    fn randomized_churn_5000_ops_matches_reference_lru_with_zero_leaks() {
        const CAPACITY: usize = 64;
        const KEY_SPACE: u32 = 160;

        let mut slab = FlowSlab::new(CAPACITY);
        let mut model: HashMap<CanonicalFlowKey, (MonotonicSec, Option<Stage2Idx>)> =
            HashMap::new();
        let mut order: Vec<CanonicalFlowKey> = Vec::new(); // front = LRU, back = MRU
        let mut rng: u64 = 0x517c_c1b7_2722_0a95;
        let mut next_rand = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for tick in 0u32..5_000 {
            let now = MonotonicSec::new(tick);
            let k = key((next_rand() % u64::from(KEY_SPACE)) as u32);
            match next_rand() % 10 {
                0..=4 => {
                    let (idx, evicted) = slab.insert_or_evict(k, now);
                    if let Some(pos) = order.iter().position(|item| *item == k) {
                        assert!(evicted.is_none());
                        order.remove(pos);
                        order.push(k);
                        model.get_mut(&k).unwrap().0 = now;
                    } else {
                        if order.len() == CAPACITY {
                            let expected_key = order.remove(0);
                            let (_, exp_s2) = model.remove(&expected_key).unwrap();
                            assert_eq!(
                                evicted,
                                Some(EvictedFlow {
                                    key: expected_key,
                                    stage2_idx: exp_s2,
                                })
                            );
                        } else {
                            assert!(evicted.is_none());
                        }
                        let s2 = Stage2Idx::new(tick.wrapping_mul(3));
                        let entry = slab.get_by_idx_mut(idx).unwrap();
                        entry.hot.stage2_idx = s2;
                        order.push(k);
                        model.insert(k, (now, s2));
                    }
                }
                5..=6 => {
                    let got = slab.get(&k);
                    if let Some(&(exp_tick, exp_s2)) = model.get(&k) {
                        let entry = got.expect("key present in model must exist in slab");
                        assert_eq!(entry.hot.last_seen_tick, exp_tick);
                        assert_eq!(entry.hot.stage2_idx, exp_s2);
                        let pos = slab.find_index_pos(&k).unwrap();
                        let idx = slab.index_slots[pos].unwrap();
                        slab.touch(idx, now);
                        let ord_pos = order.iter().position(|item| *item == k).unwrap();
                        order.remove(ord_pos);
                        order.push(k);
                        model.get_mut(&k).unwrap().0 = now;
                    } else {
                        assert!(got.is_none());
                    }
                }
                _ => {
                    let before = slab.get(&k).map(|entry| entry.hot.last_seen_tick);
                    let idx = slab.index_of(&k);
                    let removed = slab.remove(&k);
                    if let Some((exp_tick, exp_s2)) = model.remove(&k) {
                        let (slot, entry) =
                            removed.expect("key present in model must remove cleanly");
                        assert_eq!(before, Some(exp_tick));
                        assert_eq!(Some(slot), idx);
                        assert_eq!(entry.key, k);
                        assert_eq!(entry.stage2_idx, exp_s2);
                        let ord_pos = order.iter().position(|item| *item == k).unwrap();
                        order.remove(ord_pos);
                        assert!(slab.remove(&k).is_none());
                    } else {
                        assert!(removed.is_none());
                    }
                }
            }

            assert_eq!(slab.len(), model.len());
            if tick % 100 == 0 {
                assert_slab_invariants(&slab);
            }
        }

        assert_slab_invariants(&slab);
        for (&k, &(exp_tick, exp_s2)) in &model {
            let entry = slab.get(&k).unwrap();
            assert_eq!(entry.hot.last_seen_tick, exp_tick);
            assert_eq!(entry.hot.stage2_idx, exp_s2);
        }
    }

    #[test]
    fn stage2_slab_exhaust_reuse_bounds_and_double_free_guard() {
        let mut s2_empty = Stage2Slab::new(0);
        assert_eq!(s2_empty.alloc(), None);
        assert_eq!(s2_empty.free_count(), 0);
        assert!(!s2_empty.release(Stage2Idx::new(0).unwrap()));
        assert_eq!(Stage2Idx::new(u32::MAX), None);

        let mut s2 = Stage2Slab::new(66);
        assert_eq!(s2.capacity(), 66);
        assert_eq!(s2.free_count(), 66);
        // Releasing an unallocated slot while the pool is partially or completely free must fail.
        assert!(!s2.release(Stage2Idx::new(0).unwrap()));
        assert!(!s2.release(Stage2Idx::new(65).unwrap()));

        let mut seen = [false; 66];
        let mut s2_ids = Vec::with_capacity(66);
        for _ in 0..66 {
            let idx = s2.alloc().expect("stage2 slot available");
            assert!(idx.as_usize() < 66);
            assert!(!seen[idx.as_usize()], "duplicate Stage2Idx allocated");
            seen[idx.as_usize()] = true;
            s2_ids.push(idx);
        }
        assert_eq!(s2.free_count(), 0);
        assert_eq!(s2.alloc(), None);
        assert!(!s2.release(Stage2Idx::new(66).unwrap()));
        assert!(!s2.release(Stage2Idx::new(100).unwrap()));

        // Release and reject double-free across both 64-bit bitmap words (slots 0 and 65).
        let low = s2_ids[0];
        let high = s2_ids[65];
        assert!(s2.release(low));
        assert_eq!(s2.free_count(), 1);
        assert!(!s2.release(low));
        assert_eq!(s2.free_count(), 1);
        assert!(s2.release(high));
        assert_eq!(s2.free_count(), 2);
        assert!(!s2.release(high));
        assert_eq!(s2.free_count(), 2);

        // Reallocating returns only the freed slots and rejects a second release afterwards.
        let r1 = s2.alloc().unwrap();
        let r2 = s2.alloc().unwrap();
        assert_eq!(s2.alloc(), None);
        assert_ne!(r1, r2);
        assert!((r1 == low && r2 == high) || (r1 == high && r2 == low));
        assert!(s2.release(r1));
        assert!(!s2.release(r1));
        assert_eq!(s2.free_count(), 1);
    }

    #[test]
    fn pop_expired_tail_reaps_idle_flows_in_lru_order_and_ignores_backwards_clock() {
        let mut slab = FlowSlab::new(4);
        assert_eq!(slab.pop_expired_tail(MonotonicSec::new(500), 30), None);

        let k1 = key(1);
        let k2 = key(2);
        let k3 = key(3);
        let (i1, _) = slab.insert_or_evict(k1, MonotonicSec::new(100));
        let (i2, _) = slab.insert_or_evict(k2, MonotonicSec::new(110));
        let (_i3, _) = slab.insert_or_evict(k3, MonotonicSec::new(150));
        slab.get_by_idx_mut(i1).unwrap().hot.stage2_idx = Stage2Idx::new(7);

        // Touch k1 at t=155 so LRU order becomes [MRU: k1(155), k3(150), LRU: k2(110)].
        slab.touch(i1, MonotonicSec::new(155));

        // Backwards clock must never reap.
        assert_eq!(slab.pop_expired_tail(MonotonicSec::new(50), 30), None);
        // Boundary: elapsed == idle_ttl_sec (140 - 110 == 30) is NOT expired.
        assert_eq!(slab.pop_expired_tail(MonotonicSec::new(140), 30), None);

        // At t=160 with ttl=30: only k2 (elapsed 50) is expired; k3 (10) and k1 (5) survive.
        let (popped_idx, evicted) = slab
            .pop_expired_tail(MonotonicSec::new(160), 30)
            .expect("k2 must expire");
        assert_eq!(popped_idx, i2);
        assert_eq!(
            evicted,
            EvictedFlow {
                key: k2,
                stage2_idx: None,
            }
        );
        assert_eq!(slab.pop_expired_tail(MonotonicSec::new(160), 30), None);
        assert_eq!(slab.len(), 2);
        assert_slab_invariants(&slab);

        // At t=200 with ttl=30: k3 expires before touched k1, returning k1's stage2_idx next.
        assert_eq!(
            slab.pop_expired_tail(MonotonicSec::new(200), 30)
                .map(|(_, e)| e.key),
            Some(k3)
        );
        assert_eq!(
            slab.pop_expired_tail(MonotonicSec::new(200), 30),
            Some((
                i1,
                EvictedFlow {
                    key: k1,
                    stage2_idx: Stage2Idx::new(7),
                }
            ))
        );
        assert!(slab.is_empty());
        assert_slab_invariants(&slab);
    }
}
