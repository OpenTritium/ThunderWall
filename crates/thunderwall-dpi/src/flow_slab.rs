//! Fixed-capacity L1 flow and auxiliary metadata slabs with zero post-init heap allocation.
//!
//! Includes:
//! - [`FlowSlab`]: open-addressing hash index (`fnv1a_64` + backward-shift deletion, zero
//!   tombstones) paired with an intrusive doubly-linked LRU list in [`FlowEntryMeta`]
//! - [`Stage2Slab`]: O(1) free-list pool for 192-byte [`Stage2State`] blocks
//! - [`FlowMetaSlab`]: O(1) free-list pool for 256-byte [`FlowMeta`] blocks

use core::fmt;

use thunderwall_common::{CanonicalFlowKey, MonotonicSec};

use crate::flow::{FlowEntry, FlowMeta, Stage2State};
use crate::lru_map::FixedHashKey;
use crate::types::{FlowIdx, MetaIdx, Stage2Idx};

const MAX_CAPACITY: usize = (u32::MAX - 1) as usize;

/// Metadata returned when [`FlowSlab::insert_or_evict`] evicts the least-recently-used flow
/// or [`FlowSlab::pop_expired_tail`] reaps an idle flow.
///
/// Callers MUST release any valid `stage2_idx` or `meta_idx` back to [`Stage2Slab`] /
/// [`FlowMetaSlab`] and enforce fail-closed eviction handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvictedFlow {
    pub key: CanonicalFlowKey,
    pub stage2_idx: Stage2Idx,
    pub meta_idx: MetaIdx,
}

/// Fixed-capacity slab managing 128-byte [`FlowEntry`] records with O(1) LRU eviction.
///
/// All backing storage is allocated once inside [`FlowSlab::new`]; subsequent lookups,
/// touches, insertions, evictions, and removals perform zero heap allocation.
pub struct FlowSlab {
    entries: Box<[FlowEntry]>,
    in_use: Box<[bool]>,
    index_slots: Box<[FlowIdx]>,
    index_mask: usize,
    free_list: Box<[FlowIdx]>,
    free_top: usize,
    len: usize,
    lru_head: FlowIdx,
    lru_tail: FlowIdx,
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
        let index_slots = vec![FlowIdx::NONE; index_len].into_boxed_slice();
        let free_list: Box<[FlowIdx]> = (0..capacity)
            .rev()
            .map(|idx| FlowIdx::new(idx as u32))
            .collect();

        Self {
            entries,
            in_use,
            index_slots,
            index_mask: index_len - 1,
            free_list,
            free_top: capacity,
            len: 0,
            lru_head: FlowIdx::NONE,
            lru_tail: FlowIdx::NONE,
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
        let idx = self.index_slots[pos];
        Some(&self.entries[idx.as_usize()])
    }

    /// Looks up a live flow entry mutably by its canonical bidirectional key.
    ///
    /// Callers MUST NOT modify `hot.key`, `meta.lru_prev`, or `meta.lru_next`.
    #[inline]
    pub fn get_mut(&mut self, key: &CanonicalFlowKey) -> Option<&mut FlowEntry> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos];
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
        if self.lru_head != idx {
            self.lru_unlink(idx);
            self.lru_push_front(idx);
        }
    }

    /// Looks up `key`, promoting it to MRU if present, or inserts a new entry.
    ///
    /// When the slab is full, the least-recently-used entry is evicted and returned in
    /// [`EvictedFlow`] so the caller can release its `stage2_idx`/`meta_idx` pools.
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
            let idx = self.index_slots[pos];
            self.touch(idx, now_tick);
            return (idx, None);
        }

        let (idx, evicted) = if self.free_top > 0 {
            self.free_top -= 1;
            (self.free_list[self.free_top], None)
        } else {
            let victim_idx = self.lru_tail;
            debug_assert!(victim_idx.is_some());
            let victim = &self.entries[victim_idx.as_usize()];
            let evicted = EvictedFlow {
                key: victim.hot.key,
                stage2_idx: victim.hot.stage2_idx,
                meta_idx: victim.meta.meta_idx,
            };
            let victim_pos = self
                .find_index_pos(&evicted.key)
                .expect("evicted LRU slot missing from FlowSlab index");
            self.remove_from_index(victim_pos);
            self.lru_unlink(victim_idx);
            self.in_use[victim_idx.as_usize()] = false;
            self.len -= 1;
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
        self.find_index_pos(key).map(|pos| self.index_slots[pos])
    }

    /// Removes `key` from the slab, returning its [`FlowEntry`] if it was present.
    pub fn remove(&mut self, key: &CanonicalFlowKey) -> Option<FlowEntry> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos];
        let removed = self.entries[idx.as_usize()];
        self.remove_from_index(pos);
        self.lru_unlink(idx);
        self.entries[idx.as_usize()] = FlowEntry::default();
        self.in_use[idx.as_usize()] = false;
        self.free_list[self.free_top] = idx;
        self.free_top += 1;
        self.len -= 1;
        Some(removed)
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
        if self.lru_tail.is_none() {
            return None;
        }
        let victim_idx = self.lru_tail;
        let victim = &self.entries[victim_idx.as_usize()];
        if now_sec.elapsed_since(victim.hot.last_seen_tick) <= idle_ttl_sec {
            return None;
        }
        let evicted = EvictedFlow {
            key: victim.hot.key,
            stage2_idx: victim.hot.stage2_idx,
            meta_idx: victim.meta.meta_idx,
        };
        let victim_pos = self
            .find_index_pos(&evicted.key)
            .expect("expired LRU tail slot missing from FlowSlab index");
        self.remove_from_index(victim_pos);
        self.lru_unlink(victim_idx);
        self.entries[victim_idx.as_usize()] = FlowEntry::default();
        self.in_use[victim_idx.as_usize()] = false;
        self.free_list[self.free_top] = victim_idx;
        self.free_top += 1;
        self.len -= 1;
        Some((victim_idx, evicted))
    }

    #[inline]
    fn is_slot_live(&self, idx: FlowIdx) -> bool {
        if idx.is_none() {
            return false;
        }
        self.in_use.get(idx.as_usize()).copied().unwrap_or(false)
    }

    #[inline]
    fn bucket_for_key(&self, key: &CanonicalFlowKey) -> usize {
        (key.fixed_hash() as usize) & self.index_mask
    }

    fn find_index_pos(&self, key: &CanonicalFlowKey) -> Option<usize> {
        let mut pos = self.bucket_for_key(key);
        loop {
            let slot_idx = self.index_slots[pos];
            if slot_idx.is_none() {
                return None;
            }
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
                self.index_slots[pos] = slot_idx;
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
            let slot_idx = self.index_slots[next];
            if slot_idx.is_none() {
                self.index_slots[hole] = FlowIdx::NONE;
                return;
            }
            let ideal = self.bucket_for_key(&self.entries[slot_idx.as_usize()].hot.key);
            let dist_next = next.wrapping_sub(ideal) & mask;
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            if dist_hole < dist_next {
                self.index_slots[hole] = slot_idx;
                hole = next;
            }
            next = (next + 1) & mask;
        }
    }

    fn lru_push_front(&mut self, idx: FlowIdx) {
        let slot = &mut self.entries[idx.as_usize()];
        slot.meta.lru_prev = FlowIdx::NONE;
        slot.meta.lru_next = self.lru_head;
        if self.lru_head.is_none() {
            self.lru_tail = idx;
        } else {
            self.entries[self.lru_head.as_usize()].meta.lru_prev = idx;
        }
        self.lru_head = idx;
    }

    fn lru_unlink(&mut self, idx: FlowIdx) {
        let prev = self.entries[idx.as_usize()].meta.lru_prev;
        let next = self.entries[idx.as_usize()].meta.lru_next;
        if prev.is_none() {
            self.lru_head = next;
        } else {
            self.entries[prev.as_usize()].meta.lru_next = next;
        }
        if next.is_none() {
            self.lru_tail = prev;
        } else {
            self.entries[next.as_usize()].meta.lru_prev = prev;
        }
        let slot = &mut self.entries[idx.as_usize()];
        slot.meta.lru_prev = FlowIdx::NONE;
        slot.meta.lru_next = FlowIdx::NONE;
    }
}

struct FixedPool<T> {
    slots: Box<[T]>,
    free_list: Box<[u32]>,
    free_top: usize,
    in_use: Box<[u64]>,
}

impl<T: Default> FixedPool<T> {
    fn new(capacity: usize) -> Self {
        assert!(
            capacity <= MAX_CAPACITY,
            "slab pool capacity exceeds u32 index space"
        );
        let slots: Box<[T]> = (0..capacity).map(|_| T::default()).collect();
        let free_list: Box<[u32]> = (0..capacity).rev().map(|idx| idx as u32).collect();
        let in_use = vec![0u64; capacity.div_ceil(64)].into_boxed_slice();
        Self {
            slots,
            free_list,
            free_top: capacity,
            in_use,
        }
    }

    #[inline]
    fn capacity(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    const fn free_count(&self) -> usize {
        self.free_top
    }

    #[inline]
    fn is_in_use(&self, idx: u32) -> bool {
        let index = idx as usize;
        if index >= self.slots.len() {
            return false;
        }
        (self.in_use[index / 64] & (1u64 << (index % 64))) != 0
    }

    fn alloc(&mut self) -> Option<u32> {
        if self.free_top == 0 {
            return None;
        }
        self.free_top -= 1;
        let idx = self.free_list[self.free_top];
        let index = idx as usize;
        self.in_use[index / 64] |= 1u64 << (index % 64);
        self.slots[index] = T::default();
        Some(idx)
    }

    #[inline]
    fn get(&self, idx: u32) -> Option<&T> {
        if !self.is_in_use(idx) {
            return None;
        }
        Some(&self.slots[idx as usize])
    }

    #[inline]
    fn get_mut(&mut self, idx: u32) -> Option<&mut T> {
        if !self.is_in_use(idx) {
            return None;
        }
        Some(&mut self.slots[idx as usize])
    }

    fn release(&mut self, idx: u32) -> bool {
        if !self.is_in_use(idx) {
            return false;
        }
        let index = idx as usize;
        self.in_use[index / 64] &= !(1u64 << (index % 64));
        self.slots[index] = T::default();
        self.free_list[self.free_top] = idx;
        self.free_top += 1;
        true
    }
}

/// Fixed-capacity O(1) free-list pool for lazily allocated 192-byte [`Stage2State`] slots.
pub struct Stage2Slab {
    pool: FixedPool<Stage2State>,
}

impl fmt::Debug for Stage2Slab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stage2Slab")
            .field("capacity", &self.pool.capacity())
            .field("free_count", &self.pool.free_count())
            .finish_non_exhaustive()
    }
}

impl Stage2Slab {
    /// Creates a pre-allocated pool holding `capacity` [`Stage2State`] records.
    ///
    /// # Panics
    /// Panics if `capacity >= u32::MAX as usize`.
    pub fn new(capacity: usize) -> Self {
        Self {
            pool: FixedPool::new(capacity),
        }
    }

    /// Returns the total number of slots in this pool.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.pool.capacity()
    }

    /// Returns the number of currently unallocated slots.
    #[inline]
    pub const fn free_count(&self) -> usize {
        self.pool.free_count()
    }

    /// Allocates a zeroed [`Stage2State`] slot, returning `None` when exhausted.
    pub fn alloc(&mut self) -> Option<Stage2Idx> {
        self.pool.alloc().map(Stage2Idx::new)
    }

    /// Returns a reference to an allocated slot, or `None` if free or out of range.
    #[inline]
    pub fn get(&self, idx: Stage2Idx) -> Option<&Stage2State> {
        self.pool.get(idx.raw())
    }

    /// Returns a mutable reference to an allocated slot, or `None` if free or out of range.
    #[inline]
    pub fn get_mut(&mut self, idx: Stage2Idx) -> Option<&mut Stage2State> {
        self.pool.get_mut(idx.raw())
    }

    /// Releases an allocated slot back to the free list.
    ///
    /// Returns `false` if `idx` is out of range or already free (double-free guard).
    pub fn release(&mut self, idx: Stage2Idx) -> bool {
        self.pool.release(idx.raw())
    }
}

/// Fixed-capacity O(1) free-list pool for lazily allocated 256-byte [`FlowMeta`] slots.
pub struct FlowMetaSlab {
    pool: FixedPool<FlowMeta>,
}

impl fmt::Debug for FlowMetaSlab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowMetaSlab")
            .field("capacity", &self.pool.capacity())
            .field("free_count", &self.pool.free_count())
            .finish_non_exhaustive()
    }
}

impl FlowMetaSlab {
    /// Creates a pre-allocated pool holding `capacity` [`FlowMeta`] records.
    ///
    /// # Panics
    /// Panics if `capacity >= u32::MAX as usize`.
    pub fn new(capacity: usize) -> Self {
        Self {
            pool: FixedPool::new(capacity),
        }
    }

    /// Returns the total number of slots in this pool.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.pool.capacity()
    }

    /// Returns the number of currently unallocated slots.
    #[inline]
    pub const fn free_count(&self) -> usize {
        self.pool.free_count()
    }

    /// Allocates a zeroed [`FlowMeta`] slot, returning `None` when exhausted.
    pub fn alloc(&mut self) -> Option<MetaIdx> {
        self.pool.alloc().map(MetaIdx::new)
    }

    /// Returns a reference to an allocated slot, or `None` if free or out of range.
    #[inline]
    pub fn get(&self, idx: MetaIdx) -> Option<&FlowMeta> {
        self.pool.get(idx.raw())
    }

    /// Returns a mutable reference to an allocated slot, or `None` if free or out of range.
    #[inline]
    pub fn get_mut(&mut self, idx: MetaIdx) -> Option<&mut FlowMeta> {
        self.pool.get_mut(idx.raw())
    }

    /// Releases an allocated slot back to the free list.
    ///
    /// Returns `false` if `idx` is out of range or already free (double-free guard).
    pub fn release(&mut self, idx: MetaIdx) -> bool {
        self.pool.release(idx.raw())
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
        let mut prev = FlowIdx::NONE;
        while cur.is_some() {
            assert!(slab.in_use[cur.as_usize()]);
            assert_eq!(slab.entries[cur.as_usize()].meta.lru_prev, prev);
            forward.push(cur);
            assert!(forward.len() <= slab.len);
            prev = cur;
            cur = slab.entries[cur.as_usize()].meta.lru_next;
        }
        assert_eq!(prev, slab.lru_tail);
        assert_eq!(forward.len(), slab.len);

        let mut backward = Vec::with_capacity(slab.len);
        let mut cur = slab.lru_tail;
        let mut next = FlowIdx::NONE;
        while cur.is_some() {
            assert_eq!(slab.entries[cur.as_usize()].meta.lru_next, next);
            backward.push(cur);
            assert!(backward.len() <= slab.len);
            next = cur;
            cur = slab.entries[cur.as_usize()].meta.lru_prev;
        }
        assert_eq!(next, slab.lru_head);
        backward.reverse();
        assert_eq!(forward, backward);

        // Every live slot must resolve to itself via the open-addressing index table.
        for &slot_idx in &forward {
            let entry_key = slab.entries[slot_idx.as_usize()].hot.key;
            let pos = slab.find_index_pos(&entry_key).expect("live key missing");
            assert_eq!(slab.index_slots[pos], slot_idx);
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

        // Fresh entries initialize auxiliary slab pointers to the NONE sentinel.
        let entry1 = slab.get(&k1).unwrap();
        assert_eq!(entry1.hot.stage2_idx, Stage2Idx::NONE);
        assert_eq!(entry1.meta.meta_idx, MetaIdx::NONE);
        assert_eq!(entry1.hot.last_seen_tick, MonotonicSec::new(10));

        // Attach auxiliary indices to verify they are returned verbatim on eviction.
        slab.get_mut(&k1).unwrap().hot.stage2_idx = Stage2Idx::new(11);
        slab.get_mut(&k1).unwrap().meta.meta_idx = MetaIdx::new(21);
        slab.get_mut(&k2).unwrap().hot.stage2_idx = Stage2Idx::new(12);
        slab.get_mut(&k2).unwrap().meta.meta_idx = MetaIdx::new(22);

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
                meta_idx: MetaIdx::new(22),
            })
        );
        assert!(slab.get(&k2).is_none());
        assert_eq!(slab.get(&k4).unwrap().hot.stage2_idx, Stage2Idx::NONE);
        assert_eq!(slab.get(&k4).unwrap().meta.meta_idx, MetaIdx::NONE);
        assert_eq!(slab.get(&k1).unwrap().hot.stage2_idx, Stage2Idx::new(11));
        assert_eq!(slab.get(&k1).unwrap().meta.meta_idx, MetaIdx::new(21));

        // Touching a removed or out-of-range index must be a safe no-op.
        assert!(slab.remove(&k1).is_some());
        assert!(slab.remove(&k1).is_none());
        slab.touch(i1, MonotonicSec::new(999));
        slab.touch(FlowIdx::new(999), MonotonicSec::new(999));
        assert_eq!(slab.get_by_idx(i1), None);
        assert_eq!(slab.get_by_idx(FlowIdx::new(999)), None);
        assert_eq!(slab.len(), 2);
        assert_slab_invariants(&slab);
    }

    #[test]
    fn capacity_one_and_delete_probe_chains_stay_intact() {
        let mut single = FlowSlab::new(1);
        let k1 = key(10);
        let k2 = key(20);
        let (s1, ev1) = single.insert_or_evict(k1, MonotonicSec::new(1));
        assert_eq!(s1, FlowIdx::new(0));
        assert!(ev1.is_none());
        single.get_mut(&k1).unwrap().hot.stage2_idx = Stage2Idx::new(7);
        single.get_mut(&k1).unwrap().meta.meta_idx = MetaIdx::new(9);
        let (s2, ev2) = single.insert_or_evict(k2, MonotonicSec::new(2));
        assert_eq!(s2, FlowIdx::new(0));
        assert_eq!(
            ev2,
            Some(EvictedFlow {
                key: k1,
                stage2_idx: Stage2Idx::new(7),
                meta_idx: MetaIdx::new(9),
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
            let removed = slab.remove(&key(id)).expect("even key must exist");
            assert_eq!(removed.hot.key, key(id));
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
        let mut model: HashMap<CanonicalFlowKey, (MonotonicSec, Stage2Idx, MetaIdx)> =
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
                            let (_, exp_s2, exp_meta) = model.remove(&expected_key).unwrap();
                            assert_eq!(
                                evicted,
                                Some(EvictedFlow {
                                    key: expected_key,
                                    stage2_idx: exp_s2,
                                    meta_idx: exp_meta,
                                })
                            );
                        } else {
                            assert!(evicted.is_none());
                        }
                        let s2 = Stage2Idx::new(tick.wrapping_mul(3));
                        let meta = MetaIdx::new(tick.wrapping_mul(5));
                        let entry = slab.get_by_idx_mut(idx).unwrap();
                        entry.hot.stage2_idx = s2;
                        entry.meta.meta_idx = meta;
                        order.push(k);
                        model.insert(k, (now, s2, meta));
                    }
                }
                5..=6 => {
                    let got = slab.get(&k);
                    if let Some(&(exp_tick, exp_s2, exp_meta)) = model.get(&k) {
                        let entry = got.expect("key present in model must exist in slab");
                        assert_eq!(entry.hot.last_seen_tick, exp_tick);
                        assert_eq!(entry.hot.stage2_idx, exp_s2);
                        assert_eq!(entry.meta.meta_idx, exp_meta);
                        let pos = slab.find_index_pos(&k).unwrap();
                        let idx = slab.index_slots[pos];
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
                    let removed = slab.remove(&k);
                    if let Some((exp_tick, exp_s2, exp_meta)) = model.remove(&k) {
                        let entry = removed.expect("key present in model must remove cleanly");
                        assert_eq!(entry.hot.last_seen_tick, exp_tick);
                        assert_eq!(entry.hot.stage2_idx, exp_s2);
                        assert_eq!(entry.meta.meta_idx, exp_meta);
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
        for (&k, &(exp_tick, exp_s2, exp_meta)) in &model {
            let entry = slab.get(&k).unwrap();
            assert_eq!(entry.hot.last_seen_tick, exp_tick);
            assert_eq!(entry.hot.stage2_idx, exp_s2);
            assert_eq!(entry.meta.meta_idx, exp_meta);
        }
    }

    #[test]
    fn stage2_and_flow_meta_slabs_exhaust_reuse_and_guard_double_free() {
        let mut s2_empty = Stage2Slab::new(0);
        assert_eq!(s2_empty.alloc(), None);
        assert_eq!(s2_empty.free_count(), 0);
        assert!(!s2_empty.release(Stage2Idx::new(0)));

        let mut s2 = Stage2Slab::new(66);
        assert_eq!(s2.capacity(), 66);
        assert_eq!(s2.free_count(), 66);
        let mut s2_ids = Vec::with_capacity(66);
        for i in 0..66u8 {
            let idx = s2.alloc().expect("stage2 slot available");
            s2.get_mut(idx).unwrap().payload[0] = i.wrapping_add(1);
            s2_ids.push(idx);
        }
        assert_eq!(s2.free_count(), 0);
        assert_eq!(s2.alloc(), None);
        assert_eq!(s2.get(Stage2Idx::new(66)), None);
        assert_eq!(s2.get_mut(Stage2Idx::NONE), None);
        assert!(!s2.release(Stage2Idx::new(66)));
        assert!(!s2.release(Stage2Idx::NONE));

        // Release, reject double-release, verify zeroized reuse across >64-bit bitmap boundary.
        let recycled = s2_ids[65];
        assert!(s2.release(recycled));
        assert_eq!(s2.free_count(), 1);
        assert_eq!(s2.get(recycled), None);
        assert!(!s2.release(recycled));
        assert_eq!(s2.free_count(), 1);
        let reallocated = s2.alloc().unwrap();
        assert_eq!(reallocated, recycled);
        assert_eq!(s2.get(reallocated).unwrap().payload[0], 0);
        assert_eq!(s2.free_count(), 0);

        let mut meta = FlowMetaSlab::new(2);
        assert_eq!(meta.capacity(), 2);
        let m0 = meta.alloc().unwrap();
        let m1 = meta.alloc().unwrap();
        assert_eq!(meta.alloc(), None);
        meta.get_mut(m0).unwrap().sni_len = 12;
        meta.get_mut(m0).unwrap().buf[0] = b'a';
        assert_eq!(meta.get(m0).unwrap().sni_len, 12);
        assert!(meta.release(m0));
        assert!(!meta.release(m0));
        assert_eq!(meta.free_count(), 1);
        assert_eq!(meta.get(m0), None);
        let m0_again = meta.alloc().unwrap();
        assert_eq!(m0_again, m0);
        assert_eq!(meta.get(m0_again).unwrap().sni_len, 0);
        assert_eq!(meta.get(m0_again).unwrap().buf[0], 0);
        assert!(meta.release(m1));
        assert!(meta.release(m0_again));
        assert_eq!(meta.free_count(), 2);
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
        slab.get_by_idx_mut(i2).unwrap().meta.meta_idx = MetaIdx::new(9);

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
                stage2_idx: Stage2Idx::NONE,
                meta_idx: MetaIdx::new(9),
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
                    meta_idx: MetaIdx::NONE,
                }
            ))
        );
        assert!(slab.is_empty());
        assert_slab_invariants(&slab);
    }
}
