//! Reusable fixed-capacity, zero-allocation-after-init open-addressing LRU map.
//!
//! Combines a power-of-two linear-probing index (load factor `<= 0.5`) with backward-shift
//! deletion (zero tombstones), an O(1) free-list, and an intrusive doubly-linked LRU chain
//! (`head` = MRU, `tail` = LRU).

use core::fmt;
use core::hash::{BuildHasher, Hash};

use foldhash::fast::RandomState;

const NONE_IDX: u32 = u32::MAX;
const MAX_CAPACITY: usize = (u32::MAX - 1) as usize;

#[derive(Clone)]
struct LruSlot<K, V> {
    entry: Option<(K, V)>,
    prev: u32,
    next: u32,
}

impl<K, V> Default for LruSlot<K, V> {
    fn default() -> Self {
        Self {
            entry: None,
            prev: NONE_IDX,
            next: NONE_IDX,
        }
    }
}

/// Fixed-capacity open-addressing hash map with intrusive O(1) LRU eviction and zero post-init
/// heap allocation.
#[derive(Clone)]
pub struct FixedLruMap<K, V, S = RandomState> {
    slots: Box<[LruSlot<K, V>]>,
    index_slots: Box<[u32]>,
    index_mask: usize,
    free_list: Box<[u32]>,
    free_top: usize,
    len: usize,
    head: u32,
    tail: u32,
    hasher: S,
}

impl<K, V, S> fmt::Debug for FixedLruMap<K, V, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedLruMap")
            .field("capacity", &self.slots.len())
            .field("len", &self.len)
            .field("free_slots", &self.free_top)
            .finish_non_exhaustive()
    }
}

impl<K: Eq + Hash, V> FixedLruMap<K, V, RandomState> {
    /// Allocates a new fixed-capacity LRU map with all backing memory initialized upfront
    /// and a seeded DoS-resistant [`RandomState`] hasher.
    ///
    /// # Panics
    /// Panics if `capacity == 0`, exceeds `u32::MAX - 1`, or the index table overflows `usize`.
    pub fn new(capacity: usize) -> Self {
        Self::with_hasher(capacity, RandomState::default())
    }
}

impl<K: Eq + Hash, V, S: BuildHasher> FixedLruMap<K, V, S> {
    /// Allocates a new fixed-capacity LRU map using `hasher` for bucket selection.
    ///
    /// # Panics
    /// Panics if `capacity == 0`, exceeds `u32::MAX - 1`, or the index table overflows `usize`.
    pub fn with_hasher(capacity: usize, hasher: S) -> Self {
        assert!(capacity > 0, "FixedLruMap capacity must be at least 1");
        assert!(
            capacity <= MAX_CAPACITY,
            "FixedLruMap capacity exceeds u32 index space"
        );
        let cap_u32 =
            u32::try_from(capacity).expect("FixedLruMap capacity exceeds u32 index space");
        // Keep load factor <= 0.5 so linear probing always encounters an empty slot.
        let index_len = capacity
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .expect("FixedLruMap index table size overflow");
        let slots: Box<[LruSlot<K, V>]> = (0..capacity).map(|_| LruSlot::default()).collect();
        let index_slots = vec![NONE_IDX; index_len].into_boxed_slice();
        let free_list: Box<[u32]> = (0..cap_u32).rev().collect();
        Self {
            slots,
            index_slots,
            index_mask: index_len - 1,
            free_list,
            free_top: capacity,
            len: 0,
            head: NONE_IDX,
            tail: NONE_IDX,
            hasher,
        }
    }

    /// Returns the fixed maximum number of entries held by this map.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Returns the number of live entries currently stored.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no entries are currently stored.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Looks up `key` without modifying its LRU position.
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos];
        self.slots[idx as usize].entry.as_ref().map(|(_, v)| v)
    }

    /// Looks up `key` mutably without modifying its LRU position.
    #[inline]
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos];
        self.slots[idx as usize].entry.as_mut().map(|(_, v)| v)
    }

    /// Looks up `key` mutably and promotes it to the MRU head.
    pub fn get_touch(&mut self, key: &K) -> Option<&mut V> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos];
        if self.head != idx {
            self.unlink(idx);
            self.push_front(idx);
        }
        self.slots[idx as usize].entry.as_mut().map(|(_, v)| v)
    }

    /// Inserts or refreshes `key`, promoting it to the MRU head.
    ///
    /// Returns `Some((victim_key, victim_value))` if the map was full and the LRU tail was
    /// evicted; otherwise returns `None`.
    ///
    /// # Panics
    /// Panics only if the internal open-addressing index invariant is violated.
    pub fn insert(&mut self, key: K, value: V) -> Option<(K, V)> {
        if let Some(pos) = self.find_index_pos(&key) {
            let idx = self.index_slots[pos];
            if let Some((_, existing_val)) = &mut self.slots[idx as usize].entry {
                *existing_val = value;
            }
            if self.head != idx {
                self.unlink(idx);
                self.push_front(idx);
            }
            return None;
        }

        let (idx, evicted) = if self.free_top > 0 {
            self.free_top -= 1;
            (self.free_list[self.free_top], None)
        } else {
            let victim_idx = self.tail;
            debug_assert_ne!(victim_idx, NONE_IDX);
            let victim_pos = {
                let (victim_key, _) = self.slots[victim_idx as usize]
                    .entry
                    .as_ref()
                    .expect("evicted FixedLruMap slot missing entry");
                self.find_index_pos(victim_key)
                    .expect("evicted FixedLruMap slot missing from index")
            };
            self.remove_from_index(victim_pos);
            self.unlink(victim_idx);
            let evicted_entry = self.slots[victim_idx as usize]
                .entry
                .take()
                .expect("evicted FixedLruMap slot missing entry");
            self.len -= 1;
            (victim_idx, Some(evicted_entry))
        };

        self.insert_into_index(idx, &key);
        self.slots[idx as usize] = LruSlot {
            entry: Some((key, value)),
            prev: NONE_IDX,
            next: NONE_IDX,
        };
        self.len += 1;
        self.push_front(idx);
        evicted
    }

    /// Removes `key` from the map, returning its stored value if present.
    ///
    /// # Panics
    /// Panics only if the internal open-addressing index invariant is violated.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos];
        self.remove_from_index(pos);
        self.unlink(idx);
        let (_, value) = self.slots[idx as usize]
            .entry
            .take()
            .expect("removed FixedLruMap slot missing entry");
        self.slots[idx as usize] = LruSlot::default();
        self.free_list[self.free_top] = idx;
        self.free_top += 1;
        self.len -= 1;
        Some(value)
    }

    /// Returns a reference to the least-recently-used entry at the tail, if non-empty.
    #[inline]
    pub fn peek_lru(&self) -> Option<(&K, &V)> {
        if self.tail == NONE_IDX {
            return None;
        }
        let (key, value) = self.slots[self.tail as usize].entry.as_ref()?;
        Some((key, value))
    }

    /// Removes and returns the least-recently-used entry at the tail, if non-empty.
    ///
    /// # Panics
    /// Panics only if the internal open-addressing index invariant is violated.
    pub fn pop_lru(&mut self) -> Option<(K, V)> {
        if self.tail == NONE_IDX {
            return None;
        }
        let idx = self.tail;
        let pos = {
            let (key, _) = self.slots[idx as usize]
                .entry
                .as_ref()
                .expect("LRU tail slot missing entry");
            self.find_index_pos(key)
                .expect("LRU tail slot missing from FixedLruMap index")
        };
        self.remove_from_index(pos);
        self.unlink(idx);
        let entry = self.slots[idx as usize]
            .entry
            .take()
            .expect("LRU tail slot missing entry");
        self.slots[idx as usize] = LruSlot::default();
        self.free_list[self.free_top] = idx;
        self.free_top += 1;
        self.len -= 1;
        Some(entry)
    }

    /// Pops up to `max_steps` LRU tail entries while `should_reap(key, value)` returns `true`.
    ///
    /// Stops at the first tail entry that does not satisfy `should_reap`.
    pub fn reap_lru_while(
        &mut self,
        max_steps: usize,
        mut should_reap: impl FnMut(&K, &V) -> bool,
    ) -> usize {
        let mut reaped = 0usize;
        while reaped < max_steps {
            let Some((k, v)) = self.peek_lru() else {
                break;
            };
            if !should_reap(k, v) {
                break;
            }
            let _ = self.pop_lru();
            reaped += 1;
        }
        reaped
    }

    /// Iterates live entries from MRU head to LRU tail in `O(len)` time.
    #[inline]
    pub const fn iter(&self) -> FixedLruIter<'_, K, V, S> {
        FixedLruIter {
            map: self,
            cur: self.head,
        }
    }

    #[inline]
    fn bucket_for_key(&self, key: &K) -> usize {
        #[expect(clippy::cast_possible_truncation)]
        let bucket = (self.hasher.hash_one(key) as usize) & self.index_mask;
        bucket
    }

    fn find_index_pos(&self, key: &K) -> Option<usize> {
        let mut pos = self.bucket_for_key(key);
        loop {
            let slot_idx = self.index_slots[pos];
            if slot_idx == NONE_IDX {
                return None;
            }
            if let Some((slot_key, _)) = &self.slots[slot_idx as usize].entry
                && slot_key == key
            {
                return Some(pos);
            }
            pos = (pos + 1) & self.index_mask;
        }
    }

    fn insert_into_index(&mut self, slot_idx: u32, key: &K) {
        let mut pos = self.bucket_for_key(key);
        loop {
            if self.index_slots[pos] == NONE_IDX {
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
            if slot_idx == NONE_IDX {
                self.index_slots[hole] = NONE_IDX;
                return;
            }
            let (slot_key, _) = self.slots[slot_idx as usize]
                .entry
                .as_ref()
                .expect("indexed FixedLruMap slot missing entry");
            let ideal = self.bucket_for_key(slot_key);
            let dist_next = next.wrapping_sub(ideal) & mask;
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            if dist_hole < dist_next {
                self.index_slots[hole] = slot_idx;
                hole = next;
            }
            next = (next + 1) & mask;
        }
    }

    fn push_front(&mut self, idx: u32) {
        let slot = &mut self.slots[idx as usize];
        slot.prev = NONE_IDX;
        slot.next = self.head;
        if self.head == NONE_IDX {
            self.tail = idx;
        } else {
            self.slots[self.head as usize].prev = idx;
        }
        self.head = idx;
    }

    fn unlink(&mut self, idx: u32) {
        let prev = self.slots[idx as usize].prev;
        let next = self.slots[idx as usize].next;
        if prev == NONE_IDX {
            self.head = next;
        } else {
            self.slots[prev as usize].next = next;
        }
        if next == NONE_IDX {
            self.tail = prev;
        } else {
            self.slots[next as usize].prev = prev;
        }
        let slot = &mut self.slots[idx as usize];
        slot.prev = NONE_IDX;
        slot.next = NONE_IDX;
    }
}

impl<'a, K: Eq + Hash, V, S: BuildHasher> IntoIterator for &'a FixedLruMap<K, V, S> {
    type Item = (&'a K, &'a V);
    type IntoIter = FixedLruIter<'a, K, V, S>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Iterator visiting [`FixedLruMap`] entries from MRU head to LRU tail.
#[derive(Clone, Debug)]
pub struct FixedLruIter<'a, K, V, S = RandomState> {
    map: &'a FixedLruMap<K, V, S>,
    cur: u32,
}

impl<'a, K, V, S> Iterator for FixedLruIter<'a, K, V, S> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.cur == NONE_IDX {
            return None;
        }
        let slot = &self.map.slots[self.cur as usize];
        self.cur = slot.next;
        let (key, value) = slot.entry.as_ref()?;
        Some((key, value))
    }
}

#[cfg(test)]
mod tests {
    use core::hash::Hasher;
    use std::collections::HashMap;

    use super::*;

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    struct CollidingKey(u32);

    #[derive(Default)]
    struct LowBitHasher(u64);

    impl Hasher for LowBitHasher {
        fn write(&mut self, bytes: &[u8]) {
            if let Some(&first) = bytes.first() {
                self.0 = u64::from(first & 1);
            }
        }

        fn write_u32(&mut self, i: u32) {
            // Force heavy linear-probe collisions to stress backward-shift deletion.
            self.0 = u64::from(i & 1);
        }

        fn finish(&self) -> u64 {
            self.0
        }
    }

    #[derive(Clone, Copy, Debug, Default)]
    struct LowBitBuildHasher;

    impl BuildHasher for LowBitBuildHasher {
        type Hasher = LowBitHasher;

        fn build_hasher(&self) -> Self::Hasher {
            LowBitHasher::default()
        }
    }

    fn assert_invariants<K: Eq + Hash, V, S: BuildHasher>(map: &FixedLruMap<K, V, S>) {
        let occupied = map.index_slots.iter().filter(|&&s| s != NONE_IDX).count();
        assert_eq!(occupied, map.len);
        assert_eq!(map.free_top + map.len, map.capacity());

        let mut forward = Vec::with_capacity(map.len);
        let mut cur = map.head;
        let mut prev = NONE_IDX;
        while cur != NONE_IDX {
            assert_eq!(map.slots[cur as usize].prev, prev);
            forward.push(cur);
            assert!(forward.len() <= map.len);
            prev = cur;
            cur = map.slots[cur as usize].next;
        }
        assert_eq!(prev, map.tail);
        assert_eq!(forward.len(), map.len);

        let mut backward = Vec::with_capacity(map.len);
        let mut cur = map.tail;
        let mut next = NONE_IDX;
        while cur != NONE_IDX {
            assert_eq!(map.slots[cur as usize].next, next);
            backward.push(cur);
            assert!(backward.len() <= map.len);
            next = cur;
            cur = map.slots[cur as usize].prev;
        }
        assert_eq!(next, map.head);
        backward.reverse();
        assert_eq!(forward, backward);

        for &idx in &forward {
            let (k, _) = map.slots[idx as usize]
                .entry
                .as_ref()
                .expect("live slot missing entry");
            let pos = map.find_index_pos(k).expect("live key missing");
            assert_eq!(map.index_slots[pos], idx);
        }
        for &free_idx in &map.free_list[..map.free_top] {
            assert!(map.slots[free_idx as usize].entry.is_none());
        }
    }

    #[test]
    fn supports_non_default_keys_and_values() {
        #[derive(Debug, PartialEq, Eq, Hash)]
        struct NoDefaultKey(u32);
        #[derive(Debug, PartialEq, Eq)]
        struct NoDefaultVal(u32);

        let mut map = FixedLruMap::new(2);
        assert!(map.insert(NoDefaultKey(1), NoDefaultVal(10)).is_none());
        assert!(map.insert(NoDefaultKey(2), NoDefaultVal(20)).is_none());
        assert_eq!(
            map.insert(NoDefaultKey(3), NoDefaultVal(30)),
            Some((NoDefaultKey(1), NoDefaultVal(10)))
        );
        assert_eq!(map.get(&NoDefaultKey(2)), Some(&NoDefaultVal(20)));
        assert_eq!(map.remove(&NoDefaultKey(2)), Some(NoDefaultVal(20)));
        assert_eq!(map.pop_lru(), Some((NoDefaultKey(3), NoDefaultVal(30))));
        assert_invariants(&map);
    }

    #[test]
    fn capacity_one_update_get_vs_touch_and_pop_reap() {
        let mut single = FixedLruMap::new(1);
        assert!(single.is_empty());
        assert_eq!(single.capacity(), 1);
        assert!(single.insert(CollidingKey(1), 10).is_none());
        assert!(single.insert(CollidingKey(1), 20).is_none());
        assert_eq!(single.get(&CollidingKey(1)), Some(&20));
        assert_eq!(
            single.insert(CollidingKey(2), 30),
            Some((CollidingKey(1), 20))
        );
        assert_eq!(single.pop_lru(), Some((CollidingKey(2), 30)));
        assert!(single.is_empty());
        assert_eq!(single.pop_lru(), None);
        assert_invariants(&single);

        let mut map = FixedLruMap::new(4);
        for i in 1u32..=4 {
            assert!(map.insert(CollidingKey(i), i * 10).is_none());
        }
        // `get` must NOT change order; `get_touch` promotes key 1 to MRU.
        assert_eq!(map.get(&CollidingKey(1)), Some(&10));
        assert_eq!(map.peek_lru(), Some((&CollidingKey(1), &10)));
        assert_eq!(map.get_touch(&CollidingKey(1)), Some(&mut 10));
        assert_eq!(
            map.iter().map(|(k, v)| (k.0, *v)).collect::<Vec<_>>(),
            vec![(1, 10), (4, 40), (3, 30), (2, 20)]
        );
        // Reaping tail stops at first entry failing the predicate.
        let reaped = map.reap_lru_while(3, |_k, &v| v >= 20);
        assert_eq!(reaped, 3);
        assert_eq!(map.len(), 1);
        assert_eq!(map.peek_lru(), Some((&CollidingKey(1), &10)));
        assert_invariants(&map);
    }

    #[test]
    fn randomized_collision_churn_matches_reference_lru() {
        const CAP: usize = 32;
        let mut map = FixedLruMap::with_hasher(CAP, LowBitBuildHasher);
        let mut model: HashMap<CollidingKey, u32> = HashMap::new();
        let mut order: Vec<CollidingKey> = Vec::new(); // front = LRU, back = MRU
        let mut rng: u64 = 0xdead_beef_cafe_babe;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for step in 0u32..4_000 {
            let k = CollidingKey((next() % 80) as u32);
            match next() % 10 {
                0..=4 => {
                    let evicted = map.insert(k, step);
                    if let Some(pos) = order.iter().position(|x| *x == k) {
                        assert!(evicted.is_none());
                        order.remove(pos);
                        order.push(k);
                        model.insert(k, step);
                    } else {
                        if order.len() == CAP {
                            let victim_k = order.remove(0);
                            let victim_v = model.remove(&victim_k).unwrap();
                            assert_eq!(evicted, Some((victim_k, victim_v)));
                        } else {
                            assert!(evicted.is_none());
                        }
                        order.push(k);
                        model.insert(k, step);
                    }
                }
                5..=6 => {
                    let got = map.get_touch(&k).copied();
                    assert_eq!(got, model.get(&k).copied());
                    if got.is_some() {
                        let pos = order.iter().position(|x| *x == k).unwrap();
                        order.remove(pos);
                        order.push(k);
                    }
                }
                _ => {
                    let removed = map.remove(&k);
                    assert_eq!(removed, model.remove(&k));
                    if removed.is_some() {
                        let pos = order.iter().position(|x| *x == k).unwrap();
                        order.remove(pos);
                    }
                }
            }
            assert_eq!(map.len(), model.len());
            if step % 100 == 0 {
                assert_invariants(&map);
            }
        }
        assert_invariants(&map);
    }
}
