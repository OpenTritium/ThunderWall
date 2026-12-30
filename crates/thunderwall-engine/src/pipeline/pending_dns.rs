//! Fixed-capacity intrusive-LRU table tracking in-flight DNS queries.

use thunderwall_dpi::hash::fnv1a_64;

use super::types::NONE_IDX;

pub(super) type PendingDnsKey = ([u8; 16], u16, u16);

#[derive(Clone, Copy)]
pub(super) struct PendingDnsQuery {
    pub(super) qname_hash: u64,
    pub(super) expire_sec: u32,
}

#[derive(Clone, Copy)]
struct PendingDnsSlot {
    key: PendingDnsKey,
    qname_hash: u64,
    expire_sec: u32,
    prev: u32,
    next: u32,
}

impl Default for PendingDnsSlot {
    fn default() -> Self {
        Self {
            key: ([0u8; 16], 0, 0),
            qname_hash: 0,
            expire_sec: 0,
            prev: NONE_IDX,
            next: NONE_IDX,
        }
    }
}

/// Fixed-capacity, zero-allocation-after-init pending DNS query table using open addressing
/// with backward-shift deletion and an intrusive recency list (oldest at tail, newest at head).
pub(super) struct PendingDnsTable {
    slots: Box<[PendingDnsSlot]>,
    index_slots: Box<[u32]>,
    index_mask: usize,
    free_list: Box<[u32]>,
    free_top: usize,
    len: usize,
    head: u32,
    tail: u32,
}

impl PendingDnsTable {
    pub(super) fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "PendingDnsTable capacity must be at least 1");
        assert!(
            capacity <= (u32::MAX - 1) as usize,
            "PendingDnsTable capacity exceeds u32 index space"
        );
        let index_len = capacity
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .expect("PendingDnsTable index size overflow");
        let slots = vec![PendingDnsSlot::default(); capacity].into_boxed_slice();
        let index_slots = vec![NONE_IDX; index_len].into_boxed_slice();
        let free_list: Box<[u32]> = (0..capacity).rev().map(|idx| idx as u32).collect();
        Self {
            slots,
            index_slots,
            index_mask: index_len - 1,
            free_list,
            free_top: capacity,
            len: 0,
            head: NONE_IDX,
            tail: NONE_IDX,
        }
    }

    #[inline]
    pub(super) const fn len(&self) -> usize {
        self.len
    }

    /// Inserts or refreshes `key`. Returns `true` if a live (unexpired) entry was evicted.
    pub(super) fn insert(
        &mut self,
        key: PendingDnsKey,
        qname_hash: u64,
        expire_sec: u32,
        now_sec: u32,
    ) -> bool {
        if let Some(pos) = self.find_index_pos(&key) {
            let idx = self.index_slots[pos];
            self.slots[idx as usize].qname_hash = qname_hash;
            self.slots[idx as usize].expire_sec = expire_sec;
            if self.head != idx {
                self.unlink(idx);
                self.push_front(idx);
            }
            return false;
        }

        let (idx, evicted_live) = if self.free_top > 0 {
            self.free_top -= 1;
            (self.free_list[self.free_top], false)
        } else {
            let victim_idx = self.tail;
            debug_assert_ne!(victim_idx, NONE_IDX);
            let victim = self.slots[victim_idx as usize];
            let evicted_live = victim.expire_sec >= now_sec;
            let victim_pos = self
                .find_index_pos(&victim.key)
                .expect("evicted PendingDnsTable slot missing from index");
            self.remove_from_index(victim_pos);
            self.unlink(victim_idx);
            self.len -= 1;
            (victim_idx, evicted_live)
        };

        self.slots[idx as usize] = PendingDnsSlot {
            key,
            qname_hash,
            expire_sec,
            prev: NONE_IDX,
            next: NONE_IDX,
        };
        self.len += 1;
        self.insert_into_index(idx, &key);
        self.push_front(idx);
        evicted_live
    }

    pub(super) fn remove(&mut self, key: &PendingDnsKey) -> Option<PendingDnsQuery> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos];
        let slot = self.slots[idx as usize];
        self.remove_from_index(pos);
        self.unlink(idx);
        self.slots[idx as usize] = PendingDnsSlot::default();
        self.free_list[self.free_top] = idx;
        self.free_top += 1;
        self.len -= 1;
        Some(PendingDnsQuery {
            qname_hash: slot.qname_hash,
            expire_sec: slot.expire_sec,
        })
    }

    #[inline]
    pub(super) fn bucket_for_key(&self, key: &PendingDnsKey) -> usize {
        (hash_pending_dns_key(key) as usize) & self.index_mask
    }

    pub(super) fn find_index_pos(&self, key: &PendingDnsKey) -> Option<usize> {
        let mut pos = self.bucket_for_key(key);
        loop {
            let slot_idx = self.index_slots[pos];
            if slot_idx == NONE_IDX {
                return None;
            }
            if &self.slots[slot_idx as usize].key == key {
                return Some(pos);
            }
            pos = (pos + 1) & self.index_mask;
        }
    }

    pub(super) fn insert_into_index(&mut self, slot_idx: u32, key: &PendingDnsKey) {
        let mut pos = self.bucket_for_key(key);
        loop {
            if self.index_slots[pos] == NONE_IDX {
                self.index_slots[pos] = slot_idx;
                return;
            }
            pos = (pos + 1) & self.index_mask;
        }
    }

    pub(super) fn remove_from_index(&mut self, mut hole: usize) {
        let mask = self.index_mask;
        let mut next = (hole + 1) & mask;
        loop {
            let slot_idx = self.index_slots[next];
            if slot_idx == NONE_IDX {
                self.index_slots[hole] = NONE_IDX;
                return;
            }
            let ideal = self.bucket_for_key(&self.slots[slot_idx as usize].key);
            let dist_next = next.wrapping_sub(ideal) & mask;
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            if dist_hole < dist_next {
                self.index_slots[hole] = slot_idx;
                hole = next;
            }
            next = (next + 1) & mask;
        }
    }

    pub(super) fn push_front(&mut self, idx: u32) {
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

    pub(super) fn unlink(&mut self, idx: u32) {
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

#[inline]
fn hash_pending_dns_key(key: &PendingDnsKey) -> u64 {
    let mut buf = [0u8; 20];
    buf[..16].copy_from_slice(&key.0);
    buf[16..18].copy_from_slice(&key.1.to_ne_bytes());
    buf[18..20].copy_from_slice(&key.2.to_ne_bytes());
    fnv1a_64(&buf)
}
