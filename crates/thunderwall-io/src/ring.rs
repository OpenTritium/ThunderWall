//! Safe lock-free single-producer/single-consumer descriptor ring mirroring
//! Linux `AF_XDP` ring semantics (`producer`/`consumer`/`flags` + power-of-two slots).
//!
//! Cursor arithmetic uses `wrapping_add` / `wrapping_sub` so `u32` wraparound across
//! `u32::MAX -> 0` is handled seamlessly without branching.

use std::fmt;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

use crate::afxdp_abi::XDP_RING_NEED_WAKEUP;

/// Error returned when constructing a [`DescRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingError {
    /// Ring capacity must be a non-zero power of two that fits in `usize`.
    InvalidCapacity(u32),
}

impl fmt::Display for RingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCapacity(cap) => {
                write!(
                    f,
                    "ring capacity {cap} must be a non-zero power of two fitting in usize"
                )
            }
        }
    }
}

impl std::error::Error for RingError {}

/// Safe lock-free SPSC ring storing 64-bit descriptors (`FQ`/`CQ` addresses or packed values).
///
/// The producer side calls [`Self::reserve`], [`Self::write_slot`], and [`Self::commit`];
/// the consumer side calls [`Self::peek`], [`Self::read_slot`], and [`Self::release`].
/// Cached cursors use `AtomicU32` with `Relaxed` ordering so the ring is `Sync` with zero
/// `unsafe` code while preserving exact SPSC single-writer semantics.
#[derive(Debug)]
pub struct DescRing {
    capacity: u32,
    mask: u32,
    producer: AtomicU32,
    consumer: AtomicU32,
    flags: AtomicU32,
    prod_cached_prod: AtomicU32,
    prod_cached_cons: AtomicU32,
    cons_cached_prod: AtomicU32,
    cons_cached_cons: AtomicU32,
    slots: Box<[AtomicU64]>,
}

impl DescRing {
    /// Creates a new ring with `capacity` descriptor slots starting at cursor `0`.
    ///
    /// # Errors
    /// Returns [`RingError::InvalidCapacity`] if `capacity` is not a non-zero power of two
    /// or does not fit in `usize`.
    pub fn new(capacity: u32) -> Result<Self, RingError> {
        Self::with_initial_cursor(capacity, 0)
    }

    /// Creates a new ring with `capacity` descriptor slots and all cursors initialized to
    /// `initial_cursor` (useful for deterministic `u32` wraparound tests).
    ///
    /// # Errors
    /// Returns [`RingError::InvalidCapacity`] if `capacity` is not a non-zero power of two
    /// or does not fit in `usize`.
    pub fn with_initial_cursor(capacity: u32, initial_cursor: u32) -> Result<Self, RingError> {
        if !capacity.is_power_of_two() {
            return Err(RingError::InvalidCapacity(capacity));
        }
        let slot_count =
            usize::try_from(capacity).map_err(|_| RingError::InvalidCapacity(capacity))?;
        let mut slots = Vec::with_capacity(slot_count);
        slots.resize_with(slot_count, || AtomicU64::new(0));
        Ok(Self {
            capacity,
            mask: capacity - 1,
            producer: AtomicU32::new(initial_cursor),
            consumer: AtomicU32::new(initial_cursor),
            flags: AtomicU32::new(0),
            prod_cached_prod: AtomicU32::new(initial_cursor),
            prod_cached_cons: AtomicU32::new(initial_cursor),
            cons_cached_prod: AtomicU32::new(initial_cursor),
            cons_cached_cons: AtomicU32::new(initial_cursor),
            slots: slots.into_boxed_slice(),
        })
    }

    /// Returns the total number of descriptor slots in the ring.
    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Returns the raw ring `flags` word.
    pub fn flags(&self) -> u32 {
        self.flags.load(Ordering::Acquire)
    }

    /// Returns `true` if `XDP_RING_NEED_WAKEUP` is set in ring `flags`.
    ///
    /// Issues a `SeqCst` fence beforehand so callers checking wakeup immediately after
    /// [`Self::commit`] or [`Self::release`] cannot suffer store-load reordering against
    /// a kernel-side flag update.
    pub fn needs_wakeup(&self) -> bool {
        fence(Ordering::SeqCst);
        (self.flags.load(Ordering::Relaxed) & XDP_RING_NEED_WAKEUP) != 0
    }

    /// Sets or clears the `XDP_RING_NEED_WAKEUP` bit (for kernel-side simulation in tests).
    pub fn set_need_wakeup(&self, need: bool) {
        if need {
            self.flags.fetch_or(XDP_RING_NEED_WAKEUP, Ordering::Release);
        } else {
            self.flags
                .fetch_and(!XDP_RING_NEED_WAKEUP, Ordering::Release);
        }
        fence(Ordering::SeqCst);
    }

    /// Returns the published producer cursor (`Acquire`).
    pub fn producer_index(&self) -> u32 {
        self.producer.load(Ordering::Acquire)
    }

    /// Returns the published consumer cursor (`Acquire`).
    pub fn consumer_index(&self) -> u32 {
        self.consumer.load(Ordering::Acquire)
    }

    /// Reserves `n` contiguous slots on the producer side (all-or-nothing).
    ///
    /// Returns `Some(start_idx)` when at least `n` free slots are available, advancing the
    /// producer's local cached cursor so consecutive reservations before [`Self::commit`]
    /// do not overlap. Returns `None` if fewer than `n` slots are free or `n > capacity`.
    pub fn reserve(&self, n: u32) -> Option<u32> {
        if n > self.capacity {
            return None;
        }
        let prod = self.prod_cached_prod.load(Ordering::Relaxed);
        if n == 0 {
            return Some(prod);
        }
        let mut cons = self.prod_cached_cons.load(Ordering::Relaxed);
        let mut free = self.capacity.wrapping_sub(prod.wrapping_sub(cons));
        if free < n {
            cons = self.consumer.load(Ordering::Acquire);
            self.prod_cached_cons.store(cons, Ordering::Relaxed);
            free = self.capacity.wrapping_sub(prod.wrapping_sub(cons));
            if free < n {
                return None;
            }
        }
        self.prod_cached_prod
            .store(prod.wrapping_add(n), Ordering::Relaxed);
        Some(prod)
    }

    /// Writes a descriptor value into the slot corresponding to wrapping cursor `idx`.
    ///
    /// Callers must only write indices obtained from [`Self::reserve`] and before calling
    /// [`Self::commit`] for those indices.
    pub fn write_slot(&self, idx: u32, desc: u64) {
        self.slots[(idx & self.mask) as usize].store(desc, Ordering::Relaxed);
    }

    /// Publishes `n` previously reserved slots to the consumer (`Release`).
    ///
    /// # Panics
    /// Panics if `n` exceeds the number of reserved-but-uncommitted slots.
    pub fn commit(&self, n: u32) {
        let prod = self.producer.load(Ordering::Relaxed);
        let reserved = self.prod_cached_prod.load(Ordering::Relaxed);
        let pending = reserved.wrapping_sub(prod);
        assert!(
            n <= pending,
            "cannot commit {n} slots when only {pending} are reserved"
        );
        self.producer.store(prod.wrapping_add(n), Ordering::Release);
    }

    /// Peeks up to `max` committed slots on the consumer side.
    ///
    /// Returns `(start_idx, count)` where `count <= max`, advancing the consumer's local
    /// cached cursor so subsequent peeks before [`Self::release`] see disjoint slots.
    pub fn peek(&self, max: u32) -> (u32, u32) {
        let cons = self.cons_cached_cons.load(Ordering::Relaxed);
        if max == 0 {
            return (cons, 0);
        }
        let mut prod = self.cons_cached_prod.load(Ordering::Relaxed);
        let mut available = prod.wrapping_sub(cons);
        if available < max {
            prod = self.producer.load(Ordering::Acquire);
            self.cons_cached_prod.store(prod, Ordering::Relaxed);
            available = prod.wrapping_sub(cons);
        }
        let count = available.min(max);
        self.cons_cached_cons
            .store(cons.wrapping_add(count), Ordering::Relaxed);
        (cons, count)
    }

    /// Reads the descriptor value at wrapping cursor `idx`.
    ///
    /// Callers must only read indices returned by [`Self::peek`] and before calling
    /// [`Self::release`] for those indices.
    pub fn read_slot(&self, idx: u32) -> u64 {
        self.slots[(idx & self.mask) as usize].load(Ordering::Relaxed)
    }

    /// Releases `n` previously peeked slots back to the producer (`Release`).
    ///
    /// # Panics
    /// Panics if `n` exceeds the number of peeked-but-unreleased slots.
    pub fn release(&self, n: u32) {
        let cons = self.consumer.load(Ordering::Relaxed);
        let peeked = self.cons_cached_cons.load(Ordering::Relaxed);
        let pending = peeked.wrapping_sub(cons);
        assert!(
            n <= pending,
            "cannot release {n} slots when only {pending} are peeked"
        );
        self.consumer.store(cons.wrapping_add(n), Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn rejects_invalid_capacities() {
        for bad in [0, 3, 6, 100] {
            let err = RingError::InvalidCapacity(bad);
            assert_eq!(DescRing::new(bad).unwrap_err(), err);
            assert_ne!(err.to_string(), "");
        }
    }

    #[test]
    fn basic_reserve_commit_peek_release_and_boundaries() {
        let ring = DescRing::new(4).expect("valid ring");
        assert_eq!(ring.capacity(), 4);
        assert_eq!(ring.producer_index(), 0);
        assert_eq!(ring.consumer_index(), 0);
        assert_eq!(ring.reserve(5), None);
        assert_eq!(ring.reserve(0), Some(0));
        assert_eq!(ring.peek(4), (0, 0));
        assert_eq!(ring.peek(0), (0, 0));

        // Two consecutive reservations before one commit must stay disjoint.
        let r1 = ring.reserve(2).expect("reserve 2");
        let r2 = ring.reserve(2).expect("reserve remaining 2");
        assert_eq!(r1, 0);
        assert_eq!(r2, 2);
        assert_eq!(ring.reserve(1), None);

        for i in 0..4u32 {
            ring.write_slot(r1.wrapping_add(i), u64::from(i + 10));
        }
        // Not visible until committed.
        assert_eq!(ring.peek(4), (0, 0));
        ring.commit(2);
        assert_eq!(ring.producer_index(), 2);

        // Consumer sees first 2; commit remaining 2 and confirm peek refreshes when available < max.
        let (c1, n1) = ring.peek(1);
        assert_eq!((c1, n1), (0, 1));
        assert_eq!(ring.read_slot(c1), 10);
        ring.commit(2);
        assert_eq!(ring.producer_index(), 4);

        let (c2, n2) = ring.peek(4);
        assert_eq!((c2, n2), (1, 3));
        assert_eq!(
            (0..n2)
                .map(|i| ring.read_slot(c2.wrapping_add(i)))
                .collect::<Vec<_>>(),
            vec![11, 12, 13]
        );
        // Slots still held by consumer until release.
        assert_eq!(ring.reserve(1), None);
        ring.release(n1 + n2);
        assert_eq!(ring.consumer_index(), 4);
        assert!(ring.reserve(4).is_some());
    }

    #[test]
    fn wakeup_flag_toggles_cleanly() {
        let ring = DescRing::new(8).expect("valid ring");
        assert!(!ring.needs_wakeup());
        assert_eq!(ring.flags(), 0);
        ring.set_need_wakeup(true);
        assert!(ring.needs_wakeup());
        assert_eq!(ring.flags(), XDP_RING_NEED_WAKEUP);
        ring.set_need_wakeup(false);
        assert!(!ring.needs_wakeup());
        assert_eq!(ring.flags(), 0);
    }

    #[test]
    #[should_panic(expected = "cannot commit")]
    fn over_commit_panics() {
        let ring = DescRing::new(4).expect("valid ring");
        let _ = ring.reserve(1).expect("reserve 1");
        ring.commit(2);
    }

    #[test]
    #[should_panic(expected = "cannot release")]
    fn over_release_panics() {
        let ring = DescRing::new(4).expect("valid ring");
        let idx = ring.reserve(1).expect("reserve 1");
        ring.write_slot(idx, 42);
        ring.commit(1);
        let (_, n) = ring.peek(1);
        assert_eq!(n, 1);
        ring.release(2);
    }

    #[test]
    fn synthetic_u32_wraparound_from_max_minus_five() {
        let start = u32::MAX - 5;
        let ring = DescRing::with_initial_cursor(8, start).expect("valid ring");
        assert_eq!(ring.producer_index(), start);
        assert_eq!(ring.consumer_index(), start);

        // Fill across the u32::MAX -> 0 boundary: 6 slots then 2 slots.
        let p1 = ring.reserve(6).expect("reserve 6");
        assert_eq!(p1, start);
        for i in 0..6u32 {
            ring.write_slot(p1.wrapping_add(i), u64::from(100 + i));
        }
        ring.commit(6);
        assert_eq!(ring.producer_index(), 0);
        assert_eq!(ring.reserve(3), None);

        let p2 = ring.reserve(2).expect("reserve 2 after wrap");
        assert_eq!(p2, 0);
        ring.write_slot(p2, 106);
        ring.write_slot(p2.wrapping_add(1), 107);
        ring.commit(2);
        assert_eq!(ring.producer_index(), 2);
        assert_eq!(ring.reserve(1), None);

        // Drain 5 slots (stops right at u32::MAX), refill 5, then drain remaining 8.
        let (c1, n1) = ring.peek(5);
        assert_eq!((c1, n1), (start, 5));
        let first_five: Vec<u64> = (0..n1)
            .map(|i| ring.read_slot(c1.wrapping_add(i)))
            .collect();
        assert_eq!(first_five, vec![100, 101, 102, 103, 104]);
        ring.release(5);
        assert_eq!(ring.consumer_index(), u32::MAX);

        let p3 = ring.reserve(5).expect("reserve 5 across boundary");
        assert_eq!(p3, 2);
        for i in 0..5u32 {
            ring.write_slot(p3.wrapping_add(i), u64::from(108 + i));
        }
        ring.commit(5);
        assert_eq!(ring.producer_index(), 7);

        let (c2, n2) = ring.peek(8);
        assert_eq!((c2, n2), (u32::MAX, 8));
        let next_eight: Vec<u64> = (0..n2)
            .map(|i| ring.read_slot(c2.wrapping_add(i)))
            .collect();
        assert_eq!(next_eight, vec![105, 106, 107, 108, 109, 110, 111, 112]);
        ring.release(8);
        assert_eq!(ring.consumer_index(), 7);
        assert_eq!(ring.peek(1), (7, 0));
    }

    #[test]
    fn concurrent_two_thread_spsc_stress_with_wraparound() {
        const TOTAL: u64 = 200_000;
        let ring = Arc::new(DescRing::with_initial_cursor(64, u32::MAX - 100).expect("valid ring"));
        let prod_ring = Arc::clone(&ring);
        let cons_ring = Arc::clone(&ring);

        let producer = thread::spawn(move || {
            let mut next = 0u64;
            while next < TOTAL {
                let batch = ((TOTAL - next).min(7)) as u32;
                if let Some(idx) = prod_ring.reserve(batch) {
                    for i in 0..batch {
                        prod_ring.write_slot(idx.wrapping_add(i), next + u64::from(i));
                    }
                    prod_ring.commit(batch);
                    next += u64::from(batch);
                } else {
                    thread::yield_now();
                }
            }
        });

        let consumer = thread::spawn(move || {
            let mut expected = 0u64;
            while expected < TOTAL {
                let (idx, count) = cons_ring.peek(11);
                if count == 0 {
                    thread::yield_now();
                    continue;
                }
                for i in 0..count {
                    assert_eq!(cons_ring.read_slot(idx.wrapping_add(i)), expected);
                    expected += 1;
                }
                cons_ring.release(count);
            }
        });

        producer.join().expect("producer thread panicked");
        consumer.join().expect("consumer thread panicked");
        assert_eq!(ring.producer_index(), ring.consumer_index());
    }
}
