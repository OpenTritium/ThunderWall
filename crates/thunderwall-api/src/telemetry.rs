//! Dual-priority telemetry ring and `FLOW_STATS_MAP` interim-update tracker.
//!
//! This crate intentionally carries zero external dependencies and zero `unsafe` code, so
//! [`DualTelemetryRing`] uses bounded fixed-capacity rings guarded by `std::sync::Mutex` and
//! accessed via `try_lock()` on the producer side to guarantee data-plane producers never
//! block under contention. Production builds can swap in a lock-free `rtrb` backend behind a
//! future crate feature without changing the event model.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::control::Action;

/// Numerator of the low-priority telemetry shed watermark (`3/4 = 75%`).
pub const LOW_PRIO_SHED_NUM: usize = 3;

/// Denominator of the low-priority telemetry shed watermark (`3/4 = 75%`).
pub const LOW_PRIO_SHED_DEN: usize = 4;

/// Default byte delta threshold for emitting `FlowInterimUpdate` (10 MiB).
pub const INTERIM_BYTES_THRESHOLD: u64 = 10 * 1024 * 1024;

/// Default elapsed-time threshold for emitting `FlowInterimUpdate` (60 seconds).
pub const INTERIM_INTERVAL_SEC: u64 = 60;

/// Flow closure reason emitted in `FlowSummary.close_reason`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CloseReason {
    #[default]
    Unspecified,
    IdleTimeout,
    Fin,
    Rst,
    Evicted,
    OverrideBlocked,
    LruEvicted,
}

impl CloseReason {
    /// Returns the canonical wire string matching `proto/thunderwall/v1/engine.proto`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "",
            Self::IdleTimeout => "idle_timeout",
            Self::Fin => "fin",
            Self::Rst => "rst",
            Self::Evicted => "evicted",
            Self::OverrideBlocked => "override_blocked",
            Self::LruEvicted => "lru_evicted",
        }
    }
}

/// Directional 5-tuple metadata carried inside [`FlowEventKind::Verdict`].
///
/// Unlike `CanonicalFlowKey`, `src_ip`/`src_port` always identify the deciding packet's source.
/// For `ip_version == 4`, IPv4 octets occupy bytes `[0..4]` and `[4..16]` are zeroed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TelemetryFlowKey {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub vlan_id: u16,
    pub ip_proto: u8,
    pub ip_version: u8,
}

/// Compact, zero-allocation flow lifecycle payload matching `FlowEvent.payload`.
#[derive(Clone, Debug, PartialEq)]
pub enum FlowEventKind {
    Verdict {
        policy_version: Option<Arc<str>>,
        key: Option<TelemetryFlowKey>,
        action: Action,
        rule_index: Option<u32>,
        app_proto_id: u16,
        sni_hash: u64,
        etld1_hash: u64,
        dns_qname_hash: u64,
        ja4_hash: u64,
        tls_has_ech: bool,
        dns_valid_proto: bool,
        dns_qtype: u16,
        dns_label_max_len: u8,
        dns_rcode: u8,
        fet_yes: bool,
        evasion_confidence: f32,
        evasion_signals: u32,
    },
    InterimUpdate {
        total_packets: u64,
        total_bytes: u64,
        duration_sec: u32,
    },
    Summary {
        final_action: Action,
        total_packets: u64,
        total_bytes: u64,
        duration_sec: u32,
        close_reason: CloseReason,
    },
}

/// Compact telemetry event matching `thunderwall.engine.v1.FlowEvent`.
#[derive(Clone, Debug, PartialEq)]
pub struct FlowEventRecord {
    pub flow_id: u64,
    pub timestamp_unix_ms: u64,
    pub kind: FlowEventKind,
}

/// Batched telemetry output matching `thunderwall.engine.v1.FlowEventBatch`.
#[derive(Clone, Debug, PartialEq)]
pub struct FlowEventBatch {
    pub sequence: u64,
    pub events: Vec<FlowEventRecord>,
    pub dropped_low_prio_since_last: u64,
    pub dropped_high_prio_since_last: u64,
}

impl FlowEventBatch {
    const fn empty() -> Self {
        Self {
            sequence: 0,
            events: Vec::new(),
            dropped_high_prio_since_last: 0,
            dropped_low_prio_since_last: 0,
        }
    }
}

fn drain_queue<T>(queue: &Mutex<FixedRing<T>>, events: &mut Vec<T>, max_batch: usize) {
    if events.len() >= max_batch {
        return;
    }
    let mut queue = queue.lock().unwrap_or_else(PoisonError::into_inner);
    let count = queue.len().min(max_batch - events.len());
    events.reserve(count);
    for _ in 0..count {
        if let Some(evt) = queue.pop() {
            events.push(evt);
        }
    }
}

/// Each worker is the sole producer for its own pair of rings. Core 0 owns
/// a separate ring for map statistics. Only the RPC consumer merges them.
#[derive(Debug)]
pub struct TelemetryHub {
    workers: Box<[Arc<DualTelemetryRing>]>,
    control: DualTelemetryRing,
    cursor: AtomicU64,
}

impl TelemetryHub {
    /// The capacity is per priority and per producer. The control ring
    /// carries only low-priority statistics.
    pub fn new(worker_count: usize, capacity: usize) -> Self {
        let workers = (0..worker_count)
            .map(|_| Arc::new(DualTelemetryRing::new(capacity, capacity)))
            .collect();
        Self {
            workers,
            control: DualTelemetryRing::new(0, capacity),
            cursor: AtomicU64::new(0),
        }
    }

    pub fn workers(&self) -> &[Arc<DualTelemetryRing>] {
        &self.workers
    }

    pub const fn control(&self) -> &DualTelemetryRing {
        &self.control
    }

    /// Drain high priority across all sources before low priority. Rotate
    /// the first source each batch and leave sequence assignment to the
    /// single RPC publisher, including for drop-only batches.
    pub fn drain_batch(&self, max_batch: usize) -> FlowEventBatch {
        let mut batch = FlowEventBatch::empty();
        let count = self.workers.len() + 1;
        let start = (self.cursor.fetch_add(1, Ordering::Relaxed) % count as u64) as usize;
        let sources = || {
            (0..count).map(|offset| {
                self.workers
                    .get((start + offset) % count)
                    .map_or(&self.control, Arc::as_ref)
            })
        };
        for ring in sources() {
            ring.drain_high(&mut batch, max_batch);
            ring.take_drops(&mut batch);
        }
        for ring in sources() {
            if batch.events.len() == max_batch {
                break;
            }
            ring.drain_low(&mut batch, max_batch);
        }
        batch
    }
}

/// Pre-allocated bounded ring buffer with zero `unsafe` and zero heap growth after creation.
#[derive(Debug)]
struct FixedRing<T> {
    slots: Box<[Option<T>]>,
    head: usize,
    len: usize,
}

impl<T> FixedRing<T> {
    fn new(capacity: usize) -> Self {
        let mut slots = Vec::with_capacity(capacity);
        slots.resize_with(capacity, || None);
        Self {
            slots: slots.into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    fn capacity(&self) -> usize {
        self.slots.len()
    }

    fn len(&self) -> usize {
        self.len
    }

    fn push(&mut self, value: T) -> bool {
        let cap = self.capacity();
        if self.len == cap {
            return false;
        }
        let rem = cap - self.head;
        let tail = if self.len < rem {
            self.head + self.len
        } else {
            self.len - rem
        };
        self.slots[tail] = Some(value);
        self.len += 1;
        true
    }

    fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.slots[self.head].take();
        self.head += 1;
        if self.head == self.capacity() {
            self.head = 0;
        }
        self.len -= 1;
        item
    }
}

/// Overflow-free check equivalent to `len * LOW_PRIO_SHED_DEN > capacity * LOW_PRIO_SHED_NUM`.
const fn exceeds_low_prio_watermark(len: usize, capacity: usize) -> bool {
    if capacity == 0 {
        return true;
    }
    let threshold = (capacity / LOW_PRIO_SHED_DEN) * LOW_PRIO_SHED_NUM
        + ((capacity % LOW_PRIO_SHED_DEN) * LOW_PRIO_SHED_NUM) / LOW_PRIO_SHED_DEN;
    len > threshold
}

/// Dual-priority telemetry queue protecting `DROP`/alert/`Unknown` events from conventional
/// `ALLOW` floods.
///
/// Pure-Rust zero-`unsafe` implementation backed by fixed-capacity rings and `try_lock()` on
/// producers so the data plane never blocks on contention.
#[derive(Debug)]
pub struct DualTelemetryRing {
    high: Mutex<FixedRing<FlowEventRecord>>,
    low: Mutex<FixedRing<FlowEventRecord>>,
    high_capacity: usize,
    low_capacity: usize,
    dropped_high_total: AtomicU64,
    dropped_low_total: AtomicU64,
    dropped_high_pending: AtomicU64,
    dropped_low_pending: AtomicU64,
    next_sequence: AtomicU64,
}

impl DualTelemetryRing {
    /// Creates a dual-priority ring with exact fixed slot counts for high- and low-priority
    /// traffic.
    pub fn new(high_capacity: usize, low_capacity: usize) -> Self {
        Self {
            high: Mutex::new(FixedRing::new(high_capacity)),
            low: Mutex::new(FixedRing::new(low_capacity)),
            high_capacity,
            low_capacity,
            dropped_high_total: AtomicU64::new(0),
            dropped_low_total: AtomicU64::new(0),
            dropped_high_pending: AtomicU64::new(0),
            dropped_low_pending: AtomicU64::new(0),
            next_sequence: AtomicU64::new(1),
        }
    }

    /// Enqueues a high-priority event (`DROP` / alert / `Unknown`) up to 100% ring capacity.
    ///
    /// Never blocks; returns `false` and increments high-priority drop counters when full or
    /// when `try_lock()` observes contention.
    pub fn push_high(&self, evt: FlowEventRecord) -> bool {
        let Ok(mut ring) = self.high.try_lock() else {
            self.record_drop_high();
            return false;
        };
        if ring.push(evt) {
            true
        } else {
            self.record_drop_high();
            false
        }
    }

    /// Enqueues a low-priority event (conventional `ALLOW` verdict).
    ///
    /// Sheds immediately whenever occupancy is strictly above 75% (`len * 4 > capacity * 3`),
    /// incrementing low-priority drop counters without blocking the producer.
    pub fn push_low(&self, evt: FlowEventRecord) -> bool {
        let Ok(mut ring) = self.low.try_lock() else {
            self.record_drop_low();
            return false;
        };
        if exceeds_low_prio_watermark(ring.len(), ring.capacity()) || !ring.push(evt) {
            self.record_drop_low();
            return false;
        }
        true
    }

    /// Drains up to `max_batch` events, prioritizing the high-priority ring before the
    /// low-priority ring, and resets per-batch drop deltas while preserving cumulative totals.
    pub fn drain_batch(&self, max_batch: usize) -> FlowEventBatch {
        let mut batch = FlowEventBatch::empty();
        self.drain_high(&mut batch, max_batch);
        self.drain_low(&mut batch, max_batch);
        self.take_drops(&mut batch);
        batch.sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed);
        batch
    }

    fn drain_high(&self, batch: &mut FlowEventBatch, max_batch: usize) {
        drain_queue(&self.high, &mut batch.events, max_batch);
    }

    fn drain_low(&self, batch: &mut FlowEventBatch, max_batch: usize) {
        drain_queue(&self.low, &mut batch.events, max_batch);
    }

    fn take_drops(&self, batch: &mut FlowEventBatch) {
        batch.dropped_high_prio_since_last = batch
            .dropped_high_prio_since_last
            .saturating_add(self.dropped_high_pending.swap(0, Ordering::AcqRel));
        batch.dropped_low_prio_since_last = batch
            .dropped_low_prio_since_last
            .saturating_add(self.dropped_low_pending.swap(0, Ordering::AcqRel));
    }

    /// Returns the fixed capacity of the high-priority ring.
    pub fn high_capacity(&self) -> usize {
        self.high_capacity
    }

    /// Returns the fixed capacity of the low-priority ring.
    pub fn low_capacity(&self) -> usize {
        self.low_capacity
    }

    /// Returns the current number of buffered high-priority events.
    pub fn high_len(&self) -> usize {
        self.high
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns the current number of buffered low-priority events.
    pub fn low_len(&self) -> usize {
        self.low
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns cumulative high-priority events dropped since creation.
    pub fn dropped_high_total(&self) -> u64 {
        self.dropped_high_total.load(Ordering::Acquire)
    }

    /// Returns cumulative low-priority events dropped since creation.
    pub fn dropped_low_total(&self) -> u64 {
        self.dropped_low_total.load(Ordering::Acquire)
    }

    fn record_drop_high(&self) {
        self.dropped_high_total.fetch_add(1, Ordering::Relaxed);
        self.dropped_high_pending.fetch_add(1, Ordering::Release);
    }

    fn record_drop_low(&self) {
        self.dropped_low_total.fetch_add(1, Ordering::Relaxed);
        self.dropped_low_pending.fetch_add(1, Ordering::Release);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TrackedFlow {
    observed_packets: u64,
    observed_bytes: u64,
    seen_scan: u64,
    last_emit_bytes: u64,
    last_emit_sec: u64,
    first_seen_sec: u64,
}

/// Fixed-capacity tracker emitting `InterimUpdate` and `Summary` records from periodic
/// `FLOW_STATS_MAP` scans. State grows on demand up to the configured bound.
#[derive(Debug)]
pub struct StatsDeltaTracker {
    flows: HashMap<u64, TrackedFlow>,
    max_flows: usize,
    bytes_threshold: u64,
    interval_sec: u64,
    overflow_drops: u64,
    scan: u64,
}

impl StatsDeltaTracker {
    /// Creates a tracker using the architecture defaults (10 MiB byte delta or 60 s elapsed).
    pub fn new(max_flows: usize) -> Self {
        Self::with_thresholds(max_flows, INTERIM_BYTES_THRESHOLD, INTERIM_INTERVAL_SEC)
    }

    /// Creates a tracker with explicit interim-update thresholds.
    pub fn with_thresholds(max_flows: usize, bytes_threshold: u64, interval_sec: u64) -> Self {
        Self {
            flows: HashMap::new(),
            max_flows,
            bytes_threshold,
            interval_sec,
            overflow_drops: 0,
            scan: 0,
        }
    }

    /// Records the latest cumulative counters for `flow_id` and emits an `InterimUpdate` when
    /// at least `bytes_threshold` bytes have elapsed since the previous emit or at least
    /// `interval_sec` seconds have passed.
    pub fn observe(
        &mut self,
        flow_id: u64,
        total_packets: u64,
        total_bytes: u64,
        now_sec: u64,
    ) -> Option<FlowEventRecord> {
        let baseline = TrackedFlow {
            observed_packets: total_packets,
            observed_bytes: total_bytes,
            seen_scan: self.scan,
            last_emit_bytes: total_bytes,
            last_emit_sec: now_sec,
            first_seen_sec: now_sec,
        };
        let Some(state) = self.flows.get_mut(&flow_id) else {
            if self.flows.len() >= self.max_flows {
                self.overflow_drops = self.overflow_drops.saturating_add(1);
                return None;
            }
            self.flows.insert(flow_id, baseline);
            return None;
        };
        if total_packets < state.observed_packets || total_bytes < state.observed_bytes {
            // A reused map key starts a new lifetime. Counters can regress
            // even when they are still above the previous emission baseline.
            *state = baseline;
            return None;
        }
        state.observed_packets = total_packets;
        state.observed_bytes = total_bytes;
        state.seen_scan = self.scan;
        let byte_delta = total_bytes.saturating_sub(state.last_emit_bytes);
        let elapsed_sec = now_sec.saturating_sub(state.last_emit_sec);
        if byte_delta < self.bytes_threshold && elapsed_sec < self.interval_sec {
            return None;
        }

        state.last_emit_bytes = total_bytes;
        state.last_emit_sec = now_sec;
        let duration_sec = saturating_duration_u32(now_sec, state.first_seen_sec);

        Some(FlowEventRecord {
            flow_id,
            timestamp_unix_ms: now_sec.saturating_mul(1_000),
            kind: FlowEventKind::InterimUpdate {
                total_packets,
                total_bytes,
                duration_sec,
            },
        })
    }

    /// Retire keys absent from two consecutive full scans. Never call on a
    /// failed or partial scan. Missing statistics are not flow close events.
    pub fn finish_complete_scan(&mut self) -> usize {
        let before = self.flows.len();
        let scan = self.scan;
        self.flows
            .retain(|_, flow| scan.wrapping_sub(flow.seen_scan) < 2);
        self.scan = self.scan.wrapping_add(1);
        before - self.flows.len()
    }

    /// Removes `flow_id` from active tracking and emits its final `Summary` record.
    pub fn close(
        &mut self,
        flow_id: u64,
        final_action: Action,
        total_packets: u64,
        total_bytes: u64,
        now_sec: u64,
        close_reason: CloseReason,
    ) -> FlowEventRecord {
        let first_seen_sec = self
            .flows
            .remove(&flow_id)
            .map_or(now_sec, |state| state.first_seen_sec);
        let duration_sec = saturating_duration_u32(now_sec, first_seen_sec);

        FlowEventRecord {
            flow_id,
            timestamp_unix_ms: now_sec.saturating_mul(1_000),
            kind: FlowEventKind::Summary {
                final_action,
                total_packets,
                total_bytes,
                duration_sec,
                close_reason,
            },
        }
    }

    /// Returns the number of currently tracked active flows.
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Returns `true` when no flows are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Returns the fixed maximum number of tracked flows.
    pub fn capacity(&self) -> usize {
        self.max_flows
    }

    /// Returns how many new flows could not be inserted because the tracker was at capacity.
    pub fn overflow_drops(&self) -> u64 {
        self.overflow_drops
    }
}

fn saturating_duration_u32(now_sec: u64, first_seen_sec: u64) -> u32 {
    u32::try_from(now_sec.saturating_sub(first_seen_sec)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_verdict(flow_id: u64, action: Action) -> FlowEventRecord {
        FlowEventRecord {
            flow_id,
            timestamp_unix_ms: flow_id * 10,
            kind: FlowEventKind::Verdict {
                policy_version: None,
                key: None,
                action,
                rule_index: Some(7),
                app_proto_id: 443,
                sni_hash: 0x1234,
                etld1_hash: 0x5678,
                dns_qname_hash: 0,
                ja4_hash: 0x9abc,
                tls_has_ech: false,
                dns_valid_proto: false,
                dns_qtype: 0,
                dns_label_max_len: 0,
                dns_rcode: 0,
                fet_yes: false,
                evasion_confidence: 0.0,
                evasion_signals: 0,
            },
        }
    }

    #[test]
    fn low_prio_sheds_strictly_above_75_percent_while_high_prio_accepts_full_capacity() {
        let ring = DualTelemetryRing::new(8, 8);

        // Occupancy 0..=6 has len * 4 <= 8 * 3 (24), so pushes 1..=7 succeed (ending at 7/8 = 87.5%).
        for i in 1..=7 {
            assert!(
                ring.push_low(sample_verdict(i, Action::Allow)),
                "low-prio push {i} should succeed before strictly exceeding 75%"
            );
        }
        assert_eq!(ring.low_len(), 7);
        assert_eq!(ring.dropped_low_total(), 0);

        // At len = 7, 7 * 4 = 28 > 24 so low-prio sheds immediately even though 1 slot remains free.
        assert!(!ring.push_low(sample_verdict(8, Action::Allow)));
        assert!(!ring.push_low(sample_verdict(9, Action::Allow)));
        assert_eq!(ring.low_len(), 7);
        assert_eq!(ring.dropped_low_total(), 2);

        // High-prio ring accepts all 8 slots (100% capacity) and only drops the 9th.
        for i in 101..=108 {
            assert!(
                ring.push_high(sample_verdict(i, Action::Drop)),
                "high-prio push {i} should succeed up to 100% capacity"
            );
        }
        assert_eq!(ring.high_len(), 8);
        assert!(!ring.push_high(sample_verdict(109, Action::Drop)));
        assert_eq!(ring.dropped_high_total(), 1);

        // First batch drains high-prio before low-prio and reports exact drop deltas.
        let batch1 = ring.drain_batch(10);
        assert_eq!(batch1.sequence, 1);
        assert_eq!(batch1.dropped_high_prio_since_last, 1);
        assert_eq!(batch1.dropped_low_prio_since_last, 2);
        let ids1: Vec<u64> = batch1.events.iter().map(|e| e.flow_id).collect();
        assert_eq!(ids1, vec![101, 102, 103, 104, 105, 106, 107, 108, 1, 2]);

        // Second batch drains remaining low-prio events and resets drop deltas without losing totals.
        let batch2 = ring.drain_batch(10);
        assert_eq!(batch2.sequence, 2);
        assert_eq!(batch2.dropped_high_prio_since_last, 0);
        assert_eq!(batch2.dropped_low_prio_since_last, 0);
        let ids2: Vec<u64> = batch2.events.iter().map(|e| e.flow_id).collect();
        assert_eq!(ids2, vec![3, 4, 5, 6, 7]);
        assert_eq!(ring.dropped_high_total(), 1);
        assert_eq!(ring.dropped_low_total(), 2);
    }

    #[test]
    fn watermark_handles_non_multiple_of_four_and_zero_capacity() {
        assert!(!exceeds_low_prio_watermark(0, 5));
        assert!(!exceeds_low_prio_watermark(3, 5));
        assert!(exceeds_low_prio_watermark(4, 5));
        assert!(exceeds_low_prio_watermark(0, 0));

        let empty = DualTelemetryRing::new(0, 0);
        assert!(!empty.push_high(sample_verdict(1, Action::Drop)));
        assert!(!empty.push_low(sample_verdict(2, Action::Allow)));
        let batch = empty.drain_batch(4);
        assert_eq!(batch.events.len(), 0);
        assert_eq!(batch.dropped_high_prio_since_last, 1);
        assert_eq!(batch.dropped_low_prio_since_last, 1);
    }

    #[test]
    fn ring_wraparound_preserves_fifo_order() {
        let ring = DualTelemetryRing::new(4, 4);
        assert!(ring.push_high(sample_verdict(1, Action::Drop)));
        assert!(ring.push_high(sample_verdict(2, Action::Drop)));
        assert!(ring.push_high(sample_verdict(3, Action::Drop)));
        let b1 = ring.drain_batch(2);
        assert_eq!(
            b1.events.iter().map(|e| e.flow_id).collect::<Vec<_>>(),
            vec![1, 2]
        );

        assert!(ring.push_high(sample_verdict(4, Action::Drop)));
        assert!(ring.push_high(sample_verdict(5, Action::Drop)));
        assert!(ring.push_high(sample_verdict(6, Action::Drop)));
        let b2 = ring.drain_batch(4);
        assert_eq!(
            b2.events.iter().map(|e| e.flow_id).collect::<Vec<_>>(),
            vec![3, 4, 5, 6]
        );
    }

    #[test]
    fn stats_delta_tracker_emits_at_exact_byte_and_time_thresholds_and_closes() {
        let mut tracker = StatsDeltaTracker::new(2);

        // Initial observation establishes baseline without emitting.
        assert_eq!(tracker.observe(42, 10, 1_000, 100), None);
        assert_eq!(tracker.len(), 1);

        // Strictly below both thresholds (10 MiB - 1 byte, 59 s).
        assert_eq!(
            tracker.observe(42, 50, 1_000 + INTERIM_BYTES_THRESHOLD - 1, 159),
            None
        );

        // Exact 10 MiB delta triggers InterimUpdate even before 60 s.
        let by_bytes = tracker
            .observe(42, 55, 1_000 + INTERIM_BYTES_THRESHOLD, 159)
            .expect("emit on exact 10 MiB delta");
        assert_eq!(by_bytes.flow_id, 42);
        assert_eq!(by_bytes.timestamp_unix_ms, 159_000);
        assert_eq!(
            by_bytes.kind,
            FlowEventKind::InterimUpdate {
                total_packets: 55,
                total_bytes: 1_000 + INTERIM_BYTES_THRESHOLD,
                duration_sec: 59,
            }
        );

        // After emitting at t=159, t=218 (59 s elapsed) with small byte delta does not emit.
        assert_eq!(
            tracker.observe(42, 56, 1_000 + INTERIM_BYTES_THRESHOLD + 64, 218),
            None
        );

        // Exact 60 s elapsed triggers InterimUpdate even with small byte delta.
        let by_time = tracker
            .observe(42, 57, 1_000 + INTERIM_BYTES_THRESHOLD + 128, 219)
            .expect("emit on exact 60 s elapsed");
        assert_eq!(
            by_time.kind,
            FlowEventKind::InterimUpdate {
                total_packets: 57,
                total_bytes: 1_000 + INTERIM_BYTES_THRESHOLD + 128,
                duration_sec: 119,
            }
        );

        // Capacity enforcement stops unbounded map growth.
        assert_eq!(tracker.observe(99, 1, 64, 220), None);
        assert_eq!(tracker.observe(100, 1, 64, 220), None);
        assert_eq!(tracker.len(), 2);
        assert_eq!(tracker.overflow_drops(), 1);

        // Closing removes state and emits Summary with total duration from first_seen_sec.
        let summary = tracker.close(
            42,
            Action::Allow,
            80,
            1_000 + INTERIM_BYTES_THRESHOLD + 512,
            250,
            CloseReason::Fin,
        );
        assert_eq!(tracker.len(), 1);
        assert_eq!(summary.timestamp_unix_ms, 250_000);
        assert_eq!(
            summary.kind,
            FlowEventKind::Summary {
                final_action: Action::Allow,
                total_packets: 80,
                total_bytes: 1_000 + INTERIM_BYTES_THRESHOLD + 512,
                duration_sec: 150,
                close_reason: CloseReason::Fin,
            }
        );
        assert_eq!(CloseReason::Fin.as_str(), "fin");

        // Closing an untracked flow still emits a valid zero-duration Summary.
        let untracked = tracker.close(777, Action::Drop, 3, 180, 260, CloseReason::OverrideBlocked);
        assert_eq!(
            untracked.kind,
            FlowEventKind::Summary {
                final_action: Action::Drop,
                total_packets: 3,
                total_bytes: 180,
                duration_sec: 0,
                close_reason: CloseReason::OverrideBlocked,
            }
        );
    }

    #[test]
    fn telemetry_flow_key_roundtrips_through_dual_ring() {
        let mut src_ip = [0u8; 16];
        src_ip[..4].copy_from_slice(&[198, 51, 100, 9]);
        let mut dst_ip = [0u8; 16];
        dst_ip[..4].copy_from_slice(&[10, 0, 0, 2]);
        let key = TelemetryFlowKey {
            src_ip,
            dst_ip,
            src_port: 54_321,
            dst_port: 80,
            vlan_id: 10,
            ip_proto: 6,
            ip_version: 4,
        };
        let ring = DualTelemetryRing::new(4, 4);
        assert!(ring.push_high(FlowEventRecord {
            flow_id: 99,
            timestamp_unix_ms: 1_234,
            kind: FlowEventKind::Verdict {
                policy_version: None,
                key: Some(key),
                action: Action::Drop,
                rule_index: Some(3),
                app_proto_id: 0,
                sni_hash: 0,
                etld1_hash: 0,
                dns_qname_hash: 0xabcd_ef01_2345_6789,
                ja4_hash: 0,
                tls_has_ech: false,
                dns_valid_proto: true,
                dns_qtype: 16,
                dns_label_max_len: 32,
                dns_rcode: 3,
                fet_yes: false,
                evasion_confidence: 0.0,
                evasion_signals: 0x10,
            },
        }));
        let batch = ring.drain_batch(4);
        assert_eq!(batch.events.len(), 1);
        match batch.events[0].kind {
            FlowEventKind::Verdict {
                key: got_key,
                dns_qname_hash,
                dns_qtype,
                dns_label_max_len,
                dns_rcode,
                evasion_signals,
                ..
            } => {
                assert_eq!(got_key, Some(key));
                assert_eq!(dns_qname_hash, 0xabcd_ef01_2345_6789);
                assert_eq!(dns_qtype, 16);
                assert_eq!(dns_label_max_len, 32);
                assert_eq!(dns_rcode, 3);
                assert_eq!(evasion_signals, 0x10);
            }
            ref other => panic!("expected Verdict, got {other:?}"),
        }
    }
    #[test]
    fn hub_prioritizes_across_workers_and_attributes_drops_to_the_producer() {
        let hub = TelemetryHub::new(2, 2);
        let a = &hub.workers()[0];
        let b = &hub.workers()[1];
        assert!(a.push_low(sample_verdict(1, Action::Allow)));
        assert!(hub.control().push_low(sample_verdict(2, Action::Allow)));
        assert!(b.push_high(sample_verdict(3, Action::Drop)));
        assert!(b.push_high(sample_verdict(4, Action::Drop)));
        assert!(!b.push_high(sample_verdict(5, Action::Drop)));
        let first = hub.drain_batch(1);
        assert_eq!(first.events[0].flow_id, 3);
        assert_eq!(first.dropped_high_prio_since_last, 1);
        assert_eq!(a.dropped_high_total(), 0);
        assert_eq!(b.dropped_high_total(), 1);
        let second = hub.drain_batch(3);
        assert_eq!(
            second.events.iter().map(|e| e.flow_id).collect::<Vec<_>>(),
            [4, 2, 1]
        );
        assert_eq!(second.dropped_high_prio_since_last, 0);
        assert_eq!(hub.drain_batch(8).events.len(), 0);
    }

    #[test]
    fn hub_rotates_busy_producers_and_keeps_one_consumer_sequence() {
        let hub = TelemetryHub::new(3, 4);
        std::thread::scope(|scope| {
            for (source, ring) in hub.workers().iter().enumerate() {
                scope.spawn(move || {
                    for n in 0..4 {
                        assert!(
                            ring.push_high(sample_verdict(source as u64 * 10 + n, Action::Drop))
                        );
                    }
                });
            }
        });
        for expected in [0, 10, 20] {
            let batch = hub.drain_batch(1);
            assert_eq!(batch.events[0].flow_id, expected);
            assert_eq!(batch.sequence, 0);
            assert_eq!(batch.dropped_high_prio_since_last, 0);
        }
        assert_eq!(hub.drain_batch(16).events.len(), 9);
    }
    #[test]
    fn missing_stats_need_two_completed_scans_and_capacity_recovers() {
        let mut tracker = StatsDeltaTracker::new(4);
        for id in 0..4 {
            assert_eq!(tracker.observe(id, 1, 1, 0), None);
        }
        assert_eq!(tracker.finish_complete_scan(), 0);
        for id in 4..8 {
            assert_eq!(tracker.observe(id, 1, 1, 10), None);
        }
        assert_eq!(tracker.finish_complete_scan(), 0);
        assert_eq!(tracker.overflow_drops(), 4);
        assert_eq!(tracker.finish_complete_scan(), 4);
        for id in 4..8 {
            assert_eq!(tracker.observe(id, 1, 1, 20), None);
        }
        assert_eq!(tracker.finish_complete_scan(), 0);
        for id in 4..8 {
            assert!(tracker.observe(id, 2, 2, 81).is_some());
        }
        assert_eq!(tracker.len(), 4);
    }

    #[test]
    fn counter_regression_before_first_emission_restarts_the_lifetime() {
        let mut tracker = StatsDeltaTracker::new(1);
        assert_eq!(tracker.observe(5, 1, 10, 1), None);
        assert_eq!(tracker.observe(5, 10, 100, 2), None);
        assert_eq!(tracker.observe(5, 2, 50, 61), None);
        assert_eq!(tracker.observe(5, 3, 51, 120), None);
        assert!(matches!(
            tracker.observe(5, 4, 52, 121).unwrap().kind,
            FlowEventKind::InterimUpdate {
                duration_sec: 60,
                ..
            }
        ));
    }
}
