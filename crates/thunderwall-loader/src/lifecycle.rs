//! Fixed-capacity bidirectional TCP control-packet confirmation tracker.
//!
//! Prevents single-packet spoofed `FIN`/`RST`/`SYN` packets from tearing down an offloaded
//! `ALLOW_FLOW_MAP` entry: a state transition fires only after the opposite direction confirms.

use std::collections::HashMap;

use thunderwall_common::CanonicalFlowKey;

/// Shortened TTL applied to `ALLOW_FLOW_MAP` once both peers confirm graceful close.
pub const CLOSING_TTL_SEC: u32 = 5;
/// Maximum lifetime of an unconfirmed one-sided `SYN`/`FIN`/`RST` marker.
const PENDING_CTRL_TTL_SEC: u32 = 10;

/// TCP flag bits relevant to lifecycle confirmation.
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

/// Action requested for L0 `ALLOW_FLOW_MAP` and L1 `InspectionPipeline`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleAction {
    /// Wait for the opposite peer to confirm.
    None,
    /// Both peers confirmed close (`FIN`/`RST`); shrink L0 entry to `FLOW_STATE_CLOSING` + `ttl_sec`.
    MarkClosing {
        flow_key: CanonicalFlowKey,
        ttl_sec: u32,
    },
    /// Both peers confirmed a new TCP handshake (`SYN` + `SYN-ACK`) on an old 5-tuple;
    /// remove from `ALLOW_FLOW_MAP` and reset L1 flow state for fresh DPI.
    ResetToProbing { flow_key: CanonicalFlowKey },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingKind {
    Close,
    Syn,
}

#[derive(Clone, Copy, Debug)]
struct PendingCtrl {
    kind: PendingKind,
    is_forward: bool,
    expire_sec: u32,
}

/// Bounded map tracking unconfirmed one-sided TCP control signals per canonical flow.
#[derive(Debug)]
pub struct LifecycleTracker {
    capacity: usize,
    entries: HashMap<CanonicalFlowKey, PendingCtrl>,
    order: Vec<CanonicalFlowKey>,
}

impl LifecycleTracker {
    /// Creates a bounded tracker retaining at most `capacity` unconfirmed entries.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::with_capacity(capacity),
            order: Vec::with_capacity(capacity),
        }
    }

    /// Processes a TCP control packet (`SYN`, `FIN`, or `RST`) observed on an offloaded flow.
    pub fn on_tcp_ctrl(
        &mut self,
        flow_key: CanonicalFlowKey,
        is_forward: bool,
        tcp_flags: u8,
        now_sec: u32,
    ) -> LifecycleAction {
        let has_rst = (tcp_flags & TCP_RST) != 0;
        let has_fin = (tcp_flags & TCP_FIN) != 0;
        let has_syn = (tcp_flags & TCP_SYN) != 0;
        let has_ack = (tcp_flags & TCP_ACK) != 0;

        let incoming = if has_rst || has_fin {
            Some(PendingKind::Close)
        } else if has_syn {
            Some(PendingKind::Syn)
        } else {
            None
        };
        let Some(kind) = incoming else {
            return LifecycleAction::None;
        };

        // Never treat a lone ACK-less `SYN` as confirming a previous `SYN` from the other side
        // unless it matches a simultaneous open or `SYN-ACK`; both `SYN` and `SYN-ACK` from the
        // opposite direction confirm 5-tuple reuse.
        let is_syn_ack = has_syn && has_ack;
        let _ = is_syn_ack;

        if let Some(prev) = self.entries.get(&flow_key).copied()
            && prev.expire_sec >= now_sec
            && prev.is_forward != is_forward
            && prev.kind == kind
        {
            self.remove(&flow_key);
            return match kind {
                PendingKind::Close => LifecycleAction::MarkClosing {
                    flow_key,
                    ttl_sec: CLOSING_TTL_SEC,
                },
                PendingKind::Syn => LifecycleAction::ResetToProbing { flow_key },
            };
        }

        // Only a pure `SYN` initiates a `Syn` reuse probe; a lone unsolicited `SYN-ACK` is ignored.
        if kind == PendingKind::Syn && has_ack {
            return LifecycleAction::None;
        }

        self.record(
            flow_key,
            PendingCtrl {
                kind,
                is_forward,
                expire_sec: now_sec.saturating_add(PENDING_CTRL_TTL_SEC),
            },
            now_sec,
        );
        LifecycleAction::None
    }

    /// Number of unconfirmed pending control markers currently tracked.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn remove(&mut self, key: &CanonicalFlowKey) {
        self.entries.remove(key);
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.swap_remove(pos);
        }
    }

    fn record(&mut self, key: CanonicalFlowKey, val: PendingCtrl, now_sec: u32) {
        if self.capacity == 0 {
            return;
        }
        if let Some(slot) = self.entries.get_mut(&key) {
            *slot = val;
            return;
        }
        if self.entries.len() >= self.capacity {
            // Reclaim expired entries first, otherwise drop oldest inserted entry.
            let mut idx = 0;
            while idx < self.order.len() {
                let k = self.order[idx];
                if self.entries.get(&k).is_some_and(|e| e.expire_sec < now_sec) {
                    self.entries.remove(&k);
                    self.order.swap_remove(idx);
                } else {
                    idx += 1;
                }
            }
            while self.entries.len() >= self.capacity && !self.order.is_empty() {
                let victim = self.order.remove(0);
                self.entries.remove(&victim);
            }
        }
        self.entries.insert(key, val);
        self.order.push(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16) -> CanonicalFlowKey {
        CanonicalFlowKey::from_ipv4([10, 0, 0, 1], [93, 184, 216, 34], port, 443, 6, 0).0
    }

    #[test]
    fn spoofed_one_sided_fin_or_rst_does_not_close_flow() {
        let mut tr = LifecycleTracker::new(16);
        let k = key(50000);
        assert_eq!(tr.on_tcp_ctrl(k, true, TCP_FIN, 10), LifecycleAction::None);
        assert_eq!(
            tr.on_tcp_ctrl(k, true, TCP_FIN | TCP_ACK, 11),
            LifecycleAction::None
        );
        assert_eq!(tr.on_tcp_ctrl(k, true, TCP_RST, 12), LifecycleAction::None);
        assert_eq!(tr.len(), 1);
    }

    #[test]
    fn bidirectional_fin_and_fin_ack_marks_closing_and_clears_tracker() {
        let mut tr = LifecycleTracker::new(16);
        let k = key(50001);
        assert_eq!(
            tr.on_tcp_ctrl(k, true, TCP_FIN | TCP_ACK, 10),
            LifecycleAction::None
        );
        assert_eq!(
            tr.on_tcp_ctrl(k, false, TCP_FIN | TCP_ACK, 11),
            LifecycleAction::MarkClosing {
                flow_key: k,
                ttl_sec: CLOSING_TTL_SEC,
            }
        );
        assert!(tr.is_empty());
    }

    #[test]
    fn bidirectional_syn_and_syn_ack_resets_to_probing_while_unsolicited_syn_ack_ignored() {
        let mut tr = LifecycleTracker::new(16);
        let k = key(50002);
        // Unsolicited SYN-ACK must not arm or reset anything.
        assert_eq!(
            tr.on_tcp_ctrl(k, false, TCP_SYN | TCP_ACK, 10),
            LifecycleAction::None
        );
        assert!(tr.is_empty());

        // Client pure SYN followed by server SYN-ACK confirms 5-tuple reuse.
        assert_eq!(tr.on_tcp_ctrl(k, true, TCP_SYN, 10), LifecycleAction::None);
        assert_eq!(
            tr.on_tcp_ctrl(k, false, TCP_SYN | TCP_ACK, 11),
            LifecycleAction::ResetToProbing { flow_key: k }
        );
        assert!(tr.is_empty());
    }

    #[test]
    fn mismatched_kind_or_expired_marker_does_not_confirm() {
        let mut tr = LifecycleTracker::new(16);
        let k = key(50003);
        assert_eq!(tr.on_tcp_ctrl(k, true, TCP_FIN, 10), LifecycleAction::None);
        // Opposite SYN-ACK must NOT confirm a pending FIN.
        assert_eq!(
            tr.on_tcp_ctrl(k, false, TCP_SYN | TCP_ACK, 11),
            LifecycleAction::None
        );
        // Wait past 10s TTL: stale FIN must NOT confirm a later FIN.
        assert_eq!(tr.on_tcp_ctrl(k, true, TCP_FIN, 10), LifecycleAction::None);
        assert_eq!(
            tr.on_tcp_ctrl(k, false, TCP_FIN | TCP_ACK, 25),
            LifecycleAction::None
        );
        // New peer FIN armed at t=25 IS confirmed by reply at t=26.
        assert_eq!(
            tr.on_tcp_ctrl(k, true, TCP_FIN | TCP_ACK, 26),
            LifecycleAction::MarkClosing {
                flow_key: k,
                ttl_sec: CLOSING_TTL_SEC,
            }
        );
    }

    #[test]
    fn bounded_capacity_reclaims_expired_and_oldest_entries() {
        let mut tr = LifecycleTracker::new(2);
        let k1 = key(1001);
        let k2 = key(1002);
        let k3 = key(1003);
        assert_eq!(tr.on_tcp_ctrl(k1, true, TCP_FIN, 10), LifecycleAction::None);
        assert_eq!(tr.on_tcp_ctrl(k2, true, TCP_FIN, 10), LifecycleAction::None);
        assert_eq!(tr.on_tcp_ctrl(k3, true, TCP_FIN, 11), LifecycleAction::None);
        assert_eq!(tr.len(), 2);
        // k1 was evicted as oldest, so opposite FIN for k1 does not confirm.
        assert_eq!(
            tr.on_tcp_ctrl(k1, false, TCP_FIN, 12),
            LifecycleAction::None
        );
    }
}
