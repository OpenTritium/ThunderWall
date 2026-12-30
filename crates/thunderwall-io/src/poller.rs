//! Adaptive `poll(2)` state machine replacing `io_uring` for `AF_XDP` workers.
//!
//! Under load, the worker stays in busy-poll mode for low tail latency. After
//! `idle_spin_limit` empty iterations, it yields to `poll(2)` waiting on
//! [`POLLIN_BIT`] only, adding [`POLLOUT_BIT`] **only** when the TX ring is full
//! to prevent the classic `POLLOUT` 100% idle CPU spin bug.

/// Linux `POLLIN` event mask (`asm-generic/poll.h`).
pub const POLLIN_BIT: i16 = 0x0001;
/// Linux `POLLOUT` event mask (`asm-generic/poll.h`).
pub const POLLOUT_BIT: i16 = 0x0004;
/// Default number of consecutive empty iterations before sleeping in `poll(2)`.
pub const DEFAULT_IDLE_SPIN_LIMIT: u32 = 1024;
/// Default `poll(2)` sleep timeout in milliseconds.
pub const DEFAULT_POLL_TIMEOUT_MS: i32 = 10;

/// Decision produced by [`AdaptivePoller::on_iteration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollAction {
    /// Continue busy-polling in userspace without entering the kernel.
    BusyPoll,
    /// Block in `poll(2)` with the returned `events` bitmask and `timeout_ms`.
    Sleep { events: i16, timeout_ms: i32 },
}

/// Pure state machine governing busy-poll to `poll(2)` backoff for one worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdaptivePoller {
    idle_spin_limit: u32,
    timeout_ms: i32,
    idle_streak: u32,
}

impl Default for AdaptivePoller {
    fn default() -> Self {
        Self::new(DEFAULT_IDLE_SPIN_LIMIT, DEFAULT_POLL_TIMEOUT_MS)
    }
}

impl AdaptivePoller {
    /// Creates a poller that sleeps for `timeout_ms` after `idle_spin_limit` empty iterations.
    pub const fn new(idle_spin_limit: u32, timeout_ms: i32) -> Self {
        Self {
            idle_spin_limit,
            timeout_ms,
            idle_streak: 0,
        }
    }

    /// Advances the state machine after one worker loop iteration.
    ///
    /// When `rx_or_tx_work > 0`, resets the idle counter and returns [`PollAction::BusyPoll`].
    /// Once `idle_spin_limit` consecutive empty iterations elapse, returns
    /// [`PollAction::Sleep`] with [`POLLIN_BIT`], adding [`POLLOUT_BIT`] only when
    /// `tx_ring_full` is `true`.
    pub fn on_iteration(&mut self, rx_or_tx_work: usize, tx_ring_full: bool) -> PollAction {
        if rx_or_tx_work > 0 {
            self.idle_streak = 0;
            return PollAction::BusyPoll;
        }
        self.idle_streak = self.idle_streak.saturating_add(1);
        if self.idle_streak >= self.idle_spin_limit {
            let events = if tx_ring_full {
                POLLIN_BIT | POLLOUT_BIT
            } else {
                POLLIN_BIT
            };
            PollAction::Sleep {
                events,
                timeout_ms: self.timeout_ms,
            }
        } else {
            PollAction::BusyPoll
        }
    }

    /// Returns `true` when userspace should kick the kernel TX path (`sendto`/`poll`).
    pub const fn should_wakeup_tx(tx_needs_wakeup: bool, pending_tx: usize) -> bool {
        tx_needs_wakeup && pending_tx > 0
    }

    /// Resets the consecutive empty-iteration counter to zero.
    pub fn reset(&mut self) {
        self.idle_streak = 0;
    }

    /// Returns the current count of consecutive empty iterations.
    pub const fn idle_streak(&self) -> u32 {
        self.idle_streak
    }

    /// Returns the configured empty-iteration threshold before sleeping.
    pub const fn idle_spin_limit(&self) -> u32 {
        self.idle_spin_limit
    }

    /// Returns the configured `poll(2)` timeout in milliseconds.
    pub const fn timeout_ms(&self) -> i32 {
        self.timeout_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_architecture_constants() {
        assert_eq!(POLLIN_BIT, 0x0001);
        assert_eq!(POLLOUT_BIT, 0x0004);
        let poller = AdaptivePoller::default();
        assert_eq!(poller.idle_spin_limit(), DEFAULT_IDLE_SPIN_LIMIT);
        assert_eq!(poller.timeout_ms(), 10);
        assert_eq!(poller.idle_streak(), 0);
    }

    #[test]
    fn busy_polls_under_load_and_sleeps_with_pollin_only_when_idle() {
        let mut poller = AdaptivePoller::new(3, 10);
        assert_eq!(poller.on_iteration(1, false), PollAction::BusyPoll);
        assert_eq!(poller.idle_streak(), 0);

        assert_eq!(poller.on_iteration(0, false), PollAction::BusyPoll);
        assert_eq!(poller.idle_streak(), 1);
        assert_eq!(poller.on_iteration(0, false), PollAction::BusyPoll);
        assert_eq!(poller.idle_streak(), 2);

        // Third empty iteration enters Sleep with POLLIN_BIT only (no POLLOUT busy-spin).
        assert_eq!(
            poller.on_iteration(0, false),
            PollAction::Sleep {
                events: POLLIN_BIT,
                timeout_ms: 10,
            }
        );
        // Remains in Sleep on continued empty iterations instead of re-entering spin.
        assert_eq!(
            poller.on_iteration(0, false),
            PollAction::Sleep {
                events: POLLIN_BIT,
                timeout_ms: 10,
            }
        );
        assert_eq!(poller.idle_streak(), 4);

        // Activity immediately resets to BusyPoll.
        assert_eq!(poller.on_iteration(5, true), PollAction::BusyPoll);
        assert_eq!(poller.idle_streak(), 0);
    }

    #[test]
    fn sleep_adds_pollout_only_when_tx_ring_is_full() {
        let mut poller = AdaptivePoller::new(1, 10);
        assert_eq!(
            poller.on_iteration(0, true),
            PollAction::Sleep {
                events: POLLIN_BIT | POLLOUT_BIT,
                timeout_ms: 10,
            }
        );
        assert_eq!(
            poller.on_iteration(0, false),
            PollAction::Sleep {
                events: POLLIN_BIT,
                timeout_ms: 10,
            }
        );
    }

    #[test]
    fn zero_spin_limit_sleeps_immediately_and_reset_clears_streak() {
        let mut poller = AdaptivePoller::new(0, 10);
        assert_eq!(
            poller.on_iteration(0, false),
            PollAction::Sleep {
                events: POLLIN_BIT,
                timeout_ms: 10,
            }
        );
        poller.reset();
        assert_eq!(poller.idle_streak(), 0);
    }

    #[test]
    fn should_wakeup_tx_requires_both_flag_and_pending_descriptors() {
        assert!(!AdaptivePoller::should_wakeup_tx(false, 0));
        assert!(!AdaptivePoller::should_wakeup_tx(false, 32));
        assert!(!AdaptivePoller::should_wakeup_tx(true, 0));
        assert!(AdaptivePoller::should_wakeup_tx(true, 1));
        assert!(AdaptivePoller::should_wakeup_tx(true, 64));
    }
}
