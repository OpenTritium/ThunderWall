//! Adaptive `poll(2)` state machine replacing `io_uring` for `AF_XDP` workers.
//!
//! Under load, the worker stays in busy-poll mode for low tail latency. After
//! `idle_spin_limit` empty iterations, it yields to the socket backend. The backend
//! selects read/write events for each ring immediately before sleeping.

/// Decision produced by [`AdaptivePoller::on_iteration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollAction {
    /// Continue busy-polling in userspace without entering the kernel.
    BusyPoll,
    /// Wait for socket readiness for up to `timeout_ms` milliseconds.
    Sleep { timeout_ms: i32 },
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
        Self::new(1024, 10)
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
    /// Once `idle_spin_limit` consecutive empty iterations elapse, returns [`PollAction::Sleep`].
    pub fn on_iteration(&mut self, rx_or_tx_work: usize) -> PollAction {
        if rx_or_tx_work > 0 {
            self.idle_streak = 0;
            return PollAction::BusyPoll;
        }
        self.idle_streak = self.idle_streak.saturating_add(1);
        if self.idle_streak >= self.idle_spin_limit {
            PollAction::Sleep {
                timeout_ms: self.timeout_ms,
            }
        } else {
            PollAction::BusyPoll
        }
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
        let poller = AdaptivePoller::default();
        assert_eq!(poller.idle_spin_limit(), 1024);
        assert_eq!(poller.timeout_ms(), 10);
        assert_eq!(poller.idle_streak(), 0);
    }

    #[test]
    fn busy_polls_under_load_and_sleeps_when_idle() {
        let mut poller = AdaptivePoller::new(3, 10);
        assert_eq!(poller.on_iteration(1), PollAction::BusyPoll);
        assert_eq!(poller.idle_streak(), 0);

        assert_eq!(poller.on_iteration(0), PollAction::BusyPoll);
        assert_eq!(poller.idle_streak(), 1);
        assert_eq!(poller.on_iteration(0), PollAction::BusyPoll);
        assert_eq!(poller.idle_streak(), 2);

        // Third empty iteration enters Sleep.
        assert_eq!(poller.on_iteration(0), PollAction::Sleep { timeout_ms: 10 });
        // Remains in Sleep on continued empty iterations instead of re-entering spin.
        assert_eq!(poller.on_iteration(0), PollAction::Sleep { timeout_ms: 10 });
        assert_eq!(poller.idle_streak(), 4);

        // Activity immediately resets to BusyPoll.
        assert_eq!(poller.on_iteration(5), PollAction::BusyPoll);
        assert_eq!(poller.idle_streak(), 0);
    }

    #[test]
    fn zero_spin_limit_sleeps_immediately_and_reset_clears_streak() {
        let mut poller = AdaptivePoller::new(0, 10);
        assert_eq!(poller.on_iteration(0), PollAction::Sleep { timeout_ms: 10 });
        poller.reset();
        assert_eq!(poller.idle_streak(), 0);
    }
}
