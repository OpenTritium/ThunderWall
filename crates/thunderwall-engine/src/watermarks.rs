//! Hysteresis backpressure state machine for L1 worker `WorkerState.overloaded`.
//!
//! Matches `docs/architecture.md` §3.1 step 5:
//! - Sets `overloaded = true` when **any** ring/slab with `capacity > 0` exceeds `80%`
//!   occupancy (`used / capacity > 4/5`).
//! - Clears `overloaded = false` **only** when **all** rings/slabs with `capacity > 0`
//!   drop strictly below `50%` occupancy (`used / capacity < 1/2`).
//! - Preserves the previous state inside `[50%, 80%]` inclusive to eliminate flapping,
//!   and also preserves the previous state when no sample has `capacity > 0`.

/// Numerator of the high-watermark threshold (`4/5 = 80%`, triggered strictly above).
pub const OVERLOAD_HIGH_NUM: u64 = 4;
/// Denominator of the high-watermark threshold (`4/5 = 80%`, triggered strictly above).
pub const OVERLOAD_HIGH_DEN: u64 = 5;
/// Numerator of the low-watermark threshold (`1/2 = 50%`, cleared strictly below).
pub const OVERLOAD_LOW_NUM: u64 = 1;
/// Denominator of the low-watermark threshold (`1/2 = 50%`, cleared strictly below).
pub const OVERLOAD_LOW_DEN: u64 = 2;

/// Point-in-time occupancy sample for a single bounded ring or slab pool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Occupancy {
    pub used: usize,
    pub capacity: usize,
}

/// Two-threshold hysteresis monitor driving `thunderwall_common::WorkerState::overloaded`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackpressureMonitor {
    overloaded: bool,
}

impl BackpressureMonitor {
    /// Creates a new monitor initialized in the healthy (`overloaded = false`) state.
    pub const fn new() -> Self {
        Self { overloaded: false }
    }

    /// Updates overload state from the latest pool occupancy samples and returns the new state.
    ///
    /// Samples with `capacity == 0` are ignored. Uses overflow-free `u128` cross-multiplication.
    /// When `samples` contains no entry with `capacity > 0`, the current state is preserved.
    pub fn update(&mut self, samples: &[Occupancy]) -> bool {
        let mut any_valid = false;
        let mut any_high = false;
        let mut all_low = true;

        for sample in samples {
            if sample.capacity == 0 {
                continue;
            }
            any_valid = true;
            let used = sample.used as u128;
            let capacity = sample.capacity as u128;
            if used * u128::from(OVERLOAD_HIGH_DEN) > capacity * u128::from(OVERLOAD_HIGH_NUM) {
                any_high = true;
            }
            if used * u128::from(OVERLOAD_LOW_DEN) >= capacity * u128::from(OVERLOAD_LOW_NUM) {
                all_low = false;
            }
        }

        if any_high {
            self.overloaded = true;
        } else if any_valid && all_low {
            self.overloaded = false;
        }

        self.overloaded
    }

    /// Returns whether backpressure overload is currently asserted.
    pub const fn is_overloaded(&self) -> bool {
        self.overloaded
    }

    /// Returns `1` when overloaded or `0` when healthy, matching `WorkerState::overloaded`.
    pub const fn as_u32(&self) -> u32 {
        if self.overloaded { 1 } else { 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hysteresis_boundaries_match_80_and_50_percent_strict() {
        let mut mon = BackpressureMonitor::new();
        assert!(!mon.is_overloaded());
        assert_eq!(mon.as_u32(), 0);

        // 60% from healthy stays healthy.
        assert!(!mon.update(&[Occupancy {
            used: 60,
            capacity: 100,
        }]));
        // Exact 80% stays healthy (strictly > 80% required).
        assert!(!mon.update(&[Occupancy {
            used: 80,
            capacity: 100,
        }]));
        assert_eq!(mon.as_u32(), 0);

        // 80.1% flips overloaded on.
        assert!(mon.update(&[Occupancy {
            used: 801,
            capacity: 1_000,
        }]));
        assert!(mon.is_overloaded());
        assert_eq!(mon.as_u32(), 1);

        // 60% stays overloaded (hysteresis band).
        assert!(mon.update(&[Occupancy {
            used: 60,
            capacity: 100,
        }]));
        // Exact 50% stays overloaded (strictly < 50% required).
        assert!(mon.update(&[Occupancy {
            used: 50,
            capacity: 100,
        }]));
        assert_eq!(mon.as_u32(), 1);

        // 49.9% clears overload.
        assert!(!mon.update(&[Occupancy {
            used: 499,
            capacity: 1_000,
        }]));
        assert!(!mon.is_overloaded());
        assert_eq!(mon.as_u32(), 0);
    }

    #[test]
    fn empty_and_zero_capacity_samples_preserve_state() {
        let mut mon = BackpressureMonitor::default();
        assert!(!mon.update(&[]));
        assert!(!mon.update(&[Occupancy {
            used: 10,
            capacity: 0,
        }]));

        assert!(mon.update(&[Occupancy {
            used: 9,
            capacity: 10,
        }]));
        assert!(mon.update(&[]));
        assert!(mon.update(&[Occupancy {
            used: 0,
            capacity: 0,
        }]));
        assert!(mon.is_overloaded());
    }

    #[test]
    fn multi_sample_triggers_on_any_high_and_clears_only_when_all_low() {
        let mut mon = BackpressureMonitor::new();

        assert!(mon.update(&[
            Occupancy {
                used: 10,
                capacity: 100,
            },
            Occupancy {
                used: 81,
                capacity: 100,
            },
            Occupancy {
                used: 0,
                capacity: 0,
            },
        ]));

        // One sample below 50% and one at exactly 50% stays overloaded.
        assert!(mon.update(&[
            Occupancy {
                used: 49,
                capacity: 100,
            },
            Occupancy {
                used: 50,
                capacity: 100,
            },
        ]));

        // All positive-capacity samples strictly below 50% clears overload; zero-cap ignored.
        assert!(!mon.update(&[
            Occupancy {
                used: 49,
                capacity: 100,
            },
            Occupancy {
                used: 499,
                capacity: 1_000,
            },
            Occupancy {
                used: 99,
                capacity: 0,
            },
        ]));
    }

    #[test]
    fn cross_multiplication_does_not_overflow_at_usize_max() {
        let mut mon = BackpressureMonitor::new();
        assert!(mon.update(&[Occupancy {
            used: usize::MAX,
            capacity: usize::MAX,
        }]));
        // (usize::MAX / 2) * 2 == usize::MAX - 1 < usize::MAX (strictly < 50% when usize::MAX is odd).
        assert!(!mon.update(&[Occupancy {
            used: usize::MAX / 2,
            capacity: usize::MAX,
        }]));
    }
}
