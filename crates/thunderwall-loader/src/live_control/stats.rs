//! Read-only per-CPU statistics sampling. No map scan runs on a packet or
//! publication thread. The sampler owns a duplicated descriptor, independent
//! of the coordinator's mutable eviction handle.

use std::os::fd::AsFd;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use aya::maps::{IterableMap, Map, MapData, MapError, PerCpuHashMap};
use thunderwall_api::{DualTelemetryRing, StatsDeltaTracker, TelemetryHub};
use thunderwall_common::FlowStats;
use thunderwall_io::afxdp_linux::clock_monotonic_ns;

use super::{LiveControlMaps, flow_key_to_id, now_unix_ms};
use crate::control_bridge::{PodFlowStats, PodKey, record_stats_sample, sum_per_cpu_stats};

const READ_CHUNK: usize = 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, Default)]
pub struct StatsHealth {
    pub tracked: u64,
    pub overflow: u64,
    pub errors: u64,
    pub reaped: u64,
    pub scan_us: u64,
}

#[derive(Debug)]
pub struct StatsSampler {
    health: Arc<Mutex<StatsHealth>>,
    stop: mpsc::Sender<()>,
    worker: Option<thread::JoinHandle<()>>,
}

impl StatsSampler {
    /// # Errors
    /// Returns the map descriptor or thread creation failure.
    pub fn spawn(
        maps: &LiveControlMaps,
        telemetry: Arc<TelemetryHub>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let fd = maps.stats_map().map().fd().as_fd().try_clone_to_owned()?;
        let data = MapData::from_fd(fd)?;
        let capacity = data.info()?.max_entries() as usize;
        let map = PerCpuHashMap::<_, PodKey, PodFlowStats>::try_from(Map::from_map_data(data)?)?;
        let health = Arc::new(Mutex::new(StatsHealth::default()));
        let published = Arc::clone(&health);
        let (stop, stopped) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("tw-flow-stats".to_owned())
            .spawn(move || {
                let mut tracker = StatsDeltaTracker::new(capacity);
                let mut status = StatsHealth::default();
                loop {
                    let start = Instant::now();
                    let samples = map.keys().map(|key| {
                        let key = key.map_err(|err| err.to_string())?;
                        match map.get(&key, 0) {
                            Ok(values) => {
                                Ok(Some((flow_key_to_id(&key.0), sum_per_cpu_stats(&values))))
                            }
                            Err(MapError::KeyNotFound) => Ok(None),
                            Err(err) => Err(err.to_string()),
                        }
                    });
                    match scan_samples(samples, &mut tracker, telemetry.control(), &stopped) {
                        Ok(None) => return,
                        Ok(Some(reaped)) => {
                            status.reaped = status.reaped.saturating_add(reaped as u64);
                        }
                        Err(err) => {
                            status.errors = status.errors.saturating_add(1);
                            tracing::warn!(%err,"flow statistics scan incomplete");
                        }
                    }
                    status.tracked = tracker.len() as u64;
                    status.overflow = tracker.overflow_drops();
                    status.scan_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                    *published.lock().unwrap_or_else(PoisonError::into_inner) = status;
                    if !matches!(
                        stopped.recv_timeout(POLL_INTERVAL),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        break;
                    }
                }
            })?;
        Ok(Self {
            health,
            stop,
            worker: Some(worker),
        })
    }

    pub fn health(&self) -> StatsHealth {
        *self.health.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for StatsSampler {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            tracing::error!("statistics sampler panicked");
        }
    }
}

fn scan_samples(
    samples: impl IntoIterator<Item = Result<Option<(u64, FlowStats)>, String>>,
    tracker: &mut StatsDeltaTracker,
    ring: &DualTelemetryRing,
    stop: &mpsc::Receiver<()>,
) -> Result<Option<usize>, String> {
    // A concurrent delete can restart the kernel key walk. Never let a
    // continuously changing map prevent cancellation or age unseen entries.
    let budget = tracker.capacity().saturating_mul(2);
    let mut now_sec = 0;
    let mut unix_ms = 0;
    for (index, sample) in samples.into_iter().enumerate() {
        if index >= budget {
            return Err("flow statistics key walk exceeded its budget".to_owned());
        }
        if index % READ_CHUNK == 0 {
            if !matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                return Ok(None);
            }
            if index > 0 {
                thread::yield_now();
            }
            now_sec = clock_monotonic_ns().map_err(|err| err.to_string())? / 1_000_000_000;
            unix_ms = now_unix_ms();
        }
        if let Some((id, stats)) = sample? {
            record_stats_sample(id, stats, tracker, ring, now_sec, unix_ms);
        }
    }
    Ok(Some(tracker.finish_complete_scan()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_and_aborted_walks_do_not_retire_live_statistics() {
        let mut tracker = StatsDeltaTracker::new(2);
        let ring = DualTelemetryRing::new(0, 2);
        let (stop, rx) = mpsc::channel();
        let entry = || {
            Ok(Some((
                1,
                FlowStats {
                    packets: 1,
                    bytes: 100,
                },
            )))
        };
        assert_eq!(
            scan_samples([entry()], &mut tracker, &ring, &rx),
            Ok(Some(0))
        );
        assert_eq!(scan_samples([], &mut tracker, &ring, &rx), Ok(Some(0)));
        for _ in 0..3 {
            assert!(scan_samples([Err("fault".to_owned())], &mut tracker, &ring, &rx).is_err());
            assert!(scan_samples((0..6).map(|_| Ok(None)), &mut tracker, &ring, &rx).is_err());
        }
        stop.send(()).unwrap();
        assert_eq!(scan_samples([entry()], &mut tracker, &ring, &rx), Ok(None));
        assert_eq!(tracker.len(), 1);
        assert_eq!(scan_samples([], &mut tracker, &ring, &rx), Ok(Some(1)));
        assert_eq!(ring.low_len(), 0);
    }
}
