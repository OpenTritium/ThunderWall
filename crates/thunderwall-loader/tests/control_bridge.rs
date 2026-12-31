use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thunderwall_api::{
    DualTelemetryRing, FlowEventKind, OverrideOp, OverrideTarget, OverrideTtl, StatsDeltaTracker,
};
use thunderwall_common::{
    BlockFlowVal, BlockReason, CanonicalFlowKey, FlowStats, IpCidr, Ipv4Cidr, Ipv6Cidr,
    OverrideMap, OverrideMask,
};
use thunderwall_loader::control_bridge::{
    OverrideError, OverrideOps, OverrideTracker, PodFlowStats, apply_override,
    recompute_override_mask, record_stats_sample, sum_per_cpu_stats,
};

#[derive(Default)]
struct FakeOverrideOps {
    flows: HashMap<CanonicalFlowKey, thunderwall_common::BlockFlowVal>,
    ipv4: BTreeMap<Ipv4Addr, thunderwall_common::BlockFlowVal>,
    ipv6: BTreeMap<Ipv6Addr, thunderwall_common::BlockFlowVal>,
    cidr_v4: BTreeMap<Ipv4Cidr, thunderwall_common::BlockFlowVal>,
    cidr_v6: BTreeMap<Ipv6Cidr, thunderwall_common::BlockFlowVal>,
    mask: OverrideMask,
    fail_put: bool,
    fail_delete_ipv4: Option<Ipv4Addr>,
    set_mask_calls: usize,
}

impl OverrideOps for FakeOverrideOps {
    fn put_override(
        &mut self,
        key: &OverrideTarget,
        val: &thunderwall_common::BlockFlowVal,
    ) -> Result<(), String> {
        if self.fail_put {
            return Err("injected override put failure".to_owned());
        }
        match *key {
            OverrideTarget::Flow(k) => {
                self.flows.insert(k, *val);
            }
            OverrideTarget::Ip(IpAddr::V4(ip)) => {
                self.ipv4.insert(ip, *val);
            }
            OverrideTarget::Ip(IpAddr::V6(ip)) => {
                self.ipv6.insert(ip, *val);
            }
            OverrideTarget::Cidr(IpCidr::V4(c)) => {
                self.cidr_v4.insert(c, *val);
            }
            OverrideTarget::Cidr(IpCidr::V6(c)) => {
                self.cidr_v6.insert(c, *val);
            }
        }
        Ok(())
    }

    fn delete_override(&mut self, key: &OverrideTarget) -> Result<bool, String> {
        Ok(match *key {
            OverrideTarget::Flow(k) => self.flows.remove(&k).is_some(),
            OverrideTarget::Ip(IpAddr::V4(ip)) => {
                if self.fail_delete_ipv4 == Some(ip) {
                    return Err("injected ipv4 delete failure".to_owned());
                }
                self.ipv4.remove(&ip).is_some()
            }
            OverrideTarget::Ip(IpAddr::V6(ip)) => self.ipv6.remove(&ip).is_some(),
            OverrideTarget::Cidr(IpCidr::V4(c)) => self.cidr_v4.remove(&c).is_some(),
            OverrideTarget::Cidr(IpCidr::V6(c)) => self.cidr_v6.remove(&c).is_some(),
        })
    }

    fn get_override_mask(&self) -> Result<OverrideMask, String> {
        Ok(self.mask)
    }

    fn set_override_mask(&mut self, mask: OverrideMask) -> Result<(), String> {
        self.set_mask_calls += 1;
        self.mask = mask;
        Ok(())
    }
}

fn ttl(sec: u32) -> OverrideTtl {
    OverrideTtl::new(sec).expect("non-zero ttl")
}

fn ip4(ip: impl Into<Ipv4Addr>) -> OverrideTarget {
    OverrideTarget::Ip(IpAddr::V4(ip.into()))
}

fn ip6(ip: impl Into<Ipv6Addr>) -> OverrideTarget {
    OverrideTarget::Ip(IpAddr::V6(ip.into()))
}

#[test]
fn apply_override_covers_all_targets_and_masks_cidr_host_bits() {
    let mut ops = FakeOverrideOps::default();
    let (flow_key, _) = CanonicalFlowKey::from_ipv4(
        [10, 0, 0, 1].into(),
        [198, 51, 100, 1].into(),
        40000,
        443,
        6,
        0,
    );

    let mask = apply_override(
        &mut ops,
        &OverrideTarget::Flow(flow_key),
        false,
        ttl(30),
        1_000,
        11,
    )
    .expect("flow override");
    assert_eq!(mask, OverrideMap::Flow.mask());
    let flow_val = ops.flows[&flow_key];
    assert_eq!(flow_val.expire_sec, 1_030);
    assert_eq!(flow_val.flags, 0);
    assert_eq!(flow_val.reason, BlockReason::CONTROL);
    assert_eq!(flow_val.rule_id, 11);
    assert_eq!(flow_val.flow_gen, 0);
    assert_eq!(flow_val.flow_id, 0);

    let mask = apply_override(
        &mut ops,
        &ip4([192, 0, 2, 10]),
        true,
        ttl(10),
        u32::MAX - 5,
        22,
    )
    .expect("ipv4 bypass override");
    assert_eq!(mask, OverrideMap::Flow.mask() | OverrideMap::Ipv4.mask());
    assert_eq!(ops.ipv4[&Ipv4Addr::new(192, 0, 2, 10)].expire_sec, u32::MAX);
    assert_eq!(
        ops.ipv4[&Ipv4Addr::new(192, 0, 2, 10)].flags,
        BlockFlowVal::BYPASS
    );

    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    let mask = apply_override(&mut ops, &ip6(v6), false, ttl(60), 500, 33).expect("ipv6 override");
    assert_eq!(
        mask,
        OverrideMap::Flow.mask() | OverrideMap::Ipv4.mask() | OverrideMap::Ipv6.mask()
    );
    assert_eq!(ops.ipv6[&v6].expire_sec, 560);

    let c4 = OverrideTarget::Cidr(IpCidr::V4(
        Ipv4Cidr::new([192, 0, 2, 99].into(), 24).unwrap(),
    ));
    let mask = apply_override(&mut ops, &c4, false, ttl(15), 100, 44).expect("cidr v4 override");
    assert_eq!(
        mask,
        OverrideMap::Flow.mask()
            | OverrideMap::Ipv4.mask()
            | OverrideMap::Ipv6.mask()
            | OverrideMap::Cidr.mask()
    );
    let prefix = ops.cidr_v4.keys().next().unwrap();
    assert_eq!(prefix.network(), Ipv4Addr::new(192, 0, 2, 0));
    assert_eq!(prefix.prefix_len(), 24);

    let c6 = OverrideTarget::Cidr(IpCidr::V6(
        Ipv6Cidr::new(
            [
                0x20, 0x01, 0x0d, 0xb8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]
            .into(),
            32,
        )
        .unwrap(),
    ));
    apply_override(&mut ops, &c6, true, ttl(20), 200, 55).expect("cidr v6 override");
    let prefix = ops.cidr_v6.keys().next().unwrap();
    assert_eq!(
        prefix.network(),
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)
    );
    assert_eq!(prefix.prefix_len(), 32);

    assert_eq!(recompute_override_mask(&[0, 0, 0, 0]), OverrideMask::EMPTY);
    assert_eq!(
        recompute_override_mask(&[2, 0, 1, 0]),
        OverrideMap::Flow.mask() | OverrideMap::Ipv6.mask()
    );
    assert_eq!(
        recompute_override_mask(&[1, 1, 1, 1]),
        OverrideMap::Flow.mask()
            | OverrideMap::Ipv4.mask()
            | OverrideMap::Ipv6.mask()
            | OverrideMap::Cidr.mask()
    );
}

#[test]
fn apply_override_rejects_invalid_inputs_and_preserves_mask_on_write_failure() {
    assert!(OverrideTtl::new(0).is_err());
    assert!(Ipv4Cidr::new([1, 1, 1, 1].into(), 33).is_err());
    assert!(Ipv6Cidr::new([0; 16].into(), 129).is_err());

    let mut clean = FakeOverrideOps {
        fail_put: true,
        ..FakeOverrideOps::default()
    };
    assert!(apply_override(&mut clean, &ip4([1, 1, 1, 1]), false, ttl(10), 100, 1).is_err());
    assert_eq!(clean.mask, OverrideMask::EMPTY);
    assert_eq!(clean.set_mask_calls, 0);
}

#[test]
fn sum_per_cpu_stats_sums_and_saturates() {
    assert_eq!(sum_per_cpu_stats(&[]), FlowStats::default());

    let summed = sum_per_cpu_stats(&[
        PodFlowStats(FlowStats {
            packets: 10,
            bytes: 1_500,
        }),
        PodFlowStats(FlowStats {
            packets: 25,
            bytes: 4_096,
        }),
    ]);
    assert_eq!(
        summed,
        FlowStats {
            packets: 35,
            bytes: 5_596,
        }
    );

    let sat = sum_per_cpu_stats(&[
        PodFlowStats(FlowStats {
            packets: u64::MAX - 3,
            bytes: u64::MAX - 1,
        }),
        PodFlowStats(FlowStats {
            packets: 10,
            bytes: 5,
        }),
    ]);
    assert_eq!(
        sat,
        FlowStats {
            packets: u64::MAX,
            bytes: u64::MAX,
        }
    );
}

#[test]
fn record_stats_sample_emits_low_prio_interim_updates_with_explicit_timestamp() {
    let mut tracker = StatsDeltaTracker::new(4);
    let ring = DualTelemetryRing::new(4, 8);

    // Baseline observation emits nothing.
    assert!(!record_stats_sample(
        7,
        FlowStats {
            packets: 1,
            bytes: 1_000,
        },
        &mut tracker,
        &ring,
        100,
        1_700_000_100_000,
    ));
    // Zero delta before 60s emits nothing.
    assert!(!record_stats_sample(
        7,
        FlowStats {
            packets: 1,
            bytes: 1_000,
        },
        &mut tracker,
        &ring,
        100,
        1_700_000_100_500,
    ));
    // Strictly below both thresholds emits nothing.
    assert!(!record_stats_sample(
        7,
        FlowStats {
            packets: 10,
            bytes: 1_000 + StatsDeltaTracker::DEFAULT_BYTES_THRESHOLD - 1,
        },
        &mut tracker,
        &ring,
        100 + StatsDeltaTracker::DEFAULT_INTERVAL_SEC - 1,
        1_700_000_159_000,
    ));
    assert_eq!(ring.low_len(), 0);
    assert_eq!(ring.high_len(), 0);

    // Exact 10 MiB delta emits onto low-priority ring using explicit unix ms timestamp.
    assert!(record_stats_sample(
        7,
        FlowStats {
            packets: 11,
            bytes: 1_000 + StatsDeltaTracker::DEFAULT_BYTES_THRESHOLD,
        },
        &mut tracker,
        &ring,
        159,
        1_700_000_159_321,
    ));
    // Exact 60s elapsed emits even without another byte delta.
    assert!(record_stats_sample(
        7,
        FlowStats {
            packets: 11,
            bytes: 1_000 + StatsDeltaTracker::DEFAULT_BYTES_THRESHOLD,
        },
        &mut tracker,
        &ring,
        159 + StatsDeltaTracker::DEFAULT_INTERVAL_SEC,
        1_700_000_219_654,
    ));

    assert_eq!(ring.high_len(), 0);
    assert_eq!(ring.low_len(), 2);
    let batch = ring.drain_batch(4);
    assert_eq!(batch.events.len(), 2);
    assert_eq!(batch.events[0].flow_id, 7);
    assert_eq!(batch.events[0].timestamp_unix_ms, 1_700_000_159_321);
    assert_eq!(
        batch.events[0].kind,
        FlowEventKind::InterimUpdate {
            total_packets: 11,
            total_bytes: 1_000 + StatsDeltaTracker::DEFAULT_BYTES_THRESHOLD,
            duration_sec: 59,
        }
    );
    assert_eq!(batch.events[1].timestamp_unix_ms, 1_700_000_219_654);
    assert_eq!(
        batch.events[1].kind,
        FlowEventKind::InterimUpdate {
            total_packets: 11,
            total_bytes: 1_000 + StatsDeltaTracker::DEFAULT_BYTES_THRESHOLD,
            duration_sec: 119,
        }
    );

    // When the low-priority ring sheds (capacity 0), `record_stats_sample` returns `false`.
    let full_ring = DualTelemetryRing::new(4, 0);
    assert!(!record_stats_sample(
        7,
        FlowStats {
            packets: 12,
            bytes: 1_000 + (2 * StatsDeltaTracker::DEFAULT_BYTES_THRESHOLD),
        },
        &mut tracker,
        &full_ring,
        220,
        1_700_000_220_000,
    ));
    assert_eq!(full_ring.dropped_low_total(), 1);
}

#[test]
fn override_tracker_reaps_multi_target_entries_and_updates_mask() {
    let mut ops = FakeOverrideOps::default();
    let mut tracker = OverrideTracker::new();
    assert!(tracker.is_empty());
    assert_eq!(tracker.len(), 0);
    assert_eq!(tracker.active_mask(), OverrideMask::EMPTY);

    let (flow_key, _) = CanonicalFlowKey::from_ipv4(
        [10, 0, 0, 1].into(),
        [198, 51, 100, 1].into(),
        50000,
        443,
        6,
        0,
    );
    let v4 = Ipv4Addr::new(192, 0, 2, 10);
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    let cidr_v4_addr = [198, 51, 100, 42];
    let cidr_v6_addr = [
        0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];

    let c4 = OverrideTarget::Cidr(IpCidr::V4(Ipv4Cidr::new(cidr_v4_addr.into(), 24).unwrap()));
    let c6 = OverrideTarget::Cidr(IpCidr::V6(Ipv6Cidr::new(cidr_v6_addr.into(), 32).unwrap()));
    let drop5 = OverrideOp::Drop {
        ttl: ttl(5),
        send_rst: false,
    };
    let allow10 = OverrideOp::Allow { ttl: ttl(10) };

    tracker
        .apply_and_track(&mut ops, OverrideTarget::Flow(flow_key), drop5, 0, 1)
        .expect("flow");
    tracker
        .apply_and_track(&mut ops, ip4(v4), drop5, 0, 2)
        .expect("ipv4");
    tracker
        .apply_and_track(&mut ops, c4, drop5, 0, 3)
        .expect("cidr v4");
    tracker
        .apply_and_track(&mut ops, ip6(v6), allow10, 0, 4)
        .expect("ipv6");
    tracker
        .apply_and_track(&mut ops, c6, allow10, 0, 5)
        .expect("cidr v6");

    let all_mask = OverrideMap::Flow.mask()
        | OverrideMap::Ipv4.mask()
        | OverrideMap::Ipv6.mask()
        | OverrideMap::Cidr.mask();
    assert_eq!(tracker.len(), 5);
    assert!(!tracker.is_empty());
    assert_eq!(tracker.active_mask(), all_mask);
    assert_eq!(ops.mask, all_mask);

    let set_calls_before_reap = ops.set_mask_calls;
    assert_eq!(
        tracker.reap_expired(&mut ops, 4).expect("t=4"),
        (0, all_mask)
    );
    assert_eq!(ops.set_mask_calls, set_calls_before_reap);
    assert_eq!(tracker.len(), 5);

    // At t=5, Flow + Ipv4 + CidrV4 expire; CidrV6 keeps OverrideMap::Cidr.mask() set.
    let expected_mid_mask = OverrideMap::Ipv6.mask() | OverrideMap::Cidr.mask();
    assert_eq!(
        tracker.reap_expired(&mut ops, 5).expect("t=5"),
        (3, expected_mid_mask)
    );
    assert_eq!(ops.mask, expected_mid_mask);
    assert_eq!(ops.set_mask_calls, set_calls_before_reap + 1);
    assert_eq!(tracker.len(), 2);
    assert!(ops.flows.is_empty());
    assert!(ops.ipv4.is_empty());
    assert!(ops.cidr_v4.is_empty());
    assert!(ops.ipv6.contains_key(&v6));
    assert_eq!(ops.cidr_v6.len(), 1);

    // Reaping again before t=10 does not touch the mask.
    assert_eq!(
        tracker.reap_expired(&mut ops, 9).expect("t=9"),
        (0, expected_mid_mask)
    );
    assert_eq!(ops.set_mask_calls, set_calls_before_reap + 1);

    // At t=10, Ipv6 + CidrV6 expire and mask drops to 0.
    assert_eq!(
        tracker.reap_expired(&mut ops, 10).expect("t=10"),
        (2, OverrideMask::EMPTY)
    );
    assert_eq!(ops.mask, OverrideMask::EMPTY);
    assert_eq!(ops.set_mask_calls, set_calls_before_reap + 2);
    assert!(tracker.is_empty());
    assert!(ops.ipv6.is_empty());
    assert!(ops.cidr_v6.is_empty());
}

#[test]
fn override_tracker_refreshes_ttl_and_canonicalizes_cidr_keys() {
    let mut ops = FakeOverrideOps::default();
    let mut tracker = OverrideTracker::new();

    let first = OverrideTarget::Cidr(IpCidr::V4(
        Ipv4Cidr::new([198, 51, 100, 55].into(), 24).unwrap(),
    ));
    let second = OverrideTarget::Cidr(IpCidr::V4(
        Ipv4Cidr::new([198, 51, 100, 99].into(), 24).unwrap(),
    ));
    tracker
        .apply_and_track(
            &mut ops,
            first,
            OverrideOp::Drop {
                ttl: ttl(5),
                send_rst: false,
            },
            10,
            1,
        )
        .expect("first cidr v4");
    assert_eq!(tracker.len(), 1);

    // Same /24 prefix with different host bits must share one tracker key and extend expiry.
    tracker
        .apply_and_track(
            &mut ops,
            second,
            OverrideOp::Drop {
                ttl: ttl(20),
                send_rst: false,
            },
            12,
            2,
        )
        .expect("refreshed cidr v4");
    assert_eq!(tracker.len(), 1);
    assert_eq!(ops.cidr_v4.len(), 1);
    assert!(
        ops.cidr_v4
            .contains_key(&Ipv4Cidr::new(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap())
    );

    // Original expiry (t=15) must not reap the refreshed entry (expires at t=32).
    assert_eq!(
        tracker.reap_expired(&mut ops, 15).expect("t=15"),
        (0, OverrideMap::Cidr.mask())
    );
    assert_eq!(
        tracker.reap_expired(&mut ops, 31).expect("t=31"),
        (0, OverrideMap::Cidr.mask())
    );
    assert_eq!(tracker.len(), 1);
    assert_eq!(
        tracker.reap_expired(&mut ops, 32).expect("t=32"),
        (1, OverrideMask::EMPTY)
    );
    assert!(tracker.is_empty());
    assert!(ops.cidr_v4.is_empty());
    assert_eq!(ops.mask, OverrideMask::EMPTY);
}

#[test]
fn override_tracker_leaves_state_untouched_on_apply_failure() {
    let mut ops = FakeOverrideOps {
        fail_put: true,
        ..FakeOverrideOps::default()
    };
    let mut tracker = OverrideTracker::new();

    let drop5 = OverrideOp::Drop {
        ttl: ttl(5),
        send_rst: false,
    };
    assert!(
        tracker
            .apply_and_track(&mut ops, ip4([192, 0, 2, 1]), drop5, 0, 1)
            .is_err()
    );
    assert!(tracker.is_empty());
    assert_eq!(tracker.active_mask(), OverrideMask::EMPTY);
    assert_eq!(ops.mask, OverrideMask::EMPTY);

    ops.fail_put = false;
    assert!(
        tracker
            .apply_and_track(&mut ops, ip4([192, 0, 2, 1]), OverrideOp::Revoke, 0, 1)
            .is_err()
    );
    assert!(tracker.is_empty());
    assert_eq!(tracker.len(), 0);
}

#[test]
fn override_tracker_keeps_failing_key_tracked_and_clears_missing_enoent_entries() {
    let mut ops = FakeOverrideOps::default();
    let mut tracker = OverrideTracker::new();
    let failing_ip = Ipv4Addr::new(192, 0, 2, 5);
    let missing_ip = Ipv4Addr::new(192, 0, 2, 6);
    let drop5 = OverrideOp::Drop {
        ttl: ttl(5),
        send_rst: false,
    };

    tracker
        .apply_and_track(&mut ops, ip4(failing_ip), drop5, 0, 1)
        .expect("failing_ip");
    tracker
        .apply_and_track(&mut ops, ip4(missing_ip), drop5, 0, 2)
        .expect("missing_ip");

    // Simulate external deletion of `missing_ip` (ENOENT / Ok(false)) and delete error on `failing_ip`.
    ops.ipv4.remove(&missing_ip);
    ops.fail_delete_ipv4 = Some(failing_ip);

    assert!(tracker.reap_expired(&mut ops, 5).is_err());
    // `failing_ip` must remain tracked and keep the mask bit active.
    assert!(!tracker.is_empty());
    assert_eq!(tracker.active_mask(), OverrideMap::Ipv4.mask());
    assert_eq!(ops.mask, OverrideMap::Ipv4.mask());

    // Once the transient delete error clears, reaping evicts remaining entries and clears the mask.
    ops.fail_delete_ipv4 = None;
    let remaining = tracker.len();
    assert_eq!(
        tracker.reap_expired(&mut ops, 5).expect("retry reap"),
        (remaining, OverrideMask::EMPTY)
    );
    assert!(tracker.is_empty());
    assert!(ops.ipv4.is_empty());
    assert_eq!(ops.mask, OverrideMask::EMPTY);

    // A single externally-deleted (ENOENT / Ok(false)) entry must still be counted and clear mask.
    tracker
        .apply_and_track(&mut ops, ip4(missing_ip), drop5, 10, 3)
        .expect("single missing_ip");
    ops.ipv4.remove(&missing_ip);
    assert_eq!(
        tracker.reap_expired(&mut ops, 15).expect("enoent reap"),
        (1, OverrideMask::EMPTY)
    );
    assert!(tracker.is_empty());
    assert_eq!(ops.mask, OverrideMask::EMPTY);
}

#[test]
fn override_tracker_seed_existing_rehydrates_and_reaps_expired_only() {
    let mut ops = FakeOverrideOps::default();
    let mut tracker = OverrideTracker::new();
    let ip_expired = Ipv4Addr::new(192, 0, 2, 10);
    let ip_live = Ipv4Addr::new(192, 0, 2, 11);
    let cidr_v4 = Ipv4Cidr::new(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap();
    let val_expired = thunderwall_common::BlockFlowVal {
        expire_sec: 100,
        reason: BlockReason::CONTROL,
        rule_id: 1,
        flags: 0,
        ..thunderwall_common::BlockFlowVal::default()
    };
    let val_live = thunderwall_common::BlockFlowVal {
        expire_sec: 120,
        reason: BlockReason::CONTROL,
        rule_id: 2,
        flags: 0,
        ..thunderwall_common::BlockFlowVal::default()
    };

    ops.ipv4.insert(ip_expired, val_expired);
    ops.ipv4.insert(ip_live, val_live);
    ops.cidr_v4.insert(cidr_v4, val_live);
    ops.mask = OverrideMap::Ipv4.mask() | OverrideMap::Cidr.mask();

    tracker.seed_existing(ip4(ip_expired), 100);
    tracker.seed_existing(ip4(ip_live), 120);
    tracker.seed_existing(
        OverrideTarget::Cidr(IpCidr::V4(
            Ipv4Cidr::new([198, 51, 100, 77].into(), 24).unwrap(),
        )),
        120,
    );
    assert_eq!(tracker.len(), 3);
    assert_eq!(
        tracker.active_mask(),
        OverrideMap::Ipv4.mask() | OverrideMap::Cidr.mask()
    );

    assert_eq!(
        tracker.reap_expired(&mut ops, 100).expect("reap expired"),
        (1, OverrideMap::Ipv4.mask() | OverrideMap::Cidr.mask())
    );
    assert!(!ops.ipv4.contains_key(&ip_expired));
    assert!(ops.ipv4.contains_key(&ip_live));
    assert!(ops.cidr_v4.contains_key(&cidr_v4));

    assert_eq!(
        tracker.reap_expired(&mut ops, 120).expect("reap all"),
        (2, OverrideMask::EMPTY)
    );
    assert!(tracker.is_empty());
    assert_eq!(ops.mask, OverrideMask::EMPTY);
}

fn drop_op(sec: u32) -> OverrideOp {
    OverrideOp::Drop {
        ttl: ttl(sec),
        send_rst: false,
    }
}

#[test]
fn override_tracker_revoke_clears_mask_and_priority_guards_unexpired_entries() {
    let mut ops = FakeOverrideOps::default();
    let mut tracker = OverrideTracker::new();
    let ip = ip4([203, 0, 113, 55]);

    assert_eq!(
        tracker
            .apply_and_track_with_priority(&mut ops, ip, drop_op(60), 100, 1, 10)
            .expect("manual priority override"),
        OverrideMap::Ipv4.mask()
    );
    assert_eq!(tracker.len(), 1);

    // Lower-priority overwrite and revoke fail while unexpired.
    let overwrite_err = tracker
        .apply_and_track_with_priority(&mut ops, ip, OverrideOp::Allow { ttl: ttl(60) }, 120, 2, 5)
        .expect_err("lower-priority overwrite rejected");
    assert_eq!(overwrite_err, OverrideError::HigherPriorityProtected);
    assert_eq!(
        overwrite_err.to_string(),
        "cannot overwrite or revoke higher-priority override"
    );
    assert_eq!(
        tracker.revoke_and_untrack(&mut ops, ip, 5, 120),
        Err(OverrideError::HigherPriorityProtected)
    );
    assert_eq!(
        tracker.apply_and_track_with_priority(&mut ops, ip, OverrideOp::Revoke, 120, 2, 10),
        Err(OverrideError::InvalidArgument(
            "override operation must be Allow or Drop".to_owned()
        ))
    );
    ops.fail_put = true;
    assert!(matches!(
        tracker.apply_and_track_with_priority(
            &mut ops,
            ip4([203, 0, 113, 56]),
            drop_op(10),
            120,
            2,
            10,
        ),
        Err(OverrideError::DataPlane(_))
    ));
    ops.fail_put = false;
    assert_eq!(tracker.len(), 1);
    assert_eq!(ops.mask, OverrideMap::Ipv4.mask());

    // Equal priority revoke removes entry and clears mask bit.
    assert_eq!(
        tracker
            .revoke_and_untrack(&mut ops, ip, 10, 120)
            .expect("equal priority revoke"),
        (true, OverrideMask::EMPTY)
    );
    assert!(tracker.is_empty());
    assert_eq!(ops.mask, OverrideMask::EMPTY);

    // Once expired, lower-priority writer can replace a formerly higher-priority slot.
    tracker
        .apply_and_track_with_priority(&mut ops, ip, drop_op(10), 200, 3, 50)
        .expect("high priority short ttl");
    assert_eq!(
        tracker
            .apply_and_track_with_priority(
                &mut ops,
                ip,
                OverrideOp::Allow { ttl: ttl(30) },
                210,
                4,
                0
            )
            .expect("overwrite after expiry"),
        OverrideMap::Ipv4.mask()
    );
}
