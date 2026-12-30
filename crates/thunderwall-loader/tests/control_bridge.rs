#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};

use thunderwall_api::{
    DualTelemetryRing, FlowEventKind, INTERIM_BYTES_THRESHOLD, INTERIM_INTERVAL_SEC,
    StatsDeltaTracker,
};
use thunderwall_common::{
    CFG_FLAG_IP_TAG_ACTIVE, CFG_FLAG_STAGE0_BYPASS_ACTIVE, CanonicalFlowKey, FlowStats,
    L2_FLAG_ALLOW_STP_A, OVERRIDE_FLAG_BYPASS, OVERRIDE_MASK_CIDR, OVERRIDE_MASK_FLOW,
    OVERRIDE_MASK_IPV4, OVERRIDE_MASK_IPV6,
};

#[path = "../src/control_bridge.rs"]
mod control_bridge;

use control_bridge::{
    DataSetMapOps, DeltaSummary, OVERRIDE_REASON_CONTROL, OverrideOps, OverrideTargetSpec,
    PodFlowStats, apply_ip_tag_v4_delta, apply_override, apply_stage0_bypass_cidr_delta,
    apply_stage0_deny_cidr_delta, parse_cidr_v4, parse_cidr_v6, recompute_override_mask,
    record_stats_sample, sum_per_cpu_stats,
};

#[derive(Default)]
struct FakeOverrideOps {
    flows: HashMap<CanonicalFlowKey, thunderwall_common::BlockFlowVal>,
    ipv4: BTreeMap<[u8; 4], thunderwall_common::BlockFlowVal>,
    ipv6: BTreeMap<[u8; 16], thunderwall_common::BlockFlowVal>,
    cidr_v4: BTreeMap<(u8, [u8; 4]), thunderwall_common::BlockFlowVal>,
    cidr_v6: BTreeMap<(u8, [u8; 16]), thunderwall_common::BlockFlowVal>,
    mask: u32,
    fail_put: bool,
    set_mask_calls: usize,
}

impl OverrideOps for FakeOverrideOps {
    fn put_flow(
        &mut self,
        key: &CanonicalFlowKey,
        val: &thunderwall_common::BlockFlowVal,
    ) -> Result<(), String> {
        if self.fail_put {
            return Err("injected flow put failure".to_owned());
        }
        self.flows.insert(*key, *val);
        Ok(())
    }

    fn put_ipv4(
        &mut self,
        ip: &[u8; 4],
        val: &thunderwall_common::BlockFlowVal,
    ) -> Result<(), String> {
        if self.fail_put {
            return Err("injected ipv4 put failure".to_owned());
        }
        self.ipv4.insert(*ip, *val);
        Ok(())
    }

    fn put_ipv6(
        &mut self,
        ip: &[u8; 16],
        val: &thunderwall_common::BlockFlowVal,
    ) -> Result<(), String> {
        if self.fail_put {
            return Err("injected ipv6 put failure".to_owned());
        }
        self.ipv6.insert(*ip, *val);
        Ok(())
    }

    fn put_cidr_v4(
        &mut self,
        prefix_len: u8,
        addr: &[u8; 4],
        val: &thunderwall_common::BlockFlowVal,
    ) -> Result<(), String> {
        if self.fail_put {
            return Err("injected cidr_v4 put failure".to_owned());
        }
        self.cidr_v4.insert((prefix_len, *addr), *val);
        Ok(())
    }

    fn put_cidr_v6(
        &mut self,
        prefix_len: u8,
        addr: &[u8; 16],
        val: &thunderwall_common::BlockFlowVal,
    ) -> Result<(), String> {
        if self.fail_put {
            return Err("injected cidr_v6 put failure".to_owned());
        }
        self.cidr_v6.insert((prefix_len, *addr), *val);
        Ok(())
    }

    fn get_override_mask(&self) -> Result<u32, String> {
        Ok(self.mask)
    }

    fn set_override_mask(&mut self, mask: u32) -> Result<(), String> {
        self.set_mask_calls += 1;
        self.mask = mask;
        Ok(())
    }
}

#[derive(Default)]
struct FakeDataSetOps {
    ip_tags: BTreeMap<[u8; 4], u32>,
    deny_v4: BTreeSet<(u8, [u8; 4])>,
    deny_v6: BTreeSet<(u8, [u8; 16])>,
    bypass_v4: BTreeMap<(u8, [u8; 4]), u32>,
    bypass_v6: BTreeMap<(u8, [u8; 16]), u32>,
    l2_flags: u32,
    mutations: usize,
}

impl DataSetMapOps for FakeDataSetOps {
    fn upsert_ip_tag_v4(&mut self, ip: &[u8; 4], tag: u32) -> Result<(), String> {
        self.mutations += 1;
        self.ip_tags.insert(*ip, tag);
        Ok(())
    }

    fn delete_ip_tag_v4(&mut self, ip: &[u8; 4]) -> Result<bool, String> {
        self.mutations += 1;
        Ok(self.ip_tags.remove(ip).is_some())
    }

    fn ip_tag_v4_len(&self) -> usize {
        self.ip_tags.len()
    }

    fn upsert_deny_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<(), String> {
        self.mutations += 1;
        self.deny_v4.insert((prefix_len, *addr));
        Ok(())
    }

    fn delete_deny_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<bool, String> {
        self.mutations += 1;
        Ok(self.deny_v4.remove(&(prefix_len, *addr)))
    }

    fn upsert_deny_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<(), String> {
        self.mutations += 1;
        self.deny_v6.insert((prefix_len, *addr));
        Ok(())
    }

    fn delete_deny_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<bool, String> {
        self.mutations += 1;
        Ok(self.deny_v6.remove(&(prefix_len, *addr)))
    }

    fn upsert_bypass_v4(
        &mut self,
        prefix_len: u8,
        addr: &[u8; 4],
        group_mask: u32,
    ) -> Result<(), String> {
        self.mutations += 1;
        self.bypass_v4.insert((prefix_len, *addr), group_mask);
        Ok(())
    }

    fn delete_bypass_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<bool, String> {
        self.mutations += 1;
        Ok(self.bypass_v4.remove(&(prefix_len, *addr)).is_some())
    }

    fn upsert_bypass_v6(
        &mut self,
        prefix_len: u8,
        addr: &[u8; 16],
        group_mask: u32,
    ) -> Result<(), String> {
        self.mutations += 1;
        self.bypass_v6.insert((prefix_len, *addr), group_mask);
        Ok(())
    }

    fn delete_bypass_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<bool, String> {
        self.mutations += 1;
        Ok(self.bypass_v6.remove(&(prefix_len, *addr)).is_some())
    }

    fn bypass_len(&self) -> usize {
        self.bypass_v4.len() + self.bypass_v6.len()
    }

    fn get_l2_flags(&self) -> Result<u32, String> {
        Ok(self.l2_flags)
    }

    fn set_l2_flags(&mut self, flags: u32) -> Result<(), String> {
        self.mutations += 1;
        self.l2_flags = flags;
        Ok(())
    }
}

#[test]
fn parse_cidr_v4_masks_host_bits_and_rejects_invalid_inputs() {
    assert_eq!(parse_cidr_v4("192.0.2.55/24"), Ok((24, [192, 0, 2, 0])));
    assert_eq!(parse_cidr_v4("198.51.100.42/0"), Ok((0, [0, 0, 0, 0])));
    assert_eq!(parse_cidr_v4("203.0.113.9/32"), Ok((32, [203, 0, 113, 9])));
    assert_eq!(parse_cidr_v4("10.1.2.3/8"), Ok((8, [10, 0, 0, 0])));

    for bad in [
        "",
        "192.0.2.0",
        "192.0.2.0/",
        "192.0.2.0/33",
        "192.0.2.0/+24",
        "192.0.2.0/-1",
        "999.0.2.0/24",
        "2001:db8::/32",
    ] {
        assert!(parse_cidr_v4(bad).is_err(), "expected error for '{bad}'");
    }
}

#[test]
fn parse_cidr_v6_masks_host_bits_and_rejects_invalid_inputs() {
    assert_eq!(
        parse_cidr_v6("2001:db8:abcd:1234::1/48"),
        Ok((
            48,
            [
                0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        ))
    );
    assert_eq!(parse_cidr_v6("2001:db8::1/0"), Ok((0, [0u8; 16])));
    assert_eq!(
        parse_cidr_v6("2001:db8::1/128"),
        Ok((
            128,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        ))
    );

    for bad in [
        "",
        "2001:db8::",
        "2001:db8::/",
        "2001:db8::/129",
        "2001:db8::/+64",
        "2001:db8::/-1",
        "not-an-ip/64",
        "192.0.2.0/24",
    ] {
        assert!(parse_cidr_v6(bad).is_err(), "expected error for '{bad}'");
    }
}

#[test]
fn apply_override_covers_all_targets_and_masks_cidr_host_bits() {
    let mut ops = FakeOverrideOps::default();
    let (flow_key, _) =
        CanonicalFlowKey::from_ipv4([10, 0, 0, 1], [198, 51, 100, 1], 40000, 443, 6, 0);

    let mask = apply_override(
        &mut ops,
        OverrideTargetSpec::Flow(flow_key),
        false,
        30,
        1_000,
        11,
    )
    .expect("flow override");
    assert_eq!(mask, OVERRIDE_MASK_FLOW);
    let flow_val = ops.flows[&flow_key];
    assert_eq!(flow_val.expire_sec, 1_030);
    assert_eq!(flow_val.flags, 0);
    assert_eq!(flow_val.reason, OVERRIDE_REASON_CONTROL);
    assert_eq!(flow_val.rule_id, 11);
    assert_eq!(flow_val.flow_gen, 0);
    assert_eq!(flow_val.flow_id, 0);

    let mask = apply_override(
        &mut ops,
        OverrideTargetSpec::Ipv4([192, 0, 2, 10]),
        true,
        10,
        u32::MAX - 5,
        22,
    )
    .expect("ipv4 bypass override");
    assert_eq!(mask, OVERRIDE_MASK_FLOW | OVERRIDE_MASK_IPV4);
    assert_eq!(ops.ipv4[&[192, 0, 2, 10]].expire_sec, u32::MAX);
    assert_eq!(ops.ipv4[&[192, 0, 2, 10]].flags, OVERRIDE_FLAG_BYPASS);

    let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
    let mask = apply_override(&mut ops, OverrideTargetSpec::Ipv6(v6), false, 60, 500, 33)
        .expect("ipv6 override");
    assert_eq!(
        mask,
        OVERRIDE_MASK_FLOW | OVERRIDE_MASK_IPV4 | OVERRIDE_MASK_IPV6
    );
    assert_eq!(ops.ipv6[&v6].expire_sec, 560);

    let mask = apply_override(
        &mut ops,
        OverrideTargetSpec::CidrV4 {
            prefix_len: 24,
            addr: [192, 0, 2, 99],
        },
        false,
        15,
        100,
        44,
    )
    .expect("cidr v4 override");
    assert_eq!(
        mask,
        OVERRIDE_MASK_FLOW | OVERRIDE_MASK_IPV4 | OVERRIDE_MASK_IPV6 | OVERRIDE_MASK_CIDR
    );
    assert!(ops.cidr_v4.contains_key(&(24, [192, 0, 2, 0])));
    assert!(!ops.cidr_v4.contains_key(&(24, [192, 0, 2, 99])));

    apply_override(
        &mut ops,
        OverrideTargetSpec::CidrV6 {
            prefix_len: 32,
            addr: [
                0x20, 0x01, 0x0d, 0xb8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ],
        },
        true,
        20,
        200,
        55,
    )
    .expect("cidr v6 override");
    assert!(ops.cidr_v6.contains_key(&(
        32,
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    )));

    assert_eq!(recompute_override_mask(false, false, false, false), 0);
    assert_eq!(
        recompute_override_mask(true, false, true, false),
        OVERRIDE_MASK_FLOW | OVERRIDE_MASK_IPV6
    );
    assert_eq!(
        recompute_override_mask(true, true, true, true),
        OVERRIDE_MASK_FLOW | OVERRIDE_MASK_IPV4 | OVERRIDE_MASK_IPV6 | OVERRIDE_MASK_CIDR
    );
}

#[test]
fn apply_override_rejects_invalid_inputs_and_preserves_mask_on_write_failure() {
    let mut clean = FakeOverrideOps::default();
    assert!(
        apply_override(
            &mut clean,
            OverrideTargetSpec::Ipv4([1, 1, 1, 1]),
            false,
            0,
            100,
            1
        )
        .is_err()
    );
    assert!(
        apply_override(
            &mut clean,
            OverrideTargetSpec::CidrV4 {
                prefix_len: 33,
                addr: [1, 1, 1, 1],
            },
            false,
            10,
            100,
            1
        )
        .is_err()
    );
    assert!(
        apply_override(
            &mut clean,
            OverrideTargetSpec::CidrV6 {
                prefix_len: 129,
                addr: [0; 16],
            },
            false,
            10,
            100,
            1
        )
        .is_err()
    );
    assert_eq!(clean.mask, 0);
    assert_eq!(clean.set_mask_calls, 0);

    clean.fail_put = true;
    assert!(
        apply_override(
            &mut clean,
            OverrideTargetSpec::Ipv4([1, 1, 1, 1]),
            false,
            10,
            100,
            1
        )
        .is_err()
    );
    assert_eq!(clean.mask, 0);
    assert_eq!(clean.set_mask_calls, 0);
}

#[test]
fn apply_ip_tag_v4_delta_toggles_flag_and_rejects_zero_tag_atomically() {
    let mut ops = FakeDataSetOps {
        l2_flags: L2_FLAG_ALLOW_STP_A,
        ..FakeDataSetOps::default()
    };

    assert!(
        apply_ip_tag_v4_delta(&mut ops, &[([10, 0, 0, 1], 7), ([10, 0, 0, 2], 0)], &[]).is_err()
    );
    assert_eq!(ops.mutations, 0);
    assert!(ops.ip_tags.is_empty());
    assert_eq!(ops.l2_flags, L2_FLAG_ALLOW_STP_A);

    let sum = apply_ip_tag_v4_delta(&mut ops, &[([10, 0, 0, 1], 7), ([10, 0, 0, 2], 9)], &[])
        .expect("ok");
    assert_eq!(
        sum,
        DeltaSummary {
            applied_upserts: 2,
            applied_deletes: 0,
        }
    );
    assert_eq!(ops.l2_flags, L2_FLAG_ALLOW_STP_A | CFG_FLAG_IP_TAG_ACTIVE);

    // Missing delete returns 0; deleting one of two entries keeps flag enabled.
    let sum = apply_ip_tag_v4_delta(&mut ops, &[], &[[10, 0, 0, 99], [10, 0, 0, 1]]).expect("ok");
    assert_eq!(
        sum,
        DeltaSummary {
            applied_upserts: 0,
            applied_deletes: 1,
        }
    );
    assert_eq!(ops.l2_flags, L2_FLAG_ALLOW_STP_A | CFG_FLAG_IP_TAG_ACTIVE);

    // Upsert + delete of same IP matches `InMemoryControlSink`: delete wins and clears flag.
    let sum =
        apply_ip_tag_v4_delta(&mut ops, &[([10, 0, 0, 2], 12)], &[[10, 0, 0, 2]]).expect("ok");
    assert_eq!(
        sum,
        DeltaSummary {
            applied_upserts: 1,
            applied_deletes: 1,
        }
    );
    assert!(ops.ip_tags.is_empty());
    assert_eq!(ops.l2_flags, L2_FLAG_ALLOW_STP_A);
}

#[test]
fn apply_stage0_deny_cidr_delta_validates_all_before_mutating() {
    let mut ops = FakeDataSetOps::default();

    assert!(apply_stage0_deny_cidr_delta(&mut ops, &["192.0.2.5/24", "bad/99"], &[]).is_err());
    assert_eq!(ops.mutations, 0);
    assert!(ops.deny_v4.is_empty());

    assert!(
        apply_stage0_deny_cidr_delta(&mut ops, &["192.0.2.5/24"], &["2001:db8::/129"]).is_err()
    );
    assert_eq!(ops.mutations, 0);
    assert!(ops.deny_v4.is_empty());

    let sum = apply_stage0_deny_cidr_delta(
        &mut ops,
        &["192.0.2.55/24", "2001:db8:1::9/32"],
        &["198.51.100.0/24"],
    )
    .expect("valid delta");
    assert_eq!(
        sum,
        DeltaSummary {
            applied_upserts: 2,
            applied_deletes: 0,
        }
    );
    assert!(ops.deny_v4.contains(&(24, [192, 0, 2, 0])));
    assert!(ops.deny_v6.contains(&(
        32,
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    )));

    let sum =
        apply_stage0_deny_cidr_delta(&mut ops, &[], &["192.0.2.99/24", "2001:db8:ffff::1/32"])
            .expect("delete masked cidrs");
    assert_eq!(
        sum,
        DeltaSummary {
            applied_upserts: 0,
            applied_deletes: 2,
        }
    );
    assert!(ops.deny_v4.is_empty());
    assert!(ops.deny_v6.is_empty());
}

#[test]
fn apply_stage0_bypass_cidr_delta_validates_all_and_toggles_flag() {
    let mut ops = FakeDataSetOps {
        l2_flags: L2_FLAG_ALLOW_STP_A,
        ..FakeDataSetOps::default()
    };

    assert!(
        apply_stage0_bypass_cidr_delta(&mut ops, &[("10.0.0.1/24", 1), ("10.0.1.0/24", 0)], &[])
            .is_err()
    );
    assert!(
        apply_stage0_bypass_cidr_delta(&mut ops, &[("10.0.0.1/24", 1)], &["invalid-cidr"]).is_err()
    );
    assert_eq!(ops.mutations, 0);
    assert_eq!(ops.l2_flags, L2_FLAG_ALLOW_STP_A);

    let sum = apply_stage0_bypass_cidr_delta(
        &mut ops,
        &[("10.0.0.9/24", 0b01), ("2001:db8::5/64", 0b10)],
        &[],
    )
    .expect("upsert bypass");
    assert_eq!(
        sum,
        DeltaSummary {
            applied_upserts: 2,
            applied_deletes: 0,
        }
    );
    assert_eq!(ops.bypass_v4[&(24, [10, 0, 0, 0])], 0b01);
    assert_eq!(
        ops.bypass_v6[&(
            64,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        )],
        0b10
    );
    assert_eq!(
        ops.l2_flags,
        L2_FLAG_ALLOW_STP_A | CFG_FLAG_STAGE0_BYPASS_ACTIVE
    );

    let sum = apply_stage0_bypass_cidr_delta(&mut ops, &[], &["10.0.0.250/24"]).expect("del v4");
    assert_eq!(sum.applied_deletes, 1);
    assert_eq!(
        ops.l2_flags,
        L2_FLAG_ALLOW_STP_A | CFG_FLAG_STAGE0_BYPASS_ACTIVE
    );

    let sum = apply_stage0_bypass_cidr_delta(&mut ops, &[], &["2001:db8::99/64"]).expect("del v6");
    assert_eq!(sum.applied_deletes, 1);
    assert_eq!(ops.l2_flags, L2_FLAG_ALLOW_STP_A);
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
            bytes: 1_000 + INTERIM_BYTES_THRESHOLD - 1,
        },
        &mut tracker,
        &ring,
        100 + INTERIM_INTERVAL_SEC - 1,
        1_700_000_159_000,
    ));
    assert_eq!(ring.low_len(), 0);
    assert_eq!(ring.high_len(), 0);

    // Exact 10 MiB delta emits onto low-priority ring using explicit unix ms timestamp.
    assert!(record_stats_sample(
        7,
        FlowStats {
            packets: 11,
            bytes: 1_000 + INTERIM_BYTES_THRESHOLD,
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
            bytes: 1_000 + INTERIM_BYTES_THRESHOLD,
        },
        &mut tracker,
        &ring,
        159 + INTERIM_INTERVAL_SEC,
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
            total_bytes: 1_000 + INTERIM_BYTES_THRESHOLD,
            duration_sec: 59,
        }
    );
    assert_eq!(batch.events[1].timestamp_unix_ms, 1_700_000_219_654);
    assert_eq!(
        batch.events[1].kind,
        FlowEventKind::InterimUpdate {
            total_packets: 11,
            total_bytes: 1_000 + INTERIM_BYTES_THRESHOLD,
            duration_sec: 119,
        }
    );

    // When the low-priority ring sheds (capacity 0), `record_stats_sample` returns `false`.
    let full_ring = DualTelemetryRing::new(4, 0);
    assert!(!record_stats_sample(
        7,
        FlowStats {
            packets: 12,
            bytes: 1_000 + (2 * INTERIM_BYTES_THRESHOLD),
        },
        &mut tracker,
        &full_ring,
        220,
        1_700_000_220_000,
    ));
    assert_eq!(full_ring.dropped_low_total(), 1);
}
