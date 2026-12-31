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
use thunderwall_loader::control_bridge::{
    CanonicalOverrideKey, DataSetMapOps, DeltaSummary, OVERRIDE_REASON_CONTROL, OverrideError,
    OverrideOps, OverrideTargetSpec, OverrideTracker, PodFlowStats, apply_ip_tag_v4_delta,
    apply_ip_tag_v4_replace, apply_override, apply_stage0_bypass_cidr_delta,
    apply_stage0_bypass_cidr_replace, apply_stage0_deny_cidr_delta, apply_stage0_deny_cidr_replace,
    parse_cidr_v4, parse_cidr_v6, recompute_override_mask, record_stats_sample, sum_per_cpu_stats,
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
    fail_delete_ipv4: Option<[u8; 4]>,
    set_mask_calls: usize,
}

impl OverrideOps for FakeOverrideOps {
    fn put_override(
        &mut self,
        key: &CanonicalOverrideKey,
        val: &thunderwall_common::BlockFlowVal,
    ) -> Result<(), String> {
        if self.fail_put {
            return Err("injected override put failure".to_owned());
        }
        match *key {
            CanonicalOverrideKey::Flow(k) => {
                self.flows.insert(k, *val);
            }
            CanonicalOverrideKey::Ipv4(ip) => {
                self.ipv4.insert(ip, *val);
            }
            CanonicalOverrideKey::Ipv6(ip) => {
                self.ipv6.insert(ip, *val);
            }
            CanonicalOverrideKey::CidrV4 { prefix_len, addr } => {
                self.cidr_v4.insert((prefix_len, addr), *val);
            }
            CanonicalOverrideKey::CidrV6 { prefix_len, addr } => {
                self.cidr_v6.insert((prefix_len, addr), *val);
            }
        }
        Ok(())
    }

    fn delete_override(&mut self, key: &CanonicalOverrideKey) -> Result<bool, String> {
        Ok(match *key {
            CanonicalOverrideKey::Flow(k) => self.flows.remove(&k).is_some(),
            CanonicalOverrideKey::Ipv4(ip) => {
                if self.fail_delete_ipv4 == Some(ip) {
                    return Err("injected ipv4 delete failure".to_owned());
                }
                self.ipv4.remove(&ip).is_some()
            }
            CanonicalOverrideKey::Ipv6(ip) => self.ipv6.remove(&ip).is_some(),
            CanonicalOverrideKey::CidrV4 { prefix_len, addr } => {
                self.cidr_v4.remove(&(prefix_len, addr)).is_some()
            }
            CanonicalOverrideKey::CidrV6 { prefix_len, addr } => {
                self.cidr_v6.remove(&(prefix_len, addr)).is_some()
            }
        })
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
    ops_log: Vec<String>,
}

impl DataSetMapOps for FakeDataSetOps {
    fn upsert_ip_tag_v4(&mut self, ip: &[u8; 4], tag: u32) -> Result<(), String> {
        self.mutations += 1;
        self.ops_log.push(format!(
            "upsert_tag:{}.{}.{}.{}",
            ip[0], ip[1], ip[2], ip[3]
        ));
        self.ip_tags.insert(*ip, tag);
        Ok(())
    }

    fn delete_ip_tag_v4(&mut self, ip: &[u8; 4]) -> Result<bool, String> {
        self.mutations += 1;
        self.ops_log.push(format!(
            "delete_tag:{}.{}.{}.{}",
            ip[0], ip[1], ip[2], ip[3]
        ));
        Ok(self.ip_tags.remove(ip).is_some())
    }

    fn ip_tag_v4_len(&self) -> usize {
        self.ip_tags.len()
    }

    fn ip_tag_v4_keys(&self) -> Vec<[u8; 4]> {
        self.ip_tags.keys().copied().collect()
    }

    fn deny_v4_keys(&self) -> Vec<(u8, [u8; 4])> {
        self.deny_v4.iter().copied().collect()
    }

    fn deny_v6_keys(&self) -> Vec<(u8, [u8; 16])> {
        self.deny_v6.iter().copied().collect()
    }

    fn bypass_v4_keys(&self) -> Vec<(u8, [u8; 4])> {
        self.bypass_v4.keys().copied().collect()
    }

    fn bypass_v6_keys(&self) -> Vec<(u8, [u8; 16])> {
        self.bypass_v6.keys().copied().collect()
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

#[test]
fn override_tracker_reaps_multi_target_entries_and_updates_mask() {
    let mut ops = FakeOverrideOps::default();
    let mut tracker = OverrideTracker::new();
    assert!(tracker.is_empty());
    assert_eq!(tracker.len(), 0);
    assert_eq!(tracker.active_mask(), 0);

    let (flow_key, _) =
        CanonicalFlowKey::from_ipv4([10, 0, 0, 1], [198, 51, 100, 1], 50000, 443, 6, 0);
    let v4 = [192, 0, 2, 10];
    let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
    let cidr_v4_addr = [198, 51, 100, 42];
    let cidr_v6_addr = [
        0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];

    tracker
        .apply_and_track(&mut ops, OverrideTargetSpec::Flow(flow_key), false, 5, 0, 1)
        .expect("flow");
    tracker
        .apply_and_track(&mut ops, OverrideTargetSpec::Ipv4(v4), false, 5, 0, 2)
        .expect("ipv4");
    tracker
        .apply_and_track(
            &mut ops,
            OverrideTargetSpec::CidrV4 {
                prefix_len: 24,
                addr: cidr_v4_addr,
            },
            false,
            5,
            0,
            3,
        )
        .expect("cidr v4");
    tracker
        .apply_and_track(&mut ops, OverrideTargetSpec::Ipv6(v6), true, 10, 0, 4)
        .expect("ipv6");
    tracker
        .apply_and_track(
            &mut ops,
            OverrideTargetSpec::CidrV6 {
                prefix_len: 32,
                addr: cidr_v6_addr,
            },
            true,
            10,
            0,
            5,
        )
        .expect("cidr v6");

    let all_mask =
        OVERRIDE_MASK_FLOW | OVERRIDE_MASK_IPV4 | OVERRIDE_MASK_IPV6 | OVERRIDE_MASK_CIDR;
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

    // At t=5, Flow + Ipv4 + CidrV4 expire; CidrV6 keeps OVERRIDE_MASK_CIDR set.
    let expected_mid_mask = OVERRIDE_MASK_IPV6 | OVERRIDE_MASK_CIDR;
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
    assert_eq!(tracker.reap_expired(&mut ops, 10).expect("t=10"), (2, 0));
    assert_eq!(ops.mask, 0);
    assert_eq!(ops.set_mask_calls, set_calls_before_reap + 2);
    assert!(tracker.is_empty());
    assert!(ops.ipv6.is_empty());
    assert!(ops.cidr_v6.is_empty());
}

#[test]
fn override_tracker_refreshes_ttl_and_canonicalizes_cidr_keys() {
    let mut ops = FakeOverrideOps::default();
    let mut tracker = OverrideTracker::new();

    tracker
        .apply_and_track(
            &mut ops,
            OverrideTargetSpec::CidrV4 {
                prefix_len: 24,
                addr: [198, 51, 100, 55],
            },
            false,
            5,
            10,
            1,
        )
        .expect("first cidr v4");
    assert_eq!(tracker.len(), 1);

    // Same /24 prefix with different host bits must share one tracker key and extend expiry.
    tracker
        .apply_and_track(
            &mut ops,
            OverrideTargetSpec::CidrV4 {
                prefix_len: 24,
                addr: [198, 51, 100, 99],
            },
            false,
            20,
            12,
            2,
        )
        .expect("refreshed cidr v4");
    assert_eq!(tracker.len(), 1);
    assert_eq!(ops.cidr_v4.len(), 1);
    assert!(ops.cidr_v4.contains_key(&(24, [198, 51, 100, 0])));

    // Original expiry (t=15) must not reap the refreshed entry (expires at t=32).
    assert_eq!(
        tracker.reap_expired(&mut ops, 15).expect("t=15"),
        (0, OVERRIDE_MASK_CIDR)
    );
    assert_eq!(
        tracker.reap_expired(&mut ops, 31).expect("t=31"),
        (0, OVERRIDE_MASK_CIDR)
    );
    assert_eq!(tracker.len(), 1);
    assert_eq!(tracker.reap_expired(&mut ops, 32).expect("t=32"), (1, 0));
    assert!(tracker.is_empty());
    assert!(ops.cidr_v4.is_empty());
    assert_eq!(ops.mask, 0);
}

#[test]
fn override_tracker_leaves_state_untouched_on_apply_failure() {
    let mut ops = FakeOverrideOps {
        fail_put: true,
        ..FakeOverrideOps::default()
    };
    let mut tracker = OverrideTracker::new();

    assert!(
        tracker
            .apply_and_track(
                &mut ops,
                OverrideTargetSpec::Ipv4([192, 0, 2, 1]),
                false,
                5,
                0,
                1
            )
            .is_err()
    );
    assert!(tracker.is_empty());
    assert_eq!(tracker.active_mask(), 0);
    assert_eq!(ops.mask, 0);

    ops.fail_put = false;
    assert!(
        tracker
            .apply_and_track(
                &mut ops,
                OverrideTargetSpec::Ipv4([192, 0, 2, 1]),
                false,
                0,
                0,
                1
            )
            .is_err()
    );
    assert!(
        tracker
            .apply_and_track(
                &mut ops,
                OverrideTargetSpec::CidrV4 {
                    prefix_len: 33,
                    addr: [192, 0, 2, 1],
                },
                false,
                5,
                0,
                1,
            )
            .is_err()
    );
    assert!(tracker.is_empty());
    assert_eq!(tracker.len(), 0);
}

#[test]
fn override_tracker_keeps_failing_key_tracked_and_clears_missing_enoent_entries() {
    let mut ops = FakeOverrideOps::default();
    let mut tracker = OverrideTracker::new();
    let failing_ip = [192, 0, 2, 5];
    let missing_ip = [192, 0, 2, 6];

    tracker
        .apply_and_track(
            &mut ops,
            OverrideTargetSpec::Ipv4(failing_ip),
            false,
            5,
            0,
            1,
        )
        .expect("failing_ip");
    tracker
        .apply_and_track(
            &mut ops,
            OverrideTargetSpec::Ipv4(missing_ip),
            false,
            5,
            0,
            2,
        )
        .expect("missing_ip");

    // Simulate external deletion of `missing_ip` (ENOENT / Ok(false)) and delete error on `failing_ip`.
    ops.ipv4.remove(&missing_ip);
    ops.fail_delete_ipv4 = Some(failing_ip);

    assert!(tracker.reap_expired(&mut ops, 5).is_err());
    // `failing_ip` must remain tracked and keep the mask bit active.
    assert!(!tracker.is_empty());
    assert_eq!(tracker.active_mask(), OVERRIDE_MASK_IPV4);
    assert_eq!(ops.mask, OVERRIDE_MASK_IPV4);

    // Once the transient delete error clears, reaping evicts remaining entries and clears the mask.
    ops.fail_delete_ipv4 = None;
    let remaining = tracker.len();
    assert_eq!(
        tracker.reap_expired(&mut ops, 5).expect("retry reap"),
        (remaining, 0)
    );
    assert!(tracker.is_empty());
    assert!(ops.ipv4.is_empty());
    assert_eq!(ops.mask, 0);

    // A single externally-deleted (ENOENT / Ok(false)) entry must still be counted and clear mask.
    tracker
        .apply_and_track(
            &mut ops,
            OverrideTargetSpec::Ipv4(missing_ip),
            false,
            5,
            10,
            3,
        )
        .expect("single missing_ip");
    ops.ipv4.remove(&missing_ip);
    assert_eq!(
        tracker.reap_expired(&mut ops, 15).expect("enoent reap"),
        (1, 0)
    );
    assert!(tracker.is_empty());
    assert_eq!(ops.mask, 0);
}

#[test]
fn apply_ip_tag_v4_replace_prunes_stale_after_upserts_and_rejects_bad_input_atomically() {
    let mut ops = FakeDataSetOps {
        l2_flags: L2_FLAG_ALLOW_STP_A | CFG_FLAG_IP_TAG_ACTIVE,
        ..FakeDataSetOps::default()
    };
    ops.ip_tags.insert([10, 0, 0, 1], 1);
    ops.ip_tags.insert([10, 0, 0, 2], 2);

    // Invalid zero tag rejects without mutating existing map entries or flags.
    assert!(
        apply_ip_tag_v4_replace(&mut ops, &[([10, 0, 0, 3], 3), ([10, 0, 0, 4], 0)], &[]).is_err()
    );
    assert_eq!(ops.mutations, 0);
    assert_eq!(ops.ip_tags.len(), 2);
    assert_eq!(ops.l2_flags, L2_FLAG_ALLOW_STP_A | CFG_FLAG_IP_TAG_ACTIVE);

    // Replace keeps 10.0.0.2 (updated), adds 10.0.0.3, prunes 10.0.0.1, and deletes 10.0.0.4
    // (explicit delete wins even if also in upserts). Upserts must precede deletes.
    let summary = apply_ip_tag_v4_replace(
        &mut ops,
        &[
            ([10, 0, 0, 2], 22),
            ([10, 0, 0, 3], 33),
            ([10, 0, 0, 4], 44),
        ],
        &[[10, 0, 0, 4], [10, 0, 0, 1]],
    )
    .expect("replace");
    assert_eq!(
        summary,
        DeltaSummary {
            applied_upserts: 3,
            applied_deletes: 2,
        }
    );
    assert_eq!(
        ops.ops_log,
        vec![
            "upsert_tag:10.0.0.2",
            "upsert_tag:10.0.0.3",
            "upsert_tag:10.0.0.4",
            "delete_tag:10.0.0.1",
            "delete_tag:10.0.0.4",
        ]
    );
    assert_eq!(ops.ip_tags.get(&[10, 0, 0, 2]), Some(&22));
    assert_eq!(ops.ip_tags.get(&[10, 0, 0, 3]), Some(&33));
    assert!(!ops.ip_tags.contains_key(&[10, 0, 0, 1]));
    assert!(!ops.ip_tags.contains_key(&[10, 0, 0, 4]));
    assert_eq!(ops.l2_flags, L2_FLAG_ALLOW_STP_A | CFG_FLAG_IP_TAG_ACTIVE);

    // Empty upsert clears all entries and clears CFG_FLAG_IP_TAG_ACTIVE.
    let cleared = apply_ip_tag_v4_replace(&mut ops, &[], &[]).expect("clear");
    assert_eq!(
        cleared,
        DeltaSummary {
            applied_upserts: 0,
            applied_deletes: 2,
        }
    );
    assert!(ops.ip_tags.is_empty());
    assert_eq!(ops.l2_flags, L2_FLAG_ALLOW_STP_A);
}

#[test]
fn apply_stage0_deny_and_bypass_replace_prune_stale_and_validate_atomically() {
    let mut ops = FakeDataSetOps::default();
    apply_stage0_deny_cidr_delta(&mut ops, &["10.1.0.0/16", "2001:db8:1::/48"], &[])
        .expect("seed deny");
    ops.mutations = 0;

    assert!(apply_stage0_deny_cidr_replace(&mut ops, &["10.2.0.0/16", "bad-cidr"], &[]).is_err());
    assert_eq!(ops.mutations, 0);
    assert_eq!(ops.deny_v4.len(), 1);
    assert_eq!(ops.deny_v6.len(), 1);

    let sum = apply_stage0_deny_cidr_replace(
        &mut ops,
        &["10.2.0.5/16", "2001:db8:2::1/48"],
        &["10.2.0.99/16"],
    )
    .expect("replace deny");
    assert_eq!(
        sum,
        DeltaSummary {
            applied_upserts: 2,
            applied_deletes: 3, // old v4, old v6, and explicit delete of 10.2.0.0/16
        }
    );
    assert!(ops.deny_v4.is_empty());
    assert_eq!(ops.deny_v6.len(), 1);

    let mut bops = FakeDataSetOps::default();
    apply_stage0_bypass_cidr_delta(
        &mut bops,
        &[("10.10.0.0/16", 1), ("2001:db8:a::/48", 2)],
        &[],
    )
    .expect("seed bypass");
    assert_eq!(bops.l2_flags, CFG_FLAG_STAGE0_BYPASS_ACTIVE);
    bops.mutations = 0;

    assert!(apply_stage0_bypass_cidr_replace(&mut bops, &[("10.20.0.0/16", 0)], &[]).is_err());
    assert_eq!(bops.mutations, 0);
    assert_eq!(bops.bypass_len(), 2);

    let bsum = apply_stage0_bypass_cidr_replace(&mut bops, &[("10.20.0.1/16", 4)], &[])
        .expect("replace bypass");
    assert_eq!(
        bsum,
        DeltaSummary {
            applied_upserts: 1,
            applied_deletes: 2,
        }
    );
    assert_eq!(bops.bypass_len(), 1);
    assert_eq!(bops.l2_flags, CFG_FLAG_STAGE0_BYPASS_ACTIVE);

    let bclear = apply_stage0_bypass_cidr_replace(&mut bops, &[], &[]).expect("clear bypass");
    assert_eq!(
        bclear,
        DeltaSummary {
            applied_upserts: 0,
            applied_deletes: 1,
        }
    );
    assert_eq!(bops.bypass_len(), 0);
    assert_eq!(bops.l2_flags, 0);
}

#[test]
fn override_tracker_seed_existing_rehydrates_and_reaps_expired_only() {
    let mut ops = FakeOverrideOps::default();
    let mut tracker = OverrideTracker::new();
    let ip_expired = [192, 0, 2, 10];
    let ip_live = [192, 0, 2, 11];
    let cidr_v4 = (24u8, [198, 51, 100, 0]);
    let val_expired = thunderwall_common::BlockFlowVal {
        expire_sec: 100,
        reason: OVERRIDE_REASON_CONTROL,
        rule_id: 1,
        flags: 0,
        ..thunderwall_common::BlockFlowVal::default()
    };
    let val_live = thunderwall_common::BlockFlowVal {
        expire_sec: 120,
        reason: OVERRIDE_REASON_CONTROL,
        rule_id: 2,
        flags: 0,
        ..thunderwall_common::BlockFlowVal::default()
    };

    ops.ipv4.insert(ip_expired, val_expired);
    ops.ipv4.insert(ip_live, val_live);
    ops.cidr_v4.insert(cidr_v4, val_live);
    ops.mask = OVERRIDE_MASK_IPV4 | OVERRIDE_MASK_CIDR;

    tracker.seed_existing(OverrideTargetSpec::Ipv4(ip_expired), 100);
    tracker.seed_existing(OverrideTargetSpec::Ipv4(ip_live), 120);
    tracker.seed_existing(
        OverrideTargetSpec::CidrV4 {
            prefix_len: 24,
            addr: [198, 51, 100, 77],
        },
        120,
    );
    assert_eq!(tracker.len(), 3);
    assert_eq!(
        tracker.active_mask(),
        OVERRIDE_MASK_IPV4 | OVERRIDE_MASK_CIDR
    );

    assert_eq!(
        tracker.reap_expired(&mut ops, 100).expect("reap expired"),
        (1, OVERRIDE_MASK_IPV4 | OVERRIDE_MASK_CIDR)
    );
    assert!(!ops.ipv4.contains_key(&ip_expired));
    assert!(ops.ipv4.contains_key(&ip_live));
    assert!(ops.cidr_v4.contains_key(&cidr_v4));

    assert_eq!(
        tracker.reap_expired(&mut ops, 120).expect("reap all"),
        (2, 0)
    );
    assert!(tracker.is_empty());
    assert_eq!(ops.mask, 0);
}

#[test]
fn override_tracker_revoke_clears_mask_and_priority_guards_unexpired_entries() {
    let mut ops = FakeOverrideOps::default();
    let mut tracker = OverrideTracker::new();
    let ip = OverrideTargetSpec::Ipv4([203, 0, 113, 55]);

    assert_eq!(
        tracker
            .apply_and_track_with_priority(&mut ops, ip, false, 60, 100, 1, 10)
            .expect("manual priority override"),
        OVERRIDE_MASK_IPV4
    );
    assert_eq!(tracker.len(), 1);

    // Lower-priority overwrite and revoke fail while unexpired.
    let overwrite_err = tracker
        .apply_and_track_with_priority(&mut ops, ip, true, 60, 120, 2, 5)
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
        tracker.apply_and_track_with_priority(&mut ops, ip, true, 0, 120, 2, 10),
        Err(OverrideError::InvalidArgument(
            "override ttl_sec must be greater than zero".to_owned()
        ))
    );
    assert_eq!(
        tracker.apply_and_track_with_priority(
            &mut ops,
            OverrideTargetSpec::CidrV4 {
                prefix_len: 33,
                addr: [192, 0, 2, 1],
            },
            false,
            10,
            120,
            2,
            10,
        ),
        Err(OverrideError::InvalidArgument(
            "IPv4 prefix length 33 exceeds maximum 32".to_owned()
        ))
    );
    ops.fail_put = true;
    assert!(matches!(
        tracker.apply_and_track_with_priority(
            &mut ops,
            OverrideTargetSpec::Ipv4([203, 0, 113, 56]),
            false,
            10,
            120,
            2,
            10,
        ),
        Err(OverrideError::DataPlane(_))
    ));
    ops.fail_put = false;
    assert_eq!(tracker.len(), 1);
    assert_eq!(ops.mask, OVERRIDE_MASK_IPV4);

    // Equal priority revoke removes entry and clears mask bit.
    assert_eq!(
        tracker
            .revoke_and_untrack(&mut ops, ip, 10, 120)
            .expect("equal priority revoke"),
        (true, 0)
    );
    assert!(tracker.is_empty());
    assert_eq!(ops.mask, 0);

    // Once expired, lower-priority writer can replace a formerly higher-priority slot.
    tracker
        .apply_and_track_with_priority(&mut ops, ip, false, 10, 200, 3, 50)
        .expect("high priority short ttl");
    assert_eq!(
        tracker
            .apply_and_track_with_priority(&mut ops, ip, true, 30, 210, 4, 0)
            .expect("overwrite after expiry"),
        OVERRIDE_MASK_IPV4
    );
}
