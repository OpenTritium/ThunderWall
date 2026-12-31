use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use thunderwall_api::{DeltaSummary, PatchMode, Stage0Map, Stage0Maps, Stage0Patch};
use thunderwall_common::{ConfigFlags, IpCidr, Ipv4Cidr, Ipv6Cidr};

struct FakeMap<K> {
    rows: BTreeMap<K, u32>,
    writes: Vec<(bool, K)>,
}

impl<K> Default for FakeMap<K> {
    fn default() -> Self {
        Self {
            rows: BTreeMap::new(),
            writes: Vec::new(),
        }
    }
}

impl<K: Copy + Ord> Stage0Map<K> for FakeMap<K> {
    fn keys(&self) -> impl ExactSizeIterator<Item = K> {
        self.rows.keys().copied()
    }
    fn upsert(&mut self, key: K, value: NonZeroU32) -> Result<(), String> {
        self.writes.push((true, key));
        self.rows.insert(key, value.get());
        Ok(())
    }
    fn delete(&mut self, key: K) -> Result<bool, String> {
        self.writes.push((false, key));
        Ok(self.rows.remove(&key).is_some())
    }
}

#[derive(Default)]
struct FakeDataSetOps {
    ip_tags: FakeMap<Ipv4Addr>,
    deny: FakeMap<IpCidr>,
    bypass: FakeMap<IpCidr>,
    flags: ConfigFlags,
    fail_flag: bool,
}

impl FakeDataSetOps {
    fn mutations(&self) -> usize {
        self.ip_tags.writes.len() + self.deny.writes.len() + self.bypass.writes.len()
    }
    fn reset_log(&mut self) {
        self.ip_tags.writes.clear();
        self.deny.writes.clear();
        self.bypass.writes.clear();
    }
}

impl Stage0Maps for FakeDataSetOps {
    fn ip_tags(&mut self) -> &mut impl Stage0Map<Ipv4Addr> {
        &mut self.ip_tags
    }
    fn deny(&mut self) -> &mut impl Stage0Map<IpCidr> {
        &mut self.deny
    }
    fn bypass(&mut self) -> &mut impl Stage0Map<IpCidr> {
        &mut self.bypass
    }
    fn set_active(&mut self, flag: ConfigFlags, active: bool) -> Result<(), String> {
        if self.fail_flag {
            return Err("config write failed".into());
        }
        self.flags.set(flag, active);
        Ok(())
    }
}
#[test]
fn apply_ip_tag_v4_delta_toggles_flag_and_rejects_zero_tag_atomically() {
    let mut ops = FakeDataSetOps {
        flags: ConfigFlags::ALLOW_STP_A,
        ..FakeDataSetOps::default()
    };

    assert!(
        Stage0Patch::ip_tags([("10.0.0.1", 7), ("10.0.0.2", 0)], [])
            .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
            .is_err()
    );
    assert_eq!(ops.mutations(), 0);
    assert!(ops.ip_tags.rows.is_empty());
    assert_eq!(ops.flags, ConfigFlags::ALLOW_STP_A);

    let sum = Stage0Patch::ip_tags([("10.0.0.1", 7), ("10.0.0.2", 9)], [])
        .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
        .expect("ok");
    assert_eq!(
        sum,
        DeltaSummary {
            set_len: 2,
            applied_upserts: 2,
            applied_deletes: 0,
        }
    );
    assert_eq!(
        ops.flags,
        ConfigFlags::ALLOW_STP_A | ConfigFlags::IP_TAG_ACTIVE
    );

    // Missing delete returns 0; deleting one of two entries keeps flag enabled.
    let sum = Stage0Patch::ip_tags([], ["10.0.0.99", "10.0.0.1"])
        .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
        .expect("ok");
    assert_eq!(
        sum,
        DeltaSummary {
            set_len: 1,
            applied_upserts: 0,
            applied_deletes: 1,
        }
    );
    assert_eq!(
        ops.flags,
        ConfigFlags::ALLOW_STP_A | ConfigFlags::IP_TAG_ACTIVE
    );

    // Upsert + delete of same IP matches `InMemoryControlSink`: delete wins and clears flag.
    let sum = Stage0Patch::ip_tags([("10.0.0.2", 12)], ["10.0.0.2"])
        .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
        .expect("ok");
    assert_eq!(
        sum,
        DeltaSummary {
            set_len: 0,
            applied_upserts: 1,
            applied_deletes: 1,
        }
    );
    assert!(ops.ip_tags.rows.is_empty());
    assert_eq!(ops.flags, ConfigFlags::ALLOW_STP_A);
}

#[test]
fn apply_stage0_deny_cidr_delta_validates_all_before_mutating() {
    let mut ops = FakeDataSetOps::default();

    assert!(
        Stage0Patch::deny(["192.0.2.5/24", "bad/99"], [])
            .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
            .is_err()
    );
    assert_eq!(ops.mutations(), 0);
    assert!(ops.deny.rows.is_empty());

    assert!(
        Stage0Patch::deny(["192.0.2.5/24"], ["2001:db8::/129"])
            .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
            .is_err()
    );
    assert_eq!(ops.mutations(), 0);
    assert!(ops.deny.rows.is_empty());

    let sum = Stage0Patch::deny(["192.0.2.55/24", "2001:db8:1::9/32"], ["198.51.100.0/24"])
        .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
        .expect("valid delta");
    assert_eq!(
        sum,
        DeltaSummary {
            set_len: 2,
            applied_upserts: 2,
            applied_deletes: 0,
        }
    );
    assert!(
        ops.deny
            .rows
            .contains_key(&IpCidr::parse("192.0.2.0/24").unwrap())
    );
    assert!(
        ops.deny
            .rows
            .contains_key(&IpCidr::parse("2001:db8::/32").unwrap())
    );

    let sum = Stage0Patch::deny([], ["192.0.2.99/24", "2001:db8:ffff::1/32"])
        .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
        .expect("delete masked cidrs");
    assert_eq!(
        sum,
        DeltaSummary {
            set_len: 0,
            applied_upserts: 0,
            applied_deletes: 2,
        }
    );
    assert!(ops.deny.rows.is_empty());
}

#[test]
fn apply_stage0_bypass_cidr_delta_validates_all_and_toggles_flag() {
    let mut ops = FakeDataSetOps {
        flags: ConfigFlags::ALLOW_STP_A,
        ..FakeDataSetOps::default()
    };

    assert!(
        Stage0Patch::bypass([("10.0.0.1/24", 1), ("10.0.1.0/24", 0)], [])
            .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
            .is_err()
    );
    assert!(
        Stage0Patch::bypass([("10.0.0.1/24", 1)], ["invalid-cidr"])
            .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
            .is_err()
    );
    assert_eq!(ops.mutations(), 0);
    assert_eq!(ops.flags, ConfigFlags::ALLOW_STP_A);

    let sum = Stage0Patch::bypass([("10.0.0.9/24", 0b01), ("2001:db8::5/64", 0b10)], [])
        .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
        .expect("upsert bypass");
    assert_eq!(
        sum,
        DeltaSummary {
            set_len: 2,
            applied_upserts: 2,
            applied_deletes: 0,
        }
    );
    assert_eq!(
        ops.bypass.rows[&IpCidr::parse("10.0.0.0/24").unwrap()],
        0b01
    );
    assert_eq!(
        ops.bypass.rows[&IpCidr::parse("2001:db8::/64").unwrap()],
        0b10
    );
    assert_eq!(
        ops.flags,
        ConfigFlags::ALLOW_STP_A | ConfigFlags::STAGE0_BYPASS_ACTIVE
    );

    let sum = Stage0Patch::bypass([], ["10.0.0.250/24"])
        .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
        .expect("del v4");
    assert_eq!(sum.applied_deletes, 1);
    assert_eq!(
        ops.flags,
        ConfigFlags::ALLOW_STP_A | ConfigFlags::STAGE0_BYPASS_ACTIVE
    );

    let sum = Stage0Patch::bypass([], ["2001:db8::99/64"])
        .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
        .expect("del v6");
    assert_eq!(sum.applied_deletes, 1);
    assert_eq!(ops.flags, ConfigFlags::ALLOW_STP_A);
}

#[test]
fn apply_ip_tag_v4_replace_prunes_stale_after_upserts_and_rejects_bad_input_atomically() {
    let mut ops = FakeDataSetOps {
        flags: ConfigFlags::ALLOW_STP_A | ConfigFlags::IP_TAG_ACTIVE,
        ..FakeDataSetOps::default()
    };
    ops.ip_tags.rows.insert(Ipv4Addr::new(10, 0, 0, 1), 1);
    ops.ip_tags.rows.insert(Ipv4Addr::new(10, 0, 0, 2), 2);

    // Invalid zero tag rejects without mutating existing map entries or flags.
    assert!(
        Stage0Patch::ip_tags([("10.0.0.3", 3), ("10.0.0.4", 0)], [])
            .and_then(|patch| patch.apply(&mut ops, PatchMode::Replace))
            .is_err()
    );
    assert_eq!(ops.mutations(), 0);
    assert_eq!(ops.ip_tags.rows.len(), 2);
    assert_eq!(
        ops.flags,
        ConfigFlags::ALLOW_STP_A | ConfigFlags::IP_TAG_ACTIVE
    );

    // Replace keeps 10.0.0.2 (updated), adds 10.0.0.3, prunes 10.0.0.1, and deletes 10.0.0.4
    // (explicit delete wins even if also in upserts). Upserts must precede deletes.
    let summary = Stage0Patch::ip_tags(
        [("10.0.0.2", 22), ("10.0.0.3", 33), ("10.0.0.4", 44)],
        ["10.0.0.4", "10.0.0.1"],
    )
    .and_then(|patch| patch.apply(&mut ops, PatchMode::Replace))
    .expect("replace");
    assert_eq!(
        summary,
        DeltaSummary {
            set_len: 2,
            applied_upserts: 3,
            applied_deletes: 2,
        }
    );
    assert_eq!(
        ops.ip_tags.writes,
        [
            (true, Ipv4Addr::new(10, 0, 0, 2)),
            (true, Ipv4Addr::new(10, 0, 0, 3)),
            (true, Ipv4Addr::new(10, 0, 0, 4)),
            (false, Ipv4Addr::new(10, 0, 0, 1)),
            (false, Ipv4Addr::new(10, 0, 0, 4))
        ]
    );
    assert_eq!(ops.ip_tags.rows.get(&Ipv4Addr::new(10, 0, 0, 2)), Some(&22));
    assert_eq!(ops.ip_tags.rows.get(&Ipv4Addr::new(10, 0, 0, 3)), Some(&33));
    assert!(!ops.ip_tags.rows.contains_key(&Ipv4Addr::new(10, 0, 0, 1)));
    assert!(!ops.ip_tags.rows.contains_key(&Ipv4Addr::new(10, 0, 0, 4)));
    assert_eq!(
        ops.flags,
        ConfigFlags::ALLOW_STP_A | ConfigFlags::IP_TAG_ACTIVE
    );

    // Empty upsert clears all entries and clears ConfigFlags::IP_TAG_ACTIVE.
    let cleared = Stage0Patch::ip_tags([], [])
        .and_then(|patch| patch.apply(&mut ops, PatchMode::Replace))
        .expect("clear");
    assert_eq!(
        cleared,
        DeltaSummary {
            set_len: 0,
            applied_upserts: 0,
            applied_deletes: 2,
        }
    );
    assert!(ops.ip_tags.rows.is_empty());
    assert_eq!(ops.flags, ConfigFlags::ALLOW_STP_A);
}

#[test]
fn apply_stage0_deny_and_bypass_replace_prune_stale_and_validate_atomically() {
    let mut ops = FakeDataSetOps::default();
    Stage0Patch::deny(["10.1.0.0/16", "2001:db8:1::/48"], [])
        .and_then(|patch| patch.apply(&mut ops, PatchMode::Merge))
        .expect("seed deny");
    ops.reset_log();

    assert!(
        Stage0Patch::deny(["10.2.0.0/16", "bad-cidr"], [])
            .and_then(|patch| patch.apply(&mut ops, PatchMode::Replace))
            .is_err()
    );
    assert_eq!(ops.mutations(), 0);
    assert_eq!(ops.deny.rows.len(), 2);

    let sum = Stage0Patch::deny(["10.2.0.5/16", "2001:db8:2::1/48"], ["10.2.0.99/16"])
        .and_then(|patch| patch.apply(&mut ops, PatchMode::Replace))
        .expect("replace deny");
    assert_eq!(
        sum,
        DeltaSummary {
            set_len: 1,
            applied_upserts: 2,
            applied_deletes: 3, // old v4, old v6, and explicit delete of 10.2.0.0/16
        }
    );
    assert_eq!(ops.deny.rows.len(), 1);
    assert!(ops.deny.rows.keys().all(|key| matches!(key, IpCidr::V6(_))));

    let mut bops = FakeDataSetOps::default();
    Stage0Patch::bypass([("10.10.0.0/16", 1), ("2001:db8:a::/48", 2)], [])
        .and_then(|patch| patch.apply(&mut bops, PatchMode::Merge))
        .expect("seed bypass");
    assert_eq!(bops.flags, ConfigFlags::STAGE0_BYPASS_ACTIVE);
    bops.reset_log();

    assert!(
        Stage0Patch::bypass([("10.20.0.0/16", 0)], [])
            .and_then(|patch| patch.apply(&mut bops, PatchMode::Replace))
            .is_err()
    );
    assert_eq!(bops.mutations(), 0);
    assert_eq!(bops.bypass.rows.len(), 2);

    let bsum = Stage0Patch::bypass([("10.20.0.1/16", 4)], [])
        .and_then(|patch| patch.apply(&mut bops, PatchMode::Replace))
        .expect("replace bypass");
    assert_eq!(
        bsum,
        DeltaSummary {
            set_len: 1,
            applied_upserts: 1,
            applied_deletes: 2,
        }
    );
    assert_eq!(bops.bypass.rows.len(), 1);
    assert_eq!(bops.flags, ConfigFlags::STAGE0_BYPASS_ACTIVE);

    let bclear = Stage0Patch::bypass([], [])
        .and_then(|patch| patch.apply(&mut bops, PatchMode::Replace))
        .expect("clear bypass");
    assert_eq!(
        bclear,
        DeltaSummary {
            set_len: 0,
            applied_upserts: 0,
            applied_deletes: 1,
        }
    );
    assert_eq!(bops.bypass.rows.len(), 0);
    assert!(bops.flags.is_empty());
}

#[test]
fn apply_stage0_deny_parsed_delta_and_replace_prune_stale() {
    let mut ops = FakeDataSetOps::default();
    let v4_old = Ipv4Cidr::parse("10.1.0.5/16").unwrap();
    let v6_old = Ipv6Cidr::parse("2001:db8:1::9/48").unwrap();
    let sum = Stage0Patch::Deny {
        upserts: vec![IpCidr::V4(v4_old), IpCidr::V6(v6_old)],
        deletes: vec![],
    }
    .apply(&mut ops, PatchMode::Merge)
    .expect("parsed delta");
    assert_eq!(
        sum,
        DeltaSummary {
            set_len: 2,
            applied_upserts: 2,
            applied_deletes: 0,
        }
    );
    assert!(ops.deny.rows.contains_key(&IpCidr::V4(v4_old)));
    assert!(ops.deny.rows.contains_key(&IpCidr::V6(v6_old)));

    let v4_new = Ipv4Cidr::parse("10.2.0.9/16").unwrap();
    let v6_new = Ipv6Cidr::parse("2001:db8:2::1/48").unwrap();
    let rsum = Stage0Patch::Deny {
        upserts: vec![IpCidr::V4(v4_new), IpCidr::V6(v6_new)],
        deletes: vec![IpCidr::V4(v4_new)],
    }
    .apply(&mut ops, PatchMode::Replace)
    .expect("parsed replace");
    assert_eq!(
        rsum,
        DeltaSummary {
            set_len: 1,
            applied_upserts: 2,
            applied_deletes: 3,
        }
    );
    assert_eq!(ops.deny.rows.len(), 1);
    assert!(ops.deny.rows.keys().all(|key| matches!(key, IpCidr::V6(_))));
    assert!(ops.deny.rows.contains_key(&IpCidr::V6(v6_new)));
}

#[test]
fn eviction_targets_include_only_surviving_deny_and_tag_upserts() {
    let mut ops = FakeDataSetOps::default();
    let patch = Stage0Patch::ip_tags([("192.0.2.1", 4), ("192.0.2.2", 7)], ["192.0.2.1"]).unwrap();
    assert_eq!(patch.apply(&mut ops, PatchMode::Merge).unwrap().set_len, 1);
    assert_eq!(
        patch.eviction_targets(),
        [IpCidr::parse("192.0.2.2/32").unwrap()]
    );
    let patch = Stage0Patch::deny(["192.0.2.7/24", "2001:db8::1/64"], ["192.0.2.8/24"]).unwrap();
    assert_eq!(
        patch.apply(&mut ops, PatchMode::Replace).unwrap().set_len,
        1
    );
    assert_eq!(
        patch.eviction_targets(),
        [IpCidr::parse("2001:db8::/64").unwrap()]
    );
    let bypass = Stage0Patch::bypass([("192.0.2.0/24", 1)], []).unwrap();
    assert_eq!(bypass.eviction_targets(), []);
}

#[test]
fn activation_error_is_visible_and_retry_reconciles_the_flag() {
    let mut maps = FakeDataSetOps {
        fail_flag: true,
        ..FakeDataSetOps::default()
    };
    let patch = Stage0Patch::ip_tags([("192.0.2.1", 7)], []).unwrap();
    assert!(patch.apply(&mut maps, PatchMode::Replace).is_err());
    assert!(maps.flags.is_empty());
    assert_eq!(maps.ip_tags.rows.len(), 1);
    maps.fail_flag = false;
    let applied = patch.apply(&mut maps, PatchMode::Replace).unwrap();
    assert_eq!(applied.set_len, 1);
    assert_eq!(maps.flags, ConfigFlags::IP_TAG_ACTIVE);
}

#[test]
fn wire_masks_and_tag_addresses_are_checked_before_mutation() {
    for mask in [0, u64::from(u32::MAX) + 1] {
        assert!(Stage0Patch::ip_tags([("192.0.2.1", mask)], []).is_err());
        assert!(Stage0Patch::bypass([("::/0", mask)], []).is_err());
    }
    assert!(Stage0Patch::ip_tags([("::1", 1)], []).is_err());
    assert!(Stage0Patch::ip_tags([], ["invalid"]).is_err());
}
