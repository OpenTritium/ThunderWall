use std::net::{IpAddr, Ipv4Addr};

use buffa::EnumValue;
use thunderwall_api::OverrideTarget;

use crate::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target as ProtoOverrideTarget;
use crate::state::{EngineState, StoredOverride, lock_inner, now_unix_sec, upsert_flow_override};
use crate::{Action, FlowKey, FlowOverrideRequest};

fn ip_override_req(ip: &str, action: EnumValue<Action>, ttl_sec: u32) -> FlowOverrideRequest {
    FlowOverrideRequest {
        target: Some(ProtoOverrideTarget::Ip(ip.to_owned())),
        action,
        ttl_sec,
        ..FlowOverrideRequest::default()
    }
}

fn flow_override_req(
    flow: FlowKey,
    action: EnumValue<Action>,
    ttl_sec: u32,
) -> FlowOverrideRequest {
    FlowOverrideRequest {
        target: Some(ProtoOverrideTarget::Flow(Box::new(flow))),
        action,
        ttl_sec,
        ..FlowOverrideRequest::default()
    }
}

#[test]
fn expired_overrides_are_pruned_and_cap_enforced() {
    let state = EngineState::default();
    let now = now_unix_sec();
    {
        let mut inner = lock_inner(&state);
        for i in 0..300u16 {
            let octets = i.to_be_bytes();
            inner.overrides.insert(
                OverrideTarget::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, octets[0], octets[1]))),
                StoredOverride {
                    priority: 0,
                    expire_unix_sec: now.saturating_sub(1),
                },
            );
        }
    }
    assert_eq!(lock_inner(&state).overrides.len(), 300);

    let inserted = upsert_flow_override(
        &state,
        &ip_override_req("203.0.113.1", EnumValue::Known(Action::ACTION_DROP), 60),
    );
    assert!(inserted.accepted, "{}", inserted.error_detail);
    assert_eq!(
        lock_inner(&state).overrides.len(),
        1,
        "expired overrides must be pruned when map reaches 256 entries"
    );

    let cap = 65_536usize;
    {
        let mut inner = lock_inner(&state);
        for i in 1..cap {
            let octets = u16::try_from(i).expect("cap fits in u16").to_be_bytes();
            inner.overrides.insert(
                OverrideTarget::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, octets[0], octets[1]))),
                StoredOverride {
                    priority: 0,
                    expire_unix_sec: now.saturating_add(3600),
                },
            );
        }
    }
    assert_eq!(lock_inner(&state).overrides.len(), cap);

    let rejected = upsert_flow_override(
        &state,
        &ip_override_req("203.0.113.2", EnumValue::Known(Action::ACTION_DROP), 60),
    );
    assert!(
        !rejected.accepted,
        "new override must be rejected once active override cap is reached"
    );

    let updated = upsert_flow_override(
        &state,
        &ip_override_req("203.0.113.1", EnumValue::Known(Action::ACTION_ALLOW), 120),
    );
    assert!(
        updated.accepted,
        "updating an existing override must still succeed at cap: {}",
        updated.error_detail
    );

    let revoked = upsert_flow_override(
        &state,
        &ip_override_req(
            "203.0.113.1",
            EnumValue::Known(Action::ACTION_UNSPECIFIED),
            0,
        ),
    );
    assert!(
        revoked.accepted,
        "revoking an existing override with ACTION_UNSPECIFIED must succeed: {}",
        revoked.error_detail
    );

    let room_freed = upsert_flow_override(
        &state,
        &ip_override_req("203.0.113.2", EnumValue::Known(Action::ACTION_DROP), 60),
    );
    assert!(
        room_freed.accepted,
        "new override must succeed after freeing one slot: {}",
        room_freed.error_detail
    );
}

#[test]
fn flow_override_rejects_invalid_action_when_ttl_positive() {
    let state = EngineState::default();
    for action in [
        EnumValue::Known(Action::ACTION_UNSPECIFIED),
        EnumValue::Known(Action::ACTION_SHADOW_LOG),
        EnumValue::Unknown(99),
    ] {
        let nack = upsert_flow_override(&state, &ip_override_req("192.0.2.5", action, 60));
        assert!(!nack.accepted, "expected NACK for action={action:?}");
        assert_eq!(
            nack.error_detail,
            "action must be ACTION_ALLOW or ACTION_DROP when ttl_sec > 0"
        );
    }

    for action in [
        EnumValue::Known(Action::ACTION_ALLOW),
        EnumValue::Known(Action::ACTION_DROP),
    ] {
        let ack = upsert_flow_override(&state, &ip_override_req("192.0.2.5", action, 60));
        assert!(
            ack.accepted,
            "expected ACK for action={action:?}: {}",
            ack.error_detail
        );
    }
}

#[test]
fn flow_override_rejects_vlan_above_4095() {
    let state = EngineState::default();
    let base = FlowKey {
        src_ip: vec![192, 0, 2, 1],
        dst_ip: vec![198, 51, 100, 1],
        src_port: 1234,
        dst_port: 443,
        ip_proto: 6,
        vlan_id: 4096,
        ..FlowKey::default()
    };
    let nack = upsert_flow_override(
        &state,
        &flow_override_req(base.clone(), EnumValue::Known(Action::ACTION_DROP), 60),
    );
    assert!(!nack.accepted, "vlan_id 4096 must be rejected");
    assert_eq!(nack.override_id, 0);
    assert!(
        nack.error_detail.contains("4095"),
        "unexpected error: {}",
        nack.error_detail
    );

    let ok = FlowKey {
        vlan_id: 4095,
        ..base
    };
    let ack = upsert_flow_override(
        &state,
        &flow_override_req(ok, EnumValue::Known(Action::ACTION_DROP), 60),
    );
    assert!(ack.accepted, "{}", ack.error_detail);
}

#[test]
fn flow_override_rejects_mixed_ipv4_and_ipv6_flow_key() {
    let state = EngineState::default();
    let v4 = vec![192, 0, 2, 1];
    let v6 = vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for (src_ip, dst_ip) in [(v4.clone(), v6.clone()), (v6, v4)] {
        let nack = upsert_flow_override(
            &state,
            &flow_override_req(
                FlowKey {
                    src_ip,
                    dst_ip,
                    src_port: 1234,
                    dst_port: 443,
                    ip_proto: 6,
                    ..FlowKey::default()
                },
                EnumValue::Known(Action::ACTION_DROP),
                60,
            ),
        );
        assert!(!nack.accepted, "mixed IPv4/IPv6 FlowKey must be rejected");
        assert_eq!(nack.override_id, 0);
        assert!(
            nack.error_detail.contains("both be 4 bytes"),
            "unexpected error: {}",
            nack.error_detail
        );
    }
}

#[test]
fn flow_override_rejects_allow_with_send_rst() {
    let state = EngineState::default();
    let mut allow_rst = ip_override_req("192.0.2.9", EnumValue::Known(Action::ACTION_ALLOW), 60);
    allow_rst.send_rst = true;
    let nack = upsert_flow_override(&state, &allow_rst);
    assert!(
        !nack.accepted,
        "ACTION_ALLOW with send_rst=true must be rejected"
    );
    assert_eq!(nack.override_id, 0);
    assert!(
        nack.error_detail.contains("ACTION_ALLOW"),
        "unexpected error: {}",
        nack.error_detail
    );

    let mut drop_rst = ip_override_req("192.0.2.9", EnumValue::Known(Action::ACTION_DROP), 60);
    drop_rst.send_rst = true;
    let ack = upsert_flow_override(&state, &drop_rst);
    assert!(ack.accepted, "{}", ack.error_detail);
}

#[test]
fn embedded_dataset_metadata_follows_the_normalized_store() {
    use crate::{DataSetDelta, DataSetEntry, DataSetKind};
    let state = EngineState::default();
    let apply = |names: &[&str], replace_all, deletes: &[&str]| {
        crate::state::patch_data_set(
            &state,
            DataSetDelta {
                set_id: "allow".to_owned(),
                kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_DOMAIN),
                upserts: names
                    .iter()
                    .map(|s| DataSetEntry {
                        key: (*s).to_owned(),
                        ..DataSetEntry::default()
                    })
                    .collect(),
                deletes: deletes.iter().map(|s| (*s).to_owned()).collect(),
                replace_all,
                ..DataSetDelta::default()
            },
        )
    };
    let first = apply(&["ABC.test.", "abc.test", "other.test"], false, &[]);
    assert_eq!(first.applied_upserts, 3);
    assert_eq!(state.dataset_len("allow"), Some(2));
    assert!(!apply(&["*.bad*"], false, &[]).accepted);
    assert_eq!(state.dataset_len("allow"), Some(2));
    let replace = apply(&["abc.test", "next.test"], true, &["ABC.TEST."]);
    assert_eq!(replace.revision, 2);
    assert_eq!(replace.applied_deletes, 2);
    assert_eq!(state.dataset_len("allow"), Some(1));
}

#[test]
fn embedded_stage0_counts_canonical_keys_and_rejects_invalid_updates_atomically() {
    use crate::{DataSetDelta, DataSetEntry, DataSetKind};
    let state = EngineState::default();
    let apply = |set_id: &str, kind: DataSetKind, rows: &[(&str, u64)], deletes: &[&str]| {
        crate::state::patch_data_set(
            &state,
            DataSetDelta {
                set_id: set_id.to_owned(),
                kind: EnumValue::Known(kind),
                upserts: rows
                    .iter()
                    .map(|(key, tag)| DataSetEntry {
                        key: (*key).to_owned(),
                        tag_bits: *tag,
                        ..DataSetEntry::default()
                    })
                    .collect(),
                deletes: deletes.iter().copied().map(str::to_owned).collect(),
                ..DataSetDelta::default()
            },
        )
    };
    let kind = DataSetKind::DATA_SET_KIND_CIDR;
    let first = apply(
        "stage0_deny",
        kind,
        &[
            ("192.0.2.1/24", 0),
            ("192.0.2.7/24", 0),
            ("2001:db8::2/64", 0),
        ],
        &[],
    );
    assert!(first.accepted);
    assert_eq!(first.applied_upserts, 3);
    assert_eq!(state.dataset_len("stage0_deny"), Some(2));
    for bad in [
        apply("stage0_deny", kind, &[("198.51.100.1/24", 0)], &["bad"]),
        apply("stage0_deny", kind, &[("192.0.2.1/24", 1)], &[]),
        apply(
            "a",
            DataSetKind::DATA_SET_KIND_DOMAIN,
            &[("abc.test", 2)],
            &[],
        ),
        apply("b", DataSetKind::DATA_SET_KIND_JA4, &[("xyz", 2)], &[]),
        apply("stage0_bypass", kind, &[("198.51.100.1/24", 0)], &[]),
        apply(
            "ip_tag_v4",
            DataSetKind::DATA_SET_KIND_ENTITY_TAG,
            &[("192.0.2.1", 1 << 32)],
            &[],
        ),
        apply("stage0_deny", DataSetKind::DATA_SET_KIND_DOMAIN, &[], &[]),
        apply("domain_deny", DataSetKind::DATA_SET_KIND_JA4, &[], &[]),
        apply("ja4_deny", DataSetKind::DATA_SET_KIND_DOMAIN, &[], &[]),
    ] {
        assert!(!bad.accepted);
        assert_eq!(bad.revision, 1);
        assert_ne!(bad.error_detail, "");
    }
    assert_eq!(state.dataset_len("stage0_deny"), Some(2));
    let deleted = apply(
        "stage0_deny",
        kind,
        &[],
        &["192.0.2.255/24", "192.0.2.3/24"],
    );
    assert_eq!(deleted.revision, 2);
    assert_eq!(deleted.applied_deletes, 1);
    assert_eq!(state.dataset_len("stage0_deny"), Some(1));
}

#[test]
fn dataset_patch_conversions_reject_unsupported_and_bad_tags() {
    use crate::{DataSetDelta, DataSetEntry, DataSetKind, DataSetPatch, HookErrorCode};

    for req in [
        DataSetDelta {
            set_id: "unknown_set".to_owned(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR),
            ..DataSetDelta::default()
        },
        DataSetDelta {
            set_id: "stage0_deny".to_owned(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_ENTITY_TAG),
            ..DataSetDelta::default()
        },
        DataSetDelta {
            set_id: String::new(),
            kind: EnumValue::Known(DataSetKind::DATA_SET_KIND_DOMAIN),
            ..DataSetDelta::default()
        },
    ] {
        let err = DataSetPatch::try_from(req.clone()).expect_err("unsupported patch must fail");
        assert_eq!(
            err.code,
            HookErrorCode::InvalidArgument,
            "req={req:?} err={err:?}"
        );
    }

    for (set_id, kind, tag_bits) in [
        ("ip_tag_v4", DataSetKind::DATA_SET_KIND_ENTITY_TAG, 0),
        (
            "ip_tag_v4",
            DataSetKind::DATA_SET_KIND_ENTITY_TAG,
            u64::from(u32::MAX) + 1,
        ),
        ("stage0_bypass", DataSetKind::DATA_SET_KIND_CIDR, 0),
        (
            "stage0_bypass",
            DataSetKind::DATA_SET_KIND_CIDR,
            u64::from(u32::MAX) + 1,
        ),
    ] {
        let err = DataSetPatch::try_from(DataSetDelta {
            set_id: set_id.to_owned(),
            kind: EnumValue::Known(kind),
            replace_all: true,
            upserts: vec![
                DataSetEntry {
                    key: "10.0.0.1".to_owned(),
                    tag_bits: 1,
                    ..DataSetEntry::default()
                },
                DataSetEntry {
                    key: "10.0.0.2".to_owned(),
                    tag_bits,
                    ..DataSetEntry::default()
                },
            ],
            ..DataSetDelta::default()
        })
        .expect_err("invalid tag_bits must fail atomically");
        assert_eq!(err.code, HookErrorCode::InvalidArgument);
    }
}
