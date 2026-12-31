use buffa::EnumValue;

use crate::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target as OverrideTarget;
use crate::service::validate_flow_key;
use crate::state::{EngineState, StoredOverride, lock_inner, now_unix_sec, upsert_flow_override};
use crate::{Action, FlowKey, FlowOverrideRequest};

fn ip_override_req(ip: &str, action: EnumValue<Action>, ttl_sec: u32) -> FlowOverrideRequest {
    FlowOverrideRequest {
        target: Some(OverrideTarget::Ip(ip.to_owned())),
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
        for i in 0..300u32 {
            inner.overrides.insert(
                format!("ip:198.51.100.{i}"),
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
            inner.overrides.insert(
                format!("ip:cap:{i}"),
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
fn validate_flow_key_rejects_vlan_above_4095() {
    let base = FlowKey {
        src_ip: vec![192, 0, 2, 1],
        dst_ip: vec![198, 51, 100, 1],
        src_port: 1234,
        dst_port: 443,
        ip_proto: 6,
        vlan_id: 4096,
        ..FlowKey::default()
    };
    let err = validate_flow_key(&base).expect_err("vlan_id 4096 must be rejected");
    assert!(err.contains("4095"), "unexpected error: {err}");

    let ok = FlowKey {
        vlan_id: 4095,
        ..base
    };
    assert!(validate_flow_key(&ok).is_ok());
}
