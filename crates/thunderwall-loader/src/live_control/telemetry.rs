//! Non-blocking telemetry verdict emission onto `DualTelemetryRing` (`--features rpc`).

use thunderwall_api::{Action as ApiAction, DualTelemetryRing, FlowEventKind, FlowEventRecord};
use thunderwall_engine::{FlowDecision, InspectionSnapshot};
use thunderwall_policy::{RuleAction, RuleMode};

use super::now_unix_ms;

/// Emits a compact `FlowEventKind::Verdict` event onto `ring` without blocking L1.
pub fn emit_decision_verdict(
    ring: &DualTelemetryRing,
    decision: &FlowDecision,
    snapshot: &InspectionSnapshot,
) {
    let action = if decision.mode == RuleMode::Shadow {
        ApiAction::ShadowLog
    } else {
        match decision.action {
            RuleAction::Allow => ApiAction::Allow,
            RuleAction::Drop => ApiAction::Drop,
            RuleAction::ShadowLog => ApiAction::ShadowLog,
        }
    };
    let evt = FlowEventRecord {
        flow_id: decision.flow_key.flow_id(),
        timestamp_unix_ms: now_unix_ms(),
        kind: FlowEventKind::Verdict {
            policy_version: snapshot.policy_version.clone(),
            key: Some(decision.packet_meta()),
            action,
            rule_index: decision.matched_rule_index,
            app_proto_id: decision.app_proto_id,
            sni_hash: decision.sni_hash,
            etld1_hash: if decision.dns_etld1_hash != 0 {
                decision.dns_etld1_hash
            } else {
                decision.etld1_hash
            },
            dns_qname_hash: decision.dns_qname_hash,
            ja4_hash: decision.ja4_hash,
            tls_has_ech: decision.flags.tls_has_ech(),
            dns_valid_proto: decision.flags.dns_valid_proto(),
            dns_qtype: decision.dns_qtype,
            dns_label_max_len: decision.dns_label_max_len,
            dns_rcode: decision.dns_rcode,
            fet_yes: decision.flags.fet_yes(),
            evasion_confidence: 0.0,
            evasion_signals: decision.evasion_signals,
        },
    };
    if action == ApiAction::Allow && decision.evasion_signals.is_empty() {
        let _ = ring.push_low(evt);
    } else {
        let _ = ring.push_high(evt);
    }
}
