use super::*;
use crate::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

fn make_rule(
    priority: u32,
    id: &str,
    ips: (&[&str], &[&str]),
    l4: (&[u8], &[PortRange]),
    cel: &str,
    action: RuleAction,
    mode: RuleMode,
) -> RuleSpec {
    let (src, dst) = ips;
    let (protos, ports) = l4;
    RuleSpec {
        priority,
        id: id.to_owned(),
        src_cidrs: src.iter().map(|s| (*s).to_owned()).collect(),
        dst_cidrs: dst.iter().map(|s| (*s).to_owned()).collect(),
        ip_protos: protos.to_vec(),
        dst_ports: ports.to_vec(),
        cel_expr: cel.to_owned(),
        action,
        mode,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn cidrs(raw: &[&str]) -> Vec<IpCidr> {
    raw.iter()
        .map(|s| IpCidr::parse(s).expect("cidr"))
        .collect()
}

#[test]
fn single_rule_l3_l4_shadowing_detected() {
    let snap = PolicyCompiler::compile(
        &[
            make_rule(
                10,
                "broad",
                (&["10.0.0.0/8"], &[]),
                (&[6], &[PortRange::single(443)]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                20,
                "narrow",
                (&["10.1.0.0/16"], &[]),
                (&[6], &[PortRange::single(443)]),
                "",
                RuleAction::Allow,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile");
    let shadowed = snap.find_shadowed_rules();
    assert_eq!(shadowed.len(), 1);
    assert_eq!(shadowed[0].rule_id, "narrow");
    assert_eq!(
        shadowed[0].reason,
        UnreachableReason::ShadowedBy(vec!["broad".to_owned()])
    );
}

#[test]
fn multi_rule_collective_shadowing_lists_all_blockers() {
    let snap = PolicyCompiler::compile(
        &[
            make_rule(
                10,
                "left-half",
                (&["10.0.0.0/9"], &[]),
                (&[6], &[]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                20,
                "right-half",
                (&["10.128.0.0/9"], &[]),
                (&[6], &[]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                30,
                "whole",
                (&["10.0.0.0/8"], &[]),
                (&[6], &[]),
                "",
                RuleAction::Allow,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile");
    let shadowed = snap.find_shadowed_rules();
    assert_eq!(shadowed.len(), 1);
    assert_eq!(shadowed[0].rule_id, "whole");
    assert_eq!(
        shadowed[0].reason,
        UnreachableReason::ShadowedBy(vec!["left-half".to_owned(), "right-half".to_owned()])
    );
}

#[test]
fn partial_overlap_is_not_shadowed() {
    let snap = PolicyCompiler::compile(
        &[
            make_rule(
                10,
                "half",
                (&["10.0.0.0/9"], &[]),
                (&[6], &[]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                20,
                "whole",
                (&["10.0.0.0/8"], &[]),
                (&[6], &[]),
                "",
                RuleAction::Allow,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile");
    assert_eq!(snap.find_shadowed_rules(), []);
}

#[test]
fn cel_structural_equivalence_and_non_shadowing() {
    let snap = PolicyCompiler::compile(
        &[
            make_rule(
                10,
                "cel-a",
                (&[], &[]),
                (&[6], &[PortRange::single(443)]),
                r#"(tls.sni == "a.test")"#,
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                20,
                "cel-b",
                (&[], &[]),
                (&[6], &[PortRange::single(443)]),
                r#"tls.sni == "b.test""#,
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                30,
                "cel-a-dup",
                (&[], &[]),
                (&[6], &[PortRange::single(443)]),
                "tls.sni == 'a.test'",
                RuleAction::Allow,
                RuleMode::Enforce,
            ),
            make_rule(
                40,
                "uncond",
                (&[], &[]),
                (&[6], &[PortRange::single(443)]),
                "",
                RuleAction::Allow,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile");
    let shadowed = snap.find_shadowed_rules();
    assert_eq!(shadowed.len(), 1);
    assert_eq!(shadowed[0].rule_id, "cel-a-dup");
    assert_eq!(
        shadowed[0].reason,
        UnreachableReason::ShadowedBy(vec!["cel-a".to_owned()])
    );
}

#[test]
fn cel_string_shadowing_respects_ignore_case() {
    let snap = PolicyCompiler::compile(
        &[
            make_rule(
                10,
                "sni-upper",
                (&[], &[]),
                (&[6], &[PortRange::single(443)]),
                r#"tls.sni == "A.Example""#,
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                20,
                "sni-lower",
                (&[], &[]),
                (&[6], &[PortRange::single(443)]),
                r#"tls.sni == "a.example""#,
                RuleAction::Allow,
                RuleMode::Enforce,
            ),
            make_rule(
                30,
                "uri-upper",
                (&[], &[]),
                (&[6], &[PortRange::single(80)]),
                r#"http.uri == "/Admin""#,
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                40,
                "uri-lower",
                (&[], &[]),
                (&[6], &[PortRange::single(80)]),
                r#"http.uri == "/admin""#,
                RuleAction::Allow,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile");
    let shadowed = snap.find_shadowed_rules();
    assert_eq!(shadowed.len(), 1);
    assert_eq!(shadowed[0].rule_id, "sni-lower");
    assert_eq!(
        shadowed[0].reason,
        UnreachableReason::ShadowedBy(vec!["sni-upper".to_owned()])
    );
}

#[test]
fn unconditional_shadow_rule_shadows_later_enforce_rule() {
    let snap = PolicyCompiler::compile(
        &[
            make_rule(
                10,
                "shadow-drop",
                (&[], &[]),
                (&[6], &[PortRange::single(80)]),
                "",
                RuleAction::Drop,
                RuleMode::Shadow,
            ),
            make_rule(
                20,
                "enforce-drop",
                (&[], &[]),
                (&[6], &[PortRange::single(80)]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile");
    let shadowed = snap.find_shadowed_rules();
    assert_eq!(shadowed.len(), 1);
    assert_eq!(shadowed[0].rule_id, "enforce-drop");
    assert_eq!(
        shadowed[0].reason,
        UnreachableReason::ShadowedBy(vec!["shadow-drop".to_owned()])
    );
}

#[test]
fn empty_header_space_and_constant_false_detected() {
    let snap = PolicyCompiler::compile(
        &[
            make_rule(
                10,
                "mixed-ip",
                (&["10.0.0.0/8"], &["2001:db8::/32"]),
                (&[], &[]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                20,
                "const-false",
                (&[], &[]),
                (&[], &[]),
                "false",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile");
    let shadowed = snap.find_shadowed_rules();
    assert_eq!(shadowed.len(), 2);
    assert_eq!(shadowed[0].rule_id, "mixed-ip");
    assert_eq!(shadowed[0].reason, UnreachableReason::EmptyHeaderSpace);
    assert_eq!(shadowed[1].rule_id, "const-false");
    assert_eq!(shadowed[1].reason, UnreachableReason::ConstantFalseExpr);
}

#[test]
fn ipv6_collective_shadowing_and_max_boundary_cidrs() {
    let snap = PolicyCompiler::compile(
        &[
            make_rule(
                10,
                "v6-lo",
                (&["2001:db8::/33"], &[]),
                (&[6], &[]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                20,
                "v6-hi",
                (&["2001:db8:8000::/33"], &[]),
                (&[6], &[]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                30,
                "v6-all",
                (&["2001:db8::/32"], &[]),
                (&[6], &[]),
                "",
                RuleAction::Allow,
                RuleMode::Enforce,
            ),
            make_rule(
                40,
                "v4-max",
                (&["255.255.255.255/32"], &[]),
                (&[17], &[PortRange::single(65535)]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                50,
                "v4-max-dup",
                (&["255.255.255.255/32"], &[]),
                (&[17], &[PortRange::single(65535)]),
                "",
                RuleAction::Allow,
                RuleMode::Enforce,
            ),
            make_rule(
                60,
                "v6-max",
                (&["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"], &[]),
                (&[], &[]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile");
    let shadowed = snap.find_shadowed_rules();
    assert_eq!(shadowed.len(), 2);
    assert_eq!(shadowed[0].rule_id, "v6-all");
    assert_eq!(
        shadowed[0].reason,
        UnreachableReason::ShadowedBy(vec!["v6-lo".to_owned(), "v6-hi".to_owned()])
    );
    assert_eq!(shadowed[1].rule_id, "v4-max-dup");
    assert_eq!(
        shadowed[1].reason,
        UnreachableReason::ShadowedBy(vec!["v4-max".to_owned()])
    );
}

#[test]
fn invariant_must_drop_proves_and_catches_ipv6_hole() {
    let inv = PolicyInvariant {
        name: "block-db".to_owned(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![6],
        dst_ports: vec![PortRange::single(5432)],
        expectation: InvariantExpectation::MustDrop,
    };

    // Only IPv4 blocked under default Allow -> IPv6 counterexample emitted.
    let v4_only = PolicyCompiler::compile(
        &[make_rule(
            10,
            "drop-v4-db",
            (&["0.0.0.0/0"], &["0.0.0.0/0"]),
            (&[6], &[PortRange::single(5432)]),
            "",
            RuleAction::Drop,
            RuleMode::Enforce,
        )],
        RuleAction::Allow,
    )
    .expect("compile");
    match v4_only.verify_invariant(&inv) {
        InvariantResult::Violated(ce) => {
            assert_eq!(ce.ips.version().as_u8(), 6);
            assert_eq!(ce.dst_port, 5432);
            assert_eq!(ce.matched_rule_id, None);
            assert!(!ce.conditional);
            assert!(ce.to_string().contains("v6 "));
        }
        other => panic!("expected IPv6 counterexample, got {other:?}"),
    }

    // Unconditional all-version drop proves MustDrop.
    let all_blocked = PolicyCompiler::compile(
        &[make_rule(
            10,
            "drop-db",
            (&[], &[]),
            (&[6], &[PortRange::single(5432)]),
            "",
            RuleAction::Drop,
            RuleMode::Enforce,
        )],
        RuleAction::Allow,
    )
    .expect("compile");
    assert_eq!(all_blocked.verify_invariant(&inv), InvariantResult::Proven);

    // Default Drop also proves MustDrop without explicit rule.
    let default_drop = PolicyCompiler::compile(&[], RuleAction::Drop).expect("compile");
    assert_eq!(default_drop.verify_invariant(&inv), InvariantResult::Proven);
}

#[test]
fn invariant_is_sound_under_conditional_l7_rules() {
    let inv = PolicyInvariant {
        name: "block-db".to_owned(),
        src_cidrs: cidrs(&["10.0.0.0/8"]),
        dst_cidrs: cidrs(&["10.2.0.0/16"]),
        ip_protos: vec![6],
        dst_ports: vec![PortRange::single(5432)],
        expectation: InvariantExpectation::MustDrop,
    };

    // Conditional Enforce Drop alone must NOT prove MustDrop.
    let cond_drop = PolicyCompiler::compile(
        &[make_rule(
            10,
            "cond-drop",
            (&[], &[]),
            (&[6], &[PortRange::single(5432)]),
            r#"tls.sni == "bad.test""#,
            RuleAction::Drop,
            RuleMode::Enforce,
        )],
        RuleAction::Allow,
    )
    .expect("compile");
    assert!(matches!(
        cond_drop.verify_invariant(&inv),
        InvariantResult::Violated(PolicyCounterexample {
            matched_rule_id: None,
            conditional: false,
            ..
        })
    ));

    // Conditional Allow before unconditional Drop must yield Violated { conditional: true }.
    let cond_allow = PolicyCompiler::compile(
        &[
            make_rule(
                10,
                "cond-allow",
                (&[], &[]),
                (&[6], &[PortRange::single(5432)]),
                r#"tls.sni == "ops.test""#,
                RuleAction::Allow,
                RuleMode::Enforce,
            ),
            make_rule(
                20,
                "drop-all",
                (&[], &[]),
                (&[6], &[PortRange::single(5432)]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Drop,
    )
    .expect("compile");
    match cond_allow.verify_invariant(&inv) {
        InvariantResult::Violated(ce) => {
            assert_eq!(ce.matched_rule_id.as_deref(), Some("cond-allow"));
            assert!(ce.conditional);
        }
        other => panic!("expected conditional counterexample, got {other:?}"),
    }
}

#[test]
fn invariant_must_allow_protects_admin_ssh_and_catches_accidental_drop() {
    let admin_ssh = PolicyInvariant {
        name: "keep-admin-ssh".to_owned(),
        src_cidrs: cidrs(&["192.0.2.0/24"]),
        dst_cidrs: cidrs(&["198.51.100.10/32"]),
        ip_protos: vec![6],
        dst_ports: vec![PortRange::single(22)],
        expectation: InvariantExpectation::MustAllow,
    };

    let safe = PolicyCompiler::compile(
        &[make_rule(
            5,
            "allow-admin",
            (&["192.0.2.0/24"], &["198.51.100.10/32"]),
            (&[6], &[PortRange::single(22)]),
            "",
            RuleAction::Allow,
            RuleMode::Enforce,
        )],
        RuleAction::Drop,
    )
    .expect("compile");
    assert_eq!(safe.verify_invariant(&admin_ssh), InvariantResult::Proven);

    let broken = PolicyCompiler::compile(
        &[
            make_rule(
                1,
                "oops-drop",
                (&[], &["198.51.100.0/24"]),
                (&[6], &[PortRange::single(22)]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                5,
                "allow-admin",
                (&["192.0.2.0/24"], &["198.51.100.10/32"]),
                (&[6], &[PortRange::single(22)]),
                "",
                RuleAction::Allow,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Drop,
    )
    .expect("compile");
    match broken.verify_invariant(&admin_ssh) {
        InvariantResult::Violated(ce) => {
            assert_eq!(ce.ips.version().as_u8(), 4);
            assert_eq!(ce.matched_rule_id.as_deref(), Some("oops-drop"));
            assert!(!ce.conditional);
            assert!(ce.to_string().contains("v4 "));
        }
        other => panic!("expected violation, got {other:?}"),
    }
}

#[test]
fn ports_to_ranges_merges_validated_port_ranges_and_rejects_inverted_construction() {
    assert!(PortRange::new(443, 80).is_none());
    assert_eq!(ports_to_ranges(&[]), vec![(0, u16::MAX)]);
    assert_eq!(
        ports_to_ranges(&[
            PortRange::new(443, 445).expect("valid"),
            PortRange::single(446),
            PortRange::new(80, 90).expect("valid"),
            PortRange::new(85, 100).expect("valid"),
        ]),
        vec![(80, 100), (443, 446)]
    );

    let inv = PolicyInvariant {
        name: "drop-app-band".to_owned(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![6],
        dst_ports: vec![PortRange::new(8000, 8010).expect("valid")],
        expectation: InvariantExpectation::MustDrop,
    };

    let covered = PolicyCompiler::compile(
        &[
            make_rule(
                10,
                "drop-low",
                (&[], &[]),
                (&[6], &[PortRange::new(8000, 8005).expect("valid")]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                20,
                "drop-high",
                (&[], &[]),
                (&[6], &[PortRange::new(8006, 8010).expect("valid")]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile");
    assert_eq!(covered.verify_invariant(&inv), InvariantResult::Proven);

    let gapped = PolicyCompiler::compile(
        &[
            make_rule(
                10,
                "drop-low",
                (&[], &[]),
                (&[6], &[PortRange::new(8000, 8004).expect("valid")]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
            make_rule(
                20,
                "drop-high",
                (&[], &[]),
                (&[6], &[PortRange::new(8006, 8010).expect("valid")]),
                "",
                RuleAction::Drop,
                RuleMode::Enforce,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile");
    match gapped.verify_invariant(&inv) {
        InvariantResult::Violated(ce) => assert_eq!(ce.dst_port, 8005),
        other => panic!("expected gap counterexample at port 8005, got {other:?}"),
    }
}

#[test]
fn compound_mismatch_does_not_affect_the_next_comparison() {
    let rule = |priority, id, cel| {
        make_rule(
            priority,
            id,
            (&[], &[]),
            (&[6], &[PortRange::single(443)]),
            cel,
            RuleAction::Drop,
            RuleMode::Enforce,
        )
    };
    let snap = PolicyCompiler::compile(
        &[
            rule(10, "a", "tls.sni == 'a.test' && tls.sni != 'a.invalid'"),
            rule(20, "b", "tls.sni == 'b.test' && tls.sni != 'b.invalid'"),
            rule(30, "b-dup", "tls.sni == 'b.test' && tls.sni != 'b.invalid'"),
        ],
        RuleAction::Allow,
    )
    .expect("compile");
    let shadowed = snap.find_shadowed_rules();
    assert_eq!(shadowed.len(), 1);
    assert_eq!(shadowed[0].rule_id, "b-dup");
    assert_eq!(
        shadowed[0].reason,
        UnreachableReason::ShadowedBy(vec!["b".to_owned()])
    );
}
