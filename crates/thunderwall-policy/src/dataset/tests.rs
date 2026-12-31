use thunderwall_common::{DomainHash, Etld1Hash, Ja4Hash, PortRange};

use super::*;

#[test]
fn domain_dataset_matches_exact_wildcard_case_and_rejects_boundaries() {
    let mut store = LiveDataSetStore::new();
    let (u, d) = store
        .apply_patch(
            "domain_deny",
            LiveDataSetKind::Domain,
            &["Evil.Example.".to_owned(), "*.Sub.Bad.Org".to_owned()],
            &[],
            false,
        )
        .expect("apply domain patch");
    assert_eq!((u, d), (2, 0));
    assert!(store.has_entries("domain_deny"));
    assert!(store.matches_domain("domain_deny", "evil.example"));
    assert!(store.matches_domain("domain_deny", "EVIL.EXAMPLE."));
    assert!(store.matches_domain("domain_deny", "a.sub.bad.org"));
    assert!(store.matches_domain("domain_deny", "a.b.sub.bad.org"));
    assert!(!store.matches_domain("domain_deny", "sub.bad.org"));
    assert!(!store.matches_domain("domain_deny", "notsub.bad.org"));
    assert!(!store.matches_domain("domain_deny", "ok.example"));

    // Invalid entry rejects atomically without altering existing set.
    for bad in [
        "*bad.org",
        "a..org",
        ".bad.org",
        "bad.org..",
        "*..org",
        "*.bad*.org",
        "*.",
    ] {
        assert!(
            store
                .apply_patch(
                    "domain_deny",
                    LiveDataSetKind::Domain,
                    &["good.org".to_owned(), bad.to_owned()],
                    &[],
                    false,
                )
                .is_err(),
            "accepted {bad:?}"
        );
    }
    assert!(store.matches_domain("domain_deny", "evil.example"));
    assert!(!store.matches_domain("domain_deny", "good.org"));

    // replace_all prunes stale entries; explicit delete wins if also in upserts.
    let (u2, d2) = store
        .apply_patch(
            "domain_deny",
            LiveDataSetKind::Domain,
            &["new.example".to_owned(), "dropme.example".to_owned()],
            &["dropme.example".to_owned()],
            true,
        )
        .expect("replace_all");
    assert_eq!((u2, d2), (2, 3));
    assert!(!store.matches_domain("domain_deny", "evil.example"));
    assert!(!store.matches_domain("domain_deny", "a.sub.bad.org"));
    assert!(!store.matches_domain("domain_deny", "dropme.example"));
    assert!(store.matches_domain("domain_deny", "new.example"));

    // Empty replace_all clears the set completely.
    let (u3, d3) = store
        .apply_patch("domain_deny", LiveDataSetKind::Domain, &[], &[], true)
        .expect("clear");
    assert_eq!((u3, d3), (0, 1));
    assert!(!store.has_entries("domain_deny"));
}

#[test]
fn ja4_dataset_exact_match_replace_all_and_kind_guard() {
    let mut store = LiveDataSetStore::new();
    let fp1 = "t13d1516h2_8daaf6152771_e5627efa2ab1".to_owned();
    let fp2 = "t13d1715h2_5b57614c22b0_3cbfd9057e0d".to_owned();
    assert_eq!(
        store.apply_patch(
            "ja4_deny",
            LiveDataSetKind::Ja4,
            std::slice::from_ref(&fp1),
            &[],
            false
        ),
        Ok((1, 0))
    );
    assert!(store.matches_ja4("ja4_deny", &fp1));
    assert!(!store.matches_ja4("ja4_deny", &fp2));
    assert!(
        store
            .apply_patch(
                "ja4_deny",
                LiveDataSetKind::Domain,
                &["bad.org".to_owned()],
                &[],
                false
            )
            .is_err()
    );
    assert_eq!(
        store.apply_patch(
            "ja4_deny",
            LiveDataSetKind::Ja4,
            std::slice::from_ref(&fp2),
            &[],
            true
        ),
        Ok((1, 1))
    );
    assert!(!store.matches_ja4("ja4_deny", &fp1));
    assert!(store.matches_ja4("ja4_deny", &fp2));
}

#[test]
fn ja4_dataset_matches_case_insensitively() {
    let mut store = LiveDataSetStore::new();
    let lower = "t13d1516h2_8daaf6152771_e5627efa2ab1".to_owned();
    let upper = lower.to_ascii_uppercase();
    assert_eq!(
        store.apply_patch(
            "ja4_deny",
            LiveDataSetKind::Ja4,
            std::slice::from_ref(&lower),
            &[],
            false,
        ),
        Ok((1, 0))
    );
    assert!(store.matches_ja4("ja4_deny", &upper));
    assert!(store.matches_ja4("ja4_deny", &lower));

    // Insert uppercase, query lowercase, delete uppercase.
    let mixed = "T13D1715H2_5B57614C22B0_3CBFD9057E0D".to_owned();
    assert_eq!(
        store.apply_patch(
            "ja4_deny",
            LiveDataSetKind::Ja4,
            std::slice::from_ref(&mixed),
            &[],
            false,
        ),
        Ok((1, 0))
    );
    assert!(store.matches_ja4("ja4_deny", &mixed.to_ascii_lowercase()));
    assert_eq!(
        store.apply_patch("ja4_deny", LiveDataSetKind::Ja4, &[], &[upper], false),
        Ok((0, 1))
    );
    assert!(!store.matches_ja4("ja4_deny", &lower));
    assert!(store.matches_ja4("ja4_deny", &mixed.to_ascii_lowercase()));
}

#[test]
fn capacity_cap_hash_matching_and_wildcard_rule_count() {
    let mut store = LiveDataSetStore::with_max_entries(2);
    assert_eq!(store.max_total_entries(), 2);
    assert_eq!(
        store.apply_patch(
            "d1",
            LiveDataSetKind::Domain,
            &["evil.example".to_owned(), "*.bad.org".to_owned()],
            &[],
            false,
        ),
        Ok((2, 0))
    );
    assert_eq!(store.total_entries(), 2);

    // Exceeding capacity across another set rejects atomically.
    assert!(
        store
            .apply_patch(
                "j1",
                LiveDataSetKind::Ja4,
                &["t13d1516h2_aa_bb".to_owned()],
                &[],
                false,
            )
            .is_err()
    );
    assert_eq!(store.total_entries(), 2);
    assert!(!store.has_entries("j1"));

    // replace_all exceeding cap also rejects without mutating existing set.
    assert!(
        store
            .apply_patch(
                "d1",
                LiveDataSetKind::Domain,
                &["a.com".to_owned(), "b.com".to_owned(), "c.com".to_owned()],
                &[],
                true,
            )
            .is_err()
    );
    assert!(store.matches_domain("d1", "evil.example"));

    // Hash lookups: exact, wildcard subdomain (not bare apex), zero hash = false.
    let evil_h = DomainHash::from_domain("evil.example");
    let evil_etld1_h = Etld1Hash::from_etld1("evil.example");
    let bad_sni_h = DomainHash::from_domain("bad.org");
    let bad_etld1_h = Etld1Hash::from_etld1("bad.org");
    let sub_h = DomainHash::from_domain("x.bad.org");
    assert!(store.matches_domain_hash("d1", evil_h, evil_etld1_h));
    assert!(store.matches_domain_hash("d1", sub_h, bad_etld1_h));
    assert!(!store.matches_domain_hash("d1", bad_sni_h, bad_etld1_h));
    assert!(!store.matches_domain_hash("d1", DomainHash::ZERO, bad_etld1_h));
    assert!(store.matches_etld1_hash("d1", bad_etld1_h));
    assert!(!store.matches_domain_hash("d1", DomainHash::ZERO, Etld1Hash::ZERO));
    assert!(!store.matches_etld1_hash("d1", Etld1Hash::ZERO));

    // Deleting frees capacity for a JA4 set and verifies JA4 hash lookup.
    assert_eq!(
        store.apply_patch(
            "d1",
            LiveDataSetKind::Domain,
            &[],
            &["evil.example".to_owned()],
            false,
        ),
        Ok((0, 1))
    );
    let fp = "t13d1516h2_aa_bb".to_owned();
    assert_eq!(
        store.apply_patch(
            "j1",
            LiveDataSetKind::Ja4,
            std::slice::from_ref(&fp),
            &[],
            false,
        ),
        Ok((1, 0))
    );
    assert!(store.matches_ja4_hash("j1", Ja4Hash::from_ja4_bytes(fp.as_bytes())));
    assert!(!store.matches_ja4_hash("j1", Ja4Hash::ZERO));
}

#[test]
fn wildcard_l3_l4_rule_count_counts_only_fully_wildcard_rules() {
    let rules = vec![
        crate::RuleSpec {
            priority: 1,
            id: "scoped".to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![PortRange::single(443)],
            cel_expr: "tls.has_sni".to_owned(),
            action: crate::RuleAction::Allow,
            mode: crate::RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
        crate::RuleSpec {
            priority: 2,
            id: "wild-empty".to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: Vec::new(),
            dst_ports: Vec::new(),
            cel_expr: "tls.sni.inDataSet('d1')".to_owned(),
            action: crate::RuleAction::Drop,
            mode: crate::RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
        crate::RuleSpec {
            priority: 3,
            id: "wild-full-port".to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: Vec::new(),
            dst_ports: vec![PortRange::ANY],
            cel_expr: String::new(),
            action: crate::RuleAction::Allow,
            mode: crate::RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
    ];
    let snap = crate::PolicyCompiler::compile(&rules, crate::RuleAction::Allow).unwrap();
    assert_eq!(snap.wildcard_l3_l4_rule_count(), 2);
    assert_eq!(snap.source_rules().len(), 3);
}

#[test]
fn incremental_patch_overflow_leaves_existing_store_unmodified() {
    let mut store = LiveDataSetStore::with_max_entries(2);
    assert_eq!(
        store.apply_patch(
            "d1",
            LiveDataSetKind::Domain,
            &["a.example".to_owned(), "*.b.example".to_owned()],
            &[],
            false,
        ),
        Ok((2, 0))
    );
    let before_domain = store.clone();
    assert!(
        store
            .apply_patch(
                "d1",
                LiveDataSetKind::Domain,
                &["c.example".to_owned(), "d.example".to_owned()],
                &["a.example".to_owned()],
                false,
            )
            .is_err()
    );
    assert_eq!(store, before_domain);

    let mut ja4 = LiveDataSetStore::with_max_entries(2);
    let fp1 = "t13d1516h2_aa_bb".to_owned();
    let fp2 = "t13d1516h2_cc_dd".to_owned();
    let fp3 = "t13d1516h2_ee_ff".to_owned();
    let fp4 = "t13d1516h2_11_22".to_owned();
    assert_eq!(
        ja4.apply_patch(
            "j1",
            LiveDataSetKind::Ja4,
            &[fp1.clone(), fp2.clone()],
            &[],
            false,
        ),
        Ok((2, 0))
    );
    let before_ja4 = ja4.clone();
    assert!(
        ja4.apply_patch("j1", LiveDataSetKind::Ja4, &[fp3, fp4], &[fp1], false,)
            .is_err()
    );
    assert_eq!(ja4, before_ja4);
}

#[test]
fn incremental_patch_overlapping_upsert_and_delete_preserves_delete_wins() {
    let mut store = LiveDataSetStore::with_max_entries(2);
    assert_eq!(
        store.apply_patch(
            "d1",
            LiveDataSetKind::Domain,
            &["keep.example".to_owned(), "drop.example".to_owned()],
            &[],
            false,
        ),
        Ok((2, 0))
    );
    // Overlapping upsert+delete on both an existing key and a new key:
    // delete wins, net size stays 2 (<= cap), and duplicate delete counts once.
    assert_eq!(
        store.apply_patch(
            "d1",
            LiveDataSetKind::Domain,
            &[
                "new.example".to_owned(),
                "drop.example".to_owned(),
                "temp.example".to_owned(),
            ],
            &[
                "drop.example".to_owned(),
                "drop.example".to_owned(),
                "temp.example".to_owned(),
            ],
            false,
        ),
        Ok((3, 2))
    );
    assert_eq!(store.total_entries(), 2);
    assert!(store.matches_domain("d1", "keep.example"));
    assert!(store.matches_domain("d1", "new.example"));
    assert!(!store.matches_domain("d1", "drop.example"));
    assert!(!store.matches_domain("d1", "temp.example"));
    assert!(!store.matches_domain_hash(
        "d1",
        DomainHash::from_domain("drop.example"),
        Etld1Hash::from_etld1("drop.example"),
    ));
    assert!(!store.matches_domain_hash(
        "d1",
        DomainHash::from_domain("temp.example"),
        Etld1Hash::from_etld1("temp.example"),
    ));

    // Same semantics for a brand-new Domain set where upsert+delete cancels to empty.
    assert_eq!(
        store.apply_patch(
            "d_empty",
            LiveDataSetKind::Domain,
            &["*.ephemeral.example".to_owned()],
            &["*.ephemeral.example".to_owned()],
            false,
        ),
        Ok((1, 1))
    );
    assert!(!store.has_entries("d_empty"));

    // Same semantics for JA4 incremental patch.
    let mut ja4 = LiveDataSetStore::with_max_entries(2);
    let fp1 = "t13d1516h2_aa_bb".to_owned();
    let fp2 = "t13d1516h2_cc_dd".to_owned();
    let fp3 = "t13d1516h2_ee_ff".to_owned();
    let fp4 = "t13d1516h2_11_22".to_owned();
    assert_eq!(
        ja4.apply_patch(
            "j1",
            LiveDataSetKind::Ja4,
            &[fp1.clone(), fp2.clone()],
            &[],
            false,
        ),
        Ok((2, 0))
    );
    assert_eq!(
        ja4.apply_patch(
            "j1",
            LiveDataSetKind::Ja4,
            &[fp3.clone(), fp2.clone(), fp4.clone()],
            &[fp2.clone(), fp2.clone(), fp4.clone()],
            false,
        ),
        Ok((3, 2))
    );
    assert_eq!(ja4.total_entries(), 2);
    assert!(ja4.matches_ja4("j1", &fp1));
    assert!(ja4.matches_ja4("j1", &fp3));
    assert!(!ja4.matches_ja4("j1", &fp2));
    assert!(!ja4.matches_ja4("j1", &fp4));
    assert!(!ja4.matches_ja4_hash("j1", Ja4Hash::from_ja4_bytes(fp2.as_bytes())));
    assert!(!ja4.matches_ja4_hash("j1", Ja4Hash::from_ja4_bytes(fp4.as_bytes())));
}

#[test]
fn cloned_directory_detaches_only_after_validation_and_only_for_the_edited_set() {
    use std::sync::Arc;
    let mut store = LiveDataSetStore::with_max_entries(3);
    for set in ["a", "b"] {
        store
            .apply_patch(
                set,
                LiveDataSetKind::Domain,
                &["old.test".into()],
                &[],
                true,
            )
            .unwrap();
    }
    let old = store.clone();
    let old_encoding = crate::encode_datasets_lkg(&old).unwrap();
    assert!(Arc::ptr_eq(&old.sets, &store.sets));
    for invalid in [vec![String::new()], vec!["x.test".into(), "y.test".into()]] {
        assert!(
            store
                .apply_patch("a", LiveDataSetKind::Domain, &invalid, &[], false)
                .is_err()
        );
        assert!(Arc::ptr_eq(&old.sets, &store.sets));
    }
    assert_eq!(
        store.apply_patch(
            "a",
            LiveDataSetKind::Domain,
            &["new.test".into()],
            &["old.test".into()],
            false
        ),
        Ok((1, 1))
    );
    assert!(!Arc::ptr_eq(&old.sets, &store.sets));
    assert!(!Arc::ptr_eq(&old.sets["a"], &store.sets["a"]));
    assert!(Arc::ptr_eq(&old.sets["b"], &store.sets["b"]));
    assert!(old.matches_domain("a", "old.test"));
    assert!(!old.matches_domain("a", "new.test"));
    assert!(!store.matches_domain("a", "old.test"));
    assert!(store.matches_domain("a", "new.test"));
    assert_eq!(crate::encode_datasets_lkg(&old).unwrap(), old_encoding);
}

#[test]
fn normalized_updates_keep_old_partitions_and_all_lookup_forms_consistent() {
    let mut store = LiveDataSetStore::new();
    let kind = LiveDataSetKind::Domain;
    let keys: Vec<_> = (0..5000).map(|i| format!("Host-{i}.Test.")).collect();
    assert_eq!(
        store.apply_patch("d", kind, &keys, &[], true),
        Ok((5000, 0))
    );
    let original = store.clone();
    let unchanged = ["host-1.test".to_owned(), "HOST-1.TEST.".to_owned()];
    assert_eq!(
        store.apply_patch("d", kind, &unchanged, &[], false),
        Ok((2, 0))
    );
    assert!(Arc::ptr_eq(&original.sets, &store.sets));
    let names = [
        "*.a.test".to_owned(),
        "*.sub.a.test".to_owned(),
        "exact.test".to_owned(),
    ];
    assert_eq!(
        store.apply_patch("d", kind, &names, &unchanged, false),
        Ok((3, 1))
    );
    assert_eq!(store.set_len("d"), 5002);
    assert!(original.matches_domain("d", "HOST-1.TEST"));
    assert!(!store.matches_domain("d", "HOST-1.TEST"));
    assert!(store.matches_domain("d", "z.y.x.a.test"));
    assert!(store.matches_domain_hash(
        "d",
        DomainHash::from_domain("z.a.test"),
        Etld1Hash::from_etld1("a.test")
    ));
    assert!(store.matches_domain_hash("d", DomainHash::from_domain("exact.test"), Etld1Hash::ZERO));
    assert_eq!(
        store.apply_patch("d", kind, &[], &names[..1], false),
        Ok((0, 1))
    );
    assert!(!store.matches_domain_hash(
        "d",
        DomainHash::from_domain("z.a.test"),
        Etld1Hash::from_etld1("a.test")
    ));
    assert!(!store.matches_domain("d", "x.a.test"));
    assert!(store.matches_domain("d", "x.sub.a.test"));
    assert_eq!(
        store.apply_patch("d", kind, &[], &keys[..4900], false),
        Ok((0, 4899))
    );
    assert_eq!(store.set_len("d"), 102);
    assert_eq!(store.total_entries(), 102);
    let encoded = crate::encode_datasets_lkg(&store).unwrap();
    assert_eq!(store, crate::decode_datasets_lkg(&encoded).unwrap());
    assert!(store.matches_domain("d", "HOST-4999.TEST"));
    assert!(!store.matches_domain("d", "HOST-3999.TEST"));
    assert_eq!(
        store.apply_patch("d", kind, &keys, &[], false),
        Ok((5000, 0))
    );
    assert_eq!(store.total_entries(), 5002);
    assert_eq!(
        store.apply_patch("d", kind, &keys, &keys[2..4], true),
        Ok((5000, 4))
    );
    assert_eq!(store.total_entries(), 4998);
    assert_eq!(original.total_entries(), 5000);
}

#[test]
fn replacement_kind_switch_retires_the_previous_namespace() {
    let mut store = LiveDataSetStore::default();
    let items = ["one.test".into(), "*.one.test".into()];
    assert_eq!(
        store.apply_patch("test", LiveDataSetKind::Domain, &items, &[], true),
        Ok((2, 0))
    );
    assert_eq!(
        store.apply_patch("test", LiveDataSetKind::Ja4, &items[..1], &[], true),
        Ok((1, 2))
    );
    assert!(!store.matches_domain("test", "one.test"));
    assert!(store.matches_ja4("test", "one.test"));
    assert_eq!(store.total_entries(), 1);
}

#[test]
fn wildcard_limit_includes_the_required_subdomain_and_dot() {
    let mut store = LiveDataSetStore::new();
    let domain = LiveDataSetKind::Domain;
    let suffix = "a".repeat(MAX_DOMAIN_LEN - 2);
    store
        .apply_patch("hosts", domain, &[format!("*.{suffix}.")], &[], true)
        .unwrap();
    assert!(store.matches_domain("hosts", &format!("x.{suffix}")));
    assert!(
        store
            .apply_patch("hosts", domain, &[format!("*.z{suffix}")], &[], true)
            .is_err()
    );
    assert!(store.matches_domain("hosts", &format!("x.{suffix}")));
}
