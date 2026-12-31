use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use thunderwall_common::PacketMeta;
use thunderwall_common::hash::{fnv1a_64, fnv1a_64_ascii_lower};
use thunderwall_common::{AppProtoId, DomainHash, Etld1Hash, FactMask, Ja4Hash};
use thunderwall_policy::{
    EstablishedFingerprint, FactView, FieldId, LkgError, ParseErrorKind, PolicyCompiler, PortRange,
    RuleAction, RuleMode, RuleSpec, decode_lkg, encode_lkg, load_lkg_file, parse_expr,
    save_lkg_atomic,
};

// Independent v1 wire values keep the compatibility check separate from the codec.
const RULES_V1_MAGIC: &[u8; 8] = b"TWLKG001";
const RULES_V1_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Default)]
struct DnsFacts {
    dns_qtype: u64,
    dns_rcode: u64,
}

impl FactView for DnsFacts {
    fn get_bool(&self, _field: FieldId) -> bool {
        false
    }

    fn get_u64(&self, field: FieldId) -> u64 {
        match field {
            FieldId::DnsQtype => self.dns_qtype,
            FieldId::DnsRcode => self.dns_rcode,
            _ => 0,
        }
    }

    #[allow(clippy::unnecessary_literal_bound)]
    fn get_str(&self, _field: FieldId) -> &str {
        ""
    }
}

fn rule(id: &str, priority: u32, cel_expr: &str, action: RuleAction) -> RuleSpec {
    RuleSpec {
        priority,
        id: id.to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: Vec::new(),
        dst_ports: Vec::new(),
        cel_expr: cel_expr.to_string(),
        action,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn fp_v4(
    dst_ip: Ipv4Addr,
    ip_proto: u8,
    dst_port: u16,
    sni: Option<&str>,
    etld1: Option<&str>,
    ja4: Option<&str>,
) -> EstablishedFingerprint {
    let meta = PacketMeta::from_ipv4([10, 0, 0, 5].into(), dst_ip, 51_000, dst_port, ip_proto, 0);
    EstablishedFingerprint {
        meta,
        sni_hash: sni.map_or(DomainHash::ZERO, DomainHash::from_domain),
        etld1_hash: etld1.map_or(Etld1Hash::ZERO, Etld1Hash::from_etld1),
        ja4_hash: ja4.map_or(Ja4Hash::ZERO, |j| Ja4Hash::from_ja4_bytes(j.as_bytes())),
        app_proto_id: AppProtoId::Unknown,
    }
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "thunderwall-policy-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

// ---------------------------------------------------------------------------
// 1. Symbolic DNS qtype / rcode compile-time mapping
// ---------------------------------------------------------------------------

#[test]
fn dns_symbolic_qtype_and_rcode_match_numeric_ir_and_eval() {
    let qtypes = [
        ("A", 1u64),
        ("NS", 2),
        ("CNAME", 5),
        ("SOA", 6),
        ("NULL", 10),
        ("PTR", 12),
        ("MX", 15),
        ("TXT", 16),
        ("AAAA", 28),
        ("SRV", 33),
        ("DS", 43),
        ("RRSIG", 46),
        ("NSEC", 47),
        ("DNSKEY", 48),
        ("NSEC3", 50),
        ("NSEC3PARAM", 51),
        ("HTTPS", 65),
        ("ANY", 255),
    ];
    for (name, code) in qtypes {
        let upper_expr = format!("dns.qtype == \"{name}\"");
        let lower_expr = format!("dns.qtype == \"{}\"", name.to_ascii_lowercase());
        let num_expr = format!("dns.qtype == {code}");
        let flipped_expr = format!("\"{name}\" == dns.qtype");

        let expected = parse_expr(&num_expr).expect("numeric qtype parses");
        assert_eq!(parse_expr(&upper_expr).expect("upper qtype"), expected);
        assert_eq!(parse_expr(&lower_expr).expect("lower qtype"), expected);
        assert_eq!(parse_expr(&flipped_expr).expect("flipped qtype"), expected);
    }

    let rcodes = [
        ("NOERROR", 0u64),
        ("FORMERR", 1),
        ("SERVFAIL", 2),
        ("NXDOMAIN", 3),
        ("NOTIMP", 4),
        ("REFUSED", 5),
    ];
    for (name, code) in rcodes {
        let sym = parse_expr(&format!("dns.rcode == \"{}\"", name.to_ascii_lowercase()))
            .expect("symbolic rcode");
        let num = parse_expr(&format!("dns.rcode == {code}")).expect("numeric rcode");
        assert_eq!(sym, num);
    }

    let sym_list =
        parse_expr("dns.qtype in [\"TXT\", \"null\", \"Cname\"]").expect("symbolic list");
    let num_list = parse_expr("dns.qtype in [16, 10, 5]").expect("numeric list");
    assert_eq!(sym_list, num_list);

    let mixed_list = parse_expr("dns.qtype in [\"TXT\", 65, \"any\"]").expect("mixed list");
    assert_eq!(
        mixed_list,
        parse_expr("dns.qtype in [16, 65, 255]").expect("numeric mixed")
    );

    let sym_policy = PolicyCompiler::compile(
        &[
            rule(
                "drop-dns-tunnel",
                10,
                "dns.qtype in [\"TXT\", \"NULL\", \"CNAME\"]",
                RuleAction::Drop,
            ),
            rule(
                "drop-nxdomain",
                20,
                "dns.rcode == \"NXDOMAIN\"",
                RuleAction::Drop,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("symbolic policy compiles");

    let num_policy = PolicyCompiler::compile(
        &[
            rule(
                "drop-dns-tunnel",
                10,
                "dns.qtype in [16, 10, 5]",
                RuleAction::Drop,
            ),
            rule("drop-nxdomain", 20, "dns.rcode == 3", RuleAction::Drop),
        ],
        RuleAction::Allow,
    )
    .expect("numeric policy compiles");

    let meta = PacketMeta::from_ipv4([10, 0, 0, 1].into(), [8, 8, 8, 8].into(), 50_000, 53, 17, 0);
    for (qtype, rcode) in [(1, 0), (16, 0), (10, 0), (5, 0), (28, 3), (1, 5)] {
        let mut s_facts = DnsFacts {
            dns_qtype: qtype,
            dns_rcode: rcode,
        };
        let mut n_facts = s_facts;
        let s_out = sym_policy.eval_lazy(&meta, &mut s_facts, FactMask::L3_L4, |m, _| m);
        let n_out = num_policy.eval_lazy(&meta, &mut n_facts, FactMask::L3_L4, |m, _| m);
        assert_eq!(s_out, n_out, "mismatch for qtype={qtype}, rcode={rcode}");
    }
}

#[test]
fn dns_unknown_symbols_and_invalid_uses_are_rejected() {
    let invalid_cases = [
        ("dns.qtype == \"BOGUS\"", ParseErrorKind::InvalidLiteral),
        (
            "dns.qtype in [\"TXT\", \"BOGUS\"]",
            ParseErrorKind::InvalidLiteral,
        ),
        ("dns.rcode == \"BOGUS\"", ParseErrorKind::InvalidLiteral),
        (
            "dns.rcode in [\"NOERROR\", \"BOGUS\"]",
            ParseErrorKind::InvalidLiteral,
        ),
        // Cross-namespace misuse must fail.
        ("dns.qtype == \"NXDOMAIN\"", ParseErrorKind::InvalidLiteral),
        ("dns.rcode == \"TXT\"", ParseErrorKind::InvalidLiteral),
        ("dns.qtype == \"\"", ParseErrorKind::InvalidLiteral),
        ("dns.qtype == \" TXT \"", ParseErrorKind::InvalidLiteral),
        // Ordering operators on symbolic names make no sense.
        ("dns.qtype < \"TXT\"", ParseErrorKind::TypeMismatch),
        ("dns.qtype < \"DNSKEY\"", ParseErrorKind::TypeMismatch),
        ("dns.rcode >= \"NXDOMAIN\"", ParseErrorKind::TypeMismatch),
        (
            "dns.qtype == \"DNSKEY_BAD\"",
            ParseErrorKind::InvalidLiteral,
        ),
        // Non-DNS u64 fields must continue rejecting strings.
        ("dst.port == \"HTTPS\"", ParseErrorKind::TypeMismatch),
    ];

    for (expr, expected_kind) in invalid_cases {
        let err = parse_expr(expr).expect_err(&format!("expected error for {expr}"));
        assert_eq!(
            err.kind, expected_kind,
            "wrong error kind for {expr}: {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. LKG binary encoding / decoding / integrity / atomic file persistence
// ---------------------------------------------------------------------------

fn sample_rules() -> Vec<RuleSpec> {
    let mut r0 = rule(
        "block-dns-exfil",
        10,
        "dst.port == 53 && dns.qtype in [\"TXT\", \"NULL\"]",
        RuleAction::Drop,
    );
    r0.src_cidrs = vec!["10.0.0.0/8".to_string(), "192.168.0.0/16".to_string()];
    r0.dst_cidrs = vec!["0.0.0.0/0".to_string()];
    r0.ip_protos = vec![17];
    r0.dst_ports = vec![PortRange::single(53)];

    let mut r1 = rule("shadow-ech", 20, "tls.has_ech", RuleAction::ShadowLog);
    r1.mode = RuleMode::Shadow;
    r1.dst_ports = vec![
        PortRange::single(443),
        PortRange::new(8443, 8445).expect("valid range"),
    ];
    r1.max_packets = 8;
    r1.max_bytes = 4096;

    let mut r2 = rule(
        "allow-ipv6-corp",
        30,
        "tls.sni == \"corp.example.com\"",
        RuleAction::Allow,
    );
    r2.src_cidrs = vec!["2001:db8::/32".to_string()];
    r2.ip_protos = vec![6];

    vec![r0, r1, r2]
}

#[test]
fn lkg_roundtrip_and_atomic_file_persistence() {
    let rules = sample_rules();
    let encoded_a = encode_lkg("v42-2026-12-30", RuleAction::Allow, &rules).unwrap();
    let encoded_b = encode_lkg("v42-2026-12-30", RuleAction::Allow, &rules).unwrap();
    assert_eq!(encoded_a, encoded_b, "encoding must be deterministic");
    assert_eq!(&encoded_a[..8], RULES_V1_MAGIC);
    assert_eq!(
        u32::from_le_bytes(encoded_a[8..12].try_into().unwrap()),
        RULES_V1_VERSION
    );

    let decoded = decode_lkg(&encoded_a).expect("valid LKG decodes");
    assert_eq!(decoded.version, "v42-2026-12-30");
    assert_eq!(decoded.default_action, RuleAction::Allow);
    assert_eq!(decoded.rules, rules);

    // Atomic file save -> load -> overwrite -> load leaves zero temp files behind.
    let dir = unique_temp_dir("lkg");
    let path = dir.join("policy.lkg");

    save_lkg_atomic(&path, "v1", RuleAction::Drop, &[]).expect("save empty ruleset");
    let loaded_v1 = load_lkg_file(&path).expect("load empty ruleset");
    assert_eq!(loaded_v1.version, "v1");
    assert_eq!(loaded_v1.default_action, RuleAction::Drop);
    assert_eq!(loaded_v1.rules, []);

    save_lkg_atomic(&path, "v2", RuleAction::Allow, &rules).expect("atomic overwrite");
    let loaded_v2 = load_lkg_file(&path).expect("load v2");
    assert_eq!(loaded_v2.version, "v2");
    assert_eq!(loaded_v2.default_action, RuleAction::Allow);
    assert_eq!(loaded_v2.rules, rules);

    let entries: Vec<_> = fs::read_dir(&dir)
        .expect("read temp dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "temp sibling must be renamed/cleaned: {entries:?}"
    );

    // Recompiling decoded rules produces a working snapshot.
    let recompiled = PolicyCompiler::compile(&loaded_v2.rules, loaded_v2.default_action)
        .expect("decoded LKG rules recompile");
    assert_eq!(recompiled.rule_count(), rules.len());

    // Corrupted file on disk must be rejected by load_lkg_file.
    let mut disk_bytes = fs::read(&path).expect("read saved file");
    let mid = disk_bytes.len() / 2;
    disk_bytes[mid] ^= 0x01;
    fs::write(&path, &disk_bytes).expect("write corrupted file");
    assert!(matches!(
        load_lkg_file(&path),
        Err(LkgError::ChecksumMismatch { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fnv1a_vectors_match_thunderwall_dpi() {
    assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a_64(b"foobar"), 0x8594_4171_f739_67e8);
    assert_eq!(
        fnv1a_64_ascii_lower(b"Example.COM"),
        fnv1a_64(b"example.com")
    );
    assert_ne!(fnv1a_64(b"Example.COM"), fnv1a_64(b"example.com"));
}

#[test]
fn lkg_rejects_single_bit_flips_truncation_bad_magic_version_and_oversized_counts() {
    let rules = sample_rules();
    let encoded = encode_lkg("v9", RuleAction::Allow, &rules).unwrap();

    // Every single byte flipped by 1 bit must be rejected.
    for byte_idx in 0..encoded.len() {
        for bit in 0..8 {
            let mut corrupted = encoded.clone();
            corrupted[byte_idx] ^= 1 << bit;
            assert!(
                decode_lkg(&corrupted).is_err(),
                "1-bit flip at byte {byte_idx} bit {bit} was accepted"
            );
        }
    }

    // Specific corruption error variants.
    let mut bad_magic = encoded.clone();
    bad_magic[0] ^= 0x01;
    assert!(matches!(decode_lkg(&bad_magic), Err(LkgError::BadMagic(_))));

    let mut bad_ver = encoded.clone();
    bad_ver[8..12].copy_from_slice(&99u32.to_le_bytes());
    assert!(matches!(
        decode_lkg(&bad_ver),
        Err(LkgError::UnsupportedVersion(99))
    ));

    // Flipping a bit in body and checksum specifically yields ChecksumMismatch.
    let mut bad_body = encoded.clone();
    let body_mid = encoded.len() / 2;
    bad_body[body_mid] ^= 0x04;
    assert!(matches!(
        decode_lkg(&bad_body),
        Err(LkgError::ChecksumMismatch { .. })
    ));

    let mut bad_csum = encoded.clone();
    let last = bad_csum.len() - 1;
    bad_csum[last] ^= 0x80;
    assert!(matches!(
        decode_lkg(&bad_csum),
        Err(LkgError::ChecksumMismatch { .. })
    ));

    // Every truncation length must fail.
    for cut in [0, 1, 8, 24, 31, encoded.len() - 8, encoded.len() - 1] {
        assert!(
            matches!(decode_lkg(&encoded[..cut]), Err(LkgError::Truncated { .. })),
            "truncation at {cut} was not rejected as Truncated"
        );
    }

    // Trailing garbage byte must fail.
    let mut trailing = encoded.clone();
    trailing.push(0x00);
    assert!(matches!(
        decode_lkg(&trailing),
        Err(LkgError::LengthMismatch { .. })
    ));

    // Crafted oversized rule_count WITH a valid checksum must fail with LimitExceeded.
    let mut crafted = Vec::new();
    crafted.extend_from_slice(RULES_V1_MAGIC);
    crafted.extend_from_slice(&RULES_V1_VERSION.to_le_bytes());
    crafted.extend_from_slice(&4u32.to_le_bytes()); // body_len = 4
    crafted.push(0); // Allow
    crafted.extend_from_slice(&[0; 3]); // reserved
    crafted.extend_from_slice(&99_999u32.to_le_bytes()); // rule_count > CandidateMask2048::MAX_RULES
    crafted.extend_from_slice(&0u32.to_le_bytes()); // empty version
    let csum = fnv1a_64(&crafted);
    crafted.extend_from_slice(&csum.to_le_bytes());
    assert!(matches!(
        decode_lkg(&crafted),
        Err(LkgError::LimitExceeded(_))
    ));

    // Crafted non-zero reserved bytes WITH valid checksum must fail.
    let mut reserved_bad = encode_lkg("v1", RuleAction::Allow, &[]).unwrap();
    let end_without_csum = reserved_bad.len() - 8;
    reserved_bad[17] = 1;
    let new_csum = fnv1a_64(&reserved_bad[..end_without_csum]);
    reserved_bad[end_without_csum..].copy_from_slice(&new_csum.to_le_bytes());
    assert!(matches!(
        decode_lkg(&reserved_bad),
        Err(LkgError::InvalidFormat(_))
    ));

    // Crafted oversized version string length WITH valid checksum must fail with LimitExceeded.
    let mut big_str = Vec::new();
    big_str.extend_from_slice(RULES_V1_MAGIC);
    big_str.extend_from_slice(&RULES_V1_VERSION.to_le_bytes());
    big_str.extend_from_slice(&4u32.to_le_bytes()); // body_len = 4
    big_str.push(0); // Allow
    big_str.extend_from_slice(&[0; 3]); // reserved
    big_str.extend_from_slice(&0u32.to_le_bytes()); // rule_count = 0
    big_str.extend_from_slice(&1_000_000u32.to_le_bytes()); // version len > MAX_LKG_STRING_BYTES
    let big_csum = fnv1a_64(&big_str);
    big_str.extend_from_slice(&big_csum.to_le_bytes());
    assert!(matches!(
        decode_lkg(&big_str),
        Err(LkgError::LimitExceeded(_))
    ));
}

// ---------------------------------------------------------------------------
// 3. Established-flow eviction index (zero-thundering-herd Core 0 scanning)
// ---------------------------------------------------------------------------

fn compile_eviction_matrix_policy() -> thunderwall_policy::PolicySnapshot {
    let mut cidr_rule = rule("drop-c2-cidr", 40, "", RuleAction::Drop);
    cidr_rule.dst_cidrs = vec!["198.51.100.0/24".to_string()];
    cidr_rule.ip_protos = vec![6];
    cidr_rule.dst_ports = vec![PortRange::single(8443)];

    let mut shadow_drop = rule(
        "shadow-ignore",
        1,
        "tls.sni == \"shadowed.example.com\"",
        RuleAction::Drop,
    );
    shadow_drop.mode = RuleMode::Shadow;

    PolicyCompiler::compile(
        &[
            shadow_drop,
            rule(
                "drop-exact-sni",
                10,
                "tls.sni == \"BAD.Example.COM\"",
                RuleAction::Drop,
            ),
            rule(
                "drop-wildcard-evil",
                20,
                "tls.sni.endsWith(\".EVIL.COM\")",
                RuleAction::Drop,
            ),
            rule(
                "drop-ja4",
                30,
                "tls.ja4 == \"T13D1516H2_8DAFAF615277_E5627EFA2AB1\"",
                RuleAction::Drop,
            ),
            cidr_rule,
            rule(
                "drop-etld1",
                50,
                "tls.etld1 == \"tracker.co.uk\"",
                RuleAction::Drop,
            ),
            rule(
                "drop-contains-ignored",
                60,
                "tls.sni.contains(\"evil\")",
                RuleAction::Drop,
            ),
            rule(
                "drop-sub-wildcard-ignored",
                70,
                "tls.sni.endsWith(\".sub.nested.com\")",
                RuleAction::Drop,
            ),
            rule(
                "drop-no-dot-suffix-ignored",
                80,
                "tls.sni.endsWith(\"notevil.net\")",
                RuleAction::Drop,
            ),
            rule(
                "drop-public-suffix-ignored",
                90,
                "tls.sni.endsWith(\".co.uk\")",
                RuleAction::Drop,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile eviction policy")
}

#[test]
fn evict_matches_exact_sni_wildcard_etld1_ja4_and_l3_l4_case_insensitively() {
    let policy = compile_eviction_matrix_policy();

    // 5 eligible Enforce Drop rules: exact sni (idx 1), wildcard evil (idx 2), ja4 (idx 3),
    // cidr+port (idx 4), etld1 (idx 5). Shadow + substring/non-etld1 rules are excluded.
    assert_eq!(policy.eviction_index().eligible_drop_count(), 5);

    // Shadow rule must NOT evict.
    let shadowed_fp = fp_v4(
        [93, 184, 216, 34].into(),
        6,
        443,
        Some("shadowed.example.com"),
        Some("example.com"),
        None,
    );
    assert_eq!(policy.should_evict_established(&shadowed_fp), None);

    // Exact SNI match (case-insensitive).
    let exact_fp = fp_v4(
        [93, 184, 216, 34].into(),
        6,
        443,
        Some("bad.example.com"),
        Some("example.com"),
        None,
    );
    assert_eq!(policy.should_evict_established(&exact_fp), Some(1));

    // Wildcard `.EVIL.COM` matches `rand123.evil.com` via etld1_hash.
    let wild_fp = fp_v4(
        [203, 0, 113, 10].into(),
        6,
        443,
        Some("rand123.evil.com"),
        Some("evil.com"),
        None,
    );
    assert_eq!(policy.should_evict_established(&wild_fp), Some(2));

    // Bare apex `evil.com` does NOT match `.evil.com`.
    let apex_fp = fp_v4(
        [203, 0, 113, 10].into(),
        6,
        443,
        Some("evil.com"),
        Some("evil.com"),
        None,
    );
    assert_eq!(policy.should_evict_established(&apex_fp), None);

    // Exact JA4 match (case-insensitive).
    let ja4_fp = fp_v4(
        [203, 0, 113, 20].into(),
        6,
        443,
        Some("innocent.example.org"),
        Some("example.org"),
        Some("t13d1516h2_8dafaf615277_e5627efa2ab1"),
    );
    assert_eq!(policy.should_evict_established(&ja4_fp), Some(3));

    // IP/CIDR + port match (no TLS hashes required).
    let cidr_hit = fp_v4([198, 51, 100, 42].into(), 6, 8443, None, None, None);
    assert_eq!(policy.should_evict_established(&cidr_hit), Some(4));
    let cidr_wrong_port = fp_v4([198, 51, 100, 42].into(), 6, 443, None, None, None);
    assert_eq!(policy.should_evict_established(&cidr_wrong_port), None);

    // Two-part public suffix `tls.etld1 == "tracker.co.uk"`.
    let etld_fp = fp_v4(
        [203, 0, 113, 30].into(),
        6,
        443,
        Some("cdn.tracker.co.uk"),
        Some("tracker.co.uk"),
        None,
    );
    assert_eq!(policy.should_evict_established(&etld_fp), Some(5));

    // Unrelated domain, substring-only, sub-wildcard, no-dot suffix, and bare public suffix do NOT evict.
    for (sni, etld1) in [
        ("good.example.org", "example.org"),
        ("myevilshop.example.org", "example.org"),
        ("a.sub.nested.com", "nested.com"),
        ("foo.notevil.net", "notevil.net"),
        ("benign.co.uk", "benign.co.uk"),
    ] {
        let fp = fp_v4(
            [203, 0, 113, 99].into(),
            6,
            443,
            Some(sni),
            Some(etld1),
            None,
        );
        assert_eq!(
            policy.should_evict_established(&fp),
            None,
            "unexpected eviction for sni={sni}"
        );
    }
}

fn compile_precedence_policy() -> thunderwall_policy::PolicySnapshot {
    PolicyCompiler::compile(
        &[
            // Higher-priority Allow rule for a trusted subdomain under .evil.com.
            rule(
                "allow-trusted-evil",
                10,
                "tls.sni == \"trusted.evil.com\"",
                RuleAction::Allow,
            ),
            // Un-evaluable Allow rule (plaintext HTTP substring) must NOT disable eviction.
            rule(
                "allow-http-health",
                15,
                "http.uri.contains(\"/health\")",
                RuleAction::Allow,
            ),
            // Partial conjunction with un-evaluable leaf must NOT falsely evict.
            rule(
                "drop-partial-conjunction",
                18,
                "tls.sni.endsWith(\".partial.org\") && !tls.sni.contains(\"safe\")",
                RuleAction::Drop,
            ),
            // Broad wildcard drop rule.
            rule(
                "drop-evil-wildcard",
                20,
                "tls.sni.endsWith(\".evil.com\")",
                RuleAction::Drop,
            ),
            // Disjunction where one branch IS fingerprint-evaluable still evicts.
            rule(
                "drop-or-branch",
                30,
                "tls.sni == \"c2.example.org\" || http.uri.contains(\"/beacon\")",
                RuleAction::Drop,
            ),
            // Negation rule must NOT evict flows with absent (0) sni_hash; scope to port 8443
            // so it does not shadow the wildcard rule on port 443.
            rule(
                "drop-not-good",
                40,
                "dst.port == 8443 && !(tls.sni == \"good.example.net\")",
                RuleAction::Drop,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("compile precedence policy")
}

#[test]
fn evict_respects_higher_priority_allow_and_three_valued_logic() {
    let policy = compile_precedence_policy();

    let trusted = fp_v4(
        [1, 1, 1, 1].into(),
        6,
        443,
        Some("trusted.evil.com"),
        Some("evil.com"),
        None,
    );
    assert_eq!(policy.should_evict_established(&trusted), None);

    let untrusted = fp_v4(
        [1, 1, 1, 1].into(),
        6,
        443,
        Some("dga99.evil.com"),
        Some("evil.com"),
        None,
    );
    assert_eq!(policy.should_evict_established(&untrusted), Some(3));

    let partial = fp_v4(
        [1, 1, 1, 1].into(),
        6,
        443,
        Some("safe.partial.org"),
        Some("partial.org"),
        None,
    );
    assert_eq!(policy.should_evict_established(&partial), None);

    let or_hit = fp_v4(
        [1, 1, 1, 1].into(),
        6,
        443,
        Some("c2.example.org"),
        Some("example.org"),
        None,
    );
    assert_eq!(policy.should_evict_established(&or_hit), Some(4));

    let no_sni = fp_v4([1, 1, 1, 1].into(), 6, 8443, None, None, None);
    assert_eq!(policy.should_evict_established(&no_sni), None);

    let good_sni = fp_v4(
        [1, 1, 1, 1].into(),
        6,
        8443,
        Some("good.example.net"),
        Some("example.net"),
        None,
    );
    assert_eq!(policy.should_evict_established(&good_sni), None);

    let other_sni = fp_v4(
        [1, 1, 1, 1].into(),
        6,
        8443,
        Some("other.example.net"),
        Some("example.net"),
        None,
    );
    assert_eq!(policy.should_evict_established(&other_sni), Some(5));
}

#[test]
fn evict_long_and_chain_keeps_constant_stack() {
    let mut parts = Vec::with_capacity(200);
    for i in 0..200 {
        parts.push(format!("dst.port != {}", 10_000 + i));
    }
    parts.push("tls.sni == \"target.example.com\"".to_string());
    let expr = parts.join(" && ");

    let policy = PolicyCompiler::compile(
        &[rule("long-and", 1, &expr, RuleAction::Drop)],
        RuleAction::Allow,
    )
    .expect("long and chain compiles");

    let hit = fp_v4(
        [1, 1, 1, 1].into(),
        6,
        443,
        Some("target.example.com"),
        Some("example.com"),
        None,
    );
    assert_eq!(policy.should_evict_established(&hit), Some(0));

    let miss_port = fp_v4(
        [1, 1, 1, 1].into(),
        6,
        10_050,
        Some("target.example.com"),
        Some("example.com"),
        None,
    );
    assert_eq!(policy.should_evict_established(&miss_port), None);
}

#[test]
fn scaling_50_vs_2000_rules_checks_candidates_and_eviction_timing() {
    fn build_policy(count: usize) -> thunderwall_policy::PolicySnapshot {
        let mut rules = Vec::with_capacity(count);
        for i in 0..count {
            let third = (i / 250) % 256;
            let fourth = i % 250;
            let mut r = rule(
                &format!("r-{i}"),
                u32::try_from(i).expect("fits in u32"),
                &format!("tls.sni == \"bad-{i}.example.com\""),
                RuleAction::Drop,
            );
            r.dst_cidrs = vec![format!("10.{third}.{fourth}.0/24")];
            r.ip_protos = vec![6];
            r.dst_ports = vec![PortRange::single(443)];
            rules.push(r);
        }
        PolicyCompiler::compile(&rules, RuleAction::Allow).expect("build scaling policy")
    }

    let snap_50 = build_policy(50);
    let snap_2000 = build_policy(2000);

    let meta = PacketMeta::from_ipv4(
        [10, 0, 0, 5].into(),
        [10, 0, 42, 7].into(),
        51_000,
        443,
        6,
        0,
    );
    let fp_miss = fp_v4(
        [10, 0, 42, 7].into(),
        6,
        443,
        Some("clean.example.org"),
        Some("example.org"),
        None,
    );
    let fp_hit_2000 = fp_v4(
        [10, 7, 249, 7].into(),
        6,
        443,
        Some("bad-1999.example.com"),
        Some("example.com"),
        None,
    );

    let mut facts = DnsFacts::default();
    let out_50 = snap_50.eval_lazy(&meta, &mut facts, FactMask::L3_L4, |m, _| m);
    let out_2000 = snap_2000.eval_lazy(&meta, &mut facts, FactMask::L3_L4, |m, _| m);
    assert!(
        out_50.candidates_checked <= 2,
        "50-rule candidates_checked={}",
        out_50.candidates_checked
    );
    assert!(
        out_2000.candidates_checked <= 2,
        "2000-rule candidates_checked={}",
        out_2000.candidates_checked
    );

    let iters = 10_000u32;
    let t0 = Instant::now();
    for _ in 0..iters {
        assert_eq!(snap_50.should_evict_established(&fp_miss), None);
    }
    let dur_50 = t0.elapsed();

    let t1 = Instant::now();
    for _ in 0..iters {
        assert_eq!(snap_2000.should_evict_established(&fp_miss), None);
    }
    let dur_2000 = t1.elapsed();

    assert_eq!(snap_2000.should_evict_established(&fp_hit_2000), Some(1999));

    eprintln!(
        "scaling: 50 rules candidates_checked={}, evict {iters} iters={dur_50:?}; \
         2000 rules candidates_checked={}, evict {iters} iters={dur_2000:?}",
        out_50.candidates_checked, out_2000.candidates_checked
    );
}
