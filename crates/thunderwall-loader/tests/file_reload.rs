#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use thunderwall_policy::{FactView, FieldId, PacketMeta, RuleAction, RuleMode};

#[path = "../src/file_reload.rs"]
mod file_reload;

use file_reload::{
    DirReloader, FileReloadEvent, parse_cidr_list_file, parse_ip_tag_v4_file, parse_rules_file,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "thunderwall-loader-file-reload-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn dir_reloader_validates_dir_and_reports_poll_interval() {
    let root = TempDir::new("validate");
    let missing = root.path().join("missing");
    assert_eq!(
        DirReloader::new(missing, Duration::from_secs(2))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );

    let regular = root.path().join("not-a-dir");
    fs::write(&regular, b"hello").unwrap();
    assert_eq!(
        DirReloader::new(regular, Duration::from_secs(2))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );

    let interval = Duration::from_millis(250);
    let reloader = DirReloader::new(root.path().to_path_buf(), interval).expect("valid dir");
    assert_eq!(reloader.poll_interval(), interval);
}

#[test]
fn atomic_tmp_rename_is_ignored_until_rename_and_unrelated_files_return_none() {
    let root = TempDir::new("atomic-rename");
    let mut reloader = DirReloader::new(root.path().to_path_buf(), Duration::from_secs(1)).unwrap();

    assert!(reloader.poll().unwrap().is_none());

    // Unrelated regular file produces no event.
    fs::write(root.path().join("notes.txt"), b"ignore me\n").unwrap();
    assert!(reloader.poll().unwrap().is_none());

    // Temporary file is ignored until renamed into a tracked filename.
    let tmp = root.path().join("rules.conf.tmp");
    let target = root.path().join("rules.conf");
    fs::write(
        &tmp,
        b"10 deny-sni drop enforce tcp 443 tls.sni == 'watch-blocked.example'\n",
    )
    .unwrap();
    assert!(reloader.poll().unwrap().is_none());

    fs::rename(&tmp, &target).unwrap();
    let event = reloader
        .poll()
        .unwrap()
        .expect("event after atomic rename into rules.conf");
    assert!(!event.is_empty());
    assert_eq!(event.warnings, Vec::<String>::new());
    let rules = event.rules.expect("parsed rules");
    assert!(!rules.evict_existing);
    assert_eq!(rules.snapshot.rule_count(), 1);
    assert_eq!(rules.snapshot.rules()[0].id, "deny-sni");

    // Unchanged subsequent poll returns None.
    assert!(reloader.poll().unwrap().is_none());
}

struct StaticSniView<'a> {
    sni: &'a str,
}

impl FactView for StaticSniView<'_> {
    fn get_bool(&self, _field: FieldId) -> bool {
        false
    }

    fn get_u64(&self, _field: FieldId) -> u64 {
        0
    }

    fn get_str(&self, field: FieldId) -> &str {
        match field {
            FieldId::TlsSni => self.sni,
            _ => "",
        }
    }
}

#[test]
fn parse_rules_file_supports_directives_multi_proto_port_ranges_and_cel_with_spaces() {
    let contents = "\
# leading comment

@evict_existing   true
20 shadow-dns shadow shadow tcp,udp,58 53,80-81
10 deny-tls drop enforce any any tls.sni == 'watch-blocked.example'
30 allow-icmp allow enforce icmp any
40 allow-icmpv6 allow enforce icmpv6 any
";
    let parsed = parse_rules_file(contents).expect("valid rules.conf");
    assert!(parsed.evict_existing);
    assert_eq!(parsed.snapshot.rule_count(), 4);

    let rules = parsed.snapshot.rules();
    // PolicyCompiler sorts by priority ascending.
    assert_eq!(rules[0].id, "deny-tls");
    assert_eq!(rules[0].priority, 10);
    assert_eq!(rules[0].action, RuleAction::Drop);
    assert_eq!(rules[0].mode, RuleMode::Enforce);
    assert!(rules[0].root_expr.is_some());

    assert_eq!(rules[1].id, "shadow-dns");
    assert_eq!(rules[1].action, RuleAction::ShadowLog);
    assert_eq!(rules[1].mode, RuleMode::Shadow);
    assert!(rules[1].root_expr.is_none());

    let eval_with = |proto: u8, port: u16, sni: &str| {
        let meta = PacketMeta::from_ipv4([10, 0, 0, 1], [10, 0, 0, 2], proto, 12345, port, 0);
        let mut view = StaticSniView { sni };
        parsed
            .snapshot
            .eval_lazy(&meta, &mut view, 0, |provided, _| provided)
    };

    // Priority 10 `deny-tls` uses `any any` and preserves CEL spacing inside quotes.
    let blocked = eval_with(6, 443, "watch-blocked.example");
    assert_eq!(blocked.action, RuleAction::Drop);
    assert_eq!(blocked.matched_rule_id, Some(0));
    assert_eq!(blocked.matched_rule_priority, Some(10));
    let blocked_other_proto = eval_with(17, 8443, "watch-blocked.example");
    assert_eq!(blocked_other_proto.matched_rule_id, Some(0));

    // Priority 20 `shadow-dns` matches `tcp,udp,58` on `53,80-81`, not port 82 or proto 1.
    for (proto, port) in [(6, 53), (17, 80), (58, 81)] {
        let out = eval_with(proto, port, "allowed.example");
        assert_eq!(out.action, RuleAction::ShadowLog);
        assert_eq!(out.mode, RuleMode::Shadow);
        assert_eq!(out.matched_rule_id, Some(1));
    }
    let miss_port = eval_with(6, 82, "allowed.example");
    assert_eq!(miss_port.matched_rule_id, None);
    assert_eq!(miss_port.action, RuleAction::Allow);

    // Priority 30 `allow-icmp` matches proto 1; priority 40 `allow-icmpv6` matches proto 58 outside shadow-dns ports.
    assert_eq!(eval_with(1, 53, "allowed.example").matched_rule_id, Some(2));
    assert_eq!(eval_with(58, 0, "allowed.example").matched_rule_id, Some(3));

    let evict_false = parse_rules_file("@evict_existing false\n").expect("valid false directive");
    assert!(!evict_false.evict_existing);
    assert_eq!(evict_false.snapshot.rule_count(), 0);
}

#[test]
fn parse_rules_file_rejects_malformed_lines_duplicates_and_bad_cel() {
    for bad in [
        "@evict_existing maybe\n",
        "@evict_existing\n",
        "@evict_existing true extra\n",
        "@unknown_directive true\n",
        "10 only-five drop enforce tcp\n",
        "-1 bad-prio drop enforce tcp 443\n",
        "+1 bad-prio drop enforce tcp 443\n",
        "10 bad-act block enforce tcp 443\n",
        "10 bad-mode drop strict tcp 443\n",
        "10 bad-proto drop enforce sctp 443\n",
        "10 empty-proto drop enforce tcp, 443\n",
        "10 oob-proto drop enforce 256 443\n",
        "10 inv-port drop enforce tcp 90-80\n",
        "10 empty-port drop enforce tcp 80,\n",
        "10 oob-port drop enforce tcp 65536\n",
        "10 dup drop enforce tcp 443\n20 dup allow enforce udp 53\n",
        "10 bad-cel drop enforce tcp 443 tls.sni ==\n",
        "10 bad-field drop enforce tcp 443 bogus.field == 'x'\n",
    ] {
        assert!(
            parse_rules_file(bad).is_err(),
            "expected parse_rules_file to reject {bad:?}"
        );
    }
}

#[test]
fn dir_reloader_warns_on_invalid_or_removed_rules_conf_without_returning_rules() {
    let root = TempDir::new("rules-warnings");
    let rules_path = root.path().join("rules.conf");
    fs::write(&rules_path, b"10 r1 drop enforce tcp 443\n").unwrap();

    let mut reloader = DirReloader::new(root.path().to_path_buf(), Duration::from_secs(1)).unwrap();
    let initial = reloader.poll().unwrap().expect("initial load");
    assert!(initial.rules.is_some());
    assert_eq!(initial.warnings, Vec::<String>::new());

    // Duplicate rule ID emits warning and omits `rules`.
    fs::write(
        &rules_path,
        b"10 dup drop enforce tcp 443\n20 dup allow enforce tcp 80\n",
    )
    .unwrap();
    let dup_event = reloader.poll().unwrap().expect("warning event for dup");
    assert!(dup_event.rules.is_none());
    assert!(dup_event.is_empty());
    assert_eq!(dup_event.warnings.len(), 1);
    assert!(dup_event.warnings[0].contains("duplicate"));

    // Broken CEL emits warning and omits `rules`.
    fs::write(&rules_path, b"10 r1 drop enforce tcp 443 tls.sni ==\n").unwrap();
    let cel_event = reloader.poll().unwrap().expect("warning event for bad cel");
    assert!(cel_event.rules.is_none());
    assert_eq!(cel_event.warnings.len(), 1);

    // Removing rules.conf emits warning while preserving LKG policy.
    fs::remove_file(&rules_path).unwrap();
    let rm_event = reloader.poll().unwrap().expect("warning event for removal");
    assert!(rm_event.rules.is_none());
    assert_eq!(rm_event.warnings.len(), 1);
    assert!(rm_event.warnings[0].contains("removed"));
}

#[test]
fn ip_tag_v4_tracks_add_update_delete_preserves_lkg_and_handles_file_removal() {
    let root = TempDir::new("ip-tag");
    let path = root.path().join("ip_tag_v4.list");
    let mut reloader = DirReloader::new(root.path().to_path_buf(), Duration::from_secs(1)).unwrap();

    // Initial add with default tag and explicit tag.
    fs::write(&path, "# comment\n192.0.2.1\n192.0.2.2 7\n").unwrap();
    let ev1 = reloader.poll().unwrap().expect("initial ip_tag_v4");
    assert_eq!(ev1.warnings, Vec::<String>::new());
    assert_eq!(
        ev1.ip_tag_v4,
        Some((vec![([192, 0, 2, 1], 1), ([192, 0, 2, 2], 7)], Vec::new()))
    );

    // Update tag for .2, keep .1 unchanged, add .3.
    fs::write(&path, "192.0.2.1 1\n192.0.2.2 9\n192.0.2.3 4\n").unwrap();
    let ev2 = reloader.poll().unwrap().expect("update ip_tag_v4");
    assert_eq!(
        ev2.ip_tag_v4,
        Some((vec![([192, 0, 2, 2], 9), ([192, 0, 2, 3], 4)], Vec::new()))
    );

    // Invalid file (zero tag, bad IP, extra token) warns and preserves LKG state.
    for bad in ["192.0.2.1 0\n", "not-an-ip 1\n", "192.0.2.1 2 extra\n"] {
        fs::write(&path, bad).unwrap();
        let ev_bad = reloader
            .poll()
            .unwrap()
            .expect("warning event for invalid ip_tag_v4");
        assert!(ev_bad.ip_tag_v4.is_none());
        assert_eq!(ev_bad.warnings.len(), 1);
    }

    // Remove .1 and .3 relative to LKG { .1:1, .2:9, .3:4 } -> .2 unchanged.
    fs::write(&path, "192.0.2.2 9\n").unwrap();
    let ev3 = reloader.poll().unwrap().expect("delete entries ip_tag_v4");
    assert_eq!(ev3.warnings, Vec::<String>::new());
    assert_eq!(
        ev3.ip_tag_v4,
        Some((Vec::new(), vec![[192, 0, 2, 1], [192, 0, 2, 3]]))
    );

    // Deleting the file emits deletes for all remaining LKG keys.
    fs::remove_file(&path).unwrap();
    let ev4 = reloader.poll().unwrap().expect("file removal ip_tag_v4");
    assert_eq!(ev4.ip_tag_v4, Some((Vec::new(), vec![[192, 0, 2, 2]])));

    // Direct parser checks.
    let parsed = parse_ip_tag_v4_file("10.0.0.1\n10.0.0.2 42\n").unwrap();
    assert_eq!(
        parsed,
        BTreeMap::from([([10, 0, 0, 1], 1), ([10, 0, 0, 2], 42)])
    );
    assert!(parse_ip_tag_v4_file("2001:db8::1 1\n").is_err());
    assert!(parse_ip_tag_v4_file("10.0.0.1 +2\n").is_err());
}

#[test]
fn stage0_deny_canonicalizes_v4_v6_diffs_incrementally_preserves_lkg_and_handles_removal() {
    let root = TempDir::new("stage0-deny");
    let path = root.path().join("stage0_deny.list");
    let mut reloader = DirReloader::new(root.path().to_path_buf(), Duration::from_secs(1)).unwrap();

    // Direct canonicalization checks including /0 and host-bit masking.
    let parsed = parse_cidr_list_file(
        "# deny list\n192.0.2.55/24\n2001:0DB8:0000:0001::55/48\n198.51.100.9/0\n2001:db8::9/0\n",
    )
    .unwrap();
    assert_eq!(
        parsed,
        BTreeSet::from([
            "0.0.0.0/0".to_owned(),
            "192.0.2.0/24".to_owned(),
            "2001:db8::/48".to_owned(),
            "::/0".to_owned(),
        ])
    );

    fs::write(&path, "192.0.2.55/24\n2001:0DB8::5/32\n").unwrap();
    let ev1 = reloader.poll().unwrap().expect("initial stage0_deny");
    assert_eq!(
        ev1.stage0_deny,
        Some((
            vec!["192.0.2.0/24".to_owned(), "2001:db8::/32".to_owned()],
            Vec::new(),
        ))
    );

    // Same canonical CIDRs written with different host bits produce no churn.
    fs::write(&path, "192.0.2.99/24\n2001:db8:ffff::1/32\n").unwrap();
    assert!(reloader.poll().unwrap().is_none());

    // Invalid CIDR preserves LKG set and warns.
    fs::write(&path, "192.0.2.0/33\n").unwrap();
    let ev_bad = reloader
        .poll()
        .unwrap()
        .expect("warning event for invalid cidr");
    assert!(ev_bad.stage0_deny.is_none());
    assert_eq!(ev_bad.warnings.len(), 1);

    // Incremental add + delete relative to LKG.
    fs::write(&path, "192.0.2.0/24\n198.51.100.7/24\n").unwrap();
    let ev2 = reloader.poll().unwrap().expect("diff stage0_deny");
    assert_eq!(ev2.warnings, Vec::<String>::new());
    assert_eq!(
        ev2.stage0_deny,
        Some((
            vec!["198.51.100.0/24".to_owned()],
            vec!["2001:db8::/32".to_owned()],
        ))
    );

    // Removing the file emits deletes for all remaining LKG entries.
    fs::remove_file(&path).unwrap();
    let ev3 = reloader.poll().unwrap().expect("file removal stage0_deny");
    assert_eq!(
        ev3.stage0_deny,
        Some((
            Vec::new(),
            vec!["192.0.2.0/24".to_owned(), "198.51.100.0/24".to_owned()],
        ))
    );
}

#[test]
fn file_reload_event_is_empty_only_when_no_updates_are_present() {
    let mut ev = FileReloadEvent::default();
    assert!(ev.is_empty());
    ev.warnings.push("warn".to_owned());
    assert!(ev.is_empty());
    ev.stage0_deny = Some((vec!["192.0.2.0/24".to_owned()], Vec::new()));
    assert!(!ev.is_empty());
}

#[test]
fn rules_file_accepts_ipip_ip6ip_gre_and_esp_protocol_names() {
    let parsed = parse_rules_file(
        "10 drop-ipip drop enforce ipip any tunnel.present\n\
         20 drop-ip6ip drop enforce ip6ip,ipv6_encap any tunnel.present\n\
         30 drop-gre drop enforce gre any tunnel.proto == 'GRE'\n\
         40 drop-esp drop enforce esp any ip.proto == 50\n",
    )
    .expect("tunnel protocol names must parse");
    assert_eq!(parsed.snapshot.rule_count(), 4);
}
