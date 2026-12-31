use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::time::Duration;
use thunderwall_api::Stage0Patch;
use thunderwall_common::IpCidr;

use tempfile::TempDir;
use thunderwall_common::PacketMeta;
use thunderwall_loader::file_reload::{
    DirReloader, FileReloadEvent, ReloadAck, parse_cidr_list_file, parse_ip_tag_v4_file,
    parse_rules_file,
};
use thunderwall_policy::{FactView, FieldId, RuleAction, RuleMode};

fn poll_applied(reloader: &mut DirReloader) -> std::io::Result<Option<FileReloadEvent>> {
    Ok(reloader.poll()?.map(|pending| {
        let event = pending.event().clone();
        pending.acknowledge(ReloadAck {
            rules: true,
            ip_tag_v4: true,
            stage0_deny: true,
        });
        event
    }))
}

#[test]
fn unacknowledged_changes_retry_and_newer_files_repair_partial_writes() {
    let root = TempDir::new().unwrap();
    let tags = root.path().join("ip_tag_v4.list");
    let rules = root.path().join("rules.conf");
    let deny = root.path().join("stage0_deny.list");
    fs::write(&tags, "192.0.2.1 3\n").unwrap();
    fs::write(&rules, "@default_action drop\n").unwrap();
    fs::write(&deny, "198.51.100.5/32\n").unwrap();
    let mut r = DirReloader::new(root.path().to_owned(), Duration::from_secs(1)).unwrap();
    {
        let first = r.poll().unwrap().unwrap();
        assert!(first.event().rules.is_some());
        first.acknowledge(ReloadAck {
            stage0_deny: true,
            ..ReloadAck::default()
        });
    }
    {
        let retry = r.poll().unwrap().unwrap();
        assert!(retry.event().rules.is_some());
        assert!(matches!(
            retry.event().datasets.as_slice(),
            [Stage0Patch::IpTagV4 { .. }]
        ));
    }
    fs::write(&tags, "192.0.2.2 7\n").unwrap();
    fs::write(&rules, "bad config\n").unwrap();
    let applied = poll_applied(&mut r).unwrap().unwrap();
    assert!(applied.rules.is_none());
    assert_eq!(applied.warnings.len(), 1);
    assert_eq!(
        applied.datasets,
        [Stage0Patch::ip_tags([("192.0.2.2", 7)], ["192.0.2.1"]).unwrap()]
    );
    assert!(r.poll().unwrap().is_none());
}

#[test]
fn dir_reloader_validates_dir_and_reports_poll_interval() {
    let root = TempDir::new().expect("create temp dir");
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
    let root = TempDir::new().expect("create temp dir");
    let mut reloader = DirReloader::new(root.path().to_path_buf(), Duration::from_secs(1)).unwrap();

    assert!(poll_applied(&mut reloader).unwrap().is_none());

    // Unrelated regular file produces no event.
    fs::write(root.path().join("notes.txt"), b"ignore me\n").unwrap();
    assert!(poll_applied(&mut reloader).unwrap().is_none());

    // Temporary file is ignored until renamed into a tracked filename.
    let tmp = root.path().join("rules.conf.tmp");
    let target = root.path().join("rules.conf");
    fs::write(
        &tmp,
        b"10 deny-sni drop enforce tcp 443 tls.sni == 'watch-blocked.example'\n",
    )
    .unwrap();
    assert!(poll_applied(&mut reloader).unwrap().is_none());

    fs::rename(&tmp, &target).unwrap();
    let event = poll_applied(&mut reloader)
        .unwrap()
        .expect("event after atomic rename into rules.conf");
    assert!(!event.is_empty());
    assert_eq!(event.warnings, Vec::<String>::new());
    let rules = event.rules.expect("parsed rules");
    assert!(!rules.evict_existing);
    assert_eq!(rules.snapshot.rule_count(), 1);
    assert_eq!(rules.snapshot.rules()[0].id, "deny-sni");

    // Unchanged subsequent poll returns None.
    assert!(poll_applied(&mut reloader).unwrap().is_none());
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
        let meta = PacketMeta::from_ipv4(
            [10, 0, 0, 1].into(),
            [10, 0, 0, 2].into(),
            12345,
            port,
            proto,
            0,
        );
        let mut view = StaticSniView { sni };
        parsed.snapshot.eval_lazy(
            &meta,
            &mut view,
            thunderwall_common::FactMask::EMPTY,
            |provided, _| provided,
        )
    };

    // Priority 10 `deny-tls` uses `any any` and preserves CEL spacing inside quotes.
    let blocked = eval_with(6, 443, "watch-blocked.example");
    assert_eq!(blocked.action, RuleAction::Drop);
    assert_eq!(blocked.matched_rule_index, Some(0));
    assert_eq!(rules[blocked.matched_rule_index.unwrap()].priority, 10);
    let blocked_other_proto = eval_with(17, 8443, "watch-blocked.example");
    assert_eq!(blocked_other_proto.matched_rule_index, Some(0));

    // Priority 20 `shadow-dns` matches `tcp,udp,58` on `53,80-81`, not port 82 or proto 1.
    for (proto, port) in [(6, 53), (17, 80), (58, 81)] {
        let out = eval_with(proto, port, "allowed.example");
        assert_eq!(out.action, RuleAction::ShadowLog);
        assert_eq!(out.mode, RuleMode::Shadow);
        assert_eq!(out.matched_rule_index, Some(1));
    }
    let miss_port = eval_with(6, 82, "allowed.example");
    assert_eq!(miss_port.matched_rule_index, None);
    assert_eq!(miss_port.action, RuleAction::Allow);

    // Priority 30 `allow-icmp` matches proto 1; priority 40 `allow-icmpv6` matches proto 58 outside shadow-dns ports.
    assert_eq!(
        eval_with(1, 53, "allowed.example").matched_rule_index,
        Some(2)
    );
    assert_eq!(
        eval_with(58, 0, "allowed.example").matched_rule_index,
        Some(3)
    );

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
    let root = TempDir::new().expect("create temp dir");
    let rules_path = root.path().join("rules.conf");
    fs::write(&rules_path, b"10 r1 drop enforce tcp 443\n").unwrap();

    let mut reloader = DirReloader::new(root.path().to_path_buf(), Duration::from_secs(1)).unwrap();
    let initial = poll_applied(&mut reloader).unwrap().expect("initial load");
    assert!(initial.rules.is_some());
    assert_eq!(initial.warnings, Vec::<String>::new());

    // Duplicate rule ID emits warning and omits `rules`.
    fs::write(
        &rules_path,
        b"10 dup drop enforce tcp 443\n20 dup allow enforce tcp 80\n",
    )
    .unwrap();
    let dup_event = poll_applied(&mut reloader)
        .unwrap()
        .expect("warning event for dup");
    assert!(dup_event.rules.is_none());
    assert!(dup_event.is_empty());
    assert_eq!(dup_event.warnings.len(), 1);
    assert!(dup_event.warnings[0].contains("duplicate"));

    // Broken CEL emits warning and omits `rules`.
    fs::write(&rules_path, b"10 r1 drop enforce tcp 443 tls.sni ==\n").unwrap();
    let cel_event = poll_applied(&mut reloader)
        .unwrap()
        .expect("warning event for bad cel");
    assert!(cel_event.rules.is_none());
    assert_eq!(cel_event.warnings.len(), 1);

    // Removing rules.conf emits warning while preserving LKG policy.
    fs::remove_file(&rules_path).unwrap();
    let rm_event = poll_applied(&mut reloader)
        .unwrap()
        .expect("warning event for removal");
    assert!(rm_event.rules.is_none());
    assert_eq!(rm_event.warnings.len(), 1);
    assert!(rm_event.warnings[0].contains("removed"));
}

#[test]
fn ip_tag_v4_tracks_add_update_delete_preserves_lkg_and_handles_file_removal() {
    let root = TempDir::new().expect("create temp dir");
    let path = root.path().join("ip_tag_v4.list");
    let mut reloader = DirReloader::new(root.path().to_path_buf(), Duration::from_secs(1)).unwrap();

    // Initial add with default tag and explicit tag.
    fs::write(&path, "# comment\n192.0.2.1\n192.0.2.2 7\n").unwrap();
    let ev1 = poll_applied(&mut reloader)
        .unwrap()
        .expect("initial ip_tag_v4");
    assert_eq!(ev1.warnings, Vec::<String>::new());
    assert_eq!(
        ev1.datasets,
        [Stage0Patch::ip_tags([("192.0.2.1", 1), ("192.0.2.2", 7)], []).unwrap()]
    );

    // Update tag for .2, keep .1 unchanged, add .3.
    fs::write(&path, "192.0.2.1 1\n192.0.2.2 9\n192.0.2.3 4\n").unwrap();
    let ev2 = poll_applied(&mut reloader)
        .unwrap()
        .expect("update ip_tag_v4");
    assert_eq!(
        ev2.datasets,
        [Stage0Patch::ip_tags([("192.0.2.2", 9), ("192.0.2.3", 4)], []).unwrap()]
    );

    // Invalid file (zero tag, bad IP, extra token) warns and preserves LKG state.
    for bad in ["192.0.2.1 0\n", "not-an-ip 1\n", "192.0.2.1 2 extra\n"] {
        fs::write(&path, bad).unwrap();
        let ev_bad = poll_applied(&mut reloader)
            .unwrap()
            .expect("warning event for invalid ip_tag_v4");
        assert_eq!(ev_bad.datasets, []);
        assert_eq!(ev_bad.warnings.len(), 1);
    }

    // Remove .1 and .3 relative to LKG { .1:1, .2:9, .3:4 } -> .2 unchanged.
    fs::write(&path, "192.0.2.2 9\n").unwrap();
    let ev3 = poll_applied(&mut reloader)
        .unwrap()
        .expect("delete entries ip_tag_v4");
    assert_eq!(ev3.warnings, Vec::<String>::new());
    assert_eq!(
        ev3.datasets,
        [Stage0Patch::ip_tags([], ["192.0.2.1", "192.0.2.3"]).unwrap()]
    );

    // Deleting the file emits deletes for all remaining LKG keys.
    fs::remove_file(&path).unwrap();
    let ev4 = poll_applied(&mut reloader)
        .unwrap()
        .expect("file removal ip_tag_v4");
    assert_eq!(
        ev4.datasets,
        [Stage0Patch::ip_tags([], ["192.0.2.2"]).unwrap()]
    );

    // Direct parser checks.
    let parsed = parse_ip_tag_v4_file("10.0.0.1\n10.0.0.2 42\n").unwrap();
    assert_eq!(
        parsed,
        BTreeMap::from([
            ([10, 0, 0, 1].into(), NonZeroU32::MIN),
            ([10, 0, 0, 2].into(), NonZeroU32::new(42).unwrap())
        ])
    );
    assert!(parse_ip_tag_v4_file("2001:db8::1 1\n").is_err());
    assert!(parse_ip_tag_v4_file("10.0.0.1 +2\n").is_err());
}

#[test]
fn stage0_deny_canonicalizes_v4_v6_diffs_incrementally_preserves_lkg_and_handles_removal() {
    let root = TempDir::new().expect("create temp dir");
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
            IpCidr::parse("0.0.0.0/0").unwrap(),
            IpCidr::parse("192.0.2.0/24").unwrap(),
            IpCidr::parse("2001:db8::/48").unwrap(),
            IpCidr::parse("::/0").unwrap(),
        ])
    );

    fs::write(&path, "192.0.2.55/24\n2001:0DB8::5/32\n").unwrap();
    let ev1 = poll_applied(&mut reloader)
        .unwrap()
        .expect("initial stage0_deny");
    assert_eq!(
        ev1.datasets,
        [Stage0Patch::deny(["192.0.2.0/24", "2001:db8::/32"], [],).unwrap()]
    );

    // Same canonical CIDRs written with different host bits produce no churn.
    fs::write(&path, "192.0.2.99/24\n2001:db8:ffff::1/32\n").unwrap();
    assert!(poll_applied(&mut reloader).unwrap().is_none());

    // Invalid CIDR preserves LKG set and warns.
    fs::write(&path, "192.0.2.0/33\n").unwrap();
    let ev_bad = poll_applied(&mut reloader)
        .unwrap()
        .expect("warning event for invalid cidr");
    assert_eq!(ev_bad.datasets, []);
    assert_eq!(ev_bad.warnings.len(), 1);

    // Incremental add + delete relative to LKG.
    fs::write(&path, "192.0.2.0/24\n198.51.100.7/24\n").unwrap();
    let ev2 = poll_applied(&mut reloader)
        .unwrap()
        .expect("diff stage0_deny");
    assert_eq!(ev2.warnings, Vec::<String>::new());
    assert_eq!(
        ev2.datasets,
        [Stage0Patch::deny(["198.51.100.0/24"], ["2001:db8::/32"],).unwrap()]
    );

    // Removing the file emits deletes for all remaining LKG entries.
    fs::remove_file(&path).unwrap();
    let ev3 = poll_applied(&mut reloader)
        .unwrap()
        .expect("file removal stage0_deny");
    assert_eq!(
        ev3.datasets,
        [Stage0Patch::deny([], ["192.0.2.0/24", "198.51.100.0/24"],).unwrap()]
    );
}

#[test]
fn file_reload_event_is_empty_only_when_no_updates_are_present() {
    let mut ev = FileReloadEvent::default();
    assert!(ev.is_empty());
    ev.warnings.push("warn".to_owned());
    assert!(ev.is_empty());
    ev.datasets
        .push(Stage0Patch::deny(["192.0.2.0/24"], []).unwrap());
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

fn csum16(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < bytes.len() {
        sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    if i < bytes.len() {
        sum += u32::from(bytes[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_l4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &mut [u8]) -> Vec<u8> {
    let mut pseudo = Vec::with_capacity(12 + l4.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, proto]);
    pseudo.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(l4);
    let l4_sum = csum16(&pseudo);
    if proto == 6 {
        l4[16..18].copy_from_slice(&l4_sum.to_be_bytes());
    } else if proto == 17 {
        l4[6..8].copy_from_slice(&l4_sum.to_be_bytes());
    }

    let total_len = 20 + l4.len();
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ip_sum = csum16(&ip);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + total_len);
    frame.extend_from_slice(&[0xaa; 6]);
    frame.extend_from_slice(&[0xbb; 6]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(l4);
    frame
}

fn build_tcp_eth(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let mut tcp = vec![0u8; 20 + payload.len()];
    tcp[0..2].copy_from_slice(&sp.to_be_bytes());
    tcp[2..4].copy_from_slice(&dp.to_be_bytes());
    tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x18;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    build_ipv4_l4(src, dst, 6, &mut tcp)
}

fn build_udp_eth(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut udp = vec![0u8; 8 + payload.len()];
    udp[0..2].copy_from_slice(&sp.to_be_bytes());
    udp[2..4].copy_from_slice(&dp.to_be_bytes());
    udp[4..6].copy_from_slice(&len.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    build_ipv4_l4(src, dst, 17, &mut udp)
}

fn build_ipv6_ndp_eth(src_mac: [u8; 6], hop_limit: u8, icmpv6: &[u8]) -> Vec<u8> {
    let src_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let dst_ip = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let mut msg = icmpv6.to_vec();
    let mut pseudo = Vec::with_capacity(40 + msg.len());
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&msg);
    let sum = csum16(&pseudo);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + 40 + msg.len());
    frame.extend_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&[0x60, 0, 0, 0]);
    frame.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    frame.push(58);
    frame.push(hop_limit);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    frame.extend_from_slice(&msg);
    frame
}

#[test]
#[expect(clippy::too_many_lines)]
fn baseline_presets_compile_pass_benign_traffic_and_catch_attacks() {
    use thunderwall_common::EvasionSignals;
    use thunderwall_engine::{InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport};

    let shadow_src = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/presets/baseline-shadow.conf"
    ))
    .expect("read baseline-shadow.conf");
    let enforce_src = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/presets/baseline-enforce.conf"
    ))
    .expect("read baseline-enforce.conf");

    let shadow = parse_rules_file(&shadow_src).expect("compile baseline-shadow.conf");
    let enforce = parse_rules_file(&enforce_src).expect("compile baseline-enforce.conf");
    assert_eq!(shadow.snapshot.rule_count(), 8);
    assert_eq!(enforce.snapshot.rule_count(), 8);
    assert!(!shadow.evict_existing);
    assert!(!enforce.evict_existing);

    let client = Ipv4Addr::new(10, 1, 0, 10);
    let server = Ipv4Addr::new(10, 1, 0, 2);

    let benign_http = build_tcp_eth(
        client,
        server,
        50001,
        80,
        b"GET /api/v1/../v2/status HTTP/1.1\r\nHost: app.test\r\n\r\n",
    );
    let benign_dns = build_udp_eth(
        client,
        [8, 8, 8, 8].into(),
        50002,
        53,
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
    );
    let benign_mac = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
    let mut benign_ra = vec![
        134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
    ];
    benign_ra.extend_from_slice(&benign_mac);
    let benign_ndp = build_ipv6_ndp_eth(benign_mac, 255, &benign_ra);
    let benign_tls = build_tcp_eth(
        client,
        server,
        50003,
        443,
        b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00",
    );

    let attack_clte = build_tcp_eth(
        client,
        server,
        51001,
        80,
        b"POST /x HTTP/1.1\r\nHost: app.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    let attack_trav = build_tcp_eth(
        client,
        server,
        51002,
        80,
        b"GET /api/%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: app.test\r\n\r\n",
    );
    let attack_dns = build_udp_eth(
        client,
        [8, 8, 8, 8].into(),
        51003,
        53,
        b"\xde\xad\xbe\xef\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x01\x02\x03\x04",
    );
    let attack_ndp_spoof =
        build_ipv6_ndp_eth([0xde, 0xad, 0xbe, 0xef, 0x00, 0x99], 255, &benign_ra);
    let gre_inner = build_tcp_eth(
        client,
        server,
        51004,
        80,
        b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
    );
    let mut gre_payload = vec![0x00, 0x00, 0x08, 0x00];
    gre_payload.extend_from_slice(&gre_inner[14..]);
    let attack_gre = build_ipv4_l4(
        [172, 16, 0, 1].into(),
        [172, 16, 0, 2].into(),
        47,
        &mut gre_payload,
    );

    let mut p_shadow = InspectionPipeline::new(shadow.snapshot, &PipelineConfig::default());
    let mut p_enforce = InspectionPipeline::new(enforce.snapshot, &PipelineConfig::default());
    let mut rep = PipelineReport::recording();

    for benign in [&benign_http, &benign_dns, &benign_ndp, &benign_tls] {
        assert_eq!(
            p_shadow.inspect_frame(benign, 10, &mut rep).verdict(),
            PacketVerdict::Forward
        );
        assert_eq!(
            p_enforce.inspect_frame(benign, 10, &mut rep).verdict(),
            PacketVerdict::Forward
        );
    }

    for (attack, expected_sig) in [
        (&attack_clte, EvasionSignals::HTTP_CL_TE_CONFLICT),
        (&attack_trav, EvasionSignals::HTTP_PATH_TRAVERSAL),
        (&attack_dns, EvasionSignals::DNS_INVALID_PROTO),
        (&attack_ndp_spoof, EvasionSignals::NDP_MAC_MISMATCH),
        (&attack_gre, EvasionSignals::EMPTY),
    ] {
        rep.clear_decisions();
        let o_s = p_shadow.inspect_frame(attack, 10, &mut rep);
        assert_eq!(
            o_s.verdict(),
            PacketVerdict::Forward,
            "shadow must not drop"
        );
        let d_s = rep.decisions().last().expect("shadow decision");
        assert_eq!(d_s.mode, RuleMode::Shadow);
        assert_eq!(d_s.action, RuleAction::Drop);
        if !expected_sig.is_empty() {
            assert!(d_s.evasion_signals.intersects(expected_sig));
        }

        rep.clear_decisions();
        let o_e = p_enforce.inspect_frame(attack, 10, &mut rep);
        assert_eq!(o_e.verdict(), PacketVerdict::Drop, "enforce must drop");
    }
}

fn build_tcp_syn_eth(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16) -> Vec<u8> {
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&sp.to_be_bytes());
    tcp[2..4].copy_from_slice(&dp.to_be_bytes());
    tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x02; // SYN
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    build_ipv4_l4(src, dst, 6, &mut tcp)
}

fn build_icmp_eth(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut icmp = vec![8u8, 0, 0, 0, 0, 1, 0, 1];
    let sum = csum16(&icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    build_ipv4_l4(src, dst, 1, &mut icmp)
}

#[test]
fn parse_rules_file_supports_and_validates_default_action_and_duplicate_directives() {
    let omitted = parse_rules_file("10 r1 drop enforce tcp 443\n").expect("omitted default");
    assert_eq!(omitted.default_action, RuleAction::Allow);
    assert_eq!(omitted.snapshot.default_action(), RuleAction::Allow);

    for (raw, expected) in [
        ("allow", RuleAction::Allow),
        ("drop", RuleAction::Drop),
        ("shadow", RuleAction::ShadowLog),
    ] {
        let parsed =
            parse_rules_file(&format!("@default_action {raw}\n")).expect("valid directive");
        assert_eq!(parsed.default_action, expected);
        assert_eq!(parsed.snapshot.default_action(), expected);
    }

    for bad in [
        "@default_action\n",
        "@default_action reject\n",
        "@default_action drop extra\n",
        "@default_action allow\n@default_action drop\n",
        "@evict_existing true\n@evict_existing false\n",
    ] {
        assert!(
            parse_rules_file(bad).is_err(),
            "expected parse_rules_file to reject {bad:?}"
        );
    }
}

#[test]
#[expect(clippy::too_many_lines)]
fn strict_allowlist_presets_compile_allow_core_protocols_and_block_unmatched_and_attacks() {
    use thunderwall_common::EvasionSignals;
    use thunderwall_engine::{InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport};

    let shadow_src = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/presets/strict-allowlist-shadow.conf"
    ))
    .expect("read strict-allowlist-shadow.conf");
    let enforce_src = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/presets/strict-allowlist-enforce.conf"
    ))
    .expect("read strict-allowlist-enforce.conf");

    let shadow = parse_rules_file(&shadow_src).expect("compile strict-allowlist-shadow.conf");
    let enforce = parse_rules_file(&enforce_src).expect("compile strict-allowlist-enforce.conf");
    assert_eq!(shadow.default_action, RuleAction::ShadowLog);
    assert_eq!(enforce.default_action, RuleAction::Drop);
    assert_eq!(shadow.snapshot.rule_count(), 15);
    assert_eq!(enforce.snapshot.rule_count(), 15);
    let shadow_ids: Vec<&str> = shadow
        .snapshot
        .rules()
        .iter()
        .map(|r| r.id.as_str())
        .collect();
    let enforce_ids: Vec<&str> = enforce
        .snapshot
        .rules()
        .iter()
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(shadow_ids, enforce_ids);

    let client = Ipv4Addr::new(10, 1, 0, 10);
    let server = Ipv4Addr::new(10, 1, 0, 2);

    let benign_dns = build_udp_eth(
        client,
        [8, 8, 8, 8].into(),
        50002,
        53,
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
    );
    let benign_tls = build_tcp_eth(
        client,
        server,
        50003,
        443,
        b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00",
    );
    let benign_time_sync = build_udp_eth(client, [129, 6, 15, 28].into(), 50004, 123, &[0x1b; 48]);
    let benign_icmp = build_icmp_eth(client, server);
    let benign_mac = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
    let mut benign_ra = vec![
        134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
    ];
    benign_ra.extend_from_slice(&benign_mac);
    let benign_ndp = build_ipv6_ndp_eth(benign_mac, 255, &benign_ra);

    let mut p_shadow = InspectionPipeline::new(shadow.snapshot, &PipelineConfig::default());
    let mut p_enforce = InspectionPipeline::new(enforce.snapshot, &PipelineConfig::default());
    let mut rep = PipelineReport::recording();

    // Allowed baseline services pass in both shadow and enforce presets.
    for benign in [
        &benign_dns,
        &benign_tls,
        &benign_time_sync,
        &benign_icmp,
        &benign_ndp,
    ] {
        assert_eq!(
            p_shadow.inspect_frame(benign, 10, &mut rep).verdict(),
            PacketVerdict::Forward
        );
        assert_eq!(
            p_enforce.inspect_frame(benign, 10, &mut rep).verdict(),
            PacketVerdict::Forward
        );
    }

    // Unauthorized TCP/23 SYN: shadow forwards+logs without offload; enforce drops with 0 FlowSlab slots.
    let flows_before = p_enforce.active_flows();
    let unauth_syn = build_tcp_syn_eth(client, server, 52001, 23);
    rep.clear_decisions();
    let o_unauth_s = p_shadow.inspect_frame(&unauth_syn, 10, &mut rep);
    assert_eq!(o_unauth_s.verdict(), PacketVerdict::Forward);
    assert!(o_unauth_s.offload().is_none());

    rep.clear_decisions();
    let o_unauth_e = p_enforce.inspect_frame(&unauth_syn, 10, &mut rep);
    assert_eq!(o_unauth_e.verdict(), PacketVerdict::Drop);
    assert!(o_unauth_e.offload().is_none());
    assert_eq!(p_enforce.active_flows(), flows_before);

    // Unauthorized UDP/9999: shadow forwards with ShadowLog+Shadow; enforce drops.
    let unauth_udp = build_udp_eth(client, server, 52002, 9999, b"hello");
    rep.clear_decisions();
    let o_udp_s = p_shadow.inspect_frame(&unauth_udp, 10, &mut rep);
    assert_eq!(o_udp_s.verdict(), PacketVerdict::Forward);
    assert!(o_udp_s.offload().is_none());
    let d_udp_s = rep.decisions().last().expect("udp shadow decision");
    assert_eq!(d_udp_s.action, RuleAction::ShadowLog);
    assert_eq!(d_udp_s.mode, RuleMode::Shadow);

    rep.clear_decisions();
    let o_udp_e = p_enforce.inspect_frame(&unauth_udp, 10, &mut rep);
    assert_eq!(o_udp_e.verdict(), PacketVerdict::Drop);

    // Anti-evasion attacks trigger exact evasion signals in shadow and drop in enforce.
    let attack_clte = build_tcp_eth(
        client,
        server,
        51001,
        80,
        b"POST /x HTTP/1.1\r\nHost: app.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    let attack_trav = build_tcp_eth(
        client,
        server,
        51002,
        80,
        b"GET /api/%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: app.test\r\n\r\n",
    );
    let attack_dns = build_udp_eth(
        client,
        [8, 8, 8, 8].into(),
        51003,
        53,
        b"\xde\xad\xbe\xef\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x01\x02\x03\x04",
    );
    let attack_ndp_spoof =
        build_ipv6_ndp_eth([0xde, 0xad, 0xbe, 0xef, 0x00, 0x99], 255, &benign_ra);
    let gre_inner = build_tcp_eth(
        client,
        server,
        51004,
        80,
        b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
    );
    let mut gre_payload = vec![0x00, 0x00, 0x08, 0x00];
    gre_payload.extend_from_slice(&gre_inner[14..]);
    let attack_gre = build_ipv4_l4(
        [172, 16, 0, 1].into(),
        [172, 16, 0, 2].into(),
        47,
        &mut gre_payload,
    );

    for (attack, expected_sig) in [
        (&attack_clte, EvasionSignals::HTTP_CL_TE_CONFLICT),
        (&attack_trav, EvasionSignals::HTTP_PATH_TRAVERSAL),
        (&attack_dns, EvasionSignals::DNS_INVALID_PROTO),
        (&attack_ndp_spoof, EvasionSignals::NDP_MAC_MISMATCH),
        (&attack_gre, EvasionSignals::EMPTY),
    ] {
        rep.clear_decisions();
        let o_s = p_shadow.inspect_frame(attack, 10, &mut rep);
        assert_eq!(
            o_s.verdict(),
            PacketVerdict::Forward,
            "shadow must not drop"
        );
        let d_s = rep.decisions().last().expect("shadow decision");
        assert_eq!(d_s.mode, RuleMode::Shadow);
        assert_eq!(d_s.action, RuleAction::Drop);
        if !expected_sig.is_empty() {
            assert!(d_s.evasion_signals.intersects(expected_sig));
        }

        rep.clear_decisions();
        let o_e = p_enforce.inspect_frame(attack, 10, &mut rep);
        assert_eq!(o_e.verdict(), PacketVerdict::Drop, "enforce must drop");
    }
}
