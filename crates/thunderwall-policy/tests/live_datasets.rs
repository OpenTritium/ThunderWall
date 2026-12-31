use thunderwall_common::FactMask;
use thunderwall_common::PacketMeta;
use thunderwall_policy::{
    FactView, FieldId, LiveDataSetKind, LiveDataSetStore, PolicyCompiler, PortRange, RuleAction,
    RuleMode, RuleSpec,
};

struct TestView<'a> {
    datasets: &'a LiveDataSetStore,
    sni: &'a str,
    ja4: &'a str,
    qname: &'a str,
}

impl FactView for TestView<'_> {
    fn get_bool(&self, _field: FieldId) -> bool {
        false
    }

    fn get_u64(&self, _field: FieldId) -> u64 {
        0
    }

    fn get_str(&self, field: FieldId) -> &str {
        match field {
            FieldId::TlsSni => self.sni,
            FieldId::TlsJa4 => self.ja4,
            FieldId::DnsQname => self.qname,
            _ => "",
        }
    }

    fn in_dataset(&self, set_id: &str, field: FieldId, value: &str) -> bool {
        match field {
            FieldId::TlsSni | FieldId::TlsEtld1 | FieldId::DnsQname | FieldId::DnsEtld1 => {
                self.datasets.matches_domain(set_id, value)
            }
            FieldId::TlsJa4 => self.datasets.matches_ja4(set_id, value),
            _ => false,
        }
    }
}

#[test]
#[expect(clippy::too_many_lines)]
fn cel_in_dataset_matches_domains_and_ja4_and_tracks_needed_facts() {
    let rules = vec![
        RuleSpec {
            priority: 10,
            id: "drop-dom-set".to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![PortRange::single(443)],
            cel_expr: "tls.sni.inDataSet(\"bad_domains\")".to_owned(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
        RuleSpec {
            priority: 20,
            id: "drop-ja4-set".to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![PortRange::single(443)],
            cel_expr: "tls.ja4.inDataSet(\"bad_ja4\")".to_owned(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
        RuleSpec {
            priority: 30,
            id: "drop-dns-set".to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![17],
            dst_ports: vec![PortRange::single(53)],
            cel_expr: "dns.qname.inDataSet(\"bad_domains\")".to_owned(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
    ];
    let snap = PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile");
    assert!(snap.rules()[0].needed_facts.intersects(FactMask::TLS));
    assert!(snap.rules()[1].needed_facts.intersects(FactMask::TLS));
    assert!(snap.rules()[2].needed_facts.intersects(FactMask::DNS));

    let mut ds = LiveDataSetStore::new();
    ds.apply_patch(
        "bad_domains",
        LiveDataSetKind::Domain,
        &["*.bad.org".to_owned()],
        &[],
        false,
    )
    .expect("bad_domains");
    let bad_ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1";
    ds.apply_patch(
        "bad_ja4",
        LiveDataSetKind::Ja4,
        &[bad_ja4.to_owned()],
        &[],
        false,
    )
    .expect("bad_ja4");

    let tcp_meta = PacketMeta::from_ipv4([0; 4].into(), [0; 4].into(), 0, 443, 6, 0);
    let mut v1 = TestView {
        datasets: &ds,
        sni: "a.bad.org",
        ja4: "clean",
        qname: "",
    };
    assert_eq!(
        snap.eval_lazy(&tcp_meta, &mut v1, FactMask::EMPTY, |m, _| m)
            .action,
        RuleAction::Drop
    );
    let mut v2 = TestView {
        datasets: &ds,
        sni: "ok.example",
        ja4: bad_ja4,
        qname: "",
    };
    assert_eq!(
        snap.eval_lazy(&tcp_meta, &mut v2, FactMask::EMPTY, |m, _| m)
            .action,
        RuleAction::Drop
    );
    let mut v3 = TestView {
        datasets: &ds,
        sni: "notbad.org",
        ja4: "clean",
        qname: "",
    };
    assert_eq!(
        snap.eval_lazy(&tcp_meta, &mut v3, FactMask::EMPTY, |m, _| m)
            .action,
        RuleAction::Allow
    );

    let dns_meta = PacketMeta::from_ipv4([0; 4].into(), [0; 4].into(), 0, 53, 17, 0);
    let mut v4 = TestView {
        datasets: &ds,
        sni: "",
        ja4: "",
        qname: "c2.BAD.ORG.",
    };
    assert_eq!(
        snap.eval_lazy(&dns_meta, &mut v4, FactMask::EMPTY, |m, _| m)
            .action,
        RuleAction::Drop
    );
}

#[test]
fn cel_in_dataset_rejects_empty_name_and_non_string_field() {
    let bad_empty = RuleSpec {
        priority: 1,
        id: "empty".to_owned(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![6],
        dst_ports: vec![PortRange::single(443)],
        cel_expr: "tls.sni.inDataSet(\"\")".to_owned(),
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    };
    assert!(PolicyCompiler::compile(&[bad_empty], RuleAction::Allow).is_err());

    let bad_type = RuleSpec {
        priority: 1,
        id: "type".to_owned(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![6],
        dst_ports: vec![PortRange::single(443)],
        cel_expr: "dst.port.inDataSet(\"bad_domains\")".to_owned(),
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    };
    assert!(PolicyCompiler::compile(&[bad_type], RuleAction::Allow).is_err());
}
