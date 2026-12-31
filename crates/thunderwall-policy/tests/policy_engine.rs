use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thunderwall_common::PacketMeta;
use thunderwall_common::{AppProtoId, DomainHash, Etld1Hash, FactMask, Ja4Hash};
use thunderwall_policy::{
    CandidateMask2048, CompileErrorCode, EstablishedFingerprint, ExprArena, FactView, FieldId,
    FieldType, IpCidr, MAX_EXPR_DEPTH, ParseErrorKind, PolicyCompiler, PortRange, RuleAction,
    RuleMode, RuleSpec, parse_expr, parser::parse_into_arena,
};

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default)]
struct MockFacts {
    dns_valid_proto: bool,
    dns_ad: bool,
    dns_cd: bool,
    dns_do: bool,
    dns_has_rrsig: bool,
    dns_qname: &'static str,
    dns_etld1: &'static str,
    dns_qtype: u64,
    dns_rcode: u64,
    dns_label_max_len: u64,
    dns_qname_len: u64,
    http_method: &'static str,
    http_host: &'static str,
    http_uri: &'static str,
    tls_sni: &'static str,
    tls_etld1: &'static str,
    tls_alpn: &'static str,
    tls_ja4: &'static str,
    tls_has_sni: bool,
    tls_has_ech: bool,
    fet_yes: bool,
    tcp_overlap: bool,
    dpi_truncated: bool,
    dns_cache_hit: bool,
    dns_mismatch: bool,
    plugin_matched: bool,
    plugin_proto: &'static str,
    plugin_detail: &'static str,
    plugin_tag: u64,
    plugin_aux: u64,
    tcp_ja4t: &'static str,
    tcp_window: u64,
    tcp_mss: u64,
    tcp_wscale: u64,
    ndp_present: bool,
    ndp_valid_proto: bool,
    ndp_type: u64,
    ndp_router_lifetime: u64,
    ndp_ra_managed: bool,
    ndp_ra_other: bool,
    ndp_na_router: bool,
    ndp_na_override: bool,
    ndp_has_slaac: bool,
    ndp_has_rdnss: bool,
    ndp_mac_mismatch: bool,
    ndp_link_mac: &'static str,
    ndp_target_ip: Option<IpAddr>,
    tunnel_present: bool,
    tunnel_depth: u64,
    tunnel_proto: u64,
    tunnel_gre_key: u64,
    tunnel_has_gre_key: bool,
    tunnel_outer_src_ip: Option<IpAddr>,
    tunnel_outer_dst_ip: Option<IpAddr>,
}

impl FactView for MockFacts {
    fn get_bool(&self, field: FieldId) -> bool {
        match field {
            FieldId::DnsValidProto => self.dns_valid_proto,
            FieldId::DnsAd => self.dns_ad,
            FieldId::DnsCd => self.dns_cd,
            FieldId::DnsDo => self.dns_do,
            FieldId::DnsHasRrsig => self.dns_has_rrsig,
            FieldId::TlsHasSni => self.tls_has_sni,
            FieldId::TlsHasEch => self.tls_has_ech,
            FieldId::FetYes => self.fet_yes,
            FieldId::TcpOverlap => self.tcp_overlap,
            FieldId::DpiTruncated => self.dpi_truncated,
            FieldId::DnsCacheHit => self.dns_cache_hit,
            FieldId::DnsMismatch => self.dns_mismatch,
            FieldId::PluginMatched => self.plugin_matched,
            FieldId::NdpPresent => self.ndp_present,
            FieldId::NdpValidProto => self.ndp_valid_proto,
            FieldId::NdpRaManaged => self.ndp_ra_managed,
            FieldId::NdpRaOther => self.ndp_ra_other,
            FieldId::NdpNaRouter => self.ndp_na_router,
            FieldId::NdpNaOverride => self.ndp_na_override,
            FieldId::NdpHasSlaac => self.ndp_has_slaac,
            FieldId::NdpHasRdnss => self.ndp_has_rdnss,
            FieldId::NdpMacMismatch => self.ndp_mac_mismatch,
            FieldId::TunnelPresent => self.tunnel_present,
            FieldId::TunnelHasGreKey => self.tunnel_has_gre_key,
            _ => false,
        }
    }

    fn get_u64(&self, field: FieldId) -> u64 {
        match field {
            FieldId::DnsQtype => self.dns_qtype,
            FieldId::DnsRcode => self.dns_rcode,
            FieldId::DnsLabelMaxLen => self.dns_label_max_len,
            FieldId::DnsQnameLen => self.dns_qname_len,
            FieldId::PluginTag => self.plugin_tag,
            FieldId::PluginAux => self.plugin_aux,
            FieldId::TcpWindow => self.tcp_window,
            FieldId::TcpMss => self.tcp_mss,
            FieldId::TcpWscale => self.tcp_wscale,
            FieldId::NdpType => self.ndp_type,
            FieldId::NdpRouterLifetime => self.ndp_router_lifetime,
            FieldId::TunnelDepth => self.tunnel_depth,
            FieldId::TunnelProto => self.tunnel_proto,
            FieldId::TunnelGreKey => self.tunnel_gre_key,
            _ => 0,
        }
    }

    fn get_str(&self, field: FieldId) -> &str {
        match field {
            FieldId::DnsQname => self.dns_qname,
            FieldId::DnsEtld1 => self.dns_etld1,
            FieldId::HttpMethod => self.http_method,
            FieldId::HttpHost => self.http_host,
            FieldId::HttpUri => self.http_uri,
            FieldId::TlsSni => self.tls_sni,
            FieldId::TlsEtld1 => self.tls_etld1,
            FieldId::TlsAlpn => self.tls_alpn,
            FieldId::TlsJa4 => self.tls_ja4,
            FieldId::PluginProto => self.plugin_proto,
            FieldId::PluginDetail => self.plugin_detail,
            FieldId::TcpJa4t => self.tcp_ja4t,
            FieldId::NdpLinkMac => self.ndp_link_mac,
            _ => "",
        }
    }

    fn get_ip(&self, field: FieldId) -> Option<IpAddr> {
        match field {
            FieldId::NdpTargetIp => self.ndp_target_ip,
            FieldId::TunnelOuterSrcIp => self.tunnel_outer_src_ip,
            FieldId::TunnelOuterDstIp => self.tunnel_outer_dst_ip,
            _ => None,
        }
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

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, upper: usize) -> usize {
        usize::try_from(self.next_u64() % (upper as u64)).expect("fits in usize")
    }
}

#[test]
fn intersection_preserves_first_match_order() {
    let mut a = CandidateMask2048::all_clear();
    let mut b = CandidateMask2048::all_clear();
    for idx in [3, 64, 1500, 2047] {
        a.set(idx);
    }
    for idx in [1, 64, 999, 2047] {
        b.set(idx);
    }
    a.and_with(&b);
    assert!(!a.is_empty());
    assert_eq!(a.pop_next(), Some(64));
    assert_eq!(a.pop_next(), Some(2047));
    assert_eq!(a.pop_next(), None);
    assert!(a.is_empty());
}

#[test]
#[expect(clippy::too_many_lines)]
fn field_ids_map_cleanly_to_types_and_fact_bits() {
    let cases = [
        ("src.ip", FieldId::SrcIp, FieldType::Ip, FactMask::L3_L4),
        ("dst.ip", FieldId::DstIp, FieldType::Ip, FactMask::L3_L4),
        (
            "ip.proto",
            FieldId::IpProto,
            FieldType::U64,
            FactMask::L3_L4,
        ),
        (
            "dst.port",
            FieldId::DstPort,
            FieldType::U64,
            FactMask::L3_L4,
        ),
        (
            "src.port",
            FieldId::SrcPort,
            FieldType::U64,
            FactMask::L3_L4,
        ),
        ("vlan.id", FieldId::VlanId, FieldType::U64, FactMask::L3_L4),
        (
            "dns.valid_proto",
            FieldId::DnsValidProto,
            FieldType::Bool,
            FactMask::DNS,
        ),
        ("dns.ad", FieldId::DnsAd, FieldType::Bool, FactMask::DNS),
        ("dns.cd", FieldId::DnsCd, FieldType::Bool, FactMask::DNS),
        ("dns.do", FieldId::DnsDo, FieldType::Bool, FactMask::DNS),
        (
            "dns.has_rrsig",
            FieldId::DnsHasRrsig,
            FieldType::Bool,
            FactMask::DNS,
        ),
        (
            "dns.qname",
            FieldId::DnsQname,
            FieldType::Str,
            FactMask::DNS,
        ),
        (
            "dns.etld1",
            FieldId::DnsEtld1,
            FieldType::Str,
            FactMask::DNS,
        ),
        (
            "dns.qtype",
            FieldId::DnsQtype,
            FieldType::U64,
            FactMask::DNS,
        ),
        (
            "dns.rcode",
            FieldId::DnsRcode,
            FieldType::U64,
            FactMask::DNS,
        ),
        (
            "dns.label_max_len",
            FieldId::DnsLabelMaxLen,
            FieldType::U64,
            FactMask::DNS,
        ),
        (
            "dns.qname_len",
            FieldId::DnsQnameLen,
            FieldType::U64,
            FactMask::DNS,
        ),
        (
            "http.method",
            FieldId::HttpMethod,
            FieldType::Str,
            FactMask::HTTP,
        ),
        (
            "http.host",
            FieldId::HttpHost,
            FieldType::Str,
            FactMask::HTTP,
        ),
        ("http.uri", FieldId::HttpUri, FieldType::Str, FactMask::HTTP),
        (
            "http.host_conflict",
            FieldId::HttpHostConflict,
            FieldType::Bool,
            FactMask::HTTP,
        ),
        (
            "http.cl_te_conflict",
            FieldId::HttpClTeConflict,
            FieldType::Bool,
            FactMask::HTTP,
        ),
        (
            "http.invalid_ctl",
            FieldId::HttpInvalidCtl,
            FieldType::Bool,
            FactMask::HTTP,
        ),
        (
            "http.path_traversal",
            FieldId::HttpPathTraversal,
            FieldType::Bool,
            FactMask::HTTP,
        ),
        ("tls.sni", FieldId::TlsSni, FieldType::Str, FactMask::TLS),
        (
            "tls.etld1",
            FieldId::TlsEtld1,
            FieldType::Str,
            FactMask::TLS,
        ),
        ("tls.alpn", FieldId::TlsAlpn, FieldType::Str, FactMask::TLS),
        ("tls.ja4", FieldId::TlsJa4, FieldType::Str, FactMask::TLS),
        (
            "tls.has_sni",
            FieldId::TlsHasSni,
            FieldType::Bool,
            FactMask::TLS,
        ),
        (
            "tls.has_ech",
            FieldId::TlsHasEch,
            FieldType::Bool,
            FactMask::TLS,
        ),
        ("fet.yes", FieldId::FetYes, FieldType::Bool, FactMask::FET),
        (
            "evasion.tcp_overlap",
            FieldId::TcpOverlap,
            FieldType::Bool,
            FactMask::TCP_OVERLAP,
        ),
        (
            "dpi.truncated",
            FieldId::DpiTruncated,
            FieldType::Bool,
            FactMask::DPI_TRUNCATED,
        ),
        (
            "dns.cache_hit",
            FieldId::DnsCacheHit,
            FieldType::Bool,
            FactMask::DNS_CACHE_HIT,
        ),
        (
            "dns.mismatch",
            FieldId::DnsMismatch,
            FieldType::Bool,
            FactMask::DNS_MISMATCH,
        ),
        (
            "quic.is_quic",
            FieldId::QuicIsQuic,
            FieldType::Bool,
            FactMask::QUIC,
        ),
        (
            "quic.version",
            FieldId::QuicVersion,
            FieldType::U64,
            FactMask::QUIC,
        ),
        (
            "quic.is_0rtt",
            FieldId::QuicIs0Rtt,
            FieldType::Bool,
            FactMask::QUIC,
        ),
        (
            "ssh.present",
            FieldId::SshPresent,
            FieldType::Bool,
            FactMask::SSH,
        ),
        (
            "ssh.version",
            FieldId::SshVersion,
            FieldType::Str,
            FactMask::SSH,
        ),
        (
            "ssh.software",
            FieldId::SshSoftware,
            FieldType::Str,
            FactMask::SSH,
        ),
        (
            "wg.present",
            FieldId::WgPresent,
            FieldType::Bool,
            FactMask::WIREGUARD,
        ),
        (
            "wg.kind",
            FieldId::WgKind,
            FieldType::U64,
            FactMask::WIREGUARD,
        ),
        (
            "ovpn.present",
            FieldId::OvpnPresent,
            FieldType::Bool,
            FactMask::OPENVPN,
        ),
        (
            "ovpn.opcode",
            FieldId::OvpnOpcode,
            FieldType::U64,
            FactMask::OPENVPN,
        ),
        (
            "ovpn.is_control_reset",
            FieldId::OvpnIsControlReset,
            FieldType::Bool,
            FactMask::OPENVPN,
        ),
        (
            "plugin.matched",
            FieldId::PluginMatched,
            FieldType::Bool,
            FactMask::PLUGIN,
        ),
        (
            "plugin.proto",
            FieldId::PluginProto,
            FieldType::Str,
            FactMask::PLUGIN,
        ),
        (
            "plugin.detail",
            FieldId::PluginDetail,
            FieldType::Str,
            FactMask::PLUGIN,
        ),
        (
            "plugin.tag",
            FieldId::PluginTag,
            FieldType::U64,
            FactMask::PLUGIN,
        ),
        (
            "plugin.aux",
            FieldId::PluginAux,
            FieldType::U64,
            FactMask::PLUGIN,
        ),
        ("tcp.ja4t", FieldId::TcpJa4t, FieldType::Str, FactMask::JA4T),
        (
            "tcp.window",
            FieldId::TcpWindow,
            FieldType::U64,
            FactMask::JA4T,
        ),
        ("tcp.mss", FieldId::TcpMss, FieldType::U64, FactMask::JA4T),
        (
            "tcp.wscale",
            FieldId::TcpWscale,
            FieldType::U64,
            FactMask::JA4T,
        ),
        (
            "ndp.present",
            FieldId::NdpPresent,
            FieldType::Bool,
            FactMask::NDP,
        ),
        (
            "ndp.valid_proto",
            FieldId::NdpValidProto,
            FieldType::Bool,
            FactMask::NDP,
        ),
        ("ndp.type", FieldId::NdpType, FieldType::U64, FactMask::NDP),
        (
            "ndp.router_lifetime",
            FieldId::NdpRouterLifetime,
            FieldType::U64,
            FactMask::NDP,
        ),
        (
            "ndp.ra_managed",
            FieldId::NdpRaManaged,
            FieldType::Bool,
            FactMask::NDP,
        ),
        (
            "ndp.ra_other",
            FieldId::NdpRaOther,
            FieldType::Bool,
            FactMask::NDP,
        ),
        (
            "ndp.na_router",
            FieldId::NdpNaRouter,
            FieldType::Bool,
            FactMask::NDP,
        ),
        (
            "ndp.na_override",
            FieldId::NdpNaOverride,
            FieldType::Bool,
            FactMask::NDP,
        ),
        (
            "ndp.has_slaac",
            FieldId::NdpHasSlaac,
            FieldType::Bool,
            FactMask::NDP,
        ),
        (
            "ndp.has_rdnss",
            FieldId::NdpHasRdnss,
            FieldType::Bool,
            FactMask::NDP,
        ),
        (
            "ndp.mac_mismatch",
            FieldId::NdpMacMismatch,
            FieldType::Bool,
            FactMask::NDP,
        ),
        (
            "ndp.link_mac",
            FieldId::NdpLinkMac,
            FieldType::Str,
            FactMask::NDP,
        ),
        (
            "ndp.target_ip",
            FieldId::NdpTargetIp,
            FieldType::Ip,
            FactMask::NDP,
        ),
        (
            "tunnel.present",
            FieldId::TunnelPresent,
            FieldType::Bool,
            FactMask::TUNNEL,
        ),
        (
            "tunnel.depth",
            FieldId::TunnelDepth,
            FieldType::U64,
            FactMask::TUNNEL,
        ),
        (
            "tunnel.proto",
            FieldId::TunnelProto,
            FieldType::U64,
            FactMask::TUNNEL,
        ),
        (
            "tunnel.gre_key",
            FieldId::TunnelGreKey,
            FieldType::U64,
            FactMask::TUNNEL,
        ),
        (
            "tunnel.has_gre_key",
            FieldId::TunnelHasGreKey,
            FieldType::Bool,
            FactMask::TUNNEL,
        ),
        (
            "tunnel.outer_src_ip",
            FieldId::TunnelOuterSrcIp,
            FieldType::Ip,
            FactMask::TUNNEL,
        ),
        (
            "tunnel.outer_dst_ip",
            FieldId::TunnelOuterDstIp,
            FieldType::Ip,
            FactMask::TUNNEL,
        ),
    ];

    for (name, id, ty, bit) in cases {
        assert_eq!(FieldId::from_name(name), Some(id), "name={name}");
        assert_eq!(id.name(), name);
        assert_eq!(id.field_type(), ty);
        assert_eq!(id.required_fact_bit(), bit);
    }
    assert_eq!(FieldId::from_name("unknown.field"), None);
}

#[test]
fn optional_ip_facts_preserve_missing_values_and_address_families() {
    let values = [
        "0.0.0.0",
        "::",
        "192.0.2.1",
        "c000:201::",
        "::ffff:192.0.2.1",
    ];
    let rules: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(i, addr)| {
            rule(
                &format!("ip-{i}"),
                (i + 1) as u32,
                &format!("tunnel.outer_src_ip == '{addr}'"),
                RuleAction::Drop,
            )
        })
        .collect();
    let policy = PolicyCompiler::compile(&rules, RuleAction::Allow).unwrap();
    let packet = PacketMeta::from_ipv4(Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST, 53, 1234, 17, 0);
    let mut facts = MockFacts::default();
    for expected in core::iter::once(None).chain((0..values.len()).map(Some)) {
        facts.tunnel_outer_src_ip = expected.map(|i| values[i].parse().unwrap());
        facts.tunnel_present = expected.is_some();
        let hit = policy.eval_lazy(
            &packet,
            &mut facts,
            FactMask::L3_L4 | FactMask::TUNNEL,
            |_, _| FactMask::EMPTY,
        );
        assert_eq!(hit.matched_rule_index, expected);
        assert_eq!(policy.eval_linear_reference(&packet, &facts), expected);
    }
}

#[test]
fn cidr_parsing_and_matching_ipv4_and_ipv6() {
    let v4 = IpCidr::parse("10.20.30.99/24").expect("valid v4 cidr");
    assert_eq!(v4.ip(), IpAddr::from([10, 20, 30, 0]));
    assert!(v4.contains([10, 20, 30, 1].into()));
    assert!(!v4.contains([10, 20, 31, 1].into()));
    let v4_any = IpCidr::parse("0.0.0.0/0").unwrap();
    assert!(!v4_any.contains(Ipv6Addr::UNSPECIFIED.into()));
    assert!(v4_any.contains([1, 2, 3, 4].into()));
    assert!(!v4.contains(Ipv4Addr::new(10, 20, 30, 4).to_ipv6_mapped().into()));

    let host = IpCidr::parse("192.0.2.5/32").unwrap();
    assert!(host.contains([192, 0, 2, 5].into()));
    assert!(!host.contains([192, 0, 2, 6].into()));

    let v6 = IpCidr::parse("2001:db8:abcd::1234/48").expect("valid v6 /48");
    let v6_hit = "2001:db8:abcd:1::9".parse().unwrap();
    let v6_miss = "2001:db8:abce:1::9".parse().unwrap();
    assert!(v6.contains(v6_hit));
    assert!(!v6.contains(v6_miss));
    assert!(!v6.contains([32, 1, 13, 184].into()));

    let v6_any = IpCidr::parse("::/0").unwrap();
    assert!(v6_any.contains(v6_miss));
    assert!(!v6_any.contains([10, 0, 0, 1].into()));

    // Reject malformed prefixes and IPs.
    for bad in [
        "10.0.0.1",
        "10.0.0.1/33",
        "10.0.0.1/",
        "10.0.0.1/-1",
        "10.0.0.1/+8",
        "10.0.0.1/abc",
        "999.0.0.1/8",
        "2001:db8::1/129",
        "not-an-ip/24",
        "",
        "10.0.0.1/24/1",
    ] {
        assert!(IpCidr::parse(bad).is_err(), "expected error for {bad:?}");
    }
}

#[test]
fn parser_precedence_methods_escapes_and_in_lists() {
    let expr = concat!(
        "dst.port == 443 && ",
        "(!tls.has_ech || tls.sni.endsWith('.example.com')) && ",
        "(http.method in [\"GET\", \"POST\"] || dns.qtype in [1, 16, 28]) && ",
        "http.uri.startsWith('/api/v1') && ",
        "http.host.contains(\"a\\\"b\\nc\\\\d\\t'e\\rf\") && ",
        "src.ip in ['10.0.0.0/8', '192.168.1.1']"
    );
    let parsed = parse_expr(expr).expect("valid expression");
    assert_eq!(
        parsed.needed_facts,
        FactMask::L3_L4 | FactMask::TLS | FactMask::HTTP | FactMask::DNS
    );

    // Operator precedence: `&&` binds tighter than `||`.
    let snap = PolicyCompiler::compile(
        &[rule(
            "prec",
            1,
            "fet.yes || tls.has_sni && tls.has_ech",
            RuleAction::Drop,
        )],
        RuleAction::Allow,
    )
    .expect("compile");
    let meta = PacketMeta::from_ipv4([10, 0, 0, 1].into(), [1, 1, 1, 1].into(), 12345, 443, 6, 0);
    let mut facts = MockFacts {
        fet_yes: true,
        tls_has_sni: false,
        tls_has_ech: false,
        ..MockFacts::default()
    };
    let out = snap.eval_lazy(
        &meta,
        &mut facts,
        FactMask::L3_L4 | FactMask::FET | FactMask::TLS,
        |_, _| FactMask::EMPTY,
    );
    assert_eq!(out.matched_rule_index, Some(0));

    // With parentheses `(fet.yes || tls.has_sni) && tls.has_ech`, same facts MUST NOT match.
    let snap_paren = PolicyCompiler::compile(
        &[rule(
            "paren",
            1,
            "(fet.yes || tls.has_sni) && tls.has_ech",
            RuleAction::Drop,
        )],
        RuleAction::Allow,
    )
    .expect("compile");
    let out_paren = snap_paren.eval_lazy(
        &meta,
        &mut facts,
        FactMask::L3_L4 | FactMask::FET | FactMask::TLS,
        |_, _| FactMask::EMPTY,
    );
    assert_eq!(out_paren.matched_rule_index, None);
    assert_eq!(out_paren.action, RuleAction::Allow);
}

#[test]
fn parser_and_compiler_reject_invalid_inputs_deterministically() {
    let parse_bad = [
        ("unknown.foo == 1", ParseErrorKind::UnknownField),
        ("tls.sni == 443", ParseErrorKind::TypeMismatch),
        ("fet.yes.endsWith('x')", ParseErrorKind::TypeMismatch),
        ("dst.port in [80, '443']", ParseErrorKind::TypeMismatch),
        ("dns.valid_proto in [true]", ParseErrorKind::TypeMismatch),
        ("tls.sni < 'z'", ParseErrorKind::TypeMismatch),
        ("tls.sni.endsWith(42)", ParseErrorKind::TypeMismatch),
        ("tls.sni.regex('a.*')", ParseErrorKind::SyntaxError),
        ("src.ip == '10.0.0.0/24'", ParseErrorKind::InvalidLiteral),
        ("src.ip == '999.1.1.1'", ParseErrorKind::InvalidLiteral),
        ("src.ip in ['bad-cidr']", ParseErrorKind::InvalidCidr),
        ("tls.sni == 'unterminated", ParseErrorKind::SyntaxError),
        ("((fet.yes)", ParseErrorKind::SyntaxError),
        ("fet.yes )", ParseErrorKind::SyntaxError),
        ("fet.yes &&", ParseErrorKind::SyntaxError),
        (
            "dst.port == 999999999999999999999999999",
            ParseErrorKind::InvalidLiteral,
        ),
        ("dst.port == -5", ParseErrorKind::SyntaxError),
        ("", ParseErrorKind::SyntaxError),
        ("   ", ParseErrorKind::SyntaxError),
        ("dst.port == src.port", ParseErrorKind::TypeMismatch),
    ];

    for (expr, expected) in parse_bad {
        let err = parse_expr(expr).expect_err(&format!("expected failure for {expr:?}"));
        assert_eq!(err.kind, expected, "expr={expr:?}, err={err:?}");
    }

    // Nesting depth > MAX_EXPR_DEPTH (both parens and unary `!`).
    let deep_parens = format!(
        "{}fet.yes{}",
        "(".repeat(MAX_EXPR_DEPTH + 1),
        ")".repeat(MAX_EXPR_DEPTH + 1)
    );
    assert_eq!(
        parse_expr(&deep_parens).expect_err("deep parens").kind,
        ParseErrorKind::ExprTooDeep
    );
    let deep_not = format!("{}fet.yes", "!".repeat(MAX_EXPR_DEPTH + 1));
    assert_eq!(
        parse_expr(&deep_not).expect_err("deep not").kind,
        ParseErrorKind::ExprTooDeep
    );

    // Exact boundary MAX_EXPR_DEPTH must succeed.
    let ok_parens = format!(
        "{}fet.yes{}",
        "(".repeat(MAX_EXPR_DEPTH),
        ")".repeat(MAX_EXPR_DEPTH)
    );
    assert!(parse_expr(&ok_parens).is_ok());

    // Bad CIDR in RuleSpec.
    let mut bad_cidr = rule("r_cidr", 10, "", RuleAction::Drop);
    bad_cidr.src_cidrs.push("10.0.0.1/33".to_string());
    let err = PolicyCompiler::compile(&[bad_cidr], RuleAction::Allow).expect_err("bad cidr");
    assert_eq!(err.code, CompileErrorCode::InvalidCidr);
    assert_eq!(err.rule_id, "r_cidr");
    assert_eq!(err.rule_index, 0);

    // Reversed port range is unrepresentable by PortRange.
    assert!(PortRange::new(443, 80).is_none());

    // >2,048 rules rejected.
    let too_many: Vec<RuleSpec> = (0..=CandidateMask2048::MAX_RULES)
        .map(|i| rule(&format!("r{i}"), i as u32, "", RuleAction::Allow))
        .collect();
    let err = PolicyCompiler::compile(&too_many, RuleAction::Drop).expect_err("too many rules");
    assert_eq!(err.code, CompileErrorCode::TooManyRules);

    // Compile-time pruning: all_needed_facts excludes unreferenced protocols.
    let snap = PolicyCompiler::compile(
        &[rule(
            "tls_only",
            1,
            "tls.sni.endsWith('.ok')",
            RuleAction::Allow,
        )],
        RuleAction::Drop,
    )
    .expect("compile");
    assert_eq!(snap.all_needed_facts(), FactMask::TLS);
    assert!(
        !snap
            .all_needed_facts()
            .intersects(FactMask::DNS | FactMask::HTTP)
    );
}

#[test]
fn string_matching_handles_case_sensitivity_and_escapes() {
    let rules = [
        rule(
            "sni_case",
            1,
            "tls.sni.endsWith('.Example.COM')",
            RuleAction::Drop,
        ),
        rule(
            "http_method_exact",
            2,
            "http.method == 'POST' && http.uri.startsWith('/admin') && http.host.contains('Corp')",
            RuleAction::Drop,
        ),
        rule(
            "alpn_exact",
            3,
            "tls.alpn in ['h2', 'http/1.1']",
            RuleAction::Allow,
        ),
        rule(
            "escape_eq",
            4,
            "http.uri == \"/a\\tb\\nc\\\\'\\\"d\"",
            RuleAction::Drop,
        ),
    ];
    let snap = PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile");
    let client = Ipv4Addr::new(10, 0, 0, 2);
    let server = Ipv4Addr::new(93, 184, 216, 34);
    let meta = PacketMeta::from_ipv4(client, server, 40000, 443, 6, 0);

    let mut f1 = MockFacts {
        tls_sni: "api.example.com",
        ..MockFacts::default()
    };
    assert_eq!(
        snap.eval_lazy(
            &meta,
            &mut f1,
            FactMask::L3_L4 | FactMask::TLS | FactMask::HTTP,
            |_, _| FactMask::EMPTY
        )
        .matched_rule_index,
        Some(0)
    );

    // Lowercase "post" MUST NOT match exact "POST".
    let mut f2 = MockFacts {
        http_method: "post",
        http_uri: "/admin/panel",
        http_host: "corp.internal",
        tls_alpn: "H2",
        ..MockFacts::default()
    };
    assert_eq!(
        snap.eval_lazy(
            &meta,
            &mut f2,
            FactMask::L3_L4 | FactMask::TLS | FactMask::HTTP,
            |_, _| FactMask::EMPTY
        )
        .matched_rule_index,
        None
    );

    // Proper case "POST" with mixed-case host matches rule 1.
    f2.http_method = "POST";
    assert_eq!(
        snap.eval_lazy(
            &meta,
            &mut f2,
            FactMask::L3_L4 | FactMask::TLS | FactMask::HTTP,
            |_, _| FactMask::EMPTY
        )
        .matched_rule_index,
        Some(1)
    );

    // Exact ALPN "h2" matches rule 2.
    f2.http_method = "GET";
    f2.tls_alpn = "h2";
    assert_eq!(
        snap.eval_lazy(
            &meta,
            &mut f2,
            FactMask::L3_L4 | FactMask::TLS | FactMask::HTTP,
            |_, _| FactMask::EMPTY
        )
        .matched_rule_index,
        Some(2)
    );

    // Escaped characters match verbatim.
    let mut f3 = MockFacts {
        http_uri: "/a\tb\nc\\'\"d",
        ..MockFacts::default()
    };
    assert_eq!(
        snap.eval_lazy(
            &meta,
            &mut f3,
            FactMask::L3_L4 | FactMask::TLS | FactMask::HTTP,
            |_, _| FactMask::EMPTY
        )
        .matched_rule_index,
        Some(3)
    );
}

#[test]
fn lazy_dpi_skips_callback_on_l3_l4_hit_and_requests_exact_missing_bits() {
    let mut fast_drop = rule("fast_drop", 10, "", RuleAction::Drop);
    fast_drop.src_cidrs = vec!["198.51.100.0/24".to_string()];
    fast_drop.ip_protos = vec![6];
    fast_drop.dst_ports = vec![PortRange::single(443)];

    let mut tls_rule = rule(
        "tls_block",
        20,
        "tls.sni.endsWith('.blocked.example')",
        RuleAction::Drop,
    );
    tls_rule.mode = RuleMode::Shadow;
    tls_rule.ip_protos = vec![6];
    tls_rule.dst_ports = vec![PortRange::single(443)];

    let dns_rule = rule(
        "dns_rule",
        30,
        "dns.valid_proto && !fet.yes",
        RuleAction::Allow,
    );
    let http_rule = rule(
        "http_rule",
        40,
        "http.host == 'unused.local'",
        RuleAction::Allow,
    );

    let snap = PolicyCompiler::compile(
        &[http_rule, dns_rule, tls_rule, fast_drop],
        RuleAction::Allow,
    )
    .expect("compile");

    // 1. High-priority L3/L4 rule matches -> ensure_facts called 0 times (even with current_facts=0).
    let blocked_meta = PacketMeta::from_ipv4(
        [198, 51, 100, 9].into(),
        [1, 1, 1, 1].into(),
        51000,
        443,
        6,
        0,
    );
    let mut view = MockFacts::default();
    let mut calls = 0usize;
    let out = snap.eval_lazy(&blocked_meta, &mut view, FactMask::EMPTY, |_missing, _| {
        calls += 1;
        FactMask::EMPTY
    });
    assert_eq!(out.matched_rule_index, Some(0));
    assert_eq!(snap.rules()[out.matched_rule_index.unwrap()].priority, 10);
    assert_eq!(out.action, RuleAction::Drop);
    assert_eq!(calls, 0);
    assert_eq!(out.facts_requested, FactMask::EMPTY);

    // 2. Non-matching src IP falls through to tls_rule -> requests EXACTLY FactMask::TLS, not DNS/HTTP.
    let other_meta =
        PacketMeta::from_ipv4([10, 0, 0, 5].into(), [1, 1, 1, 1].into(), 51000, 443, 6, 0);
    let mut requested_history = Vec::new();
    let out2 = snap.eval_lazy(&other_meta, &mut view, FactMask::L3_L4, |missing, v| {
        requested_history.push(missing);
        if missing.intersects(FactMask::TLS) {
            v.tls_sni = "evil.blocked.example";
            return FactMask::TLS;
        }
        FactMask::EMPTY
    });
    assert_eq!(requested_history, vec![FactMask::TLS]);
    assert_eq!(out2.matched_rule_index, Some(1));
    assert_eq!(out2.mode, RuleMode::Shadow);
    assert_eq!(out2.action, RuleAction::Drop);
    assert_eq!(out2.facts_requested, FactMask::TLS);

    // 3. When TLS doesn't match and DNS returns 0 (absent), FactMask::TLS is NOT requested twice.
    let mut view3 = MockFacts::default();
    let mut hist3 = Vec::new();
    let out3 = snap.eval_lazy(&other_meta, &mut view3, FactMask::L3_L4, |missing, _| {
        hist3.push(missing);
        FactMask::EMPTY
    });
    assert_eq!(out3.matched_rule_index, None);
    assert_eq!(
        hist3,
        vec![FactMask::TLS, FactMask::DNS | FactMask::FET, FactMask::HTTP]
    );

    // 4. Priority tie-breaking preserves original input order.
    let ties = [
        rule("first_input", 50, "", RuleAction::Allow),
        rule("second_input", 50, "", RuleAction::Drop),
    ];
    let tie_snap = PolicyCompiler::compile(&ties, RuleAction::ShadowLog).expect("compile");
    let tie_out = tie_snap.eval_lazy(&other_meta, &mut view3, FactMask::L3_L4, |_, _| {
        FactMask::EMPTY
    });
    assert_eq!(tie_out.matched_rule_index, Some(0));
    assert_eq!(tie_out.action, RuleAction::Allow);
    assert_eq!(tie_snap.rules()[0].id, "first_input");
    assert_eq!(tie_snap.rules()[1].id, "second_input");
}

fn synthesize_overlapping_rules(rng: &mut XorShift64, protos: [u8; 4]) -> Vec<RuleSpec> {
    let v4_cidrs = [
        "10.0.0.0/8",
        "10.1.0.0/16",
        "10.1.2.0/24",
        "10.1.2.3/32",
        "192.168.0.0/16",
        "192.168.1.0/24",
        "172.16.0.0/12",
        "0.0.0.0/0",
    ];
    let v6_cidrs = [
        "2001:db8::/32",
        "2001:db8:1::/48",
        "2001:db8:1:2::/64",
        "2001:db8:1:2::3/128",
        "fd00::/8",
        "::/0",
    ];
    let port_choices: [PortRange; 7] = [
        PortRange::single(53),
        PortRange::single(80),
        PortRange::single(443),
        PortRange::new(8000, 8100).expect("valid range"),
        PortRange::new(1024, 65535).expect("valid range"),
        PortRange::new(0, 1023).expect("valid range"),
        PortRange::ANY,
    ];
    let exprs = [
        "",
        "tls.sni.endsWith('.evil.test')",
        "tls.sni.endsWith('.example.com') && !tls.has_ech",
        "dns.valid_proto && !fet.yes",
        "!dns.valid_proto || fet.yes",
        "(dst.port == 53 && (!dns.valid_proto || fet.yes)) || tls.has_ech",
        "dst.port >= 8000 && dst.port <= 8050 && !fet.yes",
        "tls.sni.contains('good') && dns.qtype in [1, 28]",
        "http.method in ['GET', 'POST'] && http.uri.startsWith('/api')",
        "evasion.tcp_overlap || dpi.truncated || dns.mismatch",
    ];

    let mut rules = Vec::with_capacity(500);
    for i in 0..500 {
        let priority = (rng.next_u64() % 120) as u32;
        let use_v6 = rng.range(4) == 0;
        let src_cidrs = (0..rng.range(4))
            .map(|_| {
                if use_v6 || rng.range(3) == 0 {
                    v6_cidrs[rng.range(v6_cidrs.len())].to_string()
                } else {
                    v4_cidrs[rng.range(v4_cidrs.len())].to_string()
                }
            })
            .collect();
        let dst_cidrs = (0..rng.range(4))
            .map(|_| {
                if use_v6 || rng.range(3) == 0 {
                    v6_cidrs[rng.range(v6_cidrs.len())].to_string()
                } else {
                    v4_cidrs[rng.range(v4_cidrs.len())].to_string()
                }
            })
            .collect();
        let ip_protos = (0..rng.range(3))
            .map(|_| protos[rng.range(protos.len())])
            .collect();
        let dst_ports = (0..rng.range(4))
            .map(|_| port_choices[rng.range(port_choices.len())])
            .collect();
        let action = match rng.range(3) {
            0 => RuleAction::Allow,
            1 => RuleAction::Drop,
            _ => RuleAction::ShadowLog,
        };
        rules.push(RuleSpec {
            priority,
            id: format!("r{i}"),
            src_cidrs,
            dst_cidrs,
            ip_protos,
            dst_ports,
            cel_expr: exprs[rng.range(exprs.len())].to_string(),
            action,
            mode: if rng.range(5) == 0 {
                RuleMode::Shadow
            } else {
                RuleMode::Enforce
            },
            max_packets: 16,
            max_bytes: 16_384,
        });
    }
    rules
}

#[test]
fn differential_500_overlapping_rules_2000_random_packets_matches_linear_100_percent() {
    let mut rng = XorShift64(0x5eed_cafe_babe_1234);
    let protos: [u8; 4] = [1, 6, 17, 58];
    let rules = synthesize_overlapping_rules(&mut rng, protos);
    let snap = PolicyCompiler::compile(&rules, RuleAction::Drop).expect("compile 500 rules");

    let snis = [
        "api.example.com",
        "sub.evil.test",
        "cdn.good.org",
        "BAD.EVIL.TEST",
        "",
    ];

    let v4_samples: [Ipv4Addr; 6] = [
        Ipv4Addr::new(10, 1, 2, 3),
        Ipv4Addr::new(10, 1, 2, 99),
        Ipv4Addr::new(10, 9, 0, 1),
        Ipv4Addr::new(192, 168, 1, 42),
        Ipv4Addr::new(172, 20, 5, 6),
        Ipv4Addr::new(8, 8, 8, 8),
    ];
    let v6_samples: [Ipv6Addr; 4] = [
        Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 3),
        Ipv6Addr::new(0x2001, 0xdb8, 1, 9, 0, 0, 0, 1),
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    ];
    let port_samples: [u16; 8] = [53, 80, 443, 1023, 1024, 8025, 8099, 50000];
    let qtypes: [u64; 4] = [1, 16, 28, 10];
    let methods = ["GET", "POST", "PUT"];
    let uris = ["/api/v1", "/static/js", "/admin"];

    for pkt_idx in 0..2000 {
        let meta = if rng.range(3) == 0 {
            PacketMeta::from_ipv6(
                v6_samples[rng.range(v6_samples.len())],
                v6_samples[rng.range(v6_samples.len())],
                rng.next_u64() as u16,
                port_samples[rng.range(port_samples.len())],
                protos[rng.range(protos.len())],
                rng.next_u64() as u16,
            )
        } else {
            PacketMeta::from_ipv4(
                v4_samples[rng.range(v4_samples.len())],
                v4_samples[rng.range(v4_samples.len())],
                rng.next_u64() as u16,
                port_samples[rng.range(port_samples.len())],
                protos[rng.range(protos.len())],
                rng.next_u64() as u16,
            )
        };
        let mut view = MockFacts {
            dns_valid_proto: rng.range(2) == 0,
            dns_qtype: qtypes[rng.range(qtypes.len())],
            http_method: methods[rng.range(methods.len())],
            http_uri: uris[rng.range(uris.len())],
            tls_sni: snis[rng.range(snis.len())],
            tls_has_ech: rng.range(4) == 0,
            fet_yes: rng.range(3) == 0,
            tcp_overlap: rng.range(10) == 0,
            dpi_truncated: rng.range(10) == 0,
            dns_mismatch: rng.range(10) == 0,
            ..MockFacts::default()
        };

        let expected = snap.eval_linear_reference(&meta, &view);
        let actual = snap.eval_lazy(&meta, &mut view, FactMask::L3_L4, |missing, _| missing);
        assert_eq!(
            actual.matched_rule_index, expected,
            "mismatch on pkt {pkt_idx}: meta={meta:?}, view={view:?}"
        );
    }
}

#[test]
fn scale_sanity_50_vs_2000_rules_keeps_candidates_checked_single_digit() {
    fn build_ruleset(count: usize) -> Vec<RuleSpec> {
        let mut rules = Vec::with_capacity(count);
        for i in 0..count {
            let octet2 = ((i / 250) % 250) as u8;
            let octet3 = (i % 250) as u8;
            let dst_port = 1000 + (i % 4000) as u16;
            let proto = if i % 2 == 0 { 6 } else { 17 };
            rules.push(RuleSpec {
                priority: i as u32,
                id: format!("scale-{i}"),
                src_cidrs: vec![format!("10.{octet2}.{octet3}.0/24")],
                dst_cidrs: vec![format!("172.16.{octet3}.0/24")],
                ip_protos: vec![proto],
                dst_ports: vec![PortRange::single(dst_port)],
                cel_expr: if i % 4 == 0 {
                    "tls.sni.endsWith('.example.com')".to_string()
                } else {
                    String::new()
                },
                action: if i % 3 == 0 {
                    RuleAction::Drop
                } else {
                    RuleAction::Allow
                },
                mode: RuleMode::Enforce,
                max_packets: 16,
                max_bytes: 16_384,
            });
        }
        rules
    }

    let snap_50 = PolicyCompiler::compile(&build_ruleset(50), RuleAction::Allow).expect("50 rules");
    let snap_2000 =
        PolicyCompiler::compile(&build_ruleset(2000), RuleAction::Allow).expect("2000 rules");

    let mut total_50 = 0usize;
    let mut total_2000 = 0usize;
    let probes = 200usize;
    for p in 0..probes {
        let idx = p * 7;
        let octet2 = ((idx / 250) % 250) as u8;
        let octet3 = (idx % 250) as u8;
        let dst_port = 1000 + (idx % 4000) as u16;
        let proto = if idx % 2 == 0 { 6 } else { 17 };
        let meta = PacketMeta::from_ipv4(
            [10, octet2, octet3, 7].into(),
            [172, 16, octet3, 9].into(),
            40_000,
            dst_port,
            proto,
            0,
        );
        let mut view = MockFacts {
            tls_sni: "svc.example.com",
            ..MockFacts::default()
        };
        let o50 = snap_50.eval_lazy(&meta, &mut view, FactMask::L3_L4 | FactMask::TLS, |_, _| {
            FactMask::EMPTY
        });
        let o2000 =
            snap_2000.eval_lazy(&meta, &mut view, FactMask::L3_L4 | FactMask::TLS, |_, _| {
                FactMask::EMPTY
            });
        assert_eq!(
            o50.matched_rule_index,
            snap_50.eval_linear_reference(&meta, &view)
        );
        assert_eq!(
            o2000.matched_rule_index,
            snap_2000.eval_linear_reference(&meta, &view)
        );
        total_50 += o50.candidates_checked;
        total_2000 += o2000.candidates_checked;
    }

    assert!(total_50 <= probes * 2, "50-rule total_checked={total_50}");
    assert!(
        total_2000 <= probes * 2,
        "2000-rule total_checked={total_2000}"
    );
}

#[test]
fn edge_cases_flipped_literals_ip_equality_empty_in_rollback_and_long_chains() {
    // parse_into_arena rolls back partial writes on error.
    let mut arena = ExprArena::default();
    let _ = parse_into_arena("tls.sni == 'kept.example'", &mut arena).expect("seed");
    let before = arena.clone();
    assert!(
        parse_into_arena(
            "tls.sni == 'leaked.example' && dst.port == 'bad'",
            &mut arena
        )
        .is_err()
    );
    assert_eq!(arena, before);

    // Flipped literals, IP equality/inequality, empty `in []`, and 50-term flat `||` chain.
    let long_or = (0..50)
        .map(|i| format!("dst.port == {}", 1000 + i))
        .collect::<Vec<_>>()
        .join(" || ");
    let rules = [
        rule("empty_in", 1, "dst.port in []", RuleAction::Drop),
        rule(
            "flipped_and_ip",
            2,
            "443 == dst.port && 8000 <= src.port && src.ip == '10.0.0.1' && dst.ip != '2001:db8::1'",
            RuleAction::Drop,
        ),
        rule("long_or", 3, &long_or, RuleAction::ShadowLog),
        {
            let mut r = rule("v4_any_only", 4, "", RuleAction::Allow);
            r.src_cidrs = vec!["0.0.0.0/0".to_string()];
            r.dst_ports = vec![
                PortRange::new(10, 50_000).expect("valid range"),
                PortRange::new(100, 200).expect("valid range"),
                PortRange::new(500, 600).expect("valid range"),
            ];
            r
        },
        rule("wildcard_any_ver", 5, "", RuleAction::Drop),
    ];
    let snap = PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile");

    let mut view = MockFacts::default();
    let hit_ip = PacketMeta::from_ipv4([10, 0, 0, 1].into(), [1, 1, 1, 1].into(), 8000, 443, 6, 0);
    let o_ip = snap.eval_lazy(&hit_ip, &mut view, FactMask::L3_L4, |_, _| FactMask::EMPTY);
    assert_eq!(o_ip.matched_rule_index, Some(1));
    assert_eq!(snap.eval_linear_reference(&hit_ip, &view), Some(1));

    let hit_long_or =
        PacketMeta::from_ipv4([10, 0, 0, 9].into(), [1, 1, 1, 1].into(), 8000, 1049, 6, 0);
    let o_or = snap.eval_lazy(&hit_long_or, &mut view, FactMask::L3_L4, |_, _| {
        FactMask::EMPTY
    });
    assert_eq!(o_or.matched_rule_index, Some(2));
    assert_eq!(snap.eval_linear_reference(&hit_long_or, &view), Some(2));

    // Overlapping port ranges: port 250 misses (100, 200) but still matches (10, 50000).
    let hit_overlap =
        PacketMeta::from_ipv4([10, 0, 0, 9].into(), [1, 1, 1, 1].into(), 8000, 250, 6, 0);
    let o_overlap = snap.eval_lazy(&hit_overlap, &mut view, FactMask::L3_L4, |_, _| {
        FactMask::EMPTY
    });
    assert_eq!(o_overlap.matched_rule_index, Some(3));
    assert_eq!(snap.eval_linear_reference(&hit_overlap, &view), Some(3));

    // IPv6 must skip the IPv4 /0 even with all-zero octets.
    let v6 = PacketMeta::from_ipv6(Ipv6Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED, 0, 250, 0, 0);
    let missed = snap.eval_lazy(&v6, &mut view, FactMask::L3_L4, |_, _| FactMask::EMPTY);
    assert_eq!(missed.matched_rule_index, Some(4));
    assert_eq!(snap.eval_linear_reference(&v6, &view), Some(4));

    // Exact MAX_RULES (2,048) compiles cleanly and matches bit 2047.
    let max_rules: Vec<RuleSpec> = (0..CandidateMask2048::MAX_RULES)
        .map(|i| {
            let mut r = rule(&format!("m{i}"), i as u32, "", RuleAction::Allow);
            r.dst_ports = vec![PortRange::single(10_000 + i as u16)];
            r
        })
        .collect();
    let max_snap = PolicyCompiler::compile(&max_rules, RuleAction::Drop).expect("2048 rules");
    let last_meta =
        PacketMeta::from_ipv4([10, 0, 0, 1].into(), [1, 1, 1, 1].into(), 1, 12_047, 6, 0);
    let o_last = max_snap.eval_lazy(&last_meta, &mut view, FactMask::L3_L4, |_, _| {
        FactMask::EMPTY
    });
    assert_eq!(o_last.matched_rule_index, Some(2047));
    assert_eq!(o_last.candidates_checked, 1);
}

#[test]
fn dnssec_bool_fields_parse_typecheck_and_eval() {
    let policy = PolicyCompiler::compile(
        &[
            rule("drop-cd", 10, "dns.cd", RuleAction::Drop),
            rule(
                "allow-validated",
                20,
                "dns.ad && dns.do && dns.has_rrsig && !dns.cd",
                RuleAction::Allow,
            ),
            rule("drop-unvalidated", 30, "!dns.ad", RuleAction::Drop),
        ],
        RuleAction::ShadowLog,
    )
    .expect("dnssec bool policy compiles");

    let meta = PacketMeta::from_ipv4([10, 0, 0, 1].into(), [8, 8, 8, 8].into(), 50_000, 53, 17, 0);

    let mut cd_view = MockFacts {
        dns_cd: true,
        dns_ad: true,
        dns_do: true,
        dns_has_rrsig: true,
        ..MockFacts::default()
    };
    let o_cd = policy.eval_lazy(&meta, &mut cd_view, FactMask::L3_L4, |m, _| m);
    assert_eq!(o_cd.matched_rule_index, Some(0));
    assert_eq!(o_cd.action, RuleAction::Drop);
    assert_eq!(o_cd.facts_requested, FactMask::DNS);

    let mut val_view = MockFacts {
        dns_ad: true,
        dns_do: true,
        dns_has_rrsig: true,
        ..MockFacts::default()
    };
    let o_val = policy.eval_lazy(&meta, &mut val_view, FactMask::L3_L4, |m, _| m);
    assert_eq!(o_val.matched_rule_index, Some(1));
    assert_eq!(o_val.action, RuleAction::Allow);

    let mut unval_view = MockFacts {
        dns_do: true,
        ..MockFacts::default()
    };
    let o_unval = policy.eval_lazy(&meta, &mut unval_view, FactMask::L3_L4, |m, _| m);
    assert_eq!(o_unval.matched_rule_index, Some(2));
    assert_eq!(o_unval.action, RuleAction::Drop);

    for bad in [
        "dns.ad == 1",
        "dns.cd == 'true'",
        "dns.do > 0",
        "dns.has_rrsig in ['true']",
    ] {
        let err = parse_expr(bad).expect_err(&format!("expected type error for {bad}"));
        assert_eq!(err.kind, ParseErrorKind::TypeMismatch, "expr={bad}: {err}");
    }
}

#[test]
fn plugin_fields_parse_typecheck_and_eval_case_insensitively() {
    let policy = PolicyCompiler::compile(
        &[
            rule(
                "drop-zt",
                10,
                "plugin.matched && plugin.proto == 'ZeroTier' && plugin.tag == 1 && plugin.aux == 69122 && plugin.detail == 'hello'",
                RuleAction::Drop,
            ),
            rule(
                "drop-list",
                20,
                "plugin.proto in ['zerotier', 'socks5', 'h2c']",
                RuleAction::Drop,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("plugin policy compiles");

    let meta = PacketMeta::from_ipv4(
        [10, 0, 0, 1].into(),
        [10, 0, 0, 2].into(),
        50_000,
        41_234,
        17,
        0,
    );
    let mut zt = MockFacts {
        plugin_matched: true,
        plugin_proto: "zerotier",
        plugin_detail: "hello",
        plugin_tag: 1,
        plugin_aux: 0x0001_0e02,
        ..MockFacts::default()
    };
    let out_zt = policy.eval_lazy(&meta, &mut zt, FactMask::L3_L4, |m, _| m);
    assert_eq!(out_zt.matched_rule_index, Some(0));
    assert_eq!(out_zt.action, RuleAction::Drop);
    assert_eq!(out_zt.facts_requested, FactMask::PLUGIN);

    let mut socks = MockFacts {
        plugin_matched: true,
        plugin_proto: "socks5",
        ..MockFacts::default()
    };
    let out_socks = policy.eval_lazy(&meta, &mut socks, FactMask::L3_L4, |m, _| m);
    assert_eq!(out_socks.matched_rule_index, Some(1));
    assert_eq!(out_socks.action, RuleAction::Drop);

    for bad in [
        "plugin.matched == 1",
        "plugin.tag == '1'",
        "plugin.aux == 'x'",
        "plugin.proto > 5",
    ] {
        let err = parse_expr(bad).expect_err(&format!("expected type error for {bad}"));
        assert_eq!(err.kind, ParseErrorKind::TypeMismatch, "expr={bad}: {err}");
    }
}

#[test]
#[expect(clippy::too_many_lines)]
fn ja4t_ndp_and_tunnel_symbols_dynamic_ips_and_evict_safety() {
    let policy = PolicyCompiler::compile(
        &[
            rule(
                "drop-ra",
                10,
                "ndp.type == 'RA' && ndp.link_mac != '52:54:00:00:00:01'",
                RuleAction::Drop,
            ),
            rule(
                "drop-ndp-list",
                20,
                "ndp.type in ['RA', 'REDIRECT'] && ndp.target_ip in ['fe80::/64']",
                RuleAction::Drop,
            ),
            rule(
                "drop-gre",
                30,
                "tunnel.proto == 'GRE' && tunnel.outer_src_ip == '10.0.0.1'",
                RuleAction::Drop,
            ),
            rule(
                "drop-tunnel-list",
                40,
                "tunnel.proto in ['GRE', 'IPIP', 'IP6IP']",
                RuleAction::Drop,
            ),
            rule(
                "drop-ja4t",
                50,
                "tcp.ja4t == '64240_2-4-8-1-3_1460_7' && tcp.window == 64240 && tcp.mss == 1460 && tcp.wscale == 7",
                RuleAction::Drop,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("wave14 policy compiles");

    let meta = PacketMeta::from_ipv4(
        [192, 168, 1, 1].into(),
        [10, 0, 0, 1].into(),
        50_000,
        443,
        6,
        0,
    );

    // NDP symbolic + case-insensitive MAC
    let mut rogue_ra = MockFacts {
        ndp_type: 134,
        ndp_link_mac: "AA:BB:CC:DD:EE:FF",
        ..MockFacts::default()
    };
    let o_ra = policy.eval_lazy(&meta, &mut rogue_ra, FactMask::L3_L4, |m, _| m);
    assert_eq!(o_ra.matched_rule_index, Some(0));

    let mut auth_ra = MockFacts {
        ndp_type: 134,
        ndp_link_mac: "52:54:00:00:00:01",
        ndp_target_ip: Some("fe80::1".parse().unwrap()),
        ..MockFacts::default()
    };
    let o_ra_list = policy.eval_lazy(&meta, &mut auth_ra, FactMask::L3_L4, |m, _| m);
    assert_eq!(o_ra_list.matched_rule_index, Some(1));

    // Absent IP (ip_version == 0) must never match == or in [...]
    let mut absent_ip = MockFacts {
        ndp_type: 137,
        ..MockFacts::default()
    };
    assert_eq!(
        policy
            .eval_lazy(&meta, &mut absent_ip, FactMask::L3_L4, |m, _| m)
            .matched_rule_index,
        None
    );

    // Tunnel symbolic + outer_src_ip match
    let mut gre = MockFacts {
        tunnel_proto: 47,
        tunnel_outer_src_ip: Some([10, 0, 0, 1].into()),
        ..MockFacts::default()
    };
    assert_eq!(
        policy
            .eval_lazy(&meta, &mut gre, FactMask::L3_L4, |m, _| m)
            .matched_rule_index,
        Some(2)
    );

    let mut ip6ip = MockFacts {
        tunnel_proto: 41,
        ..MockFacts::default()
    };
    assert_eq!(
        policy
            .eval_lazy(&meta, &mut ip6ip, FactMask::L3_L4, |m, _| m)
            .matched_rule_index,
        Some(3)
    );

    // JA4T match
    let mut syn = MockFacts {
        tcp_ja4t: "64240_2-4-8-1-3_1460_7",
        tcp_window: 64240,
        tcp_mss: 1460,
        tcp_wscale: 7,
        ..MockFacts::default()
    };
    assert_eq!(
        policy
            .eval_lazy(&meta, &mut syn, FactMask::L3_L4, |m, _| m)
            .matched_rule_index,
        Some(4)
    );

    // Unknown symbol rejected
    for bad in ["ndp.type == 'BOGUS'", "tunnel.proto == 'BOGUS'"] {
        let err = parse_expr(bad).expect_err(&format!("expected invalid literal for {bad}"));
        assert_eq!(
            err.kind,
            ParseErrorKind::InvalidLiteral,
            "expr={bad}: {err}"
        );
    }

    // Evict safety: tunnel.outer_src_ip == '10.0.0.1' MUST NOT match fp.dst_ip == 10.0.0.1
    let evict_policy = PolicyCompiler::compile(
        &[rule(
            "drop-outer",
            10,
            "tunnel.outer_src_ip == '10.0.0.1'",
            RuleAction::Drop,
        )],
        RuleAction::Allow,
    )
    .expect("evict policy compiles");
    let fp = EstablishedFingerprint {
        meta: PacketMeta::from_ipv4(
            [192, 168, 1, 1].into(),
            [10, 0, 0, 1].into(),
            50_000,
            443,
            6,
            0,
        ),
        sni_hash: DomainHash::ZERO,
        etld1_hash: Etld1Hash::ZERO,
        ja4_hash: Ja4Hash::ZERO,
        app_proto_id: AppProtoId::Unknown,
    };
    assert_eq!(evict_policy.should_evict_established(&fp), None);
}

#[test]
fn http_smuggling_fields_compile_evaluate_and_never_evict_established_flows() {
    #[derive(Default)]
    struct HttpBoolFacts(Option<FieldId>);
    impl FactView for HttpBoolFacts {
        fn get_bool(&self, field: FieldId) -> bool {
            self.0 == Some(field)
        }
        fn get_u64(&self, _field: FieldId) -> u64 {
            0
        }
        fn get_str(&self, _field: FieldId) -> &'static str {
            ""
        }
    }

    let policy = PolicyCompiler::compile(
        &[rule(
            "drop-smuggling",
            10,
            "http.host_conflict || http.cl_te_conflict || http.invalid_ctl || http.path_traversal",
            RuleAction::Drop,
        )],
        RuleAction::Allow,
    )
    .expect("http smuggling policy compiles");
    assert!(policy.all_needed_facts().intersects(FactMask::HTTP));

    let meta = PacketMeta::from_ipv4(
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        50_000,
        80,
        6,
        0,
    );

    let mut clean = HttpBoolFacts::default();
    assert_eq!(
        policy
            .eval_lazy(&meta, &mut clean, FactMask::L3_L4, |m, _| m)
            .matched_rule_index,
        None
    );

    for field in [
        FieldId::HttpHostConflict,
        FieldId::HttpClTeConflict,
        FieldId::HttpInvalidCtl,
        FieldId::HttpPathTraversal,
    ] {
        let mut f = HttpBoolFacts(Some(field));
        assert_eq!(
            policy
                .eval_lazy(&meta, &mut f, FactMask::L3_L4, |m, _| m)
                .matched_rule_index,
            Some(0)
        );
    }

    let fp = EstablishedFingerprint {
        meta,
        sni_hash: DomainHash::ZERO,
        etld1_hash: Etld1Hash::ZERO,
        ja4_hash: Ja4Hash::ZERO,
        app_proto_id: AppProtoId::Unknown,
    };
    assert_eq!(policy.should_evict_established(&fp), None);
}

#[test]
fn quic_short_header_and_migrated_fields_compile_eval_and_never_evict() {
    #[derive(Default)]
    struct QuicBoolFacts {
        is_short_header: bool,
        migrated: bool,
    }
    impl FactView for QuicBoolFacts {
        fn get_bool(&self, field: FieldId) -> bool {
            match field {
                FieldId::QuicIsShortHeader => self.is_short_header,
                FieldId::QuicMigrated => self.migrated,
                _ => false,
            }
        }
        fn get_u64(&self, _field: FieldId) -> u64 {
            0
        }
        fn get_str(&self, _field: FieldId) -> &'static str {
            ""
        }
    }

    assert_eq!(
        FieldId::from_name("quic.is_short_header"),
        Some(FieldId::QuicIsShortHeader)
    );
    assert_eq!(
        FieldId::from_name("quic.migrated"),
        Some(FieldId::QuicMigrated)
    );
    assert_eq!(FieldId::QuicIsShortHeader.name(), "quic.is_short_header");
    assert_eq!(FieldId::QuicMigrated.name(), "quic.migrated");
    assert_eq!(FieldId::QuicIsShortHeader.field_type(), FieldType::Bool);
    assert_eq!(FieldId::QuicMigrated.field_type(), FieldType::Bool);
    assert_eq!(
        FieldId::QuicIsShortHeader.required_fact_bit(),
        FactMask::QUIC
    );
    assert_eq!(FieldId::QuicMigrated.required_fact_bit(), FactMask::QUIC);

    let policy = PolicyCompiler::compile(
        &[rule(
            "drop-orphan-short",
            10,
            "quic.is_short_header && !quic.migrated",
            RuleAction::Drop,
        )],
        RuleAction::Allow,
    )
    .expect("quic short-header policy compiles");
    assert_eq!(policy.all_needed_facts(), FactMask::QUIC);

    let meta = PacketMeta::from_ipv4(
        [10, 0, 0, 1].into(),
        [10, 0, 0, 2].into(),
        50_000,
        443,
        17,
        0,
    );

    let mut orphan = QuicBoolFacts {
        is_short_header: true,
        migrated: false,
    };
    assert_eq!(
        policy
            .eval_lazy(&meta, &mut orphan, FactMask::L3_L4, |m, _| m)
            .matched_rule_index,
        Some(0)
    );

    let mut migrated = QuicBoolFacts {
        is_short_header: true,
        migrated: true,
    };
    assert_eq!(
        policy
            .eval_lazy(&meta, &mut migrated, FactMask::L3_L4, |m, _| m)
            .matched_rule_index,
        None
    );

    let mut non_short = QuicBoolFacts::default();
    assert_eq!(
        policy
            .eval_lazy(&meta, &mut non_short, FactMask::L3_L4, |m, _| m)
            .matched_rule_index,
        None
    );

    for bad in ["quic.is_short_header == 1", "quic.migrated == 'true'"] {
        let err = parse_expr(bad).expect_err(&format!("expected type error for {bad}"));
        assert_eq!(err.kind, ParseErrorKind::TypeMismatch, "expr={bad}: {err}");
    }

    let fp = EstablishedFingerprint {
        meta,
        sni_hash: DomainHash::ZERO,
        etld1_hash: Etld1Hash::ZERO,
        ja4_hash: Ja4Hash::ZERO,
        app_proto_id: AppProtoId::Unknown,
    };
    assert_eq!(policy.should_evict_established(&fp), None);
}

#[test]
fn eval_lazy_default_action_shadow_log_uses_shadow_mode() {
    let meta = PacketMeta::from_ipv4(
        [10, 0, 0, 1].into(),
        [10, 0, 0, 2].into(),
        50_000,
        1234,
        6,
        0,
    );
    let mut view = MockFacts::default();

    let shadow_policy = PolicyCompiler::compile(&[], RuleAction::ShadowLog).expect("compile");
    let shadow_out =
        shadow_policy.eval_lazy(&meta, &mut view, FactMask::L3_L4, |_, _| FactMask::EMPTY);
    assert_eq!(shadow_out.action, RuleAction::ShadowLog);
    assert_eq!(shadow_out.mode, RuleMode::Shadow);
    assert_eq!(shadow_out.matched_rule_index, None);

    for (default_action, expected_mode) in [
        (RuleAction::Allow, RuleMode::Enforce),
        (RuleAction::Drop, RuleMode::Enforce),
    ] {
        let pol = PolicyCompiler::compile(&[], default_action).expect("compile");
        let out = pol.eval_lazy(&meta, &mut view, FactMask::L3_L4, |_, _| FactMask::EMPTY);
        assert_eq!(out.action, default_action);
        assert_eq!(out.mode, expected_mode);
        assert_eq!(out.matched_rule_index, None);
    }
}
