//! Zero-allocation fact view bridging `thunderwall-dpi` into `thunderwall-policy`.

use thunderwall_dpi::AppPluginFacts;
use thunderwall_dpi::hash::extract_etld1;
use thunderwall_dpi::parsers::dns::DnsFacts;
use thunderwall_dpi::parsers::http::HttpFacts;
use thunderwall_dpi::parsers::ja4t::Ja4tFacts;
use thunderwall_dpi::parsers::ndp::NdpFacts;
use thunderwall_dpi::parsers::tunnels::{OpenVpnFacts, SshFacts, WireGuardKind};
use thunderwall_io::parse::TunnelMeta;
use thunderwall_policy::{FactView, FieldId, LiveDataSetStore};

/// Zero-allocation, 100% safe fact view bridging `thunderwall-dpi` into `thunderwall-policy`.
#[expect(clippy::struct_excessive_bools)]
pub(super) struct LiveFactView<'a, 'd> {
    pub(super) datasets: Option<&'d LiveDataSetStore>,
    pub(super) dns: Option<DnsFacts<'a>>,
    pub(super) http: Option<HttpFacts<'a>>,
    pub(super) tls_has_sni: bool,
    pub(super) tls_has_ech: bool,
    pub(super) tls_sni_buf: [u8; 255],
    pub(super) tls_sni_len: usize,
    pub(super) tls_alpn_buf: [u8; 255],
    pub(super) tls_alpn_len: usize,
    pub(super) tls_ja4_buf: [u8; 36],
    pub(super) has_ja4: bool,
    pub(super) fet_yes: bool,
    pub(super) tcp_overlap: bool,
    pub(super) dpi_truncated: bool,
    pub(super) dns_cache_hit: bool,
    pub(super) dns_mismatch: bool,
    pub(super) quic_is_quic: bool,
    pub(super) quic_version: u32,
    pub(super) quic_is_0rtt: bool,
    pub(super) quic_is_short_header: bool,
    pub(super) quic_migrated: bool,
    pub(super) ssh: Option<SshFacts<'a>>,
    pub(super) wg_kind: Option<WireGuardKind>,
    pub(super) ovpn: Option<OpenVpnFacts>,
    pub(super) plugin: Option<AppPluginFacts>,
    pub(super) ja4t: Option<Ja4tFacts>,
    pub(super) ndp: NdpFacts,
    pub(super) tunnel: TunnelMeta,
}

impl Default for LiveFactView<'_, '_> {
    fn default() -> Self {
        Self {
            datasets: None,
            dns: None,
            http: None,
            tls_has_sni: false,
            tls_has_ech: false,
            tls_sni_buf: [0u8; 255],
            tls_sni_len: 0,
            tls_alpn_buf: [0u8; 255],
            tls_alpn_len: 0,
            tls_ja4_buf: [0u8; 36],
            has_ja4: false,
            fet_yes: false,
            tcp_overlap: false,
            dpi_truncated: false,
            dns_cache_hit: false,
            dns_mismatch: false,
            quic_is_quic: false,
            quic_version: 0,
            quic_is_0rtt: false,
            quic_is_short_header: false,
            quic_migrated: false,
            ssh: None,
            wg_kind: None,
            ovpn: None,
            plugin: None,
            ja4t: None,
            ndp: NdpFacts::default(),
            tunnel: TunnelMeta::default(),
        }
    }
}

impl LiveFactView<'_, '_> {
    pub(super) fn tls_sni(&self) -> Option<&str> {
        if self.tls_sni_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.tls_sni_buf[..self.tls_sni_len]).ok()
        }
    }

    pub(super) fn tls_alpn(&self) -> Option<&str> {
        if self.tls_alpn_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.tls_alpn_buf[..self.tls_alpn_len]).ok()
        }
    }
}

impl FactView for LiveFactView<'_, '_> {
    fn get_bool(&self, field: FieldId) -> bool {
        match field {
            FieldId::DnsValidProto => self.dns.is_some_and(|d| d.valid_proto),
            FieldId::DnsAd => self.dns.is_some_and(|d| d.ad),
            FieldId::DnsCd => self.dns.is_some_and(|d| d.cd),
            FieldId::DnsDo => self.dns.is_some_and(|d| d.edns_do),
            FieldId::DnsHasRrsig => self.dns.is_some_and(|d| d.has_rrsig),
            FieldId::HttpHostConflict => self.http.is_some_and(|h| h.host_conflict),
            FieldId::HttpClTeConflict => self.http.is_some_and(|h| h.cl_te_conflict),
            FieldId::HttpInvalidCtl => self.http.is_some_and(|h| h.invalid_ctl),
            FieldId::HttpPathTraversal => self.http.is_some_and(|h| h.path_traversal),
            FieldId::TlsHasSni => self.tls_has_sni,
            FieldId::TlsHasEch => self.tls_has_ech,
            FieldId::FetYes => self.fet_yes,
            FieldId::TcpOverlap => self.tcp_overlap,
            FieldId::DpiTruncated => self.dpi_truncated,
            FieldId::DnsCacheHit => self.dns_cache_hit,
            FieldId::DnsMismatch => self.dns_mismatch,
            FieldId::QuicIsQuic => self.quic_is_quic,
            FieldId::QuicIs0Rtt => self.quic_is_0rtt,
            FieldId::QuicIsShortHeader => self.quic_is_short_header,
            FieldId::QuicMigrated => self.quic_migrated,
            FieldId::SshPresent => self.ssh.is_some(),
            FieldId::WgPresent => self.wg_kind.is_some(),
            FieldId::OvpnPresent => self.ovpn.is_some(),
            FieldId::OvpnIsControlReset => self.ovpn.is_some_and(|o| o.is_control_reset),
            FieldId::PluginMatched => self.plugin.is_some_and(|p| p.matched),
            FieldId::NdpPresent => self.ndp.present,
            FieldId::NdpValidProto => self.ndp.valid_proto,
            FieldId::NdpRaManaged => self.ndp.ra_managed,
            FieldId::NdpRaOther => self.ndp.ra_other,
            FieldId::NdpNaRouter => self.ndp.na_router,
            FieldId::NdpNaOverride => self.ndp.na_override,
            FieldId::NdpHasSlaac => self.ndp.has_slaac,
            FieldId::NdpHasRdnss => self.ndp.has_rdnss,
            FieldId::NdpMacMismatch => self.ndp.mac_mismatch,
            FieldId::TunnelPresent => self.tunnel.depth > 0,
            FieldId::TunnelHasGreKey => self.tunnel.has_gre_key,
            _ => false,
        }
    }

    fn get_u64(&self, field: FieldId) -> u64 {
        match field {
            FieldId::DnsQtype => self.dns.map_or(0, |d| u64::from(d.qtype)),
            FieldId::DnsRcode => self.dns.map_or(0, |d| u64::from(d.rcode)),
            FieldId::DnsLabelMaxLen => self.dns.map_or(0, |d| u64::from(d.label_max_len)),
            FieldId::DnsQnameLen => self.dns.map_or(0, |d| u64::from(d.qname_len)),
            FieldId::QuicVersion => u64::from(self.quic_version),
            FieldId::WgKind => match self.wg_kind {
                None => 0,
                Some(WireGuardKind::Initiation) => 1,
                Some(WireGuardKind::Response) => 2,
                Some(WireGuardKind::CookieReply) => 3,
                Some(WireGuardKind::Transport) => 4,
            },
            FieldId::OvpnOpcode => self.ovpn.map_or(0, |o| u64::from(o.opcode)),
            FieldId::PluginTag => self.plugin.map_or(0, |p| u64::from(p.tag_id)),
            FieldId::PluginAux => self.plugin.map_or(0, |p| u64::from(p.aux_u32)),
            FieldId::TcpWindow => self.ja4t.map_or(0, |j| u64::from(j.window)),
            FieldId::TcpMss => self.ja4t.map_or(0, |j| u64::from(j.mss)),
            FieldId::TcpWscale => self.ja4t.map_or(0, |j| u64::from(j.wscale)),
            FieldId::NdpType => u64::from(self.ndp.msg_type),
            FieldId::NdpRouterLifetime => u64::from(self.ndp.router_lifetime),
            FieldId::TunnelDepth => u64::from(self.tunnel.depth),
            FieldId::TunnelProto => u64::from(self.tunnel.outer_proto),
            FieldId::TunnelGreKey => u64::from(self.tunnel.gre_key),
            _ => 0,
        }
    }

    fn get_str(&self, field: FieldId) -> &str {
        match field {
            FieldId::DnsQname => self.dns.as_ref().map_or("", DnsFacts::qname),
            FieldId::DnsEtld1 => self.dns.as_ref().map_or("", DnsFacts::etld1),
            FieldId::HttpMethod => self.http.map_or("", |h| h.method),
            FieldId::HttpHost => self.http.and_then(|h| h.host).unwrap_or(""),
            FieldId::HttpUri => self.http.map_or("", |h| h.uri),
            FieldId::TlsSni => self.tls_sni().unwrap_or(""),
            FieldId::TlsEtld1 => self.tls_sni().map_or("", extract_etld1),
            FieldId::TlsAlpn => self.tls_alpn().unwrap_or(""),
            FieldId::TlsJa4 if self.has_ja4 => {
                core::str::from_utf8(&self.tls_ja4_buf).unwrap_or("")
            }
            FieldId::SshVersion => self.ssh.map_or("", |s| s.proto_version),
            FieldId::SshSoftware => self.ssh.map_or("", |s| s.software),
            FieldId::PluginProto => self.plugin.as_ref().map_or("", AppPluginFacts::proto_name),
            FieldId::PluginDetail => self.plugin.as_ref().map_or("", AppPluginFacts::detail),
            FieldId::TcpJa4t => self.ja4t.as_ref().map_or("", Ja4tFacts::fingerprint),
            FieldId::NdpLinkMac => self.ndp.link_mac_str(),
            _ => "",
        }
    }

    fn get_ip(&self, field: FieldId) -> ([u8; 16], u8) {
        match field {
            FieldId::NdpTargetIp if self.ndp.has_target_ip => (self.ndp.target_ip, 6),
            FieldId::TunnelOuterSrcIp if self.tunnel.depth > 0 => {
                (self.tunnel.outer_src_ip, self.tunnel.outer_ip_version)
            }
            FieldId::TunnelOuterDstIp if self.tunnel.depth > 0 => {
                (self.tunnel.outer_dst_ip, self.tunnel.outer_ip_version)
            }
            _ => ([0u8; 16], 0),
        }
    }

    fn in_dataset(&self, set_id: &str, field: FieldId, value: &str) -> bool {
        let Some(datasets) = self.datasets else {
            return false;
        };
        match field {
            FieldId::TlsSni
            | FieldId::TlsEtld1
            | FieldId::DnsQname
            | FieldId::DnsEtld1
            | FieldId::HttpHost => datasets.matches_domain(set_id, value),
            FieldId::TlsJa4 | FieldId::TcpJa4t => datasets.matches_ja4(set_id, value),
            _ => false,
        }
    }
}

pub(super) fn copy_tls_fields_to_view(
    view: &mut LiveFactView<'_, '_>,
    has_sni: bool,
    has_ech: bool,
    sni: Option<&str>,
    alpn: Option<&str>,
    ja4: [u8; 36],
) {
    view.tls_has_sni = has_sni;
    view.tls_has_ech = has_ech;
    if let Some(sni) = sni {
        let bytes = sni.as_bytes();
        let n = bytes.len().min(view.tls_sni_buf.len());
        view.tls_sni_buf[..n].copy_from_slice(&bytes[..n]);
        view.tls_sni_len = n;
    }
    if let Some(alpn) = alpn {
        let bytes = alpn.as_bytes();
        let n = bytes.len().min(view.tls_alpn_buf.len());
        view.tls_alpn_buf[..n].copy_from_slice(&bytes[..n]);
        view.tls_alpn_len = n;
    }
    view.tls_ja4_buf = ja4;
    view.has_ja4 = true;
}
