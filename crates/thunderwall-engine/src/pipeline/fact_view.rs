//! Zero-allocation fact view bridging `thunderwall-dpi` into `thunderwall-policy`.

use thunderwall_common::InlineStr;
use thunderwall_dpi::AppPluginFacts;
use thunderwall_dpi::hash::extract_etld1;
use thunderwall_dpi::parsers::dns::DnsFacts;
use thunderwall_dpi::parsers::http::HttpFacts;
use thunderwall_dpi::parsers::ja4t::Ja4tFacts;
use thunderwall_dpi::parsers::ndp::{NdpFacts, NdpMessage};
use thunderwall_dpi::parsers::tls::{Ja4Fingerprint, SniField};
use thunderwall_dpi::parsers::tunnels::{OpenVpnFacts, SshFacts, WireGuardKind};
use thunderwall_io::parse::TunnelMeta;
use thunderwall_policy::{FactView, FieldId, LiveDataSetStore};

/// Parsed DNS inspection state preserving the distinction between uninspected packets,
/// malformed DNS wire payloads, and valid parsed facts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "kept inline in stack-allocated fact view to guarantee zero heap allocation on the hot path"
)]
pub enum DnsView {
    #[default]
    Uninspected,
    InvalidProto,
    Valid(DnsFacts),
}

impl DnsView {
    /// Converts the result of `parse_dns` / `parse_dns_tcp` into [`DnsView`].
    #[inline]
    #[expect(
        clippy::large_types_passed_by_value,
        reason = "moves parsed DnsFacts directly into DnsView::Valid without extra copy"
    )]
    pub const fn from_parsed(parsed: Option<DnsFacts>) -> Self {
        match parsed {
            Some(facts) => Self::Valid(facts),
            None => Self::InvalidProto,
        }
    }

    /// Returns the parsed [`DnsFacts`] when valid DNS was decoded.
    #[inline]
    pub const fn as_valid(&self) -> Option<&DnsFacts> {
        match self {
            Self::Valid(facts) => Some(facts),
            Self::Uninspected | Self::InvalidProto => None,
        }
    }

    /// Returns `true` when valid DNS was decoded.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        matches!(self, Self::Valid(_))
    }

    /// Returns `true` when DNS parsing was attempted and rejected as malformed.
    #[inline]
    pub const fn is_invalid_proto(&self) -> bool {
        matches!(self, Self::InvalidProto)
    }

    /// Returns `true` when DNS parsing was attempted (either valid or invalid).
    #[inline]
    pub const fn is_inspected(&self) -> bool {
        !matches!(self, Self::Uninspected)
    }
}

/// Zero-allocation, 100% safe fact view bridging `thunderwall-dpi` into `thunderwall-policy`.
#[expect(clippy::struct_excessive_bools)]
pub struct LiveFactView<'a, 'd> {
    pub datasets: Option<&'d LiveDataSetStore>,
    pub dns: DnsView,
    pub http: Option<HttpFacts<'a>>,
    pub tls_sni: SniField,
    pub tls_has_ech: bool,
    pub tls_alpn: InlineStr<255>,
    pub tls_ja4: Option<Ja4Fingerprint>,
    pub fet_yes: bool,
    pub tcp_overlap: bool,
    pub dpi_truncated: bool,
    pub dns_cache_hit: bool,
    pub dns_mismatch: bool,
    pub quic_is_quic: bool,
    pub quic_version: u32,
    pub quic_is_0rtt: bool,
    pub quic_is_short_header: bool,
    pub quic_migrated: bool,
    pub ssh: Option<SshFacts<'a>>,
    pub wg_kind: Option<WireGuardKind>,
    pub ovpn: Option<OpenVpnFacts>,
    pub plugin: Option<AppPluginFacts>,
    pub ja4t: Option<Ja4tFacts>,
    pub ndp: Option<NdpFacts>,
    pub tunnel: TunnelMeta,
}

impl Default for LiveFactView<'_, '_> {
    fn default() -> Self {
        Self {
            datasets: None,
            dns: DnsView::Uninspected,
            http: None,
            tls_sni: SniField::Absent,
            tls_has_ech: false,
            tls_alpn: InlineStr::EMPTY,
            tls_ja4: None,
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
            ndp: None,
            tunnel: TunnelMeta::default(),
        }
    }
}

impl LiveFactView<'_, '_> {
    pub fn tls_sni(&self) -> Option<&str> {
        self.tls_sni.as_str()
    }

    pub fn tls_ja4(&self) -> Option<&str> {
        self.tls_ja4.as_ref().map(Ja4Fingerprint::as_str)
    }
}

impl FactView for LiveFactView<'_, '_> {
    fn get_bool(&self, field: FieldId) -> bool {
        match field {
            FieldId::DnsValidProto => self.dns.is_valid(),
            FieldId::DnsAd => self.dns.as_valid().is_some_and(|d| d.dnssec.is_ad()),
            FieldId::DnsCd => self.dns.as_valid().is_some_and(|d| d.dnssec.is_cd()),
            FieldId::DnsDo => self.dns.as_valid().is_some_and(|d| d.dnssec.has_do()),
            FieldId::DnsHasRrsig => self.dns.as_valid().is_some_and(|d| d.dnssec.has_rrsig()),
            FieldId::HttpHostConflict => self.http.is_some_and(|h| h.host_conflict),
            FieldId::HttpClTeConflict => self.http.is_some_and(|h| h.cl_te_conflict),
            FieldId::HttpInvalidCtl => self.http.is_some_and(|h| h.invalid_ctl),
            FieldId::HttpPathTraversal => self.http.is_some_and(|h| h.path_traversal),
            FieldId::TlsHasSni => self.tls_sni.is_present(),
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
            FieldId::NdpPresent => self.ndp.is_some(),
            FieldId::NdpValidProto => self.ndp.is_some_and(|n| n.valid_proto),
            FieldId::NdpRaManaged => self
                .ndp
                .is_some_and(|n| matches!(n.msg, NdpMessage::Ra { managed: true, .. })),
            FieldId::NdpRaOther => self
                .ndp
                .is_some_and(|n| matches!(n.msg, NdpMessage::Ra { other: true, .. })),
            FieldId::NdpNaRouter => self
                .ndp
                .is_some_and(|n| matches!(n.msg, NdpMessage::Na { router: true, .. })),
            FieldId::NdpNaOverride => self.ndp.is_some_and(|n| {
                matches!(
                    n.msg,
                    NdpMessage::Na {
                        is_override: true,
                        ..
                    }
                )
            }),
            FieldId::NdpHasSlaac => self.ndp.is_some_and(|n| {
                matches!(
                    n.msg,
                    NdpMessage::Ra {
                        has_slaac: true,
                        ..
                    }
                )
            }),
            FieldId::NdpHasRdnss => self.ndp.is_some_and(|n| {
                matches!(
                    n.msg,
                    NdpMessage::Ra {
                        has_rdnss: true,
                        ..
                    }
                )
            }),
            FieldId::NdpMacMismatch => self.ndp.is_some_and(|n| n.mac_mismatch),
            FieldId::TunnelPresent => self.tunnel.depth > 0,
            FieldId::TunnelHasGreKey => self.tunnel.has_gre_key,
            _ => false,
        }
    }

    fn get_u64(&self, field: FieldId) -> u64 {
        match field {
            FieldId::DnsQtype => self.dns.as_valid().map_or(0, |d| u64::from(d.qtype)),
            FieldId::DnsRcode => self.dns.as_valid().map_or(0, |d| u64::from(d.rcode)),
            FieldId::DnsLabelMaxLen => self
                .dns
                .as_valid()
                .map_or(0, |d| u64::from(d.label_max_len)),
            FieldId::DnsQnameLen => self
                .dns
                .as_valid()
                .map_or(0, |d| u64::try_from(d.qname().len()).unwrap_or(0)),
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
            FieldId::TcpMss => self.ja4t.and_then(|j| j.mss).map_or(0, u64::from),
            FieldId::TcpWscale => self.ja4t.and_then(|j| j.wscale).map_or(0, u64::from),
            FieldId::NdpType => self.ndp.map_or(0, |n| u64::from(n.msg.msg_type())),
            FieldId::NdpRouterLifetime => self.ndp.map_or(0, |n| match n.msg {
                NdpMessage::Ra {
                    router_lifetime, ..
                } => u64::from(router_lifetime),
                _ => 0,
            }),
            FieldId::TunnelDepth => u64::from(self.tunnel.depth),
            FieldId::TunnelProto => u64::from(self.tunnel.outer_proto),
            FieldId::TunnelGreKey => u64::from(self.tunnel.gre_key),
            _ => 0,
        }
    }

    fn get_str(&self, field: FieldId) -> &str {
        match field {
            FieldId::DnsQname => self.dns.as_valid().map_or("", DnsFacts::qname),
            FieldId::DnsEtld1 => self.dns.as_valid().map_or("", DnsFacts::etld1),
            FieldId::HttpMethod => self.http.map_or("", |h| h.method),
            FieldId::HttpHost => self.http.and_then(|h| h.host).unwrap_or(""),
            FieldId::HttpUri => self.http.map_or("", |h| h.uri),
            FieldId::TlsSni => self.tls_sni.as_str().unwrap_or(""),
            FieldId::TlsEtld1 => self.tls_sni.as_str().map_or("", extract_etld1),
            FieldId::TlsAlpn => self.tls_alpn.as_str(),
            FieldId::TlsJa4 => self.tls_ja4.as_ref().map_or("", Ja4Fingerprint::as_str),
            FieldId::SshVersion => self.ssh.map_or("", |s| s.proto_version),
            FieldId::SshSoftware => self.ssh.map_or("", |s| s.software),
            FieldId::PluginProto => self.plugin.as_ref().map_or("", AppPluginFacts::proto_name),
            FieldId::PluginDetail => self.plugin.as_ref().map_or("", AppPluginFacts::detail),
            FieldId::TcpJa4t => self.ja4t.as_ref().map_or("", Ja4tFacts::fingerprint),
            FieldId::NdpLinkMac => self.ndp.as_ref().map_or("", NdpFacts::link_mac_str),
            _ => "",
        }
    }

    fn get_ip(&self, field: FieldId) -> ([u8; 16], u8) {
        match field {
            FieldId::NdpTargetIp => self
                .ndp
                .and_then(|n| n.msg.target_ip())
                .map_or(([0u8; 16], 0), |ip| (ip, 6)),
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

/// Converts parsed `(has_sni, sni)` TLS/QUIC fields into [`SniField`], preserving
/// [`SniField::PresentUnparsed`] when an SNI entry was present but could not be parsed.
#[inline]
pub fn copy_tls_fields_to_view(
    view: &mut LiveFactView<'_, '_>,
    has_sni: bool,
    sni: Option<&str>,
    has_ech: bool,
    alpn: Option<&str>,
    ja4: Ja4Fingerprint,
) {
    view.tls_sni = if has_sni {
        sni.and_then(InlineStr::try_from_str)
            .map_or(SniField::PresentUnparsed, SniField::Valid)
    } else {
        SniField::Absent
    };
    view.tls_has_ech = has_ech;
    view.tls_alpn = alpn
        .and_then(InlineStr::try_from_str)
        .unwrap_or(InlineStr::EMPTY);
    view.tls_ja4 = Some(ja4);
}
