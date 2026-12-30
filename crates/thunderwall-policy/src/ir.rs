//! Flat, zero-boxing typed predicate IR and flow-fact view trait.

use std::ops::Range;

use thunderwall_common::{
    FACT_DNS, FACT_DNS_CACHE_HIT, FACT_DNS_MISMATCH, FACT_DPI_TRUNCATED, FACT_FET, FACT_HTTP,
    FACT_JA4T, FACT_L3_L4, FACT_NDP, FACT_OPENVPN, FACT_PLUGIN, FACT_QUIC, FACT_SSH,
    FACT_TCP_OVERLAP, FACT_TLS, FACT_TUNNEL, FACT_WIREGUARD,
};

use crate::RuleAction;
use crate::RuleMode;
use crate::cidr::Cidr;
use crate::index::PacketMeta;

/// Static type of a policy field used for compile-time CEL type checking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldType {
    Bool,
    U64,
    Str,
    Ip,
}

/// Strongly typed identifier for every field exposed to the policy engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldId {
    SrcIp,
    DstIp,
    IpProto,
    DstPort,
    SrcPort,
    VlanId,
    DnsValidProto,
    DnsAd,
    DnsCd,
    DnsDo,
    DnsHasRrsig,
    DnsQname,
    DnsEtld1,
    DnsQtype,
    DnsRcode,
    DnsLabelMaxLen,
    DnsQnameLen,
    HttpMethod,
    HttpHost,
    HttpUri,
    HttpHostConflict,
    HttpClTeConflict,
    HttpInvalidCtl,
    HttpPathTraversal,
    TlsSni,
    TlsEtld1,
    TlsAlpn,
    TlsJa4,
    TlsHasSni,
    TlsHasEch,
    FetYes,
    TcpOverlap,
    DpiTruncated,
    DnsCacheHit,
    DnsMismatch,
    QuicIsQuic,
    QuicVersion,
    QuicIs0Rtt,
    QuicIsShortHeader,
    QuicMigrated,
    SshPresent,
    SshVersion,
    SshSoftware,
    WgPresent,
    WgKind,
    OvpnPresent,
    OvpnOpcode,
    OvpnIsControlReset,
    PluginMatched,
    PluginProto,
    PluginDetail,
    PluginTag,
    PluginAux,
    TcpJa4t,
    TcpWindow,
    TcpMss,
    TcpWscale,
    NdpPresent,
    NdpValidProto,
    NdpType,
    NdpRouterLifetime,
    NdpRaManaged,
    NdpRaOther,
    NdpNaRouter,
    NdpNaOverride,
    NdpHasSlaac,
    NdpHasRdnss,
    NdpMacMismatch,
    NdpLinkMac,
    NdpTargetIp,
    TunnelPresent,
    TunnelDepth,
    TunnelProto,
    TunnelGreKey,
    TunnelHasGreKey,
    TunnelOuterSrcIp,
    TunnelOuterDstIp,
}

impl FieldId {
    /// Resolves a dotted CEL field path to its [`FieldId`].
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "src.ip" => Some(Self::SrcIp),
            "dst.ip" => Some(Self::DstIp),
            "ip.proto" => Some(Self::IpProto),
            "dst.port" => Some(Self::DstPort),
            "src.port" => Some(Self::SrcPort),
            "vlan.id" => Some(Self::VlanId),
            "dns.valid_proto" => Some(Self::DnsValidProto),
            "dns.ad" => Some(Self::DnsAd),
            "dns.cd" => Some(Self::DnsCd),
            "dns.do" => Some(Self::DnsDo),
            "dns.has_rrsig" => Some(Self::DnsHasRrsig),
            "dns.qname" => Some(Self::DnsQname),
            "dns.etld1" => Some(Self::DnsEtld1),
            "dns.qtype" => Some(Self::DnsQtype),
            "dns.rcode" => Some(Self::DnsRcode),
            "dns.label_max_len" => Some(Self::DnsLabelMaxLen),
            "dns.qname_len" => Some(Self::DnsQnameLen),
            "http.method" => Some(Self::HttpMethod),
            "http.host" => Some(Self::HttpHost),
            "http.uri" => Some(Self::HttpUri),
            "http.host_conflict" => Some(Self::HttpHostConflict),
            "http.cl_te_conflict" => Some(Self::HttpClTeConflict),
            "http.invalid_ctl" => Some(Self::HttpInvalidCtl),
            "http.path_traversal" => Some(Self::HttpPathTraversal),
            "tls.sni" => Some(Self::TlsSni),
            "tls.etld1" => Some(Self::TlsEtld1),
            "tls.alpn" => Some(Self::TlsAlpn),
            "tls.ja4" => Some(Self::TlsJa4),
            "tls.has_sni" => Some(Self::TlsHasSni),
            "tls.has_ech" => Some(Self::TlsHasEch),
            "fet.yes" => Some(Self::FetYes),
            "evasion.tcp_overlap" => Some(Self::TcpOverlap),
            "dpi.truncated" => Some(Self::DpiTruncated),
            "dns.cache_hit" => Some(Self::DnsCacheHit),
            "dns.mismatch" => Some(Self::DnsMismatch),
            "quic.is_quic" => Some(Self::QuicIsQuic),
            "quic.version" => Some(Self::QuicVersion),
            "quic.is_0rtt" => Some(Self::QuicIs0Rtt),
            "quic.is_short_header" => Some(Self::QuicIsShortHeader),
            "quic.migrated" => Some(Self::QuicMigrated),
            "ssh.present" => Some(Self::SshPresent),
            "ssh.version" => Some(Self::SshVersion),
            "ssh.software" => Some(Self::SshSoftware),
            "wg.present" => Some(Self::WgPresent),
            "wg.kind" => Some(Self::WgKind),
            "ovpn.present" => Some(Self::OvpnPresent),
            "ovpn.opcode" => Some(Self::OvpnOpcode),
            "ovpn.is_control_reset" => Some(Self::OvpnIsControlReset),
            "plugin.matched" => Some(Self::PluginMatched),
            "plugin.proto" => Some(Self::PluginProto),
            "plugin.detail" => Some(Self::PluginDetail),
            "plugin.tag" => Some(Self::PluginTag),
            "plugin.aux" => Some(Self::PluginAux),
            "tcp.ja4t" => Some(Self::TcpJa4t),
            "tcp.window" => Some(Self::TcpWindow),
            "tcp.mss" => Some(Self::TcpMss),
            "tcp.wscale" => Some(Self::TcpWscale),
            "ndp.present" => Some(Self::NdpPresent),
            "ndp.valid_proto" => Some(Self::NdpValidProto),
            "ndp.type" => Some(Self::NdpType),
            "ndp.router_lifetime" => Some(Self::NdpRouterLifetime),
            "ndp.ra_managed" => Some(Self::NdpRaManaged),
            "ndp.ra_other" => Some(Self::NdpRaOther),
            "ndp.na_router" => Some(Self::NdpNaRouter),
            "ndp.na_override" => Some(Self::NdpNaOverride),
            "ndp.has_slaac" => Some(Self::NdpHasSlaac),
            "ndp.has_rdnss" => Some(Self::NdpHasRdnss),
            "ndp.mac_mismatch" => Some(Self::NdpMacMismatch),
            "ndp.link_mac" => Some(Self::NdpLinkMac),
            "ndp.target_ip" => Some(Self::NdpTargetIp),
            "tunnel.present" => Some(Self::TunnelPresent),
            "tunnel.depth" => Some(Self::TunnelDepth),
            "tunnel.proto" => Some(Self::TunnelProto),
            "tunnel.gre_key" => Some(Self::TunnelGreKey),
            "tunnel.has_gre_key" => Some(Self::TunnelHasGreKey),
            "tunnel.outer_src_ip" => Some(Self::TunnelOuterSrcIp),
            "tunnel.outer_dst_ip" => Some(Self::TunnelOuterDstIp),
            _ => None,
        }
    }

    /// Returns the canonical dotted field path.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::SrcIp => "src.ip",
            Self::DstIp => "dst.ip",
            Self::IpProto => "ip.proto",
            Self::DstPort => "dst.port",
            Self::SrcPort => "src.port",
            Self::VlanId => "vlan.id",
            Self::DnsValidProto => "dns.valid_proto",
            Self::DnsAd => "dns.ad",
            Self::DnsCd => "dns.cd",
            Self::DnsDo => "dns.do",
            Self::DnsHasRrsig => "dns.has_rrsig",
            Self::DnsQname => "dns.qname",
            Self::DnsEtld1 => "dns.etld1",
            Self::DnsQtype => "dns.qtype",
            Self::DnsRcode => "dns.rcode",
            Self::DnsLabelMaxLen => "dns.label_max_len",
            Self::DnsQnameLen => "dns.qname_len",
            Self::HttpMethod => "http.method",
            Self::HttpHost => "http.host",
            Self::HttpUri => "http.uri",
            Self::HttpHostConflict => "http.host_conflict",
            Self::HttpClTeConflict => "http.cl_te_conflict",
            Self::HttpInvalidCtl => "http.invalid_ctl",
            Self::HttpPathTraversal => "http.path_traversal",
            Self::TlsSni => "tls.sni",
            Self::TlsEtld1 => "tls.etld1",
            Self::TlsAlpn => "tls.alpn",
            Self::TlsJa4 => "tls.ja4",
            Self::TlsHasSni => "tls.has_sni",
            Self::TlsHasEch => "tls.has_ech",
            Self::FetYes => "fet.yes",
            Self::TcpOverlap => "evasion.tcp_overlap",
            Self::DpiTruncated => "dpi.truncated",
            Self::DnsCacheHit => "dns.cache_hit",
            Self::DnsMismatch => "dns.mismatch",
            Self::QuicIsQuic => "quic.is_quic",
            Self::QuicVersion => "quic.version",
            Self::QuicIs0Rtt => "quic.is_0rtt",
            Self::QuicIsShortHeader => "quic.is_short_header",
            Self::QuicMigrated => "quic.migrated",
            Self::SshPresent => "ssh.present",
            Self::SshVersion => "ssh.version",
            Self::SshSoftware => "ssh.software",
            Self::WgPresent => "wg.present",
            Self::WgKind => "wg.kind",
            Self::OvpnPresent => "ovpn.present",
            Self::OvpnOpcode => "ovpn.opcode",
            Self::OvpnIsControlReset => "ovpn.is_control_reset",
            Self::PluginMatched => "plugin.matched",
            Self::PluginProto => "plugin.proto",
            Self::PluginDetail => "plugin.detail",
            Self::PluginTag => "plugin.tag",
            Self::PluginAux => "plugin.aux",
            Self::TcpJa4t => "tcp.ja4t",
            Self::TcpWindow => "tcp.window",
            Self::TcpMss => "tcp.mss",
            Self::TcpWscale => "tcp.wscale",
            Self::NdpPresent => "ndp.present",
            Self::NdpValidProto => "ndp.valid_proto",
            Self::NdpType => "ndp.type",
            Self::NdpRouterLifetime => "ndp.router_lifetime",
            Self::NdpRaManaged => "ndp.ra_managed",
            Self::NdpRaOther => "ndp.ra_other",
            Self::NdpNaRouter => "ndp.na_router",
            Self::NdpNaOverride => "ndp.na_override",
            Self::NdpHasSlaac => "ndp.has_slaac",
            Self::NdpHasRdnss => "ndp.has_rdnss",
            Self::NdpMacMismatch => "ndp.mac_mismatch",
            Self::NdpLinkMac => "ndp.link_mac",
            Self::NdpTargetIp => "ndp.target_ip",
            Self::TunnelPresent => "tunnel.present",
            Self::TunnelDepth => "tunnel.depth",
            Self::TunnelProto => "tunnel.proto",
            Self::TunnelGreKey => "tunnel.gre_key",
            Self::TunnelHasGreKey => "tunnel.has_gre_key",
            Self::TunnelOuterSrcIp => "tunnel.outer_src_ip",
            Self::TunnelOuterDstIp => "tunnel.outer_dst_ip",
        }
    }

    /// Returns the static type of this field.
    ///
    /// Note that `dns.qtype` and `dns.rcode` are stored as numeric wire codes (`FieldType::U64`);
    /// standard symbolic names are mapped to wire codes at compile time by the parser.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub const fn field_type(&self) -> FieldType {
        match self {
            Self::SrcIp
            | Self::DstIp
            | Self::NdpTargetIp
            | Self::TunnelOuterSrcIp
            | Self::TunnelOuterDstIp => FieldType::Ip,
            Self::IpProto
            | Self::DstPort
            | Self::SrcPort
            | Self::VlanId
            | Self::DnsQtype
            | Self::DnsRcode
            | Self::DnsLabelMaxLen
            | Self::DnsQnameLen
            | Self::QuicVersion
            | Self::WgKind
            | Self::OvpnOpcode
            | Self::PluginTag
            | Self::PluginAux
            | Self::TcpWindow
            | Self::TcpMss
            | Self::TcpWscale
            | Self::NdpType
            | Self::NdpRouterLifetime
            | Self::TunnelDepth
            | Self::TunnelProto
            | Self::TunnelGreKey => FieldType::U64,
            Self::DnsQname
            | Self::DnsEtld1
            | Self::HttpMethod
            | Self::HttpHost
            | Self::HttpUri
            | Self::TlsSni
            | Self::TlsEtld1
            | Self::TlsAlpn
            | Self::TlsJa4
            | Self::SshVersion
            | Self::SshSoftware
            | Self::PluginProto
            | Self::PluginDetail
            | Self::TcpJa4t
            | Self::NdpLinkMac => FieldType::Str,
            Self::DnsValidProto
            | Self::DnsAd
            | Self::DnsCd
            | Self::DnsDo
            | Self::DnsHasRrsig
            | Self::HttpHostConflict
            | Self::HttpClTeConflict
            | Self::HttpInvalidCtl
            | Self::HttpPathTraversal
            | Self::TlsHasSni
            | Self::TlsHasEch
            | Self::FetYes
            | Self::TcpOverlap
            | Self::DpiTruncated
            | Self::DnsCacheHit
            | Self::DnsMismatch
            | Self::QuicIsQuic
            | Self::QuicIs0Rtt
            | Self::QuicIsShortHeader
            | Self::QuicMigrated
            | Self::SshPresent
            | Self::WgPresent
            | Self::OvpnPresent
            | Self::OvpnIsControlReset
            | Self::PluginMatched
            | Self::NdpPresent
            | Self::NdpValidProto
            | Self::NdpRaManaged
            | Self::NdpRaOther
            | Self::NdpNaRouter
            | Self::NdpNaOverride
            | Self::NdpHasSlaac
            | Self::NdpHasRdnss
            | Self::NdpMacMismatch
            | Self::TunnelPresent
            | Self::TunnelHasGreKey => FieldType::Bool,
        }
    }

    /// Returns the `thunderwall_common::FACT_*` bit required before reading this field.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub const fn required_fact_bit(&self) -> u32 {
        match self {
            Self::SrcIp
            | Self::DstIp
            | Self::IpProto
            | Self::DstPort
            | Self::SrcPort
            | Self::VlanId => FACT_L3_L4,
            Self::DnsValidProto
            | Self::DnsAd
            | Self::DnsCd
            | Self::DnsDo
            | Self::DnsHasRrsig
            | Self::DnsQname
            | Self::DnsEtld1
            | Self::DnsQtype
            | Self::DnsRcode
            | Self::DnsLabelMaxLen
            | Self::DnsQnameLen => FACT_DNS,
            Self::HttpMethod
            | Self::HttpHost
            | Self::HttpUri
            | Self::HttpHostConflict
            | Self::HttpClTeConflict
            | Self::HttpInvalidCtl
            | Self::HttpPathTraversal => FACT_HTTP,
            Self::TlsSni
            | Self::TlsEtld1
            | Self::TlsAlpn
            | Self::TlsJa4
            | Self::TlsHasSni
            | Self::TlsHasEch => FACT_TLS,
            Self::FetYes => FACT_FET,
            Self::TcpOverlap => FACT_TCP_OVERLAP,
            Self::DpiTruncated => FACT_DPI_TRUNCATED,
            Self::DnsCacheHit => FACT_DNS_CACHE_HIT,
            Self::DnsMismatch => FACT_DNS_MISMATCH,
            Self::QuicIsQuic
            | Self::QuicVersion
            | Self::QuicIs0Rtt
            | Self::QuicIsShortHeader
            | Self::QuicMigrated => FACT_QUIC,
            Self::SshPresent | Self::SshVersion | Self::SshSoftware => FACT_SSH,
            Self::WgPresent | Self::WgKind => FACT_WIREGUARD,
            Self::OvpnPresent | Self::OvpnOpcode | Self::OvpnIsControlReset => FACT_OPENVPN,
            Self::PluginMatched
            | Self::PluginProto
            | Self::PluginDetail
            | Self::PluginTag
            | Self::PluginAux => FACT_PLUGIN,
            Self::TcpJa4t | Self::TcpWindow | Self::TcpMss | Self::TcpWscale => FACT_JA4T,
            Self::NdpPresent
            | Self::NdpValidProto
            | Self::NdpType
            | Self::NdpRouterLifetime
            | Self::NdpRaManaged
            | Self::NdpRaOther
            | Self::NdpNaRouter
            | Self::NdpNaOverride
            | Self::NdpHasSlaac
            | Self::NdpHasRdnss
            | Self::NdpMacMismatch
            | Self::NdpLinkMac
            | Self::NdpTargetIp => FACT_NDP,
            Self::TunnelPresent
            | Self::TunnelDepth
            | Self::TunnelProto
            | Self::TunnelGreKey
            | Self::TunnelHasGreKey
            | Self::TunnelOuterSrcIp
            | Self::TunnelOuterDstIp => FACT_TUNNEL,
        }
    }

    /// Returns `true` for ASCII case-insensitive string fields (domain and host names).
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub const fn is_case_insensitive_str(&self) -> bool {
        matches!(
            self,
            Self::DnsQname
                | Self::DnsEtld1
                | Self::HttpHost
                | Self::TlsSni
                | Self::TlsEtld1
                | Self::PluginProto
                | Self::NdpLinkMac
        )
    }
}

/// Zero-boxing view over extracted packet/flow facts implemented by callers.
pub trait FactView {
    /// Returns the value of a boolean field.
    fn get_bool(&self, field: FieldId) -> bool;

    /// Returns the value of an unsigned integer field.
    fn get_u64(&self, field: FieldId) -> u64;

    /// Returns the borrowed slice of a string field.
    fn get_str(&self, field: FieldId) -> &str;

    /// Returns `(ip_bytes, ip_version)` for non-meta IP fields (`ip_version == 0` when absent).
    fn get_ip(&self, _field: FieldId) -> ([u8; 16], u8) {
        ([0u8; 16], 0)
    }

    /// Returns `true` when `value` for `field` belongs to live Stage 1 dataset `set_id`.
    fn in_dataset(&self, _set_id: &str, _field: FieldId, _value: &str) -> bool {
        false
    }
}

/// Integer comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// String comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrOp {
    Eq,
    Ne,
    StartsWith,
    EndsWith,
    Contains,
}

/// Single node in the flat zero-boxing typed predicate arena.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExprNode {
    BoolLit(bool),
    Not(u32),
    And(u32, u32),
    Or(u32, u32),
    CmpBool {
        field: FieldId,
        eq: bool,
    },
    CmpU64 {
        field: FieldId,
        op: CmpOp,
        value: u64,
    },
    InU64List {
        field: FieldId,
        range: Range<usize>,
    },
    CmpStr {
        field: FieldId,
        op: StrOp,
        range: Range<usize>,
        ignore_case: bool,
    },
    InStrList {
        field: FieldId,
        range: Range<usize>,
        ignore_case: bool,
    },
    InDataSet {
        field: FieldId,
        set_range: Range<usize>,
    },
    CmpIp {
        field: FieldId,
        eq: bool,
        addr: [u8; 16],
        ip_version: u8,
    },
    InCidrList {
        field: FieldId,
        range: Range<usize>,
    },
}

/// Contiguous backing pools for all [`ExprNode`] values in a compiled snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExprArena {
    pub nodes: Vec<ExprNode>,
    pub u64_pool: Vec<u64>,
    pub str_pool: String,
    pub str_items: Vec<Range<usize>>,
    pub cidr_pool: Vec<Cidr>,
}

impl ExprArena {
    pub(crate) fn push_node(&mut self, node: ExprNode) -> u32 {
        let idx = u32::try_from(self.nodes.len()).expect("arena node count exceeds u32::MAX");
        self.nodes.push(node);
        idx
    }

    pub(crate) fn push_str(&mut self, value: &str) -> Range<usize> {
        let start = self.str_pool.len();
        self.str_pool.push_str(value);
        let end = self.str_pool.len();
        start..end
    }

    pub(crate) fn push_str_list(&mut self, values: &[String]) -> Range<usize> {
        let start = self.str_items.len();
        for value in values {
            let slice = self.push_str(value);
            self.str_items.push(slice);
        }
        start..self.str_items.len()
    }

    pub(crate) fn push_u64_list(&mut self, values: &[u64]) -> Range<usize> {
        let start = self.u64_pool.len();
        self.u64_pool.extend_from_slice(values);
        start..self.u64_pool.len()
    }

    pub(crate) fn push_cidr_list(&mut self, values: &[Cidr]) -> Range<usize> {
        let start = self.cidr_pool.len();
        self.cidr_pool.extend_from_slice(values);
        start..self.cidr_pool.len()
    }

    pub(crate) fn checkpoint(&self) -> ArenaCheckpoint {
        ArenaCheckpoint {
            nodes: self.nodes.len(),
            u64_pool: self.u64_pool.len(),
            str_pool: self.str_pool.len(),
            str_items: self.str_items.len(),
            cidr_pool: self.cidr_pool.len(),
        }
    }

    pub(crate) fn restore(&mut self, cp: ArenaCheckpoint) {
        self.nodes.truncate(cp.nodes);
        self.u64_pool.truncate(cp.u64_pool);
        self.str_pool.truncate(cp.str_pool);
        self.str_items.truncate(cp.str_items);
        self.cidr_pool.truncate(cp.cidr_pool);
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ArenaCheckpoint {
    nodes: usize,
    u64_pool: usize,
    str_pool: usize,
    str_items: usize,
    cidr_pool: usize,
}

/// A compiled, priority-ordered policy rule stored inside a snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledRule {
    pub index: usize,
    pub priority: u32,
    pub id: String,
    pub action: RuleAction,
    pub mode: RuleMode,
    pub needed_facts: u32,
    pub root_expr: Option<u32>,
    pub max_packets: u32,
    pub max_bytes: u32,
    pub(crate) src_cidrs: Vec<Cidr>,
    pub(crate) dst_cidrs: Vec<Cidr>,
    pub(crate) ip_protos: Vec<u8>,
    pub(crate) dst_ports: Vec<(u16, u16)>,
}

impl CompiledRule {
    /// Naive linear L3/L4 predicate matching used exclusively by `eval_linear_reference`.
    pub(crate) fn matches_l3_l4(&self, meta: &PacketMeta) -> bool {
        let proto_ok = self.ip_protos.is_empty() || self.ip_protos.contains(&meta.ip_proto);
        if !proto_ok {
            return false;
        }
        let port_ok = self.dst_ports.is_empty()
            || self
                .dst_ports
                .iter()
                .any(|&(start, end)| meta.dst_port >= start && meta.dst_port <= end);
        if !port_ok {
            return false;
        }
        let src_ok = self.src_cidrs.is_empty()
            || self
                .src_cidrs
                .iter()
                .any(|cidr| cidr.matches(&meta.src_ip, meta.ip_version));
        if !src_ok {
            return false;
        }
        self.dst_cidrs.is_empty()
            || self
                .dst_cidrs
                .iter()
                .any(|cidr| cidr.matches(&meta.dst_ip, meta.ip_version))
    }
}
