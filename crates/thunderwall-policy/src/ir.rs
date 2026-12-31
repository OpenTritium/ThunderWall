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
use crate::compiler::RuleSpec;
use crate::index::PacketMeta;

/// Static type of a policy field used for compile-time CEL type checking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldType {
    Bool,
    U64,
    Str,
    Ip,
}

macro_rules! define_fields {
    ($( $variant:ident => $name:literal, $ty:ident, $fact:ident, ci = $ci:expr, ds = $ds:expr; )+) => {
        /// Strongly typed identifier for every field exposed to the policy engine.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum FieldId {
            $( $variant, )+
        }

        impl FieldId {
            /// Resolves a dotted CEL field path to its [`FieldId`].
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $( $name => Some(Self::$variant), )+
                    _ => None,
                }
            }

            /// Returns the canonical dotted field path.
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Returns the static type of this field.
            ///
            /// Note that `dns.qtype` and `dns.rcode` are stored as numeric wire codes (`FieldType::U64`);
            /// standard symbolic names are mapped to wire codes at compile time by the parser.
            #[allow(clippy::match_same_arms)]
            pub const fn field_type(self) -> FieldType {
                match self {
                    $( Self::$variant => FieldType::$ty, )+
                }
            }

            /// Returns the `thunderwall_common::FACT_*` bit required before reading this field.
            #[allow(clippy::match_same_arms)]
            pub const fn required_fact_bit(self) -> u32 {
                match self {
                    $( Self::$variant => $fact, )+
                }
            }

            /// Returns `true` for ASCII case-insensitive string fields (domain and host names).
            #[allow(clippy::match_same_arms)]
            pub const fn is_case_insensitive_str(self) -> bool {
                match self {
                    $( Self::$variant => $ci, )+
                }
            }

            /// Returns `true` for string fields supported by live Stage 1 `.inDataSet(...)` lookups.
            #[allow(clippy::match_same_arms)]
            pub const fn supports_dataset(self) -> bool {
                match self {
                    $( Self::$variant => $ds, )+
                }
            }
        }
    };
}

define_fields! {
    SrcIp             => "src.ip",                 Ip,   FACT_L3_L4,         ci = false, ds = false;
    DstIp             => "dst.ip",                 Ip,   FACT_L3_L4,         ci = false, ds = false;
    IpProto           => "ip.proto",               U64,  FACT_L3_L4,         ci = false, ds = false;
    DstPort           => "dst.port",               U64,  FACT_L3_L4,         ci = false, ds = false;
    SrcPort           => "src.port",               U64,  FACT_L3_L4,         ci = false, ds = false;
    VlanId            => "vlan.id",                U64,  FACT_L3_L4,         ci = false, ds = false;
    DnsValidProto     => "dns.valid_proto",        Bool, FACT_DNS,           ci = false, ds = false;
    DnsAd             => "dns.ad",                 Bool, FACT_DNS,           ci = false, ds = false;
    DnsCd             => "dns.cd",                 Bool, FACT_DNS,           ci = false, ds = false;
    DnsDo             => "dns.do",                 Bool, FACT_DNS,           ci = false, ds = false;
    DnsHasRrsig       => "dns.has_rrsig",          Bool, FACT_DNS,           ci = false, ds = false;
    DnsQname          => "dns.qname",              Str,  FACT_DNS,           ci = true,  ds = true;
    DnsEtld1          => "dns.etld1",              Str,  FACT_DNS,           ci = true,  ds = true;
    DnsQtype          => "dns.qtype",              U64,  FACT_DNS,           ci = false, ds = false;
    DnsRcode          => "dns.rcode",              U64,  FACT_DNS,           ci = false, ds = false;
    DnsLabelMaxLen    => "dns.label_max_len",      U64,  FACT_DNS,           ci = false, ds = false;
    DnsQnameLen       => "dns.qname_len",          U64,  FACT_DNS,           ci = false, ds = false;
    HttpMethod        => "http.method",            Str,  FACT_HTTP,          ci = false, ds = false;
    HttpHost          => "http.host",              Str,  FACT_HTTP,          ci = true,  ds = true;
    HttpUri           => "http.uri",               Str,  FACT_HTTP,          ci = false, ds = false;
    HttpHostConflict  => "http.host_conflict",     Bool, FACT_HTTP,          ci = false, ds = false;
    HttpClTeConflict  => "http.cl_te_conflict",    Bool, FACT_HTTP,          ci = false, ds = false;
    HttpInvalidCtl    => "http.invalid_ctl",       Bool, FACT_HTTP,          ci = false, ds = false;
    HttpPathTraversal => "http.path_traversal",    Bool, FACT_HTTP,          ci = false, ds = false;
    TlsSni            => "tls.sni",                Str,  FACT_TLS,           ci = true,  ds = true;
    TlsEtld1          => "tls.etld1",              Str,  FACT_TLS,           ci = true,  ds = true;
    TlsAlpn           => "tls.alpn",               Str,  FACT_TLS,           ci = false, ds = false;
    TlsJa4            => "tls.ja4",                Str,  FACT_TLS,           ci = false, ds = true;
    TlsHasSni         => "tls.has_sni",            Bool, FACT_TLS,           ci = false, ds = false;
    TlsHasEch         => "tls.has_ech",            Bool, FACT_TLS,           ci = false, ds = false;
    FetYes            => "fet.yes",                Bool, FACT_FET,           ci = false, ds = false;
    TcpOverlap        => "evasion.tcp_overlap",    Bool, FACT_TCP_OVERLAP,   ci = false, ds = false;
    DpiTruncated      => "dpi.truncated",          Bool, FACT_DPI_TRUNCATED, ci = false, ds = false;
    DnsCacheHit       => "dns.cache_hit",          Bool, FACT_DNS_CACHE_HIT, ci = false, ds = false;
    DnsMismatch       => "dns.mismatch",           Bool, FACT_DNS_MISMATCH,  ci = false, ds = false;
    QuicIsQuic        => "quic.is_quic",           Bool, FACT_QUIC,          ci = false, ds = false;
    QuicVersion       => "quic.version",           U64,  FACT_QUIC,          ci = false, ds = false;
    QuicIs0Rtt        => "quic.is_0rtt",           Bool, FACT_QUIC,          ci = false, ds = false;
    QuicIsShortHeader => "quic.is_short_header",   Bool, FACT_QUIC,          ci = false, ds = false;
    QuicMigrated      => "quic.migrated",          Bool, FACT_QUIC,          ci = false, ds = false;
    SshPresent        => "ssh.present",            Bool, FACT_SSH,           ci = false, ds = false;
    SshVersion        => "ssh.version",            Str,  FACT_SSH,           ci = false, ds = false;
    SshSoftware       => "ssh.software",           Str,  FACT_SSH,           ci = false, ds = false;
    WgPresent         => "wg.present",             Bool, FACT_WIREGUARD,     ci = false, ds = false;
    WgKind            => "wg.kind",                U64,  FACT_WIREGUARD,     ci = false, ds = false;
    OvpnPresent       => "ovpn.present",           Bool, FACT_OPENVPN,       ci = false, ds = false;
    OvpnOpcode        => "ovpn.opcode",            U64,  FACT_OPENVPN,       ci = false, ds = false;
    OvpnIsControlReset => "ovpn.is_control_reset", Bool, FACT_OPENVPN,       ci = false, ds = false;
    PluginMatched     => "plugin.matched",         Bool, FACT_PLUGIN,        ci = false, ds = false;
    PluginProto       => "plugin.proto",           Str,  FACT_PLUGIN,        ci = true,  ds = false;
    PluginDetail      => "plugin.detail",          Str,  FACT_PLUGIN,        ci = false, ds = false;
    PluginTag         => "plugin.tag",             U64,  FACT_PLUGIN,        ci = false, ds = false;
    PluginAux         => "plugin.aux",             U64,  FACT_PLUGIN,        ci = false, ds = false;
    TcpJa4t           => "tcp.ja4t",               Str,  FACT_JA4T,          ci = false, ds = true;
    TcpWindow         => "tcp.window",             U64,  FACT_JA4T,          ci = false, ds = false;
    TcpMss            => "tcp.mss",                U64,  FACT_JA4T,          ci = false, ds = false;
    TcpWscale         => "tcp.wscale",             U64,  FACT_JA4T,          ci = false, ds = false;
    NdpPresent        => "ndp.present",            Bool, FACT_NDP,           ci = false, ds = false;
    NdpValidProto     => "ndp.valid_proto",        Bool, FACT_NDP,           ci = false, ds = false;
    NdpType           => "ndp.type",               U64,  FACT_NDP,           ci = false, ds = false;
    NdpRouterLifetime => "ndp.router_lifetime",    U64,  FACT_NDP,           ci = false, ds = false;
    NdpRaManaged      => "ndp.ra_managed",         Bool, FACT_NDP,           ci = false, ds = false;
    NdpRaOther        => "ndp.ra_other",           Bool, FACT_NDP,           ci = false, ds = false;
    NdpNaRouter       => "ndp.na_router",          Bool, FACT_NDP,           ci = false, ds = false;
    NdpNaOverride     => "ndp.na_override",        Bool, FACT_NDP,           ci = false, ds = false;
    NdpHasSlaac       => "ndp.has_slaac",          Bool, FACT_NDP,           ci = false, ds = false;
    NdpHasRdnss       => "ndp.has_rdnss",          Bool, FACT_NDP,           ci = false, ds = false;
    NdpMacMismatch    => "ndp.mac_mismatch",       Bool, FACT_NDP,           ci = false, ds = false;
    NdpLinkMac        => "ndp.link_mac",           Str,  FACT_NDP,           ci = true,  ds = false;
    NdpTargetIp       => "ndp.target_ip",          Ip,   FACT_NDP,           ci = false, ds = false;
    TunnelPresent     => "tunnel.present",         Bool, FACT_TUNNEL,        ci = false, ds = false;
    TunnelDepth       => "tunnel.depth",           U64,  FACT_TUNNEL,        ci = false, ds = false;
    TunnelProto       => "tunnel.proto",           U64,  FACT_TUNNEL,        ci = false, ds = false;
    TunnelGreKey      => "tunnel.gre_key",         U64,  FACT_TUNNEL,        ci = false, ds = false;
    TunnelHasGreKey   => "tunnel.has_gre_key",     Bool, FACT_TUNNEL,        ci = false, ds = false;
    TunnelOuterSrcIp  => "tunnel.outer_src_ip",    Ip,   FACT_TUNNEL,        ci = false, ds = false;
    TunnelOuterDstIp  => "tunnel.outer_dst_ip",    Ip,   FACT_TUNNEL,        ci = false, ds = false;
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

impl CmpOp {
    /// Evaluates this integer comparison operator on `lhs` and `rhs`.
    #[inline]
    pub const fn eval_u64(self, lhs: u64, rhs: u64) -> bool {
        match self {
            Self::Eq => lhs == rhs,
            Self::Ne => lhs != rhs,
            Self::Lt => lhs < rhs,
            Self::Le => lhs <= rhs,
            Self::Gt => lhs > rhs,
            Self::Ge => lhs >= rhs,
        }
    }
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

pub fn push_node(arena: &mut ExprArena, node: ExprNode) -> u32 {
    let idx = u32::try_from(arena.nodes.len()).expect("arena node count exceeds u32::MAX");
    arena.nodes.push(node);
    idx
}

pub fn push_str(arena: &mut ExprArena, value: &str) -> Range<usize> {
    let start = arena.str_pool.len();
    arena.str_pool.push_str(value);
    let end = arena.str_pool.len();
    start..end
}

pub fn push_str_list(arena: &mut ExprArena, values: &[String]) -> Range<usize> {
    let start = arena.str_items.len();
    for value in values {
        let slice = push_str(arena, value);
        arena.str_items.push(slice);
    }
    start..arena.str_items.len()
}

pub fn push_u64_list(arena: &mut ExprArena, values: &[u64]) -> Range<usize> {
    let start = arena.u64_pool.len();
    arena.u64_pool.extend_from_slice(values);
    start..arena.u64_pool.len()
}

pub fn push_cidr_list(arena: &mut ExprArena, values: &[Cidr]) -> Range<usize> {
    let start = arena.cidr_pool.len();
    arena.cidr_pool.extend_from_slice(values);
    start..arena.cidr_pool.len()
}

pub fn checkpoint(arena: &ExprArena) -> ArenaCheckpoint {
    ArenaCheckpoint {
        nodes: arena.nodes.len(),
        u64_pool: arena.u64_pool.len(),
        str_pool: arena.str_pool.len(),
        str_items: arena.str_items.len(),
        cidr_pool: arena.cidr_pool.len(),
    }
}

pub fn restore(arena: &mut ExprArena, cp: ArenaCheckpoint) {
    arena.nodes.truncate(cp.nodes);
    arena.u64_pool.truncate(cp.u64_pool);
    arena.str_pool.truncate(cp.str_pool);
    arena.str_items.truncate(cp.str_items);
    arena.cidr_pool.truncate(cp.cidr_pool);
}

#[derive(Clone, Copy)]
pub struct ArenaCheckpoint {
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
    src_cidrs: Vec<Cidr>,
    dst_cidrs: Vec<Cidr>,
    ip_protos: Vec<u8>,
    dst_ports: Vec<(u16, u16)>,
}

pub fn new_compiled_rule(
    index: usize,
    spec: &RuleSpec,
    needed_facts: u32,
    root_expr: Option<u32>,
    src_cidrs: Vec<Cidr>,
    dst_cidrs: Vec<Cidr>,
) -> CompiledRule {
    CompiledRule {
        index,
        priority: spec.priority,
        id: spec.id.clone(),
        action: spec.action,
        mode: spec.mode,
        needed_facts,
        root_expr,
        max_packets: spec.max_packets,
        max_bytes: spec.max_bytes,
        src_cidrs,
        dst_cidrs,
        ip_protos: spec.ip_protos.clone(),
        dst_ports: spec.dst_ports.clone(),
    }
}

pub fn rule_src_cidrs(rule: &CompiledRule) -> &[Cidr] {
    &rule.src_cidrs
}

pub fn rule_dst_cidrs(rule: &CompiledRule) -> &[Cidr] {
    &rule.dst_cidrs
}

pub fn rule_ip_protos(rule: &CompiledRule) -> &[u8] {
    &rule.ip_protos
}

pub fn rule_dst_ports(rule: &CompiledRule) -> &[(u16, u16)] {
    &rule.dst_ports
}

/// Naive linear L3/L4 predicate matching used exclusively by `eval_linear_reference`.
pub fn rule_matches_l3_l4(rule: &CompiledRule, meta: &PacketMeta) -> bool {
    let proto_ok = rule.ip_protos.is_empty() || rule.ip_protos.contains(&meta.ip_proto);
    if !proto_ok {
        return false;
    }
    let port_ok = rule.dst_ports.is_empty()
        || rule
            .dst_ports
            .iter()
            .any(|&(start, end)| meta.dst_port >= start && meta.dst_port <= end);
    if !port_ok {
        return false;
    }
    let src_ok = rule.src_cidrs.is_empty()
        || rule
            .src_cidrs
            .iter()
            .any(|cidr| cidr.matches(&meta.src_ip, meta.ip_version));
    if !src_ok {
        return false;
    }
    rule.dst_cidrs.is_empty()
        || rule
            .dst_cidrs
            .iter()
            .any(|cidr| cidr.matches(&meta.dst_ip, meta.ip_version))
}
