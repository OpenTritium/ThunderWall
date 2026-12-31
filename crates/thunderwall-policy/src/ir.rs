//! Flat, zero-boxing typed predicate IR and flow-fact view trait.

use std::net::IpAddr;
use std::ops::Range;

use thunderwall_common::{FactMask, IpCidr, PortRange};

use crate::RuleMode;
use crate::compiler::RuleSpec;
use crate::{LiveDataSetKind, RuleAction};
use thunderwall_common::PacketMeta;

/// Static type of a policy field used for compile-time CEL type checking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldType {
    Bool,
    U64,
    Str,
    Ip,
}

macro_rules! define_fields {
    ($( $variant:ident => $name:literal, $ty:ident, $fact:ident, ci = $ci:expr $(, ds = $ds:ident)?; )+) => {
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

            /// Returns the `FactMask` bit required before reading this field.
            #[allow(clippy::match_same_arms)]
            pub const fn required_fact_bit(self) -> FactMask {
                match self {
                    $( Self::$variant => FactMask::$fact, )+
                }
            }

            /// Returns `true` for ASCII case-insensitive string fields (domain and host names).
            #[allow(clippy::match_same_arms)]
            pub const fn is_case_insensitive_str(self) -> bool {
                match self {
                    $( Self::$variant => $ci, )+
                }
            }

            /// Kind of live set accepted by this field in `.inDataSet(...)`.
            #[allow(clippy::match_same_arms)]
            pub const fn dataset_kind(self) -> Option<LiveDataSetKind> {
                match self {
                    $( $( Self::$variant => Some(LiveDataSetKind::$ds), )? )+
                    _ => None,
                }
            }
        }
    };
}

define_fields! {
    SrcIp             => "src.ip",                 Ip,   L3_L4,         ci = false;
    DstIp             => "dst.ip",                 Ip,   L3_L4,         ci = false;
    IpProto           => "ip.proto",               U64,  L3_L4,         ci = false;
    DstPort           => "dst.port",               U64,  L3_L4,         ci = false;
    SrcPort           => "src.port",               U64,  L3_L4,         ci = false;
    VlanId            => "vlan.id",                U64,  L3_L4,         ci = false;
    DnsValidProto     => "dns.valid_proto",        Bool, DNS,           ci = false;
    DnsAd             => "dns.ad",                 Bool, DNS,           ci = false;
    DnsCd             => "dns.cd",                 Bool, DNS,           ci = false;
    DnsDo             => "dns.do",                 Bool, DNS,           ci = false;
    DnsHasRrsig       => "dns.has_rrsig",          Bool, DNS,           ci = false;
    DnsQname          => "dns.qname",              Str,  DNS,           ci = true,  ds = Domain;
    DnsEtld1          => "dns.etld1",              Str,  DNS,           ci = true,  ds = Domain;
    DnsQtype          => "dns.qtype",              U64,  DNS,           ci = false;
    DnsRcode          => "dns.rcode",              U64,  DNS,           ci = false;
    DnsLabelMaxLen    => "dns.label_max_len",      U64,  DNS,           ci = false;
    DnsQnameLen       => "dns.qname_len",          U64,  DNS,           ci = false;
    HttpMethod        => "http.method",            Str,  HTTP,          ci = false;
    HttpHost          => "http.host",              Str,  HTTP,          ci = true,  ds = Domain;
    HttpUri           => "http.uri",               Str,  HTTP,          ci = false;
    HttpHostConflict  => "http.host_conflict",     Bool, HTTP,          ci = false;
    HttpClTeConflict  => "http.cl_te_conflict",    Bool, HTTP,          ci = false;
    HttpInvalidCtl    => "http.invalid_ctl",       Bool, HTTP,          ci = false;
    HttpPathTraversal => "http.path_traversal",    Bool, HTTP,          ci = false;
    TlsSni            => "tls.sni",                Str,  TLS,           ci = true,  ds = Domain;
    TlsEtld1          => "tls.etld1",              Str,  TLS,           ci = true,  ds = Domain;
    TlsAlpn           => "tls.alpn",               Str,  TLS,           ci = false;
    TlsJa4            => "tls.ja4",                Str,  TLS,           ci = false, ds = Ja4;
    TlsHasSni         => "tls.has_sni",            Bool, TLS,           ci = false;
    TlsHasEch         => "tls.has_ech",            Bool, TLS,           ci = false;
    FetYes            => "fet.yes",                Bool, FET,           ci = false;
    TcpOverlap        => "evasion.tcp_overlap",    Bool, TCP_OVERLAP,   ci = false;
    DpiTruncated      => "dpi.truncated",          Bool, DPI_TRUNCATED, ci = false;
    DnsCacheHit       => "dns.cache_hit",          Bool, DNS_CACHE_HIT, ci = false;
    DnsMismatch       => "dns.mismatch",           Bool, DNS_MISMATCH,  ci = false;
    QuicIsQuic        => "quic.is_quic",           Bool, QUIC,          ci = false;
    QuicVersion       => "quic.version",           U64,  QUIC,          ci = false;
    QuicIs0Rtt        => "quic.is_0rtt",           Bool, QUIC,          ci = false;
    QuicIsShortHeader => "quic.is_short_header",   Bool, QUIC,          ci = false;
    QuicMigrated      => "quic.migrated",          Bool, QUIC,          ci = false;
    SshPresent        => "ssh.present",            Bool, SSH,           ci = false;
    SshVersion        => "ssh.version",            Str,  SSH,           ci = false;
    SshSoftware       => "ssh.software",           Str,  SSH,           ci = false;
    WgPresent         => "wg.present",             Bool, WIREGUARD,     ci = false;
    WgKind            => "wg.kind",                U64,  WIREGUARD,     ci = false;
    OvpnPresent       => "ovpn.present",           Bool, OPENVPN,       ci = false;
    OvpnOpcode        => "ovpn.opcode",            U64,  OPENVPN,       ci = false;
    OvpnIsControlReset => "ovpn.is_control_reset", Bool, OPENVPN,       ci = false;
    PluginMatched     => "plugin.matched",         Bool, PLUGIN,        ci = false;
    PluginProto       => "plugin.proto",           Str,  PLUGIN,        ci = true;
    PluginDetail      => "plugin.detail",          Str,  PLUGIN,        ci = false;
    PluginTag         => "plugin.tag",             U64,  PLUGIN,        ci = false;
    PluginAux         => "plugin.aux",             U64,  PLUGIN,        ci = false;
    TcpJa4t           => "tcp.ja4t",               Str,  JA4T,          ci = false, ds = Ja4;
    TcpWindow         => "tcp.window",             U64,  JA4T,          ci = false;
    TcpMss            => "tcp.mss",                U64,  JA4T,          ci = false;
    TcpWscale         => "tcp.wscale",             U64,  JA4T,          ci = false;
    NdpPresent        => "ndp.present",            Bool, NDP,           ci = false;
    NdpValidProto     => "ndp.valid_proto",        Bool, NDP,           ci = false;
    NdpType           => "ndp.type",               U64,  NDP,           ci = false;
    NdpRouterLifetime => "ndp.router_lifetime",    U64,  NDP,           ci = false;
    NdpRaManaged      => "ndp.ra_managed",         Bool, NDP,           ci = false;
    NdpRaOther        => "ndp.ra_other",           Bool, NDP,           ci = false;
    NdpNaRouter       => "ndp.na_router",          Bool, NDP,           ci = false;
    NdpNaOverride     => "ndp.na_override",        Bool, NDP,           ci = false;
    NdpHasSlaac       => "ndp.has_slaac",          Bool, NDP,           ci = false;
    NdpHasRdnss       => "ndp.has_rdnss",          Bool, NDP,           ci = false;
    NdpMacMismatch    => "ndp.mac_mismatch",       Bool, NDP,           ci = false;
    NdpLinkMac        => "ndp.link_mac",           Str,  NDP,           ci = true;
    NdpTargetIp       => "ndp.target_ip",          Ip,   NDP,           ci = false;
    TunnelPresent     => "tunnel.present",         Bool, TUNNEL,        ci = false;
    TunnelDepth       => "tunnel.depth",           U64,  TUNNEL,        ci = false;
    TunnelProto       => "tunnel.proto",           U64,  TUNNEL,        ci = false;
    TunnelGreKey      => "tunnel.gre_key",         U64,  TUNNEL,        ci = false;
    TunnelHasGreKey   => "tunnel.has_gre_key",     Bool, TUNNEL,        ci = false;
    TunnelOuterSrcIp  => "tunnel.outer_src_ip",    Ip,   TUNNEL,        ci = false;
    TunnelOuterDstIp  => "tunnel.outer_dst_ip",    Ip,   TUNNEL,        ci = false;
}

/// Zero-boxing view over extracted packet/flow facts implemented by callers.
pub trait FactView {
    /// Returns the value of a boolean field.
    fn get_bool(&self, field: FieldId) -> bool;

    /// Returns the value of an unsigned integer field.
    fn get_u64(&self, field: FieldId) -> u64;

    /// Returns the borrowed slice of a string field.
    fn get_str(&self, field: FieldId) -> &str;

    /// Returns a non-metadata IP fact when present. Unspecified addresses are valid facts.
    fn get_ip(&self, _field: FieldId) -> Option<IpAddr> {
        None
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
        addr: IpAddr,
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
    pub cidr_pool: Vec<IpCidr>,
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

pub fn push_cidr_list(arena: &mut ExprArena, values: &[IpCidr]) -> Range<usize> {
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
    pub needed_facts: FactMask,
    pub root_expr: Option<u32>,
    pub max_packets: u32,
    pub max_bytes: u32,
    src_cidrs: Vec<IpCidr>,
    dst_cidrs: Vec<IpCidr>,
    ip_protos: Vec<u8>,
    dst_ports: Vec<PortRange>,
}

pub fn new_compiled_rule(
    index: usize,
    spec: &RuleSpec,
    needed_facts: FactMask,
    root_expr: Option<u32>,
    src_cidrs: Vec<IpCidr>,
    dst_cidrs: Vec<IpCidr>,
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

pub fn rule_src_cidrs(rule: &CompiledRule) -> &[IpCidr] {
    &rule.src_cidrs
}

pub fn rule_dst_cidrs(rule: &CompiledRule) -> &[IpCidr] {
    &rule.dst_cidrs
}

pub fn rule_ip_protos(rule: &CompiledRule) -> &[u8] {
    &rule.ip_protos
}

pub fn rule_dst_ports(rule: &CompiledRule) -> &[PortRange] {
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
            .any(|range| range.contains(meta.dst_port));
    if !port_ok {
        return false;
    }
    let src_ok = rule.src_cidrs.is_empty()
        || rule
            .src_cidrs
            .iter()
            .any(|cidr| cidr.contains(meta.ips.src()));
    if !src_ok {
        return false;
    }
    rule.dst_cidrs.is_empty()
        || rule
            .dst_cidrs
            .iter()
            .any(|cidr| cidr.contains(meta.ips.dst()))
}
