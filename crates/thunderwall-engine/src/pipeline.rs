//! Deterministic L1 packet inspection pipeline shared by offline replay and live workers.

use std::collections::HashSet;
use std::sync::Arc;

use thunderwall_common::{
    CanonicalFlowKey, EVASION_SIGNAL_DNS_INVALID_PROTO, EVASION_SIGNAL_DNS_MISMATCH,
    EVASION_SIGNAL_DPI_TRUNCATED, EVASION_SIGNAL_HTTP_CL_TE_CONFLICT,
    EVASION_SIGNAL_HTTP_HOST_CONFLICT, EVASION_SIGNAL_HTTP_INVALID_CTL,
    EVASION_SIGNAL_HTTP_PATH_TRAVERSAL, EVASION_SIGNAL_NDP_MAC_MISMATCH,
    EVASION_SIGNAL_TCP_OVERLAP, FACT_DNS, FACT_DNS_CACHE_HIT, FACT_DNS_MISMATCH,
    FACT_DPI_TRUNCATED, FACT_FET, FACT_HTTP, FACT_JA4T, FACT_L3_L4, FACT_NDP, FACT_OPENVPN,
    FACT_PLUGIN, FACT_QUIC, FACT_SSH, FACT_TCP_OVERLAP, FACT_TLS, FACT_TUNNEL, FACT_WIREGUARD,
};
use thunderwall_dpi::flow::FlowEntry;
use thunderwall_dpi::flow_slab::{FlowSlab, Stage2Slab};
use thunderwall_dpi::hash::{extract_etld1, fnv1a_64, fnv1a_64_ascii_lower};
use thunderwall_dpi::parsers::dns::{DnsFacts, parse_dns, parse_dns_tcp};
use thunderwall_dpi::parsers::http::{HttpFacts, HttpParseStatus, parse_http1_request};
use thunderwall_dpi::parsers::ja4t::{Ja4tFacts, parse_ja4t};
use thunderwall_dpi::parsers::ndp::{NdpFacts, parse_ndp};
use thunderwall_dpi::parsers::quic::{
    QuicCryptoReasm, QuicInitialOutcome, QuicLongHeader, QuicPacketKind, classify_quic_packet,
    is_quic_short_header, parse_quic_long_header,
};
use thunderwall_dpi::parsers::tls::{TlsParseStatus, TlsScratch, parse_tls_client_hello_buffered};
use thunderwall_dpi::parsers::tunnels::{
    OpenVpnFacts, SshFacts, WireGuardKind, parse_openvpn_outer, parse_ssh_banner,
    parse_wireguard_outer,
};
use thunderwall_dpi::quic_cid::{
    DEFAULT_QUIC_CID_CAPACITY, DEFAULT_QUIC_CID_TTL_SEC, QUIC_MAX_CID_LEN, QuicCidEntry,
    QuicCidKey, QuicCidTable,
};
use thunderwall_dpi::reasm::{DEFAULT_MAX_FLOW_BYTES, ReasmError, ReasmSlab, ReasmStream};
use thunderwall_dpi::{
    AppPluginDispatcher, AppPluginFacts, AppPluginInput, AppPluginStatus, DnsCache, DnsEntry,
    classify_fet,
};
use thunderwall_io::parse::{
    IP_PROTO_TCP, IP_PROTO_UDP, ParsedFrame, ParsedIp, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN,
    TunnelMeta, parse_frame,
};
use thunderwall_io::{IoError, PacketIo};
use thunderwall_policy::{
    FactView, FieldId, LiveDataSetStore, PacketMeta, PolicySnapshot, RuleAction, RuleMode,
};

const NONE_IDX: u32 = u32::MAX;
const NO_MATCHED_RULE: u32 = u32::MAX;
const FLOW_DECIDED: u32 = 1 << 0;
const FLOW_ACTION_ALLOW: u32 = 1 << 1;
const FLOW_ACTION_DROP: u32 = 1 << 2;
const FLOW_MODE_SHADOW: u32 = 1 << 3;
const FLOW_ALLOW_PENDING: u32 = 1 << 4;
const FLOW_KEEPALIVE_HTTP: u32 = 1 << 5;
const FLOW_HTTP_INIT_FWD: u32 = 1 << 6;

/// Configuration for [`InspectionPipeline`].
#[derive(Clone, Debug)]
pub struct PipelineConfig {
    /// Fixed capacity of `FlowSlab` (128B `FlowEntry` records).
    pub flow_capacity: usize,
    /// Fixed capacity of `Stage2Slab` (192B `Stage2State` records) and paired `ReasmStream` slots.
    pub stage2_capacity: usize,
    /// Total 1 KiB pages allocated in `ReasmSlab`.
    pub reasm_pages: usize,
    /// Optional per-source page quota inside `ReasmSlab`.
    pub max_pages_per_source: Option<usize>,
    /// Number of 4-way sets in `DnsCache` (must be a non-zero power of two).
    pub dns_cache_sets: usize,
    /// Seed for `DnsCache` hashing.
    pub dns_cache_seed: u64,
    /// Fixed capacity of the pending DNS query table (evicts expired/oldest when full).
    pub pending_dns_capacity: usize,
    /// Trusted DNS resolver addresses (empty = accept only matching in-flight queries).
    pub trusted_dns_servers: HashSet<[u8; 16]>,
    /// When `true`, extract TLS/QUIC `SNI`, `eTLD+1`, and `JA4` fingerprints on allowed flows even
    /// when no policy rule requests `FACT_TLS`, enabling retroactive SNI/JA4 eviction after hot
    /// policy swaps. Defaults to `false` to preserve strict lazy-DPI behavior.
    pub eager_tls_fingerprints: bool,
    /// When `true`, tag clear-text prefixes (`TLS`/`HTTP`/`SSH`) and run bounded `FET`
    /// classification (first 256B) for telemetry export on otherwise unknown flows. Defaults to
    /// `false` to preserve strict lazy-DPI behavior.
    pub eager_fet_telemetry: bool,
    /// Fixed capacity of the L1 QUIC Server CID (and blocked ODCID) cache.
    pub quic_cid_capacity: usize,
    /// Lazy expiry TTL (seconds) for entries stored in `QuicCidTable`.
    pub quic_cid_ttl_sec: u32,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            flow_capacity: 4_096,
            stage2_capacity: 1_024,
            reasm_pages: 4_096,
            max_pages_per_source: Some(64),
            dns_cache_sets: 1_024,
            dns_cache_seed: 0x517c_c1b7_2722_0a95,
            pending_dns_capacity: 4_096,
            trusted_dns_servers: HashSet::new(),
            eager_tls_fingerprints: false,
            eager_fet_telemetry: false,
            quic_cid_capacity: DEFAULT_QUIC_CID_CAPACITY,
            quic_cid_ttl_sec: DEFAULT_QUIC_CID_TTL_SEC,
        }
    }
}

/// Decision emitted for a single evaluated flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)]
pub struct FlowDecision {
    pub flow_key: CanonicalFlowKey,
    pub action: RuleAction,
    pub mode: RuleMode,
    pub matched_rule_id: Option<usize>,
    pub facts_requested: u32,
    pub tls_has_ech: bool,
    pub dns_valid_proto: bool,
    pub fet_yes: bool,
    pub tcp_overlap: bool,
    pub dpi_truncated: bool,
    pub sni_hash: u64,
    pub etld1_hash: u64,
    pub dns_qname_hash: u64,
    pub dns_etld1_hash: u64,
    pub ja4_hash: u64,
    pub ja4t_hash: u32,
    pub app_proto_id: u16,
    pub dns_qtype: u16,
    pub dns_label_max_len: u8,
    pub dns_rcode: u8,
    /// `true` when the deciding packet traveled from `flow_key.ep0` to `flow_key.ep1`.
    pub src_is_ep0: bool,
    /// Bitmask of `thunderwall_common::EVASION_SIGNAL_*` flags observed on this decision.
    pub evasion_signals: u32,
}

impl FlowDecision {
    /// Returns the deciding packet's directional endpoints `(src_ip, dst_ip, src_port, dst_port)`.
    #[inline]
    pub const fn directional_endpoints(&self) -> ([u8; 16], [u8; 16], u16, u16) {
        if self.src_is_ep0 {
            (
                self.flow_key.ep0_ip,
                self.flow_key.ep1_ip,
                self.flow_key.ep0_port,
                self.flow_key.ep1_port,
            )
        } else {
            (
                self.flow_key.ep1_ip,
                self.flow_key.ep0_ip,
                self.flow_key.ep1_port,
                self.flow_key.ep0_port,
            )
        }
    }
}

/// Forwarding verdict for one inspected frame on the live path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketVerdict {
    /// Transmit the frame to the peer port (allowed, still undecided, or shadow-mode).
    Forward,
    /// Discard the frame (enforced drop, malformed, bad checksum, or unreassembled fragment).
    Drop,
    /// Discard without deciding the flow (QUIC `0-RTT` before the Initial is classified);
    /// the sender retransmits once the handshake completes.
    Hold,
}

/// Hint that a flow reached its final enforced decision on this frame and can be
/// mirrored into the L0 `ALLOW_FLOW_MAP` / `BLOCK_FLOW_MAP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowOffload {
    pub flow_key: CanonicalFlowKey,
    /// Only [`RuleAction::Allow`] or [`RuleAction::Drop`].
    pub action: RuleAction,
    pub decision: FlowDecision,
}

/// Result of [`InspectionPipeline::inspect_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketOutcome {
    pub verdict: PacketVerdict,
    /// `Some` only once per tracked flow: immediately on enforced `Drop` (except stateless
    /// orphan QUIC 1-RTT drops) or migrated QUIC `Allow`, on the peer-confirming frame for
    /// non-HTTP TCP and QUIC Initial `Allow`, and never on `Shadow` or HTTP/1.x keep-alive `Allow`
    /// flows.
    pub offload: Option<FlowOffload>,
}

impl PacketOutcome {
    const fn forward() -> Self {
        Self {
            verdict: PacketVerdict::Forward,
            offload: None,
        }
    }

    const fn drop() -> Self {
        Self {
            verdict: PacketVerdict::Drop,
            offload: None,
        }
    }
}

/// Summary counters produced by [`InspectionPipeline::run_io`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PipelineReport {
    pub total_packets: u64,
    pub arp_frames: u64,
    pub dropped_malformed: u64,
    pub dropped_bad_csum: u64,
    pub ip_fragments: u64,
    pub pending_segments: u64,
    pub reasm_pool_exhausted: u64,
    pub flow_evictions: u64,
    pub dns_cache_inserts: u64,
    pub pending_dns_evictions: u64,
    /// Number of QUIC `0-RTT` datagrams intercepted before an Initial decision (held without
    /// emitting `Allow`, or explicitly dropped when a `FACT_QUIC` `Drop` rule matches).
    pub quic_0rtt_held: u64,
    pub decisions: Vec<FlowDecision>,
}

type PendingDnsKey = ([u8; 16], u16, u16);

#[derive(Clone, Copy)]
struct PendingDnsQuery {
    qname_hash: u64,
    expire_sec: u32,
}

#[derive(Clone, Copy)]
struct PendingDnsSlot {
    key: PendingDnsKey,
    qname_hash: u64,
    expire_sec: u32,
    prev: u32,
    next: u32,
}

impl Default for PendingDnsSlot {
    fn default() -> Self {
        Self {
            key: ([0u8; 16], 0, 0),
            qname_hash: 0,
            expire_sec: 0,
            prev: NONE_IDX,
            next: NONE_IDX,
        }
    }
}

/// Fixed-capacity, zero-allocation-after-init pending DNS query table using open addressing
/// with backward-shift deletion and an intrusive recency list (oldest at tail, newest at head).
struct PendingDnsTable {
    slots: Box<[PendingDnsSlot]>,
    index_slots: Box<[u32]>,
    index_mask: usize,
    free_list: Box<[u32]>,
    free_top: usize,
    len: usize,
    head: u32,
    tail: u32,
}

impl PendingDnsTable {
    fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "PendingDnsTable capacity must be at least 1");
        assert!(
            capacity <= (u32::MAX - 1) as usize,
            "PendingDnsTable capacity exceeds u32 index space"
        );
        let index_len = capacity
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .expect("PendingDnsTable index size overflow");
        let slots = vec![PendingDnsSlot::default(); capacity].into_boxed_slice();
        let index_slots = vec![NONE_IDX; index_len].into_boxed_slice();
        let free_list: Box<[u32]> = (0..capacity).rev().map(|idx| idx as u32).collect();
        Self {
            slots,
            index_slots,
            index_mask: index_len - 1,
            free_list,
            free_top: capacity,
            len: 0,
            head: NONE_IDX,
            tail: NONE_IDX,
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        self.len
    }

    /// Inserts or refreshes `key`. Returns `true` if a live (unexpired) entry was evicted.
    fn insert(
        &mut self,
        key: PendingDnsKey,
        qname_hash: u64,
        expire_sec: u32,
        now_sec: u32,
    ) -> bool {
        if let Some(pos) = self.find_index_pos(&key) {
            let idx = self.index_slots[pos];
            self.slots[idx as usize].qname_hash = qname_hash;
            self.slots[idx as usize].expire_sec = expire_sec;
            if self.head != idx {
                self.unlink(idx);
                self.push_front(idx);
            }
            return false;
        }

        let (idx, evicted_live) = if self.free_top > 0 {
            self.free_top -= 1;
            (self.free_list[self.free_top], false)
        } else {
            let victim_idx = self.tail;
            debug_assert_ne!(victim_idx, NONE_IDX);
            let victim = self.slots[victim_idx as usize];
            let evicted_live = victim.expire_sec >= now_sec;
            let victim_pos = self
                .find_index_pos(&victim.key)
                .expect("evicted PendingDnsTable slot missing from index");
            self.remove_from_index(victim_pos);
            self.unlink(victim_idx);
            self.len -= 1;
            (victim_idx, evicted_live)
        };

        self.slots[idx as usize] = PendingDnsSlot {
            key,
            qname_hash,
            expire_sec,
            prev: NONE_IDX,
            next: NONE_IDX,
        };
        self.len += 1;
        self.insert_into_index(idx, &key);
        self.push_front(idx);
        evicted_live
    }

    fn remove(&mut self, key: &PendingDnsKey) -> Option<PendingDnsQuery> {
        let pos = self.find_index_pos(key)?;
        let idx = self.index_slots[pos];
        let slot = self.slots[idx as usize];
        self.remove_from_index(pos);
        self.unlink(idx);
        self.slots[idx as usize] = PendingDnsSlot::default();
        self.free_list[self.free_top] = idx;
        self.free_top += 1;
        self.len -= 1;
        Some(PendingDnsQuery {
            qname_hash: slot.qname_hash,
            expire_sec: slot.expire_sec,
        })
    }

    #[inline]
    fn bucket_for_key(&self, key: &PendingDnsKey) -> usize {
        (hash_pending_dns_key(key) as usize) & self.index_mask
    }

    fn find_index_pos(&self, key: &PendingDnsKey) -> Option<usize> {
        let mut pos = self.bucket_for_key(key);
        loop {
            let slot_idx = self.index_slots[pos];
            if slot_idx == NONE_IDX {
                return None;
            }
            if &self.slots[slot_idx as usize].key == key {
                return Some(pos);
            }
            pos = (pos + 1) & self.index_mask;
        }
    }

    fn insert_into_index(&mut self, slot_idx: u32, key: &PendingDnsKey) {
        let mut pos = self.bucket_for_key(key);
        loop {
            if self.index_slots[pos] == NONE_IDX {
                self.index_slots[pos] = slot_idx;
                return;
            }
            pos = (pos + 1) & self.index_mask;
        }
    }

    fn remove_from_index(&mut self, mut hole: usize) {
        let mask = self.index_mask;
        let mut next = (hole + 1) & mask;
        loop {
            let slot_idx = self.index_slots[next];
            if slot_idx == NONE_IDX {
                self.index_slots[hole] = NONE_IDX;
                return;
            }
            let ideal = self.bucket_for_key(&self.slots[slot_idx as usize].key);
            let dist_next = next.wrapping_sub(ideal) & mask;
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            if dist_hole < dist_next {
                self.index_slots[hole] = slot_idx;
                hole = next;
            }
            next = (next + 1) & mask;
        }
    }

    fn push_front(&mut self, idx: u32) {
        let slot = &mut self.slots[idx as usize];
        slot.prev = NONE_IDX;
        slot.next = self.head;
        if self.head == NONE_IDX {
            self.tail = idx;
        } else {
            self.slots[self.head as usize].prev = idx;
        }
        self.head = idx;
    }

    fn unlink(&mut self, idx: u32) {
        let prev = self.slots[idx as usize].prev;
        let next = self.slots[idx as usize].next;
        if prev == NONE_IDX {
            self.head = next;
        } else {
            self.slots[prev as usize].next = next;
        }
        if next == NONE_IDX {
            self.tail = prev;
        } else {
            self.slots[next as usize].prev = prev;
        }
        let slot = &mut self.slots[idx as usize];
        slot.prev = NONE_IDX;
        slot.next = NONE_IDX;
    }
}

#[inline]
fn hash_pending_dns_key(key: &PendingDnsKey) -> u64 {
    let mut buf = [0u8; 20];
    buf[..16].copy_from_slice(&key.0);
    buf[16..18].copy_from_slice(&key.1.to_ne_bytes());
    buf[18..20].copy_from_slice(&key.2.to_ne_bytes());
    fnv1a_64(&buf)
}

/// Zero-allocation, 100% safe fact view bridging `thunderwall-dpi` into `thunderwall-policy`.
#[expect(clippy::struct_excessive_bools)]
struct LiveFactView<'a, 'd> {
    datasets: Option<&'d LiveDataSetStore>,
    dns: Option<DnsFacts<'a>>,
    http: Option<HttpFacts<'a>>,
    tls_has_sni: bool,
    tls_has_ech: bool,
    tls_sni_buf: [u8; 255],
    tls_sni_len: usize,
    tls_alpn_buf: [u8; 255],
    tls_alpn_len: usize,
    tls_ja4_buf: [u8; 36],
    has_ja4: bool,
    fet_yes: bool,
    tcp_overlap: bool,
    dpi_truncated: bool,
    dns_cache_hit: bool,
    dns_mismatch: bool,
    quic_is_quic: bool,
    quic_version: u32,
    quic_is_0rtt: bool,
    quic_is_short_header: bool,
    quic_migrated: bool,
    ssh: Option<SshFacts<'a>>,
    wg_kind: Option<WireGuardKind>,
    ovpn: Option<OpenVpnFacts>,
    plugin: Option<AppPluginFacts>,
    ja4t: Option<Ja4tFacts>,
    ndp: NdpFacts,
    tunnel: TunnelMeta,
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
    fn tls_sni(&self) -> Option<&str> {
        if self.tls_sni_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.tls_sni_buf[..self.tls_sni_len]).ok()
        }
    }

    fn tls_alpn(&self) -> Option<&str> {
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

#[derive(Clone, Copy)]
#[expect(
    clippy::large_enum_variant,
    reason = "kept inline in pre-allocated slab slice to guarantee zero heap allocation on the hot path"
)]
enum PendingAllow {
    Tcp(PendingTcpAllow),
    Quic(PendingQuicAllow),
}

impl PendingAllow {
    const fn decision(&self) -> &FlowDecision {
        match self {
            Self::Tcp(pending) => &pending.decision,
            Self::Quic(pending) => &pending.decision,
        }
    }
}

#[derive(Clone, Copy)]
struct PendingTcpAllow {
    decision: FlowDecision,
    expected_ack: u32,
    initiator_is_forward: bool,
}

#[derive(Clone, Copy)]
struct PendingQuicAllow {
    decision: FlowDecision,
    initiator_is_forward: bool,
    version: u32,
    server_ip: [u8; 16],
    server_port: u16,
    ip_version: u8,
    client_scid: [u8; QUIC_MAX_CID_LEN],
    client_scid_len: u8,
    saved: QuicCidEntry,
}

#[derive(Clone, Copy)]
struct UdpOutcome {
    confirmed_allow: Option<FlowOffload>,
    stateless_drop: bool,
}

impl UdpOutcome {
    const fn none() -> Self {
        Self {
            confirmed_allow: None,
            stateless_drop: false,
        }
    }
}

/// Single-worker L1 packet inspection pipeline.
pub struct InspectionPipeline {
    policy: PolicySnapshot,
    datasets: Arc<LiveDataSetStore>,
    eager_tls_fingerprints: bool,
    eager_fet_telemetry: bool,
    eager_quic: QuicCryptoReasm,
    quic_cids: QuicCidTable,
    flows: FlowSlab,
    pending_allows: Box<[Option<PendingAllow>]>,
    flow_ja4t: Box<[Option<Ja4tFacts>]>,
    flow_tunnel_hash: Box<[u64]>,
    stage2: Stage2Slab,
    reasm: ReasmSlab,
    reasm_streams: Box<[ReasmStream]>,
    quic_reasms: Box<[QuicCryptoReasm]>,
    quic_active: Box<[bool]>,
    dns_cache: DnsCache,
    trusted_dns_servers: HashSet<[u8; 16]>,
    pending_dns: PendingDnsTable,
    scratch: Box<[u8]>,
    tls_scratch: TlsScratch,
    plugin_dispatcher: Option<Box<dyn AppPluginDispatcher>>,
}

impl std::fmt::Debug for InspectionPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectionPipeline")
            .field("rules", &self.policy.rule_count())
            .field("active_flows", &self.flows.len())
            .field("free_stage2_slots", &self.stage2.free_count())
            .field("free_reasm_pages", &self.reasm.free_pages())
            .field("pending_dns_len", &self.pending_dns.len())
            .field("dns_cache", &self.dns_cache)
            .finish_non_exhaustive()
    }
}

impl InspectionPipeline {
    /// Creates a new offline pipeline backed by `policy` and `config`.
    pub fn new(policy: PolicySnapshot, config: &PipelineConfig) -> Self {
        let flows = FlowSlab::new(config.flow_capacity);
        let pending_allows = vec![None; config.flow_capacity].into_boxed_slice();
        let flow_ja4t = vec![None; config.flow_capacity].into_boxed_slice();
        let flow_tunnel_hash = vec![0u64; config.flow_capacity].into_boxed_slice();
        let stage2 = Stage2Slab::new(config.stage2_capacity);
        let reasm = ReasmSlab::with_limits(
            config.reasm_pages,
            DEFAULT_MAX_FLOW_BYTES,
            config.max_pages_per_source,
        );
        let reasm_streams = vec![ReasmStream::new(); config.stage2_capacity].into_boxed_slice();
        let quic_reasms = vec![QuicCryptoReasm::new(); config.stage2_capacity].into_boxed_slice();
        let quic_active = vec![false; config.stage2_capacity].into_boxed_slice();
        let dns_cache = DnsCache::new(config.dns_cache_sets, config.dns_cache_seed);
        let pending_dns = PendingDnsTable::new(config.pending_dns_capacity);
        Self {
            policy,
            datasets: Arc::new(LiveDataSetStore::default()),
            eager_tls_fingerprints: config.eager_tls_fingerprints,
            eager_fet_telemetry: config.eager_fet_telemetry,
            eager_quic: QuicCryptoReasm::new(),
            quic_cids: QuicCidTable::new(config.quic_cid_capacity, config.quic_cid_ttl_sec),
            flows,
            pending_allows,
            flow_ja4t,
            flow_tunnel_hash,
            stage2,
            reasm,
            reasm_streams,
            quic_reasms,
            quic_active,
            dns_cache,
            trusted_dns_servers: config.trusted_dns_servers.clone(),
            pending_dns,
            scratch: vec![0u8; DEFAULT_MAX_FLOW_BYTES].into_boxed_slice(),
            tls_scratch: TlsScratch::new(),
            plugin_dispatcher: None,
        }
    }

    /// Installs or removes an optional zero-dep [`AppPluginDispatcher`] (e.g., `thunderwall-wasm`).
    pub fn set_plugin_dispatcher(&mut self, dispatcher: Option<Box<dyn AppPluginDispatcher>>) {
        self.plugin_dispatcher = dispatcher;
    }

    /// Removes `key` from `FlowSlab` and releases any attached `Stage2Slab` / QUIC slot so a
    /// confirmed TCP 5-tuple reuse undergoes fresh DPI inspection.
    pub fn reset_flow(&mut self, key: &CanonicalFlowKey) -> bool {
        let removed_slot = self.flows.index_of(key);
        let Some(removed) = self.flows.remove(key) else {
            return false;
        };
        if let Some(slot) = removed_slot {
            self.flow_ja4t[slot as usize] = None;
            self.flow_tunnel_hash[slot as usize] = 0;
            if let Some(dispatcher) = self.plugin_dispatcher.as_deref_mut() {
                dispatcher.reset_flow(slot as usize);
            }
        }
        self.release_stage2_slot(removed.hot.stage2_idx);
        if (removed.hot.flags & FLOW_ALLOW_PENDING) != 0 {
            for slot in &mut *self.pending_allows {
                if slot
                    .as_ref()
                    .is_some_and(|pending| pending.decision().flow_key == *key)
                {
                    *slot = None;
                    break;
                }
            }
        }
        true
    }

    /// Returns a reference to the currently active [`PolicySnapshot`].
    #[inline]
    pub const fn policy(&self) -> &PolicySnapshot {
        &self.policy
    }

    /// Returns a reference to the currently active [`LiveDataSetStore`].
    #[inline]
    pub const fn datasets(&self) -> &Arc<LiveDataSetStore> {
        &self.datasets
    }

    /// Replaces the active Stage 1 live `DOMAIN`/`JA4` dataset snapshot without recompiling rules.
    pub fn replace_datasets(&mut self, datasets: Arc<LiveDataSetStore>) {
        self.datasets = datasets;
    }

    /// Atomically replaces the active [`PolicySnapshot`] and invalidates all in-flight pre-ACK
    /// `ALLOW` decisions computed under the previous snapshot.
    ///
    /// Returns the superseded [`PolicySnapshot`]. Clearing both `pending_allows` and the matching
    /// `FlowSlab` decision flags guarantees a stale pre-ACK `ALLOW` can never be promoted to
    /// `FlowOffload::Allow` after a stricter policy is installed, and ensures subsequent packets
    /// on those flows are re-evaluated against the new snapshot. Already-confirmed flows are left
    /// untouched so Core 0 eviction handles them without a thundering herd.
    pub fn replace_policy(&mut self, policy: PolicySnapshot) -> PolicySnapshot {
        let old = std::mem::replace(&mut self.policy, policy);
        for slot in &mut *self.pending_allows {
            let Some(pending) = slot.take() else {
                continue;
            };
            let stage2_to_release = self
                .flows
                .get_mut(&pending.decision().flow_key)
                .map(|entry| {
                    if (entry.hot.flags & FLOW_ALLOW_PENDING) == 0 {
                        return NONE_IDX;
                    }
                    // Clear FLOW_DECIDED and decision metadata alongside FLOW_ALLOW_PENDING so
                    // subsequent packets re-evaluate under the new snapshot instead of inheriting
                    // the superseded ALLOW decision.
                    entry.hot.flags &= !(FLOW_ALLOW_PENDING
                        | FLOW_DECIDED
                        | FLOW_ACTION_ALLOW
                        | FLOW_ACTION_DROP
                        | FLOW_MODE_SHADOW);
                    entry.hot.eval_cursor = 0;
                    entry.meta.sni_hash = 0;
                    entry.meta.etld1_hash = 0;
                    entry.meta.ja4_hash = 0;
                    std::mem::replace(&mut entry.hot.stage2_idx, NONE_IDX)
                });
            if let Some(stage2_idx) = stage2_to_release {
                release_stage2_slot_parts(
                    stage2_idx,
                    &mut self.stage2,
                    &mut self.reasm,
                    &mut self.reasm_streams,
                    &mut self.quic_reasms,
                    &mut self.quic_active,
                );
            }
        }
        old
    }

    /// Returns the number of live flows currently stored in `FlowSlab`.
    #[inline]
    pub const fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Returns a live `FlowEntry` by canonical flow key for inspection/tests.
    #[inline]
    pub fn flow_entry(&self, key: &CanonicalFlowKey) -> Option<&FlowEntry> {
        self.flows.get(key)
    }

    /// Returns `true` when `key` currently holds a deferred `PendingAllow` awaiting peer confirmation.
    #[inline]
    pub fn is_flow_allow_pending(&self, key: &CanonicalFlowKey) -> bool {
        self.flows
            .get(key)
            .is_some_and(|e| (e.hot.flags & FLOW_ALLOW_PENDING) != 0)
    }

    /// Returns the number of in-flight DNS queries currently tracked in `PendingDnsTable`.
    #[inline]
    pub const fn pending_dns_len(&self) -> usize {
        self.pending_dns.len()
    }

    /// Returns the number of free `Stage2Slab` slots available for pending TCP flows.
    #[inline]
    pub const fn free_stage2_slots(&self) -> usize {
        self.stage2.free_count()
    }

    /// Returns the number of free 1 KiB pages available in `ReasmSlab`.
    #[inline]
    pub const fn free_reasm_pages(&self) -> usize {
        self.reasm.free_pages()
    }

    /// Replays all packets from `io` until EOF and returns the deterministic report.
    ///
    /// # Errors
    /// Propagates [`IoError`] returned by `io.next_packet()`.
    pub fn run_io<I: PacketIo>(&mut self, io: &mut I) -> Result<PipelineReport, IoError> {
        let mut report = PipelineReport::default();
        while let Some(view) = io.next_packet()? {
            report.total_packets += 1;
            let now_sec = (view.timestamp_ns / 1_000_000_000) as u32;
            let _ = self.process_frame(view.frame, now_sec, &mut report);
        }
        Ok(report)
    }

    /// Inspects one live frame and returns its forwarding verdict plus an optional L0 offload hint.
    ///
    /// Callers should `report.decisions.clear()` between frames: every decided frame appends a
    /// [`FlowDecision`] and the vector is otherwise unbounded.
    pub fn inspect_frame(
        &mut self,
        frame: &[u8],
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        report.total_packets += 1;
        self.process_frame(frame, now_sec, report)
    }

    #[inline]
    fn flow_flags(&self, key: &CanonicalFlowKey) -> u32 {
        self.flows.get(key).map_or(0, |e| e.hot.flags)
    }

    #[expect(clippy::too_many_lines)]
    fn process_frame(
        &mut self,
        frame: &[u8],
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> PacketOutcome {
        let Ok(parsed) = parse_frame(frame) else {
            report.dropped_malformed += 1;
            return PacketOutcome::drop();
        };

        let pkt = match parsed {
            ParsedFrame::Arp(_) => {
                report.arp_frames += 1;
                return PacketOutcome::forward();
            }
            ParsedFrame::Ip(ip) => ip,
        };

        // Drop desync / bad-checksum decoys before any DPI or AllowFlowMap insertion.
        if !pkt.csum_valid {
            report.dropped_bad_csum += 1;
            return PacketOutcome::drop();
        }
        if pkt.is_fragment {
            report.ip_fragments += 1;
            return PacketOutcome::drop();
        }

        let meta = packet_meta_from_parsed(&pkt);
        let is_dns = pkt.ip_proto == IP_PROTO_UDP && (pkt.dst_port == 53 || pkt.src_port == 53);
        let tracked = pkt.ip_proto == IP_PROTO_TCP || (pkt.ip_proto == IP_PROTO_UDP && !is_dns);
        let cur_tunnel_hash = tunnel_identity_hash(&pkt.tunnel);
        let decisions_before = report.decisions.len();
        let zero_rtt_before = report.quic_0rtt_held;

        let tunnel_collision = tracked
            && self
                .flows
                .index_of(&pkt.flow_key)
                .is_some_and(|idx| self.flow_tunnel_hash[idx as usize] != cur_tunnel_hash);
        if tunnel_collision {
            // Do not read or mutate the cached FlowSlab entry owned by a different outer tunnel
            // context (or untunneled flow); evaluate this frame statelessly without L0 offload.
            let is_tcp = pkt.ip_proto == IP_PROTO_TCP;
            let is_syn_no_payload = is_tcp && pkt.l4_payload.is_empty();
            let pre_ja4t = if is_tcp
                && (pkt.tcp_flags & (TCP_SYN | TCP_ACK | TCP_RST)) == TCP_SYN
                && (self.policy.all_needed_facts() & FACT_JA4T) != 0
            {
                parse_ja4t(pkt.tcp_flags, pkt.tcp_window, pkt.tcp_options)
            } else {
                None
            };
            let _ = evaluate_packet(
                &self.policy,
                &self.datasets,
                self.eager_tls_fingerprints,
                self.eager_fet_telemetry,
                &mut self.eager_quic,
                &self.dns_cache,
                &mut self.tls_scratch,
                None,
                self.plugin_dispatcher.as_deref_mut(),
                None,
                &pkt,
                &meta,
                pkt.l4_payload,
                is_tcp,
                false,
                false,
                is_syn_no_payload,
                None,
                pre_ja4t,
                None,
                now_sec,
                report,
            );
            let enforced_drop = report
                .decisions
                .get(decisions_before..)
                .and_then(<[FlowDecision]>::last)
                .is_some_and(|d| d.action == RuleAction::Drop && d.mode == RuleMode::Enforce);
            return if enforced_drop {
                PacketOutcome::drop()
            } else {
                PacketOutcome::forward()
            };
        }

        let flags_before = if tracked {
            self.flow_flags(&pkt.flow_key)
        } else {
            0
        };

        let (confirmed_allow, stateless_drop) = if pkt.ip_proto == IP_PROTO_UDP {
            let udp = self.process_udp(&pkt, &meta, cur_tunnel_hash, now_sec, report);
            (udp.confirmed_allow, udp.stateless_drop)
        } else if pkt.ip_proto == IP_PROTO_TCP {
            (
                self.process_tcp(&pkt, &meta, cur_tunnel_hash, now_sec, report),
                false,
            )
        } else {
            let _ = evaluate_packet(
                &self.policy,
                &self.datasets,
                self.eager_tls_fingerprints,
                self.eager_fet_telemetry,
                &mut self.eager_quic,
                &self.dns_cache,
                &mut self.tls_scratch,
                None,
                self.plugin_dispatcher.as_deref_mut(),
                None,
                &pkt,
                &meta,
                pkt.l4_payload,
                false,
                false,
                false,
                false,
                None,
                None,
                None,
                now_sec,
                report,
            );
            (None, false)
        };

        if tracked {
            let flags_after = self.flow_flags(&pkt.flow_key);
            let mut outcome = tracked_outcome(
                flags_before,
                flags_after,
                confirmed_allow,
                stateless_drop,
                decisions_before,
                zero_rtt_before,
                report,
            );
            if pkt.tunnel.depth > 0 {
                // Keep decapsulated L3 tunnel traffic in L1 so outer/inner flows cannot hijack
                // or smuggle past L0 maps.
                outcome.offload = None;
            }
            outcome
        } else {
            let enforced_drop = report
                .decisions
                .get(decisions_before..)
                .and_then(<[FlowDecision]>::last)
                .is_some_and(|d| d.action == RuleAction::Drop && d.mode == RuleMode::Enforce);
            if enforced_drop {
                PacketOutcome::drop()
            } else {
                PacketOutcome::forward()
            }
        }
    }

    fn process_udp(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        cur_tunnel_hash: u64,
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> UdpOutcome {
        if pkt.dst_port == 53 || pkt.src_port == 53 {
            self.process_udp_dns(pkt, meta, now_sec, report);
            return UdpOutcome::none();
        }

        if let Some(flow_idx) = self.flows.index_of(&pkt.flow_key) {
            let flags = self
                .flows
                .get_by_idx(flow_idx)
                .expect("indexed flow slot must remain live")
                .hot
                .flags;
            if (flags & FLOW_ALLOW_PENDING) != 0 {
                return UdpOutcome {
                    confirmed_allow: self.try_confirm_pending_quic_allow(flow_idx, pkt, now_sec),
                    stateless_drop: false,
                };
            }
            if (flags & FLOW_DECIDED) != 0 {
                return UdpOutcome::none();
            }
        }

        let short_hdr = is_quic_short_header(pkt.l4_payload);
        let migrated_entry = if short_hdr && pkt.tunnel.depth == 0 {
            self.quic_cids.lookup_short_header(
                meta.dst_ip,
                meta.dst_port,
                meta.ip_version,
                pkt.l4_payload,
                now_sec,
            )
        } else {
            None
        };

        let mut quic_ctx = UdpQuicCtx {
            flows: &mut self.flows,
            pending_allows: &mut self.pending_allows,
            flow_ja4t: &mut self.flow_ja4t,
            flow_tunnel_hash: &mut self.flow_tunnel_hash,
            quic_cids: &mut self.quic_cids,
            meta: *meta,
            tunnel_depth: pkt.tunnel.depth,
            initiator_is_forward: pkt.is_forward,
            cur_tunnel_hash,
            stage2: &mut self.stage2,
            reasm: &mut self.reasm,
            reasm_streams: &mut self.reasm_streams,
            quic_reasms: &mut self.quic_reasms,
            quic_active: &mut self.quic_active,
            evicted_slots: [None; 2],
            evicted_len: 0,
        };
        let eval = evaluate_packet(
            &self.policy,
            &self.datasets,
            self.eager_tls_fingerprints,
            self.eager_fet_telemetry,
            &mut self.eager_quic,
            &self.dns_cache,
            &mut self.tls_scratch,
            Some(&mut quic_ctx),
            self.plugin_dispatcher.as_deref_mut(),
            None,
            pkt,
            meta,
            pkt.l4_payload,
            false,
            false,
            false,
            false,
            None,
            None,
            Some((short_hdr, migrated_entry.as_ref())),
            now_sec,
            report,
        );
        let stateless_drop = quic_ctx.apply_eval(pkt.flow_key, now_sec, &eval, report);
        let evicted_slots = quic_ctx.evicted_slots;
        let evicted_len = quic_ctx.evicted_len;
        if let Some(dispatcher) = self.plugin_dispatcher.as_deref_mut() {
            for slot in evicted_slots.into_iter().take(evicted_len).flatten() {
                dispatcher.reset_flow(slot as usize);
            }
        }
        UdpOutcome {
            confirmed_allow: None,
            stateless_drop,
        }
    }

    fn process_udp_dns(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        now_sec: u32,
        report: &mut PipelineReport,
    ) {
        let dns = parse_dns(pkt.l4_payload);
        if dns.valid_proto {
            if dns.is_response {
                self.record_dns_response(meta, &dns, now_sec, report);
            } else {
                let qname_hash = fnv1a_64_ascii_lower(dns.qname().as_bytes());
                if self.pending_dns.insert(
                    (meta.src_ip, pkt.src_port, dns.txid),
                    qname_hash,
                    now_sec.saturating_add(10),
                    now_sec,
                ) {
                    report.pending_dns_evictions += 1;
                }
            }
        }
        let _ = evaluate_packet(
            &self.policy,
            &self.datasets,
            self.eager_tls_fingerprints,
            self.eager_fet_telemetry,
            &mut self.eager_quic,
            &self.dns_cache,
            &mut self.tls_scratch,
            None,
            self.plugin_dispatcher.as_deref_mut(),
            None,
            pkt,
            meta,
            pkt.l4_payload,
            false,
            false,
            false,
            false,
            Some(&dns),
            None,
            None,
            now_sec,
            report,
        );
    }

    fn record_dns_response(
        &mut self,
        meta: &PacketMeta,
        dns: &DnsFacts<'_>,
        now_sec: u32,
        report: &mut PipelineReport,
    ) {
        if !self.trusted_dns_servers.is_empty() && !self.trusted_dns_servers.contains(&meta.src_ip)
        {
            return;
        }
        let key = (meta.dst_ip, meta.dst_port, dns.txid);
        let Some(pending) = self.pending_dns.remove(&key) else {
            return;
        };
        if pending.expire_sec < now_sec {
            return;
        }
        let qname_hash = fnv1a_64_ascii_lower(dns.qname().as_bytes());
        if qname_hash != pending.qname_hash {
            return;
        }
        let etld1_hash = fnv1a_64_ascii_lower(dns.etld1().as_bytes());
        let max_records = usize::from(dns.answer_count).min(8);
        for ans in &dns.answers[..max_records] {
            let ttl = ans.ttl.max(1);
            let entry = DnsEntry {
                client_ip: meta.dst_ip,
                resolved_ip: ans.ip,
                domain_hash: qname_hash,
                etld1_hash,
                expire_sec: now_sec.saturating_add(ttl),
                flags: 0,
            };
            if self.dns_cache.insert(entry, now_sec, ttl) {
                report.dns_cache_inserts += 1;
            }
        }
    }

    fn release_stage2_slot(&mut self, stage2_idx: u32) {
        release_stage2_slot_parts(
            stage2_idx,
            &mut self.stage2,
            &mut self.reasm,
            &mut self.reasm_streams,
            &mut self.quic_reasms,
            &mut self.quic_active,
        );
    }

    fn apply_tcp_decision(&mut self, flow_idx: u32, pkt: &ParsedIp<'_>, decision: &FlowDecision) {
        let keepalive_http = decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Allow
            && (decision.facts_requested & FACT_HTTP) != 0;
        if keepalive_http {
            // Keep plaintext HTTP/1.x flows in L1 with FLOW_DECIDED cleared and stage2 released
            // so Request #2 begins a fresh head parse instead of smuggling past ALLOW_FLOW_MAP.
            // Limitation: Content-Length / Transfer-Encoding body framing and pipelined requests
            // sharing one TCP segment are not parsed; non-HTTP body segments yield NotHttp and
            // pass without dropping or offloading.
            self.pending_allows[flow_idx as usize] = None;
            let entry = self
                .flows
                .get_by_idx_mut(flow_idx)
                .expect("flow slot must remain live");
            entry.hot.stage2_idx = NONE_IDX;
            entry.hot.flags = FLOW_KEEPALIVE_HTTP
                | if pkt.is_forward {
                    FLOW_HTTP_INIT_FWD
                } else {
                    0
                };
            entry.hot.eval_cursor = decision
                .matched_rule_id
                .and_then(|id| u32::try_from(id).ok())
                .unwrap_or(NO_MATCHED_RULE);
            return;
        }

        let keepalive_tcp_dns = decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Allow
            && (pkt.dst_port == 53 || pkt.src_port == 53)
            && (self.policy.all_needed_facts() & FACT_DNS) != 0;
        if keepalive_tcp_dns {
            // Keep TCP/53 DNS flows in L1 with FLOW_DECIDED cleared and stage2 released so
            // server->client responses (e.g., DNSSEC TC=1 TCP fallback) and follow-up queries
            // are each inspected rather than bypassed by bidirectional ALLOW_FLOW_MAP.
            self.pending_allows[flow_idx as usize] = None;
            let entry = self
                .flows
                .get_by_idx_mut(flow_idx)
                .expect("flow slot must remain live");
            entry.hot.stage2_idx = NONE_IDX;
            entry.hot.flags = 0;
            entry.hot.eval_cursor = decision
                .matched_rule_id
                .and_then(|id| u32::try_from(id).ok())
                .unwrap_or(NO_MATCHED_RULE);
            return;
        }

        let entry = self
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("flow slot must remain live");
        record_flow_decision(entry, decision);

        if decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Allow
            && pkt.tunnel.depth == 0
        {
            // Iron rule #1: defer TCP ALLOW offload until a valid opposite-direction segment
            // acknowledges this deciding packet (or sends reverse payload) without RST.
            entry.hot.flags |= FLOW_ALLOW_PENDING;
            self.pending_allows[flow_idx as usize] = Some(PendingAllow::Tcp(PendingTcpAllow {
                decision: *decision,
                expected_ack: expected_ack_for(pkt),
                initiator_is_forward: pkt.is_forward,
            }));
        } else {
            self.pending_allows[flow_idx as usize] = None;
        }
    }

    fn try_confirm_pending_allow(
        &mut self,
        flow_idx: u32,
        pkt: &ParsedIp<'_>,
    ) -> Option<FlowOffload> {
        let Some(PendingAllow::Tcp(pending)) = self.pending_allows[flow_idx as usize] else {
            return None;
        };
        debug_assert_eq!(pending.decision.flow_key, pkt.flow_key);
        if pending.decision.flow_key != pkt.flow_key || !peer_confirms_allow(pkt, &pending) {
            return None;
        }
        self.pending_allows[flow_idx as usize] = None;
        let entry = self
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("pending allow flow slot must remain live");
        entry.hot.flags &= !FLOW_ALLOW_PENDING;
        Some(FlowOffload {
            flow_key: pending.decision.flow_key,
            action: RuleAction::Allow,
            decision: pending.decision,
        })
    }

    fn try_confirm_pending_quic_allow(
        &mut self,
        flow_idx: u32,
        pkt: &ParsedIp<'_>,
        now_sec: u32,
    ) -> Option<FlowOffload> {
        let Some(PendingAllow::Quic(pending)) = self.pending_allows[flow_idx as usize] else {
            return None;
        };
        debug_assert_eq!(pending.decision.flow_key, pkt.flow_key);
        if pending.decision.flow_key != pkt.flow_key || !peer_confirms_quic_allow(pkt, &pending) {
            return None;
        }
        self.pending_allows[flow_idx as usize] = None;
        let entry = self
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("pending QUIC allow flow slot must remain live");
        entry.hot.flags &= !FLOW_ALLOW_PENDING;
        if let Some(hdr) = parse_quic_long_header(pkt.l4_payload)
            && let Some(key) = QuicCidKey::new(
                pending.server_ip,
                pending.server_port,
                pending.ip_version,
                hdr.scid,
            )
        {
            let mut saved = pending.saved;
            saved.blocked = false;
            saved.last_seen_sec = now_sec;
            let _ = self.quic_cids.insert(key, saved);
        }
        Some(FlowOffload {
            flow_key: pending.decision.flow_key,
            action: RuleAction::Allow,
            decision: pending.decision,
        })
    }

    fn ensure_tcp_stage2_slot(
        &mut self,
        flow_idx: u32,
        existing_stage2_idx: u32,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> Option<u32> {
        if existing_stage2_idx != NONE_IDX {
            return Some(existing_stage2_idx);
        }
        let Some(new_idx) = self.stage2.alloc() else {
            // Stage2Slab exhausted: fail-closed immediately without buffering.
            report.reasm_pool_exhausted += 1;
            let EvalResult::Decided { decision, .. } = evaluate_packet(
                &self.policy,
                &self.datasets,
                self.eager_tls_fingerprints,
                self.eager_fet_telemetry,
                &mut self.eager_quic,
                &self.dns_cache,
                &mut self.tls_scratch,
                None,
                self.plugin_dispatcher.as_deref_mut(),
                Some(flow_idx as usize),
                pkt,
                meta,
                pkt.l4_payload,
                true,
                false,
                true,
                false,
                None,
                self.flow_ja4t[flow_idx as usize],
                None,
                now_sec,
                report,
            ) else {
                panic!("truncated evaluation must always emit a decision");
            };
            self.apply_tcp_decision(flow_idx, pkt, &decision);
            return None;
        };
        let src_id = fnv1a_64_ascii_lower(&meta.src_ip);
        self.reasm_streams[new_idx as usize] = ReasmStream::for_source(src_id);
        let entry = self
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("flow slot must remain live");
        entry.hot.stage2_idx = new_idx;
        Some(new_idx)
    }

    #[expect(clippy::too_many_lines)]
    fn process_tcp(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        cur_tunnel_hash: u64,
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> Option<FlowOffload> {
        let is_pure_syn = (pkt.tcp_flags & (TCP_SYN | TCP_ACK | TCP_RST)) == TCP_SYN;
        let wants_ja4t = (self.policy.all_needed_facts() & FACT_JA4T) != 0;

        if pkt.l4_payload.is_empty() {
            // Empty ACKs may confirm an already-tracked pending ALLOW flow, but unknown empty
            // segments (e.g., bare SYNs) must not allocate or evict FlowSlab entries unless the
            // active policy references FACT_JA4T.
            let is_pending_allow = self
                .flows
                .get(&pkt.flow_key)
                .is_some_and(|e| (e.hot.flags & FLOW_ALLOW_PENDING) != 0);
            if !is_pending_allow {
                if !is_pure_syn || !wants_ja4t {
                    return None;
                }
                let ja4t = parse_ja4t(pkt.tcp_flags, pkt.tcp_window, pkt.tcp_options);
                let (flow_idx, evicted) = self.flows.insert_or_evict(pkt.flow_key, now_sec);
                if let Some(evicted) = evicted {
                    report.flow_evictions += 1;
                    self.release_stage2_slot(evicted.stage2_idx);
                    self.pending_allows[flow_idx as usize] = None;
                    self.flow_ja4t[flow_idx as usize] = None;
                    self.flow_tunnel_hash[flow_idx as usize] = 0;
                    if let Some(dispatcher) = self.plugin_dispatcher.as_deref_mut() {
                        dispatcher.reset_flow(flow_idx as usize);
                    }
                }
                let existing_flags = self
                    .flows
                    .get_by_idx(flow_idx)
                    .expect("inserted flow slot must be live")
                    .hot
                    .flags;
                if existing_flags == 0 && self.flow_tunnel_hash[flow_idx as usize] == 0 {
                    self.flow_tunnel_hash[flow_idx as usize] = cur_tunnel_hash;
                }
                if (existing_flags & FLOW_ALLOW_PENDING) != 0 {
                    return self.try_confirm_pending_allow(flow_idx, pkt);
                }
                if (existing_flags & FLOW_DECIDED) != 0 {
                    return None;
                }
                self.flow_ja4t[flow_idx as usize] = ja4t;
                if let Some(entry) = self.flows.get_by_idx_mut(flow_idx) {
                    entry.meta.ja4t_hash = ja4t.map_or(0, |j| j.hash);
                }
                let outcome = evaluate_packet(
                    &self.policy,
                    &self.datasets,
                    self.eager_tls_fingerprints,
                    self.eager_fet_telemetry,
                    &mut self.eager_quic,
                    &self.dns_cache,
                    &mut self.tls_scratch,
                    None,
                    self.plugin_dispatcher.as_deref_mut(),
                    Some(flow_idx as usize),
                    pkt,
                    meta,
                    pkt.l4_payload,
                    true,
                    false,
                    false,
                    true,
                    None,
                    ja4t,
                    None,
                    now_sec,
                    report,
                );
                if let EvalResult::Decided { decision, .. } = outcome {
                    self.apply_tcp_decision(flow_idx, pkt, &decision);
                }
                return None;
            }
        }

        let (flow_idx, evicted) = self.flows.insert_or_evict(pkt.flow_key, now_sec);
        if let Some(evicted) = evicted {
            report.flow_evictions += 1;
            self.release_stage2_slot(evicted.stage2_idx);
            self.pending_allows[flow_idx as usize] = None;
            self.flow_ja4t[flow_idx as usize] = None;
            self.flow_tunnel_hash[flow_idx as usize] = 0;
            if let Some(dispatcher) = self.plugin_dispatcher.as_deref_mut() {
                dispatcher.reset_flow(flow_idx as usize);
            }
        }

        let (existing_flags, existing_stage2_idx) = {
            let existing = self
                .flows
                .get_by_idx(flow_idx)
                .expect("inserted flow slot must be live");
            (existing.hot.flags, existing.hot.stage2_idx)
        };
        if existing_flags == 0 && self.flow_tunnel_hash[flow_idx as usize] == 0 {
            self.flow_tunnel_hash[flow_idx as usize] = cur_tunnel_hash;
        }
        if (existing_flags & FLOW_ALLOW_PENDING) != 0 {
            return self.try_confirm_pending_allow(flow_idx, pkt);
        }
        if (existing_flags & FLOW_DECIDED) != 0 {
            return None;
        }
        if (existing_flags & FLOW_KEEPALIVE_HTTP) != 0 {
            let init_fwd = (existing_flags & FLOW_HTTP_INIT_FWD) != 0;
            if pkt.is_forward != init_fwd {
                // Skip reverse-direction server responses on HTTP keep-alive flows so they do
                // not corrupt the client reassembly stream or trigger a non-HTTP ALLOW offload.
                return None;
            }
        }
        if is_pure_syn && wants_ja4t && self.flow_ja4t[flow_idx as usize].is_none() {
            let ja4t = parse_ja4t(pkt.tcp_flags, pkt.tcp_window, pkt.tcp_options);
            self.flow_ja4t[flow_idx as usize] = ja4t;
            if let Some(entry) = self.flows.get_by_idx_mut(flow_idx) {
                entry.meta.ja4t_hash = ja4t.map_or(0, |j| j.hash);
            }
        }

        let stage2_idx =
            self.ensure_tcp_stage2_slot(flow_idx, existing_stage2_idx, pkt, meta, now_sec, report)?;

        let mut overlap = false;
        let mut truncated = false;
        let mut pool_failed = false;
        let copied = {
            let stream = &mut self.reasm_streams[stage2_idx as usize];
            match self.reasm.push(stream, pkt.seq, pkt.l4_payload) {
                Ok(_) => {}
                Err(ReasmError::OverlapDetected) => overlap = true,
                Err(ReasmError::Truncated) => truncated = true,
                Err(ReasmError::PoolExhausted | ReasmError::SourceQuotaExceeded) => {
                    report.reasm_pool_exhausted += 1;
                    truncated = true;
                    pool_failed = true;
                }
            }
            self.reasm.copy_contiguous(stream, &mut self.scratch)
        };

        let eval_payload = if pool_failed && copied == 0 {
            pkt.l4_payload
        } else {
            &self.scratch[..copied]
        };

        let outcome = evaluate_packet(
            &self.policy,
            &self.datasets,
            self.eager_tls_fingerprints,
            self.eager_fet_telemetry,
            &mut self.eager_quic,
            &self.dns_cache,
            &mut self.tls_scratch,
            None,
            self.plugin_dispatcher.as_deref_mut(),
            Some(flow_idx as usize),
            pkt,
            meta,
            eval_payload,
            true,
            overlap,
            truncated,
            false,
            None,
            self.flow_ja4t[flow_idx as usize],
            None,
            now_sec,
            report,
        );

        if let EvalResult::Decided { decision, .. } = outcome {
            self.release_stage2_slot(stage2_idx);
            self.apply_tcp_decision(flow_idx, pkt, &decision);
        } else {
            report.pending_segments += 1;
        }
        None
    }
}

fn release_stage2_slot_parts(
    stage2_idx: u32,
    stage2: &mut Stage2Slab,
    reasm: &mut ReasmSlab,
    reasm_streams: &mut [ReasmStream],
    quic_reasms: &mut [QuicCryptoReasm],
    quic_active: &mut [bool],
) {
    if stage2_idx == NONE_IDX {
        return;
    }
    let idx = stage2_idx as usize;
    if let Some(active) = quic_active.get_mut(idx)
        && *active
    {
        if let Some(quic) = quic_reasms.get_mut(idx) {
            quic.reset();
        }
        *active = false;
    } else if let Some(stream) = reasm_streams.get_mut(idx) {
        reasm.release(stream);
    }
    let _ = stage2.release(stage2_idx);
}

struct UdpQuicCtx<'a> {
    flows: &'a mut FlowSlab,
    pending_allows: &'a mut [Option<PendingAllow>],
    flow_ja4t: &'a mut [Option<Ja4tFacts>],
    flow_tunnel_hash: &'a mut [u64],
    quic_cids: &'a mut QuicCidTable,
    meta: PacketMeta,
    tunnel_depth: u8,
    initiator_is_forward: bool,
    cur_tunnel_hash: u64,
    stage2: &'a mut Stage2Slab,
    reasm: &'a mut ReasmSlab,
    reasm_streams: &'a mut [ReasmStream],
    quic_reasms: &'a mut [QuicCryptoReasm],
    quic_active: &'a mut [bool],
    evicted_slots: [Option<u32>; 2],
    evicted_len: usize,
}

impl UdpQuicCtx<'_> {
    fn record_evicted(&mut self, flow_idx: u32) {
        if self.evicted_len < self.evicted_slots.len() {
            self.evicted_slots[self.evicted_len] = Some(flow_idx);
            self.evicted_len += 1;
        }
    }
    fn release_stage2_slot(&mut self, stage2_idx: u32) {
        release_stage2_slot_parts(
            stage2_idx,
            self.stage2,
            self.reasm,
            self.reasm_streams,
            self.quic_reasms,
            self.quic_active,
        );
    }

    fn ensure_quic_slot(
        &mut self,
        flow_key: CanonicalFlowKey,
        now_sec: u32,
        report: &mut PipelineReport,
    ) -> Result<(u32, u32), u32> {
        let (flow_idx, evicted) = self.flows.insert_or_evict(flow_key, now_sec);
        if let Some(evicted) = evicted {
            report.flow_evictions += 1;
            self.release_stage2_slot(evicted.stage2_idx);
            self.pending_allows[flow_idx as usize] = None;
            self.flow_ja4t[flow_idx as usize] = None;
            self.flow_tunnel_hash[flow_idx as usize] = 0;
            self.record_evicted(flow_idx);
        }
        let (existing_flags, existing_s2) = {
            let entry = self
                .flows
                .get_by_idx(flow_idx)
                .expect("inserted QUIC flow slot must be live");
            (entry.hot.flags, entry.hot.stage2_idx)
        };
        if existing_flags == 0 && self.flow_tunnel_hash[flow_idx as usize] == 0 {
            self.flow_tunnel_hash[flow_idx as usize] = self.cur_tunnel_hash;
        }
        if existing_s2 != NONE_IDX {
            if self
                .quic_active
                .get(existing_s2 as usize)
                .copied()
                .unwrap_or(false)
            {
                return Ok((flow_idx, existing_s2));
            }
            report.reasm_pool_exhausted += 1;
            return Err(flow_idx);
        }

        let Some(new_idx) = self.stage2.alloc() else {
            report.reasm_pool_exhausted += 1;
            return Err(flow_idx);
        };
        self.quic_reasms[new_idx as usize].reset();
        self.quic_active[new_idx as usize] = true;
        let entry = self
            .flows
            .get_by_idx_mut(flow_idx)
            .expect("QUIC flow slot must remain live");
        entry.hot.stage2_idx = new_idx;
        Ok((flow_idx, new_idx))
    }

    fn finish_quic_flow_decision(
        &mut self,
        flow_idx: u32,
        now_sec: u32,
        decision: &FlowDecision,
        quic_meta: Option<&QuicEvalMeta>,
    ) {
        let Some(meta) = quic_meta else {
            return;
        };
        if !meta.is_client_initial {
            return;
        }
        let mut saved = meta.saved;
        saved.sni_hash = decision.sni_hash;
        saved.etld1_hash = decision.etld1_hash;
        saved.ja4_hash = decision.ja4_hash;
        saved.last_seen_sec = now_sec;

        if decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Allow
            && self.tunnel_depth == 0
        {
            saved.blocked = false;
            let entry = self
                .flows
                .get_by_idx_mut(flow_idx)
                .expect("QUIC flow slot must remain live");
            entry.hot.flags |= FLOW_ALLOW_PENDING;
            self.pending_allows[flow_idx as usize] = Some(PendingAllow::Quic(PendingQuicAllow {
                decision: *decision,
                initiator_is_forward: self.initiator_is_forward,
                version: meta.version,
                server_ip: self.meta.dst_ip,
                server_port: self.meta.dst_port,
                ip_version: self.meta.ip_version,
                client_scid: meta.client_scid,
                client_scid_len: meta.client_scid_len,
                saved,
            }));
        } else if decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Drop
            && self.tunnel_depth == 0
        {
            self.pending_allows[flow_idx as usize] = None;
            saved.blocked = true;
            let odcid_len = usize::from(meta.odcid_len);
            if let Some(key) = QuicCidKey::new(
                self.meta.dst_ip,
                self.meta.dst_port,
                self.meta.ip_version,
                &meta.odcid[..odcid_len],
            ) {
                let _ = self.quic_cids.insert(key, saved);
            }
        }
    }

    fn apply_eval(
        &mut self,
        flow_key: CanonicalFlowKey,
        now_sec: u32,
        eval: &EvalResult,
        report: &mut PipelineReport,
    ) -> bool {
        match eval {
            EvalResult::Decided {
                decision,
                quic_slot,
                quic_meta,
                explicit_zero_rtt_drop,
                stateless_drop,
            } => {
                if *stateless_drop {
                    if let Some((_, Some(idx))) = *quic_slot {
                        self.release_stage2_slot(idx);
                    }
                    return true;
                }
                let is_migrated = quic_meta.as_ref().is_some_and(|m| m.is_migrated);
                let is_enforced_initial = quic_meta.as_ref().is_some_and(|m| {
                    m.is_client_initial
                        && decision.mode == RuleMode::Enforce
                        && ((decision.action == RuleAction::Allow && self.tunnel_depth == 0)
                            || decision.action == RuleAction::Drop)
                });
                if let Some((flow_idx, stage2_idx)) = *quic_slot {
                    if let Some(idx) = stage2_idx {
                        self.release_stage2_slot(idx);
                    }
                    let entry = self
                        .flows
                        .get_by_idx_mut(flow_idx)
                        .expect("QUIC flow slot must remain live");
                    record_flow_decision(entry, decision);
                    self.finish_quic_flow_decision(flow_idx, now_sec, decision, quic_meta.as_ref());
                } else if *explicit_zero_rtt_drop
                    || is_migrated
                    || is_enforced_initial
                    || (decision.mode == RuleMode::Enforce
                        && decision.action == RuleAction::Drop
                        && decision.facts_requested != 0)
                {
                    let (flow_idx, evicted) = self.flows.insert_or_evict(flow_key, now_sec);
                    if let Some(evicted) = evicted {
                        report.flow_evictions += 1;
                        self.release_stage2_slot(evicted.stage2_idx);
                        self.pending_allows[flow_idx as usize] = None;
                        self.flow_ja4t[flow_idx as usize] = None;
                        self.flow_tunnel_hash[flow_idx as usize] = 0;
                        self.record_evicted(flow_idx);
                    }
                    let (existing_flags, existing_s2) = {
                        let entry = self
                            .flows
                            .get_by_idx(flow_idx)
                            .expect("flow slot must remain live");
                        (entry.hot.flags, entry.hot.stage2_idx)
                    };
                    if existing_flags == 0 && self.flow_tunnel_hash[flow_idx as usize] == 0 {
                        self.flow_tunnel_hash[flow_idx as usize] = self.cur_tunnel_hash;
                    }
                    if existing_s2 != NONE_IDX {
                        self.release_stage2_slot(existing_s2);
                    }
                    let entry = self
                        .flows
                        .get_by_idx_mut(flow_idx)
                        .expect("flow slot must remain live");
                    record_flow_decision(entry, decision);
                    self.finish_quic_flow_decision(flow_idx, now_sec, decision, quic_meta.as_ref());
                }
                false
            }
            EvalResult::Pending { quic_buffered } => {
                if *quic_buffered {
                    report.pending_segments += 1;
                }
                false
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct QuicEvalMeta {
    version: u32,
    odcid: [u8; QUIC_MAX_CID_LEN],
    odcid_len: u8,
    client_scid: [u8; QUIC_MAX_CID_LEN],
    client_scid_len: u8,
    saved: QuicCidEntry,
    is_client_initial: bool,
    is_migrated: bool,
}

fn capture_client_initial_meta(
    hdr: QuicLongHeader<'_>,
    view: &LiveFactView<'_, '_>,
) -> QuicEvalMeta {
    let mut odcid = [0u8; QUIC_MAX_CID_LEN];
    let odcid_len = hdr.dcid.len().min(QUIC_MAX_CID_LEN);
    odcid[..odcid_len].copy_from_slice(&hdr.dcid[..odcid_len]);
    let mut client_scid = [0u8; QUIC_MAX_CID_LEN];
    let client_scid_len = hdr.scid.len().min(QUIC_MAX_CID_LEN);
    client_scid[..client_scid_len].copy_from_slice(&hdr.scid[..client_scid_len]);
    let mut saved = QuicCidEntry {
        version: hdr.version,
        has_sni: view.tls_has_sni,
        has_ech: view.tls_has_ech,
        has_ja4: view.has_ja4,
        ja4: view.tls_ja4_buf,
        ..QuicCidEntry::default()
    };
    let sni_len = view.tls_sni_len.min(saved.sni_buf.len());
    saved.sni_buf[..sni_len].copy_from_slice(&view.tls_sni_buf[..sni_len]);
    #[expect(clippy::cast_possible_truncation)]
    {
        saved.sni_len = sni_len as u8;
    }
    let alpn_len = view.tls_alpn_len.min(saved.alpn_buf.len());
    saved.alpn_buf[..alpn_len].copy_from_slice(&view.tls_alpn_buf[..alpn_len]);
    #[expect(clippy::cast_possible_truncation)]
    {
        saved.alpn_len = alpn_len as u8;
    }
    #[expect(clippy::cast_possible_truncation)]
    let (odcid_len_u8, client_scid_len_u8) = (odcid_len as u8, client_scid_len as u8);
    QuicEvalMeta {
        version: hdr.version,
        odcid,
        odcid_len: odcid_len_u8,
        client_scid,
        client_scid_len: client_scid_len_u8,
        saved,
        is_client_initial: true,
        is_migrated: false,
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "stack-only return value avoids per-packet heap allocation on QUIC Initial completion"
)]
enum EvalResult {
    Decided {
        decision: FlowDecision,
        quic_slot: Option<(u32, Option<u32>)>,
        quic_meta: Option<QuicEvalMeta>,
        explicit_zero_rtt_drop: bool,
        stateless_drop: bool,
    },
    Pending {
        quic_buffered: bool,
    },
}

#[inline]
fn read_quic_version(payload: &[u8]) -> u32 {
    if let Some(bytes) = payload.get(1..5) {
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        0
    }
}

fn copy_tls_fields_to_view(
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

#[inline]
fn expected_ack_for(pkt: &ParsedIp<'_>) -> u32 {
    if pkt.l4_payload.is_empty() {
        pkt.seq
            .wrapping_add(u32::from((pkt.tcp_flags & (TCP_SYN | TCP_FIN)) != 0))
    } else {
        pkt.seq.wrapping_add(pkt.l4_payload.len() as u32)
    }
}

#[inline]
const fn peer_confirms_allow(pkt: &ParsedIp<'_>, pending: &PendingTcpAllow) -> bool {
    if !pkt.csum_valid || pkt.is_forward == pending.initiator_is_forward {
        return false;
    }
    if (pkt.tcp_flags & TCP_RST) != 0 {
        return false;
    }
    let ack_covers = (pkt.tcp_flags & TCP_ACK) != 0
        && pkt.ack.wrapping_sub(pending.expected_ack).cast_signed() >= 0;
    ack_covers || !pkt.l4_payload.is_empty()
}

#[inline]
fn peer_confirms_quic_allow(pkt: &ParsedIp<'_>, pending: &PendingQuicAllow) -> bool {
    if !pkt.csum_valid || pkt.is_forward == pending.initiator_is_forward {
        return false;
    }
    let Some(hdr) = parse_quic_long_header(pkt.l4_payload) else {
        return false;
    };
    if !matches!(
        hdr.kind,
        QuicPacketKind::Initial | QuicPacketKind::Handshake
    ) {
        return false;
    }
    if hdr.version != pending.version {
        return false;
    }
    let scid_len = usize::from(pending.client_scid_len);
    scid_len == 0 || hdr.dcid == &pending.client_scid[..scid_len]
}

fn tracked_outcome(
    before: u32,
    after: u32,
    confirmed_allow: Option<FlowOffload>,
    stateless_drop: bool,
    decisions_before: usize,
    zero_rtt_before: u64,
    report: &PipelineReport,
) -> PacketOutcome {
    if stateless_drop {
        return PacketOutcome::drop();
    }
    if after & FLOW_DECIDED == 0 {
        if let Some(decision) = report
            .decisions
            .get(decisions_before..)
            .and_then(<[FlowDecision]>::last)
            && decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Drop
        {
            return PacketOutcome {
                verdict: PacketVerdict::Drop,
                offload: Some(FlowOffload {
                    flow_key: decision.flow_key,
                    action: RuleAction::Drop,
                    decision: *decision,
                }),
            };
        }
        let verdict = if report.quic_0rtt_held > zero_rtt_before {
            PacketVerdict::Hold
        } else {
            PacketVerdict::Forward
        };
        return PacketOutcome {
            verdict,
            offload: None,
        };
    }
    let enforce = after & FLOW_MODE_SHADOW == 0;
    let drop = enforce && after & FLOW_ACTION_DROP != 0;
    // TCP and QUIC Initial ALLOW decisions set FLOW_ALLOW_PENDING until confirmed by the peer;
    // migrated QUIC short headers (whose CID was previously confirmed) offload immediately.
    let offload = if let Some(off) = confirmed_allow {
        Some(off)
    } else if enforce && before & FLOW_DECIDED == 0 && after & FLOW_ALLOW_PENDING == 0 {
        report
            .decisions
            .get(decisions_before..)
            .and_then(<[FlowDecision]>::last)
            .map(|decision| FlowOffload {
                flow_key: decision.flow_key,
                action: if drop {
                    RuleAction::Drop
                } else {
                    RuleAction::Allow
                },
                decision: *decision,
            })
    } else {
        None
    };
    PacketOutcome {
        verdict: if drop {
            PacketVerdict::Drop
        } else {
            PacketVerdict::Forward
        },
        offload,
    }
}

fn record_flow_decision(entry: &mut FlowEntry, decision: &FlowDecision) {
    let mut flags = FLOW_DECIDED;
    if decision.mode == RuleMode::Shadow {
        flags |= FLOW_MODE_SHADOW;
    }
    match decision.action {
        RuleAction::Allow => flags |= FLOW_ACTION_ALLOW,
        RuleAction::Drop => flags |= FLOW_ACTION_DROP,
        RuleAction::ShadowLog => {}
    }
    entry.hot.stage2_idx = NONE_IDX;
    entry.hot.flags = flags;
    entry.hot.eval_cursor = decision
        .matched_rule_id
        .and_then(|id| u32::try_from(id).ok())
        .unwrap_or(NO_MATCHED_RULE);
    entry.meta.sni_hash = decision.sni_hash;
    entry.meta.etld1_hash = decision.etld1_hash;
    entry.meta.ja4_hash = decision.ja4_hash;
    entry.meta.ja4t_hash = decision.ja4t_hash;
}

fn classify_clear_proto_prefix(data: &[u8]) -> u16 {
    if data.len() >= 3 && (0x14..=0x17).contains(&data[0]) && data[1] == 0x03 && data[2] <= 0x04 {
        return 1; // TLS record
    }
    if data.starts_with(b"GET ")
        || data.starts_with(b"POST ")
        || data.starts_with(b"HEAD ")
        || data.starts_with(b"PUT ")
        || data.starts_with(b"OPTIONS ")
        || data.starts_with(b"HTTP/")
    {
        return 3; // HTTP
    }
    if data.starts_with(b"SSH-") {
        return 6; // SSH
    }
    0
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::fn_params_excessive_bools
)]
fn evaluate_packet<'a>(
    policy: &PolicySnapshot,
    datasets: &LiveDataSetStore,
    eager_tls_fingerprints: bool,
    eager_fet_telemetry: bool,
    eager_quic: &mut QuicCryptoReasm,
    dns_cache: &DnsCache,
    tls_scratch: &mut TlsScratch,
    mut quic_ctx: Option<&mut UdpQuicCtx<'_>>,
    mut plugin_dispatcher: Option<&mut (dyn AppPluginDispatcher + '_)>,
    flow_slot: Option<usize>,
    pkt: &ParsedIp<'_>,
    meta: &PacketMeta,
    payload: &'a [u8],
    is_tcp: bool,
    overlap: bool,
    truncated: bool,
    is_syn_no_payload: bool,
    pre_dns: Option<&DnsFacts<'a>>,
    pre_ja4t: Option<Ja4tFacts>,
    quic_short_hint: Option<(bool, Option<&QuicCidEntry>)>,
    now_sec: u32,
    report: &mut PipelineReport,
) -> EvalResult {
    const SYN_ALLOWED_FACTS: u32 = FACT_L3_L4 | FACT_JA4T | FACT_TUNNEL;

    let (is_short_hint, migrated_entry) = quic_short_hint.unwrap_or((false, None));
    let mut view = LiveFactView {
        datasets: Some(datasets),
        tcp_overlap: overlap,
        dpi_truncated: truncated,
        ja4t: pre_ja4t,
        tunnel: pkt.tunnel,
        quic_is_short_header: is_short_hint,
        quic_migrated: migrated_entry.is_some(),
        ..LiveFactView::default()
    };
    let mut initial_bits = FACT_L3_L4 | FACT_TUNNEL;
    if is_tcp {
        // TCP reassembly has already run, so overlap/truncation booleans are ready at zero extra cost.
        initial_bits |= FACT_TCP_OVERLAP | FACT_DPI_TRUNCATED;
    } else {
        if overlap {
            initial_bits |= FACT_TCP_OVERLAP;
        }
        if truncated {
            initial_bits |= FACT_DPI_TRUNCATED;
        }
    }
    if let Some(dns) = pre_dns {
        view.dns = Some(*dns);
        initial_bits |= FACT_DNS;
    }

    let mut cur_overlap = overlap;
    let mut cur_truncated = truncated;
    let mut quic_attempted = false;
    let mut quic_zero_rtt = false;
    let mut quic_need_more = false;
    let mut quic_slot: Option<(u32, Option<u32>)> = None;
    let mut quic_meta: Option<QuicEvalMeta> = None;
    if let Some(entry) = migrated_entry {
        view.quic_is_quic = true;
        view.quic_version = entry.version;
        view.quic_is_short_header = true;
        view.quic_migrated = true;
        view.tls_has_sni = entry.has_sni;
        view.tls_has_ech = entry.has_ech;
        let sni_n = usize::from(entry.sni_len).min(view.tls_sni_buf.len());
        view.tls_sni_buf[..sni_n].copy_from_slice(&entry.sni_buf[..sni_n]);
        view.tls_sni_len = sni_n;
        let alpn_n = usize::from(entry.alpn_len).min(view.tls_alpn_buf.len());
        view.tls_alpn_buf[..alpn_n].copy_from_slice(&entry.alpn_buf[..alpn_n]);
        view.tls_alpn_len = alpn_n;
        if entry.has_ja4 {
            view.tls_ja4_buf = entry.ja4;
            view.has_ja4 = true;
        }
        initial_bits |= FACT_TLS | FACT_QUIC;
        quic_attempted = true;
        quic_meta = Some(QuicEvalMeta {
            version: entry.version,
            saved: *entry,
            is_migrated: true,
            ..QuicEvalMeta::default()
        });
    }
    let mut total_facts_requested = 0u32;

    let (outcome, need_more) = loop {
        let mut need_more = false;
        let mut newly_flagged_overlap = false;
        let mut newly_flagged_truncated = false;
        let mut pass_attempted = 0u32;

        let outcome = policy.eval_lazy(meta, &mut view, initial_bits, |missing, v| {
            let mut provided = 0u32;
            if is_syn_no_payload {
                if (missing & FACT_JA4T) != 0 {
                    v.ja4t = pre_ja4t;
                    provided |= FACT_JA4T;
                }
                if (missing & !SYN_ALLOWED_FACTS) != 0 {
                    need_more = true;
                }
                pass_attempted |= missing | provided;
                return provided;
            }
            if (missing & FACT_JA4T) != 0 {
                v.ja4t = pre_ja4t;
                provided |= FACT_JA4T;
            }
            if (missing & FACT_NDP) != 0 {
                v.ndp = parse_ndp(
                    pkt.ip_version,
                    pkt.ip_proto,
                    meta.src_ip,
                    meta.dst_ip,
                    pkt.hop_limit,
                    pkt.src_mac,
                    pkt.l4_payload,
                );
                provided |= FACT_NDP;
            }
            let dns_entry = if (missing & (FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH)) != 0 {
                dns_cache.lookup(meta.src_ip, meta.dst_ip, now_sec)
            } else {
                None
            };
            let mut want = missing;
            if (missing & FACT_DNS_MISMATCH) != 0
                && dns_entry.is_some()
                && v.tls_sni().is_none()
                && v.http.is_none()
            {
                if is_tcp {
                    want |= (FACT_TLS | FACT_HTTP) & !(initial_bits | pass_attempted);
                } else if !quic_attempted {
                    want |= FACT_TLS | FACT_QUIC;
                }
            }

            if (want & FACT_DNS) != 0 {
                let dns = if is_tcp {
                    parse_dns_tcp(payload)
                } else {
                    parse_dns(payload)
                };
                v.dns = Some(dns);
                provided |= FACT_DNS;
            }

            if is_tcp {
                if (want & FACT_TLS) != 0 {
                    let mut ja4 = [0u8; 36];
                    match parse_tls_client_hello_buffered(payload, &mut ja4, tls_scratch) {
                        TlsParseStatus::Complete(tls) => {
                            copy_tls_fields_to_view(
                                v,
                                tls.has_sni,
                                tls.has_ech,
                                tls.sni,
                                tls.alpn,
                                tls.ja4,
                            );
                            provided |= FACT_TLS;
                        }
                        TlsParseStatus::NeedMore => {
                            need_more = true;
                        }
                        TlsParseStatus::Truncated => {
                            v.dpi_truncated = true;
                            newly_flagged_truncated = true;
                            provided |= FACT_DPI_TRUNCATED | FACT_TLS;
                        }
                        TlsParseStatus::NotTls => {}
                    }
                }
                if (want & FACT_QUIC) != 0 {
                    v.quic_is_quic = false;
                    v.quic_version = 0;
                    v.quic_is_0rtt = false;
                    provided |= FACT_QUIC;
                }
            } else if (want & (FACT_TLS | FACT_QUIC)) != 0 && !quic_attempted {
                quic_attempted = true;
                if let Some(ctx) = quic_ctx.as_deref_mut() {
                    match classify_quic_packet(payload) {
                        QuicPacketKind::Initial => {
                            let header_version = read_quic_version(payload);
                            v.quic_is_quic = true;
                            v.quic_version = header_version;
                            v.quic_is_0rtt = false;
                            match ctx.ensure_quic_slot(pkt.flow_key, now_sec, report) {
                                Ok((flow_idx, stage2_idx)) => {
                                    quic_slot = Some((flow_idx, Some(stage2_idx)));
                                    let mut ja4 = [0u8; 36];
                                    let reasm = &mut ctx.quic_reasms[stage2_idx as usize];
                                    match reasm.process_initial(payload, &mut ja4, tls_scratch) {
                                        QuicInitialOutcome::Complete(quic) => {
                                            v.quic_version = quic.version;
                                            copy_tls_fields_to_view(
                                                v,
                                                quic.has_sni,
                                                quic.has_ech,
                                                quic.sni,
                                                quic.alpn,
                                                quic.ja4,
                                            );
                                            if let Some(hdr) = parse_quic_long_header(payload) {
                                                quic_meta =
                                                    Some(capture_client_initial_meta(hdr, v));
                                            }
                                            provided |= FACT_TLS | FACT_QUIC;
                                        }
                                        QuicInitialOutcome::NeedMore => {
                                            need_more = true;
                                            quic_need_more = true;
                                            provided |= FACT_QUIC;
                                        }
                                        QuicInitialOutcome::ZeroRtt => {
                                            v.quic_is_0rtt = true;
                                            quic_zero_rtt = true;
                                            need_more = true;
                                            report.quic_0rtt_held += 1;
                                            provided |= FACT_QUIC;
                                        }
                                        QuicInitialOutcome::OverlapDetected => {
                                            v.tcp_overlap = true;
                                            newly_flagged_overlap = true;
                                            if let Some(hdr) = parse_quic_long_header(payload) {
                                                quic_meta =
                                                    Some(capture_client_initial_meta(hdr, v));
                                            }
                                            provided |= FACT_TCP_OVERLAP | FACT_TLS | FACT_QUIC;
                                        }
                                        QuicInitialOutcome::Truncated => {
                                            v.dpi_truncated = true;
                                            newly_flagged_truncated = true;
                                            if let Some(hdr) = parse_quic_long_header(payload) {
                                                quic_meta =
                                                    Some(capture_client_initial_meta(hdr, v));
                                            }
                                            provided |= FACT_DPI_TRUNCATED | FACT_TLS | FACT_QUIC;
                                        }
                                        QuicInitialOutcome::DecryptFailed => {
                                            // Keep waiting if an authenticated Initial fragment is
                                            // already buffered so a spoofed bad-tag datagram cannot
                                            // short-circuit an in-progress handshake.
                                            if reasm.packet_count() > 0 {
                                                need_more = true;
                                                quic_need_more = true;
                                            }
                                            provided |= FACT_QUIC;
                                        }
                                        QuicInitialOutcome::NotQuic => {
                                            v.quic_is_quic = false;
                                            v.quic_version = 0;
                                            provided |= FACT_QUIC;
                                        }
                                    }
                                }
                                Err(flow_idx) => {
                                    quic_slot = Some((flow_idx, None));
                                    v.dpi_truncated = true;
                                    newly_flagged_truncated = true;
                                    provided |= FACT_DPI_TRUNCATED | FACT_TLS | FACT_QUIC;
                                }
                            }
                        }
                        QuicPacketKind::ZeroRtt => {
                            v.quic_is_quic = true;
                            v.quic_version = read_quic_version(payload);
                            v.quic_is_0rtt = true;
                            quic_zero_rtt = true;
                            need_more = true;
                            report.quic_0rtt_held += 1;
                            provided |= FACT_QUIC;
                        }
                        QuicPacketKind::Handshake | QuicPacketKind::Retry => {
                            v.quic_is_quic = true;
                            v.quic_version = read_quic_version(payload);
                            v.quic_is_0rtt = false;
                            provided |= FACT_QUIC;
                        }
                        QuicPacketKind::ShortOrOther | QuicPacketKind::NotQuic => {
                            v.quic_is_quic = false;
                            v.quic_version = 0;
                            v.quic_is_0rtt = false;
                            provided |= FACT_QUIC;
                        }
                    }
                } else if (missing & FACT_QUIC) != 0 {
                    v.quic_is_quic = false;
                    v.quic_version = 0;
                    v.quic_is_0rtt = false;
                    provided |= FACT_QUIC;
                }
            }

            if (want & FACT_HTTP) != 0 && (v.tls_sni().is_none() || (missing & FACT_HTTP) != 0) {
                match parse_http1_request(payload) {
                    HttpParseStatus::Complete(http) => {
                        v.http = Some(http);
                        provided |= FACT_HTTP;
                    }
                    HttpParseStatus::NeedMore => {
                        need_more = true;
                    }
                    HttpParseStatus::Truncated => {
                        v.dpi_truncated = true;
                        newly_flagged_truncated = true;
                        provided |= FACT_DPI_TRUNCATED | FACT_HTTP;
                    }
                    HttpParseStatus::NotHttp => {}
                }
            }

            if (missing & FACT_FET) != 0 {
                v.fet_yes = classify_fet(payload).is_fully_encrypted;
                provided |= FACT_FET;
            }

            if (missing & FACT_SSH) != 0 {
                v.ssh = parse_ssh_banner(payload);
                provided |= FACT_SSH;
            }

            if (missing & FACT_WIREGUARD) != 0 {
                v.wg_kind = if is_tcp {
                    None
                } else {
                    parse_wireguard_outer(payload)
                };
                provided |= FACT_WIREGUARD;
            }

            if (missing & FACT_OPENVPN) != 0 {
                v.ovpn = parse_openvpn_outer(payload, is_tcp);
                provided |= FACT_OPENVPN;
            }

            if (missing & FACT_PLUGIN) != 0 {
                if let Some(dispatcher) = plugin_dispatcher.as_deref_mut() {
                    let input = AppPluginInput {
                        src_port: meta.src_port,
                        dst_port: meta.dst_port,
                        ip_proto: meta.ip_proto,
                        ip_version: meta.ip_version,
                        is_reverse: !pkt.is_forward,
                        call_index: 0,
                    };
                    match dispatcher.inspect_packet(flow_slot, &input, payload) {
                        (AppPluginStatus::Matched, facts) => {
                            v.plugin = Some(facts);
                            provided |= FACT_PLUGIN;
                        }
                        (AppPluginStatus::NeedMore, _) if is_tcp && !truncated => {
                            need_more = true;
                        }
                        _ => {
                            v.plugin = None;
                            provided |= FACT_PLUGIN;
                        }
                    }
                } else {
                    v.plugin = None;
                    provided |= FACT_PLUGIN;
                }
            }

            if (missing & (FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH)) != 0 {
                if let Some(entry) = dns_entry {
                    v.dns_cache_hit = true;
                    provided |= FACT_DNS_CACHE_HIT;
                    let domain = v.tls_sni().or_else(|| v.http.and_then(|h| h.host));
                    if let Some(dom) = domain {
                        let d_hash = fnv1a_64_ascii_lower(dom.as_bytes());
                        let e_hash = fnv1a_64_ascii_lower(extract_etld1(dom).as_bytes());
                        v.dns_mismatch = d_hash != entry.domain_hash && e_hash != entry.etld1_hash;
                        provided |= FACT_DNS_MISMATCH;
                    } else if !need_more {
                        v.dns_mismatch = false;
                        provided |= FACT_DNS_MISMATCH;
                    }
                } else {
                    v.dns_cache_hit = false;
                    v.dns_mismatch = false;
                    provided |= FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH;
                }
            }

            pass_attempted |= if need_more {
                (missing & !FACT_DNS_MISMATCH) | provided
            } else {
                missing | provided
            };
            provided
        });

        total_facts_requested |= outcome.facts_requested;
        initial_bits |= pass_attempted;

        // If a lower-priority parser newly discovered overlap or truncation after a higher-priority
        // rule already ran as false, re-evaluate once iteratively so First-Match stays exact.
        if (newly_flagged_truncated && !cur_truncated) || (newly_flagged_overlap && !cur_overlap) {
            if newly_flagged_truncated {
                cur_truncated = true;
                initial_bits |= FACT_DPI_TRUNCATED;
            }
            if newly_flagged_overlap {
                cur_overlap = true;
                initial_bits |= FACT_TCP_OVERLAP;
            }
            continue;
        }
        break (outcome, need_more);
    };

    let mut outcome = outcome;
    let has_domain_deny = datasets.has_entries("domain_deny");
    let has_ja4_deny = datasets.has_entries("ja4_deny");
    let mut need_more = need_more;
    if is_syn_no_payload {
        if (has_domain_deny || has_ja4_deny) && outcome.action != RuleAction::Drop {
            need_more = true;
        }
        if need_more {
            return EvalResult::Pending {
                quic_buffered: false,
            };
        }
    }
    let need_dataset_tls = !is_syn_no_payload
        && (has_domain_deny || has_ja4_deny)
        && !view.has_ja4
        && pre_dns.is_none();
    let want_eager_tls = !is_syn_no_payload
        && eager_tls_fingerprints
        && !need_more
        && !quic_need_more
        && !quic_zero_rtt
        && !view.has_ja4
        && outcome.action != RuleAction::Drop;
    if (need_dataset_tls || want_eager_tls) && !view.has_ja4 {
        if is_tcp && payload.len() >= 5 && payload[0] == 0x16 && payload[1] == 0x03 {
            let mut ja4 = [0u8; 36];
            match parse_tls_client_hello_buffered(payload, &mut ja4, tls_scratch) {
                TlsParseStatus::Complete(tls) => {
                    copy_tls_fields_to_view(
                        &mut view,
                        tls.has_sni,
                        tls.has_ech,
                        tls.sni,
                        tls.alpn,
                        tls.ja4,
                    );
                }
                TlsParseStatus::NeedMore if need_dataset_tls => {
                    need_more = true;
                }
                TlsParseStatus::NeedMore | TlsParseStatus::Truncated | TlsParseStatus::NotTls => {}
            }
        } else if !is_tcp
            && !quic_attempted
            && classify_quic_packet(payload) == QuicPacketKind::Initial
        {
            if need_dataset_tls
                && let Some(ctx) = quic_ctx
                && let Ok((flow_idx, stage2_idx)) =
                    ctx.ensure_quic_slot(pkt.flow_key, now_sec, report)
            {
                quic_slot = Some((flow_idx, Some(stage2_idx)));
                let mut ja4 = [0u8; 36];
                let reasm = &mut ctx.quic_reasms[stage2_idx as usize];
                match reasm.process_initial(payload, &mut ja4, tls_scratch) {
                    QuicInitialOutcome::Complete(quic) => {
                        view.quic_is_quic = true;
                        view.quic_version = quic.version;
                        copy_tls_fields_to_view(
                            &mut view,
                            quic.has_sni,
                            quic.has_ech,
                            quic.sni,
                            quic.alpn,
                            quic.ja4,
                        );
                        if let Some(hdr) = parse_quic_long_header(payload) {
                            quic_meta = Some(capture_client_initial_meta(hdr, &view));
                        }
                    }
                    QuicInitialOutcome::NeedMore => {
                        need_more = true;
                        quic_need_more = true;
                    }
                    _ => {}
                }
            } else if want_eager_tls {
                let mut ja4 = [0u8; 36];
                eager_quic.reset();
                if let QuicInitialOutcome::Complete(quic) =
                    eager_quic.process_initial(payload, &mut ja4, tls_scratch)
                {
                    view.quic_is_quic = true;
                    view.quic_version = quic.version;
                    copy_tls_fields_to_view(
                        &mut view,
                        quic.has_sni,
                        quic.has_ech,
                        quic.sni,
                        quic.alpn,
                        quic.ja4,
                    );
                    if let Some(hdr) = parse_quic_long_header(payload) {
                        quic_meta = Some(capture_client_initial_meta(hdr, &view));
                    }
                }
            }
        }
    }

    let dataset_hit = (has_domain_deny
        && (view
            .tls_sni()
            .is_some_and(|s| datasets.matches_domain("domain_deny", s))
            || view
                .dns
                .as_ref()
                .is_some_and(|d| datasets.matches_domain("domain_deny", d.qname()))))
        || (has_ja4_deny
            && view.has_ja4
            && datasets.matches_ja4(
                "ja4_deny",
                core::str::from_utf8(&view.tls_ja4_buf).unwrap_or(""),
            ));
    if dataset_hit && outcome.action != RuleAction::Drop {
        outcome.action = RuleAction::Drop;
        outcome.mode = RuleMode::Enforce;
    }
    if let Some(entry) = migrated_entry
        && entry.blocked
        && outcome.action != RuleAction::Drop
    {
        outcome.action = RuleAction::Drop;
        outcome.mode = RuleMode::Enforce;
    }

    let mut explicit_zero_rtt_drop = false;
    if quic_zero_rtt {
        let is_explicit_drop = outcome.action == RuleAction::Drop
            && outcome
                .matched_rule_id
                .is_some_and(|id| (policy.rules()[id].needed_facts & FACT_QUIC) != 0);
        if !is_explicit_drop {
            return EvalResult::Pending {
                quic_buffered: false,
            };
        }
        explicit_zero_rtt_drop = true;
    } else if (need_more || quic_need_more) && !cur_overlap && !cur_truncated {
        let should_hold = outcome.matched_rule_id.is_none()
            || (quic_need_more
                && outcome
                    .matched_rule_id
                    .is_some_and(|id| (policy.rules()[id].needed_facts & FACT_TLS) != 0));
        if should_hold {
            return EvalResult::Pending {
                quic_buffered: matches!(quic_slot, Some((_, Some(_)))),
            };
        }
    }

    let (sni_hash, etld1_hash) = view.tls_sni().map_or((0, 0), |sni| {
        (
            fnv1a_64_ascii_lower(sni.as_bytes()),
            fnv1a_64_ascii_lower(extract_etld1(sni).as_bytes()),
        )
    });
    let ja4_hash = if view.has_ja4 {
        fnv1a_64_ascii_lower(&view.tls_ja4_buf)
    } else {
        0
    };

    let mut evasion_signals = 0u32;
    if view.tcp_overlap {
        evasion_signals |= EVASION_SIGNAL_TCP_OVERLAP;
    }
    if view.dpi_truncated {
        evasion_signals |= EVASION_SIGNAL_DPI_TRUNCATED;
    }
    if view.dns_mismatch {
        evasion_signals |= EVASION_SIGNAL_DNS_MISMATCH;
    }
    if view.ndp.mac_mismatch {
        evasion_signals |= EVASION_SIGNAL_NDP_MAC_MISMATCH;
    }
    if let Some(http) = view.http {
        if http.host_conflict {
            evasion_signals |= EVASION_SIGNAL_HTTP_HOST_CONFLICT;
        }
        if http.cl_te_conflict {
            evasion_signals |= EVASION_SIGNAL_HTTP_CL_TE_CONFLICT;
        }
        if http.invalid_ctl {
            evasion_signals |= EVASION_SIGNAL_HTTP_INVALID_CTL;
        }
        if http.path_traversal {
            evasion_signals |= EVASION_SIGNAL_HTTP_PATH_TRAVERSAL;
        }
    }
    if view.dns.is_some_and(|d| !d.valid_proto) {
        evasion_signals |= EVASION_SIGNAL_DNS_INVALID_PROTO;
    }

    let (dns_qname_hash, dns_etld1_hash, dns_qtype, dns_label_max_len, dns_rcode) =
        view.dns.as_ref().map_or((0, 0, 0, 0, 0), |dns| {
            let (qname_hash, etld1_hash) = if dns.valid_proto {
                let q = dns.qname();
                let e = dns.etld1();
                (
                    if q.is_empty() {
                        0
                    } else {
                        fnv1a_64_ascii_lower(q.as_bytes())
                    },
                    if e.is_empty() {
                        0
                    } else {
                        fnv1a_64_ascii_lower(e.as_bytes())
                    },
                )
            } else {
                (0, 0)
            };
            (
                qname_hash,
                etld1_hash,
                dns.qtype,
                dns.label_max_len,
                dns.rcode,
            )
        });
    let mut app_proto_id = if let Some(dns) = view.dns.as_ref()
        && dns.valid_proto
    {
        if dns.is_response { 5 } else { 4 }
    } else if view.quic_is_quic {
        2
    } else if view.has_ja4 {
        1
    } else if view.http.is_some() {
        3
    } else if view.ssh.is_some() {
        6
    } else if view.wg_kind.is_some() {
        7
    } else if view.ovpn.is_some() {
        8
    } else {
        0
    };
    if eager_fet_telemetry && !is_syn_no_payload && !payload.is_empty() {
        if app_proto_id == 0 {
            app_proto_id = classify_clear_proto_prefix(payload);
        }
        if (total_facts_requested & FACT_FET) == 0 && app_proto_id == 0 && view.dns.is_none() {
            view.fet_yes = classify_fet(&payload[..payload.len().min(256)]).is_fully_encrypted;
        }
    }

    let decision = FlowDecision {
        flow_key: pkt.flow_key,
        action: outcome.action,
        mode: outcome.mode,
        matched_rule_id: outcome.matched_rule_id,
        facts_requested: total_facts_requested,
        tls_has_ech: view.tls_has_ech,
        dns_valid_proto: view.dns.is_some_and(|d| d.valid_proto),
        fet_yes: view.fet_yes,
        tcp_overlap: view.tcp_overlap,
        dpi_truncated: view.dpi_truncated,
        sni_hash,
        etld1_hash,
        dns_qname_hash,
        dns_etld1_hash,
        ja4_hash,
        ja4t_hash: pre_ja4t.map_or(0, |j| j.hash),
        app_proto_id,
        dns_qtype,
        dns_label_max_len,
        dns_rcode,
        src_is_ep0: pkt.is_forward,
        evasion_signals,
    };
    let stateless_drop = !is_tcp
        && is_short_hint
        && migrated_entry.is_none()
        && outcome.mode == RuleMode::Enforce
        && outcome.action == RuleAction::Drop
        && (total_facts_requested & FACT_QUIC) != 0;
    report.decisions.push(decision);
    EvalResult::Decided {
        decision,
        quic_slot,
        quic_meta,
        explicit_zero_rtt_drop,
        stateless_drop,
    }
}

fn tunnel_identity_hash(tunnel: &TunnelMeta) -> u64 {
    if tunnel.depth == 0 {
        return 0;
    }
    let (ep0, ep1) = if tunnel.outer_src_ip <= tunnel.outer_dst_ip {
        (&tunnel.outer_src_ip, &tunnel.outer_dst_ip)
    } else {
        (&tunnel.outer_dst_ip, &tunnel.outer_src_ip)
    };
    let mut buf = [0u8; 40];
    buf[0] = tunnel.depth;
    buf[1] = tunnel.outer_proto;
    buf[2] = tunnel.outer_ip_version;
    buf[3] = u8::from(tunnel.has_gre_key);
    buf[4..20].copy_from_slice(ep0);
    buf[20..36].copy_from_slice(ep1);
    buf[36..40].copy_from_slice(&tunnel.gre_key.to_be_bytes());
    fnv1a_64(&buf) | 1
}

fn packet_meta_from_parsed(pkt: &ParsedIp<'_>) -> PacketMeta {
    let (src_ip, dst_ip, src_port, dst_port) = if pkt.is_forward {
        (
            pkt.flow_key.ep0_ip,
            pkt.flow_key.ep1_ip,
            pkt.flow_key.ep0_port,
            pkt.flow_key.ep1_port,
        )
    } else {
        (
            pkt.flow_key.ep1_ip,
            pkt.flow_key.ep0_ip,
            pkt.flow_key.ep1_port,
            pkt.flow_key.ep0_port,
        )
    };
    PacketMeta {
        src_ip,
        dst_ip,
        ip_version: pkt.ip_version,
        ip_proto: pkt.ip_proto,
        src_port,
        dst_port,
        vlan_id: pkt.vlan_id,
    }
}

#[cfg(test)]
mod tests {
    use thunderwall_policy::{PolicyCompiler, RuleSpec};

    use super::*;

    #[test]
    fn record_flow_decision_persists_metadata_and_clears_stage2_idx() {
        let key = CanonicalFlowKey::from_ipv4([10, 0, 0, 1], [1, 1, 1, 1], 50000, 443, 6, 0).0;
        let policy = PolicyCompiler::compile(
            &[RuleSpec {
                priority: 10,
                id: "drop-sni".to_string(),
                src_cidrs: Vec::new(),
                dst_cidrs: Vec::new(),
                ip_protos: vec![6],
                dst_ports: vec![(443, 443)],
                cel_expr: "tls.sni == 'blocked.example'".to_string(),
                action: RuleAction::Drop,
                mode: RuleMode::Enforce,
                max_packets: 16,
                max_bytes: 16_384,
            }],
            RuleAction::Allow,
        )
        .expect("policy compiles");
        let mut pipeline = InspectionPipeline::new(policy, &PipelineConfig::default());
        let (idx, _) = pipeline.flows.insert_or_evict(key, 1);
        let s2 = pipeline.stage2.alloc().expect("stage2 slot");
        pipeline.flows.get_by_idx_mut(idx).unwrap().hot.stage2_idx = s2;

        let decision = FlowDecision {
            flow_key: key,
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            matched_rule_id: Some(0),
            facts_requested: FACT_TLS,
            tls_has_ech: false,
            dns_valid_proto: false,
            fet_yes: false,
            tcp_overlap: false,
            dpi_truncated: false,
            sni_hash: 0x11,
            etld1_hash: 0x22,
            dns_qname_hash: 0,
            dns_etld1_hash: 0,
            ja4_hash: 0x33,
            ja4t_hash: 0x44,
            app_proto_id: 0,
            dns_qtype: 0,
            dns_label_max_len: 0,
            dns_rcode: 0,
            src_is_ep0: true,
            evasion_signals: 0,
        };
        pipeline.release_stage2_slot(s2);
        record_flow_decision(pipeline.flows.get_by_idx_mut(idx).unwrap(), &decision);

        let entry = pipeline.flows.get(&key).expect("flow remains in slab");
        assert_eq!(entry.hot.stage2_idx, u32::MAX);
        assert_eq!(entry.hot.flags, FLOW_DECIDED | FLOW_ACTION_DROP);
        assert_eq!(entry.hot.eval_cursor, 0);
        assert_eq!(entry.meta.sni_hash, 0x11);
        assert_eq!(entry.meta.etld1_hash, 0x22);
        assert_eq!(entry.meta.ja4_hash, 0x33);
        assert_eq!(pipeline.free_stage2_slots(), 1_024);

        let allow_decision = FlowDecision {
            action: RuleAction::Allow,
            matched_rule_id: None,
            ..decision
        };
        record_flow_decision(pipeline.flows.get_by_idx_mut(idx).unwrap(), &allow_decision);
        let entry = pipeline.flows.get(&key).expect("flow remains in slab");
        assert_eq!(entry.hot.flags, FLOW_DECIDED | FLOW_ACTION_ALLOW);
        assert_eq!(entry.hot.eval_cursor, NO_MATCHED_RULE);
    }
}
