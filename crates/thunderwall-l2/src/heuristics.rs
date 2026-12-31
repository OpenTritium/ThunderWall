//! Bounded cross-flow Tier C statistical heuristics (`StreamFlowEvents` -> L0 TTL ban / shadow alert).
//!
//! Covers slow cross-flow DNS tunnel detection (`Hll64` cardinality + `NXDOMAIN` / suspect qtype /
//! long-label ratios), `Hysteria2` UDP port-hopping correlation, `PT` peer/port fan-out, opaque
//! encrypted TCP (`VLESS`/`MTProto`), and `Stratum` mining heuristics.

use std::fmt;
use std::net::IpAddr;
use std::num::{NonZeroU32, NonZeroUsize};

use lru::LruCache;
use thunderwall_api::Action as ApiAction;
use thunderwall_common::{AppProtoId, IpProto};
use thunderwall_rpc::FlowEvent;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;

use crate::allowlist::IpAllowlist;
use crate::window::{DualBucket, proto_action_to_api};
use thunderwall_common::{IpAddrPair, PacketMeta};

const STRATUM_PORTS: [u16; 8] = [3333, 4444, 5555, 7777, 14_433, 14_444, 45_560, 45_700];

/// Operating mode for [`HeuristicEngine`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HeuristicMode {
    /// Heuristics disabled (`StreamFlowEvents` skips allow verdicts).
    #[default]
    Disabled,
    /// Emit shadow alerts without issuing `UpsertFlowOverride` bans.
    Shadow,
    /// Enforce triggered heuristics via `UpsertFlowOverride` TTL bans.
    Enforce,
}

impl HeuristicMode {
    /// Returns `true` when heuristics are active (`Shadow` or `Enforce`).
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    /// Returns `true` when heuristics only log shadow alerts without issuing overrides.
    pub const fn is_shadow_only(self) -> bool {
        matches!(self, Self::Shadow)
    }
}

/// Validated non-zero exact-set detector threshold up to [`Self::MAX`].
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExactSetThreshold(NonZeroU32);

impl ExactSetThreshold {
    /// Maximum threshold and number of values held by each exact set.
    pub const MAX: u32 = 32;

    /// Validates that `value` lies in `1..=Self::MAX`.
    ///
    /// # Errors
    /// Returns a descriptive error when `value` is `0` or exceeds [`Self::MAX`].
    pub fn try_new(value: u32) -> Result<Self, String> {
        let Some(nz) = NonZeroU32::new(value) else {
            return Err(format!("threshold must be in 1..={}, got 0", Self::MAX));
        };
        if value > Self::MAX {
            return Err(format!(
                "threshold must be in 1..={}, got {value}",
                Self::MAX
            ));
        }
        Ok(Self(nz))
    }

    const fn from_const(value: u32) -> Self {
        match NonZeroU32::new(value) {
            Some(nz) if value <= Self::MAX => Self(nz),
            _ => panic!("default ExactSetThreshold must be in 1..=32"),
        }
    }

    /// Returns the validated threshold as `u32`.
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// Returns the inner [`NonZeroU32`].
    pub const fn as_non_zero(self) -> NonZeroU32 {
        self.0
    }
}

impl fmt::Display for ExactSetThreshold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Tunable thresholds and memory bounds for [`HeuristicEngine`].
#[derive(Clone, Debug)]
pub struct HeuristicConfig {
    /// Operating mode controlling subscription and shadow vs enforce behavior.
    pub mode: HeuristicMode,
    /// Sliding-window bucket width in seconds.
    pub window_sec: u64,
    /// Per-`(ip, kind)` cooldown duration in seconds after emitting an action.
    pub cooldown_sec: u64,
    /// Override TTL in seconds written to L0 `OVERRIDE_*` maps when enforcing.
    pub ban_ttl_sec: u32,
    /// Whether escalated overrides also trigger active TCP `RST|ACK` teardown.
    pub send_rst: bool,
    /// Hard cap on entries stored per internal detector table.
    pub max_entries: usize,
    /// Minimum DNS queries per `(client_ip, etld1)` within window to evaluate tunneling.
    pub dns_tunnel_min_queries: u32,
    /// Minimum HLL-estimated unique `qname`s per `(client_ip, etld1)`.
    pub dns_tunnel_min_unique: u32,
    /// Minimum percentage (`0..=100`) of unique `qname`s relative to total queries.
    pub dns_tunnel_min_unique_ratio_pct: u32,
    /// Label length threshold counted toward long-label tunneling ratio.
    pub dns_tunnel_long_label: u32,
    /// Minimum distinct UDP `fet_yes` destination ports to one `dst_ip` for `Hysteria2`.
    pub hysteria2_min_ports: ExactSetThreshold,
    /// Minimum distinct peer IPs for `PT` fan-out.
    pub pt_min_peers: ExactSetThreshold,
    /// Minimum distinct high destination ports for `PT` fan-out.
    pub pt_min_ports: ExactSetThreshold,
    /// Minimum distinct `src_port` opaque encrypted TCP flows to one `(dst_ip, dst_port)`.
    pub opaque_tcp_min_flows: ExactSetThreshold,
    /// Minimum distinct `src_port` non-HTTP/non-TLS TCP flows to a `Stratum` port.
    pub stratum_min_flows: ExactSetThreshold,
}

impl Default for HeuristicConfig {
    fn default() -> Self {
        Self {
            mode: HeuristicMode::Disabled,
            window_sec: 120,
            cooldown_sec: 120,
            ban_ttl_sec: 300,
            send_rst: false,
            max_entries: 4_096,
            dns_tunnel_min_queries: 20,
            dns_tunnel_min_unique: 16,
            dns_tunnel_min_unique_ratio_pct: 60,
            dns_tunnel_long_label: 28,
            hysteria2_min_ports: ExactSetThreshold::from_const(8),
            pt_min_peers: ExactSetThreshold::from_const(12),
            pt_min_ports: ExactSetThreshold::from_const(8),
            opaque_tcp_min_flows: ExactSetThreshold::from_const(10),
            stratum_min_flows: ExactSetThreshold::from_const(5),
        }
    }
}

impl HeuristicConfig {
    /// Returns `true` when heuristics are active (`Shadow` or `Enforce`).
    pub const fn is_enabled(&self) -> bool {
        self.mode.is_enabled()
    }

    /// Returns `true` when heuristics only log shadow alerts without issuing overrides.
    pub const fn is_shadow_only(&self) -> bool {
        self.mode.is_shadow_only()
    }
}

/// Detector family identifier emitted in [`HeuristicAction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HeuristicKind {
    DnsTunnel,
    Hysteria2,
    Pt,
    VlessMtproto,
    Stratum,
}

impl HeuristicKind {
    /// Returns the canonical snake-case wire/log identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsTunnel => "dns_tunnel",
            Self::Hysteria2 => "hysteria2",
            Self::Pt => "pt",
            Self::VlessMtproto => "vless_mtproto",
            Self::Stratum => "stratum",
        }
    }
}

/// Direction of a validated DNS message carried by a flow verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DnsMessageKind {
    Query,
    Response,
}

/// Extracted directional verdict metadata consumed by [`HeuristicEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeuristicSignal<'a> {
    pub ips: IpAddrPair,
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_proto: IpProto,
    pub action: ApiAction,
    pub app_proto: AppProtoId,
    pub has_tls_sni: bool,
    pub has_tls_ja4: bool,
    pub dns_kind: Option<DnsMessageKind>,
    pub dns_qname: &'a str,
    pub dns_etld1: &'a str,
    pub dns_qtype: u16,
    pub dns_label_max_len: u8,
    pub dns_rcode: u8,
    pub fet_yes: bool,
}

/// Action emitted when a heuristic crosses its threshold outside allowlist and cooldown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeuristicAction {
    pub kind: HeuristicKind,
    pub ip: IpAddr,
    pub ttl_sec: u32,
    pub send_rst: bool,
    pub shadow_only: bool,
    pub reason: String,
}

/// Compact 64-register `HyperLogLog` sketch (`p = 6`, 64 bytes total).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hll64 {
    registers: [u8; Self::REGISTERS],
}

impl Default for Hll64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Hll64 {
    const PRECISION: u32 = 6;
    const REGISTERS: usize = 1 << Self::PRECISION;
    // Correction coefficient for a 64-register sketch.
    const ALPHA: f64 = 0.709;

    /// Creates an empty 64-register `HyperLogLog` sketch.
    pub const fn new() -> Self {
        Self {
            registers: [0u8; Self::REGISTERS],
        }
    }

    /// Inserts an ASCII-lowercased string element into the sketch.
    pub fn add_str(&mut self, value: &str) {
        self.add_hash(thunderwall_common::hash::fnv1a_64_ascii_lower(
            value.as_bytes(),
        ));
    }

    /// Inserts a pre-hashed 64-bit value after `SplitMix64` avalanche mixing.
    pub fn add_hash(&mut self, hash: u64) {
        let mixed = splitmix64(hash);
        let idx = (mixed & ((Self::REGISTERS as u64) - 1)) as usize;
        // The shift contributes PRECISION leading zeros. Counting starts at one,
        // so an all-zero remainder naturally gets the maximum rank.
        let rem = mixed >> Self::PRECISION;
        let rank = (rem.leading_zeros() + 1 - Self::PRECISION) as u8;
        if rank > self.registers[idx] {
            self.registers[idx] = rank;
        }
    }

    /// Returns the register-wise union of `self` and `other`.
    #[must_use]
    pub fn merge(&self, other: &Self) -> Self {
        let mut out = [0u8; Self::REGISTERS];
        for i in 0..Self::REGISTERS {
            out[i] = self.registers[i].max(other.registers[i]);
        }
        Self { registers: out }
    }

    /// Estimates distinct cardinality using linear counting when registers remain empty.
    #[expect(clippy::cast_sign_loss, clippy::cast_precision_loss)]
    pub fn estimate(&self) -> u32 {
        let mut zeros = 0usize;
        for &r in &self.registers {
            if r == 0 {
                zeros += 1;
            }
        }
        if zeros == Self::REGISTERS {
            return 0;
        }
        let m = Self::REGISTERS as f64;
        let raw = if zeros > 0 {
            m * (m / (zeros as f64)).ln()
        } else {
            let sum: f64 = self
                .registers
                .iter()
                .map(|&r| 2.0_f64.powi(-i32::from(r)))
                .sum();
            Self::ALPHA * m * m / sum
        };
        raw.round().clamp(0.0, f64::from(u32::MAX)) as u32
    }
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn hash_ip(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(v4) => splitmix64(u64::from(u32::from(v4))),
        IpAddr::V6(v6) => {
            let raw = u128::from(v6);
            splitmix64((raw as u64) ^ splitmix64((raw >> 64) as u64))
        }
    }
}

const fn is_suspect_dns_qtype(qtype: u16) -> bool {
    matches!(qtype, 5 | 10 | 15 | 16 | 255)
}

const fn is_known_clear_app_proto(app_proto: AppProtoId) -> bool {
    !matches!(app_proto, AppProtoId::Unknown)
}

/// Extracts a directional [`HeuristicSignal`] from a `FlowEvent` carrying a `FlowVerdict`.
pub fn extract_heuristic_signal(event: &FlowEvent) -> Option<HeuristicSignal<'_>> {
    let Some(EventPayload::Verdict(verdict)) = event.payload.as_ref() else {
        return None;
    };
    let packet = PacketMeta::try_from(verdict.key.as_option()?).ok()?;
    let src_port = packet.src_port;
    let dns_qtype = u16::try_from(verdict.dns_qtype).unwrap_or(0);
    let dns_label_max_len = u8::try_from(verdict.dns_label_max_len).unwrap_or(u8::MAX);
    let dns_rcode = u8::try_from(verdict.dns_rcode).unwrap_or(0);
    let app_proto = verdict
        .app_proto
        .parse::<u16>()
        .ok()
        .map_or(AppProtoId::Unknown, AppProtoId::from_u16);
    let dns_kind = verdict.dns_valid_proto.then_some(
        if app_proto == AppProtoId::DnsResponse || src_port == 53 {
            DnsMessageKind::Response
        } else {
            DnsMessageKind::Query
        },
    );
    Some(HeuristicSignal {
        ips: packet.ips,
        src_port,
        dst_port: packet.dst_port,
        ip_proto: IpProto::new(packet.ip_proto),
        action: proto_action_to_api(verdict.action),
        app_proto,
        has_tls_sni: !verdict.tls_sni.is_empty(),
        has_tls_ja4: !verdict.tls_ja4.is_empty(),
        dns_kind,
        dns_qname: verdict.dns_qname.as_str(),
        dns_etld1: verdict.dns_etld1.as_str(),
        dns_qtype,
        dns_label_max_len,
        dns_rcode,
        fet_yes: verdict.fet_yes,
    })
}

#[derive(Clone, Copy, Debug, Default)]
struct Set32 {
    items: [u64; ExactSetThreshold::MAX as usize],
    len: u8,
}

impl Set32 {
    fn insert(&mut self, val: u64) {
        let len = usize::from(self.len);
        if self.items[..len].contains(&val) || len >= self.items.len() {
            return;
        }
        self.items[len] = val;
        self.len += 1;
    }

    fn union_len(&self, other: &Self) -> u32 {
        let cur_len = usize::from(self.len);
        let other_len = usize::from(other.len);
        let mut count = u32::from(self.len);
        for &v in &other.items[..other_len] {
            if !self.items[..cur_len].contains(&v) {
                count = count.saturating_add(1);
            }
        }
        count
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct DnsBucket {
    queries: u32,
    suspect_qtypes: u32,
    long_labels: u32,
    nxdomain: u32,
    hll: Hll64,
}

#[derive(Clone, Copy, Debug, Default)]
struct PtBucket {
    peers: Set32,
    ports: Set32,
}

fn observe_distinct<K: Copy + Eq + std::hash::Hash>(
    table: &mut LruCache<K, DualBucket<Set32>>,
    window_sec: u64,
    key: K,
    sample: u64,
    threshold: u32,
    now_sec: u64,
) -> Option<u32> {
    let bucket = now_sec / window_sec;
    let entry = table.get_or_insert_mut(key, || DualBucket::new(bucket, now_sec));
    if !entry.advance(bucket, now_sec) {
        return None;
    }
    entry.cur.insert(sample);
    let distinct = entry.cur.union_len(&entry.prev);
    if distinct < threshold {
        return None;
    }
    entry.clear();
    Some(distinct)
}

/// Bounded cross-flow Tier C heuristic correlation engine.
#[derive(Debug)]
pub struct HeuristicEngine {
    config: HeuristicConfig,
    allowlist: IpAllowlist,
    dns_entries: LruCache<(IpAddr, u64), DualBucket<DnsBucket>>,
    hysteria2_entries: LruCache<IpAddrPair, DualBucket<Set32>>,
    pt_entries: LruCache<IpAddr, DualBucket<PtBucket>>,
    opaque_tcp_entries: LruCache<(IpAddrPair, u16), DualBucket<Set32>>,
    stratum_entries: LruCache<(IpAddrPair, u16), DualBucket<Set32>>,
    cooldowns: LruCache<(IpAddr, HeuristicKind), u64>,
}

impl HeuristicEngine {
    /// Creates a bounded heuristic engine protecting `allowlist`.
    pub fn new(config: HeuristicConfig, allowlist: IpAllowlist) -> Self {
        let cap = NonZeroUsize::new(config.max_entries).unwrap_or(NonZeroUsize::MIN);
        let mut cfg = config;
        cfg.window_sec = cfg.window_sec.max(1);
        cfg.ban_ttl_sec = cfg.ban_ttl_sec.max(1);
        cfg.max_entries = cap.get();
        Self {
            config: cfg,
            allowlist,
            dns_entries: LruCache::sparse(cap),
            hysteria2_entries: LruCache::sparse(cap),
            pt_entries: LruCache::sparse(cap),
            opaque_tcp_entries: LruCache::sparse(cap),
            stratum_entries: LruCache::sparse(cap),
            cooldowns: LruCache::sparse(cap),
        }
    }

    /// Returns `true` when heuristics are enabled.
    pub const fn is_enabled(&self) -> bool {
        self.config.is_enabled()
    }

    /// Returns `true` when heuristics only log shadow alerts without issuing overrides.
    pub const fn is_shadow_only(&self) -> bool {
        self.config.is_shadow_only()
    }

    /// Returns the number of tracked `(client_ip, etld1)` DNS buckets.
    pub fn tracked_dns(&self) -> usize {
        self.dns_entries.len()
    }

    /// Returns the number of tracked `(src_ip, dst_ip)` `Hysteria2` buckets.
    pub fn tracked_hysteria2(&self) -> usize {
        self.hysteria2_entries.len()
    }

    /// Returns the number of tracked `PT` source IP buckets.
    pub fn tracked_pt(&self) -> usize {
        self.pt_entries.len()
    }

    /// Returns the number of tracked opaque TCP `(src_ip, dst_ip, dst_port)` buckets.
    pub fn tracked_opaque_tcp(&self) -> usize {
        self.opaque_tcp_entries.len()
    }

    /// Returns the number of tracked `Stratum` `(src_ip, dst_ip, dst_port)` buckets.
    pub fn tracked_stratum(&self) -> usize {
        self.stratum_entries.len()
    }

    /// Evaluates a single `FlowEvent` at `now_sec`, returning any triggered [`HeuristicAction`]s.
    pub fn observe_event(&mut self, event: &FlowEvent, now_sec: u64) -> Vec<HeuristicAction> {
        if !self.config.is_enabled() {
            return Vec::new();
        }
        let Some(signal) = extract_heuristic_signal(event) else {
            return Vec::new();
        };
        let mut actions = Vec::new();
        if let Some(action) = self.observe_dns(&signal, now_sec) {
            actions.push(action);
        }
        if let Some(action) = self.observe_hysteria2(&signal, now_sec) {
            actions.push(action);
        }
        if let Some(action) = self.observe_pt(&signal, now_sec) {
            actions.push(action);
        }
        if let Some(action) = self.observe_opaque_tcp(&signal, now_sec) {
            actions.push(action);
        }
        if let Some(action) = self.observe_stratum(&signal, now_sec) {
            actions.push(action);
        }
        actions
    }

    fn is_cooling_down(&self, ip: IpAddr, kind: HeuristicKind, now_sec: u64) -> bool {
        self.cooldowns
            .peek(&(ip, kind))
            .is_some_and(|&until| until > now_sec)
    }

    fn emit_action(
        &mut self,
        kind: HeuristicKind,
        ip: IpAddr,
        reason: String,
        now_sec: u64,
    ) -> HeuristicAction {
        self.cooldowns
            .put((ip, kind), now_sec.saturating_add(self.config.cooldown_sec));
        HeuristicAction {
            kind,
            ip,
            ttl_sec: self.config.ban_ttl_sec,
            send_rst: self.config.send_rst,
            shadow_only: self.config.is_shadow_only(),
            reason,
        }
    }

    fn observe_dns(&mut self, sig: &HeuristicSignal<'_>, now_sec: u64) -> Option<HeuristicAction> {
        let dns_kind = sig.dns_kind?;
        if sig.dns_etld1.is_empty() || sig.action == ApiAction::Drop {
            return None;
        }
        let is_response = dns_kind == DnsMessageKind::Response;
        // Attribute DNS responses (e.g., NXDOMAIN) to the client `dst_ip`, never the resolver.
        let client_ip = if is_response {
            sig.ips.dst()
        } else {
            sig.ips.src()
        };
        if self.allowlist.is_protected_ip(client_ip)
            || self.is_cooling_down(client_ip, HeuristicKind::DnsTunnel, now_sec)
        {
            return None;
        }
        if is_response && sig.dns_rcode != 3 {
            return None;
        }
        if !is_response && sig.dns_qname.is_empty() {
            return None;
        }

        let etld1_hash = thunderwall_common::hash::fnv1a_64_ascii_lower(sig.dns_etld1.as_bytes());
        let key = (client_ip, etld1_hash);
        let bucket = now_sec / self.config.window_sec;
        let entry = self
            .dns_entries
            .get_or_insert_mut(key, || DualBucket::new(bucket, now_sec));
        if !entry.advance(bucket, now_sec) {
            return None;
        }

        if is_response {
            entry.cur.nxdomain = entry.cur.nxdomain.saturating_add(1);
        } else {
            entry.cur.queries = entry.cur.queries.saturating_add(1);
            entry.cur.hll.add_str(sig.dns_qname);
            if is_suspect_dns_qtype(sig.dns_qtype) {
                entry.cur.suspect_qtypes = entry.cur.suspect_qtypes.saturating_add(1);
            }
            if u32::from(sig.dns_label_max_len) >= self.config.dns_tunnel_long_label {
                entry.cur.long_labels = entry.cur.long_labels.saturating_add(1);
            }
        }

        let eff_queries = entry.cur.queries.saturating_add(entry.prev.queries);
        if eff_queries < self.config.dns_tunnel_min_queries {
            return None;
        }
        let est_unique = entry.cur.hll.merge(&entry.prev.hll).estimate();
        if est_unique < self.config.dns_tunnel_min_unique {
            return None;
        }
        if u64::from(est_unique).saturating_mul(100)
            < u64::from(eff_queries)
                .saturating_mul(u64::from(self.config.dns_tunnel_min_unique_ratio_pct))
        {
            return None;
        }

        let eff_long = entry.cur.long_labels.saturating_add(entry.prev.long_labels);
        let eff_suspect = entry
            .cur
            .suspect_qtypes
            .saturating_add(entry.prev.suspect_qtypes);
        let eff_nxdomain = entry.cur.nxdomain.saturating_add(entry.prev.nxdomain);

        let high_long =
            u64::from(eff_long).saturating_mul(100) >= u64::from(eff_queries).saturating_mul(50);
        let high_suspect =
            u64::from(eff_suspect).saturating_mul(100) >= u64::from(eff_queries).saturating_mul(50);
        let high_nxdomain = u64::from(eff_nxdomain).saturating_mul(100)
            >= u64::from(eff_queries).saturating_mul(40);
        if !(high_long || high_suspect || high_nxdomain) {
            return None;
        }

        entry.clear();
        let reason = format!(
            "q={eff_queries},uniq={est_unique},long={eff_long},suspect={eff_suspect},nx={eff_nxdomain}"
        );
        Some(self.emit_action(HeuristicKind::DnsTunnel, client_ip, reason, now_sec))
    }

    fn observe_hysteria2(
        &mut self,
        sig: &HeuristicSignal<'_>,
        now_sec: u64,
    ) -> Option<HeuristicAction> {
        if sig.ip_proto != IpProto::UDP
            || !sig.fet_yes
            || sig.has_tls_sni
            || sig.has_tls_ja4
            || sig.dst_port == 53
            || (sig.dst_port < 1024 && sig.dst_port != 443)
            || sig.action == ApiAction::Drop
        {
            return None;
        }
        if self.allowlist.is_protected_ip(sig.ips.src())
            || self.is_cooling_down(sig.ips.src(), HeuristicKind::Hysteria2, now_sec)
        {
            return None;
        }
        let distinct_ports = observe_distinct(
            &mut self.hysteria2_entries,
            self.config.window_sec,
            sig.ips,
            u64::from(sig.dst_port),
            self.config.hysteria2_min_ports.get(),
            now_sec,
        )?;
        let reason = format!("dst={},ports={distinct_ports}", sig.ips.dst());
        Some(self.emit_action(HeuristicKind::Hysteria2, sig.ips.src(), reason, now_sec))
    }

    fn observe_pt(&mut self, sig: &HeuristicSignal<'_>, now_sec: u64) -> Option<HeuristicAction> {
        if !matches!(sig.ip_proto, IpProto::TCP | IpProto::UDP)
            || !sig.fet_yes
            || sig.has_tls_sni
            || sig.has_tls_ja4
            || sig.dst_port < 1024
            || sig.action == ApiAction::Drop
        {
            return None;
        }
        if self.allowlist.is_protected_ip(sig.ips.src())
            || self.is_cooling_down(sig.ips.src(), HeuristicKind::Pt, now_sec)
        {
            return None;
        }
        let bucket = now_sec / self.config.window_sec;
        let entry = self
            .pt_entries
            .get_or_insert_mut(sig.ips.src(), || DualBucket::new(bucket, now_sec));
        if !entry.advance(bucket, now_sec) {
            return None;
        }
        entry.cur.peers.insert(hash_ip(sig.ips.dst()));
        entry.cur.ports.insert(u64::from(sig.dst_port));
        let distinct_peers = entry.cur.peers.union_len(&entry.prev.peers);
        let distinct_ports = entry.cur.ports.union_len(&entry.prev.ports);
        if distinct_peers < self.config.pt_min_peers.get()
            || distinct_ports < self.config.pt_min_ports.get()
        {
            return None;
        }
        entry.clear();
        let reason = format!("peers={distinct_peers},ports={distinct_ports}");
        Some(self.emit_action(HeuristicKind::Pt, sig.ips.src(), reason, now_sec))
    }

    fn observe_opaque_tcp(
        &mut self,
        sig: &HeuristicSignal<'_>,
        now_sec: u64,
    ) -> Option<HeuristicAction> {
        if sig.ip_proto != IpProto::TCP
            || !sig.fet_yes
            || sig.has_tls_sni
            || sig.has_tls_ja4
            || is_known_clear_app_proto(sig.app_proto)
            || sig.action == ApiAction::Drop
        {
            return None;
        }
        if self.allowlist.is_protected_ip(sig.ips.src())
            || self.is_cooling_down(sig.ips.src(), HeuristicKind::VlessMtproto, now_sec)
        {
            return None;
        }
        let flows = observe_distinct(
            &mut self.opaque_tcp_entries,
            self.config.window_sec,
            (sig.ips, sig.dst_port),
            u64::from(sig.src_port),
            self.config.opaque_tcp_min_flows.get(),
            now_sec,
        )?;
        let reason = format!("dst={}:{},flows={flows}", sig.ips.dst(), sig.dst_port);
        Some(self.emit_action(HeuristicKind::VlessMtproto, sig.ips.src(), reason, now_sec))
    }

    fn observe_stratum(
        &mut self,
        sig: &HeuristicSignal<'_>,
        now_sec: u64,
    ) -> Option<HeuristicAction> {
        if sig.ip_proto != IpProto::TCP
            || !STRATUM_PORTS.contains(&sig.dst_port)
            || sig.has_tls_sni
            || sig.has_tls_ja4
            || is_known_clear_app_proto(sig.app_proto)
            || sig.action == ApiAction::Drop
        {
            return None;
        }
        if self.allowlist.is_protected_ip(sig.ips.src())
            || self.is_cooling_down(sig.ips.src(), HeuristicKind::Stratum, now_sec)
        {
            return None;
        }
        let flows = observe_distinct(
            &mut self.stratum_entries,
            self.config.window_sec,
            (sig.ips, sig.dst_port),
            u64::from(sig.src_port),
            self.config.stratum_min_flows.get(),
            now_sec,
        )?;
        let reason = format!("pool={}:{},flows={flows}", sig.ips.dst(), sig.dst_port);
        Some(self.emit_action(HeuristicKind::Stratum, sig.ips.src(), reason, now_sec))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_set_threshold_and_heuristic_mode_enforce_invariants() {
        assert!(!HeuristicMode::Disabled.is_enabled());
        assert!(!HeuristicMode::Disabled.is_shadow_only());
        assert!(HeuristicMode::Shadow.is_enabled());
        assert!(HeuristicMode::Shadow.is_shadow_only());
        assert!(HeuristicMode::Enforce.is_enabled());
        assert!(!HeuristicMode::Enforce.is_shadow_only());

        assert_eq!(ExactSetThreshold::try_new(1).expect("1").get(), 1);
        assert_eq!(
            ExactSetThreshold::try_new(ExactSetThreshold::MAX)
                .expect("32")
                .get(),
            32
        );
        assert!(ExactSetThreshold::try_new(0).is_err());
        assert!(ExactSetThreshold::try_new(ExactSetThreshold::MAX + 1).is_err());

        let default_cfg = HeuristicConfig::default();
        assert_eq!(default_cfg.mode, HeuristicMode::Disabled);
        assert!(!default_cfg.is_enabled());
        assert_eq!(default_cfg.hysteria2_min_ports.get(), 8);
        assert_eq!(default_cfg.pt_min_peers.get(), 12);
        assert_eq!(default_cfg.pt_min_ports.get(), 8);
        assert_eq!(default_cfg.opaque_tcp_min_flows.get(), 10);
        assert_eq!(default_cfg.stratum_min_flows.get(), 5);
    }
}
