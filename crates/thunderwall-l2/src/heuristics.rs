//! Bounded cross-flow Tier C statistical heuristics (`StreamFlowEvents` -> L0 TTL ban / shadow alert).
//!
//! Covers slow cross-flow DNS tunnel detection (`Hll64` cardinality + `NXDOMAIN` / suspect qtype /
//! long-label ratios), `Hysteria2` UDP port-hopping correlation, `PT` peer/port fan-out, opaque
//! encrypted TCP (`VLESS`/`MTProto`), and `Stratum` mining heuristics.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use buffa::EnumValue;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use thunderwall_rpc::{Action, FlowEvent};

use crate::allowlist::IpAllowlist;

const HLL_REGISTERS: usize = 64;
const HLL_ALPHA_64: f64 = 0.709;
const STRATUM_PORTS: [u16; 8] = [3333, 4444, 5555, 7777, 14_433, 14_444, 45_560, 45_700];

/// Tunable thresholds and memory bounds for [`HeuristicEngine`].
#[derive(Clone, Debug)]
pub struct HeuristicConfig {
    /// Master enable switch (controls `include_allow_verdicts` subscription).
    pub enabled: bool,
    /// When `true`, emit shadow alerts without calling `UpsertFlowOverride`.
    pub shadow_only: bool,
    /// Sliding-window bucket width in seconds.
    pub window_sec: u64,
    /// Per-`(ip, kind)` cooldown duration in seconds after emitting an action.
    pub cooldown_sec: u64,
    /// Override TTL in seconds written to L0 `OVERRIDE_*` maps when not in shadow mode.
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
    pub hysteria2_min_ports: u32,
    /// Minimum distinct peer IPs for `PT` fan-out.
    pub pt_min_peers: u32,
    /// Minimum distinct high destination ports for `PT` fan-out.
    pub pt_min_ports: u32,
    /// Minimum distinct `src_port` opaque encrypted TCP flows to one `(dst_ip, dst_port)`.
    pub opaque_tcp_min_flows: u32,
    /// Minimum distinct `src_port` non-HTTP/non-TLS TCP flows to a `Stratum` port.
    pub stratum_min_flows: u32,
}

impl Default for HeuristicConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            shadow_only: false,
            window_sec: 120,
            cooldown_sec: 120,
            ban_ttl_sec: 300,
            send_rst: false,
            max_entries: 4_096,
            dns_tunnel_min_queries: 20,
            dns_tunnel_min_unique: 16,
            dns_tunnel_min_unique_ratio_pct: 60,
            dns_tunnel_long_label: 28,
            hysteria2_min_ports: 8,
            pt_min_peers: 12,
            pt_min_ports: 8,
            opaque_tcp_min_flows: 10,
            stratum_min_flows: 5,
        }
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

/// Extracted directional verdict metadata consumed by [`HeuristicEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)]
pub struct HeuristicSignal<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_proto: u8,
    pub is_allow: bool,
    pub is_drop: bool,
    pub is_shadow: bool,
    pub app_proto: &'a str,
    pub has_tls_sni: bool,
    pub has_tls_ja4: bool,
    pub dns_valid_proto: bool,
    pub dns_is_response: bool,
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
    registers: [u8; HLL_REGISTERS],
}

impl Default for Hll64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Hll64 {
    /// Creates an empty 64-register `HyperLogLog` sketch.
    pub const fn new() -> Self {
        Self {
            registers: [0u8; HLL_REGISTERS],
        }
    }

    /// Inserts an ASCII-lowercased string element into the sketch.
    pub fn add_str(&mut self, value: &str) {
        self.add_hash(fnv1a_64_lower(value.as_bytes()));
    }

    /// Inserts a pre-hashed 64-bit value after `SplitMix64` avalanche mixing.
    pub fn add_hash(&mut self, hash: u64) {
        let mixed = splitmix64(hash);
        let idx = (mixed & ((HLL_REGISTERS as u64) - 1)) as usize;
        let rem = mixed >> 6;
        let rank = if rem == 0 {
            59
        } else {
            (rem.leading_zeros() as u8).saturating_sub(5).min(59)
        };
        if rank > self.registers[idx] {
            self.registers[idx] = rank;
        }
    }

    /// Returns the register-wise union of `self` and `other`.
    #[must_use]
    pub fn merge(&self, other: &Self) -> Self {
        let mut out = [0u8; HLL_REGISTERS];
        for i in 0..HLL_REGISTERS {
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
        if zeros == HLL_REGISTERS {
            return 0;
        }
        let m = HLL_REGISTERS as f64;
        let raw = if zeros > 0 {
            m * (m / (zeros as f64)).ln()
        } else {
            let sum: f64 = self
                .registers
                .iter()
                .map(|&r| 2.0_f64.powi(-i32::from(r)))
                .sum();
            HLL_ALPHA_64 * m * m / sum
        };
        raw.round().clamp(0.0, f64::from(u32::MAX)) as u32
    }
}

fn parse_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(bytes);
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

fn fnv1a_64_lower(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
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

fn is_known_clear_app_proto(app_proto: &str) -> bool {
    matches!(app_proto, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8")
}

/// Extracts a directional [`HeuristicSignal`] from a `FlowEvent` carrying a `FlowVerdict`.
pub fn extract_heuristic_signal(event: &FlowEvent) -> Option<HeuristicSignal<'_>> {
    let Some(EventPayload::Verdict(verdict)) = event.payload.as_ref() else {
        return None;
    };
    let key = verdict.key.as_option()?;
    let src_ip = parse_ip(&key.src_ip)?;
    let dst_ip = parse_ip(&key.dst_ip)?;
    let src_port = u16::try_from(key.src_port).ok()?;
    let dst_port = u16::try_from(key.dst_port).ok()?;
    let ip_proto = u8::try_from(key.ip_proto).ok()?;
    let dns_qtype = u16::try_from(verdict.dns_qtype).unwrap_or(0);
    let dns_label_max_len = u8::try_from(verdict.dns_label_max_len).unwrap_or(u8::MAX);
    let dns_rcode = u8::try_from(verdict.dns_rcode).unwrap_or(0);
    let app_proto = verdict.app_proto.as_str();
    let dns_is_response = verdict.dns_valid_proto && (app_proto == "5" || src_port == 53);
    Some(HeuristicSignal {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        ip_proto,
        is_allow: verdict.action == EnumValue::Known(Action::ACTION_ALLOW),
        is_drop: verdict.action == EnumValue::Known(Action::ACTION_DROP),
        is_shadow: verdict.action == EnumValue::Known(Action::ACTION_SHADOW_LOG),
        app_proto,
        has_tls_sni: !verdict.tls_sni.is_empty(),
        has_tls_ja4: !verdict.tls_ja4.is_empty(),
        dns_valid_proto: verdict.dns_valid_proto,
        dns_is_response,
        dns_qname: verdict.dns_qname.as_str(),
        dns_etld1: verdict.dns_etld1.as_str(),
        dns_qtype,
        dns_label_max_len,
        dns_rcode,
        fet_yes: verdict.fet_yes,
    })
}

const EXACT_SET_CAP: usize = 32;

#[derive(Clone, Copy, Debug)]
struct ExactSet32 {
    cur: [u64; EXACT_SET_CAP],
    cur_len: u8,
    prev: [u64; EXACT_SET_CAP],
    prev_len: u8,
    cur_bucket: u64,
    last_sec: u64,
}

impl ExactSet32 {
    const fn new(bucket: u64, now_sec: u64) -> Self {
        Self {
            cur: [0; EXACT_SET_CAP],
            cur_len: 0,
            prev: [0; EXACT_SET_CAP],
            prev_len: 0,
            cur_bucket: bucket,
            last_sec: now_sec,
        }
    }

    fn roll_to(&mut self, bucket: u64) {
        if bucket == self.cur_bucket {
            return;
        }
        if bucket == self.cur_bucket.saturating_add(1) {
            self.prev = self.cur;
            self.prev_len = self.cur_len;
        } else {
            self.prev = [0; EXACT_SET_CAP];
            self.prev_len = 0;
        }
        self.cur = [0; EXACT_SET_CAP];
        self.cur_len = 0;
        self.cur_bucket = bucket;
    }

    fn insert(&mut self, val: u64) {
        let len = usize::from(self.cur_len);
        if self.cur[..len].contains(&val) || len >= EXACT_SET_CAP {
            return;
        }
        self.cur[len] = val;
        self.cur_len += 1;
    }

    fn distinct_count(&self) -> u32 {
        let cur_len = usize::from(self.cur_len);
        let prev_len = usize::from(self.prev_len);
        let mut count = u32::from(self.cur_len);
        for &v in &self.prev[..prev_len] {
            if !self.cur[..cur_len].contains(&v) {
                count = count.saturating_add(1);
            }
        }
        count
    }

    fn clear(&mut self) {
        self.cur = [0; EXACT_SET_CAP];
        self.cur_len = 0;
        self.prev = [0; EXACT_SET_CAP];
        self.prev_len = 0;
    }
}

#[derive(Clone, Copy, Debug)]
struct DnsBucket {
    queries: u32,
    suspect_qtypes: u32,
    long_labels: u32,
    nxdomain: u32,
    hll: Hll64,
}

impl DnsBucket {
    const fn new() -> Self {
        Self {
            queries: 0,
            suspect_qtypes: 0,
            long_labels: 0,
            nxdomain: 0,
            hll: Hll64::new(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct DnsEntry {
    cur: DnsBucket,
    prev: DnsBucket,
    cur_bucket: u64,
    last_sec: u64,
}

impl DnsEntry {
    const fn new(bucket: u64, now_sec: u64) -> Self {
        Self {
            cur: DnsBucket::new(),
            prev: DnsBucket::new(),
            cur_bucket: bucket,
            last_sec: now_sec,
        }
    }

    fn roll_to(&mut self, bucket: u64) {
        if bucket == self.cur_bucket {
            return;
        }
        if bucket == self.cur_bucket.saturating_add(1) {
            self.prev = self.cur;
        } else {
            self.prev = DnsBucket::new();
        }
        self.cur = DnsBucket::new();
        self.cur_bucket = bucket;
    }

    fn clear(&mut self) {
        self.cur = DnsBucket::new();
        self.prev = DnsBucket::new();
    }
}

#[derive(Clone, Copy, Debug)]
struct PtEntry {
    peers: ExactSet32,
    ports: ExactSet32,
    last_sec: u64,
}

impl PtEntry {
    const fn new(bucket: u64, now_sec: u64) -> Self {
        Self {
            peers: ExactSet32::new(bucket, now_sec),
            ports: ExactSet32::new(bucket, now_sec),
            last_sec: now_sec,
        }
    }
}

fn evict_oldest_by<K: Copy + Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    max_entries: usize,
    key: K,
    last_sec: impl Fn(&V) -> u64,
) {
    if !map.contains_key(&key)
        && map.len() >= max_entries
        && let Some((&victim, _)) = map.iter().min_by_key(|(_, v)| last_sec(v))
    {
        map.remove(&victim);
    }
}

/// Bounded cross-flow Tier C heuristic correlation engine.
#[derive(Debug)]
pub struct HeuristicEngine {
    config: HeuristicConfig,
    allowlist: IpAllowlist,
    dns_entries: HashMap<(IpAddr, u64), DnsEntry>,
    hysteria2_entries: HashMap<(IpAddr, IpAddr), ExactSet32>,
    pt_entries: HashMap<IpAddr, PtEntry>,
    opaque_tcp_entries: HashMap<(IpAddr, IpAddr, u16), ExactSet32>,
    stratum_entries: HashMap<(IpAddr, IpAddr, u16), ExactSet32>,
    cooldowns: HashMap<(IpAddr, HeuristicKind), u64>,
}

impl HeuristicEngine {
    /// Creates a bounded heuristic engine protecting `allowlist`.
    pub fn new(config: HeuristicConfig, allowlist: IpAllowlist) -> Self {
        let mut cfg = config;
        cfg.window_sec = cfg.window_sec.max(1);
        cfg.ban_ttl_sec = cfg.ban_ttl_sec.max(1);
        cfg.max_entries = cfg.max_entries.max(1);
        let init_cap = cfg.max_entries.min(1_024);
        Self {
            config: cfg,
            allowlist,
            dns_entries: HashMap::with_capacity(init_cap),
            hysteria2_entries: HashMap::with_capacity(init_cap),
            pt_entries: HashMap::with_capacity(init_cap),
            opaque_tcp_entries: HashMap::with_capacity(init_cap),
            stratum_entries: HashMap::with_capacity(init_cap),
            cooldowns: HashMap::with_capacity(init_cap),
        }
    }

    /// Returns `true` when heuristics are enabled.
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Returns `true` when heuristics only log shadow alerts without issuing overrides.
    pub const fn is_shadow_only(&self) -> bool {
        self.config.shadow_only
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
        if !self.config.enabled {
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
            .get(&(ip, kind))
            .is_some_and(|&until| until > now_sec)
    }

    fn emit_action(
        &mut self,
        kind: HeuristicKind,
        ip: IpAddr,
        reason: String,
        now_sec: u64,
    ) -> HeuristicAction {
        let key = (ip, kind);
        evict_oldest_by(&mut self.cooldowns, self.config.max_entries, key, |&u| u);
        self.cooldowns
            .insert(key, now_sec.saturating_add(self.config.cooldown_sec));
        HeuristicAction {
            kind,
            ip,
            ttl_sec: self.config.ban_ttl_sec,
            send_rst: self.config.send_rst,
            shadow_only: self.config.shadow_only,
            reason,
        }
    }

    fn observe_dns(&mut self, sig: &HeuristicSignal<'_>, now_sec: u64) -> Option<HeuristicAction> {
        if !sig.dns_valid_proto || sig.dns_etld1.is_empty() || sig.is_drop {
            return None;
        }
        // Attribute DNS responses (e.g., NXDOMAIN) to the client `dst_ip`, never the resolver.
        let client_ip = if sig.dns_is_response {
            sig.dst_ip
        } else {
            sig.src_ip
        };
        if self.allowlist.is_protected_ip(client_ip)
            || self.is_cooling_down(client_ip, HeuristicKind::DnsTunnel, now_sec)
        {
            return None;
        }
        if sig.dns_is_response && sig.dns_rcode != 3 {
            return None;
        }
        if !sig.dns_is_response && sig.dns_qname.is_empty() {
            return None;
        }

        let etld1_hash = fnv1a_64_lower(sig.dns_etld1.as_bytes());
        let key = (client_ip, etld1_hash);
        let bucket = now_sec / self.config.window_sec;
        evict_oldest_by(&mut self.dns_entries, self.config.max_entries, key, |e| {
            e.last_sec
        });
        let entry = self
            .dns_entries
            .entry(key)
            .or_insert_with(|| DnsEntry::new(bucket, now_sec));
        if now_sec < entry.last_sec {
            return None;
        }
        entry.roll_to(bucket);
        entry.last_sec = now_sec;

        if sig.dns_is_response {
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
        if sig.ip_proto != 17
            || !sig.fet_yes
            || sig.has_tls_sni
            || sig.has_tls_ja4
            || sig.dst_port == 53
            || (sig.dst_port < 1024 && sig.dst_port != 443)
            || sig.is_drop
        {
            return None;
        }
        if self.allowlist.is_protected_ip(sig.src_ip)
            || self.is_cooling_down(sig.src_ip, HeuristicKind::Hysteria2, now_sec)
        {
            return None;
        }
        let key = (sig.src_ip, sig.dst_ip);
        let bucket = now_sec / self.config.window_sec;
        evict_oldest_by(
            &mut self.hysteria2_entries,
            self.config.max_entries,
            key,
            |e| e.last_sec,
        );
        let entry = self
            .hysteria2_entries
            .entry(key)
            .or_insert_with(|| ExactSet32::new(bucket, now_sec));
        if now_sec < entry.last_sec {
            return None;
        }
        entry.roll_to(bucket);
        entry.last_sec = now_sec;
        entry.insert(u64::from(sig.dst_port));
        let distinct_ports = entry.distinct_count();
        if distinct_ports < self.config.hysteria2_min_ports {
            return None;
        }
        entry.clear();
        let reason = format!("dst={},ports={distinct_ports}", sig.dst_ip);
        Some(self.emit_action(HeuristicKind::Hysteria2, sig.src_ip, reason, now_sec))
    }

    fn observe_pt(&mut self, sig: &HeuristicSignal<'_>, now_sec: u64) -> Option<HeuristicAction> {
        if !matches!(sig.ip_proto, 6 | 17)
            || !sig.fet_yes
            || sig.has_tls_sni
            || sig.has_tls_ja4
            || sig.dst_port < 1024
            || sig.is_drop
        {
            return None;
        }
        if self.allowlist.is_protected_ip(sig.src_ip)
            || self.is_cooling_down(sig.src_ip, HeuristicKind::Pt, now_sec)
        {
            return None;
        }
        let key = sig.src_ip;
        let bucket = now_sec / self.config.window_sec;
        evict_oldest_by(&mut self.pt_entries, self.config.max_entries, key, |e| {
            e.last_sec
        });
        let entry = self
            .pt_entries
            .entry(key)
            .or_insert_with(|| PtEntry::new(bucket, now_sec));
        if now_sec < entry.last_sec {
            return None;
        }
        entry.peers.roll_to(bucket);
        entry.ports.roll_to(bucket);
        entry.last_sec = now_sec;
        entry.peers.last_sec = now_sec;
        entry.ports.last_sec = now_sec;
        entry.peers.insert(hash_ip(sig.dst_ip));
        entry.ports.insert(u64::from(sig.dst_port));
        let distinct_peers = entry.peers.distinct_count();
        let distinct_ports = entry.ports.distinct_count();
        if distinct_peers < self.config.pt_min_peers || distinct_ports < self.config.pt_min_ports {
            return None;
        }
        entry.peers.clear();
        entry.ports.clear();
        let reason = format!("peers={distinct_peers},ports={distinct_ports}");
        Some(self.emit_action(HeuristicKind::Pt, sig.src_ip, reason, now_sec))
    }

    fn observe_opaque_tcp(
        &mut self,
        sig: &HeuristicSignal<'_>,
        now_sec: u64,
    ) -> Option<HeuristicAction> {
        if sig.ip_proto != 6
            || !sig.fet_yes
            || sig.has_tls_sni
            || sig.has_tls_ja4
            || is_known_clear_app_proto(sig.app_proto)
            || sig.is_drop
        {
            return None;
        }
        if self.allowlist.is_protected_ip(sig.src_ip)
            || self.is_cooling_down(sig.src_ip, HeuristicKind::VlessMtproto, now_sec)
        {
            return None;
        }
        let key = (sig.src_ip, sig.dst_ip, sig.dst_port);
        let bucket = now_sec / self.config.window_sec;
        evict_oldest_by(
            &mut self.opaque_tcp_entries,
            self.config.max_entries,
            key,
            |e| e.last_sec,
        );
        let entry = self
            .opaque_tcp_entries
            .entry(key)
            .or_insert_with(|| ExactSet32::new(bucket, now_sec));
        if now_sec < entry.last_sec {
            return None;
        }
        entry.roll_to(bucket);
        entry.last_sec = now_sec;
        entry.insert(u64::from(sig.src_port));
        let flows = entry.distinct_count();
        if flows < self.config.opaque_tcp_min_flows {
            return None;
        }
        entry.clear();
        let reason = format!("dst={}:{},flows={flows}", sig.dst_ip, sig.dst_port);
        Some(self.emit_action(HeuristicKind::VlessMtproto, sig.src_ip, reason, now_sec))
    }

    fn observe_stratum(
        &mut self,
        sig: &HeuristicSignal<'_>,
        now_sec: u64,
    ) -> Option<HeuristicAction> {
        if sig.ip_proto != 6
            || !STRATUM_PORTS.contains(&sig.dst_port)
            || sig.has_tls_sni
            || sig.has_tls_ja4
            || is_known_clear_app_proto(sig.app_proto)
            || sig.is_drop
        {
            return None;
        }
        if self.allowlist.is_protected_ip(sig.src_ip)
            || self.is_cooling_down(sig.src_ip, HeuristicKind::Stratum, now_sec)
        {
            return None;
        }
        let key = (sig.src_ip, sig.dst_ip, sig.dst_port);
        let bucket = now_sec / self.config.window_sec;
        evict_oldest_by(
            &mut self.stratum_entries,
            self.config.max_entries,
            key,
            |e| e.last_sec,
        );
        let entry = self
            .stratum_entries
            .entry(key)
            .or_insert_with(|| ExactSet32::new(bucket, now_sec));
        if now_sec < entry.last_sec {
            return None;
        }
        entry.roll_to(bucket);
        entry.last_sec = now_sec;
        entry.insert(u64::from(sig.src_port));
        let flows = entry.distinct_count();
        if flows < self.config.stratum_min_flows {
            return None;
        }
        entry.clear();
        let reason = format!("pool={}:{},flows={flows}", sig.dst_ip, sig.dst_port);
        Some(self.emit_action(HeuristicKind::Stratum, sig.src_ip, reason, now_sec))
    }
}
