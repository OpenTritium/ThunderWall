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
        self.add_hash(thunderwall_common::hash::fnv1a_64_ascii_lower(
            value.as_bytes(),
        ));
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
const LRU_NONE: usize = usize::MAX;

#[derive(Clone, Copy, Debug, Default)]
struct Set32 {
    items: [u64; EXACT_SET_CAP],
    len: u8,
}

impl Set32 {
    fn insert(&mut self, val: u64) {
        let len = usize::from(self.len);
        if self.items[..len].contains(&val) || len >= EXACT_SET_CAP {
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

#[derive(Clone, Copy, Debug)]
struct DualBucket<B: Default + Copy> {
    cur: B,
    prev: B,
    cur_bucket: u64,
    last_sec: u64,
}

impl<B: Default + Copy> DualBucket<B> {
    fn new(bucket: u64, now_sec: u64) -> Self {
        Self {
            cur: B::default(),
            prev: B::default(),
            cur_bucket: bucket,
            last_sec: now_sec,
        }
    }

    fn advance(&mut self, bucket: u64, now_sec: u64) -> bool {
        if now_sec < self.last_sec {
            return false;
        }
        if bucket != self.cur_bucket {
            if bucket == self.cur_bucket.saturating_add(1) {
                self.prev = self.cur;
            } else {
                self.prev = B::default();
            }
            self.cur = B::default();
            self.cur_bucket = bucket;
        }
        self.last_sec = now_sec;
        true
    }

    fn clear(&mut self) {
        self.cur = B::default();
        self.prev = B::default();
    }
}

#[derive(Debug)]
struct LruNode<K, V> {
    key: K,
    val: V,
    prev: usize,
    next: usize,
}

#[derive(Debug)]
struct BoundedLruMap<K, V> {
    cap: usize,
    index: HashMap<K, usize>,
    nodes: Vec<LruNode<K, V>>,
    head: usize,
    tail: usize,
}

impl<K: Copy + Eq + std::hash::Hash, V> BoundedLruMap<K, V> {
    fn with_capacity(cap: usize, init_cap: usize) -> Self {
        let cap = cap.max(1);
        let init_cap = init_cap.min(cap);
        Self {
            cap,
            index: HashMap::with_capacity(init_cap),
            nodes: Vec::with_capacity(init_cap),
            head: LRU_NONE,
            tail: LRU_NONE,
        }
    }

    fn len(&self) -> usize {
        self.nodes.len()
    }

    fn get(&self, key: &K) -> Option<&V> {
        let &idx = self.index.get(key)?;
        Some(&self.nodes[idx].val)
    }

    fn touch(&mut self, idx: usize) {
        if self.head == idx {
            return;
        }
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;
        if prev != LRU_NONE {
            self.nodes[prev].next = next;
        }
        if next != LRU_NONE {
            self.nodes[next].prev = prev;
        }
        if self.tail == idx {
            self.tail = prev;
        }
        self.nodes[idx].prev = LRU_NONE;
        self.nodes[idx].next = self.head;
        if self.head != LRU_NONE {
            self.nodes[self.head].prev = idx;
        }
        self.head = idx;
        if self.tail == LRU_NONE {
            self.tail = idx;
        }
    }

    fn get_or_insert_touch(&mut self, key: K, init: impl FnOnce() -> V) -> &mut V {
        if let Some(&idx) = self.index.get(&key) {
            self.touch(idx);
            return &mut self.nodes[idx].val;
        }
        if self.nodes.len() < self.cap {
            let idx = self.nodes.len();
            let old_head = self.head;
            self.nodes.push(LruNode {
                key,
                val: init(),
                prev: LRU_NONE,
                next: old_head,
            });
            if old_head == LRU_NONE {
                self.tail = idx;
            } else {
                self.nodes[old_head].prev = idx;
            }
            self.head = idx;
            self.index.insert(key, idx);
            return &mut self.nodes[idx].val;
        }
        let victim_idx = self.tail;
        let old_key = self.nodes[victim_idx].key;
        self.index.remove(&old_key);
        self.nodes[victim_idx].key = key;
        self.nodes[victim_idx].val = init();
        self.index.insert(key, victim_idx);
        self.touch(victim_idx);
        &mut self.nodes[victim_idx].val
    }

    fn upsert_touch(&mut self, key: K, val: V) {
        if let Some(&idx) = self.index.get(&key) {
            self.nodes[idx].val = val;
            self.touch(idx);
        } else {
            let _ = self.get_or_insert_touch(key, || val);
        }
    }
}

fn observe_distinct<K: Copy + Eq + std::hash::Hash>(
    table: &mut BoundedLruMap<K, DualBucket<Set32>>,
    window_sec: u64,
    key: K,
    sample: u64,
    threshold: u32,
    now_sec: u64,
) -> Option<u32> {
    let bucket = now_sec / window_sec;
    let entry = table.get_or_insert_touch(key, || DualBucket::new(bucket, now_sec));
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
    dns_entries: BoundedLruMap<(IpAddr, u64), DualBucket<DnsBucket>>,
    hysteria2_entries: BoundedLruMap<(IpAddr, IpAddr), DualBucket<Set32>>,
    pt_entries: BoundedLruMap<IpAddr, DualBucket<PtBucket>>,
    opaque_tcp_entries: BoundedLruMap<(IpAddr, IpAddr, u16), DualBucket<Set32>>,
    stratum_entries: BoundedLruMap<(IpAddr, IpAddr, u16), DualBucket<Set32>>,
    cooldowns: BoundedLruMap<(IpAddr, HeuristicKind), u64>,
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
            config: cfg.clone(),
            allowlist,
            dns_entries: BoundedLruMap::with_capacity(cfg.max_entries, init_cap),
            hysteria2_entries: BoundedLruMap::with_capacity(cfg.max_entries, init_cap),
            pt_entries: BoundedLruMap::with_capacity(cfg.max_entries, init_cap),
            opaque_tcp_entries: BoundedLruMap::with_capacity(cfg.max_entries, init_cap),
            stratum_entries: BoundedLruMap::with_capacity(cfg.max_entries, init_cap),
            cooldowns: BoundedLruMap::with_capacity(cfg.max_entries, init_cap),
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
        self.cooldowns
            .upsert_touch((ip, kind), now_sec.saturating_add(self.config.cooldown_sec));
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

        let etld1_hash = thunderwall_common::hash::fnv1a_64_ascii_lower(sig.dns_etld1.as_bytes());
        let key = (client_ip, etld1_hash);
        let bucket = now_sec / self.config.window_sec;
        let entry = self
            .dns_entries
            .get_or_insert_touch(key, || DualBucket::new(bucket, now_sec));
        if !entry.advance(bucket, now_sec) {
            return None;
        }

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
        let distinct_ports = observe_distinct(
            &mut self.hysteria2_entries,
            self.config.window_sec,
            (sig.src_ip, sig.dst_ip),
            u64::from(sig.dst_port),
            self.config.hysteria2_min_ports,
            now_sec,
        )?;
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
        let bucket = now_sec / self.config.window_sec;
        let entry = self
            .pt_entries
            .get_or_insert_touch(sig.src_ip, || DualBucket::new(bucket, now_sec));
        if !entry.advance(bucket, now_sec) {
            return None;
        }
        entry.cur.peers.insert(hash_ip(sig.dst_ip));
        entry.cur.ports.insert(u64::from(sig.dst_port));
        let distinct_peers = entry.cur.peers.union_len(&entry.prev.peers);
        let distinct_ports = entry.cur.ports.union_len(&entry.prev.ports);
        if distinct_peers < self.config.pt_min_peers || distinct_ports < self.config.pt_min_ports {
            return None;
        }
        entry.clear();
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
        let flows = observe_distinct(
            &mut self.opaque_tcp_entries,
            self.config.window_sec,
            (sig.src_ip, sig.dst_ip, sig.dst_port),
            u64::from(sig.src_port),
            self.config.opaque_tcp_min_flows,
            now_sec,
        )?;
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
        let flows = observe_distinct(
            &mut self.stratum_entries,
            self.config.window_sec,
            (sig.src_ip, sig.dst_ip, sig.dst_port),
            u64::from(sig.src_port),
            self.config.stratum_min_flows,
            now_sec,
        )?;
        let reason = format!("pool={}:{},flows={flows}", sig.dst_ip, sig.dst_port);
        Some(self.emit_action(HeuristicKind::Stratum, sig.src_ip, reason, now_sec))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_bucket_rolls_resets_gaps_and_guards_backwards_clock() {
        let mut db = DualBucket::<Set32>::new(1, 10);
        db.cur.insert(11);
        assert!(db.advance(1, 12));
        db.cur.insert(22);
        assert_eq!(db.cur.union_len(&db.prev), 2);

        // Backwards clock is ignored without mutating window state.
        assert!(!db.advance(0, 11));
        assert_eq!(db.cur_bucket, 1);
        assert_eq!(db.last_sec, 12);

        // Contiguous bucket rolls cur into prev.
        assert!(db.advance(2, 20));
        assert_eq!(db.cur.union_len(&db.prev), 2);
        db.cur.insert(33);
        assert_eq!(db.cur.union_len(&db.prev), 3);

        // Multi-bucket gap clears prev completely.
        assert!(db.advance(5, 50));
        assert_eq!(db.cur.union_len(&db.prev), 0);

        db.cur.insert(44);
        db.clear();
        assert_eq!(db.cur.union_len(&db.prev), 0);
    }

    #[test]
    fn bounded_lru_map_evicts_lru_tail_promotes_hits_and_handles_cap_one() {
        let mut map = BoundedLruMap::with_capacity(2, 2);
        *map.get_or_insert_touch(1u32, || 10u32) = 10;
        *map.get_or_insert_touch(2u32, || 20u32) = 20;
        // Touch key 1 so key 2 becomes LRU tail.
        assert_eq!(*map.get_or_insert_touch(1, || 99), 10);
        // Inserting key 3 evicts key 2 while keeping key 1.
        let _ = map.get_or_insert_touch(3, || 30);
        assert_eq!(map.len(), 2);
        assert_eq!(map.get(&1), Some(&10));
        assert_eq!(map.get(&2), None);
        assert_eq!(map.get(&3), Some(&30));

        // upsert_touch refreshes existing value and promotes key 3.
        map.upsert_touch(3, 300);
        let _ = map.get_or_insert_touch(4, || 40);
        assert_eq!(map.get(&1), None);
        assert_eq!(map.get(&3), Some(&300));
        assert_eq!(map.get(&4), Some(&40));

        // Capacity 1 replaces cleanly in place.
        let mut single = BoundedLruMap::with_capacity(1, 4);
        single.upsert_touch(7u32, 70u32);
        single.upsert_touch(8u32, 80u32);
        assert_eq!(single.len(), 1);
        assert_eq!(single.get(&7), None);
        assert_eq!(single.get(&8), Some(&80));
    }
}
