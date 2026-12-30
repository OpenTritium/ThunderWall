//! Bounded two-bucket sliding-window auto-escalation engine (`StreamFlowEvents` -> L0 TTL ban).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use buffa::EnumValue;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use thunderwall_rpc::{Action, FlowEvent};

use crate::allowlist::IpAllowlist;

/// Policy knobs controlling how [`AutoEscalator`] scores and escalates repeated offenders.
#[derive(Clone, Debug)]
pub struct EscalatorConfig {
    /// Score required within `window_sec` to emit a TTL ban override.
    pub threshold: u32,
    /// Sliding-window bucket width in seconds.
    pub window_sec: u64,
    /// Cooldown duration in seconds after escalating a given source IP.
    pub cooldown_sec: u64,
    /// Override TTL in seconds written to L0 `OVERRIDE_*` maps.
    pub ban_ttl_sec: u32,
    /// Whether escalated overrides should also trigger active TCP `RST|ACK` teardown.
    pub send_rst: bool,
    /// Score added per enforced `ACTION_DROP` verdict.
    pub drop_weight: u32,
    /// Score added per set bit in `evasion_signals`.
    pub evasion_bit_weight: u32,
    /// Score added per `ACTION_SHADOW_LOG` verdict (defaults to `0` to prevent shadow bans).
    pub shadow_weight: u32,
    /// Distinct destination ports within the window triggering `port_scan_bonus` (`0` disables).
    pub port_scan_threshold: u32,
    /// Extra score added once distinct destination ports reach `port_scan_threshold`.
    pub port_scan_bonus: u32,
    /// Hard cap on simultaneously tracked source IPs.
    pub max_tracked_ips: usize,
}

impl Default for EscalatorConfig {
    fn default() -> Self {
        Self {
            threshold: 10,
            window_sec: 60,
            cooldown_sec: 60,
            ban_ttl_sec: 300,
            send_rst: false,
            drop_weight: 2,
            evasion_bit_weight: 5,
            shadow_weight: 0,
            port_scan_threshold: 16,
            port_scan_bonus: 10,
            max_tracked_ips: 8_192,
        }
    }
}

/// Extracted directional verdict attributes consumed by [`AutoEscalator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictSignal {
    pub src_ip: IpAddr,
    pub dst_port: Option<u16>,
    pub is_drop: bool,
    pub is_shadow: bool,
    pub evasion_signals: u32,
}

/// Escalation instruction emitted when a source IP crosses [`EscalatorConfig::threshold`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscalationAction {
    pub ip: IpAddr,
    pub ttl_sec: u32,
    pub send_rst: bool,
    pub score: u32,
    pub reason: String,
}

/// Extracts a directional [`VerdictSignal`] from a `FlowEvent` if it carries a valid `src_ip`.
pub fn extract_verdict_signal(event: &FlowEvent) -> Option<VerdictSignal> {
    let Some(EventPayload::Verdict(verdict)) = event.payload.as_ref() else {
        return None;
    };
    let key = verdict.key.as_option()?;
    let src_ip = match key.src_ip.len() {
        4 => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&key.src_ip);
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&key.src_ip);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    let dst_port = if key.dst_port == 0 {
        None
    } else {
        u16::try_from(key.dst_port).ok()
    };
    let is_drop = verdict.action == EnumValue::Known(Action::ACTION_DROP);
    let is_shadow = verdict.action == EnumValue::Known(Action::ACTION_SHADOW_LOG);
    Some(VerdictSignal {
        src_ip,
        dst_port,
        is_drop,
        is_shadow,
        evasion_signals: verdict.evasion_signals,
    })
}

#[derive(Clone, Copy, Debug)]
struct IpWindow {
    cur_bucket: u64,
    cur_score: u32,
    prev_score: u32,
    cur_ports: [u64; 4],
    prev_ports: [u64; 4],
    port_bonus_applied: bool,
    last_evasion_mask: u32,
    last_sec: u64,
    cooldown_until_sec: u64,
}

impl IpWindow {
    const fn new(bucket: u64, now_sec: u64) -> Self {
        Self {
            cur_bucket: bucket,
            cur_score: 0,
            prev_score: 0,
            cur_ports: [0; 4],
            prev_ports: [0; 4],
            port_bonus_applied: false,
            last_evasion_mask: 0,
            last_sec: now_sec,
            cooldown_until_sec: 0,
        }
    }

    fn roll_to(&mut self, bucket: u64) {
        if bucket == self.cur_bucket {
            return;
        }
        if bucket == self.cur_bucket.saturating_add(1) {
            self.prev_score = self.cur_score;
            self.prev_ports = self.cur_ports;
        } else {
            self.prev_score = 0;
            self.prev_ports = [0; 4];
        }
        self.cur_bucket = bucket;
        self.cur_score = 0;
        self.cur_ports = [0; 4];
        self.port_bonus_applied = false;
        self.last_evasion_mask = 0;
    }

    fn record_port(&mut self, port: u16) {
        let slot = usize::from(port) & 0xff;
        self.cur_ports[slot / 64] |= 1u64 << (slot % 64);
    }

    fn distinct_port_estimate(&self) -> u32 {
        let mut count = 0u32;
        for i in 0..4 {
            count = count.saturating_add((self.cur_ports[i] | self.prev_ports[i]).count_ones());
        }
        count
    }

    fn effective_score(&self, now_sec: u64, window_sec: u64) -> u32 {
        let elapsed_in_bucket = now_sec % window_sec;
        let remaining = window_sec.saturating_sub(elapsed_in_bucket);
        let weighted_prev = u64::from(self.prev_score)
            .saturating_mul(remaining)
            .checked_div(window_sec)
            .unwrap_or(0);
        self.cur_score
            .saturating_add(u32::try_from(weighted_prev).unwrap_or(u32::MAX))
    }
}

/// Fixed-capacity per-source-IP scoring engine with exact integer sliding-window decay.
#[derive(Debug)]
pub struct AutoEscalator {
    config: EscalatorConfig,
    allowlist: IpAllowlist,
    entries: HashMap<IpAddr, IpWindow>,
}

impl AutoEscalator {
    /// Creates an escalator capped at `config.max_tracked_ips` protecting `allowlist`.
    pub fn new(config: EscalatorConfig, allowlist: IpAllowlist) -> Self {
        let cap = config.max_tracked_ips.max(1);
        let mut cfg = config;
        cfg.max_tracked_ips = cap;
        cfg.window_sec = cfg.window_sec.max(1);
        cfg.ban_ttl_sec = cfg.ban_ttl_sec.max(1);
        Self {
            config: cfg,
            allowlist,
            entries: HashMap::with_capacity(cap.min(1_024)),
        }
    }

    /// Returns the number of source IPs currently tracked.
    pub fn tracked_ips(&self) -> usize {
        self.entries.len()
    }

    /// Records a [`VerdictSignal`] observed at `now_sec` and returns an [`EscalationAction`]
    /// if the source IP crosses the configured threshold and is not protected or cooling down.
    pub fn observe(&mut self, signal: VerdictSignal, now_sec: u64) -> Option<EscalationAction> {
        if self.allowlist.is_protected_ip(signal.src_ip) {
            return None;
        }
        let delta = self.signal_score(&signal);
        let tracks_ports = self.config.port_scan_threshold > 0
            && (signal.is_drop
                || (signal.evasion_signals != 0
                    && (!signal.is_shadow || self.config.shadow_weight > 0)));
        if delta == 0 && !(tracks_ports && signal.dst_port.is_some()) {
            return None;
        }

        let window_sec = self.config.window_sec;
        let bucket = now_sec / window_sec;

        if !self.entries.contains_key(&signal.src_ip)
            && self.entries.len() >= self.config.max_tracked_ips
        {
            self.evict_oldest();
        }

        let entry = self
            .entries
            .entry(signal.src_ip)
            .or_insert_with(|| IpWindow::new(bucket, now_sec));
        if now_sec < entry.last_sec {
            return None;
        }
        entry.roll_to(bucket);
        entry.last_sec = now_sec;

        if entry.cooldown_until_sec > now_sec {
            return None;
        }

        entry.cur_score = entry.cur_score.saturating_add(delta);
        entry.last_evasion_mask |= signal.evasion_signals;

        let mut distinct_ports = 0u32;
        if tracks_ports && let Some(port) = signal.dst_port {
            entry.record_port(port);
            distinct_ports = entry.distinct_port_estimate();
            if !entry.port_bonus_applied && distinct_ports >= self.config.port_scan_threshold {
                entry.cur_score = entry.cur_score.saturating_add(self.config.port_scan_bonus);
                entry.port_bonus_applied = true;
            }
        }

        let effective = entry.effective_score(now_sec, window_sec);
        if effective < self.config.threshold {
            return None;
        }

        let mut reasons = Vec::new();
        if entry.last_evasion_mask != 0 {
            reasons.push(format!("evasion=0x{:x}", entry.last_evasion_mask));
        }
        if entry.port_bonus_applied {
            reasons.push(format!("port_scan={distinct_ports}"));
        }
        if signal.is_drop {
            reasons.push("drop".to_owned());
        } else if signal.is_shadow && self.config.shadow_weight > 0 {
            reasons.push("shadow".to_owned());
        }
        if reasons.is_empty() {
            reasons.push("threshold".to_owned());
        }

        entry.cur_score = 0;
        entry.prev_score = 0;
        entry.cur_ports = [0; 4];
        entry.prev_ports = [0; 4];
        entry.port_bonus_applied = false;
        entry.last_evasion_mask = 0;
        entry.cooldown_until_sec = now_sec.saturating_add(self.config.cooldown_sec);

        Some(EscalationAction {
            ip: signal.src_ip,
            ttl_sec: self.config.ban_ttl_sec,
            send_rst: self.config.send_rst,
            score: effective,
            reason: reasons.join(","),
        })
    }

    fn signal_score(&self, signal: &VerdictSignal) -> u32 {
        let mut score = 0u32;
        if signal.is_drop {
            score = score.saturating_add(self.config.drop_weight);
        } else if signal.is_shadow {
            score = score.saturating_add(self.config.shadow_weight);
        }
        if signal.is_drop || !signal.is_shadow || self.config.shadow_weight > 0 {
            let bits = signal.evasion_signals.count_ones();
            score = score.saturating_add(bits.saturating_mul(self.config.evasion_bit_weight));
        }
        score
    }

    fn evict_oldest(&mut self) {
        if let Some((&victim, _)) = self.entries.iter().min_by_key(|(_, w)| w.last_sec) {
            self.entries.remove(&victim);
        }
    }
}
