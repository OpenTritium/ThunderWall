//! Bounded two-bucket sliding-window auto-escalation engine (`StreamFlowEvents` -> L0 TTL ban).

use std::net::IpAddr;
use std::num::NonZeroUsize;
use thunderwall_common::EvasionSignals;

use lru::LruCache;
use thunderwall_api::Action as ApiAction;
use thunderwall_rpc::FlowEvent;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;

use crate::allowlist::IpAllowlist;
use crate::window::{DualBucket, proto_action_to_api};
use thunderwall_common::PacketMeta;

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
    pub action: ApiAction,
    pub evasion_signals: EvasionSignals,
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

/// Extracts a directional [`VerdictSignal`] from a `FlowEvent` if it carries a valid flow key.
pub fn extract_verdict_signal(event: &FlowEvent) -> Option<VerdictSignal> {
    let Some(EventPayload::Verdict(verdict)) = event.payload.as_ref() else {
        return None;
    };
    let packet = PacketMeta::try_from(verdict.key.as_option()?).ok()?;
    Some(VerdictSignal {
        src_ip: packet.ips.src(),
        dst_port: (packet.dst_port != 0).then_some(packet.dst_port),
        action: proto_action_to_api(verdict.action),
        evasion_signals: EvasionSignals::from_bits(verdict.evasion_signals),
    })
}

#[derive(Clone, Copy, Debug, Default)]
struct EscalatorBucket {
    score: u32,
    ports: [u64; 4],
    port_bonus_applied: bool,
    last_evasion_mask: EvasionSignals,
}

#[derive(Clone, Copy, Debug)]
struct IpWindow {
    window: DualBucket<EscalatorBucket>,
    cooldown_until_sec: u64,
}

impl IpWindow {
    fn new(bucket: u64, now_sec: u64) -> Self {
        Self {
            window: DualBucket::new(bucket, now_sec),
            cooldown_until_sec: 0,
        }
    }

    fn record_port(&mut self, port: u16) {
        let slot = usize::from(port) & 0xff;
        self.window.cur.ports[slot / 64] |= 1u64 << (slot % 64);
    }

    fn distinct_port_estimate(&self) -> u32 {
        let mut count = 0u32;
        for i in 0..4 {
            count = count.saturating_add(
                (self.window.cur.ports[i] | self.window.prev.ports[i]).count_ones(),
            );
        }
        count
    }

    fn effective_score(&self, now_sec: u64, window_sec: u64) -> u32 {
        let elapsed_in_bucket = now_sec % window_sec;
        let remaining = window_sec.saturating_sub(elapsed_in_bucket);
        let weighted_prev = u64::from(self.window.prev.score)
            .saturating_mul(remaining)
            .checked_div(window_sec)
            .unwrap_or(0);
        self.window
            .cur
            .score
            .saturating_add(u32::try_from(weighted_prev).unwrap_or(u32::MAX))
    }
}

/// Fixed-capacity per-source-IP scoring engine with exact integer sliding-window decay.
#[derive(Debug)]
pub struct AutoEscalator {
    config: EscalatorConfig,
    allowlist: IpAllowlist,
    entries: LruCache<IpAddr, IpWindow>,
}

impl AutoEscalator {
    /// Creates an escalator capped at `config.max_tracked_ips` protecting `allowlist`.
    pub fn new(config: EscalatorConfig, allowlist: IpAllowlist) -> Self {
        let cap = NonZeroUsize::new(config.max_tracked_ips).unwrap_or(NonZeroUsize::MIN);
        let mut cfg = config;
        cfg.max_tracked_ips = cap.get();
        cfg.window_sec = cfg.window_sec.max(1);
        cfg.ban_ttl_sec = cfg.ban_ttl_sec.max(1);
        Self {
            config: cfg,
            allowlist,
            entries: LruCache::sparse(cap),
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
        let is_drop = signal.action == ApiAction::Drop;
        let is_shadow = signal.action == ApiAction::ShadowLog;
        let delta = self.signal_score(&signal);
        let tracks_ports = self.config.port_scan_threshold > 0
            && (is_drop
                || (!signal.evasion_signals.is_empty()
                    && (!is_shadow || self.config.shadow_weight > 0)));
        if delta == 0 && !(tracks_ports && signal.dst_port.is_some()) {
            return None;
        }

        let window_sec = self.config.window_sec;
        let bucket = now_sec / window_sec;

        let entry = self
            .entries
            .get_or_insert_mut(signal.src_ip, || IpWindow::new(bucket, now_sec));
        if !entry.window.advance(bucket, now_sec) {
            return None;
        }

        if entry.cooldown_until_sec > now_sec {
            return None;
        }

        entry.window.cur.score = entry.window.cur.score.saturating_add(delta);
        entry.window.cur.last_evasion_mask |= signal.evasion_signals;

        let mut distinct_ports = 0u32;
        if tracks_ports && let Some(port) = signal.dst_port {
            entry.record_port(port);
            distinct_ports = entry.distinct_port_estimate();
            if !entry.window.cur.port_bonus_applied
                && distinct_ports >= self.config.port_scan_threshold
            {
                entry.window.cur.score = entry
                    .window
                    .cur
                    .score
                    .saturating_add(self.config.port_scan_bonus);
                entry.window.cur.port_bonus_applied = true;
            }
        }

        let effective = entry.effective_score(now_sec, window_sec);
        if effective < self.config.threshold {
            return None;
        }

        let mut reasons = Vec::new();
        if !entry.window.cur.last_evasion_mask.is_empty() {
            reasons.push(format!(
                "evasion=0x{:x}",
                entry.window.cur.last_evasion_mask.bits()
            ));
        }
        if entry.window.cur.port_bonus_applied {
            reasons.push(format!("port_scan={distinct_ports}"));
        }
        if is_drop {
            reasons.push("drop".to_owned());
        } else if is_shadow && self.config.shadow_weight > 0 {
            reasons.push("shadow".to_owned());
        }
        if reasons.is_empty() {
            reasons.push("threshold".to_owned());
        }

        entry.window.clear();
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
        let is_drop = signal.action == ApiAction::Drop;
        let is_shadow = signal.action == ApiAction::ShadowLog;
        if is_drop {
            score = score.saturating_add(self.config.drop_weight);
        } else if is_shadow {
            score = score.saturating_add(self.config.shadow_weight);
        }
        if is_drop || !is_shadow || self.config.shadow_weight > 0 {
            let bits = signal.evasion_signals.bits().count_ones();
            score = score.saturating_add(bits.saturating_mul(self.config.evasion_bit_weight));
        }
        score
    }
}
