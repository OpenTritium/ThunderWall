//! Public configuration/decision types and internal pipeline state enums.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thunderwall_common::{CanonicalFlowKey, MonotonicSec};
use thunderwall_dpi::parsers::quic::{QuicCid, QuicCryptoReasm, QuicVersion};
use thunderwall_dpi::quic_cid::{
    DEFAULT_QUIC_CID_CAPACITY, DEFAULT_QUIC_CID_TTL_SEC, QuicCidEntry, ServerEndpoint,
};
use thunderwall_dpi::reasm::ReasmStream;
use thunderwall_dpi::{FlowIdx, Stage2Idx};
use thunderwall_policy::{PacketMeta, RuleAction, RuleMode};

use super::quic::QuicEvalMeta;

const FLOW_DECIDED: u32 = 1 << 0;
const FLOW_ACTION_ALLOW: u32 = 1 << 1;
const FLOW_ACTION_DROP: u32 = 1 << 2;
const FLOW_MODE_SHADOW: u32 = 1 << 3;
const FLOW_ALLOW_PENDING: u32 = 1 << 4;
const FLOW_KEEPALIVE_HTTP: u32 = 1 << 5;
const FLOW_INIT_FWD: u32 = 1 << 6;
const FLOW_AWAIT_INITIATOR: u32 = 1 << 7;

/// Typed wrapper over `FlowEntryHot::flags`, preserving the exact `u32` ABI bit positions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowFlags(u32);

impl FlowFlags {
    pub const EMPTY: Self = Self(0);

    const DECISION_MASK: u32 =
        FLOW_DECIDED | FLOW_ACTION_ALLOW | FLOW_ACTION_DROP | FLOW_MODE_SHADOW | FLOW_ALLOW_PENDING;

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn is_decided(self) -> bool {
        (self.0 & FLOW_DECIDED) != 0
    }

    #[inline]
    const fn is_shadow(self) -> bool {
        (self.0 & FLOW_MODE_SHADOW) != 0
    }

    #[inline]
    pub const fn is_enforce(self) -> bool {
        !self.is_shadow()
    }

    #[inline]
    pub const fn is_drop(self) -> bool {
        (self.0 & FLOW_ACTION_DROP) != 0
    }

    #[inline]
    pub const fn is_allow(self) -> bool {
        (self.0 & FLOW_ACTION_ALLOW) != 0
    }

    #[inline]
    pub const fn is_allow_pending(self) -> bool {
        (self.0 & FLOW_ALLOW_PENDING) != 0
    }

    #[inline]
    pub const fn keepalive_http(init_forward: bool) -> Self {
        Self(FLOW_KEEPALIVE_HTTP | if init_forward { FLOW_INIT_FWD } else { 0 })
    }

    #[inline]
    pub const fn keepalive_http_init_forward(self) -> Option<bool> {
        if (self.0 & FLOW_KEEPALIVE_HTTP) != 0 {
            Some((self.0 & FLOW_INIT_FWD) != 0)
        } else {
            None
        }
    }

    #[inline]
    pub const fn fail_closed_drop() -> Self {
        Self(FLOW_DECIDED | FLOW_ACTION_DROP)
    }

    #[inline]
    pub const fn from_decision(decision: &FlowDecision) -> Self {
        let mut bits = FLOW_DECIDED;
        if matches!(decision.mode, RuleMode::Shadow)
            || matches!(decision.action, RuleAction::ShadowLog)
        {
            bits |= FLOW_MODE_SHADOW;
        }
        match decision.action {
            RuleAction::Allow => bits |= FLOW_ACTION_ALLOW,
            RuleAction::Drop => bits |= FLOW_ACTION_DROP,
            RuleAction::ShadowLog => {}
        }
        if matches!(decision.mode, RuleMode::Enforce)
            && matches!(decision.action, RuleAction::Allow)
            && decision.src_is_ep0
        {
            bits |= FLOW_INIT_FWD;
        }
        Self(bits)
    }

    /// Preserve the client direction when retiring a bidirectional allow.
    /// A peer packet may be evaluated, but cannot decide the client's flow.
    #[inline]
    pub const fn invalidate_allow(self) -> Self {
        Self(self.clear_decision().0 | FLOW_AWAIT_INITIATOR)
    }

    #[inline]
    pub const fn is_reverse_during_recheck(self, forward: bool) -> bool {
        (self.0 & FLOW_AWAIT_INITIATOR) != 0 && forward != ((self.0 & FLOW_INIT_FWD) != 0)
    }

    #[inline]
    pub const fn with_allow_pending(self) -> Self {
        Self(self.0 | FLOW_ALLOW_PENDING)
    }

    #[inline]
    pub const fn without_allow_pending(self) -> Self {
        Self(self.0 & !FLOW_ALLOW_PENDING)
    }

    #[inline]
    pub const fn clear_decision(self) -> Self {
        Self(self.0 & !Self::DECISION_MASK)
    }
}

/// Ownership state and allocation timestamp for a unified `Stage2` reassembly slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Stage2Owner {
    #[default]
    Free,
    Tcp {
        flow_idx: FlowIdx,
        alloc_sec: MonotonicSec,
    },
    Quic {
        flow_idx: FlowIdx,
        alloc_sec: MonotonicSec,
    },
}

impl Stage2Owner {
    #[inline]
    pub const fn is_quic(self) -> bool {
        matches!(self, Self::Quic { .. })
    }
}

/// Pre-allocated per-slot `Stage2` state unifying TCP and QUIC reassembly buffers.
#[derive(Clone, Debug)]
pub struct Stage2Slot {
    pub state: Stage2Owner,
    pub reasm_stream: ReasmStream,
    pub quic_reasm: QuicCryptoReasm,
}

impl Default for Stage2Slot {
    fn default() -> Self {
        Self::new()
    }
}

impl Stage2Slot {
    pub const fn new() -> Self {
        Self {
            state: Stage2Owner::Free,
            reasm_stream: ReasmStream::new(),
            quic_reasm: QuicCryptoReasm::new(),
        }
    }
}

/// L3/L4 packet normalization policy enforced before slab allocation or DPI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NormalizationConfig {
    /// When `true` (default), drop unambiguous L3/L4 normalization anomalies before any slab or DPI state mutation.
    pub strict: bool,
    /// Minimum `IPv4` TTL / `IPv6` Hop Limit accepted on non-fragmented TCP segments with payload (`0` disables).
    pub min_tcp_payload_ttl: u8,
    /// When `true`, drop TCP `SYN` segments carrying payload (e.g., TFO). Defaults to `false`.
    pub drop_syn_with_payload: bool,
}

impl Default for NormalizationConfig {
    fn default() -> Self {
        Self {
            strict: true,
            min_tcp_payload_ttl: 2,
            drop_syn_with_payload: false,
        }
    }
}

/// Packed boolean attributes committed with a [`FlowDecision`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecisionFlags(u8);

impl DecisionFlags {
    /// No boolean flags set.
    pub const EMPTY: Self = Self(0);
    /// TLS/QUIC `ClientHello` carried an `ECH` extension.
    pub const TLS_HAS_ECH: Self = Self(1 << 0);
    /// Packet carried a validly parsed `DNS` message.
    pub const DNS_VALID_PROTO: Self = Self(1 << 1);
    /// Flow matched the `FET` fully-encrypted-traffic heuristic.
    pub const FET_YES: Self = Self(1 << 2);
    /// Conflicting TCP or QUIC `CRYPTO` byte overlap was detected.
    pub const TCP_OVERLAP: Self = Self(1 << 3);
    /// Reassembly or DPI parsing truncated before reaching a full handshake/head.
    pub const DPI_TRUNCATED: Self = Self(1 << 4);

    const ALL_BITS: u8 = Self::TLS_HAS_ECH.0
        | Self::DNS_VALID_PROTO.0
        | Self::FET_YES.0
        | Self::TCP_OVERLAP.0
        | Self::DPI_TRUNCATED.0;

    /// Constructs flags from raw bits, returning `None` if unknown bits are set.
    #[inline]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if (bits & !Self::ALL_BITS) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns the packed flag bits.
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns a copy with all bits in `other` set.
    #[inline]
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns a copy with `flag` set or cleared according to `enabled`.
    #[inline]
    #[must_use]
    pub const fn with_flag(self, flag: Self, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | flag.0)
        } else {
            Self(self.0 & !flag.0)
        }
    }

    /// Returns `true` when TLS/QUIC `ECH` was observed.
    #[inline]
    pub const fn tls_has_ech(self) -> bool {
        self.contains(Self::TLS_HAS_ECH)
    }

    /// Returns `true` when valid `DNS` was decoded.
    #[inline]
    pub const fn dns_valid_proto(self) -> bool {
        self.contains(Self::DNS_VALID_PROTO)
    }

    /// Returns `true` when `FET` classified the payload as fully encrypted.
    #[inline]
    pub const fn fet_yes(self) -> bool {
        self.contains(Self::FET_YES)
    }

    /// Returns `true` when conflicting TCP/QUIC byte overlap was observed.
    #[inline]
    pub const fn tcp_overlap(self) -> bool {
        self.contains(Self::TCP_OVERLAP)
    }

    /// Returns `true` when DPI or reassembly truncated.
    #[inline]
    pub const fn dpi_truncated(self) -> bool {
        self.contains(Self::DPI_TRUNCATED)
    }
}

/// Default independent idle timeout (seconds) for pending `Stage2` reassembly slots.
pub const DEFAULT_STAGE2_REASM_TIMEOUT_SEC: u32 = 2;

/// Configuration for [`crate::InspectionPipeline`].
#[derive(Clone, Debug)]
pub struct PipelineConfig {
    /// Fixed capacity of `FlowSlab` (128B `FlowEntry` records).
    pub flow_capacity: usize,
    /// Fixed capacity of `Stage2Slab` index pool and paired `Stage2` reassembly slots.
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
    /// Independent timeout (seconds) for undecided `Stage2` TCP/QUIC reassembly slots (`0` disables).
    pub stage2_reasm_timeout_sec: u32,
    /// L3/L4 packet normalization policy enforced prior to slab allocation and DPI.
    pub normalization: NormalizationConfig,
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
            stage2_reasm_timeout_sec: DEFAULT_STAGE2_REASM_TIMEOUT_SEC,
            normalization: NormalizationConfig::default(),
        }
    }
}

/// Decision emitted for a single evaluated flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowDecision {
    pub flow_key: CanonicalFlowKey,
    pub action: RuleAction,
    pub mode: RuleMode,
    /// Zero-based position in the compiled policy. Default actions and
    /// implicit deny lists have no associated rule.
    pub matched_rule_index: Option<u32>,
    pub facts_requested: u32,
    pub flags: DecisionFlags,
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

/// A single enforced decision eligible for L0 installation. Key, action and
/// policy metadata are always read from the same immutable decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowOffload {
    decision: FlowDecision,
    peer_confirmed: bool,
}

impl FlowOffload {
    /// Build an immediate map update. Shadow and log-only decisions are ineligible.
    pub const fn new(decision: FlowDecision) -> Option<Self> {
        if matches!(decision.mode, RuleMode::Enforce)
            && matches!(decision.action, RuleAction::Allow | RuleAction::Drop)
        {
            Some(Self {
                decision,
                peer_confirmed: false,
            })
        } else {
            None
        }
    }

    pub(super) fn confirmed(decision: FlowDecision) -> Self {
        debug_assert_eq!(decision.mode, RuleMode::Enforce);
        debug_assert_eq!(decision.action, RuleAction::Allow);
        Self {
            decision,
            peer_confirmed: true,
        }
    }

    /// The original decision, including its exact flow key and action.
    pub const fn decision(&self) -> &FlowDecision {
        &self.decision
    }
}

/// The result of inspecting one packet. At most one decision is stored. A
/// confirmation can carry a previous decision without producing a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketOutcome {
    /// Forward without a new decision or map update.
    Forward,
    /// Drop without a new decision or map update.
    Drop,
    /// Discard an undecided QUIC 0-RTT packet pending retransmission.
    Hold,
    /// A new decision that stays in userspace.
    Decided(FlowDecision),
    /// An enforced decision ready for installation after successful delivery.
    Offload(FlowOffload),
}

impl PacketOutcome {
    /// Determine the wire verdict from the decision, honoring shadow rules.
    pub const fn verdict(&self) -> PacketVerdict {
        let decision = match self {
            Self::Forward => return PacketVerdict::Forward,
            Self::Drop => return PacketVerdict::Drop,
            Self::Hold => return PacketVerdict::Hold,
            Self::Decided(decision) => decision,
            Self::Offload(offload) => offload.decision(),
        };
        if matches!(decision.mode, RuleMode::Enforce) && matches!(decision.action, RuleAction::Drop)
        {
            PacketVerdict::Drop
        } else {
            PacketVerdict::Forward
        }
    }

    /// Only decisions first made on this packet. A peer confirmation returns
    /// `None` here, with its original decision available via [`Self::offload`].
    pub const fn decision(&self) -> Option<&FlowDecision> {
        match self {
            Self::Decided(decision) => Some(decision),
            Self::Offload(off) if !off.peer_confirmed => Some(off.decision()),
            _ => None,
        }
    }

    /// Enforced map update. ALLOW requires a verified peer or a migrated CID.
    pub const fn offload(&self) -> Option<&FlowOffload> {
        match self {
            Self::Offload(offload) => Some(offload),
            _ => None,
        }
    }

    /// Ordinary tracked decisions can immediately offload only an enforced drop.
    pub(super) fn tracked(decision: FlowDecision) -> Self {
        if decision.action == RuleAction::Drop {
            Self::eligible(decision)
        } else {
            Self::Decided(decision)
        }
    }

    pub(super) fn eligible(decision: FlowDecision) -> Self {
        match FlowOffload::new(decision) {
            Some(off) => Self::Offload(off),
            None => Self::Decided(decision),
        }
    }
}

/// Packet counters. The default live path retains no decision history.
/// Use [`Self::recording`] for bounded replays and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PipelineReport {
    pub total_packets: u64,
    pub arp_frames: u64,
    pub dropped_malformed: u64,
    pub dropped_bad_csum: u64,
    /// Packets rejected by strict L3/L4 traffic normalization before any slab/DPI mutation.
    pub dropped_normalized: u64,
    pub ip_fragments: u64,
    pub pending_segments: u64,
    pub reasm_pool_exhausted: u64,
    pub flow_evictions: u64,
    pub dns_cache_inserts: u64,
    pub pending_dns_evictions: u64,
    /// Number of QUIC `0-RTT` datagrams intercepted before an Initial decision (held without
    /// emitting `Allow`, or explicitly dropped when a `FACT_QUIC` `Drop` rule matches).
    pub quic_0rtt_held: u64,
    decisions: Option<Vec<FlowDecision>>,
}

impl PipelineReport {
    /// Record each new decision exactly once. History grows with the number
    /// of decisions until cleared. Offline replay selects this mode.
    pub fn recording() -> Self {
        Self {
            decisions: Some(Vec::new()),
            ..Self::default()
        }
    }

    /// Recorded decisions in packet order, empty for a counters-only report.
    pub fn decisions(&self) -> &[FlowDecision] {
        self.decisions.as_deref().unwrap_or_default()
    }

    /// Reset the recording window while reusing its storage.
    pub fn clear_decisions(&mut self) {
        if let Some(entries) = &mut self.decisions {
            entries.clear();
        }
    }

    #[inline]
    pub(super) fn observe(&mut self, outcome: &PacketOutcome) {
        if let Some(entries) = &mut self.decisions
            && let Some(decision) = outcome.decision()
        {
            entries.push(*decision);
        }
    }
}

#[derive(Clone, Copy)]
#[expect(
    clippy::large_enum_variant,
    reason = "kept inline in pre-allocated slab slice to guarantee zero heap allocation on the hot path"
)]
pub enum PendingAllow {
    Tcp(PendingTcpAllow),
    Quic(PendingQuicAllow),
    /// Peer confirmation was received. Offload is waiting for local delivery.
    Delivery {
        id: u64,
        outstanding: usize,
        offload: FlowOffload,
    },
}

impl PendingAllow {
    pub const fn decision(&self) -> &FlowDecision {
        match self {
            Self::Tcp(pending) => &pending.decision,
            Self::Quic(pending) => &pending.decision,
            Self::Delivery { offload, .. } => offload.decision(),
        }
    }
}

#[derive(Clone, Copy)]
pub struct PendingTcpAllow {
    pub decision: FlowDecision,
    pub expected_ack: u32,
    pub initiator_is_forward: bool,
}

#[derive(Clone, Copy)]
pub struct PendingQuicAllow {
    pub decision: FlowDecision,
    pub initiator_is_forward: bool,
    pub version: QuicVersion,
    pub server: ServerEndpoint,
    pub client_scid: QuicCid,
    pub saved: QuicCidEntry,
}

/// Decodes an L0/policy wire IP buffer (`[u8; 16]` + `ip_version`) into [`IpAddr`].
#[inline]
pub fn ip_addr_from_wire(ip: [u8; 16], ip_version: u8) -> Option<IpAddr> {
    match ip_version {
        4 => Some(IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]))),
        6 => Some(IpAddr::V6(Ipv6Addr::from(ip))),
        _ => None,
    }
}

/// Encodes an [`IpAddr`] into the L0/policy `[u8; 16]` buffer (`IPv4` zero-padded in `[4..16]`).
#[inline]
pub const fn ip_addr_to_wire(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [o[0], o[1], o[2], o[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        }
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Builds a [`ServerEndpoint`] from a packet's destination IP, port, and IP version.
#[inline]
pub fn server_endpoint_from_meta(meta: &PacketMeta) -> Option<ServerEndpoint> {
    Some(ServerEndpoint {
        ip: ip_addr_from_wire(meta.dst_ip, meta.ip_version)?,
        port: meta.dst_port,
    })
}

#[expect(
    clippy::large_enum_variant,
    reason = "stack-only return value avoids per-packet heap allocation on QUIC Initial completion"
)]
pub enum EvalResult {
    Decided {
        decision: FlowDecision,
        quic_slot: Option<(FlowIdx, Option<Stage2Idx>)>,
        quic_meta: Option<QuicEvalMeta>,
        explicit_zero_rtt_drop: bool,
        stateless_drop: bool,
    },
    Pending {
        quic_buffered: bool,
        held_0rtt: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_outcome_owns_one_decision_and_shadow_cannot_install() {
        assert!(size_of::<PacketOutcome>() < 2 * size_of::<FlowDecision>());
        for (mode, action) in [
            (RuleMode::Shadow, RuleAction::Allow),
            (RuleMode::Shadow, RuleAction::Drop),
            (RuleMode::Enforce, RuleAction::ShadowLog),
        ] {
            let decision = sample_decision(mode, action);
            assert!(FlowOffload::new(decision).is_none());
            let out = PacketOutcome::eligible(decision);
            assert_eq!(out.verdict(), PacketVerdict::Forward);
            assert_eq!(out.decision(), Some(&decision));
            assert!(out.offload().is_none());
        }
        let allow = sample_decision(RuleMode::Enforce, RuleAction::Allow);
        let awaiting = PacketOutcome::tracked(allow);
        assert!(awaiting.offload().is_none());
        let confirmed = PacketOutcome::Offload(FlowOffload::confirmed(allow));
        assert_eq!(confirmed.verdict(), PacketVerdict::Forward);
        assert_eq!(confirmed.offload().unwrap().decision(), &allow);
        assert!(confirmed.decision().is_none());
        let drop = sample_decision(RuleMode::Enforce, RuleAction::Drop);
        let out = PacketOutcome::tracked(drop);
        assert_eq!(out.verdict(), PacketVerdict::Drop);
        assert_eq!(out.decision(), Some(out.offload().unwrap().decision()));
        assert!(std::ptr::eq(
            out.decision().unwrap(),
            out.offload().unwrap().decision()
        ));
    }

    fn sample_decision(mode: RuleMode, action: RuleAction) -> FlowDecision {
        FlowDecision {
            flow_key: CanonicalFlowKey::from_ipv4([10, 0, 0, 1], [1, 1, 1, 1], 40000, 443, 6, 0).0,
            action,
            mode,
            matched_rule_index: None,
            facts_requested: 0,
            flags: DecisionFlags::EMPTY,
            sni_hash: 0,
            etld1_hash: 0,
            dns_qname_hash: 0,
            dns_etld1_hash: 0,
            ja4_hash: 0,
            ja4t_hash: 0,
            app_proto_id: 0,
            dns_qtype: 0,
            dns_label_max_len: 0,
            dns_rcode: 0,
            src_is_ep0: true,
            evasion_signals: 0,
        }
    }

    #[test]
    fn flow_flags_abi_bit_positions_remain_fixed() {
        assert_eq!(FLOW_DECIDED, 1 << 0);
        assert_eq!(FLOW_ACTION_ALLOW, 1 << 1);
        assert_eq!(FLOW_ACTION_DROP, 1 << 2);
        assert_eq!(FLOW_MODE_SHADOW, 1 << 3);
        assert_eq!(FLOW_ALLOW_PENDING, 1 << 4);
        assert_eq!(FLOW_KEEPALIVE_HTTP, 1 << 5);
        assert_eq!(FLOW_INIT_FWD, 1 << 6);
        assert_eq!(FLOW_AWAIT_INITIATOR, 1 << 7);

        assert!(FlowFlags::EMPTY.is_empty());
        assert_eq!(FlowFlags::EMPTY.raw(), 0);
        assert_eq!(FlowFlags::default(), FlowFlags::EMPTY);
        assert_eq!(FlowFlags::fail_closed_drop().raw(), (1 << 0) | (1 << 2));
        assert_eq!(FlowFlags::keepalive_http(false).raw(), 1 << 5);
        assert_eq!(FlowFlags::keepalive_http(true).raw(), (1 << 5) | (1 << 6));
    }

    #[test]
    fn flow_flags_from_decision_covers_all_modes_and_actions() {
        let enforce_allow =
            FlowFlags::from_decision(&sample_decision(RuleMode::Enforce, RuleAction::Allow));
        assert_eq!(
            enforce_allow.raw(),
            FLOW_DECIDED | FLOW_ACTION_ALLOW | FLOW_INIT_FWD
        );
        assert!(enforce_allow.is_decided());
        assert!(enforce_allow.is_enforce());
        assert!(!enforce_allow.is_shadow());
        assert!(enforce_allow.is_allow());
        assert!(!enforce_allow.is_drop());
        assert!(!enforce_allow.is_allow_pending());

        let enforce_drop =
            FlowFlags::from_decision(&sample_decision(RuleMode::Enforce, RuleAction::Drop));
        assert_eq!(enforce_drop.raw(), FLOW_DECIDED | FLOW_ACTION_DROP);
        assert!(enforce_drop.is_decided());
        assert!(enforce_drop.is_enforce());
        assert!(enforce_drop.is_drop());
        assert!(!enforce_drop.is_allow());

        let enforce_shadow_log =
            FlowFlags::from_decision(&sample_decision(RuleMode::Enforce, RuleAction::ShadowLog));
        assert_eq!(enforce_shadow_log.raw(), FLOW_DECIDED | FLOW_MODE_SHADOW);
        assert!(enforce_shadow_log.is_decided());
        assert!(enforce_shadow_log.is_shadow());
        assert!(!enforce_shadow_log.is_enforce());
        assert!(!enforce_shadow_log.is_allow());
        assert!(!enforce_shadow_log.is_drop());

        let shadow_allow =
            FlowFlags::from_decision(&sample_decision(RuleMode::Shadow, RuleAction::Allow));
        assert_eq!(
            shadow_allow.raw(),
            FLOW_DECIDED | FLOW_MODE_SHADOW | FLOW_ACTION_ALLOW
        );
        assert!(shadow_allow.is_shadow());
        assert!(shadow_allow.is_allow());
        assert!(!shadow_allow.is_drop());

        let shadow_drop =
            FlowFlags::from_decision(&sample_decision(RuleMode::Shadow, RuleAction::Drop));
        assert_eq!(
            shadow_drop.raw(),
            FLOW_DECIDED | FLOW_MODE_SHADOW | FLOW_ACTION_DROP
        );
        assert!(shadow_drop.is_shadow());
        assert!(shadow_drop.is_drop());
        assert!(!shadow_drop.is_allow());

        let shadow_log =
            FlowFlags::from_decision(&sample_decision(RuleMode::Shadow, RuleAction::ShadowLog));
        assert_eq!(shadow_log.raw(), FLOW_DECIDED | FLOW_MODE_SHADOW);
        assert!(shadow_log.is_shadow());
        assert!(!shadow_log.is_allow());
        assert!(!shadow_log.is_drop());
    }

    #[test]
    fn flow_flags_pending_and_clear_decision_transitions() {
        let decided =
            FlowFlags::from_decision(&sample_decision(RuleMode::Enforce, RuleAction::Allow));
        let pending = decided.with_allow_pending();
        assert!(pending.is_allow_pending());
        assert!(pending.is_decided());
        assert!(pending.is_allow());
        assert_eq!(pending.with_allow_pending(), pending);

        let confirmed = pending.without_allow_pending();
        assert!(!confirmed.is_allow_pending());
        assert_eq!(confirmed, decided);
        assert_eq!(confirmed.without_allow_pending(), decided);

        // Preserves keep-alive and unknown upper bits while clearing all 5 decision bits.
        let keepalive_and_upper =
            FlowFlags::from_raw(pending.raw() | FLOW_KEEPALIVE_HTTP | FLOW_INIT_FWD | (1 << 31));
        let cleared = keepalive_and_upper.clear_decision();
        assert!(!cleared.is_decided());
        assert!(!cleared.is_allow());
        assert!(!cleared.is_drop());
        assert!(!cleared.is_shadow());
        assert!(!cleared.is_allow_pending());
        assert_eq!(cleared.keepalive_http_init_forward(), Some(true));
        assert_eq!(
            cleared.raw(),
            FLOW_KEEPALIVE_HTTP | FLOW_INIT_FWD | (1 << 31)
        );
    }

    #[test]
    fn flow_flags_keepalive_http_direction() {
        assert_eq!(FlowFlags::EMPTY.keepalive_http_init_forward(), None);
        assert_eq!(
            FlowFlags::from_raw(FLOW_INIT_FWD).keepalive_http_init_forward(),
            None
        );
        assert_eq!(
            FlowFlags::keepalive_http(false).keepalive_http_init_forward(),
            Some(false)
        );
        assert_eq!(
            FlowFlags::keepalive_http(true).keepalive_http_init_forward(),
            Some(true)
        );
    }
}
