//! Public configuration/decision types and internal pipeline state enums.

use std::collections::HashSet;

use thunderwall_common::CanonicalFlowKey;
use thunderwall_dpi::quic_cid::{
    DEFAULT_QUIC_CID_CAPACITY, DEFAULT_QUIC_CID_TTL_SEC, QUIC_MAX_CID_LEN, QuicCidEntry,
};
use thunderwall_dpi::{FlowIdx, Stage2Idx};
use thunderwall_policy::{RuleAction, RuleMode};

use super::quic::QuicEvalMeta;

pub(super) const NO_MATCHED_RULE: u32 = u32::MAX;
pub(super) const FLOW_DECIDED: u32 = 1 << 0;
pub(super) const FLOW_ACTION_ALLOW: u32 = 1 << 1;
pub(super) const FLOW_ACTION_DROP: u32 = 1 << 2;
pub(super) const FLOW_MODE_SHADOW: u32 = 1 << 3;
pub(super) const FLOW_ALLOW_PENDING: u32 = 1 << 4;
pub(super) const FLOW_KEEPALIVE_HTTP: u32 = 1 << 5;
pub(super) const FLOW_HTTP_INIT_FWD: u32 = 1 << 6;

/// Default independent idle timeout (seconds) for pending `Stage2` reassembly slots.
pub const DEFAULT_STAGE2_REASM_TIMEOUT_SEC: u32 = 2;

/// Configuration for [`InspectionPipeline`].
#[derive(Clone, Debug)]
#[expect(clippy::struct_excessive_bools)]
pub struct PipelineConfig {
    /// Fixed capacity of `FlowSlab` (128B `FlowEntry` records).
    pub flow_capacity: usize,
    /// Fixed capacity of `Stage2Slab` index pool and paired `ReasmStream` slots.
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
    /// When `true` (default), drop unambiguous L3/L4 normalization anomalies before any slab or DPI state mutation.
    pub strict_normalization: bool,
    /// Minimum `IPv4` TTL / `IPv6` Hop Limit accepted on non-fragmented TCP segments with payload (`0` disables).
    pub min_tcp_payload_ttl: u8,
    /// When `true`, drop TCP `SYN` segments carrying payload (e.g., TFO). Defaults to `false`.
    pub drop_syn_with_payload: bool,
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
            strict_normalization: true,
            min_tcp_payload_ttl: 2,
            drop_syn_with_payload: false,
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

/// Result of [`InspectionPipeline::inspect_frame`], [`InspectionPipeline::inspect_ip_packet`],
/// or [`InspectionPipeline::inspect_parsed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketOutcome {
    pub verdict: PacketVerdict,
    /// `Some` only once per tracked flow: immediately on enforced `Drop` (except stateless
    /// orphan QUIC 1-RTT drops) or migrated QUIC `Allow`, on the peer-confirming frame for
    /// non-HTTP TCP and QUIC Initial `Allow`, and never on `Shadow` or HTTP/1.x keep-alive `Allow`
    /// flows.
    pub offload: Option<FlowOffload>,
    /// Newly emitted [`FlowDecision`] committed for this packet, if any.
    pub decision: Option<FlowDecision>,
}

impl PacketOutcome {
    pub(super) const fn forward() -> Self {
        Self {
            verdict: PacketVerdict::Forward,
            offload: None,
            decision: None,
        }
    }

    pub(super) const fn drop() -> Self {
        Self {
            verdict: PacketVerdict::Drop,
            offload: None,
            decision: None,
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
    pub decisions: Vec<FlowDecision>,
}

#[derive(Clone, Copy)]
#[expect(
    clippy::large_enum_variant,
    reason = "kept inline in pre-allocated slab slice to guarantee zero heap allocation on the hot path"
)]
pub(super) enum PendingAllow {
    Tcp(PendingTcpAllow),
    Quic(PendingQuicAllow),
}

impl PendingAllow {
    pub(super) const fn decision(&self) -> &FlowDecision {
        match self {
            Self::Tcp(pending) => &pending.decision,
            Self::Quic(pending) => &pending.decision,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct PendingTcpAllow {
    pub(super) decision: FlowDecision,
    pub(super) expected_ack: u32,
    pub(super) initiator_is_forward: bool,
}

#[derive(Clone, Copy)]
pub(super) struct PendingQuicAllow {
    pub(super) decision: FlowDecision,
    pub(super) initiator_is_forward: bool,
    pub(super) version: u32,
    pub(super) server_ip: [u8; 16],
    pub(super) server_port: u16,
    pub(super) ip_version: u8,
    pub(super) client_scid: [u8; QUIC_MAX_CID_LEN],
    pub(super) client_scid_len: u8,
    pub(super) saved: QuicCidEntry,
}

#[derive(Clone, Copy)]
pub(super) struct TrackOutcome {
    pub(super) confirmed_allow: Option<FlowOffload>,
    pub(super) decision: Option<FlowDecision>,
    pub(super) stateless_drop: bool,
    pub(super) held_0rtt: bool,
}

impl TrackOutcome {
    pub(super) const fn none() -> Self {
        Self {
            confirmed_allow: None,
            decision: None,
            stateless_drop: false,
            held_0rtt: false,
        }
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "stack-only return value avoids per-packet heap allocation on QUIC Initial completion"
)]
pub(super) enum EvalResult {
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
