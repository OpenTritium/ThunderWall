#![no_std]
//! Shared `#![no_std]` `#[repr(C)]` ABI types between L0 (`thunderwall-ebpf`) and L1 user space.
//!
//! All layouts are pinned at compile time with `const` size and alignment assertions.

use core::mem::{align_of, size_of};

pub mod checksum;
mod cidr;
pub mod hash;
mod inline;
mod types;

/// Shared L2/L3/L4 wire-protocol constants used by L0 eBPF and L1 parsers.
pub mod proto {
    /// `EtherType` for `IPv4`.
    pub const ETH_TYPE_IPV4: u16 = 0x0800;
    /// `EtherType` for `ARP`.
    pub const ETH_TYPE_ARP: u16 = 0x0806;
    /// `EtherType` for IEEE `802.1Q` customer VLAN tag.
    pub const ETH_TYPE_VLAN: u16 = 0x8100;
    /// `EtherType` for `IPv6`.
    pub const ETH_TYPE_IPV6: u16 = 0x86DD;
    /// `EtherType` for IEEE `802.1ad` `QinQ` service VLAN tag.
    pub const ETH_TYPE_QINQ: u16 = 0x88A8;

    /// `IPv6` Hop-by-Hop Options extension header.
    pub const IP_PROTO_HOPOPT: u8 = 0;
    /// `TCP` protocol number.
    pub const IP_PROTO_TCP: u8 = 6;
    /// `UDP` protocol number.
    pub const IP_PROTO_UDP: u8 = 17;
    /// `IPv6` Routing extension header.
    pub const IP_PROTO_ROUTING: u8 = 43;
    /// `IPv6` Fragment extension header.
    pub const IP_PROTO_FRAGMENT: u8 = 44;
    /// Authentication Header (`AH`).
    pub const IP_PROTO_AH: u8 = 51;
    /// `IPv6` Destination Options extension header.
    pub const IP_PROTO_DSTOPT: u8 = 60;

    /// `TCP` FIN flag.
    pub const TCP_FIN: u8 = 0x01;
    /// `TCP` SYN flag.
    pub const TCP_SYN: u8 = 0x02;
    /// `TCP` RST flag.
    pub const TCP_RST: u8 = 0x04;
    /// `TCP` ACK flag.
    pub const TCP_ACK: u8 = 0x10;
    /// `TCP` URG flag.
    pub const TCP_URG: u8 = 0x20;
}

/// Maximum number of NIC RX queues (and `XSKMAP` slots) per port.
pub const MAX_QUEUES_PER_PORT: u32 = 32;

/// Exact set of 23 ELF maps emitted by `thunderwall-ebpf` and pinned under `<pin_dir>/maps/`.
pub const PINNED_MAP_NAMES: [&str; 23] = [
    "GLOBAL_CFG",
    "OVERRIDE_FLOW_MAP",
    "OVERRIDE_IPV4_MAP",
    "OVERRIDE_IPV6_MAP",
    "OVERRIDE_CIDR_V4",
    "OVERRIDE_CIDR_V6",
    "BLOCK_FLOW_MAP",
    "ALLOW_FLOW_MAP",
    "CTRL_NOTIFY_MAP",
    "FLOW_STATS_MAP",
    "STAGE0_DENY_V4",
    "STAGE0_DENY_V6",
    "IP_TAG_V4_MAP",
    "STAGE0_BYPASS_FLOW",
    "STAGE0_BYPASS_V4",
    "STAGE0_BYPASS_V6",
    "RATE_CFG_MAP",
    "STAGE0_RATE_V4",
    "QUEUE_TO_WORKER_MAP",
    "WORKER_STATE_MAP",
    "DEVMAP",
    "XSKMAP",
    "ARP_RINGBUF",
];

pub use cidr::{CidrParseError, IpCidr, Ipv4Cidr, Ipv6Cidr};
pub use hash::{
    FNV1A_32_OFFSET, FNV1A_32_PRIME, FNV1A_64_OFFSET, FNV1A_64_PRIME, extract_etld1, fnv1a_32,
    fnv1a_64, fnv1a_64_ascii_lower, fnv1a_64_update,
};
pub use inline::{InlineStr, InlineVec};
pub use types::{
    DomainHash, Etld1Hash, IpProto, Ja4Hash, L3Mtu, MonotonicNs, MonotonicSec, NormFlags,
    PortRange, TcpFlags, VlanId,
};

/// Override map activity bitmask flags stored in L0 global config.
pub const OVERRIDE_MASK_FLOW: u32 = 1 << 0;
pub const OVERRIDE_MASK_IPV4: u32 = 1 << 1;
pub const OVERRIDE_MASK_IPV6: u32 = 1 << 2;
pub const OVERRIDE_MASK_CIDR: u32 = 1 << 3;

/// `BlockFlowVal::flags` bit turning an override map hit into transparent bypass instead of drop.
pub const OVERRIDE_FLAG_BYPASS: u16 = 1 << 0;

/// `GlobalCfg::l2_flags` bits for per-port link-local L2 passthrough and optional Stage 0 maps.
pub const L2_FLAG_ALLOW_STP_A: u32 = 1 << 0;
pub const L2_FLAG_ALLOW_LLDP_A: u32 = 1 << 1;
pub const L2_FLAG_ALLOW_STP_B: u32 = 1 << 2;
pub const L2_FLAG_ALLOW_LLDP_B: u32 = 1 << 3;
pub const CFG_FLAG_IP_TAG_ACTIVE: u32 = 1 << 4;
pub const CFG_FLAG_STAGE0_BYPASS_ACTIVE: u32 = 1 << 5;
pub const CFG_FLAG_RATE_LIMIT_ACTIVE: u32 = 1 << 6;

/// Sentinel value for `GlobalCfg::frag_xsk_slot` routing fragments via the ingress queue slot.
pub const FRAG_SLOT_INGRESS: u32 = u32::MAX;

/// Rule index for default or implicit decisions in the fixed-size flow ABI.
/// Rule zero is a real match. Override records have their own ID space.
pub const NO_MATCHED_RULE: u32 = u32::MAX;

/// `AllowFlowVal::state` values.
pub const FLOW_STATE_PROBING: u8 = 0;
pub const FLOW_STATE_ALLOW: u8 = 1;
pub const FLOW_STATE_CLOSING: u8 = 2;

/// Extracted flow-fact presence bitmask shared by `thunderwall-dpi` and `thunderwall-policy`.
pub const FACT_L3_L4: u32 = 1 << 0;
pub const FACT_IP_FRAG: u32 = 1 << 1;
pub const FACT_DNS: u32 = 1 << 2;
pub const FACT_HTTP: u32 = 1 << 3;
pub const FACT_TLS: u32 = 1 << 4;
pub const FACT_FET: u32 = 1 << 5;
pub const FACT_TCP_OVERLAP: u32 = 1 << 6;
pub const FACT_DPI_TRUNCATED: u32 = 1 << 7;
pub const FACT_DNS_CACHE_HIT: u32 = 1 << 8;
pub const FACT_DNS_MISMATCH: u32 = 1 << 9;
pub const FACT_QUIC: u32 = 1 << 10;
pub const FACT_SSH: u32 = 1 << 11;
pub const FACT_WIREGUARD: u32 = 1 << 12;
pub const FACT_OPENVPN: u32 = 1 << 13;
pub const FACT_PLUGIN: u32 = 1 << 14;
pub const FACT_JA4T: u32 = 1 << 15;
pub const FACT_NDP: u32 = 1 << 16;
pub const FACT_TUNNEL: u32 = 1 << 17;

/// Evasion and protocol-anomaly bitmask carried in telemetry `FlowVerdict.evasion_signals`.
pub const EVASION_SIGNAL_TCP_OVERLAP: u32 = 1 << 0;
pub const EVASION_SIGNAL_DPI_TRUNCATED: u32 = 1 << 1;
pub const EVASION_SIGNAL_DNS_MISMATCH: u32 = 1 << 2;
pub const EVASION_SIGNAL_NDP_MAC_MISMATCH: u32 = 1 << 3;
pub const EVASION_SIGNAL_HTTP_HOST_CONFLICT: u32 = 1 << 4;
pub const EVASION_SIGNAL_HTTP_CL_TE_CONFLICT: u32 = 1 << 5;
pub const EVASION_SIGNAL_HTTP_INVALID_CTL: u32 = 1 << 6;
pub const EVASION_SIGNAL_HTTP_PATH_TRAVERSAL: u32 = 1 << 7;
pub const EVASION_SIGNAL_DNS_INVALID_PROTO: u32 = 1 << 8;

/// XDP deployment mode discriminator stored in [`GlobalCfg::deploy_mode`].
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XdpDeployMode {
    #[default]
    Inline = 0,
    PassiveSpan = 1,
}

/// Canonical application-protocol identifiers stored in [`AllowFlowVal::app_proto_id`].
#[repr(u16)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AppProtoId {
    #[default]
    Unknown = 0,
    Tls = 1,
    Quic = 2,
    Http = 3,
    DnsQuery = 4,
    DnsResponse = 5,
    Ssh = 6,
    WireGuard = 7,
    OpenVpn = 8,
}

impl AppProtoId {
    /// Returns the numeric wire/ABI discriminator.
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Converts a numeric discriminator into [`AppProtoId`], mapping unrecognized values to [`Self::Unknown`].
    #[inline]
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::Tls,
            2 => Self::Quic,
            3 => Self::Http,
            4 => Self::DnsQuery,
            5 => Self::DnsResponse,
            6 => Self::Ssh,
            7 => Self::WireGuard,
            8 => Self::OpenVpn,
            _ => Self::Unknown,
        }
    }
}

/// Global L0 runtime configuration populated by Core 0 at startup (exact 32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GlobalCfg {
    pub override_active_mask: u32,
    pub default_fail_mode: u32,
    pub ifindex_a: u32,
    pub ifindex_b: u32,
    /// `0` = Tier 1B inline (`DEVMAP`), `1` = Tier 1A passive SPAN (`XDP_DROP` on allowed flow).
    pub deploy_mode: u32,
    /// Bitmask of `L2_FLAG_ALLOW_*` switches for controlled STP/LLDP passthrough.
    pub l2_flags: u32,
    /// Dedicated `XSKMAP` slot for IPv4/IPv6 fragments, or `FRAG_SLOT_INGRESS` for ingress queue.
    pub frag_xsk_slot: u32,
    pub reserved: u32,
}

/// Fail-mode policy when a worker heartbeat times out or signals overload.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailMode {
    Open = 0,
    Closed = 1,
}

/// Canonical bidirectional flow key (exact 40 bytes).
///
/// Direction MUST NEVER be encoded inside this key so both directions map to one entry.
/// For `ip_version == 4`, IPv4 octets occupy bytes `[0..4]` and `[4..16]` are zeroed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CanonicalFlowKey {
    pub ep0_ip: [u8; 16],
    pub ep1_ip: [u8; 16],
    pub ep0_port: u16,
    pub ep1_port: u16,
    pub vlan_id: u16,
    pub ip_proto: u8,
    pub ip_version: u8,
}

impl CanonicalFlowKey {
    /// Canonicalizes packet endpoints into `(key, is_forward)`.
    ///
    /// `is_forward` is `true` when `(src_ip, src_port) <= (dst_ip, dst_port)`.
    #[inline]
    pub fn from_endpoints(
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        ip_version: u8,
        vlan_id: u16,
    ) -> (Self, bool) {
        let is_forward = (src_ip, src_port) <= (dst_ip, dst_port);
        let (ep0_ip, ep0_port, ep1_ip, ep1_port) = if is_forward {
            (src_ip, src_port, dst_ip, dst_port)
        } else {
            (dst_ip, dst_port, src_ip, src_port)
        };
        let key = Self {
            ep0_ip,
            ep1_ip,
            ep0_port,
            ep1_port,
            vlan_id,
            ip_proto,
            ip_version,
        };
        (key, is_forward)
    }

    /// Convenience helper for IPv4 flows.
    #[inline]
    pub fn from_ipv4(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        vlan_id: u16,
    ) -> (Self, bool) {
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s[..4].copy_from_slice(&src_ip);
        d[..4].copy_from_slice(&dst_ip);
        Self::from_endpoints(s, d, src_port, dst_port, ip_proto, 4, vlan_id)
    }
}

/// L0 `AllowFlowMap` value (exact 64 bytes, cache-line aligned).
///
/// Packet and byte counters live in a separate `PERCPU_HASH` (`FlowStats`) to avoid
/// cross-CPU cache-line bouncing on bidirectional traffic.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllowFlowVal {
    pub sni_hash: u64,
    pub etld1_hash: u64,
    pub ja4_hash: u64,
    pub flow_gen: u32,
    pub rule_id: u32,
    pub first_seen_sec: u32,
    pub last_seen_sec: u32,
    pub timeout_sec: u32,
    pub app_proto_id: u16,
    pub state: u8,
    pub flags: u8,
    pub reserved: [u8; 16],
}

/// L0 `BlockFlowMap` value (exact 24 bytes).
///
/// Stored separately from `AllowFlowMap` so benign short-flow LRU churn cannot evict
/// active blocks. Entries in `BlockFlowMap` are never kicked back to L1 by `SYN`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockFlowVal {
    pub flow_id: u64,
    pub expire_sec: u32,
    pub rule_id: u32,
    pub flow_gen: u32,
    pub reason: u16,
    pub flags: u16,
}

/// Per-CPU counters stored in L0 `BPF_MAP_TYPE_PERCPU_HASH` keyed by `CanonicalFlowKey`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowStats {
    pub packets: u64,
    pub bytes: u64,
}

/// Per-worker liveness and backpressure flag written by L1 and read by L0 XDP.
///
/// `heartbeat_ns` MUST use `CLOCK_MONOTONIC` to match kernel `bpf_ktime_get_ns()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkerState {
    pub heartbeat_ns: u64,
    pub overloaded: u32,
    pub reserved: u32,
}

/// Compact ARP metadata emitted from L0 to Core 0 via `BPF_MAP_TYPE_RINGBUF`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArpSummaryEvent {
    pub sender_ip: [u8; 4],
    pub target_ip: [u8; 4],
    pub sender_mac: [u8; 6],
    pub vlan_id: u16,
    pub op: u16,
    pub reserved: u16,
}

/// Directional key for L0 `CTRL_NOTIFY_MAP` rate limiting (exact 48 bytes).
///
/// Keying by `(flow_key, is_forward)` ensures each direction gets its own 1/5s budget so a
/// `FIN`/`SYN` from one endpoint never suppresses the peer's confirming `FIN-ACK`/`SYN-ACK`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CtrlNotifyKey {
    pub flow_key: CanonicalFlowKey,
    pub is_forward: u8,
    pub reserved: [u8; 7],
}

/// Global Stage 0 new-flow IPv4 token-bucket parameters stored in `RATE_CFG_MAP` (exact 16 bytes).
///
/// Setting `tokens_per_sec == 0` or `burst == 0` disables throttling even when
/// `CFG_FLAG_RATE_LIMIT_ACTIVE` is set.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RateLimitCfg {
    pub tokens_per_sec: u64,
    pub burst: u64,
}

/// Per-source IPv4 token-bucket state stored in `STAGE0_RATE_V4` (exact 16 bytes).
///
/// `last_ns` uses `CLOCK_MONOTONIC` (`bpf_ktime_get_ns()`). Updates across CPUs are
/// lock-free best-effort (single-packet precision is not guaranteed under multi-CPU softirq).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RateBucket {
    pub tokens: u64,
    pub last_ns: u64,
}

const _: () = assert!(size_of::<CanonicalFlowKey>() == 40);
const _: () = assert!(align_of::<CanonicalFlowKey>() == 2);
const _: () = assert!(size_of::<CtrlNotifyKey>() == 48);
const _: () = assert!(align_of::<CtrlNotifyKey>() == 2);
const _: () = assert!(size_of::<AllowFlowVal>() == 64);
const _: () = assert!(align_of::<AllowFlowVal>() == 64);
const _: () = assert!(size_of::<BlockFlowVal>() == 24);
const _: () = assert!(align_of::<BlockFlowVal>() == 8);
const _: () = assert!(size_of::<FlowStats>() == 16);
const _: () = assert!(align_of::<FlowStats>() == 8);
const _: () = assert!(size_of::<WorkerState>() == 16);
const _: () = assert!(align_of::<WorkerState>() == 8);
const _: () = assert!(size_of::<ArpSummaryEvent>() == 20);
const _: () = assert!(align_of::<ArpSummaryEvent>() == 2);
const _: () = assert!(size_of::<RateLimitCfg>() == 16);
const _: () = assert!(align_of::<RateLimitCfg>() == 8);
const _: () = assert!(size_of::<RateBucket>() == 16);
const _: () = assert!(align_of::<RateBucket>() == 8);
const _: () = assert!(size_of::<GlobalCfg>() == 32 && align_of::<GlobalCfg>() == 4);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_ipv4_key_is_symmetric() {
        let (k1, fwd1) =
            CanonicalFlowKey::from_ipv4([10, 0, 0, 1], [1, 1, 1, 1], 51234, 443, 6, 10);
        let (k2, fwd2) =
            CanonicalFlowKey::from_ipv4([1, 1, 1, 1], [10, 0, 0, 1], 443, 51234, 6, 10);
        assert_eq!(k1, k2);
        assert_ne!(fwd1, fwd2);
        assert!(!fwd1);
        assert!(fwd2);
        assert_eq!(k1.ep0_port, 443);
        assert_eq!(k1.ep1_port, 51234);
        assert_eq!(k1.ip_version, 4);
        assert_eq!(k1.vlan_id, 10);
    }

    #[test]
    fn canonical_same_ip_orders_by_port() {
        let ip = [127, 0, 0, 1];
        let (k1, fwd1) = CanonicalFlowKey::from_ipv4(ip, ip, 1000, 2000, 6, 0);
        let (k2, fwd2) = CanonicalFlowKey::from_ipv4(ip, ip, 2000, 1000, 6, 0);
        assert_eq!(k1, k2);
        assert!(fwd1);
        assert!(!fwd2);
        assert_eq!(k1.ep0_port, 1000);
        assert_eq!(k1.ep1_port, 2000);
    }

    #[test]
    fn canonical_ipv6_key_is_symmetric() {
        let a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let (k1, fwd1) = CanonicalFlowKey::from_endpoints(a, b, 55555, 443, 17, 6, 0);
        let (k2, fwd2) = CanonicalFlowKey::from_endpoints(b, a, 443, 55555, 17, 6, 0);
        assert_eq!(k1, k2);
        assert!(fwd1);
        assert!(!fwd2);
        assert_eq!(k1.ip_version, 6);
    }

    #[test]
    fn app_proto_id_roundtrips_and_maps_unknown() {
        let variants = [
            (0u16, AppProtoId::Unknown),
            (1, AppProtoId::Tls),
            (2, AppProtoId::Quic),
            (3, AppProtoId::Http),
            (4, AppProtoId::DnsQuery),
            (5, AppProtoId::DnsResponse),
            (6, AppProtoId::Ssh),
            (7, AppProtoId::WireGuard),
            (8, AppProtoId::OpenVpn),
        ];
        for (raw, expected) in variants {
            assert_eq!(AppProtoId::from_u16(raw), expected);
            assert_eq!(expected.as_u16(), raw);
        }
        assert_eq!(AppProtoId::default(), AppProtoId::Unknown);
        for unknown in [9u16, 443, u16::MAX] {
            assert_eq!(AppProtoId::from_u16(unknown), AppProtoId::Unknown);
        }
    }

    #[test]
    fn global_cfg_deploy_mode_and_pinned_map_names() {
        assert_eq!(XdpDeployMode::default(), XdpDeployMode::Inline);
        assert_eq!(XdpDeployMode::Inline as u32, 0);
        assert_eq!(XdpDeployMode::PassiveSpan as u32, 1);

        let cfg = GlobalCfg::default();
        assert_eq!(cfg.deploy_mode, XdpDeployMode::Inline as u32);
        assert_eq!(cfg.override_active_mask, 0);
        assert_eq!(cfg.reserved, 0);

        assert_eq!(MAX_QUEUES_PER_PORT, 32);
        assert_eq!(PINNED_MAP_NAMES.len(), 23);
        assert_eq!(PINNED_MAP_NAMES[0], "GLOBAL_CFG");
        assert_eq!(PINNED_MAP_NAMES[22], "ARP_RINGBUF");
        for (i, &name) in PINNED_MAP_NAMES.iter().enumerate() {
            assert_ne!(name, "");
            assert!(!PINNED_MAP_NAMES[..i].contains(&name));
        }
    }
}
