#![no_std]
//! Shared packet types and wire encodings for Linux XDP and user space.
//! Only the x86-64 checksum backend imports `std` for CPU detection.
//!
//! Only the explicit ABI records cross kernel boundaries. Their sizes and alignments
//! are checked at compile time independently of the Rust domain types.

// The Linux kernel runs the XDP program, but its Rust target is bpfel-unknown-none.
#[cfg(not(any(target_os = "linux", target_arch = "bpf")))]
compile_error!("ThunderWall requires a Linux user-space target or a BPF target for XDP.");

mod arp;
pub mod checksum;
mod cidr;
pub mod domain;
mod flow_key;
pub mod hash;
pub mod hex;
mod inline;
pub mod ip;
mod mac;
mod maps;
mod masks;
mod ndp;
pub mod tunnel;
mod types;

pub mod wire;

/// Maximum number of NIC RX queues (and `XSKMAP` slots) per port.
pub const MAX_QUEUES_PER_PORT: u32 = 32;

pub use arp::{ArpInfo, ArpOp};
pub use cidr::{CidrParseError, IpCidr, Ipv4Cidr, Ipv6Cidr};
pub use flow_key::{CanonicalFlowKey, PacketMeta, WireFlowKey, WireFlowKeyError};
pub use inline::{InlineStr, InlineVec};
pub use ip::{IpAddrPair, IpVersion};
pub use mac::{FormattedMac, MacAddr, MacAddrParseError};
pub use maps::PinnedMap;
pub use masks::{ConfigFlags, EvasionSignals, FactMask, OverrideMap, OverrideMask};
pub use ndp::{NdpHeader, NdpMessage, NdpType};
pub use types::{
    DomainHash, EtherType, Etld1Hash, IpProto, Ipv6Extension, Ja4Hash, L3Mtu, MonotonicNs, MonotonicSec, NormFlags,
    PortRange, TcpFlags, VlanId, VlanStack, VlanTag,
};

/// Rule index for default or implicit decisions in the fixed-size flow ABI.
/// Rule zero is a real match. Override records have their own ID space.
pub const NO_MATCHED_RULE: u32 = u32::MAX;

/// XDP deployment mode discriminator stored in [`GlobalCfg::deploy_mode`].
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XdpDeployMode {
    #[default]
    Inline = 0,
    PassiveSpan = 1,
}

// Emit both directions of the wire mapping from the same protocol table.
macro_rules! app_protocol_ids {
    ($($name:ident = $id:literal),+ $(,)?) => {
        /// Canonical application-protocol identifiers stored in [`AllowFlowVal::app_proto_id`].
        #[repr(u16)]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub enum AppProtoId {
            #[default]
            Unknown = 0,
            $($name = $id),+
        }

        impl AppProtoId {
            /// Returns the numeric wire discriminator.
            #[inline]
            pub const fn as_u16(self) -> u16 {
                self as u16
            }

            /// Preserves the fallback to [`Self::Unknown`] for unrecognized values.
            #[inline]
            pub const fn from_u16(value: u16) -> Self {
                match value {
                    $($id => Self::$name,)+
                    _ => Self::Unknown,
                }
            }
        }
    };
}

app_protocol_ids! {
    Tls = 1,
    Quic = 2,
    Http = 3,
    DnsQuery = 4,
    DnsResponse = 5,
    Ssh = 6,
    WireGuard = 7,
    OpenVpn = 8,
}

/// Global L0 runtime configuration populated by Core 0 at startup (exact 32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GlobalCfg {
    pub override_active_mask: OverrideMask,
    pub default_fail_mode: u32,
    pub ifindex_a: u32,
    pub ifindex_b: u32,
    /// `0` = Tier 1B inline (`DEVMAP`), `1` = Tier 1A passive SPAN (`XDP_DROP` on allowed flow).
    pub deploy_mode: u32,
    /// Link-local forwarding and Stage 0 feature switches.
    pub flags: ConfigFlags,
    /// Dedicated `XSKMAP` slot for IPv4/IPv6 fragments, or [`Self::FRAG_SLOT_INGRESS`] for ingress queue.
    pub frag_xsk_slot: u32,
    pub reserved: u32,
}

impl GlobalCfg {
    /// Route fragments via the ingress queue slot.
    pub const FRAG_SLOT_INGRESS: u32 = u32::MAX;
}

/// Fail-mode policy when a worker heartbeat times out or signals overload.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailMode {
    Open = 0,
    Closed = 1,
}

/// State stored in a raw map byte. Unknown values remain valid on a pinned-map read.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllowFlowState(u8);

impl AllowFlowState {
    pub const PROBING: Self = Self(0);
    pub const ALLOW: Self = Self(1);
    pub const CLOSING: Self = Self(2);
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
    pub state: AllowFlowState,
    pub flags: u8,
    pub reserved: [u8; 16],
}

/// Origin of a block or bypass record. All u16 bit patterns remain valid for
/// maps reopened after a restart, including unrecognized future reason codes.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockReason(u16);

impl BlockReason {
    pub const POLICY: Self = Self(1);
    pub const EVICTION: Self = Self(2);
    pub const CONTROL: Self = Self(3);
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
    pub reason: BlockReason,
    pub flags: u16,
}

impl BlockFlowVal {
    /// Overrides carrying this flag bypass the data plane on a hit.
    pub const BYPASS: u16 = 1 << 0;
}

/// Per-CPU counters stored in L0 `BPF_MAP_TYPE_PERCPU_HASH` keyed by [`WireFlowKey`].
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

impl WorkerState {
    /// Worker publication cadence and the XDP failover budget share the same monotonic clock.
    pub const HEARTBEAT_INTERVAL: core::time::Duration = core::time::Duration::from_millis(25);
    pub const HEARTBEAT_TIMEOUT_NS: u64 = 200_000_000;
}

const _: () = assert!(WorkerState::HEARTBEAT_INTERVAL.as_nanos() < WorkerState::HEARTBEAT_TIMEOUT_NS as u128);

/// Directional key for L0 `CTRL_NOTIFY_MAP` rate limiting (exact 48 bytes).
///
/// Keying by `(flow_key, is_forward)` ensures each direction gets its own 1/5s budget so a
/// `FIN`/`SYN` from one endpoint never suppresses the peer's confirming `FIN-ACK`/`SYN-ACK`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CtrlNotifyKey {
    pub flow_key: WireFlowKey,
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
const _: () = assert!(size_of::<RateLimitCfg>() == 16);
const _: () = assert!(align_of::<RateLimitCfg>() == 8);
const _: () = assert!(size_of::<RateBucket>() == 16);
const _: () = assert!(align_of::<RateBucket>() == 8);
const _: () = assert!(size_of::<GlobalCfg>() == 32 && align_of::<GlobalCfg>() == 4);

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn canonical_ipv4_key_is_symmetric() {
        let vlan = VlanId::new(10).unwrap();
        let (k1, fwd1) = CanonicalFlowKey::from_ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            51234,
            443,
            IpProto::TCP,
            vlan,
        );
        let (k2, fwd2) = CanonicalFlowKey::from_ipv4(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(10, 0, 0, 1),
            443,
            51234,
            IpProto::TCP,
            vlan,
        );
        assert_eq!(k1, k2);
        assert_ne!(fwd1, fwd2);
        assert!(!fwd1);
        assert!(fwd2);
        assert_eq!(k1.port_pair(), [443, 51234]);
        assert_eq!(k1.ip_version(), IpVersion::V4);
        assert_eq!(k1.vlan_id(), vlan);
    }

    #[test]
    fn canonical_same_ip_orders_by_port() {
        let ip = Ipv4Addr::LOCALHOST;
        let (k1, fwd1) = CanonicalFlowKey::from_ipv4(ip, ip, 1000, 2000, IpProto::TCP, VlanId::UNTAGGED);
        let (k2, fwd2) = CanonicalFlowKey::from_ipv4(ip, ip, 2000, 1000, IpProto::TCP, VlanId::UNTAGGED);
        assert_eq!(k1, k2);
        assert!(fwd1);
        assert!(!fwd2);
        assert_eq!(k1.port_pair(), [1000, 2000]);
    }

    #[test]
    fn canonical_ipv6_key_is_symmetric() {
        let a = Ipv6Addr::from([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let b = Ipv6Addr::from([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let (k1, fwd1) = CanonicalFlowKey::from_ipv6(a, b, 55555, 443, IpProto::UDP, VlanId::UNTAGGED);
        let (k2, fwd2) = CanonicalFlowKey::from_ipv6(b, a, 443, 55555, IpProto::UDP, VlanId::UNTAGGED);
        assert_eq!(k1, k2);
        assert!(fwd1);
        assert!(!fwd2);
        assert_eq!(k1.ip_version(), IpVersion::V6);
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
    fn global_cfg_deploy_mode_and_block_reasons() {
        assert_eq!(XdpDeployMode::default(), XdpDeployMode::Inline);
        assert_eq!(XdpDeployMode::Inline as u32, 0);
        assert_eq!(XdpDeployMode::PassiveSpan as u32, 1);

        let cfg = GlobalCfg::default();
        assert_eq!(cfg.deploy_mode, XdpDeployMode::Inline as u32);
        assert!(cfg.override_active_mask.is_empty());
        assert_eq!(cfg.reserved, 0);

        assert_eq!(MAX_QUEUES_PER_PORT, 32);
        assert_eq!(BlockReason::POLICY.0, 1);
        assert_eq!(BlockReason::EVICTION.0, 2);
        assert_eq!(BlockReason::CONTROL.0, 3);
    }
}
