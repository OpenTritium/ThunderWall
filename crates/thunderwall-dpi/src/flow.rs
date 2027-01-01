//! Hot/cold split fixed-capacity slab record layouts pinned by compile-time assertions.

use crate::types::{FlowIdx, Stage2Idx};
use core::net::Ipv4Addr;
use thunderwall_common::{CanonicalFlowKey, DomainHash, Etld1Hash, IpProto, Ja4Hash, MonotonicSec, VlanId};

/// Cache-line 0 (hot lookup and matched rule state): exact 64 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowEntryHot {
    pub key: CanonicalFlowKey,           // 40B
    pub matched_rule_index: Option<u32>, // 48B
    pub last_seen_tick: MonotonicSec,    // 52B
    pub stage2_idx: Option<Stage2Idx>,   // 56B (`None` when not allocated)
    pub flags: u32,                      // 60B
    pub pkt_count: u16,                  // 62B
    pub app_proto_id: u16,               // 64B
}

impl Default for FlowEntryHot {
    fn default() -> Self {
        Self {
            key: CanonicalFlowKey::from_ipv4(
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::UNSPECIFIED,
                0,
                0,
                IpProto::new(0),
                VlanId::UNTAGGED,
            )
            .0,
            matched_rule_index: None,
            last_seen_tick: MonotonicSec::ZERO,
            stage2_idx: None,
            flags: 0,
            pkt_count: 0,
            app_proto_id: 0,
        }
    }
}

/// Cache-line 1 (LRU links, candidate mask, and persisted cross-packet fact hashes): exact 64 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowEntryMeta {
    pub candidate_mask: u64,         //  8B
    pub sni_hash: DomainHash,        // 16B
    pub etld1_hash: Etld1Hash,       // 24B
    pub ja4_hash: Ja4Hash,           // 32B
    pub dns_domain_hash: DomainHash, // 40B
    pub ja4t_hash: u32,              // 44B
    pub lru_prev: Option<FlowIdx>,   // 48B
    pub lru_next: Option<FlowIdx>,   // 52B
    pub reserved: u32,               // 56B
    pub fact_mask: u32,              // 60B
    pub byte_count: u32,             // 64B
}

/// L1 `FlowSlab` entry (exact 128 bytes, two cache lines).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowEntry {
    pub hot: FlowEntryHot,
    pub meta: FlowEntryMeta,
}

const _: () = assert!(size_of::<FlowEntryHot>() == 64);
const _: () = assert!(size_of::<FlowEntryMeta>() == 64);
const _: () = assert!(size_of::<FlowEntry>() == 128);
const _: () = assert!(align_of::<FlowEntry>() == 64);
