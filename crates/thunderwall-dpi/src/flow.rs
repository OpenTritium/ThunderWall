//! Hot/cold split fixed-capacity slab record layouts pinned by compile-time assertions.

use core::mem::{align_of, size_of};

use thunderwall_common::{CanonicalFlowKey, DomainHash, Etld1Hash, Ja4Hash, MonotonicSec};

use crate::types::{FlowIdx, MetaIdx, Stage2Idx};

/// Cache-line 0 (hot lookup and resume cursor): exact 64 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowEntryHot {
    pub key: CanonicalFlowKey,        // 40B
    pub snapshot_gen: u32,            // 44B
    pub eval_cursor: u32,             // 48B
    pub last_seen_tick: MonotonicSec, // 52B
    pub stage2_idx: Stage2Idx,        // 56B (Stage2Idx::NONE when not allocated)
    pub flags: u32,                   // 60B
    pub pkt_count: u16,               // 62B
    pub app_proto_id: u16,            // 64B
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
    pub lru_prev: FlowIdx,           // 48B
    pub lru_next: FlowIdx,           // 52B
    pub meta_idx: MetaIdx,           // 56B (MetaIdx::NONE when not allocated)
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

/// Lazily allocated Stage 2 protocol and reassembly control block (exact 192 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stage2State {
    pub reasm_meta: [u8; 32],
    pub payload: [u8; 160],
}

impl Default for Stage2State {
    fn default() -> Self {
        Self {
            reasm_meta: [0; 32],
            payload: [0; 160],
        }
    }
}

/// Lazily allocated variable-length cross-packet metadata slot (exact 256 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowMeta {
    pub sni_len: u16,
    pub host_len: u16,
    pub ja4_len: u8,
    pub flags: u8,
    pub reserved: u16,
    pub buf: [u8; 248],
}

impl Default for FlowMeta {
    fn default() -> Self {
        Self {
            sni_len: 0,
            host_len: 0,
            ja4_len: 0,
            flags: 0,
            reserved: 0,
            buf: [0; 248],
        }
    }
}

const _: () = assert!(size_of::<FlowEntryHot>() == 64);
const _: () = assert!(size_of::<FlowEntryMeta>() == 64);
const _: () = assert!(size_of::<FlowEntry>() == 128);
const _: () = assert!(align_of::<FlowEntry>() == 64);
const _: () = assert!(size_of::<Stage2State>() == 192);
const _: () = assert!(size_of::<FlowMeta>() == 256);
