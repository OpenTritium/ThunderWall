//! Zero-allocation L3/L4 Bit-Vector pre-index over up to 2,048 rules.

use std::collections::HashMap;

use foldhash::fast::RandomState;

use crate::CandidateMask2048;
use crate::cidr::{Cidr, mask_ipv4, mask_ipv6};

/// Compact L3/L4 packet metadata passed to the bit-vector index and evaluator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketMeta {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub ip_version: u8,
    pub ip_proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub vlan_id: u16,
}

impl PacketMeta {
    /// Constructs metadata for an IPv4 packet.
    pub const fn from_ipv4(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        vlan_id: u16,
    ) -> Self {
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s[0] = src_ip[0];
        s[1] = src_ip[1];
        s[2] = src_ip[2];
        s[3] = src_ip[3];
        d[0] = dst_ip[0];
        d[1] = dst_ip[1];
        d[2] = dst_ip[2];
        d[3] = dst_ip[3];
        Self {
            src_ip: s,
            dst_ip: d,
            ip_version: 4,
            ip_proto,
            src_port,
            dst_port,
            vlan_id,
        }
    }

    /// Constructs metadata for an IPv6 packet.
    pub const fn from_ipv6(
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        vlan_id: u16,
    ) -> Self {
        Self {
            src_ip,
            dst_ip,
            ip_version: 6,
            ip_proto,
            src_port,
            dst_port,
            vlan_id,
        }
    }
}

type CidrBucketMap<K> = HashMap<K, CandidateMask2048, RandomState>;

#[derive(Clone, Debug, Default)]
struct CidrIndex {
    any: CandidateMask2048,
    v4_any: CandidateMask2048,
    v6_any: CandidateMask2048,
    v4_groups: Vec<(u8, CidrBucketMap<[u8; 4]>)>,
    v6_groups: Vec<(u8, CidrBucketMap<[u8; 16]>)>,
}

impl CidrIndex {
    fn insert(&mut self, rule_idx: usize, cidrs: &[Cidr]) {
        if cidrs.is_empty() {
            self.any.set(rule_idx);
            return;
        }
        for cidr in cidrs {
            match (cidr.ip_version, cidr.prefix_len) {
                (4, 0) => self.v4_any.set(rule_idx),
                (6, 0) => self.v6_any.set(rule_idx),
                (4, prefix_len) => {
                    let key = [cidr.addr[0], cidr.addr[1], cidr.addr[2], cidr.addr[3]];
                    let map = if let Some((_, map)) = self
                        .v4_groups
                        .iter_mut()
                        .find(|(len, _)| *len == prefix_len)
                    {
                        map
                    } else {
                        self.v4_groups
                            .push((prefix_len, HashMap::with_hasher(RandomState::default())));
                        &mut self.v4_groups.last_mut().expect("just pushed").1
                    };
                    map.entry(key).or_default().set(rule_idx);
                }
                (6, prefix_len) => {
                    let map = if let Some((_, map)) = self
                        .v6_groups
                        .iter_mut()
                        .find(|(len, _)| *len == prefix_len)
                    {
                        map
                    } else {
                        self.v6_groups
                            .push((prefix_len, HashMap::with_hasher(RandomState::default())));
                        &mut self.v6_groups.last_mut().expect("just pushed").1
                    };
                    map.entry(cidr.addr).or_default().set(rule_idx);
                }
                _ => {}
            }
        }
    }

    fn finalize(&mut self) {
        self.v4_groups.sort_unstable_by_key(|(len, _)| *len);
        self.v6_groups.sort_unstable_by_key(|(len, _)| *len);
    }

    #[inline]
    fn matching(&self, ip: &[u8; 16], ip_version: u8) -> CandidateMask2048 {
        let mut mask = self.any;
        match ip_version {
            4 => {
                mask.or_with(&self.v4_any);
                let ip4 = [ip[0], ip[1], ip[2], ip[3]];
                for (prefix_len, map) in &self.v4_groups {
                    let key = mask_ipv4(ip4, *prefix_len);
                    if let Some(bucket) = map.get(&key) {
                        mask.or_with(bucket);
                    }
                }
            }
            6 => {
                mask.or_with(&self.v6_any);
                for (prefix_len, map) in &self.v6_groups {
                    let key = mask_ipv6(*ip, *prefix_len);
                    if let Some(bucket) = map.get(&key) {
                        mask.or_with(bucket);
                    }
                }
            }
            _ => {}
        }
        mask
    }
}

/// Bit-vector L3/L4 pre-index yielding exact candidate rule masks with zero heap allocation.
#[derive(Clone, Debug)]
pub struct BitVectorIndex {
    proto_any: CandidateMask2048,
    proto_lut: [u16; 256],
    proto_masks: Vec<CandidateMask2048>,
    port_any: CandidateMask2048,
    port_exact: HashMap<u16, CandidateMask2048>,
    port_ranges: Vec<(u16, u16, CandidateMask2048)>,
    port_range_lookup: HashMap<(u16, u16), usize>,
    port_ranges_sorted: bool,
    src_cidrs: CidrIndex,
    dst_cidrs: CidrIndex,
}

impl Default for BitVectorIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl BitVectorIndex {
    /// Creates an empty index.
    pub fn new() -> Self {
        Self {
            proto_any: CandidateMask2048::all_clear(),
            proto_lut: [u16::MAX; 256],
            proto_masks: Vec::new(),
            port_any: CandidateMask2048::all_clear(),
            port_exact: HashMap::new(),
            port_ranges: Vec::new(),
            port_range_lookup: HashMap::new(),
            port_ranges_sorted: true,
            src_cidrs: CidrIndex::default(),
            dst_cidrs: CidrIndex::default(),
        }
    }

    /// Inserts a compiled rule at bit index `rule_idx`.
    ///
    /// Rules with multiple values in a dimension are placed in every matching bucket
    /// (OR within a dimension, AND across dimensions) so zero candidates are ever dropped.
    pub fn insert(
        &mut self,
        rule_idx: usize,
        src_cidrs: &[Cidr],
        dst_cidrs: &[Cidr],
        ip_protos: &[u8],
        dst_ports: &[(u16, u16)],
    ) {
        if ip_protos.is_empty() {
            self.proto_any.set(rule_idx);
        } else {
            for &proto in ip_protos {
                let slot = self.proto_lut[usize::from(proto)];
                if slot == u16::MAX {
                    let idx = self.proto_masks.len();
                    self.proto_lut[usize::from(proto)] = idx as u16;
                    let mut mask = CandidateMask2048::all_clear();
                    mask.set(rule_idx);
                    self.proto_masks.push(mask);
                } else {
                    self.proto_masks[usize::from(slot)].set(rule_idx);
                }
            }
        }

        if dst_ports.is_empty() {
            self.port_any.set(rule_idx);
        } else {
            for &(start, end) in dst_ports {
                if start == 0 && end == u16::MAX {
                    self.port_any.set(rule_idx);
                } else if start == end {
                    self.port_exact.entry(start).or_default().set(rule_idx);
                } else if let Some(&idx) = self.port_range_lookup.get(&(start, end)) {
                    self.port_ranges[idx].2.set(rule_idx);
                } else {
                    let idx = self.port_ranges.len();
                    let mut mask = CandidateMask2048::all_clear();
                    mask.set(rule_idx);
                    self.port_ranges.push((start, end, mask));
                    self.port_range_lookup.insert((start, end), idx);
                    self.port_ranges_sorted = false;
                }
            }
        }

        self.src_cidrs.insert(rule_idx, src_cidrs);
        self.dst_cidrs.insert(rule_idx, dst_cidrs);
    }

    /// Finalizes internal layout for cache-friendly lookup ordering.
    pub fn finalize(&mut self) {
        self.port_ranges
            .sort_unstable_by_key(|&(start, end, _)| (start, end));
        self.port_range_lookup.clear();
        for (idx, &(start, end, _)) in self.port_ranges.iter().enumerate() {
            self.port_range_lookup.insert((start, end), idx);
        }
        self.port_ranges_sorted = true;
        self.src_cidrs.finalize();
        self.dst_cidrs.finalize();
    }

    /// Computes the exact intersection of matching rule bits across all four L3/L4 dimensions
    /// with zero heap allocation.
    #[inline]
    pub fn candidates(&self, meta: &PacketMeta) -> CandidateMask2048 {
        let mut mask = self.proto_any;
        let proto_slot = self.proto_lut[usize::from(meta.ip_proto)];
        if proto_slot != u16::MAX {
            mask.or_with(&self.proto_masks[usize::from(proto_slot)]);
        }
        if mask.is_empty() {
            return mask;
        }

        let mut port_mask = self.port_any;
        if let Some(exact) = self.port_exact.get(&meta.dst_port) {
            port_mask.or_with(exact);
        }
        for &(start, end, ref range_mask) in &self.port_ranges {
            if self.port_ranges_sorted && start > meta.dst_port {
                break;
            }
            if meta.dst_port >= start && meta.dst_port <= end {
                port_mask.or_with(range_mask);
            }
        }
        mask.and_with(&port_mask);
        if mask.is_empty() {
            return mask;
        }

        let src_mask = self.src_cidrs.matching(&meta.src_ip, meta.ip_version);
        mask.and_with(&src_mask);
        if mask.is_empty() {
            return mask;
        }

        let dst_mask = self.dst_cidrs.matching(&meta.dst_ip, meta.ip_version);
        mask.and_with(&dst_mask);
        mask
    }

    /// Returns the number of rules that are wildcard (`Any`) across all four L3/L4 dimensions.
    pub fn wildcard_l3_l4_rule_count(&self) -> usize {
        let mut mask = self.proto_any;
        mask.and_with(&self.port_any);
        mask.and_with(&self.src_cidrs.any);
        mask.and_with(&self.dst_cidrs.any);
        mask.count_ones()
    }
}
