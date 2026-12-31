//! Owned Stage 0, override, and per-CPU flow stats eBPF map handles.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aya::Ebpf;
use aya::maps::lpm_trie::Key as LpmKey;
use aya::maps::{Array, HashMap, LpmTrie, MapData, MapError, PerCpuHashMap};
use thunderwall_api::OverrideTarget;
#[cfg(feature = "rpc")]
use thunderwall_api::{DualTelemetryRing, StatsDeltaTracker};
use thunderwall_common::{BlockFlowVal, IpCidr, Ipv4Cidr, Ipv6Cidr};

#[cfg(feature = "rpc")]
use crate::control_bridge::poll_flow_stats_batch;
use crate::control_bridge::{
    DataSetMapOps, OverrideOps, OverrideTracker, PodBlock, PodFlowStats, PodGlobalCfg, PodKey,
};

#[cfg(feature = "rpc")]
use super::{flow_key_to_id, now_unix_ms};

fn is_enoent(err: &MapError) -> bool {
    matches!(
        err,
        MapError::SyscallError(syscall) if syscall.io_error.raw_os_error() == Some(libc::ENOENT)
    )
}

fn map_err_string(ctx: &str, err: &MapError) -> String {
    format!("{ctx}: {err}")
}

/// Owned handles to Stage 0, override, and per-CPU stats eBPF maps driven on the L1 thread.
pub struct LiveControlMaps {
    global_cfg: Array<MapData, PodGlobalCfg>,
    override_flow: HashMap<MapData, PodKey, PodBlock>,
    override_ipv4: HashMap<MapData, [u8; 4], PodBlock>,
    override_ipv6: HashMap<MapData, [u8; 16], PodBlock>,
    override_cidr_v4: LpmTrie<MapData, [u8; 4], PodBlock>,
    override_cidr_v6: LpmTrie<MapData, [u8; 16], PodBlock>,
    ip_tag_v4: HashMap<MapData, [u8; 4], u32>,
    deny_v4: LpmTrie<MapData, [u8; 4], u32>,
    deny_v6: LpmTrie<MapData, [u8; 16], u32>,
    bypass_v4: LpmTrie<MapData, [u8; 4], u32>,
    bypass_v6: LpmTrie<MapData, [u8; 16], u32>,
    flow_stats: PerCpuHashMap<MapData, PodKey, PodFlowStats>,
    ip_tag_v4_keys: HashSet<[u8; 4]>,
    deny_v4_keys: HashSet<(u8, [u8; 4])>,
    deny_v6_keys: HashSet<(u8, [u8; 16])>,
    bypass_v4_keys: HashSet<(u8, [u8; 4])>,
    bypass_v6_keys: HashSet<(u8, [u8; 16])>,
}

/// Returns a mutable reference to the owned per-CPU flow stats map.
pub fn flow_stats_mut(
    maps: &mut LiveControlMaps,
) -> &mut PerCpuHashMap<MapData, PodKey, PodFlowStats> {
    &mut maps.flow_stats
}

impl std::fmt::Debug for LiveControlMaps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveControlMaps")
            .field("ip_tag_v4_keys", &self.ip_tag_v4_keys.len())
            .field("deny_v4_keys", &self.deny_v4_keys.len())
            .field("deny_v6_keys", &self.deny_v6_keys.len())
            .field("bypass_v4_keys", &self.bypass_v4_keys.len())
            .field("bypass_v6_keys", &self.bypass_v6_keys.len())
            .finish_non_exhaustive()
    }
}

impl LiveControlMaps {
    /// Takes ownership of all control-plane and stats maps from `bpf` after CLI pre-population
    /// and rehydrates key sets from any reused pinned kernel maps.
    ///
    /// # Errors
    /// Returns an error if any required map is missing, has an unexpected map type, or cannot be
    /// iterated for rehydration.
    pub fn take_from(bpf: &mut Ebpf) -> Result<Self, Box<dyn std::error::Error>> {
        let ip_tag_v4: HashMap<MapData, [u8; 4], u32> =
            HashMap::try_from(crate::map_pin::take_required_map(bpf, "IP_TAG_V4_MAP")?)?;
        let deny_v4: LpmTrie<MapData, [u8; 4], u32> =
            LpmTrie::try_from(crate::map_pin::take_required_map(bpf, "STAGE0_DENY_V4")?)?;
        let deny_v6: LpmTrie<MapData, [u8; 16], u32> =
            LpmTrie::try_from(crate::map_pin::take_required_map(bpf, "STAGE0_DENY_V6")?)?;
        let bypass_v4: LpmTrie<MapData, [u8; 4], u32> =
            LpmTrie::try_from(crate::map_pin::take_required_map(bpf, "STAGE0_BYPASS_V4")?)?;
        let bypass_v6: LpmTrie<MapData, [u8; 16], u32> =
            LpmTrie::try_from(crate::map_pin::take_required_map(bpf, "STAGE0_BYPASS_V6")?)?;

        let mut ip_tag_v4_keys = HashSet::new();
        for key in ip_tag_v4.keys() {
            ip_tag_v4_keys.insert(key?);
        }
        let mut deny_v4_keys = HashSet::new();
        for key in deny_v4.keys() {
            let k = key?;
            deny_v4_keys.insert((u8::try_from(k.prefix_len())?, k.data()));
        }
        let mut deny_v6_keys = HashSet::new();
        for key in deny_v6.keys() {
            let k = key?;
            deny_v6_keys.insert((u8::try_from(k.prefix_len())?, k.data()));
        }
        let mut bypass_v4_keys = HashSet::new();
        for key in bypass_v4.keys() {
            let k = key?;
            bypass_v4_keys.insert((u8::try_from(k.prefix_len())?, k.data()));
        }
        let mut bypass_v6_keys = HashSet::new();
        for key in bypass_v6.keys() {
            let k = key?;
            bypass_v6_keys.insert((u8::try_from(k.prefix_len())?, k.data()));
        }

        Ok(Self {
            global_cfg: Array::try_from(crate::map_pin::take_required_map(bpf, "GLOBAL_CFG")?)?,
            override_flow: HashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                "OVERRIDE_FLOW_MAP",
            )?)?,
            override_ipv4: HashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                "OVERRIDE_IPV4_MAP",
            )?)?,
            override_ipv6: HashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                "OVERRIDE_IPV6_MAP",
            )?)?,
            override_cidr_v4: LpmTrie::try_from(crate::map_pin::take_required_map(
                bpf,
                "OVERRIDE_CIDR_V4",
            )?)?,
            override_cidr_v6: LpmTrie::try_from(crate::map_pin::take_required_map(
                bpf,
                "OVERRIDE_CIDR_V6",
            )?)?,
            ip_tag_v4,
            deny_v4,
            deny_v6,
            bypass_v4,
            bypass_v6,
            flow_stats: PerCpuHashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                "FLOW_STATS_MAP",
            )?)?,
            ip_tag_v4_keys,
            deny_v4_keys,
            deny_v6_keys,
            bypass_v4_keys,
            bypass_v6_keys,
        })
    }

    /// Returns `true` when `IP_TAG_V4_MAP` currently holds at least one entry.
    pub fn has_ip_tag_v4(&self) -> bool {
        !self.ip_tag_v4_keys.is_empty()
    }

    /// Returns `true` when `STAGE0_BYPASS_V4` or `STAGE0_BYPASS_V6` holds at least one entry.
    pub fn has_bypass_cidrs(&self) -> bool {
        !(self.bypass_v4_keys.is_empty() && self.bypass_v6_keys.is_empty())
    }

    /// Populates `tracker` from all existing `OVERRIDE_*` kernel map entries.
    ///
    /// # Errors
    /// Returns an error if iterating any override map fails or a kernel prefix length exceeds `u8`.
    pub fn rehydrate_overrides(&self, tracker: &mut OverrideTracker) -> Result<usize, String> {
        let mut count = 0usize;
        for item in &self.override_flow {
            let (key, val) = item.map_err(|e| map_err_string("iter OVERRIDE_FLOW_MAP", &e))?;
            tracker.seed_existing(OverrideTarget::Flow(key.0), val.0.expire_sec);
            count += 1;
        }
        for item in &self.override_ipv4 {
            let (ip, val) = item.map_err(|e| map_err_string("iter OVERRIDE_IPV4_MAP", &e))?;
            tracker.seed_existing(
                OverrideTarget::Ip(IpAddr::V4(Ipv4Addr::from(ip))),
                val.0.expire_sec,
            );
            count += 1;
        }
        for item in &self.override_ipv6 {
            let (ip, val) = item.map_err(|e| map_err_string("iter OVERRIDE_IPV6_MAP", &e))?;
            tracker.seed_existing(
                OverrideTarget::Ip(IpAddr::V6(Ipv6Addr::from(ip))),
                val.0.expire_sec,
            );
            count += 1;
        }
        for item in &self.override_cidr_v4 {
            let (key, val) = item.map_err(|e| map_err_string("iter OVERRIDE_CIDR_V4", &e))?;
            let prefix_len = u8::try_from(key.prefix_len())
                .map_err(|_| format!("invalid OVERRIDE_CIDR_V4 prefix_len {}", key.prefix_len()))?;
            let cidr = Ipv4Cidr::new(key.data(), prefix_len)
                .map_err(|err| format!("invalid OVERRIDE_CIDR_V4 key: {err}"))?;
            tracker.seed_existing(OverrideTarget::Cidr(IpCidr::V4(cidr)), val.0.expire_sec);
            count += 1;
        }
        for item in &self.override_cidr_v6 {
            let (key, val) = item.map_err(|e| map_err_string("iter OVERRIDE_CIDR_V6", &e))?;
            let prefix_len = u8::try_from(key.prefix_len())
                .map_err(|_| format!("invalid OVERRIDE_CIDR_V6 prefix_len {}", key.prefix_len()))?;
            let cidr = Ipv6Cidr::new(key.data(), prefix_len)
                .map_err(|err| format!("invalid OVERRIDE_CIDR_V6 key: {err}"))?;
            tracker.seed_existing(OverrideTarget::Cidr(IpCidr::V6(cidr)), val.0.expire_sec);
            count += 1;
        }
        Ok(count)
    }

    /// Writes a merged `GLOBAL_CFG[0]` value after hot-restart rehydration.
    ///
    /// # Errors
    /// Returns an error if updating `GLOBAL_CFG` fails.
    pub fn write_merged_global_cfg(&mut self, cfg: &PodGlobalCfg) -> Result<(), String> {
        self.write_global_cfg(cfg)
    }

    fn read_global_cfg(&self) -> Result<PodGlobalCfg, String> {
        self.global_cfg
            .get(&0, 0)
            .map_err(|e| map_err_string("read GLOBAL_CFG", &e))
    }

    fn write_global_cfg(&mut self, cfg: &PodGlobalCfg) -> Result<(), String> {
        self.global_cfg
            .set(0, cfg, 0)
            .map_err(|e| map_err_string("write GLOBAL_CFG", &e))
    }

    /// Scans `FLOW_STATS_MAP` and enqueues any emitted `InterimUpdate` events onto `ring`.
    #[cfg(feature = "rpc")]
    pub fn poll_stats(
        &self,
        tracker: &mut StatsDeltaTracker,
        ring: &DualTelemetryRing,
        now_sec: u32,
    ) -> usize {
        poll_flow_stats_batch(
            &self.flow_stats,
            tracker,
            ring,
            flow_key_to_id,
            u64::from(now_sec),
            now_unix_ms(),
        )
    }
}

fn remove_or_enoent(res: Result<(), MapError>, ctx: &str) -> Result<bool, String> {
    match res {
        Ok(()) => Ok(true),
        Err(ref e) if is_enoent(e) => Ok(false),
        Err(e) => Err(map_err_string(ctx, &e)),
    }
}

fn remove_lpm_tracked<K: aya::Pod + Copy + Eq + std::hash::Hash, V: aya::Pod>(
    map: &mut LpmTrie<MapData, K, V>,
    keys: &mut HashSet<(u8, K)>,
    prefix_len: u8,
    addr: &K,
    ctx: &str,
) -> Result<bool, String> {
    let removed = remove_or_enoent(map.remove(&LpmKey::new(u32::from(prefix_len), *addr)), ctx)?;
    keys.remove(&(prefix_len, *addr));
    Ok(removed)
}

impl OverrideOps for LiveControlMaps {
    fn put_override(&mut self, key: &OverrideTarget, val: &BlockFlowVal) -> Result<(), String> {
        let pod_val = PodBlock(*val);
        match *key {
            OverrideTarget::Flow(k) => self
                .override_flow
                .insert(&PodKey(k), &pod_val, 0)
                .map_err(|e| map_err_string("insert OVERRIDE_FLOW_MAP", &e)),
            OverrideTarget::Ip(IpAddr::V4(ip)) => self
                .override_ipv4
                .insert(&ip.octets(), &pod_val, 0)
                .map_err(|e| map_err_string("insert OVERRIDE_IPV4_MAP", &e)),
            OverrideTarget::Ip(IpAddr::V6(ip)) => self
                .override_ipv6
                .insert(&ip.octets(), &pod_val, 0)
                .map_err(|e| map_err_string("insert OVERRIDE_IPV6_MAP", &e)),
            OverrideTarget::Cidr(IpCidr::V4(cidr)) => self
                .override_cidr_v4
                .insert(
                    &LpmKey::new(u32::from(cidr.prefix_len()), cidr.octets()),
                    &pod_val,
                    0,
                )
                .map_err(|e| map_err_string("insert OVERRIDE_CIDR_V4", &e)),
            OverrideTarget::Cidr(IpCidr::V6(cidr)) => self
                .override_cidr_v6
                .insert(
                    &LpmKey::new(u32::from(cidr.prefix_len()), cidr.octets()),
                    &pod_val,
                    0,
                )
                .map_err(|e| map_err_string("insert OVERRIDE_CIDR_V6", &e)),
        }
    }

    fn delete_override(&mut self, key: &OverrideTarget) -> Result<bool, String> {
        match *key {
            OverrideTarget::Flow(k) => remove_or_enoent(
                self.override_flow.remove(&PodKey(k)),
                "remove OVERRIDE_FLOW_MAP",
            ),
            OverrideTarget::Ip(IpAddr::V4(ip)) => remove_or_enoent(
                self.override_ipv4.remove(&ip.octets()),
                "remove OVERRIDE_IPV4_MAP",
            ),
            OverrideTarget::Ip(IpAddr::V6(ip)) => remove_or_enoent(
                self.override_ipv6.remove(&ip.octets()),
                "remove OVERRIDE_IPV6_MAP",
            ),
            OverrideTarget::Cidr(IpCidr::V4(cidr)) => remove_or_enoent(
                self.override_cidr_v4
                    .remove(&LpmKey::new(u32::from(cidr.prefix_len()), cidr.octets())),
                "remove OVERRIDE_CIDR_V4",
            ),
            OverrideTarget::Cidr(IpCidr::V6(cidr)) => remove_or_enoent(
                self.override_cidr_v6
                    .remove(&LpmKey::new(u32::from(cidr.prefix_len()), cidr.octets())),
                "remove OVERRIDE_CIDR_V6",
            ),
        }
    }

    fn get_override_mask(&self) -> Result<u32, String> {
        Ok(self.read_global_cfg()?.override_active_mask)
    }

    fn set_override_mask(&mut self, mask: u32) -> Result<(), String> {
        let mut cfg = self.read_global_cfg()?;
        cfg.override_active_mask = mask;
        self.write_global_cfg(&cfg)
    }
}

impl DataSetMapOps for LiveControlMaps {
    fn upsert_ip_tag_v4(&mut self, ip: &[u8; 4], tag: u32) -> Result<(), String> {
        self.ip_tag_v4
            .insert(ip, &tag, 0)
            .map_err(|e| map_err_string("insert IP_TAG_V4_MAP", &e))?;
        self.ip_tag_v4_keys.insert(*ip);
        Ok(())
    }

    fn delete_ip_tag_v4(&mut self, ip: &[u8; 4]) -> Result<bool, String> {
        let removed = remove_or_enoent(self.ip_tag_v4.remove(ip), "remove IP_TAG_V4_MAP")?;
        self.ip_tag_v4_keys.remove(ip);
        Ok(removed)
    }

    fn ip_tag_v4_len(&self) -> usize {
        self.ip_tag_v4_keys.len()
    }

    fn ip_tag_v4_keys(&self) -> Vec<[u8; 4]> {
        self.ip_tag_v4_keys.iter().copied().collect()
    }

    fn deny_v4_keys(&self) -> Vec<(u8, [u8; 4])> {
        self.deny_v4_keys.iter().copied().collect()
    }

    fn deny_v6_keys(&self) -> Vec<(u8, [u8; 16])> {
        self.deny_v6_keys.iter().copied().collect()
    }

    fn bypass_v4_keys(&self) -> Vec<(u8, [u8; 4])> {
        self.bypass_v4_keys.iter().copied().collect()
    }

    fn bypass_v6_keys(&self) -> Vec<(u8, [u8; 16])> {
        self.bypass_v6_keys.iter().copied().collect()
    }

    fn upsert_deny_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<(), String> {
        self.deny_v4
            .insert(&LpmKey::new(u32::from(prefix_len), *addr), &1, 0)
            .map_err(|e| map_err_string("insert STAGE0_DENY_V4", &e))?;
        self.deny_v4_keys.insert((prefix_len, *addr));
        Ok(())
    }

    fn delete_deny_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<bool, String> {
        remove_lpm_tracked(
            &mut self.deny_v4,
            &mut self.deny_v4_keys,
            prefix_len,
            addr,
            "remove STAGE0_DENY_V4",
        )
    }

    fn upsert_deny_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<(), String> {
        self.deny_v6
            .insert(&LpmKey::new(u32::from(prefix_len), *addr), &1, 0)
            .map_err(|e| map_err_string("insert STAGE0_DENY_V6", &e))?;
        self.deny_v6_keys.insert((prefix_len, *addr));
        Ok(())
    }

    fn delete_deny_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<bool, String> {
        remove_lpm_tracked(
            &mut self.deny_v6,
            &mut self.deny_v6_keys,
            prefix_len,
            addr,
            "remove STAGE0_DENY_V6",
        )
    }

    fn upsert_bypass_v4(
        &mut self,
        prefix_len: u8,
        addr: &[u8; 4],
        group_mask: u32,
    ) -> Result<(), String> {
        self.bypass_v4
            .insert(&LpmKey::new(u32::from(prefix_len), *addr), &group_mask, 0)
            .map_err(|e| map_err_string("insert STAGE0_BYPASS_V4", &e))?;
        self.bypass_v4_keys.insert((prefix_len, *addr));
        Ok(())
    }

    fn delete_bypass_v4(&mut self, prefix_len: u8, addr: &[u8; 4]) -> Result<bool, String> {
        remove_lpm_tracked(
            &mut self.bypass_v4,
            &mut self.bypass_v4_keys,
            prefix_len,
            addr,
            "remove STAGE0_BYPASS_V4",
        )
    }

    fn upsert_bypass_v6(
        &mut self,
        prefix_len: u8,
        addr: &[u8; 16],
        group_mask: u32,
    ) -> Result<(), String> {
        self.bypass_v6
            .insert(&LpmKey::new(u32::from(prefix_len), *addr), &group_mask, 0)
            .map_err(|e| map_err_string("insert STAGE0_BYPASS_V6", &e))?;
        self.bypass_v6_keys.insert((prefix_len, *addr));
        Ok(())
    }

    fn delete_bypass_v6(&mut self, prefix_len: u8, addr: &[u8; 16]) -> Result<bool, String> {
        remove_lpm_tracked(
            &mut self.bypass_v6,
            &mut self.bypass_v6_keys,
            prefix_len,
            addr,
            "remove STAGE0_BYPASS_V6",
        )
    }

    fn bypass_len(&self) -> usize {
        self.bypass_v4_keys.len() + self.bypass_v6_keys.len()
    }

    fn get_l2_flags(&self) -> Result<u32, String> {
        Ok(self.read_global_cfg()?.l2_flags)
    }

    fn set_l2_flags(&mut self, flags: u32) -> Result<(), String> {
        let mut cfg = self.read_global_cfg()?;
        cfg.l2_flags = flags;
        self.write_global_cfg(&cfg)
    }
}
