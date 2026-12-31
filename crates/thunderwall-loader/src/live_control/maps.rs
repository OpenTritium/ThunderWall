//! Owned Stage 0, override, and per-CPU flow stats eBPF map handles.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;

use aya::Ebpf;
use aya::maps::lpm_trie::Key as LpmKey;
use aya::maps::{Array, HashMap, LpmTrie, MapData, MapError, PerCpuHashMap};
use thunderwall_api::{OverrideTarget, Stage0Map, Stage0Maps};
use thunderwall_common::{
    BlockFlowVal, ConfigFlags, IpCidr, Ipv4Cidr, Ipv6Cidr, OverrideMask, PinnedMap,
};

use crate::control_bridge::{
    OverrideOps, OverrideTracker, PodBlock, PodFlowStats, PodGlobalCfg, PodKey,
};

fn is_enoent(err: &MapError) -> bool {
    matches!(
        err,
        MapError::SyscallError(syscall) if syscall.io_error.raw_os_error() == Some(libc::ENOENT)
    )
}

fn map_err_string(op: &str, map: PinnedMap, err: &MapError) -> String {
    format!("{op} {map}: {err}")
}

/// Owned handles to Stage 0, override, and per-CPU stats eBPF maps driven on the L1 thread.
pub struct LiveControlMaps {
    global_cfg: Array<MapData, PodGlobalCfg>,
    override_flow: HashMap<MapData, PodKey, PodBlock>,
    override_ipv4: HashMap<MapData, [u8; 4], PodBlock>,
    override_ipv6: HashMap<MapData, [u8; 16], PodBlock>,
    override_cidr_v4: LpmTrie<MapData, [u8; 4], PodBlock>,
    override_cidr_v6: LpmTrie<MapData, [u8; 16], PodBlock>,
    tags: IpTagMap,
    deny: CidrMaps,
    bypass: CidrMaps,
    flow_stats: PerCpuHashMap<MapData, PodKey, PodFlowStats>,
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
            .field("ip_tag_v4_keys", &self.tags.keys.len())
            .field("deny_keys", &self.deny.keys.len())
            .field("bypass_keys", &self.bypass.keys.len())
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
        let ip_tag_v4: HashMap<MapData, [u8; 4], u32> = HashMap::try_from(
            crate::map_pin::take_required_map(bpf, PinnedMap::IP_TAG_V4_MAP)?,
        )?;
        let keys = ip_tag_v4
            .keys()
            .map(|ip| ip.map(Ipv4Addr::from))
            .collect::<Result<_, _>>()?;

        Ok(Self {
            global_cfg: Array::try_from(crate::map_pin::take_required_map(
                bpf,
                PinnedMap::GLOBAL_CFG,
            )?)?,
            override_flow: HashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                PinnedMap::OVERRIDE_FLOW_MAP,
            )?)?,
            override_ipv4: HashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                PinnedMap::OVERRIDE_IPV4_MAP,
            )?)?,
            override_ipv6: HashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                PinnedMap::OVERRIDE_IPV6_MAP,
            )?)?,
            override_cidr_v4: LpmTrie::try_from(crate::map_pin::take_required_map(
                bpf,
                PinnedMap::OVERRIDE_CIDR_V4,
            )?)?,
            override_cidr_v6: LpmTrie::try_from(crate::map_pin::take_required_map(
                bpf,
                PinnedMap::OVERRIDE_CIDR_V6,
            )?)?,
            tags: IpTagMap {
                map: ip_tag_v4,
                keys,
            },
            deny: CidrMaps::take(bpf, PinnedMap::STAGE0_DENY_V4, PinnedMap::STAGE0_DENY_V6)?,
            bypass: CidrMaps::take(
                bpf,
                PinnedMap::STAGE0_BYPASS_V4,
                PinnedMap::STAGE0_BYPASS_V6,
            )?,
            flow_stats: PerCpuHashMap::try_from(crate::map_pin::take_required_map(
                bpf,
                PinnedMap::FLOW_STATS_MAP,
            )?)?,
        })
    }

    /// Returns `true` when `IP_TAG_V4_MAP` currently holds at least one entry.
    pub fn has_ip_tag_v4(&self) -> bool {
        !self.tags.keys.is_empty()
    }

    /// Returns `true` when `STAGE0_BYPASS_V4` or `STAGE0_BYPASS_V6` holds at least one entry.
    pub fn has_bypass_cidrs(&self) -> bool {
        !self.bypass.keys.is_empty()
    }

    /// Populates `tracker` from all existing `OVERRIDE_*` kernel map entries.
    ///
    /// # Errors
    /// Returns an error if iterating any override map fails or a kernel prefix length exceeds `u8`.
    pub fn rehydrate_overrides(&self, tracker: &mut OverrideTracker) -> Result<usize, String> {
        let mut count = 0usize;
        for item in &self.override_flow {
            let (key, val) =
                item.map_err(|e| map_err_string("iter", PinnedMap::OVERRIDE_FLOW_MAP, &e))?;
            tracker.seed_existing(OverrideTarget::Flow(key.decode()?), val.0.expire_sec);
            count += 1;
        }
        for item in &self.override_ipv4 {
            let (ip, val) =
                item.map_err(|e| map_err_string("iter", PinnedMap::OVERRIDE_IPV4_MAP, &e))?;
            tracker.seed_existing(
                OverrideTarget::Ip(IpAddr::V4(Ipv4Addr::from(ip))),
                val.0.expire_sec,
            );
            count += 1;
        }
        for item in &self.override_ipv6 {
            let (ip, val) =
                item.map_err(|e| map_err_string("iter", PinnedMap::OVERRIDE_IPV6_MAP, &e))?;
            tracker.seed_existing(
                OverrideTarget::Ip(IpAddr::V6(Ipv6Addr::from(ip))),
                val.0.expire_sec,
            );
            count += 1;
        }
        for item in &self.override_cidr_v4 {
            let (key, val) =
                item.map_err(|e| map_err_string("iter", PinnedMap::OVERRIDE_CIDR_V4, &e))?;
            let cidr =
                decode_v4(key).map_err(|err| format!("invalid OVERRIDE_CIDR_V4 key: {err}"))?;
            tracker.seed_existing(OverrideTarget::Cidr(cidr), val.0.expire_sec);
            count += 1;
        }
        for item in &self.override_cidr_v6 {
            let (key, val) =
                item.map_err(|e| map_err_string("iter", PinnedMap::OVERRIDE_CIDR_V6, &e))?;
            let cidr =
                decode_v6(key).map_err(|err| format!("invalid OVERRIDE_CIDR_V6 key: {err}"))?;
            tracker.seed_existing(OverrideTarget::Cidr(cidr), val.0.expire_sec);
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
            .map_err(|e| map_err_string("read", PinnedMap::GLOBAL_CFG, &e))
    }

    fn write_global_cfg(&mut self, cfg: &PodGlobalCfg) -> Result<(), String> {
        self.global_cfg
            .set(0, cfg, 0)
            .map_err(|e| map_err_string("write", PinnedMap::GLOBAL_CFG, &e))
    }

    #[cfg(feature = "rpc")]
    pub(super) fn stats_map(&self) -> &PerCpuHashMap<MapData, PodKey, PodFlowStats> {
        &self.flow_stats
    }
}

fn remove_or_enoent(res: Result<(), MapError>, map: PinnedMap) -> Result<bool, String> {
    match res {
        Ok(()) => Ok(true),
        Err(ref e) if is_enoent(e) => Ok(false),
        Err(e) => Err(map_err_string("remove", map, &e)),
    }
}

impl OverrideOps for LiveControlMaps {
    fn put_override(&mut self, key: &OverrideTarget, val: &BlockFlowVal) -> Result<(), String> {
        let pod_val = PodBlock(*val);
        match *key {
            OverrideTarget::Flow(k) => self
                .override_flow
                .insert(&PodKey::from(k), &pod_val, 0)
                .map_err(|e| map_err_string("insert", PinnedMap::OVERRIDE_FLOW_MAP, &e)),
            OverrideTarget::Ip(IpAddr::V4(ip)) => self
                .override_ipv4
                .insert(&ip.octets(), &pod_val, 0)
                .map_err(|e| map_err_string("insert", PinnedMap::OVERRIDE_IPV4_MAP, &e)),
            OverrideTarget::Ip(IpAddr::V6(ip)) => self
                .override_ipv6
                .insert(&ip.octets(), &pod_val, 0)
                .map_err(|e| map_err_string("insert", PinnedMap::OVERRIDE_IPV6_MAP, &e)),
            OverrideTarget::Cidr(IpCidr::V4(cidr)) => self
                .override_cidr_v4
                .insert(
                    &LpmKey::new(u32::from(cidr.prefix_len()), cidr.network().octets()),
                    &pod_val,
                    0,
                )
                .map_err(|e| map_err_string("insert", PinnedMap::OVERRIDE_CIDR_V4, &e)),
            OverrideTarget::Cidr(IpCidr::V6(cidr)) => self
                .override_cidr_v6
                .insert(
                    &LpmKey::new(u32::from(cidr.prefix_len()), cidr.network().octets()),
                    &pod_val,
                    0,
                )
                .map_err(|e| map_err_string("insert", PinnedMap::OVERRIDE_CIDR_V6, &e)),
        }
    }

    fn delete_override(&mut self, key: &OverrideTarget) -> Result<bool, String> {
        match *key {
            OverrideTarget::Flow(k) => remove_or_enoent(
                self.override_flow.remove(&PodKey::from(k)),
                PinnedMap::OVERRIDE_FLOW_MAP,
            ),
            OverrideTarget::Ip(IpAddr::V4(ip)) => remove_or_enoent(
                self.override_ipv4.remove(&ip.octets()),
                PinnedMap::OVERRIDE_IPV4_MAP,
            ),
            OverrideTarget::Ip(IpAddr::V6(ip)) => remove_or_enoent(
                self.override_ipv6.remove(&ip.octets()),
                PinnedMap::OVERRIDE_IPV6_MAP,
            ),
            OverrideTarget::Cidr(IpCidr::V4(cidr)) => remove_or_enoent(
                self.override_cidr_v4.remove(&LpmKey::new(
                    u32::from(cidr.prefix_len()),
                    cidr.network().octets(),
                )),
                PinnedMap::OVERRIDE_CIDR_V4,
            ),
            OverrideTarget::Cidr(IpCidr::V6(cidr)) => remove_or_enoent(
                self.override_cidr_v6.remove(&LpmKey::new(
                    u32::from(cidr.prefix_len()),
                    cidr.network().octets(),
                )),
                PinnedMap::OVERRIDE_CIDR_V6,
            ),
        }
    }

    fn get_override_mask(&self) -> Result<OverrideMask, String> {
        Ok(self.read_global_cfg()?.override_active_mask)
    }

    fn set_override_mask(&mut self, mask: OverrideMask) -> Result<(), String> {
        let mut cfg = self.read_global_cfg()?;
        cfg.override_active_mask = mask;
        self.write_global_cfg(&cfg)
    }
}

impl Stage0Maps for LiveControlMaps {
    fn ip_tags(&mut self) -> &mut impl Stage0Map<Ipv4Addr> {
        &mut self.tags
    }
    fn deny(&mut self) -> &mut impl Stage0Map<IpCidr> {
        &mut self.deny
    }
    fn bypass(&mut self) -> &mut impl Stage0Map<IpCidr> {
        &mut self.bypass
    }
    fn set_active(&mut self, flag: ConfigFlags, active: bool) -> Result<(), String> {
        let mut cfg = self.read_global_cfg()?;
        let current = cfg.flags;
        cfg.flags.set(flag, active);
        if cfg.flags != current {
            self.write_global_cfg(&cfg)?;
        }
        Ok(())
    }
}

struct IpTagMap {
    map: HashMap<MapData, [u8; 4], u32>,
    keys: HashSet<Ipv4Addr>,
}

impl Stage0Map<Ipv4Addr> for IpTagMap {
    fn keys(&self) -> impl ExactSizeIterator<Item = Ipv4Addr> {
        self.keys.iter().copied()
    }
    fn upsert(&mut self, key: Ipv4Addr, value: NonZeroU32) -> Result<(), String> {
        self.map
            .insert(&key.octets(), &value.get(), 0)
            .map_err(|e| map_err_string("insert", PinnedMap::IP_TAG_V4_MAP, &e))?;
        self.keys.insert(key);
        Ok(())
    }
    fn delete(&mut self, key: Ipv4Addr) -> Result<bool, String> {
        let removed = remove_or_enoent(self.map.remove(&key.octets()), PinnedMap::IP_TAG_V4_MAP)?;
        self.keys.remove(&key);
        Ok(removed)
    }
}

/// One canonical key space for a pair of kernel tries. Rehydrate into
/// validated prefixes once so replacements never have to decode raw keys.
struct CidrMaps {
    v4: LpmTrie<MapData, [u8; 4], u32>,
    v6: LpmTrie<MapData, [u8; 16], u32>,
    names: [PinnedMap; 2],
    keys: HashSet<IpCidr>,
}

impl CidrMaps {
    fn take(
        bpf: &mut Ebpf,
        name4: PinnedMap,
        name6: PinnedMap,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let v4: LpmTrie<MapData, [u8; 4], u32> =
            LpmTrie::try_from(crate::map_pin::take_required_map(bpf, name4)?)?;
        let v6: LpmTrie<MapData, [u8; 16], u32> =
            LpmTrie::try_from(crate::map_pin::take_required_map(bpf, name6)?)?;
        let mut keys = HashSet::new();
        for item in v4.keys() {
            keys.insert(decode_v4(item?).map_err(|e| format!("invalid {name4} key: {e}"))?);
        }
        for item in v6.keys() {
            keys.insert(decode_v6(item?).map_err(|e| format!("invalid {name6} key: {e}"))?);
        }
        Ok(Self {
            v4,
            v6,
            names: [name4, name6],
            keys,
        })
    }
}

fn decode_v4(key: LpmKey<[u8; 4]>) -> Result<IpCidr, String> {
    let prefix = u8::try_from(key.prefix_len()).map_err(|e| e.to_string())?;
    Ipv4Cidr::new(key.data().into(), prefix)
        .map(IpCidr::V4)
        .map_err(|e| e.to_string())
}

fn decode_v6(key: LpmKey<[u8; 16]>) -> Result<IpCidr, String> {
    let prefix = u8::try_from(key.prefix_len()).map_err(|e| e.to_string())?;
    Ipv6Cidr::new(key.data().into(), prefix)
        .map(IpCidr::V6)
        .map_err(|e| e.to_string())
}

impl Stage0Map<IpCidr> for CidrMaps {
    fn keys(&self) -> impl ExactSizeIterator<Item = IpCidr> {
        self.keys.iter().copied()
    }
    fn upsert(&mut self, key: IpCidr, value: NonZeroU32) -> Result<(), String> {
        match key {
            IpCidr::V4(c) => self
                .v4
                .insert(
                    &LpmKey::new(u32::from(c.prefix_len()), c.network().octets()),
                    &value.get(),
                    0,
                )
                .map_err(|e| map_err_string("insert", self.names[0], &e))?,
            IpCidr::V6(c) => self
                .v6
                .insert(
                    &LpmKey::new(u32::from(c.prefix_len()), c.network().octets()),
                    &value.get(),
                    0,
                )
                .map_err(|e| map_err_string("insert", self.names[1], &e))?,
        }
        self.keys.insert(key);
        Ok(())
    }

    fn delete(&mut self, key: IpCidr) -> Result<bool, String> {
        let removed = match key {
            IpCidr::V4(c) => remove_or_enoent(
                self.v4.remove(&LpmKey::new(
                    u32::from(c.prefix_len()),
                    c.network().octets(),
                )),
                self.names[0],
            )?,
            IpCidr::V6(c) => remove_or_enoent(
                self.v6.remove(&LpmKey::new(
                    u32::from(c.prefix_len()),
                    c.network().octets(),
                )),
                self.names[1],
            )?,
        };
        self.keys.remove(&key);
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_keys_are_validated_and_canonicalized_on_rehydration() {
        assert_eq!(
            decode_v4(LpmKey::new(24, [192, 0, 2, 7])).unwrap(),
            IpCidr::parse("192.0.2.0/24").unwrap()
        );
        assert_eq!(
            decode_v6(LpmKey::new(0, [255; 16])).unwrap(),
            IpCidr::parse("::/0").unwrap()
        );
        assert!(decode_v4(LpmKey::new(33, [0; 4])).is_err());
        assert!(decode_v6(LpmKey::new(129, [0; 16])).is_err());
        assert!(decode_v4(LpmKey::new(256, [0; 4])).is_err());
    }
}
