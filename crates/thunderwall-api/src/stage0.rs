//! Validated Stage 0 updates, shared by the embedded service and the kernel adapter.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use thunderwall_common::{CFG_FLAG_IP_TAG_ACTIVE, CFG_FLAG_STAGE0_BYPASS_ACTIVE, IpCidr, Ipv4Cidr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaSummary {
    pub applied_upserts: u32,
    pub applied_deletes: u32,
    pub set_len: usize,
}

/// Keys are canonical, unique, and tracked only after a successful write.
pub trait Stage0Map<K> {
    /// A merge only needs the iterator's constant-time length.
    fn keys(&self) -> impl ExactSizeIterator<Item = K>;
    /// # Errors
    /// Returns a backend write error.
    fn upsert(&mut self, key: K, value: NonZeroU32) -> Result<(), String>;
    /// # Errors
    /// Returns a backend write error. Missing keys return Ok(false).
    fn delete(&mut self, key: K) -> Result<bool, String>;
}

impl<K: Copy + Eq + Hash, S: std::hash::BuildHasher> Stage0Map<K> for HashMap<K, NonZeroU32, S> {
    fn keys(&self) -> impl ExactSizeIterator<Item = K> {
        self.keys().copied()
    }
    fn upsert(&mut self, key: K, value: NonZeroU32) -> Result<(), String> {
        self.insert(key, value);
        Ok(())
    }
    fn delete(&mut self, key: K) -> Result<bool, String> {
        Ok(self.remove(&key).is_some())
    }
}

/// The IPv4/IPv6 table split is private to the kernel adapter.
pub trait Stage0Maps {
    fn ip_tags(&mut self) -> &mut impl Stage0Map<[u8; 4]>;
    fn deny(&mut self) -> &mut impl Stage0Map<IpCidr>;
    fn bypass(&mut self) -> &mut impl Stage0Map<IpCidr>;
    /// # Errors
    /// Returns a backend configuration error. Preserve all unrelated bits.
    fn set_active(&mut self, flag: u32, active: bool) -> Result<(), String>;
}

/// A validated command shared by watch files and RPC. CIDRs have already
/// been masked. Only the adapter chooses the IPv4 or IPv6 kernel table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stage0Patch {
    IpTagV4 {
        upserts: Vec<([u8; 4], NonZeroU32)>,
        deletes: Vec<[u8; 4]>,
    },
    Deny {
        upserts: Vec<IpCidr>,
        deletes: Vec<IpCidr>,
    },
    Bypass {
        upserts: Vec<(IpCidr, NonZeroU32)>,
        deletes: Vec<IpCidr>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchMode {
    Merge,
    Replace,
}

impl Stage0Patch {
    pub const fn kind_label(&self) -> &'static str {
        match self {
            Self::IpTagV4 { .. } => "IpTagV4",
            Self::Deny { .. } => "Stage0DenyCidr",
            Self::Bypass { .. } => "Stage0BypassCidr",
        }
    }

    pub const fn set_id(&self) -> &'static str {
        match self {
            Self::IpTagV4 { .. } => "ip_tag_v4",
            Self::Deny { .. } => "stage0_deny",
            Self::Bypass { .. } => "stage0_bypass",
        }
    }

    /// # Errors
    /// Rejects an invalid address or a tag outside the non-zero 32-bit range.
    pub fn ip_tags<'a>(
        upserts: impl IntoIterator<Item = (&'a str, u64)>,
        deletes: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, String> {
        fn parse(raw: &str) -> Result<[u8; 4], String> {
            raw.parse::<Ipv4Addr>()
                .map(|ip| ip.octets())
                .map_err(|err| format!("invalid IPv4 address {raw:?}: {err}"))
        }
        Ok(Self::IpTagV4 {
            upserts: upserts
                .into_iter()
                .map(|(ip, tag)| Ok((parse(ip)?, checked_mask(ip, tag)?)))
                .collect::<Result<_, String>>()?,
            deletes: deletes.into_iter().map(parse).collect::<Result<_, _>>()?,
        })
    }

    /// # Errors
    /// Rejects invalid prefixes before any writes.
    pub fn deny<'a>(
        upserts: impl IntoIterator<Item = &'a str>,
        deletes: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, String> {
        Ok(Self::Deny {
            upserts: upserts.into_iter().map(cidr).collect::<Result<_, _>>()?,
            deletes: deletes.into_iter().map(cidr).collect::<Result<_, _>>()?,
        })
    }

    /// # Errors
    /// Rejects an invalid prefix or a group mask outside the non-zero 32-bit range.
    pub fn bypass<'a>(
        upserts: impl IntoIterator<Item = (&'a str, u64)>,
        deletes: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, String> {
        Ok(Self::Bypass {
            upserts: upserts
                .into_iter()
                .map(|(key, mask)| Ok((cidr(key)?, checked_mask(key, mask)?)))
                .collect::<Result<_, String>>()?,
            deletes: deletes.into_iter().map(cidr).collect::<Result<_, _>>()?,
        })
    }

    /// Write upserts before pruning stale entries. Explicit deletes win.
    /// # Errors
    /// Each map operation is independent. On partial failure reapply the
    /// patch to finish the writes and synchronize the relevant active bit.
    pub fn apply(
        &self,
        maps: &mut impl Stage0Maps,
        mode: PatchMode,
    ) -> Result<DeltaSummary, String> {
        match self {
            Self::IpTagV4 { upserts, deletes } => {
                let summary = execute(maps.ip_tags(), mode, upserts.iter().copied(), deletes)?;
                maps.set_active(CFG_FLAG_IP_TAG_ACTIVE, summary.set_len != 0)?;
                Ok(summary)
            }
            Self::Deny { upserts, deletes } => execute(
                maps.deny(),
                mode,
                upserts.iter().map(|&key| (key, NonZeroU32::MIN)),
                deletes,
            ),
            Self::Bypass { upserts, deletes } => {
                let summary = execute(maps.bypass(), mode, upserts.iter().copied(), deletes)?;
                maps.set_active(CFG_FLAG_STAGE0_BYPASS_ACTIVE, summary.set_len != 0)?;
                Ok(summary)
            }
        }
    }

    /// Only surviving upserts can trigger established-flow eviction.
    pub fn eviction_targets(&self) -> Vec<IpCidr> {
        match self {
            Self::IpTagV4 { upserts, deletes } => {
                let removed: HashSet<_> = deletes.iter().copied().collect();
                upserts
                    .iter()
                    .filter(|(ip, _)| !removed.contains(ip))
                    .map(|&(ip, _)| IpCidr::V4(Ipv4Cidr::from_addr(ip.into())))
                    .collect()
            }
            Self::Deny { upserts, deletes } => {
                let removed: HashSet<_> = deletes.iter().copied().collect();
                upserts
                    .iter()
                    .copied()
                    .filter(|net| !removed.contains(net))
                    .collect()
            }
            Self::Bypass { .. } => Vec::new(),
        }
    }
}

fn checked_mask(key: &str, value: u64) -> Result<NonZeroU32, String> {
    u32::try_from(value)
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or_else(|| {
            format!(
                "invalid tag_bits {value} for {key:?}, expected 1..={}",
                u32::MAX
            )
        })
}

fn cidr(raw: &str) -> Result<IpCidr, String> {
    IpCidr::parse(raw).map_err(|err| format!("invalid CIDR {raw:?}: {err}"))
}

fn execute<K: Copy + Eq + Hash>(
    map: &mut impl Stage0Map<K>,
    mode: PatchMode,
    upserts: impl ExactSizeIterator<Item = (K, NonZeroU32)>,
    deletes: &[K],
) -> Result<DeltaSummary, String> {
    let applied_upserts = u32::try_from(upserts.len()).unwrap_or(u32::MAX);
    let mut stale = (mode == PatchMode::Replace).then(|| map.keys().collect::<HashSet<_>>());
    for (key, value) in upserts {
        map.upsert(key, value)?;
        if let Some(keys) = &mut stale {
            keys.remove(&key);
        }
    }
    let mut applied_deletes = 0_u32;
    if let Some(keys) = &stale {
        for &key in keys {
            applied_deletes = applied_deletes.saturating_add(u32::from(map.delete(key)?));
        }
    }
    for &key in deletes {
        if !stale.as_ref().is_some_and(|keys| keys.contains(&key)) {
            applied_deletes = applied_deletes.saturating_add(u32::from(map.delete(key)?));
        }
    }
    Ok(DeltaSummary {
        applied_upserts,
        applied_deletes,
        set_len: map.keys().len(),
    })
}
