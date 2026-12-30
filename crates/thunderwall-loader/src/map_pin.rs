//! Explicit bpffs map pinning, hot-restart reuse, and `GLOBAL_CFG` merge helpers.
//!
//! Pins all 23 `thunderwall-ebpf` maps under `<pin_dir>/maps/<MAP_NAME>` using `aya 0.16`'s
//! `EbpfLoader::map_pin_path`, which validates map type, key/value size, `max_entries`, flags,
//! and `map_extra` on reuse and fails loud with `IncompatiblePinnedMap` on mismatch.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use aya::{Ebpf, EbpfLoader};
use thunderwall_common::{
    CFG_FLAG_IP_TAG_ACTIVE, CFG_FLAG_RATE_LIMIT_ACTIVE, CFG_FLAG_STAGE0_BYPASS_ACTIVE,
};

use crate::control_bridge::PodGlobalCfg;

/// Exact set of 23 ELF maps emitted by `crates/thunderwall-ebpf/src/main.rs`.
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

/// Summary of pinned-map reuse versus fresh creation during `EbpfLoader::load`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapPinStats {
    pub pinned: usize,
    pub reused: usize,
    pub created: usize,
}

/// Returns `<pin_dir>/maps`, the directory holding all pinned `thunderwall-ebpf` maps.
pub fn maps_pin_dir(pin_dir: &Path) -> PathBuf {
    pin_dir.join("maps")
}

/// Loads `obj_bytes` with explicit pin paths registered for all 23 `thunderwall-ebpf` maps.
///
/// Existing pin files are reopened and validated by `aya`; incompatible pinned maps return an
/// error rather than being silently unlinked.
///
/// # Errors
/// Returns an error if `<pin_dir>/maps` cannot be created or if `aya` fails to create, reuse,
/// validate, or pin any map or load the eBPF object.
pub fn load_ebpf_with_pinned_maps(
    obj_bytes: &[u8],
    pin_dir: &Path,
) -> Result<(Ebpf, MapPinStats), Box<dyn std::error::Error>> {
    let maps_dir = maps_pin_dir(pin_dir);
    std::fs::create_dir_all(&maps_dir)?;

    let pin_paths: Vec<(&'static str, PathBuf)> = PINNED_MAP_NAMES
        .iter()
        .map(|&name| (name, maps_dir.join(name)))
        .collect();
    let reused = pin_paths.iter().filter(|(_, path)| path.exists()).count();
    let created = PINNED_MAP_NAMES.len() - reused;

    let mut loader = EbpfLoader::new();
    for (name, path) in &pin_paths {
        loader.map_pin_path(name, path.as_path());
    }
    let bpf = loader.load(obj_bytes)?;
    Ok((
        bpf,
        MapPinStats {
            pinned: PINNED_MAP_NAMES.len(),
            reused,
            created,
        },
    ))
}

/// Looks up a required read-only eBPF map by ELF name or returns an actionable error.
///
/// # Errors
/// Returns an error if `name` is absent from the loaded eBPF object.
pub fn required_map<'a>(bpf: &'a Ebpf, name: &str) -> Result<&'a aya::maps::Map, String> {
    bpf.map(name)
        .ok_or_else(|| format!("missing required eBPF map '{name}'"))
}

/// Looks up a required mutable eBPF map by ELF name or returns an actionable error.
///
/// # Errors
/// Returns an error if `name` is absent from the loaded eBPF object.
pub fn required_map_mut<'a>(
    bpf: &'a mut Ebpf,
    name: &str,
) -> Result<&'a mut aya::maps::Map, String> {
    bpf.map_mut(name)
        .ok_or_else(|| format!("missing required eBPF map '{name}'"))
}

/// Takes ownership of a required eBPF map by ELF name or returns an actionable error.
///
/// # Errors
/// Returns an error if `name` is absent from the loaded eBPF object.
pub fn take_required_map(bpf: &mut Ebpf, name: &str) -> Result<aya::maps::Map, String> {
    bpf.take_map(name)
        .ok_or_else(|| format!("missing required eBPF map '{name}'"))
}

/// Removes all 23 pinned map files under `<pin_dir>/maps`, ignoring missing files/directory.
///
/// Returns the number of pin files actually unlinked.
pub fn unpin_all_maps(pin_dir: &Path) -> usize {
    let maps_dir = maps_pin_dir(pin_dir);
    let mut removed = 0usize;
    for name in PINNED_MAP_NAMES {
        match std::fs::remove_file(maps_dir.join(name)) {
            Ok(()) => removed += 1,
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => eprintln!("WARN unpin map={name} err={err}"),
        }
    }
    removed
}

/// Merges CLI-supplied `GLOBAL_CFG` settings with live state recovered from reused pinned maps.
///
/// CLI controls `default_fail_mode`, `ifindex_{a,b}`, `deploy_mode`, `frag_xsk_slot`, and the
/// static L2 passthrough bits (`L2_FLAG_ALLOW_STP_* | L2_FLAG_ALLOW_LLDP_*`). Live map state
/// drives `override_active_mask`, `CFG_FLAG_IP_TAG_ACTIVE`, `CFG_FLAG_STAGE0_BYPASS_ACTIVE`,
/// and preserves `CFG_FLAG_RATE_LIMIT_ACTIVE` across hot restarts.
pub fn merge_global_cfg(
    existing: Option<PodGlobalCfg>,
    cli: PodGlobalCfg,
    rehydrated_override_mask: u32,
    has_ip_tag: bool,
    has_bypass_cidr: bool,
    has_bypass_flow: bool,
) -> PodGlobalCfg {
    let mut l2_flags = cli.l2_flags
        & !(CFG_FLAG_IP_TAG_ACTIVE | CFG_FLAG_STAGE0_BYPASS_ACTIVE | CFG_FLAG_RATE_LIMIT_ACTIVE);
    if has_ip_tag {
        l2_flags |= CFG_FLAG_IP_TAG_ACTIVE;
    }
    if has_bypass_cidr || has_bypass_flow {
        l2_flags |= CFG_FLAG_STAGE0_BYPASS_ACTIVE;
    }
    if let Some(prev) = existing {
        l2_flags |= prev.l2_flags & CFG_FLAG_RATE_LIMIT_ACTIVE;
    }
    PodGlobalCfg {
        override_active_mask: rehydrated_override_mask,
        l2_flags,
        ..cli
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    use thunderwall_common::{
        L2_FLAG_ALLOW_LLDP_A, L2_FLAG_ALLOW_STP_A, OVERRIDE_MASK_CIDR, OVERRIDE_MASK_IPV4,
    };

    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "thunderwall-map-pin-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pinned_map_names_has_23_unique_non_empty_entries() {
        assert_eq!(PINNED_MAP_NAMES.len(), 23);
        let unique: HashSet<&str> = PINNED_MAP_NAMES.iter().copied().collect();
        assert_eq!(unique.len(), 23);
        assert!(unique.iter().all(|name| !name.is_empty()));
    }

    #[test]
    fn merge_global_cfg_handles_cold_start_hot_restart_and_flag_clearing() {
        let cli = PodGlobalCfg {
            override_active_mask: 0,
            default_fail_mode: 2,
            ifindex_a: 11,
            ifindex_b: 12,
            deploy_mode: 0,
            l2_flags: L2_FLAG_ALLOW_STP_A | CFG_FLAG_IP_TAG_ACTIVE,
            frag_xsk_slot: u32::MAX,
            reserved: 0,
        };

        // Cold start clears stale CLI tag bit when map is empty.
        let cold = merge_global_cfg(None, cli, 0, false, false, false);
        assert_eq!(cold.override_active_mask, 0);
        assert_eq!(cold.default_fail_mode, 2);
        assert_eq!(cold.ifindex_a, 11);
        assert_eq!(cold.ifindex_b, 12);
        assert_eq!(cold.l2_flags, L2_FLAG_ALLOW_STP_A);

        // Hot restart preserves rate-limit flag and live override/tag/bypass bits while taking new CLI L2/fail mode.
        let existing = PodGlobalCfg {
            override_active_mask: OVERRIDE_MASK_IPV4,
            default_fail_mode: 1,
            ifindex_a: 5,
            ifindex_b: 6,
            deploy_mode: 1,
            l2_flags: L2_FLAG_ALLOW_LLDP_A | CFG_FLAG_RATE_LIMIT_ACTIVE,
            frag_xsk_slot: 0,
            reserved: 0,
        };
        let hot = merge_global_cfg(
            Some(existing),
            cli,
            OVERRIDE_MASK_IPV4 | OVERRIDE_MASK_CIDR,
            true,
            false,
            true,
        );
        assert_eq!(
            hot.override_active_mask,
            OVERRIDE_MASK_IPV4 | OVERRIDE_MASK_CIDR
        );
        assert_eq!(hot.default_fail_mode, 2);
        assert_eq!(hot.ifindex_a, 11);
        assert_eq!(hot.ifindex_b, 12);
        assert_eq!(hot.deploy_mode, 0);
        assert_eq!(
            hot.l2_flags,
            L2_FLAG_ALLOW_STP_A
                | CFG_FLAG_IP_TAG_ACTIVE
                | CFG_FLAG_STAGE0_BYPASS_ACTIVE
                | CFG_FLAG_RATE_LIMIT_ACTIVE
        );

        // Clearing active maps clears tag/bypass bits while still preserving rate-limit.
        let cleared = merge_global_cfg(Some(existing), cli, 0, false, false, false);
        assert_eq!(cleared.override_active_mask, 0);
        assert_eq!(
            cleared.l2_flags,
            L2_FLAG_ALLOW_STP_A | CFG_FLAG_RATE_LIMIT_ACTIVE
        );
    }

    #[test]
    fn unpin_all_maps_removes_only_known_maps_and_handles_missing_dir() {
        let base = temp_dir("unpin");
        let missing = base.join("does-not-exist");
        assert_eq!(unpin_all_maps(&missing), 0);

        let maps_dir = maps_pin_dir(&base);
        std::fs::create_dir_all(&maps_dir).unwrap();
        for name in PINNED_MAP_NAMES {
            std::fs::write(maps_dir.join(name), b"").unwrap();
        }
        let unrelated = maps_dir.join("OTHER_MAP");
        std::fs::write(&unrelated, b"keep").unwrap();

        assert_eq!(unpin_all_maps(&base), 23);
        assert!(unrelated.exists());
        for name in PINNED_MAP_NAMES {
            assert!(!maps_dir.join(name).exists());
        }
        assert_eq!(unpin_all_maps(&base), 0);
        let _ = std::fs::remove_dir_all(&base);
    }
}
