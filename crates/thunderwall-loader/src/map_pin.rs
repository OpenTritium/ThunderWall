//! Explicit bpffs map pinning, hot-restart reuse, and `GLOBAL_CFG` merge helpers.
//!
//! Pins all `thunderwall-ebpf` maps under `<pin_dir>/maps/<MAP_NAME>` using `aya 0.16`'s
//! `EbpfLoader::map_pin_path`, which validates map type, key/value size, `max_entries`, flags,
//! and `map_extra` on reuse and fails loud with `IncompatiblePinnedMap` on mismatch.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use aya::{Ebpf, EbpfLoader};
use thunderwall_common::{ConfigFlags, GlobalCfg, OverrideMask, PinnedMap};

use crate::control_bridge::PodGlobalCfg;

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

/// Loads `obj_bytes` with explicit pin paths registered for all registered `thunderwall-ebpf` maps.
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

    let pin_paths: Vec<(&'static str, PathBuf)> = PinnedMap::ALL
        .iter()
        .map(|map| (map.name(), maps_dir.join(map.name())))
        .collect();
    let reused = pin_paths.iter().filter(|(_, path)| path.exists()).count();
    let created = PinnedMap::ALL.len() - reused;

    let mut loader = EbpfLoader::new();
    for (name, path) in &pin_paths {
        loader.map_pin_path(name, path.as_path());
    }
    let bpf = loader.load(obj_bytes)?;
    Ok((
        bpf,
        MapPinStats {
            pinned: PinnedMap::ALL.len(),
            reused,
            created,
        },
    ))
}

/// Looks up a required read-only eBPF map by ELF name or returns an actionable error.
///
/// # Errors
/// Returns an error if `map` is absent from the loaded eBPF object.
pub fn required_map(bpf: &Ebpf, map: PinnedMap) -> Result<&aya::maps::Map, String> {
    bpf.map(map.name())
        .ok_or_else(|| format!("missing required eBPF map '{map}'"))
}

/// Looks up a required mutable eBPF map by ELF name or returns an actionable error.
///
/// # Errors
/// Returns an error if `map` is absent from the loaded eBPF object.
pub fn required_map_mut(bpf: &mut Ebpf, map: PinnedMap) -> Result<&mut aya::maps::Map, String> {
    bpf.map_mut(map.name())
        .ok_or_else(|| format!("missing required eBPF map '{map}'"))
}

/// Takes ownership of a required eBPF map by ELF name or returns an actionable error.
///
/// `aya` bakes raw map FDs during `EbpfLoader::load`, so callers must run `prog.load()` before
/// taking and dropping any map handle from `Ebpf`.
///
/// # Errors
/// Returns an error if `map` is absent from the loaded eBPF object.
pub fn take_required_map(bpf: &mut Ebpf, map: PinnedMap) -> Result<aya::maps::Map, String> {
    bpf.take_map(map.name())
        .ok_or_else(|| format!("missing required eBPF map '{map}'"))
}

/// Removes all registered pinned map files under `<pin_dir>/maps`, ignoring missing files/directory.
///
/// Returns the number of pin files actually unlinked.
pub fn unpin_all_maps(pin_dir: &Path) -> usize {
    let maps_dir = maps_pin_dir(pin_dir);
    let mut removed = 0usize;
    for map in PinnedMap::ALL {
        match std::fs::remove_file(maps_dir.join(map.name())) {
            Ok(()) => removed += 1,
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => tracing::warn!(map = %map, %err, "WARN unpin"),
        }
    }
    removed
}

/// Merges CLI-supplied `GLOBAL_CFG` settings with live state recovered from reused pinned maps.
///
/// CLI controls `default_fail_mode`, `ifindex_{a,b}`, `deploy_mode`, `frag_xsk_slot`, and the
/// static L2 passthrough bits (`ConfigFlags::ALLOW_STP_* | ConfigFlags::ALLOW_LLDP_*`). Live map state
/// drives `override_active_mask`, `ConfigFlags::IP_TAG_ACTIVE`, `ConfigFlags::STAGE0_BYPASS_ACTIVE`,
/// and preserves `ConfigFlags::RATE_LIMIT_ACTIVE` across hot restarts.
pub fn merge_global_cfg(
    existing: Option<PodGlobalCfg>,
    cli: PodGlobalCfg,
    rehydrated_override_mask: OverrideMask,
    has_ip_tag: bool,
    has_bypass_cidr: bool,
    has_bypass_flow: bool,
) -> PodGlobalCfg {
    let mut flags = cli.flags;
    flags.set(ConfigFlags::IP_TAG_ACTIVE, has_ip_tag);
    flags.set(
        ConfigFlags::STAGE0_BYPASS_ACTIVE,
        has_bypass_cidr || has_bypass_flow,
    );
    flags.set(
        ConfigFlags::RATE_LIMIT_ACTIVE,
        existing.is_some_and(|prev| prev.flags.intersects(ConfigFlags::RATE_LIMIT_ACTIVE)),
    );
    PodGlobalCfg(GlobalCfg {
        override_active_mask: rehydrated_override_mask,
        flags,
        ..cli.0
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    use thunderwall_common::{ConfigFlags, OverrideMap};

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
    #[ignore = "scripts/check-all.sh supplies the release XDP ELF"]
    fn pinned_maps_match_compiled_xdp_object() {
        use aya_obj::{EbpfSectionKind, Object};

        let path = std::env::var_os("TW_EBPF_ELF").expect("set TW_EBPF_ELF to the XDP ELF");
        let bytes = std::fs::read(path).expect("read XDP ELF");
        let object = Object::parse(&bytes).expect("parse XDP ELF");
        // Compiler-generated .rodata and .bss maps do not have persistent pins.
        let actual: BTreeSet<_> = object
            .maps
            .iter()
            .filter(|(_, map)| {
                matches!(
                    map.section_kind(),
                    EbpfSectionKind::Maps | EbpfSectionKind::BtfMaps
                )
            })
            .map(|(name, _)| name.as_str())
            .collect();
        let expected: BTreeSet<_> = PinnedMap::ALL.iter().map(|map| map.name()).collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn merge_global_cfg_handles_cold_start_hot_restart_and_flag_clearing() {
        let cli = PodGlobalCfg(GlobalCfg {
            override_active_mask: OverrideMask::EMPTY,
            default_fail_mode: 2,
            ifindex_a: 11,
            ifindex_b: 12,
            deploy_mode: 0,
            flags: ConfigFlags::ALLOW_STP_A | ConfigFlags::IP_TAG_ACTIVE,
            frag_xsk_slot: GlobalCfg::FRAG_SLOT_INGRESS,
            reserved: 0,
        });

        // Cold start clears stale CLI tag bit when map is empty.
        let cold = merge_global_cfg(None, cli, OverrideMask::EMPTY, false, false, false);
        assert_eq!(cold.override_active_mask, OverrideMask::EMPTY);
        assert_eq!(cold.default_fail_mode, 2);
        assert_eq!(cold.ifindex_a, 11);
        assert_eq!(cold.ifindex_b, 12);
        assert_eq!(cold.flags, ConfigFlags::ALLOW_STP_A);

        // Hot restart preserves rate-limit flag and live override/tag/bypass bits while taking new CLI L2/fail mode.
        let existing = PodGlobalCfg(GlobalCfg {
            override_active_mask: OverrideMap::Ipv4.mask(),
            default_fail_mode: 1,
            ifindex_a: 5,
            ifindex_b: 6,
            deploy_mode: 1,
            flags: ConfigFlags::ALLOW_LLDP_A | ConfigFlags::RATE_LIMIT_ACTIVE,
            frag_xsk_slot: 0,
            reserved: 0,
        });
        let hot = merge_global_cfg(
            Some(existing),
            cli,
            OverrideMap::Ipv4.mask() | OverrideMap::Cidr.mask(),
            true,
            false,
            true,
        );
        assert_eq!(
            hot.override_active_mask,
            OverrideMap::Ipv4.mask() | OverrideMap::Cidr.mask()
        );
        assert_eq!(hot.default_fail_mode, 2);
        assert_eq!(hot.ifindex_a, 11);
        assert_eq!(hot.ifindex_b, 12);
        assert_eq!(hot.deploy_mode, 0);
        assert_eq!(
            hot.flags,
            ConfigFlags::ALLOW_STP_A
                | ConfigFlags::IP_TAG_ACTIVE
                | ConfigFlags::STAGE0_BYPASS_ACTIVE
                | ConfigFlags::RATE_LIMIT_ACTIVE
        );

        // Clearing active maps clears tag/bypass bits while still preserving rate-limit.
        let cleared = merge_global_cfg(
            Some(existing),
            cli,
            OverrideMask::EMPTY,
            false,
            false,
            false,
        );
        assert_eq!(cleared.override_active_mask, OverrideMask::EMPTY);
        assert_eq!(
            cleared.flags,
            ConfigFlags::ALLOW_STP_A | ConfigFlags::RATE_LIMIT_ACTIVE
        );
    }

    #[test]
    fn unpin_all_maps_removes_only_known_maps_and_handles_missing_dir() {
        let base = temp_dir("unpin");
        let missing = base.join("does-not-exist");
        assert_eq!(unpin_all_maps(&missing), 0);

        let maps_dir = maps_pin_dir(&base);
        std::fs::create_dir_all(&maps_dir).unwrap();
        for map in PinnedMap::ALL {
            std::fs::write(maps_dir.join(map.name()), b"").unwrap();
        }
        let unrelated = maps_dir.join("OTHER_MAP");
        std::fs::write(&unrelated, b"keep").unwrap();

        assert_eq!(unpin_all_maps(&base), PinnedMap::ALL.len());
        assert!(unrelated.exists());
        for map in PinnedMap::ALL {
            assert!(!maps_dir.join(map.name()).exists());
        }
        assert_eq!(unpin_all_maps(&base), 0);
        let _ = std::fs::remove_dir_all(&base);
    }
}
