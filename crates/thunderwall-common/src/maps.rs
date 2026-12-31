//! Names shared by the XDP object, bpffs pins and the control plane.

/// A map pinned under `<pin_dir>/maps`. Only the registered names are constructible.
/// The verification gate compares this list with the map sections of the compiled ELF.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PinnedMap(&'static str);

macro_rules! pinned_maps {
    ($($name:ident),+ $(,)?) => {
        impl PinnedMap {
            $(pub const $name: Self = Self(stringify!($name));)+

            /// Every map that must be pinned or reused together.
            pub const ALL: &[Self] = &[$(Self::$name),+];
        }
    };
}

pinned_maps! {
    GLOBAL_CFG,
    OVERRIDE_FLOW_MAP,
    OVERRIDE_IPV4_MAP,
    OVERRIDE_IPV6_MAP,
    OVERRIDE_CIDR_V4,
    OVERRIDE_CIDR_V6,
    BLOCK_FLOW_MAP,
    ALLOW_FLOW_MAP,
    CTRL_NOTIFY_MAP,
    FLOW_STATS_MAP,
    STAGE0_DENY_V4,
    STAGE0_DENY_V6,
    IP_TAG_V4_MAP,
    STAGE0_BYPASS_FLOW,
    STAGE0_BYPASS_V4,
    STAGE0_BYPASS_V6,
    RATE_CFG_MAP,
    STAGE0_RATE_V4,
    QUEUE_TO_WORKER_MAP,
    WORKER_STATE_MAP,
    DEVMAP,
    XSKMAP,
    ARP_RINGBUF,
}

impl PinnedMap {
    /// ELF symbol and filename below the maps pin directory.
    pub const fn name(self) -> &'static str {
        self.0
    }
}

impl core::fmt::Display for PinnedMap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_names_are_distinct_file_names() {
        for (index, map) in PinnedMap::ALL.iter().enumerate() {
            assert_ne!(map.name(), "");
            assert!(!map.name().contains('/'));
            assert!(!PinnedMap::ALL[..index].contains(map));
        }
    }
}
