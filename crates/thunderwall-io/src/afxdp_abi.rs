//! Pure-Rust Linux 6.6+ `AF_XDP` UAPI constants, `#[repr(C)]` ABI structures,
//! and configuration validation for `XDP_SHARED_UMEM` dual-NIC workers.

use std::fmt;
use std::mem::{align_of, offset_of, size_of};
use std::num::{NonZeroU16, NonZeroU32};

use crate::umem::ChunkSize;

/// Address family for `AF_XDP` sockets (`linux/socket.h`).
pub const AF_XDP: i32 = 44;
/// Socket option level for `AF_XDP` (`linux/socket.h`).
pub const SOL_XDP: i32 = 283;

/// `setsockopt`/`getsockopt` option identifiers (`linux/if_xdp.h`).
pub const XDP_MMAP_OFFSETS: i32 = 1;
pub const XDP_RX_RING: i32 = 2;
pub const XDP_TX_RING: i32 = 3;
pub const XDP_UMEM_REG: i32 = 4;
pub const XDP_UMEM_FILL_RING: i32 = 5;
pub const XDP_UMEM_COMPLETION_RING: i32 = 6;
pub const XDP_STATISTICS: i32 = 7;
pub const XDP_OPTIONS: i32 = 8;

/// `sockaddr_xdp::sxdp_flags` bits (`linux/if_xdp.h`).
pub const XDP_SHARED_UMEM: u16 = 1 << 0;
pub const XDP_COPY: u16 = 1 << 1;
pub const XDP_ZEROCOPY: u16 = 1 << 2;
pub const XDP_USE_NEED_WAKEUP: u16 = 1 << 3;

/// Ring `flags` bit requesting explicit driver wakeup via `poll()`/`sendto()`.
pub const XDP_RING_NEED_WAKEUP: u32 = 1 << 0;

/// Standard XDP packet headroom reserved before packet data (`linux/bpf.h`).
pub const XDP_PACKET_HEADROOM: u32 = 256;

/// `mmap(2)` page offsets for `AF_XDP` rings (`linux/if_xdp.h`).
pub const XDP_PGOFF_RX_RING: u64 = 0;
pub const XDP_PGOFF_TX_RING: u64 = 0x8000_0000;
pub const XDP_UMEM_PGOFF_FILL_RING: u64 = 0x1_0000_0000;
pub const XDP_UMEM_PGOFF_COMPLETION_RING: u64 = 0x1_8000_0000;

/// Maximum supported standard MTU before `xdp_frags` multi-buffer support.
pub const MAX_MTU: u16 = 1500;
/// Default UMEM chunk size in bytes.
pub const DEFAULT_CHUNK_SIZE: u32 = 4096;
/// Minimum allowed UMEM chunk size in bytes.
pub const MIN_CHUNK_SIZE: u32 = 2048;
/// Default ring descriptor count.
pub const DEFAULT_RING_DEPTH: u32 = 2048;
/// Minimum allowed ring descriptor count.
pub const MIN_RING_DEPTH: u32 = 64;
/// Multiplier ensuring sufficient headroom to prevent fill-queue starvation
/// across `XDP_SHARED_UMEM` dual-NIC queues.
pub const MIN_UMEM_RING_MULTIPLIER: u32 = 4;

/// RX/TX ring descriptor (`struct xdp_desc` in `linux/if_xdp.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdpDesc {
    pub addr: u64,
    pub len: u32,
    pub options: u32,
}

/// Socket bind address (`struct sockaddr_xdp` in `linux/if_xdp.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockaddrXdp {
    pub sxdp_family: u16,
    pub sxdp_flags: u16,
    pub sxdp_ifindex: u32,
    pub sxdp_queue_id: u32,
    pub sxdp_shared_umem_fd: u32,
}

impl SockaddrXdp {
    /// Builds a `SockaddrXdp` initialized with `sxdp_family = AF_XDP`.
    pub const fn new(
        sxdp_flags: u16,
        sxdp_ifindex: u32,
        sxdp_queue_id: u32,
        sxdp_shared_umem_fd: u32,
    ) -> Self {
        Self {
            sxdp_family: AF_XDP.cast_unsigned() as u16,
            sxdp_flags,
            sxdp_ifindex,
            sxdp_queue_id,
            sxdp_shared_umem_fd,
        }
    }
}

/// UMEM registration payload (`struct xdp_umem_reg` in Linux 6.6+ `linux/if_xdp.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdpUmemReg {
    pub addr: u64,
    pub len: u64,
    pub chunk_size: u32,
    pub headroom: u32,
    pub flags: u32,
    pub tx_metadata_len: u32,
}

/// Per-ring mmap byte offsets (`struct xdp_ring_offset` in `linux/if_xdp.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdpRingOffset {
    pub producer: u64,
    pub consumer: u64,
    pub desc: u64,
    pub flags: u64,
}

/// Combined mmap offsets for all four `AF_XDP` rings (`struct xdp_mmap_offsets`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdpMmapOffsets {
    pub rx: XdpRingOffset,
    pub tx: XdpRingOffset,
    pub fr: XdpRingOffset,
    pub cr: XdpRingOffset,
}

const _: () = {
    assert!(AF_XDP >= 0 && AF_XDP <= u16::MAX as i32);

    assert!(size_of::<XdpDesc>() == 16);
    assert!(align_of::<XdpDesc>() == 8);
    assert!(offset_of!(XdpDesc, addr) == 0);
    assert!(offset_of!(XdpDesc, len) == 8);
    assert!(offset_of!(XdpDesc, options) == 12);

    assert!(size_of::<SockaddrXdp>() == 16);
    assert!(align_of::<SockaddrXdp>() == 4);
    assert!(offset_of!(SockaddrXdp, sxdp_family) == 0);
    assert!(offset_of!(SockaddrXdp, sxdp_flags) == 2);
    assert!(offset_of!(SockaddrXdp, sxdp_ifindex) == 4);
    assert!(offset_of!(SockaddrXdp, sxdp_queue_id) == 8);
    assert!(offset_of!(SockaddrXdp, sxdp_shared_umem_fd) == 12);

    assert!(size_of::<XdpUmemReg>() == 32);
    assert!(align_of::<XdpUmemReg>() == 8);
    assert!(offset_of!(XdpUmemReg, addr) == 0);
    assert!(offset_of!(XdpUmemReg, len) == 8);
    assert!(offset_of!(XdpUmemReg, chunk_size) == 16);
    assert!(offset_of!(XdpUmemReg, headroom) == 20);
    assert!(offset_of!(XdpUmemReg, flags) == 24);
    assert!(offset_of!(XdpUmemReg, tx_metadata_len) == 28);

    assert!(size_of::<XdpRingOffset>() == 32);
    assert!(align_of::<XdpRingOffset>() == 8);
    assert!(offset_of!(XdpRingOffset, producer) == 0);
    assert!(offset_of!(XdpRingOffset, consumer) == 8);
    assert!(offset_of!(XdpRingOffset, desc) == 16);
    assert!(offset_of!(XdpRingOffset, flags) == 24);

    assert!(size_of::<XdpMmapOffsets>() == 128);
    assert!(align_of::<XdpMmapOffsets>() == 8);
    assert!(offset_of!(XdpMmapOffsets, rx) == 0);
    assert!(offset_of!(XdpMmapOffsets, tx) == 32);
    assert!(offset_of!(XdpMmapOffsets, fr) == 64);
    assert!(offset_of!(XdpMmapOffsets, cr) == 96);
};

/// `AF_XDP` bind mode.
///
/// Tier 1B defaults to [`Self::Copy`] to avoid `DEVMAP` zero-copy copy inversion
/// when forwarding across paired interfaces. Enable [`Self::ZeroCopy`] only on
/// drivers verified for native zero-copy `AF_XDP` on both legs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XdpBindMode {
    /// Forces `XDP_COPY` (Tier 1B default to avoid `DEVMAP` ZC copy inversion).
    #[default]
    Copy,
    /// Forces `XDP_ZEROCOPY`.
    ZeroCopy,
}

impl XdpBindMode {
    /// Returns the `sxdp_flags` bit for this bind mode.
    pub const fn sxdp_flag(self) -> u16 {
        match self {
            Self::Copy => XDP_COPY,
            Self::ZeroCopy => XDP_ZEROCOPY,
        }
    }
}

/// Configuration for a dual-NIC `XDP_SHARED_UMEM` datapath.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AfXdpConfig {
    pub mtu_a: u16,
    pub mtu_b: u16,
    pub chunk_size: u32,
    pub ring_depth: u32,
    pub total_rx_rings: u32,
    pub umem_frames: u32,
    pub bind_mode: XdpBindMode,
}

impl Default for AfXdpConfig {
    fn default() -> Self {
        let total_rx_rings = 2;
        let ring_depth = DEFAULT_RING_DEPTH;
        Self {
            mtu_a: MAX_MTU,
            mtu_b: MAX_MTU,
            chunk_size: DEFAULT_CHUNK_SIZE,
            ring_depth,
            total_rx_rings,
            umem_frames: MIN_UMEM_RING_MULTIPLIER * total_rx_rings * ring_depth,
            bind_mode: XdpBindMode::Copy,
        }
    }
}

impl AfXdpConfig {
    /// Validates `AF_XDP` invariants before creating sockets or allocating UMEM.
    ///
    /// # Errors
    /// Returns [`AfXdpConfigError`] if MTUs mismatch or exceed [`MAX_MTU`],
    /// `chunk_size` or `ring_depth` violates power-of-two/minimum bounds,
    /// `total_rx_rings` is zero, or `umem_frames` is too small to prevent
    /// fill-queue starvation deadlock across `XDP_SHARED_UMEM` queues.
    pub fn validate(&self) -> Result<(), AfXdpConfigError> {
        if self.mtu_a != self.mtu_b {
            return Err(AfXdpConfigError::MtuMismatch {
                mtu_a: self.mtu_a,
                mtu_b: self.mtu_b,
            });
        }
        if self.mtu_a == 0 {
            return Err(AfXdpConfigError::ZeroMtu);
        }
        if self.mtu_a > MAX_MTU {
            return Err(AfXdpConfigError::MtuExceedsLimit {
                mtu: self.mtu_a,
                max: MAX_MTU,
            });
        }
        if !self.chunk_size.is_power_of_two() || self.chunk_size < MIN_CHUNK_SIZE {
            return Err(AfXdpConfigError::InvalidChunkSize {
                chunk_size: self.chunk_size,
                min: MIN_CHUNK_SIZE,
            });
        }
        if !self.ring_depth.is_power_of_two() || self.ring_depth < MIN_RING_DEPTH {
            return Err(AfXdpConfigError::InvalidRingDepth {
                ring_depth: self.ring_depth,
                min: MIN_RING_DEPTH,
            });
        }
        if self.total_rx_rings == 0 {
            return Err(AfXdpConfigError::ZeroRxRings);
        }
        let required = u128::from(MIN_UMEM_RING_MULTIPLIER)
            * u128::from(self.total_rx_rings)
            * u128::from(self.ring_depth);
        if u128::from(self.umem_frames) < required {
            return Err(AfXdpConfigError::InsufficientUmemFrames {
                configured: self.umem_frames,
                required,
            });
        }
        Ok(())
    }
}

/// Validation failure returned by [`AfXdpConfig::validate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfXdpConfigError {
    /// Interface A and B MTUs differ.
    MtuMismatch { mtu_a: u16, mtu_b: u16 },
    /// MTU must be non-zero.
    ZeroMtu,
    /// MTU exceeds the standard limit (before `xdp_frags`).
    MtuExceedsLimit { mtu: u16, max: u16 },
    /// `chunk_size` is not a power of two or is below the minimum.
    InvalidChunkSize { chunk_size: u32, min: u32 },
    /// `ring_depth` is not a power of two or is below the minimum.
    InvalidRingDepth { ring_depth: u32, min: u32 },
    /// `total_rx_rings` must be at least 1.
    ZeroRxRings,
    /// `umem_frames` is smaller than `4 * total_rx_rings * ring_depth`.
    InsufficientUmemFrames { configured: u32, required: u128 },
}

impl fmt::Display for AfXdpConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MtuMismatch { mtu_a, mtu_b } => {
                write!(f, "interface MTU mismatch: mtu_a={mtu_a}, mtu_b={mtu_b}")
            }
            Self::ZeroMtu => f.write_str("interface MTU must be non-zero"),
            Self::MtuExceedsLimit { mtu, max } => {
                write!(f, "interface MTU {mtu} exceeds supported limit {max}")
            }
            Self::InvalidChunkSize { chunk_size, min } => {
                write!(f, "chunk_size {chunk_size} must be a power of two >= {min}")
            }
            Self::InvalidRingDepth { ring_depth, min } => {
                write!(f, "ring_depth {ring_depth} must be a power of two >= {min}")
            }
            Self::ZeroRxRings => f.write_str("total_rx_rings must be >= 1"),
            Self::InsufficientUmemFrames {
                configured,
                required,
            } => {
                write!(
                    f,
                    "umem_frames {configured} is below required minimum {required}"
                )
            }
        }
    }
}

impl std::error::Error for AfXdpConfigError {}

/// Validated non-zero power-of-two `AF_XDP` ring descriptor count.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RingDepth(NonZeroU32);

impl RingDepth {
    /// Wraps `raw` if it is non-zero and a power of two.
    #[inline]
    pub const fn new(raw: u32) -> Option<Self> {
        if !raw.is_power_of_two() {
            return None;
        }
        match NonZeroU32::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Returns the validated ring descriptor count.
    #[inline]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for RingDepth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Validated dual-NIC `XDP_SHARED_UMEM` configuration constructed once via [`Self::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedAfXdpConfig {
    mtu: NonZeroU16,
    chunk_size: ChunkSize,
    ring_depth: RingDepth,
    total_rx_rings: NonZeroU32,
    umem_frames: NonZeroU32,
    bind_mode: XdpBindMode,
}

impl ValidatedAfXdpConfig {
    /// Validates `cfg` once and wraps its invariants for `UmemRegion` and `AfXdpSocket`.
    ///
    /// # Errors
    /// Returns [`AfXdpConfigError`] if any check in [`AfXdpConfig::validate`] fails.
    pub fn new(cfg: AfXdpConfig) -> Result<Self, AfXdpConfigError> {
        cfg.validate()?;
        let mtu = NonZeroU16::new(cfg.mtu_a).ok_or(AfXdpConfigError::ZeroMtu)?;
        let chunk_size = ChunkSize::new(u64::from(cfg.chunk_size)).ok_or(
            AfXdpConfigError::InvalidChunkSize {
                chunk_size: cfg.chunk_size,
                min: MIN_CHUNK_SIZE,
            },
        )?;
        let ring_depth =
            RingDepth::new(cfg.ring_depth).ok_or(AfXdpConfigError::InvalidRingDepth {
                ring_depth: cfg.ring_depth,
                min: MIN_RING_DEPTH,
            })?;
        let total_rx_rings =
            NonZeroU32::new(cfg.total_rx_rings).ok_or(AfXdpConfigError::ZeroRxRings)?;
        let required = u128::from(MIN_UMEM_RING_MULTIPLIER)
            * u128::from(total_rx_rings.get())
            * u128::from(ring_depth.get());
        let umem_frames =
            NonZeroU32::new(cfg.umem_frames).ok_or(AfXdpConfigError::InsufficientUmemFrames {
                configured: cfg.umem_frames,
                required,
            })?;
        Ok(Self {
            mtu,
            chunk_size,
            ring_depth,
            total_rx_rings,
            umem_frames,
            bind_mode: cfg.bind_mode,
        })
    }

    /// Returns the validated interface MTU (shared by both interfaces).
    #[inline]
    pub const fn mtu(self) -> NonZeroU16 {
        self.mtu
    }

    /// Returns the validated power-of-two UMEM chunk size.
    #[inline]
    pub const fn chunk_size(self) -> ChunkSize {
        self.chunk_size
    }

    /// Returns the validated power-of-two ring descriptor count.
    #[inline]
    pub const fn ring_depth(self) -> RingDepth {
        self.ring_depth
    }

    /// Returns the validated non-zero total RX ring count across both interfaces.
    #[inline]
    pub const fn total_rx_rings(self) -> NonZeroU32 {
        self.total_rx_rings
    }

    /// Returns the validated non-zero UMEM frame count.
    #[inline]
    pub const fn umem_frames(self) -> NonZeroU32 {
        self.umem_frames
    }

    /// Returns the configured `AF_XDP` bind mode.
    #[inline]
    pub const fn bind_mode(self) -> XdpBindMode {
        self.bind_mode
    }
}

impl TryFrom<AfXdpConfig> for ValidatedAfXdpConfig {
    type Error = AfXdpConfigError;

    fn try_from(cfg: AfXdpConfig) -> Result<Self, Self::Error> {
        Self::new(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_constants_match_linux_6_6() {
        assert_eq!(AF_XDP, 44);
        assert_eq!(SOL_XDP, 283);
        assert_eq!(XDP_MMAP_OFFSETS, 1);
        assert_eq!(XDP_RX_RING, 2);
        assert_eq!(XDP_TX_RING, 3);
        assert_eq!(XDP_UMEM_REG, 4);
        assert_eq!(XDP_UMEM_FILL_RING, 5);
        assert_eq!(XDP_UMEM_COMPLETION_RING, 6);
        assert_eq!(XDP_STATISTICS, 7);
        assert_eq!(XDP_OPTIONS, 8);
        assert_eq!(XDP_SHARED_UMEM, 1 << 0);
        assert_eq!(XDP_COPY, 1 << 1);
        assert_eq!(XDP_ZEROCOPY, 1 << 2);
        assert_eq!(XDP_USE_NEED_WAKEUP, 1 << 3);
        assert_eq!(XDP_RING_NEED_WAKEUP, 1 << 0);
        assert_eq!(XDP_PACKET_HEADROOM, 256);
        assert_eq!(XDP_PGOFF_RX_RING, 0);
        assert_eq!(XDP_PGOFF_TX_RING, 0x8000_0000);
        assert_eq!(XDP_UMEM_PGOFF_FILL_RING, 0x1_0000_0000);
        assert_eq!(XDP_UMEM_PGOFF_COMPLETION_RING, 0x1_8000_0000);
    }

    #[test]
    fn sockaddr_xdp_new_sets_family_and_fields() {
        let addr = SockaddrXdp::new(XDP_SHARED_UMEM | XDP_COPY | XDP_USE_NEED_WAKEUP, 7, 3, 19);
        assert_eq!(addr.sxdp_family, 44);
        assert_eq!(
            addr.sxdp_flags,
            XDP_SHARED_UMEM | XDP_COPY | XDP_USE_NEED_WAKEUP
        );
        assert_eq!(addr.sxdp_ifindex, 7);
        assert_eq!(addr.sxdp_queue_id, 3);
        assert_eq!(addr.sxdp_shared_umem_fd, 19);
    }

    #[test]
    fn default_config_is_valid_and_defaults_to_copy_mode() {
        let cfg = AfXdpConfig::default();
        assert_eq!(cfg.validate(), Ok(()));
        assert_eq!(cfg.chunk_size, 4096);
        assert_eq!(cfg.bind_mode, XdpBindMode::Copy);
        assert_eq!(XdpBindMode::Copy.sxdp_flag(), XDP_COPY);
        assert_eq!(XdpBindMode::ZeroCopy.sxdp_flag(), XDP_ZEROCOPY);
    }

    #[test]
    fn config_accepts_minimum_valid_boundaries() {
        let cfg = AfXdpConfig {
            mtu_a: 1500,
            mtu_b: 1500,
            chunk_size: 2048,
            ring_depth: 64,
            total_rx_rings: 1,
            umem_frames: 256,
            bind_mode: XdpBindMode::ZeroCopy,
        };
        assert_eq!(cfg.validate(), Ok(()));
    }

    #[test]
    fn config_rejects_invalid_mtus() {
        let mismatch = AfXdpConfig {
            mtu_a: 1500,
            mtu_b: 1400,
            ..AfXdpConfig::default()
        };
        assert_eq!(
            mismatch.validate(),
            Err(AfXdpConfigError::MtuMismatch {
                mtu_a: 1500,
                mtu_b: 1400,
            })
        );

        let zero = AfXdpConfig {
            mtu_a: 0,
            mtu_b: 0,
            ..AfXdpConfig::default()
        };
        assert_eq!(zero.validate(), Err(AfXdpConfigError::ZeroMtu));

        let jumbo = AfXdpConfig {
            mtu_a: 1501,
            mtu_b: 1501,
            ..AfXdpConfig::default()
        };
        assert_eq!(
            jumbo.validate(),
            Err(AfXdpConfigError::MtuExceedsLimit {
                mtu: 1501,
                max: 1500,
            })
        );
    }

    #[test]
    fn config_rejects_invalid_chunk_size_and_ring_depth() {
        for bad_chunk in [0, 1024, 3000] {
            let cfg = AfXdpConfig {
                chunk_size: bad_chunk,
                ..AfXdpConfig::default()
            };
            assert_eq!(
                cfg.validate(),
                Err(AfXdpConfigError::InvalidChunkSize {
                    chunk_size: bad_chunk,
                    min: 2048,
                })
            );
        }

        for bad_depth in [0, 32, 100] {
            let cfg = AfXdpConfig {
                ring_depth: bad_depth,
                ..AfXdpConfig::default()
            };
            assert_eq!(
                cfg.validate(),
                Err(AfXdpConfigError::InvalidRingDepth {
                    ring_depth: bad_depth,
                    min: 64,
                })
            );
        }
    }

    #[test]
    fn config_rejects_zero_rx_rings_and_underprovisioned_umem() {
        let zero_rings = AfXdpConfig {
            total_rx_rings: 0,
            umem_frames: 0,
            ..AfXdpConfig::default()
        };
        assert_eq!(zero_rings.validate(), Err(AfXdpConfigError::ZeroRxRings));

        let short_umem = AfXdpConfig {
            ring_depth: 64,
            total_rx_rings: 4,
            umem_frames: 4 * 4 * 64 - 1,
            ..AfXdpConfig::default()
        };
        assert_eq!(
            short_umem.validate(),
            Err(AfXdpConfigError::InsufficientUmemFrames {
                configured: 1023,
                required: 1024,
            })
        );

        let exact_umem = AfXdpConfig {
            umem_frames: 1024,
            ..short_umem
        };
        assert_eq!(exact_umem.validate(), Ok(()));
    }

    #[test]
    fn config_prevents_u32_overflow_in_umem_requirement() {
        let cfg = AfXdpConfig {
            ring_depth: 1 << 31,
            total_rx_rings: 1 << 20,
            umem_frames: 16,
            ..AfXdpConfig::default()
        };
        let expected_required = 4u128 * (1u128 << 20) * (1u128 << 31);
        assert_eq!(
            cfg.validate(),
            Err(AfXdpConfigError::InsufficientUmemFrames {
                configured: 16,
                required: expected_required,
            })
        );
    }

    #[test]
    fn config_error_display_is_non_empty() {
        let errors = [
            AfXdpConfigError::MtuMismatch {
                mtu_a: 1500,
                mtu_b: 9000,
            },
            AfXdpConfigError::ZeroMtu,
            AfXdpConfigError::MtuExceedsLimit {
                mtu: 9000,
                max: 1500,
            },
            AfXdpConfigError::InvalidChunkSize {
                chunk_size: 3000,
                min: 2048,
            },
            AfXdpConfigError::InvalidRingDepth {
                ring_depth: 96,
                min: 64,
            },
            AfXdpConfigError::ZeroRxRings,
            AfXdpConfigError::InsufficientUmemFrames {
                configured: 10,
                required: 1024,
            },
        ];
        for err in errors {
            assert_ne!(err.to_string(), "");
        }
    }

    #[test]
    fn ring_depth_and_validated_config_enforce_invariants_once() {
        for bad in [0, 3, 63, 96] {
            assert!(RingDepth::new(bad).is_none(), "expected None for {bad}");
        }
        assert_eq!(RingDepth::new(1).unwrap().get(), 1);
        assert_eq!(RingDepth::new(2048).unwrap().to_string(), "2048");

        let validated = ValidatedAfXdpConfig::try_from(AfXdpConfig::default()).unwrap();
        assert_eq!(validated.mtu().get(), MAX_MTU);
        assert_eq!(validated.chunk_size().get(), u64::from(DEFAULT_CHUNK_SIZE));
        assert_eq!(validated.ring_depth().get(), DEFAULT_RING_DEPTH);
        assert_eq!(validated.total_rx_rings().get(), 2);
        assert_eq!(
            validated.umem_frames().get(),
            MIN_UMEM_RING_MULTIPLIER * 2 * DEFAULT_RING_DEPTH
        );
        assert_eq!(validated.bind_mode(), XdpBindMode::Copy);

        let bad = AfXdpConfig {
            ring_depth: 100,
            ..AfXdpConfig::default()
        };
        assert_eq!(
            ValidatedAfXdpConfig::new(bad),
            Err(AfXdpConfigError::InvalidRingDepth {
                ring_depth: 100,
                min: MIN_RING_DEPTH,
            })
        );
    }
}
