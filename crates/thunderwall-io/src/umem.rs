//! Fixed-capacity UMEM frame pool for `XDP_SHARED_UMEM` dual-NIC forwarding.
//!
//! When a frame received on `NIC_A` carries an RX headroom offset and is transmitted
//! out `NIC_B`, `NIC_B`'s completion queue returns the offset address. [`FramePool::release_cq_addr`]
//! masks returned addresses down to the chunk base address, validates pool bounds,
//! and rejects double-frees via per-frame ownership tracking.

use std::fmt;
use std::num::NonZeroU64;

/// Validated non-zero power-of-two UMEM chunk size in bytes.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChunkSize(NonZeroU64);

impl ChunkSize {
    /// Wraps `raw` if it is non-zero and a power of two.
    #[inline]
    pub const fn new(raw: u64) -> Option<Self> {
        if !raw.is_power_of_two() {
            return None;
        }
        match NonZeroU64::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Returns the chunk size in bytes.
    #[inline]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Display for ChunkSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Chunk-aligned base offset within a UMEM region (allocated by [`FramePool`]).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChunkBaseAddr(u64);

impl ChunkBaseAddr {
    /// Wraps a chunk-aligned UMEM base offset.
    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the underlying byte offset within the UMEM region.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Raw completion-queue frame address returned by the kernel (may carry RX headroom offset).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CqFrameAddr(u64);

impl CqFrameAddr {
    /// Wraps a raw completion-queue UMEM frame address.
    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw completion-queue byte offset within the UMEM region.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Error returned when constructing a [`FramePool`] or returning a completion address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FramePoolError {
    /// `num_frames * chunk_size` overflows `u64`.
    TotalSizeOverflow {
        num_frames: usize,
        chunk_size: ChunkSize,
    },
    /// Completion address lies outside `[0, total_bytes)`.
    OutOfBounds { addr: CqFrameAddr, limit: u64 },
    /// Frame corresponding to `base_addr` is already free.
    DoubleFree {
        addr: CqFrameAddr,
        base_addr: ChunkBaseAddr,
    },
}

impl fmt::Display for FramePoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TotalSizeOverflow {
                num_frames,
                chunk_size,
            } => write!(
                f,
                "UMEM pool size overflows u64: num_frames={num_frames}, chunk_size={chunk_size}"
            ),
            Self::OutOfBounds { addr, limit } => {
                write!(
                    f,
                    "completion address 0x{:x} out of UMEM bounds (limit 0x{limit:x})",
                    addr.raw()
                )
            }
            Self::DoubleFree { addr, base_addr } => write!(
                f,
                "double-free for completion address 0x{:x} (base 0x{:x})",
                addr.raw(),
                base_addr.raw()
            ),
        }
    }
}

impl std::error::Error for FramePoolError {}

/// Pre-allocated, allocation-free-on-hot-path pool of fixed-size UMEM frame offsets.
#[derive(Debug)]
pub struct FramePool {
    chunk_size: ChunkSize,
    chunk_mask: u64,
    chunk_shift: u32,
    total_bytes: u64,
    free_list: Vec<ChunkBaseAddr>,
    in_use: Vec<bool>,
}

impl FramePool {
    /// Creates a pool managing `num_frames` chunks of `chunk_size` bytes starting at offset `0`.
    ///
    /// # Errors
    /// Returns [`FramePoolError::TotalSizeOverflow`] if `num_frames * chunk_size` overflows `u64`.
    pub fn new(num_frames: usize, chunk_size: ChunkSize) -> Result<Self, FramePoolError> {
        let chunk_bytes = chunk_size.get();
        let total_bytes = u64::try_from(num_frames)
            .ok()
            .and_then(|n| n.checked_mul(chunk_bytes))
            .ok_or(FramePoolError::TotalSizeOverflow {
                num_frames,
                chunk_size,
            })?;
        let chunk_shift = chunk_bytes.trailing_zeros();
        let chunk_mask = !(chunk_bytes - 1);
        let mut free_list = Vec::with_capacity(num_frames);
        for idx in (0..num_frames).rev() {
            free_list.push(ChunkBaseAddr((idx as u64) << chunk_shift));
        }
        Ok(Self {
            chunk_size,
            chunk_mask,
            chunk_shift,
            total_bytes,
            free_list,
            in_use: vec![false; num_frames],
        })
    }

    /// Allocates a single chunk base address, or returns `None` if exhausted.
    pub fn alloc(&mut self) -> Option<ChunkBaseAddr> {
        let addr = self.free_list.pop()?;
        let idx = (addr.raw() >> self.chunk_shift) as usize;
        self.in_use[idx] = true;
        Some(addr)
    }

    /// Allocates up to `out.len()` chunk base addresses into `out`, returning the count allocated.
    ///
    /// Remaining slots in `out` beyond the returned count are left unmodified.
    pub fn alloc_batch(&mut self, out: &mut [ChunkBaseAddr]) -> usize {
        let mut allocated = 0;
        for slot in out {
            let Some(addr) = self.alloc() else {
                break;
            };
            *slot = addr;
            allocated += 1;
        }
        allocated
    }

    /// Releases a completion-queue address back to the pool.
    ///
    /// Masks `addr & !(chunk_size - 1)` so frames forwarded with an RX headroom offset
    /// return cleanly to their owning chunk base address.
    ///
    /// # Errors
    /// Returns [`FramePoolError::OutOfBounds`] if the masked base lies outside the pool,
    /// or [`FramePoolError::DoubleFree`] if that frame is not currently allocated.
    pub fn release_cq_addr(&mut self, addr: CqFrameAddr) -> Result<(), FramePoolError> {
        let base_addr = ChunkBaseAddr(addr.raw() & self.chunk_mask);
        let idx = usize::try_from(base_addr.raw() >> self.chunk_shift).map_err(|_| {
            FramePoolError::OutOfBounds {
                addr,
                limit: self.total_bytes,
            }
        })?;
        let Some(flag) = self.in_use.get_mut(idx) else {
            return Err(FramePoolError::OutOfBounds {
                addr,
                limit: self.total_bytes,
            });
        };
        if !*flag {
            return Err(FramePoolError::DoubleFree { addr, base_addr });
        }
        *flag = false;
        self.free_list.push(base_addr);
        Ok(())
    }

    /// Number of frames currently available for allocation.
    pub fn free_count(&self) -> usize {
        self.free_list.len()
    }

    /// Total number of frames managed by this pool.
    pub fn total_frames(&self) -> usize {
        self.in_use.len()
    }

    /// Validated power-of-two chunk size in bytes.
    #[inline]
    pub const fn chunk_size(&self) -> ChunkSize {
        self.chunk_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_size_rejects_non_power_of_two_and_pool_rejects_overflow() {
        assert!(ChunkSize::new(0).is_none());
        assert!(ChunkSize::new(3000).is_none());
        let chunk_4k = ChunkSize::new(4096).unwrap();
        assert_eq!(chunk_4k.get(), 4096);
        assert_eq!(chunk_4k.to_string(), "4096");
        assert_eq!(
            FramePool::new(usize::MAX, chunk_4k).unwrap_err(),
            FramePoolError::TotalSizeOverflow {
                num_frames: usize::MAX,
                chunk_size: chunk_4k,
            }
        );
    }

    #[test]
    fn empty_pool_handles_alloc_and_release_cleanly() {
        let chunk_4k = ChunkSize::new(4096).unwrap();
        let mut pool = FramePool::new(0, chunk_4k).expect("valid empty pool");
        assert_eq!(pool.total_frames(), 0);
        assert_eq!(pool.free_count(), 0);
        assert_eq!(pool.chunk_size(), chunk_4k);
        assert_eq!(pool.alloc(), None);
        let mut out = [ChunkBaseAddr::new(99); 4];
        assert_eq!(pool.alloc_batch(&mut out), 0);
        assert_eq!(out, [ChunkBaseAddr::new(99); 4]);
        assert_eq!(
            pool.release_cq_addr(CqFrameAddr::new(0)),
            Err(FramePoolError::OutOfBounds {
                addr: CqFrameAddr::new(0),
                limit: 0,
            })
        );
    }

    #[test]
    fn alloc_and_alloc_batch_exhaust_and_preserve_untouched_tail() {
        let chunk_4k = ChunkSize::new(4096).unwrap();
        let mut pool = FramePool::new(4, chunk_4k).expect("valid pool");
        assert_eq!(pool.total_frames(), 4);
        assert_eq!(pool.free_count(), 4);
        assert_eq!(pool.chunk_size(), chunk_4k);

        assert_eq!(pool.alloc(), Some(ChunkBaseAddr::new(0)));
        assert_eq!(pool.free_count(), 3);

        let sentinel = ChunkBaseAddr::new(0xDEAD_BEEF);
        let mut batch = [sentinel; 5];
        let mut empty = [];
        assert_eq!(pool.alloc_batch(&mut empty), 0);
        let got = pool.alloc_batch(&mut batch);
        assert_eq!(got, 3);
        assert_eq!(
            &batch[..3],
            &[
                ChunkBaseAddr::new(4096),
                ChunkBaseAddr::new(8192),
                ChunkBaseAddr::new(12288),
            ]
        );
        assert_eq!(&batch[3..], &[sentinel, sentinel]);
        assert_eq!(pool.free_count(), 0);
        assert_eq!(pool.alloc(), None);
        assert_eq!(pool.alloc_batch(&mut batch), 0);
    }

    #[test]
    fn release_masks_headroom_offset_back_to_chunk_base() {
        let mut pool = FramePool::new(2, ChunkSize::new(4096).unwrap()).expect("valid pool");
        let a = pool.alloc().expect("frame a");
        let b = pool.alloc().expect("frame b");
        assert_eq!(a, ChunkBaseAddr::new(0));
        assert_eq!(b, ChunkBaseAddr::new(4096));
        assert_eq!(pool.free_count(), 0);

        // Return frame b with XDP headroom offset and frame a at the last byte of its chunk.
        assert_eq!(
            pool.release_cq_addr(CqFrameAddr::new(b.raw() + 256)),
            Ok(())
        );
        assert_eq!(
            pool.release_cq_addr(CqFrameAddr::new(a.raw() + 4095)),
            Ok(())
        );
        assert_eq!(pool.free_count(), 2);

        // Reallocated addresses must be clean chunk bases.
        assert_eq!(pool.alloc(), Some(a));
        assert_eq!(pool.alloc(), Some(b));
    }

    #[test]
    fn release_rejects_double_free_and_out_of_bounds() {
        let mut pool = FramePool::new(3, ChunkSize::new(2048).unwrap()).expect("valid pool");
        assert_eq!(
            pool.release_cq_addr(CqFrameAddr::new(0)),
            Err(FramePoolError::DoubleFree {
                addr: CqFrameAddr::new(0),
                base_addr: ChunkBaseAddr::new(0),
            })
        );

        let f = pool.alloc().expect("first frame");
        assert_eq!(f, ChunkBaseAddr::new(0));
        let f_offset = CqFrameAddr::new(f.raw() + 256);
        assert_eq!(pool.release_cq_addr(f_offset), Ok(()));
        assert_eq!(pool.free_count(), 3);

        // Double-free via exact base or via headroom offset must both be rejected without
        // inflating free_count.
        assert_eq!(
            pool.release_cq_addr(CqFrameAddr::new(f.raw())),
            Err(FramePoolError::DoubleFree {
                addr: CqFrameAddr::new(0),
                base_addr: ChunkBaseAddr::new(0),
            })
        );
        assert_eq!(
            pool.release_cq_addr(f_offset),
            Err(FramePoolError::DoubleFree {
                addr: f_offset,
                base_addr: ChunkBaseAddr::new(0),
            })
        );
        assert_eq!(pool.free_count(), 3);

        for oob in [6144, 6144 + 256, u64::MAX] {
            let addr = CqFrameAddr::new(oob);
            assert_eq!(
                pool.release_cq_addr(addr),
                Err(FramePoolError::OutOfBounds { addr, limit: 6144 })
            );
        }
        assert_eq!(pool.free_count(), 3);
    }

    #[test]
    fn error_display_is_non_empty() {
        let errors = [
            FramePoolError::TotalSizeOverflow {
                num_frames: usize::MAX,
                chunk_size: ChunkSize::new(4096).unwrap(),
            },
            FramePoolError::OutOfBounds {
                addr: CqFrameAddr::new(8192),
                limit: 4096,
            },
            FramePoolError::DoubleFree {
                addr: CqFrameAddr::new(256),
                base_addr: ChunkBaseAddr::new(0),
            },
        ];
        for err in errors {
            assert_ne!(err.to_string(), "");
        }
    }
}
