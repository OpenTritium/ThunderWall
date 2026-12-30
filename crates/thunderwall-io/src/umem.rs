//! Fixed-capacity UMEM frame pool for `XDP_SHARED_UMEM` dual-NIC forwarding.
//!
//! When a frame received on `NIC_A` carries an RX headroom offset and is transmitted
//! out `NIC_B`, `NIC_B`'s completion queue returns the offset address. [`FramePool::release_cq_addr`]
//! masks returned addresses down to the chunk base address, validates pool bounds,
//! and rejects double-frees via per-frame ownership tracking.

use std::fmt;

/// Error returned when constructing a [`FramePool`] or returning a completion address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FramePoolError {
    /// `chunk_size` must be non-zero and a power of two.
    InvalidChunkSize(u64),
    /// `num_frames * chunk_size` overflows `u64`.
    TotalSizeOverflow { num_frames: usize, chunk_size: u64 },
    /// Completion address lies outside `[0, total_bytes)`.
    OutOfBounds { addr: u64, limit: u64 },
    /// Frame corresponding to `base_addr` is already free.
    DoubleFree { addr: u64, base_addr: u64 },
}

impl fmt::Display for FramePoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidChunkSize(size) => {
                write!(f, "chunk_size {size} must be a non-zero power of two")
            }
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
                    "completion address 0x{addr:x} out of UMEM bounds (limit 0x{limit:x})"
                )
            }
            Self::DoubleFree { addr, base_addr } => write!(
                f,
                "double-free for completion address 0x{addr:x} (base 0x{base_addr:x})"
            ),
        }
    }
}

impl std::error::Error for FramePoolError {}

/// Pre-allocated, allocation-free-on-hot-path pool of fixed-size UMEM frame offsets.
#[derive(Debug)]
pub struct FramePool {
    chunk_size: u64,
    chunk_mask: u64,
    chunk_shift: u32,
    total_bytes: u64,
    free_list: Vec<u64>,
    in_use: Vec<bool>,
}

impl FramePool {
    /// Creates a pool managing `num_frames` chunks of `chunk_size` bytes starting at offset `0`.
    ///
    /// # Errors
    /// Returns [`FramePoolError::InvalidChunkSize`] if `chunk_size` is not a power of two,
    /// or [`FramePoolError::TotalSizeOverflow`] if `num_frames * chunk_size` overflows `u64`.
    pub fn new(num_frames: usize, chunk_size: u64) -> Result<Self, FramePoolError> {
        if !chunk_size.is_power_of_two() {
            return Err(FramePoolError::InvalidChunkSize(chunk_size));
        }
        let total_bytes = u64::try_from(num_frames)
            .ok()
            .and_then(|n| n.checked_mul(chunk_size))
            .ok_or(FramePoolError::TotalSizeOverflow {
                num_frames,
                chunk_size,
            })?;
        let chunk_shift = chunk_size.trailing_zeros();
        let chunk_mask = !(chunk_size - 1);
        let mut free_list = Vec::with_capacity(num_frames);
        for idx in (0..num_frames).rev() {
            free_list.push((idx as u64) << chunk_shift);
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
    pub fn alloc(&mut self) -> Option<u64> {
        let addr = self.free_list.pop()?;
        let idx = (addr >> self.chunk_shift) as usize;
        self.in_use[idx] = true;
        Some(addr)
    }

    /// Allocates up to `out.len()` chunk base addresses into `out`, returning the count allocated.
    ///
    /// Remaining slots in `out` beyond the returned count are left unmodified.
    pub fn alloc_batch(&mut self, out: &mut [u64]) -> usize {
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
    pub fn release_cq_addr(&mut self, addr: u64) -> Result<(), FramePoolError> {
        let base_addr = addr & self.chunk_mask;
        let idx = usize::try_from(base_addr >> self.chunk_shift).map_err(|_| {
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

    /// Chunk size in bytes (guaranteed power of two).
    pub fn chunk_size(&self) -> u64 {
        self.chunk_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_power_of_two_chunk_size_and_overflow() {
        assert_eq!(
            FramePool::new(4, 0).unwrap_err(),
            FramePoolError::InvalidChunkSize(0)
        );
        assert_eq!(
            FramePool::new(4, 3000).unwrap_err(),
            FramePoolError::InvalidChunkSize(3000)
        );
        assert_eq!(
            FramePool::new(usize::MAX, 4096).unwrap_err(),
            FramePoolError::TotalSizeOverflow {
                num_frames: usize::MAX,
                chunk_size: 4096,
            }
        );
    }

    #[test]
    fn empty_pool_handles_alloc_and_release_cleanly() {
        let mut pool = FramePool::new(0, 4096).expect("valid empty pool");
        assert_eq!(pool.total_frames(), 0);
        assert_eq!(pool.free_count(), 0);
        assert_eq!(pool.chunk_size(), 4096);
        assert_eq!(pool.alloc(), None);
        let mut out = [99u64; 4];
        assert_eq!(pool.alloc_batch(&mut out), 0);
        assert_eq!(out, [99; 4]);
        assert_eq!(
            pool.release_cq_addr(0),
            Err(FramePoolError::OutOfBounds { addr: 0, limit: 0 })
        );
    }

    #[test]
    fn alloc_and_alloc_batch_exhaust_and_preserve_untouched_tail() {
        let mut pool = FramePool::new(4, 4096).expect("valid pool");
        assert_eq!(pool.total_frames(), 4);
        assert_eq!(pool.free_count(), 4);
        assert_eq!(pool.chunk_size(), 4096);

        assert_eq!(pool.alloc(), Some(0));
        assert_eq!(pool.free_count(), 3);

        let mut batch = [0xDEAD_BEEFu64; 5];
        let mut empty = [];
        assert_eq!(pool.alloc_batch(&mut empty), 0);
        let got = pool.alloc_batch(&mut batch);
        assert_eq!(got, 3);
        assert_eq!(&batch[..3], &[4096, 8192, 12288]);
        assert_eq!(&batch[3..], &[0xDEAD_BEEF, 0xDEAD_BEEF]);
        assert_eq!(pool.free_count(), 0);
        assert_eq!(pool.alloc(), None);
        assert_eq!(pool.alloc_batch(&mut batch), 0);
    }

    #[test]
    fn release_masks_headroom_offset_back_to_chunk_base() {
        let mut pool = FramePool::new(2, 4096).expect("valid pool");
        let a = pool.alloc().expect("frame a");
        let b = pool.alloc().expect("frame b");
        assert_eq!(a, 0);
        assert_eq!(b, 4096);
        assert_eq!(pool.free_count(), 0);

        // Return frame b with XDP headroom offset and frame a at the last byte of its chunk.
        assert_eq!(pool.release_cq_addr(b + 256), Ok(()));
        assert_eq!(pool.release_cq_addr(a + 4095), Ok(()));
        assert_eq!(pool.free_count(), 2);

        // Reallocated addresses must be clean chunk bases.
        assert_eq!(pool.alloc(), Some(a));
        assert_eq!(pool.alloc(), Some(b));
    }

    #[test]
    fn release_rejects_double_free_and_out_of_bounds() {
        let mut pool = FramePool::new(3, 2048).expect("valid pool");
        assert_eq!(
            pool.release_cq_addr(0),
            Err(FramePoolError::DoubleFree {
                addr: 0,
                base_addr: 0,
            })
        );

        let f = pool.alloc().expect("first frame");
        assert_eq!(f, 0);
        assert_eq!(pool.release_cq_addr(f + 256), Ok(()));
        assert_eq!(pool.free_count(), 3);

        // Double-free via exact base or via headroom offset must both be rejected without
        // inflating free_count.
        assert_eq!(
            pool.release_cq_addr(f),
            Err(FramePoolError::DoubleFree {
                addr: 0,
                base_addr: 0,
            })
        );
        assert_eq!(
            pool.release_cq_addr(f + 256),
            Err(FramePoolError::DoubleFree {
                addr: 256,
                base_addr: 0,
            })
        );
        assert_eq!(pool.free_count(), 3);

        for oob in [6144, 6144 + 256, u64::MAX] {
            assert_eq!(
                pool.release_cq_addr(oob),
                Err(FramePoolError::OutOfBounds {
                    addr: oob,
                    limit: 6144,
                })
            );
        }
        assert_eq!(pool.free_count(), 3);
    }

    #[test]
    fn error_display_is_non_empty() {
        let errors = [
            FramePoolError::InvalidChunkSize(123),
            FramePoolError::TotalSizeOverflow {
                num_frames: usize::MAX,
                chunk_size: 4096,
            },
            FramePoolError::OutOfBounds {
                addr: 8192,
                limit: 4096,
            },
            FramePoolError::DoubleFree {
                addr: 256,
                base_addr: 0,
            },
        ];
        for err in errors {
            assert_ne!(err.to_string(), "");
        }
    }
}
