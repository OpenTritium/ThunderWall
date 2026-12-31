//! Page-aligned UMEM allocation and memory-mapped `AF_XDP` ring wrappers.

use std::io;
use std::mem::{ManuallyDrop, size_of};
use std::os::fd::RawFd;
use std::ptr::{self, NonNull};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering, fence};

use crate::afxdp_abi::{RingDepth, ValidatedAfXdpConfig, XdpDesc};
use libc::XDP_RING_NEED_WAKEUP;

/// Additional UMEM headroom reserved by this backend (bytes).
const XDP_PACKET_HEADROOM: u32 = 256;

/// Page-aligned contiguous memory region shared across paired `AF_XDP` sockets.
pub struct UmemRegion {
    ptr: NonNull<u8>,
    len: usize,
    chunk_size: u32,
    headroom: u32,
}

// SAFETY: Access to individual chunks is exclusively partitioned by `FramePool` ownership
// and kernel RX/TX/FQ/CQ ring handoff; the mapping stays pinned for the lifetime of `Arc<UmemRegion>`.
unsafe impl Send for UmemRegion {}
unsafe impl Sync for UmemRegion {}

impl std::fmt::Debug for UmemRegion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UmemRegion")
            .field("len", &self.len)
            .field("chunk_size", &self.chunk_size)
            .field("headroom", &self.headroom)
            .finish_non_exhaustive()
    }
}

impl UmemRegion {
    /// Allocates a page-aligned anonymous memory region for `cfg.umem_frames() * cfg.chunk_size()`.
    ///
    /// # Errors
    /// Returns [`io::Error`] if the region size overflows or `mmap(2)` fails.
    pub fn allocate(cfg: &ValidatedAfXdpConfig) -> io::Result<Arc<Self>> {
        let chunk_size_u64 = cfg.chunk_size().get();
        let chunk_size = u32::try_from(chunk_size_u64)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UMEM chunk size overflow"))?;
        let chunk_size_usize = usize::try_from(chunk_size_u64)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UMEM chunk size overflow"))?;
        let len = usize::try_from(cfg.umem_frames().get())
            .ok()
            .and_then(|n| n.checked_mul(chunk_size_usize))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "UMEM size overflow"))?;

        // SAFETY: `mmap` with `MAP_ANONYMOUS | MAP_PRIVATE` allocates zero-filled page-aligned
        // memory of length `len` (> 0 because `ValidatedAfXdpConfig` enforces non-zero frames and chunk size).
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| io::Error::other("mmap returned null pointer"))?;
        Ok(Arc::new(Self {
            ptr,
            len,
            chunk_size,
            headroom: XDP_PACKET_HEADROOM,
        }))
    }

    #[inline]
    pub fn as_u64(&self) -> u64 {
        self.ptr.as_ptr() as u64
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    #[inline]
    pub const fn headroom(&self) -> u32 {
        self.headroom
    }

    /// Reads an immutable packet slice at UMEM offset `addr` with length `len`.
    ///
    /// Returns `None` if `[addr, addr + len)` lies outside the UMEM mapping.
    ///
    /// # Safety
    /// Caller guarantees exclusive read access to `[addr, addr + len)` for the lifetime
    /// of the returned slice, with no concurrent kernel DMA or calls to [`Self::write_chunk`]
    /// overlapping that range.
    #[inline]
    pub unsafe fn slice(&self, addr: u64, len: u32) -> Option<&[u8]> {
        let start = usize::try_from(addr).ok()?;
        let end = start.checked_add(len as usize)?;
        if end > self.len {
            return None;
        }
        // SAFETY: Bounds checked against `self.len`, and caller guarantees exclusive read access.
        Some(unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().add(start), len as usize) })
    }

    /// Maximum frame byte length that fits after `headroom` inside a single chunk.
    #[inline]
    pub const fn max_frame_len(&self) -> usize {
        self.chunk_size.saturating_sub(self.headroom) as usize
    }

    /// Writes `frame` into the chunk starting at `base_addr` at offset `headroom`,
    /// returning the ready-to-transmit [`XdpDesc`].
    ///
    /// Returns `None` without modifying UMEM if `base_addr` is not aligned to
    /// `chunk_size`, `frame` is empty, `headroom + frame.len()` exceeds `chunk_size`,
    /// `frame.len()` exceeds `u32::MAX`, or `[base_addr, base_addr + chunk_size)` lies
    /// outside this UMEM mapping.
    ///
    /// # Safety
    /// Caller must hold exclusive access to `[base_addr, base_addr + chunk_size)` for
    /// the duration of this call (the chunk must not currently be owned by any kernel
    /// Fill/RX/TX/CQ ring or aliased by any live reference obtained from [`Self::slice`]).
    pub unsafe fn write_chunk(&self, base_addr: u64, frame: &[u8]) -> Option<XdpDesc> {
        let chunk_size = u64::from(self.chunk_size);
        if chunk_size == 0 || !base_addr.is_multiple_of(chunk_size) || frame.is_empty() {
            return None;
        }
        let len_u32 = u32::try_from(frame.len()).ok()?;
        let headroom = usize::try_from(self.headroom).ok()?;
        let chunk_end_rel = headroom.checked_add(frame.len())?;
        if chunk_end_rel > usize::try_from(self.chunk_size).ok()? {
            return None;
        }
        let base = usize::try_from(base_addr).ok()?;
        let chunk_end = base.checked_add(self.chunk_size as usize)?;
        if chunk_end > self.len {
            return None;
        }
        let start = base.checked_add(headroom)?;
        let addr = base_addr.checked_add(u64::from(self.headroom))?;
        // SAFETY:
        // - `base_addr` is aligned to `chunk_size` and `[base, base + chunk_size)` lies within
        //   `self.len`, so `[start, start + frame.len())` stays inside the live `mmap` region.
        // - `frame` is a valid readable slice of `frame.len()` bytes.
        // - Caller guarantees exclusive access to this chunk (no aliasing refs or kernel ownership).
        unsafe {
            ptr::copy_nonoverlapping(frame.as_ptr(), self.ptr.as_ptr().add(start), frame.len());
        }
        Some(XdpDesc {
            addr,
            len: len_u32,
            options: 0,
        })
    }
}

impl Drop for UmemRegion {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` come from a successful `mmap(2)` call in `allocate`.
        unsafe {
            let _ = libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len);
        }
    }
}

struct MmapGuard {
    ptr: NonNull<u8>,
    len: usize,
}

impl MmapGuard {
    fn into_raw(self) -> NonNull<u8> {
        let me = ManuallyDrop::new(self);
        me.ptr
    }
}

impl Drop for MmapGuard {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` come from a successful `mmap(2)` call.
        unsafe {
            let _ = libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len);
        }
    }
}

pub fn validate_ring_offsets(
    map_len: usize,
    offsets: libc::xdp_ring_offset,
    t_align: usize,
) -> io::Result<(usize, usize, usize, usize)> {
    let prod_off = usize::try_from(offsets.producer)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ring producer offset overflow"))?;
    let cons_off = usize::try_from(offsets.consumer)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ring consumer offset overflow"))?;
    let flags_off = usize::try_from(offsets.flags)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ring flags offset overflow"))?;
    let desc_off = usize::try_from(offsets.desc)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ring desc offset overflow"))?;
    let u32_align = std::mem::align_of::<AtomicU32>();
    let u32_size = size_of::<AtomicU32>();
    if !prod_off.is_multiple_of(u32_align)
        || !cons_off.is_multiple_of(u32_align)
        || !flags_off.is_multiple_of(u32_align)
        || !desc_off.is_multiple_of(t_align)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel ring mmap offsets are misaligned",
        ));
    }
    let word_in_bounds = |off: usize| off.checked_add(u32_size).is_some_and(|end| end <= map_len);
    if !word_in_bounds(prod_off)
        || !word_in_bounds(cons_off)
        || !word_in_bounds(flags_off)
        || desc_off > map_len
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel ring mmap offsets exceed mapped length",
        ));
    }
    Ok((prod_off, cons_off, flags_off, desc_off))
}

pub struct MmapRing<T: Copy> {
    map_ptr: NonNull<u8>,
    map_len: usize,
    mask: u32,
    pub size: u32,
    producer: *mut AtomicU32,
    consumer: *mut AtomicU32,
    flags: *const AtomicU32,
    desc: *mut T,
    cached_prod: u32,
    cached_cons: u32,
}

impl<T: Copy> std::fmt::Debug for MmapRing<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmapRing")
            .field("size", &self.size)
            .field("map_len", &self.map_len)
            .finish_non_exhaustive()
    }
}

// SAFETY: `MmapRing` exclusively owns its `mmap` region and is only driven by its owning worker.
unsafe impl<T: Copy> Send for MmapRing<T> {}

impl<T: Copy> MmapRing<T> {
    pub fn mmap_socket_ring(
        fd: RawFd,
        pgoff: u64,
        size: RingDepth,
        offsets: libc::xdp_ring_offset,
    ) -> io::Result<Self> {
        let size_u32 = size.get();
        let desc_off = usize::try_from(offsets.desc)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ring desc offset overflow"))?;
        let map_len = desc_off
            .checked_add(
                (size_u32 as usize)
                    .checked_mul(size_of::<T>())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "ring length overflow")
                    })?,
            )
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ring map_len overflow"))?;
        let (prod_off, cons_off, flags_off, desc_off) =
            validate_ring_offsets(map_len, offsets, std::mem::align_of::<T>())?;

        // SAFETY: `fd` is a valid `AF_XDP` socket with the corresponding ring already configured
        // via `setsockopt`, and `pgoff`/`map_len` match Linux `net/xdp/xsk.c`.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                fd,
                pgoff.cast_signed(),
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let guard = MmapGuard {
            ptr: NonNull::new(raw.cast::<u8>())
                .ok_or_else(|| io::Error::other("ring mmap returned null pointer"))?,
            len: map_len,
        };
        let base = guard.ptr.as_ptr();

        // SAFETY: `base` is page-aligned from `mmap(2)`, and all offsets returned by the kernel
        // via `getsockopt(XDP_MMAP_OFFSETS)` were validated for alignment and lie within `[0, map_len)`.
        #[expect(clippy::cast_ptr_alignment)]
        let producer = unsafe { base.add(prod_off) }.cast::<AtomicU32>();
        #[expect(clippy::cast_ptr_alignment)]
        let consumer = unsafe { base.add(cons_off) }.cast::<AtomicU32>();
        #[expect(clippy::cast_ptr_alignment)]
        let flags = unsafe { base.add(flags_off) }.cast::<AtomicU32>();
        let desc = unsafe { base.add(desc_off) }.cast::<T>();

        Ok(Self {
            map_ptr: guard.into_raw(),
            map_len,
            mask: size_u32 - 1,
            size: size_u32,
            producer,
            consumer,
            flags,
            desc,
            cached_prod: 0,
            cached_cons: 0,
        })
    }

    #[inline]
    pub fn needs_wakeup(&self) -> bool {
        fence(Ordering::SeqCst);
        // SAFETY: `self.flags` points to the kernel-mapped ring flags word for the lifetime of `self`.
        (unsafe { (*self.flags).load(Ordering::Relaxed) } & XDP_RING_NEED_WAKEUP) != 0
    }

    #[inline]
    pub fn prod_reserve(&mut self, n: u32) -> Option<u32> {
        let mut free = self
            .size
            .wrapping_sub(self.cached_prod.wrapping_sub(self.cached_cons));
        if free < n {
            // SAFETY: `self.consumer` points to the kernel-updated consumer cursor in the ring mmap.
            self.cached_cons = unsafe { (*self.consumer).load(Ordering::Acquire) };
            free = self
                .size
                .wrapping_sub(self.cached_prod.wrapping_sub(self.cached_cons));
            if free < n {
                return None;
            }
        }
        let start = self.cached_prod;
        self.cached_prod = start.wrapping_add(n);
        Some(start)
    }

    #[inline]
    pub fn prod_write(&mut self, idx: u32, val: T) {
        let slot = (idx & self.mask) as usize;
        // SAFETY: Caller obtained `idx` from `prod_reserve` prior to `prod_submit`, so kernel does
        // not read this slot until the Release store in `prod_submit`.
        unsafe {
            self.desc.add(slot).write(val);
        }
    }

    #[inline]
    pub fn prod_submit(&mut self, _n: u32) {
        // SAFETY: `self.producer` points to the kernel-mapped producer cursor.
        unsafe {
            (*self.producer).store(self.cached_prod, Ordering::Release);
        }
    }

    #[inline]
    pub fn prod_pending(&self) -> u32 {
        // SAFETY: `self.consumer` points to the kernel-mapped consumer cursor.
        let cons = unsafe { (*self.consumer).load(Ordering::Acquire) };
        self.cached_prod.wrapping_sub(cons)
    }

    #[inline]
    pub fn cons_peek(&mut self, max: u32) -> (u32, u32) {
        let mut avail = self.cached_prod.wrapping_sub(self.cached_cons);
        if avail < max {
            // SAFETY: `self.producer` points to the kernel-updated producer cursor in the ring mmap.
            self.cached_prod = unsafe { (*self.producer).load(Ordering::Acquire) };
            avail = self.cached_prod.wrapping_sub(self.cached_cons);
        }
        let n = avail.min(max);
        let start = self.cached_cons;
        (start, n)
    }

    #[inline]
    pub fn cons_read(&self, idx: u32) -> T {
        let slot = (idx & self.mask) as usize;
        // SAFETY: Caller obtained `idx` from `cons_peek` prior to `cons_release`.
        unsafe { self.desc.add(slot).read() }
    }

    #[inline]
    pub fn cons_release(&mut self, n: u32) {
        self.cached_cons = self.cached_cons.wrapping_add(n);
        // SAFETY: `self.consumer` points to the kernel-mapped consumer cursor.
        unsafe {
            (*self.consumer).store(self.cached_cons, Ordering::Release);
        }
    }
}

impl<T: Copy> Drop for MmapRing<T> {
    fn drop(&mut self) {
        // SAFETY: `self.map_ptr` and `self.map_len` come from a successful `mmap(2)` call.
        unsafe {
            let _ = libc::munmap(self.map_ptr.as_ptr().cast::<libc::c_void>(), self.map_len);
        }
    }
}
