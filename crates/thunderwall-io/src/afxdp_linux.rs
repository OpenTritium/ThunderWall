//! Linux `AF_XDP` live socket backend (`XDP_COPY` + `XDP_SHARED_UMEM` + `poll(2)`).
//!
//! Gated behind `#[cfg(all(target_os = "linux", feature = "afxdp"))]` so default
//! host builds stay zero-dependency and 100% safe Rust.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::io;
use std::mem::{ManuallyDrop, size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::{self, NonNull};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering, fence};

use crate::afxdp_abi::{
    AF_XDP, AfXdpConfig, SOL_XDP, SockaddrXdp, XDP_MMAP_OFFSETS, XDP_PACKET_HEADROOM,
    XDP_PGOFF_RX_RING, XDP_PGOFF_TX_RING, XDP_RING_NEED_WAKEUP, XDP_RX_RING, XDP_SHARED_UMEM,
    XDP_TX_RING, XDP_UMEM_COMPLETION_RING, XDP_UMEM_FILL_RING, XDP_UMEM_PGOFF_COMPLETION_RING,
    XDP_UMEM_PGOFF_FILL_RING, XDP_UMEM_REG, XDP_USE_NEED_WAKEUP, XdpDesc, XdpMmapOffsets,
    XdpRingOffset, XdpUmemReg,
};
use crate::poller::POLLIN_BIT;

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
    /// Allocates a page-aligned anonymous memory region for `cfg.umem_frames * cfg.chunk_size`.
    ///
    /// # Errors
    /// Returns [`io::Error`] if `cfg.validate()` fails, size overflows, or `mmap(2)` fails.
    pub fn allocate(cfg: &AfXdpConfig) -> io::Result<Arc<Self>> {
        cfg.validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let len = usize::try_from(cfg.umem_frames)
            .ok()
            .and_then(|n| n.checked_mul(cfg.chunk_size as usize))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "UMEM size overflow"))?;

        // SAFETY: `mmap` with `MAP_ANONYMOUS | MAP_PRIVATE` allocates zero-filled page-aligned
        // memory of length `len` (> 0 because `cfg.validate()` enforces non-zero frames and chunk size).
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
            chunk_size: cfg.chunk_size,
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

fn validate_ring_offsets(
    size: u32,
    map_len: usize,
    offsets: XdpRingOffset,
    t_align: usize,
) -> io::Result<(usize, usize, usize, usize)> {
    if size == 0 || !size.is_power_of_two() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ring size must be a non-zero power of two",
        ));
    }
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

struct MmapRing<T: Copy> {
    map_ptr: NonNull<u8>,
    map_len: usize,
    mask: u32,
    size: u32,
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
    fn mmap_socket_ring(
        fd: RawFd,
        pgoff: u64,
        size: u32,
        offsets: XdpRingOffset,
    ) -> io::Result<Self> {
        let desc_off = usize::try_from(offsets.desc)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ring desc offset overflow"))?;
        let map_len = desc_off
            .checked_add((size as usize).checked_mul(size_of::<T>()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "ring length overflow")
            })?)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ring map_len overflow"))?;
        let (prod_off, cons_off, flags_off, desc_off) =
            validate_ring_offsets(size, map_len, offsets, std::mem::align_of::<T>())?;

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
            mask: size - 1,
            size,
            producer,
            consumer,
            flags,
            desc,
            cached_prod: 0,
            cached_cons: 0,
        })
    }

    #[inline]
    fn needs_wakeup(&self) -> bool {
        fence(Ordering::SeqCst);
        // SAFETY: `self.flags` points to the kernel-mapped ring flags word for the lifetime of `self`.
        (unsafe { (*self.flags).load(Ordering::Relaxed) } & XDP_RING_NEED_WAKEUP) != 0
    }

    #[inline]
    fn prod_reserve(&mut self, n: u32) -> Option<u32> {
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
    fn prod_write(&mut self, idx: u32, val: T) {
        let slot = (idx & self.mask) as usize;
        // SAFETY: Caller obtained `idx` from `prod_reserve` prior to `prod_submit`, so kernel does
        // not read this slot until the Release store in `prod_submit`.
        unsafe {
            self.desc.add(slot).write(val);
        }
    }

    #[inline]
    fn prod_submit(&mut self, _n: u32) {
        // SAFETY: `self.producer` points to the kernel-mapped producer cursor.
        unsafe {
            (*self.producer).store(self.cached_prod, Ordering::Release);
        }
    }

    #[inline]
    fn prod_pending(&self) -> u32 {
        // SAFETY: `self.consumer` points to the kernel-mapped consumer cursor.
        let cons = unsafe { (*self.consumer).load(Ordering::Acquire) };
        self.cached_prod.wrapping_sub(cons)
    }

    #[inline]
    fn cons_peek(&mut self, max: u32) -> (u32, u32) {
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
    fn cons_read(&self, idx: u32) -> T {
        let slot = (idx & self.mask) as usize;
        // SAFETY: Caller obtained `idx` from `cons_peek` prior to `cons_release`.
        unsafe { self.desc.add(slot).read() }
    }

    #[inline]
    fn cons_release(&mut self, n: u32) {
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

/// Bound Linux `AF_XDP` socket with dedicated Fill/Completion/RX/TX rings.
#[derive(Debug)]
pub struct AfXdpSocket {
    fd: OwnedFd,
    ifindex: u32,
    queue_id: u32,
    umem: Arc<UmemRegion>,
    fill: MmapRing<u64>,
    comp: MmapRing<u64>,
    rx: MmapRing<XdpDesc>,
    tx: MmapRing<XdpDesc>,
}

impl AfXdpSocket {
    /// Creates and binds an `AF_XDP` socket on `(ifname, queue_id)`.
    ///
    /// Pass `shared_umem_fd = None` for the primary socket owning `umem` registration,
    /// and `Some(primary.raw_fd())` for peer sockets sharing the same [`UmemRegion`]
    /// via `XDP_SHARED_UMEM`. Note that Linux 5.10+ requires per-socket Fill and
    /// Completion rings when binding distinct `(ifindex, queue_id)` pairs.
    ///
    /// # Errors
    /// Returns [`io::Error`] if interface lookup, socket creation, `setsockopt`, `mmap`, or `bind` fails.
    pub fn bind(
        ifname: &str,
        queue_id: u32,
        cfg: &AfXdpConfig,
        umem: Arc<UmemRegion>,
        shared_umem_fd: Option<RawFd>,
    ) -> io::Result<Self> {
        cfg.validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let ifindex = if_nametoindex(ifname)?;

        // SAFETY: Standard POSIX socket creation for `AF_XDP`.
        let raw_fd = unsafe { libc::socket(AF_XDP, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_fd` is newly created and owned exclusively by `fd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let sock_fd = fd.as_raw_fd();

        let tag = if shared_umem_fd.is_some() {
            "shared"
        } else {
            "primary"
        };
        if shared_umem_fd.is_none() {
            let reg = XdpUmemReg {
                addr: umem.as_u64(),
                len: umem.len() as u64,
                chunk_size: umem.chunk_size(),
                headroom: umem.headroom(),
                flags: 0,
                tx_metadata_len: 0,
            };
            setsockopt(sock_fd, XDP_UMEM_REG, &reg)
                .map_err(|e| io::Error::new(e.kind(), format!("{tag} XDP_UMEM_REG: {e}")))?;
        }

        let depth = cfg.ring_depth;
        setsockopt(sock_fd, XDP_UMEM_FILL_RING, &depth)
            .map_err(|e| io::Error::new(e.kind(), format!("{tag} XDP_UMEM_FILL_RING: {e}")))?;
        setsockopt(sock_fd, XDP_UMEM_COMPLETION_RING, &depth).map_err(|e| {
            io::Error::new(e.kind(), format!("{tag} XDP_UMEM_COMPLETION_RING: {e}"))
        })?;
        setsockopt(sock_fd, XDP_RX_RING, &depth)
            .map_err(|e| io::Error::new(e.kind(), format!("{tag} XDP_RX_RING: {e}")))?;
        setsockopt(sock_fd, XDP_TX_RING, &depth)
            .map_err(|e| io::Error::new(e.kind(), format!("{tag} XDP_TX_RING: {e}")))?;

        let offsets = getsockopt_mmap_offsets(sock_fd)
            .map_err(|e| io::Error::new(e.kind(), format!("{tag} XDP_MMAP_OFFSETS: {e}")))?;
        let fill = MmapRing::mmap_socket_ring(sock_fd, XDP_UMEM_PGOFF_FILL_RING, depth, offsets.fr)
            .map_err(|e| io::Error::new(e.kind(), format!("{tag} mmap fill: {e}")))?;
        let comp =
            MmapRing::mmap_socket_ring(sock_fd, XDP_UMEM_PGOFF_COMPLETION_RING, depth, offsets.cr)
                .map_err(|e| io::Error::new(e.kind(), format!("{tag} mmap comp: {e}")))?;
        let rx = MmapRing::mmap_socket_ring(sock_fd, XDP_PGOFF_RX_RING, depth, offsets.rx)
            .map_err(|e| io::Error::new(e.kind(), format!("{tag} mmap rx: {e}")))?;
        let tx = MmapRing::mmap_socket_ring(sock_fd, XDP_PGOFF_TX_RING, depth, offsets.tx)
            .map_err(|e| io::Error::new(e.kind(), format!("{tag} mmap tx: {e}")))?;

        // On Linux 6.12 `net/xdp/xsk.c`, `XDP_SHARED_UMEM` inherits copy/need-wakeup mode
        // from the primary socket and rejects `XDP_COPY` or `XDP_USE_NEED_WAKEUP` with EINVAL.
        let (flags, umem_fd_arg) = if let Some(primary_fd) = shared_umem_fd {
            (XDP_SHARED_UMEM, primary_fd.cast_unsigned())
        } else {
            (cfg.bind_mode.sxdp_flag() | XDP_USE_NEED_WAKEUP, 0)
        };
        let addr = SockaddrXdp::new(flags, ifindex, queue_id, umem_fd_arg);
        // SAFETY: `addr` is a properly initialized `struct sockaddr_xdp` matching kernel ABI.
        let rc = unsafe {
            libc::bind(
                sock_fd,
                (&raw const addr).cast::<libc::sockaddr>(),
                libc::socklen_t::try_from(size_of::<SockaddrXdp>())
                    .map_err(|_| io::Error::other("sockaddr size overflow"))?,
            )
        };
        if rc != 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "{tag} bind(ifname={ifname}, ifidx={ifindex}, q={queue_id}, flags=0x{flags:x}, shared={umem_fd_arg}): {e}"
                ),
            ));
        }

        Ok(Self {
            fd,
            ifindex,
            queue_id,
            umem,
            fill,
            comp,
            rx,
            tx,
        })
    }

    #[inline]
    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    #[inline]
    pub const fn ifindex(&self) -> u32 {
        self.ifindex
    }

    #[inline]
    pub const fn queue_id(&self) -> u32 {
        self.queue_id
    }

    #[inline]
    pub fn umem(&self) -> &UmemRegion {
        &self.umem
    }

    /// Pushes up to `addrs.len()` frame base addresses into the kernel Fill Queue.
    pub fn fill_push(&mut self, addrs: &[u64]) -> usize {
        let mut pushed = 0usize;
        let Ok(want) = u32::try_from(addrs.len()) else {
            return 0;
        };
        if want == 0 {
            return 0;
        }
        // Push greedily down to available ring space.
        let Some(start) = self.fill.prod_reserve(want) else {
            for &addr in addrs {
                let Some(idx) = self.fill.prod_reserve(1) else {
                    break;
                };
                self.fill.prod_write(idx, addr);
                pushed += 1;
            }
            if pushed > 0 {
                self.fill.prod_submit(pushed as u32);
            }
            return pushed;
        };
        for (i, &addr) in addrs.iter().enumerate() {
            self.fill.prod_write(start.wrapping_add(i as u32), addr);
        }
        self.fill.prod_submit(want);
        addrs.len()
    }

    /// Wakes the kernel RX refill path if `XDP_RING_NEED_WAKEUP` is set on the Fill ring.
    pub fn wakeup_rx_if_needed(&self) {
        if self.fill.needs_wakeup() {
            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: POLLIN_BIT,
                revents: 0,
            };
            // SAFETY: Single valid `pollfd` with non-blocking timeout `0`.
            unsafe {
                let _ = libc::poll(&raw mut pfd, 1, 0);
            }
        }
    }

    /// Drains up to `out.len()` completed frame addresses from the Completion Queue.
    pub fn drain_completion(&mut self, out: &mut [u64]) -> usize {
        let max = u32::try_from(out.len()).unwrap_or(u32::MAX);
        let (start, n) = self.comp.cons_peek(max);
        for (i, slot) in out.iter_mut().take(n as usize).enumerate() {
            *slot = self.comp.cons_read(start.wrapping_add(i as u32));
        }
        if n > 0 {
            self.comp.cons_release(n);
        }
        n as usize
    }

    /// Receives up to `out.len()` descriptors from the RX ring.
    pub fn rx_burst(&mut self, out: &mut [XdpDesc]) -> usize {
        let max = u32::try_from(out.len()).unwrap_or(u32::MAX);
        let (start, n) = self.rx.cons_peek(max);
        for (i, slot) in out.iter_mut().take(n as usize).enumerate() {
            *slot = self.rx.cons_read(start.wrapping_add(i as u32));
        }
        if n > 0 {
            self.rx.cons_release(n);
        }
        n as usize
    }

    /// Enqueues a single TX descriptor onto the TX ring. Returns `false` if the ring is full.
    pub fn tx_enqueue(&mut self, desc: XdpDesc) -> bool {
        let Some(idx) = self.tx.prod_reserve(1) else {
            return false;
        };
        self.tx.prod_write(idx, desc);
        self.tx.prod_submit(1);
        true
    }

    /// Atomically reserves and enqueues all descriptors in `descs` onto the TX ring.
    ///
    /// Returns `false` without enqueuing any descriptor if fewer than `descs.len()` slots are
    /// currently available.
    pub fn tx_enqueue_batch(&mut self, descs: &[XdpDesc]) -> bool {
        if descs.is_empty() {
            return true;
        }
        let Ok(count) = u32::try_from(descs.len()) else {
            return false;
        };
        let Some(start) = self.tx.prod_reserve(count) else {
            return false;
        };
        for (i, &desc) in descs.iter().enumerate() {
            self.tx.prod_write(start.wrapping_add(i as u32), desc);
        }
        self.tx.prod_submit(count);
        true
    }

    /// Returns `true` when the TX ring cannot currently accept another descriptor.
    pub fn tx_is_full(&mut self) -> bool {
        let avail = self.tx.size.wrapping_sub(self.tx.prod_pending());
        avail == 0
    }

    /// Kicks the kernel TX path when `XDP_RING_NEED_WAKEUP` is set and descriptors are pending.
    pub fn wakeup_tx_if_needed(&self) {
        if self.tx.needs_wakeup() && self.tx.prod_pending() > 0 {
            // SAFETY: Non-blocking zero-length `sendto` wakes the kernel `AF_XDP` TX worker.
            unsafe {
                let _ = libc::sendto(
                    self.fd.as_raw_fd(),
                    ptr::null(),
                    0,
                    libc::MSG_DONTWAIT,
                    ptr::null(),
                    0,
                );
            }
        }
    }
}

/// Resolves a network interface name to its kernel `ifindex`.
///
/// # Errors
/// Returns [`io::Error`] if `ifname` contains an interior NUL byte or does not exist.
pub fn if_nametoindex(ifname: &str) -> io::Result<u32> {
    let c_name = CString::new(ifname)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
    // SAFETY: `c_name` is a valid NUL-terminated string.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(idx)
}

const _: () = assert!(
    libc::IFF_PROMISC >= 0 && libc::IFF_PROMISC <= libc::c_short::MAX as libc::c_int,
    "IFF_PROMISC must fit in libc::c_short"
);

fn promisc_transition(orig_flags: libc::c_short, enable: bool) -> (libc::c_short, bool) {
    let promisc_bit = libc::IFF_PROMISC as libc::c_short;
    let is_set = (orig_flags & promisc_bit) != 0;
    if enable {
        if is_set {
            (orig_flags, false)
        } else {
            (orig_flags | promisc_bit, true)
        }
    } else if is_set {
        (orig_flags & !promisc_bit, true)
    } else {
        (orig_flags, false)
    }
}

fn validate_iface_name(iface: &str) -> io::Result<CString> {
    if iface.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name must not be empty",
        ));
    }
    if iface.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "interface name length {} must be less than IFNAMSIZ ({})",
                iface.len(),
                libc::IFNAMSIZ
            ),
        ));
    }
    CString::new(iface).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name contains interior NUL byte",
        )
    })
}

fn open_ioctl_socket() -> io::Result<OwnedFd> {
    // SAFETY: Standard POSIX datagram socket used solely for `SIOCGIFFLAGS`/`SIOCSIFFLAGS`.
    let raw_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is newly created and owned exclusively by the returned `OwnedFd`.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

fn make_ifreq(c_iface: &CString) -> libc::ifreq {
    // SAFETY: `libc::ifreq` is plain-old-data and zero-initialization is valid for all fields.
    let mut req: libc::ifreq = unsafe { zeroed() };
    let bytes = c_iface.as_bytes_with_nul();
    debug_assert!(bytes.len() <= req.ifr_name.len());
    // SAFETY: `validate_iface_name` ensures `bytes.len() <= libc::IFNAMSIZ`, and `req.ifr_name`
    // is a freshly zeroed non-overlapping byte buffer of length `libc::IFNAMSIZ`.
    unsafe {
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            req.ifr_name.as_mut_ptr().cast::<u8>(),
            bytes.len(),
        );
    }
    req
}

fn get_iface_flags(fd: RawFd, c_iface: &CString) -> io::Result<libc::c_short> {
    let mut req = make_ifreq(c_iface);
    // SAFETY: `fd` is a valid socket descriptor and `req` carries a NUL-terminated interface name.
    let rc = unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS, &raw mut req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful `SIOCGIFFLAGS` call initializes `req.ifr_ifru.ifru_flags`.
    Ok(unsafe { req.ifr_ifru.ifru_flags })
}

fn set_iface_flags(fd: RawFd, c_iface: &CString, flags: libc::c_short) -> io::Result<()> {
    let mut req = make_ifreq(c_iface);
    req.ifr_ifru.ifru_flags = flags;
    // SAFETY: `fd` is a valid socket descriptor and `req` carries a NUL-terminated interface name
    // with `ifru_flags` initialized for `SIOCSIFFLAGS`.
    let rc = unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS, &raw mut req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Reads the configured L3 MTU of network interface `iface` via `SIOCGIFMTU`.
///
/// # Errors
/// Returns [`io::Error`] with [`io::ErrorKind::InvalidInput`] if `iface` is invalid, or the OS
/// error if socket creation, `SIOCGIFMTU`, or the returned MTU value is invalid.
pub fn iface_mtu(iface: &str) -> io::Result<u32> {
    let c_iface = validate_iface_name(iface)?;
    let fd = open_ioctl_socket()?;
    let mut req = make_ifreq(&c_iface);
    // SAFETY: `fd` is a valid socket descriptor and `req` carries a NUL-terminated interface name.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFMTU, &raw mut req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful `SIOCGIFMTU` call initializes `req.ifr_ifru.ifru_mtu`.
    let mtu = unsafe { req.ifr_ifru.ifru_mtu };
    u32::try_from(mtu)
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| io::Error::other(format!("invalid MTU {mtu} reported for '{iface}'")))
}

/// Returns `true` if `IFF_PROMISC` is currently enabled on `iface`.
///
/// # Errors
/// Returns [`io::Error`] with [`io::ErrorKind::InvalidInput`] if `iface` is empty, contains an
/// interior NUL byte, or has length `>= IFNAMSIZ`, or the OS error if socket creation or
/// `SIOCGIFFLAGS` fails.
pub fn is_promisc(iface: &str) -> io::Result<bool> {
    let c_iface = validate_iface_name(iface)?;
    let fd = open_ioctl_socket()?;
    let flags = get_iface_flags(fd.as_raw_fd(), &c_iface)?;
    Ok((flags & (libc::IFF_PROMISC as libc::c_short)) != 0)
}

/// RAII guard that enables `IFF_PROMISC` on a network interface and clears only that bit on
/// restore or drop unless disarmed.
#[derive(Debug)]
pub struct PromiscGuard {
    iface: CString,
    changed: bool,
    disarmed: bool,
}

impl PromiscGuard {
    /// Ensures `IFF_PROMISC` is set on `iface`, recording whether this call enabled it.
    ///
    /// # Errors
    /// Returns [`io::Error`] with [`io::ErrorKind::InvalidInput`] if `iface` is invalid, or the
    /// OS error if socket creation, `SIOCGIFFLAGS`, or `SIOCSIFFLAGS` fails.
    pub fn enable(iface: &str) -> io::Result<Self> {
        let c_iface = validate_iface_name(iface)?;
        let fd = open_ioctl_socket()?;
        let orig_flags = get_iface_flags(fd.as_raw_fd(), &c_iface)?;
        let (new_flags, changed) = promisc_transition(orig_flags, true);
        if changed {
            set_iface_flags(fd.as_raw_fd(), &c_iface, new_flags)?;
        }
        Ok(Self {
            iface: c_iface,
            changed,
            disarmed: false,
        })
    }

    /// Returns `true` if `IFF_PROMISC` was already enabled before [`Self::enable`] ran.
    pub const fn was_already_promisc(&self) -> bool {
        !self.changed
    }

    /// Returns `true` if [`Self::enable`] turned on `IFF_PROMISC`.
    pub const fn changed(&self) -> bool {
        self.changed
    }

    /// Prevents [`Self::restore`] and [`Drop`] from clearing `IFF_PROMISC`.
    pub fn disarm(&mut self) {
        self.disarmed = true;
    }

    /// Re-reads current interface flags and clears only `IFF_PROMISC` if this guard enabled it
    /// and has not been disarmed.
    ///
    /// # Errors
    /// Returns [`io::Error`] if socket creation, `SIOCGIFFLAGS`, or `SIOCSIFFLAGS` fails.
    pub fn restore(mut self) -> io::Result<()> {
        self.restore_inner()
    }

    fn restore_inner(&mut self) -> io::Result<()> {
        if !self.changed || self.disarmed {
            return Ok(());
        }
        let fd = open_ioctl_socket()?;
        let cur_flags = get_iface_flags(fd.as_raw_fd(), &self.iface)?;
        let (new_flags, need_write) = promisc_transition(cur_flags, false);
        if need_write {
            set_iface_flags(fd.as_raw_fd(), &self.iface, new_flags)?;
        }
        self.disarmed = true;
        Ok(())
    }
}

impl Drop for PromiscGuard {
    fn drop(&mut self) {
        let _ = self.restore_inner();
    }
}

/// Blocks on `poll(2)` for one or more `AF_XDP` socket file descriptors.
///
/// # Errors
/// Returns [`io::Error`] if `poll(2)` fails with an error other than `EINTR`.
pub fn poll_fds(fds: &[(RawFd, i16)], timeout_ms: i32) -> io::Result<usize> {
    const STACK_CAP: usize = 8;
    let mut stack = [libc::pollfd {
        fd: -1,
        events: 0,
        revents: 0,
    }; STACK_CAP];
    let mut heap = Vec::new();
    let pfds: &mut [libc::pollfd] = if fds.len() <= STACK_CAP {
        for (dst, &(fd, events)) in stack.iter_mut().zip(fds) {
            dst.fd = fd;
            dst.events = events;
        }
        &mut stack[..fds.len()]
    } else {
        heap.reserve(fds.len());
        heap.extend(fds.iter().map(|&(fd, events)| libc::pollfd {
            fd,
            events,
            revents: 0,
        }));
        heap.as_mut_slice()
    };
    // SAFETY: `pfds` is a valid contiguous buffer of `pollfd` entries matching `pfds.len()`.
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(0);
        }
        return Err(err);
    }
    Ok(rc.cast_unsigned() as usize)
}

/// Reads `CLOCK_MONOTONIC` nanoseconds matching kernel `bpf_ktime_get_ns()`.
///
/// # Errors
/// Returns [`io::Error`] if `clock_gettime(CLOCK_MONOTONIC)` fails.
pub fn clock_monotonic_ns() -> io::Result<u64> {
    // SAFETY: `timespec` is plain-old-data initialized by `clock_gettime`.
    let mut ts: libc::timespec = unsafe { zeroed() };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let sec = u64::try_from(ts.tv_sec)
        .map_err(|_| io::Error::other("negative CLOCK_MONOTONIC seconds"))?;
    let nsec = u64::try_from(ts.tv_nsec)
        .map_err(|_| io::Error::other("negative CLOCK_MONOTONIC nanoseconds"))?;
    Ok(sec.saturating_mul(1_000_000_000).saturating_add(nsec))
}

fn cpu_set_capacity() -> Result<usize, String> {
    usize::try_from(libc::CPU_SETSIZE)
        .map_err(|_| format!("invalid libc::CPU_SETSIZE ({})", libc::CPU_SETSIZE))
}

fn parse_cpu_id(raw: &str, max_cpus: usize) -> Result<usize, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid CPU ID '{raw}'"));
    }
    let cpu = raw
        .parse::<usize>()
        .map_err(|_| format!("CPU ID '{raw}' overflows usize"))?;
    if cpu >= max_cpus {
        return Err(format!("CPU {cpu} exceeds CPU_SETSIZE ({max_cpus})"));
    }
    Ok(cpu)
}

/// Parses a comma-separated list of CPU IDs and inclusive `start-end` ranges.
///
/// Whitespace around the list, tokens, and range bounds is trimmed. Duplicate CPUs,
/// inverted ranges, empty tokens, non-digit characters, and CPUs `>= libc::CPU_SETSIZE`
/// are rejected.
///
/// # Errors
/// Returns an error message describing the malformed token, duplicate CPU, inverted range,
/// or out-of-range CPU ID.
pub fn parse_cpu_list(spec: &str) -> Result<Vec<usize>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("CPU list must not be empty".to_owned());
    }
    let max_cpus = cpu_set_capacity()?;
    let mut cpus = Vec::new();
    let mut seen = BTreeSet::new();

    for raw_token in trimmed.split(',') {
        let token = raw_token.trim();
        if token.is_empty() {
            return Err(format!("empty token in CPU list '{spec}'"));
        }
        if let Some((start_raw, end_raw)) = token.split_once('-') {
            let start = parse_cpu_id(start_raw.trim(), max_cpus)?;
            let end = parse_cpu_id(end_raw.trim(), max_cpus)?;
            if start > end {
                return Err(format!("inverted CPU range '{token}'"));
            }
            for cpu in start..=end {
                if !seen.insert(cpu) {
                    return Err(format!("duplicate CPU {cpu} in CPU list '{spec}'"));
                }
                cpus.push(cpu);
            }
        } else {
            let cpu = parse_cpu_id(token, max_cpus)?;
            if !seen.insert(cpu) {
                return Err(format!("duplicate CPU {cpu} in CPU list '{spec}'"));
            }
            cpus.push(cpu);
        }
    }

    Ok(cpus)
}

/// Returns all CPUs currently permitted for the calling thread via `sched_getaffinity(2)`.
///
/// # Errors
/// Returns [`io::Error`] if `libc::CPU_SETSIZE` is invalid or `sched_getaffinity(2)` fails.
pub fn current_thread_allowed_cpus() -> io::Result<Vec<usize>> {
    let max_cpus = cpu_set_capacity().map_err(io::Error::other)?;
    // SAFETY: `libc::cpu_set_t` is plain-old-data and zero-initialization is valid.
    let mut set: libc::cpu_set_t = unsafe { zeroed() };
    // SAFETY: PID `0` targets the calling thread and `set` is writable for `size_of::<cpu_set_t>()`.
    let rc = unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &raw mut set) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut allowed = Vec::new();
    for cpu in 0..max_cpus {
        // SAFETY: `cpu < max_cpus == libc::CPU_SETSIZE` and `set` was initialized by `sched_getaffinity`.
        if unsafe { libc::CPU_ISSET(cpu, &set) } {
            allowed.push(cpu);
        }
    }
    Ok(allowed)
}

/// Pins the calling thread to a single logical `cpu` via `sched_setaffinity(2)`.
///
/// # Errors
/// Returns [`io::ErrorKind::InvalidInput`] if `cpu >= libc::CPU_SETSIZE`, or the OS error
/// if `sched_setaffinity(2)` fails.
pub fn pin_current_thread(cpu: usize) -> io::Result<()> {
    let max_cpus = cpu_set_capacity().map_err(io::Error::other)?;
    if cpu >= max_cpus {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("CPU {cpu} exceeds CPU_SETSIZE ({max_cpus})"),
        ));
    }
    // SAFETY: `libc::cpu_set_t` is plain-old-data and zero-initialization produces an empty set.
    let mut set: libc::cpu_set_t = unsafe { zeroed() };
    // SAFETY: `cpu < max_cpus == libc::CPU_SETSIZE` and `set` is uniquely owned and zero-initialized.
    unsafe {
        libc::CPU_SET(cpu, &mut set);
    }
    // SAFETY: PID `0` targets the calling thread and `set` is readable for `size_of::<cpu_set_t>()`.
    let rc = unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &raw const set) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn setsockopt<T>(fd: RawFd, optname: i32, val: &T) -> io::Result<()> {
    let len = libc::socklen_t::try_from(size_of::<T>())
        .map_err(|_| io::Error::other("setsockopt value size overflow"))?;
    // SAFETY: `val` points to `size_of::<T>()` readable bytes matching the `SOL_XDP` option type.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            SOL_XDP,
            optname,
            ptr::from_ref(val).cast::<libc::c_void>(),
            len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn getsockopt_mmap_offsets(fd: RawFd) -> io::Result<XdpMmapOffsets> {
    // SAFETY: `XdpMmapOffsets` is plain-old-data matching Linux 6.6+ `struct xdp_mmap_offsets`.
    let mut offsets: XdpMmapOffsets = unsafe { zeroed() };
    let mut len = libc::socklen_t::try_from(size_of::<XdpMmapOffsets>())
        .map_err(|_| io::Error::other("mmap offsets size overflow"))?;
    // SAFETY: `offsets` is writable for `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_XDP,
            XDP_MMAP_OFFSETS,
            (&raw mut offsets).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(len).ok() != Some(size_of::<XdpMmapOffsets>()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected XDP_MMAP_OFFSETS length: got {len}, expected {}",
                size_of::<XdpMmapOffsets>()
            ),
        ));
    }
    Ok(offsets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::umem::FramePool;

    fn test_config() -> AfXdpConfig {
        AfXdpConfig {
            ring_depth: 64,
            total_rx_rings: 1,
            umem_frames: 256,
            ..AfXdpConfig::default()
        }
    }

    #[test]
    fn write_chunk_roundtrips_at_headroom_and_returns_valid_desc() {
        let cfg = test_config();
        let umem = UmemRegion::allocate(&cfg).expect("allocate anonymous UMEM");
        let mut pool = FramePool::new(cfg.umem_frames as usize, u64::from(cfg.chunk_size))
            .expect("valid frame pool");

        let headroom = umem.headroom();
        assert_eq!(umem.max_frame_len(), (cfg.chunk_size - headroom) as usize);

        let base = pool.alloc().expect("first chunk");
        let frame: Vec<u8> = (0u8..96).collect();
        // SAFETY: `base` was freshly allocated from the sole `FramePool` and is not shared with any ring.
        let desc = unsafe { umem.write_chunk(base, &frame) }.expect("valid write");

        assert_eq!(desc.addr, base + u64::from(headroom));
        assert_eq!(desc.len, 96);
        assert_eq!(desc.options, 0);
        // SAFETY: `umem` is uniquely owned by this test with no kernel rings or concurrent writers.
        unsafe {
            assert_eq!(umem.slice(desc.addr, desc.len), Some(frame.as_slice()));
            assert_eq!(
                umem.slice(base, headroom),
                Some(vec![0u8; headroom as usize].as_slice())
            );
        }

        let base2 = pool.alloc().expect("second chunk");
        let max_frame = vec![0x5Au8; umem.max_frame_len()];
        // SAFETY: `base2` is freshly allocated and disjoint from `base`.
        let desc2 = unsafe { umem.write_chunk(base2, &max_frame) }.expect("max-length write");
        assert_eq!(desc2.addr, base2 + u64::from(headroom));
        assert_eq!(desc2.len, cfg.chunk_size - headroom);
        assert_eq!(desc2.options, 0);
        // SAFETY: `umem` is uniquely owned by this test with no kernel rings or concurrent writers.
        assert_eq!(
            unsafe { umem.slice(desc2.addr, desc2.len) },
            Some(max_frame.as_slice())
        );

        assert_eq!(pool.release_cq_addr(desc.addr), Ok(()));
        assert_eq!(pool.release_cq_addr(desc2.addr), Ok(()));
        assert_eq!(pool.alloc(), Some(base2));
        assert_eq!(pool.alloc(), Some(base));
    }

    #[test]
    fn write_chunk_rejects_empty_oversize_unaligned_and_oob() {
        let cfg = test_config();
        let umem = UmemRegion::allocate(&cfg).expect("allocate anonymous UMEM");
        let headroom = umem.headroom();
        let sentinel = [0xA5u8; 32];

        // SAFETY: `umem` is uniquely owned by this test with no kernel rings attached.
        let seed = unsafe { umem.write_chunk(0, &sentinel) }.expect("seed chunk 0");
        // SAFETY: `umem` is uniquely owned by this test with no kernel rings or concurrent writers.
        assert_eq!(
            unsafe { umem.slice(seed.addr, seed.len) },
            Some(sentinel.as_slice())
        );

        let oversize = vec![0xCCu8; umem.max_frame_len() + 1];
        let valid = [0x11u8; 64];

        // SAFETY: `umem` is uniquely owned by this test with no kernel rings attached.
        unsafe {
            assert_eq!(umem.write_chunk(0, &[]), None);
            assert_eq!(umem.write_chunk(0, &oversize), None);
            assert_eq!(umem.write_chunk(u64::from(headroom), &valid), None);
            assert_eq!(umem.write_chunk(umem.len() as u64, &valid), None);
            assert_eq!(umem.write_chunk(u64::MAX, &valid), None);
        }

        // Rejected calls must leave existing data and headroom untouched.
        // SAFETY: `umem` is uniquely owned by this test with no kernel rings or concurrent writers.
        unsafe {
            assert_eq!(umem.slice(seed.addr, seed.len), Some(sentinel.as_slice()));
            assert_eq!(
                umem.slice(0, headroom),
                Some(vec![0u8; headroom as usize].as_slice())
            );
        }
    }

    #[test]
    fn promisc_transition_sets_clears_and_preserves_unrelated_flags() {
        let up = libc::IFF_UP as libc::c_short;
        let running = libc::IFF_RUNNING as libc::c_short;
        let promisc = libc::IFF_PROMISC as libc::c_short;
        let high_bit = 0x8000_u16.cast_signed();
        let base = up | running | high_bit;

        assert_eq!(promisc_transition(base, true), (base | promisc, true));
        assert_eq!(
            promisc_transition(base | promisc, true),
            (base | promisc, false)
        );
        assert_eq!(promisc_transition(base | promisc, false), (base, true));
        assert_eq!(promisc_transition(base, false), (base, false));
    }

    #[test]
    fn validate_iface_name_enforces_empty_nul_and_ifnamsiz() {
        assert_eq!(
            validate_iface_name("").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            validate_iface_name("eth0\0x").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let too_long = "a".repeat(libc::IFNAMSIZ);
        assert_eq!(
            validate_iface_name(&too_long).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let max_valid = "a".repeat(libc::IFNAMSIZ - 1);
        let c_name = validate_iface_name(&max_valid).expect("15-byte iface name must succeed");
        assert_eq!(c_name.to_str().unwrap(), max_valid);
        assert_eq!(c_name.as_bytes_with_nul().len(), libc::IFNAMSIZ);
    }

    #[test]
    fn promisc_queries_reject_invalid_and_missing_interfaces() {
        let too_long = "x".repeat(libc::IFNAMSIZ);
        for bad in ["", "eth0\0x", too_long.as_str()] {
            assert_eq!(
                is_promisc(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                PromiscGuard::enable(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }

        let err_get = is_promisc("tw_no_such_nic0").unwrap_err();
        assert_eq!(err_get.raw_os_error(), Some(libc::ENODEV));
        let err_enable = PromiscGuard::enable("tw_no_such_nic0").unwrap_err();
        assert_eq!(err_enable.raw_os_error(), Some(libc::ENODEV));
    }

    struct AffinityGuard {
        original: libc::cpu_set_t,
    }

    impl AffinityGuard {
        fn capture() -> io::Result<Self> {
            // SAFETY: `libc::cpu_set_t` is plain-old-data and zero-initialization is valid.
            let mut original: libc::cpu_set_t = unsafe { zeroed() };
            // SAFETY: PID `0` targets the calling thread and `original` is writable.
            let rc = unsafe {
                libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &raw mut original)
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { original })
        }
    }

    impl Drop for AffinityGuard {
        fn drop(&mut self) {
            // SAFETY: `original` was populated by `sched_getaffinity` for this thread.
            let _ = unsafe {
                libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &raw const self.original)
            };
        }
    }

    #[test]
    fn parse_cpu_list_accepts_valid_specs() {
        assert_eq!(parse_cpu_list("0"), Ok(vec![0]));
        assert_eq!(parse_cpu_list("0,2,4"), Ok(vec![0, 2, 4]));
        assert_eq!(parse_cpu_list("1-3"), Ok(vec![1, 2, 3]));
        assert_eq!(parse_cpu_list(" 0 , 2-3 "), Ok(vec![0, 2, 3]));
        assert_eq!(parse_cpu_list("2-2"), Ok(vec![2]));
        assert_eq!(parse_cpu_list("4,1-2"), Ok(vec![4, 1, 2]));
    }

    #[test]
    fn parse_cpu_list_rejects_invalid_specs() {
        let max_cpus = cpu_set_capacity().expect("valid CPU_SETSIZE");
        let oob_single = max_cpus.to_string();
        let oob_range = format!("0-{max_cpus}");
        for bad in [
            "",
            "   ",
            ",1",
            "1,",
            "1,,2",
            "3-1",
            "1-2-3",
            "-1",
            "1-",
            "+1",
            "1,1",
            "1-3,2",
            "cpu0",
            "0-abc",
            oob_single.as_str(),
            oob_range.as_str(),
        ] {
            assert!(
                parse_cpu_list(bad).is_err(),
                "expected parse_cpu_list({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn pin_current_thread_rejects_out_of_range_cpu() {
        let max_cpus = cpu_set_capacity().expect("valid CPU_SETSIZE");
        for bad in [max_cpus, usize::MAX] {
            assert_eq!(
                pin_current_thread(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn pin_current_thread_roundtrips_and_restores_affinity() {
        let guard = AffinityGuard::capture().expect("capture original affinity");
        let allowed = current_thread_allowed_cpus().expect("read allowed CPUs");
        assert!(
            !allowed.is_empty(),
            "calling thread must have at least one allowed CPU"
        );
        let first_cpu = allowed[0];

        pin_current_thread(first_cpu).expect("pin to first allowed CPU");
        assert_eq!(
            current_thread_allowed_cpus().expect("read pinned allowed CPUs"),
            vec![first_cpu]
        );

        drop(guard);
        assert_eq!(
            current_thread_allowed_cpus().expect("read restored allowed CPUs"),
            allowed
        );
    }

    #[test]
    fn iface_mtu_reads_loopback_and_rejects_invalid_names() {
        let lo_mtu = iface_mtu("lo").expect("read lo MTU");
        assert!(lo_mtu >= 1500, "unexpected lo MTU {lo_mtu}");
        assert!(iface_mtu("").is_err());
        assert!(iface_mtu("no_such_tw_if0").is_err());
    }

    #[test]
    fn validate_ring_offsets_accepts_valid_and_rejects_invalid() {
        let valid = XdpRingOffset {
            producer: 0,
            consumer: 4,
            flags: 8,
            desc: 16,
        };
        assert_eq!(
            validate_ring_offsets(64, 16 + 64 * 16, valid, std::mem::align_of::<XdpDesc>())
                .unwrap(),
            (0, 4, 8, 16)
        );
        // Exact boundary for metadata words and desc_off == map_len.
        let boundary = XdpRingOffset {
            producer: 12,
            consumer: 12,
            flags: 12,
            desc: 16,
        };
        assert_eq!(
            validate_ring_offsets(1, 16, boundary, std::mem::align_of::<u64>()).unwrap(),
            (12, 12, 12, 16)
        );

        // Zero and non-power-of-two ring sizes.
        for bad_size in [0, 3, 63, 96] {
            assert_eq!(
                validate_ring_offsets(bad_size, 4096, valid, 8)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData,
                "size={bad_size}"
            );
        }

        // OOB producer, consumer, flags, and desc offsets (including overflow).
        let oob_cases = [
            XdpRingOffset {
                producer: 13,
                ..valid
            },
            XdpRingOffset {
                producer: 16,
                ..valid
            },
            XdpRingOffset {
                producer: u64::MAX,
                ..valid
            },
            XdpRingOffset {
                consumer: 16,
                ..valid
            },
            XdpRingOffset {
                consumer: u64::MAX,
                ..valid
            },
            XdpRingOffset { flags: 16, ..valid },
            XdpRingOffset {
                flags: u64::MAX,
                ..valid
            },
            XdpRingOffset { desc: 24, ..valid },
            XdpRingOffset {
                desc: u64::MAX,
                ..valid
            },
        ];
        for bad in oob_cases {
            assert_eq!(
                validate_ring_offsets(64, 16, bad, 8).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "bad={bad:?}"
            );
        }

        // Misaligned offsets.
        let misaligned_cases = [
            XdpRingOffset {
                producer: 2,
                ..valid
            },
            XdpRingOffset {
                consumer: 1,
                ..valid
            },
            XdpRingOffset { flags: 6, ..valid },
            XdpRingOffset { desc: 12, ..valid },
        ];
        for bad in misaligned_cases {
            assert_eq!(
                validate_ring_offsets(64, 4096, bad, 8).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "misaligned={bad:?}"
            );
        }
    }

    #[test]
    fn poll_fds_handles_stack_and_heap_paths() {
        let mut sv = [0 as libc::c_int; 2];
        // SAFETY: `sv` is a valid 2-element output array for `socketpair`.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair failed: {}", io::Error::last_os_error());
        // SAFETY: Both descriptors returned by `socketpair` are freshly owned.
        let r_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let w_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };

        assert_eq!(poll_fds(&[], 0).unwrap(), 0);
        assert_eq!(poll_fds(&[(r_fd.as_raw_fd(), POLLIN_BIT)], 0).unwrap(), 0);

        let byte = [0x42u8; 1];
        // SAFETY: `w_fd` is valid and `byte` holds 1 readable byte.
        let written = unsafe { libc::write(w_fd.as_raw_fd(), byte.as_ptr().cast(), 1) };
        assert_eq!(written, 1);

        // Stack path (<= 8 fds).
        assert_eq!(poll_fds(&[(r_fd.as_raw_fd(), POLLIN_BIT)], 100).unwrap(), 1);

        // Heap fallback path (> 8 fds).
        let many: Vec<(RawFd, i16)> = (0..9)
            .map(|i| {
                if i == 8 {
                    (r_fd.as_raw_fd(), POLLIN_BIT)
                } else {
                    (w_fd.as_raw_fd(), POLLIN_BIT)
                }
            })
            .collect();
        assert_eq!(poll_fds(&many, 100).unwrap(), 1);
    }
}
