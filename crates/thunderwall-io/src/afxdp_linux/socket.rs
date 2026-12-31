//! Bound Linux `AF_XDP` socket with dedicated Fill/Completion/RX/TX rings.

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::Arc;

use super::netdev::{if_nametoindex, poll_rings};
use super::umem::{MmapRing, UmemRegion};
use super::{getsockopt_mmap_offsets, setsockopt};
use crate::afxdp_abi::{ValidatedAfXdpConfig, XdpBindMode, XdpDesc};
use libc::{
    AF_XDP, XDP_COPY, XDP_PGOFF_RX_RING, XDP_PGOFF_TX_RING, XDP_RX_RING, XDP_SHARED_UMEM,
    XDP_TX_RING, XDP_UMEM_COMPLETION_RING, XDP_UMEM_FILL_RING, XDP_UMEM_PGOFF_COMPLETION_RING,
    XDP_UMEM_PGOFF_FILL_RING, XDP_UMEM_REG, XDP_USE_NEED_WAKEUP, XDP_ZEROCOPY,
};

fn bind_address(
    ifindex: u32,
    queue_id: u32,
    mode: XdpBindMode,
    shared_umem_fd: Option<RawFd>,
) -> libc::sockaddr_xdp {
    // A peer inherits copy/need-wakeup from the primary. Linux rejects these flags on peers.
    let (flags, fd) = if let Some(fd) = shared_umem_fd {
        (XDP_SHARED_UMEM, fd.cast_unsigned())
    } else {
        let copy = match mode {
            XdpBindMode::Copy => XDP_COPY,
            XdpBindMode::ZeroCopy => XDP_ZEROCOPY,
        };
        (copy | XDP_USE_NEED_WAKEUP, 0)
    };
    libc::sockaddr_xdp {
        sxdp_family: AF_XDP.cast_unsigned() as u16,
        sxdp_flags: flags,
        sxdp_ifindex: ifindex,
        sxdp_queue_id: queue_id,
        sxdp_shared_umem_fd: fd,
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
        cfg: &ValidatedAfXdpConfig,
        umem: Arc<UmemRegion>,
        shared_umem_fd: Option<RawFd>,
    ) -> io::Result<Self> {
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
            let reg = libc::xdp_umem_reg {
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

        let ring_depth = cfg.ring_depth();
        let depth = ring_depth.get();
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
        let fill =
            MmapRing::mmap_socket_ring(sock_fd, XDP_UMEM_PGOFF_FILL_RING, ring_depth, offsets.fr)
                .map_err(|e| io::Error::new(e.kind(), format!("{tag} mmap fill: {e}")))?;
        let comp = MmapRing::mmap_socket_ring(
            sock_fd,
            XDP_UMEM_PGOFF_COMPLETION_RING,
            ring_depth,
            offsets.cr,
        )
        .map_err(|e| io::Error::new(e.kind(), format!("{tag} mmap comp: {e}")))?;
        let rx = MmapRing::mmap_socket_ring(
            sock_fd,
            XDP_PGOFF_RX_RING.cast_unsigned(),
            ring_depth,
            offsets.rx,
        )
        .map_err(|e| io::Error::new(e.kind(), format!("{tag} mmap rx: {e}")))?;
        let tx = MmapRing::mmap_socket_ring(
            sock_fd,
            XDP_PGOFF_TX_RING.cast_unsigned(),
            ring_depth,
            offsets.tx,
        )
        .map_err(|e| io::Error::new(e.kind(), format!("{tag} mmap tx: {e}")))?;

        let addr = bind_address(ifindex, queue_id, cfg.bind_mode(), shared_umem_fd);
        let flags = addr.sxdp_flags;
        let umem_fd_arg = addr.sxdp_shared_umem_fd;
        // SAFETY: `addr` is a properly initialized `struct sockaddr_xdp` matching kernel ABI.
        let rc = unsafe {
            libc::bind(
                sock_fd,
                (&raw const addr).cast::<libc::sockaddr>(),
                libc::socklen_t::try_from(size_of::<libc::sockaddr_xdp>())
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
            let _ = poll_rings([(self.raw_fd(), false)], 0);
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

    /// Waits for activity on either port. Each port only requests `POLLOUT` if its own TX ring is full.
    ///
    /// # Errors
    /// Returns the `poll(2)` error unless interrupted by a signal.
    pub fn poll_pair(&self, peer: &Self, timeout_ms: i32) -> io::Result<usize> {
        let interests = [self, peer].map(|socket| {
            let tx_full = socket.tx.prod_pending() == socket.tx.size;
            (socket.raw_fd(), tx_full)
        });
        poll_rings(interests, timeout_ms)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_primary_socket_sets_bind_mode_and_wakeup() {
        for (mode, flag) in [
            (XdpBindMode::Copy, XDP_COPY),
            (XdpBindMode::ZeroCopy, XDP_ZEROCOPY),
        ] {
            let primary = bind_address(7, 3, mode, None);
            assert_eq!(i32::from(primary.sxdp_family), AF_XDP);
            assert_eq!(primary.sxdp_ifindex, 7);
            assert_eq!(primary.sxdp_queue_id, 3);
            assert_eq!(primary.sxdp_flags, flag | XDP_USE_NEED_WAKEUP);
            assert_eq!(primary.sxdp_shared_umem_fd, 0);

            let peer = bind_address(8, 3, mode, Some(19));
            assert_eq!(peer.sxdp_flags, XDP_SHARED_UMEM);
            assert_eq!(peer.sxdp_shared_umem_fd, 19);
        }
    }
}
