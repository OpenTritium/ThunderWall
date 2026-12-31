//! Linux `AF_XDP` live socket backend (`XDP_COPY` + `XDP_SHARED_UMEM` + `poll(2)`).
//!
//! Gated behind `#[cfg(all(target_os = "linux", feature = "afxdp"))]` so default
//! host builds stay zero-dependency and 100% safe Rust.

mod cpu;
mod netdev;
mod socket;
mod umem;

#[cfg(test)]
mod tests;

pub use crate::afxdp_abi::{RingDepth, ValidatedAfXdpConfig};
pub use cpu::{current_thread_allowed_cpus, parse_cpu_list, pin_current_thread};
pub use netdev::{
    PromiscGuard, clock_monotonic_ns, if_nametoindex, iface_mtu, is_promisc, poll_fds,
};
pub use socket::AfXdpSocket;
pub use umem::UmemRegion;

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::RawFd;
use std::ptr;

use crate::afxdp_abi::{SOL_XDP, XDP_MMAP_OFFSETS, XdpMmapOffsets};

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
