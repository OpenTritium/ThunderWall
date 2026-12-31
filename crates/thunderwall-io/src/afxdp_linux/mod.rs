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
pub use netdev::{PromiscGuard, clock_monotonic_ns, if_nametoindex, iface_mtu, is_promisc};
pub use socket::AfXdpSocket;
pub use umem::UmemRegion;

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::RawFd;
use std::ptr;

use crate::afxdp_abi::XdpDesc;
use libc::{SOL_XDP, XDP_MMAP_OFFSETS};

// The portable worker descriptor is read from and written directly into kernel rings.
const _: () = {
    use std::mem::{align_of, offset_of};
    assert!(size_of::<XdpDesc>() == size_of::<libc::xdp_desc>());
    assert!(align_of::<XdpDesc>() == align_of::<libc::xdp_desc>());
    assert!(offset_of!(XdpDesc, addr) == offset_of!(libc::xdp_desc, addr));
    assert!(offset_of!(XdpDesc, len) == offset_of!(libc::xdp_desc, len));
    assert!(offset_of!(XdpDesc, options) == offset_of!(libc::xdp_desc, options));
};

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

fn getsockopt_mmap_offsets(fd: RawFd) -> io::Result<libc::xdp_mmap_offsets> {
    // SAFETY: `libc::xdp_mmap_offsets` is plain-old-data matching Linux 6.6+ `struct xdp_mmap_offsets`.
    let mut offsets: libc::xdp_mmap_offsets = unsafe { zeroed() };
    let mut len = libc::socklen_t::try_from(size_of::<libc::xdp_mmap_offsets>())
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
    if usize::try_from(len).ok() != Some(size_of::<libc::xdp_mmap_offsets>()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected XDP_MMAP_OFFSETS length: got {len}, expected {}",
                size_of::<libc::xdp_mmap_offsets>()
            ),
        ));
    }
    Ok(offsets)
}
