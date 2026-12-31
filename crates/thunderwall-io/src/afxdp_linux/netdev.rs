//! Linux netdevice ioctls, promiscuous-mode guard, `poll(2)`, and monotonic clock helpers.

use std::ffi::CString;
use std::io;
use std::mem::zeroed;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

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

pub(super) fn promisc_transition(orig_flags: libc::c_short, enable: bool) -> (libc::c_short, bool) {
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

pub(super) fn validate_iface_name(iface: &str) -> io::Result<CString> {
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
