//! Pure-Rust Linux `NETLINK_NETFILTER` / `NFQUEUE` socket backend (zero C FFI).
//!
//! Gated behind `#[cfg(all(target_os = "linux", feature = "nfqueue"))]` so default
//! host builds stay zero-dependency and 100% safe Rust.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use crate::nfqueue_abi::{
    NETLINK_NETFILTER, NETLINK_NO_ENOBUFS, NetlinkEvent, NfqueueConfig, SOL_NETLINK,
    encode_bind_msg, encode_config_msg, encode_unbind_msg, encode_verdict_msg,
    parse_netlink_messages,
};

const ACK_TIMEOUT: Duration = Duration::from_secs(5);

fn remaining_timeout_ms(deadline: Instant, now: Instant) -> Option<i32> {
    if now >= deadline {
        return None;
    }
    let rem = deadline.duration_since(now);
    Some(i32::try_from(rem.as_millis().max(1)).unwrap_or(i32::MAX))
}

fn process_ack_datagram(
    data: &[u8],
    target_seq: u32,
    mut accept_packet: impl FnMut(u32),
) -> Option<i32> {
    let mut result = None;
    parse_netlink_messages(data, |ev| match ev {
        NetlinkEvent::Error { seq, errno } if seq == target_seq => {
            result = Some(errno);
        }
        NetlinkEvent::Packet(pkt) => accept_packet(pkt.packet_id),
        _ => {}
    });
    result
}

/// Non-blocking `AF_NETLINK` (`NETLINK_NETFILTER`) socket bound to one `NFQUEUE` queue number.
#[derive(Debug)]
pub struct NfqueueSocket {
    fd: OwnedFd,
    queue_num: u16,
    next_seq: u32,
}

impl NfqueueSocket {
    /// Opens, binds, configures, and awaits kernel ACKs for the requested `NFQUEUE` queue.
    ///
    /// # Errors
    /// Returns [`io::Error`] if `cfg` is invalid, socket creation/binding fails, or the kernel
    /// rejects `NFQNL_CFG_CMD_BIND` / `NFQNL_MSG_CONFIG` (e.g. missing `CAP_NET_ADMIN` or queue
    /// already bound by another process).
    pub fn open(cfg: &NfqueueConfig) -> io::Result<Self> {
        cfg.validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        // SAFETY: Valid `AF_NETLINK` socket creation returning a fresh fd or -1.
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_fd` is newly owned and valid (`>= 0`).
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // SAFETY: `sockaddr_nl` is plain-old-data and zeroed selects kernel-assigned port ID.
        let mut addr: libc::sockaddr_nl = unsafe { zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `addr` is properly initialized and sized for `bind(2)`.
        let bind_rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bind_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        // Best-effort receive buffer sizing and ENOBUFS suppression.
        if let Ok(rcvbuf) = libc::c_int::try_from(cfg.rcvbuf_bytes) {
            // SAFETY: Valid pointer/length for `SO_RCVBUF`.
            unsafe {
                let _ = libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const rcvbuf).cast::<libc::c_void>(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        let no_enobufs: libc::c_int = 1;
        // SAFETY: Valid pointer/length for `NETLINK_NO_ENOBUFS`.
        unsafe {
            let _ = libc::setsockopt(
                fd.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_NO_ENOBUFS,
                (&raw const no_enobufs).cast::<libc::c_void>(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        let mut sock = Self {
            fd,
            queue_num: cfg.queue_num,
            next_seq: 1,
        };

        let mut msg = [0u8; 64];
        let bind_seq = sock.alloc_seq();
        let bind_len = encode_bind_msg(&mut msg, cfg.queue_num, bind_seq)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        sock.send_kernel(&msg[..bind_len])?;
        sock.wait_for_ack(bind_seq)?;

        let cfg_seq = sock.alloc_seq();
        let cfg_len = encode_config_msg(&mut msg, cfg, cfg_seq)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        sock.send_kernel(&msg[..cfg_len])?;
        sock.wait_for_ack(cfg_seq)?;

        Ok(sock)
    }

    /// Returns the underlying raw netlink file descriptor.
    #[inline]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Returns the bound `NFQUEUE` queue number.
    #[inline]
    pub const fn queue_num(&self) -> u16 {
        self.queue_num
    }

    /// Blocks up to `timeout_ms` waiting for the netlink socket to become readable.
    ///
    /// # Errors
    /// Returns [`io::Error`] if `poll(2)` fails with an error other than `EINTR`.
    pub fn poll_readable(&self, timeout_ms: i32) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to one valid `pollfd` struct.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                return Ok(false);
            }
            return Err(err);
        }
        Ok(rc > 0 && (pfd.revents & libc::POLLIN) != 0)
    }

    /// Reads one netlink datagram into `buf` without blocking.
    ///
    /// Returns `Ok(None)` on `EAGAIN`, `EWOULDBLOCK`, `EINTR`, or `ENOBUFS`.
    ///
    /// # Errors
    /// Returns [`io::Error`] for fatal socket read errors.
    pub fn recv_raw<'a>(&self, buf: &'a mut [u8]) -> io::Result<Option<&'a [u8]>> {
        // SAFETY: `buf` is uniquely borrowed and writable for `buf.len()` bytes.
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::EAGAIN | libc::EINTR | libc::ENOBUFS) => Ok(None),
                _ => Err(err),
            };
        }
        let len = usize::try_from(n).map_err(|_| io::Error::other("negative recv length"))?;
        Ok(Some(&buf[..len]))
    }

    /// Sends an `NFQNL_MSG_VERDICT` back to the kernel using a stack-only buffer.
    ///
    /// When `mark` is `None`, `NFQA_MARK` is omitted so the kernel retains `skb->mark`.
    ///
    /// # Errors
    /// Returns [`io::Error`] if the netlink send fails.
    pub fn send_verdict(
        &mut self,
        packet_id: u32,
        accept: bool,
        mark: Option<u32>,
    ) -> io::Result<()> {
        let mut msg = [0u8; 64];
        let seq = self.alloc_seq();
        let len = encode_verdict_msg(&mut msg, self.queue_num, packet_id, accept, mark, seq)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.send_kernel(&msg[..len])
    }

    fn alloc_seq(&mut self) -> u32 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        seq
    }

    fn send_kernel(&self, msg: &[u8]) -> io::Result<()> {
        // SAFETY: `sockaddr_nl` zeroed addresses the kernel (`nl_pid = 0`, `nl_groups = 0`).
        let mut dst: libc::sockaddr_nl = unsafe { zeroed() };
        dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `msg` is readable for `msg.len()` bytes and `dst` is valid for `sendto(2)`.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                msg.as_ptr().cast::<libc::c_void>(),
                msg.len(),
                0,
                (&raw const dst).cast::<libc::sockaddr>(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if usize::try_from(sent).ok() != Some(msg.len()) {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short netlink sendto",
            ));
        }
        Ok(())
    }

    fn wait_for_ack(&mut self, target_seq: u32) -> io::Result<()> {
        let mut buf = [0u8; 4096];
        let deadline = Instant::now() + ACK_TIMEOUT;
        while let Some(remaining_ms) = remaining_timeout_ms(deadline, Instant::now()) {
            if !self.poll_readable(remaining_ms)? {
                continue;
            }
            let Some(data) = self.recv_raw(&mut buf)? else {
                continue;
            };
            let result = process_ack_datagram(data, target_seq, |packet_id| {
                let _ = self.send_verdict(packet_id, true, None);
            });
            if let Some(errno) = result {
                return if errno == 0 {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(-errno))
                };
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "timed out waiting for NFQUEUE ACK on queue {}",
                self.queue_num
            ),
        ))
    }
}

impl Drop for NfqueueSocket {
    fn drop(&mut self) {
        let mut msg = [0u8; 32];
        let seq = self.alloc_seq();
        if let Ok(len) = encode_unbind_msg(&mut msg, self.queue_num, seq) {
            let _ = self.send_kernel(&msg[..len]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nfqueue_abi::{
        NFGENMSG_LEN, NFNL_SUBSYS_QUEUE, NFQA_PACKET_HDR, NFQA_PAYLOAD, NFQNL_MSG_PACKET,
        NLA_HDRLEN, NLMSG_ERROR, NLMSG_HDRLEN,
    };

    fn append_error_msg(out: &mut Vec<u8>, seq: u32, errno: i32) {
        let len = (NLMSG_HDRLEN + 4) as u32;
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&errno.to_ne_bytes());
    }

    fn append_packet_msg(out: &mut Vec<u8>, queue: u16, packet_id: u32, payload: &[u8]) {
        let mut body = Vec::new();
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&queue.to_be_bytes());
        // NFQA_PACKET_HDR (7 bytes, padded to 8)
        let hdr_nla_len = (NLA_HDRLEN + 7) as u16;
        body.extend_from_slice(&hdr_nla_len.to_ne_bytes());
        body.extend_from_slice(&NFQA_PACKET_HDR.to_ne_bytes());
        body.extend_from_slice(&packet_id.to_be_bytes());
        body.extend_from_slice(&0x0800u16.to_be_bytes());
        body.push(0);
        body.push(0); // pad to 4 bytes
        // NFQA_PAYLOAD
        let pay_nla_len = (NLA_HDRLEN + payload.len()) as u16;
        body.extend_from_slice(&pay_nla_len.to_ne_bytes());
        body.extend_from_slice(&NFQA_PAYLOAD.to_ne_bytes());
        body.extend_from_slice(payload);
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        assert!(body.len() >= NFGENMSG_LEN);

        let nlmsg_len = (NLMSG_HDRLEN + body.len()) as u32;
        out.extend_from_slice(&nlmsg_len.to_ne_bytes());
        let msg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
        out.extend_from_slice(&msg_type.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&body);
    }

    #[test]
    fn remaining_timeout_ms_bounds_deadline() {
        let now = Instant::now();
        assert_eq!(remaining_timeout_ms(now, now), None);
        assert_eq!(
            remaining_timeout_ms(now, now + Duration::from_millis(1)),
            None
        );
        assert_eq!(
            remaining_timeout_ms(now + Duration::from_micros(250), now),
            Some(1)
        );
        assert_eq!(remaining_timeout_ms(now + ACK_TIMEOUT, now), Some(5_000));
    }

    #[test]
    fn process_ack_datagram_accepts_stranded_packets_and_matches_target_seq() {
        let mut buf = Vec::new();
        append_packet_msg(&mut buf, 7, 101, &[1, 2, 3, 4]);
        append_error_msg(&mut buf, 99, -libc::EPERM);
        append_error_msg(&mut buf, 2, 0);
        append_packet_msg(&mut buf, 7, 202, &[5, 6, 7, 8]);

        let mut accepted = Vec::new();
        let errno = process_ack_datagram(&buf, 2, |id| accepted.push(id));
        assert_eq!(errno, Some(0));
        assert_eq!(accepted, vec![101, 202]);

        let mut accepted_miss = Vec::new();
        assert_eq!(
            process_ack_datagram(&buf, 3, |id| accepted_miss.push(id)),
            None
        );
        assert_eq!(accepted_miss, vec![101, 202]);
    }
}
