//! Pure-Rust, zero-dependency Linux `NETLINK_NETFILTER` / `NFQUEUE` wire ABI codec.
//!
//! Endianness matches Linux kernel UAPI (`<linux/netfilter/nfnetlink_queue.h>`):
//! - `nlmsghdr` and `nlattr` header fields are **native endian**.
//! - `nfgenmsg.res_id` and all NFQUEUE attribute scalar values are **big-endian**.
//! - `nlattr` records are padded to 4-byte alignment.

use std::fmt;
use std::num::NonZeroU32;

/// `NETLINK_NETFILTER` protocol number (`<linux/netlink.h>`).
pub const NETLINK_NETFILTER: i32 = 12;
/// `SOL_NETLINK` socket option level (`<linux/socket.h>`).
pub const SOL_NETLINK: i32 = 270;
/// `NETLINK_NO_ENOBUFS` socket option (`<linux/netlink.h>`).
pub const NETLINK_NO_ENOBUFS: i32 = 5;

/// `NLMSG_ERROR` control message type.
pub const NLMSG_ERROR: u16 = 0x0002;
/// `NLM_F_REQUEST` netlink flag.
pub const NLM_F_REQUEST: u16 = 0x0001;
/// `NLM_F_ACK` netlink flag.
pub const NLM_F_ACK: u16 = 0x0004;

/// `NLMSG_HDRLEN` (bytes).
pub const NLMSG_HDRLEN: usize = 16;
/// `sizeof(struct nfgenmsg)` (bytes).
pub const NFGENMSG_LEN: usize = 4;
/// `NLA_HDRLEN` (bytes).
pub const NLA_HDRLEN: usize = 4;

/// `NFNETLINK_V0` header version.
pub const NFNETLINK_V0: u8 = 0;
/// `NFNL_SUBSYS_QUEUE` subsystem identifier.
pub const NFNL_SUBSYS_QUEUE: u16 = 3;

/// `NFQNL_MSG_PACKET` (kernel -> userspace).
pub const NFQNL_MSG_PACKET: u16 = 0;
/// `NFQNL_MSG_VERDICT` (userspace -> kernel).
pub const NFQNL_MSG_VERDICT: u16 = 1;
/// `NFQNL_MSG_CONFIG` (userspace -> kernel).
pub const NFQNL_MSG_CONFIG: u16 = 2;
/// `NFQNL_MSG_VERDICT_BATCH` (userspace -> kernel).
pub const NFQNL_MSG_VERDICT_BATCH: u16 = 3;

/// `NFQNL_CFG_CMD_BIND`.
pub const NFQNL_CFG_CMD_BIND: u8 = 1;
/// `NFQNL_CFG_CMD_UNBIND`.
pub const NFQNL_CFG_CMD_UNBIND: u8 = 2;

/// `NFQNL_COPY_PACKET`.
pub const NFQNL_COPY_PACKET: u8 = 2;

/// `NFQA_PACKET_HDR`.
pub const NFQA_PACKET_HDR: u16 = 1;
/// `NFQA_VERDICT_HDR`.
pub const NFQA_VERDICT_HDR: u16 = 2;
/// `NFQA_MARK`.
pub const NFQA_MARK: u16 = 3;
/// `NFQA_IFINDEX_INDEV`.
pub const NFQA_IFINDEX_INDEV: u16 = 5;
/// `NFQA_IFINDEX_OUTDEV`.
pub const NFQA_IFINDEX_OUTDEV: u16 = 6;
/// `NFQA_PAYLOAD`.
pub const NFQA_PAYLOAD: u16 = 10;
/// `NFQA_SKB_INFO`.
pub const NFQA_SKB_INFO: u16 = 14;

/// `NFQA_CFG_CMD`.
pub const NFQA_CFG_CMD: u16 = 1;
/// `NFQA_CFG_PARAMS`.
pub const NFQA_CFG_PARAMS: u16 = 2;
/// `NFQA_CFG_QUEUE_MAXLEN`.
pub const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
/// `NFQA_CFG_MASK`.
pub const NFQA_CFG_MASK: u16 = 4;
/// `NFQA_CFG_FLAGS`.
pub const NFQA_CFG_FLAGS: u16 = 5;

/// `NFQA_CFG_F_FAIL_OPEN` (accept packets when queue overflows or daemon vanishes).
pub const NFQA_CFG_F_FAIL_OPEN: u32 = 1 << 0;

/// `NFQA_SKB_CSUMNOTREADY` (L4 checksum is `CHECKSUM_PARTIAL` on locally originated skb).
pub const NFQA_SKB_CSUMNOTREADY: u32 = 1 << 0;

/// Netfilter verdict `NF_DROP`.
pub const NF_DROP: u32 = 0;
/// Netfilter verdict `NF_ACCEPT`.
pub const NF_ACCEPT: u32 = 1;

const NLA_TYPE_MASK: u16 = 0x3FFF;
const MIN_CONFIG_BUF_LEN: usize = 64;
const MIN_CMD_BUF_LEN: usize = 28;
const MIN_VERDICT_BUF_LEN: usize = 40;

/// Default maximum packet copy length (`0xFFFF`, covers standard and GRO-disabled packets).
pub const DEFAULT_NFQ_COPY_RANGE: u32 = 0xFFFF;
/// Default per-queue kernel backlog before fail-open / drop kicks in.
pub const DEFAULT_NFQ_QUEUE_MAXLEN: u32 = 4_096;
/// Default netlink socket receive buffer (4 MiB, best-effort).
pub const DEFAULT_NFQ_RCVBUF_BYTES: u32 = 4 * 1024 * 1024;

/// Encoding error for `NFQUEUE` netlink messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NfqueueConfigError {
    BufferTooSmall,
}

impl fmt::Display for NfqueueConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall => f.write_str("NFQUEUE netlink encode buffer is too small"),
        }
    }
}

impl std::error::Error for NfqueueConfigError {}

/// Runtime configuration for opening one Linux `NFQUEUE` netlink socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NfqueueConfig {
    pub queue_num: u16,
    pub copy_range: NonZeroU32,
    pub queue_maxlen: NonZeroU32,
    pub fail_open: bool,
    pub rcvbuf_bytes: NonZeroU32,
}

impl NfqueueConfig {
    /// Creates a configuration for `queue_num` with safe non-zero defaults.
    #[inline]
    pub const fn new(queue_num: u16, fail_open: bool) -> Self {
        Self {
            queue_num,
            copy_range: const {
                match NonZeroU32::new(DEFAULT_NFQ_COPY_RANGE) {
                    Some(v) => v,
                    None => panic!("DEFAULT_NFQ_COPY_RANGE must be non-zero"),
                }
            },
            queue_maxlen: const {
                match NonZeroU32::new(DEFAULT_NFQ_QUEUE_MAXLEN) {
                    Some(v) => v,
                    None => panic!("DEFAULT_NFQ_QUEUE_MAXLEN must be non-zero"),
                }
            },
            fail_open,
            rcvbuf_bytes: const {
                match NonZeroU32::new(DEFAULT_NFQ_RCVBUF_BYTES) {
                    Some(v) => v,
                    None => panic!("DEFAULT_NFQ_RCVBUF_BYTES must be non-zero"),
                }
            },
        }
    }
}

/// Zero-copy packet metadata and raw L3 IP payload decoded from `NFQNL_MSG_PACKET`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NfqueuePacket<'a> {
    pub queue_num: u16,
    pub packet_id: u32,
    pub hw_protocol: u16,
    pub hook: u8,
    pub indev: u32,
    pub outdev: u32,
    pub mark: u32,
    pub skb_info: u32,
    pub payload: &'a [u8],
}

impl NfqueuePacket<'_> {
    /// Returns `true` when the kernel flagged `NFQA_SKB_CSUMNOTREADY` (`CHECKSUM_PARTIAL`).
    #[inline]
    pub const fn csum_not_ready(&self) -> bool {
        (self.skb_info & NFQA_SKB_CSUMNOTREADY) != 0
    }
}

/// Decoded netlink message delivered from `NETLINK_NETFILTER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetlinkEvent<'a> {
    Packet(NfqueuePacket<'a>),
    Error { seq: u32, errno: i32 },
    Ignored,
}

#[inline]
const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

#[inline]
const fn nfnl_msg_type(msg_type: u16) -> u16 {
    (NFNL_SUBSYS_QUEUE << 8) | msg_type
}

fn write_header(buf: &mut [u8], total_len: usize, msg_type: u16, flags: u16, seq: u32, queue: u16) {
    buf[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[12..16].copy_from_slice(&0u32.to_ne_bytes());
    buf[16] = 0; // AF_UNSPEC
    buf[17] = NFNETLINK_V0;
    buf[18..20].copy_from_slice(&queue.to_be_bytes());
}

fn write_nlattr(buf: &mut [u8], offset: usize, attr_type: u16, payload: &[u8]) -> usize {
    let raw_len = NLA_HDRLEN + payload.len();
    let padded_len = align4(raw_len);
    buf[offset..offset + 2].copy_from_slice(&(raw_len as u16).to_ne_bytes());
    buf[offset + 2..offset + 4].copy_from_slice(&attr_type.to_ne_bytes());
    buf[offset + NLA_HDRLEN..offset + raw_len].copy_from_slice(payload);
    for b in &mut buf[offset + raw_len..offset + padded_len] {
        *b = 0;
    }
    offset + padded_len
}

fn encode_cfg_cmd(
    buf: &mut [u8],
    queue_num: u16,
    cmd: u8,
    seq: u32,
    flags: u16,
) -> Result<usize, NfqueueConfigError> {
    if buf.len() < MIN_CMD_BUF_LEN {
        return Err(NfqueueConfigError::BufferTooSmall);
    }
    let off = write_nlattr(
        buf,
        NLMSG_HDRLEN + NFGENMSG_LEN,
        NFQA_CFG_CMD,
        &[cmd, 0, 0, 0],
    );
    write_header(
        buf,
        off,
        nfnl_msg_type(NFQNL_MSG_CONFIG),
        flags,
        seq,
        queue_num,
    );
    Ok(off)
}

/// Encodes an `NFQNL_CFG_CMD_BIND` netlink request with `NLM_F_ACK`.
///
/// # Errors
/// Returns [`NfqueueConfigError::BufferTooSmall`] if `buf.len() < 28`.
pub fn encode_bind_msg(
    buf: &mut [u8],
    queue_num: u16,
    seq: u32,
) -> Result<usize, NfqueueConfigError> {
    encode_cfg_cmd(
        buf,
        queue_num,
        NFQNL_CFG_CMD_BIND,
        seq,
        NLM_F_REQUEST | NLM_F_ACK,
    )
}

/// Encodes a best-effort `NFQNL_CFG_CMD_UNBIND` netlink request (no ACK requested).
///
/// # Errors
/// Returns [`NfqueueConfigError::BufferTooSmall`] if `buf.len() < 28`.
pub fn encode_unbind_msg(
    buf: &mut [u8],
    queue_num: u16,
    seq: u32,
) -> Result<usize, NfqueueConfigError> {
    encode_cfg_cmd(buf, queue_num, NFQNL_CFG_CMD_UNBIND, seq, NLM_F_REQUEST)
}

/// Encodes an `NFQNL_MSG_CONFIG` request setting copy mode/range, queue maxlen, and fail-open flag.
///
/// Intentionally does **not** set `NFQA_CFG_F_GSO` so the kernel segments GSO frames before queue
/// delivery unless GSO is explicitly disabled on the interface.
///
/// # Errors
/// Returns [`NfqueueConfigError::BufferTooSmall`] if `buf.len() < 64`.
pub fn encode_config_msg(
    buf: &mut [u8],
    cfg: NfqueueConfig,
    seq: u32,
) -> Result<usize, NfqueueConfigError> {
    if buf.len() < MIN_CONFIG_BUF_LEN {
        return Err(NfqueueConfigError::BufferTooSmall);
    }
    let mut params = [0u8; 5];
    params[0..4].copy_from_slice(&cfg.copy_range.get().to_be_bytes());
    params[4] = NFQNL_COPY_PACKET;

    let mut off = NLMSG_HDRLEN + NFGENMSG_LEN;
    off = write_nlattr(buf, off, NFQA_CFG_PARAMS, &params);
    off = write_nlattr(
        buf,
        off,
        NFQA_CFG_QUEUE_MAXLEN,
        &cfg.queue_maxlen.get().to_be_bytes(),
    );
    let flag_val: u32 = if cfg.fail_open {
        NFQA_CFG_F_FAIL_OPEN
    } else {
        0
    };
    off = write_nlattr(buf, off, NFQA_CFG_MASK, &NFQA_CFG_F_FAIL_OPEN.to_be_bytes());
    off = write_nlattr(buf, off, NFQA_CFG_FLAGS, &flag_val.to_be_bytes());

    write_header(
        buf,
        off,
        nfnl_msg_type(NFQNL_MSG_CONFIG),
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        cfg.queue_num,
    );
    Ok(off)
}

/// Encodes an `NFQNL_MSG_VERDICT` message without requesting an ACK.
///
/// When `mark` is `None`, `NFQA_MARK` is omitted so the packet's existing `skb->mark` is preserved.
///
/// # Errors
/// Returns [`NfqueueConfigError::BufferTooSmall`] if `buf.len() < 40`.
pub fn encode_verdict_msg(
    buf: &mut [u8],
    queue_num: u16,
    packet_id: u32,
    accept: bool,
    mark: Option<u32>,
    seq: u32,
) -> Result<usize, NfqueueConfigError> {
    if buf.len() < MIN_VERDICT_BUF_LEN {
        return Err(NfqueueConfigError::BufferTooSmall);
    }
    let mut vhdr = [0u8; 8];
    let verdict = if accept { NF_ACCEPT } else { NF_DROP };
    vhdr[0..4].copy_from_slice(&verdict.to_be_bytes());
    vhdr[4..8].copy_from_slice(&packet_id.to_be_bytes());

    let mut off = write_nlattr(buf, NLMSG_HDRLEN + NFGENMSG_LEN, NFQA_VERDICT_HDR, &vhdr);
    if let Some(m) = mark {
        off = write_nlattr(buf, off, NFQA_MARK, &m.to_be_bytes());
    }
    write_header(
        buf,
        off,
        nfnl_msg_type(NFQNL_MSG_VERDICT),
        NLM_F_REQUEST,
        seq,
        queue_num,
    );
    Ok(off)
}

/// Decodes zero or more netlink messages from `buf` without heap allocation.
///
/// Truncated or malformed trailing messages stop iteration cleanly without panicking.
pub fn parse_netlink_messages<'a>(buf: &'a [u8], mut on_event: impl FnMut(NetlinkEvent<'a>)) {
    let mut off = 0usize;
    while buf.len().saturating_sub(off) >= NLMSG_HDRLEN {
        let hdr = &buf[off..off + NLMSG_HDRLEN];
        let nlmsg_len = u32::from_ne_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let nlmsg_type = u16::from_ne_bytes([hdr[4], hdr[5]]);
        let nlmsg_seq = u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);

        if nlmsg_len < NLMSG_HDRLEN || off + nlmsg_len > buf.len() {
            break;
        }
        let body = &buf[off + NLMSG_HDRLEN..off + nlmsg_len];
        let event = if nlmsg_type == NLMSG_ERROR {
            if body.len() >= 4 {
                let errno = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                NetlinkEvent::Error {
                    seq: nlmsg_seq,
                    errno,
                }
            } else {
                NetlinkEvent::Ignored
            }
        } else if nlmsg_type == nfnl_msg_type(NFQNL_MSG_PACKET) {
            parse_packet_body(body).map_or(NetlinkEvent::Ignored, NetlinkEvent::Packet)
        } else {
            NetlinkEvent::Ignored
        };
        on_event(event);

        let step = align4(nlmsg_len);
        if step == 0 || off + step > buf.len() {
            break;
        }
        off += step;
    }
}

fn parse_packet_body(body: &[u8]) -> Option<NfqueuePacket<'_>> {
    if body.len() < NFGENMSG_LEN {
        return None;
    }
    let queue_num = u16::from_be_bytes([body[2], body[3]]);
    let mut attrs = &body[NFGENMSG_LEN..];

    let mut packet_id = None;
    let mut hw_protocol = 0u16;
    let mut hook = 0u8;
    let mut indev = 0u32;
    let mut outdev = 0u32;
    let mut mark = 0u32;
    let mut skb_info = 0u32;
    let mut payload = None;

    while attrs.len() >= NLA_HDRLEN {
        let nla_len = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[2], attrs[3]]) & NLA_TYPE_MASK;
        if nla_len < NLA_HDRLEN || nla_len > attrs.len() {
            break;
        }
        let val = &attrs[NLA_HDRLEN..nla_len];
        match nla_type {
            NFQA_PACKET_HDR if val.len() >= 7 => {
                packet_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                hw_protocol = u16::from_be_bytes([val[4], val[5]]);
                hook = val[6];
            }
            NFQA_IFINDEX_INDEV if val.len() >= 4 => {
                indev = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            NFQA_IFINDEX_OUTDEV if val.len() >= 4 => {
                outdev = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            NFQA_MARK if val.len() >= 4 => {
                mark = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            NFQA_SKB_INFO if val.len() >= 4 => {
                skb_info = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            NFQA_PAYLOAD => {
                payload = Some(val);
            }
            _ => {}
        }
        let step = align4(nla_len);
        if step > attrs.len() {
            break;
        }
        attrs = &attrs[step..];
    }

    Some(NfqueuePacket {
        queue_num,
        packet_id: packet_id?,
        hw_protocol,
        hook,
        indev,
        outdev,
        mark,
        skb_info,
        payload: payload?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_packet_msg(
        queue_num: u16,
        packet_id: u32,
        hw_proto: u16,
        hook: u8,
        mark: u32,
        skb_info: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 256];
        let mut phdr = [0u8; 7];
        phdr[0..4].copy_from_slice(&packet_id.to_be_bytes());
        phdr[4..6].copy_from_slice(&hw_proto.to_be_bytes());
        phdr[6] = hook;

        let mut off = NLMSG_HDRLEN + NFGENMSG_LEN;
        off = write_nlattr(&mut buf, off, NFQA_PACKET_HDR, &phdr);
        off = write_nlattr(&mut buf, off, NFQA_IFINDEX_INDEV, &3u32.to_be_bytes());
        off = write_nlattr(&mut buf, off, NFQA_IFINDEX_OUTDEV, &4u32.to_be_bytes());
        off = write_nlattr(&mut buf, off, NFQA_MARK, &mark.to_be_bytes());
        off = write_nlattr(&mut buf, off, NFQA_SKB_INFO, &skb_info.to_be_bytes());
        off = write_nlattr(&mut buf, off, NFQA_PAYLOAD, payload);
        write_header(
            &mut buf,
            off,
            nfnl_msg_type(NFQNL_MSG_PACKET),
            0,
            0,
            queue_num,
        );
        buf.truncate(off);
        buf
    }

    #[test]
    fn config_defaults_and_message_encoders_match_kernel_layout() {
        let defaults = NfqueueConfig::new(7, true);
        assert_eq!(defaults.queue_num, 7);
        assert_eq!(defaults.copy_range.get(), DEFAULT_NFQ_COPY_RANGE);
        assert_eq!(defaults.queue_maxlen.get(), DEFAULT_NFQ_QUEUE_MAXLEN);
        assert_eq!(defaults.rcvbuf_bytes.get(), DEFAULT_NFQ_RCVBUF_BYTES);
        assert!(defaults.fail_open);

        let mut small = [0u8; 16];
        assert_eq!(
            encode_bind_msg(&mut small, 1, 1),
            Err(NfqueueConfigError::BufferTooSmall)
        );
        assert_eq!(
            encode_config_msg(&mut small, defaults, 1),
            Err(NfqueueConfigError::BufferTooSmall)
        );
        assert_eq!(
            encode_verdict_msg(&mut small, 1, 9, true, None, 1),
            Err(NfqueueConfigError::BufferTooSmall)
        );

        let mut buf = [0u8; 128];
        let bind_len = encode_bind_msg(&mut buf, 5, 11).unwrap();
        assert_eq!(bind_len, 28);
        assert_eq!(
            u16::from_ne_bytes([buf[4], buf[5]]),
            nfnl_msg_type(NFQNL_MSG_CONFIG)
        );
        assert_eq!(
            u16::from_ne_bytes([buf[6], buf[7]]),
            NLM_F_REQUEST | NLM_F_ACK
        );
        assert_eq!(u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]), 11);
        assert_eq!(u16::from_be_bytes([buf[18], buf[19]]), 5);
        assert_eq!(buf[24], NFQNL_CFG_CMD_BIND);

        let unbind_len = encode_unbind_msg(&mut buf, 5, 12).unwrap();
        assert_eq!(unbind_len, 28);
        assert_eq!(u16::from_ne_bytes([buf[6], buf[7]]), NLM_F_REQUEST);
        assert_eq!(buf[24], NFQNL_CFG_CMD_UNBIND);

        let cfg = NfqueueConfig::new(3, true);
        let cfg_len = encode_config_msg(&mut buf, cfg, 13).unwrap();
        assert_eq!(cfg_len, 56);
        assert_eq!(
            u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]),
            0xFFFF
        );
        assert_eq!(buf[28], NFQNL_COPY_PACKET);
        assert_eq!(
            u32::from_be_bytes([buf[36], buf[37], buf[38], buf[39]]),
            4_096
        );
        assert_eq!(
            u32::from_be_bytes([buf[44], buf[45], buf[46], buf[47]]),
            NFQA_CFG_F_FAIL_OPEN
        );
        assert_eq!(
            u32::from_be_bytes([buf[52], buf[53], buf[54], buf[55]]),
            NFQA_CFG_F_FAIL_OPEN
        );

        let v_no_mark = encode_verdict_msg(&mut buf, 3, 42, false, None, 14).unwrap();
        assert_eq!(v_no_mark, 32);
        assert_eq!(u16::from_ne_bytes([buf[6], buf[7]]), NLM_F_REQUEST);
        assert_eq!(
            u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]),
            NF_DROP
        );
        assert_eq!(u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]), 42);

        let v_mark = encode_verdict_msg(&mut buf, 3, 42, true, Some(0xA000_0001), 15).unwrap();
        assert_eq!(v_mark, 40);
        assert_eq!(
            u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]),
            NF_ACCEPT
        );
        assert_eq!(u16::from_ne_bytes([buf[34], buf[35]]), NFQA_MARK);
        assert_eq!(
            u32::from_be_bytes([buf[36], buf[37], buf[38], buf[39]]),
            0xA000_0001
        );
    }

    #[test]
    fn parse_netlink_messages_decodes_multi_packet_ack_and_handles_truncation() {
        let p1 = build_packet_msg(
            2,
            100,
            0x0800,
            3,
            0x1234,
            NFQA_SKB_CSUMNOTREADY,
            &[0x45, 0x00, 0x01],
        );
        let mut ack = vec![0u8; 20];
        write_header(&mut ack, 20, NLMSG_ERROR, 0, 77, 0);
        ack[16..20].copy_from_slice(&(-16i32).to_ne_bytes());

        let mut stream = Vec::new();
        stream.extend_from_slice(&p1);
        stream.extend_from_slice(&ack);
        // Append truncated header fragment: must be ignored safely.
        stream.extend_from_slice(&[0xFF, 0x00, 0x00, 0x00, 0x01]);

        let mut events = Vec::new();
        parse_netlink_messages(&stream, |ev| events.push(ev));
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0],
            NetlinkEvent::Packet(NfqueuePacket {
                queue_num: 2,
                packet_id: 100,
                hw_protocol: 0x0800,
                hook: 3,
                indev: 3,
                outdev: 4,
                mark: 0x1234,
                skb_info: NFQA_SKB_CSUMNOTREADY,
                payload: &[0x45, 0x00, 0x01],
            })
        );
        if let NetlinkEvent::Packet(pkt) = events[0] {
            assert!(pkt.csum_not_ready());
        }
        assert_eq!(
            events[1],
            NetlinkEvent::Error {
                seq: 77,
                errno: -16
            }
        );

        // Packet missing NFQA_PAYLOAD yields Ignored.
        let mut no_payload = vec![0u8; 64];
        let mut phdr = [0u8; 7];
        phdr[0..4].copy_from_slice(&1u32.to_be_bytes());
        let off = write_nlattr(
            &mut no_payload,
            NLMSG_HDRLEN + NFGENMSG_LEN,
            NFQA_PACKET_HDR,
            &phdr,
        );
        write_header(
            &mut no_payload,
            off,
            nfnl_msg_type(NFQNL_MSG_PACKET),
            0,
            0,
            0,
        );
        no_payload.truncate(off);
        let mut out = Vec::new();
        parse_netlink_messages(&no_payload, |ev| out.push(ev));
        assert_eq!(out, vec![NetlinkEvent::Ignored]);
    }
}
