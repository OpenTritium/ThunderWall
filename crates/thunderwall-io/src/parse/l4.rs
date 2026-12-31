//! L4 (`TCP`/`UDP`) parsing and Internet checksum validation.

use super::ip::IpAddrPair;
use super::{
    IP_PROTO_TCP, IP_PROTO_UDP, NORM_TCP_INVALID_FLAGS, NORM_TCP_MALFORMED_OPTS,
    NORM_TCP_RESERVED_BITS, ParseError, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, TCP_URG,
};

pub(super) struct L4Info<'a> {
    pub(super) src_port: u16,
    pub(super) dst_port: u16,
    pub(super) tcp_flags: u8,
    pub(super) tcp_window: u16,
    pub(super) tcp_options: &'a [u8],
    pub(super) seq: u32,
    pub(super) ack: u32,
    pub(super) syn_with_payload: bool,
    pub(super) csum_valid: bool,
    pub(super) norm_flags: u16,
    pub(super) l4_payload: &'a [u8],
}

pub(super) fn parse_l4<'a>(
    proto: u8,
    payload: &'a [u8],
    addrs: &IpAddrPair,
    is_fragment: bool,
    verify_l4_csum: bool,
) -> Result<L4Info<'a>, ParseError> {
    match proto {
        IP_PROTO_TCP => parse_tcp(payload, addrs, verify_l4_csum),
        IP_PROTO_UDP => parse_udp(payload, addrs, is_fragment, verify_l4_csum),
        _ => Ok(L4Info {
            src_port: 0,
            dst_port: 0,
            tcp_flags: 0,
            tcp_window: 0,
            tcp_options: &[],
            seq: 0,
            ack: 0,
            syn_with_payload: false,
            csum_valid: true,
            norm_flags: 0,
            l4_payload: payload,
        }),
    }
}

fn parse_tcp<'a>(
    payload: &'a [u8],
    addrs: &IpAddrPair,
    verify_l4_csum: bool,
) -> Result<L4Info<'a>, ParseError> {
    if payload.len() < 20 {
        return Err(ParseError::TruncatedTcp);
    }
    let data_offset_words = payload[12] >> 4;
    let data_offset = usize::from(data_offset_words) * 4;
    if !(20..=60).contains(&data_offset) {
        return Err(ParseError::InvalidTcpDataOffset(data_offset_words));
    }
    if payload.len() < data_offset {
        return Err(ParseError::TruncatedTcp);
    }

    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    let seq = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let ack = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
    let tcp_flags = payload[13];
    let tcp_window = u16::from_be_bytes([payload[14], payload[15]]);
    let tcp_options = &payload[20..data_offset];
    let l4_payload = &payload[data_offset..];
    let syn_with_payload = (tcp_flags & TCP_SYN) != 0 && !l4_payload.is_empty();
    let norm_flags = validate_tcp_norm(payload[12], tcp_flags, tcp_options);

    let csum_valid = if verify_l4_csum {
        let pseudo = addrs.pseudo_sum(IP_PROTO_TCP, payload.len() as u32);
        ones_complement_valid(pseudo, payload)
    } else {
        true
    };

    Ok(L4Info {
        src_port,
        dst_port,
        tcp_flags,
        tcp_window,
        tcp_options,
        seq,
        ack,
        syn_with_payload,
        csum_valid,
        norm_flags,
        l4_payload,
    })
}

fn validate_tcp_norm(data_offset_byte: u8, tcp_flags: u8, tcp_options: &[u8]) -> u16 {
    let mut flags = 0u16;
    // RFC 3540 / RFC 9331 preserve bit 0x01 (NS/AccECN); only 0x0E are strictly reserved.
    if (data_offset_byte & 0x0E) != 0 {
        flags |= NORM_TCP_RESERVED_BITS;
    }

    let null_flags = tcp_flags.trailing_zeros() >= 6;
    let syn_fin = (tcp_flags & (TCP_SYN | TCP_FIN)) == (TCP_SYN | TCP_FIN);
    let syn_rst = (tcp_flags & (TCP_SYN | TCP_RST)) == (TCP_SYN | TCP_RST);
    let fin_rst = (tcp_flags & (TCP_FIN | TCP_RST)) == (TCP_FIN | TCP_RST);
    let fin_no_ack = (tcp_flags & TCP_FIN) != 0 && (tcp_flags & TCP_ACK) == 0;
    let urg_no_ack = (tcp_flags & TCP_URG) != 0 && (tcp_flags & TCP_ACK) == 0;
    if null_flags || syn_fin || syn_rst || fin_rst || fin_no_ack || urg_no_ack {
        flags |= NORM_TCP_INVALID_FLAGS;
    }

    let mut pos = 0usize;
    while pos < tcp_options.len() {
        let kind = tcp_options[pos];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            pos += 1;
            continue;
        }
        if pos + 1 >= tcp_options.len() {
            flags |= NORM_TCP_MALFORMED_OPTS;
            break;
        }
        let len = usize::from(tcp_options[pos + 1]);
        let bad_fixed = (kind == 2 && len != 4)
            || (kind == 3 && len != 3)
            || (kind == 4 && len != 2)
            || (kind == 8 && len != 10);
        if len < 2 || pos + len > tcp_options.len() || bad_fixed {
            flags |= NORM_TCP_MALFORMED_OPTS;
            break;
        }
        pos += len;
    }
    flags
}

fn parse_udp<'a>(
    payload: &'a [u8],
    addrs: &IpAddrPair,
    is_fragment: bool,
    verify_l4_csum: bool,
) -> Result<L4Info<'a>, ParseError> {
    if payload.len() < 8 {
        return Err(ParseError::TruncatedUdp);
    }
    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    let udp_len = u16::from_be_bytes([payload[4], payload[5]]);
    let udp_len_usize = usize::from(udp_len);
    if udp_len < 8 || (!is_fragment && udp_len_usize > payload.len()) {
        return Err(ParseError::InvalidUdpLen {
            udp_len,
            available: payload.len(),
        });
    }

    let udp_pkt = &payload[..udp_len_usize.min(payload.len())];
    let udp_csum = u16::from_be_bytes([udp_pkt[6], udp_pkt[7]]);
    let csum_valid = if !verify_l4_csum {
        true
    } else if udp_csum == 0 {
        addrs.is_ipv4()
    } else {
        let pseudo = addrs.pseudo_sum(IP_PROTO_UDP, u32::from(udp_len));
        ones_complement_valid(pseudo, udp_pkt)
    };

    Ok(L4Info {
        src_port,
        dst_port,
        tcp_flags: 0,
        tcp_window: 0,
        tcp_options: &[],
        seq: 0,
        ack: 0,
        syn_with_payload: false,
        csum_valid,
        norm_flags: 0,
        l4_payload: &udp_pkt[8..],
    })
}

pub(super) fn sum_bytes(bytes: &[u8]) -> u64 {
    let mut sum = 0u64;
    let (chunks, rem) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u64::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = rem.first() {
        sum += u64::from(last) << 8;
    }
    sum
}

pub(super) fn ones_complement_valid(pseudo_sum: u64, data: &[u8]) -> bool {
    let mut sum = pseudo_sum + sum_bytes(data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16) == 0
}
