//! L4 (`TCP`/`UDP`) parsing and Internet checksum validation.

use super::ip::IpAddrPair;
use super::{IP_PROTO_TCP, IP_PROTO_UDP, ParseError, TCP_SYN};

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
    pub(super) l4_payload: &'a [u8],
}

pub(super) fn parse_l4<'a>(
    proto: u8,
    payload: &'a [u8],
    addrs: &IpAddrPair,
    skip_l4_csum: bool,
) -> Result<L4Info<'a>, ParseError> {
    match proto {
        IP_PROTO_TCP => parse_tcp(payload, addrs, skip_l4_csum),
        IP_PROTO_UDP => parse_udp(payload, addrs, skip_l4_csum),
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
            l4_payload: payload,
        }),
    }
}

fn parse_tcp<'a>(
    payload: &'a [u8],
    addrs: &IpAddrPair,
    skip_l4_csum: bool,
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

    let csum_valid = if skip_l4_csum {
        true
    } else {
        let pseudo = addrs.pseudo_sum(IP_PROTO_TCP, payload.len() as u32);
        ones_complement_valid(pseudo, payload)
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
        l4_payload,
    })
}

fn parse_udp<'a>(
    payload: &'a [u8],
    addrs: &IpAddrPair,
    skip_l4_csum: bool,
) -> Result<L4Info<'a>, ParseError> {
    if payload.len() < 8 {
        return Err(ParseError::TruncatedUdp);
    }
    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    let udp_len = u16::from_be_bytes([payload[4], payload[5]]);
    let udp_len_usize = usize::from(udp_len);
    if udp_len < 8 || (!skip_l4_csum && udp_len_usize > payload.len()) {
        return Err(ParseError::InvalidUdpLen {
            udp_len,
            available: payload.len(),
        });
    }

    let udp_pkt = &payload[..udp_len_usize.min(payload.len())];
    let udp_csum = u16::from_be_bytes([udp_pkt[6], udp_pkt[7]]);
    let csum_valid = if skip_l4_csum {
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
        l4_payload: &udp_pkt[8..],
    })
}

pub(super) fn sum_bytes(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    sum
}

pub(super) fn ones_complement_valid(pseudo_sum: u32, data: &[u8]) -> bool {
    let mut sum = pseudo_sum + sum_bytes(data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16) == 0
}
