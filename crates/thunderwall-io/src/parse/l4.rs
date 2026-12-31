//! L4 (`TCP`/`UDP`) parsing and Internet checksum validation.

use thunderwall_common::checksum::ones_complement_valid;
use thunderwall_common::wire::{TCP_MAX_HDR_LEN, TCP_MIN_HDR_LEN, UDP_HDR_LEN};
use thunderwall_common::{IpProto, NormFlags, TcpFlags};

use super::{L4Header, ParseError};
use thunderwall_common::IpAddrPair;

pub struct L4Info<'a> {
    pub header: L4Header<'a>,
    pub csum_valid: bool,
    pub norm_flags: NormFlags,
    pub l4_payload: &'a [u8],
}

pub fn parse_l4<'a>(
    proto: IpProto,
    payload: &'a [u8],
    addrs: &IpAddrPair,
    is_fragment: bool,
    verify_l4_csum: bool,
) -> Result<L4Info<'a>, ParseError> {
    match proto {
        IpProto::TCP => parse_tcp(payload, addrs, verify_l4_csum),
        IpProto::UDP => parse_udp(payload, addrs, is_fragment, verify_l4_csum),
        _ => Ok(L4Info {
            header: L4Header::Other,
            csum_valid: true,
            norm_flags: NormFlags::EMPTY,
            l4_payload: payload,
        }),
    }
}

fn parse_tcp<'a>(
    payload: &'a [u8],
    addrs: &IpAddrPair,
    verify_l4_csum: bool,
) -> Result<L4Info<'a>, ParseError> {
    if payload.len() < TCP_MIN_HDR_LEN {
        return Err(ParseError::TruncatedTcp);
    }
    let data_offset_words = payload[12] >> 4;
    let data_offset = usize::from(data_offset_words) * 4;
    if !(TCP_MIN_HDR_LEN..=TCP_MAX_HDR_LEN).contains(&data_offset) {
        return Err(ParseError::InvalidTcpDataOffset(data_offset_words));
    }
    if payload.len() < data_offset {
        return Err(ParseError::TruncatedTcp);
    }

    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    let seq = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let ack = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
    let flags = TcpFlags::from_bits(payload[13]);
    let window = u16::from_be_bytes([payload[14], payload[15]]);
    let options = &payload[TCP_MIN_HDR_LEN..data_offset];
    let l4_payload = &payload[data_offset..];
    let syn_with_payload = flags.is_syn() && !l4_payload.is_empty();
    let norm_flags = validate_tcp_norm(payload[12], flags, options);

    let csum_valid = if verify_l4_csum {
        let pseudo = addrs.pseudo_sum(IpProto::TCP, payload.len() as u32);
        ones_complement_valid(pseudo, payload)
    } else {
        true
    };

    Ok(L4Info {
        header: L4Header::Tcp {
            src_port,
            dst_port,
            flags,
            window,
            options,
            seq,
            ack,
            syn_with_payload,
        },
        csum_valid,
        norm_flags,
        l4_payload,
    })
}

fn validate_tcp_norm(data_offset_byte: u8, tcp_flags: TcpFlags, tcp_options: &[u8]) -> NormFlags {
    let mut flags = NormFlags::EMPTY;
    // RFC 3540 / RFC 9331 preserve bit 0x01 (NS/AccECN); only 0x0E are strictly reserved.
    if (data_offset_byte & 0x0E) != 0 {
        flags = flags.with(NormFlags::TCP_RESERVED_BITS);
    }

    let null_flags = tcp_flags.bits().trailing_zeros() >= 6;
    let syn_fin = tcp_flags.contains(TcpFlags::SYN.with(TcpFlags::FIN));
    let syn_rst = tcp_flags.contains(TcpFlags::SYN.with(TcpFlags::RST));
    let fin_rst = tcp_flags.contains(TcpFlags::FIN.with(TcpFlags::RST));
    let fin_no_ack = tcp_flags.is_fin() && !tcp_flags.is_ack();
    let urg_no_ack = tcp_flags.is_urg() && !tcp_flags.is_ack();
    if null_flags || syn_fin || syn_rst || fin_rst || fin_no_ack || urg_no_ack {
        flags = flags.with(NormFlags::TCP_INVALID_FLAGS);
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
            flags = flags.with(NormFlags::TCP_MALFORMED_OPTS);
            break;
        }
        let len = usize::from(tcp_options[pos + 1]);
        let bad_fixed = (kind == 2 && len != 4)
            || (kind == 3 && len != 3)
            || (kind == 4 && len != 2)
            || (kind == 8 && len != 10);
        if len < 2 || pos + len > tcp_options.len() || bad_fixed {
            flags = flags.with(NormFlags::TCP_MALFORMED_OPTS);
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
    if payload.len() < UDP_HDR_LEN {
        return Err(ParseError::TruncatedUdp);
    }
    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    let udp_len = u16::from_be_bytes([payload[4], payload[5]]);
    let udp_len_usize = usize::from(udp_len);
    if udp_len_usize < UDP_HDR_LEN || (!is_fragment && udp_len_usize > payload.len()) {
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
        matches!(addrs, IpAddrPair::V4(..))
    } else {
        let pseudo = addrs.pseudo_sum(IpProto::UDP, u32::from(udp_len));
        ones_complement_valid(pseudo, udp_pkt)
    };

    Ok(L4Info {
        header: L4Header::Udp { src_port, dst_port },
        csum_valid,
        norm_flags: NormFlags::EMPTY,
        l4_payload: &udp_pkt[UDP_HDR_LEN..],
    })
}
