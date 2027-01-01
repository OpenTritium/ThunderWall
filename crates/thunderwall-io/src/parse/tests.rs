use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use thunderwall_common::{ArpOp, checksum};

fn build_eth_header(vlans: &[(u16, u16)], ethertype: u16) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    for &(tpid, vid) in vlans {
        frame.extend_from_slice(&tpid.to_be_bytes());
        frame.extend_from_slice(&vid.to_be_bytes());
    }
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame
}

fn build_ipv4_header(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, options: &[u8], flags_frag: u16, l4_len: u16) -> Vec<u8> {
    assert_eq!(options.len() % 4, 0);
    let ihl = 20 + options.len();
    let total_len = ihl as u16 + l4_len;
    let mut hdr = Vec::with_capacity(ihl);
    hdr.push((4 << 4) | (ihl / 4) as u8);
    hdr.push(0);
    hdr.extend_from_slice(&total_len.to_be_bytes());
    hdr.extend_from_slice(&0x1234u16.to_be_bytes());
    hdr.extend_from_slice(&flags_frag.to_be_bytes());
    hdr.push(64);
    hdr.push(proto);
    hdr.extend_from_slice(&[0, 0]);
    hdr.extend_from_slice(&src.octets());
    hdr.extend_from_slice(&dst.octets());
    hdr.extend_from_slice(options);
    let csum = checksum::compute(0, &hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
    hdr
}

fn build_tcp_segment(
    pseudo_sum: u64, src_port: u16, dst_port: u16, seq_ack: (u32, u32), flags: TcpFlags, options: &[u8], payload: &[u8],
) -> Vec<u8> {
    let (seq, ack) = seq_ack;
    assert_eq!(options.len() % 4, 0);
    let hdr_len = 20 + options.len();
    let mut seg = Vec::with_capacity(hdr_len + payload.len());
    seg.extend_from_slice(&src_port.to_be_bytes());
    seg.extend_from_slice(&dst_port.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack.to_be_bytes());
    seg.push(((hdr_len / 4) as u8) << 4);
    seg.push(flags.bits());
    seg.extend_from_slice(&65535u16.to_be_bytes());
    seg.extend_from_slice(&[0, 0]);
    seg.extend_from_slice(&[0, 0]);
    seg.extend_from_slice(options);
    seg.extend_from_slice(payload);
    let csum = checksum::compute(pseudo_sum, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

fn build_udp_datagram(pseudo_sum: u64, src_port: u16, dst_port: u16, payload: &[u8], zero_csum: bool) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut dgram = Vec::with_capacity(usize::from(udp_len));
    dgram.extend_from_slice(&src_port.to_be_bytes());
    dgram.extend_from_slice(&dst_port.to_be_bytes());
    dgram.extend_from_slice(&udp_len.to_be_bytes());
    dgram.extend_from_slice(&[0, 0]);
    dgram.extend_from_slice(payload);
    if !zero_csum {
        let mut csum = checksum::compute(pseudo_sum, &dgram);
        if csum == 0 {
            csum = 0xFFFF;
        }
        dgram[6..8].copy_from_slice(&csum.to_be_bytes());
    }
    dgram
}

fn build_ipv4_tcp_frame(
    vlans: &[(u16, u16)], addrs: (Ipv4Addr, Ipv4Addr), ports: (u16, u16), flags: TcpFlags, ip_opts: &[u8],
    flags_frag: u16, payload: &[u8],
) -> Vec<u8> {
    let (src, dst) = addrs;
    let (src_port, dst_port) = ports;
    let tcp_len = (20 + payload.len()) as u16;
    let pseudo = checksum::ipv4_pseudo_sum(src, dst, IpProto::TCP, tcp_len);
    let tcp = build_tcp_segment(pseudo, src_port, dst_port, (100, 200), flags, &[], payload);
    let ip = build_ipv4_header(src, dst, IpProto::TCP.raw(), ip_opts, flags_frag, tcp_len);
    let mut frame = build_eth_header(vlans, EtherType::IPV4.raw());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&tcp);
    frame
}

fn build_ipv6_header(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload_len: u16) -> Vec<u8> {
    let mut hdr = Vec::with_capacity(40);
    hdr.extend_from_slice(&[0x60, 0, 0, 0]);
    hdr.extend_from_slice(&payload_len.to_be_bytes());
    hdr.push(next_header);
    hdr.push(64);
    hdr.extend_from_slice(&src.octets());
    hdr.extend_from_slice(&dst.octets());
    hdr
}

#[test]
fn ipv4_tcp_valid_checksum_and_canonical_key() {
    let c = Ipv4Addr::new(10, 0, 0, 1);
    let s = Ipv4Addr::new(1, 1, 1, 1);
    let fwd_frame =
        build_ipv4_tcp_frame(&[], (c, s), (50000, 443), TcpFlags::PSH.with(TcpFlags::ACK), &[], 0, b"hello");
    let rev_frame = build_ipv4_tcp_frame(&[], (s, c), (443, 50000), TcpFlags::ACK, &[], 0, b"world");

    let ParsedFrame::Ip(p1) = parse_frame(&fwd_frame).unwrap() else {
        panic!("expected IP frame");
    };
    let ParsedFrame::Ip(p2) = parse_frame(&rev_frame).unwrap() else {
        panic!("expected IP frame");
    };
    assert_eq!(p1.flow_key, p2.flow_key);
    assert_ne!(p1.is_forward, p2.is_forward);
    assert!(p1.csum_valid);
    assert!(p2.csum_valid);
    assert_eq!(p1.ip_version(), IpVersion::V4);
    assert_eq!(p1.ip_proto, IpProto::TCP);
    assert_eq!(p1.src_port(), 50000);
    assert_eq!(p1.dst_port(), 443);
    assert_eq!(p1.tcp_flags(), TcpFlags::PSH.with(TcpFlags::ACK));
    let L4Header::Tcp { seq, ack, .. } = p1.l4 else {
        panic!("expected TCP header");
    };
    assert_eq!(seq, 100);
    assert_eq!(ack, 200);
    assert!(!p1.syn_with_payload());
    assert!(!p1.is_fragment());
    assert_eq!(p1.l4_payload, b"hello");
    assert_eq!(p2.l4_payload, b"world");
}

#[test]
fn ipv4_tcp_bad_checksum_flagged() {
    let mut frame = build_ipv4_tcp_frame(
        &[],
        ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
        (1234, 80),
        TcpFlags::ACK,
        &[],
        0,
        b"ok",
    );
    *frame.last_mut().unwrap() ^= 0x01;
    let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
        panic!("expected IP frame");
    };
    assert!(!p.csum_valid);
}

#[test]
fn ipv4_tcp_zero_checksum_flagged_invalid() {
    let mut frame = build_ipv4_tcp_frame(
        &[],
        ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
        (1234, 80),
        TcpFlags::ACK,
        &[],
        0,
        b"ok",
    );
    frame[14 + 20 + 16] = 0;
    frame[14 + 20 + 17] = 0;
    let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
        panic!("expected IP frame");
    };
    assert!(!p.csum_valid);
}

#[test]
fn ipv4_bad_header_checksum_flagged() {
    let mut frame =
        build_ipv4_tcp_frame(&[], ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()), (1234, 80), TcpFlags::SYN, &[], 0, &[]);
    // Mutate TTL without updating IPv4 header checksum.
    frame[14 + 8] ^= 0x01;
    let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
        panic!("expected IP frame");
    };
    assert!(!p.csum_valid);
}

#[test]
fn ipv4_tcp_variable_ihl_and_invalid_ihl() {
    let frame_24 = build_ipv4_tcp_frame(
        &[],
        ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
        (1234, 443),
        TcpFlags::ACK,
        &[1, 1, 1, 1],
        0,
        b"opt",
    );
    let ParsedFrame::Ip(p) = parse_frame(&frame_24).unwrap() else {
        panic!("expected IP frame");
    };
    assert!(p.csum_valid);
    assert_eq!(p.l4_payload, b"opt");

    let opts_40 = [0x01u8; 40];
    let frame_60 = build_ipv4_tcp_frame(
        &[],
        ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
        (1234, 443),
        TcpFlags::ACK,
        &opts_40,
        0,
        b"max",
    );
    let ParsedFrame::Ip(p60) = parse_frame(&frame_60).unwrap() else {
        panic!("expected IP frame");
    };
    assert!(p60.csum_valid);
    assert_eq!(p60.l4_payload, b"max");

    let mut bad_ihl = frame_24;
    bad_ihl[14] = (4 << 4) | 4; // IHL = 16 bytes
    assert_eq!(parse_frame(&bad_ihl).unwrap_err(), ParseError::InvalidIpv4Ihl(16));
}

#[test]
fn ipv4_tcp_syn_with_payload_and_ethernet_padding_trimmed() {
    let pure_syn = build_ipv4_tcp_frame(
        &[],
        ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
        (1234, 443),
        TcpFlags::SYN,
        &[],
        0,
        &[],
    );
    assert_eq!(pure_syn.len(), 54);
    let mut padded_syn = pure_syn;
    padded_syn.resize(60, 0xaa);
    let ParsedFrame::Ip(p_pure) = parse_frame(&padded_syn).unwrap() else {
        panic!("expected IP frame");
    };
    assert!(p_pure.csum_valid);
    assert!(!p_pure.syn_with_payload());
    assert_eq!(p_pure.l4_payload, []);

    let tfo_syn = build_ipv4_tcp_frame(
        &[],
        ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
        (1234, 443),
        TcpFlags::SYN,
        &[],
        0,
        b"X",
    );
    let ParsedFrame::Ip(p_tfo) = parse_frame(&tfo_syn).unwrap() else {
        panic!("expected IP frame");
    };
    assert!(p_tfo.csum_valid);
    assert!(p_tfo.syn_with_payload());
    assert_eq!(p_tfo.l4_payload, b"X");
}

#[test]
fn ipv4_udp_valid_zero_and_bad_checksum() {
    let src = Ipv4Addr::new(192, 168, 1, 10);
    let dst = Ipv4Addr::new(8, 8, 8, 8);
    let payload = b"dnsquery";
    let pseudo = checksum::ipv4_pseudo_sum(src, dst, IpProto::UDP, (8 + payload.len()) as u16);

    let build = |zero: bool| {
        let udp = build_udp_datagram(pseudo, 54321, 53, payload, zero);
        let ip = build_ipv4_header(src, dst, IpProto::UDP.raw(), &[], 0, udp.len() as u16);
        let mut f = build_eth_header(&[], EtherType::IPV4.raw());
        f.extend_from_slice(&ip);
        f.extend_from_slice(&udp);
        f
    };

    let valid_f = build(false);
    let ParsedFrame::Ip(pv) = parse_frame(&valid_f).unwrap() else {
        panic!("expected IP");
    };
    assert!(pv.csum_valid);
    assert!(matches!(pv.l4, L4Header::Udp { src_port: 54321, dst_port: 53 }));
    assert_eq!(pv.src_port(), 54321);
    assert_eq!(pv.dst_port(), 53);
    assert_eq!(pv.l4_payload, payload);

    let zero_f = build(true);
    let ParsedFrame::Ip(pz) = parse_frame(&zero_f).unwrap() else {
        panic!("expected IP");
    };
    assert!(pz.csum_valid);

    let mut bad_f = valid_f;
    *bad_f.last_mut().unwrap() ^= 0x80;
    let ParsedFrame::Ip(pb) = parse_frame(&bad_f).unwrap() else {
        panic!("expected IP");
    };
    assert!(!pb.csum_valid);
}

#[test]
fn ipv4_udp_checksum_ffff_is_valid() {
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(10, 0, 0, 2);
    // Choose payload so raw sum without checksum hits 0xFFFF => complement is 0 => wire 0xFFFF.
    let mut payload = [0u8, 0u8];
    let pseudo = checksum::ipv4_pseudo_sum(src, dst, IpProto::UDP, 10);
    let base_udp = build_udp_datagram(pseudo, 1000, 2000, &payload, true);
    let partial = checksum::compute(pseudo, &base_udp);
    payload = partial.to_be_bytes();
    let udp = build_udp_datagram(pseudo, 1000, 2000, &payload, false);
    assert_eq!(&udp[6..8], &[0xFF, 0xFF]);

    let ip = build_ipv4_header(src, dst, IpProto::UDP.raw(), &[], 0, udp.len() as u16);
    let mut f = build_eth_header(&[], EtherType::IPV4.raw());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&udp);
    let ParsedFrame::Ip(p) = parse_frame(&f).unwrap() else {
        panic!("expected IP");
    };
    assert!(p.csum_valid);
}

#[test]
fn ipv4_udp_invalid_lengths_rejected() {
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(10, 0, 0, 2);
    let pseudo = checksum::ipv4_pseudo_sum(src, dst, IpProto::UDP, 8);
    let mut udp = build_udp_datagram(pseudo, 1000, 2000, &[], true);
    udp[4..6].copy_from_slice(&7u16.to_be_bytes());
    let ip = build_ipv4_header(src, dst, IpProto::UDP.raw(), &[], 0, 8);
    let mut short_udp = build_eth_header(&[], EtherType::IPV4.raw());
    short_udp.extend_from_slice(&ip);
    short_udp.extend_from_slice(&udp);
    assert_eq!(parse_frame(&short_udp).unwrap_err(), ParseError::InvalidUdpLen { udp_len: 7, available: 8 });

    let mut big_udp = short_udp;
    big_udp[14 + 20 + 4..14 + 20 + 6].copy_from_slice(&9u16.to_be_bytes());
    assert_eq!(parse_frame(&big_udp).unwrap_err(), ParseError::InvalidUdpLen { udp_len: 9, available: 8 });
}

#[test]
fn ipv4_icmp_sets_zero_ports_and_payload() {
    let icmp = [8u8, 0, 0, 0, 0, 1, 0, 2, b'p', b'i', b'n', b'g'];
    let ip =
        build_ipv4_header([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), IpProto::ICMP.raw(), &[], 0, icmp.len() as u16);
    let mut f = build_eth_header(&[], EtherType::IPV4.raw());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&icmp);
    let ParsedFrame::Ip(p) = parse_frame(&f).unwrap() else {
        panic!("expected IP");
    };
    assert_eq!(p.ip_proto, IpProto::ICMP);
    assert_eq!(p.l4, L4Header::Other);
    assert_eq!(p.src_port(), 0);
    assert_eq!(p.dst_port(), 0);
    assert_eq!(p.l4_payload, &icmp[..]);
    assert!(p.csum_valid);
}

#[test]
fn ipv4_fragments_first_and_non_first() {
    // First fragment: MF=1, offset=0, carries TCP header + partial payload (corrupted csum ignored).
    let mut first = build_ipv4_tcp_frame(
        &[],
        ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
        (4444, 80),
        TcpFlags::ACK,
        &[],
        0x2000,
        b"part1",
    );
    // Flip TCP checksum byte to prove L4 checksum is not falsely failing on a partial fragment.
    first[14 + 20 + 16] ^= 0xFF;
    let ParsedFrame::Ip(pf) = parse_frame(&first).unwrap() else {
        panic!("expected IP");
    };
    assert!(pf.is_fragment());
    assert!(pf.more_fragments());
    assert_eq!(pf.frag_offset(), 0);
    assert_eq!(pf.src_port(), 4444);
    assert_eq!(pf.dst_port(), 80);
    assert!(pf.csum_valid);

    // Non-first fragment: MF=0, offset=185 (1480 bytes).
    let body = [0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4];
    let ip =
        build_ipv4_header([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), IpProto::TCP.raw(), &[], 185, body.len() as u16);
    let mut second = build_eth_header(&[], EtherType::IPV4.raw());
    second.extend_from_slice(&ip);
    second.extend_from_slice(&body);
    let ParsedFrame::Ip(ps) = parse_frame(&second).unwrap() else {
        panic!("expected IP");
    };
    assert!(ps.is_fragment());
    assert!(!ps.more_fragments());
    assert_eq!(ps.frag_offset(), 1480);
    assert_eq!(ps.src_port(), 0);
    assert_eq!(ps.dst_port(), 0);
    assert_eq!(ps.l4_payload, &body[..]);
    assert!(ps.csum_valid);
}

#[test]
fn ipv4_first_fragment_too_short_for_tcp_rejected() {
    let ip = build_ipv4_header([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), IpProto::TCP.raw(), &[], 0x2000, 8);
    let mut frame = build_eth_header(&[], EtherType::IPV4.raw());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&[0u8; 8]);
    assert_eq!(parse_frame(&frame).unwrap_err(), ParseError::TruncatedTcp);
}

#[test]
fn ipv4_total_len_bounds_rejected() {
    let mut frame =
        build_ipv4_tcp_frame(&[], ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()), (1, 2), TcpFlags::SYN, &[], 0, &[]);
    frame[14 + 2..14 + 4].copy_from_slice(&19u16.to_be_bytes());
    assert_eq!(
        parse_frame(&frame).unwrap_err(),
        ParseError::InvalidIpv4TotalLen { total_len: 19, ihl: 20, available: 40 }
    );

    frame[14 + 2..14 + 4].copy_from_slice(&41u16.to_be_bytes());
    assert_eq!(
        parse_frame(&frame).unwrap_err(),
        ParseError::InvalidIpv4TotalLen { total_len: 41, ihl: 20, available: 40 }
    );
}

#[test]
fn ethernet_view_keeps_outer_vid_and_borrows_the_exact_payload() {
    let mut frame = build_eth_header(&[(0x88a8, 0xf123), (0x8100, 42)], 0x86dd);
    let payload_start = frame.len();
    assert_eq!(parse_eth_header(&frame[..payload_start - 1]).unwrap_err(), ParseError::TruncatedVlan);
    frame.extend_from_slice(b"short L3");
    let header = parse_eth_header(&frame).unwrap();
    assert_eq!(header.src_mac, MacAddr::new(0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb));
    assert_eq!(header.vlan_stack.outer_id().raw(), 0x123);
    assert_eq!(
        header.vlan_stack.as_slice(),
        &[
            thunderwall_common::VlanTag { tpid: EtherType::QINQ, id: VlanId::new(0x123).unwrap() },
            thunderwall_common::VlanTag { tpid: EtherType::VLAN, id: VlanId::new(42).unwrap() },
        ]
    );
    assert_eq!(header.ethertype, EtherType::IPV6);
    assert_eq!(header.payload, b"short L3");
    assert_eq!(header.payload.as_ptr(), frame[payload_start..].as_ptr());
}

#[test]
fn single_vlan_qinq_and_three_vlans_rejected() {
    let single = build_ipv4_tcp_frame(
        &[(EtherType::VLAN.raw(), 0xE02A)], // PCP=7, VID=42
        ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
        (1234, 443),
        TcpFlags::SYN,
        &[],
        0,
        &[],
    );
    let ParsedFrame::Ip(ps) = parse_frame(&single).unwrap() else {
        panic!("expected IP");
    };
    assert_eq!(ps.vlan_stack.outer_id(), VlanId::new(42).unwrap());
    assert_eq!(ps.vlan_stack.as_slice().len(), 1);
    assert_eq!(ps.flow_key.vlan_id(), VlanId::new(42).unwrap());

    let qinq = build_ipv4_tcp_frame(
        &[(EtherType::QINQ.raw(), 0x2064), (EtherType::VLAN.raw(), 0x00C8)], // outer=100, inner=200
        ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
        (1234, 443),
        TcpFlags::SYN,
        &[],
        0,
        &[],
    );
    let ParsedFrame::Ip(pq) = parse_frame(&qinq).unwrap() else {
        panic!("expected IP");
    };
    assert_eq!(pq.vlan_stack.outer_id(), VlanId::new(100).unwrap());
    assert_eq!(
        pq.vlan_stack.as_slice(),
        &[
            thunderwall_common::VlanTag { tpid: EtherType::QINQ, id: VlanId::new(100).unwrap() },
            thunderwall_common::VlanTag { tpid: EtherType::VLAN, id: VlanId::new(200).unwrap() },
        ]
    );
    assert_eq!(pq.flow_key.vlan_id(), VlanId::new(100).unwrap());

    let three = build_ipv4_tcp_frame(
        &[(EtherType::QINQ.raw(), 10), (EtherType::VLAN.raw(), 20), (EtherType::VLAN.raw(), 30)],
        ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
        (1234, 443),
        TcpFlags::SYN,
        &[],
        0,
        &[],
    );
    assert_eq!(parse_frame(&three).unwrap_err(), ParseError::TooManyVlans);
}

#[test]
fn unknown_ethertype_and_truncations_rejected() {
    assert_eq!(parse_frame(&[0u8; 13]).unwrap_err(), ParseError::TruncatedEthernet);
    let trunc_vlan = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0x00, 0x00, 0x0a];
    assert_eq!(parse_frame(&trunc_vlan).unwrap_err(), ParseError::TruncatedVlan);
    for et in [0x88CCu16, 0x9999] {
        let f = build_eth_header(&[], et);
        assert_eq!(parse_frame(&f).unwrap_err(), ParseError::UnsupportedEtherType(et));
    }
}

#[test]
fn arp_parsing_with_padding_and_malformed() {
    let mut f = build_eth_header(&[(EtherType::VLAN.raw(), 7)], EtherType::ARP.raw());
    let arp_start = f.len();
    f.extend_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
    f.extend_from_slice(&EtherType::IPV4.to_be_bytes()); // PTYPE IPv4
    f.push(6); // HLEN
    f.push(4); // PLEN
    f.extend_from_slice(&1u16.to_be_bytes()); // op: request
    f.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
    f.extend_from_slice(&[192, 168, 1, 5]);
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&[192, 168, 1, 1]);
    f.resize(64, 0); // Ethernet padding

    let ParsedFrame::Arp(arp) = parse_frame(&f).unwrap() else {
        panic!("expected ARP");
    };
    assert_eq!(arp.op, ArpOp::REQUEST);
    assert_eq!(arp.sender_mac, MacAddr::new(0xde, 0xad, 0xbe, 0xef, 0x00, 0x01));
    assert_eq!(arp.target_mac, MacAddr::ZERO);
    assert_eq!(arp.sender_ip.octets(), [192, 168, 1, 5]);
    assert_eq!(arp.target_ip.octets(), [192, 168, 1, 1]);

    let eth = parse_eth_header(&f).unwrap();
    assert_eq!(eth.vlan_stack.outer_id(), VlanId::new(7).unwrap());
    let mut untagged = build_eth_header(&[], EtherType::ARP.raw());
    untagged.extend_from_slice(eth.payload);
    assert_eq!(parse_frame(&untagged), Ok(ParsedFrame::Arp(arp)));

    let short = &f[..arp_start + 27];
    assert_eq!(parse_frame(short).unwrap_err(), ParseError::MalformedArp);

    let mut bad_ptype = f;
    bad_ptype[arp_start + 2..arp_start + 4].copy_from_slice(&EtherType::IPV6.to_be_bytes());
    assert_eq!(parse_frame(&bad_ptype).unwrap_err(), ParseError::MalformedArp);
}

#[test]
fn ipv6_tcp_valid_bad_and_syn_with_payload() {
    let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let payload = b"ipv6data";
    let pseudo = checksum::ipv6_pseudo_sum(src, dst, IpProto::TCP, (20 + payload.len()) as u32);
    let tcp = build_tcp_segment(pseudo, 50000, 443, (1, 2), TcpFlags::SYN, &[], payload);
    let ip = build_ipv6_header(src, dst, IpProto::TCP.raw(), tcp.len() as u16);
    let mut frame = build_eth_header(&[], EtherType::IPV6.raw());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&tcp);

    let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
        panic!("expected IPv6");
    };
    assert_eq!(p.ip_version(), IpVersion::V6);
    assert_eq!(p.flow_key.ip_version(), IpVersion::V6);
    assert!(p.csum_valid);
    assert!(p.syn_with_payload());
    assert_eq!(p.l4_payload, payload);

    *frame.last_mut().unwrap() ^= 0x01;
    let ParsedFrame::Ip(bad) = parse_frame(&frame).unwrap() else {
        panic!("expected IPv6");
    };
    assert!(!bad.csum_valid);
}

#[test]
fn ipv6_udp_valid_zero_and_bad_checksum() {
    let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
    let payload = b"hello6";
    let pseudo = checksum::ipv6_pseudo_sum(src, dst, IpProto::UDP, (8 + payload.len()) as u32);

    let build = |zero: bool| {
        let udp = build_udp_datagram(pseudo, 12345, 53, payload, zero);
        let ip = build_ipv6_header(src, dst, IpProto::UDP.raw(), udp.len() as u16);
        let mut f = build_eth_header(&[], EtherType::IPV6.raw());
        f.extend_from_slice(&ip);
        f.extend_from_slice(&udp);
        f
    };

    let valid = build(false);
    let ParsedFrame::Ip(pv) = parse_frame(&valid).unwrap() else {
        panic!("expected IPv6");
    };
    assert!(pv.csum_valid);
    assert_eq!(pv.l4_payload, payload);

    let zero = build(true);
    let ParsedFrame::Ip(pz) = parse_frame(&zero).unwrap() else {
        panic!("expected IPv6");
    };
    assert!(!pz.csum_valid, "RFC 8200 forbids zero UDP checksum in IPv6");

    let mut bad = valid;
    *bad.last_mut().unwrap() ^= 0x01;
    let ParsedFrame::Ip(pb) = parse_frame(&bad).unwrap() else {
        panic!("expected IPv6");
    };
    assert!(!pb.csum_valid);
}

#[test]
fn ipv6_icmpv6_and_padding_trimmed() {
    let src = Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 2);
    let icmp6 = [128u8, 0, 0, 0];
    let ip = build_ipv6_header(src, dst, IpProto::ICMPV6.raw(), icmp6.len() as u16);
    let mut f = build_eth_header(&[], EtherType::IPV6.raw());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&icmp6);
    f.resize(60, 0xff); // 2B Ethernet padding
    let ParsedFrame::Ip(p) = parse_frame(&f).unwrap() else {
        panic!("expected IPv6");
    };
    assert_eq!(p.ip_proto, IpProto::ICMPV6);
    assert_eq!(p.src_port(), 0);
    assert_eq!(p.dst_port(), 0);
    assert_eq!(p.l4_payload, &icmp6[..]);
}

#[test]
fn ipv6_srh_uses_segment_zero_for_tcp_but_keeps_wire_flow_endpoints() {
    let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    let transit = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let pseudo = checksum::ipv6_pseudo_sum(src, dst, IpProto::TCP, 23);
    let tcp = build_tcp_segment(pseudo, 1234, 443, (1, 2), TcpFlags::ACK, &[], b"odd");
    let mut body = vec![IpProto::TCP.raw(), 5, 4, 1, 1, 0, 0, 0];
    body.extend_from_slice(&dst.octets());
    body.extend_from_slice(&transit.octets());
    body.extend_from_slice(&[124, 6, 1, 2, 3, 4, 5, 6]); // Experimental TLV after the segment list.
    body.extend_from_slice(&tcp);
    let packet = build_ipv6_pkt(src, transit, IpProto::ROUTING.raw(), &body);
    let parsed = parse_ip_packet(&packet).unwrap();
    assert!(parsed.csum_valid);
    assert_eq!(parsed.l4_payload, b"odd");
    assert_eq!(parsed.packet_meta().ips, IpAddrPair::V6(src, transit));
    assert_eq!(parsed.checksum_ips(), IpAddrPair::V6(src, dst));
    let plain = build_ipv6_pkt(src, transit, IpProto::TCP.raw(), &tcp);
    assert_eq!(parsed.flow_key, parse_ip_packet(&plain).unwrap().flow_key);
    assert!(!parse_ip_packet(&plain).unwrap().csum_valid);

    body[23] ^= 1;
    let bad = build_ipv6_pkt(src, transit, IpProto::ROUTING.raw(), &body);
    assert!(!parse_ip_packet(&bad).unwrap().csum_valid);
    assert!(parse_ip_packet_with_l4_csum(&bad, true).unwrap().csum_valid);
}

#[test]
fn ipv6_udp_uses_mobile_reduced_srh_and_compressed_rpl_destinations() {
    let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let transit = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3);
    let pseudo = checksum::ipv6_pseudo_sum(src, dst, IpProto::UDP, 11);
    let udp = build_udp_datagram(pseudo, 53000, 53, b"dns", false);
    let mut full = vec![IpProto::UDP.raw(), 2, 2, 1, 0, 0, 0, 0];
    full.extend_from_slice(&dst.octets());
    let mut reduced = full.clone();
    reduced[2] = 4; // A reduced SRH allows Segments Left == Last Entry + 1.
    // Two suffixes (2 + 1 bytes) and five padding bytes.
    let rpl = vec![IpProto::UDP.raw(), 1, 3, 2, 0xef, 0x50, 0, 0, 0, 4, 3, 0, 0, 0, 0, 0];
    for mut body in [full, reduced, rpl] {
        body.extend_from_slice(&udp);
        let packet = build_ipv6_pkt(src, transit, IpProto::ROUTING.raw(), &body);
        let parsed = parse_ip_packet(&packet).unwrap();
        assert!(parsed.csum_valid);
        assert_eq!(parsed.checksum_ips(), IpAddrPair::V6(src, dst));
        assert_eq!(parsed.l4_payload, b"dns");
    }
}

#[test]
fn ipv6_spent_and_unsupported_routes_follow_segments_left() {
    let src = Ipv6Addr::LOCALHOST;
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let pseudo = checksum::ipv6_pseudo_sum(src, dst, IpProto::UDP, 8);
    let udp = build_udp_datagram(pseudo, 1234, 53, &[], false);
    for ty in [0, 5, 6, 253] {
        let mut body = vec![IpProto::UDP.raw(), 0, ty, 0, 0, 0, 0, 0];
        body.extend_from_slice(&udp);
        let packet = build_ipv6_pkt(src, dst, IpProto::ROUTING.raw(), &body);
        let parsed = parse_ip_packet(&packet).unwrap();
        assert!(parsed.csum_valid);
        assert_eq!(parsed.checksum_ips(), parsed.packet_meta().ips);
        body[3] = 1;
        let packet = build_ipv6_pkt(src, dst, IpProto::ROUTING.raw(), &body);
        assert_eq!(parse_ip_packet(&packet), Err(ParseError::UnsupportedIpv6Routing(ty)));
    }
}

#[test]
fn malformed_active_ipv6_routes_cannot_read_into_transport_data() {
    for (len, ty, left, field, pad) in [
        (0, 2, 1, 0, 0),
        (2, 2, 2, 0, 0),
        (0, 4, 1, 0, 0),
        (2, 4, 1, 1, 0),
        (2, 4, 2, 0, 0),
        (0, 3, 1, 0, 0),
        (1, 3, 1, 0xff, 0x80),
        (1, 3, 1, 0xef, 0),
        (1, 3, 3, 0xef, 0x50),
    ] {
        let mut body = vec![IpProto::ICMPV6.raw(), len, ty, left, field, pad, 0, 0];
        body.resize(8 + usize::from(len) * 8 + 32, 0);
        let packet = build_ipv6_pkt([1; 16].into(), [2; 16].into(), IpProto::ROUTING.raw(), &body);
        assert_eq!(parse_ip_packet(&packet), Err(ParseError::MalformedIpv6Routing));
    }
}

#[test]
fn ipv6_atomic_fragment_after_routing_still_verifies_udp() {
    let src = Ipv6Addr::LOCALHOST;
    let transit = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3);
    let pseudo = checksum::ipv6_pseudo_sum(src, dst, IpProto::UDP, 9);
    let mut body = vec![IpProto::FRAGMENT.raw(), 2, 4, 1, 0, 0, 0, 0];
    body.extend_from_slice(&dst.octets());
    body.extend_from_slice(&[IpProto::UDP.raw(), 0, 0, 0, 0, 0, 0, 1]);
    body.extend_from_slice(&build_udp_datagram(pseudo, 1000, 53, b"a", false));
    let mut packet = build_ipv6_pkt(src, transit, IpProto::ROUTING.raw(), &body);
    assert!(parse_ip_packet(&packet).unwrap().csum_valid);
    *packet.last_mut().unwrap() ^= 1;
    assert!(!parse_ip_packet(&packet).unwrap().csum_valid);
}

#[test]
fn ipv6_ext_headers_four_accepted_five_rejected() {
    let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let pseudo = checksum::ipv6_pseudo_sum(src, dst, IpProto::TCP, 20);
    let tcp = build_tcp_segment(pseudo, 1000, 443, (0, 0), TcpFlags::SYN, &[], &[]);

    // 4 ext headers: HBH(8B) -> Routing(8B) -> DestOpts(8B) -> AH(12B, hdr_ext_len=1) -> TCP
    let mut body4 = Vec::new();
    body4.extend_from_slice(&[IpProto::ROUTING.raw(), 0, 0, 0, 0, 0, 0, 0]);
    body4.extend_from_slice(&[IpProto::DSTOPT.raw(), 0, 0, 0, 0, 0, 0, 0]);
    body4.extend_from_slice(&[IpProto::AH.raw(), 0, 0, 0, 0, 0, 0, 0]);
    body4.extend_from_slice(&[IpProto::TCP.raw(), 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    body4.extend_from_slice(&tcp);

    let ip4 = build_ipv6_header(src, dst, IpProto::HOPOPT.raw(), body4.len() as u16);
    let mut f4 = build_eth_header(&[], EtherType::IPV6.raw());
    f4.extend_from_slice(&ip4);
    f4.extend_from_slice(&body4);

    let ParsedFrame::Ip(p4) = parse_frame(&f4).unwrap() else {
        panic!("expected IPv6");
    };
    assert!(p4.csum_valid);
    assert_eq!(p4.ip_proto, IpProto::TCP);
    assert_eq!(p4.src_port(), 1000);
    assert_eq!(p4.dst_port(), 443);

    // 5 ext headers: prepend another HBH -> rejected.
    let mut body5 = vec![IpProto::HOPOPT.raw(), 0, 0, 0, 0, 0, 0, 0];
    body5.extend_from_slice(&body4);
    let ip5 = build_ipv6_header(src, dst, IpProto::HOPOPT.raw(), body5.len() as u16);
    let mut f5 = build_eth_header(&[], EtherType::IPV6.raw());
    f5.extend_from_slice(&ip5);
    f5.extend_from_slice(&body5);
    assert_eq!(parse_frame(&f5).unwrap_err(), ParseError::TooManyExtHeaders);

    // 4 ext headers followed by Fragment header (5th) -> rejected.
    let mut body5_frag = Vec::new();
    body5_frag.extend_from_slice(&[IpProto::ROUTING.raw(), 0, 0, 0, 0, 0, 0, 0]);
    body5_frag.extend_from_slice(&[IpProto::DSTOPT.raw(), 0, 0, 0, 0, 0, 0, 0]);
    body5_frag.extend_from_slice(&[IpProto::AH.raw(), 0, 0, 0, 0, 0, 0, 0]);
    body5_frag.extend_from_slice(&[IpProto::FRAGMENT.raw(), 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    body5_frag.extend_from_slice(&[IpProto::TCP.raw(), 0, 0x00, 0x01, 0, 0, 0, 1]);
    let ip5f = build_ipv6_header(src, dst, IpProto::HOPOPT.raw(), body5_frag.len() as u16);
    let mut f5f = build_eth_header(&[], EtherType::IPV6.raw());
    f5f.extend_from_slice(&ip5f);
    f5f.extend_from_slice(&body5_frag);
    assert_eq!(parse_frame(&f5f).unwrap_err(), ParseError::TooManyExtHeaders);
}

#[test]
fn fragment_lookup_stops_before_fragmentable_options_but_l4_resumes() {
    // Hop-by-Hop (8) -> AH (12) -> Fragment (8) -> Destination Options (8) -> ICMPv6.
    let mut body = vec![IpProto::AH.raw(), 0, 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(&[IpProto::FRAGMENT.raw(), 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    body.extend_from_slice(&[IpProto::DSTOPT.raw(), 0, 0, 1, 0xde, 0xad, 0xbe, 0xef]);
    body.extend_from_slice(&[IpProto::ICMPV6.raw(), 0, 0, 0, 0, 0, 0, 0]);
    body.extend_from_slice(b"01234567");

    for len in 0..28 {
        assert_eq!(find_ipv6_fragment(IpProto::HOPOPT, &body[..len]), Err(ParseError::TruncatedExtHeader));
    }
    let frag = find_ipv6_fragment(IpProto::HOPOPT, &body).unwrap().unwrap();
    assert_eq!(frag.ident, 0xdead_beef);
    assert_eq!(frag.next_header, IpProto::DSTOPT);
    assert_eq!(frag.info, IpFragInfo { offset: 0, more_fragments: true });
    assert_eq!(frag.payload, &body[28..]);
    assert_eq!(frag.payload.as_ptr(), body[28..].as_ptr());

    let pkt = build_ipv6_pkt([1; 16].into(), [2; 16].into(), IpProto::HOPOPT.raw(), &body);
    let parsed = parse_ip_packet(&pkt).unwrap();
    assert_eq!(parsed.fragment, Some(frag.info));
    assert_eq!(parsed.ip_proto, IpProto::ICMPV6);
    assert_eq!(parsed.l4_payload, b"01234567");

    // Resuming after the Fragment header must not reset the four-header budget.
    body[28] = IpProto::ROUTING.raw();
    let pkt = build_ipv6_pkt([1; 16].into(), [2; 16].into(), IpProto::HOPOPT.raw(), &body);
    assert_eq!(parse_ip_packet(&pkt).unwrap_err(), ParseError::TooManyExtHeaders);

    // Non-initial fragments contain arbitrary bytes, not the next extension header.
    body[23] = 8;
    let pkt = build_ipv6_pkt([1; 16].into(), [2; 16].into(), IpProto::HOPOPT.raw(), &body);
    let parsed = parse_ip_packet(&pkt).unwrap();
    assert_eq!(parsed.fragment, Some(IpFragInfo { offset: 8, more_fragments: false }));
    assert_eq!(parsed.ip_proto, IpProto::DSTOPT);
    assert_eq!(parsed.l4_payload, &body[28..]);
    assert_eq!(find_ipv6_fragment(IpProto::ESP, &body), Ok(None));
}

#[test]
fn ipv6_fragment_first_and_non_first() {
    let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let pseudo = checksum::ipv6_pseudo_sum(src, dst, IpProto::TCP, 24);
    let mut tcp = build_tcp_segment(pseudo, 2222, 443, (1, 2), TcpFlags::ACK, &[], b"frag");
    tcp[16] ^= 0xFF; // partial fragment shouldn't fail L4 checksum

    let mut body_first = vec![IpProto::TCP.raw(), 0, 0x00, 0x01, 0, 0, 0, 9]; // offset=0, M=1
    body_first.extend_from_slice(&tcp);
    let ip_first = build_ipv6_header(src, dst, IpProto::FRAGMENT.raw(), body_first.len() as u16);
    let mut f_first = build_eth_header(&[], EtherType::IPV6.raw());
    f_first.extend_from_slice(&ip_first);
    f_first.extend_from_slice(&body_first);

    let ParsedFrame::Ip(pf) = parse_frame(&f_first).unwrap() else {
        panic!("expected IPv6");
    };
    assert!(pf.is_fragment());
    assert!(pf.more_fragments());
    assert_eq!(pf.frag_offset(), 0);
    assert_eq!(pf.src_port(), 2222);
    assert_eq!(pf.dst_port(), 443);
    assert!(pf.csum_valid);

    let mut body_next = vec![IpProto::TCP.raw(), 0, 0x00, 0x10, 0, 0, 0, 9]; // offset=16, M=0
    body_next.extend_from_slice(b"tail");
    let ip_next = build_ipv6_header(src, dst, IpProto::FRAGMENT.raw(), body_next.len() as u16);
    let mut f_next = build_eth_header(&[], EtherType::IPV6.raw());
    f_next.extend_from_slice(&ip_next);
    f_next.extend_from_slice(&body_next);

    let ParsedFrame::Ip(pn) = parse_frame(&f_next).unwrap() else {
        panic!("expected IPv6");
    };
    assert!(pn.is_fragment());
    assert!(!pn.more_fragments());
    assert_eq!(pn.frag_offset(), 16);
    assert_eq!(pn.src_port(), 0);
    assert_eq!(pn.dst_port(), 0);
    assert_eq!(pn.l4_payload, b"tail");
    assert!(pn.csum_valid);
}

#[test]
fn ipv6_payload_len_and_truncations_rejected() {
    let src = Ipv6Addr::UNSPECIFIED;
    let dst = Ipv6Addr::UNSPECIFIED;
    let ip = build_ipv6_header(src, dst, IpProto::TCP.raw(), 20);
    let mut f = build_eth_header(&[], EtherType::IPV6.raw());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&[0u8; 10]);
    assert_eq!(parse_frame(&f).unwrap_err(), ParseError::InvalidIpv6PayloadLen { payload_len: 20, available: 10 });

    let ip_ext = build_ipv6_header(src, dst, IpProto::HOPOPT.raw(), 4);
    let mut fe = build_eth_header(&[], EtherType::IPV6.raw());
    fe.extend_from_slice(&ip_ext);
    fe.extend_from_slice(&[IpProto::TCP.raw(), 0, 0, 0]);
    assert_eq!(parse_frame(&fe).unwrap_err(), ParseError::TruncatedExtHeader);
}

#[test]
fn ipv4_udp_first_fragment_accepts_datagram_len_exceeding_fragment() {
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(10, 0, 0, 2);
    let frag_body = [0xaa; 16];
    let mut udp_hdr = [0u8; 8];
    udp_hdr[0..2].copy_from_slice(&5000u16.to_be_bytes());
    udp_hdr[2..4].copy_from_slice(&53u16.to_be_bytes());
    // Full reassembled UDP datagram length exceeds this first fragment's payload.
    udp_hdr[4..6].copy_from_slice(&2008u16.to_be_bytes());

    let ip = build_ipv4_header(src, dst, IpProto::UDP.raw(), &[], 0x2000, (udp_hdr.len() + frag_body.len()) as u16);
    let mut frame = build_eth_header(&[], EtherType::IPV4.raw());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&udp_hdr);
    frame.extend_from_slice(&frag_body);

    let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
        panic!("expected IP");
    };
    assert!(p.is_fragment());
    assert!(p.more_fragments());
    assert_eq!(p.frag_offset(), 0);
    assert_eq!(p.src_port(), 5000);
    assert_eq!(p.dst_port(), 53);
    assert_eq!(p.l4_payload, &frag_body[..]);
    assert!(p.csum_valid);
}

#[test]
fn ipv4_tcp_bad_data_offset_and_truncated_options_rejected() {
    let mut frame =
        build_ipv4_tcp_frame(&[], ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()), (1, 2), TcpFlags::SYN, &[], 0, &[]);
    frame[14 + 20 + 12] = 4 << 4; // 16B
    assert_eq!(parse_frame(&frame).unwrap_err(), ParseError::InvalidTcpDataOffset(4));
    frame[14 + 20 + 12] = 6 << 4; // 24B, only 20B available
    assert_eq!(parse_frame(&frame).unwrap_err(), ParseError::TruncatedTcp);
}

fn build_ipv4_pkt(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let ip = build_ipv4_header(src, dst, proto, &[], 0, payload.len() as u16);
    let mut out = Vec::with_capacity(ip.len() + payload.len());
    out.extend_from_slice(&ip);
    out.extend_from_slice(payload);
    out
}

fn build_ipv6_pkt(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let ip = build_ipv6_header(src, dst, proto, payload.len() as u16);
    let mut out = Vec::with_capacity(ip.len() + payload.len());
    out.extend_from_slice(&ip);
    out.extend_from_slice(payload);
    out
}

#[expect(clippy::too_many_arguments)]
fn build_gre_packet(
    flags0: u8, flags1: u8, proto: u16, key: Option<u32>, seq: Option<u32>, include_csum: bool, bad_csum: bool,
    inner: &[u8],
) -> Vec<u8> {
    let mut b0 = flags0;
    if include_csum {
        b0 |= 0x80;
    }
    if key.is_some() {
        b0 |= 0x20;
    }
    if seq.is_some() {
        b0 |= 0x10;
    }
    let mut out = Vec::with_capacity(16 + inner.len());
    out.push(b0);
    out.push(flags1);
    out.extend_from_slice(&proto.to_be_bytes());
    if include_csum {
        out.extend_from_slice(&[0, 0, 0, 0]);
    }
    if let Some(k) = key {
        out.extend_from_slice(&k.to_be_bytes());
    }
    if let Some(s) = seq {
        out.extend_from_slice(&s.to_be_bytes());
    }
    out.extend_from_slice(inner);
    if include_csum {
        let mut csum = checksum::compute(0, &out);
        if bad_csum {
            csum ^= 0x00FF;
        }
        out[4..6].copy_from_slice(&csum.to_be_bytes());
    }
    out
}

fn wrap_eth(src_mac: MacAddr, vlans: &[(u16, u16)], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&src_mac.octets());
    for &(tpid, vid) in vlans {
        frame.extend_from_slice(&tpid.to_be_bytes());
        frame.extend_from_slice(&vid.to_be_bytes());
    }
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn ipv4_tcp_bytes(
    src: Ipv4Addr, dst: Ipv4Addr, ports: (u16, u16), flags: TcpFlags, opts: &[u8], payload: &[u8],
) -> Vec<u8> {
    let tcp_len = (20 + opts.len() + payload.len()) as u16;
    let pseudo = checksum::ipv4_pseudo_sum(src, dst, IpProto::TCP, tcp_len);
    let tcp = build_tcp_segment(pseudo, ports.0, ports.1, (10, 20), flags, opts, payload);
    build_ipv4_pkt(src, dst, IpProto::TCP.raw(), &tcp)
}

fn ipv6_tcp_bytes(
    src: Ipv6Addr, dst: Ipv6Addr, ports: (u16, u16), flags: TcpFlags, opts: &[u8], payload: &[u8],
) -> Vec<u8> {
    let tcp_len = (20 + opts.len() + payload.len()) as u32;
    let pseudo = checksum::ipv6_pseudo_sum(src, dst, IpProto::TCP, tcp_len);
    let tcp = build_tcp_segment(pseudo, ports.0, ports.1, (10, 20), flags, opts, payload);
    build_ipv6_pkt(src, dst, IpProto::TCP.raw(), &tcp)
}

#[test]
fn parses_src_mac_hop_limit_tcp_window_and_options() {
    let opts = [2, 4, 0x05, 0xb4, 4, 2, 1, 3, 3, 7, 0, 0];
    let v4_pkt = ipv4_tcp_bytes([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), (55555, 443), TcpFlags::SYN, &opts, &[]);
    let f4 = wrap_eth(MacAddr::new(0x52, 0x54, 0x00, 0x00, 0x00, 0x01), &[], EtherType::IPV4.raw(), &v4_pkt);
    let ParsedFrame::Ip(p4) = parse_frame(&f4).unwrap() else {
        panic!("expected IPv4");
    };
    assert_eq!(p4.src_mac, MacAddr::new(0x52, 0x54, 0x00, 0x00, 0x00, 0x01));
    assert_eq!(p4.hop_limit, 64);
    let L4Header::Tcp { window, options, .. } = p4.l4 else {
        panic!("expected TCP header");
    };
    assert_eq!(window, 65535);
    assert_eq!(options, &opts);
    assert!(p4.tunnel.is_none());

    let src6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let dst6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
    let v6_pkt = ipv6_tcp_bytes(src6, dst6, (44444, 80), TcpFlags::SYN, &opts, &[]);
    let mut f6 = wrap_eth(MacAddr::new(0x52, 0x54, 0x00, 0x00, 0x00, 0x02), &[], EtherType::IPV6.raw(), &v6_pkt);
    f6[14 + 7] = 255;
    let ParsedFrame::Ip(p6) = parse_frame(&f6).unwrap() else {
        panic!("expected IPv6");
    };
    assert_eq!(p6.src_mac, MacAddr::new(0x52, 0x54, 0x00, 0x00, 0x00, 0x02));
    assert_eq!(p6.hop_limit, 255);
    let L4Header::Tcp { window, options, .. } = p6.l4 else {
        panic!("expected TCP header");
    };
    assert_eq!(window, 65535);
    assert_eq!(options, &opts);
    assert!(p6.tunnel.is_none());
}

#[test]
#[expect(clippy::too_many_lines)]
fn decapsulates_gre_variants_gretap_ipip_and_6in4() {
    let inner_v4 =
        ipv4_tcp_bytes([192, 168, 10, 1].into(), [192, 168, 20, 2].into(), (40000, 443), TcpFlags::ACK, &[], b"inner");
    let outer_src = Ipv4Addr::new(10, 1, 1, 1);
    let outer_dst = Ipv4Addr::new(10, 1, 1, 2);

    // Plain GRE
    let gre_plain = build_gre_packet(0, 0, EtherType::IPV4.raw(), None, None, false, false, &inner_v4);
    let outer = build_ipv4_pkt(outer_src, outer_dst, IpProto::GRE.raw(), &gre_plain);
    let frame = wrap_eth(MacAddr::new(0xaa, 0, 0, 0, 0, 1), &[], EtherType::IPV4.raw(), &outer);
    let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
        panic!("expected GRE inner IP");
    };
    assert!(p.csum_valid);
    let t = p.tunnel.expect("expected GRE tunnel metadata");
    assert_eq!(t.depth, 1);
    assert_eq!(t.outer_proto, IpProto::GRE);
    assert_eq!(t.outer_ips.version(), IpVersion::V4);
    assert_eq!(t.outer_ips.src(), std::net::IpAddr::from(outer_src));
    assert_eq!(t.outer_ips.dst(), std::net::IpAddr::from(outer_dst));
    assert_eq!(t.gre_key, None);
    assert_eq!(p.dst_port(), 443);
    assert_eq!(p.l4_payload, b"inner");

    // GRE with C+K+S (valid checksum) and bad checksum
    let gre_cks = build_gre_packet(0, 0, EtherType::IPV4.raw(), Some(42), Some(7), true, false, &inner_v4);
    let f_cks = wrap_eth(
        MacAddr::new(0xaa, 0, 0, 0, 0, 1),
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt(outer_src, outer_dst, IpProto::GRE.raw(), &gre_cks),
    );
    let ParsedFrame::Ip(p_cks) = parse_frame(&f_cks).unwrap() else {
        panic!("expected GRE CKS inner IP");
    };
    assert!(p_cks.csum_valid);
    assert_eq!(p_cks.tunnel.unwrap().gre_key, Some(42));

    let gre_bad = build_gre_packet(0, 0, EtherType::IPV4.raw(), Some(42), Some(7), true, true, &inner_v4);
    let f_bad = wrap_eth(
        MacAddr::new(0xaa, 0, 0, 0, 0, 1),
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt(outer_src, outer_dst, IpProto::GRE.raw(), &gre_bad),
    );
    let ParsedFrame::Ip(p_bad) = parse_frame(&f_bad).unwrap() else {
        panic!("expected GRE bad-csum inner IP");
    };
    assert!(!p_bad.csum_valid);

    // GRETAP (0x6558) with inner VLAN updates src_mac
    let inner_eth = wrap_eth(
        MacAddr::new(0xde, 0xad, 0xbe, 0xef, 0x01, 0x02),
        &[(EtherType::VLAN.raw(), 55)],
        EtherType::IPV4.raw(),
        &inner_v4,
    );
    let gre_teb = build_gre_packet(0, 0, EtherType::TEB.raw(), Some(9), None, false, false, &inner_eth);
    let f_teb = wrap_eth(
        MacAddr::new(0xaa, 0, 0, 0, 0, 1),
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt(outer_src, outer_dst, IpProto::GRE.raw(), &gre_teb),
    );
    let ParsedFrame::Ip(p_teb) = parse_frame(&f_teb).unwrap() else {
        panic!("expected GRETAP inner IP");
    };
    assert!(p_teb.csum_valid);
    assert_eq!(p_teb.src_mac, MacAddr::new(0xde, 0xad, 0xbe, 0xef, 0x01, 0x02));
    assert_eq!(p_teb.vlan_stack.outer_id(), VlanId::new(55).unwrap());
    assert_eq!(p_teb.tunnel.unwrap().gre_key, Some(9));

    // IPIP (4)
    let f_ipip = wrap_eth(
        MacAddr::new(0xaa, 0, 0, 0, 0, 1),
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt(outer_src, outer_dst, IpProto::IPIP.raw(), &inner_v4),
    );
    let ParsedFrame::Ip(p_ipip) = parse_frame(&f_ipip).unwrap() else {
        panic!("expected IPIP inner IP");
    };
    assert!(p_ipip.csum_valid);
    let t_ipip = p_ipip.tunnel.expect("expected IPIP tunnel metadata");
    assert_eq!(t_ipip.depth, 1);
    assert_eq!(t_ipip.outer_proto, IpProto::IPIP);
    assert_eq!(p_ipip.l4_payload, b"inner");

    // Bad outer IPv4 header checksum propagates
    let mut f_bad_outer = f_ipip;
    f_bad_outer[14 + 8] ^= 0x01;
    let ParsedFrame::Ip(p_bo) = parse_frame(&f_bad_outer).unwrap() else {
        panic!("expected IPIP bad outer");
    };
    assert!(!p_bo.csum_valid);

    // IPv6-in-IPv4 (6in4) and IPv6-in-IPv6 (6in6)
    let src6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let dst6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let inner_v6 = ipv6_tcp_bytes(src6, dst6, (12345, 443), TcpFlags::ACK, &[], b"v6in");
    let f_6in4 = wrap_eth(
        MacAddr::new(0xaa, 0, 0, 0, 0, 1),
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt(outer_src, outer_dst, IpProto::IP6IP.raw(), &inner_v6),
    );
    let ParsedFrame::Ip(p_6in4) = parse_frame(&f_6in4).unwrap() else {
        panic!("expected 6in4");
    };
    assert!(p_6in4.csum_valid);
    assert_eq!(p_6in4.ip_version(), IpVersion::V6);
    let t_6in4 = p_6in4.tunnel.expect("expected 6in4 tunnel metadata");
    assert_eq!(t_6in4.outer_ips.version(), IpVersion::V4);
    assert_eq!(t_6in4.outer_proto, IpProto::IP6IP);
    assert_eq!(p_6in4.l4_payload, b"v6in");

    let outer_src6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    let outer_dst6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    let f_6in6 = wrap_eth(
        MacAddr::new(0xaa, 0, 0, 0, 0, 1),
        &[],
        EtherType::IPV6.raw(),
        &build_ipv6_pkt(outer_src6, outer_dst6, IpProto::IP6IP.raw(), &inner_v6),
    );
    let ParsedFrame::Ip(p_6in6) = parse_frame(&f_6in6).unwrap() else {
        panic!("expected 6in6");
    };
    assert!(p_6in6.csum_valid);
    let t_6in6 = p_6in6.tunnel.expect("expected 6in6 tunnel metadata");
    assert_eq!(t_6in6.outer_ips.version(), IpVersion::V6);
    assert_eq!(t_6in6.outer_ips.src(), std::net::IpAddr::from(outer_src6));
    assert_eq!(p_6in6.l4_payload, b"v6in");
}

#[test]
fn two_nested_tunnel_layers_preserve_outer_metadata() {
    let inner = ipv4_tcp_bytes([172, 16, 0, 1].into(), [172, 16, 0, 2].into(), (1111, 80), TcpFlags::ACK, &[], b"deep");
    // Layer 2: GRE(key=77), Layer 1: IPIP
    let gre = build_gre_packet(0, 0, EtherType::IPV4.raw(), Some(77), None, false, false, &inner);
    let mid_ip = build_ipv4_pkt([10, 2, 0, 1].into(), [10, 2, 0, 2].into(), IpProto::GRE.raw(), &gre);
    let outer_ip = build_ipv4_pkt([10, 1, 0, 1].into(), [10, 1, 0, 2].into(), IpProto::IPIP.raw(), &mid_ip);
    let f2 = wrap_eth(MacAddr::ZERO, &[], EtherType::IPV4.raw(), &outer_ip);
    let ParsedFrame::Ip(p2) = parse_frame(&f2).unwrap() else {
        panic!("expected 2-layer tunnel");
    };
    let t2 = p2.tunnel.expect("expected 2-layer tunnel metadata");
    assert_eq!(t2.depth, 2);
    assert_eq!(t2.outer_proto, IpProto::IPIP);
    assert_eq!(t2.outer_ips.src(), std::net::IpAddr::from([10, 1, 0, 1]));
    assert_eq!(t2.gre_key, None);
    assert_eq!(p2.l4_payload, b"deep");

    // Layer 2: IPIP, Layer 1: GRE(key=88)
    let mid_ipip = build_ipv4_pkt([10, 2, 0, 1].into(), [10, 2, 0, 2].into(), IpProto::IPIP.raw(), &inner);
    let outer_gre = build_gre_packet(0, 0, EtherType::IPV4.raw(), Some(88), None, false, false, &mid_ipip);
    let f2b = wrap_eth(
        MacAddr::ZERO,
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt([10, 1, 0, 1].into(), [10, 1, 0, 2].into(), IpProto::GRE.raw(), &outer_gre),
    );
    let ParsedFrame::Ip(p2b) = parse_frame(&f2b).unwrap() else {
        panic!("expected IPIP-in-GRE");
    };
    let t2b = p2b.tunnel.expect("expected IPIP-in-GRE tunnel metadata");
    assert_eq!(t2b.depth, 2);
    assert_eq!(t2b.outer_proto, IpProto::GRE);
    assert_eq!(t2b.gre_key, Some(88));
}

#[test]
fn three_nested_tunnel_layers_are_rejected() {
    let inner = ipv4_tcp_bytes([172, 16, 0, 1].into(), [172, 16, 0, 2].into(), (1111, 80), TcpFlags::ACK, &[], b"deep");
    // 3-layer IPIP-in-IPIP-in-IPIP rejected fail-closed
    let layer3 = build_ipv4_pkt([10, 3, 0, 1].into(), [10, 3, 0, 2].into(), IpProto::IPIP.raw(), &inner);
    let layer2 = build_ipv4_pkt([10, 2, 0, 1].into(), [10, 2, 0, 2].into(), IpProto::IPIP.raw(), &layer3);
    let layer1 = build_ipv4_pkt([10, 1, 0, 1].into(), [10, 1, 0, 2].into(), IpProto::IPIP.raw(), &layer2);
    assert_eq!(
        parse_frame(&wrap_eth(MacAddr::ZERO, &[], EtherType::IPV4.raw(), &layer1)).unwrap_err(),
        ParseError::TooManyTunnels
    );

    // 3-layer GRE-in-GRE-in-GRE rejected fail-closed
    let g3 = build_gre_packet(0, 0, EtherType::IPV4.raw(), None, None, false, false, &inner);
    let g2 = build_gre_packet(
        0,
        0,
        EtherType::IPV4.raw(),
        None,
        None,
        false,
        false,
        &build_ipv4_pkt([10, 3, 0, 1].into(), [10, 3, 0, 2].into(), IpProto::GRE.raw(), &g3),
    );
    let g1 = build_gre_packet(
        0,
        0,
        EtherType::IPV4.raw(),
        None,
        None,
        false,
        false,
        &build_ipv4_pkt([10, 2, 0, 1].into(), [10, 2, 0, 2].into(), IpProto::GRE.raw(), &g2),
    );
    let g_frame = wrap_eth(
        MacAddr::ZERO,
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt([10, 1, 0, 1].into(), [10, 1, 0, 2].into(), IpProto::GRE.raw(), &g1),
    );
    assert_eq!(parse_frame(&g_frame).unwrap_err(), ParseError::TooManyTunnels);
}

#[test]
fn malformed_gre_and_fragmented_outer_tunnel_handled() {
    // Truncated GRE header (only 3 bytes)
    let f_trunc = wrap_eth(
        MacAddr::ZERO,
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), IpProto::GRE.raw(), &[0, 0, 0x08]),
    );
    assert_eq!(parse_frame(&f_trunc).unwrap_err(), ParseError::TruncatedGre);

    // Non-zero version
    let f_ver = wrap_eth(
        MacAddr::ZERO,
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), IpProto::GRE.raw(), &[0, 1, 0x08, 0x00]),
    );
    assert_eq!(parse_frame(&f_ver).unwrap_err(), ParseError::MalformedGre);

    // Routing / reserved bit set
    let f_r = wrap_eth(
        MacAddr::ZERO,
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), IpProto::GRE.raw(), &[0x40, 0, 0x08, 0x00]),
    );
    assert_eq!(parse_frame(&f_r).unwrap_err(), ParseError::MalformedGre);

    // Unsupported GRE protocol type
    let f_unsup = wrap_eth(
        MacAddr::ZERO,
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), IpProto::GRE.raw(), &[0, 0, 0x88, 0x47]),
    );
    assert_eq!(parse_frame(&f_unsup).unwrap_err(), ParseError::UnsupportedGreProtocol(0x8847));

    // GRETAP carrying non-IP (ARP) rejected fail-closed
    let inner_arp = wrap_eth(MacAddr::ZERO, &[], EtherType::ARP.raw(), &[0u8; 28]);
    let gre_arp = build_gre_packet(0, 0, EtherType::TEB.raw(), None, None, false, false, &inner_arp);
    let f_gre_arp = wrap_eth(
        MacAddr::ZERO,
        &[],
        EtherType::IPV4.raw(),
        &build_ipv4_pkt([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), IpProto::GRE.raw(), &gre_arp),
    );
    assert_eq!(parse_frame(&f_gre_arp).unwrap_err(), ParseError::UnsupportedGreProtocol(EtherType::ARP.raw()));

    // Fragmented outer GRE packet is NOT decapsulated yet (so tw-frag reassembles first)
    let ip_frag = build_ipv4_header([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), IpProto::GRE.raw(), &[], 0x2000, 8);
    let mut f_frag = build_eth_header(&[], EtherType::IPV4.raw());
    f_frag.extend_from_slice(&ip_frag);
    f_frag.extend_from_slice(&[0u8; 8]);
    let ParsedFrame::Ip(pf) = parse_frame(&f_frag).unwrap() else {
        panic!("expected fragmented outer GRE");
    };
    assert!(pf.is_fragment());
    assert_eq!(pf.ip_proto, IpProto::GRE);
    assert!(pf.tunnel.is_none());
}

#[test]
fn parse_ip_packet_handles_v4_v6_partial_l4_csum_and_errors() {
    assert_eq!(parse_ip_packet(&[]).unwrap_err(), ParseError::TruncatedIpv4);
    assert_eq!(parse_ip_packet(&[0x50u8; 20]).unwrap_err(), ParseError::InvalidIpv4Version(5));

    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&51234u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = TcpFlags::SYN.bits();
    let mut ipv4 = build_ipv4_pkt([192, 0, 2, 1].into(), [198, 51, 100, 2].into(), IpProto::TCP.raw(), &tcp);
    // Corrupt TCP checksum while keeping IPv4 header checksum valid.
    assert!(!parse_ip_packet(&ipv4).unwrap().csum_valid);
    let partial = parse_ip_packet_with_l4_csum(&ipv4, true).unwrap();
    assert!(partial.csum_valid);
    assert_eq!(partial.ip_version(), IpVersion::V4);
    assert_eq!(partial.src_port(), 51234);
    assert_eq!(partial.dst_port(), 443);
    assert_eq!(partial.src_mac, MacAddr::ZERO);
    assert_eq!(partial.vlan_stack, VlanStack::EMPTY);

    // Corrupt IPv4 header checksum: MUST remain invalid even with trust_l4_csum = true.
    ipv4[10] ^= 0xff;
    assert!(!parse_ip_packet_with_l4_csum(&ipv4, true).unwrap().csum_valid);

    // IPv6 raw packet.
    let mut ipv6 = vec![0u8; 40 + 8];
    ipv6[0] = 0x60;
    ipv6[4..6].copy_from_slice(&8u16.to_be_bytes());
    ipv6[6] = IpProto::UDP.raw();
    ipv6[7] = 64;
    ipv6[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    ipv6[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    ipv6[40..42].copy_from_slice(&40000u16.to_be_bytes());
    ipv6[42..44].copy_from_slice(&53u16.to_be_bytes());
    ipv6[44..46].copy_from_slice(&8u16.to_be_bytes());
    let parsed_v6 = parse_ip_packet_with_l4_csum(&ipv6, true).unwrap();
    assert!(parsed_v6.csum_valid);
    assert_eq!(parsed_v6.ip_version(), IpVersion::V6);
    assert_eq!(parsed_v6.dst_port(), 53);
}

fn build_ipv4_tcp_raw(ip_opts: &[u8], data_offset_lo: u8, tcp_flags: u8, tcp_opts: &[u8], payload: &[u8]) -> Vec<u8> {
    assert_eq!(ip_opts.len() % 4, 0);
    assert_eq!(tcp_opts.len() % 4, 0);
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(93, 184, 216, 34);
    let tcp_hdr_len = 20 + tcp_opts.len();
    let mut seg = Vec::with_capacity(tcp_hdr_len + payload.len());
    seg.extend_from_slice(&40000u16.to_be_bytes());
    seg.extend_from_slice(&443u16.to_be_bytes());
    seg.extend_from_slice(&1u32.to_be_bytes());
    seg.extend_from_slice(&1u32.to_be_bytes());
    seg.push((((tcp_hdr_len / 4) as u8) << 4) | (data_offset_lo & 0x0F));
    seg.push(tcp_flags);
    seg.extend_from_slice(&65535u16.to_be_bytes());
    seg.extend_from_slice(&[0, 0, 0, 0]);
    seg.extend_from_slice(tcp_opts);
    seg.extend_from_slice(payload);
    let pseudo = checksum::ipv4_pseudo_sum(src, dst, IpProto::TCP, seg.len() as u16);
    let csum = checksum::compute(pseudo, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());

    let mut frame = build_eth_header(&[], EtherType::IPV4.raw());
    frame.extend_from_slice(&build_ipv4_header(src, dst, IpProto::TCP.raw(), ip_opts, 0, seg.len() as u16));
    frame.extend_from_slice(&seg);
    frame
}

#[test]
fn normalization_ipv4_options_source_route_and_malformed() {
    // Valid NOP + EOOL padding.
    let f_ok = build_ipv4_tcp_raw(&[1, 1, 0, 0], 0, TcpFlags::SYN.bits(), &[], &[]);
    let ParsedFrame::Ip(p_ok) = parse_frame(&f_ok).unwrap() else {
        panic!("expected ip");
    };
    assert!(p_ok.norm_flags.is_empty());

    // LSRR (0x83, len=7) and SSRR (0x89, len=7) with trailing EOOL.
    let f_lsrr = build_ipv4_tcp_raw(&[0x83, 7, 4, 1, 2, 3, 4, 0], 0, TcpFlags::SYN.bits(), &[], &[]);
    let ParsedFrame::Ip(p_lsrr) = parse_frame(&f_lsrr).unwrap() else {
        panic!("expected ip");
    };
    assert!(p_lsrr.norm_flags.contains(NormFlags::IPV4_SOURCE_ROUTE));
    assert!(p_lsrr.norm_flags.has_strict_violation());

    let f_strict = build_ipv4_tcp_raw(&[0x89, 7, 4, 1, 2, 3, 4, 0], 0, TcpFlags::SYN.bits(), &[], &[]);
    let ParsedFrame::Ip(p_strict) = parse_frame(&f_strict).unwrap() else {
        panic!("expected ip");
    };
    assert!(p_strict.norm_flags.contains(NormFlags::IPV4_SOURCE_ROUTE));

    // Malformed TLV lengths: len=1 and len overflowing option slice.
    let f_short = build_ipv4_tcp_raw(&[0x07, 1, 0, 0], 0, TcpFlags::SYN.bits(), &[], &[]);
    let ParsedFrame::Ip(p_short) = parse_frame(&f_short).unwrap() else {
        panic!("expected ip");
    };
    assert!(p_short.norm_flags.contains(NormFlags::IPV4_MALFORMED_OPTS));

    let f_over = build_ipv4_tcp_raw(&[0x07, 8, 0, 0], 0, TcpFlags::SYN.bits(), &[], &[]);
    let ParsedFrame::Ip(p_over) = parse_frame(&f_over).unwrap() else {
        panic!("expected ip");
    };
    assert!(p_over.norm_flags.contains(NormFlags::IPV4_MALFORMED_OPTS));
}

#[test]
fn normalization_tcp_reserved_bits_flags_and_options() {
    // Reserved bits 0x0E flagged; AccECN bit 0x01 and RFC 3168 SYN|ECE|CWR (0xC2) preserved.
    for bit in [0x02u8, 0x04, 0x08] {
        let f = build_ipv4_tcp_raw(&[], bit, TcpFlags::ACK.bits(), &[], &[]);
        let ParsedFrame::Ip(p) = parse_frame(&f).unwrap() else {
            panic!("expected ip");
        };
        assert!(p.norm_flags.contains(NormFlags::TCP_RESERVED_BITS), "bit=0x{bit:02x}");
    }
    let f_acc = build_ipv4_tcp_raw(&[], 0x01, 0xC2, &[], &[]);
    let ParsedFrame::Ip(p_acc) = parse_frame(&f_acc).unwrap() else {
        panic!("expected ip");
    };
    assert!(p_acc.norm_flags.is_empty());

    // Invalid flag combos: NULL, SYN|FIN, SYN|RST, FIN|RST, FIN without ACK, Xmas (FIN|PSH|URG).
    let invalid = [
        0x00u8,
        TcpFlags::SYN.with(TcpFlags::FIN).bits(),
        TcpFlags::SYN.with(TcpFlags::RST).bits(),
        TcpFlags::FIN.with(TcpFlags::RST).bits(),
        TcpFlags::FIN.bits(),
        TcpFlags::FIN.with(TcpFlags::PSH).bits() | TcpFlags::URG.bits(),
    ];
    for flags in invalid {
        let f = build_ipv4_tcp_raw(&[], 0, flags, &[], &[]);
        let ParsedFrame::Ip(p) = parse_frame(&f).unwrap() else {
            panic!("expected ip");
        };
        assert!(p.norm_flags.contains(NormFlags::TCP_INVALID_FLAGS), "flags=0x{flags:02x}");
    }

    // Valid control combos stay clean.
    for flags in [
        TcpFlags::SYN.bits(),
        TcpFlags::SYN.with(TcpFlags::ACK).bits(),
        TcpFlags::ACK.bits(),
        TcpFlags::PSH.with(TcpFlags::ACK).bits(),
        TcpFlags::FIN.with(TcpFlags::ACK).bits(),
        TcpFlags::RST.bits(),
        TcpFlags::RST.with(TcpFlags::ACK).bits(),
        TcpFlags::URG.with(TcpFlags::ACK).bits(),
        0x52, // SYN|ACK|ECE
    ] {
        let f = build_ipv4_tcp_raw(&[], 0, flags, &[], &[]);
        let ParsedFrame::Ip(p) = parse_frame(&f).unwrap() else {
            panic!("expected ip");
        };
        assert!(p.norm_flags.is_empty(), "flags=0x{flags:02x}");
    }

    // Valid TCP options: MSS(4) + SACKPerm(2) + NOP + WScale(3) + NOP + NOP + Timestamp(10) + EOL.
    let valid_opts = [2, 4, 0x05, 0xb4, 4, 2, 1, 3, 3, 7, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0];
    let f_opts_ok = build_ipv4_tcp_raw(&[], 0, TcpFlags::SYN.bits(), &valid_opts, &[]);
    let ParsedFrame::Ip(p_opts_ok) = parse_frame(&f_opts_ok).unwrap() else {
        panic!("expected ip");
    };
    assert!(p_opts_ok.norm_flags.is_empty());

    // Malformed TCP options: len=0, len overflow, and wrong MSS length (6).
    for bad_opts in [[2, 0, 0, 0].as_slice(), [2, 8, 0, 0].as_slice(), [2, 6, 0x05, 0xb4, 0, 0, 0, 0].as_slice()] {
        let f = build_ipv4_tcp_raw(&[], 0, TcpFlags::SYN.bits(), bad_opts, &[]);
        let ParsedFrame::Ip(p) = parse_frame(&f).unwrap() else {
            panic!("expected ip");
        };
        assert!(p.norm_flags.contains(NormFlags::TCP_MALFORMED_OPTS), "opts={bad_opts:?}");
    }
}

#[test]
fn normalization_propagates_outer_tunnel_ipv4_lsrr() {
    let inner_tcp = build_tcp_segment(
        checksum::ipv4_pseudo_sum([10, 1, 0, 1].into(), [10, 2, 0, 2].into(), IpProto::TCP, 20),
        12345,
        80,
        (1, 1),
        TcpFlags::ACK,
        &[],
        &[],
    );
    let inner_ip = build_ipv4_pkt([10, 1, 0, 1].into(), [10, 2, 0, 2].into(), IpProto::TCP.raw(), &inner_tcp);
    let outer_hdr = build_ipv4_header(
        [192, 0, 2, 1].into(),
        [192, 0, 2, 2].into(),
        IpProto::IPIP.raw(),
        &[0x83, 7, 4, 1, 2, 3, 4, 0],
        0,
        inner_ip.len() as u16,
    );
    let mut frame = build_eth_header(&[], EtherType::IPV4.raw());
    frame.extend_from_slice(&outer_hdr);
    frame.extend_from_slice(&inner_ip);
    let ParsedFrame::Ip(p) = parse_frame(&frame).unwrap() else {
        panic!("expected ip");
    };
    assert_eq!(p.tunnel.unwrap().depth, 1);
    assert!(p.norm_flags.contains(NormFlags::IPV4_SOURCE_ROUTE));
}

#[test]
fn parse_ip_packet_with_l4_csum_true_accepts_bad_csum_but_rejects_bad_udp_len() {
    let src = Ipv4Addr::new(192, 0, 2, 1);
    let dst = Ipv4Addr::new(198, 51, 100, 2);
    let payload = b"abcd";
    let udp_len = (8 + payload.len()) as u16;
    let pseudo = checksum::ipv4_pseudo_sum(src, dst, IpProto::UDP, udp_len);
    let mut udp = build_udp_datagram(pseudo, 40000, 53, payload, false);
    // Corrupt UDP checksum while keeping length valid.
    udp[6] ^= 0xFF;
    let pkt = build_ipv4_pkt(src, dst, IpProto::UDP.raw(), &udp);

    assert!(!parse_ip_packet_with_l4_csum(&pkt, false).unwrap().csum_valid);
    let trusted = parse_ip_packet_with_l4_csum(&pkt, true).unwrap();
    assert!(trusted.csum_valid);
    assert_eq!(trusted.src_port(), 40000);
    assert_eq!(trusted.dst_port(), 53);
    assert_eq!(trusted.l4_payload, payload);

    // Non-fragmented UDP with udp_len > available MUST still be rejected when trust_l4_csum == true.
    let mut bad_len_udp = udp;
    bad_len_udp[4..6].copy_from_slice(&(udp_len + 1).to_be_bytes());
    let bad_len_pkt = build_ipv4_pkt(src, dst, IpProto::UDP.raw(), &bad_len_udp);
    assert_eq!(
        parse_ip_packet_with_l4_csum(&bad_len_pkt, true).unwrap_err(),
        ParseError::InvalidUdpLen { udp_len: udp_len + 1, available: usize::from(udp_len) }
    );
}

#[cfg(any(feature = "afxdp", feature = "nfqueue"))]
#[test]
fn portable_protocol_numbers_match_linux_bindings() {
    for (value, linux) in [
        (ArpOp::REQUEST, libc::ARPOP_REQUEST),
        (ArpOp::REPLY, libc::ARPOP_REPLY),
        (ArpOp::RREQUEST, libc::ARPOP_RREQUEST),
        (ArpOp::RREPLY, libc::ARPOP_RREPLY),
        (ArpOp::INREQUEST, libc::ARPOP_InREQUEST),
        (ArpOp::INREPLY, libc::ARPOP_InREPLY),
        (ArpOp::NAK, libc::ARPOP_NAK),
    ] {
        assert_eq!(value.raw(), linux);
    }
    for (value, linux) in [
        (EtherType::IPV4, libc::ETH_P_IP),
        (EtherType::ARP, libc::ETH_P_ARP),
        (EtherType::TEB, libc::ETH_P_TEB),
        (EtherType::VLAN, libc::ETH_P_8021Q),
        (EtherType::IPV6, libc::ETH_P_IPV6),
        (EtherType::QINQ, libc::ETH_P_8021AD),
        (EtherType::LLDP, libc::ETH_P_LLDP),
    ] {
        assert_eq!(i32::from(value.raw()), linux);
    }
    for (value, linux) in [
        (IpProto::HOPOPT, libc::IPPROTO_HOPOPTS),
        (IpProto::ICMP, libc::IPPROTO_ICMP),
        (IpProto::IPIP, libc::IPPROTO_IPIP),
        (IpProto::TCP, libc::IPPROTO_TCP),
        (IpProto::UDP, libc::IPPROTO_UDP),
        (IpProto::IP6IP, libc::IPPROTO_IPV6),
        (IpProto::ROUTING, libc::IPPROTO_ROUTING),
        (IpProto::FRAGMENT, libc::IPPROTO_FRAGMENT),
        (IpProto::GRE, libc::IPPROTO_GRE),
        (IpProto::ESP, libc::IPPROTO_ESP),
        (IpProto::AH, libc::IPPROTO_AH),
        (IpProto::ICMPV6, libc::IPPROTO_ICMPV6),
        (IpProto::DSTOPT, libc::IPPROTO_DSTOPTS),
    ] {
        assert_eq!(i32::from(value.raw()), linux);
    }
}
