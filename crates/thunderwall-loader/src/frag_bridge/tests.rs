use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use thunderwall_common::{
    IpVersion, L3Mtu,
    wire::{IPV6_FRAG_HDR_LEN, TCP_MIN_HDR_LEN},
};
use thunderwall_io::parse::{ParsedFrame, parse_frame};

const SRC_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const DST_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const SRC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const DST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

fn build_tcp_segment_v4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let mut tcp = vec![0u8; TCP_MIN_HDR_LEN + payload.len()];
    tcp[0..2].copy_from_slice(&49152u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x18; // PSH+ACK
    tcp[TCP_MIN_HDR_LEN..].copy_from_slice(payload);
    let pseudo = checksum::ipv4_pseudo_sum(src, dst, IpProto::TCP, u16::try_from(tcp.len()).expect("tcp len fits u16"));
    let csum = checksum::compute(pseudo, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    tcp
}

fn build_tcp_segment_v6(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let mut tcp = vec![0u8; TCP_MIN_HDR_LEN + payload.len()];
    tcp[0..2].copy_from_slice(&49152u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x18; // PSH+ACK
    tcp[TCP_MIN_HDR_LEN..].copy_from_slice(payload);
    let len = u32::try_from(tcp.len()).expect("tcp len fits u32");
    let pseudo = checksum::ipv6_pseudo_sum(src, dst, IpProto::TCP, len);
    let csum = checksum::compute(pseudo, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    tcp
}

fn push_eth_hdr(buf: &mut Vec<u8>, vlan_id: Option<u16>, ethertype: u16) {
    buf.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dst MAC
    buf.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]); // src MAC
    if let Some(vid) = vlan_id {
        buf.extend_from_slice(&EtherType::VLAN.to_be_bytes());
        buf.extend_from_slice(&vid.to_be_bytes());
    }
    buf.extend_from_slice(&ethertype.to_be_bytes());
}

fn build_ipv4_frame(
    vlan_id: Option<u16>, ident: u16, frag_offset_bytes: u16, more_fragments: bool, ip_proto: u8, payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::new();
    push_eth_hdr(&mut frame, vlan_id, EtherType::IPV4.raw());
    let total_len = u16::try_from(IPV4_MIN_HDR_LEN + payload.len()).expect("fits u16");
    let flags_frag = (if more_fragments { 0x2000 } else { 0 }) | (frag_offset_bytes / 8);
    let mut hdr = [0u8; IPV4_MIN_HDR_LEN];
    hdr[0] = 0x45;
    hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    hdr[4..6].copy_from_slice(&ident.to_be_bytes());
    hdr[6..8].copy_from_slice(&flags_frag.to_be_bytes());
    hdr[8] = 64;
    hdr[9] = ip_proto;
    hdr[12..16].copy_from_slice(&SRC_V4.octets());
    hdr[16..20].copy_from_slice(&DST_V4.octets());
    let csum = checksum::compute(0, &hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(payload);
    frame
}

fn build_ipv6_frame(
    vlan_id: Option<u16>, next_header: u8, frag_hdr: Option<(u8, u16, bool, u32)>, payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::new();
    push_eth_hdr(&mut frame, vlan_id, EtherType::IPV6.raw());
    let ext_len = if frag_hdr.is_some() { IPV6_FRAG_HDR_LEN } else { 0 };
    let ip_payload_len = u16::try_from(ext_len + payload.len()).expect("fits u16");
    let mut hdr = [0u8; IPV6_HDR_LEN];
    hdr[0] = 0x60;
    hdr[4..6].copy_from_slice(&ip_payload_len.to_be_bytes());
    hdr[6] = if frag_hdr.is_some() { IpProto::FRAGMENT.raw() } else { next_header };
    hdr[7] = 64;
    hdr[8..24].copy_from_slice(&SRC_V6.octets());
    hdr[24..40].copy_from_slice(&DST_V6.octets());
    frame.extend_from_slice(&hdr);
    if let Some((inner_nh, offset, mf, ident)) = frag_hdr {
        let frag_field = (offset & 0xFFF8) | u16::from(mf);
        frame.push(inner_nh);
        frame.push(0);
        frame.extend_from_slice(&frag_field.to_be_bytes());
        frame.extend_from_slice(&ident.to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

fn at_ms(ms: u64) -> MonotonicNs {
    MonotonicNs::new(ms * 1_000_000)
}

impl FragBridge {
    fn process_frame(&mut self, frame: &[u8], now: MonotonicNs) -> FragBridgeResult {
        match parse_fragment(frame) {
            Ok(Some(fragment)) => self.push(&fragment, now),
            Ok(None) => panic!("expected a fragment"),
            Err(reason) => FragBridgeResult::Dropped(reason),
        }
    }
}

#[test]
fn non_fragmented_ipv4_and_ipv6_bypass_reassembly() {
    let tcp4 = build_tcp_segment_v4(SRC_V4, DST_V4, b"hello");
    let mut v4 = build_ipv4_frame(None, 0x1234, 0, false, IpProto::TCP.raw(), &tcp4);
    assert!(parse_fragment(&v4).unwrap().is_none());
    v4[ETH_HDR_LEN + 8] ^= 1;
    assert!(parse_fragment(&v4).unwrap().is_none());
    assert!(matches!(parse_frame(&v4), Ok(ParsedFrame::Ip(pkt)) if !pkt.csum_valid));

    let tcp6 = build_tcp_segment_v6(SRC_V6, DST_V6, b"hello");
    let v6 = build_ipv6_frame(None, IpProto::TCP.raw(), None, &tcp6);
    assert!(parse_fragment(&v6).unwrap().is_none());
}

#[test]
fn invalid_ipv4_headers_cannot_start_or_complete_reassembly() {
    let mut bridge = FragBridge::new();
    let tcp = build_tcp_segment_v4(SRC_V4, DST_V4, b"fragment-checksum");
    let mut first = build_ipv4_frame(None, 42, 0, true, IpProto::TCP.raw(), &tcp[..24]);
    let mut last = build_ipv4_frame(None, 42, 24, false, IpProto::TCP.raw(), &tcp[24..]);
    let bad = FragBridgeResult::Dropped(FragDropReason::BadIpv4Checksum);

    first[ETH_HDR_LEN + 8] ^= 1;
    assert_eq!(bridge.process_frame(&first, at_ms(1)), bad);
    assert_eq!(bridge.active_datagrams(), 0);
    first[ETH_HDR_LEN + 8] ^= 1;
    assert_eq!(bridge.process_frame(&first, at_ms(2)), FragBridgeResult::Pending);

    last[ETH_HDR_LEN + 10] ^= 1;
    assert_eq!(bridge.process_frame(&last, at_ms(3)), bad);
    assert_eq!(bridge.active_datagrams(), 1);
    last[ETH_HDR_LEN + 10] ^= 1;
    let len = ETH_HDR_LEN + IPV4_MIN_HDR_LEN + tcp.len();
    assert_eq!(bridge.process_frame(&last, at_ms(4)), FragBridgeResult::Reassembled { len });
    assert_eq!(&bridge.out_frame()[ETH_HDR_LEN + IPV4_MIN_HDR_LEN..len], tcp.as_slice());
}

#[test]
fn ipv4_fragment_checksum_covers_options_but_excludes_payload_and_padding() {
    let mut frame = build_ipv4_frame(Some(42), 7, 0, true, IpProto::UDP.raw(), &[0xab; 8]);
    let l3 = ETH_HDR_LEN + VLAN_HDR_LEN;
    let options = l3 + IPV4_MIN_HDR_LEN;
    frame.splice(options..options, [1, 1, 0, 0]); // NOP, NOP, end, padding
    let ip = &mut frame[l3..];
    let len = u16::try_from(ip.len()).unwrap();
    ip[0] = 0x46;
    ip[2..4].copy_from_slice(&len.to_be_bytes());
    ip[10..12].fill(0);
    let csum = checksum::compute(0, &ip[..IPV4_MIN_HDR_LEN + 4]);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&[0xcd; 10]);
    let fragment = parse_fragment(&frame).unwrap().unwrap();
    assert_eq!(fragment.frame.len(), l3 + usize::from(len));
    frame[options + 1] ^= 1;
    assert_eq!(parse_fragment(&frame).unwrap_err(), FragDropReason::BadIpv4Checksum);
}

#[test]
fn out_of_order_ipv4_fragments_reassemble_with_valid_checksum_and_zero_flags() {
    let mut bridge = FragBridge::new();
    let payload = b"thunderwall-ipv4-frag-payload!";
    let tcp = build_tcp_segment_v4(SRC_V4, DST_V4, payload);
    let frag1 = build_ipv4_frame(None, 0x4242, 0, true, IpProto::TCP.raw(), &tcp[..24]);
    let frag2 = build_ipv4_frame(None, 0x4242, 24, false, IpProto::TCP.raw(), &tcp[24..]);

    assert_eq!(bridge.process_frame(&frag2, at_ms(10)), FragBridgeResult::Pending);
    assert_eq!(bridge.active_datagrams(), 1);

    let res = bridge.process_frame(&frag1, at_ms(12));
    let FragBridgeResult::Reassembled { len } = res else {
        panic!("expected Reassembled, got {res:?}");
    };
    assert_eq!(bridge.active_datagrams(), 0);
    assert_eq!(len, ETH_HDR_LEN + IPV4_MIN_HDR_LEN + tcp.len());

    let out = &bridge.out_frame()[..len];
    // Verify flags_frag == 0x0000 in the rebuilt IPv4 header.
    assert_eq!(&out[ETH_HDR_LEN + 6..ETH_HDR_LEN + 8], &[0, 0]);

    let ParsedFrame::Ip(parsed) = parse_frame(out).expect("parse rebuilt IPv4 frame") else {
        panic!("expected IP frame");
    };
    assert!(!parsed.is_fragment());
    assert_eq!(parsed.frag_offset(), 0);
    assert!(!parsed.more_fragments());
    assert!(parsed.csum_valid);
    assert_eq!(parsed.l4_payload, payload);
}

#[test]
fn ipv6_fragments_with_32bit_ident_reassemble_cleanly() {
    let mut bridge = FragBridge::new();
    let payload = b"thunderwall-ipv6-32bit-ident!!";
    let tcp = build_tcp_segment_v6(SRC_V6, DST_V6, payload);
    let ident = 0xDEAD_BEEFu32;
    let frag1 = build_ipv6_frame(None, IpProto::TCP.raw(), Some((IpProto::TCP.raw(), 0, true, ident)), &tcp[..24]);
    let frag2 = build_ipv6_frame(None, IpProto::TCP.raw(), Some((IpProto::TCP.raw(), 24, false, ident)), &tcp[24..]);

    assert_eq!(bridge.process_frame(&frag1, at_ms(20)), FragBridgeResult::Pending);
    let owned = parse_fragment(&frag2).unwrap().unwrap().into_owned();
    let res = bridge.push(&owned, at_ms(21));
    let FragBridgeResult::Reassembled { len } = res else {
        panic!("expected Reassembled, got {res:?}");
    };
    assert_eq!(len, ETH_HDR_LEN + IPV6_HDR_LEN + tcp.len());

    let ParsedFrame::Ip(parsed) = parse_frame(&bridge.out_frame()[..len]).expect("parse rebuilt IPv6 frame") else {
        panic!("expected IP frame");
    };
    assert_eq!(parsed.ip_version(), IpVersion::V6);
    assert!(!parsed.is_fragment());
    assert!(parsed.csum_valid);
    assert_eq!(parsed.l4_payload, payload);
}

#[test]
fn conflicting_one_byte_ipv4_overlap_returns_drop_overlap() {
    let mut bridge = FragBridge::new();
    let frag1 = build_ipv4_frame(None, 0x7777, 0, true, IpProto::TCP.raw(), &[0xAA; 16]);
    let mut bad_payload = [0xAA; 16];
    bad_payload[7] = 0xBB; // conflicts at byte offset 15 inside [8..16)
    let frag2 = build_ipv4_frame(None, 0x7777, 8, false, IpProto::TCP.raw(), &bad_payload);

    assert_eq!(bridge.process_frame(&frag1, at_ms(30)), FragBridgeResult::Pending);
    assert_eq!(bridge.process_frame(&frag2, at_ms(31)), FragBridgeResult::Dropped(FragDropReason::Overlap));
    assert_eq!(bridge.active_datagrams(), 0);
}

#[test]
fn timeout_over_50ms_returns_drop_timeout_and_frees_slot() {
    let mut bridge = FragBridge::new();
    let frag1 = build_ipv4_frame(None, 0x8888, 0, true, IpProto::TCP.raw(), &[0x11; 16]);
    let frag2 = build_ipv4_frame(None, 0x8888, 16, false, IpProto::TCP.raw(), &[0x22; 16]);

    assert_eq!(bridge.process_frame(&frag1, at_ms(100)), FragBridgeResult::Pending);
    assert_eq!(bridge.active_datagrams(), 1);
    assert_eq!(bridge.process_frame(&frag2, at_ms(151)), FragBridgeResult::Dropped(FragDropReason::Timeout));
    assert_eq!(bridge.active_datagrams(), 0);

    // Also confirm periodic reaping clears an idle slot after >50 ms.
    assert_eq!(bridge.process_frame(&frag1, at_ms(200)), FragBridgeResult::Pending);
    assert_eq!(bridge.reap_expired(at_ms(250)), 0);
    assert_eq!(bridge.reap_expired(at_ms(251)), 1);
    assert_eq!(bridge.active_datagrams(), 0);
}

#[test]
fn vlan_tagged_ipv4_fragments_preserve_vlan_header() {
    let mut bridge = FragBridge::new();
    let payload = b"vlan-tagged-fragment-body";
    let tcp = build_tcp_segment_v4(SRC_V4, DST_V4, payload);
    let frag1 = build_ipv4_frame(Some(42), 0x9999, 0, true, IpProto::TCP.raw(), &tcp[..24]);
    let frag2 = build_ipv4_frame(Some(42), 0x9999, 24, false, IpProto::TCP.raw(), &tcp[24..]);

    assert_eq!(bridge.process_frame(&frag1, at_ms(40)), FragBridgeResult::Pending);
    let FragBridgeResult::Reassembled { len } = bridge.process_frame(&frag2, at_ms(41)) else {
        panic!("expected Reassembled");
    };
    assert_eq!(len, ETH_HDR_LEN + VLAN_HDR_LEN + IPV4_MIN_HDR_LEN + tcp.len());

    let out = &bridge.out_frame()[..len];
    assert_eq!(&out[12..18], &frag1[12..18]);
    let ParsedFrame::Ip(parsed) = parse_frame(out).expect("parse VLAN IPv4 frame") else {
        panic!("expected IP frame");
    };
    assert_eq!(parsed.vlan_stack.outer_id().raw(), 42);
    assert!(!parsed.is_fragment());
    assert!(parsed.csum_valid);
    assert_eq!(parsed.l4_payload, payload);
}

fn build_pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i.wrapping_mul(37) & 0xFF) as u8).collect()
}

#[test]
fn fragment_egress_frame_emits_under_mtu_frames_unchanged() {
    let tcp4 = build_tcp_segment_v4(SRC_V4, DST_V4, b"small-v4");
    let v4 = build_ipv4_frame(None, 0x1111, 0, false, IpProto::TCP.raw(), &tcp4);
    let mut out4 = Vec::new();
    assert_eq!(fragment_egress_frame(&v4, L3Mtu::DEFAULT_ETHERNET, 0, |f| out4.push(f.to_vec())), Ok(1));
    assert_eq!(out4, vec![v4]);

    let tcp6 = build_tcp_segment_v6(SRC_V6, DST_V6, b"small-v6");
    let v6 = build_ipv6_frame(Some(7), IpProto::TCP.raw(), None, &tcp6);
    let mut out6 = Vec::new();
    assert_eq!(
        fragment_egress_frame(&v6, L3Mtu::DEFAULT_ETHERNET, 0x1234, |f| {
            out6.push(f.to_vec());
        }),
        Ok(1)
    );
    assert_eq!(out6, vec![v6]);
}

#[test]
fn fragment_egress_ipv4_roundtrips_oversize_untagged_and_vlan() {
    for (vlan_id, payload_len, expected_frags) in [
        (None, 2000usize, 2usize),
        (None, 3500usize, 3usize),
        (Some(42), 2000usize, 2usize),
        (Some(42), 3500usize, 3usize),
    ] {
        let l3_off = ETH_HDR_LEN + if vlan_id.is_some() { VLAN_HDR_LEN } else { 0 };
        let tcp = build_tcp_segment_v4(SRC_V4, DST_V4, &build_pattern(payload_len));
        let original = build_ipv4_frame(vlan_id, 0x5A5A, 0, false, IpProto::TCP.raw(), &tcp);

        let mut frags = Vec::new();
        let count = fragment_egress_frame(&original, L3Mtu::DEFAULT_ETHERNET, 0, |f| {
            frags.push(f.to_vec());
        })
        .expect("fragment ipv4");
        assert_eq!(count, expected_frags);
        assert_eq!(frags.len(), expected_frags);

        let mut reasm = FragBridge::new();
        let mut completed = None;
        for (idx, frag) in frags.iter().enumerate() {
            assert!(frag.len() <= l3_off + usize::from(L3Mtu::DEFAULT_ETHERNET.get()));
            let hdr: [u8; IPV4_MIN_HDR_LEN] = frag[l3_off..l3_off + IPV4_MIN_HDR_LEN].try_into().unwrap();
            assert!(checksum::verify(0, &hdr));
            let res = reasm.process_frame(frag, at_ms(idx as u64 + 1));
            if idx + 1 < frags.len() {
                assert_eq!(res, FragBridgeResult::Pending);
            } else {
                completed = Some(res);
            }
        }
        let Some(FragBridgeResult::Reassembled { len }) = completed else {
            panic!("expected Reassembled, got {completed:?}");
        };
        assert_eq!(&reasm.out_frame()[..len], original.as_slice());
    }
}

#[test]
fn fragment_egress_ipv6_roundtrips_oversize_untagged_and_vlan_preserving_id() {
    let ident = 0xCAFE_BABEu32;
    for (vlan_id, payload_len, expected_frags) in [
        (None, 2000usize, 2usize),
        (None, 3500usize, 3usize),
        (Some(99), 2000usize, 2usize),
        (Some(99), 3500usize, 3usize),
    ] {
        let l3_off = ETH_HDR_LEN + if vlan_id.is_some() { VLAN_HDR_LEN } else { 0 };
        let tcp = build_tcp_segment_v6(SRC_V6, DST_V6, &build_pattern(payload_len));
        let original = build_ipv6_frame(vlan_id, IpProto::TCP.raw(), None, &tcp);

        let mut frags = Vec::new();
        let count = fragment_egress_frame(&original, L3Mtu::DEFAULT_ETHERNET, ident, |f| {
            frags.push(f.to_vec());
        })
        .expect("fragment ipv6");
        assert_eq!(count, expected_frags);

        let mut reasm = FragBridge::new();
        let mut completed = None;
        for (idx, frag) in frags.iter().enumerate() {
            assert!(frag.len() <= l3_off + usize::from(L3Mtu::DEFAULT_ETHERNET.get()));
            assert_eq!(frag[l3_off + 6], IpProto::FRAGMENT.raw());
            assert_eq!(frag[l3_off + IPV6_HDR_LEN], IpProto::TCP.raw());
            let frag_id =
                u32::from_be_bytes(frag[l3_off + IPV6_HDR_LEN + 4..l3_off + IPV6_HDR_LEN + 8].try_into().unwrap());
            assert_eq!(frag_id, ident);
            let res = reasm.process_frame(frag, at_ms(idx as u64 + 1));
            if idx + 1 < frags.len() {
                assert_eq!(res, FragBridgeResult::Pending);
            } else {
                completed = Some(res);
            }
        }
        let Some(FragBridgeResult::Reassembled { len }) = completed else {
            panic!("expected Reassembled, got {completed:?}");
        };
        assert_eq!(reasm.last_ipv6_frag_id(), ident);
        assert_eq!(&reasm.out_frame()[..len], original.as_slice());
    }
}

#[test]
fn ipv6_fragmentation_retains_routing_and_restores_the_first_fragments_headers() {
    let ident = 0x9876_5432;
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3);
    let data = build_pattern(2000);
    let tcp = build_tcp_segment_v6(SRC_V6, dst, &data);
    // Hop-by-Hop -> SRH -> Destination Options -> TCP. Only the first two extensions repeat.
    let mut body = vec![IpProto::ROUTING.raw(), 0, 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(&[IpProto::DSTOPT.raw(), 2, 4, 1, 0, 0, 0, 0]);
    body.extend_from_slice(&dst.octets());
    body.extend_from_slice(&[IpProto::TCP.raw(), 0, 0, 0, 0, 0, 0, 0]);
    body.extend_from_slice(&tcp);
    let original = build_ipv6_frame(Some(42), IpProto::HOPOPT.raw(), None, &body);
    let mut frags = Vec::new();
    let count = fragment_egress_frame(&original, L3Mtu::DEFAULT_ETHERNET, ident, |f| frags.push(f.to_vec()));
    assert_eq!(count, Ok(2));
    let l3 = ETH_HDR_LEN + VLAN_HDR_LEN;
    let routing = l3 + IPV6_HDR_LEN + 8;
    let fragment = routing + 24;
    for frame in &frags {
        assert!(frame.len() <= l3 + usize::from(L3Mtu::DEFAULT_ETHERNET.get()));
        assert_eq!(frame[l3 + 6], IpProto::HOPOPT.raw());
        assert_eq!(frame[routing], IpProto::FRAGMENT.raw());
        assert_eq!(&frame[routing + 8..fragment], &dst.octets());
        assert_eq!(frame[fragment], IpProto::DSTOPT.raw());
        assert!(parse_fragment(frame).unwrap().is_some());
    }

    // RFC 8200 §4.5 permits different per-fragment headers and Next Header values.
    frags[1][l3 + 7] -= 1;
    frags[1][routing + 23] ^= 1;
    frags[1][fragment] = IpProto::UDP.raw();
    for [first, last] in [[0, 1], [1, 0]] {
        let mut bridge = FragBridge::new();
        assert_eq!(bridge.process_frame(&frags[first], at_ms(1)), FragBridgeResult::Pending);
        let result = bridge.process_frame(&frags[last], at_ms(2));
        assert_eq!(result, FragBridgeResult::Reassembled { len: original.len() });
        let rebuilt = &bridge.out_frame()[..original.len()];
        assert_eq!(rebuilt, original.as_slice());
        let ParsedFrame::Ip(parsed) = parse_frame(rebuilt).unwrap() else { panic!("expected IPv6") };
        assert!(parsed.csum_valid);
        assert_eq!(parsed.l4_payload, data.as_slice());
    }
    // MTU 96 leaves 16 bytes for Destination Options and TCP. Both must fit entirely.
    for mtu in [L3Mtu::MIN, 96] {
        assert_eq!(
            fragment_egress_frame(&original, L3Mtu::new(mtu).unwrap(), ident, |_| panic!("no room")),
            Err(FragDropReason::TooLarge)
        );
    }
}

#[test]
fn fragment_egress_frame_rejects_invalid_inputs_and_excess_fragments() {
    assert!(L3Mtu::new(27).is_none());
    assert!(L3Mtu::new(55).is_none());
    assert!(L3Mtu::new(67).is_none());

    let tcp4 = build_tcp_segment_v4(SRC_V4, DST_V4, &build_pattern(2000));
    let v4 = build_ipv4_frame(None, 0x1010, 0, false, IpProto::TCP.raw(), &tcp4);
    assert_eq!(
        fragment_egress_frame(&v4, L3Mtu::new(L3Mtu::MIN).unwrap(), 0, |_| {}),
        Err(FragDropReason::TooManyFrags)
    );
    assert_eq!(fragment_egress_frame(&v4, L3Mtu::new(150).unwrap(), 0, |_| {}), Ok(16));
    assert_eq!(fragment_egress_frame(&v4, L3Mtu::new(120).unwrap(), 0, |_| {}), Err(FragDropReason::TooManyFrags));
    let tcp4_big = build_tcp_segment_v4(SRC_V4, DST_V4, &build_pattern(2500));
    let v4_big = build_ipv4_frame(None, 0x1011, 0, false, IpProto::TCP.raw(), &tcp4_big);
    assert_eq!(fragment_egress_frame(&v4_big, L3Mtu::new(2040).unwrap(), 0, |_| {}), Err(FragDropReason::MtuTooLarge));
    let mut malformed_v4 = v4.clone();
    malformed_v4[ETH_HDR_LEN + 2..ETH_HDR_LEN + 4].copy_from_slice(&0xFFFFu16.to_be_bytes());
    assert_eq!(
        fragment_egress_frame(&malformed_v4, L3Mtu::DEFAULT_ETHERNET, 0, |_| {}),
        Err(FragDropReason::Malformed)
    );

    let tcp6 = build_tcp_segment_v6(SRC_V6, DST_V6, &build_pattern(2000));
    let v6 = build_ipv6_frame(None, IpProto::TCP.raw(), None, &tcp6);
    assert_eq!(fragment_egress_frame(&v6, L3Mtu::new(150).unwrap(), 1, |_| {}), Err(FragDropReason::TooManyFrags));

    let mut arp = vec![0u8; 1600];
    arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    assert_eq!(
        fragment_egress_frame(&arp, L3Mtu::DEFAULT_ETHERNET, 0, |_| {}),
        Err(FragDropReason::UnsupportedEthertype)
    );
    assert_eq!(fragment_egress_frame(&[0u8; 10], L3Mtu::DEFAULT_ETHERNET, 0, |_| {}), Err(FragDropReason::Malformed));
}
