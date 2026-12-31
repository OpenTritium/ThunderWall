use std::ffi::OsStr;

use thunderwall_common::checksum::{ipv4_pseudo_sum, ones_complement_checksum};
use thunderwall_io::parse::IP_PROTO_TCP;

use crate::rst_inject::RstMetaCache;

use super::shared::{observe_rst_if_enabled, parse_trace_packets_flag};

fn build_valid_tcp_v4_frame() -> Vec<u8> {
    let src_ip = [10, 0, 0, 1];
    let dst_ip = [10, 0, 0, 2];
    let mut frame = Vec::with_capacity(54);
    frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x01, 0x02]);
    frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x01, 0x01]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
    tcp[8..12].copy_from_slice(&2u32.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x10;
    let pseudo = ipv4_pseudo_sum(src_ip, dst_ip, IP_PROTO_TCP, tcp.len() as u32);
    let tcp_csum = ones_complement_checksum(pseudo, &tcp);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&40u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = IP_PROTO_TCP;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = ones_complement_checksum(0, &ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&tcp);
    frame
}

#[test]
fn parse_trace_packets_flag_matches_only_one() {
    assert!(!parse_trace_packets_flag(None));
    assert!(!parse_trace_packets_flag(Some(OsStr::new(""))));
    assert!(!parse_trace_packets_flag(Some(OsStr::new("0"))));
    assert!(!parse_trace_packets_flag(Some(OsStr::new("true"))));
    assert!(!parse_trace_packets_flag(Some(OsStr::new("1 "))));
    assert!(parse_trace_packets_flag(Some(OsStr::new("1"))));
}

#[test]
fn observe_rst_gated_by_send_rst_or_rpc_feature() {
    let frame = build_valid_tcp_v4_frame();
    let mut cache_disabled = RstMetaCache::new(16);
    let disabled = observe_rst_if_enabled(false, &mut cache_disabled, &frame, Some(true));
    assert_eq!(disabled.is_some(), cfg!(feature = "rpc"));

    let mut cache_enabled = RstMetaCache::new(16);
    let enabled = observe_rst_if_enabled(true, &mut cache_enabled, &frame, Some(true));
    assert!(enabled.is_some());
}
