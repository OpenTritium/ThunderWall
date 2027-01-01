//! Active bidirectional TCP `RST|ACK` frame synthesis and bounded endpoint metadata cache.
//!
//! Used both for immediate inline/SPAN policy disruption (`--send-rst`) and for control-plane
//! emergency `UpsertFlowOverride(send_rst = true)` tear-downs.

use thunderwall_api::OverrideTarget;
use thunderwall_common::{
    CanonicalFlowKey, EtherType, IpAddrPair, IpProto, MacAddr, PacketMeta, TcpFlags, VlanStack, checksum,
    wire::{ETH_HDR_LEN, IPV4_MIN_HDR_LEN, IPV6_HDR_LEN, MAX_VLAN_TAGS, TCP_MIN_HDR_LEN, VLAN_HDR_LEN},
};

/// Largest synthesized TCP `RST|ACK` frame (`Ethernet + QinQ + IPv6 + TCP`).
pub const MAX_RST_FRAME_LEN: usize = ETH_HDR_LEN + (MAX_VLAN_TAGS * VLAN_HDR_LEN) + IPV6_HDR_LEN + TCP_MIN_HDR_LEN;
use thunderwall_dpi::FixedLruMap;
use thunderwall_io::parse::{L4Header, ParsedIp};
#[cfg(test)]
use thunderwall_io::parse::{ParsedFrame, parse_frame};

/// Cached L2/L3/L4 TCP metadata normalized so `ep_a` sits on the `iface_a` side and `ep_b` sits
/// on the `iface_b` side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RstFlowMeta {
    pub a_mac: MacAddr,
    pub b_mac: MacAddr,
    pub vlan_stack: VlanStack,
    pub a_to_b: PacketMeta,
    pub a_next_seq: u32,
    pub b_next_seq: u32,
}

/// Bounded LRU cache mapping canonical TCP flow keys to [`RstFlowMeta`].
#[derive(Debug)]
pub struct RstMetaCache {
    entries: Option<FixedLruMap<CanonicalFlowKey, RstFlowMeta>>,
}

impl RstMetaCache {
    /// Creates a cache retaining at most `capacity` active TCP flow entries.
    pub fn new(capacity: usize) -> Self {
        Self { entries: (capacity > 0).then(|| FixedLruMap::new(capacity)) }
    }

    /// Parses `frame` and records/updates its bidirectional TCP metadata normalized to `A -> B`.
    ///
    /// Ignores non-TCP, malformed, fragmented, or bad-checksum frames.
    #[cfg(test)]
    pub fn observe_frame(&mut self, frame: &[u8], ingress_is_a: bool) -> Option<CanonicalFlowKey> {
        let (_, dst_mac) = thunderwall_common::wire::ethernet_addresses(frame.first_chunk()?);
        let ParsedFrame::Ip(pkt) = parse_frame(frame).ok()? else {
            return None;
        };
        self.observe_parsed(dst_mac, &pkt, ingress_is_a)
    }

    /// Updates TCP metadata using the source MAC in `pkt` and the destination in the same Ethernet header.
    /// Ignores non-TCP, fragmented, bad-checksum, or tunneled packets.
    pub fn observe_parsed(
        &mut self, dst_mac: MacAddr, pkt: &ParsedIp<'_>, ingress_is_a: bool,
    ) -> Option<CanonicalFlowKey> {
        let map = self.entries.as_mut()?;
        if pkt.ip_proto != IpProto::TCP || pkt.is_fragment() || !pkt.csum_valid || pkt.tunnel.is_some() {
            return None;
        }
        let L4Header::Tcp { flags: tcp_flags, seq, ack, .. } = pkt.l4 else {
            return None;
        };

        let next_seq = seq
            .wrapping_add(pkt.l4_payload.len() as u32)
            .wrapping_add(u32::from(tcp_flags.is_syn() || tcp_flags.is_fin()));
        let peer_ack = tcp_flags.is_ack().then_some(ack);

        let key = pkt.flow_key;
        if let Some(meta) = map.get_touch(&key) {
            if ingress_is_a {
                meta.a_next_seq = next_seq;
                if let Some(ack) = peer_ack {
                    meta.b_next_seq = ack;
                }
            } else {
                meta.b_next_seq = next_seq;
                if let Some(ack) = peer_ack {
                    meta.a_next_seq = ack;
                }
            }
            return Some(key);
        }

        let (a_mac, b_mac) = if ingress_is_a { (pkt.src_mac, dst_mac) } else { (dst_mac, pkt.src_mac) };
        let (a_next_seq, b_next_seq) =
            if ingress_is_a { (next_seq, peer_ack.unwrap_or(0)) } else { (peer_ack.unwrap_or(0), next_seq) };
        let meta = RstFlowMeta {
            a_mac,
            b_mac,
            vlan_stack: pkt.vlan_stack,
            a_to_b: PacketMeta::from_flow(&key, pkt.is_forward == ingress_is_a),
            a_next_seq,
            b_next_seq,
        };
        let _ = map.insert(key, meta);
        Some(key)
    }

    /// Returns cached metadata for canonical flow `key`, if present.
    pub fn get(&self, key: &CanonicalFlowKey) -> Option<RstFlowMeta> {
        self.entries.as_ref()?.get(key).copied()
    }

    /// Returns up to `max_matches` cached TCP flows matching `target`.
    pub fn matching_target(&self, target: &OverrideTarget, max_matches: usize) -> Vec<RstFlowMeta> {
        let Some(map) = self.entries.as_ref() else {
            return Vec::new();
        };
        if max_matches == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (key, meta) in map {
            if out.len() >= max_matches {
                break;
            }
            if matches_target(key, target) {
                out.push(*meta);
            }
        }
        out
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.as_ref().map_or(0, FixedLruMap::len)
    }
}

fn matches_target(key: &CanonicalFlowKey, target: &OverrideTarget) -> bool {
    let ips = key.ip_pair();
    match *target {
        OverrideTarget::Flow(ref tkey) => key == tkey,
        OverrideTarget::Ip(ip) => ips.src() == ip || ips.dst() == ip,
        OverrideTarget::Cidr(cidr) => cidr.contains(ips.src()) || cidr.contains(ips.dst()),
    }
}

struct RstFrameSpec {
    dst_mac: MacAddr,
    src_mac: MacAddr,
    vlan_stack: VlanStack,
    packet: PacketMeta,
    seq: u32,
    ack: u32,
}

/// Synthesizes a bidirectional TCP `RST|ACK` frame pair with zero heap allocation.
///
/// Returns `(to_b_buf, to_b_len, to_a_buf, to_a_len)` where `to_b` is sent out `iface_b`
/// (spoofing `A -> B`) and `to_a` is sent out `iface_a` (spoofing `B -> A`).
pub fn build_tcp_rst_pair(meta: &RstFlowMeta) -> ([u8; MAX_RST_FRAME_LEN], usize, [u8; MAX_RST_FRAME_LEN], usize) {
    let mut to_b = [0u8; MAX_RST_FRAME_LEN];
    let len_b = write_rst_frame(
        &mut to_b,
        &RstFrameSpec {
            dst_mac: meta.b_mac,
            src_mac: meta.a_mac,
            vlan_stack: meta.vlan_stack,
            packet: meta.a_to_b,
            seq: meta.a_next_seq,
            ack: meta.b_next_seq,
        },
    );

    let mut to_a = [0u8; MAX_RST_FRAME_LEN];
    let len_a = write_rst_frame(
        &mut to_a,
        &RstFrameSpec {
            dst_mac: meta.a_mac,
            src_mac: meta.b_mac,
            vlan_stack: meta.vlan_stack,
            packet: meta.a_to_b.reversed(),
            seq: meta.b_next_seq,
            ack: meta.a_next_seq,
        },
    );
    (to_b, len_b, to_a, len_a)
}

fn write_rst_frame(buf: &mut [u8; MAX_RST_FRAME_LEN], spec: &RstFrameSpec) -> usize {
    let (ethertype, header_len) = match spec.packet.ips {
        IpAddrPair::V4(..) => (EtherType::IPV4, IPV4_MIN_HDR_LEN),
        IpAddrPair::V6(..) => (EtherType::IPV6, IPV6_HDR_LEN),
    };
    buf[0..6].copy_from_slice(&spec.dst_mac.octets());
    buf[6..12].copy_from_slice(&spec.src_mac.octets());
    let mut off = 12usize;
    for tag in spec.vlan_stack.as_slice() {
        buf[off..off + 2].copy_from_slice(&tag.tpid.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&tag.id.raw().to_be_bytes());
        off += VLAN_HDR_LEN;
    }
    buf[off..off + 2].copy_from_slice(&ethertype.to_be_bytes());
    off += 2;

    let l3_off = off;
    let l4_off = off + header_len;

    // Build 20-byte TCP RST|ACK header.
    let mut tcp = [0u8; TCP_MIN_HDR_LEN];
    tcp[0..2].copy_from_slice(&spec.packet.src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&spec.packet.dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&spec.seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&spec.ack.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = TcpFlags::RST.with(TcpFlags::ACK).bits();
    let pseudo_sum = spec.packet.ips.pseudo_sum(IpProto::TCP, TCP_MIN_HDR_LEN as u16);
    let tcp_csum = checksum::compute(pseudo_sum, &tcp);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

    match spec.packet.ips {
        IpAddrPair::V6(src, dst) => {
            let mut ip = [0u8; IPV6_HDR_LEN];
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(&(TCP_MIN_HDR_LEN as u16).to_be_bytes());
            ip[6] = IpProto::TCP.raw();
            ip[7] = 64;
            ip[8..24].copy_from_slice(&src.octets());
            ip[24..40].copy_from_slice(&dst.octets());
            buf[l3_off..l4_off].copy_from_slice(&ip);
        }
        IpAddrPair::V4(src, dst) => {
            let mut ip = [0u8; IPV4_MIN_HDR_LEN];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&((IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN) as u16).to_be_bytes());
            ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            ip[8] = 64;
            ip[9] = IpProto::TCP.raw();
            ip[12..16].copy_from_slice(&src.octets());
            ip[16..20].copy_from_slice(&dst.octets());
            let ip_csum = checksum::compute(0, &ip);
            ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            buf[l3_off..l4_off].copy_from_slice(&ip);
        }
    }

    buf[l4_off..l4_off + TCP_MIN_HDR_LEN].copy_from_slice(&tcp);
    l4_off + TCP_MIN_HDR_LEN
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use thunderwall_common::IpVersion;

    #[expect(clippy::too_many_arguments)]
    fn build_tcp_sample_v4(
        vlans: &[(EtherType, u16)], src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16, seq: u32,
        ack: u32, payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x01, 0x02]);
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x01, 0x01]);
        for &(tpid, vid) in vlans {
            frame.extend_from_slice(&tpid.to_be_bytes());
            frame.extend_from_slice(&vid.to_be_bytes());
        }
        frame.extend_from_slice(&EtherType::IPV4.to_be_bytes());

        let mut tcp = vec![0u8; TCP_MIN_HDR_LEN + payload.len()];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18; // PSH+ACK
        tcp[TCP_MIN_HDR_LEN..].copy_from_slice(payload);
        let pseudo = checksum::ipv4_pseudo_sum(src_ip, dst_ip, IpProto::TCP, u16::try_from(tcp.len()).unwrap());
        let tcp_csum = checksum::compute(pseudo, &tcp);
        tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

        let mut ip = [0u8; IPV4_MIN_HDR_LEN];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&u16::try_from(IPV4_MIN_HDR_LEN + tcp.len()).unwrap().to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = IpProto::TCP.raw();
        ip[12..16].copy_from_slice(&src_ip.octets());
        ip[16..20].copy_from_slice(&dst_ip.octets());
        let ip_csum = checksum::compute(0, &ip);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&tcp);
        frame
    }

    fn build_tcp_sample_v6(
        vlans: &[(EtherType, u16)], src_ip: Ipv6Addr, dst_ip: Ipv6Addr, sp: u16, dp: u16,
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]);
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        for &(tpid, vid) in vlans {
            frame.extend_from_slice(&tpid.to_be_bytes());
            frame.extend_from_slice(&vid.to_be_bytes());
        }
        frame.extend_from_slice(&EtherType::IPV6.to_be_bytes());

        let payload = b"v6-rst";
        let mut tcp = vec![0u8; TCP_MIN_HDR_LEN + payload.len()];
        tcp[0..2].copy_from_slice(&sp.to_be_bytes());
        tcp[2..4].copy_from_slice(&dp.to_be_bytes());
        tcp[4..8].copy_from_slice(&100u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&200u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp[TCP_MIN_HDR_LEN..].copy_from_slice(payload);
        let pseudo = checksum::ipv6_pseudo_sum(src_ip, dst_ip, IpProto::TCP, u32::try_from(tcp.len()).unwrap());
        let tcp_csum = checksum::compute(pseudo, &tcp);
        tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

        let mut ip = [0u8; IPV6_HDR_LEN];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&u16::try_from(tcp.len()).unwrap().to_be_bytes());
        ip[6] = IpProto::TCP.raw();
        ip[7] = 64;
        ip[8..24].copy_from_slice(&src_ip.octets());
        ip[24..40].copy_from_slice(&dst_ip.octets());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&tcp);
        frame
    }

    #[test]
    fn build_tcp_rst_pair_roundtrips_ipv4_vlan_qinq_and_ipv6_with_valid_checksums() {
        for vlans in [&[][..], &[(EtherType::VLAN, 42)][..], &[(EtherType::QINQ, 100), (EtherType::VLAN, 200)][..]] {
            let mut cache = RstMetaCache::new(8);
            let sample = build_tcp_sample_v4(
                vlans,
                [10, 0, 0, 10].into(),
                [93, 184, 216, 34].into(),
                50000,
                443,
                1000,
                2000,
                b"hello",
            );
            let key = cache.observe_frame(&sample, true).expect("observe v4");
            let meta = cache.get(&key).expect("cached meta");
            let (to_b, len_b, to_a, len_a) = build_tcp_rst_pair(&meta);

            let ParsedFrame::Ip(pb) = parse_frame(&to_b[..len_b]).expect("parse to_b") else {
                panic!("expected ip");
            };
            let ParsedFrame::Ip(pa) = parse_frame(&to_a[..len_a]).expect("parse to_a") else {
                panic!("expected ip");
            };
            let rst_ack = TcpFlags::RST.with(TcpFlags::ACK);
            assert!(pb.csum_valid && pa.csum_valid);
            assert!(pb.tcp_flags().contains(rst_ack));
            assert!(pa.tcp_flags().contains(rst_ack));
            let L4Header::Tcp { seq: fwd_seq, ack: fwd_ack, .. } = pb.l4 else {
                panic!("expected tcp");
            };
            let L4Header::Tcp { seq: rev_seq, ack: rev_ack, .. } = pa.l4 else {
                panic!("expected tcp");
            };
            assert_eq!(fwd_seq, 1005);
            assert_eq!(fwd_ack, 2000);
            assert_eq!(rev_seq, 2000);
            assert_eq!(rev_ack, 1005);
            assert_eq!(pb.vlan_stack, meta.vlan_stack);
            assert_eq!(pa.vlan_stack, meta.vlan_stack);
            assert_eq!(pb.vlan_stack.as_slice().len(), vlans.len());
            for (tag, &(tpid, vid)) in pb.vlan_stack.as_slice().iter().zip(vlans) {
                assert_eq!((tag.tpid, tag.id.raw()), (tpid, vid));
            }
            assert_eq!(meta.a_mac, MacAddr::new(0x52, 0x54, 0, 0, 1, 1));
            assert_eq!(meta.b_mac, MacAddr::new(0x52, 0x54, 0, 0, 1, 2));
            assert_eq!(&to_b[..12], &sample[..12]);
            assert_eq!(&to_a[0..6], &to_b[6..12]);
            assert_eq!(&to_a[6..12], &to_b[0..6]);
        }

        for vlans in [&[][..], &[(EtherType::QINQ, 100), (EtherType::VLAN, 200)][..]] {
            let mut cache6 = RstMetaCache::new(8);
            let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
            let dst6: Ipv6Addr = "2001:db8::2".parse().unwrap();
            let s6 = build_tcp_sample_v6(vlans, src6, dst6, 51000, 443);
            let key6 = cache6.observe_frame(&s6, false).expect("observe v6 from B");
            let meta6 = cache6.get(&key6).expect("meta6");
            let (to_b, len_b, to_a, len_a) = build_tcp_rst_pair(&meta6);
            assert_eq!(len_b, 14 + vlans.len() * VLAN_HDR_LEN + IPV6_HDR_LEN + TCP_MIN_HDR_LEN);
            assert_eq!(len_a, len_b);
            let ParsedFrame::Ip(pb) = parse_frame(&to_b[..len_b]).expect("parse v6 to_b") else {
                panic!("expected ip");
            };
            let ParsedFrame::Ip(pa) = parse_frame(&to_a[..len_a]).expect("parse v6 to_a") else {
                panic!("expected ip");
            };
            assert!(pb.csum_valid && pa.csum_valid);
            assert_eq!(pb.vlan_stack, meta6.vlan_stack);
            assert_eq!(pa.vlan_stack, meta6.vlan_stack);
            assert_eq!(pb.vlan_stack.as_slice().len(), vlans.len());
            assert_eq!(meta6.a_mac, MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 2));
            assert_eq!(meta6.b_mac, MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1));
            assert_eq!(&to_a[..12], &s6[..12]);
            assert_eq!(pb.src_mac, meta6.a_mac);
            assert_eq!(pa.src_mac, meta6.b_mac);
            assert_eq!(pb.ip_version(), IpVersion::V6);
            let L4Header::Tcp { seq: fwd_seq, ack: fwd_ack, .. } = pb.l4 else {
                panic!("expected tcp");
            };
            let L4Header::Tcp { seq: rev_seq, ack: rev_ack, .. } = pa.l4 else {
                panic!("expected tcp");
            };
            assert_eq!(fwd_seq, 200);
            assert_eq!(fwd_ack, 106);
            assert_eq!(rev_seq, 106);
            assert_eq!(rev_ack, 200);
        }
    }

    #[test]
    fn rst_meta_cache_evicts_fifo_and_matches_all_target_variants() {
        let mut cache = RstMetaCache::new(2);
        let f1 = build_tcp_sample_v4(&[], [10, 1, 0, 1].into(), [198, 51, 100, 1].into(), 1001, 443, 1, 2, b"a");
        let f2 = build_tcp_sample_v4(&[], [10, 2, 0, 2].into(), [198, 51, 100, 2].into(), 1002, 443, 1, 2, b"b");
        let f3 = build_tcp_sample_v4(&[], [10, 3, 0, 3].into(), [198, 51, 100, 3].into(), 1003, 443, 1, 2, b"c");
        let k1 = cache.observe_frame(&f1, true).unwrap();
        let k2 = cache.observe_frame(&f2, true).unwrap();
        let k3 = cache.observe_frame(&f3, true).unwrap();
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&k1).is_none());
        assert!(cache.get(&k2).is_some());
        assert!(cache.get(&k3).is_some());

        assert_eq!(cache.matching_target(&OverrideTarget::Flow(k2), 8).len(), 1);
        assert_eq!(cache.matching_target(&OverrideTarget::Ip(IpAddr::V4([10, 3, 0, 3].into())), 8).len(), 1);
        assert_eq!(cache.matching_target(&OverrideTarget::parse_cidr("10.2.0.0/16").unwrap(), 8).len(), 1);
        assert_eq!(cache.matching_target(&OverrideTarget::parse_cidr("10.0.0.0/8").unwrap(), 1).len(), 1);
        assert_eq!(cache.matching_target(&OverrideTarget::Ip(IpAddr::V6([0; 16].into())), 8), [] as [RstFlowMeta; 0]);
    }
}
