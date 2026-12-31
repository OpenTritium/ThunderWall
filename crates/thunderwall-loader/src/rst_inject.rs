//! Active bidirectional TCP `RST|ACK` frame synthesis and bounded endpoint metadata cache.
//!
//! Used both for immediate inline/SPAN policy disruption (`--send-rst`) and for control-plane
//! emergency `UpsertFlowOverride(send_rst = true)` tear-downs.

use thunderwall_common::CanonicalFlowKey;
use thunderwall_common::checksum::{ipv4_pseudo_sum, ipv6_pseudo_sum, ones_complement_checksum};
use thunderwall_dpi::FixedLruMap;
use thunderwall_io::parse::{
    ETH_TYPE_IPV4, ETH_TYPE_IPV6, ETH_TYPE_VLAN, IP_PROTO_TCP, ParsedFrame, ParsedIp, TCP_ACK,
    TCP_FIN, TCP_RST, TCP_SYN, parse_frame,
};

use crate::control_bridge::OverrideTargetSpec;

const ETH_HDR_LEN: usize = 14;
const VLAN_HDR_LEN: usize = 4;
const IPV4_HDR_LEN: usize = 20;
const IPV6_HDR_LEN: usize = 40;
const TCP_HDR_LEN: usize = 20;

/// Cached L2/L3/L4 TCP metadata normalized so `ep_a` sits on the `iface_a` side and `ep_b` sits
/// on the `iface_b` side.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RstFlowMeta {
    pub eth_a_to_b: [u8; ETH_HDR_LEN],
    pub vlan_id: u16,
    pub ip_version: u8,
    pub ep_a_ip: [u8; 16],
    pub ep_b_ip: [u8; 16],
    pub ep_a_port: u16,
    pub ep_b_port: u16,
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
        Self {
            entries: (capacity > 0).then(|| FixedLruMap::new(capacity)),
        }
    }

    /// Parses `frame` and records/updates its bidirectional TCP metadata normalized to `A -> B`.
    ///
    /// Ignores non-TCP, malformed, fragmented, or bad-checksum frames.
    pub fn observe_frame(&mut self, frame: &[u8], ingress_is_a: bool) -> Option<CanonicalFlowKey> {
        let eth_addrs = frame.first_chunk::<12>()?;
        let ParsedFrame::Ip(pkt) = parse_frame(frame).ok()? else {
            return None;
        };
        self.observe_parsed(eth_addrs, &pkt, ingress_is_a)
    }

    /// Updates bidirectional TCP metadata from an already-parsed [`ParsedIp`] and the outer
    /// 12-byte `(dst_mac, src_mac)` Ethernet address pair without re-parsing the frame.
    ///
    /// Ignores non-TCP, fragmented, bad-checksum, or tunneled packets.
    pub fn observe_parsed(
        &mut self,
        eth_addrs: &[u8; 12],
        pkt: &ParsedIp<'_>,
        ingress_is_a: bool,
    ) -> Option<CanonicalFlowKey> {
        let map = self.entries.as_mut()?;
        if pkt.ip_proto != IP_PROTO_TCP
            || pkt.is_fragment
            || !pkt.csum_valid
            || pkt.tunnel.depth > 0
        {
            return None;
        }

        let (src_ip, dst_ip, src_port, dst_port) = if pkt.is_forward {
            (
                pkt.flow_key.ep0_ip,
                pkt.flow_key.ep1_ip,
                pkt.flow_key.ep0_port,
                pkt.flow_key.ep1_port,
            )
        } else {
            (
                pkt.flow_key.ep1_ip,
                pkt.flow_key.ep0_ip,
                pkt.flow_key.ep1_port,
                pkt.flow_key.ep0_port,
            )
        };
        let next_seq = pkt
            .seq
            .wrapping_add(pkt.l4_payload.len() as u32)
            .wrapping_add(u32::from((pkt.tcp_flags & (TCP_SYN | TCP_FIN)) != 0));
        let peer_ack = ((pkt.tcp_flags & TCP_ACK) != 0).then_some(pkt.ack);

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

        let inner_ethertype = if pkt.ip_version == 6 {
            ETH_TYPE_IPV6
        } else {
            ETH_TYPE_IPV4
        };
        let mut eth_a_to_b = [0u8; ETH_HDR_LEN];
        if ingress_is_a {
            eth_a_to_b[0..6].copy_from_slice(&eth_addrs[0..6]);
            eth_a_to_b[6..12].copy_from_slice(&eth_addrs[6..12]);
        } else {
            eth_a_to_b[0..6].copy_from_slice(&eth_addrs[6..12]);
            eth_a_to_b[6..12].copy_from_slice(&eth_addrs[0..6]);
        }
        eth_a_to_b[12..14].copy_from_slice(&inner_ethertype.to_be_bytes());

        let meta = if ingress_is_a {
            RstFlowMeta {
                eth_a_to_b,
                vlan_id: pkt.vlan_id,
                ip_version: pkt.ip_version,
                ep_a_ip: src_ip,
                ep_b_ip: dst_ip,
                ep_a_port: src_port,
                ep_b_port: dst_port,
                a_next_seq: next_seq,
                b_next_seq: peer_ack.unwrap_or(0),
            }
        } else {
            RstFlowMeta {
                eth_a_to_b,
                vlan_id: pkt.vlan_id,
                ip_version: pkt.ip_version,
                ep_a_ip: dst_ip,
                ep_b_ip: src_ip,
                ep_a_port: dst_port,
                ep_b_port: src_port,
                a_next_seq: peer_ack.unwrap_or(0),
                b_next_seq: next_seq,
            }
        };

        let _ = map.insert(key, meta);
        Some(key)
    }

    /// Returns cached metadata for canonical flow `key`, if present.
    pub fn get(&self, key: &CanonicalFlowKey) -> Option<RstFlowMeta> {
        self.entries.as_ref()?.get(key).copied()
    }

    /// Returns up to `max_matches` cached TCP flows matching `target`.
    pub fn matching_target(
        &self,
        target: &OverrideTargetSpec,
        max_matches: usize,
    ) -> Vec<RstFlowMeta> {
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
            if matches_target(key, meta, target) {
                out.push(*meta);
            }
        }
        out
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.as_ref().map_or(0, FixedLruMap::len)
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn matches_target(key: &CanonicalFlowKey, meta: &RstFlowMeta, target: &OverrideTargetSpec) -> bool {
    match *target {
        OverrideTargetSpec::Flow(ref tkey) => key == tkey,
        OverrideTargetSpec::Ipv4(ip) => {
            meta.ip_version == 4 && (meta.ep_a_ip[..4] == ip || meta.ep_b_ip[..4] == ip)
        }
        OverrideTargetSpec::Ipv6(ip) => {
            meta.ip_version == 6 && (meta.ep_a_ip == ip || meta.ep_b_ip == ip)
        }
        OverrideTargetSpec::CidrV4 { prefix_len, addr } => {
            meta.ip_version == 4
                && (cidr_v4_matches(&meta.ep_a_ip[..4], prefix_len, addr)
                    || cidr_v4_matches(&meta.ep_b_ip[..4], prefix_len, addr))
        }
        OverrideTargetSpec::CidrV6 { prefix_len, addr } => {
            meta.ip_version == 6
                && (cidr_v6_matches(&meta.ep_a_ip, prefix_len, &addr)
                    || cidr_v6_matches(&meta.ep_b_ip, prefix_len, &addr))
        }
    }
}

fn cidr_v4_matches(ip: &[u8], prefix_len: u8, network: [u8; 4]) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len > 32 || ip.len() < 4 {
        return false;
    }
    let mask = u32::MAX << (32 - prefix_len);
    let ip_u32 = u32::from_be_bytes([ip[0], ip[1], ip[2], ip[3]]);
    let net_u32 = u32::from_be_bytes(network);
    (ip_u32 & mask) == (net_u32 & mask)
}

fn cidr_v6_matches(ip: &[u8; 16], prefix_len: u8, network: &[u8; 16]) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len > 128 {
        return false;
    }
    let mask = u128::MAX << (128 - prefix_len);
    (u128::from_be_bytes(*ip) & mask) == (u128::from_be_bytes(*network) & mask)
}

struct RstFrameSpec<'a> {
    dst_mac: &'a [u8],
    src_mac: &'a [u8],
    vlan_id: u16,
    ip_version: u8,
    src_ip: &'a [u8; 16],
    dst_ip: &'a [u8; 16],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
}

/// Synthesizes a bidirectional TCP `RST|ACK` frame pair with zero heap allocation.
///
/// Returns `(to_b_buf, to_b_len, to_a_buf, to_a_len)` where `to_b` is sent out `iface_b`
/// (spoofing `A -> B`) and `to_a` is sent out `iface_a` (spoofing `B -> A`).
pub fn build_tcp_rst_pair(meta: &RstFlowMeta) -> ([u8; 80], usize, [u8; 80], usize) {
    let mut to_b = [0u8; 80];
    let len_b = write_rst_frame(
        &mut to_b,
        &RstFrameSpec {
            dst_mac: &meta.eth_a_to_b[0..6],
            src_mac: &meta.eth_a_to_b[6..12],
            vlan_id: meta.vlan_id,
            ip_version: meta.ip_version,
            src_ip: &meta.ep_a_ip,
            dst_ip: &meta.ep_b_ip,
            src_port: meta.ep_a_port,
            dst_port: meta.ep_b_port,
            seq: meta.a_next_seq,
            ack: meta.b_next_seq,
        },
    );

    let mut to_a = [0u8; 80];
    let len_a = write_rst_frame(
        &mut to_a,
        &RstFrameSpec {
            dst_mac: &meta.eth_a_to_b[6..12],
            src_mac: &meta.eth_a_to_b[0..6],
            vlan_id: meta.vlan_id,
            ip_version: meta.ip_version,
            src_ip: &meta.ep_b_ip,
            dst_ip: &meta.ep_a_ip,
            src_port: meta.ep_b_port,
            dst_port: meta.ep_a_port,
            seq: meta.b_next_seq,
            ack: meta.a_next_seq,
        },
    );
    (to_b, len_b, to_a, len_a)
}

fn write_rst_frame(buf: &mut [u8; 80], spec: &RstFrameSpec<'_>) -> usize {
    let ethertype = if spec.ip_version == 6 {
        ETH_TYPE_IPV6
    } else {
        ETH_TYPE_IPV4
    };
    buf[0..6].copy_from_slice(spec.dst_mac);
    buf[6..12].copy_from_slice(spec.src_mac);
    let mut off = 12usize;
    if spec.vlan_id != 0 {
        buf[off..off + 2].copy_from_slice(&ETH_TYPE_VLAN.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&(spec.vlan_id & 0x0FFF).to_be_bytes());
        off += VLAN_HDR_LEN;
    }
    buf[off..off + 2].copy_from_slice(&ethertype.to_be_bytes());
    off += 2;

    let l3_off = off;
    let l4_off = if spec.ip_version == 6 {
        off + IPV6_HDR_LEN
    } else {
        off + IPV4_HDR_LEN
    };

    // Build 20-byte TCP RST|ACK header.
    let mut tcp = [0u8; TCP_HDR_LEN];
    tcp[0..2].copy_from_slice(&spec.src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&spec.dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&spec.seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&spec.ack.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = TCP_RST | TCP_ACK;
    let pseudo_sum = if spec.ip_version == 6 {
        ipv6_pseudo_sum(*spec.src_ip, *spec.dst_ip, IP_PROTO_TCP, TCP_HDR_LEN as u32)
    } else {
        ipv4_pseudo_sum(
            spec.src_ip[..4].try_into().expect("ipv4 src len"),
            spec.dst_ip[..4].try_into().expect("ipv4 dst len"),
            IP_PROTO_TCP,
            TCP_HDR_LEN as u32,
        )
    };
    let tcp_csum = ones_complement_checksum(pseudo_sum, &tcp);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

    if spec.ip_version == 6 {
        let mut ip = [0u8; IPV6_HDR_LEN];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&(TCP_HDR_LEN as u16).to_be_bytes());
        ip[6] = IP_PROTO_TCP;
        ip[7] = 64;
        ip[8..24].copy_from_slice(spec.src_ip);
        ip[24..40].copy_from_slice(spec.dst_ip);
        buf[l3_off..l4_off].copy_from_slice(&ip);
    } else {
        let mut ip = [0u8; IPV4_HDR_LEN];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((IPV4_HDR_LEN + TCP_HDR_LEN) as u16).to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        ip[8] = 64;
        ip[9] = IP_PROTO_TCP;
        ip[12..16].copy_from_slice(&spec.src_ip[..4]);
        ip[16..20].copy_from_slice(&spec.dst_ip[..4]);
        let ip_csum = ones_complement_checksum(0, &ip);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        buf[l3_off..l4_off].copy_from_slice(&ip);
    }

    buf[l4_off..l4_off + TCP_HDR_LEN].copy_from_slice(&tcp);
    l4_off + TCP_HDR_LEN
}

#[cfg(test)]
mod tests {
    use super::*;

    #[expect(clippy::too_many_arguments)]
    fn build_tcp_sample_v4(
        vlan_id: Option<u16>,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x01, 0x02]);
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x01, 0x01]);
        if let Some(vid) = vlan_id {
            frame.extend_from_slice(&ETH_TYPE_VLAN.to_be_bytes());
            frame.extend_from_slice(&vid.to_be_bytes());
        }
        frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());

        let mut tcp = vec![0u8; TCP_HDR_LEN + payload.len()];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18; // PSH+ACK
        tcp[TCP_HDR_LEN..].copy_from_slice(payload);
        let pseudo = ipv4_pseudo_sum(
            src_ip,
            dst_ip,
            IP_PROTO_TCP,
            u32::try_from(tcp.len()).unwrap(),
        );
        let tcp_csum = ones_complement_checksum(pseudo, &tcp);
        tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

        let mut ip = [0u8; IPV4_HDR_LEN];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(
            &u16::try_from(IPV4_HDR_LEN + tcp.len())
                .unwrap()
                .to_be_bytes(),
        );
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

    fn build_tcp_sample_v6(src_ip: [u8; 16], dst_ip: [u8; 16], sp: u16, dp: u16) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]);
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        frame.extend_from_slice(&ETH_TYPE_IPV6.to_be_bytes());

        let payload = b"v6-rst";
        let mut tcp = vec![0u8; TCP_HDR_LEN + payload.len()];
        tcp[0..2].copy_from_slice(&sp.to_be_bytes());
        tcp[2..4].copy_from_slice(&dp.to_be_bytes());
        tcp[4..8].copy_from_slice(&100u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&200u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp[TCP_HDR_LEN..].copy_from_slice(payload);
        let pseudo = ipv6_pseudo_sum(
            src_ip,
            dst_ip,
            IP_PROTO_TCP,
            u32::try_from(tcp.len()).unwrap(),
        );
        let tcp_csum = ones_complement_checksum(pseudo, &tcp);
        tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

        let mut ip = [0u8; IPV6_HDR_LEN];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&u16::try_from(tcp.len()).unwrap().to_be_bytes());
        ip[6] = IP_PROTO_TCP;
        ip[7] = 64;
        ip[8..24].copy_from_slice(&src_ip);
        ip[24..40].copy_from_slice(&dst_ip);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&tcp);
        frame
    }

    #[test]
    fn build_tcp_rst_pair_roundtrips_ipv4_vlan_and_ipv6_with_valid_checksums() {
        for vlan in [None, Some(42)] {
            let mut cache = RstMetaCache::new(8);
            let sample = build_tcp_sample_v4(
                vlan,
                [10, 0, 0, 10],
                [93, 184, 216, 34],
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
            assert!(pb.csum_valid && pa.csum_valid);
            assert_eq!(pb.tcp_flags & (TCP_RST | TCP_ACK), TCP_RST | TCP_ACK);
            assert_eq!(pa.tcp_flags & (TCP_RST | TCP_ACK), TCP_RST | TCP_ACK);
            assert_eq!(pb.seq, 1005);
            assert_eq!(pb.ack, 2000);
            assert_eq!(pa.seq, 2000);
            assert_eq!(pa.ack, 1005);
            assert_eq!(pb.vlan_id, vlan.unwrap_or(0));
            assert_eq!(pa.vlan_id, vlan.unwrap_or(0));
            assert_eq!(&to_a[0..6], &to_b[6..12]);
            assert_eq!(&to_a[6..12], &to_b[0..6]);
        }

        let mut cache6 = RstMetaCache::new(8);
        let src6: [u8; 16] = "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let dst6: [u8; 16] = "2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let s6 = build_tcp_sample_v6(src6, dst6, 51000, 443);
        let key6 = cache6.observe_frame(&s6, false).expect("observe v6 from B");
        let meta6 = cache6.get(&key6).expect("meta6");
        let (to_b, len_b, to_a, len_a) = build_tcp_rst_pair(&meta6);
        let ParsedFrame::Ip(pb) = parse_frame(&to_b[..len_b]).expect("parse v6 to_b") else {
            panic!("expected ip");
        };
        let ParsedFrame::Ip(pa) = parse_frame(&to_a[..len_a]).expect("parse v6 to_a") else {
            panic!("expected ip");
        };
        assert!(pb.csum_valid && pa.csum_valid);
        assert_eq!(pb.ip_version, 6);
        assert_eq!(pb.seq, 200);
        assert_eq!(pb.ack, 106);
        assert_eq!(pa.seq, 106);
        assert_eq!(pa.ack, 200);
    }

    #[test]
    fn rst_meta_cache_evicts_fifo_and_matches_all_target_variants() {
        let mut cache = RstMetaCache::new(2);
        let f1 = build_tcp_sample_v4(
            None,
            [10, 1, 0, 1],
            [198, 51, 100, 1],
            1001,
            443,
            1,
            2,
            b"a",
        );
        let f2 = build_tcp_sample_v4(
            None,
            [10, 2, 0, 2],
            [198, 51, 100, 2],
            1002,
            443,
            1,
            2,
            b"b",
        );
        let f3 = build_tcp_sample_v4(
            None,
            [10, 3, 0, 3],
            [198, 51, 100, 3],
            1003,
            443,
            1,
            2,
            b"c",
        );
        let k1 = cache.observe_frame(&f1, true).unwrap();
        let k2 = cache.observe_frame(&f2, true).unwrap();
        let k3 = cache.observe_frame(&f3, true).unwrap();
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&k1).is_none());
        assert!(cache.get(&k2).is_some());
        assert!(cache.get(&k3).is_some());

        assert_eq!(
            cache
                .matching_target(&OverrideTargetSpec::Flow(k2), 8)
                .len(),
            1
        );
        assert_eq!(
            cache
                .matching_target(&OverrideTargetSpec::Ipv4([10, 3, 0, 3]), 8)
                .len(),
            1
        );
        assert_eq!(
            cache
                .matching_target(
                    &OverrideTargetSpec::CidrV4 {
                        prefix_len: 16,
                        addr: [10, 2, 0, 0],
                    },
                    8
                )
                .len(),
            1
        );
        assert_eq!(
            cache
                .matching_target(
                    &OverrideTargetSpec::CidrV4 {
                        prefix_len: 8,
                        addr: [10, 0, 0, 0],
                    },
                    1
                )
                .len(),
            1
        );
        assert_eq!(
            cache.matching_target(&OverrideTargetSpec::Ipv6([0; 16]), 8),
            [] as [RstFlowMeta; 0]
        );
    }
}
