//! Zero-allocation RFC 4861 `IPv6` Neighbor Discovery (`NDP`) parser.

use core::fmt;
use core::net::Ipv6Addr;

use thunderwall_common::checksum::{ipv6_pseudo_sum, ones_complement_valid};
use thunderwall_common::{IpAddrPair, IpProto, NdpHeader, NdpMessage, NdpType};

const MAX_NDP_OPTIONS: usize = 16;
const SOURCE_LINK_LAYER_ADDRESS: u8 = 1;
const TARGET_LINK_LAYER_ADDRESS: u8 = 2;
const PREFIX_INFORMATION: u8 = 3;
const RECURSIVE_DNS_SERVER: u8 = 25;

/// Pre-formatted lowercase colon-separated Ethernet `MAC` address (`"aa:bb:cc:dd:ee:ff"`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FormattedMac([u8; 17]);

impl FormattedMac {
    /// Formats a 6-byte Ethernet `MAC` address into lowercase colon-separated `ASCII`.
    pub fn from_octets(mac: [u8; 6]) -> Self {
        let mut out = [b':'; 17];
        for (idx, &byte) in mac.iter().enumerate() {
            let base = idx * 3;
            out[base..base + 2].copy_from_slice(&crate::hex::byte(byte));
        }
        Self(out)
    }

    /// Returns the formatted `"aa:bb:cc:dd:ee:ff"` string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl fmt::Debug for FormattedMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FormattedMac").field(&self.as_str()).finish()
    }
}

impl fmt::Display for FormattedMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Policy-visible values from the variable-length NDP options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NdpOptions {
    pub link_mac: Option<FormattedMac>,
    pub has_slaac: bool,
    pub has_rdnss: bool,
}

/// Fixed header, decoded options and validation results for an NDP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NdpFacts {
    pub msg: NdpMessage,
    pub options: NdpOptions,
    pub valid_proto: bool,
    pub mac_mismatch: bool,
}

impl NdpFacts {
    /// Returns the lowercase `"aa:bb:cc:dd:ee:ff"` link-layer `MAC` string, or `""` when absent.
    #[inline]
    pub fn link_mac_str(&self) -> &str {
        self.options.link_mac.as_ref().map_or("", FormattedMac::as_str)
    }

    fn parse_options(&mut self, mut options: &[u8], src_ip: Ipv6Addr, eth_src_mac: [u8; 6]) -> bool {
        let msg_type = self.msg.msg_type();
        let mut valid = true;
        for _ in 0..MAX_NDP_OPTIONS {
            if options.is_empty() {
                return valid;
            }
            let &[kind, units, ..] = options else { return false };
            if units == 0 {
                return false;
            }
            let Some((opt, rest)) = options.split_at_checked(usize::from(units) * 8) else { return false };
            options = rest;
            match (kind, msg_type) {
                (SOURCE_LINK_LAYER_ADDRESS, NdpType::Rs | NdpType::Ra | NdpType::Ns)
                | (TARGET_LINK_LAYER_ADDRESS, NdpType::Na | NdpType::Redirect) => {
                    let mut mac = [0; 6];
                    mac.copy_from_slice(&opt[2..8]);
                    self.options.link_mac.get_or_insert_with(|| FormattedMac::from_octets(mac));
                    // A Redirect describes the next hop, which may differ from the sender.
                    self.mac_mismatch |= msg_type != NdpType::Redirect && mac != eth_src_mac;
                    if msg_type == NdpType::Rs && src_ip.is_unspecified() {
                        valid = false;
                    }
                }
                (PREFIX_INFORMATION, NdpType::Ra) if opt.len() == 32 => self.options.has_slaac |= opt[3] & 0x40 != 0,
                (RECURSIVE_DNS_SERVER, NdpType::Ra) if opt.len() >= 24 => self.options.has_rdnss = true,
                _ => {}
            }
        }
        valid && options.is_empty()
    }
}

/// Extracts NDP facts without allocation. A malformed packet retains its recognized header
/// and any complete options preceding the error so policy can inspect them.
pub fn parse_ndp(
    ips: IpAddrPair, ip_proto: IpProto, hop_limit: u8, eth_src_mac: [u8; 6], payload: &[u8],
) -> Option<NdpFacts> {
    let IpAddrPair::V6(src_ip, dst_ip) = ips else { return None };
    if ip_proto != IpProto::ICMPV6 {
        return None;
    }
    let header = NdpHeader::parse(payload)?;
    let mut facts =
        NdpFacts { msg: header.msg, options: NdpOptions::default(), valid_proto: false, mac_mismatch: false };
    if matches!(header.msg, NdpMessage::Truncated { .. }) {
        return Some(facts);
    }
    let opts_ok = facts.parse_options(header.options, src_ip, eth_src_mac);
    let ra_src_ok = header.msg.msg_type() != NdpType::Ra || src_ip.is_unicast_link_local();
    facts.valid_proto =
        header.code == 0 && hop_limit == 255 && opts_ok && ra_src_ok && icmpv6_checksum_valid(src_ip, dst_ip, payload);
    Some(facts)
}

fn icmpv6_checksum_valid(src_ip: Ipv6Addr, dst_ip: Ipv6Addr, payload: &[u8]) -> bool {
    let pseudo = ipv6_pseudo_sum(src_ip, dst_ip, IpProto::ICMPV6.raw(), payload.len() as u32);
    ones_complement_valid(pseudo, payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use thunderwall_common::checksum::ones_complement_checksum;

    const LL_ROUTER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    const LL_ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    const GLOBAL_SRC: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    const TARGET: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x42);
    const MAC_A: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
    const MAC_B: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x02];

    fn parse_v6(src: Ipv6Addr, hops: u8, mac: [u8; 6], payload: &[u8]) -> Option<NdpFacts> {
        parse_ndp(IpAddrPair::V6(src, LL_ALL_NODES), IpProto::ICMPV6, hops, mac, payload)
    }

    fn sign_icmpv6(src: Ipv6Addr, dst: Ipv6Addr, msg: &mut [u8]) {
        msg[2] = 0;
        msg[3] = 0;
        let pseudo = ipv6_pseudo_sum(src, dst, IpProto::ICMPV6.raw(), msg.len() as u32);
        let csum = ones_complement_checksum(pseudo, msg);
        msg[2..4].copy_from_slice(&csum.to_be_bytes());
    }

    fn build_ra(slla: [u8; 6], slaac: bool, rdnss: bool, lifetime: u16) -> Vec<u8> {
        let mut msg = vec![0; NdpType::Ra.header_len()];
        msg[0] = NdpType::Ra.raw();
        msg[4] = 64;
        msg[5] = 0xc0; // M=1, O=1
        msg[6..8].copy_from_slice(&lifetime.to_be_bytes());
        // Type 1: SLLA (8B)
        msg.extend_from_slice(&[1, 1]);
        msg.extend_from_slice(&slla);
        if slaac {
            // Type 3: Prefix Info (32B), A bit = 0x40
            let mut opt = [0u8; 32];
            opt[0] = 3;
            opt[1] = 4;
            opt[2] = 64;
            opt[3] = 0xC0; // L=1, A=1
            opt[16..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0]);
            msg.extend_from_slice(&opt);
        }
        if rdnss {
            // Type 25: RDNSS (24B)
            let mut opt = [0u8; 24];
            opt[0] = 25;
            opt[1] = 3;
            opt[8..24].copy_from_slice(&GLOBAL_SRC.octets());
            msg.extend_from_slice(&opt);
        }
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut msg);
        msg
    }

    #[test]
    fn parses_valid_ra_rs_ns_na_and_redirect() {
        let ra = build_ra(MAC_A, true, true, 1800);
        let f = parse_v6(LL_ROUTER, 255, MAC_A, &ra).expect("valid ra");
        assert!(f.valid_proto);
        assert_eq!(f.msg.msg_type(), NdpType::Ra);
        assert_eq!(f.msg, NdpMessage::Ra { router_lifetime: 1800, managed: true, other: true });
        assert_eq!(f.msg.target_ip(), None);
        assert!(f.options.has_slaac && f.options.has_rdnss);
        assert!(!f.mac_mismatch);
        assert_eq!(f.options.link_mac, Some(FormattedMac::from_octets(MAC_A)));
        assert_eq!(f.link_mac_str(), "52:54:00:00:00:01");
        assert_eq!(f.options.link_mac.unwrap().to_string(), "52:54:00:00:00:01");

        // RS
        let mut rs = vec![NdpType::Rs.raw(), 0, 0, 0, 0, 0, 0, 0, 1, 1];
        rs.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut rs);
        let frs = parse_v6(LL_ROUTER, 255, MAC_A, &rs).expect("valid rs");
        assert!(frs.valid_proto);
        assert_eq!(frs.msg, NdpMessage::Rs);
        assert_eq!(frs.msg.msg_type(), NdpType::Rs);
        assert_eq!(frs.link_mac_str(), "52:54:00:00:00:01");

        // NS
        let mut ns = vec![NdpType::Ns.raw(), 0, 0, 0, 0, 0, 0, 0];
        ns.extend_from_slice(&TARGET.octets());
        ns.extend_from_slice(&[1, 1]);
        ns.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut ns);
        let fns = parse_v6(LL_ROUTER, 255, MAC_A, &ns).expect("valid ns");
        assert!(fns.valid_proto);
        assert_eq!(fns.msg, NdpMessage::Ns { target_ip: TARGET });
        assert_eq!(fns.msg.target_ip(), Some(TARGET));

        // NA with R=1, O=1 and matching TLLA
        let mut na = vec![NdpType::Na.raw(), 0, 0, 0, 0xA0, 0, 0, 0];
        na.extend_from_slice(&TARGET.octets());
        na.extend_from_slice(&[2, 1]);
        na.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut na);
        let fna = parse_v6(LL_ROUTER, 255, MAC_A, &na).expect("valid na");
        assert!(fna.valid_proto);
        assert_eq!(fna.msg, NdpMessage::Na { router: true, is_override: true, target_ip: TARGET });
        assert!(!fna.mac_mismatch);
        assert_eq!(fna.msg.target_ip(), Some(TARGET));
        assert_eq!(fna.options.link_mac, Some(FormattedMac::from_octets(MAC_A)));

        // Redirect (40B base header)
        let mut redir = vec![NdpType::Redirect.raw(), 0, 0, 0, 0, 0, 0, 0];
        redir.extend_from_slice(&TARGET.octets()); // Target address [8..24]
        redir.extend_from_slice(&GLOBAL_SRC.octets()); // Destination address [24..40]
        redir.extend_from_slice(&[2, 1]);
        redir.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut redir);
        let fredir = parse_v6(LL_ROUTER, 255, MAC_B, &redir).expect("valid redirect");
        assert!(fredir.valid_proto);
        assert!(!fredir.mac_mismatch);
        assert_eq!(fredir.msg, NdpMessage::Redirect { target_ip: TARGET });
        assert_eq!(fredir.msg.msg_type(), NdpType::Redirect);
        assert_eq!(fredir.msg.target_ip(), Some(TARGET));
        assert_eq!(fredir.options.link_mac, Some(FormattedMac::from_octets(MAC_A)));
    }

    #[test]
    fn retains_earlier_options_and_checks_each_mac_even_on_invalid_packets() {
        let mut ra = build_ra(MAC_A, true, true, 60);
        ra.extend_from_slice(&[1, 1]);
        ra.extend_from_slice(&MAC_B);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut ra);
        let facts = parse_v6(LL_ROUTER, 255, MAC_A, &ra).unwrap();
        assert!(facts.valid_proto && facts.mac_mismatch);
        assert_eq!(facts.options.link_mac, Some(FormattedMac::from_octets(MAC_A)));

        for tail in [&[1][..], &[1, 0], &[1, 2, 0, 0, 0, 0, 0, 0]] {
            let mut malformed = ra.clone();
            malformed.extend_from_slice(tail);
            sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut malformed);
            let partial = parse_v6(LL_ROUTER, 255, MAC_A, &malformed).unwrap();
            assert_eq!(partial, NdpFacts { valid_proto: false, ..facts });
        }
        assert_eq!(parse_v6(LL_ROUTER, 1, MAC_A, &ra), Some(NdpFacts { valid_proto: false, ..facts }));
    }

    #[test]
    fn allows_exactly_the_option_budget_and_skips_unknown_options() {
        let mut msg = vec![0; NdpType::Rs.header_len()];
        msg[0] = NdpType::Rs.raw();
        for count in 0..=MAX_NDP_OPTIONS + 1 {
            sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut msg);
            let facts = parse_v6(LL_ROUTER, 255, MAC_A, &msg).unwrap();
            assert_eq!(facts.valid_proto, count <= MAX_NDP_OPTIONS);
            assert_eq!(facts.options, NdpOptions::default());
            msg.extend_from_slice(&[99, 1, 0, 0, 0, 0, 0, 0]);
        }
    }

    #[test]
    fn flags_rogue_ra_spoofed_mac_and_bad_csum() {
        let ra = build_ra(MAC_A, false, false, 1800);
        // hop_limit != 255 => invalid
        let bad_hl = parse_v6(LL_ROUTER, 64, MAC_A, &ra).expect("is ndp");
        assert!(!bad_hl.valid_proto);

        // Non-link-local RA source => invalid
        let mut global_ra = ra.clone();
        sign_icmpv6(GLOBAL_SRC, LL_ALL_NODES, &mut global_ra);
        let bad_src = parse_v6(GLOBAL_SRC, 255, MAC_A, &global_ra).expect("is ndp");
        assert!(!bad_src.valid_proto);

        // Bad checksum => invalid
        let mut bad_csum = ra.clone();
        *bad_csum.last_mut().unwrap() ^= 0xff;
        let f_csum = parse_v6(LL_ROUTER, 255, MAC_A, &bad_csum).expect("is ndp");
        assert!(!f_csum.valid_proto);

        // Ethernet vs SLLA mac mismatch
        let f_mac = parse_v6(LL_ROUTER, 255, MAC_B, &ra).expect("is ndp");
        assert!(f_mac.mac_mismatch);

        // Ethernet vs TLLA mac mismatch on NA
        let mut na = vec![NdpType::Na.raw(), 0, 0, 0, 0x80, 0, 0, 0];
        na.extend_from_slice(&TARGET.octets());
        na.extend_from_slice(&[2, 1]);
        na.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut na);
        let f_na_mac = parse_v6(LL_ROUTER, 255, MAC_B, &na).expect("is ndp");
        assert!(f_na_mac.mac_mismatch);

        // RS with unspecified src and SLLA option => invalid per RFC 4861 §4.1
        let mut rs_unspec = vec![NdpType::Rs.raw(), 0, 0, 0, 0, 0, 0, 0, 1, 1];
        rs_unspec.extend_from_slice(&MAC_A);
        sign_icmpv6(Ipv6Addr::UNSPECIFIED, LL_ALL_NODES, &mut rs_unspec);
        let f_rs_u = parse_v6(Ipv6Addr::UNSPECIFIED, 255, MAC_A, &rs_unspec).expect("is ndp");
        assert!(!f_rs_u.valid_proto);

        // Truncated NDP header => Some(Truncated) with valid_proto = false
        let trunc = [NdpType::Ra.raw(), 0, 0, 0, 64, 0];
        let f_trunc = parse_v6(LL_ROUTER, 255, MAC_A, &trunc).expect("truncated ndp");
        assert!(!f_trunc.valid_proto);
        assert_eq!(f_trunc.msg, NdpMessage::Truncated { msg_type: NdpType::Ra });

        // Non-NDP ICMPv6 Echo Request => None
        let echo = [128u8, 0, 0, 0, 0, 1, 0, 1];
        assert!(parse_v6(LL_ROUTER, 255, MAC_A, &echo).is_none());
        // Non-IPv6 => None
        assert!(
            parse_ndp(IpAddrPair::V4([10, 0, 0, 1].into(), [10, 0, 0, 2].into()), IpProto::ICMPV6, 255, MAC_A, &ra)
                .is_none()
        );
    }
}
