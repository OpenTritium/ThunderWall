//! Zero-allocation RFC 4861 `IPv6` Neighbor Discovery (`NDP`) parser.

/// `ICMPv6` Router Solicitation (`RS`).
pub const ICMPV6_NDP_RS: u8 = 133;
/// `ICMPv6` Router Advertisement (`RA`).
pub const ICMPV6_NDP_RA: u8 = 134;
/// `ICMPv6` Neighbor Solicitation (`NS`).
pub const ICMPV6_NDP_NS: u8 = 135;
/// `ICMPv6` Neighbor Advertisement (`NA`).
pub const ICMPV6_NDP_NA: u8 = 136;
/// `ICMPv6` Redirect.
pub const ICMPV6_NDP_REDIRECT: u8 = 137;

/// Maximum `NDP` options parsed per packet.
pub const MAX_NDP_OPTIONS: usize = 16;

/// Objective facts extracted from an `ICMPv6` `NDP` message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)]
pub struct NdpFacts {
    pub present: bool,
    pub valid_proto: bool,
    pub msg_type: u8,
    pub router_lifetime: u16,
    pub ra_managed: bool,
    pub ra_other: bool,
    pub na_router: bool,
    pub na_override: bool,
    pub has_slaac: bool,
    pub has_rdnss: bool,
    pub mac_mismatch: bool,
    pub has_link_mac: bool,
    pub link_mac: [u8; 6],
    pub has_target_ip: bool,
    pub target_ip: [u8; 16],
    link_mac_str_buf: [u8; 17],
}

impl NdpFacts {
    /// Returns the lowercase `"aa:bb:cc:dd:ee:ff"` link-layer MAC string, or `""` when absent.
    #[inline]
    pub fn link_mac_str(&self) -> &str {
        if !self.has_link_mac {
            return "";
        }
        core::str::from_utf8(&self.link_mac_str_buf).unwrap_or("")
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Parses an `ICMPv6` payload as RFC 4861 `NDP` without heap allocation.
///
/// Sets `present = true` only for `IPv6` `ICMPv6` types `133..=137` (`RS`/`RA`/`NS`/`NA`/`Redirect`).
/// Validates the `ICMPv6` pseudo-header checksum, `hop_limit == 255`, link-local `RA` source,
/// option bounds (max [`MAX_NDP_OPTIONS`]), and Ethernet-vs-NDP link-layer MAC consistency.
#[expect(clippy::too_many_lines)]
pub fn parse_ndp(
    ip_version: u8,
    ip_proto: u8,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    hop_limit: u8,
    eth_src_mac: [u8; 6],
    payload: &[u8],
) -> NdpFacts {
    if ip_version != 6 || ip_proto != 58 || payload.len() < 4 {
        return NdpFacts::default();
    }
    let msg_type = payload[0];
    if !(ICMPV6_NDP_RS..=ICMPV6_NDP_REDIRECT).contains(&msg_type) {
        return NdpFacts::default();
    }

    let code = payload[1];
    let mut facts = NdpFacts {
        present: true,
        msg_type,
        ..NdpFacts::default()
    };

    let min_len = match msg_type {
        ICMPV6_NDP_RS => 8,
        ICMPV6_NDP_RA => 16,
        ICMPV6_NDP_NS | ICMPV6_NDP_NA => 24,
        ICMPV6_NDP_REDIRECT => 40,
        _ => return facts,
    };
    if payload.len() < min_len {
        return facts;
    }

    match msg_type {
        ICMPV6_NDP_RA => {
            let flags = payload[5];
            facts.ra_managed = (flags & 0x80) != 0;
            facts.ra_other = (flags & 0x40) != 0;
            facts.router_lifetime = u16::from_be_bytes([payload[6], payload[7]]);
        }
        ICMPV6_NDP_NS | ICMPV6_NDP_REDIRECT => {
            facts.target_ip.copy_from_slice(&payload[8..24]);
            facts.has_target_ip = true;
        }
        ICMPV6_NDP_NA => {
            let flags = payload[4];
            facts.na_router = (flags & 0x80) != 0;
            facts.na_override = (flags & 0x20) != 0;
            facts.target_ip.copy_from_slice(&payload[8..24]);
            facts.has_target_ip = true;
        }
        _ => {}
    }

    let mut opts_ok = true;
    let mut opt_count = 0usize;
    let mut pos = min_len;
    while pos < payload.len() {
        if opt_count >= MAX_NDP_OPTIONS || pos + 2 > payload.len() {
            opts_ok = false;
            break;
        }
        let opt_type = payload[pos];
        let opt_len = usize::from(payload[pos + 1]) * 8;
        if opt_len == 0 || pos + opt_len > payload.len() {
            opts_ok = false;
            break;
        }
        let opt = &payload[pos..pos + opt_len];
        match opt_type {
            1 if opt_len >= 8 => {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&opt[2..8]);
                if matches!(msg_type, ICMPV6_NDP_RS | ICMPV6_NDP_RA | ICMPV6_NDP_NS) {
                    if !facts.has_link_mac {
                        facts.link_mac = mac;
                        facts.link_mac_str_buf = format_mac(mac);
                        facts.has_link_mac = true;
                    }
                    if mac != eth_src_mac {
                        facts.mac_mismatch = true;
                    }
                }
                if msg_type == ICMPV6_NDP_RS && src_ip == [0u8; 16] {
                    opts_ok = false;
                }
            }
            2 if opt_len >= 8 => {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&opt[2..8]);
                if matches!(msg_type, ICMPV6_NDP_NA | ICMPV6_NDP_REDIRECT) {
                    if !facts.has_link_mac {
                        facts.link_mac = mac;
                        facts.link_mac_str_buf = format_mac(mac);
                        facts.has_link_mac = true;
                    }
                    if msg_type == ICMPV6_NDP_NA && mac != eth_src_mac {
                        facts.mac_mismatch = true;
                    }
                }
            }
            3 if opt_len == 32 => {
                if (opt[3] & 0x40) != 0 {
                    facts.has_slaac = true;
                }
            }
            25 if opt_len >= 24 => {
                facts.has_rdnss = true;
            }
            _ => {}
        }
        pos += opt_len;
        opt_count += 1;
    }

    let csum_ok = icmpv6_checksum_valid(src_ip, dst_ip, payload);
    let ra_src_ok = msg_type != ICMPV6_NDP_RA || (src_ip[0] == 0xfe && (src_ip[1] & 0xc0) == 0x80);
    facts.valid_proto =
        code == 0 && hop_limit == 255 && csum_ok && opts_ok && ra_src_ok && pos == payload.len();
    facts
}

fn format_mac(mac: [u8; 6]) -> [u8; 17] {
    let mut out = [b':'; 17];
    for (idx, &byte) in mac.iter().enumerate() {
        let base = idx * 3;
        out[base] = HEX_LOWER[usize::from(byte >> 4)];
        out[base + 1] = HEX_LOWER[usize::from(byte & 0x0f)];
    }
    out
}

fn sum_bytes_be(bytes: &[u8]) -> u32 {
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

fn icmpv6_checksum_valid(src_ip: [u8; 16], dst_ip: [u8; 16], payload: &[u8]) -> bool {
    let len = payload.len() as u32;
    let mut sum = sum_bytes_be(&src_ip)
        + sum_bytes_be(&dst_ip)
        + (len >> 16)
        + (len & 0xffff)
        + 58
        + sum_bytes_be(payload);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const LL_ROUTER: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const LL_ALL_NODES: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const GLOBAL_SRC: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const TARGET: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42];
    const MAC_A: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
    const MAC_B: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x02];

    fn sum_bytes(bytes: &[u8]) -> u32 {
        let mut sum = 0u32;
        let (chunks, rem) = bytes.as_chunks::<2>();
        for c in chunks {
            sum += u32::from(u16::from_be_bytes(*c));
        }
        if let Some(&last) = rem.first() {
            sum += u32::from(last) << 8;
        }
        sum
    }

    fn sign_icmpv6(src: [u8; 16], dst: [u8; 16], msg: &mut [u8]) {
        msg[2] = 0;
        msg[3] = 0;
        let len = msg.len() as u32;
        let mut sum = sum_bytes(&src) + sum_bytes(&dst) + (len >> 16) + (len & 0xffff) + 58;
        sum += sum_bytes(msg);
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        msg[2..4].copy_from_slice(&csum.to_be_bytes());
    }

    fn build_ra(slla: [u8; 6], slaac: bool, rdnss: bool, lifetime: u16) -> Vec<u8> {
        let mut msg = vec![
            ICMPV6_NDP_RA,
            0,
            0,
            0,
            64,
            0xC0, // M=1, O=1
            (lifetime >> 8) as u8,
            lifetime as u8,
            0,
            0,
            0,
            0, // reachable
            0,
            0,
            0,
            0, // retrans
        ];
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
            opt[8..24].copy_from_slice(&GLOBAL_SRC);
            msg.extend_from_slice(&opt);
        }
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut msg);
        msg
    }

    #[test]
    fn parses_valid_ra_rs_ns_na_and_redirect() {
        let ra = build_ra(MAC_A, true, true, 1800);
        let f = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &ra);
        assert!(f.present);
        assert!(f.valid_proto);
        assert_eq!(f.msg_type, ICMPV6_NDP_RA);
        assert_eq!(f.router_lifetime, 1800);
        assert!(f.ra_managed);
        assert!(f.ra_other);
        assert!(f.has_slaac);
        assert!(f.has_rdnss);
        assert!(!f.mac_mismatch);
        assert!(f.has_link_mac);
        assert_eq!(f.link_mac, MAC_A);
        assert_eq!(f.link_mac_str(), "52:54:00:00:00:01");

        // RS
        let mut rs = vec![ICMPV6_NDP_RS, 0, 0, 0, 0, 0, 0, 0, 1, 1];
        rs.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut rs);
        let frs = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &rs);
        assert!(frs.present && frs.valid_proto);
        assert_eq!(frs.msg_type, ICMPV6_NDP_RS);
        assert_eq!(frs.link_mac_str(), "52:54:00:00:00:01");

        // NS
        let mut ns = vec![ICMPV6_NDP_NS, 0, 0, 0, 0, 0, 0, 0];
        ns.extend_from_slice(&TARGET);
        ns.extend_from_slice(&[1, 1]);
        ns.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut ns);
        let fns = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &ns);
        assert!(fns.present && fns.valid_proto);
        assert!(fns.has_target_ip);
        assert_eq!(fns.target_ip, TARGET);

        // NA with R=1, O=1 and matching TLLA
        let mut na = vec![ICMPV6_NDP_NA, 0, 0, 0, 0xA0, 0, 0, 0];
        na.extend_from_slice(&TARGET);
        na.extend_from_slice(&[2, 1]);
        na.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut na);
        let fna = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &na);
        assert!(fna.present && fna.valid_proto);
        assert!(fna.na_router);
        assert!(fna.na_override);
        assert!(!fna.mac_mismatch);
        assert_eq!(fna.target_ip, TARGET);
        assert_eq!(fna.link_mac, MAC_A);

        // Redirect (40B base header)
        let mut redir = vec![ICMPV6_NDP_REDIRECT, 0, 0, 0, 0, 0, 0, 0];
        redir.extend_from_slice(&TARGET); // Target address [8..24]
        redir.extend_from_slice(&GLOBAL_SRC); // Destination address [24..40]
        redir.extend_from_slice(&[2, 1]);
        redir.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut redir);
        let fredir = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &redir);
        assert!(fredir.present && fredir.valid_proto);
        assert_eq!(fredir.msg_type, ICMPV6_NDP_REDIRECT);
        assert_eq!(fredir.target_ip, TARGET);
        assert_eq!(fredir.link_mac, MAC_A);
    }

    #[test]
    fn flags_rogue_ra_spoofed_mac_bad_csum_and_option_loops() {
        let ra = build_ra(MAC_A, false, false, 1800);
        // hop_limit != 255 => invalid
        let bad_hl = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 64, MAC_A, &ra);
        assert!(bad_hl.present && !bad_hl.valid_proto);

        // Non-link-local RA source => invalid
        let mut global_ra = ra.clone();
        sign_icmpv6(GLOBAL_SRC, LL_ALL_NODES, &mut global_ra);
        let bad_src = parse_ndp(6, 58, GLOBAL_SRC, LL_ALL_NODES, 255, MAC_A, &global_ra);
        assert!(bad_src.present && !bad_src.valid_proto);

        // Bad checksum => invalid
        let mut bad_csum = ra.clone();
        *bad_csum.last_mut().unwrap() ^= 0xff;
        let f_csum = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &bad_csum);
        assert!(f_csum.present && !f_csum.valid_proto);

        // Ethernet vs SLLA mac mismatch
        let f_mac = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_B, &ra);
        assert!(f_mac.present && f_mac.mac_mismatch);

        // Ethernet vs TLLA mac mismatch on NA
        let mut na = vec![ICMPV6_NDP_NA, 0, 0, 0, 0x80, 0, 0, 0];
        na.extend_from_slice(&TARGET);
        na.extend_from_slice(&[2, 1]);
        na.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut na);
        let f_na_mac = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_B, &na);
        assert!(f_na_mac.present && f_na_mac.mac_mismatch);

        // RS with unspecified src and SLLA option => invalid per RFC 4861 §4.1
        let mut rs_unspec = vec![ICMPV6_NDP_RS, 0, 0, 0, 0, 0, 0, 0, 1, 1];
        rs_unspec.extend_from_slice(&MAC_A);
        sign_icmpv6([0; 16], LL_ALL_NODES, &mut rs_unspec);
        let f_rs_u = parse_ndp(6, 58, [0; 16], LL_ALL_NODES, 255, MAC_A, &rs_unspec);
        assert!(f_rs_u.present && !f_rs_u.valid_proto);

        // Zero-length option loop guard
        let mut zero_opt = vec![ICMPV6_NDP_RA, 0, 0, 0, 64, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        zero_opt.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut zero_opt);
        let f_zero = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &zero_opt);
        assert!(f_zero.present && !f_zero.valid_proto);

        // >16 options rejected
        let mut many_opts = vec![ICMPV6_NDP_RA, 0, 0, 0, 64, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        for _ in 0..17 {
            many_opts.extend_from_slice(&[99, 1, 0, 0, 0, 0, 0, 0]);
        }
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut many_opts);
        let f_many = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &many_opts);
        assert!(f_many.present && !f_many.valid_proto);

        // Non-NDP ICMPv6 Echo Request => present=false
        let echo = [128u8, 0, 0, 0, 0, 1, 0, 1];
        assert!(!parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &echo).present);
        // Non-IPv6 => present=false
        assert!(!parse_ndp(4, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &ra).present);
    }
}
