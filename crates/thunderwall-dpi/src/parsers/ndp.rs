//! Zero-allocation RFC 4861 `IPv6` Neighbor Discovery (`NDP`) parser.

use core::fmt;

use thunderwall_common::checksum::{ipv6_pseudo_sum, ones_complement_valid};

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

/// Pre-formatted lowercase colon-separated Ethernet `MAC` address (`"aa:bb:cc:dd:ee:ff"`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FormattedMac([u8; 17]);

impl FormattedMac {
    /// Formats a 6-byte Ethernet `MAC` address into lowercase colon-separated `ASCII`.
    pub fn from_octets(mac: [u8; 6]) -> Self {
        let mut out = [b':'; 17];
        for (idx, &byte) in mac.iter().enumerate() {
            let base = idx * 3;
            out[base] = HEX_LOWER[usize::from(byte >> 4)];
            out[base + 1] = HEX_LOWER[usize::from(byte & 0x0f)];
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

/// Parsed RFC 4861 `ICMPv6` `NDP` message variant and message-specific fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NdpMessage {
    /// Router Solicitation (`ICMPv6` type `133`).
    Rs,
    /// Router Advertisement (`ICMPv6` type `134`).
    Ra {
        router_lifetime: u16,
        managed: bool,
        other: bool,
        has_slaac: bool,
        has_rdnss: bool,
    },
    /// Neighbor Solicitation (`ICMPv6` type `135`).
    Ns { target_ip: [u8; 16] },
    /// Neighbor Advertisement (`ICMPv6` type `136`).
    Na {
        router: bool,
        is_override: bool,
        target_ip: [u8; 16],
    },
    /// Redirect (`ICMPv6` type `137`).
    Redirect { target_ip: [u8; 16] },
    /// Recognized `NDP` message type whose payload is shorter than its RFC 4861 base header.
    Truncated { msg_type: u8 },
}

impl NdpMessage {
    /// Returns the wire `ICMPv6` message type (`133..=137`).
    #[inline]
    pub const fn msg_type(&self) -> u8 {
        match *self {
            Self::Rs => ICMPV6_NDP_RS,
            Self::Ra { .. } => ICMPV6_NDP_RA,
            Self::Ns { .. } => ICMPV6_NDP_NS,
            Self::Na { .. } => ICMPV6_NDP_NA,
            Self::Redirect { .. } => ICMPV6_NDP_REDIRECT,
            Self::Truncated { msg_type } => msg_type,
        }
    }

    /// Returns the target `IPv6` address for `NS`, `NA`, and `Redirect` messages.
    #[inline]
    pub const fn target_ip(&self) -> Option<[u8; 16]> {
        match *self {
            Self::Ns { target_ip } | Self::Na { target_ip, .. } | Self::Redirect { target_ip } => {
                Some(target_ip)
            }
            Self::Rs | Self::Ra { .. } | Self::Truncated { .. } => None,
        }
    }
}

/// Objective facts extracted from an `ICMPv6` `NDP` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NdpFacts {
    pub valid_proto: bool,
    pub msg: NdpMessage,
    pub mac_mismatch: bool,
    pub link_mac: Option<FormattedMac>,
}

impl NdpFacts {
    /// Returns the lowercase `"aa:bb:cc:dd:ee:ff"` link-layer `MAC` string, or `""` when absent.
    #[inline]
    pub fn link_mac_str(&self) -> &str {
        self.link_mac.as_ref().map_or("", FormattedMac::as_str)
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Parses an `ICMPv6` payload as RFC 4861 `NDP` without heap allocation.
///
/// Returns `Some(...)` only for `IPv6` `ICMPv6` types `133..=137` (`RS`/`RA`/`NS`/`NA`/`Redirect`);
/// returns `None` for non-`IPv6`, non-`ICMPv6`, or other `ICMPv6` message types. Validates the
/// `ICMPv6` pseudo-header checksum, `hop_limit == 255`, link-local `RA` source, option bounds
/// (max [`MAX_NDP_OPTIONS`]), and Ethernet-vs-`NDP` link-layer `MAC` consistency.
pub fn parse_ndp(
    ip_version: u8,
    ip_proto: u8,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    hop_limit: u8,
    eth_src_mac: [u8; 6],
    payload: &[u8],
) -> Option<NdpFacts> {
    if ip_version != 6 || ip_proto != 58 || payload.len() < 4 {
        return None;
    }
    let msg_type = payload[0];
    let min_len = match msg_type {
        ICMPV6_NDP_RS => 8,
        ICMPV6_NDP_RA => 16,
        ICMPV6_NDP_NS | ICMPV6_NDP_NA => 24,
        ICMPV6_NDP_REDIRECT => 40,
        _ => return None,
    };

    if payload.len() < min_len {
        return Some(NdpFacts {
            valid_proto: false,
            msg: NdpMessage::Truncated { msg_type },
            mac_mismatch: false,
            link_mac: None,
        });
    }

    let code = payload[1];
    let mut msg = decode_base_message(msg_type, payload);
    let mut link_mac = None;
    let mut mac_mismatch = false;
    let opts_ok = parse_ndp_options(
        &payload[min_len..],
        src_ip,
        eth_src_mac,
        &mut msg,
        &mut link_mac,
        &mut mac_mismatch,
    );

    let csum_ok = icmpv6_checksum_valid(src_ip, dst_ip, payload);
    let ra_src_ok = msg_type != ICMPV6_NDP_RA || (src_ip[0] == 0xfe && (src_ip[1] & 0xc0) == 0x80);
    let valid_proto = code == 0 && hop_limit == 255 && csum_ok && opts_ok && ra_src_ok;
    Some(NdpFacts {
        valid_proto,
        msg,
        mac_mismatch,
        link_mac,
    })
}

fn decode_base_message(msg_type: u8, payload: &[u8]) -> NdpMessage {
    match msg_type {
        ICMPV6_NDP_RA => {
            let flags = payload[5];
            NdpMessage::Ra {
                router_lifetime: u16::from_be_bytes([payload[6], payload[7]]),
                managed: (flags & 0x80) != 0,
                other: (flags & 0x40) != 0,
                has_slaac: false,
                has_rdnss: false,
            }
        }
        ICMPV6_NDP_NS => {
            let mut target_ip = [0u8; 16];
            target_ip.copy_from_slice(&payload[8..24]);
            NdpMessage::Ns { target_ip }
        }
        ICMPV6_NDP_NA => {
            let flags = payload[4];
            let mut target_ip = [0u8; 16];
            target_ip.copy_from_slice(&payload[8..24]);
            NdpMessage::Na {
                router: (flags & 0x80) != 0,
                is_override: (flags & 0x20) != 0,
                target_ip,
            }
        }
        ICMPV6_NDP_REDIRECT => {
            let mut target_ip = [0u8; 16];
            target_ip.copy_from_slice(&payload[8..24]);
            NdpMessage::Redirect { target_ip }
        }
        _ => NdpMessage::Rs,
    }
}

fn parse_ndp_options(
    options: &[u8],
    src_ip: [u8; 16],
    eth_src_mac: [u8; 6],
    msg: &mut NdpMessage,
    link_mac: &mut Option<FormattedMac>,
    mac_mismatch: &mut bool,
) -> bool {
    let mut opts_ok = true;
    let mut opt_count = 0usize;
    let mut pos = 0usize;
    while pos < options.len() {
        if opt_count >= MAX_NDP_OPTIONS || pos + 2 > options.len() {
            opts_ok = false;
            break;
        }
        let opt_type = options[pos];
        let opt_len = usize::from(options[pos + 1]) * 8;
        if opt_len == 0 || pos + opt_len > options.len() {
            opts_ok = false;
            break;
        }
        let opt = &options[pos..pos + opt_len];
        match opt_type {
            1 if opt_len >= 8 => {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&opt[2..8]);
                if matches!(
                    msg,
                    NdpMessage::Rs | NdpMessage::Ra { .. } | NdpMessage::Ns { .. }
                ) {
                    if link_mac.is_none() {
                        *link_mac = Some(FormattedMac::from_octets(mac));
                    }
                    if mac != eth_src_mac {
                        *mac_mismatch = true;
                    }
                }
                if matches!(msg, NdpMessage::Rs) && src_ip == [0u8; 16] {
                    opts_ok = false;
                }
            }
            2 if opt_len >= 8 => {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&opt[2..8]);
                if matches!(msg, NdpMessage::Na { .. } | NdpMessage::Redirect { .. }) {
                    if link_mac.is_none() {
                        *link_mac = Some(FormattedMac::from_octets(mac));
                    }
                    if matches!(msg, NdpMessage::Na { .. }) && mac != eth_src_mac {
                        *mac_mismatch = true;
                    }
                }
            }
            3 if opt_len == 32 => {
                if let NdpMessage::Ra { has_slaac, .. } = msg
                    && (opt[3] & 0x40) != 0
                {
                    *has_slaac = true;
                }
            }
            25 if opt_len >= 24 => {
                if let NdpMessage::Ra { has_rdnss, .. } = msg {
                    *has_rdnss = true;
                }
            }
            _ => {}
        }
        pos += opt_len;
        opt_count += 1;
    }
    opts_ok && pos == options.len()
}

fn icmpv6_checksum_valid(src_ip: [u8; 16], dst_ip: [u8; 16], payload: &[u8]) -> bool {
    let pseudo = ipv6_pseudo_sum(src_ip, dst_ip, 58, payload.len() as u32);
    ones_complement_valid(pseudo, payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use thunderwall_common::checksum::ones_complement_checksum;

    const LL_ROUTER: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const LL_ALL_NODES: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const GLOBAL_SRC: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const TARGET: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42];
    const MAC_A: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
    const MAC_B: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x02];

    fn sign_icmpv6(src: [u8; 16], dst: [u8; 16], msg: &mut [u8]) {
        msg[2] = 0;
        msg[3] = 0;
        let pseudo = ipv6_pseudo_sum(src, dst, 58, msg.len() as u32);
        let csum = ones_complement_checksum(pseudo, msg);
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
        let f = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &ra).expect("valid ra");
        assert!(f.valid_proto);
        assert_eq!(f.msg.msg_type(), ICMPV6_NDP_RA);
        assert_eq!(
            f.msg,
            NdpMessage::Ra {
                router_lifetime: 1800,
                managed: true,
                other: true,
                has_slaac: true,
                has_rdnss: true,
            }
        );
        assert_eq!(f.msg.target_ip(), None);
        assert!(!f.mac_mismatch);
        assert_eq!(f.link_mac, Some(FormattedMac::from_octets(MAC_A)));
        assert_eq!(f.link_mac_str(), "52:54:00:00:00:01");
        assert_eq!(f.link_mac.unwrap().to_string(), "52:54:00:00:00:01");

        // RS
        let mut rs = vec![ICMPV6_NDP_RS, 0, 0, 0, 0, 0, 0, 0, 1, 1];
        rs.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut rs);
        let frs = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &rs).expect("valid rs");
        assert!(frs.valid_proto);
        assert_eq!(frs.msg, NdpMessage::Rs);
        assert_eq!(frs.msg.msg_type(), ICMPV6_NDP_RS);
        assert_eq!(frs.link_mac_str(), "52:54:00:00:00:01");

        // NS
        let mut ns = vec![ICMPV6_NDP_NS, 0, 0, 0, 0, 0, 0, 0];
        ns.extend_from_slice(&TARGET);
        ns.extend_from_slice(&[1, 1]);
        ns.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut ns);
        let fns = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &ns).expect("valid ns");
        assert!(fns.valid_proto);
        assert_eq!(fns.msg, NdpMessage::Ns { target_ip: TARGET });
        assert_eq!(fns.msg.target_ip(), Some(TARGET));

        // NA with R=1, O=1 and matching TLLA
        let mut na = vec![ICMPV6_NDP_NA, 0, 0, 0, 0xA0, 0, 0, 0];
        na.extend_from_slice(&TARGET);
        na.extend_from_slice(&[2, 1]);
        na.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut na);
        let fna = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &na).expect("valid na");
        assert!(fna.valid_proto);
        assert_eq!(
            fna.msg,
            NdpMessage::Na {
                router: true,
                is_override: true,
                target_ip: TARGET,
            }
        );
        assert!(!fna.mac_mismatch);
        assert_eq!(fna.msg.target_ip(), Some(TARGET));
        assert_eq!(fna.link_mac, Some(FormattedMac::from_octets(MAC_A)));

        // Redirect (40B base header)
        let mut redir = vec![ICMPV6_NDP_REDIRECT, 0, 0, 0, 0, 0, 0, 0];
        redir.extend_from_slice(&TARGET); // Target address [8..24]
        redir.extend_from_slice(&GLOBAL_SRC); // Destination address [24..40]
        redir.extend_from_slice(&[2, 1]);
        redir.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut redir);
        let fredir =
            parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &redir).expect("valid redirect");
        assert!(fredir.valid_proto);
        assert_eq!(fredir.msg, NdpMessage::Redirect { target_ip: TARGET });
        assert_eq!(fredir.msg.msg_type(), ICMPV6_NDP_REDIRECT);
        assert_eq!(fredir.msg.target_ip(), Some(TARGET));
        assert_eq!(fredir.link_mac, Some(FormattedMac::from_octets(MAC_A)));
    }

    #[test]
    fn flags_rogue_ra_spoofed_mac_bad_csum_and_option_loops() {
        let ra = build_ra(MAC_A, false, false, 1800);
        // hop_limit != 255 => invalid
        let bad_hl = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 64, MAC_A, &ra).expect("is ndp");
        assert!(!bad_hl.valid_proto);

        // Non-link-local RA source => invalid
        let mut global_ra = ra.clone();
        sign_icmpv6(GLOBAL_SRC, LL_ALL_NODES, &mut global_ra);
        let bad_src =
            parse_ndp(6, 58, GLOBAL_SRC, LL_ALL_NODES, 255, MAC_A, &global_ra).expect("is ndp");
        assert!(!bad_src.valid_proto);

        // Bad checksum => invalid
        let mut bad_csum = ra.clone();
        *bad_csum.last_mut().unwrap() ^= 0xff;
        let f_csum =
            parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &bad_csum).expect("is ndp");
        assert!(!f_csum.valid_proto);

        // Ethernet vs SLLA mac mismatch
        let f_mac = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_B, &ra).expect("is ndp");
        assert!(f_mac.mac_mismatch);

        // Ethernet vs TLLA mac mismatch on NA
        let mut na = vec![ICMPV6_NDP_NA, 0, 0, 0, 0x80, 0, 0, 0];
        na.extend_from_slice(&TARGET);
        na.extend_from_slice(&[2, 1]);
        na.extend_from_slice(&MAC_A);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut na);
        let f_na_mac = parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_B, &na).expect("is ndp");
        assert!(f_na_mac.mac_mismatch);

        // RS with unspecified src and SLLA option => invalid per RFC 4861 §4.1
        let mut rs_unspec = vec![ICMPV6_NDP_RS, 0, 0, 0, 0, 0, 0, 0, 1, 1];
        rs_unspec.extend_from_slice(&MAC_A);
        sign_icmpv6([0; 16], LL_ALL_NODES, &mut rs_unspec);
        let f_rs_u =
            parse_ndp(6, 58, [0; 16], LL_ALL_NODES, 255, MAC_A, &rs_unspec).expect("is ndp");
        assert!(!f_rs_u.valid_proto);

        // Zero-length option loop guard
        let mut zero_opt = vec![ICMPV6_NDP_RA, 0, 0, 0, 64, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        zero_opt.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut zero_opt);
        let f_zero =
            parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &zero_opt).expect("is ndp");
        assert!(!f_zero.valid_proto);

        // >16 options rejected
        let mut many_opts = vec![ICMPV6_NDP_RA, 0, 0, 0, 64, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        for _ in 0..17 {
            many_opts.extend_from_slice(&[99, 1, 0, 0, 0, 0, 0, 0]);
        }
        sign_icmpv6(LL_ROUTER, LL_ALL_NODES, &mut many_opts);
        let f_many =
            parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &many_opts).expect("is ndp");
        assert!(!f_many.valid_proto);

        // Truncated NDP header => Some(Truncated) with valid_proto = false
        let trunc = [ICMPV6_NDP_RA, 0, 0, 0, 64, 0];
        let f_trunc =
            parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &trunc).expect("truncated ndp");
        assert!(!f_trunc.valid_proto);
        assert_eq!(
            f_trunc.msg,
            NdpMessage::Truncated {
                msg_type: ICMPV6_NDP_RA
            }
        );

        // Non-NDP ICMPv6 Echo Request => None
        let echo = [128u8, 0, 0, 0, 0, 1, 0, 1];
        assert!(parse_ndp(6, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &echo).is_none());
        // Non-IPv6 => None
        assert!(parse_ndp(4, 58, LL_ROUTER, LL_ALL_NODES, 255, MAC_A, &ra).is_none());
    }
}
