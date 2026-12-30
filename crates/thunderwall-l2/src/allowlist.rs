//! CIDR allowlist guarding against accidental self-bans or gateway/management lockouts.

use std::net::IpAddr;

use thunderwall_api::parse_cidr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CidrNet {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

impl CidrNet {
    fn from_ip_prefix(ip: IpAddr, prefix: u8) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                let mask = mask_v4(prefix);
                Self::V4 {
                    net: raw & mask,
                    prefix,
                }
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                let mask = mask_v6(prefix);
                Self::V6 {
                    net: raw & mask,
                    prefix,
                }
            }
        }
    }

    fn contains_ip(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { net, prefix }, IpAddr::V4(v4)) => (u32::from(v4) & mask_v4(prefix)) == net,
            (Self::V6 { net, prefix }, IpAddr::V6(v6)) => (u128::from(v6) & mask_v6(prefix)) == net,
            _ => false,
        }
    }

    fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (Self::V4 { net: a, prefix: pa }, Self::V4 { net: b, prefix: pb }) => {
                let mask = mask_v4(pa.min(pb));
                (a & mask) == (b & mask)
            }
            (Self::V6 { net: a, prefix: pa }, Self::V6 { net: b, prefix: pb }) => {
                let mask = mask_v6(pa.min(pb));
                (a & mask) == (b & mask)
            }
            _ => false,
        }
    }
}

const fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

fn parse_ip_or_cidr(raw: &str) -> Result<CidrNet, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("allowlist entry must not be empty".to_owned());
    }
    if trimmed.contains('/') {
        let (ip, prefix) =
            parse_cidr(trimmed).map_err(|err| format!("invalid CIDR '{trimmed}': {err}"))?;
        Ok(CidrNet::from_ip_prefix(ip, prefix))
    } else {
        let ip = trimmed
            .parse::<IpAddr>()
            .map_err(|err| format!("invalid IP '{trimmed}': {err}"))?;
        let prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Ok(CidrNet::from_ip_prefix(ip, prefix))
    }
}

/// Protected IP/CIDR allowlist that blocks automatic or webhook bans targeting safe ranges.
///
/// Unspecified (`0.0.0.0`, `::`) and multicast addresses are always protected even when no
/// explicit allowlist entries are configured.
#[derive(Clone, Debug, Default)]
pub struct IpAllowlist {
    entries: Vec<CidrNet>,
}

impl IpAllowlist {
    /// Parses a list of CIDR prefixes or bare IP addresses into an [`IpAllowlist`].
    ///
    /// # Errors
    /// Returns an error if any entry fails IP or CIDR parsing.
    pub fn from_strings<I, S>(items: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut entries = Vec::new();
        for item in items {
            entries.push(parse_ip_or_cidr(item.as_ref())?);
        }
        Ok(Self { entries })
    }

    /// Returns the number of configured allowlist entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no explicit entries are configured.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `true` if `ip` is unspecified, multicast, or covered by any allowlist CIDR.
    pub fn is_protected_ip(&self, ip: IpAddr) -> bool {
        if ip.is_unspecified() || ip.is_multicast() {
            return true;
        }
        self.entries.iter().any(|entry| entry.contains_ip(ip))
    }

    /// Returns `true` if `cidr` covers `/0`, unspecified, or multicast ranges, or overlaps any
    /// allowlist prefix.
    ///
    /// # Errors
    /// Returns an error if `cidr` is not a valid CIDR string.
    pub fn is_protected_cidr(&self, cidr: &str) -> Result<bool, String> {
        let (ip, prefix) =
            parse_cidr(cidr.trim()).map_err(|err| format!("invalid CIDR '{cidr}': {err}"))?;
        let candidate = CidrNet::from_ip_prefix(ip, prefix);
        if prefix == 0 || ip.is_unspecified() || ip.is_multicast() {
            return Ok(true);
        }
        if matches!(candidate, CidrNet::V4 { .. })
            && candidate.overlaps(CidrNet::V4 {
                net: u32::from_be_bytes([224, 0, 0, 0]),
                prefix: 4,
            })
        {
            return Ok(true);
        }
        if matches!(candidate, CidrNet::V6 { .. })
            && candidate.overlaps(CidrNet::V6 {
                net: 0xff00_u128 << 112,
                prefix: 8,
            })
        {
            return Ok(true);
        }
        Ok(self.entries.iter().any(|entry| entry.overlaps(candidate)))
    }
}
