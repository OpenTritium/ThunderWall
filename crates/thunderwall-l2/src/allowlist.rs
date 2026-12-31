//! CIDR allowlist guarding against accidental self-bans or gateway/management lockouts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thunderwall_common::{IpCidr, Ipv4Cidr, Ipv6Cidr};

const IPV4_MULTICAST: Ipv4Cidr = match Ipv4Cidr::new(Ipv4Addr::new(224, 0, 0, 0), 4) {
    Ok(cidr) => cidr,
    Err(_) => panic!("valid IPv4 multicast CIDR"),
};

const IPV6_MULTICAST: Ipv6Cidr = match Ipv6Cidr::new(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8)
{
    Ok(cidr) => cidr,
    Err(_) => panic!("valid IPv6 multicast CIDR"),
};

/// Protected IP/CIDR allowlist that blocks automatic or webhook bans targeting safe ranges.
///
/// Unspecified (`0.0.0.0`, `::`) and multicast addresses are always protected even when no
/// explicit allowlist entries are configured.
#[derive(Clone, Debug, Default)]
pub struct IpAllowlist {
    entries: Vec<IpCidr>,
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
            let trimmed = item.as_ref().trim();
            if trimmed.is_empty() {
                return Err("allowlist entry must not be empty".to_owned());
            }
            let entry = IpCidr::parse_ip_or_cidr(trimmed)
                .map_err(|err| format!("invalid allowlist entry '{trimmed}': {err}"))?;
            entries.push(entry);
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
        self.entries.iter().any(|entry| entry.contains(ip))
    }

    /// Returns `true` if `cidr` covers `/0`, unspecified, or multicast ranges, or overlaps any
    /// allowlist prefix.
    pub fn is_protected_cidr(&self, cidr: IpCidr) -> bool {
        let ip = cidr.ip();
        if cidr.prefix_len() == 0 || ip.is_unspecified() || ip.is_multicast() {
            return true;
        }
        let overlaps_multicast = match cidr {
            IpCidr::V4(v4) => v4.overlaps(IPV4_MULTICAST),
            IpCidr::V6(v6) => v6.overlaps(IPV6_MULTICAST),
        };
        if overlaps_multicast {
            return true;
        }
        self.entries.iter().any(|entry| entry.overlaps(cidr))
    }
}
