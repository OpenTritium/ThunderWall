//! Stable, direction-independent outer tunnel identity encoding.

use crate::{IpAddrPair, IpProto, hash::xxh3_64, ip::FlowIpBytes};

/// Stable, direction-independent tunnel identity. Zero is reserved for an absent tunnel.
/// Address fields use the same right-padded encoding as the pinned flow key.
pub fn tunnel_identity(ips: IpAddrPair, proto: IpProto, depth: u8, gre_key: Option<u32>) -> u64 {
    if depth == 0 {
        return 0;
    }
    let ordered = if ips.src() <= ips.dst() { ips } else { ips.reversed() };
    let mut buf = [0u8; 40];
    buf[0..4].copy_from_slice(&[depth, proto.raw(), ips.version().as_u8(), u8::from(gre_key.is_some())]);
    buf[4..20].copy_from_slice(FlowIpBytes::encode(ordered.src()).octets());
    buf[20..36].copy_from_slice(FlowIpBytes::encode(ordered.dst()).octets());
    buf[36..40].copy_from_slice(&gre_key.unwrap_or_default().to_be_bytes());
    xxh3_64(&buf) | 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_ids_preserve_direction_independence_and_gre_key_presence() {
        let ips = IpAddrPair::V6("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap());
        assert_eq!(tunnel_identity(ips, IpProto::GRE, 0, None), 0);
        for (gre_key, expected) in [
            (None, 0x2cc7_3f28_1bc8_45f5),
            (Some(0), 0x1d5c_6266_88ae_bd35),
            (Some(0x1234_5678), 0xf5b8_5d25_9756_b9a1),
        ] {
            for pair in [ips, ips.reversed()] {
                assert_eq!(tunnel_identity(pair, IpProto::GRE, 2, gre_key), expected);
            }
        }
    }
}
