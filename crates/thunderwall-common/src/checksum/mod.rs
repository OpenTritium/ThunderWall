//! Internet checksums per [RFC 1071](https://www.rfc-editor.org/rfc/rfc1071.html).
//!
//! A `u64` accumulator defers carries for an entire IP packet, including a 32-bit `IPv6` payload length.
//! Partial sums can be added directly only when each preceding part ends on a 16-bit boundary.
//! On x86-64, SSSE3 handles slices from 16 bytes and AVX2 takes over from 128 bytes when available.
//! Shorter slices and targets without SSSE3 use the portable accumulator.

use self::portable::sum_portable;
use crate::IpProto;
use core::net::{Ipv4Addr, Ipv6Addr};

mod portable;
#[cfg(target_arch = "x86_64")]
mod x86_64;

/// Sums network-order words in an IP packet, padding an odd final byte on the right with zero.
#[inline]
pub fn sum(bytes: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if let Some(total) = x86_64::try_sum(bytes) {
        return total;
    }
    sum_portable(bytes)
}

/// Folds end-around carries into 16 bits and complements the result.
#[inline]
pub const fn finalize(mut total: u64) -> u16 {
    while total >> 16 != 0 {
        total = (total & 0xFFFF) + (total >> 16);
    }
    !(total as u16)
}

/// Computes the checksum in host byte order. Clear the checksum field before calling.
/// Pass zero for protocols without a pseudo-header. For UDP, transmit a zero result as `0xFFFF`
/// per [RFC 768](https://www.rfc-editor.org/rfc/rfc768.html).
#[inline]
pub fn compute(pseudo_sum: u64, data: &[u8]) -> u16 {
    let (total, carry) = pseudo_sum.overflowing_add(sum(data));
    finalize(total + u64::from(carry))
}

/// Verifies a packet including its checksum field. A valid sum folds to `0xFFFF` before inversion.
#[inline]
pub fn verify(pseudo_sum: u64, data: &[u8]) -> bool {
    compute(pseudo_sum, data) == 0
}

/// Sums the `IPv4` pseudo-header with a 16-bit transport length including the transport header.
/// See [RFC 9293 §3.1](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.1).
#[inline]
pub fn ipv4_pseudo_sum(src: Ipv4Addr, dst: Ipv4Addr, proto: IpProto, len: u16) -> u64 {
    // The six network-order words fit in a u32 even before folding.
    let address_sum = |addr: Ipv4Addr| {
        let bits = addr.to_bits();
        (bits >> 16) + (bits & 0xFFFF)
    };
    u64::from(address_sum(src) + address_sum(dst) + u32::from(proto.raw()) + u32::from(len))
}

/// Sums the `IPv6` pseudo-header per [RFC 8200 §8.1](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1).
/// Use the final destination, upper-layer protocol and upper-layer length excluding extension headers.
#[inline]
pub fn ipv6_pseudo_sum(src: Ipv6Addr, dst: Ipv6Addr, proto: IpProto, len: u32) -> u64 {
    sum(&src.octets()) + sum(&dst.octets()) + u64::from(len >> 16) + u64::from(len & 0xFFFF) + u64::from(proto.raw())
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn rfc_1071_section_3() {
        // https://www.rfc-editor.org/rfc/rfc1071.html#section-3
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(sum(&data), 0x2_ddf0);
        assert_eq!(compute(0, &data), 0x220d);
        assert!(verify(0x220d, &data));
    }

    #[test]
    fn folds_zero_ffff_and_end_around_carries() {
        assert_eq!(finalize(0), 0xFFFF);
        assert_eq!(finalize(0xFFFF), 0);
        assert_eq!(finalize(0x1_0000), 0xFFFE);
        assert_eq!(finalize(0x1_FFFE), 0);
        assert_eq!(finalize(0x2_FFFD), 0);
        assert_eq!(compute(u64::MAX, &[0, 1]), 0xFFFE);
    }

    #[test]
    fn odd_length_buffer_pads_trailing_byte_and_roundtrips() {
        assert_eq!(sum(&[]), 0);
        assert_eq!(sum(&[0xAB]), 0xAB00);
        assert_eq!(sum(&[0x12, 0x34, 0x56]), 0x1234 + 0x5600);

        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let mut msg = [0, 53, 0, 80, 0, 9, 0, 0, 0x7F];
        let pseudo = ipv4_pseudo_sum(src, dst, IpProto::UDP, msg.len() as u16);
        assert_eq!(pseudo, 0x1400 + 1 + 2 + 17 + 9);
        let csum = compute(pseudo, &msg);
        msg[6..8].copy_from_slice(&csum.to_be_bytes());
        assert!(verify(pseudo, &msg));

        msg[8] ^= 0x01;
        assert!(!verify(pseudo, &msg));
    }

    #[test]
    fn ipv6_pseudo_sum_includes_high_length_word_and_roundtrips() {
        let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let base = ipv6_pseudo_sum(src, dst, IpProto::TCP, 0x0000_0010);
        let with_high = ipv6_pseudo_sum(src, dst, IpProto::TCP, 0x0002_0010);
        assert_eq!(with_high - base, 2);

        let mut hdr = [128, 0, 0, 0, 0xBE, 0xEF, 0, 1];
        let pseudo = ipv6_pseudo_sum(src, dst, IpProto::ICMPV6, hdr.len() as u32);
        assert_eq!(pseudo, 2 * (0x2001 + 0x0db8) + 1 + 2 + 58 + 8);
        let csum = compute(pseudo, &hdr);
        hdr[2..4].copy_from_slice(&csum.to_be_bytes());
        assert!(verify(pseudo, &hdr));

        hdr[5] ^= 0x80;
        assert!(!verify(pseudo, &hdr));
    }

    #[test]
    fn large_all_ff_buffer_exceeding_131kib_does_not_overflow() {
        let buf = std::vec![0xFFu8; 140 * 1024];
        let expected = 71_680u64 * 0xFFFFu64;
        assert_eq!(sum_portable(&buf), expected);
        assert_eq!(sum_portable(&buf[..buf.len() - 1]), expected - 0xff);
        assert_eq!(sum(&buf), expected);
        assert_eq!(finalize(expected), 0);
        assert!(verify(0, &buf));
    }
}
