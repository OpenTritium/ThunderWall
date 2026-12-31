//! Pure-Rust `#![no_std]` RFC 1071 ones'-complement Internet checksum helpers.
//!
//! Sums are accumulated in `u64` so arbitrarily large payloads (far exceeding 131 KiB of
//! `0xFF` words) cannot overflow before folding.

use core::net::{Ipv4Addr, Ipv6Addr};

/// Accumulates big-endian 16-bit words from `bytes` into a `u64` sum.
///
/// An odd trailing byte is padded with a zero LSB (`u64::from(last) << 8`) per RFC 1071.
#[inline]
pub fn sum_bytes(bytes: &[u8]) -> u64 {
    let mut sum = 0u64;
    let (chunks, rem) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u64::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = rem.first() {
        sum += u64::from(last) << u8::BITS;
    }
    sum
}

/// Folds a 64-bit ones'-complement accumulator down to 16 bits and returns its bitwise inverse.
#[inline]
pub const fn fold_ones_complement(mut sum: u64) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the RFC 1071 ones'-complement checksum over `data` seeded with `pseudo_sum`.
#[inline]
pub fn ones_complement_checksum(pseudo_sum: u64, data: &[u8]) -> u16 {
    fold_ones_complement(pseudo_sum + sum_bytes(data))
}

/// Returns `true` when `pseudo_sum + sum_bytes(data)` folds to `0xFFFF` (checksum valid).
#[inline]
pub fn ones_complement_valid(pseudo_sum: u64, data: &[u8]) -> bool {
    ones_complement_checksum(pseudo_sum, data) == 0
}

/// Computes the partial IPv4 L4 pseudo-header sum for `TCP`/`UDP`.
#[inline]
pub fn ipv4_pseudo_sum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: u32) -> u64 {
    sum_bytes(&src.octets()) + sum_bytes(&dst.octets()) + u64::from(proto) + u64::from(len)
}

/// Computes the partial IPv6 L4 pseudo-header sum for `TCP`/`UDP`/`ICMPv6`.
#[inline]
pub fn ipv6_pseudo_sum(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, len: u32) -> u64 {
    sum_bytes(&src.octets())
        + sum_bytes(&dst.octets())
        + u64::from(len >> 16)
        + u64::from(len & 0xFFFF)
        + u64::from(proto)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn fold_handles_zero_ffff_and_carries() {
        assert_eq!(fold_ones_complement(0), 0xFFFF);
        assert_eq!(fold_ones_complement(0xFFFF), 0);
        assert_eq!(fold_ones_complement(0x1_0000), 0xFFFE);
        assert_eq!(fold_ones_complement(0x1_FFFE), 0);
        assert_eq!(fold_ones_complement(0x2_FFFD), 0);
    }

    #[test]
    fn odd_length_buffer_pads_trailing_byte_and_roundtrips() {
        assert_eq!(sum_bytes(&[]), 0);
        assert_eq!(sum_bytes(&[0xAB]), 0xAB00);
        assert_eq!(sum_bytes(&[0x12, 0x34, 0x56]), 0x1234 + 0x5600);

        let src = Ipv4Addr::from([10, 0, 0, 1]);
        let dst = Ipv4Addr::from([10, 0, 0, 2]);
        let mut msg = [0x45u8, 0x00, 0x00, 0x00, 0x12, 0x34, 0x7F];
        let pseudo = ipv4_pseudo_sum(src, dst, 17, msg.len() as u32);
        let csum = ones_complement_checksum(pseudo, &msg);
        msg[2..4].copy_from_slice(&csum.to_be_bytes());
        assert!(ones_complement_valid(pseudo, &msg));

        msg[6] ^= 0x01;
        assert!(!ones_complement_valid(pseudo, &msg));
    }

    #[test]
    fn ipv6_pseudo_sum_includes_high_length_word_and_roundtrips() {
        let src = Ipv6Addr::from([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let dst = Ipv6Addr::from([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let base = ipv6_pseudo_sum(src, dst, 6, 0x0000_0010);
        let with_high = ipv6_pseudo_sum(src, dst, 6, 0x0002_0010);
        assert_eq!(with_high - base, 2);

        let mut hdr = [0u8; 8];
        hdr[0..2].copy_from_slice(&443u16.to_be_bytes());
        hdr[4..6].copy_from_slice(&0xBEEFu16.to_be_bytes());
        let pseudo = ipv6_pseudo_sum(src, dst, 6, hdr.len() as u32);
        let csum = ones_complement_checksum(pseudo, &hdr);
        hdr[2..4].copy_from_slice(&csum.to_be_bytes());
        assert!(ones_complement_valid(pseudo, &hdr));

        hdr[5] ^= 0x80;
        assert!(!ones_complement_valid(pseudo, &hdr));
    }

    #[test]
    fn large_all_ff_buffer_exceeding_131kib_does_not_overflow() {
        let buf = std::vec![0xFFu8; 140 * 1024];
        let expected = 71_680u64 * 0xFFFFu64;
        assert_eq!(sum_bytes(&buf), expected);
        assert_eq!(fold_ones_complement(expected), 0);
        assert!(ones_complement_valid(0, &buf));
    }
}
