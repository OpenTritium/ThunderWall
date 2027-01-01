//! Lowercase ASCII rendering shared by fingerprints and link-layer addresses.

/// Returns the two lowercase hexadecimal digits for one octet.
#[inline]
pub const fn encode_byte(value: u8) -> [u8; 2] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    [DIGITS[(value >> 4) as usize], DIGITS[(value & 0x0f) as usize]]
}
