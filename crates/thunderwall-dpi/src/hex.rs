//! Lowercase ASCII rendering shared by fingerprints and link-layer addresses.

#[inline]
pub(crate) const fn byte(value: u8) -> [u8; 2] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    [
        DIGITS[(value >> 4) as usize],
        DIGITS[(value & 0x0f) as usize],
    ]
}

#[cfg(test)]
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &value in bytes {
        out.extend(byte(value).map(char::from));
    }
    out
}
