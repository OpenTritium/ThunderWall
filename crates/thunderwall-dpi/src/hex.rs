//! Test helpers for hexadecimal fixtures.

pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &value in bytes {
        out.extend(thunderwall_common::hex::encode_byte(value).map(char::from));
    }
    out
}
