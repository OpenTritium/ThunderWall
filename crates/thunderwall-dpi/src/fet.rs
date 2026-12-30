//! Zero-state lightweight Fully Encrypted Traffic (`FET`) exemption classifier.
//!
//! Inspired by `OpenGFW` / USENIX Security 2023 (Wu et al.): instead of maintaining a
//! 256-bin Shannon entropy histogram per flow, test five cheap deterministic exemptions
//! using pure integer scans. A packet is marked `is_fully_encrypted` only when none of
//! the exemptions trigger.

pub const EXEMPT_EMPTY: u8 = 1 << 0;
pub const EXEMPT_POPCOUNT: u8 = 1 << 1;
pub const EXEMPT_FIRST6_ASCII: u8 = 1 << 2;
pub const EXEMPT_PRINTABLE_RATIO: u8 = 1 << 3;
pub const EXEMPT_CONTIGUOUS_ASCII: u8 = 1 << 4;
pub const EXEMPT_KNOWN_PROTO: u8 = 1 << 5;

/// Result of a stateless `FET` scan over one packet payload slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FetResult {
    pub is_fully_encrypted: bool,
    pub total_ones: usize,
    pub printable_bytes: usize,
    pub max_printable_run: usize,
    pub exemption_mask: u8,
}

#[inline]
fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

#[inline]
fn has_known_proto_prefix(data: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 7] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"HTTP/",
        b"SSH-",
        b"OPTIONS ",
    ];
    if data.len() >= 3 && (0x14..=0x17).contains(&data[0]) && data[1] == 0x03 && data[2] <= 0x04 {
        return true; // TLS record
    }
    PREFIXES.iter().any(|p| data.starts_with(p))
}

/// Classifies whether `payload` resembles fully encrypted traffic (zero heap allocation).
pub fn classify_fet(payload: &[u8]) -> FetResult {
    let len = payload.len();
    if len == 0 {
        return FetResult {
            is_fully_encrypted: false,
            total_ones: 0,
            printable_bytes: 0,
            max_printable_run: 0,
            exemption_mask: EXEMPT_EMPTY,
        };
    }

    let mut total_ones = 0usize;
    let mut printable_bytes = 0usize;
    let mut cur_run = 0usize;
    let mut max_run = 0usize;

    for &b in payload {
        total_ones += b.count_ones() as usize;
        if is_printable_ascii(b) {
            printable_bytes += 1;
            cur_run += 1;
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 0;
        }
    }

    let mut mask = 0u8;
    // Exemption 1: average popcount per byte outside [3.4, 4.6].
    if total_ones * 10 <= len * 34 || total_ones * 10 >= len * 46 {
        mask |= EXEMPT_POPCOUNT;
    }
    // Exemption 2: first 6 bytes are all printable ASCII.
    if len >= 6 && payload[..6].iter().copied().all(is_printable_ascii) {
        mask |= EXEMPT_FIRST6_ASCII;
    }
    // Exemption 3: more than 50% printable ASCII bytes.
    if printable_bytes * 2 > len {
        mask |= EXEMPT_PRINTABLE_RATIO;
    }
    // Exemption 4: contiguous run of >= 20 printable ASCII bytes.
    if max_run >= 20 {
        mask |= EXEMPT_CONTIGUOUS_ASCII;
    }
    // Exemption 5: known clear/TLS/HTTP/SSH header prefix.
    if has_known_proto_prefix(payload) {
        mask |= EXEMPT_KNOWN_PROTO;
    }

    FetResult {
        is_fully_encrypted: mask == 0,
        total_ones,
        printable_bytes,
        max_printable_run: max_run,
        exemption_mask: mask,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(len: usize) -> Vec<u8> {
        let mut x = 0x1234_5678_9abc_def0u64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x & 0xff) as u8
            })
            .collect()
    }

    #[test]
    fn random_ciphertext_is_flagged_as_fet() {
        let buf = pseudo_random(256);
        let res = classify_fet(&buf);
        assert!(
            res.is_fully_encrypted,
            "unexpected mask: {:b}",
            res.exemption_mask
        );
        assert_eq!(res.exemption_mask, 0);
    }

    #[test]
    fn tls_header_exempts_random_body() {
        let mut buf = pseudo_random(200);
        buf[0] = 0x16;
        buf[1] = 0x03;
        buf[2] = 0x01;
        let res = classify_fet(&buf);
        assert!(!res.is_fully_encrypted);
        assert_ne!(res.exemption_mask & EXEMPT_KNOWN_PROTO, 0);
    }

    #[test]
    fn http_plaintext_and_zeros_are_exempted() {
        let http = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let res = classify_fet(http);
        assert!(!res.is_fully_encrypted);
        assert_ne!(res.exemption_mask & EXEMPT_KNOWN_PROTO, 0);
        assert_ne!(res.exemption_mask & EXEMPT_FIRST6_ASCII, 0);

        let zeros = [0u8; 64];
        let res_z = classify_fet(&zeros);
        assert!(!res_z.is_fully_encrypted);
        assert_ne!(res_z.exemption_mask & EXEMPT_POPCOUNT, 0);
    }

    #[test]
    fn contiguous_ascii_run_exempts_payload() {
        let mut buf = pseudo_random(256);
        buf[80..104].copy_from_slice(b"ABCDEFGHIJKLMNOPQRSTUVWX");
        let res = classify_fet(&buf);
        assert!(!res.is_fully_encrypted);
        assert_ne!(res.exemption_mask & EXEMPT_CONTIGUOUS_ASCII, 0);
    }

    #[test]
    fn empty_payload_is_not_flagged() {
        let res = classify_fet(&[]);
        assert!(!res.is_fully_encrypted);
        assert_eq!(res.exemption_mask, EXEMPT_EMPTY);
    }
}
