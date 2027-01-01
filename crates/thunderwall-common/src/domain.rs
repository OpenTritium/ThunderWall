//! `#![no_std]` registrable-domain (`eTLD+1`) extraction and common public suffix helpers.

/// Common two-part public suffixes handled by [`extract_etld1`].
const TWO_PART_SUFFIXES: [&str; 16] = [
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.au", "co.jp", "co.kr",
    "com.br", "com.hk", "com.tw", "com.sg",
];

/// Returns `true` when `suffix` matches a supported two-part public suffix, ignoring ASCII case.
#[inline]
pub fn is_two_part_suffix(suffix: &str) -> bool {
    TWO_PART_SUFFIXES.iter().any(|candidate| suffix.eq_ignore_ascii_case(candidate))
}

/// Extracts the registrable domain (`eTLD+1`) as a subslice of `domain`.
///
/// Trims trailing `.` characters, uses [`is_two_part_suffix`], and
/// preserves the original casing of the returned subslice.
pub fn extract_etld1(domain: &str) -> &str {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() {
        return "";
    }

    let bytes = trimmed.as_bytes();
    let Some(dot1) = bytes.iter().rposition(|&b| b == b'.') else {
        return trimmed;
    };
    let Some(dot2) = bytes[..dot1].iter().rposition(|&b| b == b'.') else {
        return trimmed;
    };

    let last_two = &trimmed[dot2 + 1..];
    if is_two_part_suffix(last_two) {
        if let Some(dot3) = bytes[..dot2].iter().rposition(|&b| b == b'.') {
            return &trimmed[dot3 + 1..];
        }
        return trimmed;
    }

    last_two
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_etld1_handles_standard_and_two_part_suffixes() {
        assert_eq!(extract_etld1("sub.evil.com"), "evil.com");
        assert_eq!(extract_etld1("a.b.co.uk"), "b.co.uk");
        assert_eq!(extract_etld1("EXAMPLE.COM."), "EXAMPLE.COM");
        assert_eq!(extract_etld1("x.y.COM.CN."), "y.COM.CN");
        assert_eq!(extract_etld1("a.notco.uk"), "notco.uk");
        assert_eq!(extract_etld1("b.co.uk"), "b.co.uk");
        assert_eq!(extract_etld1("co.uk"), "co.uk");
        assert_eq!(extract_etld1("localhost"), "localhost");
        assert_eq!(extract_etld1(""), "");
        assert_eq!(extract_etld1("."), "");
    }
}
