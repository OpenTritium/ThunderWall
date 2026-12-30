//! Zero-copy HTTP/1.x request-head parser (zero heap allocation).

/// Maximum HTTP/1.x request head size including terminating `\r\n\r\n` (32 KiB).
pub const MAX_HTTP_HEADER_BYTES: usize = 32_768;

const METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

/// Objective atomic fields extracted from a complete HTTP/1.x request head.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HttpFacts<'a> {
    pub method: &'a str,
    pub uri: &'a str,
    pub version_minor: u8,
    pub host: Option<&'a str>,
    pub keep_alive: bool,
    pub content_length: Option<u64>,
    pub header_len: usize,
}

/// Incremental parse outcome for [`parse_http1_request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpParseStatus<'a> {
    Complete(HttpFacts<'a>),
    NeedMore,
    NotHttp,
    Truncated,
}

/// Parses an HTTP/1.0 or HTTP/1.1 request head without allocating.
pub fn parse_http1_request(payload: &[u8]) -> HttpParseStatus<'_> {
    if payload.is_empty() {
        return HttpParseStatus::NeedMore;
    }

    match match_method_prefix(payload) {
        MethodPrefix::Mismatch => return HttpParseStatus::NotHttp,
        MethodPrefix::Partial => return HttpParseStatus::NeedMore,
        MethodPrefix::Matched => {}
    }

    let scan_limit = payload.len().min(MAX_HTTP_HEADER_BYTES);
    let Some(req_line_end) = find_crlf(&payload[..scan_limit]) else {
        if payload.len() >= MAX_HTTP_HEADER_BYTES {
            return HttpParseStatus::Truncated;
        }
        return validate_partial_request_line(payload);
    };

    let Some((method, uri, version_minor)) = parse_request_line(&payload[..req_line_end]) else {
        return HttpParseStatus::NotHttp;
    };

    let Some(hdr_end_rel) = find_header_end(&payload[req_line_end..scan_limit]) else {
        if payload.len() >= MAX_HTTP_HEADER_BYTES {
            return HttpParseStatus::Truncated;
        }
        return HttpParseStatus::NeedMore;
    };
    let hdr_end = req_line_end + hdr_end_rel;
    let header_len = hdr_end + 4;

    let mut host: Option<&str> = None;
    let mut content_length: Option<u64> = None;
    let mut conn_close = false;
    let mut conn_keep_alive = false;

    let headers_start = req_line_end + 2;
    if headers_start < hdr_end {
        let mut cursor = headers_start;
        while cursor < hdr_end {
            let line_end = find_crlf(&payload[cursor..hdr_end]).map_or(hdr_end, |rel| cursor + rel);
            let line = &payload[cursor..line_end];
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                return HttpParseStatus::NotHttp;
            };
            let name = &line[..colon];
            if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
                return HttpParseStatus::NotHttp;
            }
            let raw_val = trim_ows(&line[colon + 1..]);
            if raw_val.iter().any(|&b| b < 0x20 || b == 0x7f) {
                return HttpParseStatus::NotHttp;
            }
            let Ok(val) = core::str::from_utf8(raw_val) else {
                return HttpParseStatus::NotHttp;
            };

            if name.eq_ignore_ascii_case(b"host") {
                host = Some(val);
            } else if name.eq_ignore_ascii_case(b"connection") {
                for token in val.split(',') {
                    let tok = token.trim_matches(|c: char| c == ' ' || c == '\t');
                    if tok.eq_ignore_ascii_case("close") {
                        conn_close = true;
                    } else if tok.eq_ignore_ascii_case("keep-alive") {
                        conn_keep_alive = true;
                    }
                }
            } else if name.eq_ignore_ascii_case(b"content-length") {
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return HttpParseStatus::NotHttp;
                }
                let Ok(len) = val.parse::<u64>() else {
                    return HttpParseStatus::NotHttp;
                };
                content_length = Some(len);
            }

            if line_end == hdr_end {
                break;
            }
            cursor = line_end + 2;
        }
    }

    let keep_alive = if version_minor == 1 {
        !conn_close
    } else {
        conn_keep_alive && !conn_close
    };

    HttpParseStatus::Complete(HttpFacts {
        method,
        uri,
        version_minor,
        host,
        keep_alive,
        content_length,
        header_len,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MethodPrefix {
    Matched,
    Partial,
    Mismatch,
}

fn match_method_prefix(payload: &[u8]) -> MethodPrefix {
    let mut partial = false;
    for method in METHODS {
        if payload.starts_with(method) {
            return MethodPrefix::Matched;
        }
        if method.starts_with(payload) {
            partial = true;
        }
    }
    if partial {
        MethodPrefix::Partial
    } else {
        MethodPrefix::Mismatch
    }
}

fn validate_partial_request_line(payload: &[u8]) -> HttpParseStatus<'_> {
    if payload
        .iter()
        .any(|&b| (b < 0x20 && b != b'\r') || b == 0x7f)
    {
        return HttpParseStatus::NotHttp;
    }
    // If a second space is present, check that the version prefix still matches HTTP/1.x.
    if let Some(sp1) = payload.iter().position(|&b| b == b' ')
        && let Some(sp2_rel) = payload[sp1 + 1..].iter().position(|&b| b == b' ')
    {
        let ver = &payload[sp1 + 1 + sp2_rel + 1..];
        let ver = ver.strip_suffix(b"\r").unwrap_or(ver);
        if !b"HTTP/1.1".starts_with(ver) && !b"HTTP/1.0".starts_with(ver) {
            return HttpParseStatus::NotHttp;
        }
    }
    HttpParseStatus::NeedMore
}

fn parse_request_line(line: &[u8]) -> Option<(&str, &str, u8)> {
    let sp1 = line.iter().position(|&b| b == b' ')?;
    let rest = &line[sp1 + 1..];
    let sp2_rel = rest.iter().position(|&b| b == b' ')?;
    let method_bytes = &line[..sp1];
    let uri_bytes = &rest[..sp2_rel];
    let version_bytes = &rest[sp2_rel + 1..];

    if uri_bytes.is_empty() || uri_bytes.iter().any(|&b| !(0x21..=0x7e).contains(&b)) {
        return None;
    }
    let version_minor = match version_bytes {
        b"HTTP/1.1" => 1,
        b"HTTP/1.0" => 0,
        _ => return None,
    };
    let method = core::str::from_utf8(method_bytes).ok()?;
    let uri = core::str::from_utf8(uri_bytes).ok()?;
    Some((method, uri, version_minor))
}

#[inline]
fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

#[inline]
fn find_header_end(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

#[inline]
fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b' ' || first == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b' ' || last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[inline]
fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http11_get_with_host_and_default_keep_alive() {
        let req = b"GET /api/v1/status HTTP/1.1\r\nhOsT: Example.COM:8080  \r\nContent-Length: 42\r\n\r\nbody";
        let HttpParseStatus::Complete(facts) = parse_http1_request(req) else {
            panic!("expected Complete");
        };
        assert_eq!(facts.method, "GET");
        assert_eq!(facts.uri, "/api/v1/status");
        assert_eq!(facts.version_minor, 1);
        assert_eq!(facts.host, Some("Example.COM:8080"));
        assert!(facts.keep_alive);
        assert_eq!(facts.content_length, Some(42));
        assert_eq!(facts.header_len, req.len() - 4);
    }

    #[test]
    fn respects_connection_close_and_http10_keep_alive() {
        let req_close = b"POST /x HTTP/1.1\r\nHost: a.test\r\nConnection: upgrade, close\r\n\r\n";
        let HttpParseStatus::Complete(f_close) = parse_http1_request(req_close) else {
            panic!("expected Complete");
        };
        assert!(!f_close.keep_alive);

        let req_10 = b"GET / HTTP/1.0\r\nHost: a.test\r\n\r\n";
        let HttpParseStatus::Complete(f_10) = parse_http1_request(req_10) else {
            panic!("expected Complete");
        };
        assert!(!f_10.keep_alive);

        let req_10_ka = b"GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n";
        let HttpParseStatus::Complete(f_10_ka) = parse_http1_request(req_10_ka) else {
            panic!("expected Complete");
        };
        assert!(f_10_ka.keep_alive);
    }

    #[test]
    fn handles_split_headers_truncation_and_non_http() {
        assert_eq!(parse_http1_request(b"GE"), HttpParseStatus::NeedMore);
        assert_eq!(
            parse_http1_request(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n"),
            HttpParseStatus::NeedMore
        );
        assert_eq!(
            parse_http1_request(b"\x16\x03\x01\x02\x00\x01\x00"),
            HttpParseStatus::NotHttp
        );
        assert_eq!(
            parse_http1_request(b"GET \x00\xff\xfe"),
            HttpParseStatus::NotHttp
        );
        assert_eq!(
            parse_http1_request(b"GET / HTTP/2.0\r\n\r\n"),
            HttpParseStatus::NotHttp
        );
        assert_eq!(
            parse_http1_request(b"GET / HTTP/1.1\r\nContent-Length: 12x\r\n\r\n"),
            HttpParseStatus::NotHttp
        );

        let mut huge = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
        huge.resize(MAX_HTTP_HEADER_BYTES + 128, b'a');
        huge.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse_http1_request(&huge), HttpParseStatus::Truncated);
    }
}
