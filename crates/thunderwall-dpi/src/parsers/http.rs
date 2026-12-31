//! Zero-copy HTTP/1.x request-head parser (zero heap allocation).

/// Maximum HTTP/1.x request head size including terminating `\r\n\r\n` (32 KiB).
pub const MAX_HTTP_HEADER_BYTES: usize = 32_768;

/// Maximum headers parsed on the zero-allocation `httparse` stack fast path.
const MAX_FAST_HEADERS: usize = 64;

/// Maximum raw URI path bytes inspected for single-pass percent-decoding (2 KiB).
const MAX_URI_SCAN_BYTES: usize = 2_048;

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
#[expect(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HttpFacts<'a> {
    pub method: &'a str,
    pub uri: &'a str,
    pub version_minor: u8,
    pub host: Option<&'a str>,
    pub keep_alive: bool,
    pub content_length: Option<u64>,
    pub header_len: usize,
    pub host_conflict: bool,
    pub cl_te_conflict: bool,
    pub invalid_ctl: bool,
    pub path_traversal: bool,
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
///
/// Uses `httparse` on a fixed 64-header stack buffer on the fast path, and falls back to a
/// bounded header-line scanner with `invalid_ctl = true` when `httparse` rejects strict RFC
/// violations or exceeds 64 headers after a valid HTTP/1.x request line and `\r\n\r\n` terminator.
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
    let head_slice = &payload[..scan_limit];
    let mut headers = [httparse::EMPTY_HEADER; MAX_FAST_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(head_slice) {
        Ok(httparse::Status::Complete(header_len)) => {
            let (Some(method), Some(uri), Some(version_minor)) =
                (req.method, req.path, req.version)
            else {
                return HttpParseStatus::NotHttp;
            };
            if !matches!(version_minor, 0 | 1) || !is_allowed_method(method) {
                return HttpParseStatus::NotHttp;
            }
            let (path_traversal, uri_decoded_ctl) = inspect_uri_path(uri.as_bytes());
            let mut acc =
                HeaderAccum::new(uri_decoded_ctl || has_bare_lf(&head_slice[..header_len]));
            for hdr in &*req.headers {
                if acc.process_header(hdr.name.as_bytes(), hdr.value).is_err() {
                    return HttpParseStatus::NotHttp;
                }
            }
            HttpParseStatus::Complete(acc.finish(
                method,
                uri,
                version_minor,
                header_len,
                path_traversal,
            ))
        }
        Ok(httparse::Status::Partial) => {
            if payload.len() >= MAX_HTTP_HEADER_BYTES {
                HttpParseStatus::Truncated
            } else {
                HttpParseStatus::NeedMore
            }
        }
        Err(
            httparse::Error::TooManyHeaders
            | httparse::Error::HeaderName
            | httparse::Error::HeaderValue
            | httparse::Error::Token
            | httparse::Error::NewLine
            | httparse::Error::Version,
        ) => fallback_parse_http1_request(payload, head_slice),
        Err(httparse::Error::Status) => HttpParseStatus::NotHttp,
    }
}

fn fallback_parse_http1_request<'a>(
    payload: &'a [u8],
    head_slice: &'a [u8],
) -> HttpParseStatus<'a> {
    let Some((req_line_end, headers_start)) = find_line_end(head_slice) else {
        if payload.len() >= MAX_HTTP_HEADER_BYTES {
            return HttpParseStatus::Truncated;
        }
        return validate_partial_request_line(payload);
    };

    let Some((method, uri, version_minor, _uri_bad_ctl)) =
        parse_request_line(&head_slice[..req_line_end])
    else {
        return HttpParseStatus::NotHttp;
    };

    let Some(hdr_end_rel) = find_header_end(&head_slice[req_line_end..]) else {
        if payload.len() >= MAX_HTTP_HEADER_BYTES {
            return HttpParseStatus::Truncated;
        }
        return HttpParseStatus::NeedMore;
    };
    let hdr_end = req_line_end + hdr_end_rel;
    let header_len = hdr_end + 4;

    let (path_traversal, _uri_decoded_ctl) = inspect_uri_path(uri.as_bytes());
    let mut acc = HeaderAccum::new(true);

    if headers_start < hdr_end {
        for raw_line in head_slice[headers_start..hdr_end].split(|&b| b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if line.first().is_some_and(|&b| b == b' ' || b == b'\t') {
                continue;
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                continue;
            };
            let name = trim_trailing_ows(&line[..colon]);
            if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
                continue;
            }
            if acc.process_header(name, &line[colon + 1..]).is_err() {
                return HttpParseStatus::NotHttp;
            }
        }
    }

    HttpParseStatus::Complete(acc.finish(method, uri, version_minor, header_len, path_traversal))
}

#[expect(clippy::struct_excessive_bools)]
struct HeaderAccum<'a> {
    host: Option<&'a str>,
    host_conflict: bool,
    content_length: Option<u64>,
    has_content_length: bool,
    has_transfer_encoding: bool,
    cl_te_conflict: bool,
    invalid_ctl: bool,
    conn_close: bool,
    conn_keep_alive: bool,
}

impl<'a> HeaderAccum<'a> {
    const fn new(invalid_ctl: bool) -> Self {
        Self {
            host: None,
            host_conflict: false,
            content_length: None,
            has_content_length: false,
            has_transfer_encoding: false,
            cl_te_conflict: false,
            invalid_ctl,
            conn_close: false,
            conn_keep_alive: false,
        }
    }

    fn process_header(&mut self, name: &[u8], value: &'a [u8]) -> Result<(), ()> {
        let raw_val = trim_ows(value);
        let val_bad_ctl = raw_val
            .iter()
            .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f);
        if val_bad_ctl {
            self.invalid_ctl = true;
        }
        let val_utf8 = core::str::from_utf8(raw_val).ok();

        if name.eq_ignore_ascii_case(b"host") {
            if let Some(val) = val_utf8 {
                if let Some(prev) = self.host {
                    if !prev.eq_ignore_ascii_case(val) {
                        self.host_conflict = true;
                    }
                } else {
                    self.host = Some(val);
                }
            } else {
                self.invalid_ctl = true;
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            self.has_transfer_encoding = true;
        } else if name.eq_ignore_ascii_case(b"connection") {
            if let Some(val) = val_utf8 {
                for token in val.split(',') {
                    let tok = token.trim_matches(|c: char| c == ' ' || c == '\t');
                    if tok.eq_ignore_ascii_case("close") {
                        self.conn_close = true;
                    } else if tok.eq_ignore_ascii_case("keep-alive") {
                        self.conn_keep_alive = true;
                    }
                }
            }
        } else if name.eq_ignore_ascii_case(b"content-length") {
            self.has_content_length = true;
            if !val_bad_ctl {
                if let Some(val) = val_utf8 {
                    if val.is_empty() {
                        return Err(());
                    }
                    for part in val.split(',') {
                        let item = part.trim_matches(|c: char| c == ' ' || c == '\t');
                        if item.is_empty() || !item.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(());
                        }
                        let len = item.parse::<u64>().map_err(|_| ())?;
                        if let Some(prev) = self.content_length {
                            if prev != len {
                                self.cl_te_conflict = true;
                            }
                        } else {
                            self.content_length = Some(len);
                        }
                    }
                } else {
                    self.invalid_ctl = true;
                }
            }
        }
        Ok(())
    }

    fn finish(
        self,
        method: &'a str,
        uri: &'a str,
        version_minor: u8,
        header_len: usize,
        path_traversal: bool,
    ) -> HttpFacts<'a> {
        let cl_te_conflict =
            self.cl_te_conflict || (self.has_content_length && self.has_transfer_encoding);
        let keep_alive = if version_minor == 1 {
            !self.conn_close
        } else {
            self.conn_keep_alive && !self.conn_close
        };
        HttpFacts {
            method,
            uri,
            version_minor,
            host: self.host,
            keep_alive,
            content_length: self.content_length,
            header_len,
            host_conflict: self.host_conflict,
            cl_te_conflict,
            invalid_ctl: self.invalid_ctl,
            path_traversal,
        }
    }
}

#[inline]
fn is_allowed_method(method: &str) -> bool {
    let bytes = method.as_bytes();
    METHODS
        .iter()
        .any(|m| m.len() == bytes.len() + 1 && &m[..bytes.len()] == bytes)
}

#[inline]
fn has_bare_lf(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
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
    if !payload.is_ascii() {
        return HttpParseStatus::NotHttp;
    }
    // If a second space is present, check that the version prefix still matches HTTP/1.x.
    if let Some(sp1) = payload.iter().position(|&b| b == b' ')
        && let Some(sp2_rel) = payload[sp1 + 1..].iter().rposition(|&b| b == b' ')
    {
        let ver = &payload[sp1 + 1 + sp2_rel + 1..];
        let ver = ver.strip_suffix(b"\r").unwrap_or(ver);
        if !b"HTTP/1.1".starts_with(ver) && !b"HTTP/1.0".starts_with(ver) {
            return HttpParseStatus::NotHttp;
        }
    }
    HttpParseStatus::NeedMore
}

fn parse_request_line(line: &[u8]) -> Option<(&str, &str, u8, bool)> {
    let sp1 = line.iter().position(|&b| b == b' ')?;
    let rest = &line[sp1 + 1..];
    let sp2_rel = rest.iter().rposition(|&b| b == b' ')?;
    let method_bytes = &line[..sp1];
    let uri_bytes = &rest[..sp2_rel];
    let version_bytes = &rest[sp2_rel + 1..];

    if uri_bytes.is_empty() {
        return None;
    }
    let version_minor = match version_bytes {
        b"HTTP/1.1" => 1,
        b"HTTP/1.0" => 0,
        _ => return None,
    };
    let uri_bad_ctl = uri_bytes.iter().any(|&b| !(0x21..=0x7e).contains(&b));
    let method = core::str::from_utf8(method_bytes).ok()?;
    let uri = core::str::from_utf8(uri_bytes).ok()?;
    Some((method, uri, version_minor, uri_bad_ctl))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_http_scheme_authority(uri: &[u8]) -> &[u8] {
    let after_scheme = if uri.len() >= 7 && uri[..7].eq_ignore_ascii_case(b"http://") {
        &uri[7..]
    } else if uri.len() >= 8 && uri[..8].eq_ignore_ascii_case(b"https://") {
        &uri[8..]
    } else {
        return uri;
    };
    let Some(pos) = after_scheme
        .iter()
        .position(|&b| b == b'/' || b == b'?' || b == b'#')
    else {
        return b"";
    };
    if after_scheme[pos] == b'/' {
        &after_scheme[pos..]
    } else {
        b""
    }
}

/// Bounded single-pass (non-recursive) percent-decoding of the URI path portion.
/// Returns `(path_traversal, decoded_ctl)`.
fn inspect_uri_path(uri: &[u8]) -> (bool, bool) {
    let path_all = strip_http_scheme_authority(uri);
    let path_end = path_all
        .iter()
        .position(|&b| b == b'?' || b == b'#')
        .unwrap_or(path_all.len());
    let path = &path_all[..path_end.min(MAX_URI_SCAN_BYTES)];

    let mut depth: i32 = 0;
    let mut path_traversal = false;
    let mut decoded_ctl = false;
    let mut seg_len = 0usize;
    let mut seg0 = 0u8;
    let mut seg1 = 0u8;

    let mut i = 0usize;
    while i < path.len() {
        let b = if path[i] == b'%'
            && i + 2 < path.len()
            && let (Some(hi), Some(lo)) = (hex_val(path[i + 1]), hex_val(path[i + 2]))
        {
            i += 3;
            (hi << 4) | lo
        } else {
            let raw = path[i];
            i += 1;
            raw
        };

        if b == 0x00 || b == 0x0d || b == 0x0a {
            decoded_ctl = true;
        }

        if b == b'/' || b == b'\\' {
            if seg_len == 2 && seg0 == b'.' && seg1 == b'.' {
                depth -= 1;
                if depth < 0 {
                    path_traversal = true;
                }
            } else if seg_len > 0 && !(seg_len == 1 && seg0 == b'.') {
                depth += 1;
            }
            seg_len = 0;
        } else {
            if seg_len == 0 {
                seg0 = b;
            } else if seg_len == 1 {
                seg1 = b;
            }
            seg_len = seg_len.saturating_add(1);
        }
    }

    if seg_len == 2 && seg0 == b'.' && seg1 == b'.' {
        depth -= 1;
        if depth < 0 {
            path_traversal = true;
        }
    }

    (path_traversal, decoded_ctl)
}

#[inline]
fn trim_trailing_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b' ' || last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Returns `(line_end, next_line_start)` for the first `\r\n` or bare `\n`.
#[inline]
fn find_line_end(data: &[u8]) -> Option<(usize, usize)> {
    let lf = data.iter().position(|&b| b == b'\n')?;
    let line_end = if lf > 0 && data[lf - 1] == b'\r' {
        lf - 1
    } else {
        lf
    };
    Some((line_end, lf + 1))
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

    #[test]
    fn detects_host_and_cl_te_and_cl_cl_conflicts() {
        let req_host = b"GET / HTTP/1.1\r\nHost: good.test\r\nHost: evil.test\r\n\r\n";
        let HttpParseStatus::Complete(f_host) = parse_http1_request(req_host) else {
            panic!("expected Complete");
        };
        assert_eq!(f_host.host, Some("good.test"));
        assert!(f_host.host_conflict);
        assert!(!f_host.cl_te_conflict);

        let req_same_host = b"GET / HTTP/1.1\r\nHost: Good.Test\r\nhost: good.test\r\n\r\n";
        let HttpParseStatus::Complete(f_same) = parse_http1_request(req_same_host) else {
            panic!("expected Complete");
        };
        assert!(!f_same.host_conflict);

        let req_cl_te = b"POST /upload HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let HttpParseStatus::Complete(f_clte) = parse_http1_request(req_cl_te) else {
            panic!("expected Complete");
        };
        assert!(f_clte.cl_te_conflict);

        let req_cl_cl =
            b"POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nContent-Length: 10\r\n\r\n";
        let HttpParseStatus::Complete(f_clcl) = parse_http1_request(req_cl_cl) else {
            panic!("expected Complete");
        };
        assert!(f_clcl.cl_te_conflict);

        let req_cl_comma = b"POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4, 8\r\n\r\n";
        let HttpParseStatus::Complete(f_comma) = parse_http1_request(req_cl_comma) else {
            panic!("expected Complete");
        };
        assert!(f_comma.cl_te_conflict);

        let req_cl_same =
            b"POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n";
        let HttpParseStatus::Complete(f_cl_same) = parse_http1_request(req_cl_same) else {
            panic!("expected Complete");
        };
        assert!(!f_cl_same.cl_te_conflict);
        assert_eq!(f_cl_same.content_length, Some(4));

        // OWS between header name and colon flags invalid_ctl AND still catches CL.TE.
        let req_space_colon = b"POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length : 4\r\nTransfer-Encoding: chunked\r\n\r\n";
        let HttpParseStatus::Complete(f_sc) = parse_http1_request(req_space_colon) else {
            panic!("expected Complete");
        };
        assert!(f_sc.invalid_ctl);
        assert!(f_sc.cl_te_conflict);
    }

    #[test]
    fn detects_invalid_ctl_obs_fold_and_uri_percent_ctl() {
        let req_uri_ctl = b"GET /a\x00b HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let HttpParseStatus::Complete(f_uri) = parse_http1_request(req_uri_ctl) else {
            panic!("expected Complete");
        };
        assert!(f_uri.invalid_ctl);

        // Partial ASCII request line with CTL stays NeedMore so split smuggling reaches invalid_ctl.
        assert_eq!(
            parse_http1_request(b"GET /a\x00b HTTP/1"),
            HttpParseStatus::NeedMore
        );

        let req_uri_sp = b"GET /a b HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let HttpParseStatus::Complete(f_sp) = parse_http1_request(req_uri_sp) else {
            panic!("expected Complete");
        };
        assert!(f_sp.invalid_ctl);

        let req_hdr_cr = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Test: foo\rbar\r\n\r\n";
        let HttpParseStatus::Complete(f_cr) = parse_http1_request(req_hdr_cr) else {
            panic!("expected Complete");
        };
        assert!(f_cr.invalid_ctl);

        let req_obs_fold = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Fold: a\r\n continued\r\n\r\n";
        let HttpParseStatus::Complete(f_fold) = parse_http1_request(req_obs_fold) else {
            panic!("expected Complete");
        };
        assert!(f_fold.invalid_ctl);

        let req_pct_crlf = b"GET /a%0d%0aSet-Cookie:x HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let HttpParseStatus::Complete(f_pct) = parse_http1_request(req_pct_crlf) else {
            panic!("expected Complete");
        };
        assert!(f_pct.invalid_ctl);

        let req_pct_nul = b"GET /file%00.png HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let HttpParseStatus::Complete(f_nul) = parse_http1_request(req_pct_nul) else {
            panic!("expected Complete");
        };
        assert!(f_nul.invalid_ctl);

        // HTAB in header value is permitted by RFC 9110 OWS / field-value.
        let req_htab = b"GET /ok HTTP/1.1\r\nHost: a.test\r\nX-Note: a\tb\r\n\r\n";
        let HttpParseStatus::Complete(f_htab) = parse_http1_request(req_htab) else {
            panic!("expected Complete");
        };
        assert!(!f_htab.invalid_ctl);
    }

    #[test]
    fn detects_bounded_single_pass_uri_path_traversal() {
        for bad_uri in [
            "/../etc/passwd",
            "/a/../../etc/passwd",
            "/api/%2e%2e/%2e%2e/etc/passwd",
            "/..%5cetc/passwd",
            "/api/..%2f..%2fetc/passwd",
            "http://example.com/../etc/passwd",
        ] {
            let req = format!("GET {bad_uri} HTTP/1.1\r\nHost: a.test\r\n\r\n");
            let HttpParseStatus::Complete(facts) = parse_http1_request(req.as_bytes()) else {
                panic!("expected Complete for {bad_uri}");
            };
            assert!(facts.path_traversal, "expected traversal for {bad_uri}");
        }

        for ok_uri in [
            "/api/v1/../v2",
            "/%252e%252e/x",
            "/search?q=../../etc/passwd",
            "/docs#../../section",
            "http://example.com/api/v1/../v2",
        ] {
            let req = format!("GET {ok_uri} HTTP/1.1\r\nHost: a.test\r\n\r\n");
            let HttpParseStatus::Complete(facts) = parse_http1_request(req.as_bytes()) else {
                panic!("expected Complete for {ok_uri}");
            };
            assert!(!facts.path_traversal, "unexpected traversal for {ok_uri}");
            assert!(!facts.invalid_ctl, "unexpected invalid_ctl for {ok_uri}");
        }
    }

    #[test]
    fn tolerates_obs_text_in_arbitrary_headers_and_flags_non_utf8_host_or_cl() {
        let req_obs =
            b"GET /../etc/passwd HTTP/1.1\r\nHost: evil.example\r\nX-Obs: \xff\xfe\r\n\r\n";
        let HttpParseStatus::Complete(f_obs) = parse_http1_request(req_obs) else {
            panic!("expected Complete for obs-text in arbitrary header");
        };
        assert_eq!(f_obs.host, Some("evil.example"));
        assert!(f_obs.path_traversal);
        assert!(!f_obs.invalid_ctl);

        let req_bad_host = b"GET / HTTP/1.1\r\nHost: \xff\xfe\r\n\r\n";
        let HttpParseStatus::Complete(f_host) = parse_http1_request(req_bad_host) else {
            panic!("expected Complete for non-UTF8 Host header");
        };
        assert!(f_host.invalid_ctl);
        assert_eq!(f_host.host, None);

        let req_bad_cl = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: \xff\xfe\r\n\r\n";
        let HttpParseStatus::Complete(f_cl) = parse_http1_request(req_bad_cl) else {
            panic!("expected Complete for non-UTF8 Content-Length header");
        };
        assert!(f_cl.invalid_ctl);
    }

    #[test]
    fn fallback_catches_over_64_headers_bare_lf_bad_ctl_and_obs_text_name_smuggling() {
        // 65+ headers with Host conflict and CL.TE past header #64.
        let mut many =
            b"POST /smuggle HTTP/1.1\r\nHost: good.test\r\nContent-Length: 4\r\n".to_vec();
        for i in 0..64 {
            many.extend_from_slice(format!("X-Pad-{i}: v\r\n").as_bytes());
        }
        many.extend_from_slice(b"Host: evil.test\r\nTransfer-Encoding: chunked\r\n\r\n");
        let HttpParseStatus::Complete(f_many) = parse_http1_request(&many) else {
            panic!("expected Complete for >64 headers");
        };
        assert!(f_many.invalid_ctl);
        assert_eq!(f_many.host, Some("good.test"));
        assert!(f_many.host_conflict);
        assert!(f_many.cl_te_conflict);
        assert_eq!(f_many.content_length, Some(4));
        assert_eq!(f_many.header_len, many.len());

        // Incomplete >64-header request stays NeedMore until \r\n\r\n arrives.
        assert_eq!(
            parse_http1_request(&many[..many.len() - 2]),
            HttpParseStatus::NeedMore
        );

        // Bare LF line terminators flag invalid_ctl while preserving Host and CL.TE detection.
        let bare_lf =
            b"POST /x HTTP/1.1\nHost: a.test\nContent-Length: 4\nTransfer-Encoding: chunked\n\n";
        let HttpParseStatus::Complete(f_lf) = parse_http1_request(bare_lf) else {
            panic!("expected Complete for bare LF request");
        };
        assert!(f_lf.invalid_ctl);
        assert_eq!(f_lf.host, Some("a.test"));
        assert!(f_lf.cl_te_conflict);
        assert_eq!(f_lf.header_len, bare_lf.len());

        // Bad CTL bytes (0x01 / 0x7f) and obs-text in header name fall back cleanly.
        for bad_hdr in [
            b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Ctl: a\x01b\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Del: a\x7fb\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: a.test\r\nX-\xff: 1\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\nHost: a.test\r\nX-Mix: \x01\r\n\r\n".as_slice(),
        ] {
            let HttpParseStatus::Complete(facts) = parse_http1_request(bad_hdr) else {
                panic!("expected Complete for malformed header {bad_hdr:?}");
            };
            assert!(facts.invalid_ctl, "missing invalid_ctl for {bad_hdr:?}");
            assert_eq!(facts.host, Some("a.test"));
            assert_eq!(facts.header_len, bad_hdr.len());
        }
    }
}
