//! Zero-allocation multi-record TLS `ClientHello` parser with `FoxIO` `JA4` fingerprinting.

use core::cell::Cell;
use core::net::{Ipv4Addr, Ipv6Addr};

use crate::hash::{extract_etld1, sha256_trunc12_hex};

/// Maximum TLS `ClientHello` handshake body size accepted before reporting [`TlsParseStatus::Truncated`].
pub const MAX_TLS_HANDSHAKE_BYTES: usize = 32_768;

const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_HANDSHAKE_HEADER_LEN: usize = 4;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_ECH: u16 = 0xfe0d;

const MAX_RECORDS: usize = 128;
const MAX_CIPHERS: usize = 128;
const MAX_EXTS: usize = 128;
const MAX_SIGALGS: usize = 64;
const MAX_TLS_STR_BYTES: usize = 255;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Caller-provided scratch storage used by [`parse_tls_client_hello_buffered`] and
/// [`parse_client_hello_body`] to reassemble `SNI` and `ALPN` strings split across TLS record
/// boundaries without heap allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsScratch {
    sni: [u8; MAX_TLS_STR_BYTES],
    sni_len: usize,
    alpn: [u8; MAX_TLS_STR_BYTES],
    alpn_len: usize,
}

impl Default for TlsScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsScratch {
    /// Creates an empty scratch buffer.
    pub const fn new() -> Self {
        Self {
            sni: [0; MAX_TLS_STR_BYTES],
            sni_len: 0,
            alpn: [0; MAX_TLS_STR_BYTES],
            alpn_len: 0,
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.sni_len = 0;
        self.alpn_len = 0;
    }

    #[inline]
    fn sni(&self) -> Option<&str> {
        if self.sni_len == 0 {
            return None;
        }
        core::str::from_utf8(&self.sni[..self.sni_len]).ok()
    }

    #[inline]
    fn alpn(&self) -> Option<&str> {
        if self.alpn_len == 0 {
            return None;
        }
        core::str::from_utf8(&self.alpn[..self.alpn_len]).ok()
    }
}

/// Objective atomic fields extracted from a TLS `ClientHello`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsFacts<'a> {
    pub tls_version: u16,
    pub sni: Option<&'a str>,
    pub etld1: Option<&'a str>,
    pub has_sni: bool,
    pub has_ech: bool,
    pub alpn: Option<&'a str>,
    pub ja4: [u8; 36],
}

/// Incremental parse outcome for [`parse_tls_client_hello_buffered`] and
/// [`parse_client_hello_body`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsParseStatus<'a> {
    Complete(TlsFacts<'a>),
    NeedMore,
    NotTls,
    Truncated,
}

#[derive(Clone, Copy, Default)]
struct RecordSpan {
    hs_start: usize,
    payload_start: usize,
    len: usize,
}

struct HandshakeView<'a, 'r> {
    payload: &'a [u8],
    spans: &'r [RecordSpan],
    total_len: usize,
    span_hint: Cell<usize>,
}

impl HandshakeView<'_, '_> {
    fn new<'a, 'r>(
        payload: &'a [u8],
        spans: &'r [RecordSpan],
        total_len: usize,
    ) -> HandshakeView<'a, 'r> {
        HandshakeView {
            payload,
            spans,
            total_len,
            span_hint: Cell::new(0),
        }
    }

    fn span_index_for(&self, hs_offset: usize) -> Option<usize> {
        if hs_offset >= self.total_len || self.spans.is_empty() {
            return None;
        }
        let mut idx = self.span_hint.get().min(self.spans.len() - 1);
        if hs_offset < self.spans[idx].hs_start {
            while idx > 0 {
                idx -= 1;
                let span = self.spans[idx];
                if hs_offset >= span.hs_start && hs_offset < span.hs_start + span.len {
                    self.span_hint.set(idx);
                    return Some(idx);
                }
            }
            return None;
        }
        while idx < self.spans.len() {
            let span = self.spans[idx];
            if hs_offset < span.hs_start + span.len {
                self.span_hint.set(idx);
                return Some(idx);
            }
            idx += 1;
        }
        None
    }

    fn byte_at(&self, hs_offset: usize) -> Option<u8> {
        let idx = self.span_index_for(hs_offset)?;
        let span = self.spans[idx];
        Some(self.payload[span.payload_start + (hs_offset - span.hs_start)])
    }

    fn u16_at(&self, hs_offset: usize) -> Option<u16> {
        let hi = self.byte_at(hs_offset)?;
        let lo = self.byte_at(hs_offset + 1)?;
        Some(u16::from_be_bytes([hi, lo]))
    }

    fn copy_range(&self, hs_offset: usize, dst: &mut [u8]) -> bool {
        if dst.is_empty() {
            return true;
        }
        let Some(end) = hs_offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.total_len {
            return false;
        }
        let Some(mut idx) = self.span_index_for(hs_offset) else {
            return false;
        };
        let mut written = 0usize;
        while written < dst.len() && idx < self.spans.len() {
            let span = self.spans[idx];
            let span_end = span.hs_start + span.len;
            let cur = hs_offset + written;
            if cur >= span.hs_start && cur < span_end {
                let src_start = span.payload_start + (cur - span.hs_start);
                let take = (span_end - cur).min(dst.len() - written);
                dst[written..written + take]
                    .copy_from_slice(&self.payload[src_start..src_start + take]);
                written += take;
                self.span_hint.set(idx);
                if written == dst.len() {
                    return true;
                }
            }
            idx += 1;
        }
        written == dst.len()
    }
}

struct Ja4Collector {
    ciphers: [u16; MAX_CIPHERS],
    cipher_stored: usize,
    cipher_total: usize,
    exts: [u16; MAX_EXTS],
    ext_stored: usize,
    ext_total: usize,
    sigalgs: [u16; MAX_SIGALGS],
    sigalg_stored: usize,
    alpn_first: u8,
    alpn_last: u8,
    has_alpn: bool,
}

impl Default for Ja4Collector {
    fn default() -> Self {
        Self {
            ciphers: [0; MAX_CIPHERS],
            cipher_stored: 0,
            cipher_total: 0,
            exts: [0; MAX_EXTS],
            ext_stored: 0,
            ext_total: 0,
            sigalgs: [0; MAX_SIGALGS],
            sigalg_stored: 0,
            alpn_first: 0,
            alpn_last: 0,
            has_alpn: false,
        }
    }
}

impl Ja4Collector {
    fn push_cipher(&mut self, cipher: u16) {
        if is_grease(cipher) {
            return;
        }
        self.cipher_total += 1;
        if self.cipher_stored < MAX_CIPHERS {
            self.ciphers[self.cipher_stored] = cipher;
            self.cipher_stored += 1;
        }
    }

    fn push_ext(&mut self, ext_type: u16) {
        if is_grease(ext_type) {
            return;
        }
        self.ext_total += 1;
        if ext_type != EXT_SERVER_NAME && ext_type != EXT_ALPN && self.ext_stored < MAX_EXTS {
            self.exts[self.ext_stored] = ext_type;
            self.ext_stored += 1;
        }
    }

    fn push_sigalg(&mut self, sigalg: u16) {
        if self.sigalg_stored < MAX_SIGALGS {
            self.sigalgs[self.sigalg_stored] = sigalg;
            self.sigalg_stored += 1;
        }
    }

    fn write_ja4(
        &mut self,
        transport_prefix: u8,
        tls_version: u16,
        has_domain_sni: bool,
        out: &mut [u8; 36],
    ) {
        out[0] = transport_prefix;
        let ver_bytes = match tls_version {
            0x0304 => b"13",
            0x0303 => b"12",
            0x0302 => b"11",
            0x0301 => b"10",
            _ => b"00",
        };
        out[1..3].copy_from_slice(ver_bytes);
        out[3] = if has_domain_sni { b'd' } else { b'i' };
        write_two_digits(&mut out[4..6], self.cipher_total.min(99));
        write_two_digits(&mut out[6..8], self.ext_total.min(99));
        if self.has_alpn {
            out[8] = alpn_char(self.alpn_first, true);
            out[9] = alpn_char(self.alpn_last, false);
        } else {
            out[8..10].copy_from_slice(b"00");
        }
        out[10] = b'_';

        let cipher_hash = if self.cipher_stored == 0 {
            *b"000000000000"
        } else {
            self.ciphers[..self.cipher_stored].sort_unstable();
            let mut buf = [0u8; MAX_CIPHERS * 5];
            let len = format_hex_csv(&self.ciphers[..self.cipher_stored], &mut buf);
            sha256_trunc12_hex(&buf[..len])
        };
        out[11..23].copy_from_slice(&cipher_hash);
        out[23] = b'_';

        let ext_hash = if self.ext_stored == 0 && self.sigalg_stored == 0 {
            *b"000000000000"
        } else {
            self.exts[..self.ext_stored].sort_unstable();
            let mut buf = [0u8; MAX_EXTS * 5 + 1 + MAX_SIGALGS * 5];
            let mut len = format_hex_csv(&self.exts[..self.ext_stored], &mut buf);
            if self.sigalg_stored > 0 {
                buf[len] = b'_';
                len += 1;
                len += format_hex_csv(&self.sigalgs[..self.sigalg_stored], &mut buf[len..]);
            }
            sha256_trunc12_hex(&buf[..len])
        };
        out[24..36].copy_from_slice(&ext_hash);
    }
}

enum TlsErrorStatus {
    NeedMore,
    NotTls,
    Truncated,
}

impl TlsErrorStatus {
    fn into_status<'a>(self) -> TlsParseStatus<'a> {
        match self {
            Self::NeedMore => TlsParseStatus::NeedMore,
            Self::NotTls => TlsParseStatus::NotTls,
            Self::Truncated => TlsParseStatus::Truncated,
        }
    }
}

struct ParsedClientHelloMeta {
    tls_version: u16,
    has_sni: bool,
    has_ech: bool,
}

struct CollectedRecords {
    spans: [RecordSpan; MAX_RECORDS],
    span_count: usize,
    total_len: usize,
    hs_end: usize,
}

/// Parses a raw TLS `ClientHello` handshake message (starting with `0x01` + 3-byte length) and
/// stamps `ja4_out[0] = transport_prefix` (e.g. `b't'` for TLS over TCP, `b'q'` for QUIC).
///
/// Returned `sni`, `etld1`, and `alpn` slices borrow from `scratch`. Values exceeding 255 bytes
/// or containing invalid UTF-8 are left as `None` (never truncated or lossily decoded), while
/// `has_sni` and `ja4_out` remain populated on [`TlsParseStatus::Complete`]. On error, `scratch`
/// is cleared and `ja4_out` is left untouched.
pub fn parse_client_hello_body<'s>(
    hs: &[u8],
    transport_prefix: u8,
    ja4_out: &mut [u8; 36],
    scratch: &'s mut TlsScratch,
) -> TlsParseStatus<'s> {
    scratch.clear();
    if hs.is_empty() {
        return TlsParseStatus::NeedMore;
    }
    if hs[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return TlsParseStatus::NotTls;
    }
    if hs.len() < TLS_HANDSHAKE_HEADER_LEN {
        return TlsParseStatus::NeedMore;
    }
    let body_len = read_u24(&hs[1..4]);
    if body_len > MAX_TLS_HANDSHAKE_BYTES {
        return TlsParseStatus::Truncated;
    }
    let hs_end = TLS_HANDSHAKE_HEADER_LEN + body_len;
    if hs.len() < hs_end {
        return TlsParseStatus::NeedMore;
    }
    let spans = [RecordSpan {
        hs_start: 0,
        payload_start: 0,
        len: hs_end,
    }];
    let view = HandshakeView::new(&hs[..hs_end], &spans, hs_end);
    finish_client_hello_parse(&view, hs_end, transport_prefix, ja4_out, scratch)
}

/// Parses a single- or multi-record TLS 1.0–1.3 `ClientHello`, reassembling `SNI` and `ALPN`
/// values split across TLS record header boundaries into `scratch` without heap allocation.
///
/// Returned `sni`, `etld1`, and `alpn` slices borrow from `scratch`. Values exceeding 255 bytes
/// or containing invalid UTF-8 are left as `None` (never truncated or lossily decoded), while
/// `has_sni` and `ja4_out` remain populated on [`TlsParseStatus::Complete`].
pub fn parse_tls_client_hello_buffered<'s>(
    payload: &[u8],
    ja4_out: &mut [u8; 36],
    scratch: &'s mut TlsScratch,
) -> TlsParseStatus<'s> {
    scratch.clear();
    let collected = match collect_client_hello_records(payload) {
        Ok(collected) => collected,
        Err(err) => return err.into_status(),
    };
    let view = HandshakeView::new(
        payload,
        &collected.spans[..collected.span_count],
        collected.total_len,
    );
    finish_client_hello_parse(&view, collected.hs_end, b't', ja4_out, scratch)
}

fn finish_client_hello_parse<'s>(
    view: &HandshakeView<'_, '_>,
    hs_end: usize,
    transport_prefix: u8,
    ja4_out: &mut [u8; 36],
    scratch: &'s mut TlsScratch,
) -> TlsParseStatus<'s> {
    match parse_client_hello_view(view, hs_end, transport_prefix, ja4_out, scratch) {
        Ok(meta) => {
            let sni = scratch.sni();
            let etld1 = sni.map(extract_etld1);
            let alpn = scratch.alpn();
            TlsParseStatus::Complete(TlsFacts {
                tls_version: meta.tls_version,
                sni,
                etld1,
                has_sni: meta.has_sni,
                has_ech: meta.has_ech,
                alpn,
                ja4: *ja4_out,
            })
        }
        Err(err) => {
            scratch.clear();
            err.into_status()
        }
    }
}

fn parse_client_hello_view(
    view: &HandshakeView<'_, '_>,
    hs_end: usize,
    transport_prefix: u8,
    ja4_out: &mut [u8; 36],
    scratch: &mut TlsScratch,
) -> Result<ParsedClientHelloMeta, TlsErrorStatus> {
    let mut pos = TLS_HANDSHAKE_HEADER_LEN;
    let legacy_version = view.u16_at(pos).ok_or(TlsErrorStatus::NotTls)?;
    pos += 2 + 32; // legacy_version + 32-byte random

    let session_id_len = view.byte_at(pos).ok_or(TlsErrorStatus::NotTls)?;
    if session_id_len > 32 {
        return Err(TlsErrorStatus::NotTls);
    }
    pos += 1 + usize::from(session_id_len);

    let cipher_bytes = view.u16_at(pos).ok_or(TlsErrorStatus::NotTls)?;
    let cipher_len = usize::from(cipher_bytes);
    if cipher_len == 0 || cipher_len % 2 != 0 || pos + 2 + cipher_len > hs_end {
        return Err(TlsErrorStatus::NotTls);
    }
    pos += 2;

    let mut ja4 = Ja4Collector::default();
    let cipher_end = pos + cipher_len;
    while pos < cipher_end {
        let cipher = view.u16_at(pos).ok_or(TlsErrorStatus::NotTls)?;
        ja4.push_cipher(cipher);
        pos += 2;
    }

    let comp_len = view.byte_at(pos).ok_or(TlsErrorStatus::NotTls)?;
    pos += 1 + usize::from(comp_len);
    if pos > hs_end {
        return Err(TlsErrorStatus::NotTls);
    }

    let mut ext = ParsedExtensions::default();

    if pos < hs_end {
        let exts_len_u16 = view.u16_at(pos).ok_or(TlsErrorStatus::NotTls)?;
        pos += 2;
        let exts_len = usize::from(exts_len_u16);
        let exts_end = pos.checked_add(exts_len).ok_or(TlsErrorStatus::NotTls)?;
        if exts_end != hs_end {
            return Err(TlsErrorStatus::NotTls);
        }
        if !parse_extensions(view, pos, exts_end, &mut ja4, &mut ext, scratch) {
            return Err(TlsErrorStatus::NotTls);
        }
    }

    let tls_version = ext.max_supported_ver.unwrap_or(legacy_version);
    let has_domain_sni = ext.has_sni && !scratch.sni().is_some_and(is_ip_literal);
    ja4.write_ja4(transport_prefix, tls_version, has_domain_sni, ja4_out);

    Ok(ParsedClientHelloMeta {
        tls_version,
        has_sni: ext.has_sni,
        has_ech: ext.has_ech,
    })
}

fn collect_client_hello_records(payload: &[u8]) -> Result<CollectedRecords, TlsErrorStatus> {
    if payload.is_empty() {
        return Err(TlsErrorStatus::NeedMore);
    }
    if payload[0] != TLS_CONTENT_HANDSHAKE {
        return Err(TlsErrorStatus::NotTls);
    }
    if payload.len() >= 2 && payload[1] != 0x03 {
        return Err(TlsErrorStatus::NotTls);
    }
    if payload.len() >= 3 && payload[2] > 0x04 {
        return Err(TlsErrorStatus::NotTls);
    }
    if payload.len() < TLS_RECORD_HEADER_LEN {
        return Err(TlsErrorStatus::NeedMore);
    }

    let mut spans = [RecordSpan::default(); MAX_RECORDS];
    let mut span_count = 0usize;
    let mut total_len = 0usize;
    let mut offset = 0usize;
    let mut required_hs_len: Option<usize> = None;

    loop {
        if let Some(req) = required_hs_len
            && total_len >= req
        {
            return Ok(CollectedRecords {
                spans,
                span_count,
                total_len,
                hs_end: req,
            });
        }
        if offset == payload.len() || payload.len() - offset < TLS_RECORD_HEADER_LEN {
            return Err(TlsErrorStatus::NeedMore);
        }
        if payload[offset] != TLS_CONTENT_HANDSHAKE
            || payload[offset + 1] != 0x03
            || payload[offset + 2] > 0x04
        {
            return Err(TlsErrorStatus::NotTls);
        }
        let rec_len = usize::from(u16::from_be_bytes([
            payload[offset + 3],
            payload[offset + 4],
        ]));
        if rec_len == 0 {
            return Err(TlsErrorStatus::NotTls);
        }
        let rec_data_start = offset + TLS_RECORD_HEADER_LEN;
        let Some(rec_end) = rec_data_start.checked_add(rec_len) else {
            return Err(TlsErrorStatus::Truncated);
        };

        // Fail fast on non-ClientHello or oversized handshake headers even in a partial first record.
        let avail_len = rec_len.min(payload.len() - rec_data_start);
        if total_len == 0 && avail_len >= 1 && payload[rec_data_start] != TLS_HANDSHAKE_CLIENT_HELLO
        {
            return Err(TlsErrorStatus::NotTls);
        }
        if total_len == 0 && avail_len >= TLS_HANDSHAKE_HEADER_LEN {
            let body_len = read_u24(&payload[rec_data_start + 1..rec_data_start + 4]);
            if body_len > MAX_TLS_HANDSHAKE_BYTES {
                return Err(TlsErrorStatus::Truncated);
            }
            required_hs_len = Some(TLS_HANDSHAKE_HEADER_LEN + body_len);
        } else if rec_len > MAX_TLS_HANDSHAKE_BYTES && required_hs_len.is_none() {
            return Err(TlsErrorStatus::Truncated);
        }

        if rec_end > payload.len() {
            return Err(TlsErrorStatus::NeedMore);
        }
        if span_count >= MAX_RECORDS {
            return Err(TlsErrorStatus::Truncated);
        }

        spans[span_count] = RecordSpan {
            hs_start: total_len,
            payload_start: rec_data_start,
            len: rec_len,
        };
        span_count += 1;
        total_len += rec_len;
        offset = rec_end;

        if required_hs_len.is_none() && total_len >= TLS_HANDSHAKE_HEADER_LEN {
            let hdr_view = HandshakeView::new(payload, &spans[..span_count], total_len);
            if hdr_view.byte_at(0) != Some(TLS_HANDSHAKE_CLIENT_HELLO) {
                return Err(TlsErrorStatus::NotTls);
            }
            let (Some(b1), Some(b2), Some(b3)) = (
                hdr_view.byte_at(1),
                hdr_view.byte_at(2),
                hdr_view.byte_at(3),
            ) else {
                return Err(TlsErrorStatus::NeedMore);
            };
            let body_len = read_u24(&[b1, b2, b3]);
            if body_len > MAX_TLS_HANDSHAKE_BYTES {
                return Err(TlsErrorStatus::Truncated);
            }
            required_hs_len = Some(TLS_HANDSHAKE_HEADER_LEN + body_len);
        } else if required_hs_len.is_none() && total_len > MAX_TLS_HANDSHAKE_BYTES {
            return Err(TlsErrorStatus::Truncated);
        }
    }
}

#[derive(Default)]
struct ParsedExtensions {
    has_sni: bool,
    has_ech: bool,
    max_supported_ver: Option<u16>,
}

fn parse_extensions(
    view: &HandshakeView<'_, '_>,
    mut pos: usize,
    exts_end: usize,
    ja4: &mut Ja4Collector,
    out: &mut ParsedExtensions,
    scratch: &mut TlsScratch,
) -> bool {
    while pos < exts_end {
        let (Some(ext_type), Some(ext_len_u16)) = (view.u16_at(pos), view.u16_at(pos + 2)) else {
            return false;
        };
        let ext_data = pos + 4;
        let ext_len = usize::from(ext_len_u16);
        let Some(cur_ext_end) = ext_data.checked_add(ext_len) else {
            return false;
        };
        if cur_ext_end > exts_end {
            return false;
        }
        ja4.push_ext(ext_type);

        match ext_type {
            EXT_SERVER_NAME => {
                if !parse_sni_ext(view, ext_data, ext_len, &mut out.has_sni, scratch) {
                    return false;
                }
            }
            EXT_ALPN => {
                if !parse_alpn_ext(view, ext_data, ext_len, ja4, scratch) {
                    return false;
                }
            }
            EXT_SUPPORTED_VERSIONS => {
                if !parse_supported_versions_ext(
                    view,
                    ext_data,
                    ext_len,
                    &mut out.max_supported_ver,
                ) {
                    return false;
                }
            }
            EXT_SIGNATURE_ALGORITHMS => {
                if !parse_sigalgs_ext(view, ext_data, ext_len, ja4) {
                    return false;
                }
            }
            EXT_ECH => out.has_ech = true,
            _ => {}
        }

        pos = cur_ext_end;
    }
    true
}

fn parse_sni_ext(
    view: &HandshakeView<'_, '_>,
    ext_data: usize,
    ext_len: usize,
    has_sni: &mut bool,
    scratch: &mut TlsScratch,
) -> bool {
    if ext_len < 2 {
        return false;
    }
    let Some(list_len_u16) = view.u16_at(ext_data) else {
        return false;
    };
    let list_len = usize::from(list_len_u16);
    if 2 + list_len > ext_len {
        return false;
    }
    let mut cursor = ext_data + 2;
    let list_end = cursor + list_len;
    while cursor < list_end {
        let (Some(name_type), Some(name_len_u16)) = (view.byte_at(cursor), view.u16_at(cursor + 1))
        else {
            return false;
        };
        let name_start = cursor + 3;
        let name_len = usize::from(name_len_u16);
        let Some(name_end) = name_start.checked_add(name_len) else {
            return false;
        };
        if name_end > list_end {
            return false;
        }
        if name_type == 0 && name_len > 0 && !*has_sni {
            *has_sni = true;
            scratch.sni_len = 0;
            if name_len <= scratch.sni.len()
                && view.copy_range(name_start, &mut scratch.sni[..name_len])
                && core::str::from_utf8(&scratch.sni[..name_len]).is_ok()
            {
                scratch.sni_len = name_len;
            }
        }
        cursor = name_end;
    }
    true
}

fn parse_alpn_ext(
    view: &HandshakeView<'_, '_>,
    ext_data: usize,
    ext_len: usize,
    ja4: &mut Ja4Collector,
    scratch: &mut TlsScratch,
) -> bool {
    if ext_len < 2 {
        return false;
    }
    let Some(list_len_u16) = view.u16_at(ext_data) else {
        return false;
    };
    let list_len = usize::from(list_len_u16);
    if 2 + list_len > ext_len {
        return false;
    }
    if list_len == 0 {
        return true;
    }
    let Some(proto_len_u8) = view.byte_at(ext_data + 2) else {
        return false;
    };
    let proto_len = usize::from(proto_len_u8);
    let proto_start = ext_data + 3;
    if proto_len == 0 || 1 + proto_len > list_len {
        return false;
    }
    scratch.alpn_len = 0;
    if view.copy_range(proto_start, &mut scratch.alpn[..proto_len]) {
        ja4.has_alpn = true;
        ja4.alpn_first = scratch.alpn[0];
        ja4.alpn_last = scratch.alpn[proto_len - 1];
        if core::str::from_utf8(&scratch.alpn[..proto_len]).is_ok() {
            scratch.alpn_len = proto_len;
        }
    }
    true
}

fn parse_supported_versions_ext(
    view: &HandshakeView<'_, '_>,
    ext_data: usize,
    ext_len: usize,
    max_ver: &mut Option<u16>,
) -> bool {
    if ext_len < 1 {
        return false;
    }
    let Some(list_len_u8) = view.byte_at(ext_data) else {
        return false;
    };
    let list_len = usize::from(list_len_u8);
    if list_len % 2 != 0 || 1 + list_len != ext_len {
        return false;
    }
    let mut cursor = ext_data + 1;
    let end = cursor + list_len;
    while cursor < end {
        let Some(ver) = view.u16_at(cursor) else {
            return false;
        };
        if !is_grease(ver) {
            *max_ver = Some(max_ver.map_or(ver, |cur| cur.max(ver)));
        }
        cursor += 2;
    }
    true
}

fn parse_sigalgs_ext(
    view: &HandshakeView<'_, '_>,
    ext_data: usize,
    ext_len: usize,
    ja4: &mut Ja4Collector,
) -> bool {
    if ext_len < 2 {
        return false;
    }
    let Some(list_len_u16) = view.u16_at(ext_data) else {
        return false;
    };
    let list_len = usize::from(list_len_u16);
    if list_len % 2 != 0 || 2 + list_len != ext_len {
        return false;
    }
    let mut cursor = ext_data + 2;
    let end = cursor + list_len;
    while cursor < end {
        let Some(sigalg) = view.u16_at(cursor) else {
            return false;
        };
        ja4.push_sigalg(sigalg);
        cursor += 2;
    }
    true
}

#[inline]
const fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0x00ff)
}

#[inline]
const fn read_u24(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize)
}

#[inline]
fn write_two_digits(out: &mut [u8], value: usize) {
    out[0] = b'0' + (value / 10) as u8;
    out[1] = b'0' + (value % 10) as u8;
}

#[inline]
fn alpn_char(byte: u8, high_nibble: bool) -> u8 {
    if byte.is_ascii_alphanumeric() {
        byte
    } else if high_nibble {
        HEX_LOWER[usize::from(byte >> 4)]
    } else {
        HEX_LOWER[usize::from(byte & 0x0f)]
    }
}

fn format_hex_csv(values: &[u16], out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    for (idx, &val) in values.iter().enumerate() {
        if idx > 0 {
            out[pos] = b',';
            pos += 1;
        }
        out[pos] = HEX_LOWER[usize::from((val >> 12) & 0x0f)];
        out[pos + 1] = HEX_LOWER[usize::from((val >> 8) & 0x0f)];
        out[pos + 2] = HEX_LOWER[usize::from((val >> 4) & 0x0f)];
        out[pos + 3] = HEX_LOWER[usize::from(val & 0x0f)];
        pos += 4;
    }
    pos
}

fn is_ip_literal(host: &str) -> bool {
    let stripped = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    stripped.parse::<Ipv4Addr>().is_ok() || stripped.parse::<Ipv6Addr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext(ext_type: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + data.len());
        out.extend_from_slice(&ext_type.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn sni_ext(host: &str) -> Vec<u8> {
        let mut list = Vec::new();
        list.push(0);
        list.extend_from_slice(&(host.len() as u16).to_be_bytes());
        list.extend_from_slice(host.as_bytes());
        let mut payload = Vec::new();
        payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
        payload.extend_from_slice(&list);
        ext(EXT_SERVER_NAME, &payload)
    }

    fn alpn_ext(protos: &[&str]) -> Vec<u8> {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
        payload.extend_from_slice(&list);
        ext(EXT_ALPN, &payload)
    }

    fn supported_versions_ext(versions: &[u16]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push((versions.len() * 2) as u8);
        for &v in versions {
            payload.extend_from_slice(&v.to_be_bytes());
        }
        ext(EXT_SUPPORTED_VERSIONS, &payload)
    }

    fn sigalgs_ext(algs: &[u16]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for &a in algs {
            payload.extend_from_slice(&a.to_be_bytes());
        }
        ext(EXT_SIGNATURE_ALGORITHMS, &payload)
    }

    fn build_client_hello_body(ciphers: &[u16], exts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x42u8; 32]);
        body.push(0); // session_id_len
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for &c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.push(1);
        body.push(0); // null compression
        let mut ext_buf = Vec::new();
        for e in exts {
            ext_buf.extend_from_slice(e);
        }
        body.extend_from_slice(&(ext_buf.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_buf);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(TLS_HANDSHAKE_CLIENT_HELLO);
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_records(hs: &[u8], chunk_size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in hs.chunks(chunk_size) {
            out.push(TLS_CONTENT_HANDSHAKE);
            out.extend_from_slice(&0x0301u16.to_be_bytes());
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    #[test]
    fn parses_tls13_with_sni_alpn_ech_and_grease_invariant_ja4() {
        let base_exts = vec![
            sni_ext("www.example.co.uk"),
            alpn_ext(&["h2", "http/1.1"]),
            supported_versions_ext(&[0x0304, 0x0303]),
            sigalgs_ext(&[0x0403, 0x0804]),
            ext(EXT_ECH, &[0, 1, 2, 3]),
        ];
        let base_hs = build_client_hello_body(&[0x1302, 0x1301, 0xc02b], &base_exts);
        let base_rec = wrap_records(&base_hs, 16_384);

        let grease_exts = vec![
            ext(0x0a0a, &[]),
            sni_ext("www.example.co.uk"),
            alpn_ext(&["h2", "http/1.1"]),
            supported_versions_ext(&[0x2a2a, 0x0304, 0x0303]),
            sigalgs_ext(&[0x0403, 0x0804]),
            ext(EXT_ECH, &[0, 1, 2, 3]),
            ext(0xfafa, &[1]),
        ];
        let grease_hs =
            build_client_hello_body(&[0x1a1a, 0x1302, 0x1301, 0xc02b, 0x9a9a], &grease_exts);
        let grease_rec = wrap_records(&grease_hs, 16_384);

        let mut ja4_a = [0u8; 36];
        let mut ja4_b = [0u8; 36];
        let mut scratch_a = TlsScratch::default();
        let mut scratch_b = TlsScratch::default();
        let TlsParseStatus::Complete(fa) =
            parse_tls_client_hello_buffered(&base_rec, &mut ja4_a, &mut scratch_a)
        else {
            panic!("expected Complete");
        };
        let TlsParseStatus::Complete(fb) =
            parse_tls_client_hello_buffered(&grease_rec, &mut ja4_b, &mut scratch_b)
        else {
            panic!("expected Complete");
        };
        assert_eq!(fa.tls_version, 0x0304);
        assert_eq!(fa.sni, Some("www.example.co.uk"));
        assert_eq!(fa.etld1, Some("example.co.uk"));
        assert!(fa.has_sni);
        assert!(fa.has_ech);
        assert_eq!(fa.alpn, Some("h2"));
        assert_eq!(ja4_a, ja4_b);
        assert_eq!(fa.ja4, ja4_a);
        assert_eq!(fb.ja4, ja4_b);
        assert_eq!(fb.sni, fa.sni);
        let ja4_str = core::str::from_utf8(&ja4_a).unwrap();
        assert_eq!(ja4_str.len(), 36);
        assert!(ja4_str.starts_with("t13d0305h2_"));
        assert_eq!(ja4_str.as_bytes()[10], b'_');
        assert_eq!(ja4_str.as_bytes()[23], b'_');
    }

    #[test]
    fn parses_oversized_post_quantum_client_hello_across_two_records() {
        let pq_key_share = vec![0xab; 1800];
        let exts = vec![
            sni_ext("pq.example.com"),
            alpn_ext(&["http/1.1"]),
            supported_versions_ext(&[0x0304]),
            sigalgs_ext(&[0x0403, 0x0804, 0x0401]),
            ext(0x0033, &pq_key_share), // key_share carrying X25519MLKEM768-sized payload
        ];
        let hs = build_client_hello_body(&[0x1301, 0x1302, 0x1303], &exts);
        assert!(hs.len() > 1800);
        let recs = wrap_records(&hs, 1024);

        let mut ja4_single = [0u8; 36];
        let mut ja4_multi = [0u8; 36];
        let mut scratch_single = TlsScratch::default();
        let mut scratch_multi = TlsScratch::default();
        let single_rec = wrap_records(&hs, 16_384);
        let TlsParseStatus::Complete(fs) =
            parse_tls_client_hello_buffered(&single_rec, &mut ja4_single, &mut scratch_single)
        else {
            panic!("expected Complete");
        };
        let TlsParseStatus::Complete(fm) =
            parse_tls_client_hello_buffered(&recs, &mut ja4_multi, &mut scratch_multi)
        else {
            panic!("expected Complete for multi-record PQ ClientHello");
        };
        assert_eq!(fm.sni, Some("pq.example.com"));
        assert_eq!(fm.etld1, Some("example.com"));
        assert_eq!(fm.alpn, Some("http/1.1"));
        assert!(
            core::str::from_utf8(&ja4_multi)
                .unwrap()
                .starts_with("t13d0305h1_")
        );
        assert_eq!(fs.ja4, fm.ja4);

        // Truncating right after record 1 yields NeedMore.
        assert_eq!(
            parse_tls_client_hello_buffered(&recs[..1029], &mut ja4_multi, &mut scratch_multi),
            TlsParseStatus::NeedMore
        );
    }

    #[test]
    fn rejects_non_tls_and_truncates_over_32kb_padding() {
        let mut ja4 = [0u8; 36];
        let mut scratch = TlsScratch::default();
        assert_eq!(
            parse_tls_client_hello_buffered(b"GET / HTTP/1.1\r\n\r\n", &mut ja4, &mut scratch),
            TlsParseStatus::NotTls
        );
        assert_eq!(
            parse_tls_client_hello_buffered(&[0x16, 0x03], &mut ja4, &mut scratch),
            TlsParseStatus::NeedMore
        );

        let huge_pad = vec![0u8; MAX_TLS_HANDSHAKE_BYTES + 100];
        let exts = vec![ext(0x0015, &huge_pad)];
        let hs = build_client_hello_body(&[0x1301], &exts);
        let recs = wrap_records(&hs, 16_384);
        assert_eq!(
            parse_tls_client_hello_buffered(&recs, &mut ja4, &mut scratch),
            TlsParseStatus::Truncated
        );
    }

    #[test]
    fn ja4_uses_i_without_sni_and_zeroes_without_alpn() {
        let exts = vec![ext(0x0017, &[])];
        let hs = build_client_hello_body(&[0x002f, 0x0035], &exts);
        let rec = wrap_records(&hs, 16_384);
        let mut ja4 = [0u8; 36];
        let mut scratch = TlsScratch::default();
        let TlsParseStatus::Complete(facts) =
            parse_tls_client_hello_buffered(&rec, &mut ja4, &mut scratch)
        else {
            panic!("expected Complete");
        };
        assert!(!facts.has_sni);
        assert_eq!(facts.sni, None);
        assert_eq!(facts.tls_version, 0x0303);
        assert!(
            core::str::from_utf8(&ja4)
                .unwrap()
                .starts_with("t12i020100_")
        );
    }

    fn wrap_records_at(hs: &[u8], splits: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut start = 0usize;
        for &split in splits {
            let chunk = &hs[start..split];
            out.push(TLS_CONTENT_HANDSHAKE);
            out.extend_from_slice(&0x0301u16.to_be_bytes());
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
            start = split;
        }
        let tail = &hs[start..];
        out.push(TLS_CONTENT_HANDSHAKE);
        out.extend_from_slice(&0x0301u16.to_be_bytes());
        out.extend_from_slice(&(tail.len() as u16).to_be_bytes());
        out.extend_from_slice(tail);
        out
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("needle must appear in ClientHello")
    }

    fn sni_ext_bytes(host: &[u8]) -> Vec<u8> {
        let mut list = Vec::new();
        list.push(0);
        list.extend_from_slice(&(host.len() as u16).to_be_bytes());
        list.extend_from_slice(host);
        let mut payload = Vec::new();
        payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
        payload.extend_from_slice(&list);
        ext(EXT_SERVER_NAME, &payload)
    }

    fn alpn_ext_bytes(protos: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
        payload.extend_from_slice(&list);
        ext(EXT_ALPN, &payload)
    }

    #[test]
    fn buffered_reassembles_mid_sni_and_mid_alpn_splits_with_identical_ja4() {
        let exts = vec![
            sni_ext("sub.evil.com"),
            alpn_ext(&["h2", "http/1.1"]),
            supported_versions_ext(&[0x0304, 0x0303]),
            sigalgs_ext(&[0x0403, 0x0804]),
        ];
        let hs = build_client_hello_body(&[0x1301, 0x1302, 0xc02b], &exts);
        let sni_mid = find_subslice(&hs, b"sub.evil.com") + 6;
        let alpn_mid = find_subslice(&hs, b"h2") + 1;
        let single_rec = wrap_records(&hs, 16_384);
        let split_recs = wrap_records_at(&hs, &[sni_mid, alpn_mid]);

        let mut scratch_single = TlsScratch::default();
        let mut ja4_single = [0u8; 36];
        let TlsParseStatus::Complete(single) =
            parse_tls_client_hello_buffered(&single_rec, &mut ja4_single, &mut scratch_single)
        else {
            panic!("expected Complete");
        };

        // Buffered parser reassembles exact contiguous SNI, eTLD+1, ALPN, and identical JA4.
        let mut scratch = TlsScratch::new();
        let mut ja4_buf = [0u8; 36];
        let TlsParseStatus::Complete(buf) =
            parse_tls_client_hello_buffered(&split_recs, &mut ja4_buf, &mut scratch)
        else {
            panic!("expected Complete");
        };
        assert!(buf.has_sni);
        assert_eq!(buf.sni, Some("sub.evil.com"));
        assert_eq!(buf.etld1, Some("evil.com"));
        assert_eq!(buf.alpn, Some("h2"));
        assert_eq!(buf.ja4, single.ja4);
        assert_eq!(ja4_buf, ja4_single);

        // Extreme 1-byte-per-record split across the entire ClientHello (under MAX_RECORDS).
        assert!(hs.len() <= MAX_RECORDS);
        let one_byte_recs = wrap_records(&hs, 1);
        let mut ja4_one = [0u8; 36];
        let TlsParseStatus::Complete(one) =
            parse_tls_client_hello_buffered(&one_byte_recs, &mut ja4_one, &mut scratch)
        else {
            panic!("expected Complete for 1-byte records");
        };
        assert_eq!(one.sni, Some("sub.evil.com"));
        assert_eq!(one.etld1, Some("evil.com"));
        assert_eq!(one.alpn, Some("h2"));
        assert_eq!(one.ja4, single.ja4);
        assert_eq!(ja4_one, ja4_single);
    }

    #[test]
    fn buffered_reassembles_split_ip_literal_sni_for_accurate_ja4() {
        let exts = vec![
            sni_ext("1.2.3.4"),
            supported_versions_ext(&[0x0304]),
            sigalgs_ext(&[0x0403]),
        ];
        let hs = build_client_hello_body(&[0x1301], &exts);
        let sni_mid = find_subslice(&hs, b"1.2.3.4") + 3;
        let single_rec = wrap_records(&hs, 16_384);
        let split_recs = wrap_records_at(&hs, &[sni_mid]);

        let mut scratch_single = TlsScratch::default();
        let mut ja4_single = [0u8; 36];
        let TlsParseStatus::Complete(single) =
            parse_tls_client_hello_buffered(&single_rec, &mut ja4_single, &mut scratch_single)
        else {
            panic!("expected Complete");
        };
        let mut scratch = TlsScratch::new();
        let mut ja4_buf = [0u8; 36];
        let TlsParseStatus::Complete(buf) =
            parse_tls_client_hello_buffered(&split_recs, &mut ja4_buf, &mut scratch)
        else {
            panic!("expected Complete");
        };
        assert_eq!(buf.sni, Some("1.2.3.4"));
        assert!(buf.has_sni);
        assert!(core::str::from_utf8(&ja4_buf).unwrap().starts_with("t13i"));
        assert_eq!(buf.ja4, single.ja4);
    }

    #[test]
    fn buffered_rejects_invalid_utf8_and_over_255_byte_sni_without_leaking_scratch() {
        let mut scratch = TlsScratch::new();
        let mut ja4 = [0u8; 36];

        // Prime scratch with valid values first to ensure failed fields never leak stale data.
        let valid_hs = build_client_hello_body(
            &[0x1301],
            &[sni_ext("prime.example.com"), alpn_ext(&["h2"])],
        );
        let valid_rec = wrap_records(&valid_hs, 16_384);
        let TlsParseStatus::Complete(primed) =
            parse_tls_client_hello_buffered(&valid_rec, &mut ja4, &mut scratch)
        else {
            panic!("expected Complete");
        };
        assert_eq!(primed.sni, Some("prime.example.com"));
        assert_eq!(primed.alpn, Some("h2"));

        // Split invalid UTF-8 in both SNI and ALPN.
        let bad_sni = b"sub.\xffevil.com";
        let bad_alpn = b"h\xfe";
        let bad_hs = build_client_hello_body(
            &[0x1301],
            &[
                sni_ext_bytes(bad_sni),
                alpn_ext_bytes(&[bad_alpn]),
                supported_versions_ext(&[0x0304]),
            ],
        );
        let sni_mid = find_subslice(&bad_hs, bad_sni) + 5;
        let alpn_mid = find_subslice(&bad_hs, bad_alpn) + 1;
        let bad_recs = wrap_records_at(&bad_hs, &[sni_mid, alpn_mid]);
        let TlsParseStatus::Complete(bad) =
            parse_tls_client_hello_buffered(&bad_recs, &mut ja4, &mut scratch)
        else {
            panic!("expected Complete");
        };
        assert!(bad.has_sni);
        assert_eq!(bad.sni, None);
        assert_eq!(bad.etld1, None);
        assert_eq!(bad.alpn, None);

        // Over-255-byte SNI split across a record boundary must NOT truncate or panic.
        let long_sni = vec![b'a'; 260];
        let long_hs = build_client_hello_body(&[0x1301], &[sni_ext_bytes(&long_sni)]);
        let long_mid = find_subslice(&long_hs, &long_sni) + 130;
        let long_recs = wrap_records_at(&long_hs, &[long_mid]);
        let TlsParseStatus::Complete(long) =
            parse_tls_client_hello_buffered(&long_recs, &mut ja4, &mut scratch)
        else {
            panic!("expected Complete");
        };
        assert!(long.has_sni);
        assert_eq!(long.sni, None);
        assert_eq!(long.etld1, None);

        // Error paths preserve caller's ja4_out buffer untouched.
        let sentinel = [b'Z'; 36];
        ja4 = sentinel;
        assert_eq!(
            parse_tls_client_hello_buffered(b"GET / HTTP/1.1", &mut ja4, &mut scratch),
            TlsParseStatus::NotTls
        );
        assert_eq!(ja4, sentinel);
        assert_eq!(
            parse_tls_client_hello_buffered(&long_recs[..10], &mut ja4, &mut scratch),
            TlsParseStatus::NeedMore
        );
        assert_eq!(ja4, sentinel);
    }

    #[test]
    fn parse_client_hello_body_stamps_transport_prefix_and_handles_boundaries() {
        let exts = vec![
            sni_ext("quic.example.co.uk"),
            alpn_ext(&["h3"]),
            supported_versions_ext(&[0x0304]),
            sigalgs_ext(&[0x0403, 0x0804]),
        ];
        let hs = build_client_hello_body(&[0x1301, 0x1302, 0x1303], &exts);
        let rec = wrap_records(&hs, 16_384);

        let mut scratch_t = TlsScratch::default();
        let mut ja4_t = [0u8; 36];
        let TlsParseStatus::Complete(tls) =
            parse_tls_client_hello_buffered(&rec, &mut ja4_t, &mut scratch_t)
        else {
            panic!("expected Complete TLS");
        };
        assert_eq!(ja4_t[0], b't');

        let mut scratch_q = TlsScratch::default();
        let mut ja4_q = [0u8; 36];
        let TlsParseStatus::Complete(quic) =
            parse_client_hello_body(&hs, b'q', &mut ja4_q, &mut scratch_q)
        else {
            panic!("expected Complete body");
        };
        assert_eq!(ja4_q[0], b'q');
        assert_eq!(quic.ja4, ja4_q);
        assert_eq!(&ja4_q[1..], &ja4_t[1..]);
        assert_eq!(quic.tls_version, tls.tls_version);
        assert_eq!(quic.sni, Some("quic.example.co.uk"));
        assert_eq!(quic.etld1, Some("example.co.uk"));
        assert_eq!(quic.alpn, Some("h3"));

        // Trailing bytes past handshake length are ignored.
        let mut hs_trailing = hs.clone();
        hs_trailing.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let mut ja4_trail = [0u8; 36];
        let TlsParseStatus::Complete(trail) =
            parse_client_hello_body(&hs_trailing, b'q', &mut ja4_trail, &mut scratch_q)
        else {
            panic!("expected Complete with trailing bytes");
        };
        assert_eq!(trail.ja4, ja4_q);

        // Error and boundary paths clear scratch and leave ja4_out untouched.
        let sentinel = [b'Z'; 36];
        let mut ja4_err = sentinel;
        assert_eq!(
            parse_client_hello_body(&[], b'q', &mut ja4_err, &mut scratch_q),
            TlsParseStatus::NeedMore
        );
        assert_eq!(
            parse_client_hello_body(&[0x02, 0, 0, 0], b'q', &mut ja4_err, &mut scratch_q),
            TlsParseStatus::NotTls
        );
        assert_eq!(
            parse_client_hello_body(&[0x01, 0, 0], b'q', &mut ja4_err, &mut scratch_q),
            TlsParseStatus::NeedMore
        );
        let over = (MAX_TLS_HANDSHAKE_BYTES + 1) as u32;
        assert_eq!(
            parse_client_hello_body(
                &[0x01, (over >> 16) as u8, (over >> 8) as u8, over as u8],
                b'q',
                &mut ja4_err,
                &mut scratch_q
            ),
            TlsParseStatus::Truncated
        );
        assert_eq!(
            parse_client_hello_body(&hs[..hs.len() - 1], b'q', &mut ja4_err, &mut scratch_q),
            TlsParseStatus::NeedMore
        );
        assert_eq!(
            parse_client_hello_body(&[0x01, 0, 0, 0], b'q', &mut ja4_err, &mut scratch_q),
            TlsParseStatus::NotTls
        );
        assert_eq!(ja4_err, sentinel);
        assert_eq!(scratch_q.sni(), None);
        assert_eq!(scratch_q.alpn(), None);
    }

    #[test]
    fn handshake_view_cursor_handles_forward_and_backward_seeks() {
        let data = b"abcdef";
        let spans = [
            RecordSpan {
                hs_start: 0,
                payload_start: 0,
                len: 2,
            },
            RecordSpan {
                hs_start: 2,
                payload_start: 2,
                len: 2,
            },
            RecordSpan {
                hs_start: 4,
                payload_start: 4,
                len: 2,
            },
        ];
        let view = HandshakeView::new(data, &spans, data.len());
        assert_eq!(view.byte_at(5), Some(b'f'));
        assert_eq!(view.byte_at(0), Some(b'a'));
        assert_eq!(view.byte_at(3), Some(b'd'));
        assert_eq!(view.byte_at(6), None);
        let mut out = [0u8; 4];
        assert!(view.copy_range(1, &mut out));
        assert_eq!(&out, b"bcde");
    }
}
