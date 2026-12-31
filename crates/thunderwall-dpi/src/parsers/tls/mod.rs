//! Zero-allocation multi-record TLS `ClientHello` parser with `FoxIO` `JA4` fingerprinting.

use crate::hash::extract_etld1;

mod extensions;
mod ja4;
mod view;

#[cfg(test)]
mod tests;

use self::extensions::{ParsedExtensions, parse_extensions};
use self::ja4::{Ja4Collector, is_ip_literal};
use self::view::{
    CollectedRecords, HandshakeView, ParsedClientHelloMeta, RecordSpan, TlsErrorStatus,
};

/// Maximum TLS `ClientHello` handshake body size accepted before reporting [`TlsParseStatus::Truncated`].
pub const MAX_TLS_HANDSHAKE_BYTES: usize = 32_768;

pub(super) const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
pub(super) const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_HANDSHAKE_HEADER_LEN: usize = 4;

pub(super) const EXT_SERVER_NAME: u16 = 0x0000;
pub(super) const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
pub(super) const EXT_ALPN: u16 = 0x0010;
pub(super) const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub(super) const EXT_ECH: u16 = 0xfe0d;

pub(super) const MAX_RECORDS: usize = 128;
const MAX_TLS_STR_BYTES: usize = 255;

/// Caller-provided scratch storage used by [`parse_tls_client_hello_buffered`] and
/// [`parse_client_hello_body`] to reassemble `SNI` and `ALPN` strings split across TLS record
/// boundaries without heap allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsScratch {
    pub(super) sni: [u8; MAX_TLS_STR_BYTES],
    pub(super) sni_len: usize,
    pub(super) alpn: [u8; MAX_TLS_STR_BYTES],
    pub(super) alpn_len: usize,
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

#[inline]
pub(super) const fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0x00ff)
}

#[inline]
const fn read_u24(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize)
}
