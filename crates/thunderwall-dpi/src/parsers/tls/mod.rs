//! Zero-allocation multi-record TLS `ClientHello` parser with `FoxIO` `JA4` fingerprinting.

use thunderwall_common::InlineStr;
use thunderwall_common::hash::extract_etld1;

mod extensions;
mod ja4;
mod view;

#[cfg(test)]
mod tests;

use extensions::{ParsedExtensions, parse_extensions};
pub use ja4::Ja4Fingerprint;
use ja4::{Ja4Collector, is_ip_literal};
pub(super) use view::TlsErrorStatus;
use view::{CollectedRecords, HandshakeView, ParsedClientHelloMeta, RecordSpan};

/// Maximum TLS `ClientHello` handshake body size accepted before reporting [`TlsParseStatus::Truncated`].
pub const MAX_TLS_HANDSHAKE_BYTES: usize = 32_768;

const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_RECORD_HEADER_LEN: usize = 5;
pub(super) const TLS_HANDSHAKE_HEADER_LEN: usize = 4;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_ECH: u16 = 0xfe0d;

const MAX_RECORDS: usize = 128;
const MAX_TLS_STR_BYTES: usize = u8::MAX as usize;

/// Inline ALPN value shared by TLS parsing, QUIC migration and policy evaluation.
pub type Alpn = InlineStr<MAX_TLS_STR_BYTES>;

/// Transport discriminator stamped as the first byte of a [`Ja4Fingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ja4Transport {
    Tcp,
    Quic,
}

impl Ja4Transport {
    /// Returns the `JA4` prefix byte (`b't'` for TCP, `b'q'` for QUIC).
    #[inline]
    pub const fn prefix_byte(self) -> u8 {
        match self {
            Self::Tcp => b't',
            Self::Quic => b'q',
        }
    }
}

/// Parsed TLS `SNI` field distinguishing absence from an unparsed (oversized or invalid `UTF-8`)
/// hostname so policy checks never conflate the two.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(clippy::large_enum_variant)]
pub enum SniField {
    #[default]
    Absent,
    PresentUnparsed,
    Valid(InlineStr<MAX_TLS_STR_BYTES>),
}

impl SniField {
    /// Classifies raw `SNI` bytes into [`Self::Absent`] (empty), [`Self::Valid`] (valid `UTF-8`
    /// within 255 bytes), or [`Self::PresentUnparsed`] (non-empty but oversized or invalid
    /// `UTF-8`).
    pub fn from_raw(raw: &[u8]) -> Self {
        if raw.is_empty() {
            return Self::Absent;
        }
        InlineStr::<MAX_TLS_STR_BYTES>::try_from_bytes(raw)
            .map_or(Self::PresentUnparsed, Self::Valid)
    }

    /// Returns `true` when a non-empty `SNI` entry was present on the wire, including when it
    /// exceeded 255 bytes or contained invalid `UTF-8`.
    #[inline]
    pub const fn is_present(&self) -> bool {
        !matches!(self, Self::Absent)
    }

    /// Returns the validated `UTF-8` hostname when available.
    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Valid(s) => Some(s.as_str()),
            Self::Absent | Self::PresentUnparsed => None,
        }
    }
}

/// Caller-provided scratch storage used by [`parse_tls_client_hello_buffered`] and
/// [`parse_client_hello_body`] to reassemble `SNI` and `ALPN` strings split across TLS record
/// boundaries without heap allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsScratch {
    sni: SniField,
    alpn: Alpn,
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
            sni: SniField::Absent,
            alpn: Alpn::EMPTY,
        }
    }

    #[inline]
    const fn clear(&mut self) {
        self.sni = SniField::Absent;
        self.alpn = InlineStr::EMPTY;
    }

    #[inline]
    fn sni(&self) -> Option<&str> {
        self.sni.as_str()
    }

    #[inline]
    fn alpn(&self) -> Option<&str> {
        self.alpn.non_empty()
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
    pub ja4: Ja4Fingerprint,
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
/// stamps [`TlsFacts::ja4`] with `transport`.
///
/// Returned `sni`, `etld1`, and `alpn` slices borrow from `scratch`. Values exceeding 255 bytes
/// or containing invalid `UTF-8` are left as `None` (never truncated or lossily decoded), while
/// `has_sni` and [`TlsFacts::ja4`] remain populated on [`TlsParseStatus::Complete`]. On error,
/// `scratch` is cleared.
pub fn parse_client_hello_body<'s>(
    hs: &[u8],
    transport: Ja4Transport,
    scratch: &'s mut TlsScratch,
) -> TlsParseStatus<'s> {
    scratch.clear();
    let hs_end = match client_hello_len(hs) {
        Ok(len) => len,
        Err(err) => return err.into_status(),
    };
    if hs.len() < hs_end {
        return TlsParseStatus::NeedMore;
    }
    let spans = [RecordSpan {
        hs_start: 0,
        payload_start: 0,
        len: hs_end,
    }];
    let view = HandshakeView::new(&hs[..hs_end], &spans, hs_end);
    finish_client_hello_parse(&view, hs_end, transport, scratch)
}

/// Parses a single- or multi-record TLS 1.0–1.3 `ClientHello` over TCP, reassembling `SNI` and
/// `ALPN` values split across TLS record header boundaries into `scratch` without heap
/// allocation.
///
/// Returned `sni`, `etld1`, and `alpn` slices borrow from `scratch`. Values exceeding 255 bytes
/// or containing invalid `UTF-8` are left as `None` (never truncated or lossily decoded), while
/// `has_sni` and [`TlsFacts::ja4`] remain populated on [`TlsParseStatus::Complete`]. On error,
/// `scratch` is cleared.
pub fn parse_tls_client_hello_buffered<'s>(
    payload: &[u8],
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
    finish_client_hello_parse(&view, collected.hs_end, Ja4Transport::Tcp, scratch)
}

fn finish_client_hello_parse<'s>(
    view: &HandshakeView<'_, '_>,
    hs_end: usize,
    transport: Ja4Transport,
    scratch: &'s mut TlsScratch,
) -> TlsParseStatus<'s> {
    match parse_client_hello_view(view, hs_end, transport, scratch) {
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
                ja4: meta.ja4,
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
    transport: Ja4Transport,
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
    let has_sni = scratch.sni.is_present();
    let has_domain_sni = has_sni && !scratch.sni().is_some_and(is_ip_literal);
    let ja4 = ja4.build_ja4(transport, tls_version, has_domain_sni);

    Ok(ParsedClientHelloMeta {
        tls_version,
        has_sni,
        has_ech: ext.has_ech,
        ja4,
    })
}

/// Fast record-type check for optional enrichment before parsing a full handshake.
#[inline]
pub fn starts_with_handshake_record(payload: &[u8]) -> bool {
    payload.first() == Some(&TLS_CONTENT_HANDSHAKE)
}

/// Decode a raw handshake prefix shared by TLS records and QUIC CRYPTO streams.
/// The returned length includes the header. The body may still be incomplete.
#[inline]
pub(super) fn client_hello_len(hs: &[u8]) -> Result<usize, TlsErrorStatus> {
    match hs {
        [TLS_HANDSHAKE_CLIENT_HELLO, hi, mid, lo, ..] => {
            let len = u32::from_be_bytes([0, *hi, *mid, *lo]) as usize;
            if len > MAX_TLS_HANDSHAKE_BYTES {
                return Err(TlsErrorStatus::Truncated);
            }
            Ok(TLS_HANDSHAKE_HEADER_LEN + len)
        }
        [] | [TLS_HANDSHAKE_CLIENT_HELLO, ..] => Err(TlsErrorStatus::NeedMore),
        _ => Err(TlsErrorStatus::NotTls),
    }
}

fn collect_client_hello_records(payload: &[u8]) -> Result<CollectedRecords, TlsErrorStatus> {
    if payload.is_empty() {
        return Err(TlsErrorStatus::NeedMore);
    }
    if !starts_with_handshake_record(payload) {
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
        if total_len == 0 && avail_len >= TLS_HANDSHAKE_HEADER_LEN {
            required_hs_len = Some(client_hello_len(&payload[rec_data_start..])?);
        } else if total_len == 0
            && avail_len > 0
            && payload[rec_data_start] != TLS_HANDSHAKE_CLIENT_HELLO
        {
            return Err(TlsErrorStatus::NotTls);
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
            let mut header = [0; TLS_HANDSHAKE_HEADER_LEN];
            for (idx, byte) in header.iter_mut().enumerate() {
                *byte = hdr_view.byte_at(idx).ok_or(TlsErrorStatus::NeedMore)?;
            }
            required_hs_len = Some(client_hello_len(&header)?);
        } else if required_hs_len.is_none() && total_len > MAX_TLS_HANDSHAKE_BYTES {
            return Err(TlsErrorStatus::Truncated);
        }
    }
}

#[inline]
const fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0x00ff)
}
