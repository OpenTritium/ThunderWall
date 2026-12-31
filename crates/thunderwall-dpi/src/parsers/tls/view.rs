use core::cell::Cell;

use super::{Ja4Fingerprint, MAX_RECORDS, TlsParseStatus};

#[derive(Clone, Copy, Default)]
pub struct RecordSpan {
    pub hs_start: usize,
    pub payload_start: usize,
    pub len: usize,
}

pub struct HandshakeView<'a, 'r> {
    payload: &'a [u8],
    spans: &'r [RecordSpan],
    total_len: usize,
    span_hint: Cell<usize>,
}

impl HandshakeView<'_, '_> {
    pub fn new<'a, 'r>(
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

    pub fn byte_at(&self, hs_offset: usize) -> Option<u8> {
        let idx = self.span_index_for(hs_offset)?;
        let span = self.spans[idx];
        Some(self.payload[span.payload_start + (hs_offset - span.hs_start)])
    }

    pub fn u16_at(&self, hs_offset: usize) -> Option<u16> {
        let hi = self.byte_at(hs_offset)?;
        let lo = self.byte_at(hs_offset + 1)?;
        Some(u16::from_be_bytes([hi, lo]))
    }

    pub fn copy_range(&self, hs_offset: usize, dst: &mut [u8]) -> bool {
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

pub enum TlsErrorStatus {
    NeedMore,
    NotTls,
    Truncated,
}

impl TlsErrorStatus {
    pub fn into_status<'a>(self) -> TlsParseStatus<'a> {
        match self {
            Self::NeedMore => TlsParseStatus::NeedMore,
            Self::NotTls => TlsParseStatus::NotTls,
            Self::Truncated => TlsParseStatus::Truncated,
        }
    }
}

pub struct ParsedClientHelloMeta {
    pub tls_version: u16,
    pub has_sni: bool,
    pub has_ech: bool,
    pub ja4: Ja4Fingerprint,
}

pub struct CollectedRecords {
    pub spans: [RecordSpan; MAX_RECORDS],
    pub span_count: usize,
    pub total_len: usize,
    pub hs_end: usize,
}
