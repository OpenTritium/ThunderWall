//! TLS handshake framing shared by the record parser and QUIC CRYPTO reassembly.

pub const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
pub const TLS_HANDSHAKE_HEADER_LEN: usize = 4;

/// Maximum TLS `ClientHello` handshake body size accepted before reporting [`super::tls::TlsParseStatus::Truncated`].
pub const MAX_TLS_HANDSHAKE_BYTES: usize = 32_768;

pub enum TlsErrorStatus {
    NeedMore,
    NotTls,
    Truncated,
}

/// Decode a raw handshake prefix shared by TLS records and QUIC CRYPTO streams.
/// The returned length includes the header. The body may still be incomplete.
#[inline]
pub fn client_hello_len(hs: &[u8]) -> Result<usize, TlsErrorStatus> {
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
