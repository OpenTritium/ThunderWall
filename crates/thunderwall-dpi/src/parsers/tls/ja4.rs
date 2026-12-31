use core::net::{Ipv4Addr, Ipv6Addr};

use crate::hash::sha256_trunc12_hex;

use super::{EXT_ALPN, EXT_SERVER_NAME, is_grease};

const MAX_CIPHERS: usize = 128;
const MAX_EXTS: usize = 128;
const MAX_SIGALGS: usize = 64;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

pub(super) struct Ja4Collector {
    ciphers: [u16; MAX_CIPHERS],
    cipher_stored: usize,
    cipher_total: usize,
    exts: [u16; MAX_EXTS],
    ext_stored: usize,
    ext_total: usize,
    sigalgs: [u16; MAX_SIGALGS],
    sigalg_stored: usize,
    pub(super) alpn_first: u8,
    pub(super) alpn_last: u8,
    pub(super) has_alpn: bool,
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
    pub(super) fn push_cipher(&mut self, cipher: u16) {
        if is_grease(cipher) {
            return;
        }
        self.cipher_total += 1;
        if self.cipher_stored < MAX_CIPHERS {
            self.ciphers[self.cipher_stored] = cipher;
            self.cipher_stored += 1;
        }
    }

    pub(super) fn push_ext(&mut self, ext_type: u16) {
        if is_grease(ext_type) {
            return;
        }
        self.ext_total += 1;
        if ext_type != EXT_SERVER_NAME && ext_type != EXT_ALPN && self.ext_stored < MAX_EXTS {
            self.exts[self.ext_stored] = ext_type;
            self.ext_stored += 1;
        }
    }

    pub(super) fn push_sigalg(&mut self, sigalg: u16) {
        if self.sigalg_stored < MAX_SIGALGS {
            self.sigalgs[self.sigalg_stored] = sigalg;
            self.sigalg_stored += 1;
        }
    }

    pub(super) fn write_ja4(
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

pub(super) fn is_ip_literal(host: &str) -> bool {
    let stripped = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    stripped.parse::<Ipv4Addr>().is_ok() || stripped.parse::<Ipv6Addr>().is_ok()
}
