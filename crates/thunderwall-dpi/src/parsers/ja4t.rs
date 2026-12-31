//! Zero-allocation `FoxIO` `JA4T` TCP `SYN` stack fingerprinter.

use thunderwall_common::{InlineStr, TcpFlags, wire::TCP_MAX_OPTIONS_LEN};

use thunderwall_common::hash::fnv1a_32;

/// Maximum formatted `JA4T` string length (`<win>_<opts>_<mss>_<wscale>`).
pub const MAX_JA4T_LEN: usize = 128;

/// Objective TCP `SYN` fingerprint extracted per `FoxIO` `JA4T`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ja4tFacts {
    pub window: u16,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub fingerprint: InlineStr<MAX_JA4T_LEN>,
    pub hash: u32,
}

impl Ja4tFacts {
    /// Returns the formatted `JA4T` fingerprint string (`<window>_<options>_<mss>_<wscale>`).
    #[inline]
    pub fn fingerprint(&self) -> &str {
        self.fingerprint.as_str()
    }
}

/// Parses a pure client TCP `SYN` header into [`Ja4tFacts`] without heap allocation.
///
/// Rejects non-pure `SYN` packets (e.g., `SYN+ACK`, `SYN+RST`), option sections exceeding
/// 40 bytes, and malformed option lengths. Stops at the first EOL (`0`) option per the
/// `FoxIO` `JA4T` specification.
pub fn parse_ja4t(tcp_flags: TcpFlags, tcp_window: u16, tcp_options: &[u8]) -> Option<Ja4tFacts> {
    if !tcp_flags.is_syn() || tcp_flags.is_ack() || tcp_flags.is_rst() {
        return None;
    }
    if tcp_options.len() > TCP_MAX_OPTIONS_LEN {
        return None;
    }

    let mut kinds = [0u8; TCP_MAX_OPTIONS_LEN];
    let mut kinds_len = 0usize;
    let mut mss: Option<u16> = None;
    let mut wscale: Option<u8> = None;

    let mut i = 0usize;
    while i < tcp_options.len() {
        let kind = tcp_options[i];
        match kind {
            0 => break, // EOL
            1 => {
                kinds[kinds_len] = 1;
                kinds_len += 1;
                i += 1;
            }
            _ => {
                let len = usize::from(*tcp_options.get(i + 1)?);
                if len < 2 || i + len > tcp_options.len() {
                    return None;
                }
                kinds[kinds_len] = kind;
                kinds_len += 1;
                if kind == 2 {
                    if len != 4 {
                        return None;
                    }
                    if mss.is_none() {
                        mss = Some(u16::from_be_bytes([tcp_options[i + 2], tcp_options[i + 3]]));
                    }
                } else if kind == 3 {
                    if len != 3 {
                        return None;
                    }
                    if wscale.is_none() {
                        wscale = Some(tcp_options[i + 2]);
                    }
                }
                i += len;
            }
        }
    }

    let mut buf = [0u8; MAX_JA4T_LEN];
    let mut pos = 0usize;
    pos = write_u16_dec(&mut buf, pos, tcp_window)?;
    pos = write_byte(&mut buf, pos, b'_')?;

    if kinds_len == 0 {
        pos = write_bytes(&mut buf, pos, b"00")?;
    } else {
        for (idx, &k) in kinds[..kinds_len].iter().enumerate() {
            if idx > 0 {
                pos = write_byte(&mut buf, pos, b'-')?;
            }
            pos = write_u16_dec(&mut buf, pos, u16::from(k))?;
        }
    }

    pos = write_byte(&mut buf, pos, b'_')?;
    if let Some(m) = mss {
        pos = write_u16_dec(&mut buf, pos, m)?;
    } else {
        pos = write_bytes(&mut buf, pos, b"00")?;
    }

    pos = write_byte(&mut buf, pos, b'_')?;
    if let Some(ws) = wscale {
        pos = write_u16_dec(&mut buf, pos, u16::from(ws))?;
    } else {
        pos = write_bytes(&mut buf, pos, b"00")?;
    }

    let fingerprint = InlineStr::try_from_printable_ascii(&buf[..pos])?;
    let hash = fnv1a_32(fingerprint.as_bytes());
    Some(Ja4tFacts {
        window: tcp_window,
        mss,
        wscale,
        fingerprint,
        hash,
    })
}

#[inline]
fn write_byte(buf: &mut [u8; MAX_JA4T_LEN], pos: usize, b: u8) -> Option<usize> {
    if pos >= buf.len() {
        return None;
    }
    buf[pos] = b;
    Some(pos + 1)
}

#[inline]
fn write_bytes(buf: &mut [u8; MAX_JA4T_LEN], pos: usize, src: &[u8]) -> Option<usize> {
    let end = pos.checked_add(src.len())?;
    if end > buf.len() {
        return None;
    }
    buf[pos..end].copy_from_slice(src);
    Some(end)
}

fn write_u16_dec(buf: &mut [u8; MAX_JA4T_LEN], pos: usize, mut val: u16) -> Option<usize> {
    if val == 0 {
        return write_byte(buf, pos, b'0');
    }
    let mut digits = [0u8; 5];
    let mut len = 0usize;
    while val > 0 {
        digits[len] = b'0' + (val % 10) as u8;
        val /= 10;
        len += 1;
    }
    let mut cur = pos;
    for idx in (0..len).rev() {
        cur = write_byte(buf, cur, digits[idx])?;
    }
    Some(cur)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_macos_windows_and_empty_syn_fingerprints() {
        // Linux: MSS(1460), SACK(4), TS(8), NOP(1), WS(7)
        let linux_opts = [
            2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
        ];
        let linux = parse_ja4t(TcpFlags::SYN, 64240, &linux_opts).expect("linux syn");
        assert_eq!(linux.fingerprint(), "64240_2-4-8-1-3_1460_7");
        assert_eq!(linux.window, 64240);
        assert_eq!(linux.mss, Some(1460));
        assert_eq!(linux.wscale, Some(7));
        assert_eq!(linux.hash, fnv1a_32(b"64240_2-4-8-1-3_1460_7"));

        // macOS with EOL padding: MSS(1460), NOP, WS(6), NOP, NOP, TS, SACK, EOL, trailing junk
        let mac_opts = [
            2, 4, 0x05, 0xb4, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 4, 2, 0, 99,
        ];
        let mac = parse_ja4t(TcpFlags::SYN, 65535, &mac_opts).expect("macos syn");
        assert_eq!(mac.fingerprint(), "65535_2-1-3-1-1-8-4_1460_6");

        // Windows: MSS(1460), NOP, WS(8), NOP, NOP, SACK
        let win_opts = [2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2];
        let win = parse_ja4t(TcpFlags::SYN, 64240, &win_opts).expect("windows syn");
        assert_eq!(win.fingerprint(), "64240_2-1-3-1-1-4_1460_8");

        // Empty options => 00 placeholders
        let empty = parse_ja4t(TcpFlags::SYN, 1024, &[]).expect("empty syn");
        assert_eq!(empty.fingerprint(), "1024_00_00_00");
        assert_eq!(empty.mss, None);
        assert_eq!(empty.wscale, None);

        // Explicit wscale=0 formats as "0", distinct from missing "00"
        let ws0 = parse_ja4t(TcpFlags::SYN, 8192, &[2, 4, 0x05, 0xb4, 3, 3, 0]).expect("ws0 syn");
        assert_eq!(ws0.fingerprint(), "8192_2-3_1460_0");
        assert_eq!(ws0.wscale, Some(0));
    }

    #[test]
    fn rejects_non_pure_syn_and_malformed_options() {
        let valid = [2, 4, 0x05, 0xb4];
        assert!(parse_ja4t(TcpFlags::SYN.with(TcpFlags::ACK), 64240, &valid).is_none());
        assert!(parse_ja4t(TcpFlags::SYN.with(TcpFlags::RST), 64240, &valid).is_none());
        assert!(parse_ja4t(TcpFlags::ACK, 64240, &valid).is_none());
        assert!(parse_ja4t(TcpFlags::EMPTY, 64240, &valid).is_none());

        // >40 option bytes
        assert!(parse_ja4t(TcpFlags::SYN, 1000, &[1u8; 41]).is_none());
        // Truncated option header (missing len)
        assert!(parse_ja4t(TcpFlags::SYN, 1000, &[2]).is_none());
        // Option length 0 / 1 (loop guard)
        assert!(parse_ja4t(TcpFlags::SYN, 1000, &[4, 0]).is_none());
        assert!(parse_ja4t(TcpFlags::SYN, 1000, &[4, 1]).is_none());
        // Overrun option length
        assert!(parse_ja4t(TcpFlags::SYN, 1000, &[2, 4, 0x05]).is_none());
        // Wrong MSS / WS lengths
        assert!(parse_ja4t(TcpFlags::SYN, 1000, &[2, 3, 0x05]).is_none());
        assert!(parse_ja4t(TcpFlags::SYN, 1000, &[3, 2]).is_none());
    }
}
