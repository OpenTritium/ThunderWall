use super::QuicInitialOutcome;
use super::header::decode_varint;

pub(super) fn skip_ack_frame<'a>(
    payload: &[u8],
    mut pos: usize,
    has_ecn: bool,
) -> Result<usize, QuicInitialOutcome<'a>> {
    // largest_acknowledged, ack_delay, ack_range_count, first_ack_range
    for _ in 0..2 {
        let Some((_, n)) = decode_varint(&payload[pos..]) else {
            return Err(QuicInitialOutcome::DecryptFailed);
        };
        pos += n;
    }
    let Some((range_count, n)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += n;
    let Some((_, n)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += n;

    // Each additional ACK range needs at least 2 bytes (gap + length).
    let max_ranges = ((payload.len() - pos) / 2) as u64;
    if range_count > max_ranges {
        return Err(QuicInitialOutcome::DecryptFailed);
    }
    for _ in 0..range_count {
        let Some((_, gap_len)) = decode_varint(&payload[pos..]) else {
            return Err(QuicInitialOutcome::DecryptFailed);
        };
        pos += gap_len;
        let Some((_, rng_len)) = decode_varint(&payload[pos..]) else {
            return Err(QuicInitialOutcome::DecryptFailed);
        };
        pos += rng_len;
    }
    if has_ecn {
        for _ in 0..3 {
            let Some((_, n)) = decode_varint(&payload[pos..]) else {
                return Err(QuicInitialOutcome::DecryptFailed);
            };
            pos += n;
        }
    }
    Ok(pos)
}

pub(super) fn parse_crypto_frame_bounds<'a>(
    payload: &[u8],
    mut pos: usize,
) -> Result<(u64, usize, usize), QuicInitialOutcome<'a>> {
    let Some((crypto_off_u64, off_len)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += off_len;
    let Some((crypto_len_u64, len_len)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += len_len;
    let Ok(crypto_len) = usize::try_from(crypto_len_u64) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    let Some(frame_end) = pos.checked_add(crypto_len) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    if frame_end > payload.len() {
        return Err(QuicInitialOutcome::DecryptFailed);
    }
    Ok((crypto_off_u64, pos, frame_end))
}

pub(super) fn skip_connection_close_frame<'a>(
    payload: &[u8],
    mut pos: usize,
) -> Result<usize, QuicInitialOutcome<'a>> {
    // RFC 9000 §19.19: Error Code (i), Frame Type (i), Reason Phrase Length (i), Reason Phrase (..).
    let Some((_, err_len)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += err_len;
    let Some((_, ft_len)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += ft_len;
    let Some((reason_len_u64, rl_len)) = decode_varint(&payload[pos..]) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    pos += rl_len;
    let Ok(reason_len) = usize::try_from(reason_len_u64) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    let Some(frame_end) = pos.checked_add(reason_len) else {
        return Err(QuicInitialOutcome::DecryptFailed);
    };
    if frame_end > payload.len() {
        return Err(QuicInitialOutcome::DecryptFailed);
    }
    Ok(frame_end)
}

pub(super) fn validate_initial_frames<'a>(payload: &[u8]) -> Result<(), QuicInitialOutcome<'a>> {
    let mut pos = 0usize;
    while pos < payload.len() {
        let Some((frame_type, ft_len)) = decode_varint(&payload[pos..]) else {
            return Err(QuicInitialOutcome::DecryptFailed);
        };
        pos += ft_len;
        match frame_type {
            0x00 | 0x01 => {} // PADDING / PING
            0x02 | 0x03 => {
                pos = skip_ack_frame(payload, pos, frame_type == 0x03)?;
            }
            0x06 => {
                let (_, _, frame_end) = parse_crypto_frame_bounds(payload, pos)?;
                pos = frame_end;
            }
            0x1c => {
                pos = skip_connection_close_frame(payload, pos)?;
            }
            _ => return Err(QuicInitialOutcome::DecryptFailed),
        }
    }
    Ok(())
}
