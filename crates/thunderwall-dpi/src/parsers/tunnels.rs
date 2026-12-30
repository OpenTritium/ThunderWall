//! Outer wire-metadata parsers for `SSH`, `WireGuard`, and `OpenVPN` (zero heap allocation).
//!
//! Extracts only objective atomic header fields without heuristic classification.

/// Maximum RFC 4253 §4.2 SSH identification string length including line terminator.
const MAX_SSH_BANNER_BYTES: usize = 255;

/// Objective fields extracted from an RFC 4253 §4.2 SSH identification banner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SshFacts<'a> {
    pub proto_version: &'a str,
    pub software: &'a str,
    pub comments: Option<&'a str>,
}

/// Wire message type of a `WireGuard` packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireGuardKind {
    Initiation,
    Response,
    CookieReply,
    Transport,
}

/// Objective outer header fields extracted from an `OpenVPN` packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenVpnFacts {
    pub opcode: u8,
    pub key_id: u8,
    pub is_control_reset: bool,
}

/// Parses an RFC 4253 §4.2 SSH identification banner (`SSH-2.0-...` / `SSH-1.99-...`).
///
/// Rejects payloads lacking a `\n` terminator within the first 255 bytes, empty software
/// fields, or non-printable ASCII control bytes.
pub fn parse_ssh_banner(payload: &[u8]) -> Option<SshFacts<'_>> {
    let (proto_version, prefix_len) = if payload.starts_with(b"SSH-2.0-") {
        ("2.0", 8usize)
    } else if payload.starts_with(b"SSH-1.99-") {
        ("1.99", 9usize)
    } else {
        return None;
    };

    let scan_len = payload.len().min(MAX_SSH_BANNER_BYTES);
    let lf_pos = payload[..scan_len].iter().position(|&b| b == b'\n')?;
    let line_end = if lf_pos > 0 && payload[lf_pos - 1] == b'\r' {
        lf_pos - 1
    } else {
        lf_pos
    };
    if line_end <= prefix_len {
        return None;
    }

    let rest = &payload[prefix_len..line_end];
    if rest.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let rest_str = core::str::from_utf8(rest).ok()?;
    let (software, comments) = match rest_str.split_once(' ') {
        Some((sw, cm)) => (sw, (!cm.is_empty()).then_some(cm)),
        None => (rest_str, None),
    };
    if software.is_empty() {
        return None;
    }

    Some(SshFacts {
        proto_version,
        software,
        comments,
    })
}

/// Classifies a `WireGuard` packet using exact message-type, reserved-zero, and length rules.
pub fn parse_wireguard_outer(payload: &[u8]) -> Option<WireGuardKind> {
    if payload.len() < 4 || payload[1..4] != [0, 0, 0] {
        return None;
    }
    match (payload[0], payload.len()) {
        (1, 148) => Some(WireGuardKind::Initiation),
        (2, 92) => Some(WireGuardKind::Response),
        (3, 64) => Some(WireGuardKind::CookieReply),
        (4, len) if len >= 32 => Some(WireGuardKind::Transport),
        _ => None,
    }
}

/// Parses the outer `OpenVPN` packet header (with optional 2-byte big-endian TCP length prefix).
///
/// Validates opcode range `1..=10` and structural minimum lengths (including `ack_array_len`
/// bounds on control/ACK packets) to reject unrelated protocols such as plaintext HTTP.
pub fn parse_openvpn_outer(payload: &[u8], is_tcp: bool) -> Option<OpenVpnFacts> {
    let body = if is_tcp {
        if payload.len() < 3 {
            return None;
        }
        let frame_len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
        if frame_len == 0 || payload.len() < 2 + frame_len {
            return None;
        }
        &payload[2..2 + frame_len]
    } else {
        payload
    };

    let &first = body.first()?;
    let opcode = first >> 3;
    let key_id = first & 0x07;
    if !(1..=10).contains(&opcode) {
        return None;
    }

    let valid_len = match opcode {
        // Control reset messages: require initial message_packet_id == 0 (or tls-crypt-v2 V3 layout).
        1 | 2 | 3 | 7 | 8 => is_initial_control_reset(body),
        // V3 client hard reset (opcode=10): standard pkt_id == 0 or --tls-crypt-v2 (key_id=0, pkt_id=1).
        10 => {
            is_initial_control_reset(body)
                || (key_id == 0 && body.len() >= 49 && body[9..13] == [0, 0, 0, 1])
        }
        // P_CONTROL_V1: opcode(1) + session_id(8) + ack_len(1) + acks(4*n [+ remote_sid(8)]) + msg_pkt_id(4)
        4 => validate_control_len(body, true),
        // P_ACK_V1: opcode(1) + session_id(8) + ack_len(1) + acks(4*n [+ remote_sid(8)])
        5 => validate_control_len(body, false),
        // P_DATA_V1: opcode(1) + at least 16B MAC/AEAD payload
        6 => body.len() >= 17,
        // P_DATA_V2: opcode(1) + peer_id(3) + at least 16B MAC/AEAD payload
        9 => body.len() >= 20,
        _ => false,
    };
    if !valid_len {
        return None;
    }

    let is_control_reset = matches!(opcode, 1 | 2 | 3 | 7 | 8 | 10);
    Some(OpenVpnFacts {
        opcode,
        key_id,
        is_control_reset,
    })
}

fn validate_control_len(body: &[u8], has_msg_packet_id: bool) -> bool {
    let min_base = if has_msg_packet_id { 14 } else { 10 };
    if body.len() < min_base {
        return false;
    }
    let ack_count = usize::from(body[9]);
    let ack_bytes = ack_count * 4 + if ack_count > 0 { 8 } else { 0 };
    let required = min_base + ack_bytes;
    body.len() >= required
}

fn is_initial_control_reset(body: &[u8]) -> bool {
    if !validate_control_len(body, true) {
        return false;
    }
    let ack_count = usize::from(body[9]);
    let ack_bytes = ack_count * 4 + if ack_count > 0 { 8 } else { 0 };
    let id_off = 10 + ack_bytes;
    body[id_off..id_off + 4] == [0, 0, 0, 0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_ssh_banners_and_rejects_invalid_or_oversized() {
        assert_eq!(
            parse_ssh_banner(b"SSH-2.0-OpenSSH_9.6p1\r\n"),
            Some(SshFacts {
                proto_version: "2.0",
                software: "OpenSSH_9.6p1",
                comments: None,
            })
        );
        assert_eq!(
            parse_ssh_banner(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"),
            Some(SshFacts {
                proto_version: "2.0",
                software: "OpenSSH_9.6p1",
                comments: Some("Ubuntu-3ubuntu13"),
            })
        );
        assert_eq!(
            parse_ssh_banner(b"SSH-1.99-Cisco-1.25\n"),
            Some(SshFacts {
                proto_version: "1.99",
                software: "Cisco-1.25",
                comments: None,
            })
        );

        // Exact 255-byte RFC 4253 limit accepted; 256 bytes rejected.
        let mut exact_255 = b"SSH-2.0-".to_vec();
        exact_255.resize(253, b'a');
        exact_255.extend_from_slice(b"\r\n");
        assert_eq!(exact_255.len(), 255);
        assert!(parse_ssh_banner(&exact_255).is_some());

        let mut too_long = b"SSH-2.0-".to_vec();
        too_long.resize(254, b'a');
        too_long.extend_from_slice(b"\r\n");
        assert_eq!(too_long.len(), 256);
        assert_eq!(parse_ssh_banner(&too_long), None);

        assert_eq!(parse_ssh_banner(b"SSH-2.0-\r\n"), None);
        assert_eq!(parse_ssh_banner(b"SSH-2.0-OpenSSH_9.6p1"), None);
        assert_eq!(parse_ssh_banner(b"SSH-1.5-OpenSSH_1.0\r\n"), None);
        assert_eq!(parse_ssh_banner(b"SSH-2.0-bad\x00name\r\n"), None);
        assert_eq!(parse_ssh_banner(b"GET / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn parses_all_wireguard_types_and_rejects_bad_lengths_or_reserved() {
        let mut init = [0u8; 148];
        init[0] = 1;
        assert_eq!(
            parse_wireguard_outer(&init),
            Some(WireGuardKind::Initiation)
        );
        let mut resp = [0u8; 92];
        resp[0] = 2;
        assert_eq!(parse_wireguard_outer(&resp), Some(WireGuardKind::Response));
        let mut cookie = [0u8; 64];
        cookie[0] = 3;
        assert_eq!(
            parse_wireguard_outer(&cookie),
            Some(WireGuardKind::CookieReply)
        );
        let mut transport_min = [0u8; 32];
        transport_min[0] = 4;
        assert_eq!(
            parse_wireguard_outer(&transport_min),
            Some(WireGuardKind::Transport)
        );
        let mut transport_big = [0u8; 128];
        transport_big[0] = 4;
        assert_eq!(
            parse_wireguard_outer(&transport_big),
            Some(WireGuardKind::Transport)
        );

        // Wrong lengths.
        assert_eq!(parse_wireguard_outer(&init[..147]), None);
        assert_eq!(parse_wireguard_outer(&[1u8; 149]), None);
        assert_eq!(parse_wireguard_outer(&resp[..91]), None);
        assert_eq!(parse_wireguard_outer(&cookie[..63]), None);
        assert_eq!(parse_wireguard_outer(&transport_min[..31]), None);

        // Non-zero reserved byte must be rejected.
        let mut bad_reserved = init;
        bad_reserved[2] = 1;
        assert_eq!(parse_wireguard_outer(&bad_reserved), None);

        // Invalid message types and tiny buffers.
        assert_eq!(parse_wireguard_outer(&[0u8; 148]), None);
        assert_eq!(parse_wireguard_outer(&[5u8; 64]), None);
        assert_eq!(parse_wireguard_outer(&[1, 0, 0]), None);
    }

    #[test]
    fn parses_openvpn_udp_and_tcp_and_rejects_garbage() {
        // UDP P_CONTROL_HARD_RESET_CLIENT_V2 (opcode=7, key_id=0 => 0x38).
        let mut udp_reset = [0u8; 14];
        udp_reset[0] = 0x38;
        udp_reset[1..9].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            parse_openvpn_outer(&udp_reset, false),
            Some(OpenVpnFacts {
                opcode: 7,
                key_id: 0,
                is_control_reset: true,
            })
        );

        // TCP length-prefixed P_CONTROL_HARD_RESET_CLIENT_V2.
        let mut tcp_reset = vec![0x00, 14];
        tcp_reset.extend_from_slice(&udp_reset);
        assert_eq!(
            parse_openvpn_outer(&tcp_reset, true),
            Some(OpenVpnFacts {
                opcode: 7,
                key_id: 0,
                is_control_reset: true,
            })
        );
        // Truncated TCP frame rejected.
        assert_eq!(parse_openvpn_outer(&tcp_reset[..10], true), None);

        // V3 client reset (opcode=10, key_id=2 => 0x52).
        let mut v3 = [0u8; 14];
        v3[0] = 0x52;
        assert_eq!(
            parse_openvpn_outer(&v3, false),
            Some(OpenVpnFacts {
                opcode: 10,
                key_id: 2,
                is_control_reset: true,
            })
        );

        // P_DATA_V2 (opcode=9, key_id=0 => 0x48).
        let mut data_v2 = [0u8; 24];
        data_v2[0] = 0x48;
        assert_eq!(
            parse_openvpn_outer(&data_v2, false),
            Some(OpenVpnFacts {
                opcode: 9,
                key_id: 0,
                is_control_reset: false,
            })
        );

        // HTTP text whose first byte happens to shift to opcode 8 or 10 must be rejected.
        assert_eq!(
            parse_openvpn_outer(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", false),
            None
        );
        assert_eq!(
            parse_openvpn_outer(b"POST / HTTP/1.1\r\nHost: x\r\n\r\n", false),
            None
        );
        assert_eq!(parse_openvpn_outer(&[0x00; 20], false), None);
        assert_eq!(parse_openvpn_outer(&[0x58; 20], false), None);
        assert_eq!(parse_openvpn_outer(&[0x38, 0x01, 0x02], false), None);
        assert_eq!(parse_openvpn_outer(&[0x48; 10], false), None);
        assert_eq!(parse_openvpn_outer(&[0x00, 0x00, 0x38], true), None);
    }

    #[test]
    fn rejects_quic_1rtt_false_positives_and_accepts_real_openvpn_resets() {
        // Real /usr/bin/openvpn UDP P_CONTROL_HARD_RESET_CLIENT_V2 (14B) & TCP (16B).
        let real_udp = [
            0x38, 0xe3, 0x40, 0x90, 0x71, 0x2f, 0xb9, 0xa8, 0xc9, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            parse_openvpn_outer(&real_udp, false),
            Some(OpenVpnFacts {
                opcode: 7,
                key_id: 0,
                is_control_reset: true,
            })
        );
        let real_tcp = [
            0x00, 0x0e, 0x38, 0x67, 0xd3, 0x91, 0x69, 0x39, 0xbf, 0xc5, 0x94, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(
            parse_openvpn_outer(&real_tcp, true),
            Some(OpenVpnFacts {
                opcode: 7,
                key_id: 0,
                is_control_reset: true,
            })
        );

        // --tls-crypt-v2 V3 client hard reset (opcode=10, key_id=0, len >= 49, pkt_id == 1).
        let mut tc_v2_v3 = [0u8; 49];
        tc_v2_v3[0] = 0x50;
        tc_v2_v3[9..13].copy_from_slice(&[0, 0, 0, 1]);
        assert_eq!(
            parse_openvpn_outer(&tc_v2_v3, false),
            Some(OpenVpnFacts {
                opcode: 10,
                key_id: 0,
                is_control_reset: true,
            })
        );

        // QUIC 1-RTT short-header payloads (0x42 => opcode 8, 0x53 => opcode 10) with random
        // ciphertext bytes at [10..14] must NOT match OpenVPN control resets.
        let mut quic_op8 = [0xaa; 31];
        quic_op8[0] = 0x42;
        quic_op8[9] = 0x00;
        assert_eq!(parse_openvpn_outer(&quic_op8, false), None);

        let mut quic_op10 = [0xbb; 31];
        quic_op10[0] = 0x53;
        quic_op10[9] = 0x00;
        assert_eq!(parse_openvpn_outer(&quic_op10, false), None);

        let mut quic_op10_long = [0xcc; 64];
        quic_op10_long[0] = 0x50;
        quic_op10_long[9..13].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(parse_openvpn_outer(&quic_op10_long, false), None);
    }
}
