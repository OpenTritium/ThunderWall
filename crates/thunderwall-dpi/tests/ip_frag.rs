use thunderwall_common::{IpProto, wire::IPV6_HDR_LEN};
use thunderwall_dpi::{FragAddrs, FragError, FragInput, FragKey, FragStatus, IpFragReasm, Ipv6FragHeaders};

fn v4_key(ident: u16) -> FragKey {
    FragKey::ipv4([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), ident, IpProto::UDP, 0)
}

fn v6_key(ident: u32) -> FragKey {
    FragKey::ipv6(
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1].into(),
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2].into(),
        ident,
        10,
    )
}

fn frag(key: FragKey, offset: u16, mf: bool, payload: &[u8], now_ms: u64) -> FragInput<'_> {
    FragInput { key, frag_offset_bytes: offset, ipv6_headers: None, more_fragments: mf, payload, now_ms }
}

#[test]
fn defaults_match_spec() {
    let reasm = IpFragReasm::new();
    assert_eq!(reasm.max_datagrams(), 64);
    assert_eq!(reasm.max_datagram_bytes(), 16_384);
    assert_eq!(reasm.timeout_ms(), 50);
    assert_eq!(reasm.active_datagrams(), 0);
}

#[test]
fn ipv4_in_order_two_fragments() {
    let mut reasm = IpFragReasm::new();
    let mut out = [0u8; 64];
    let key = v4_key(0x1111);

    assert_eq!(reasm.push(frag(key, 0, true, b"ABCDEFGH", 10), &mut out), FragStatus::Pending);
    assert_eq!(reasm.active_datagrams(), 1);

    assert_eq!(reasm.push(frag(key, 8, false, b"ijklm", 12), &mut out), FragStatus::Complete { key, len: 13 });
    assert_eq!(&out[..13], b"ABCDEFGHijklm");
    assert_eq!(reasm.active_datagrams(), 0);
}

#[test]
fn ipv4_out_of_order_three_fragments() {
    let mut reasm = IpFragReasm::new();
    let mut out = [0u8; 64];
    let key = v4_key(0x2222);

    assert_eq!(reasm.push(frag(key, 16, false, b"qrstu", 100), &mut out), FragStatus::Pending);
    assert_eq!(reasm.push(frag(key, 0, true, b"abcdefgh", 101), &mut out), FragStatus::Pending);
    assert_eq!(reasm.active_datagrams(), 1);

    assert_eq!(reasm.push(frag(key, 8, true, b"ijklmnop", 102), &mut out), FragStatus::Complete { key, len: 21 });
    assert_eq!(&out[..21], b"abcdefghijklmnopqrstu");
    assert_eq!(reasm.active_datagrams(), 0);
}

#[test]
fn atomic_fragment_completes_without_consuming_slot() {
    let mut reasm = IpFragReasm::with_config(1, 128, 50);
    let mut out = [0u8; 64];

    // Occupy the single slot with an incomplete datagram.
    let active_key = v4_key(0x01);
    assert_eq!(reasm.push(frag(active_key, 0, true, b"12345678", 10), &mut out), FragStatus::Pending);
    assert_eq!(reasm.active_datagrams(), 1);

    // An atomic fragment (offset=0, MF=false) completes cleanly even when the table is full.
    let atomic_key = v4_key(0x02);
    assert_eq!(
        reasm.push(frag(atomic_key, 0, false, b"solo!", 11), &mut out),
        FragStatus::Complete { key: atomic_key, len: 5 }
    );
    assert_eq!(&out[..5], b"solo!");
    assert_eq!(reasm.active_datagrams(), 1);
}

#[test]
fn ipv6_headers_share_the_payload_budget_in_either_arrival_order() {
    let key = v6_key(7);
    let mut headers = [0; IPV6_HDR_LEN + 8];
    headers[0] = 0x60;
    headers[6] = IpProto::HOPOPT.raw();
    headers[IPV6_HDR_LEN] = IpProto::FRAGMENT.raw();
    let prefix = Ipv6FragHeaders { bytes: &headers, next_header_offset: IPV6_HDR_LEN, next_header: IpProto::UDP };
    let first = FragInput { ipv6_headers: Some(prefix), ..frag(key, 0, true, b"abcdefgh", 1) };
    let last = frag(key, 8, false, b"ijklmnop", 1);
    let mut out = [0; IPV6_HDR_LEN + 24];
    for [a, b] in [[first, last], [last, first]] {
        let mut small = IpFragReasm::with_config(1, 23, 50);
        assert_eq!(small.push(a, &mut out), FragStatus::Pending);
        assert_eq!(small.push(b, &mut out), FragStatus::Rejected(FragError::TooLarge));
        assert_eq!(small.active_datagrams(), 0);

        let mut exact = IpFragReasm::with_config(1, 24, 50);
        assert_eq!(exact.push(a, &mut out), FragStatus::Pending);
        assert_eq!(exact.push(b, &mut out), FragStatus::Complete { key, len: out.len() });
        assert_eq!(&out[4..6], &24u16.to_be_bytes());
        assert_eq!(out[IPV6_HDR_LEN], IpProto::UDP.raw());
        assert_eq!(&out[headers.len()..], b"abcdefghijklmnop");
    }
}

#[test]
fn ipv6_atomic_with_matching_id_preserves_the_pending_datagram() {
    let mut reasm = IpFragReasm::with_config(1, 16, 50);
    let key = v6_key(42);
    let mut out = [0; IPV6_HDR_LEN + 16];
    assert_eq!(reasm.push(frag(key, 0, true, b"abcdefgh", 1), &mut out), FragStatus::Pending);
    let mut headers = [0; IPV6_HDR_LEN];
    headers[0] = 0x60;
    headers[6] = IpProto::FRAGMENT.raw();
    let prefix = Ipv6FragHeaders { bytes: &headers, next_header_offset: 6, next_header: IpProto::UDP };
    let atomic = FragInput { ipv6_headers: Some(prefix), ..frag(key, 0, false, b"separate", 2) };
    assert_eq!(reasm.push(atomic, &mut out), FragStatus::Complete { key, len: IPV6_HDR_LEN + 8 });
    assert_eq!(&out[4..6], &8u16.to_be_bytes());
    assert_eq!(out[6], IpProto::UDP.raw());
    assert_eq!(&out[IPV6_HDR_LEN..IPV6_HDR_LEN + 8], b"separate");
    assert_eq!(reasm.active_datagrams(), 1);
    assert_eq!(reasm.push(frag(key, 8, false, b"ijklmnop", 3), &mut out), FragStatus::Complete { key, len: 16 });
    assert_eq!(&out[..16], b"abcdefghijklmnop");
}

#[test]
fn ipv6_32bit_ident_distinguishes_upper_16_bits() {
    let mut reasm = IpFragReasm::new();
    let mut out = [0u8; 64];
    let key_a = v6_key(0x0001_ABCD);
    let key_b = v6_key(0x0002_ABCD);

    assert_eq!(reasm.push(frag(key_a, 0, true, b"AAAAAAAA", 10), &mut out), FragStatus::Pending);
    assert_eq!(reasm.push(frag(key_b, 0, true, b"BBBBBBBB", 10), &mut out), FragStatus::Pending);
    assert_eq!(reasm.active_datagrams(), 2);

    assert_eq!(reasm.push(frag(key_b, 8, false, b"bbbbb", 11), &mut out), FragStatus::Complete { key: key_b, len: 13 });
    assert_eq!(&out[..13], b"BBBBBBBBbbbbb");
    assert_eq!(reasm.active_datagrams(), 1);

    assert_eq!(reasm.push(frag(key_a, 8, false, b"aaaaa", 12), &mut out), FragStatus::Complete { key: key_a, len: 13 });
    assert_eq!(&out[..13], b"AAAAAAAAaaaaa");
    assert_eq!(reasm.active_datagrams(), 0);
}

#[test]
fn benign_duplicate_identical_fragment_does_not_double_count() {
    let mut reasm = IpFragReasm::new();
    let mut out = [0u8; 64];
    let key = v4_key(0x3333);

    assert_eq!(reasm.push(frag(key, 0, true, b"01234567", 10), &mut out), FragStatus::Pending);
    // Exact duplicate must not advance byte coverage.
    assert_eq!(reasm.push(frag(key, 0, true, b"01234567", 11), &mut out), FragStatus::Pending);
    // Terminal fragment leaves [8..16] missing; must still be Pending.
    assert_eq!(reasm.push(frag(key, 16, false, b"ABCDEFGH", 12), &mut out), FragStatus::Pending);
    // Partially overlapping identical fragment fills [8..16] and overlaps [0..8] + [16..24].
    assert_eq!(
        reasm.push(frag(key, 0, true, b"0123456789abcdef", 13), &mut out),
        FragStatus::Complete { key, len: 24 }
    );
    assert_eq!(&out[..24], b"0123456789abcdefABCDEFGH");
    assert_eq!(reasm.active_datagrams(), 0);
}

#[test]
fn overlapping_fragment_bridges_multiple_gaps_across_bitmap_words() {
    let data: [u8; 211] = core::array::from_fn(|i| i as u8);
    let mut out = [0; 211];
    let mut reasm = IpFragReasm::with_config(1, data.len(), 50);
    let key = v4_key(0x3334);

    // Reuse the same slot after a conflict in the already received suffix.
    for conflict in [true, false] {
        assert_eq!(reasm.push(frag(key, 0, true, &data[..72], 1), &mut out), FragStatus::Pending);
        assert_eq!(reasm.push(frag(key, 136, false, &data[136..], 2), &mut out), FragStatus::Pending);
        assert_eq!(reasm.push(frag(key, 8, true, &data[8..72], 3), &mut out), FragStatus::Pending);
        assert_eq!(reasm.push(frag(key, 96, true, &data[96..104], 4), &mut out), FragStatus::Pending);
        assert_eq!(reasm.push(frag(key, 112, true, &data[112..120], 5), &mut out), FragStatus::Pending);

        let mut bridge = data[56..152].to_vec();
        if conflict {
            bridge[144 - 56] ^= 1;
        }
        let status = reasm.push(frag(key, 56, true, &bridge, 6), &mut out);
        if conflict {
            assert_eq!(status, FragStatus::Rejected(FragError::OverlapDetected));
        } else {
            assert_eq!(status, FragStatus::Complete { key, len: data.len() });
            assert_eq!(out, data);
        }
        assert_eq!(reasm.active_datagrams(), 0);
    }
}

#[test]
fn conflicting_byte_overlap_drops_slot_and_rejects() {
    let mut reasm = IpFragReasm::new();
    let mut out = [0u8; 64];
    let key = v4_key(0x4444);

    assert_eq!(reasm.push(frag(key, 0, true, b"0123456789abcdef", 10), &mut out), FragStatus::Pending);
    assert_eq!(reasm.active_datagrams(), 1);

    // One-byte difference at offset 15.
    assert_eq!(
        reasm.push(frag(key, 8, false, b"89abcdeX", 11), &mut out),
        FragStatus::Rejected(FragError::OverlapDetected)
    );
    assert_eq!(reasm.active_datagrams(), 0);
}

#[test]
fn conflicting_terminal_length_and_past_end_fragment_rejected() {
    let mut reasm = IpFragReasm::new();
    let mut out = [0u8; 64];

    // Case 1: two MF=false fragments with different total lengths.
    let key_a = v4_key(0x5001);
    assert_eq!(reasm.push(frag(key_a, 16, false, b"1234", 10), &mut out), FragStatus::Pending);
    assert_eq!(
        reasm.push(frag(key_a, 24, false, b"5678", 11), &mut out),
        FragStatus::Rejected(FragError::OverlapDetected)
    );
    assert_eq!(reasm.active_datagrams(), 0);

    // Case 2: fragment extending past previously recorded total_len.
    let key_b = v4_key(0x5002);
    assert_eq!(reasm.push(frag(key_b, 8, false, b"1234", 10), &mut out), FragStatus::Pending);
    assert_eq!(
        reasm.push(frag(key_b, 16, true, b"abcdefgh", 11), &mut out),
        FragStatus::Rejected(FragError::OverlapDetected)
    );
    assert_eq!(reasm.active_datagrams(), 0);

    // Case 3: MF=false declaring total_len shorter than an already buffered fragment.
    let key_c = v4_key(0x5003);
    assert_eq!(reasm.push(frag(key_c, 16, true, b"abcdefgh", 10), &mut out), FragStatus::Pending);
    assert_eq!(
        reasm.push(frag(key_c, 0, false, b"12345678", 11), &mut out),
        FragStatus::Rejected(FragError::OverlapDetected)
    );
    assert_eq!(reasm.active_datagrams(), 0);
}

#[test]
fn alignment_empty_and_size_bounds_rejected() {
    let mut reasm = IpFragReasm::with_config(4, 32, 50);
    let mut out = [0u8; 64];
    let key = v4_key(0x6666);

    // Non-8-byte-aligned offset.
    assert_eq!(
        reasm.push(frag(key, 4, true, b"12345678", 10), &mut out),
        FragStatus::Rejected(FragError::InvalidOffset)
    );
    // Non-8-byte-aligned payload when MF=true.
    assert_eq!(
        reasm.push(frag(key, 0, true, b"1234567", 10), &mut out),
        FragStatus::Rejected(FragError::InvalidOffset)
    );
    // Empty payload.
    assert_eq!(reasm.push(frag(key, 0, false, b"", 10), &mut out), FragStatus::Rejected(FragError::Malformed));
    // Typed FragAddrs keeps IPv4 and IPv6 shapes distinct and prevents mismatched versions.
    assert_eq!(key.ip_version(), thunderwall_common::IpVersion::V4);
    assert_eq!(
        key.addrs,
        FragAddrs::V4 { src: [10, 0, 0, 1].into(), dst: [10, 0, 0, 2].into(), ident: 0x6666, proto: IpProto::UDP }
    );
    let k6 = v6_key(0x0001_6666);
    assert_eq!(k6.ip_version(), thunderwall_common::IpVersion::V6);
    assert!(matches!(k6.addrs, FragAddrs::V6 { ident: 0x0001_6666, .. }));
    assert_ne!(key, k6);
    // Exceeds configured max_datagram_bytes (32).
    assert_eq!(reasm.push(frag(key, 32, false, b"1", 10), &mut out), FragStatus::Rejected(FragError::TooLarge));
    // Exceeds IPv4/IPv6 maximum (65_535).
    let mut max_reasm = IpFragReasm::with_config(2, 65_535, 50);
    assert_eq!(
        max_reasm.push(frag(key, 65_528, false, b"12345678", 10), &mut out),
        FragStatus::Rejected(FragError::TooLarge)
    );
    assert_eq!(reasm.active_datagrams(), 0);
    assert_eq!(max_reasm.active_datagrams(), 0);
}

#[test]
fn timeout_expiry_and_reap_expired() {
    let mut reasm = IpFragReasm::new();
    let mut out = [0u8; 64];
    let key = v4_key(0x7001);

    assert_eq!(reasm.push(frag(key, 0, true, b"12345678", 100), &mut out), FragStatus::Pending);
    // At exactly +50ms the slot is still live.
    assert_eq!(reasm.reap_expired(150), 0);
    assert_eq!(reasm.active_datagrams(), 1);

    // At +51ms the matching slot expires and push returns TimedOut.
    assert_eq!(reasm.push(frag(key, 8, false, b"90", 151), &mut out), FragStatus::Rejected(FragError::TimedOut));
    assert_eq!(reasm.active_datagrams(), 0);

    // Periodic reap_expired reclaims stale slots and leaves live ones intact.
    let stale_a = v4_key(0x7002);
    let stale_b = v4_key(0x7003);
    let fresh = v4_key(0x7004);
    assert_eq!(reasm.push(frag(stale_a, 0, true, b"aaaaaaaa", 200), &mut out), FragStatus::Pending);
    assert_eq!(reasm.push(frag(stale_b, 0, true, b"bbbbbbbb", 210), &mut out), FragStatus::Pending);
    assert_eq!(reasm.push(frag(fresh, 0, true, b"cccccccc", 250), &mut out), FragStatus::Pending);
    assert_eq!(reasm.reap_expired(261), 2);
    assert_eq!(reasm.active_datagrams(), 1);
    assert_eq!(reasm.push(frag(fresh, 8, false, b"dd", 262), &mut out), FragStatus::Complete { key: fresh, len: 10 });
    assert_eq!(&out[..10], b"ccccccccdd");
}

#[test]
fn table_full_rejects_third_flow_without_evicting_live_flows() {
    let mut reasm = IpFragReasm::with_config(2, 128, 50);
    let mut out = [0u8; 64];
    let k1 = v4_key(0x8001);
    let k2 = v4_key(0x8002);
    let k3 = v4_key(0x8003);

    assert_eq!(reasm.push(frag(k1, 0, true, b"11111111", 10), &mut out), FragStatus::Pending);
    assert_eq!(reasm.push(frag(k2, 0, true, b"22222222", 11), &mut out), FragStatus::Pending);
    assert_eq!(reasm.active_datagrams(), 2);

    assert_eq!(reasm.push(frag(k3, 0, true, b"33333333", 12), &mut out), FragStatus::Rejected(FragError::TableFull));
    assert_eq!(reasm.active_datagrams(), 2);

    // First two live flows remain intact and complete cleanly.
    assert_eq!(reasm.push(frag(k1, 8, false, b"AA", 13), &mut out), FragStatus::Complete { key: k1, len: 10 });
    assert_eq!(&out[..10], b"11111111AA");
    assert_eq!(reasm.push(frag(k2, 8, false, b"BB", 14), &mut out), FragStatus::Complete { key: k2, len: 10 });
    assert_eq!(&out[..10], b"22222222BB");
    assert_eq!(reasm.active_datagrams(), 0);
}

#[test]
fn expired_slot_is_reclaimed_before_table_full_check() {
    let mut reasm = IpFragReasm::with_config(1, 128, 50);
    let mut out = [0u8; 64];
    let old_key = v4_key(0x8101);
    let new_key = v4_key(0x8102);

    assert_eq!(reasm.push(frag(old_key, 0, true, b"oooooooo", 10), &mut out), FragStatus::Pending);
    assert_eq!(reasm.push(frag(new_key, 0, true, b"nnnnnnnn", 61), &mut out), FragStatus::Pending);
    assert_eq!(reasm.active_datagrams(), 1);
    assert_eq!(
        reasm.push(frag(new_key, 8, false, b"!!", 62), &mut out),
        FragStatus::Complete { key: new_key, len: 10 }
    );
    assert_eq!(&out[..10], b"nnnnnnnn!!");
}

#[test]
fn out_buf_too_small_keeps_slot_for_retry() {
    let mut reasm = IpFragReasm::new();
    let mut small = [0u8; 8];
    let mut big = [0u8; 32];
    let key = v4_key(0x9001);

    assert_eq!(reasm.push(frag(key, 0, true, b"ABCDEFGH", 10), &mut small), FragStatus::Pending);
    assert_eq!(
        reasm.push(frag(key, 8, false, b"ijkl", 11), &mut small),
        FragStatus::Rejected(FragError::OutBufTooSmall)
    );
    assert_eq!(reasm.active_datagrams(), 1);

    // Retry with a sufficient buffer succeeds without losing buffered bytes.
    assert_eq!(reasm.push(frag(key, 8, false, b"ijkl", 12), &mut big), FragStatus::Complete { key, len: 12 });
    assert_eq!(&big[..12], b"ABCDEFGHijkl");
    assert_eq!(reasm.active_datagrams(), 0);

    // Atomic fragment with too-small output buffer also rejects cleanly.
    let atomic_key = v4_key(0x9002);
    assert_eq!(
        reasm.push(frag(atomic_key, 0, false, b"123456789", 13), &mut small),
        FragStatus::Rejected(FragError::OutBufTooSmall)
    );
    assert_eq!(reasm.active_datagrams(), 0);
}
