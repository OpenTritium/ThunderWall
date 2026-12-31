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
