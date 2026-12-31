//! Wave 5 Slice A tests:
//! - P0.1: bidirectional peer confirmation before offloading TCP `ALLOW` to L0
//! - P0.2: never offload plaintext `http.*` flows to L0 `ALLOW_FLOW_MAP` (keep-alive inspection)

pub mod support;

use std::net::Ipv4Addr;
use support::quic::{crypto_frame, seal_initial_packet};
use support::{client_hello_record, tcp_frame, udp_frame};
use thunderwall_common::{CanonicalFlowKey, PortRange, TcpFlags};
use thunderwall_dpi::QuicVersion;
use thunderwall_engine::{InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

use support::{CLIENT, SERVER};
const HIGH_CLIENT: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);
const LOW_SERVER: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 1);

fn seal_quic_initial(sni: &str) -> Vec<u8> {
    let hs = support::client_hello_handshake(sni, 0x22);
    let frames = crypto_frame(0, &hs);
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let scid = [0x01, 0x02, 0x03, 0x04];
    seal_initial_packet(QuicVersion::V1, &dcid, &scid, 1, 2, &frames)
}

fn rule(id: &str, dst_port: u16, proto: u8, cel: &str) -> RuleSpec {
    RuleSpec {
        priority: 10,
        id: id.to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![proto],
        dst_ports: vec![PortRange::single(dst_port)],
        cel_expr: cel.to_string(),
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn pipeline(rules: &[RuleSpec], config: &PipelineConfig) -> InspectionPipeline {
    let policy = PolicyCompiler::compile(rules, RuleAction::Allow).expect("compile");
    InspectionPipeline::new(policy, config)
}

#[test]
#[expect(clippy::too_many_lines)]
fn tcp_allow_requires_peer_ack_before_single_offload() {
    let mut p = pipeline(
        &[rule("deny", 443, 6, "tls.sni == 'blocked.example'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::recording();
    let hello = client_hello_record("allowed.example");
    let expected_ack = 1u32.wrapping_add(hello.len() as u32);
    let flow_key = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 51001, 443, 6, 0).0;

    // 1. Single-direction ClientHello must forward without offloading.
    let out1 = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            51001,
            443,
            1,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello,
        ),
        10,
        &mut rep,
    );
    assert_eq!(out1.verdict(), PacketVerdict::Forward);
    assert!(out1.offload().is_none());
    assert_eq!(rep.decisions().len(), 1);

    // 2. Duplicate/spoofed client packet must never self-confirm.
    let dup = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            51001,
            443,
            1,
            expected_ack.wrapping_add(100),
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello,
        ),
        10,
        &mut rep,
    );
    assert_eq!(dup.verdict(), PacketVerdict::Forward);
    assert!(dup.offload().is_none());

    // 3. Peer empty ACK strictly below expected_ack must not confirm.
    let short_ack = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            51001,
            100,
            expected_ack - 1,
            TcpFlags::ACK,
            b"",
        ),
        10,
        &mut rep,
    );
    assert_eq!(short_ack.verdict(), PacketVerdict::Forward);
    assert!(short_ack.offload().is_none());

    // 4. Peer RST (empty or carrying payload) must never confirm ALLOW offload.
    let rst_ack = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            51001,
            100,
            expected_ack,
            TcpFlags::RST.with(TcpFlags::ACK),
            b"",
        ),
        10,
        &mut rep,
    );
    assert_eq!(rst_ack.verdict(), PacketVerdict::Forward);
    assert!(rst_ack.offload().is_none());

    let rst_payload = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            51001,
            100,
            expected_ack,
            TcpFlags::RST.with(TcpFlags::ACK),
            b"reset",
        ),
        10,
        &mut rep,
    );
    assert_eq!(rst_payload.verdict(), PacketVerdict::Forward);
    assert!(rst_payload.offload().is_none());

    // 5. Peer empty ACK covering expected_ack confirms and emits offload once.
    let confirm = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            51001,
            100,
            expected_ack,
            TcpFlags::ACK,
            b"",
        ),
        10,
        &mut rep,
    );
    assert_eq!(confirm.verdict(), PacketVerdict::Forward);
    let off = confirm
        .offload()
        .expect("peer ACK must trigger ALLOW offload");
    assert_eq!(off.decision().action, RuleAction::Allow);
    assert_eq!(off.decision().flow_key, flow_key);
    assert_ne!(off.decision().sni_hash, 0);
    assert_eq!(
        rep.decisions().len(),
        1,
        "confirming ACK must not duplicate decision"
    );

    // 6. Subsequent packets on confirmed flow emit no second offload.
    let after = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            51001,
            100,
            expected_ack,
            TcpFlags::ACK,
            b"",
        ),
        10,
        &mut rep,
    );
    assert_eq!(after.verdict(), PacketVerdict::Forward);
    assert!(after.offload().is_none());
}

#[test]
#[expect(clippy::too_many_lines)]
fn tcp_allow_confirms_on_server_payload_and_seq_wraparound() {
    let mut p = pipeline(
        &[rule("deny", 443, 6, "tls.sni == 'blocked.example'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();
    let hello = client_hello_record("allowed.example");
    let start_seq = u32::MAX - 10;
    let expected_ack = start_seq.wrapping_add(hello.len() as u32);
    assert!(expected_ack < start_seq, "test must wrap past u32::MAX");

    // Flow A: wraparound confirmed by ServerHello (non-empty reverse payload).
    let out1 = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            51002,
            443,
            start_seq,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello,
        ),
        20,
        &mut rep,
    );
    assert_eq!(out1.verdict(), PacketVerdict::Forward);
    assert!(out1.offload().is_none());

    // Pre-wraparound ACK must NOT confirm.
    let pre_wrap = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            51002,
            500,
            u32::MAX - 5,
            TcpFlags::ACK,
            b"",
        ),
        20,
        &mut rep,
    );
    assert!(pre_wrap.offload().is_none());

    let server_hello = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            51002,
            500,
            expected_ack,
            TcpFlags::PSH.with(TcpFlags::ACK),
            b"\x16\x03\x03\x00\x04test",
        ),
        20,
        &mut rep,
    );
    assert_eq!(server_hello.verdict(), PacketVerdict::Forward);
    assert_eq!(
        server_hello
            .offload()
            .expect("ServerHello confirms")
            .decision()
            .action,
        RuleAction::Allow
    );
    let next = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            51002,
            443,
            expected_ack,
            509,
            TcpFlags::PSH.with(TcpFlags::ACK),
            b"app",
        ),
        20,
        &mut rep,
    );
    assert!(next.offload().is_none());

    // Flow B: initiator has is_forward == false (HIGH_CLIENT > LOW_SERVER) + wraparound empty ACK.
    let out_rev = p.inspect_frame(
        &tcp_frame(
            HIGH_CLIENT,
            LOW_SERVER,
            51003,
            443,
            start_seq,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello,
        ),
        20,
        &mut rep,
    );
    assert!(out_rev.offload().is_none());
    let wrong_ack = p.inspect_frame(
        &tcp_frame(
            LOW_SERVER,
            HIGH_CLIENT,
            443,
            51003,
            700,
            expected_ack.wrapping_sub(1),
            TcpFlags::ACK,
            b"",
        ),
        20,
        &mut rep,
    );
    assert!(wrong_ack.offload().is_none());
    let confirm_rev = p.inspect_frame(
        &tcp_frame(
            LOW_SERVER,
            HIGH_CLIENT,
            443,
            51003,
            700,
            expected_ack,
            TcpFlags::ACK,
            b"",
        ),
        20,
        &mut rep,
    );
    assert_eq!(
        confirm_rev
            .offload()
            .expect("wrapped ACK confirms")
            .decision()
            .action,
        RuleAction::Allow
    );
}

#[test]
fn enforced_drop_offloads_immediately_without_peer_confirmation() {
    let mut p = pipeline(
        &[rule("deny", 443, 6, "tls.sni == 'blocked.example'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();
    let hello = client_hello_record("blocked.example");

    let out = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            51004,
            443,
            1,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello,
        ),
        30,
        &mut rep,
    );
    assert_eq!(out.verdict(), PacketVerdict::Drop);
    assert_eq!(
        out.offload()
            .expect("immediate block offload")
            .decision()
            .action,
        RuleAction::Drop
    );

    let out2 = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            51004,
            443,
            1,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &hello,
        ),
        30,
        &mut rep,
    );
    assert_eq!(out2.verdict(), PacketVerdict::Drop);
    assert!(out2.offload().is_none());
}

#[test]
#[expect(clippy::too_many_lines)]
fn http1_keepalive_never_offloads_allow_and_drops_admin_request_two() {
    let mut p = pipeline(
        &[rule("deny-admin", 80, 6, "http.uri == '/admin'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();

    let req1 = b"GET /ok HTTP/1.1\r\nHost: ex\r\n\r\n";
    let seq1 = 1u32;
    let out1 = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52001,
            80,
            seq1,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            req1,
        ),
        40,
        &mut rep,
    );
    assert_eq!(out1.verdict(), PacketVerdict::Forward);
    assert!(
        out1.offload().is_none(),
        "HTTP keep-alive must never offload"
    );

    let seq2 = seq1.wrapping_add(req1.len() as u32);
    // Peer empty ACK and HTTP response must never trigger ALLOW offload.
    let ack1 = p.inspect_frame(
        &tcp_frame(SERVER, CLIENT, 80, 52001, 10, seq2, TcpFlags::ACK, b""),
        40,
        &mut rep,
    );
    assert_eq!(ack1.verdict(), PacketVerdict::Forward);
    assert!(ack1.offload().is_none());

    let resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let out_resp = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            80,
            52001,
            10,
            seq2,
            TcpFlags::PSH.with(TcpFlags::ACK),
            resp1,
        ),
        40,
        &mut rep,
    );
    assert_eq!(out_resp.verdict(), PacketVerdict::Forward);
    assert!(out_resp.offload().is_none());

    // Non-HTTP body bytes between keep-alive requests pass without false drop or offload.
    let non_http = b"body-fragment";
    let out_body = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52001,
            80,
            seq2,
            10 + resp1.len() as u32,
            TcpFlags::PSH.with(TcpFlags::ACK),
            non_http,
        ),
        40,
        &mut rep,
    );
    assert_eq!(out_body.verdict(), PacketVerdict::Forward);
    assert!(out_body.offload().is_none());

    // Request #2 (/admin) on the same flow drops and offloads Block immediately.
    let seq3 = seq2.wrapping_add(non_http.len() as u32);
    let req2 = b"GET /admin HTTP/1.1\r\nHost: ex\r\n\r\n";
    let split = 7usize;
    let req2_head = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52001,
            80,
            seq3,
            10 + resp1.len() as u32,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &req2[..split],
        ),
        40,
        &mut rep,
    );
    assert_eq!(req2_head.verdict(), PacketVerdict::Forward);
    assert!(req2_head.offload().is_none());

    let req2_tail = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52001,
            80,
            seq3.wrapping_add(split as u32),
            10 + resp1.len() as u32,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &req2[split..],
        ),
        40,
        &mut rep,
    );
    assert_eq!(req2_tail.verdict(), PacketVerdict::Drop);
    assert_eq!(
        req2_tail
            .offload()
            .expect("Request #2 drop must offload Block")
            .decision()
            .action,
        RuleAction::Drop
    );

    // Retransmission stays dropped without re-offloading.
    let retrans = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            52001,
            80,
            seq3,
            10 + resp1.len() as u32,
            TcpFlags::PSH.with(TcpFlags::ACK),
            req2,
        ),
        40,
        &mut rep,
    );
    assert_eq!(retrans.verdict(), PacketVerdict::Drop);
    assert!(retrans.offload().is_none());

    // Also verify reversed canonical direction (HIGH_CLIENT > LOW_SERVER).
    let rev_out1 = p.inspect_frame(
        &tcp_frame(
            HIGH_CLIENT,
            LOW_SERVER,
            52002,
            80,
            1,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            req1,
        ),
        41,
        &mut rep,
    );
    assert_eq!(rev_out1.verdict(), PacketVerdict::Forward);
    assert!(rev_out1.offload().is_none());
    let rev_ack = p.inspect_frame(
        &tcp_frame(
            LOW_SERVER,
            HIGH_CLIENT,
            80,
            52002,
            1,
            1 + req1.len() as u32,
            TcpFlags::ACK,
            b"",
        ),
        41,
        &mut rep,
    );
    assert!(rev_ack.offload().is_none());
    let rev_out2 = p.inspect_frame(
        &tcp_frame(
            HIGH_CLIENT,
            LOW_SERVER,
            52002,
            80,
            1 + req1.len() as u32,
            1,
            TcpFlags::PSH.with(TcpFlags::ACK),
            req2,
        ),
        41,
        &mut rep,
    );
    assert_eq!(rev_out2.verdict(), PacketVerdict::Drop);
    assert_eq!(
        rev_out2
            .offload()
            .expect("reversed keep-alive drop")
            .decision()
            .action,
        RuleAction::Drop
    );
}

#[test]
#[expect(clippy::too_many_lines)]
fn reset_flow_and_lru_eviction_clear_pending_allow_state() {
    // Part A: explicit reset_flow clears pending confirmation.
    let mut p = pipeline(
        &[rule("deny", 443, 6, "tls.sni == 'blocked.example'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::default();
    let allowed = client_hello_record("allowed.example");
    let blocked = client_hello_record("blocked.example");
    let key_a = CanonicalFlowKey::from_ipv4(CLIENT, SERVER, 53001, 443, 6, 0).0;

    let out = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            53001,
            443,
            1,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &allowed,
        ),
        50,
        &mut rep,
    );
    assert!(out.offload().is_none());
    assert!(p.reset_flow(&key_a));

    let ghost_ack = p.inspect_frame(
        &tcp_frame(
            SERVER,
            CLIENT,
            443,
            53001,
            10,
            1 + allowed.len() as u32,
            TcpFlags::ACK,
            b"",
        ),
        50,
        &mut rep,
    );
    assert_eq!(ghost_ack.verdict(), PacketVerdict::Forward);
    assert!(
        ghost_ack.offload().is_none(),
        "reset flow must not ghost-offload"
    );

    let reuse = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            53001,
            443,
            1,
            0,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &blocked,
        ),
        51,
        &mut rep,
    );
    assert_eq!(reuse.verdict(), PacketVerdict::Drop);
    assert_eq!(
        reuse.offload().expect("reuse drop").decision().action,
        RuleAction::Drop
    );

    // Part B: FlowSlab LRU eviction clears victim's PendingAllow slot.
    let cfg = PipelineConfig {
        flow_capacity: 2,
        stage2_capacity: 4,
        ..PipelineConfig::default()
    };
    let mut small = pipeline(
        &[rule("deny", 443, 6, "tls.sni == 'blocked.example'")],
        &cfg,
    );
    let mut rep2 = PipelineReport::default();
    let ack = 1 + allowed.len() as u32;

    assert!(
        small
            .inspect_frame(
                &tcp_frame(
                    CLIENT,
                    SERVER,
                    53010,
                    443,
                    1,
                    0,
                    TcpFlags::PSH.with(TcpFlags::ACK),
                    &allowed
                ),
                60,
                &mut rep2,
            )
            .offload()
            .is_none()
    );
    assert!(
        small
            .inspect_frame(
                &tcp_frame(
                    CLIENT,
                    SERVER,
                    53011,
                    443,
                    1,
                    0,
                    TcpFlags::PSH.with(TcpFlags::ACK),
                    &allowed
                ),
                61,
                &mut rep2,
            )
            .offload()
            .is_none()
    );
    // Inserting flow 53012 evicts LRU flow 53010.
    assert!(
        small
            .inspect_frame(
                &tcp_frame(
                    CLIENT,
                    SERVER,
                    53012,
                    443,
                    1,
                    0,
                    TcpFlags::PSH.with(TcpFlags::ACK),
                    &allowed
                ),
                62,
                &mut rep2,
            )
            .offload()
            .is_none()
    );
    assert_eq!(rep2.flow_evictions, 1);

    // Evicted flow 53010 ACK must not confirm or offload.
    assert!(
        small
            .inspect_frame(
                &tcp_frame(SERVER, CLIENT, 443, 53010, 10, ack, TcpFlags::ACK, b""),
                63,
                &mut rep2,
            )
            .offload()
            .is_none()
    );
    // Live flow 53011 ACK must still confirm and offload ALLOW.
    let live_confirm = small.inspect_frame(
        &tcp_frame(SERVER, CLIENT, 443, 53011, 10, ack, TcpFlags::ACK, b""),
        63,
        &mut rep2,
    );
    assert_eq!(
        live_confirm
            .offload()
            .expect("live flow confirms")
            .decision()
            .action,
        RuleAction::Allow
    );
}

#[test]
fn quic_initial_requires_server_confirmation_and_pure_l4_udp_stays_stateless() {
    let mut p = pipeline(
        &[rule("deny-quic", 443, 17, "tls.sni == 'blocked.example'")],
        &PipelineConfig::default(),
    );
    let mut rep = PipelineReport::recording();

    // Pure L3/L4 UDP outside port 443 stays out of FlowSlab (preserving wave4 stateless contract).
    let udp_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 54001, 9999, b"hello"),
        70,
        &mut rep,
    );
    assert_eq!(udp_out.verdict(), PacketVerdict::Forward);
    assert!(udp_out.offload().is_none());
    assert_eq!(p.active_flows(), 0);
    let decisions_before_quic = rep.decisions().len();

    // Unilateral QUIC v1 Client Initial must forward without offloading until server confirms.
    let client_scid = [0x01, 0x02, 0x03, 0x04];
    let server_scid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let quic_pkt = seal_quic_initial("allowed.example");
    let quic_out = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 54002, 443, &quic_pkt),
        70,
        &mut rep,
    );
    assert_eq!(quic_out.verdict(), PacketVerdict::Forward);
    assert!(quic_out.offload().is_none());
    assert_eq!(rep.decisions().len(), decisions_before_quic + 1);

    // Duplicate Client Initial must never self-confirm.
    let dup = p.inspect_frame(
        &udp_frame(CLIENT, SERVER, 54002, 443, &quic_pkt),
        70,
        &mut rep,
    );
    assert_eq!(dup.verdict(), PacketVerdict::Forward);
    assert!(dup.offload().is_none());

    // Server Retry must not confirm.
    let mut retry = vec![0xf0];
    retry.extend_from_slice(&QuicVersion::V1.as_u32().to_be_bytes());
    retry.push(client_scid.len() as u8);
    retry.extend_from_slice(&client_scid);
    retry.push(server_scid.len() as u8);
    retry.extend_from_slice(&server_scid);
    retry.resize(retry.len() + 16, 0xaa);
    assert!(
        p.inspect_frame(&udp_frame(SERVER, CLIENT, 443, 54002, &retry), 70, &mut rep)
            .offload()
            .is_none()
    );

    // Server Initial with wrong version or wrong DCID must not confirm.
    let wrong_ver = seal_initial_packet(QuicVersion::V2, &client_scid, &server_scid, 1, 2, &[0x01]);
    assert!(
        p.inspect_frame(
            &udp_frame(SERVER, CLIENT, 443, 54002, &wrong_ver),
            70,
            &mut rep
        )
        .offload()
        .is_none()
    );
    let wrong_dcid = seal_initial_packet(
        QuicVersion::V1,
        &[0x99, 0x99, 0x99, 0x99],
        &server_scid,
        1,
        2,
        &[0x01],
    );
    assert!(
        p.inspect_frame(
            &udp_frame(SERVER, CLIENT, 443, 54002, &wrong_dcid),
            70,
            &mut rep
        )
        .offload()
        .is_none()
    );

    // Matching Server Initial confirms and offloads ALLOW exactly once.
    let server_init =
        seal_initial_packet(QuicVersion::V1, &client_scid, &server_scid, 1, 2, &[0x01]);
    let confirm = p.inspect_frame(
        &udp_frame(SERVER, CLIENT, 443, 54002, &server_init),
        70,
        &mut rep,
    );
    assert_eq!(confirm.verdict(), PacketVerdict::Forward);
    let off = confirm.offload().expect("QUIC server confirm offload");
    assert_eq!(off.decision().action, RuleAction::Allow);
    assert_ne!(off.decision().sni_hash, 0);
    assert_eq!(rep.decisions().len(), decisions_before_quic + 1);

    // Subsequent packet emits no second offload.
    let after = p.inspect_frame(
        &udp_frame(SERVER, CLIENT, 443, 54002, &server_init),
        70,
        &mut rep,
    );
    assert_eq!(after.verdict(), PacketVerdict::Forward);
    assert!(after.offload().is_none());
}
