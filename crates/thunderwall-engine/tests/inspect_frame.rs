//! Live-path contract of `Phase0Pipeline::inspect_frame`: per-frame verdict + L0 offload hint.

use thunderwall_common::CanonicalFlowKey;
use thunderwall_engine::{PacketVerdict, Phase0Pipeline, PipelineConfig, PipelineReport};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < bytes.len() {
        sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    if i < bytes.len() {
        sum += u32::from(bytes[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

const CLIENT: [u8; 4] = [10, 0, 0, 10];
const SERVER: [u8; 4] = [93, 184, 216, 34];

fn tcp_frame(
    src: [u8; 4],
    dst: [u8; 4],
    sp: u16,
    dp: u16,
    seq: u32,
    payload: &[u8],
    corrupt_csum: bool,
) -> Vec<u8> {
    let ip_len = 20 + 20 + payload.len();
    let mut f = Vec::new();
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let c = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&ip);
    let tcp_len = 20 + payload.len();
    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&sp.to_be_bytes());
    tcp[2..4].copy_from_slice(&dp.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x18;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src);
    pseudo.extend_from_slice(&dst);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let mut csum = internet_checksum(&pseudo);
    if corrupt_csum {
        csum ^= 0xffff;
    }
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(&tcp);
    f
}

fn arp_frame() -> Vec<u8> {
    let mut f = vec![0xff; 6];
    f.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    f.extend_from_slice(&0x0806u16.to_be_bytes());
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.extend_from_slice(&[6, 4]);
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    f.extend_from_slice(&[10, 0, 0, 9]);
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&[10, 0, 0, 1]);
    f.resize(60, 0);
    f
}

fn client_hello_record(sni: &str) -> Vec<u8> {
    let mut sni_body = Vec::new();
    sni_body.extend_from_slice(&((1 + 2 + sni.len()) as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(sni.as_bytes());
    let mut exts = Vec::new();
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_body);
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&0x0304u16.to_be_bytes());
    let mut ch = Vec::new();
    ch.extend_from_slice(&0x0303u16.to_be_bytes());
    ch.extend_from_slice(&[0x22; 32]);
    ch.push(0);
    ch.extend_from_slice(&2u16.to_be_bytes());
    ch.extend_from_slice(&0x1301u16.to_be_bytes());
    ch.push(1);
    ch.push(0);
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);
    let mut hs = vec![0x01];
    let len = ch.len();
    hs.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    hs.extend_from_slice(&ch);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn spec(id: &str, dst_port: u16, proto: u8, cel: &str, mode: RuleMode) -> RuleSpec {
    RuleSpec {
        priority: 10,
        id: id.to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![proto],
        dst_ports: vec![(dst_port, dst_port)],
        cel_expr: cel.to_string(),
        action: RuleAction::Drop,
        mode,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn pipeline(rules: &[RuleSpec]) -> Phase0Pipeline {
    let policy = PolicyCompiler::compile(rules, RuleAction::Allow).expect("compile");
    Phase0Pipeline::new(policy, &PipelineConfig::default())
}

fn key(sp: u16, dp: u16) -> CanonicalFlowKey {
    CanonicalFlowKey::from_ipv4(CLIENT, SERVER, sp, dp, 6, 0).0
}

#[test]
fn denied_sni_drops_and_offloads_block_then_later_packets_drop_without_reoffload() {
    let mut p = pipeline(&[spec(
        "deny",
        443,
        6,
        "tls.sni == 'blocked.example'",
        RuleMode::Enforce,
    )]);
    let mut rep = PipelineReport::default();
    let hello = client_hello_record("blocked.example");

    let out = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50000, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out.verdict, PacketVerdict::Drop);
    let off = out.offload.expect("first decision must request L0 offload");
    assert_eq!(off.action, RuleAction::Drop);
    assert_eq!(off.flow_key, key(50000, 443));

    // Retransmission on the decided flow: still dropped by L1, but no second offload.
    let out2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50000, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out2.verdict, PacketVerdict::Drop);
    assert!(out2.offload.is_none());
}

#[expect(clippy::too_many_arguments)]
fn tcp_ack_frame(
    src: [u8; 4],
    dst: [u8; 4],
    sp: u16,
    dp: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let ip_len = 20 + 20 + payload.len();
    let mut f = Vec::new();
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let c = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&ip);
    let tcp_len = 20 + payload.len();
    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&sp.to_be_bytes());
    tcp[2..4].copy_from_slice(&dp.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src);
    pseudo.extend_from_slice(&dst);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let csum = internet_checksum(&pseudo);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(&tcp);
    f
}

#[test]
fn allowed_flow_forwards_and_offloads_allow_once() {
    let mut p = pipeline(&[spec(
        "deny",
        443,
        6,
        "tls.sni == 'blocked.example'",
        RuleMode::Enforce,
    )]);
    let mut rep = PipelineReport::default();
    let hello = client_hello_record("allowed.example");
    // Initiating packet must forward WITHOUT offloading until the peer confirms.
    let out = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50001, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out.verdict, PacketVerdict::Forward);
    assert!(out.offload.is_none());

    let confirm = p.inspect_frame(
        &tcp_ack_frame(
            SERVER,
            CLIENT,
            443,
            50001,
            10,
            1 + hello.len() as u32,
            0x10,
            b"",
        ),
        100,
        &mut rep,
    );
    assert_eq!(confirm.verdict, PacketVerdict::Forward);
    assert_eq!(confirm.offload.expect("offload").action, RuleAction::Allow);

    // Subsequent packet after confirmation must not emit a second offload.
    let after = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            50001,
            443,
            1 + hello.len() as u32,
            b"data",
            false,
        ),
        100,
        &mut rep,
    );
    assert_eq!(after.verdict, PacketVerdict::Forward);
    assert!(after.offload.is_none());

    // Port 80 never matches the 443-only rule: allowed after peer ACK confirms.
    let req = b"GET / HTTP/1.1\r\n\r\n";
    let out80 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50002, 80, 1, req, false),
        100,
        &mut rep,
    );
    assert_eq!(out80.verdict, PacketVerdict::Forward);
    assert!(out80.offload.is_none());

    let confirm80 = p.inspect_frame(
        &tcp_ack_frame(
            SERVER,
            CLIENT,
            80,
            50002,
            10,
            1 + req.len() as u32,
            0x10,
            b"",
        ),
        100,
        &mut rep,
    );
    assert_eq!(confirm80.verdict, PacketVerdict::Forward);
    assert_eq!(
        confirm80.offload.expect("offload").action,
        RuleAction::Allow
    );
}

#[test]
fn tls_client_hello_split_across_tcp_segments_forwards_first_then_drops_on_completion() {
    let mut p = pipeline(&[spec(
        "deny",
        443,
        6,
        "tls.sni == 'blocked.example'",
        RuleMode::Enforce,
    )]);
    let mut rep = PipelineReport::default();
    let rec = client_hello_record("blocked.example");
    let split = rec
        .windows(b"blocked.example".len())
        .position(|w| w == b"blocked.example")
        .unwrap()
        + 4; // mid-SNI
    let out1 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50003, 443, 1, &rec[..split], false),
        100,
        &mut rep,
    );
    assert_eq!(
        out1.verdict,
        PacketVerdict::Forward,
        "undecided handshake prefix must pass"
    );
    assert!(
        out1.offload.is_none(),
        "no offload before a decision exists"
    );

    let out2 = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            50003,
            443,
            1 + split as u32,
            &rec[split..],
            false,
        ),
        100,
        &mut rep,
    );
    assert_eq!(out2.verdict, PacketVerdict::Drop);
    assert_eq!(out2.offload.expect("offload").action, RuleAction::Drop);
}

#[test]
fn shadow_mode_drop_rule_forwards_and_never_offloads() {
    let mut p = pipeline(&[spec(
        "shadow",
        443,
        6,
        "tls.sni == 'blocked.example'",
        RuleMode::Shadow,
    )]);
    let mut rep = PipelineReport::default();
    let hello = client_hello_record("blocked.example");
    let out = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50004, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out.verdict, PacketVerdict::Forward);
    assert!(out.offload.is_none());
    assert_eq!(rep.decisions.len(), 1, "shadow decision is still reported");
    // Next packet of the same flow stays forwarded.
    let out2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50004, 443, 1, &hello, false),
        100,
        &mut rep,
    );
    assert_eq!(out2.verdict, PacketVerdict::Forward);
}

#[test]
fn malformed_and_bad_checksum_drop_but_arp_forwards() {
    let mut p = pipeline(&[]);
    let mut rep = PipelineReport::default();
    assert_eq!(
        p.inspect_frame(&[0xaa; 5], 1, &mut rep).verdict,
        PacketVerdict::Drop
    );
    assert_eq!(rep.dropped_malformed, 1);
    let bad = tcp_frame(CLIENT, SERVER, 1, 2, 1, b"x", true);
    assert_eq!(
        p.inspect_frame(&bad, 1, &mut rep).verdict,
        PacketVerdict::Drop
    );
    assert_eq!(rep.dropped_bad_csum, 1);
    assert_eq!(
        p.inspect_frame(&arp_frame(), 1, &mut rep).verdict,
        PacketVerdict::Forward
    );
    assert_eq!(rep.arp_frames, 1);
    assert_eq!(rep.total_packets, 3);
}

#[test]
fn ssh_banner_rule_drops_via_tunnel_parser_on_live_path() {
    let mut p = pipeline(&[spec("no-ssh", 22, 6, "ssh.present", RuleMode::Enforce)]);
    let mut rep = PipelineReport::default();
    let out = p.inspect_frame(
        &tcp_frame(
            CLIENT,
            SERVER,
            50005,
            22,
            1,
            b"SSH-2.0-OpenSSH_9.6\r\n",
            false,
        ),
        100,
        &mut rep,
    );
    assert_eq!(out.verdict, PacketVerdict::Drop);
    assert_eq!(out.offload.expect("offload").action, RuleAction::Drop);
    // Non-SSH bytes on port 22 do not match and are allowed.
    let out2 = p.inspect_frame(
        &tcp_frame(CLIENT, SERVER, 50006, 22, 1, b"hello world\r\n", false),
        100,
        &mut rep,
    );
    assert_eq!(out2.verdict, PacketVerdict::Forward);
}
