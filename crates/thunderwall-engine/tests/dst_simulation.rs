//! Zero-dependency Deterministic Simulation Testing (DST) harness for `InspectionPipeline`.
//!
//! Uses a built-in `SplitMix64` PRNG seeded from 8 fixed seeds (or `TW_DST_SEED=0x...` to replay
//! one exact seed locally). Verifies slab bounds, zero-leak expiry drain, hot-swap stability, and
//! differential equivalence between whole-packet inspection and arbitrary TCP splitting/reordering.

pub mod support;

use std::net::Ipv4Addr;
use support::internet_checksum;
use thunderwall_common::PortRange;
use thunderwall_engine::{
    FlowInvalidation, InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport,
};
use thunderwall_policy::{
    LiveDataSetKind, LiveDataSetStore, PolicyCompiler, PolicySnapshot, RuleAction, RuleMode,
    RuleSpec,
};

const DEFAULT_SEEDS: [u64; 8] = [
    0x0123_4567_89ab_cdef,
    0xd1b5_4a32_d192_ed03,
    0x9e37_79b9_7f4a_7c15,
    0xc0ff_ee00_dead_beef,
    0x5eed_cafe_babe_0001,
    0xfeed_face_1234_5678,
    0x0f0f_f0f0_aaaa_5555,
    0x7777_8888_9999_aaaa,
];

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.range(i + 1);
            slice.swap(i, j);
        }
    }
}

fn build_tcp_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ports: (u16, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let (sp, dp) = ports;
    let ip_len = 20 + 20 + payload.len();
    let mut f = Vec::with_capacity(14 + ip_len);
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    f.extend_from_slice(&ip);

    let mut tcp = vec![0u8; 20 + payload.len()];
    tcp[0..2].copy_from_slice(&sp.to_be_bytes());
    tcp[2..4].copy_from_slice(&dp.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + tcp.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let tcp_csum = internet_checksum(&pseudo);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
    f.extend_from_slice(&tcp);
    f
}

fn build_udp_frame(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let mut f = Vec::with_capacity(14 + ip_len);
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    f.extend_from_slice(&ip);

    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&sp.to_be_bytes());
    udp[2..4].copy_from_slice(&dp.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + udp.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let udp_csum = internet_checksum(&pseudo);
    udp[6..8].copy_from_slice(&if udp_csum == 0 {
        0xffffu16.to_be_bytes()
    } else {
        udp_csum.to_be_bytes()
    });
    f.extend_from_slice(&udp);
    f
}

fn client_hello_record(sni: &str) -> Vec<u8> {
    let sb = sni.as_bytes();
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&((sb.len() + 3) as u16).to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(sb.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sb);

    let mut exts = Vec::new();
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = vec![
        1,
        0,
        ((body.len() >> 8) & 0xff) as u8,
        (body.len() & 0xff) as u8,
    ];
    hs.extend_from_slice(&body);

    let mut rec = vec![22, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn encode_qname(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn dns_query_bytes(txid: u16, qname: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&txid.to_be_bytes());
    b.extend_from_slice(&0x0100u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&[0u8; 6]);
    encode_qname(&mut b, qname);
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b
}

fn dns_response_bytes(txid: u16, qname: &str, ip: Ipv4Addr) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&txid.to_be_bytes());
    b.extend_from_slice(&0x8180u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&[0u8; 4]);
    encode_qname(&mut b, qname);
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&[0xc0, 0x0c]);
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&60u32.to_be_bytes());
    b.extend_from_slice(&4u16.to_be_bytes());
    b.extend_from_slice(&ip.octets());
    b
}

fn rule(
    priority: u32,
    id: &str,
    proto: u8,
    port: Option<u16>,
    cel: &str,
    action: RuleAction,
) -> RuleSpec {
    RuleSpec {
        priority,
        id: id.to_owned(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![proto],
        dst_ports: port.map_or_else(Vec::new, |p| vec![PortRange::single(p)]),
        cel_expr: cel.to_owned(),
        action,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn dst_policies() -> [PolicySnapshot; 3] {
    let p0 = PolicyCompiler::compile(
        &[
            rule(
                10,
                "deny-sni",
                6,
                Some(443),
                r#"tls.sni == "blocked.example""#,
                RuleAction::Drop,
            ),
            rule(
                20,
                "deny-ds",
                6,
                Some(443),
                r#"tls.sni.inDataSet("c2")"#,
                RuleAction::Drop,
            ),
            rule(
                30,
                "deny-http",
                6,
                Some(80),
                r#"http.host == "evil.example""#,
                RuleAction::Drop,
            ),
            rule(40, "deny-ssh", 6, None, "ssh.present", RuleAction::Drop),
        ],
        RuleAction::Allow,
    )
    .expect("p0");
    let p1 = PolicyCompiler::compile(
        &[
            rule(
                10,
                "deny-ja4t",
                6,
                Some(443),
                "tcp.ja4t == '64240__0_0'",
                RuleAction::Drop,
            ),
            rule(
                20,
                "allow-tls",
                6,
                Some(443),
                r#"tls.sni == "allowed.example""#,
                RuleAction::Allow,
            ),
        ],
        RuleAction::Drop,
    )
    .expect("p1");
    let p2 = PolicyCompiler::compile(
        &[
            rule(
                10,
                "deny-sni",
                6,
                Some(443),
                r#"tls.sni == "blocked.example""#,
                RuleAction::Drop,
            ),
            rule(
                20,
                "deny-ds",
                6,
                Some(443),
                r#"tls.sni.inDataSet("c2")"#,
                RuleAction::Drop,
            ),
            rule(
                30,
                "deny-dns",
                17,
                Some(53),
                r#"dns.qname == "bad.test""#,
                RuleAction::Drop,
            ),
        ],
        RuleAction::Allow,
    )
    .expect("p2");
    [p0, p1, p2]
}

fn active_seeds() -> Vec<u64> {
    if let Ok(raw) = std::env::var("TW_DST_SEED") {
        let trimmed = raw.trim();
        let parsed = trimmed
            .strip_prefix("0x")
            .map_or_else(
                || trimmed.parse::<u64>(),
                |hex| u64::from_str_radix(hex, 16),
            )
            .expect("valid TW_DST_SEED");
        vec![parsed]
    } else {
        DEFAULT_SEEDS.to_vec()
    }
}

fn assert_slab_invariants(p: &InspectionPipeline, cfg: &PipelineConfig, seed: u64, step: usize) {
    assert!(
        p.active_flows() <= cfg.flow_capacity,
        "SEED=0x{seed:016x} step={step}: active_flows {} > {}",
        p.active_flows(),
        cfg.flow_capacity
    );
    assert!(
        p.active_stage2_slots() <= cfg.stage2_capacity,
        "SEED=0x{seed:016x} step={step}: active_stage2 {} > {}",
        p.active_stage2_slots(),
        cfg.stage2_capacity
    );
    assert_eq!(
        p.free_stage2_slots() + p.active_stage2_slots(),
        cfg.stage2_capacity,
        "SEED=0x{seed:016x} step={step}: stage2 accounting mismatch"
    );
    assert!(
        p.free_reasm_pages() <= cfg.reasm_pages,
        "SEED=0x{seed:016x} step={step}: free_reasm_pages {} > {}",
        p.free_reasm_pages(),
        cfg.reasm_pages
    );
    assert!(
        p.pending_dns_len() <= cfg.pending_dns_capacity,
        "SEED=0x{seed:016x} step={step}: pending_dns_len {} > {}",
        p.pending_dns_len(),
        cfg.pending_dns_capacity
    );
}

fn inject_tls_chaos(
    rng: &mut SplitMix64,
    p: &mut InspectionPipeline,
    client: Ipv4Addr,
    server: Ipv4Addr,
    sport: u16,
    now_sec: u32,
    report: &mut PipelineReport,
) {
    let sni = match rng.range(3) {
        0 => "allowed.example",
        1 => "blocked.example",
        _ => "c2.evil.test",
    };
    let rec = client_hello_record(sni);
    let split = 1 + rng.range(rec.len().min(64));
    let (first, second) = rec.split_at(split.min(rec.len()));
    let seq = 1u32;
    let f1 = build_tcp_frame(client, server, (sport, 443), seq, 1, 0x18, first);
    if rng.range(2) == 0 {
        let _ = p.inspect_frame(&f1, now_sec, report);
    } else {
        let _ = p.inspect_ip_packet(&f1[14..], rng.range(2) == 1, now_sec, report);
    }
    if !second.is_empty() && rng.range(4) != 0 {
        if rng.range(6) == 0 {
            let mut overlap = vec![0x58; first.len().min(16)];
            overlap.extend_from_slice(second);
            let fo = build_tcp_frame(client, server, (sport, 443), seq, 1, 0x18, &overlap);
            let _ = p.inspect_frame(&fo, now_sec, report);
        } else {
            let f2 = build_tcp_frame(
                client,
                server,
                (sport, 443),
                seq + first.len() as u32,
                1,
                0x18,
                second,
            );
            let _ = p.inspect_frame(&f2, now_sec, report);
        }
    }
    if rng.range(2) == 0 {
        let ack = build_tcp_frame(
            server,
            client,
            (443, sport),
            10,
            seq + rec.len() as u32,
            0x10,
            &[],
        );
        let _ = p.inspect_frame(&ack, now_sec, report);
    }
}

fn inject_normalization_decoy(
    rng: &mut SplitMix64,
    p: &mut InspectionPipeline,
    client: Ipv4Addr,
    server: Ipv4Addr,
    sport: u16,
    now_sec: u32,
    report: &mut PipelineReport,
) {
    // Inject invalid flags or TTL=1 desync decoys; strict normalization must drop
    // them without leaking FlowSlab / Stage2Slab / ReasmSlab slots.
    let decoy = if rng.range(2) == 0 {
        build_tcp_frame(client, server, (sport, 443), 1, 0, 0x03, &[])
    } else {
        let mut f = build_tcp_frame(
            client,
            server,
            (sport, 443),
            1,
            1,
            0x18,
            &client_hello_record("allowed.example"),
        );
        f[14 + 8] = 1;
        f[14 + 10] = 0;
        f[14 + 11] = 0;
        let ip_csum = internet_checksum(&f[14..34]);
        f[14 + 10..14 + 12].copy_from_slice(&ip_csum.to_be_bytes());
        f
    };
    let out = p.inspect_frame(&decoy, now_sec, report);
    assert_eq!(out.verdict(), PacketVerdict::Drop);
}

fn inject_chaos_event(
    rng: &mut SplitMix64,
    p: &mut InspectionPipeline,
    policies: &[PolicySnapshot; 3],
    now_sec: &mut u32,
    report: &mut PipelineReport,
) {
    let client = Ipv4Addr::new(10, 0, 0, 1 + (rng.range(6) as u8));
    let server = Ipv4Addr::new(93, 184, 216, 1 + (rng.range(4) as u8));
    let sport = 40_000 + (rng.range(24) as u16);

    match rng.range(11) {
        0..=2 => inject_tls_chaos(rng, p, client, server, sport, *now_sec, report),
        3 => {
            let banner = b"SSH-2.0-OpenSSH_9.9\r\n";
            let cut = 1 + rng.range(banner.len());
            let f1 = build_tcp_frame(client, server, (sport, 2222), 1, 1, 0x18, &banner[..cut]);
            let _ = p.inspect_frame(&f1, *now_sec, report);
            if cut < banner.len() {
                let f2 = build_tcp_frame(
                    client,
                    server,
                    (sport, 2222),
                    1 + cut as u32,
                    1,
                    0x18,
                    &banner[cut..],
                );
                let _ = p.inspect_frame(&f2, *now_sec, report);
            }
        }
        4 => {
            let req = if rng.range(2) == 0 {
                b"GET /ok HTTP/1.1\r\nHost: good.example\r\n\r\n".as_slice()
            } else {
                b"GET /../etc/passwd HTTP/1.1\r\nHost: evil.example\r\n\r\n".as_slice()
            };
            let f = build_tcp_frame(client, server, (sport, 80), 1, 1, 0x18, req);
            let _ = p.inspect_frame(&f, *now_sec, report);
        }
        5 => {
            let txid = rng.next_u64() as u16;
            let name = if rng.range(2) == 0 {
                "good.test"
            } else {
                "bad.test"
            };
            let q = build_udp_frame(client, server, sport, 53, &dns_query_bytes(txid, name));
            let _ = p.inspect_frame(&q, *now_sec, report);
            let r = build_udp_frame(
                server,
                client,
                53,
                sport,
                &dns_response_bytes(txid, name, [198, 51, 100, 9].into()),
            );
            let _ = p.inspect_frame(&r, *now_sec, report);
        }
        6 => {
            let flags = match rng.range(3) {
                0 => 0x02,
                1 => 0x11,
                _ => 0x04,
            };
            let f = build_tcp_frame(client, server, (sport, 443), 1, 0, flags, &[]);
            let _ = p.inspect_frame(&f, *now_sec, report);
        }
        7 => {
            p.install_snapshot(
                p.snapshot()
                    .with_policy(policies[rng.range(policies.len())].clone()),
                FlowInvalidation::PendingAllows,
            );
        }
        8 => {
            let mut ds = LiveDataSetStore::new();
            let list = if rng.range(2) == 0 {
                vec!["c2.evil.test".to_owned()]
            } else {
                vec!["other.test".to_owned()]
            };
            ds.apply_patch("c2", LiveDataSetKind::Domain, &list, &[], true)
                .expect("patch dataset");
            p.install_snapshot(
                p.snapshot().with_datasets(ds),
                FlowInvalidation::PendingAllows,
            );
        }
        9 => inject_normalization_decoy(rng, p, client, server, sport, *now_sec, report),
        _ => {
            let _ = p.reap_expired_flows(*now_sec, 10, 8);
            let _ = p.reap_stale_stage2(*now_sec, 64);
        }
    }

    if rng.range(8) == 0 {
        *now_sec = now_sec.saturating_sub(1);
    } else {
        *now_sec = now_sec.saturating_add(rng.range(4) as u32);
    }
}

#[test]
fn dst_chaos_invariants_under_slab_pressure_hot_swaps_and_reaping() {
    let policies = dst_policies();
    let cfg = PipelineConfig {
        flow_capacity: 32,
        stage2_capacity: 8,
        reasm_pages: 16,
        max_pages_per_source: Some(4),
        pending_dns_capacity: 16,
        quic_cid_capacity: 16,
        stage2_reasm_timeout_sec: 2,
        ..PipelineConfig::default()
    };

    for seed in active_seeds() {
        let mut rng = SplitMix64::new(seed);
        let mut p = InspectionPipeline::new(policies[0].clone(), &cfg);
        let mut report = PipelineReport::default();
        let mut now_sec = 100u32;

        for step in 0..1_500 {
            inject_chaos_event(&mut rng, &mut p, &policies, &mut now_sec, &mut report);
            assert_slab_invariants(&p, &cfg, seed, step);
        }

        // Advance past all idle and pending-DNS TTLs and drain completely.
        now_sec = now_sec.saturating_add(1_000);
        for _ in 0..128 {
            if p.reap_expired_flows(now_sec, 10, 64) == 0
                && p.active_flows() == 0
                && p.pending_dns_len() == 0
            {
                break;
            }
        }
        assert_eq!(
            p.active_flows(),
            0,
            "SEED=0x{seed:016x}: leaked FlowSlab entries after drain"
        );
        assert_eq!(
            p.active_stage2_slots(),
            0,
            "SEED=0x{seed:016x}: leaked Stage2Slab entries after drain"
        );
        assert_eq!(
            p.free_stage2_slots(),
            cfg.stage2_capacity,
            "SEED=0x{seed:016x}: Stage2 free count mismatch after drain"
        );
        assert_eq!(
            p.free_reasm_pages(),
            cfg.reasm_pages,
            "SEED=0x{seed:016x}: leaked ReasmSlab pages after drain"
        );
        assert_eq!(
            p.pending_dns_len(),
            0,
            "SEED=0x{seed:016x}: leaked PendingDnsTable entries after drain"
        );
    }
}

/// Splits `payload` into random segments starting at `seq = 1`.
///
/// Segment 0 stays anchored at index 0 because bare `SYN` intentionally allocates no `Stage2`
/// slot and `ReasmStream` anchors `base_seq` on the first payload segment (pinned by
/// `thunderwall-dpi::reasm::tests::conflicting_byte_overlap_is_rejected_without_leaking_pages`).
/// All subsequent segments (and an optional duplicate retransmit of any segment, including
/// segment 0) are arbitrarily shuffled to stress out-of-order reassembly and deduplication.
fn split_payload_random(rng: &mut SplitMix64, payload: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let target_parts = (2 + rng.range(11)).min(payload.len().max(1));
    let mut cuts = Vec::with_capacity(target_parts);
    cuts.push(0usize);
    while cuts.len() < target_parts {
        let pos = 1 + rng.range(payload.len() - 1);
        if !cuts.contains(&pos) {
            cuts.push(pos);
        }
    }
    cuts.sort_unstable();
    cuts.push(payload.len());

    let mut segs = Vec::new();
    for pair in cuts.windows(2) {
        segs.push((1 + pair[0] as u32, payload[pair[0]..pair[1]].to_vec()));
    }
    if rng.range(2) == 0 && !segs.is_empty() {
        let dup = segs[rng.range(segs.len())].clone();
        segs.push(dup);
    }
    if segs.len() > 1 {
        rng.shuffle(&mut segs[1..]);
    }
    segs
}

fn check_differential_case(
    rng: &mut SplitMix64,
    policy: &PolicySnapshot,
    cfg: &PipelineConfig,
    iter: usize,
    scenario: &(u16, Vec<u8>, bool, bool),
) {
    let client = Ipv4Addr::new(10, 0, 0, 10);
    let server = Ipv4Addr::new(93, 184, 216, 34);
    let (dport, payload, expect_drop, expect_allow_offload) = scenario;
    let sport = 50_000 + (iter as u16);

    let mut ref_p = InspectionPipeline::new(policy.clone(), cfg);
    let mut ref_rep = PipelineReport::default();
    let ref_out = ref_p.inspect_frame(
        &build_tcp_frame(client, server, (sport, *dport), 1, 1, 0x18, payload),
        100,
        &mut ref_rep,
    );
    let ref_ack = ref_p.inspect_frame(
        &build_tcp_frame(
            server,
            client,
            (*dport, sport),
            10,
            1 + payload.len() as u32,
            0x10,
            &[],
        ),
        100,
        &mut ref_rep,
    );
    if *expect_drop {
        assert_eq!(ref_out.verdict(), PacketVerdict::Drop, "iter={iter}");
    } else {
        assert_eq!(ref_out.verdict(), PacketVerdict::Forward, "iter={iter}");
        if *expect_allow_offload {
            assert_eq!(
                ref_ack.offload().map(|o| o.decision().action),
                Some(RuleAction::Allow),
                "iter={iter}"
            );
        }
    }

    let mut test_p = InspectionPipeline::new(policy.clone(), cfg);
    let mut test_rep = PipelineReport::default();
    let mut saw_drop = false;
    let mut saw_allow_offload = false;
    for (seq, chunk) in split_payload_random(rng, payload) {
        let out = test_p.inspect_frame(
            &build_tcp_frame(client, server, (sport, *dport), seq, 1, 0x18, &chunk),
            100,
            &mut test_rep,
        );
        saw_drop |= out.verdict() == PacketVerdict::Drop;
        saw_allow_offload |= out
            .offload()
            .is_some_and(|o| o.decision().action == RuleAction::Allow);
    }
    let ack_out = test_p.inspect_frame(
        &build_tcp_frame(
            server,
            client,
            (*dport, sport),
            10,
            1 + payload.len() as u32,
            0x10,
            &[],
        ),
        100,
        &mut test_rep,
    );
    saw_allow_offload |= ack_out
        .offload()
        .is_some_and(|o| o.decision().action == RuleAction::Allow);

    assert_eq!(
        saw_drop, *expect_drop,
        "iter={iter} dport={dport}: differential drop mismatch"
    );
    if *expect_drop {
        assert!(
            !saw_allow_offload,
            "iter={iter} dport={dport}: dropped flow must never emit Allow offload"
        );
    } else if *expect_allow_offload {
        assert!(
            saw_allow_offload,
            "iter={iter} dport={dport}: expected Allow offload after reassembly + ACK"
        );
    }
    let _ = test_p.reap_expired_flows(2_000, 10, 64);
    assert_eq!(test_p.active_stage2_slots(), 0, "iter={iter}: Stage2 leak");
    assert_eq!(
        test_p.free_reasm_pages(),
        cfg.reasm_pages,
        "iter={iter}: Reasm leak"
    );
}

#[test]
fn dst_differential_oracle_tcp_segmentation_and_reordering_equivalence() {
    let policy = dst_policies()[0].clone();
    let cfg = PipelineConfig {
        flow_capacity: 16,
        stage2_capacity: 8,
        reasm_pages: 32,
        stage2_reasm_timeout_sec: 10,
        ..PipelineConfig::default()
    };
    let scenarios: [(u16, Vec<u8>, bool, bool); 5] = [
        (443, client_hello_record("blocked.example"), true, false),
        (443, client_hello_record("allowed.example"), false, true),
        (
            80,
            b"GET /x HTTP/1.1\r\nHost: evil.example\r\n\r\n".to_vec(),
            true,
            false,
        ),
        (
            80,
            b"GET /ok HTTP/1.1\r\nHost: safe.example\r\n\r\n".to_vec(),
            false,
            false,
        ),
        (2222, b"SSH-2.0-OpenSSH_9.9\r\n".to_vec(), true, false),
    ];

    let mut rng = SplitMix64::new(0xda7a_0001_c0de_f00d);
    for iter in 0..128 {
        check_differential_case(
            &mut rng,
            &policy,
            &cfg,
            iter,
            &scenarios[iter % scenarios.len()],
        );
    }
}

#[test]
fn split_ssh_banner_one_byte_prefix_is_dropped() {
    let policy = dst_policies()[0].clone();
    let cfg = PipelineConfig {
        flow_capacity: 16,
        stage2_capacity: 8,
        reasm_pages: 16,
        stage2_reasm_timeout_sec: 10,
        ..PipelineConfig::default()
    };
    let client = Ipv4Addr::new(10, 0, 0, 10);
    let server = Ipv4Addr::new(93, 184, 216, 34);
    let banner = b"SSH-2.0-OpenSSH_9.9\r\n";

    for (idx, cut) in [1usize, 8usize].into_iter().enumerate() {
        let mut p = InspectionPipeline::new(policy.clone(), &cfg);
        let mut rep = PipelineReport::default();
        let sport = 52_000 + idx as u16;
        let first = build_tcp_frame(client, server, (sport, 2222), 1, 1, 0x18, &banner[..cut]);
        let second = build_tcp_frame(
            client,
            server,
            (sport, 2222),
            1 + cut as u32,
            1,
            0x18,
            &banner[cut..],
        );
        let out1 = p.inspect_frame(&first, 100, &mut rep);
        assert_eq!(out1.verdict(), PacketVerdict::Forward, "cut={cut}");
        let out2 = p.inspect_frame(&second, 100, &mut rep);
        assert_eq!(out2.verdict(), PacketVerdict::Drop, "cut={cut}");
        assert_eq!(
            out2.offload().map(|o| o.decision().action),
            Some(RuleAction::Drop),
            "cut={cut}"
        );
        assert_eq!(p.active_stage2_slots(), 0, "cut={cut}: Stage2 leak");
        assert_eq!(
            p.free_reasm_pages(),
            cfg.reasm_pages,
            "cut={cut}: Reasm leak"
        );
    }
}
