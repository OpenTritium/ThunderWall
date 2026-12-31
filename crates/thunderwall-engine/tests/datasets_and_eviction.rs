//! Wave 13 tests: eager TLS fingerprint extraction on empty policy and live `DOMAIN`/`JA4`
//! dataset enforcement + CEL `.inDataSet(...)` hot-swaps.

use std::num::NonZeroUsize;
use std::sync::Arc;

use thunderwall_common::hash::fnv1a_64_ascii_lower;
use thunderwall_common::{
    AllowFlowVal, BlockFlowVal, CanonicalFlowKey, FLOW_STATE_ALLOW, PortRange,
};
use thunderwall_engine::{
    AllowEntry, EvictMapOps, InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport,
    run_eviction_scan,
};
use thunderwall_io::parse::{TCP_ACK, TCP_PSH};
use thunderwall_policy::{
    LiveDataSetKind, LiveDataSetStore, PolicyCompiler, RuleAction, RuleMode, RuleSpec,
};

const CLIENT: [u8; 4] = [10, 0, 0, 10];
const SERVER: [u8; 4] = [93, 184, 216, 34];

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

#[expect(clippy::too_many_arguments)]
fn tcp_frame(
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
    let mut f = Vec::with_capacity(14 + ip_len);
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
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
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

    let mut pseudo = Vec::with_capacity(12 + tcp_len);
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

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(1);
    let len_bytes = (body.len() as u32).to_be_bytes();
    hs.extend_from_slice(&len_bytes[1..4]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.push(0x16);
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

struct FakeEvictOps {
    allows: Vec<AllowEntry>,
    evicted: Vec<CanonicalFlowKey>,
}

impl EvictMapOps for FakeEvictOps {
    fn scan_allow_batch(&mut self, cursor: u64, out: &mut [AllowEntry]) -> (u64, usize, bool) {
        if cursor != 0 {
            return (cursor, 0, true);
        }
        let n = self.allows.len().min(out.len());
        out[..n].copy_from_slice(&self.allows[..n]);
        (n as u64, n, true)
    }

    fn block_and_delete_if_gen_matches(
        &mut self,
        key: &CanonicalFlowKey,
        _expected_flow_gen: u32,
        _block: &BlockFlowVal,
    ) -> bool {
        self.evicted.push(*key);
        true
    }
}

#[test]
fn eager_tls_fingerprints_enable_retroactive_sni_eviction_on_empty_policy() {
    let empty_policy = PolicyCompiler::compile(&[], RuleAction::Allow).expect("empty policy");
    let hello = client_hello_record("retro.example");
    let pkt1 = tcp_frame(CLIENT, SERVER, 51000, 443, 1, 1, TCP_PSH | TCP_ACK, &hello);
    let pkt2 = tcp_frame(
        SERVER,
        CLIENT,
        443,
        51000,
        1,
        1 + hello.len() as u32,
        TCP_ACK,
        &[],
    );

    // Default lazy mode leaves sni_hash == 0 on an empty policy.
    let mut lazy = InspectionPipeline::new(empty_policy.clone(), &PipelineConfig::default());
    let mut report = PipelineReport::default();
    assert_eq!(
        lazy.inspect_frame(&pkt1, 1, &mut report).verdict,
        PacketVerdict::Forward
    );
    let lazy_off = lazy
        .inspect_frame(&pkt2, 2, &mut report)
        .offload
        .expect("lazy offload");
    assert_eq!(lazy_off.decision.sni_hash, 0);

    // Eager fingerprint mode captures sni_hash, etld1_hash, and ja4_hash without setting FACT_TLS.
    let cfg = PipelineConfig {
        eager_tls_fingerprints: true,
        ..PipelineConfig::default()
    };
    let mut eager = InspectionPipeline::new(empty_policy, &cfg);
    let mut report = PipelineReport::default();
    assert_eq!(
        eager.inspect_frame(&pkt1, 1, &mut report).verdict,
        PacketVerdict::Forward
    );
    let off = eager
        .inspect_frame(&pkt2, 2, &mut report)
        .offload
        .expect("eager offload");
    assert_eq!(off.decision.facts_requested, 0);
    assert_eq!(
        off.decision.sni_hash,
        fnv1a_64_ascii_lower(b"retro.example")
    );
    assert_ne!(off.decision.etld1_hash, 0);
    assert_ne!(off.decision.ja4_hash, 0);

    let block_policy = PolicyCompiler::compile(
        &[RuleSpec {
            priority: 10,
            id: "retro-block".to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![PortRange::single(443)],
            cel_expr: "tls.sni == \"retro.example\"".to_owned(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        }],
        RuleAction::Allow,
    )
    .expect("block policy");
    let mut ops = FakeEvictOps {
        allows: vec![AllowEntry {
            key: off.flow_key,
            val: AllowFlowVal {
                sni_hash: off.decision.sni_hash,
                etld1_hash: off.decision.etld1_hash,
                ja4_hash: off.decision.ja4_hash,
                flow_gen: 7,
                state: FLOW_STATE_ALLOW,
                ..AllowFlowVal::default()
            },
        }],
        evicted: Vec::new(),
    };
    let ev = run_eviction_scan(
        &block_policy,
        &mut ops,
        NonZeroUsize::new(16).unwrap(),
        10,
        60,
    );
    assert_eq!(ev.evicted, 1);
    assert_eq!(ops.evicted, vec![off.flow_key]);
}

#[test]
#[expect(clippy::too_many_lines)]
fn live_domain_and_ja4_datasets_enforce_and_hot_swap_without_recompiling_rules() {
    let empty_policy = PolicyCompiler::compile(&[], RuleAction::Allow).expect("empty");
    let mut pipeline = InspectionPipeline::new(empty_policy, &PipelineConfig::default());

    let mut ds = LiveDataSetStore::new();
    ds.apply_patch(
        "domain_deny",
        LiveDataSetKind::Domain,
        &["evil.example".to_owned(), "*.sub.bad.org".to_owned()],
        &[],
        false,
    )
    .expect("seed domain_deny");
    pipeline.replace_datasets(Arc::new(ds));

    let mut report = PipelineReport::default();
    let f_evil = tcp_frame(
        CLIENT,
        SERVER,
        52001,
        443,
        1,
        1,
        TCP_PSH | TCP_ACK,
        &client_hello_record("evil.example"),
    );
    let f_wild = tcp_frame(
        CLIENT,
        SERVER,
        52002,
        443,
        1,
        1,
        TCP_PSH | TCP_ACK,
        &client_hello_record("a.sub.bad.org"),
    );
    let f_ok = tcp_frame(
        CLIENT,
        SERVER,
        52003,
        443,
        1,
        1,
        TCP_PSH | TCP_ACK,
        &client_hello_record("ok.example"),
    );
    assert_eq!(
        pipeline.inspect_frame(&f_evil, 1, &mut report).verdict,
        PacketVerdict::Drop
    );
    assert_eq!(
        pipeline.inspect_frame(&f_wild, 1, &mut report).verdict,
        PacketVerdict::Drop
    );
    assert_eq!(
        pipeline.inspect_frame(&f_ok, 1, &mut report).verdict,
        PacketVerdict::Forward
    );

    // Extract the exact JA4 computed for our ClientHello fixture and enforce via ja4_deny.
    let mut scratch = thunderwall_dpi::parsers::tls::TlsScratch::new();
    let hello = client_hello_record("ja4check.example");
    let thunderwall_dpi::parsers::tls::TlsParseStatus::Complete(tls) =
        thunderwall_dpi::parsers::tls::parse_tls_client_hello_buffered(&hello, &mut scratch)
    else {
        panic!("expected complete ClientHello");
    };
    let ja4_str = tls.ja4.as_str().to_owned();

    let mut ds2 = LiveDataSetStore::new();
    ds2.apply_patch("ja4_deny", LiveDataSetKind::Ja4, &[ja4_str], &[], true)
        .expect("seed ja4_deny");
    pipeline.replace_datasets(Arc::new(ds2));

    let f_now_ok = tcp_frame(
        CLIENT,
        SERVER,
        52004,
        443,
        1,
        1,
        TCP_PSH | TCP_ACK,
        &client_hello_record("evil.example"),
    );
    // domain_deny was cleared, so ja4_deny catches this ClientHello either way; verify clearing lets it pass.
    assert_eq!(
        pipeline.inspect_frame(&f_now_ok, 2, &mut report).verdict,
        PacketVerdict::Drop
    );

    pipeline.replace_datasets(Arc::new(LiveDataSetStore::new()));
    let f_cleared = tcp_frame(
        CLIENT,
        SERVER,
        52005,
        443,
        1,
        1,
        TCP_PSH | TCP_ACK,
        &client_hello_record("evil.example"),
    );
    assert_eq!(
        pipeline.inspect_frame(&f_cleared, 3, &mut report).verdict,
        PacketVerdict::Forward
    );

    // Custom CEL `.inDataSet("custom_dom")` rule.
    let custom_policy = PolicyCompiler::compile(
        &[RuleSpec {
            priority: 10,
            id: "custom-ds".to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: vec![PortRange::single(443)],
            cel_expr: "tls.sni.inDataSet(\"custom_dom\")".to_owned(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        }],
        RuleAction::Allow,
    )
    .expect("custom policy");
    let mut ds3 = LiveDataSetStore::new();
    ds3.apply_patch(
        "custom_dom",
        LiveDataSetKind::Domain,
        &["custom.example".to_owned()],
        &[],
        false,
    )
    .expect("custom_dom");
    pipeline.replace_policy(custom_policy);
    pipeline.replace_datasets(Arc::new(ds3));

    let f_custom = tcp_frame(
        CLIENT,
        SERVER,
        52006,
        443,
        1,
        1,
        TCP_PSH | TCP_ACK,
        &client_hello_record("custom.example"),
    );
    assert_eq!(
        pipeline.inspect_frame(&f_custom, 4, &mut report).verdict,
        PacketVerdict::Drop
    );
    let f_other = tcp_frame(
        CLIENT,
        SERVER,
        52007,
        443,
        1,
        1,
        TCP_PSH | TCP_ACK,
        &client_hello_record("allowed.example"),
    );
    assert_eq!(
        pipeline.inspect_frame(&f_other, 4, &mut report).verdict,
        PacketVerdict::Forward
    );
}
