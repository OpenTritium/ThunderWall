//! Wave 13 tests: eager TLS fingerprint extraction on empty policy and live `DOMAIN`/`JA4`
//! dataset enforcement + CEL `.inDataSet(...)` hot-swaps.

pub mod support;

use std::num::NonZeroUsize;
use support::tcp_frame;

use thunderwall_common::TcpFlags;
use thunderwall_common::hash::fnv1a_64_ascii_lower;
use thunderwall_common::{AllowFlowState, AllowFlowVal, BlockFlowVal, CanonicalFlowKey, PortRange};
use thunderwall_engine::{
    AllowEntry, EvictMapOps, FlowInvalidation, InspectionPipeline, InspectionSnapshot,
    PacketVerdict, PipelineConfig, PipelineReport, run_eviction_scan,
};
use thunderwall_policy::{
    LiveDataSetKind, LiveDataSetStore, PolicyCompiler, RuleAction, RuleMode, RuleSpec,
};

use support::{CLIENT, SERVER};

fn client_hello_record(sni: &str) -> Vec<u8> {
    support::client_hello_record_with_random(sni, 0x42)
}

struct FakeEvictOps {
    allows: Vec<AllowEntry>,
    evicted: Vec<CanonicalFlowKey>,
}

impl EvictMapOps for FakeEvictOps {
    fn scan_allow_batch(
        &mut self,
        cursor: u64,
        out: &mut [AllowEntry],
    ) -> Result<thunderwall_engine::ScanBatch, String> {
        if cursor != 0 {
            return Ok(thunderwall_engine::ScanBatch {
                written: 0,
                next: None,
            });
        }
        let n = self.allows.len().min(out.len());
        out[..n].copy_from_slice(&self.allows[..n]);
        Ok(thunderwall_engine::ScanBatch {
            written: n,
            next: None,
        })
    }

    fn block_and_delete_if_gen_matches(
        &mut self,
        key: &CanonicalFlowKey,
        _expected_flow_gen: u32,
        _block: &BlockFlowVal,
    ) -> Result<bool, String> {
        self.evicted.push(*key);
        Ok(true)
    }
}

#[test]
fn eager_tls_fingerprints_enable_retroactive_sni_eviction_on_empty_policy() {
    let empty_policy = PolicyCompiler::compile(&[], RuleAction::Allow).expect("empty policy");
    let hello = client_hello_record("retro.example");
    let pkt1 = tcp_frame(
        CLIENT,
        SERVER,
        51000,
        443,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        &hello,
    );
    let pkt2 = tcp_frame(
        SERVER,
        CLIENT,
        443,
        51000,
        1,
        1 + hello.len() as u32,
        TcpFlags::ACK,
        &[],
    );

    // Default lazy mode leaves sni_hash == 0 on an empty policy.
    let mut lazy = InspectionPipeline::new(empty_policy.clone(), &PipelineConfig::default());
    let mut report = PipelineReport::default();
    assert_eq!(
        lazy.inspect_frame(&pkt1, 1, &mut report).verdict(),
        PacketVerdict::Forward
    );
    let lazy_off = lazy
        .inspect_frame(&pkt2, 2, &mut report)
        .offload()
        .copied()
        .expect("lazy offload");
    assert_eq!(lazy_off.decision().sni_hash, 0);

    // Eager fingerprint mode captures sni_hash, etld1_hash, and ja4_hash without setting FactMask::TLS.
    let cfg = PipelineConfig {
        eager_tls_fingerprints: true,
        ..PipelineConfig::default()
    };
    let mut eager = InspectionPipeline::new(empty_policy, &cfg);
    let mut report = PipelineReport::default();
    assert_eq!(
        eager.inspect_frame(&pkt1, 1, &mut report).verdict(),
        PacketVerdict::Forward
    );
    let off = eager
        .inspect_frame(&pkt2, 2, &mut report)
        .offload()
        .copied()
        .expect("eager offload");
    assert!(off.decision().facts_requested.is_empty());
    assert_eq!(
        off.decision().sni_hash,
        fnv1a_64_ascii_lower(b"retro.example")
    );
    assert_ne!(off.decision().etld1_hash, 0);
    assert_ne!(off.decision().ja4_hash, 0);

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
            key: off.decision().flow_key,
            val: AllowFlowVal {
                sni_hash: off.decision().sni_hash,
                etld1_hash: off.decision().etld1_hash,
                ja4_hash: off.decision().ja4_hash,
                flow_gen: 7,
                state: AllowFlowState::ALLOW,
                ..AllowFlowVal::default()
            },
        }],
        evicted: Vec::new(),
    };
    let ev = run_eviction_scan(
        &InspectionSnapshot::from(block_policy),
        &mut ops,
        NonZeroUsize::new(16).unwrap(),
        10,
        60,
    )
    .unwrap();
    assert_eq!(ev.evicted, 1);
    assert_eq!(ops.evicted, vec![off.decision().flow_key]);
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
    pipeline.install_snapshot(
        pipeline.snapshot().with_datasets(ds),
        FlowInvalidation::PendingAllows,
    );

    let mut report = PipelineReport::default();
    let f_evil = tcp_frame(
        CLIENT,
        SERVER,
        52001,
        443,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        &client_hello_record("evil.example"),
    );
    let f_wild = tcp_frame(
        CLIENT,
        SERVER,
        52002,
        443,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        &client_hello_record("a.sub.bad.org"),
    );
    let f_ok = tcp_frame(
        CLIENT,
        SERVER,
        52003,
        443,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        &client_hello_record("ok.example"),
    );
    assert_eq!(
        pipeline.inspect_frame(&f_evil, 1, &mut report).verdict(),
        PacketVerdict::Drop
    );
    assert_eq!(
        pipeline.inspect_frame(&f_wild, 1, &mut report).verdict(),
        PacketVerdict::Drop
    );
    assert_eq!(
        pipeline.inspect_frame(&f_ok, 1, &mut report).verdict(),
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
    pipeline.install_snapshot(
        pipeline.snapshot().with_datasets(ds2),
        FlowInvalidation::PendingAllows,
    );

    let f_now_ok = tcp_frame(
        CLIENT,
        SERVER,
        52004,
        443,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        &client_hello_record("evil.example"),
    );
    // domain_deny was cleared, so ja4_deny catches this ClientHello either way; verify clearing lets it pass.
    assert_eq!(
        pipeline.inspect_frame(&f_now_ok, 2, &mut report).verdict(),
        PacketVerdict::Drop
    );

    pipeline.install_snapshot(
        pipeline.snapshot().with_datasets(LiveDataSetStore::new()),
        FlowInvalidation::PendingAllows,
    );
    let f_cleared = tcp_frame(
        CLIENT,
        SERVER,
        52005,
        443,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        &client_hello_record("evil.example"),
    );
    assert_eq!(
        pipeline.inspect_frame(&f_cleared, 3, &mut report).verdict(),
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
    pipeline.install_snapshot(
        InspectionSnapshot::new(custom_policy, ds3),
        FlowInvalidation::PendingAllows,
    );

    let f_custom = tcp_frame(
        CLIENT,
        SERVER,
        52006,
        443,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        &client_hello_record("custom.example"),
    );
    assert_eq!(
        pipeline.inspect_frame(&f_custom, 4, &mut report).verdict(),
        PacketVerdict::Drop
    );
    let f_other = tcp_frame(
        CLIENT,
        SERVER,
        52007,
        443,
        1,
        1,
        TcpFlags::PSH.with(TcpFlags::ACK),
        &client_hello_record("allowed.example"),
    );
    assert_eq!(
        pipeline.inspect_frame(&f_other, 4, &mut report).verdict(),
        PacketVerdict::Forward
    );
}

fn pipeline_with_domain_deny(
    expression: &str,
    action: RuleAction,
    mode: RuleMode,
    default: RuleAction,
) -> InspectionPipeline {
    let rule = RuleSpec {
        priority: 1,
        id: "https".to_owned(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos: vec![6],
        dst_ports: vec![PortRange::single(443)],
        cel_expr: expression.to_owned(),
        action,
        mode,
        max_packets: 16,
        max_bytes: 16_384,
    };
    let mut ds = LiveDataSetStore::new();
    ds.apply_patch(
        "domain_deny",
        LiveDataSetKind::Domain,
        &["evil.example".to_owned()],
        &[],
        true,
    )
    .unwrap();
    let policy = PolicyCompiler::compile(&[rule], default).unwrap();
    InspectionPipeline::new(
        InspectionSnapshot::from(policy).with_datasets(ds),
        &PipelineConfig::default(),
    )
}

#[test]
fn shadow_drop_does_not_mask_an_enforced_dataset_decision() {
    let mut pipe =
        pipeline_with_domain_deny("", RuleAction::Drop, RuleMode::Shadow, RuleAction::Allow);
    let mut report = PipelineReport::default();
    for (port, sni, verdict, mode, rule_id) in [
        (
            52001,
            "good.example",
            PacketVerdict::Forward,
            RuleMode::Shadow,
            Some(0),
        ),
        (
            52002,
            "evil.example",
            PacketVerdict::Drop,
            RuleMode::Enforce,
            None,
        ),
    ] {
        let frame = tcp_frame(
            CLIENT,
            SERVER,
            port,
            443,
            1,
            1,
            TcpFlags::PSH.with(TcpFlags::ACK),
            &client_hello_record(sni),
        );
        let outcome = pipe.inspect_frame(&frame, 1, &mut report);
        assert_eq!(outcome.verdict(), verdict, "{sni}");
        let decision = outcome.decision().unwrap();
        assert_eq!(
            (decision.mode, decision.matched_rule_index),
            (mode, rule_id)
        );
    }
}

#[test]
fn partial_tls_waits_for_the_deny_set_even_after_a_non_tls_match() {
    let mut pipe =
        pipeline_with_domain_deny("", RuleAction::Allow, RuleMode::Enforce, RuleAction::Allow);
    let mut report = PipelineReport::default();
    let hello = client_hello_record("evil.example");
    for (port, split) in [(52101, 1), (52102, 4), (52103, 25)] {
        let segment = |seq, payload: &[u8]| {
            tcp_frame(
                CLIENT,
                SERVER,
                port,
                443,
                seq,
                1,
                TcpFlags::PSH.with(TcpFlags::ACK),
                payload,
            )
        };
        let prefix = pipe.inspect_frame(&segment(1, &hello[..split]), 1, &mut report);
        assert!(prefix.decision().is_none(), "split at {split}");
        let complete =
            pipe.inspect_frame(&segment(1 + split as u32, &hello[split..]), 2, &mut report);
        assert_eq!(complete.verdict(), PacketVerdict::Drop);
        assert_eq!(complete.decision().unwrap().matched_rule_index, None);
    }
}

#[test]
fn confirmed_dataset_drop_precedes_unrelated_pending_plugin() {
    use thunderwall_dpi::{AppPluginDispatcher, AppPluginFacts, AppPluginInput, AppPluginStatus};

    #[derive(Debug)]
    struct PendingPlugin;

    impl AppPluginDispatcher for PendingPlugin {
        fn inspect_packet(
            &mut self,
            _: Option<usize>,
            _: &AppPluginInput,
            _: &[u8],
        ) -> (AppPluginStatus, AppPluginFacts) {
            (AppPluginStatus::NeedMore, AppPluginFacts::default())
        }
        fn reset_flow(&mut self, _: usize) {}
    }

    for default in [RuleAction::Allow, RuleAction::Drop] {
        let mut pipe = pipeline_with_domain_deny(
            "plugin.matched",
            RuleAction::Allow,
            RuleMode::Enforce,
            default,
        );
        pipe.set_plugin_dispatcher(Some(Box::new(PendingPlugin)));
        let mut report = PipelineReport::default();
        let mut inspect = |port, sni: &str| {
            let frame = tcp_frame(
                CLIENT,
                SERVER,
                port,
                443,
                1,
                1,
                TcpFlags::PSH.with(TcpFlags::ACK),
                &client_hello_record(sni),
            );
            pipe.inspect_frame(&frame, 1, &mut report)
        };
        assert!(inspect(52201, "good.example").decision().is_none());
        let blocked = inspect(52202, "evil.example");
        assert_eq!(blocked.verdict(), PacketVerdict::Drop);
        let decision = blocked.decision().unwrap();
        assert_eq!(
            (decision.mode, decision.matched_rule_index),
            (RuleMode::Enforce, None)
        );
    }
}
