use super::*;
use crate::worker::test_worker;
use std::sync::atomic::Ordering;
use tempfile::TempDir;
use thunderwall_engine::{InspectionPipeline, PipelineConfig};
use thunderwall_policy::{PolicyCompiler, load_lkg_file};

#[derive(Debug, Default)]
struct Backend {
    fail_next: bool,
    notice: Option<String>,
    evictions: Vec<(RuleAction, usize)>,
}

impl ControlBackend for Backend {
    const INVALIDATE_ON_EVICTION: FlowInvalidation = FlowInvalidation::AllAllows;

    fn evict(
        &mut self,
        active: &InspectionSnapshot,
        _now_sec: u32,
    ) -> Result<CommitReport, EvictionError> {
        self.evictions.push((
            active.policy.default_action(),
            active.datasets.total_entries(),
        ));
        if std::mem::take(&mut self.fail_next) {
            Err(EvictionError {
                progress: thunderwall_engine::EvictionReport {
                    scanned: 5,
                    matched: 4,
                    evicted: 3,
                    ..Default::default()
                },
                reason: "temporary backend failure".to_owned(),
            })
        } else {
            Ok(CommitReport {
                evicted_flows: 7,
                warnings: self.notice.take().into_iter().collect(),
            })
        }
    }
}

fn policy(action: RuleAction) -> PolicySnapshot {
    PolicyCompiler::compile(&[], action).unwrap()
}

fn gate() -> UpdateGate {
    UpdateGate::new(Duration::from_secs(2))
}

fn fixture(dir: &std::path::Path, expected: u64) -> Coordinator<Backend> {
    let initial = InspectionSnapshot::from(policy(RuleAction::Allow));
    let worker_snapshot = initial.clone();
    let worker = test_worker(0, move |mut inbox, counters| {
        let mut pipeline = InspectionPipeline::new(
            worker_snapshot,
            &PipelineConfig {
                flow_capacity: 4,
                stage2_capacity: 4,
                reasm_pages: 8,
                dns_cache_sets: 4,
                pending_dns_capacity: 4,
                quic_cid_capacity: 4,
                ..PipelineConfig::default()
            },
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while counters.snapshot_generation.load(Ordering::Acquire) < expected {
            assert!(Instant::now() < deadline);
            inbox.drain(&mut pipeline, &counters, |_| panic!("unexpected RST"));
            std::thread::yield_now();
        }
    });
    Coordinator::new(
        Backend::default(),
        vec![worker],
        initial,
        false,
        Some(dir.to_path_buf()),
    )
}

fn join(mut c: Coordinator<Backend>) {
    c.workers.pop().unwrap().join.join().unwrap().unwrap();
}

#[test]
fn failed_prepare_keeps_the_active_snapshot_and_lkg_and_never_evicts() {
    let root = TempDir::new().unwrap();
    let mut c = fixture(root.path(), 0);
    let worker = c.workers.pop().unwrap();
    worker.join.join().unwrap().unwrap();
    let error = c
        .apply_policy(policy(RuleAction::Drop), "bad".to_owned(), true, &gate(), 0)
        .unwrap_err();
    assert_eq!(error, PublishError::NoWorkers);
    assert_eq!(
        c.publisher.current().policy.default_action(),
        RuleAction::Allow
    );
    assert_eq!(c.publisher.generation(), 0);
    assert_eq!(c.backend.evictions, vec![]);
    assert!(!root.path().join("policy.lkg").exists());
}

#[test]
fn failed_eviction_is_committed_and_retried_before_any_newer_publication() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("policy.lkg");
    let mut c = fixture(root.path(), 1);
    c.backend.fail_next = true;
    let first = c
        .apply_policy(policy(RuleAction::Drop), "v1".to_owned(), true, &gate(), 0)
        .unwrap();
    assert_eq!(first.evicted_flows, 3);
    assert!(
        first
            .warnings
            .iter()
            .any(|s| s.contains("eviction pending"))
    );
    assert!(c.is_degraded());
    assert!(c.installation_pending());
    assert!(!path.exists());
    let error = c
        .apply_policy(
            policy(RuleAction::Allow),
            "v2".to_owned(),
            false,
            &gate(),
            0,
        )
        .unwrap_err();
    assert_eq!(error, PublishError::Reconciling);
    c.retry_at = Instant::now();
    c.reconcile(1);
    assert!(!c.is_degraded());
    assert_eq!(c.publisher.generation(), 1);
    assert_eq!(c.backend.evictions, [(RuleAction::Drop, 0); 2]);
    let restored = load_lkg_file(&path).unwrap();
    assert_eq!(restored.version, "v1");
    assert_eq!(restored.default_action, RuleAction::Drop);
    join(c);
}

#[test]
fn an_external_notice_does_not_defer_persistence_or_repeat_eviction() {
    let root = TempDir::new().unwrap();
    let mut c = fixture(root.path(), 1);
    c.backend.notice = Some("external update required".to_owned());
    let first = c
        .apply_policy(policy(RuleAction::Drop), "v1".to_owned(), true, &gate(), 0)
        .unwrap();
    assert_eq!(first.warnings, ["external update required"]);
    assert!(!c.is_degraded());
    assert_eq!(
        load_lkg_file(&root.path().join("policy.lkg"))
            .unwrap()
            .version,
        "v1"
    );
    c.reconcile(1);
    assert_eq!(c.backend.evictions.len(), 1);
    join(c);
}

#[test]
fn lkg_repair_persists_the_latest_commit_without_repeating_eviction() {
    let root = TempDir::new().unwrap();
    let dir = root.path().join("blocked");
    std::fs::write(&dir, "not a directory").unwrap();
    let mut c = fixture(&dir, 2);
    for (version, action) in [("one", RuleAction::Drop), ("two", RuleAction::Allow)] {
        let result = c
            .apply_policy(policy(action), version.to_owned(), true, &gate(), 1)
            .unwrap();
        assert_eq!(result.evicted_flows, 7);
        assert!(
            result
                .warnings
                .iter()
                .any(|s| s.contains("LKG save pending"))
        );
        assert!(c.is_degraded());
        assert!(!c.installation_pending());
    }
    std::fs::remove_file(&dir).unwrap();
    std::fs::create_dir(&dir).unwrap();
    c.retry_at = Instant::now();
    c.reconcile(2);
    assert!(!c.is_degraded());
    assert_eq!(c.publisher.generation(), 2);
    assert_eq!(c.backend.evictions.len(), 2);
    assert_eq!(
        load_lkg_file(&dir.join("policy.lkg")).unwrap().version,
        "two"
    );
    join(c);
}

#[test]
#[cfg(feature = "rpc")]
fn both_sources_publish_the_same_policy_dataset_pair_and_report_implicit_deletes() {
    use thunderwall_policy::{LiveDataSetKind, load_datasets_lkg_file};
    let root = TempDir::new().unwrap();
    let mut c = fixture(root.path(), 3);
    let patch = |entries: &[&str], kind, mode, evict_existing| DataSetPatch {
        payload: DataSetPatchPayload::Live(
            thunderwall_policy::LiveDataSetPatch::new(
                "custom",
                kind,
                entries.iter().copied().map(str::to_owned),
                [],
            )
            .unwrap(),
        ),
        mode,
        evict_existing,
    };
    let first = c
        .patch(
            patch(
                &["a.example", "b.example"],
                LiveDataSetKind::Domain,
                PatchMode::Merge,
                false,
            ),
            &gate(),
            1,
        )
        .unwrap();
    assert_eq!(first.applied_upserts, 2);
    let event = FileReloadEvent {
        rules: Some(
            crate::file_reload::parse_rules_file("@evict_existing true\n@default_action drop\n")
                .unwrap(),
        ),
        ..FileReloadEvent::default()
    };
    assert!(c.apply_file_reload_event(&event, 2).rules);
    let second = c
        .patch(
            patch(
                &["c.example"],
                LiveDataSetKind::Domain,
                PatchMode::Replace,
                true,
            ),
            &gate(),
            3,
        )
        .unwrap();
    assert_eq!(second.applied_upserts, 1);
    assert_eq!(second.applied_deletes, 2);
    assert_eq!(second.evicted_flows, 7);
    assert_eq!(
        c.backend.evictions,
        [(RuleAction::Drop, 2), (RuleAction::Drop, 1)]
    );
    let rejected = c
        .patch(
            patch(
                &["wrong-kind"],
                LiveDataSetKind::Ja4,
                PatchMode::Merge,
                true,
            ),
            &gate(),
            4,
        )
        .unwrap_err();
    assert_eq!(rejected.code, HookErrorCode::InvalidArgument);
    assert_eq!(c.publisher.generation(), 3);
    let stored = load_datasets_lkg_file(&root.path().join("datasets.lkg")).unwrap();
    assert_eq!(stored, c.publisher.current().datasets);
    assert!(stored.matches_domain("custom", "c.example"));
    assert_eq!(
        load_lkg_file(&root.path().join("policy.lkg"))
            .unwrap()
            .version,
        "watch-dir"
    );
    join(c);
}

#[test]
#[cfg(feature = "rpc")]
fn unsupported_stage0_patch_and_cancelled_command_leave_the_snapshot_alone() {
    let root = TempDir::new().unwrap();
    let mut c = fixture(root.path(), 0);
    let patch = DataSetPatch {
        mode: PatchMode::Merge,
        evict_existing: false,
        payload: DataSetPatchPayload::Stage0(Stage0Patch::IpTagV4 {
            upserts: vec![],
            deletes: vec![],
        }),
    };
    let err = c.patch(patch.clone(), &gate(), 0).unwrap_err();
    assert_eq!(err.code, HookErrorCode::Unimplemented);
    let err = c
        .patch(patch, &UpdateGate::new(Duration::ZERO), 0)
        .unwrap_err();
    assert_eq!(err.code, HookErrorCode::DeadlineExceeded);
    assert_eq!(c.publisher.generation(), 0);
    join(c);
}
