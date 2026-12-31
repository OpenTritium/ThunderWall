use super::*;
use crate::worker::test_worker;
use thunderwall_engine::PipelineConfig;
use thunderwall_policy::{PolicyCompiler, RuleAction};

const BUDGET: Duration = Duration::from_secs(2);
const NORMAL: FlowInvalidation = FlowInvalidation::PendingAllows;

fn snapshot(action: RuleAction) -> InspectionSnapshot {
    PolicyCompiler::compile(&[], action).unwrap().into()
}

fn pipeline() -> InspectionPipeline {
    InspectionPipeline::new(
        snapshot(RuleAction::Allow),
        &PipelineConfig {
            flow_capacity: 4,
            stage2_capacity: 4,
            reasm_pages: 8,
            dns_cache_sets: 4,
            pending_dns_capacity: 4,
            quic_cid_capacity: 4,
            ..PipelineConfig::default()
        },
    )
}

fn until(mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + BUDGET;
    while !check() {
        assert!(Instant::now() < deadline, "worker missed the test deadline");
        std::thread::yield_now();
    }
}

fn join(workers: Vec<WorkerHandle>) {
    for w in workers {
        w.join.join().unwrap().unwrap();
    }
}

#[test]
fn successful_publication_installs_the_same_index_and_dataset_on_every_worker() {
    let mut publisher = SnapshotPublisher::new(snapshot(RuleAction::Allow));
    let mut next = snapshot(RuleAction::Drop);
    next.datasets
        .apply_patch(
            "domain_deny",
            thunderwall_policy::LiveDataSetKind::Domain,
            &["deny.example".to_owned()],
            &[],
            false,
        )
        .unwrap();
    let workers: Vec<_> = (0..3)
        .map(|id| {
            let expected = next.clone();
            test_worker(id, move |mut inbox, counters| {
                let mut pipeline = pipeline();
                until(|| {
                    inbox.drain(&mut pipeline, &counters, |_| unreachable!());
                    counters.snapshot_generation.load(Ordering::Acquire) == 1
                });
                assert!(std::ptr::eq(
                    pipeline.snapshot().policy.index(),
                    expected.policy.index()
                ));
                assert!(
                    pipeline
                        .snapshot()
                        .datasets
                        .matches_domain("domain_deny", "deny.example")
                );
            })
        })
        .collect();
    let gate = UpdateGate::new(BUDGET);
    publisher.publish(&workers, next, NORMAL, &gate).unwrap();
    assert_eq!(publisher.lagging(&workers), [] as [u32; 0]);
    assert_eq!(publisher.generation(), 1);
    assert_eq!(gate.commit(), Err(PublishError::Expired));
    join(workers);
}

#[test]
fn timed_out_prepare_cannot_commit_when_the_slow_worker_resumes() {
    let (tx, rx) = mpsc::channel();
    let workers = vec![test_worker(7, move |mut inbox, counters| {
        rx.recv_timeout(BUDGET).unwrap();
        let mut pipeline = pipeline();
        inbox.drain(&mut pipeline, &counters, |_| unreachable!());
        assert!(inbox.staged.is_none());
        assert_eq!(
            pipeline.snapshot().policy.default_action(),
            RuleAction::Allow
        );
        assert_eq!(counters.snapshot_generation.load(Ordering::Acquire), 0);
    })];
    let mut publisher = SnapshotPublisher::new(snapshot(RuleAction::Allow));
    let gate = UpdateGate::new(Duration::from_millis(30));
    let err = publisher.publish(&workers, snapshot(RuleAction::Drop), NORMAL, &gate);
    assert_eq!(err, Err(PublishError::Timeout(7)));
    assert_eq!(publisher.generation(), 0);
    assert_eq!(
        publisher.current().policy.default_action(),
        RuleAction::Allow
    );
    tx.send(()).unwrap();
    join(workers);
}

#[test]
fn full_queue_cancels_all_earlier_tickets_before_their_first_drain() {
    let barrier = Arc::new(std::sync::Barrier::new(3));
    let workers: Vec<_> = (0..2)
        .map(|id| {
            let b = Arc::clone(&barrier);
            test_worker(id, move |mut inbox, counters| {
                b.wait();
                let mut p = pipeline();
                let mut resets = 0;
                inbox.drain(&mut p, &counters, |_| resets += 1);
                assert!(inbox.staged.is_none());
                assert_eq!(resets, id);
                assert_eq!(p.snapshot().policy.default_action(), RuleAction::Allow);
            })
        })
        .collect();
    let target = OverrideTarget::parse_ip("192.0.2.1").unwrap();
    workers[1]
        .ctrl_tx
        .try_send(WorkerControlMsg::InjectRst(target))
        .unwrap();
    let mut publisher = SnapshotPublisher::new(snapshot(RuleAction::Allow));
    let gate = UpdateGate::new(BUDGET);
    let result = publisher.publish(&workers, snapshot(RuleAction::Drop), NORMAL, &gate);
    barrier.wait();
    assert_eq!(result, Err(PublishError::Full(1)));
    assert_eq!(gate.commit(), Err(PublishError::Expired));
    assert_eq!(publisher.generation(), 0);
    join(workers);
}

#[test]
fn disconnected_empty_expired_and_exhausted_publications_do_not_change_the_snapshot() {
    let mut publisher = SnapshotPublisher::new(snapshot(RuleAction::Allow));
    let next = snapshot(RuleAction::Drop);
    let (tx, rx) = mpsc::channel();
    let workers = vec![test_worker(8, move |inbox, _| {
        drop(inbox);
        tx.send(()).unwrap();
    })];
    rx.recv_timeout(BUDGET).unwrap();
    assert_eq!(
        publisher.publish(&[], next.clone(), NORMAL, &UpdateGate::new(BUDGET)),
        Err(PublishError::NoWorkers)
    );
    assert_eq!(
        publisher.publish(
            &workers,
            next.clone(),
            NORMAL,
            &UpdateGate::new(Duration::ZERO)
        ),
        Err(PublishError::Expired)
    );
    assert_eq!(
        publisher.publish(&workers, next.clone(), NORMAL, &UpdateGate::new(BUDGET)),
        Err(PublishError::Disconnected(8))
    );
    publisher.generation = u64::MAX;
    assert_eq!(
        publisher.publish(&workers, next, NORMAL, &UpdateGate::new(BUDGET)),
        Err(PublishError::Exhausted)
    );
    assert_eq!(
        publisher.current().policy.default_action(),
        RuleAction::Allow
    );
    join(workers);
}

#[test]
fn a_committed_but_lagging_worker_recovers_without_republication() {
    let (resume, wait) = mpsc::channel();
    let workers = vec![test_worker(3, move |mut inbox, counters| {
        let mut p = pipeline();
        until(|| {
            inbox.drain(&mut p, &counters, |_| unreachable!());
            inbox.staged.is_some()
        });
        // Lose the installation notification without losing the committed candidate.
        let staged = inbox.staged.as_mut().unwrap();
        staged.ack = mpsc::sync_channel(1).0;
        assert_eq!(p.snapshot().policy.default_action(), RuleAction::Allow);
        wait.recv_timeout(BUDGET).unwrap();
        inbox.drain(&mut p, &counters, |_| unreachable!());
        assert_eq!(p.snapshot().policy.default_action(), RuleAction::Drop);
    })];
    let mut publisher = SnapshotPublisher::new(snapshot(RuleAction::Allow));
    publisher
        .publish(
            &workers,
            snapshot(RuleAction::Drop),
            NORMAL,
            &UpdateGate::new(BUDGET),
        )
        .unwrap();
    assert_eq!(publisher.lagging(&workers), [3]);
    assert_eq!(publisher.generation(), 1);
    assert_eq!(
        publisher.publish(
            &workers,
            snapshot(RuleAction::Allow),
            NORMAL,
            &UpdateGate::new(BUDGET)
        ),
        Err(PublishError::Behind(3))
    );
    resume.send(()).unwrap();
    until(|| publisher.lagging(&workers).is_empty());
    assert_eq!(publisher.generation(), 1);
    join(workers);
}

#[test]
fn dropping_an_uncommitted_owner_discards_an_already_prepared_candidate() {
    let (tx, rx) = mpsc::sync_channel(1);
    let mut inbox = WorkerInbox::new(rx);
    let counters = WorkerCounters::default();
    let mut p = pipeline();
    let gate = UpdateGate::new(BUDGET);
    let (ack, acks) = mpsc::sync_channel(2);
    tx.try_send(WorkerControlMsg::Prepare(StagedSnapshot {
        generation: 1,
        next: snapshot(RuleAction::Drop),
        invalidate: NORMAL,
        decision: Arc::clone(&gate.decision),
        ack,
    }))
    .unwrap();
    inbox.drain(&mut p, &counters, |_| unreachable!());
    assert_eq!(acks.try_recv().unwrap(), Ack::Ready);
    inbox.drain(&mut p, &counters, |_| unreachable!());
    assert!(inbox.staged.is_some());
    assert_eq!(p.snapshot().policy.default_action(), RuleAction::Allow);
    drop(gate);
    inbox.drain(&mut p, &counters, |_| unreachable!());
    assert!(inbox.staged.is_none());
    assert_eq!(counters.snapshot_generation.load(Ordering::Acquire), 0);
    assert_eq!(p.snapshot().policy.default_action(), RuleAction::Allow);
}
