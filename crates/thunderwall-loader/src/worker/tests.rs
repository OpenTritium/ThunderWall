use std::ffi::OsStr;

use thunderwall_common::checksum::{ipv4_pseudo_sum, ones_complement_checksum};
use thunderwall_common::{IpProto, MonotonicNs};

use crate::rst_inject::RstMetaCache;

use super::shared::{observe_rst_if_enabled, parse_trace_packets_flag};

fn build_valid_tcp_v4_frame() -> Vec<u8> {
    tcp_frame(false, &[])
}

fn tcp_frame(reverse: bool, payload: &[u8]) -> Vec<u8> {
    let src_ip = [10, 0, 0, 1];
    let dst_ip = [10, 0, 0, 2];
    let (src_ip, dst_ip, sport, dport) = if reverse {
        (dst_ip, src_ip, 443u16, 12345u16)
    } else {
        (src_ip, dst_ip, 12345, 443)
    };
    let mut frame = Vec::with_capacity(54 + payload.len());
    frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x01, 0x02]);
    frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x01, 0x01]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let mut tcp = vec![0u8; 20];
    tcp.extend_from_slice(payload);
    tcp[0..2].copy_from_slice(&sport.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
    tcp[8..12].copy_from_slice(&2u32.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x10;
    let pseudo = ipv4_pseudo_sum(
        src_ip.into(),
        dst_ip.into(),
        IpProto::TCP.raw(),
        tcp.len() as u32,
    );
    let tcp_csum = ones_complement_checksum(pseudo, &tcp);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = IpProto::TCP.raw();
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = ones_complement_checksum(0, &ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&tcp);
    frame
}

#[test]
fn parse_trace_packets_flag_matches_only_one() {
    assert!(!parse_trace_packets_flag(None));
    assert!(!parse_trace_packets_flag(Some(OsStr::new(""))));
    assert!(!parse_trace_packets_flag(Some(OsStr::new("0"))));
    assert!(!parse_trace_packets_flag(Some(OsStr::new("true"))));
    assert!(!parse_trace_packets_flag(Some(OsStr::new("1 "))));
    assert!(parse_trace_packets_flag(Some(OsStr::new("1"))));
}

#[test]
fn observe_rst_gated_by_send_rst_or_rpc_feature() {
    let frame = build_valid_tcp_v4_frame();
    let mut cache_disabled = RstMetaCache::new(16);
    let disabled = observe_rst_if_enabled(false, &mut cache_disabled, &frame, Some(true));
    assert_eq!(disabled.is_some(), cfg!(feature = "rpc"));

    let mut cache_enabled = RstMetaCache::new(16);
    let enabled = observe_rst_if_enabled(true, &mut cache_enabled, &frame, Some(true));
    assert!(enabled.is_some());
}

#[test]
fn joined_totals_include_the_last_worker_publication() {
    use super::{WorkerCounters, WorkerHandle, WorkerTotals, join_workers};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, mpsc};

    let (ctrl_tx, rx) = mpsc::sync_channel(1);
    let counters = Arc::new(WorkerCounters::default());
    let worker = Arc::clone(&counters);
    let join = std::thread::spawn(move || {
        assert!(rx.recv().is_err());
        worker.rx_packets.store(9, Ordering::Relaxed);
        worker.tx_packets.store(5, Ordering::Relaxed);
        worker.drop_packets.store(2, Ordering::Relaxed);
        worker.verdict_errors.store(2, Ordering::Relaxed);
        Ok(())
    });
    let totals = join_workers(vec![WorkerHandle {
        worker_id: 0,
        ctrl_tx,
        counters,
        join,
    }]);
    assert_eq!(
        totals,
        WorkerTotals {
            rx: 9,
            tx: 5,
            dropped: 2,
            verdict_errors: 2,
            ..WorkerTotals::default()
        }
    );
}

fn fragments() -> [Vec<u8>; 2] {
    let frame = build_valid_tcp_v4_frame();
    let parts = [&frame[34..50], &frame[50..]];
    std::array::from_fn(|i| {
        let mut fragment = frame[..34].to_vec();
        fragment[16..18].copy_from_slice(&(20 + parts[i].len() as u16).to_be_bytes());
        fragment[20..22].copy_from_slice(&[0x2000u16, 2][i].to_be_bytes());
        fragment[24..26].fill(0);
        let csum = ones_complement_checksum(0, &fragment[14..]);
        fragment[24..26].copy_from_slice(&csum.to_be_bytes());
        fragment.extend_from_slice(parts[i]);
        fragment
    })
}

#[test]
fn local_and_cross_queue_reassembly_have_the_same_single_consumer_boundary() {
    use super::WorkerCounters;
    use super::frag::{FragmentPort, FragmentRouter, Ingress};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    let [first, last] = fragments();
    let mut local = FragmentPort::local();
    let local_counts = WorkerCounters::default();
    assert!(matches!(
        local.ingest(&last, false, MonotonicNs::new(100), &local_counts),
        Ingress::Consumed
    ));
    let Ingress::Complete(expected) =
        local.ingest(&first, false, MonotonicNs::new(101), &local_counts)
    else {
        panic!("missing reassembled datagram")
    };
    assert_eq!(local_counts.fragments_buffered.load(Ordering::Relaxed), 1);
    assert_eq!(local_counts.drop_packets.load(Ordering::Relaxed), 0);
    let counters = Arc::new(WorkerCounters::default());
    let mut router = FragmentRouter::default();
    let mut owner = router.port();
    let mut peer = router.port();
    assert!(matches!(
        peer.ingest(&last, false, MonotonicNs::new(100), &counters),
        Ingress::Consumed
    ));
    assert!(matches!(
        owner.ingest(&first, false, MonotonicNs::new(101), &counters),
        Ingress::Consumed
    ));
    let service = router.spawn(2, None, Arc::clone(&counters)).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let datagram = loop {
        if let Some(datagram) = owner.try_datagram() {
            break datagram;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    };
    assert!(!datagram.ingress_is_a);
    assert_eq!(datagram.bytes, expected.bytes);
    assert_eq!(datagram.ipv6_frag_id, expected.ipv6_frag_id);
    assert!(peer.try_datagram().is_none());
    assert!(owner.try_datagram().is_none());
    assert_eq!(counters.fragments_buffered.load(Ordering::Relaxed), 1);
    assert_eq!(counters.fragment_drops.load(Ordering::Relaxed), 0);
    assert_eq!(counters.rx_packets.load(Ordering::Relaxed), 0);
    assert_eq!(counters.tx_packets.load(Ordering::Relaxed), 0);
    drop(service);
    assert!(matches!(
        owner.ingest(&first, false, MonotonicNs::new(102), &counters),
        Ingress::Consumed
    ));
    assert_eq!(counters.fragment_drops.load(Ordering::Relaxed), 1);
    let frame = build_valid_tcp_v4_frame();
    assert!(matches!(
        owner.ingest(&frame, false, MonotonicNs::new(103), &counters),
        Ingress::Original
    ));
}

#[test]
fn incomplete_datagram_is_buffered_until_expiry_then_counted_once() {
    use super::WorkerCounters;
    use super::frag::FragmentPort;
    use std::sync::atomic::Ordering;
    let [first, _] = fragments();
    let mut port = FragmentPort::local();
    let counters = WorkerCounters::default();
    port.ingest(&first, true, MonotonicNs::new(1_000_000), &counters);
    assert_eq!(counters.fragments_buffered.load(Ordering::Relaxed), 1);
    assert_eq!(counters.fragment_drops.load(Ordering::Relaxed), 0);
    port.reap(MonotonicNs::new(1_000_000_000), &counters);
    port.reap(MonotonicNs::new(2_000_000_000), &counters);
    assert_eq!(counters.fragment_drops.load(Ordering::Relaxed), 1);
    assert_eq!(counters.drop_packets.load(Ordering::Relaxed), 0);
}

#[test]
fn cq_matches_headroom_and_reordered_descriptors_and_retires_each_once() {
    use super::tx::Completions;
    use thunderwall_engine::{InspectionPipeline, PipelineConfig, PipelineReport};
    use thunderwall_io::afxdp_abi::XdpDesc;
    use thunderwall_io::umem::{ChunkSize, CqFrameAddr, FramePool};
    use thunderwall_policy::{PolicyCompiler, RuleAction};
    let policy = PolicyCompiler::compile(&[], RuleAction::Allow).unwrap();
    let mut pipeline = InspectionPipeline::new(policy, &PipelineConfig::default());
    let mut report = PipelineReport::default();
    let first = pipeline.inspect_frame(&tcp_frame(false, b"x"), 1, &mut report);
    assert!(first.offload().is_none());
    let confirmed = pipeline.inspect_frame(&tcp_frame(true, b""), 2, &mut report);
    let off = confirmed.offload().expect("peer ACK");
    assert!(confirmed.decision().is_none());

    let mut pool = FramePool::new(3, ChunkSize::new(4096).unwrap()).unwrap();
    let mut cq = Completions::new(&pool);
    let descs = [0, 256, 512].map(|headroom| XdpDesc {
        addr: pool.alloc().unwrap().raw() + headroom,
        len: 80,
        options: 0,
    });
    cq.record(&mut pipeline, off, &descs);
    for idx in [2, 0, 1] {
        let addr = CqFrameAddr::new(descs[idx].addr);
        pool.release_cq_addr(addr).unwrap();
        let receipt = cq.take(addr).expect("one receipt per UMEM chunk");
        assert!(cq.take(addr).is_none());
        let completed = pipeline.complete_delivery(receipt);
        assert_eq!(completed.as_ref(), (idx == 1).then_some(off));
    }
    assert_eq!(pipeline.pending_allow_count(), 0);
    assert_eq!(pool.free_count(), 3);
}
