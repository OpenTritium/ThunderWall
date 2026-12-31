//! Thread-per-core L1 `AF_XDP` worker loop and direct UMEM TX/RX burst helpers.

use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::mpsc;

use thunderwall_common::XdpDeployMode;
use thunderwall_engine::{BackpressureMonitor, FlowOffload, Occupancy};
use thunderwall_io::afxdp_abi::XdpDesc;
use thunderwall_io::afxdp_linux::{AfXdpSocket, clock_monotonic_ns, poll_fds};
use thunderwall_io::poller::{AdaptivePoller, POLLIN_BIT, PollAction};
use thunderwall_io::umem::{ChunkBaseAddr, CqFrameAddr, FramePool};

use crate::frag_bridge::{
    FragBridgeResult, MAX_EGRESS_FRAGS, fragment_egress_frame, is_ip_fragment,
};
use crate::rst_inject::{RstFlowMeta, build_tcp_rst_pair};

use super::shared::{DirectSocketRstEmitter, WorkerCore};
use super::{FragJob, L1WorkerParams, WorkerControlMsg, WorkerCounters};

const FILL_TARGET: usize = 128;
const BURST: usize = 32;

fn refill_fill_queue(sock: &mut AfXdpSocket, pool: &mut FramePool, in_flight: &mut usize) {
    if *in_flight >= FILL_TARGET {
        return;
    }
    let need = (FILL_TARGET - *in_flight).min(BURST);
    let mut addrs = [ChunkBaseAddr::default(); BURST];
    let got = pool.alloc_batch(&mut addrs[..need]);
    if got == 0 {
        return;
    }
    let mut raw_addrs = [0u64; BURST];
    for (dst, &src) in raw_addrs[..got].iter_mut().zip(&addrs[..got]) {
        *dst = src.raw();
    }
    let pushed = sock.fill_push(&raw_addrs[..got]);
    for &addr in &addrs[pushed..got] {
        let _ = pool.release_cq_addr(CqFrameAddr::new(addr.raw()));
    }
    *in_flight += pushed;
    sock.wakeup_rx_if_needed();
}

fn drain_tx_cq(sock: &mut AfXdpSocket, pool: &mut FramePool) -> usize {
    let mut cq = [0u64; BURST];
    let n = sock.drain_completion(&mut cq);
    for &addr in &cq[..n] {
        let _ = pool.release_cq_addr(CqFrameAddr::new(addr));
    }
    n
}

fn inject_raw_batch(sock_tx: &mut AfXdpSocket, pool: &mut FramePool, frames: &[Vec<u8>]) -> usize {
    if frames.is_empty() || frames.len() > MAX_EGRESS_FRAGS {
        return 0;
    }
    let mut alloc_addrs = [ChunkBaseAddr::default(); MAX_EGRESS_FRAGS];
    let mut tx_descs = [XdpDesc::default(); MAX_EGRESS_FRAGS];
    let mut count = 0usize;
    let mut ok = true;
    for frame in frames {
        if frame.len() > sock_tx.umem().max_frame_len() {
            ok = false;
            break;
        }
        let Some(base_addr) = pool.alloc() else {
            ok = false;
            break;
        };
        // SAFETY: `base_addr` was freshly allocated from this worker's exclusive `FramePool`.
        let Some(tx_desc) = (unsafe { sock_tx.umem().write_chunk(base_addr.raw(), frame) }) else {
            let _ = pool.release_cq_addr(CqFrameAddr::new(base_addr.raw()));
            ok = false;
            break;
        };
        alloc_addrs[count] = base_addr;
        tx_descs[count] = tx_desc;
        count += 1;
    }
    if ok && sock_tx.tx_enqueue_batch(&tx_descs[..count]) {
        sock_tx.wakeup_tx_if_needed();
        count
    } else {
        for &addr in &alloc_addrs[..count] {
            let _ = pool.release_cq_addr(CqFrameAddr::new(addr.raw()));
        }
        0
    }
}

fn inject_single_frame(sock_tx: &mut AfXdpSocket, pool: &mut FramePool, frame: &[u8]) -> bool {
    if frame.len() > sock_tx.umem().max_frame_len() {
        return false;
    }
    let Some(base_addr) = pool.alloc() else {
        return false;
    };
    // SAFETY: `base_addr` was freshly allocated from this worker's exclusive `FramePool`.
    let Some(tx_desc) = (unsafe { sock_tx.umem().write_chunk(base_addr.raw(), frame) }) else {
        let _ = pool.release_cq_addr(CqFrameAddr::new(base_addr.raw()));
        return false;
    };
    if sock_tx.tx_enqueue(tx_desc) {
        sock_tx.wakeup_tx_if_needed();
        true
    } else {
        let _ = pool.release_cq_addr(CqFrameAddr::new(base_addr.raw()));
        false
    }
}

pub fn emit_rst_pair_direct(
    meta: &RstFlowMeta,
    sock_a: &mut AfXdpSocket,
    sock_b: &mut AfXdpSocket,
    pool: &mut FramePool,
) -> usize {
    let (to_b, len_b, to_a, len_a) = build_tcp_rst_pair(meta);
    let mut sent = 0usize;
    if inject_single_frame(sock_b, pool, &to_b[..len_b]) {
        sent += 1;
    }
    if inject_single_frame(sock_a, pool, &to_a[..len_a]) {
        sent += 1;
    }
    sent
}

struct BurstTxState {
    tx_enqueued: bool,
    deferred_allows: [Option<FlowOffload>; BURST],
    deferred_len: usize,
}

impl BurstTxState {
    const fn new() -> Self {
        Self {
            tx_enqueued: false,
            deferred_allows: [None; BURST],
            deferred_len: 0,
        }
    }

    fn record_allow(&mut self, off: FlowOffload) -> Option<FlowOffload> {
        if self.deferred_len < BURST {
            self.deferred_allows[self.deferred_len] = Some(off);
            self.deferred_len += 1;
            None
        } else {
            Some(off)
        }
    }
}

fn forward_reassembled_l1(
    core: &mut WorkerCore,
    len: usize,
    dir: &str,
    now_sec: u32,
    sock_tx: &mut AfXdpSocket,
    pool: &mut FramePool,
    burst: &mut BurstTxState,
) {
    let ipv6_frag_id = core.frag_bridge.last_ipv6_frag_id();
    let inspected = core.inspect_reassembled(len, now_sec, None);
    if inspected.should_forward && core.deploy_mode == XdpDeployMode::Inline {
        let mut alloc_addrs = [ChunkBaseAddr::default(); MAX_EGRESS_FRAGS];
        let mut tx_descs = [XdpDesc::default(); MAX_EGRESS_FRAGS];
        let mut frag_count = 0usize;
        let mut write_failed = false;
        let reasm_frame = &core.frag_bridge.out_frame()[..len];
        let frag_res =
            fragment_egress_frame(reasm_frame, core.egress_l3_mtu, ipv6_frag_id, |frag| {
                if write_failed || frag_count >= MAX_EGRESS_FRAGS {
                    write_failed = true;
                    return;
                }
                if frag.len() > sock_tx.umem().max_frame_len() {
                    write_failed = true;
                    return;
                }
                let Some(base_addr) = pool.alloc() else {
                    write_failed = true;
                    return;
                };
                // SAFETY: freshly allocated exclusive chunk from this worker's pool.
                let Some(tx_desc) = (unsafe { sock_tx.umem().write_chunk(base_addr.raw(), frag) })
                else {
                    let _ = pool.release_cq_addr(CqFrameAddr::new(base_addr.raw()));
                    write_failed = true;
                    return;
                };
                alloc_addrs[frag_count] = base_addr;
                tx_descs[frag_count] = tx_desc;
                frag_count += 1;
            });
        if frag_res.is_ok()
            && !write_failed
            && frag_count > 0
            && sock_tx.tx_enqueue_batch(&tx_descs[..frag_count])
        {
            core.tx_total += frag_count as u64;
            burst.tx_enqueued = true;
            if let Some(off) = inspected.deferred_allow
                && let Some(overflow) = burst.record_allow(off)
            {
                core.commit_deferred_allow(&overflow, now_sec);
            }
            if core.trace_packets {
                let label = inspected.label;
                println!(
                    "L1_FRAG status=reassembled_forward len={len} frags={frag_count} dir={dir} verdict={label}"
                );
            }
            return;
        }
        for &addr in &alloc_addrs[..frag_count] {
            let _ = pool.release_cq_addr(CqFrameAddr::new(addr.raw()));
        }
    }
    core.drop_total += 1;
    if core.trace_packets {
        let label = if inspected.deferred_allow.is_some() {
            "drop"
        } else {
            inspected.label
        };
        println!("L1_FRAG status=reassembled_drop len={len} dir={dir} verdict={label}");
    }
}

fn try_offload_l1_frag(
    core: &mut WorkerCore,
    frag_tx: &mpsc::SyncSender<FragJob>,
    pool: &mut FramePool,
    frame: &[u8],
    dir_is_a: bool,
    desc: XdpDesc,
) -> bool {
    if !is_ip_fragment(frame) {
        return false;
    }
    let job = FragJob {
        ingress_is_a: dir_is_a,
        data: frame.to_vec(),
    };
    if frag_tx.try_send(job).is_err() {
        core.drop_total += 1;
        if core.trace_packets {
            let dir = if dir_is_a { "A->B" } else { "B->A" };
            println!(
                "L1_FRAG status=drop reason=queue_full dir={dir} len={}",
                desc.len
            );
            let _ = std::io::stdout().flush();
        }
    }
    let _ = pool.release_cq_addr(CqFrameAddr::new(desc.addr));
    true
}

fn process_l1_rx_desc(
    core: &mut WorkerCore,
    params: &mut L1WorkerParams,
    dir_is_a: bool,
    desc: XdpDesc,
    tick_ns: u64,
    counters: &WorkerCounters,
    burst: &mut BurstTxState,
) {
    let now_sec = (tick_ns / 1_000_000_000) as u32;
    let dir = if dir_is_a { "A->B" } else { "B->A" };
    let (sock_rx, sock_tx) = if dir_is_a {
        (&mut params.sock_a, &mut params.sock_b)
    } else {
        (&mut params.sock_b, &mut params.sock_a)
    };
    // SAFETY: `desc` was just dequeued from this worker's RX ring and is exclusively owned here
    // until handed back via `tx_enqueue` or `release_cq_addr` (after the last use of `frame`).
    let Some(frame) = (unsafe { sock_rx.umem().slice(desc.addr, desc.len) }) else {
        core.drop_total += 1;
        let _ = params.pool.release_cq_addr(CqFrameAddr::new(desc.addr));
        if core.trace_packets {
            println!("L1_PKT dir={dir} len={} verdict=oob", desc.len);
            let _ = std::io::stdout().flush();
        }
        return;
    };

    if let Some(frag_tx) = params.frag_tx.as_ref()
        && try_offload_l1_frag(core, frag_tx, &mut params.pool, frame, dir_is_a, desc)
    {
        return;
    }

    let frag_res = if params.frag_tx.is_some() {
        FragBridgeResult::NotFragment
    } else {
        core.frag_bridge.process_frame(frame, tick_ns)
    };
    match frag_res {
        FragBridgeResult::NotFragment => {
            let inspected = core.inspect_and_classify(frame, now_sec, Some(dir_is_a));
            let mut deferred_dropped = false;
            if inspected.should_forward
                && core.deploy_mode == XdpDeployMode::Inline
                && sock_tx.tx_enqueue(desc)
            {
                core.tx_total += 1;
                burst.tx_enqueued = true;
                if let Some(off) = inspected.deferred_allow
                    && let Some(overflow) = burst.record_allow(off)
                {
                    core.commit_deferred_allow(&overflow, now_sec);
                }
            } else {
                deferred_dropped = inspected.deferred_allow.is_some();
                core.drop_total += 1;
                let _ = params.pool.release_cq_addr(CqFrameAddr::new(desc.addr));
                let mut emitter = DirectSocketRstEmitter {
                    sock_a: &mut params.sock_a,
                    sock_b: &mut params.sock_b,
                    pool: &mut params.pool,
                };
                core.maybe_emit_policy_rst(
                    &inspected.outcome,
                    inspected.rst_meta,
                    &mut emitter,
                    counters,
                );
            }
            if core.trace_packets {
                let label = if deferred_dropped {
                    "drop"
                } else {
                    inspected.label
                };
                println!("L1_PKT dir={dir} len={} verdict={label}", desc.len);
            }
        }
        FragBridgeResult::Pending => {
            core.drop_total += 1;
            let _ = params.pool.release_cq_addr(CqFrameAddr::new(desc.addr));
            if core.trace_packets {
                println!("L1_FRAG status=pending dir={dir} len={}", desc.len);
            }
        }
        FragBridgeResult::Dropped(reason) => {
            core.drop_total += 1;
            let _ = params.pool.release_cq_addr(CqFrameAddr::new(desc.addr));
            if core.trace_packets {
                println!(
                    "L1_FRAG status=drop reason={reason} dir={dir} len={}",
                    desc.len
                );
            }
        }
        FragBridgeResult::Reassembled { len } => {
            let _ = params.pool.release_cq_addr(CqFrameAddr::new(desc.addr));
            forward_reassembled_l1(core, len, dir, now_sec, sock_tx, &mut params.pool, burst);
        }
    }
    if core.trace_packets {
        let _ = std::io::stdout().flush();
    }
}

fn drain_tx_inject_jobs(core: &mut WorkerCore, params: &mut L1WorkerParams) -> usize {
    let Some(tx_inject_rx) = params.tx_inject_rx.as_ref() else {
        return 0;
    };
    let mut work = 0usize;
    while let Ok(job) = tx_inject_rx.try_recv() {
        work += 1;
        let sock_tx = if job.to_b {
            &mut params.sock_b
        } else {
            &mut params.sock_a
        };
        let sent = inject_raw_batch(sock_tx, &mut params.pool, &job.frames);
        if sent > 0 {
            core.tx_total += sent as u64;
        } else {
            core.drop_total += 1;
        }
    }
    work
}

pub fn run_l1_worker(
    mut params: L1WorkerParams,
    ctrl_rx: &mpsc::Receiver<WorkerControlMsg>,
    counters: &WorkerCounters,
) -> Result<(), String> {
    let mut core = WorkerCore::init(
        &params.common,
        &params.maps_dir,
        params.deploy_mode,
        params.egress_l3_mtu,
        "pin worker",
        counters,
    )?;
    let mut bp_monitor = BackpressureMonitor::new();
    let mut poller = AdaptivePoller::new(256, 10);
    let mut inflight_a = 0usize;
    let mut inflight_b = 0usize;
    refill_fill_queue(&mut params.sock_a, &mut params.pool, &mut inflight_a);
    refill_fill_queue(&mut params.sock_b, &mut params.pool, &mut inflight_b);
    let mut rx_buf = [XdpDesc::default(); BURST];

    while !params.common.shutdown.load(Ordering::Relaxed) {
        let prev_overloaded = bp_monitor.is_overloaded();
        let now_overloaded = bp_monitor.update(&[
            Occupancy {
                used: params
                    .pool
                    .total_frames()
                    .saturating_sub(params.pool.free_count()),
                capacity: params.pool.total_frames(),
            },
            Occupancy {
                used: core.pipeline.active_flows(),
                capacity: core.flow_capacity,
            },
        ]);
        core.maybe_heartbeat(now_overloaded, now_overloaded != prev_overloaded, counters)?;
        let mut emitter = DirectSocketRstEmitter {
            sock_a: &mut params.sock_a,
            sock_b: &mut params.sock_b,
            pool: &mut params.pool,
        };
        core.drain_control(ctrl_rx, counters, &mut emitter);

        let mut work = drain_tx_cq(&mut params.sock_a, &mut params.pool)
            + drain_tx_cq(&mut params.sock_b, &mut params.pool)
            + drain_tx_inject_jobs(&mut core, &mut params);
        let tick_ns = clock_monotonic_ns().map_err(|e| format!("clock_monotonic_ns: {e}"))?;
        let now_sec = (tick_ns / 1_000_000_000) as u32;
        core.maybe_reap_flows(now_sec);
        if params.frag_tx.is_none() {
            core.reap_expired_frags(tick_ns);
        }

        for dir_is_a in [true, false] {
            let n = if dir_is_a {
                params.sock_a.rx_burst(&mut rx_buf)
            } else {
                params.sock_b.rx_burst(&mut rx_buf)
            };
            if n == 0 {
                continue;
            }
            let inflight = if dir_is_a {
                &mut inflight_a
            } else {
                &mut inflight_b
            };
            *inflight = inflight.saturating_sub(n);
            core.rx_total += n as u64;
            work += n;
            let mut burst = BurstTxState::new();
            for &desc in &rx_buf[..n] {
                process_l1_rx_desc(
                    &mut core,
                    &mut params,
                    dir_is_a,
                    desc,
                    tick_ns,
                    counters,
                    &mut burst,
                );
            }
            flush_burst_tx(&mut core, &mut params, dir_is_a, &burst, now_sec);
        }

        core.publish_counters(counters);
        refill_fill_queue(&mut params.sock_a, &mut params.pool, &mut inflight_a);
        refill_fill_queue(&mut params.sock_b, &mut params.pool, &mut inflight_b);
        maybe_sleep_l1_worker(&mut params, &mut poller, work)?;
    }
    Ok(())
}

fn maybe_sleep_l1_worker(
    params: &mut L1WorkerParams,
    poller: &mut AdaptivePoller,
    work: usize,
) -> Result<(), String> {
    let tx_full = params.sock_a.tx_is_full() || params.sock_b.tx_is_full();
    if let PollAction::Sleep { events, timeout_ms } = poller.on_iteration(work, tx_full) {
        let ev = if events == 0 { POLLIN_BIT } else { events };
        let _ = poll_fds(
            &[(params.sock_a.raw_fd(), ev), (params.sock_b.raw_fd(), ev)],
            timeout_ms,
        )
        .map_err(|e| format!("poll worker {}: {e}", params.common.worker_id))?;
    }
    Ok(())
}

fn flush_burst_tx(
    core: &mut WorkerCore,
    params: &mut L1WorkerParams,
    dir_is_a: bool,
    burst: &BurstTxState,
    now_sec: u32,
) {
    if burst.tx_enqueued {
        if dir_is_a {
            params.sock_b.wakeup_tx_if_needed();
        } else {
            params.sock_a.wakeup_tx_if_needed();
        }
    }
    for off in burst.deferred_allows[..burst.deferred_len].iter().flatten() {
        core.commit_deferred_allow(off, now_sec);
    }
}
