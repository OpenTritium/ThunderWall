//! Thread-per-core L1 `AF_XDP` worker loop and direct UMEM TX/RX burst helpers.

use std::io::Write;
use std::sync::atomic::Ordering;

use thunderwall_common::XdpDeployMode;
use thunderwall_engine::{BackpressureMonitor, Occupancy, PacketVerdict};
use thunderwall_io::afxdp_abi::XdpDesc;
use thunderwall_io::afxdp_linux::{AfXdpSocket, clock_monotonic_ns, poll_fds};
use thunderwall_io::poller::{AdaptivePoller, POLLIN_BIT, PollAction};
use thunderwall_io::umem::{ChunkBaseAddr, CqFrameAddr, FramePool};

use super::frag::{Datagram, FragmentPort, Ingress};
use super::tx::TxBatch;
use crate::frag_bridge::fragment_egress_frame;
use crate::rst_inject::{RstFlowMeta, build_tcp_rst_pair};

use super::shared::{InspectedFrame, PortPair, WorkerCore};
use super::{L1WorkerParams, ReadySignal, WorkerCounters, WorkerInbox};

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

fn drain_tx_cq(
    sock: &mut AfXdpSocket,
    pool: &mut FramePool,
    core: &mut WorkerCore,
    now_sec: u32,
    counters: &WorkerCounters,
) -> usize {
    let mut cq = [0u64; BURST];
    let n = sock.drain_completion(&mut cq);
    for &raw in &cq[..n] {
        let addr = CqFrameAddr::new(raw);
        if pool.release_cq_addr(addr).is_ok() {
            core.complete(addr, now_sec, counters);
        } else {
            counters.tx_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
    n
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

#[derive(Clone, Copy)]
enum Source<'a> {
    Rx(XdpDesc),
    Reassembled { bytes: &'a [u8], ipv6_frag_id: u32 },
}

struct Burst<'a> {
    ports: PortPair<'a>,
    core: &'a mut WorkerCore,
    counters: &'a WorkerCounters,
    tick_ns: u64,
    now_sec: u32,
    wake_a: bool,
    wake_b: bool,
}

impl Burst<'_> {
    fn receive(&mut self, fragments: &mut FragmentPort, ingress_is_a: bool, desc: XdpDesc) {
        let rx = if ingress_is_a {
            &self.ports.sock_a
        } else {
            &self.ports.sock_b
        };
        // SAFETY: this descriptor was just dequeued and is exclusive until it
        // is submitted to TX or released. The shared fragment port copies it.
        let Some(frame) = (unsafe { rx.umem().slice(desc.addr, desc.len) }) else {
            self.core.drop_total += 1;
            let _ = self.ports.pool.release_cq_addr(CqFrameAddr::new(desc.addr));
            return;
        };
        match fragments.ingest(frame, ingress_is_a, self.tick_ns, self.counters) {
            Ingress::Original => {
                let inspected = self
                    .core
                    .inspect(frame, self.now_sec, ingress_is_a, self.counters);
                self.deliver(&inspected, ingress_is_a, Source::Rx(desc));
            }
            result => {
                let _ = self.ports.pool.release_cq_addr(CqFrameAddr::new(desc.addr));
                if let Ingress::Complete(datagram) = result {
                    self.reassembled(&datagram);
                }
            }
        }
    }

    fn reassembled(&mut self, datagram: &Datagram<impl AsRef<[u8]>>) {
        let bytes = datagram.bytes.as_ref();
        let inspected =
            self.core
                .inspect(bytes, self.now_sec, datagram.ingress_is_a, self.counters);
        self.deliver(
            &inspected,
            datagram.ingress_is_a,
            Source::Reassembled {
                bytes,
                ipv6_frag_id: datagram.ipv6_frag_id,
            },
        );
    }

    fn deliver(&mut self, inspected: &InspectedFrame, ingress_is_a: bool, source: Source<'_>) {
        let outcome = &inspected.outcome;
        let forward = outcome.verdict() == PacketVerdict::Forward;
        let needs_tx = forward && self.core.deploy_mode == XdpDeployMode::Inline;
        let submitted = needs_tx && self.submit(inspected, ingress_is_a, &source);
        if !submitted {
            if let Source::Rx(desc) = source {
                let _ = self.ports.pool.release_cq_addr(CqFrameAddr::new(desc.addr));
            }
            if needs_tx {
                self.counters.tx_errors.fetch_add(1, Ordering::Relaxed);
                self.core.pipeline.abort_delivery(outcome);
            } else {
                self.core.emit_decision(outcome);
                self.core.maybe_emit_policy_rst(
                    outcome,
                    inspected.rst_meta,
                    &mut self.ports,
                    self.counters,
                );
            }
            if !forward || needs_tx {
                self.core.drop_total += 1;
            }
        }
        if self.core.trace_packets {
            let dir = if ingress_is_a { "A->B" } else { "B->A" };
            let (kind, len) = match source {
                Source::Rx(desc) => ("L1_PKT", desc.len as usize),
                Source::Reassembled { bytes, .. } => ("L1_FRAG", bytes.len()),
            };
            let verdict = outcome.verdict();
            println!("{kind} dir={dir} len={len} verdict={verdict:?} submitted={submitted}");
            let _ = std::io::stdout().flush();
        }
    }

    fn submit(
        &mut self,
        inspected: &InspectedFrame,
        ingress_is_a: bool,
        source: &Source<'_>,
    ) -> bool {
        let tx = if ingress_is_a {
            &mut *self.ports.sock_b
        } else {
            &mut *self.ports.sock_a
        };
        let core = &mut *self.core;
        match source {
            Source::Rx(desc) => {
                if !tx.tx_enqueue(*desc) {
                    return false;
                }
                core.submitted(&inspected.outcome, std::slice::from_ref(desc));
            }
            Source::Reassembled {
                bytes,
                ipv6_frag_id,
            } => {
                let mut batch = TxBatch::new(self.ports.pool);
                if fragment_egress_frame(bytes, core.egress_l3_mtu, *ipv6_frag_id, |frame| {
                    batch.write(|base| {
                        // SAFETY: TxBatch owns a freshly allocated exclusive UMEM chunk.
                        unsafe { tx.umem().write_chunk(base.raw(), frame) }
                    });
                })
                .is_err()
                {
                    return false;
                }
                if !batch.submit(|descs| {
                    if !tx.tx_enqueue_batch(descs) {
                        return false;
                    }
                    core.submitted(&inspected.outcome, descs);
                    true
                }) {
                    return false;
                }
            }
        }
        self.wake_b |= ingress_is_a;
        self.wake_a |= !ingress_is_a;
        true
    }

    fn flush(&mut self) {
        if self.wake_a {
            self.ports.sock_a.wakeup_tx_if_needed();
            self.wake_a = false;
        }
        if self.wake_b {
            self.ports.sock_b.wakeup_tx_if_needed();
            self.wake_b = false;
        }
    }
}

pub fn run_l1_worker(
    mut params: L1WorkerParams,
    initial: thunderwall_engine::InspectionSnapshot,
    mut inbox: WorkerInbox,
    counters: &WorkerCounters,
    ready: ReadySignal<'_>,
) -> Result<(), String> {
    let mut core = WorkerCore::init(&params, initial)?;
    let mut bp_monitor = BackpressureMonitor::new();
    let mut poller = AdaptivePoller::new(256, 10);
    let mut inflight_a = 0usize;
    let mut inflight_b = 0usize;
    refill_fill_queue(&mut params.sock_a, &mut params.pool, &mut inflight_a);
    refill_fill_queue(&mut params.sock_b, &mut params.pool, &mut inflight_b);
    if inflight_a == 0 || inflight_b == 0 {
        return Err("failed to populate both AF_XDP fill rings".to_owned());
    }
    let mut rx_buf = [XdpDesc::default(); BURST];
    core.maybe_heartbeat(false, true, counters)?;
    ready.send()?;

    while !params.common.shutdown.load(Ordering::Relaxed) {
        let prev_overloaded = bp_monitor.is_overloaded();
        let [stage2, pages] = core.pipeline.inspection_pressure();
        let now_overloaded = bp_monitor.update(&[
            Occupancy {
                used: params
                    .pool
                    .total_frames()
                    .saturating_sub(params.pool.free_count()),
                capacity: params.pool.total_frames(),
            },
            stage2,
            pages,
        ]);
        core.maybe_heartbeat(now_overloaded, now_overloaded != prev_overloaded, counters)?;
        let mut ports = PortPair {
            sock_a: &mut params.sock_a,
            sock_b: &mut params.sock_b,
            pool: &mut params.pool,
        };
        core.drain_control(&mut inbox, counters, &mut ports);
        let tick_ns = clock_monotonic_ns().map_err(|e| format!("clock_monotonic_ns: {e}"))?;
        let now_sec = (tick_ns / 1_000_000_000) as u32;
        core.maybe_reap_flows(now_sec);
        params.fragments.reap(tick_ns, counters);
        let mut work = drain_tx_cq(ports.sock_a, ports.pool, &mut core, now_sec, counters)
            + drain_tx_cq(ports.sock_b, ports.pool, &mut core, now_sec, counters);
        let mut burst = Burst {
            ports,
            core: &mut core,
            counters,
            tick_ns,
            now_sec,
            wake_a: false,
            wake_b: false,
        };

        // Bound cross-queue work as well. An active reassembler cannot starve
        // control, heartbeat, completion processing or normal RX rings.
        for _ in 0..BURST {
            let Some(datagram) = params.fragments.try_datagram() else {
                break;
            };
            work += 1;
            burst.reassembled(&datagram);
        }
        burst.flush();
        for ingress_is_a in [true, false] {
            let (rx, inflight) = if ingress_is_a {
                (&mut *burst.ports.sock_a, &mut inflight_a)
            } else {
                (&mut *burst.ports.sock_b, &mut inflight_b)
            };
            let n = rx.rx_burst(&mut rx_buf);
            if n == 0 {
                continue;
            }
            *inflight = inflight.saturating_sub(n);
            burst.core.rx_total += n as u64;
            work += n;
            for &desc in &rx_buf[..n] {
                burst.receive(&mut params.fragments, ingress_is_a, desc);
            }
            burst.flush();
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
