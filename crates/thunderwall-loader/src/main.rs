//! Phase 1 live `thunderwall-ebpf` loader + `AF_XDP` (`XDP_COPY` + `XDP_SHARED_UMEM` + `poll()`)
//! Tier 1B dual-NIC forwarding daemon.
//!
//! Loads the Aya eBPF ELF (`thunderwall_xdp`), attaches `XDP_DRV` links pinned under bpffs so
//! `SIGKILL` never detaches XDP or clears `BLOCK_FLOW_MAP`/`DEVMAP`, binds a shared UMEM pair
//! of `AF_XDP` sockets, and drives L1 TLS/L3/L4 policy evaluation plus L0 flow offload.

use std::env;
use std::ffi::CString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aya::Ebpf;
use aya::Pod;
use aya::maps::lpm_trie::Key as LpmKey;
use aya::maps::{Array, DevMap, HashMap, LpmTrie, RingBuf, XskMap};
use aya::programs::links::FdLink;
use aya::programs::{Xdp, XdpMode};
use thunderwall_common::{
    AllowFlowVal, BlockFlowVal, CanonicalFlowKey, FACT_L3_L4, FACT_TLS, FLOW_STATE_ALLOW, FailMode,
    WorkerState,
};
use thunderwall_dpi::hash::{extract_etld1, fnv1a_64_ascii_lower};
use thunderwall_dpi::parsers::tls::{TlsParseStatus, TlsScratch, parse_tls_client_hello_buffered};
use thunderwall_io::afxdp_abi::{AfXdpConfig, XdpBindMode, XdpDesc};
use thunderwall_io::afxdp_linux::{
    AfXdpSocket, UmemRegion, clock_monotonic_ns, if_nametoindex, poll_fds,
};
use thunderwall_io::parse::{IP_PROTO_TCP, ParsedFrame, ParsedIp, parse_frame};
use thunderwall_io::poller::{AdaptivePoller, POLLIN_BIT, PollAction};
use thunderwall_io::umem::FramePool;
use thunderwall_policy::{
    FactView, FieldId, PacketMeta, PolicyCompiler, PolicySnapshot, RuleAction, RuleMode, RuleSpec,
};

const MAX_QUEUES_PER_PORT: u32 = 32;
const RING_DEPTH: u32 = 256;
const UMEM_FRAMES: u32 = 2048; // 4 * 2 * 256
const FILL_TARGET: usize = 128;
const BURST: usize = 32;
const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(25);
const FLOW_IDLE_TIMEOUT_SEC: u32 = 300;

#[repr(C)]
#[derive(Clone, Copy)]
struct PodGlobalCfg {
    override_active_mask: u32,
    default_fail_mode: u32,
    ifindex_a: u32,
    ifindex_b: u32,
    deploy_mode: u32,
    reserved: u32,
}
// SAFETY: `PodGlobalCfg` is `#[repr(C)]` with only `u32` fields and no padding.
unsafe impl Pod for PodGlobalCfg {}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct PodKey(CanonicalFlowKey);
// SAFETY: `CanonicalFlowKey` is `#[repr(C)]` 40 bytes with fixed integer/array fields and no padding.
unsafe impl Pod for PodKey {}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct PodAllow(AllowFlowVal);
// SAFETY: `AllowFlowVal` is `#[repr(C, align(64))]` 64 bytes with explicit `reserved` bytes and no padding.
unsafe impl Pod for PodAllow {}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct PodBlock(BlockFlowVal);
// SAFETY: `BlockFlowVal` is `#[repr(C)]` 24 bytes with fixed integer fields and no padding.
unsafe impl Pod for PodBlock {}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct PodWorkerState(WorkerState);
// SAFETY: `WorkerState` is `#[repr(C)]` 16 bytes with fixed integer fields and no padding.
unsafe impl Pod for PodWorkerState {}

struct Config {
    bpf_obj: PathBuf,
    iface_a: String,
    iface_b: String,
    pin_dir: PathBuf,
    fail_mode: FailMode,
    deploy_mode: u32,
    deny_snis: Vec<String>,
    deny_cidrs: Vec<String>,
    max_seconds: Option<u64>,
    unpin_on_exit: bool,
}

fn parse_args() -> Result<Config, String> {
    let mut bpf_obj = None;
    let mut iface_a = None;
    let mut iface_b = None;
    let mut pin_dir = PathBuf::from("/sys/fs/bpf/thunderwall");
    let mut fail_mode = FailMode::Open;
    let mut deploy_mode = 0u32;
    let mut deny_snis = Vec::new();
    let mut deny_cidrs = Vec::new();
    let mut max_seconds = None;
    let mut unpin_on_exit = false;

    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--bpf-obj" => bpf_obj = Some(PathBuf::from(it.next().ok_or("missing --bpf-obj")?)),
            "--iface-a" => iface_a = Some(it.next().ok_or("missing --iface-a")?),
            "--iface-b" => iface_b = Some(it.next().ok_or("missing --iface-b")?),
            "--pin-dir" => pin_dir = PathBuf::from(it.next().ok_or("missing --pin-dir")?),
            "--fail-mode" => {
                fail_mode = match it.next().ok_or("missing --fail-mode")?.as_str() {
                    "open" => FailMode::Open,
                    "closed" => FailMode::Closed,
                    other => return Err(format!("invalid --fail-mode: {other}")),
                };
            }
            "--span" => deploy_mode = 1,
            "--deny-sni" => deny_snis.push(it.next().ok_or("missing --deny-sni")?),
            "--deny-cidr" => deny_cidrs.push(it.next().ok_or("missing --deny-cidr")?),
            "--max-seconds" => {
                let s = it.next().ok_or("missing --max-seconds")?;
                max_seconds = Some(
                    s.parse::<u64>()
                        .map_err(|e| format!("bad --max-seconds: {e}"))?,
                );
            }
            "--unpin-on-exit" => unpin_on_exit = true,
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    Ok(Config {
        bpf_obj: bpf_obj.ok_or("required: --bpf-obj <path>")?,
        iface_a: iface_a.ok_or("required: --iface-a <name>")?,
        iface_b: iface_b.ok_or("required: --iface-b <name>")?,
        pin_dir,
        fail_mode,
        deploy_mode,
        deny_snis,
        deny_cidrs,
        max_seconds,
        unpin_on_exit,
    })
}

fn compile_policy(deny_snis: &[String]) -> Result<PolicySnapshot, Box<dyn std::error::Error>> {
    let mut rules = Vec::with_capacity(deny_snis.len());
    for (idx, sni) in deny_snis.iter().enumerate() {
        rules.push(RuleSpec {
            priority: (idx as u32) + 10,
            id: format!("deny-sni-{idx}"),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![IP_PROTO_TCP],
            dst_ports: vec![(443, 443)],
            cel_expr: format!("tls.sni == '{sni}'"),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 0,
            max_bytes: 0,
        });
    }
    Ok(PolicyCompiler::compile(&rules, RuleAction::Allow)?)
}

fn parse_ipv4_cidr(s: &str) -> Result<(u8, [u8; 4]), String> {
    let (ip_s, plen_s) = s
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR {s}"))?;
    let plen: u32 = plen_s
        .parse()
        .map_err(|_| format!("invalid prefix {plen_s}"))?;
    if plen > 32 {
        return Err(format!("prefix > 32 in {s}"));
    }
    let ip: std::net::Ipv4Addr = ip_s.parse().map_err(|_| format!("invalid IPv4 {ip_s}"))?;
    Ok((plen as u8, ip.octets()))
}

struct SimpleFactView {
    sni_buf: [u8; 255],
    sni_len: usize,
    alpn_buf: [u8; 255],
    alpn_len: usize,
    has_sni: bool,
    has_ech: bool,
    ja4: [u8; 36],
    has_ja4: bool,
}

impl SimpleFactView {
    fn sni(&self) -> Option<&str> {
        if self.sni_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.sni_buf[..self.sni_len]).ok()
        }
    }

    fn alpn(&self) -> Option<&str> {
        if self.alpn_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.alpn_buf[..self.alpn_len]).ok()
        }
    }
}

impl FactView for SimpleFactView {
    fn get_bool(&self, field: FieldId) -> bool {
        match field {
            FieldId::TlsHasSni => self.has_sni,
            FieldId::TlsHasEch => self.has_ech,
            _ => false,
        }
    }

    fn get_u64(&self, _field: FieldId) -> u64 {
        0
    }

    fn get_str(&self, field: FieldId) -> &str {
        match field {
            FieldId::TlsSni => self.sni().unwrap_or(""),
            FieldId::TlsEtld1 => self.sni().map_or("", extract_etld1),
            FieldId::TlsAlpn => self.alpn().unwrap_or(""),
            FieldId::TlsJa4 if self.has_ja4 => core::str::from_utf8(&self.ja4).unwrap_or(""),
            _ => "",
        }
    }
}

fn packet_meta(pkt: &ParsedIp<'_>) -> PacketMeta {
    let (src_ip, dst_ip, src_port, dst_port) = if pkt.is_forward {
        (
            pkt.flow_key.ep0_ip,
            pkt.flow_key.ep1_ip,
            pkt.flow_key.ep0_port,
            pkt.flow_key.ep1_port,
        )
    } else {
        (
            pkt.flow_key.ep1_ip,
            pkt.flow_key.ep0_ip,
            pkt.flow_key.ep1_port,
            pkt.flow_key.ep0_port,
        )
    };
    PacketMeta {
        src_ip,
        dst_ip,
        ip_version: pkt.ip_version,
        ip_proto: pkt.ip_proto,
        src_port,
        dst_port,
        vlan_id: pkt.vlan_id,
    }
}

fn refill_fill_queue(sock: &mut AfXdpSocket, pool: &mut FramePool, in_flight: &mut usize) {
    if *in_flight >= FILL_TARGET {
        return;
    }
    let need = (FILL_TARGET - *in_flight).min(BURST);
    let mut addrs = [0u64; BURST];
    let got = pool.alloc_batch(&mut addrs[..need]);
    if got == 0 {
        return;
    }
    let pushed = sock.fill_push(&addrs[..got]);
    for &addr in &addrs[pushed..got] {
        let _ = pool.release_cq_addr(addr);
    }
    *in_flight += pushed;
    sock.wakeup_rx_if_needed();
}

fn drain_tx_cq(sock: &mut AfXdpSocket, pool: &mut FramePool) -> usize {
    let mut cq = [0u64; BURST];
    let n = sock.drain_completion(&mut cq);
    for &addr in &cq[..n] {
        let _ = pool.release_cq_addr(addr);
    }
    n
}

#[expect(clippy::too_many_lines)]
fn eval_and_offload(
    frame: &[u8],
    policy: &PolicySnapshot,
    tls_scratch: &mut TlsScratch,
    allow_map: &mut HashMap<aya::maps::MapData, PodKey, PodAllow>,
    block_map: &mut HashMap<aya::maps::MapData, PodKey, PodBlock>,
    now_sec: u32,
) -> (bool, &'static str) {
    let Ok(ParsedFrame::Ip(pkt)) = parse_frame(frame) else {
        return (false, "malformed");
    };
    if !pkt.csum_valid {
        return (false, "bad_csum");
    }
    if pkt.is_fragment {
        return (false, "frag");
    }

    let meta = packet_meta(&pkt);
    let mut view = SimpleFactView {
        sni_buf: [0u8; 255],
        sni_len: 0,
        alpn_buf: [0u8; 255],
        alpn_len: 0,
        has_sni: false,
        has_ech: false,
        ja4: [0u8; 36],
        has_ja4: false,
    };
    let mut need_more = false;
    let outcome = policy.eval_lazy(&meta, &mut view, FACT_L3_L4, |missing, v| {
        let mut provided = 0u32;
        if (missing & FACT_TLS) != 0 && pkt.ip_proto == IP_PROTO_TCP && !pkt.l4_payload.is_empty() {
            match parse_tls_client_hello_buffered(pkt.l4_payload, &mut v.ja4, tls_scratch) {
                TlsParseStatus::Complete(tls) => {
                    if let Some(sni) = tls.sni {
                        let b = sni.as_bytes();
                        let n = b.len().min(v.sni_buf.len());
                        v.sni_buf[..n].copy_from_slice(&b[..n]);
                        v.sni_len = n;
                    }
                    if let Some(alpn) = tls.alpn {
                        let b = alpn.as_bytes();
                        let n = b.len().min(v.alpn_buf.len());
                        v.alpn_buf[..n].copy_from_slice(&b[..n]);
                        v.alpn_len = n;
                    }
                    v.has_sni = tls.has_sni;
                    v.has_ech = tls.has_ech;
                    v.has_ja4 = true;
                    provided |= FACT_TLS;
                }
                TlsParseStatus::NeedMore => {
                    need_more = true;
                }
                TlsParseStatus::NotTls | TlsParseStatus::Truncated => {
                    provided |= FACT_TLS;
                }
            }
        }
        provided
    });

    if need_more && outcome.matched_rule_id.is_none() {
        // TCP handshake / split ClientHello: pass through L1 without offloading yet so later
        // packets remain inspectable.
        return (true, "pending_tls");
    }

    let (sni_hash, etld1_hash) = view.sni().map_or((0, 0), |sni| {
        (
            fnv1a_64_ascii_lower(sni.as_bytes()),
            fnv1a_64_ascii_lower(extract_etld1(sni).as_bytes()),
        )
    });
    let ja4_hash = if view.has_ja4 {
        fnv1a_64_ascii_lower(&view.ja4)
    } else {
        0
    };

    match outcome.action {
        RuleAction::Drop => {
            let val = BlockFlowVal {
                flow_id: sni_hash,
                expire_sec: now_sec.saturating_add(FLOW_IDLE_TIMEOUT_SEC),
                rule_id: outcome.matched_rule_id.unwrap_or(0) as u32,
                flow_gen: 1,
                reason: 1,
                flags: 0,
            };
            let _ = block_map.insert(&PodKey(pkt.flow_key), &PodBlock(val), 0);
            (false, "drop_block_offload")
        }
        RuleAction::Allow | RuleAction::ShadowLog => {
            // Only offload TCP once non-empty payload passed or when policy requested L3/L4 only.
            let offload = pkt.ip_proto != IP_PROTO_TCP
                || outcome.facts_requested == FACT_L3_L4
                || !pkt.l4_payload.is_empty();
            if offload {
                let val = AllowFlowVal {
                    sni_hash,
                    etld1_hash,
                    ja4_hash,
                    flow_gen: 1,
                    rule_id: outcome.matched_rule_id.unwrap_or(0) as u32,
                    first_seen_sec: now_sec,
                    last_seen_sec: now_sec,
                    timeout_sec: FLOW_IDLE_TIMEOUT_SEC,
                    app_proto_id: 0,
                    state: FLOW_STATE_ALLOW,
                    flags: 0,
                    reserved: [0; 16],
                };
                let _ = allow_map.insert(&PodKey(pkt.flow_key), &PodAllow(val), 0);
            }
            (
                true,
                if offload {
                    "allow_offload"
                } else {
                    "allow_handshake"
                },
            )
        }
    }
}

fn attach_and_pin(
    prog: &mut Xdp,
    iface: &str,
    pin_dir: &std::path::Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let links_dir = pin_dir.join("links");
    std::fs::create_dir_all(&links_dir)?;
    let pin = links_dir.join(format!("xdp_{iface}"));
    let _ = std::fs::remove_file(&pin);
    let c_iface = CString::new(iface)?;
    let link_id = prog.attach(c_iface.as_c_str(), XdpMode::Driver)?;
    let link: FdLink = prog.take_link(link_id)?.try_into()?;
    link.pin(&pin)?;
    Ok(pin)
}

#[allow(clippy::too_many_lines)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = parse_args()?;
    let policy = compile_policy(&cfg.deny_snis)?;

    let ifindex_a = if_nametoindex(&cfg.iface_a)?;
    let ifindex_b = if_nametoindex(&cfg.iface_b)?;
    let obj_bytes = std::fs::read(&cfg.bpf_obj)?;
    let mut bpf = Ebpf::load(&obj_bytes)?;

    {
        let mut gcfg: Array<_, PodGlobalCfg> = Array::try_from(bpf.map_mut("GLOBAL_CFG").unwrap())?;
        gcfg.set(
            0,
            &PodGlobalCfg {
                override_active_mask: 0,
                default_fail_mode: cfg.fail_mode as u32,
                ifindex_a,
                ifindex_b,
                deploy_mode: cfg.deploy_mode,
                reserved: 0,
            },
            0,
        )?;
    }

    {
        let mut devmap: DevMap<_> = DevMap::try_from(bpf.map_mut("DEVMAP").unwrap())?;
        devmap.set(0, ifindex_a, None, 0)?;
        devmap.set(1, ifindex_b, None, 0)?;
    }

    {
        let mut q2w: Array<_, u32> = Array::try_from(bpf.map_mut("QUEUE_TO_WORKER_MAP").unwrap())?;
        q2w.set(0, &0, 0)?;
        q2w.set(MAX_QUEUES_PER_PORT, &0, 0)?;
    }

    if !cfg.deny_cidrs.is_empty() {
        let mut lpm: LpmTrie<_, [u8; 4], u32> =
            LpmTrie::try_from(bpf.map_mut("STAGE0_DENY_V4").unwrap())?;
        for cidr in &cfg.deny_cidrs {
            let (plen, octets) = parse_ipv4_cidr(cidr)?;
            lpm.insert(&LpmKey::new(u32::from(plen), octets), &1, 0)?;
        }
    }

    let xdp_cfg = AfXdpConfig {
        mtu_a: 1500,
        mtu_b: 1500,
        chunk_size: 4096,
        ring_depth: RING_DEPTH,
        total_rx_rings: 2,
        umem_frames: UMEM_FRAMES,
        bind_mode: XdpBindMode::Copy,
    };
    let umem = UmemRegion::allocate(&xdp_cfg)?;
    let mut pool = FramePool::new(UMEM_FRAMES as usize, u64::from(xdp_cfg.chunk_size))?;
    let mut sock_a = AfXdpSocket::bind(&cfg.iface_a, 0, &xdp_cfg, Arc::clone(&umem), None)?;
    let mut sock_b = AfXdpSocket::bind(
        &cfg.iface_b,
        0,
        &xdp_cfg,
        Arc::clone(&umem),
        Some(sock_a.raw_fd()),
    )?;

    {
        let mut xskmap: XskMap<_> = XskMap::try_from(bpf.map_mut("XSKMAP").unwrap())?;
        xskmap.set(0, sock_a.raw_fd(), 0)?;
        xskmap.set(MAX_QUEUES_PER_PORT, sock_b.raw_fd(), 0)?;
    }

    let prog: &mut Xdp = bpf.program_mut("thunderwall_xdp").unwrap().try_into()?;
    prog.load()?;
    let pin_a = attach_and_pin(prog, &cfg.iface_a, &cfg.pin_dir)?;
    let pin_b = attach_and_pin(prog, &cfg.iface_b, &cfg.pin_dir)?;

    // Take separate owned handles to maps needed in the hot loop.
    let mut ws_map: Array<_, PodWorkerState> =
        Array::try_from(bpf.take_map("WORKER_STATE_MAP").unwrap())?;
    let mut allow_map: HashMap<_, PodKey, PodAllow> =
        HashMap::try_from(bpf.take_map("ALLOW_FLOW_MAP").unwrap())?;
    let mut block_map: HashMap<_, PodKey, PodBlock> =
        HashMap::try_from(bpf.take_map("BLOCK_FLOW_MAP").unwrap())?;
    let mut arp_rb = RingBuf::try_from(bpf.take_map("ARP_RINGBUF").unwrap())?;

    let mut inflight_a = 0usize;
    let mut inflight_b = 0usize;
    refill_fill_queue(&mut sock_a, &mut pool, &mut inflight_a);
    refill_fill_queue(&mut sock_b, &mut pool, &mut inflight_b);

    let now_ns = clock_monotonic_ns()?;
    ws_map.set(
        0,
        &PodWorkerState(WorkerState {
            heartbeat_ns: now_ns,
            overloaded: 0,
            reserved: 0,
        }),
        0,
    )?;

    println!(
        "READY iface_a={}({}) iface_b={}({}) mode={} fail_mode={:?} pin_a={} pin_b={}",
        cfg.iface_a,
        ifindex_a,
        cfg.iface_b,
        ifindex_b,
        if cfg.deploy_mode == 1 {
            "span"
        } else {
            "inline"
        },
        cfg.fail_mode,
        pin_a.display(),
        pin_b.display()
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());

    let mut poller = AdaptivePoller::new(256, 10);
    let mut tls_scratch = TlsScratch::new();
    let start = Instant::now();
    let mut last_hb = Instant::now();
    let mut rx_buf = [XdpDesc::default(); BURST];
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    let mut drop_total = 0u64;
    let mut arp_total = 0u64;

    loop {
        if let Some(secs) = cfg.max_seconds
            && start.elapsed() >= Duration::from_secs(secs)
        {
            break;
        }

        if last_hb.elapsed() >= HEARTBEAT_INTERVAL {
            let hb = clock_monotonic_ns()?;
            ws_map.set(
                0,
                &PodWorkerState(WorkerState {
                    heartbeat_ns: hb,
                    overloaded: 0,
                    reserved: 0,
                }),
                0,
            )?;
            last_hb = Instant::now();
        }

        while let Some(item) = arp_rb.next() {
            arp_total += 1;
            println!("ARP_EVENT len={}", item.len());
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }

        let mut work = 0usize;
        work += drain_tx_cq(&mut sock_a, &mut pool);
        work += drain_tx_cq(&mut sock_b, &mut pool);

        let now_sec = (clock_monotonic_ns()? / 1_000_000_000) as u32;

        // Direction A -> B
        let n_a = sock_a.rx_burst(&mut rx_buf);
        inflight_a = inflight_a.saturating_sub(n_a);
        for desc in &rx_buf[..n_a] {
            rx_total += 1;
            work += 1;
            let action = sock_a
                .umem()
                .slice(desc.addr, desc.len)
                .map_or((false, "oob"), |frame| {
                    eval_and_offload(
                        frame,
                        &policy,
                        &mut tls_scratch,
                        &mut allow_map,
                        &mut block_map,
                        now_sec,
                    )
                });
            if action.0 && cfg.deploy_mode == 0 && sock_b.tx_enqueue(*desc) {
                tx_total += 1;
                sock_b.wakeup_tx_if_needed();
            } else {
                drop_total += 1;
                let _ = pool.release_cq_addr(desc.addr);
            }
            println!("L1_PKT dir=A->B len={} verdict={}", desc.len, action.1);
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }

        // Direction B -> A
        let n_b = sock_b.rx_burst(&mut rx_buf);
        inflight_b = inflight_b.saturating_sub(n_b);
        for desc in &rx_buf[..n_b] {
            rx_total += 1;
            work += 1;
            let action = sock_b
                .umem()
                .slice(desc.addr, desc.len)
                .map_or((false, "oob"), |frame| {
                    eval_and_offload(
                        frame,
                        &policy,
                        &mut tls_scratch,
                        &mut allow_map,
                        &mut block_map,
                        now_sec,
                    )
                });
            if action.0 && cfg.deploy_mode == 0 && sock_a.tx_enqueue(*desc) {
                tx_total += 1;
                sock_a.wakeup_tx_if_needed();
            } else {
                drop_total += 1;
                let _ = pool.release_cq_addr(desc.addr);
            }
            println!("L1_PKT dir=B->A len={} verdict={}", desc.len, action.1);
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }

        refill_fill_queue(&mut sock_a, &mut pool, &mut inflight_a);
        refill_fill_queue(&mut sock_b, &mut pool, &mut inflight_b);

        let tx_full = sock_a.tx_is_full() || sock_b.tx_is_full();
        if let PollAction::Sleep { events, timeout_ms } = poller.on_iteration(work, tx_full) {
            let _ = poll_fds(
                &[
                    (
                        sock_a.raw_fd(),
                        if events == 0 { POLLIN_BIT } else { events },
                    ),
                    (
                        sock_b.raw_fd(),
                        if events == 0 { POLLIN_BIT } else { events },
                    ),
                ],
                timeout_ms,
            )?;
        }
    }

    println!("STOP rx={rx_total} tx={tx_total} drop={drop_total} arp={arp_total}");
    if cfg.unpin_on_exit {
        let _ = std::fs::remove_file(&pin_a);
        let _ = std::fs::remove_file(&pin_b);
    }
    Ok(())
}
