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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg_attr(not(feature = "rpc"), allow(dead_code))]
mod control_bridge;
mod file_reload;
mod frag_bridge;
mod lifecycle;
mod live_control;
mod map_pin;
#[cfg(feature = "rpc")]
mod rpc_runtime;

use aya::Pod;
use aya::maps::lpm_trie::Key as LpmKey;
use aya::maps::{Array, DevMap, HashMap, LpmTrie, RingBuf, XskMap};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::xdp::XdpLink;
use aya::programs::{Xdp, XdpMode};
use control_bridge::{OverrideTracker, PodAllow, PodBlock, PodGlobalCfg, PodKey};
use file_reload::DirReloader;
use frag_bridge::{DEFAULT_EGRESS_L3_MTU, FragBridge, FragBridgeResult, MAX_EGRESS_FRAGS};
use lifecycle::{LifecycleAction, LifecycleTracker, TCP_FIN, TCP_RST, TCP_SYN};
#[cfg(feature = "rpc")]
use rpc_runtime::{
    ChannelControlHook, DEFAULT_CMD_QUEUE_CAPACITY, DEFAULT_CMD_TIMEOUT, RpcRuntimeConfig,
    spawn_rpc_runtime,
};
#[cfg(feature = "rpc")]
use thunderwall_api::{DualTelemetryRing, Scope, StatsDeltaTracker, TokenAuthorizer, TokenEntry};
use thunderwall_common::{
    AllowFlowVal, BlockFlowVal, FLOW_STATE_ALLOW, FLOW_STATE_CLOSING, FRAG_SLOT_INGRESS, FailMode,
    L2_FLAG_ALLOW_LLDP_A, L2_FLAG_ALLOW_LLDP_B, L2_FLAG_ALLOW_STP_A, L2_FLAG_ALLOW_STP_B,
    WorkerState,
};
use thunderwall_engine::{
    BackpressureMonitor, FlowOffload, Occupancy, PacketOutcome, PacketVerdict, Phase0Pipeline,
    PipelineConfig, PipelineReport,
};
use thunderwall_io::afxdp_abi::{AfXdpConfig, XdpBindMode, XdpDesc};
use thunderwall_io::afxdp_linux::{
    AfXdpSocket, PromiscGuard, UmemRegion, clock_monotonic_ns, if_nametoindex, pin_current_thread,
    poll_fds,
};
use thunderwall_io::parse::{IP_PROTO_TCP, IP_PROTO_UDP, ParsedFrame, parse_frame};
use thunderwall_io::poller::{AdaptivePoller, POLLIN_BIT, PollAction};
use thunderwall_io::umem::FramePool;
use thunderwall_policy::{PolicyCompiler, PolicySnapshot, RuleAction, RuleMode, RuleSpec};
#[cfg(feature = "rpc")]
use thunderwall_rpc::{BindMode, EngineState, WorkerStatus};

const MAX_QUEUES_PER_PORT: u32 = 32;
const RING_DEPTH: u32 = 256;
const UMEM_FRAMES: u32 = 2048; // 4 * 2 * 256
const FILL_TARGET: usize = 128;
const BURST: usize = 32;
const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(25);
const CONTROL_TICK_INTERVAL: Duration = Duration::from_millis(250);
const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(500);
#[cfg(feature = "rpc")]
const TELEMETRY_RING_CAPACITY: usize = 1024;
#[cfg(feature = "rpc")]
const STATS_TRACKER_CAPACITY: usize = 16_384;
const FLOW_IDLE_TIMEOUT_SEC: u32 = 300;
const LIFECYCLE_CAPACITY: usize = 4_096;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::Relaxed);
}

fn install_shutdown_handlers() -> std::io::Result<()> {
    // SAFETY: `libc::sigaction` is plain-old-data and zero-initialization is valid.
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = handle_shutdown_signal as *const () as usize;
    // Leave `SA_RESTART` unset so blocking `poll_fds` wakes immediately with `EINTR`.
    sa.sa_flags = 0;
    // SAFETY: `sa.sa_mask` is uniquely owned and valid for `sigemptyset`.
    if unsafe { libc::sigemptyset(&raw mut sa.sa_mask) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: `sa` registers an async-signal-safe handler with an initialized mask.
        if unsafe { libc::sigaction(sig, &raw const sa, std::ptr::null_mut()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct PodWorkerState(WorkerState);
// SAFETY: `WorkerState` is `#[repr(C)]` 16 bytes with fixed integer fields and no padding.
unsafe impl Pod for PodWorkerState {}

#[expect(clippy::struct_excessive_bools)]
struct Config {
    bpf_obj: PathBuf,
    iface_a: String,
    iface_b: String,
    pin_dir: PathBuf,
    xdp_mode: XdpMode,
    fail_mode: FailMode,
    deploy_mode: u32,
    deny_snis: Vec<String>,
    deny_cidrs: Vec<String>,
    deny_tag_ips: Vec<std::net::Ipv4Addr>,
    deny_ssh: bool,
    allow_stp: bool,
    allow_lldp: bool,
    max_seconds: Option<u64>,
    unpin_on_exit: bool,
    no_promisc: bool,
    cpu: Option<usize>,
    watch_dir: Option<PathBuf>,
    #[cfg(feature = "rpc")]
    rpc: Option<RpcRuntimeConfig>,
}

#[cfg(feature = "rpc")]
fn parse_token_arg(flag: &str, value: Option<String>, scope: Scope) -> Result<TokenEntry, String> {
    let token = value.ok_or_else(|| format!("missing {flag}"))?;
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "{flag} must be non-empty printable ASCII without whitespace"
        ));
    }
    Ok(TokenEntry { token, scope })
}

fn parse_xdp_mode(raw: &str) -> Result<XdpMode, String> {
    match raw {
        "drv" => Ok(XdpMode::Driver),
        "skb" => Ok(XdpMode::Skb),
        other => Err(format!("invalid --xdp-mode: {other} (expected drv or skb)")),
    }
}

#[allow(clippy::too_many_lines)]
fn parse_args() -> Result<Config, String> {
    let mut bpf_obj = None;
    let mut iface_a = None;
    let mut iface_b = None;
    let mut pin_dir = PathBuf::from("/sys/fs/bpf/thunderwall");
    let mut xdp_mode = XdpMode::Driver;
    let mut fail_mode = FailMode::Open;
    let mut deploy_mode = 0u32;
    let mut deny_snis = Vec::new();
    let mut deny_cidrs = Vec::new();
    let mut deny_tag_ips = Vec::new();
    let mut deny_ssh = false;
    let mut allow_stp = false;
    let mut allow_lldp = false;
    let mut max_seconds = None;
    let mut unpin_on_exit = false;
    let mut no_promisc = false;
    let mut cpu = None;
    let mut watch_dir = None;
    #[cfg(feature = "rpc")]
    let mut rpc_bind: Option<std::net::SocketAddr> = None;
    #[cfg(feature = "rpc")]
    let mut rpc_uds: Option<PathBuf> = None;
    #[cfg(feature = "rpc")]
    let mut unsafe_allow_plaintext_bind = false;
    #[cfg(feature = "rpc")]
    let mut rpc_tokens: Vec<TokenEntry> = Vec::new();

    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--bpf-obj" => bpf_obj = Some(PathBuf::from(it.next().ok_or("missing --bpf-obj")?)),
            "--iface-a" => iface_a = Some(it.next().ok_or("missing --iface-a")?),
            "--iface-b" => iface_b = Some(it.next().ok_or("missing --iface-b")?),
            "--pin-dir" => pin_dir = PathBuf::from(it.next().ok_or("missing --pin-dir")?),
            "--xdp-mode" => {
                let s = it.next().ok_or("missing --xdp-mode")?;
                xdp_mode = parse_xdp_mode(&s)?;
            }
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
            "--deny-tag-ip" => {
                let s = it.next().ok_or("missing --deny-tag-ip")?;
                deny_tag_ips.push(s.parse().map_err(|e| format!("bad --deny-tag-ip: {e}"))?);
            }
            "--deny-ssh" => deny_ssh = true,
            "--allow-stp" => allow_stp = true,
            "--allow-lldp" => allow_lldp = true,
            "--max-seconds" => {
                let s = it.next().ok_or("missing --max-seconds")?;
                max_seconds = Some(
                    s.parse::<u64>()
                        .map_err(|e| format!("bad --max-seconds: {e}"))?,
                );
            }
            "--unpin-on-exit" => unpin_on_exit = true,
            "--no-promisc" => no_promisc = true,
            "--cpu" => {
                let s = it.next().ok_or("missing --cpu")?;
                cpu = Some(s.parse::<usize>().map_err(|e| format!("bad --cpu: {e}"))?);
            }
            "--watch-dir" => {
                watch_dir = Some(PathBuf::from(it.next().ok_or("missing --watch-dir")?));
            }
            #[cfg(feature = "rpc")]
            "--rpc-bind" => {
                let s = it.next().ok_or("missing --rpc-bind")?;
                rpc_bind = Some(s.parse().map_err(|e| format!("bad --rpc-bind: {e}"))?);
            }
            #[cfg(feature = "rpc")]
            "--rpc-uds" => rpc_uds = Some(PathBuf::from(it.next().ok_or("missing --rpc-uds")?)),
            #[cfg(feature = "rpc")]
            "--unsafe-allow-plaintext-bind" => unsafe_allow_plaintext_bind = true,
            #[cfg(feature = "rpc")]
            "--token-admin" => {
                rpc_tokens.push(parse_token_arg("--token-admin", it.next(), Scope::Admin)?);
            }
            #[cfg(feature = "rpc")]
            "--token-intel" => {
                rpc_tokens.push(parse_token_arg("--token-intel", it.next(), Scope::Intel)?);
            }
            #[cfg(feature = "rpc")]
            "--token-readonly" => {
                rpc_tokens.push(parse_token_arg(
                    "--token-readonly",
                    it.next(),
                    Scope::ReadOnly,
                )?);
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    #[cfg(feature = "rpc")]
    let rpc = match (rpc_bind, rpc_uds) {
        (Some(_), Some(_)) => {
            return Err("--rpc-bind and --rpc-uds are mutually exclusive".to_owned());
        }
        (Some(bind), None) => {
            let bind_mode = BindMode::TcpPlaintext {
                bind,
                unsafe_allow_plaintext_bind,
            };
            bind_mode.validate_bind().map_err(|e| e.to_string())?;
            Some(RpcRuntimeConfig {
                bind_mode,
                authorizer: (!rpc_tokens.is_empty()).then(|| TokenAuthorizer::new(rpc_tokens)),
            })
        }
        (None, Some(socket_path)) => Some(RpcRuntimeConfig {
            bind_mode: BindMode::Uds { socket_path },
            authorizer: (!rpc_tokens.is_empty()).then(|| TokenAuthorizer::new(rpc_tokens)),
        }),
        (None, None) => {
            if !rpc_tokens.is_empty() || unsafe_allow_plaintext_bind {
                return Err(
                    "--token-* and --unsafe-allow-plaintext-bind require --rpc-bind or --rpc-uds"
                        .to_owned(),
                );
            }
            None
        }
    };

    Ok(Config {
        bpf_obj: bpf_obj.ok_or("required: --bpf-obj <path>")?,
        iface_a: iface_a.ok_or("required: --iface-a <name>")?,
        iface_b: iface_b.ok_or("required: --iface-b <name>")?,
        pin_dir,
        xdp_mode,
        fail_mode,
        deploy_mode,
        deny_snis,
        deny_cidrs,
        deny_tag_ips,
        deny_ssh,
        allow_stp,
        allow_lldp,
        max_seconds,
        unpin_on_exit,
        no_promisc,
        cpu,
        watch_dir,
        #[cfg(feature = "rpc")]
        rpc,
    })
}

fn deny_rule(
    priority: u32,
    id: String,
    ip_protos: Vec<u8>,
    dst_ports: Vec<(u16, u16)>,
    cel_expr: String,
) -> RuleSpec {
    RuleSpec {
        priority,
        id,
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos,
        dst_ports,
        cel_expr,
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

fn compile_policy(
    deny_snis: &[String],
    deny_ssh: bool,
) -> Result<PolicySnapshot, Box<dyn std::error::Error>> {
    let mut rules = Vec::with_capacity(deny_snis.len() + 1);
    for (idx, sni) in deny_snis.iter().enumerate() {
        // `tls.*` facts are shared by TLS-over-TCP and QUIC-over-UDP Initial packets.
        rules.push(deny_rule(
            (idx as u32) + 10,
            format!("deny-sni-{idx}"),
            vec![IP_PROTO_TCP, IP_PROTO_UDP],
            vec![(443, 443)],
            format!("tls.sni == '{sni}'"),
        ));
    }
    if deny_ssh {
        rules.push(deny_rule(
            1_000,
            "deny-ssh".to_string(),
            vec![IP_PROTO_TCP],
            Vec::new(),
            "ssh.present".to_string(),
        ));
    }
    Ok(PolicyCompiler::compile(&rules, RuleAction::Allow)?)
}

enum ParsedCidr {
    V4(u32, [u8; 4]),
    V6(u32, [u8; 16]),
}

fn parse_cidr(s: &str) -> Result<ParsedCidr, String> {
    let (ip_s, plen_s) = s
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR {s}"))?;
    let plen: u32 = plen_s
        .parse()
        .map_err(|_| format!("invalid prefix {plen_s}"))?;
    let ip: std::net::IpAddr = ip_s.parse().map_err(|_| format!("invalid IP {ip_s}"))?;
    match ip {
        std::net::IpAddr::V4(v4) if plen <= 32 => Ok(ParsedCidr::V4(plen, v4.octets())),
        std::net::IpAddr::V6(v6) if plen <= 128 => Ok(ParsedCidr::V6(plen, v6.octets())),
        _ => Err(format!("prefix out of range in {s}")),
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

/// Mirrors a final enforced flow decision into the L0 maps so later packets skip L1.
fn apply_offload(
    off: &FlowOffload,
    now_sec: u32,
    allow_map: &mut HashMap<aya::maps::MapData, PodKey, PodAllow>,
    block_map: &mut HashMap<aya::maps::MapData, PodKey, PodBlock>,
) {
    let rule_id = off.decision.matched_rule_id.map_or(0, |id| id as u32);
    let key = PodKey(off.flow_key);
    if off.action == RuleAction::Drop {
        let val = BlockFlowVal {
            flow_id: off.decision.sni_hash,
            expire_sec: now_sec.saturating_add(FLOW_IDLE_TIMEOUT_SEC),
            rule_id,
            flow_gen: 1,
            reason: 1,
            flags: 0,
        };
        let _ = block_map.insert(&key, &PodBlock(val), 0);
    } else {
        let val = AllowFlowVal {
            sni_hash: off.decision.sni_hash,
            etld1_hash: off.decision.etld1_hash,
            ja4_hash: off.decision.ja4_hash,
            flow_gen: 1,
            rule_id,
            first_seen_sec: now_sec,
            last_seen_sec: now_sec,
            timeout_sec: FLOW_IDLE_TIMEOUT_SEC,
            app_proto_id: 0,
            state: FLOW_STATE_ALLOW,
            flags: 0,
            reserved: [0; 16],
        };
        let _ = allow_map.insert(&key, &PodAllow(val), 0);
    }
}

/// Maps an engine outcome to `(forward?, log label, deferred allow offload)`.
///
/// Enforced `Drop` offloads are written to `BLOCK_FLOW_MAP` immediately without TX.
/// Enforced `Allow` offloads are deferred until after `sock_peer.tx_enqueue` succeeds
/// (iron rule #1: never install `ALLOW_FLOW_MAP` before the confirming packet is queued).
fn resolve_outcome(
    outcome: Option<PacketOutcome>,
    now_sec: u32,
    allow_map: &mut HashMap<aya::maps::MapData, PodKey, PodAllow>,
    block_map: &mut HashMap<aya::maps::MapData, PodKey, PodBlock>,
) -> (bool, &'static str, Option<FlowOffload>) {
    let Some(outcome) = outcome else {
        return (false, "oob", None);
    };
    let mut deferred_allow = None;
    let mut offloaded = false;
    if let Some(off) = outcome.offload {
        if off.action == RuleAction::Drop {
            apply_offload(&off, now_sec, allow_map, block_map);
            offloaded = true;
        } else {
            deferred_allow = Some(off);
        }
    }
    let (forward, label) = match (outcome.verdict, offloaded || deferred_allow.is_some()) {
        (PacketVerdict::Forward, true) => (true, "allow_offload"),
        (PacketVerdict::Forward, false) => (true, "forward"),
        (PacketVerdict::Drop, true) => (false, "drop_block_offload"),
        (PacketVerdict::Drop, false) => (false, "drop"),
        (PacketVerdict::Hold, _) => (false, "hold"),
    };
    (forward, label, deferred_allow)
}

/// Runs bidirectional TCP lifecycle confirmation for control packets arriving on already-allowed flows.
fn handle_lifecycle_ctrl(
    frame: &[u8],
    was_offloaded_before: bool,
    tracker: &mut LifecycleTracker,
    pipeline: &mut Phase0Pipeline,
    allow_map: &mut HashMap<aya::maps::MapData, PodKey, PodAllow>,
    now_sec: u32,
) {
    if !was_offloaded_before {
        return;
    }
    let Ok(ParsedFrame::Ip(pkt)) = parse_frame(frame) else {
        return;
    };
    if pkt.ip_proto != IP_PROTO_TCP || !pkt.csum_valid {
        return;
    }
    if (pkt.tcp_flags & (TCP_SYN | TCP_FIN | TCP_RST)) == 0 {
        return;
    }
    let key = PodKey(pkt.flow_key);
    let Ok(mut entry) = allow_map.get(&key, 0) else {
        // Ignore un-offloaded flows (e.g., pending split TLS handshakes or Shadow rules).
        return;
    };
    match tracker.on_tcp_ctrl(pkt.flow_key, pkt.is_forward, pkt.tcp_flags, now_sec) {
        LifecycleAction::None => {}
        LifecycleAction::MarkClosing { ttl_sec, .. } => {
            entry.0.state = FLOW_STATE_CLOSING;
            entry.0.last_seen_sec = now_sec;
            entry.0.timeout_sec = ttl_sec;
            let _ = allow_map.insert(&key, &entry, 0);
            println!("LIFECYCLE action=closing ttl={ttl_sec}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        LifecycleAction::ResetToProbing { flow_key } => {
            let _ = allow_map.remove(&key);
            let _ = pipeline.reset_flow(&flow_key);
            println!("LIFECYCLE action=reset_to_probing");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
    }
}

struct RxContext<'a> {
    deploy_mode: u32,
    frag_bridge: &'a mut FragBridge,
    pipeline: &'a mut Phase0Pipeline,
    lifecycle: &'a mut LifecycleTracker,
    report: &'a mut PipelineReport,
    allow_map: &'a mut HashMap<aya::maps::MapData, PodKey, PodAllow>,
    block_map: &'a mut HashMap<aya::maps::MapData, PodKey, PodBlock>,
    pool: &'a mut FramePool,
    tx_total: &'a mut u64,
    drop_total: &'a mut u64,
    #[cfg(feature = "rpc")]
    telemetry_ring: Option<&'a DualTelemetryRing>,
}

fn emit_drop_verdict_if_enabled(outcome: Option<PacketOutcome>, ctx: &RxContext<'_>) {
    #[cfg(feature = "rpc")]
    if let (
        Some(ring),
        Some(PacketOutcome {
            offload: Some(off), ..
        }),
    ) = (ctx.telemetry_ring, outcome)
        && off.action == RuleAction::Drop
    {
        live_control::emit_offload_verdict(ring, &off);
    }
    #[cfg(not(feature = "rpc"))]
    let _ = (outcome, ctx);
}

fn emit_allow_verdict_if_enabled(off: &FlowOffload, ctx: &RxContext<'_>) {
    #[cfg(feature = "rpc")]
    if let Some(ring) = ctx.telemetry_ring {
        live_control::emit_offload_verdict(ring, off);
    }
    #[cfg(not(feature = "rpc"))]
    let _ = (off, ctx);
}

fn handle_reassembled_frag(
    dir: &str,
    desc: XdpDesc,
    len: usize,
    sock_tx: &mut AfXdpSocket,
    now_sec: u32,
    ctx: &mut RxContext<'_>,
) {
    let reasm_frame = &ctx.frag_bridge.out_frame()[..len];
    let outcome = Some(ctx.pipeline.inspect_frame(reasm_frame, now_sec, ctx.report));
    let (should_forward, mut label, deferred_allow) =
        resolve_outcome(outcome, now_sec, ctx.allow_map, ctx.block_map);
    emit_drop_verdict_if_enabled(outcome, ctx);
    let already_allowed = matches!(
        outcome,
        Some(PacketOutcome {
            verdict: PacketVerdict::Forward,
            offload: None,
        })
    );
    handle_lifecycle_ctrl(
        reasm_frame,
        already_allowed,
        ctx.lifecycle,
        ctx.pipeline,
        ctx.allow_map,
        now_sec,
    );
    // Release the raw ingress fragment descriptor immediately; if allowed in inline mode,
    // re-fragment oversized datagrams into `DEFAULT_EGRESS_L3_MTU`, allocate exclusive fresh
    // chunks, and enqueue the entire fragment batch atomically before installing any deferred
    // `ALLOW_FLOW_MAP` entry (iron rule #1).
    let _ = ctx.pool.release_cq_addr(desc.addr);
    let ipv6_frag_id = ctx.frag_bridge.last_ipv6_frag_id();
    let frame_bytes = &ctx.frag_bridge.out_frame()[..len];
    if should_forward && ctx.deploy_mode == 0 {
        let mut alloc_addrs = [0u64; MAX_EGRESS_FRAGS];
        let mut tx_descs = [XdpDesc::default(); MAX_EGRESS_FRAGS];
        let mut frag_count = 0usize;
        let mut write_failed = false;

        let frag_res = frag_bridge::fragment_egress_frame(
            frame_bytes,
            DEFAULT_EGRESS_L3_MTU,
            ipv6_frag_id,
            |frag| {
                if write_failed || frag_count >= MAX_EGRESS_FRAGS {
                    write_failed = true;
                    return;
                }
                if frag.len() > sock_tx.umem().max_frame_len() {
                    write_failed = true;
                    return;
                }
                let Some(base_addr) = ctx.pool.alloc() else {
                    write_failed = true;
                    return;
                };
                // SAFETY: `base_addr` was freshly allocated from the single shared `FramePool`
                // and is not referenced by any ring or active `UmemRegion::slice` borrow.
                let Some(tx_desc) = (unsafe { sock_tx.umem().write_chunk(base_addr, frag) }) else {
                    let _ = ctx.pool.release_cq_addr(base_addr);
                    write_failed = true;
                    return;
                };
                alloc_addrs[frag_count] = base_addr;
                tx_descs[frag_count] = tx_desc;
                frag_count += 1;
            },
        );

        let sent = frag_res.is_ok()
            && !write_failed
            && frag_count > 0
            && sock_tx.tx_enqueue_batch(&tx_descs[..frag_count]);
        if sent {
            *ctx.tx_total += frag_count as u64;
            sock_tx.wakeup_tx_if_needed();
            if let Some(off) = &deferred_allow {
                apply_offload(off, now_sec, ctx.allow_map, ctx.block_map);
                emit_allow_verdict_if_enabled(off, ctx);
            }
            println!(
                "L1_FRAG status=reassembled_forward len={len} frags={frag_count} dir={dir} verdict={label}"
            );
        } else {
            for &addr in &alloc_addrs[..frag_count] {
                let _ = ctx.pool.release_cq_addr(addr);
            }
            *ctx.drop_total += 1;
            if deferred_allow.is_some() {
                label = "drop";
            }
            println!("L1_FRAG status=reassembled_drop len={len} dir={dir} verdict={label}");
        }
    } else {
        *ctx.drop_total += 1;
        if deferred_allow.is_some() {
            label = "drop";
        }
        println!("L1_FRAG status=reassembled_drop len={len} dir={dir} verdict={label}");
    }
}

fn process_rx_desc(
    dir: &str,
    desc: XdpDesc,
    sock_rx: &AfXdpSocket,
    sock_tx: &mut AfXdpSocket,
    now_ns: u64,
    now_sec: u32,
    ctx: &mut RxContext<'_>,
) {
    ctx.report.decisions.clear();
    let Some(frame) = sock_rx.umem().slice(desc.addr, desc.len) else {
        let (_, label, _) = resolve_outcome(None, now_sec, ctx.allow_map, ctx.block_map);
        *ctx.drop_total += 1;
        let _ = ctx.pool.release_cq_addr(desc.addr);
        println!("L1_PKT dir={dir} len={} verdict={label}", desc.len);
        let _ = std::io::Write::flush(&mut std::io::stdout());
        return;
    };

    match ctx.frag_bridge.process_frame(frame, now_ns) {
        FragBridgeResult::NotFragment => {
            let outcome = Some(ctx.pipeline.inspect_frame(frame, now_sec, ctx.report));
            let (should_forward, mut label, deferred_allow) =
                resolve_outcome(outcome, now_sec, ctx.allow_map, ctx.block_map);
            emit_drop_verdict_if_enabled(outcome, ctx);
            let already_allowed = matches!(
                outcome,
                Some(PacketOutcome {
                    verdict: PacketVerdict::Forward,
                    offload: None,
                })
            );
            handle_lifecycle_ctrl(
                frame,
                already_allowed,
                ctx.lifecycle,
                ctx.pipeline,
                ctx.allow_map,
                now_sec,
            );
            if should_forward && ctx.deploy_mode == 0 && sock_tx.tx_enqueue(desc) {
                *ctx.tx_total += 1;
                sock_tx.wakeup_tx_if_needed();
                if let Some(off) = deferred_allow {
                    apply_offload(&off, now_sec, ctx.allow_map, ctx.block_map);
                    emit_allow_verdict_if_enabled(&off, ctx);
                }
            } else {
                if deferred_allow.is_some() {
                    label = "drop";
                }
                *ctx.drop_total += 1;
                let _ = ctx.pool.release_cq_addr(desc.addr);
            }
            println!("L1_PKT dir={dir} len={} verdict={label}", desc.len);
        }
        FragBridgeResult::Pending => {
            *ctx.drop_total += 1;
            let _ = ctx.pool.release_cq_addr(desc.addr);
            println!("L1_FRAG status=pending dir={dir} len={}", desc.len);
        }
        FragBridgeResult::Dropped(reason) => {
            *ctx.drop_total += 1;
            let _ = ctx.pool.release_cq_addr(desc.addr);
            println!(
                "L1_FRAG status=drop reason={reason} dir={dir} len={}",
                desc.len
            );
        }
        FragBridgeResult::Reassembled { len } => {
            handle_reassembled_frag(dir, desc, len, sock_tx, now_sec, ctx);
        }
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());
}

fn enable_promisc_guard(iface: &str, no_promisc: bool) -> std::io::Result<Option<PromiscGuard>> {
    if no_promisc {
        return Ok(None);
    }
    let guard = PromiscGuard::enable(iface)?;
    println!(
        "PROMISC iface={iface} enabled={} already={}",
        guard.changed(),
        guard.was_already_promisc()
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());
    Ok(Some(guard))
}

fn restore_promisc_guard(iface: &str, guard: Option<PromiscGuard>) {
    if let Some(guard) = guard
        && let Err(err) = guard.restore()
    {
        eprintln!("WARN promisc restore iface={iface} err={err}");
    }
}

fn attach_and_pin(
    prog: &mut Xdp,
    iface: &str,
    mode: XdpMode,
    pin_dir: &std::path::Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let links_dir = pin_dir.join("links");
    std::fs::create_dir_all(&links_dir)?;
    let pin = links_dir.join(format!("xdp_{iface}"));
    if pin.exists() {
        match PinnedLink::from_pin(&pin) {
            Ok(pinned) => {
                // Keep the bpffs pin intact so `bpf_link_update` swaps the program in place
                // with zero detach window if `attach_to_link` fails or SIGKILL arrives.
                let fd_link: FdLink = pinned.into();
                let xdp_link: XdpLink = fd_link.try_into()?;
                let link_id = prog.attach_to_link(xdp_link)?;
                // Closing our duplicate fd leaves the bpffs pin holding the updated link alive.
                drop(prog.take_link(link_id)?);
                println!(
                    "XDP_LINK iface={iface} action=replaced pin={}",
                    pin.display()
                );
                let _ = std::io::Write::flush(&mut std::io::stdout());
                return Ok(pin);
            }
            Err(err) => {
                eprintln!("WARN XDP_LINK iface={iface} stale_pin_err={err}");
                let _ = std::fs::remove_file(&pin);
            }
        }
    }
    let c_iface = CString::new(iface)?;
    let link_id = prog.attach(c_iface.as_c_str(), mode)?;
    let link: FdLink = prog.take_link(link_id)?.try_into()?;
    link.pin(&pin)?;
    println!(
        "XDP_LINK iface={iface} action=attached mode={mode:?} pin={}",
        pin.display()
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());
    Ok(pin)
}

#[allow(clippy::too_many_lines)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = parse_args()?;
    install_shutdown_handlers()?;
    let policy = compile_policy(&cfg.deny_snis, cfg.deny_ssh)?;

    let ifindex_a = if_nametoindex(&cfg.iface_a)?;
    let ifindex_b = if_nametoindex(&cfg.iface_b)?;
    let obj_bytes = std::fs::read(&cfg.bpf_obj)?;
    let (mut bpf, pin_stats) = map_pin::load_ebpf_with_pinned_maps(&obj_bytes, &cfg.pin_dir)?;
    println!(
        "BPF_MAPS dir={} pinned={} reused={} created={}",
        map_pin::maps_pin_dir(&cfg.pin_dir).display(),
        pin_stats.pinned,
        pin_stats.reused,
        pin_stats.created
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());

    let existing_global_cfg = if pin_stats.reused > 0 {
        let gcfg: Array<_, PodGlobalCfg> = Array::try_from(bpf.map("GLOBAL_CFG").unwrap())?;
        Some(gcfg.get(&0, 0)?)
    } else {
        None
    };
    let has_bypass_flow = {
        let bypass_flow: HashMap<_, PodKey, u32> =
            HashMap::try_from(bpf.map("STAGE0_BYPASS_FLOW").unwrap())?;
        bypass_flow.keys().next().transpose()?.is_some()
    };

    let mut l2_flags = 0u32;
    if cfg.allow_stp {
        l2_flags |= L2_FLAG_ALLOW_STP_A | L2_FLAG_ALLOW_STP_B;
    }
    if cfg.allow_lldp {
        l2_flags |= L2_FLAG_ALLOW_LLDP_A | L2_FLAG_ALLOW_LLDP_B;
    }
    let cli_global_cfg = PodGlobalCfg {
        override_active_mask: 0,
        default_fail_mode: cfg.fail_mode as u32,
        ifindex_a,
        ifindex_b,
        deploy_mode: cfg.deploy_mode,
        l2_flags,
        frag_xsk_slot: FRAG_SLOT_INGRESS,
        reserved: 0,
    };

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
        let mut deny_v4 = Vec::new();
        let mut deny_v6 = Vec::new();
        for cidr in &cfg.deny_cidrs {
            match parse_cidr(cidr)? {
                ParsedCidr::V4(plen, octets) => deny_v4.push((plen, octets)),
                ParsedCidr::V6(plen, octets) => deny_v6.push((plen, octets)),
            }
        }
        if !deny_v4.is_empty() {
            let mut lpm4: LpmTrie<_, [u8; 4], u32> =
                LpmTrie::try_from(bpf.map_mut("STAGE0_DENY_V4").unwrap())?;
            for (plen, octets) in deny_v4 {
                lpm4.insert(&LpmKey::new(plen, octets), &1, 0)?;
            }
        }
        if !deny_v6.is_empty() {
            let mut lpm6: LpmTrie<_, [u8; 16], u32> =
                LpmTrie::try_from(bpf.map_mut("STAGE0_DENY_V6").unwrap())?;
            for (plen, octets) in deny_v6 {
                lpm6.insert(&LpmKey::new(plen, octets), &1, 0)?;
            }
        }
    }

    if !cfg.deny_tag_ips.is_empty() {
        let mut tag_map: HashMap<_, [u8; 4], u32> =
            HashMap::try_from(bpf.map_mut("IP_TAG_V4_MAP").unwrap())?;
        for ip in &cfg.deny_tag_ips {
            tag_map.insert(&ip.octets(), &1, 0)?;
        }
    }

    let mut promisc_a = enable_promisc_guard(&cfg.iface_a, cfg.no_promisc)?;
    let mut promisc_b = enable_promisc_guard(&cfg.iface_b, cfg.no_promisc)?;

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

    // Take separate owned handles to maps needed in the hot loop and rehydrate control state
    // BEFORE attaching/replacing XDP so reused pinned maps stay consistent with `GLOBAL_CFG`.
    let mut ws_map: Array<_, PodWorkerState> =
        Array::try_from(bpf.take_map("WORKER_STATE_MAP").unwrap())?;
    let mut allow_map: HashMap<_, PodKey, PodAllow> =
        HashMap::try_from(bpf.take_map("ALLOW_FLOW_MAP").unwrap())?;
    let mut block_map: HashMap<_, PodKey, PodBlock> =
        HashMap::try_from(bpf.take_map("BLOCK_FLOW_MAP").unwrap())?;
    let mut arp_rb = RingBuf::try_from(bpf.take_map("ARP_RINGBUF").unwrap())?;
    let mut control_maps = live_control::LiveControlMaps::take_from(&mut bpf)?;

    let mut override_tracker = OverrideTracker::new();
    let _rehydrated = control_maps.rehydrate_overrides(&mut override_tracker)?;
    let init_ns = clock_monotonic_ns()?;
    let init_sec = (init_ns / 1_000_000_000) as u32;
    let (init_reaped, init_override_mask) =
        override_tracker.reap_expired(&mut control_maps, init_sec)?;
    if init_reaped > 0 {
        println!("RPC_OVERRIDE_REAP count={init_reaped} mask=0x{init_override_mask:x}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
    let merged_cfg = map_pin::merge_global_cfg(
        existing_global_cfg,
        cli_global_cfg,
        override_tracker.active_mask(),
        control_maps.has_ip_tag_v4(),
        control_maps.has_bypass_cidrs(),
        has_bypass_flow,
    );
    control_maps.write_merged_global_cfg(&merged_cfg)?;

    let prog: &mut Xdp = bpf.program_mut("thunderwall_xdp").unwrap().try_into()?;
    prog.load()?;
    let pin_a = attach_and_pin(prog, &cfg.iface_a, cfg.xdp_mode, &cfg.pin_dir)?;
    let pin_b = attach_and_pin(prog, &cfg.iface_b, cfg.xdp_mode, &cfg.pin_dir)?;
    // Once pinned links stay live after process exit, disarm immediately so abnormal event-loop
    // errors leave IFF_PROMISC intact alongside the pinned XDP programs.
    if !cfg.unpin_on_exit {
        if let Some(guard) = promisc_b.as_mut() {
            guard.disarm();
        }
        if let Some(guard) = promisc_a.as_mut() {
            guard.disarm();
        }
    }

    #[cfg(feature = "rpc")]
    let mut rpc_session = if let Some(rpc_cfg) = cfg.rpc {
        let (cmd_tx, cmd_rx) = std::sync::mpsc::sync_channel(DEFAULT_CMD_QUEUE_CAPACITY);
        let hook = Arc::new(ChannelControlHook::new(cmd_tx, DEFAULT_CMD_TIMEOUT));
        let ring = Arc::new(DualTelemetryRing::new(
            TELEMETRY_RING_CAPACITY,
            TELEMETRY_RING_CAPACITY,
        ));
        let state = Arc::new(EngineState::default().with_hook(hook));
        let bind_label = match &rpc_cfg.bind_mode {
            BindMode::Uds { socket_path } => format!("unix://{}", socket_path.display()),
            BindMode::TcpPlaintext { bind, .. } => format!("http://{bind}"),
        };
        let handle = spawn_rpc_runtime(rpc_cfg, Arc::clone(&state), Arc::clone(&ring))?;
        println!("RPC_READY addr={bind_label}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        Some((
            handle,
            state,
            ring,
            cmd_rx,
            StatsDeltaTracker::new(STATS_TRACKER_CAPACITY),
        ))
    } else {
        None
    };

    // Pin the L1 worker thread AFTER spawning Core 0 `tw-core0-rpc` so the control plane thread
    // does not inherit the L1 worker's CPU affinity.
    if let Some(cpu_id) = cfg.cpu {
        pin_current_thread(cpu_id)?;
        println!("CPU_PIN cpu={cpu_id}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }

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

    let pipeline_cfg = PipelineConfig::default();
    let mut poller = AdaptivePoller::new(256, 10);
    let mut frag_bridge = FragBridge::new();
    let mut pipeline = Phase0Pipeline::new(policy, &pipeline_cfg);
    let mut dir_reloader = match cfg.watch_dir {
        Some(dir) => {
            let mut reloader = DirReloader::new(dir, WATCH_POLL_INTERVAL)?;
            if let Some(event) = reloader.poll()? {
                let watch_sec = (now_ns / 1_000_000_000) as u32;
                live_control::apply_file_reload_event(
                    event,
                    &mut control_maps,
                    &mut pipeline,
                    &mut allow_map,
                    &mut block_map,
                    watch_sec,
                    FLOW_IDLE_TIMEOUT_SEC,
                );
            }
            Some(reloader)
        }
        None => None,
    };
    let mut bp_monitor = BackpressureMonitor::new();
    let mut lifecycle = LifecycleTracker::new(LIFECYCLE_CAPACITY);
    let mut report = PipelineReport::default();
    let start = Instant::now();
    let mut last_hb = Instant::now();
    let mut last_ctrl_tick = Instant::now();
    let mut last_watch_poll = Instant::now();
    let mut rx_buf = [XdpDesc::default(); BURST];
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    let mut drop_total = 0u64;
    let mut arp_total = 0u64;

    let stop_reason = loop {
        if SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
            break "signal";
        }
        if let Some(secs) = cfg.max_seconds
            && start.elapsed() >= Duration::from_secs(secs)
        {
            break "timeout";
        }

        let prev_overloaded = bp_monitor.is_overloaded();
        let now_overloaded = bp_monitor.update(&[
            Occupancy {
                used: pool.total_frames().saturating_sub(pool.free_count()),
                capacity: pool.total_frames(),
            },
            Occupancy {
                used: pipeline.active_flows(),
                capacity: pipeline_cfg.flow_capacity,
            },
        ]);
        if now_overloaded != prev_overloaded || last_hb.elapsed() >= HEARTBEAT_INTERVAL {
            let hb = clock_monotonic_ns()?;
            ws_map.set(
                0,
                &PodWorkerState(WorkerState {
                    heartbeat_ns: hb,
                    overloaded: bp_monitor.as_u32(),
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

        let tick_ns = clock_monotonic_ns()?;
        let now_sec = (tick_ns / 1_000_000_000) as u32;
        #[cfg(feature = "rpc")]
        if let Some((_, _, _, cmd_rx, _)) = rpc_session.as_mut() {
            work += live_control::drain_control_cmds(
                cmd_rx,
                &mut control_maps,
                &mut override_tracker,
                &mut pipeline,
                &mut allow_map,
                &mut block_map,
                now_sec,
                FLOW_IDLE_TIMEOUT_SEC,
            );
        }
        if let Some(reloader) = dir_reloader.as_mut()
            && last_watch_poll.elapsed() >= reloader.poll_interval()
        {
            match reloader.poll() {
                Ok(Some(event)) => {
                    live_control::apply_file_reload_event(
                        event,
                        &mut control_maps,
                        &mut pipeline,
                        &mut allow_map,
                        &mut block_map,
                        now_sec,
                        FLOW_IDLE_TIMEOUT_SEC,
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    eprintln!("WARN WATCH_POLL err={err}");
                }
            }
            last_watch_poll = Instant::now();
        }
        if last_ctrl_tick.elapsed() >= CONTROL_TICK_INTERVAL {
            match override_tracker.reap_expired(&mut control_maps, now_sec) {
                Ok((reaped, mask)) if reaped > 0 => {
                    println!("RPC_OVERRIDE_REAP count={reaped} mask=0x{mask:x}");
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
                Ok(_) => {}
                Err(err) => {
                    eprintln!("WARN RPC_OVERRIDE_REAP err={err}");
                }
            }
            #[cfg(feature = "rpc")]
            if let Some((_, state, ring, _, stats_tracker)) = rpc_session.as_mut() {
                let _ = control_maps.poll_stats(stats_tracker, ring, now_sec);
                state.set_rss_bytes(live_control::read_rss_bytes());
                state.set_workers(vec![WorkerStatus {
                    worker_id: 0,
                    last_heartbeat_age_ms: u64::try_from(last_hb.elapsed().as_millis())
                        .unwrap_or(u64::MAX),
                    overloaded: bp_monitor.is_overloaded(),
                    rx_packets: rx_total,
                    active_flows: pipeline.active_flows() as u64,
                    stage2_flows: 0,
                    dropped_low_prio_events: ring.dropped_low_total(),
                    dropped_high_prio_events: ring.dropped_high_total(),
                    ..WorkerStatus::default()
                }]);
            }
            last_ctrl_tick = Instant::now();
        }
        let reaped = frag_bridge.reap_expired(tick_ns / 1_000_000);
        if reaped > 0 {
            println!("L1_FRAG status=drop reason=timeout reaped={reaped}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }

        // Direction A -> B
        let n_a = sock_a.rx_burst(&mut rx_buf);
        inflight_a = inflight_a.saturating_sub(n_a);
        for &desc in &rx_buf[..n_a] {
            rx_total += 1;
            work += 1;
            let mut ctx = RxContext {
                deploy_mode: cfg.deploy_mode,
                frag_bridge: &mut frag_bridge,
                pipeline: &mut pipeline,
                lifecycle: &mut lifecycle,
                report: &mut report,
                allow_map: &mut allow_map,
                block_map: &mut block_map,
                pool: &mut pool,
                tx_total: &mut tx_total,
                drop_total: &mut drop_total,
                #[cfg(feature = "rpc")]
                telemetry_ring: rpc_session.as_ref().map(|s| s.2.as_ref()),
            };
            process_rx_desc(
                "A->B",
                desc,
                &sock_a,
                &mut sock_b,
                tick_ns,
                now_sec,
                &mut ctx,
            );
        }

        // Direction B -> A
        let n_b = sock_b.rx_burst(&mut rx_buf);
        inflight_b = inflight_b.saturating_sub(n_b);
        for &desc in &rx_buf[..n_b] {
            rx_total += 1;
            work += 1;
            let mut ctx = RxContext {
                deploy_mode: cfg.deploy_mode,
                frag_bridge: &mut frag_bridge,
                pipeline: &mut pipeline,
                lifecycle: &mut lifecycle,
                report: &mut report,
                allow_map: &mut allow_map,
                block_map: &mut block_map,
                pool: &mut pool,
                tx_total: &mut tx_total,
                drop_total: &mut drop_total,
                #[cfg(feature = "rpc")]
                telemetry_ring: rpc_session.as_ref().map(|s| s.2.as_ref()),
            };
            process_rx_desc(
                "B->A",
                desc,
                &sock_b,
                &mut sock_a,
                tick_ns,
                now_sec,
                &mut ctx,
            );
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
    };

    #[cfg(feature = "rpc")]
    if let Some((handle, _, _, _, _)) = rpc_session {
        handle.shutdown();
    }

    println!(
        "STOP reason={stop_reason} rx={rx_total} tx={tx_total} drop={drop_total} arp={arp_total}"
    );
    if cfg.unpin_on_exit {
        let _ = std::fs::remove_file(&pin_a);
        let _ = std::fs::remove_file(&pin_b);
        let _ = map_pin::unpin_all_maps(&cfg.pin_dir);
        restore_promisc_guard(&cfg.iface_b, promisc_b);
        restore_promisc_guard(&cfg.iface_a, promisc_a);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_xdp_mode_accepts_drv_and_skb_and_rejects_unknown() {
        assert_eq!(parse_xdp_mode("drv"), Ok(XdpMode::Driver));
        assert_eq!(parse_xdp_mode("skb"), Ok(XdpMode::Skb));
        for bad in ["", "hw", "DRV"] {
            assert!(
                parse_xdp_mode(bad).is_err(),
                "expected --xdp-mode {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn shutdown_signal_handler_sets_atomic_flag() {
        SHUTDOWN_REQUESTED.store(false, Ordering::Relaxed);
        handle_shutdown_signal(libc::SIGTERM);
        assert!(SHUTDOWN_REQUESTED.load(Ordering::Relaxed));
        SHUTDOWN_REQUESTED.store(false, Ordering::Relaxed);
    }
}
