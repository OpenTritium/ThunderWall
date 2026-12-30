//! Live `thunderwall-ebpf` loader + multi-queue TPC `AF_XDP` coordinator daemon.
//!
//! Loads the Aya eBPF ELF (`thunderwall_xdp`), pins/reuses all 23 maps and XDP `bpf_link`s under
//! bpffs, spawns lock-free per-queue L1 workers (plus an optional dedicated cross-queue fragment
//! worker), loads the `BPF_PROG_TYPE_SYSCALL` atomic eviction helper, and drives Core 0 control
//! plane / telemetry / `--watch-dir` coordination.

use std::env;
use std::ffi::CString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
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
mod rst_inject;
mod syscall_evict;
#[cfg(feature = "wasm-aot")]
mod wasm_bridge;
mod worker;

use aya::maps::lpm_trie::Key as LpmKey;
use aya::maps::{Array, DevMap, HashMap, LpmTrie, RingBuf, XskMap};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::xdp::XdpLink;
use aya::programs::{Xdp, XdpMode};
use control_bridge::{OverrideTracker, PodGlobalCfg, PodKey};
use file_reload::DirReloader;
#[cfg(feature = "rpc")]
use rpc_runtime::{
    ChannelControlHook, DEFAULT_CMD_QUEUE_CAPACITY, DEFAULT_CMD_TIMEOUT, RpcRuntimeConfig,
    spawn_rpc_runtime,
};
#[cfg(feature = "rpc")]
use thunderwall_api::{DualTelemetryRing, Scope, StatsDeltaTracker, TokenAuthorizer, TokenEntry};
use thunderwall_common::{
    FRAG_SLOT_INGRESS, FailMode, L2_FLAG_ALLOW_LLDP_A, L2_FLAG_ALLOW_LLDP_B, L2_FLAG_ALLOW_STP_A,
    L2_FLAG_ALLOW_STP_B, WorkerState,
};
use thunderwall_io::afxdp_abi::{AfXdpConfig, XdpBindMode};
use thunderwall_io::afxdp_linux::{
    AfXdpSocket, PromiscGuard, UmemRegion, clock_monotonic_ns, if_nametoindex, parse_cpu_list,
};
use thunderwall_io::parse::{IP_PROTO_TCP, IP_PROTO_UDP};
use thunderwall_io::umem::FramePool;
#[cfg(feature = "rpc")]
use thunderwall_policy::LiveDataSetStore;
use thunderwall_policy::{PolicyCompiler, PolicySnapshot, RuleAction, RuleMode, RuleSpec};
#[cfg(feature = "rpc")]
use thunderwall_rpc::metrics::MetricsConfig;
#[cfg(feature = "rpc")]
use thunderwall_rpc::reverse::ReverseAgentConfig;
#[cfg(feature = "rpc")]
use thunderwall_rpc::tls::{TlsClientConfig, TlsServerConfig};
#[cfg(feature = "rpc")]
use thunderwall_rpc::{BindMode, EngineState, WorkerStatus};
use worker::{FragWorkerParams, L1WorkerParams, PodWorkerState, WorkerHandle};

const MAX_QUEUES_PER_PORT: u32 = 32;
const RING_DEPTH: u32 = 256;
const UMEM_FRAMES: u32 = 2048; // 4 * 2 * 256
const CONTROL_TICK_INTERVAL: Duration = Duration::from_millis(250);
const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(500);
const COORDINATOR_SLEEP: Duration = Duration::from_millis(10);
const FRAG_JOB_CAPACITY: usize = 512;
const TX_INJECT_CAPACITY: usize = 256;
#[cfg(feature = "rpc")]
const TELEMETRY_RING_CAPACITY: usize = 1024;
#[cfg(feature = "rpc")]
const STATS_TRACKER_CAPACITY: usize = 16_384;
const FLOW_IDLE_TIMEOUT_SEC: u32 = 300;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::Relaxed);
}

fn install_shutdown_handlers() -> std::io::Result<()> {
    // SAFETY: `libc::sigaction` is plain-old-data and zero-initialization is valid.
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = handle_shutdown_signal as *const () as usize;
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

#[expect(clippy::struct_excessive_bools)]
struct Config {
    bpf_obj: PathBuf,
    iface_a: String,
    iface_b: String,
    pin_dir: PathBuf,
    xdp_mode: XdpMode,
    fail_mode: FailMode,
    deploy_mode: u32,
    queues: u32,
    cpus: Option<Vec<usize>>,
    frag_worker: bool,
    send_rst: bool,
    eager_tls_fingerprints: bool,
    deny_snis: Vec<String>,
    deny_cidrs: Vec<String>,
    deny_tag_ips: Vec<std::net::Ipv4Addr>,
    deny_ssh: bool,
    allow_stp: bool,
    allow_lldp: bool,
    max_seconds: Option<u64>,
    unpin_on_exit: bool,
    no_promisc: bool,
    watch_dir: Option<PathBuf>,
    #[cfg(feature = "rpc")]
    rpc: Option<RpcRuntimeConfig>,
    #[cfg(feature = "wasm-aot")]
    wasm_plugins: Vec<wasm_bridge::WasmPluginSpec>,
    #[cfg(feature = "wasm-aot")]
    wasm_fuel: u64,
    #[cfg(feature = "wasm-aot")]
    wasm_max_mem_bytes: usize,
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
    let mut queues = 1u32;
    let mut single_cpu: Option<usize> = None;
    let mut cpus_list: Option<Vec<usize>> = None;
    let mut frag_worker = false;
    let mut send_rst = false;
    let mut eager_tls_fingerprints = true;
    let mut deny_snis = Vec::new();
    let mut deny_cidrs = Vec::new();
    let mut deny_tag_ips = Vec::new();
    let mut deny_ssh = false;
    let mut allow_stp = false;
    let mut allow_lldp = false;
    let mut max_seconds = None;
    let mut unpin_on_exit = false;
    let mut no_promisc = false;
    let mut watch_dir = None;
    #[cfg(feature = "rpc")]
    let mut rpc_bind: Option<std::net::SocketAddr> = None;
    #[cfg(feature = "rpc")]
    let mut rpc_uds: Option<PathBuf> = None;
    #[cfg(feature = "rpc")]
    let mut unsafe_allow_plaintext_bind = false;
    #[cfg(feature = "rpc")]
    let mut rpc_tls_cert: Option<PathBuf> = None;
    #[cfg(feature = "rpc")]
    let mut rpc_tls_key: Option<PathBuf> = None;
    #[cfg(feature = "rpc")]
    let mut rpc_tls_client_ca: Option<PathBuf> = None;
    #[cfg(feature = "rpc")]
    let mut rpc_tls_reload_ms: u64 = 1_000;
    #[cfg(feature = "rpc")]
    let mut metrics_bind: Option<std::net::SocketAddr> = None;
    #[cfg(feature = "rpc")]
    let mut unsafe_allow_metrics_non_loopback = false;
    #[cfg(feature = "rpc")]
    let mut reverse_connect: Option<String> = None;
    #[cfg(feature = "rpc")]
    let mut reverse_agent_id = "thunderwall-edge".to_owned();
    #[cfg(feature = "rpc")]
    let mut reverse_tls_ca: Option<PathBuf> = None;
    #[cfg(feature = "rpc")]
    let mut reverse_tls_sni: Option<String> = None;
    #[cfg(feature = "rpc")]
    let mut reverse_tls_cert: Option<PathBuf> = None;
    #[cfg(feature = "rpc")]
    let mut reverse_tls_key: Option<PathBuf> = None;
    #[cfg(feature = "rpc")]
    let mut unsafe_allow_plaintext_reverse = false;
    #[cfg(feature = "rpc")]
    let mut rpc_tokens: Vec<TokenEntry> = Vec::new();
    #[cfg(feature = "wasm-aot")]
    let mut wasm_plugin_raws: Vec<String> = Vec::new();
    #[cfg(feature = "wasm-aot")]
    let mut wasm_fuel: u64 = 50_000;
    #[cfg(feature = "wasm-aot")]
    let mut wasm_max_mem_bytes: usize = 256 * 1024;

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
            "--queues" => {
                let s = it.next().ok_or("missing --queues")?;
                queues = s.parse::<u32>().map_err(|e| format!("bad --queues: {e}"))?;
                if !(1..=MAX_QUEUES_PER_PORT).contains(&queues) {
                    return Err(format!("--queues must be in 1..={MAX_QUEUES_PER_PORT}"));
                }
            }
            "--cpu" => {
                let s = it.next().ok_or("missing --cpu")?;
                single_cpu = Some(s.parse::<usize>().map_err(|e| format!("bad --cpu: {e}"))?);
            }
            "--cpus" => {
                let s = it.next().ok_or("missing --cpus")?;
                cpus_list = Some(parse_cpu_list(&s).map_err(|e| format!("bad --cpus: {e}"))?);
            }
            "--frag-worker" => frag_worker = true,
            "--send-rst" => send_rst = true,
            "--no-eager-tls" => eager_tls_fingerprints = false,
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
            "--rpc-tls-cert" => {
                rpc_tls_cert = Some(PathBuf::from(it.next().ok_or("missing --rpc-tls-cert")?));
            }
            #[cfg(feature = "rpc")]
            "--rpc-tls-key" => {
                rpc_tls_key = Some(PathBuf::from(it.next().ok_or("missing --rpc-tls-key")?));
            }
            #[cfg(feature = "rpc")]
            "--rpc-tls-client-ca" => {
                rpc_tls_client_ca = Some(PathBuf::from(
                    it.next().ok_or("missing --rpc-tls-client-ca")?,
                ));
            }
            #[cfg(feature = "rpc")]
            "--rpc-tls-reload-ms" => {
                let s = it.next().ok_or("missing --rpc-tls-reload-ms")?;
                rpc_tls_reload_ms = s
                    .parse::<u64>()
                    .map_err(|e| format!("bad --rpc-tls-reload-ms: {e}"))?;
                if rpc_tls_reload_ms == 0 {
                    return Err("--rpc-tls-reload-ms must be > 0".to_owned());
                }
            }
            #[cfg(feature = "rpc")]
            "--metrics-bind" => {
                let s = it.next().ok_or("missing --metrics-bind")?;
                metrics_bind = Some(s.parse().map_err(|e| format!("bad --metrics-bind: {e}"))?);
            }
            #[cfg(feature = "rpc")]
            "--unsafe-allow-metrics-non-loopback" => unsafe_allow_metrics_non_loopback = true,
            #[cfg(feature = "rpc")]
            "--reverse-connect" => {
                reverse_connect = Some(it.next().ok_or("missing --reverse-connect")?);
            }
            #[cfg(feature = "rpc")]
            "--reverse-agent-id" => {
                reverse_agent_id = it.next().ok_or("missing --reverse-agent-id")?;
            }
            #[cfg(feature = "rpc")]
            "--reverse-tls-ca" => {
                reverse_tls_ca = Some(PathBuf::from(it.next().ok_or("missing --reverse-tls-ca")?));
            }
            #[cfg(feature = "rpc")]
            "--reverse-tls-sni" => {
                reverse_tls_sni = Some(it.next().ok_or("missing --reverse-tls-sni")?);
            }
            #[cfg(feature = "rpc")]
            "--reverse-tls-cert" => {
                reverse_tls_cert = Some(PathBuf::from(
                    it.next().ok_or("missing --reverse-tls-cert")?,
                ));
            }
            #[cfg(feature = "rpc")]
            "--reverse-tls-key" => {
                reverse_tls_key =
                    Some(PathBuf::from(it.next().ok_or("missing --reverse-tls-key")?));
            }
            #[cfg(feature = "rpc")]
            "--unsafe-allow-plaintext-reverse" => unsafe_allow_plaintext_reverse = true,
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
            #[cfg(feature = "wasm-aot")]
            "--wasm-plugin" => {
                wasm_plugin_raws.push(it.next().ok_or("missing --wasm-plugin")?);
            }
            #[cfg(feature = "wasm-aot")]
            "--wasm-fuel" => {
                let s = it.next().ok_or("missing --wasm-fuel")?;
                wasm_fuel = s
                    .parse::<u64>()
                    .map_err(|e| format!("bad --wasm-fuel: {e}"))?;
                if wasm_fuel == 0 {
                    return Err("--wasm-fuel must be > 0".to_owned());
                }
            }
            #[cfg(feature = "wasm-aot")]
            "--wasm-max-mem-kib" => {
                let s = it.next().ok_or("missing --wasm-max-mem-kib")?;
                let kib = s
                    .parse::<usize>()
                    .map_err(|e| format!("bad --wasm-max-mem-kib: {e}"))?;
                if kib < 64 {
                    return Err("--wasm-max-mem-kib must be >= 64".to_owned());
                }
                wasm_max_mem_bytes = kib.checked_mul(1024).ok_or("--wasm-max-mem-kib overflow")?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    let cpus = match (single_cpu, cpus_list) {
        (Some(_), Some(_)) => return Err("--cpu and --cpus are mutually exclusive".to_owned()),
        (Some(c), None) => Some(vec![c]),
        (None, Some(list)) => Some(list),
        (None, None) => None,
    };
    if let Some(list) = &cpus
        && list.len() < queues as usize
    {
        return Err(format!(
            "--cpus supplies {} CPUs but --queues requires at least {queues}",
            list.len()
        ));
    }

    #[cfg(feature = "rpc")]
    let rpc = {
        if rpc_tls_client_ca.is_some() && rpc_tls_cert.is_none() {
            return Err("--rpc-tls-client-ca requires --rpc-tls-cert and --rpc-tls-key".to_owned());
        }
        let server_tls = match (rpc_tls_cert, rpc_tls_key) {
            (Some(cert_path), Some(key_path)) => {
                if rpc_bind.is_none() {
                    return Err("--rpc-tls-cert/--rpc-tls-key require --rpc-bind".to_owned());
                }
                Some(TlsServerConfig {
                    cert_path,
                    key_path,
                    client_ca_path: rpc_tls_client_ca,
                    reload_interval: Duration::from_millis(rpc_tls_reload_ms),
                })
            }
            (None, None) => None,
            _ => return Err("--rpc-tls-cert and --rpc-tls-key must be passed together".to_owned()),
        };

        let bind_mode = match (rpc_bind, rpc_uds) {
            (Some(_), Some(_)) => {
                return Err("--rpc-bind and --rpc-uds are mutually exclusive".to_owned());
            }
            (Some(bind), None) => {
                let bm = if let Some(tls) = server_tls {
                    BindMode::TcpTls { bind, tls }
                } else {
                    BindMode::TcpPlaintext {
                        bind,
                        unsafe_allow_plaintext_bind,
                    }
                };
                bm.validate_bind().map_err(|e| e.to_string())?;
                Some(bm)
            }
            (None, Some(socket_path)) => Some(BindMode::Uds { socket_path }),
            (None, None) => {
                if unsafe_allow_plaintext_bind {
                    return Err("--unsafe-allow-plaintext-bind requires --rpc-bind".to_owned());
                }
                None
            }
        };

        let metrics = if let Some(bind) = metrics_bind {
            let m = MetricsConfig {
                bind,
                unsafe_allow_non_loopback: unsafe_allow_metrics_non_loopback,
            };
            m.validate()?;
            Some(m)
        } else {
            if unsafe_allow_metrics_non_loopback {
                return Err(
                    "--unsafe-allow-metrics-non-loopback requires --metrics-bind".to_owned(),
                );
            }
            None
        };

        let reverse = if let Some(controller_addr) = reverse_connect {
            let rev_tls = match (reverse_tls_ca, reverse_tls_cert, reverse_tls_key) {
                (Some(ca_path), Some(c), Some(k)) => Some(TlsClientConfig {
                    ca_path,
                    server_name: reverse_tls_sni,
                    client_cert_path: Some(c),
                    client_key_path: Some(k),
                }),
                (Some(ca_path), None, None) => Some(TlsClientConfig {
                    ca_path,
                    server_name: reverse_tls_sni,
                    client_cert_path: None,
                    client_key_path: None,
                }),
                (None, None, None) => {
                    if reverse_tls_sni.is_some() {
                        return Err("--reverse-tls-sni requires --reverse-tls-ca".to_owned());
                    }
                    None
                }
                _ => {
                    return Err(
                        "--reverse-tls-cert and --reverse-tls-key must be passed together with --reverse-tls-ca"
                            .to_owned(),
                    );
                }
            };
            let rev = ReverseAgentConfig {
                controller_addr,
                agent_id: reverse_agent_id,
                tls: rev_tls,
                unsafe_allow_plaintext_remote: unsafe_allow_plaintext_reverse,
                keepalive_interval: Duration::from_secs(15),
                keepalive_timeout: Duration::from_secs(10),
            };
            rev.validate()?;
            Some(rev)
        } else {
            if reverse_tls_ca.is_some()
                || reverse_tls_cert.is_some()
                || reverse_tls_key.is_some()
                || reverse_tls_sni.is_some()
                || unsafe_allow_plaintext_reverse
            {
                return Err(
                    "--reverse-tls-* and --unsafe-allow-plaintext-reverse require --reverse-connect"
                        .to_owned(),
                );
            }
            None
        };

        if !rpc_tokens.is_empty() && bind_mode.is_none() && reverse.is_none() {
            return Err(
                "--token-* requires --rpc-bind, --rpc-uds, or --reverse-connect".to_owned(),
            );
        }

        if bind_mode.is_some() || metrics.is_some() || reverse.is_some() {
            Some(RpcRuntimeConfig {
                bind_mode,
                authorizer: (!rpc_tokens.is_empty()).then(|| TokenAuthorizer::new(rpc_tokens)),
                metrics,
                reverse,
            })
        } else {
            None
        }
    };

    #[cfg(feature = "wasm-aot")]
    let wasm_plugins = wasm_plugin_raws
        .iter()
        .map(|raw| wasm_bridge::parse_wasm_plugin_arg(raw, wasm_fuel, wasm_max_mem_bytes))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(Config {
        bpf_obj: bpf_obj.ok_or("required: --bpf-obj <path>")?,
        iface_a: iface_a.ok_or("required: --iface-a <name>")?,
        iface_b: iface_b.ok_or("required: --iface-b <name>")?,
        pin_dir,
        xdp_mode,
        fail_mode,
        deploy_mode,
        queues,
        cpus,
        frag_worker,
        send_rst,
        eager_tls_fingerprints,
        deny_snis,
        deny_cidrs,
        deny_tag_ips,
        deny_ssh,
        allow_stp,
        allow_lldp,
        max_seconds,
        unpin_on_exit,
        no_promisc,
        watch_dir,
        #[cfg(feature = "rpc")]
        rpc,
        #[cfg(feature = "wasm-aot")]
        wasm_plugins,
        #[cfg(feature = "wasm-aot")]
        wasm_fuel,
        #[cfg(feature = "wasm-aot")]
        wasm_max_mem_bytes,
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
                let fd_link: FdLink = pinned.into();
                let xdp_link: XdpLink = fd_link.try_into()?;
                let link_id = prog.attach_to_link(xdp_link)?;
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
    let initial_policy = compile_policy(&cfg.deny_snis, cfg.deny_ssh)?;
    let mut evict_policy = initial_policy.clone();
    let policy_arc = Arc::new(initial_policy);
    #[cfg(feature = "rpc")]
    let mut datasets_store = LiveDataSetStore::new();
    let datasets_arc = Arc::new(thunderwall_policy::LiveDataSetStore::new());

    let ifindex_a = if_nametoindex(&cfg.iface_a)?;
    let ifindex_b = if_nametoindex(&cfg.iface_b)?;
    let obj_bytes = std::fs::read(&cfg.bpf_obj)?;
    let maps_dir = map_pin::maps_pin_dir(&cfg.pin_dir);
    let (mut bpf, pin_stats) = map_pin::load_ebpf_with_pinned_maps(&obj_bytes, &cfg.pin_dir)?;
    println!(
        "BPF_MAPS dir={} pinned={} reused={} created={}",
        maps_dir.display(),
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
        for q in 0..cfg.queues {
            q2w.set(q, &q, 0)?;
            q2w.set(MAX_QUEUES_PER_PORT + q, &q, 0)?;
        }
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

    let mut queue_pairs = Vec::with_capacity(cfg.queues as usize);
    {
        let mut xskmap: XskMap<_> = XskMap::try_from(bpf.map_mut("XSKMAP").unwrap())?;
        for q in 0..cfg.queues {
            let umem = UmemRegion::allocate(&xdp_cfg)?;
            let pool = FramePool::new(UMEM_FRAMES as usize, u64::from(xdp_cfg.chunk_size))?;
            let sock_a = AfXdpSocket::bind(&cfg.iface_a, q, &xdp_cfg, Arc::clone(&umem), None)?;
            let sock_b = AfXdpSocket::bind(
                &cfg.iface_b,
                q,
                &xdp_cfg,
                Arc::clone(&umem),
                Some(sock_a.raw_fd()),
            )?;
            xskmap.set(q, sock_a.raw_fd(), 0)?;
            xskmap.set(MAX_QUEUES_PER_PORT + q, sock_b.raw_fd(), 0)?;
            queue_pairs.push((sock_a, sock_b, pool));
        }
    }

    let mut ws_map: Array<_, PodWorkerState> =
        Array::try_from(bpf.take_map("WORKER_STATE_MAP").unwrap())?;
    let mut allow_map: HashMap<_, control_bridge::PodKey, control_bridge::PodAllow> =
        HashMap::try_from(bpf.take_map("ALLOW_FLOW_MAP").unwrap())?;
    let mut block_map: HashMap<_, control_bridge::PodKey, control_bridge::PodBlock> =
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

    let total_workers = cfg.queues + u32::from(cfg.frag_worker);
    for w in 0..total_workers {
        ws_map.set(
            w,
            &PodWorkerState(WorkerState {
                heartbeat_ns: init_ns,
                overloaded: 0,
                reserved: 0,
            }),
            0,
        )?;
    }

    let syscall_evict = match syscall_evict::SyscallEvictProg::load_from_pinned_maps(&maps_dir) {
        Ok(prog) => {
            println!("EVICT_PROG mode=bpf_syscall");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            Some(prog)
        }
        Err(err) => {
            eprintln!("WARN EVICT_PROG fallback=userspace err={err}");
            None
        }
    };

    let prog: &mut Xdp = bpf.program_mut("thunderwall_xdp").unwrap().try_into()?;
    prog.load()?;
    let pin_a = attach_and_pin(prog, &cfg.iface_a, cfg.xdp_mode, &cfg.pin_dir)?;
    let pin_b = attach_and_pin(prog, &cfg.iface_b, cfg.xdp_mode, &cfg.pin_dir)?;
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
        let (cmd_tx, cmd_rx) = mpsc::sync_channel(DEFAULT_CMD_QUEUE_CAPACITY);
        let hook = Arc::new(ChannelControlHook::new(cmd_tx, DEFAULT_CMD_TIMEOUT));
        let ring = Arc::new(DualTelemetryRing::new(
            TELEMETRY_RING_CAPACITY,
            TELEMETRY_RING_CAPACITY,
        ));
        let state = Arc::new(EngineState::default().with_hook(hook));
        let bind_label = rpc_cfg.bind_mode.as_ref().map(|bm| match bm {
            BindMode::Uds { socket_path } => format!("unix://{}", socket_path.display()),
            BindMode::TcpPlaintext { bind, .. } => format!("http://{bind}"),
            BindMode::TcpTls { bind, .. } => format!("https://{bind}"),
        });
        let metrics_label = rpc_cfg
            .metrics
            .as_ref()
            .map(|m| format!("http://{}", m.bind));
        let reverse_label = rpc_cfg.reverse.as_ref().map(|r| {
            format!(
                "addr={} agent={} tls={}",
                r.controller_addr,
                r.agent_id,
                r.tls.is_some()
            )
        });
        let handle = spawn_rpc_runtime(rpc_cfg, Arc::clone(&state), Arc::clone(&ring))?;
        if let Some(addr) = bind_label {
            println!("RPC_READY addr={addr}");
        }
        if let Some(addr) = metrics_label {
            println!("METRICS_READY addr={addr}");
        }
        if let Some(info) = reverse_label {
            println!("REVERSE_READY {info}");
        }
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

    let shutdown = Arc::new(AtomicBool::new(false));
    let (frag_sender, frag_receiver, inject_sender, inject_receiver) = if cfg.frag_worker {
        let (ftx, frx) = mpsc::sync_channel(FRAG_JOB_CAPACITY);
        let (ttx, trx) = mpsc::sync_channel(TX_INJECT_CAPACITY);
        (Some(ftx), Some(frx), Some(ttx), Some(trx))
    } else {
        (None, None, None, None)
    };

    #[cfg(feature = "rpc")]
    let telemetry_ring_shared = rpc_session
        .as_ref()
        .map(|(_, _, ring, _, _)| Arc::clone(ring));

    #[cfg(feature = "wasm-aot")]
    let wasm_bundle = if cfg.wasm_plugins.is_empty() {
        None
    } else {
        // SAFETY: Operator-provided `.cwasm` paths must come from a trusted compatible build.
        Some(unsafe {
            wasm_bridge::WasmPluginBundle::load_bundle(
                &cfg.wasm_plugins,
                cfg.wasm_max_mem_bytes,
                cfg.wasm_fuel,
            )?
        })
    };

    let mut workers: Vec<WorkerHandle> = Vec::with_capacity(total_workers as usize);
    let mut inject_receiver_slot = inject_receiver;
    for (q, (sock_a, sock_b, pool)) in queue_pairs.into_iter().enumerate() {
        let cpu_id = cfg.cpus.as_ref().and_then(|list| list.get(q).copied());
        let handle = worker::spawn_l1_worker(L1WorkerParams {
            worker_id: q as u32,
            cpu_id,
            maps_dir: maps_dir.clone(),
            deploy_mode: cfg.deploy_mode,
            send_rst: cfg.send_rst,
            eager_tls_fingerprints: cfg.eager_tls_fingerprints,
            initial_policy: Arc::clone(&policy_arc),
            initial_datasets: Arc::clone(&datasets_arc),
            sock_a,
            sock_b,
            pool,
            shutdown: Arc::clone(&shutdown),
            frag_tx: frag_sender.clone(),
            tx_inject_rx: if q == 0 {
                inject_receiver_slot.take()
            } else {
                None
            },
            #[cfg(feature = "rpc")]
            telemetry_ring: telemetry_ring_shared.clone(),
            #[cfg(feature = "wasm-aot")]
            wasm_plugins: wasm_bundle.clone(),
        })?;
        workers.push(handle);
    }
    drop(frag_sender);

    if let (Some(frag_rx), Some(tx_inject_tx)) = (frag_receiver, inject_sender) {
        let frag_worker_id = cfg.queues;
        let cpu_id = cfg
            .cpus
            .as_ref()
            .and_then(|list| list.get(frag_worker_id as usize).copied());
        let handle = worker::spawn_frag_worker(FragWorkerParams {
            worker_id: frag_worker_id,
            cpu_id,
            maps_dir: maps_dir.clone(),
            deploy_mode: cfg.deploy_mode,
            send_rst: cfg.send_rst,
            eager_tls_fingerprints: cfg.eager_tls_fingerprints,
            initial_policy: Arc::clone(&policy_arc),
            initial_datasets: Arc::clone(&datasets_arc),
            shutdown: Arc::clone(&shutdown),
            frag_rx,
            tx_inject_tx,
            #[cfg(feature = "rpc")]
            telemetry_ring: telemetry_ring_shared,
            #[cfg(feature = "wasm-aot")]
            wasm_plugins: wasm_bundle,
        })?;
        workers.push(handle);
    }

    println!(
        "READY iface_a={}({}) iface_b={}({}) mode={} fail_mode={:?} queues={} frag_worker={} pin_a={} pin_b={}",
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
        cfg.queues,
        cfg.frag_worker,
        pin_a.display(),
        pin_b.display()
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());

    let mut dir_reloader = match cfg.watch_dir {
        Some(dir) => {
            let mut reloader = DirReloader::new(dir, WATCH_POLL_INTERVAL)?;
            if let Some(event) = reloader.poll()? {
                let watch_sec = (clock_monotonic_ns()? / 1_000_000_000) as u32;
                live_control::apply_file_reload_event(
                    event,
                    &mut control_maps,
                    &mut evict_policy,
                    &workers,
                    syscall_evict.as_ref(),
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

    let start = Instant::now();
    let mut last_ctrl_tick = Instant::now();
    let mut last_watch_poll = Instant::now();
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

        while let Some(item) = arp_rb.next() {
            arp_total += 1;
            println!("ARP_EVENT len={}", item.len());
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }

        let tick_ns = clock_monotonic_ns()?;
        let now_sec = (tick_ns / 1_000_000_000) as u32;

        #[cfg(feature = "rpc")]
        if let Some((_, _, _, cmd_rx, _)) = rpc_session.as_mut() {
            let _ = live_control::drain_control_cmds(
                cmd_rx,
                &mut control_maps,
                &mut override_tracker,
                &mut evict_policy,
                &mut datasets_store,
                &workers,
                syscall_evict.as_ref(),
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
                        &mut evict_policy,
                        &workers,
                        syscall_evict.as_ref(),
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
                let drop_low = ring.dropped_low_total();
                let drop_high = ring.dropped_high_total();
                let statuses: Vec<WorkerStatus> = workers
                    .iter()
                    .map(|w| {
                        let hb = w.counters.last_heartbeat_ns.load(Ordering::Relaxed);
                        let age_ms = tick_ns.saturating_sub(hb) / 1_000_000;
                        WorkerStatus {
                            worker_id: w.worker_id,
                            last_heartbeat_age_ms: age_ms,
                            overloaded: w.counters.overloaded.load(Ordering::Relaxed),
                            rx_packets: w.counters.rx_packets.load(Ordering::Relaxed),
                            active_flows: w.counters.active_flows.load(Ordering::Relaxed),
                            stage2_flows: 0,
                            dropped_low_prio_events: drop_low,
                            dropped_high_prio_events: drop_high,
                            ..WorkerStatus::default()
                        }
                    })
                    .collect();
                state.set_workers(statuses);
            }
            last_ctrl_tick = Instant::now();
        }

        std::thread::sleep(COORDINATOR_SLEEP);
    };

    shutdown.store(true, Ordering::Relaxed);
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    let mut drop_total = 0u64;
    for w in workers {
        rx_total += w.counters.rx_packets.load(Ordering::Relaxed);
        tx_total += w.counters.tx_packets.load(Ordering::Relaxed);
        drop_total += w.counters.drop_packets.load(Ordering::Relaxed);
        match w.join.join() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => eprintln!("WARN worker={} exit_err={err}", w.worker_id),
            Err(_) => eprintln!("WARN worker={} panicked", w.worker_id),
        }
    }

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
        assert!(parse_xdp_mode("offload").is_err());
        assert!(parse_xdp_mode("").is_err());
    }

    #[test]
    fn shutdown_signal_handler_sets_atomic_flag() {
        SHUTDOWN_REQUESTED.store(false, Ordering::Relaxed);
        assert!(!SHUTDOWN_REQUESTED.load(Ordering::Relaxed));
        handle_shutdown_signal(libc::SIGTERM);
        assert!(SHUTDOWN_REQUESTED.load(Ordering::Relaxed));
        SHUTDOWN_REQUESTED.store(false, Ordering::Relaxed);
    }
}
