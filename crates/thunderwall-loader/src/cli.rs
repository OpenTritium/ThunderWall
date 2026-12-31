//! Command-line argument parsing and validation for `thunderwall-loader`.

use std::net::Ipv4Addr;
use std::path::PathBuf;
#[cfg(feature = "rpc")]
use std::time::Duration;

use aya::programs::XdpMode;
use clap::error::ErrorKind;
use clap::{Args, Parser};
#[cfg(feature = "rpc")]
use thunderwall_api::{Scope, TokenAuthorizer, TokenEntry};
use thunderwall_common::FailMode;
use thunderwall_io::afxdp_linux::parse_cpu_list;
use thunderwall_policy::RuleAction;

use crate::nft::{validate_iface_name, validate_nft_table_name};
#[cfg(feature = "rpc")]
use thunderwall_rpc::BindMode;
#[cfg(feature = "rpc")]
use thunderwall_rpc::metrics::MetricsConfig;
#[cfg(feature = "rpc")]
use thunderwall_rpc::reverse::ReverseAgentConfig;
#[cfg(feature = "rpc")]
use thunderwall_rpc::tls::{TlsClientConfig, TlsServerConfig};

#[cfg(feature = "rpc")]
use crate::rpc_runtime::RpcRuntimeConfig;
#[cfg(feature = "wasm-aot")]
use crate::wasm_bridge;

/// Maximum queues per data-plane port supported by `QUEUE_TO_WORKER_MAP` / `XSKMAP`.
pub const MAX_QUEUES_PER_PORT: u32 = 32;

/// Default `nftables` table name used in single-interface `NFQUEUE` modes.
pub const DEFAULT_NFT_TABLE: &str = "thunderwall";

const DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/thunderwall";

/// Operating topology for `thunderwall-loader`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeployMode {
    /// Dual-NIC L2 transparent inline bridge (`XDP` + `AF_XDP` + `DEVMAP`).
    Inline,
    /// Passive SPAN mirror receiver (`XDP` + `AF_XDP`, drops allowed copies).
    Span,
    /// Single-host local `INPUT`/`OUTPUT` protection (`NFQUEUE` + `nftables ct mark`).
    Host,
    /// Single-interface one-arm `FORWARD` side-router (`NFQUEUE` + `nftables ct mark` + optional SNAT).
    SideRouter,
}

impl DeployMode {
    /// Returns `true` for modes backed by Linux `NFQUEUE` + `nftables` instead of XDP/`AF_XDP`.
    #[inline]
    pub const fn is_nfqueue(self) -> bool {
        matches!(self, Self::Host | Self::SideRouter)
    }

    /// Returns the eBPF `GlobalCfg::deploy_mode` discriminator for XDP modes.
    #[inline]
    pub const fn as_ebpf_u32(self) -> u32 {
        match self {
            Self::Span => 1,
            Self::Inline | Self::Host | Self::SideRouter => 0,
        }
    }

    /// Returns the canonical CLI mode label.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inline => "inline",
            Self::Span => "span",
            Self::Host => "host",
            Self::SideRouter => "side-router",
        }
    }
}

/// Parses a `--mode` CLI value (`inline`, `span`, `host`, or `side-router`).
///
/// # Errors
/// Returns an error if `raw` is not one of the four supported modes.
pub fn parse_deploy_mode(raw: &str) -> Result<DeployMode, String> {
    match raw {
        "inline" => Ok(DeployMode::Inline),
        "span" => Ok(DeployMode::Span),
        "host" => Ok(DeployMode::Host),
        "side-router" => Ok(DeployMode::SideRouter),
        other => Err(format!(
            "invalid --mode: {other} (expected inline, span, host, or side-router)"
        )),
    }
}

/// Parsed and validated CLI configuration for `thunderwall-loader`.
#[derive(Debug)]
#[expect(clippy::struct_excessive_bools)]
pub struct Config {
    pub mode: DeployMode,
    pub bpf_obj: PathBuf,
    pub iface_a: String,
    pub iface_b: String,
    pub iface: Option<String>,
    pub nfq_base: u16,
    pub nft_table: String,
    pub manage_nft: bool,
    pub keep_nft_on_exit: bool,
    pub print_nft: bool,
    pub no_snat: bool,
    pub allow_mgmt_ports: Vec<u16>,
    pub allow_host_default_drop: bool,
    pub pin_dir: PathBuf,
    pub xdp_mode: XdpMode,
    pub fail_mode: FailMode,
    pub default_action: RuleAction,
    pub queues: u32,
    pub cpus: Option<Vec<usize>>,
    pub frag_worker: bool,
    pub send_rst: bool,
    pub eager_tls_fingerprints: bool,
    pub deny_snis: Vec<String>,
    pub deny_cidrs: Vec<String>,
    pub deny_tag_ips: Vec<Ipv4Addr>,
    pub deny_ssh: bool,
    pub allow_stp: bool,
    pub allow_lldp: bool,
    pub max_seconds: Option<u64>,
    pub unpin_on_exit: bool,
    pub no_promisc: bool,
    pub watch_dir: Option<PathBuf>,
    pub lkg_dir: Option<PathBuf>,
    #[cfg(feature = "rpc")]
    pub rpc: Option<RpcRuntimeConfig>,
    #[cfg(feature = "wasm-aot")]
    pub wasm_plugins: Vec<wasm_bridge::WasmPluginSpec>,
    #[cfg(feature = "wasm-aot")]
    pub wasm_fuel: u64,
    #[cfg(feature = "wasm-aot")]
    pub wasm_max_mem_bytes: usize,
}

#[derive(Parser, Debug)]
#[command(
    name = "thunderwall-loader",
    version,
    about = "ThunderWall data-plane loader daemon"
)]
struct RawCli {
    #[command(flatten)]
    core: RawCoreArgs,
    #[cfg(feature = "rpc")]
    #[command(flatten)]
    rpc: RawRpcArgs,
    #[cfg(feature = "wasm-aot")]
    #[command(flatten)]
    wasm: RawWasmArgs,
}

impl RawCli {
    fn into_config(self) -> Result<Config, String> {
        let core = self.core;
        let mode = validate_and_resolve_mode(&core)?;
        let (bpf_obj, iface_a, iface_b) = if mode.is_nfqueue() {
            (PathBuf::new(), String::new(), String::new())
        } else {
            (
                core.bpf_obj.ok_or("required: --bpf-obj <path>")?,
                core.iface_a.ok_or("required: --iface-a <name>")?,
                core.iface_b.ok_or("required: --iface-b <name>")?,
            )
        };
        let cpus_list = core
            .cpus_raw
            .as_deref()
            .map(|s| parse_cpu_list(s).map_err(|e| format!("bad --cpus: {e}")))
            .transpose()?;
        let cpus = parse_cpu_assignment(core.single_cpu, cpus_list, core.queues)?;
        #[cfg(feature = "rpc")]
        let rpc = self.rpc.build()?;
        #[cfg(feature = "rpc")]
        if core.watch_dir.is_some() && rpc.as_ref().is_some_and(|r| r.reverse.is_some()) {
            return Err(
                "--watch-dir and --reverse-connect are mutually exclusive (single source of truth for policy)"
                    .to_owned(),
            );
        }
        #[cfg(feature = "wasm-aot")]
        let wasm_plugins = self
            .wasm
            .plugin_raws
            .iter()
            .map(|raw| {
                wasm_bridge::parse_wasm_plugin_arg(raw, self.wasm.fuel, self.wasm.max_mem_bytes)
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Config {
            mode,
            bpf_obj,
            iface_a,
            iface_b,
            iface: core.iface,
            nfq_base: core.nfq_base.unwrap_or(0),
            nft_table: core
                .nft_table
                .unwrap_or_else(|| DEFAULT_NFT_TABLE.to_owned()),
            manage_nft: core.manage_nft,
            keep_nft_on_exit: core.keep_nft_on_exit,
            print_nft: core.print_nft,
            no_snat: core.no_snat,
            allow_mgmt_ports: core.allow_mgmt_ports,
            allow_host_default_drop: core.allow_host_default_drop,
            pin_dir: core
                .pin_dir
                .unwrap_or_else(|| PathBuf::from(DEFAULT_PIN_DIR)),
            xdp_mode: core.xdp_mode.unwrap_or(XdpMode::Driver),
            fail_mode: core.fail_mode,
            default_action: core.default_action,
            queues: core.queues,
            cpus,
            frag_worker: core.frag_worker,
            send_rst: core.send_rst,
            eager_tls_fingerprints: !core.no_eager_tls,
            deny_snis: core.deny_snis,
            deny_cidrs: core.deny_cidrs,
            deny_tag_ips: core.deny_tag_ips,
            deny_ssh: core.deny_ssh,
            allow_stp: core.allow_stp,
            allow_lldp: core.allow_lldp,
            max_seconds: core.max_seconds,
            unpin_on_exit: core.unpin_on_exit,
            no_promisc: core.no_promisc,
            watch_dir: core.watch_dir,
            lkg_dir: core.lkg_dir,
            #[cfg(feature = "rpc")]
            rpc,
            #[cfg(feature = "wasm-aot")]
            wasm_plugins,
            #[cfg(feature = "wasm-aot")]
            wasm_fuel: self.wasm.fuel,
            #[cfg(feature = "wasm-aot")]
            wasm_max_mem_bytes: self.wasm.max_mem_bytes,
        })
    }
}

#[derive(Args, Debug)]
#[expect(clippy::struct_excessive_bools)]
struct RawCoreArgs {
    #[arg(long = "mode", value_parser = parse_deploy_mode)]
    mode: Option<DeployMode>,
    #[arg(long = "span")]
    span_flag: bool,
    #[arg(long = "bpf-obj")]
    bpf_obj: Option<PathBuf>,
    #[arg(long = "iface-a")]
    iface_a: Option<String>,
    #[arg(long = "iface-b")]
    iface_b: Option<String>,
    #[arg(long = "iface")]
    iface: Option<String>,
    #[arg(long = "nfq-base")]
    nfq_base: Option<u16>,
    #[arg(long = "nft-table")]
    nft_table: Option<String>,
    #[arg(long = "manage-nft")]
    manage_nft: bool,
    #[arg(long = "keep-nft-on-exit")]
    keep_nft_on_exit: bool,
    #[arg(long = "print-nft")]
    print_nft: bool,
    #[arg(long = "no-snat")]
    no_snat: bool,
    #[arg(long = "allow-mgmt-port", value_parser = parse_nonzero_port)]
    allow_mgmt_ports: Vec<u16>,
    #[arg(long = "allow-host-default-drop")]
    allow_host_default_drop: bool,
    #[arg(long = "pin-dir")]
    pin_dir: Option<PathBuf>,
    #[arg(long = "xdp-mode", value_parser = parse_xdp_mode)]
    xdp_mode: Option<XdpMode>,
    #[arg(long = "fail-mode", default_value = "open", value_parser = parse_fail_mode)]
    fail_mode: FailMode,
    #[arg(long = "default-action", default_value = "allow", value_parser = parse_default_action)]
    default_action: RuleAction,
    #[arg(long = "queues", default_value = "1", value_parser = parse_queues)]
    queues: u32,
    #[arg(long = "cpu")]
    single_cpu: Option<usize>,
    #[arg(long = "cpus")]
    cpus_raw: Option<String>,
    #[arg(long = "frag-worker")]
    frag_worker: bool,
    #[arg(long = "send-rst")]
    send_rst: bool,
    #[arg(long = "no-eager-tls")]
    no_eager_tls: bool,
    #[arg(long = "deny-sni")]
    deny_snis: Vec<String>,
    #[arg(long = "deny-cidr")]
    deny_cidrs: Vec<String>,
    #[arg(long = "deny-tag-ip")]
    deny_tag_ips: Vec<Ipv4Addr>,
    #[arg(long = "deny-ssh")]
    deny_ssh: bool,
    #[arg(long = "allow-stp")]
    allow_stp: bool,
    #[arg(long = "allow-lldp")]
    allow_lldp: bool,
    #[arg(long = "max-seconds")]
    max_seconds: Option<u64>,
    #[arg(long = "unpin-on-exit")]
    unpin_on_exit: bool,
    #[arg(long = "no-promisc")]
    no_promisc: bool,
    #[arg(long = "watch-dir")]
    watch_dir: Option<PathBuf>,
    #[arg(long = "lkg-dir")]
    lkg_dir: Option<PathBuf>,
}

#[cfg(feature = "rpc")]
#[derive(Args, Debug)]
struct RawRpcArgs {
    #[arg(long = "rpc-bind")]
    bind: Option<std::net::SocketAddr>,
    #[arg(long = "rpc-uds")]
    uds: Option<PathBuf>,
    #[arg(long = "unsafe-allow-plaintext-bind")]
    unsafe_allow_plaintext_bind: bool,
    #[arg(long = "rpc-tls-cert")]
    tls_cert: Option<PathBuf>,
    #[arg(long = "rpc-tls-key")]
    tls_key: Option<PathBuf>,
    #[arg(long = "rpc-tls-client-ca")]
    tls_client_ca: Option<PathBuf>,
    #[arg(
        long = "rpc-tls-reload-ms",
        default_value = "1000",
        value_parser = parse_tls_reload_ms
    )]
    tls_reload_ms: u64,
    #[arg(long = "metrics-bind")]
    metrics_bind: Option<std::net::SocketAddr>,
    #[arg(long = "unsafe-allow-metrics-non-loopback")]
    unsafe_allow_metrics_non_loopback: bool,
    #[arg(long = "reverse-connect")]
    reverse_connect: Option<String>,
    #[arg(long = "reverse-agent-id", default_value = "thunderwall-edge")]
    reverse_agent_id: String,
    #[arg(long = "reverse-tls-ca")]
    reverse_tls_ca: Option<PathBuf>,
    #[arg(long = "reverse-tls-sni")]
    reverse_tls_sni: Option<String>,
    #[arg(long = "reverse-tls-cert")]
    reverse_tls_cert: Option<PathBuf>,
    #[arg(long = "reverse-tls-key")]
    reverse_tls_key: Option<PathBuf>,
    #[arg(long = "unsafe-allow-plaintext-reverse")]
    unsafe_allow_plaintext_reverse: bool,
    #[arg(long = "token-admin")]
    token_admin: Vec<String>,
    #[arg(long = "token-intel")]
    token_intel: Vec<String>,
    #[arg(long = "token-readonly")]
    token_readonly: Vec<String>,
}

#[cfg(feature = "rpc")]
impl RawRpcArgs {
    fn build(self) -> Result<Option<RpcRuntimeConfig>, String> {
        let mut tokens = Vec::with_capacity(
            self.token_admin.len() + self.token_intel.len() + self.token_readonly.len(),
        );
        collect_tokens(&mut tokens, "--token-admin", self.token_admin, Scope::Admin)?;
        collect_tokens(&mut tokens, "--token-intel", self.token_intel, Scope::Intel)?;
        collect_tokens(
            &mut tokens,
            "--token-readonly",
            self.token_readonly,
            Scope::ReadOnly,
        )?;

        let bind_mode = build_bind_mode(
            self.bind,
            self.uds,
            self.unsafe_allow_plaintext_bind,
            self.tls_cert,
            self.tls_key,
            self.tls_client_ca,
            self.tls_reload_ms,
        )?;
        let metrics =
            build_metrics_config(self.metrics_bind, self.unsafe_allow_metrics_non_loopback)?;
        let reverse = build_reverse_config(
            self.reverse_connect,
            self.reverse_agent_id,
            self.reverse_tls_ca,
            self.reverse_tls_sni,
            self.reverse_tls_cert,
            self.reverse_tls_key,
            self.unsafe_allow_plaintext_reverse,
        )?;

        if !tokens.is_empty() && bind_mode.is_none() && reverse.is_none() {
            return Err(
                "--token-* requires --rpc-bind, --rpc-uds, or --reverse-connect".to_owned(),
            );
        }

        if bind_mode.is_some() || metrics.is_some() || reverse.is_some() {
            Ok(Some(RpcRuntimeConfig {
                bind_mode,
                authorizer: (!tokens.is_empty()).then(|| TokenAuthorizer::new(tokens)),
                metrics,
                reverse,
            }))
        } else {
            Ok(None)
        }
    }
}

#[cfg(feature = "wasm-aot")]
#[derive(Args, Debug)]
struct RawWasmArgs {
    #[arg(long = "wasm-plugin")]
    plugin_raws: Vec<String>,
    #[arg(long = "wasm-fuel", default_value = "50000", value_parser = parse_wasm_fuel)]
    fuel: u64,
    #[arg(
        long = "wasm-max-mem-kib",
        default_value = "256",
        value_parser = parse_wasm_max_mem_kib
    )]
    max_mem_bytes: usize,
}

#[cfg(feature = "rpc")]
fn parse_tls_reload_ms(raw: &str) -> Result<u64, String> {
    let ms = raw
        .parse::<u64>()
        .map_err(|e| format!("bad --rpc-tls-reload-ms: {e}"))?;
    if ms == 0 {
        return Err("--rpc-tls-reload-ms must be > 0".to_owned());
    }
    Ok(ms)
}

#[cfg(feature = "rpc")]
fn collect_tokens(
    tokens: &mut Vec<TokenEntry>,
    flag: &str,
    raw_values: Vec<String>,
    scope: Scope,
) -> Result<(), String> {
    for raw in raw_values {
        tokens.push(parse_token_arg(flag, raw, scope)?);
    }
    Ok(())
}

#[cfg(feature = "rpc")]
fn parse_token_arg(flag: &str, token: String, scope: Scope) -> Result<TokenEntry, String> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "{flag} must be non-empty printable ASCII without whitespace"
        ));
    }
    Ok(TokenEntry { token, scope })
}

#[cfg(feature = "rpc")]
fn build_bind_mode(
    rpc_bind: Option<std::net::SocketAddr>,
    rpc_uds: Option<PathBuf>,
    unsafe_allow_plaintext_bind: bool,
    rpc_tls_cert: Option<PathBuf>,
    rpc_tls_key: Option<PathBuf>,
    rpc_tls_client_ca: Option<PathBuf>,
    rpc_tls_reload_ms: u64,
) -> Result<Option<BindMode>, String> {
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

    match (rpc_bind, rpc_uds) {
        (Some(_), Some(_)) => Err("--rpc-bind and --rpc-uds are mutually exclusive".to_owned()),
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
            Ok(Some(bm))
        }
        (None, Some(socket_path)) => Ok(Some(BindMode::Uds { socket_path })),
        (None, None) => {
            if unsafe_allow_plaintext_bind {
                return Err("--unsafe-allow-plaintext-bind requires --rpc-bind".to_owned());
            }
            Ok(None)
        }
    }
}

#[cfg(feature = "rpc")]
fn build_metrics_config(
    metrics_bind: Option<std::net::SocketAddr>,
    unsafe_allow_non_loopback: bool,
) -> Result<Option<MetricsConfig>, String> {
    if let Some(bind) = metrics_bind {
        let cfg = MetricsConfig {
            bind,
            unsafe_allow_non_loopback,
        };
        cfg.validate()?;
        Ok(Some(cfg))
    } else {
        if unsafe_allow_non_loopback {
            return Err("--unsafe-allow-metrics-non-loopback requires --metrics-bind".to_owned());
        }
        Ok(None)
    }
}

#[cfg(feature = "rpc")]
fn build_reverse_config(
    reverse_connect: Option<String>,
    agent_id: String,
    tls_ca: Option<PathBuf>,
    tls_sni: Option<String>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    unsafe_allow_plaintext_remote: bool,
) -> Result<Option<ReverseAgentConfig>, String> {
    if let Some(controller_addr) = reverse_connect {
        let tls = match (tls_ca, tls_cert, tls_key) {
            (Some(ca_path), Some(c), Some(k)) => Some(TlsClientConfig {
                ca_path,
                server_name: tls_sni,
                client_cert_path: Some(c),
                client_key_path: Some(k),
            }),
            (Some(ca_path), None, None) => Some(TlsClientConfig {
                ca_path,
                server_name: tls_sni,
                client_cert_path: None,
                client_key_path: None,
            }),
            (None, None, None) => {
                if tls_sni.is_some() {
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
            agent_id,
            tls,
            unsafe_allow_plaintext_remote,
            keepalive_interval: Duration::from_secs(15),
            keepalive_timeout: Duration::from_secs(10),
        };
        rev.validate()?;
        Ok(Some(rev))
    } else {
        if tls_ca.is_some()
            || tls_cert.is_some()
            || tls_key.is_some()
            || tls_sni.is_some()
            || unsafe_allow_plaintext_remote
        {
            return Err(
                "--reverse-tls-* and --unsafe-allow-plaintext-reverse require --reverse-connect"
                    .to_owned(),
            );
        }
        Ok(None)
    }
}

#[cfg(feature = "wasm-aot")]
fn parse_wasm_fuel(raw: &str) -> Result<u64, String> {
    let fuel = raw
        .parse::<u64>()
        .map_err(|e| format!("bad --wasm-fuel: {e}"))?;
    if fuel == 0 {
        return Err("--wasm-fuel must be > 0".to_owned());
    }
    Ok(fuel)
}

#[cfg(feature = "wasm-aot")]
fn parse_wasm_max_mem_kib(raw: &str) -> Result<usize, String> {
    let kib = raw
        .parse::<usize>()
        .map_err(|e| format!("bad --wasm-max-mem-kib: {e}"))?;
    if kib < 64 {
        return Err("--wasm-max-mem-kib must be >= 64".to_owned());
    }
    kib.checked_mul(1024)
        .ok_or_else(|| "--wasm-max-mem-kib overflow".to_owned())
}

fn parse_nonzero_port(raw: &str) -> Result<u16, String> {
    let port = raw
        .parse::<u16>()
        .map_err(|e| format!("bad --allow-mgmt-port: {e}"))?;
    if port == 0 {
        return Err("--allow-mgmt-port must be in 1..=65535".to_owned());
    }
    Ok(port)
}

fn parse_fail_mode(raw: &str) -> Result<FailMode, String> {
    match raw {
        "open" => Ok(FailMode::Open),
        "closed" => Ok(FailMode::Closed),
        other => Err(format!("invalid --fail-mode: {other}")),
    }
}

fn parse_queues(raw: &str) -> Result<u32, String> {
    let queues = raw
        .parse::<u32>()
        .map_err(|e| format!("bad --queues: {e}"))?;
    if !(1..=MAX_QUEUES_PER_PORT).contains(&queues) {
        return Err(format!("--queues must be in 1..={MAX_QUEUES_PER_PORT}"));
    }
    Ok(queues)
}

/// Parses an `--xdp-mode` CLI value (`drv` or `skb`).
///
/// # Errors
/// Returns an error if `raw` is not `"drv"` or `"skb"`.
pub fn parse_xdp_mode(raw: &str) -> Result<XdpMode, String> {
    match raw {
        "drv" => Ok(XdpMode::Driver),
        "skb" => Ok(XdpMode::Skb),
        other => Err(format!("invalid --xdp-mode: {other} (expected drv or skb)")),
    }
}

/// Parses a `--default-action` CLI value (`allow`, `drop`, or `shadow`).
///
/// # Errors
/// Returns an error if `raw` is not `"allow"`, `"drop"`, or `"shadow"`.
pub fn parse_default_action(raw: &str) -> Result<RuleAction, String> {
    match raw {
        "allow" => Ok(RuleAction::Allow),
        "drop" => Ok(RuleAction::Drop),
        "shadow" => Ok(RuleAction::ShadowLog),
        other => Err(format!(
            "invalid --default-action: {other} (expected allow, drop, or shadow)"
        )),
    }
}

fn parse_cpu_assignment(
    single_cpu: Option<usize>,
    cpus_list: Option<Vec<usize>>,
    queues: u32,
) -> Result<Option<Vec<usize>>, String> {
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
    Ok(cpus)
}

fn validate_and_resolve_mode(core: &RawCoreArgs) -> Result<DeployMode, String> {
    let mode = match (core.mode, core.span_flag) {
        (Some(m), true) if m != DeployMode::Span => {
            return Err(format!(
                "--span cannot be combined with --mode {}",
                m.as_str()
            ));
        }
        (Some(m), _) => m,
        (None, true) => DeployMode::Span,
        (None, false) => DeployMode::Inline,
    };

    if !mode.is_nfqueue() {
        if core.iface.is_some()
            || core.nfq_base.is_some()
            || core.nft_table.is_some()
            || core.manage_nft
            || core.keep_nft_on_exit
            || core.print_nft
            || core.no_snat
            || !core.allow_mgmt_ports.is_empty()
            || core.allow_host_default_drop
        {
            return Err(format!(
                "--iface/--nfq-base/--nft-table/--manage-nft/--keep-nft-on-exit/--print-nft/--no-snat/--allow-mgmt-port/--allow-host-default-drop require --mode host or --mode side-router (got {})",
                mode.as_str()
            ));
        }
        return Ok(mode);
    }

    if core.bpf_obj.is_some()
        || core.iface_a.is_some()
        || core.iface_b.is_some()
        || core.pin_dir.is_some()
        || core.xdp_mode.is_some()
        || core.allow_stp
        || core.allow_lldp
        || core.unpin_on_exit
        || core.no_promisc
    {
        return Err(format!(
            "--bpf-obj/--iface-a/--iface-b/--pin-dir/--xdp-mode/--allow-stp/--allow-lldp/--unpin-on-exit/--no-promisc cannot be used with --mode {}",
            mode.as_str()
        ));
    }
    if core.frag_worker {
        return Err(format!(
            "--frag-worker is unsupported in --mode {} (conntrack defragments packets before NFQUEUE)",
            mode.as_str()
        ));
    }
    let nft_table = core.nft_table.as_deref().unwrap_or(DEFAULT_NFT_TABLE);
    validate_nft_table_name(nft_table)?;
    if let Some(ifname) = core.iface.as_deref() {
        validate_iface_name(ifname)?;
    }
    let nfq_base = core.nfq_base.unwrap_or(0);
    let end = u32::from(nfq_base)
        .checked_add(core.queues)
        .ok_or_else(|| "NFQUEUE queue range overflow".to_owned())?;
    if end > 65_536 {
        return Err(format!(
            "NFQUEUE range {nfq_base}..{end} exceeds maximum queue id 65535"
        ));
    }
    match mode {
        DeployMode::Host => {
            if core.no_snat {
                return Err("--no-snat is only valid with --mode side-router".to_owned());
            }
            if core.default_action == RuleAction::Drop && !core.allow_host_default_drop {
                return Err(
                    "--mode host with --default-action drop risks host lockout; pass --allow-host-default-drop to confirm".to_owned(),
                );
            }
        }
        DeployMode::SideRouter => {
            if core.iface.is_none() {
                return Err("--mode side-router requires --iface <name>".to_owned());
            }
            if !core.allow_mgmt_ports.is_empty() || core.allow_host_default_drop {
                return Err(
                    "--allow-mgmt-port and --allow-host-default-drop are only valid with --mode host".to_owned(),
                );
            }
        }
        DeployMode::Inline | DeployMode::Span => unreachable!(),
    }
    Ok(mode)
}

/// Parses process command-line arguments from `std::env::args()`.
///
/// # Errors
/// Returns an error if any flag is unknown, missing, malformed, or violates invariants.
pub fn parse_args() -> Result<Config, String> {
    let raw = match RawCli::try_parse() {
        Ok(raw) => raw,
        Err(err) => {
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                err.exit();
            }
            return Err(err.to_string());
        }
    };
    raw.into_config()
}

/// Parses command-line arguments from an arbitrary iterator.
///
/// # Errors
/// Returns an error if any flag is unknown, missing, malformed, or violates invariants.
pub fn parse_args_from(args: impl IntoIterator<Item = String>) -> Result<Config, String> {
    let raw = RawCli::try_parse_from(std::iter::once("thunderwall-loader".to_owned()).chain(args))
        .map_err(|err| err.to_string())?;
    raw.into_config()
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
    fn parse_cpu_assignment_validates_conflicts_and_queue_count() {
        assert!(parse_cpu_assignment(Some(1), Some(vec![1, 2]), 1).is_err());
        assert!(parse_cpu_assignment(None, Some(vec![1]), 2).is_err());
        assert_eq!(parse_cpu_assignment(Some(1), None, 1), Ok(Some(vec![1])));
    }

    #[test]
    fn parse_default_action_accepts_allow_drop_shadow_and_rejects_unknown() {
        assert_eq!(parse_default_action("allow"), Ok(RuleAction::Allow));
        assert_eq!(parse_default_action("drop"), Ok(RuleAction::Drop));
        assert_eq!(parse_default_action("shadow"), Ok(RuleAction::ShadowLog));
        assert!(parse_default_action("deny").is_err());
        assert!(parse_default_action("").is_err());

        let base = [
            "--bpf-obj",
            "/tmp/x.o",
            "--iface-a",
            "eth1",
            "--iface-b",
            "eth2",
        ];
        let default_cfg = parse_args_from(base.into_iter().map(str::to_owned)).unwrap();
        assert_eq!(default_cfg.default_action, RuleAction::Allow);

        let drop_cfg = parse_args_from(
            base.into_iter()
                .chain(["--default-action", "drop"])
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(drop_cfg.default_action, RuleAction::Drop);

        let bad_cfg = parse_args_from(
            base.into_iter()
                .chain(["--default-action", "reject"])
                .map(str::to_owned),
        );
        assert!(bad_cfg.is_err());
    }

    #[test]
    fn parse_lkg_dir_and_ssot_rules() {
        let base = [
            "--bpf-obj",
            "/tmp/x.o",
            "--iface-a",
            "eth1",
            "--iface-b",
            "eth2",
        ];
        let with_lkg = parse_args_from(
            base.into_iter()
                .chain(["--lkg-dir", "/var/lib/thunderwall/lkg"])
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(
            with_lkg.lkg_dir,
            Some(PathBuf::from("/var/lib/thunderwall/lkg"))
        );

        #[cfg(feature = "rpc")]
        {
            // Allowed: --watch-dir + --rpc-uds (thunderwall-l2 sidecar pattern).
            assert!(
                parse_args_from(
                    base.into_iter()
                        .chain([
                            "--watch-dir",
                            "/etc/thunderwall",
                            "--rpc-uds",
                            "/run/thunderwall/control.sock",
                        ])
                        .map(str::to_owned),
                )
                .is_ok()
            );

            // Forbidden: --watch-dir + --reverse-connect (split-brain policy management).
            assert!(
                parse_args_from(
                    base.into_iter()
                        .chain([
                            "--watch-dir",
                            "/etc/thunderwall",
                            "--reverse-connect",
                            "127.0.0.1:9443",
                            "--unsafe-allow-plaintext-reverse",
                        ])
                        .map(str::to_owned),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn parse_nfqueue_modes_validate_flags_and_safety_guards() {
        let host = parse_args_from(
            [
                "--mode",
                "host",
                "--manage-nft",
                "--allow-mgmt-port",
                "22",
                "--nfq-base",
                "10",
                "--queues",
                "2",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(host.mode, DeployMode::Host);
        assert!(host.manage_nft);
        assert_eq!(host.allow_mgmt_ports, vec![22]);
        assert_eq!(host.nfq_base, 10);
        assert_eq!(host.queues, 2);

        // Host default-drop requires explicit confirmation.
        assert!(
            parse_args_from(
                ["--mode", "host", "--default-action", "drop"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args_from(
                [
                    "--mode",
                    "host",
                    "--default-action",
                    "drop",
                    "--allow-host-default-drop",
                ]
                .into_iter()
                .map(str::to_owned)
            )
            .is_ok()
        );

        let sr = parse_args_from(
            [
                "--mode",
                "side-router",
                "--iface",
                "eth0",
                "--manage-nft",
                "--no-snat",
                "--nft-table",
                "tw_sr",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(sr.mode, DeployMode::SideRouter);
        assert!(sr.no_snat);
        assert_eq!(sr.nft_table, "tw_sr");
    }

    #[test]
    fn parse_nfqueue_modes_reject_invalid_combinations() {
        // Side-router requires --iface and forbids --frag-worker / --allow-mgmt-port / XDP flags.
        assert!(parse_args_from(["--mode", "side-router"].into_iter().map(str::to_owned)).is_err());
        assert!(
            parse_args_from(
                ["--mode", "side-router", "--iface", "eth0", "--frag-worker"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args_from(
                [
                    "--mode",
                    "side-router",
                    "--iface",
                    "eth0",
                    "--allow-mgmt-port",
                    "22",
                ]
                .into_iter()
                .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args_from(
                ["--mode", "host", "--bpf-obj", "/tmp/x.o"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args_from(
                ["--mode", "host", "--nfq-base", "65535", "--queues", "2"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args_from(
                [
                    "--bpf-obj",
                    "/tmp/x.o",
                    "--iface-a",
                    "eth1",
                    "--iface-b",
                    "eth2",
                    "--manage-nft",
                ]
                .into_iter()
                .map(str::to_owned)
            )
            .is_err()
        );
    }

    #[test]
    fn xdp_modes_reject_explicit_nfqueue_only_flags() {
        let base_inline = [
            "--bpf-obj",
            "/tmp/x.o",
            "--iface-a",
            "eth1",
            "--iface-b",
            "eth2",
        ];
        let base_span = [
            "--mode",
            "span",
            "--bpf-obj",
            "/tmp/x.o",
            "--iface-a",
            "eth1",
            "--iface-b",
            "eth2",
        ];
        let nfq_only_flags: [&[&str]; 6] = [
            &["--nfq-base", "0"],
            &["--nfq-base", "10"],
            &["--nft-table", "thunderwall"],
            &["--nft-table", "tw_custom"],
            &["--manage-nft"],
            &["--keep-nft-on-exit"],
        ];
        for base in [base_inline.as_slice(), base_span.as_slice()] {
            for extra in nfq_only_flags {
                let res =
                    parse_args_from(base.iter().chain(extra.iter()).copied().map(str::to_owned));
                assert!(
                    res.is_err(),
                    "expected XDP mode {base:?} to reject {extra:?}"
                );
            }
        }
    }

    #[test]
    fn nfqueue_modes_reject_explicit_xdp_only_flags() {
        let base_host = ["--mode", "host"];
        let base_sr = ["--mode", "side-router", "--iface", "eth0"];
        let xdp_only_flags: [&[&str]; 8] = [
            &["--pin-dir", "/sys/fs/bpf/thunderwall"],
            &["--pin-dir", "/tmp/pin"],
            &["--xdp-mode", "drv"],
            &["--xdp-mode", "skb"],
            &["--allow-stp"],
            &["--allow-lldp"],
            &["--unpin-on-exit"],
            &["--no-promisc"],
        ];
        for base in [base_host.as_slice(), base_sr.as_slice()] {
            for extra in xdp_only_flags {
                let res =
                    parse_args_from(base.iter().chain(extra.iter()).copied().map(str::to_owned));
                assert!(
                    res.is_err(),
                    "expected NFQUEUE mode {base:?} to reject {extra:?}"
                );
            }
        }
    }

    #[test]
    fn span_alias_repeatable_flags_and_feature_flags_parse_correctly() {
        let base = [
            "--bpf-obj",
            "/tmp/x.o",
            "--iface-a",
            "eth1",
            "--iface-b",
            "eth2",
        ];
        let span_cfg = parse_args_from(
            base.into_iter()
                .chain([
                    "--span",
                    "--no-eager-tls",
                    "--fail-mode",
                    "closed",
                    "--deny-sni",
                    "a.example",
                    "--deny-sni",
                    "b.example",
                ])
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(span_cfg.mode, DeployMode::Span);
        assert!(!span_cfg.eager_tls_fingerprints);
        assert_eq!(span_cfg.fail_mode, FailMode::Closed);
        assert_eq!(span_cfg.deny_snis, vec!["a.example", "b.example"]);

        assert!(
            parse_args_from(
                base.into_iter()
                    .chain(["--mode", "inline", "--span"])
                    .map(str::to_owned),
            )
            .is_err()
        );
        assert_eq!(
            parse_args_from(
                base.into_iter()
                    .chain(["--mode", "span", "--span"])
                    .map(str::to_owned),
            )
            .unwrap()
            .mode,
            DeployMode::Span
        );
        assert!(
            parse_args_from(
                ["--mode", "host", "--allow-mgmt-port", "0"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args_from(base.into_iter().chain(["--queues", "0"]).map(str::to_owned),).is_err()
        );
        assert!(
            parse_args_from(
                base.into_iter()
                    .chain(["--queues", "33"])
                    .map(str::to_owned),
            )
            .is_err()
        );
    }

    #[cfg(feature = "rpc")]
    #[test]
    fn rpc_token_flags_preserve_commas_and_repeatability() {
        let base = [
            "--bpf-obj",
            "/tmp/x.o",
            "--iface-a",
            "eth1",
            "--iface-b",
            "eth2",
        ];
        let rpc_cfg = parse_args_from(
            base.into_iter()
                .chain([
                    "--rpc-uds",
                    "/run/thunderwall/control.sock",
                    "--token-admin",
                    "tok,with,comma",
                    "--token-admin",
                    "tok2",
                    "--token-readonly",
                    "ro1",
                ])
                .map(str::to_owned),
        )
        .unwrap();
        let auth = rpc_cfg.rpc.unwrap().authorizer.unwrap();
        let method = thunderwall_api::ControlMethod::GetEngineStatus;
        assert_eq!(
            auth.authorize_bearer(Some("Bearer tok,with,comma"), method),
            Ok(Scope::Admin)
        );
        assert_eq!(
            auth.authorize_bearer(Some("Bearer tok2"), method),
            Ok(Scope::Admin)
        );
        assert_eq!(
            auth.authorize_bearer(Some("Bearer ro1"), method),
            Ok(Scope::ReadOnly)
        );
    }

    #[cfg(feature = "wasm-aot")]
    #[test]
    fn wasm_flags_parse_and_validate_min_memory() {
        let base = [
            "--bpf-obj",
            "/tmp/x.o",
            "--iface-a",
            "eth1",
            "--iface-b",
            "eth2",
        ];
        let wasm_cfg = parse_args_from(
            base.into_iter()
                .chain([
                    "--wasm-plugin",
                    "demo:/tmp/demo.cwasm:tcp:443",
                    "--wasm-fuel",
                    "12345",
                    "--wasm-max-mem-kib",
                    "128",
                ])
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(wasm_cfg.wasm_plugins.len(), 1);
        assert_eq!(wasm_cfg.wasm_fuel, 12_345);
        assert_eq!(wasm_cfg.wasm_max_mem_bytes, 128 * 1024);
        assert!(
            parse_args_from(
                base.into_iter()
                    .chain(["--wasm-max-mem-kib", "32"])
                    .map(str::to_owned),
            )
            .is_err()
        );
    }
}
