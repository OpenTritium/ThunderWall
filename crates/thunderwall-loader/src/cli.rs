//! Command-line argument parsing and validation for `thunderwall-loader`.

use std::env;
use std::net::Ipv4Addr;
use std::path::PathBuf;
#[cfg(feature = "rpc")]
use std::time::Duration;

use aya::programs::XdpMode;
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

#[cfg(feature = "rpc")]
#[derive(Default)]
struct RawRpcArgs {
    bind: Option<std::net::SocketAddr>,
    uds: Option<PathBuf>,
    unsafe_allow_plaintext_bind: bool,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_client_ca: Option<PathBuf>,
    tls_reload_ms: u64,
    metrics_bind: Option<std::net::SocketAddr>,
    unsafe_allow_metrics_non_loopback: bool,
    reverse_connect: Option<String>,
    reverse_agent_id: String,
    reverse_tls_ca: Option<PathBuf>,
    reverse_tls_sni: Option<String>,
    reverse_tls_cert: Option<PathBuf>,
    reverse_tls_key: Option<PathBuf>,
    unsafe_allow_plaintext_reverse: bool,
    tokens: Vec<TokenEntry>,
}

#[cfg(feature = "rpc")]
impl RawRpcArgs {
    fn new() -> Self {
        Self {
            tls_reload_ms: 1_000,
            reverse_agent_id: "thunderwall-edge".to_owned(),
            ..Self::default()
        }
    }

    fn consume_flag(
        &mut self,
        flag: &str,
        it: &mut impl Iterator<Item = String>,
    ) -> Result<bool, String> {
        match flag {
            "--rpc-bind" => {
                let s = next_value(it, "--rpc-bind")?;
                self.bind = Some(s.parse().map_err(|e| format!("bad --rpc-bind: {e}"))?);
            }
            "--rpc-uds" => self.uds = Some(PathBuf::from(next_value(it, "--rpc-uds")?)),
            "--unsafe-allow-plaintext-bind" => self.unsafe_allow_plaintext_bind = true,
            "--rpc-tls-cert" => {
                self.tls_cert = Some(PathBuf::from(next_value(it, "--rpc-tls-cert")?));
            }
            "--rpc-tls-key" => {
                self.tls_key = Some(PathBuf::from(next_value(it, "--rpc-tls-key")?));
            }
            "--rpc-tls-client-ca" => {
                self.tls_client_ca = Some(PathBuf::from(next_value(it, "--rpc-tls-client-ca")?));
            }
            "--rpc-tls-reload-ms" => {
                let s = next_value(it, "--rpc-tls-reload-ms")?;
                self.tls_reload_ms = s
                    .parse::<u64>()
                    .map_err(|e| format!("bad --rpc-tls-reload-ms: {e}"))?;
                if self.tls_reload_ms == 0 {
                    return Err("--rpc-tls-reload-ms must be > 0".to_owned());
                }
            }
            "--metrics-bind" => {
                let s = next_value(it, "--metrics-bind")?;
                self.metrics_bind =
                    Some(s.parse().map_err(|e| format!("bad --metrics-bind: {e}"))?);
            }
            "--unsafe-allow-metrics-non-loopback" => {
                self.unsafe_allow_metrics_non_loopback = true;
            }
            "--reverse-connect" => {
                self.reverse_connect = Some(next_value(it, "--reverse-connect")?);
            }
            "--reverse-agent-id" => {
                self.reverse_agent_id = next_value(it, "--reverse-agent-id")?;
            }
            "--reverse-tls-ca" => {
                self.reverse_tls_ca = Some(PathBuf::from(next_value(it, "--reverse-tls-ca")?));
            }
            "--reverse-tls-sni" => {
                self.reverse_tls_sni = Some(next_value(it, "--reverse-tls-sni")?);
            }
            "--reverse-tls-cert" => {
                self.reverse_tls_cert = Some(PathBuf::from(next_value(it, "--reverse-tls-cert")?));
            }
            "--reverse-tls-key" => {
                self.reverse_tls_key = Some(PathBuf::from(next_value(it, "--reverse-tls-key")?));
            }
            "--unsafe-allow-plaintext-reverse" => self.unsafe_allow_plaintext_reverse = true,
            "--token-admin" => {
                self.tokens
                    .push(parse_token_arg("--token-admin", it.next(), Scope::Admin)?);
            }
            "--token-intel" => {
                self.tokens
                    .push(parse_token_arg("--token-intel", it.next(), Scope::Intel)?);
            }
            "--token-readonly" => {
                self.tokens.push(parse_token_arg(
                    "--token-readonly",
                    it.next(),
                    Scope::ReadOnly,
                )?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn build(self) -> Result<Option<RpcRuntimeConfig>, String> {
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

        if !self.tokens.is_empty() && bind_mode.is_none() && reverse.is_none() {
            return Err(
                "--token-* requires --rpc-bind, --rpc-uds, or --reverse-connect".to_owned(),
            );
        }

        if bind_mode.is_some() || metrics.is_some() || reverse.is_some() {
            Ok(Some(RpcRuntimeConfig {
                bind_mode,
                authorizer: (!self.tokens.is_empty()).then(|| TokenAuthorizer::new(self.tokens)),
                metrics,
                reverse,
            }))
        } else {
            Ok(None)
        }
    }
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

fn next_value(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    it.next().ok_or_else(|| format!("missing {flag}"))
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

/// Parses process command-line arguments from `std::env::args()`.
///
/// # Errors
/// Returns an error if any flag is unknown, missing, malformed, or violates invariants.
pub fn parse_args() -> Result<Config, String> {
    parse_args_from(env::args().skip(1))
}

#[expect(clippy::struct_excessive_bools)]
struct RawCoreArgs {
    mode: Option<DeployMode>,
    span_flag: bool,
    bpf_obj: Option<PathBuf>,
    iface_a: Option<String>,
    iface_b: Option<String>,
    iface: Option<String>,
    nfq_base: u16,
    nfq_base_set: bool,
    nft_table: String,
    nft_table_set: bool,
    manage_nft: bool,
    keep_nft_on_exit: bool,
    print_nft: bool,
    no_snat: bool,
    allow_mgmt_ports: Vec<u16>,
    allow_host_default_drop: bool,
    pin_dir: PathBuf,
    pin_dir_set: bool,
    xdp_mode: XdpMode,
    xdp_mode_set: bool,
    fail_mode: FailMode,
    default_action: RuleAction,
    queues: u32,
    single_cpu: Option<usize>,
    cpus_list: Option<Vec<usize>>,
    frag_worker: bool,
    send_rst: bool,
    eager_tls_fingerprints: bool,
    deny_snis: Vec<String>,
    deny_cidrs: Vec<String>,
    deny_tag_ips: Vec<Ipv4Addr>,
    deny_ssh: bool,
    allow_stp: bool,
    allow_lldp: bool,
    max_seconds: Option<u64>,
    unpin_on_exit: bool,
    no_promisc: bool,
    watch_dir: Option<PathBuf>,
    lkg_dir: Option<PathBuf>,
    #[cfg(feature = "wasm-aot")]
    wasm_plugin_raws: Vec<String>,
    #[cfg(feature = "wasm-aot")]
    wasm_fuel: u64,
    #[cfg(feature = "wasm-aot")]
    wasm_max_mem_bytes: usize,
}

impl RawCoreArgs {
    fn new() -> Self {
        Self {
            mode: None,
            span_flag: false,
            bpf_obj: None,
            iface_a: None,
            iface_b: None,
            iface: None,
            nfq_base: 0,
            nfq_base_set: false,
            nft_table: DEFAULT_NFT_TABLE.to_owned(),
            nft_table_set: false,
            manage_nft: false,
            keep_nft_on_exit: false,
            print_nft: false,
            no_snat: false,
            allow_mgmt_ports: Vec::new(),
            allow_host_default_drop: false,
            pin_dir: PathBuf::from("/sys/fs/bpf/thunderwall"),
            pin_dir_set: false,
            xdp_mode: XdpMode::Driver,
            xdp_mode_set: false,
            fail_mode: FailMode::Open,
            default_action: RuleAction::Allow,
            queues: 1,
            single_cpu: None,
            cpus_list: None,
            frag_worker: false,
            send_rst: false,
            eager_tls_fingerprints: true,
            deny_snis: Vec::new(),
            deny_cidrs: Vec::new(),
            deny_tag_ips: Vec::new(),
            deny_ssh: false,
            allow_stp: false,
            allow_lldp: false,
            max_seconds: None,
            unpin_on_exit: false,
            no_promisc: false,
            watch_dir: None,
            lkg_dir: None,
            #[cfg(feature = "wasm-aot")]
            wasm_plugin_raws: Vec::new(),
            #[cfg(feature = "wasm-aot")]
            wasm_fuel: 50_000,
            #[cfg(feature = "wasm-aot")]
            wasm_max_mem_bytes: 256 * 1024,
        }
    }

    fn consume_nfq_flag(
        &mut self,
        flag: &str,
        it: &mut impl Iterator<Item = String>,
    ) -> Result<bool, String> {
        match flag {
            "--mode" => self.mode = Some(parse_deploy_mode(&next_value(it, "--mode")?)?),
            "--iface" => self.iface = Some(next_value(it, "--iface")?),
            "--nfq-base" => {
                let s = next_value(it, "--nfq-base")?;
                self.nfq_base = s
                    .parse::<u16>()
                    .map_err(|e| format!("bad --nfq-base: {e}"))?;
                self.nfq_base_set = true;
            }
            "--nft-table" => {
                self.nft_table = next_value(it, "--nft-table")?;
                self.nft_table_set = true;
            }
            "--manage-nft" => self.manage_nft = true,
            "--keep-nft-on-exit" => self.keep_nft_on_exit = true,
            "--print-nft" => self.print_nft = true,
            "--no-snat" => self.no_snat = true,
            "--allow-mgmt-port" => {
                let s = next_value(it, "--allow-mgmt-port")?;
                let port = s
                    .parse::<u16>()
                    .map_err(|e| format!("bad --allow-mgmt-port: {e}"))?;
                if port == 0 {
                    return Err("--allow-mgmt-port must be in 1..=65535".to_owned());
                }
                self.allow_mgmt_ports.push(port);
            }
            "--allow-host-default-drop" => self.allow_host_default_drop = true,
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn consume_flag(
        &mut self,
        flag: &str,
        it: &mut impl Iterator<Item = String>,
    ) -> Result<(), String> {
        if self.consume_nfq_flag(flag, it)? {
            return Ok(());
        }
        match flag {
            "--bpf-obj" => self.bpf_obj = Some(PathBuf::from(next_value(it, "--bpf-obj")?)),
            "--iface-a" => self.iface_a = Some(next_value(it, "--iface-a")?),
            "--iface-b" => self.iface_b = Some(next_value(it, "--iface-b")?),
            "--pin-dir" => {
                self.pin_dir = PathBuf::from(next_value(it, "--pin-dir")?);
                self.pin_dir_set = true;
            }
            "--xdp-mode" => {
                self.xdp_mode = parse_xdp_mode(&next_value(it, "--xdp-mode")?)?;
                self.xdp_mode_set = true;
            }
            "--fail-mode" => {
                self.fail_mode = match next_value(it, "--fail-mode")?.as_str() {
                    "open" => FailMode::Open,
                    "closed" => FailMode::Closed,
                    other => return Err(format!("invalid --fail-mode: {other}")),
                };
            }
            "--default-action" => {
                self.default_action = parse_default_action(&next_value(it, "--default-action")?)?;
            }
            "--span" => self.span_flag = true,
            "--queues" => {
                let s = next_value(it, "--queues")?;
                self.queues = s.parse::<u32>().map_err(|e| format!("bad --queues: {e}"))?;
                if !(1..=MAX_QUEUES_PER_PORT).contains(&self.queues) {
                    return Err(format!("--queues must be in 1..={MAX_QUEUES_PER_PORT}"));
                }
            }
            "--cpu" => {
                let s = next_value(it, "--cpu")?;
                self.single_cpu = Some(s.parse::<usize>().map_err(|e| format!("bad --cpu: {e}"))?);
            }
            "--cpus" => {
                let s = next_value(it, "--cpus")?;
                self.cpus_list = Some(parse_cpu_list(&s).map_err(|e| format!("bad --cpus: {e}"))?);
            }
            "--frag-worker" => self.frag_worker = true,
            "--send-rst" => self.send_rst = true,
            "--no-eager-tls" => self.eager_tls_fingerprints = false,
            "--deny-sni" => self.deny_snis.push(next_value(it, "--deny-sni")?),
            "--deny-cidr" => self.deny_cidrs.push(next_value(it, "--deny-cidr")?),
            "--deny-tag-ip" => {
                let s = next_value(it, "--deny-tag-ip")?;
                self.deny_tag_ips
                    .push(s.parse().map_err(|e| format!("bad --deny-tag-ip: {e}"))?);
            }
            "--deny-ssh" => self.deny_ssh = true,
            "--allow-stp" => self.allow_stp = true,
            "--allow-lldp" => self.allow_lldp = true,
            "--max-seconds" => {
                let s = next_value(it, "--max-seconds")?;
                self.max_seconds = Some(
                    s.parse::<u64>()
                        .map_err(|e| format!("bad --max-seconds: {e}"))?,
                );
            }
            "--unpin-on-exit" => self.unpin_on_exit = true,
            "--no-promisc" => self.no_promisc = true,
            "--watch-dir" => {
                self.watch_dir = Some(PathBuf::from(next_value(it, "--watch-dir")?));
            }
            "--lkg-dir" => {
                self.lkg_dir = Some(PathBuf::from(next_value(it, "--lkg-dir")?));
            }
            #[cfg(feature = "wasm-aot")]
            "--wasm-plugin" => self.wasm_plugin_raws.push(next_value(it, "--wasm-plugin")?),
            #[cfg(feature = "wasm-aot")]
            "--wasm-fuel" => {
                let s = next_value(it, "--wasm-fuel")?;
                self.wasm_fuel = s
                    .parse::<u64>()
                    .map_err(|e| format!("bad --wasm-fuel: {e}"))?;
                if self.wasm_fuel == 0 {
                    return Err("--wasm-fuel must be > 0".to_owned());
                }
            }
            #[cfg(feature = "wasm-aot")]
            "--wasm-max-mem-kib" => {
                let s = next_value(it, "--wasm-max-mem-kib")?;
                let kib = s
                    .parse::<usize>()
                    .map_err(|e| format!("bad --wasm-max-mem-kib: {e}"))?;
                if kib < 64 {
                    return Err("--wasm-max-mem-kib must be >= 64".to_owned());
                }
                self.wasm_max_mem_bytes =
                    kib.checked_mul(1024).ok_or("--wasm-max-mem-kib overflow")?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        Ok(())
    }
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
            || core.nfq_base_set
            || core.nft_table_set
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
        || core.pin_dir_set
        || core.xdp_mode_set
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
    validate_nft_table_name(&core.nft_table)?;
    if let Some(ifname) = core.iface.as_deref() {
        validate_iface_name(ifname)?;
    }
    let end = u32::from(core.nfq_base)
        .checked_add(core.queues)
        .ok_or_else(|| "NFQUEUE queue range overflow".to_owned())?;
    if end > 65_536 {
        return Err(format!(
            "NFQUEUE range {}..{end} exceeds maximum queue id 65535",
            core.nfq_base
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

/// Parses command-line arguments from an arbitrary iterator.
///
/// # Errors
/// Returns an error if any flag is unknown, missing, malformed, or violates invariants.
pub fn parse_args_from(args: impl IntoIterator<Item = String>) -> Result<Config, String> {
    let mut core = RawCoreArgs::new();
    #[cfg(feature = "rpc")]
    let mut rpc_args = RawRpcArgs::new();

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        #[cfg(feature = "rpc")]
        if rpc_args.consume_flag(&arg, &mut it)? {
            continue;
        }
        core.consume_flag(&arg, &mut it)?;
    }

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
    let cpus = parse_cpu_assignment(core.single_cpu, core.cpus_list, core.queues)?;
    #[cfg(feature = "rpc")]
    let rpc = rpc_args.build()?;
    #[cfg(feature = "rpc")]
    if core.watch_dir.is_some() && rpc.as_ref().is_some_and(|r| r.reverse.is_some()) {
        return Err(
            "--watch-dir and --reverse-connect are mutually exclusive (single source of truth for policy)"
                .to_owned(),
        );
    }
    #[cfg(feature = "wasm-aot")]
    let wasm_plugins = core
        .wasm_plugin_raws
        .iter()
        .map(|raw| wasm_bridge::parse_wasm_plugin_arg(raw, core.wasm_fuel, core.wasm_max_mem_bytes))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(Config {
        mode,
        bpf_obj,
        iface_a,
        iface_b,
        iface: core.iface,
        nfq_base: core.nfq_base,
        nft_table: core.nft_table,
        manage_nft: core.manage_nft,
        keep_nft_on_exit: core.keep_nft_on_exit,
        print_nft: core.print_nft,
        no_snat: core.no_snat,
        allow_mgmt_ports: core.allow_mgmt_ports,
        allow_host_default_drop: core.allow_host_default_drop,
        pin_dir: core.pin_dir,
        xdp_mode: core.xdp_mode,
        fail_mode: core.fail_mode,
        default_action: core.default_action,
        queues: core.queues,
        cpus,
        frag_worker: core.frag_worker,
        send_rst: core.send_rst,
        eager_tls_fingerprints: core.eager_tls_fingerprints,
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
        wasm_fuel: core.wasm_fuel,
        #[cfg(feature = "wasm-aot")]
        wasm_max_mem_bytes: core.wasm_max_mem_bytes,
    })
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
}
