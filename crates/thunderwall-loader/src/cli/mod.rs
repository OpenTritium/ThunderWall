//! Command-line argument parsing and validation for `thunderwall-loader`.

use std::net::Ipv4Addr;
use std::num::NonZeroU16;
use std::path::PathBuf;

use aya::programs::XdpMode;
use clap::error::ErrorKind;
use clap::{Args, Parser};
use thunderwall_common::{FailMode, IpCidr, XdpDeployMode};
use thunderwall_io::afxdp_linux::parse_cpu_list;
use thunderwall_policy::RuleAction;

pub use thunderwall_common::MAX_QUEUES_PER_PORT;

use crate::nft::{IfaceName, NfqueueRange, NftTableName, NonLoopbackIface, QueueCount};
#[cfg(feature = "rpc")]
use crate::rpc_runtime::RpcRuntimeConfig;
#[cfg(feature = "wasm-aot")]
use crate::wasm_bridge;
#[cfg(feature = "wasm-aot")]
use thunderwall_wasm::{WasmFuel, WasmMemoryLimit};

#[cfg(feature = "rpc")]
mod rpc_args;
#[cfg(test)]
mod tests;

#[cfg(feature = "rpc")]
use rpc_args::RawRpcArgs;

/// Default `nftables` table name used in single-interface `NFQUEUE` modes.
pub const DEFAULT_NFT_TABLE: &str = "thunderwall";

const DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/thunderwall";

/// Operating topology parsed from `--mode`.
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

/// Mode-specific validated configuration for dual-NIC XDP / `AF_XDP` deployments.
#[derive(Debug)]
#[expect(clippy::struct_excessive_bools)]
pub struct XdpConfig {
    pub deploy_mode: XdpDeployMode,
    pub bpf_obj: PathBuf,
    pub iface_a: IfaceName,
    pub iface_b: IfaceName,
    pub xdp_mode: XdpMode,
    pub frag_worker: bool,
    pub allow_stp: bool,
    pub allow_lldp: bool,
    pub unpin_on_exit: bool,
    pub no_promisc: bool,
}

/// Topology-specific configuration for Linux `NFQUEUE` + `nftables` modes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NfqTopology {
    /// Single-host local `INPUT`/`OUTPUT` protection.
    Host {
        iface: Option<NonLoopbackIface>,
        mgmt_tcp_ports: Vec<NonZeroU16>,
        allow_host_default_drop: bool,
    },
    /// Single-interface one-arm `FORWARD` side-router.
    SideRouter {
        iface: NonLoopbackIface,
        snat_ipv4: bool,
    },
}

impl NfqTopology {
    /// Returns the canonical CLI mode label (`"host"` or `"side-router"`).
    #[inline]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Host { .. } => "host",
            Self::SideRouter { .. } => "side-router",
        }
    }

    /// Returns the configured non-loopback interface, if restricted to one.
    #[inline]
    pub const fn iface(&self) -> Option<&NonLoopbackIface> {
        match self {
            Self::Host { iface, .. } => iface.as_ref(),
            Self::SideRouter { iface, .. } => Some(iface),
        }
    }
}

/// Mode-specific validated configuration for Linux `NFQUEUE` + `nftables` deployments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NfqueueConfig {
    pub topology: NfqTopology,
    pub queue_range: NfqueueRange,
    pub nft_table: NftTableName,
    pub manage_nft: bool,
    pub keep_nft_on_exit: bool,
    pub print_nft: bool,
}

/// Discriminated mode-specific configuration enforcing XDP vs `NFQUEUE` invariants at type level.
#[derive(Debug)]
pub enum ModeConfig {
    Xdp(XdpConfig),
    Nfqueue(NfqueueConfig),
}

impl ModeConfig {
    /// Returns `true` for modes backed by Linux `NFQUEUE` + `nftables` instead of XDP/`AF_XDP`.
    #[inline]
    pub const fn is_nfqueue(&self) -> bool {
        matches!(self, Self::Nfqueue(_))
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
pub struct Config {
    pub mode: ModeConfig,
    pub pin_dir: PathBuf,
    pub fail_mode: FailMode,
    pub default_action: RuleAction,
    pub queues: QueueCount,
    pub cpus: Option<Vec<usize>>,
    pub send_rst: bool,
    pub eager_tls_fingerprints: bool,
    pub deny_snis: Vec<String>,
    pub deny_cidrs: Vec<IpCidr>,
    pub deny_tag_ips: Vec<Ipv4Addr>,
    pub deny_ssh: bool,
    pub max_seconds: Option<u64>,
    pub watch_dir: Option<PathBuf>,
    pub lkg_dir: Option<PathBuf>,
    #[cfg(feature = "rpc")]
    pub rpc: Option<RpcRuntimeConfig>,
    #[cfg(feature = "wasm-aot")]
    pub wasm_plugins: Vec<wasm_bridge::WasmPluginSpec>,
    #[cfg(feature = "wasm-aot")]
    pub wasm_fuel: WasmFuel,
    #[cfg(feature = "wasm-aot")]
    pub wasm_max_mem_bytes: WasmMemoryLimit,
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
        let mode = resolve_mode_config(&core)?;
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
            pin_dir: core
                .pin_dir
                .unwrap_or_else(|| PathBuf::from(DEFAULT_PIN_DIR)),
            fail_mode: core.fail_mode,
            default_action: core.default_action,
            queues: core.queues,
            cpus,
            send_rst: core.send_rst,
            eager_tls_fingerprints: !core.no_eager_tls,
            deny_snis: core.deny_snis,
            deny_cidrs: core.deny_cidrs,
            deny_tag_ips: core.deny_tag_ips,
            deny_ssh: core.deny_ssh,
            max_seconds: core.max_seconds,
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
    allow_mgmt_ports: Vec<NonZeroU16>,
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
    queues: QueueCount,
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
    #[arg(long = "deny-cidr", value_parser = parse_deny_cidr)]
    deny_cidrs: Vec<IpCidr>,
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

#[cfg(feature = "wasm-aot")]
#[derive(Args, Debug)]
struct RawWasmArgs {
    #[arg(long = "wasm-plugin")]
    plugin_raws: Vec<String>,
    #[arg(long = "wasm-fuel", default_value = "50000", value_parser = parse_wasm_fuel)]
    fuel: WasmFuel,
    #[arg(
        long = "wasm-max-mem-kib",
        default_value = "256",
        value_parser = parse_wasm_max_mem_kib
    )]
    max_mem_bytes: WasmMemoryLimit,
}

#[cfg(feature = "wasm-aot")]
fn parse_wasm_fuel(raw: &str) -> Result<WasmFuel, String> {
    let fuel = raw
        .parse::<u64>()
        .map_err(|e| format!("bad --wasm-fuel: {e}"))?;
    WasmFuel::new(fuel).ok_or_else(|| "--wasm-fuel must be > 0".to_owned())
}

#[cfg(feature = "wasm-aot")]
fn parse_wasm_max_mem_kib(raw: &str) -> Result<WasmMemoryLimit, String> {
    let kib = raw
        .parse::<usize>()
        .map_err(|e| format!("bad --wasm-max-mem-kib: {e}"))?;
    let bytes = kib
        .checked_mul(1024)
        .ok_or_else(|| "--wasm-max-mem-kib overflow".to_owned())?;
    WasmMemoryLimit::new(bytes).ok_or_else(|| "--wasm-max-mem-kib must be >= 64".to_owned())
}

fn parse_nonzero_port(raw: &str) -> Result<NonZeroU16, String> {
    raw.parse::<NonZeroU16>()
        .map_err(|_| format!("bad --allow-mgmt-port '{raw}': must be in 1..=65535"))
}

fn parse_deny_cidr(raw: &str) -> Result<IpCidr, String> {
    IpCidr::parse(raw).map_err(|e| format!("bad --deny-cidr '{raw}': {e}"))
}

fn parse_fail_mode(raw: &str) -> Result<FailMode, String> {
    match raw {
        "open" => Ok(FailMode::Open),
        "closed" => Ok(FailMode::Closed),
        other => Err(format!("invalid --fail-mode: {other}")),
    }
}

fn parse_queues(raw: &str) -> Result<QueueCount, String> {
    let queues = raw
        .parse::<u32>()
        .map_err(|e| format!("bad --queues: {e}"))?;
    QueueCount::new(queues)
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
    queues: QueueCount,
) -> Result<Option<Vec<usize>>, String> {
    let cpus = match (single_cpu, cpus_list) {
        (Some(_), Some(_)) => return Err("--cpu and --cpus are mutually exclusive".to_owned()),
        (Some(c), None) => Some(vec![c]),
        (None, Some(list)) => Some(list),
        (None, None) => None,
    };
    if let Some(list) = &cpus
        && list.len() < queues.get() as usize
    {
        return Err(format!(
            "--cpus supplies {} CPUs but --queues requires at least {queues}",
            list.len()
        ));
    }
    Ok(cpus)
}

fn resolve_xdp_config(mode: DeployMode, core: &RawCoreArgs) -> Result<ModeConfig, String> {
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
    let bpf_obj = core.bpf_obj.clone().ok_or("required: --bpf-obj <path>")?;
    let iface_a = IfaceName::parse(
        core.iface_a
            .as_deref()
            .ok_or("required: --iface-a <name>")?,
    )?;
    let iface_b = IfaceName::parse(
        core.iface_b
            .as_deref()
            .ok_or("required: --iface-b <name>")?,
    )?;
    let deploy_mode = match mode {
        DeployMode::Inline => XdpDeployMode::Inline,
        DeployMode::Span => XdpDeployMode::PassiveSpan,
        DeployMode::Host | DeployMode::SideRouter => unreachable!(),
    };
    Ok(ModeConfig::Xdp(XdpConfig {
        deploy_mode,
        bpf_obj,
        iface_a,
        iface_b,
        xdp_mode: core.xdp_mode.unwrap_or(XdpMode::Driver),
        frag_worker: core.frag_worker,
        allow_stp: core.allow_stp,
        allow_lldp: core.allow_lldp,
        unpin_on_exit: core.unpin_on_exit,
        no_promisc: core.no_promisc,
    }))
}

fn resolve_nfqueue_config(mode: DeployMode, core: &RawCoreArgs) -> Result<ModeConfig, String> {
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
    let nft_table = NftTableName::parse(core.nft_table.as_deref().unwrap_or(DEFAULT_NFT_TABLE))?;
    let iface = core
        .iface
        .as_deref()
        .map(NonLoopbackIface::parse)
        .transpose()?;
    let queue_range = NfqueueRange::new(core.nfq_base.unwrap_or(0), core.queues)?;

    let topology = match mode {
        DeployMode::Host => {
            if core.no_snat {
                return Err("--no-snat is only valid with --mode side-router".to_owned());
            }
            if core.default_action == RuleAction::Drop && !core.allow_host_default_drop {
                return Err(
                    "--mode host with --default-action drop risks host lockout; pass --allow-host-default-drop to confirm".to_owned(),
                );
            }
            NfqTopology::Host {
                iface,
                mgmt_tcp_ports: core.allow_mgmt_ports.clone(),
                allow_host_default_drop: core.allow_host_default_drop,
            }
        }
        DeployMode::SideRouter => {
            let iface =
                iface.ok_or_else(|| "--mode side-router requires --iface <name>".to_owned())?;
            if !core.allow_mgmt_ports.is_empty() || core.allow_host_default_drop {
                return Err(
                    "--allow-mgmt-port and --allow-host-default-drop are only valid with --mode host".to_owned(),
                );
            }
            NfqTopology::SideRouter {
                iface,
                snat_ipv4: !core.no_snat,
            }
        }
        DeployMode::Inline | DeployMode::Span => unreachable!(),
    };
    Ok(ModeConfig::Nfqueue(NfqueueConfig {
        topology,
        queue_range,
        nft_table,
        manage_nft: core.manage_nft,
        keep_nft_on_exit: core.keep_nft_on_exit,
        print_nft: core.print_nft,
    }))
}

fn resolve_mode_config(core: &RawCoreArgs) -> Result<ModeConfig, String> {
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

    if mode.is_nfqueue() {
        resolve_nfqueue_config(mode, core)
    } else {
        resolve_xdp_config(mode, core)
    }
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
