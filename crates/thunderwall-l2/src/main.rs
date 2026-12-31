//! CLI entrypoint for the out-of-process `thunderwall-l2` Tier C sidecar.

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{ArgGroup, Parser};
use thunderwall_api::MAX_OVERRIDE_TTL_SEC;
use thunderwall_l2::{
    AutoEscalator, ConnectRpcClient, ControlClient, EscalatorConfig, ExactSetThreshold,
    HeuristicConfig, HeuristicEngine, HeuristicMode, IpAllowlist, RpcClientConfig, RpcEndpoint,
    WebhookConfig, run_telemetry_loop, serve_webhook,
};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

const DEFAULT_WEBHOOK_TTL_SEC: u32 = 600;

#[derive(Parser, Debug)]
#[command(
    name = "thunderwall-l2",
    about = "Out-of-process Tier C sidecar for ThunderWall"
)]
#[command(group(ArgGroup::new("rpc_endpoint").required(true).args(["rpc_uds", "rpc_url"])))]
#[expect(clippy::struct_excessive_bools)]
struct Cli {
    #[arg(long)]
    rpc_uds: Option<PathBuf>,
    #[arg(long)]
    rpc_url: Option<String>,
    #[arg(long, env = "THUNDERWALL_RPC_TOKEN", hide_env_values = true)]
    rpc_token: Option<String>,
    #[arg(long)]
    webhook_bind: Option<SocketAddr>,
    #[arg(long, env = "THUNDERWALL_WEBHOOK_TOKEN", hide_env_values = true)]
    webhook_token: Option<String>,
    #[arg(long)]
    unsafe_allow_webhook_non_loopback: bool,
    #[arg(long, default_value_t = DEFAULT_WEBHOOK_TTL_SEC)]
    webhook_default_ttl: u32,
    #[arg(long = "allowlist-cidr")]
    allowlist_cidrs: Vec<String>,
    #[arg(long, default_value_t = EscalatorConfig::default().threshold)]
    threshold: u32,
    #[arg(long, default_value_t = EscalatorConfig::default().window_sec)]
    window_sec: u64,
    #[arg(long, default_value_t = EscalatorConfig::default().cooldown_sec)]
    cooldown_sec: u64,
    #[arg(long, default_value_t = EscalatorConfig::default().ban_ttl_sec)]
    ban_ttl: u32,
    #[arg(long, default_value_t = EscalatorConfig::default().drop_weight)]
    drop_weight: u32,
    #[arg(long, default_value_t = EscalatorConfig::default().evasion_bit_weight)]
    evasion_weight: u32,
    #[arg(long, default_value_t = EscalatorConfig::default().shadow_weight)]
    shadow_weight: u32,
    #[arg(long, default_value_t = EscalatorConfig::default().max_tracked_ips)]
    max_tracked_ips: usize,
    #[arg(long)]
    send_rst: bool,
    #[arg(long)]
    heuristics: bool,
    #[arg(long)]
    heuristics_shadow: bool,
    #[arg(long, default_value_t = HeuristicConfig::default().window_sec)]
    heuristic_window_sec: u64,
    #[arg(long, default_value_t = HeuristicConfig::default().cooldown_sec)]
    heuristic_cooldown_sec: u64,
    #[arg(long, default_value_t = HeuristicConfig::default().dns_tunnel_min_queries)]
    dns_tunnel_min_queries: u32,
    #[arg(long, default_value_t = HeuristicConfig::default().dns_tunnel_min_unique)]
    dns_tunnel_min_unique: u32,
    #[arg(long, default_value_t = HeuristicConfig::default().dns_tunnel_long_label)]
    dns_tunnel_long_label: u32,
    #[arg(long, default_value_t = HeuristicConfig::default().hysteria2_min_ports.get())]
    hysteria2_min_ports: u32,
    #[arg(long, default_value_t = HeuristicConfig::default().pt_min_peers.get())]
    pt_min_peers: u32,
    #[arg(long, default_value_t = HeuristicConfig::default().pt_min_ports.get())]
    pt_min_ports: u32,
    #[arg(long, default_value_t = HeuristicConfig::default().opaque_tcp_min_flows.get())]
    opaque_tcp_min_flows: u32,
    #[arg(long, default_value_t = HeuristicConfig::default().stratum_min_flows.get())]
    stratum_min_flows: u32,
    #[arg(long, requires = "webhook_bind")]
    no_telemetry: bool,
}

struct CliArgs {
    rpc_endpoint: RpcEndpoint,
    rpc_token: Option<String>,
    webhook_bind: Option<SocketAddr>,
    webhook_token: Option<String>,
    unsafe_allow_webhook_non_loopback: bool,
    webhook_default_ttl_sec: u32,
    allowlist_cidrs: Vec<String>,
    escalator: EscalatorConfig,
    heuristics: HeuristicConfig,
    no_telemetry: bool,
}

fn parse_threshold(flag: &str, value: u32) -> Result<ExactSetThreshold, String> {
    ExactSetThreshold::try_new(value)
        .map_err(|err| format!("invalid --{flag} value: {err} when heuristics are enabled"))
}

impl Cli {
    fn into_args(self) -> Result<CliArgs, String> {
        let rpc_endpoint = match (self.rpc_uds, self.rpc_url) {
            (Some(path), None) => RpcEndpoint::Uds(path),
            (None, Some(url)) => RpcEndpoint::Url(url),
            _ => unreachable!("clap ArgGroup enforces exactly one of --rpc-uds or --rpc-url"),
        };

        let escalator = EscalatorConfig {
            threshold: self.threshold,
            window_sec: self.window_sec,
            cooldown_sec: self.cooldown_sec,
            ban_ttl_sec: self.ban_ttl,
            send_rst: self.send_rst,
            drop_weight: self.drop_weight,
            evasion_bit_weight: self.evasion_weight,
            shadow_weight: self.shadow_weight,
            max_tracked_ips: self.max_tracked_ips,
            ..EscalatorConfig::default()
        };

        let mode = if self.heuristics_shadow {
            HeuristicMode::Shadow
        } else if self.heuristics {
            HeuristicMode::Enforce
        } else {
            HeuristicMode::Disabled
        };

        let heuristics = if mode.is_enabled() {
            HeuristicConfig {
                mode,
                window_sec: self.heuristic_window_sec,
                cooldown_sec: self.heuristic_cooldown_sec,
                ban_ttl_sec: escalator.ban_ttl_sec,
                send_rst: self.send_rst,
                dns_tunnel_min_queries: self.dns_tunnel_min_queries,
                dns_tunnel_min_unique: self.dns_tunnel_min_unique,
                dns_tunnel_long_label: self.dns_tunnel_long_label,
                hysteria2_min_ports: parse_threshold(
                    "hysteria2-min-ports",
                    self.hysteria2_min_ports,
                )?,
                pt_min_peers: parse_threshold("pt-min-peers", self.pt_min_peers)?,
                pt_min_ports: parse_threshold("pt-min-ports", self.pt_min_ports)?,
                opaque_tcp_min_flows: parse_threshold(
                    "opaque-tcp-min-flows",
                    self.opaque_tcp_min_flows,
                )?,
                stratum_min_flows: parse_threshold("stratum-min-flows", self.stratum_min_flows)?,
                ..HeuristicConfig::default()
            }
        } else {
            HeuristicConfig {
                mode: HeuristicMode::Disabled,
                ban_ttl_sec: escalator.ban_ttl_sec,
                send_rst: self.send_rst,
                ..HeuristicConfig::default()
            }
        };

        Ok(CliArgs {
            rpc_endpoint,
            rpc_token: self.rpc_token,
            webhook_bind: self.webhook_bind,
            webhook_token: self.webhook_token,
            unsafe_allow_webhook_non_loopback: self.unsafe_allow_webhook_non_loopback,
            webhook_default_ttl_sec: self.webhook_default_ttl,
            allowlist_cidrs: self.allowlist_cidrs,
            escalator,
            heuristics,
            no_telemetry: self.no_telemetry,
        })
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let mut int = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    if let Err(err) = run().await {
        tracing::error!(error = %err, "startup failed");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args = Cli::parse().into_args()?;
    let allowlist = Arc::new(IpAllowlist::from_strings(&args.allowlist_cidrs)?);
    let client = Arc::new(ConnectRpcClient::new(RpcClientConfig {
        endpoint: args.rpc_endpoint.clone(),
        token: args.rpc_token,
    })?);

    let webhook_cfg = if let Some(bind) = args.webhook_bind {
        let cfg = WebhookConfig::new(
            bind,
            args.unsafe_allow_webhook_non_loopback,
            args.webhook_token,
            args.webhook_default_ttl_sec,
            MAX_OVERRIDE_TTL_SEC,
        )
        .map_err(|err| err.to_string())?;
        Some(cfg)
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::new();

    let heuristics_mode = if args.no_telemetry {
        "off"
    } else {
        match args.heuristics.mode {
            HeuristicMode::Disabled => "off",
            HeuristicMode::Shadow => "shadow",
            HeuristicMode::Enforce => "enforce",
        }
    };

    if !args.no_telemetry {
        let escalator = AutoEscalator::new(args.escalator.clone(), (*allowlist).clone());
        let heuristics = args
            .heuristics
            .is_enabled()
            .then(|| HeuristicEngine::new(args.heuristics.clone(), (*allowlist).clone()));
        let tel_client = Arc::clone(&client);
        let tel_rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(run_telemetry_loop(
            tel_client, escalator, heuristics, tel_rx,
        )));
    }

    if let Some(cfg) = webhook_cfg {
        let mut wh_rx = shutdown_rx.clone();
        let wh_allowlist = Arc::clone(&allowlist);
        let wh_client: Arc<dyn ControlClient> = client;
        tasks.push(tokio::spawn(async move {
            let shutdown_fut = async move {
                if !*wh_rx.borrow() {
                    let _ = wh_rx.changed().await;
                }
            };
            if let Err(err) = serve_webhook(cfg, wh_allowlist, wh_client, shutdown_fut).await {
                tracing::error!(error = %err, "L2_WEBHOOK server error");
            }
        }));
    }

    println!(
        "L2_READY telemetry={} heuristics={} webhook={} allowlist={} threshold={} ban_ttl={}",
        !args.no_telemetry,
        heuristics_mode,
        args.webhook_bind
            .map_or_else(|| "none".to_owned(), |a| a.to_string()),
        allowlist.len(),
        args.escalator.threshold,
        args.escalator.ban_ttl_sec
    );
    let _ = std::io::stdout().flush();

    wait_for_shutdown_signal().await;
    let _ = shutdown_tx.send(true);
    for task in tasks {
        let _ = task.await;
    }
    println!("L2_STOP reason=signal");
    let _ = std::io::stdout().flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_uds_url_and_propagates_shared_flags() {
        let uds = Cli::try_parse_from([
            "thunderwall-l2",
            "--rpc-uds",
            "/run/tw.sock",
            "--allowlist-cidr",
            "10.0.0.0/8",
            "--allowlist-cidr",
            "192.168.0.0/16",
            "--send-rst",
            "--heuristics-shadow",
            "--ban-ttl",
            "180",
        ])
        .expect("valid UDS CLI")
        .into_args()
        .expect("valid UDS args");
        assert_eq!(
            uds.rpc_endpoint,
            RpcEndpoint::Uds(PathBuf::from("/run/tw.sock"))
        );
        assert_eq!(uds.allowlist_cidrs, vec!["10.0.0.0/8", "192.168.0.0/16"]);
        assert!(uds.escalator.send_rst);
        assert!(uds.heuristics.send_rst);
        assert_eq!(uds.heuristics.mode, HeuristicMode::Shadow);
        assert!(uds.heuristics.is_enabled());
        assert!(uds.heuristics.is_shadow_only());
        assert_eq!(uds.escalator.ban_ttl_sec, 180);
        assert_eq!(uds.heuristics.ban_ttl_sec, 180);

        let url = Cli::try_parse_from([
            "thunderwall-l2",
            "--rpc-url",
            "http://127.0.0.1:9090",
            "--webhook-bind",
            "127.0.0.1:18080",
            "--no-telemetry",
        ])
        .expect("valid URL CLI")
        .into_args()
        .expect("valid URL args");
        assert_eq!(
            url.rpc_endpoint,
            RpcEndpoint::Url("http://127.0.0.1:9090".to_owned())
        );
        assert_eq!(url.webhook_bind, Some("127.0.0.1:18080".parse().unwrap()));
        assert!(url.no_telemetry);
        assert!(!url.escalator.send_rst);
        assert!(!url.heuristics.send_rst);

        assert!(
            Cli::try_parse_from([
                "thunderwall-l2",
                "--rpc-uds",
                "/run/tw.sock",
                "--hysteria2-min-ports",
                "0",
            ])
            .expect("parses when disabled")
            .into_args()
            .is_ok()
        );
        let bad = Cli::try_parse_from([
            "thunderwall-l2",
            "--rpc-uds",
            "/run/tw.sock",
            "--heuristics",
            "--hysteria2-min-ports",
            "0",
        ])
        .expect("parses before threshold check")
        .into_args();
        assert!(bad.is_err());
    }

    #[test]
    fn cli_enforces_endpoint_mutual_exclusion_and_no_telemetry_dependency() {
        assert!(Cli::try_parse_from(["thunderwall-l2"]).is_err());
        assert!(
            Cli::try_parse_from([
                "thunderwall-l2",
                "--rpc-uds",
                "/run/tw.sock",
                "--rpc-url",
                "http://127.0.0.1:9090",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "thunderwall-l2",
                "--rpc-uds",
                "/run/tw.sock",
                "--no-telemetry"
            ])
            .is_err()
        );
    }
}
