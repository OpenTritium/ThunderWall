//! CLI entrypoint for the out-of-process `thunderwall-l2` Tier C sidecar.

use std::env;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use thunderwall_l2::{
    AutoEscalator, ConnectRpcClient, ControlClient, EscalatorConfig, HeuristicConfig,
    HeuristicEngine, IpAllowlist, RpcClientConfig, RpcEndpoint, WebhookConfig,
    run_telemetry_loop_with_heuristics, serve_webhook,
};
use tokio::sync::watch;

const DEFAULT_WEBHOOK_TTL_SEC: u32 = 600;
const MAX_OVERRIDE_TTL_SEC: u32 = 86_400;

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

fn next_val(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    it.next().ok_or_else(|| format!("missing value for {flag}"))
}

#[expect(clippy::too_many_lines)]
fn parse_args() -> Result<CliArgs, String> {
    let mut rpc_uds: Option<PathBuf> = None;
    let mut rpc_url: Option<String> = None;
    let mut rpc_token: Option<String> = None;
    let mut webhook_bind: Option<SocketAddr> = None;
    let mut webhook_token: Option<String> = None;
    let mut unsafe_allow_webhook_non_loopback = false;
    let mut webhook_default_ttl_sec = DEFAULT_WEBHOOK_TTL_SEC;
    let mut allowlist_cidrs = Vec::new();
    let mut escalator = EscalatorConfig::default();
    let mut heuristics = HeuristicConfig::default();
    let mut no_telemetry = false;

    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--rpc-uds" => rpc_uds = Some(PathBuf::from(next_val(&mut it, "--rpc-uds")?)),
            "--rpc-url" => rpc_url = Some(next_val(&mut it, "--rpc-url")?),
            "--rpc-token" => rpc_token = Some(next_val(&mut it, "--rpc-token")?),
            "--webhook-bind" => {
                let raw = next_val(&mut it, "--webhook-bind")?;
                webhook_bind = Some(
                    raw.parse::<SocketAddr>()
                        .map_err(|err| format!("invalid --webhook-bind '{raw}': {err}"))?,
                );
            }
            "--webhook-token" => webhook_token = Some(next_val(&mut it, "--webhook-token")?),
            "--unsafe-allow-webhook-non-loopback" => unsafe_allow_webhook_non_loopback = true,
            "--webhook-default-ttl" => {
                let raw = next_val(&mut it, "--webhook-default-ttl")?;
                webhook_default_ttl_sec = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --webhook-default-ttl '{raw}': {err}"))?;
            }
            "--allowlist-cidr" => allowlist_cidrs.push(next_val(&mut it, "--allowlist-cidr")?),
            "--threshold" => {
                let raw = next_val(&mut it, "--threshold")?;
                escalator.threshold = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --threshold '{raw}': {err}"))?;
            }
            "--window-sec" => {
                let raw = next_val(&mut it, "--window-sec")?;
                escalator.window_sec = raw
                    .parse::<u64>()
                    .map_err(|err| format!("invalid --window-sec '{raw}': {err}"))?;
            }
            "--cooldown-sec" => {
                let raw = next_val(&mut it, "--cooldown-sec")?;
                escalator.cooldown_sec = raw
                    .parse::<u64>()
                    .map_err(|err| format!("invalid --cooldown-sec '{raw}': {err}"))?;
            }
            "--ban-ttl" => {
                let raw = next_val(&mut it, "--ban-ttl")?;
                escalator.ban_ttl_sec = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --ban-ttl '{raw}': {err}"))?;
            }
            "--drop-weight" => {
                let raw = next_val(&mut it, "--drop-weight")?;
                escalator.drop_weight = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --drop-weight '{raw}': {err}"))?;
            }
            "--evasion-weight" => {
                let raw = next_val(&mut it, "--evasion-weight")?;
                escalator.evasion_bit_weight = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --evasion-weight '{raw}': {err}"))?;
            }
            "--shadow-weight" => {
                let raw = next_val(&mut it, "--shadow-weight")?;
                escalator.shadow_weight = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --shadow-weight '{raw}': {err}"))?;
            }
            "--max-tracked-ips" => {
                let raw = next_val(&mut it, "--max-tracked-ips")?;
                escalator.max_tracked_ips = raw
                    .parse::<usize>()
                    .map_err(|err| format!("invalid --max-tracked-ips '{raw}': {err}"))?;
            }
            "--send-rst" => {
                escalator.send_rst = true;
                heuristics.send_rst = true;
            }
            "--heuristics" => heuristics.enabled = true,
            "--heuristics-shadow" => {
                heuristics.enabled = true;
                heuristics.shadow_only = true;
            }
            "--heuristic-window-sec" => {
                let raw = next_val(&mut it, "--heuristic-window-sec")?;
                heuristics.window_sec = raw
                    .parse::<u64>()
                    .map_err(|err| format!("invalid --heuristic-window-sec '{raw}': {err}"))?;
            }
            "--heuristic-cooldown-sec" => {
                let raw = next_val(&mut it, "--heuristic-cooldown-sec")?;
                heuristics.cooldown_sec = raw
                    .parse::<u64>()
                    .map_err(|err| format!("invalid --heuristic-cooldown-sec '{raw}': {err}"))?;
            }
            "--dns-tunnel-min-queries" => {
                let raw = next_val(&mut it, "--dns-tunnel-min-queries")?;
                heuristics.dns_tunnel_min_queries = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --dns-tunnel-min-queries '{raw}': {err}"))?;
            }
            "--dns-tunnel-min-unique" => {
                let raw = next_val(&mut it, "--dns-tunnel-min-unique")?;
                heuristics.dns_tunnel_min_unique = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --dns-tunnel-min-unique '{raw}': {err}"))?;
            }
            "--dns-tunnel-long-label" => {
                let raw = next_val(&mut it, "--dns-tunnel-long-label")?;
                heuristics.dns_tunnel_long_label = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --dns-tunnel-long-label '{raw}': {err}"))?;
            }
            "--hysteria2-min-ports" => {
                let raw = next_val(&mut it, "--hysteria2-min-ports")?;
                heuristics.hysteria2_min_ports = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --hysteria2-min-ports '{raw}': {err}"))?;
            }
            "--pt-min-peers" => {
                let raw = next_val(&mut it, "--pt-min-peers")?;
                heuristics.pt_min_peers = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --pt-min-peers '{raw}': {err}"))?;
            }
            "--pt-min-ports" => {
                let raw = next_val(&mut it, "--pt-min-ports")?;
                heuristics.pt_min_ports = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --pt-min-ports '{raw}': {err}"))?;
            }
            "--opaque-tcp-min-flows" => {
                let raw = next_val(&mut it, "--opaque-tcp-min-flows")?;
                heuristics.opaque_tcp_min_flows = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --opaque-tcp-min-flows '{raw}': {err}"))?;
            }
            "--stratum-min-flows" => {
                let raw = next_val(&mut it, "--stratum-min-flows")?;
                heuristics.stratum_min_flows = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid --stratum-min-flows '{raw}': {err}"))?;
            }
            "--no-telemetry" => no_telemetry = true,
            "-h" | "--help" => {
                return Err(
                    "usage: thunderwall-l2 (--rpc-uds <path> | --rpc-url <url>) [--rpc-token <tok>] \
                     [--webhook-bind <addr>] [--webhook-token <tok>] [--unsafe-allow-webhook-non-loopback] \
                     [--webhook-default-ttl <sec>] [--allowlist-cidr <cidr>]... \
                     [--threshold <n>] [--window-sec <sec>] [--cooldown-sec <sec>] [--ban-ttl <sec>] \
                     [--drop-weight <n>] [--evasion-weight <n>] [--shadow-weight <n>] \
                     [--max-tracked-ips <n>] [--send-rst] [--heuristics] [--heuristics-shadow] \
                     [--heuristic-window-sec <sec>] [--heuristic-cooldown-sec <sec>] \
                     [--dns-tunnel-min-queries <n>] [--dns-tunnel-min-unique <n>] \
                     [--dns-tunnel-long-label <n>] [--hysteria2-min-ports <n>] \
                     [--pt-min-peers <n>] [--pt-min-ports <n>] [--opaque-tcp-min-flows <n>] \
                     [--stratum-min-flows <n>] [--no-telemetry]"
                        .to_owned(),
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let rpc_endpoint = match (rpc_uds, rpc_url) {
        (Some(path), None) => RpcEndpoint::Uds(path),
        (None, Some(url)) => RpcEndpoint::Url(url),
        (Some(_), Some(_)) => {
            return Err("pass only one of --rpc-uds or --rpc-url".to_owned());
        }
        (None, None) => {
            return Err("one of --rpc-uds or --rpc-url is required".to_owned());
        }
    };
    if no_telemetry && webhook_bind.is_none() {
        return Err("--no-telemetry requires --webhook-bind".to_owned());
    }

    heuristics.ban_ttl_sec = escalator.ban_ttl_sec;

    Ok(CliArgs {
        rpc_endpoint,
        rpc_token,
        webhook_bind,
        webhook_token,
        unsafe_allow_webhook_non_loopback,
        webhook_default_ttl_sec,
        allowlist_cidrs,
        escalator,
        heuristics,
        no_telemetry,
    })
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
    if let Err(err) = run().await {
        eprintln!("ERR {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args = parse_args()?;
    let allowlist = Arc::new(IpAllowlist::from_strings(&args.allowlist_cidrs)?);
    let client = Arc::new(ConnectRpcClient::new(RpcClientConfig {
        endpoint: args.rpc_endpoint.clone(),
        token: args.rpc_token,
    })?);

    let webhook_cfg = if let Some(bind) = args.webhook_bind {
        let cfg = WebhookConfig {
            bind,
            unsafe_allow_non_loopback: args.unsafe_allow_webhook_non_loopback,
            token: args.webhook_token,
            default_ttl_sec: args.webhook_default_ttl_sec,
            max_ttl_sec: MAX_OVERRIDE_TTL_SEC,
        };
        cfg.validate().map_err(|err| err.to_string())?;
        Some(cfg)
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::new();

    let heuristics_mode = if args.no_telemetry || !args.heuristics.enabled {
        "off"
    } else if args.heuristics.shadow_only {
        "shadow"
    } else {
        "enforce"
    };

    if !args.no_telemetry {
        let escalator = AutoEscalator::new(args.escalator.clone(), (*allowlist).clone());
        let heuristics = args
            .heuristics
            .enabled
            .then(|| HeuristicEngine::new(args.heuristics.clone(), (*allowlist).clone()));
        let tel_client = Arc::clone(&client);
        let tel_rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(run_telemetry_loop_with_heuristics(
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
                eprintln!("ERR L2_WEBHOOK server error: {err}");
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
    Ok(())
}
