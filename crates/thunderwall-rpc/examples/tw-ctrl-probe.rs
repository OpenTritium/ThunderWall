//! Minimal CLI probe for verifying `ThunderWall` mTLS hot-rotation and outbound reverse
//! `ConnectRPC` tunnels on live hosts/VMs (excluded from `thunderwall-loader` builds).

use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use buffa::EnumValue;
use clap::{Args, Parser, Subcommand};
use connectrpc::client::ClientConfig;
use connectrpc::http::Uri;
use thunderwall_rpc::reverse::ReverseTunnelAcceptor;
use thunderwall_rpc::tls::{
    ClientCertKeyPair, HotReloadClientTls, HotReloadServerTls, TlsClientConfig, TlsServerConfig,
    connect_h2_tls,
};
use thunderwall_rpc::{
    Action, FirewallControlClient, FirewallTelemetryClient, FlowEventBatch, FlowOverrideRequest,
    StatusRequest, TelemetrySubscribe,
};
use tokio::net::TcpListener;

#[derive(Parser, Debug)]
#[command(name = "tw-ctrl-probe")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Probe mTLS connectivity and optionally hold a telemetry stream across cert rotation.
    MtlsProbe(MtlsProbeArgs),
    /// Listen for an outbound reverse `ConnectRPC` tunnel and exercise control/telemetry RPCs.
    ReverseCtrl(ReverseCtrlArgs),
}

#[derive(Args, Debug)]
struct MtlsProbeArgs {
    #[arg(long)]
    addr: SocketAddr,
    #[arg(long, default_value = "localhost")]
    sni: String,
    #[arg(long)]
    ca: PathBuf,
    #[arg(long)]
    cert: Option<PathBuf>,
    #[arg(long)]
    key: Option<PathBuf>,
    #[arg(long)]
    token: Option<String>,
    #[arg(long)]
    hold_stream: bool,
    #[arg(long)]
    expect_verdict: bool,
}

#[derive(Args, Debug)]
struct ReverseCtrlArgs {
    #[arg(long)]
    bind: SocketAddr,
    #[arg(long, requires = "key")]
    cert: Option<PathBuf>,
    #[arg(long, requires = "cert")]
    key: Option<PathBuf>,
    #[arg(long)]
    client_ca: Option<PathBuf>,
    #[arg(long)]
    token: Option<String>,
    #[arg(long)]
    ban_ip: Option<String>,
    #[arg(long, default_value_t = 30)]
    ttl: u32,
    #[arg(long, default_value_t = 0)]
    expect_verdicts: usize,
    #[arg(long)]
    test_reconnect: bool,
}

fn cert_fingerprint(bytes: &[u8]) -> String {
    format!(
        "{:016x}:{}",
        thunderwall_common::hash::fnv1a_64(bytes),
        bytes.len()
    )
}

async fn run_mtls_probe(args: MtlsProbeArgs) -> Result<(), String> {
    let MtlsProbeArgs {
        addr,
        sni,
        ca,
        cert,
        key,
        token,
        hold_stream,
        expect_verdict,
    } = args;
    let client_auth = match (cert, key) {
        (Some(c), Some(k)) => Some(ClientCertKeyPair::new(c, k)),
        (None, None) => None,
        _ => return Err("both --cert and --key must be provided together".to_owned()),
    };
    let tls = HotReloadClientTls::load(&TlsClientConfig {
        ca_path: ca,
        server_name: Some(sni.clone()),
        client_auth,
    })?;
    let authority: Uri = format!("https://{sni}:{}", addr.port())
        .parse()
        .map_err(|e| format!("bad URI: {e}"))?;

    // Inspect leaf cert fingerprint over a dedicated TLS handshake first so rotation tests
    // can assert cert1 -> cert2 precisely.
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("tcp connect: {e}"))?;
    let connector = tokio_rustls::TlsConnector::from(tls.current());
    let server_name = rustls_pki_types::ServerName::try_from(sni.clone())
        .map_err(|e| format!("invalid SNI {sni:?}: {e}"))?;
    let tls_stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("tls handshake: {e}"))?;
    let leaf_fp = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .map_or_else(|| "none".to_owned(), |c| cert_fingerprint(c.as_ref()));
    drop(tls_stream);

    let conn = connect_h2_tls(addr, &sni, tls.current(), authority.clone()).await?;
    let mut cfg = ClientConfig::new(authority);
    if let Some(tok) = token {
        cfg = cfg.with_default_header("authorization", format!("Bearer {tok}"));
    }
    let ctrl = FirewallControlClient::new(conn.clone(), cfg.clone());
    let tel = FirewallTelemetryClient::new(conn, cfg);
    let st = ctrl
        .get_engine_status(StatusRequest::default())
        .await
        .map_err(|e| format!("GetEngineStatus failed: {e}"))?
        .into_owned();
    println!(
        "MTLS_OK leaf={leaf_fp} version={} gen={}",
        st.engine_version, st.policy_generation
    );
    let _ = io::stdout().flush();

    if hold_stream {
        let mut stream = tel
            .stream_flow_events(TelemetrySubscribe {
                include_allow_verdicts: true,
                max_batch_size: 16,
                ..TelemetrySubscribe::default()
            })
            .await
            .map_err(|e| format!("StreamFlowEvents failed: {e}"))?;
        println!("STREAM_READY");
        let _ = io::stdout().flush();

        // Wait for stdin newline before verifying the live session after server cert rotation.
        let mut line = String::new();
        let _ = tokio::task::spawn_blocking(move || io::stdin().lock().read_line(&mut line)).await;

        if expect_verdict {
            let msg =
                tokio::time::timeout(Duration::from_secs(5), stream.message::<FlowEventBatch>())
                    .await
                    .map_err(|_| "timed out waiting for verdict after rotation".to_owned())?
                    .map_err(|e| format!("stream error after rotation: {e}"))?
                    .ok_or("stream closed after rotation")?
                    .to_owned_message();
            if msg.events.is_empty() {
                return Err("received empty batch after rotation".to_owned());
            }
            println!(
                "STREAM_AFTER_ROTATE_OK seq={} events={}",
                msg.sequence,
                msg.events.len()
            );
        }
        let st2 = ctrl
            .get_engine_status(StatusRequest::default())
            .await
            .map_err(|e| format!("GetEngineStatus after rotation failed: {e}"))?
            .into_owned();
        println!("STATUS_AFTER_ROTATE_OK gen={}", st2.policy_generation);
        let _ = io::stdout().flush();
    }
    Ok(())
}

#[expect(clippy::too_many_lines)]
async fn run_reverse_ctrl(args: ReverseCtrlArgs) -> Result<(), String> {
    let ReverseCtrlArgs {
        bind,
        cert,
        key,
        client_ca,
        token,
        ban_ip,
        ttl: ttl_sec,
        expect_verdicts,
        test_reconnect,
    } = args;

    let tls = match (cert, key) {
        (Some(cert_path), Some(key_path)) => Some(std::sync::Arc::new(HotReloadServerTls::load(
            &TlsServerConfig {
                cert_path,
                key_path,
                client_ca_path: client_ca,
                reload_interval: Duration::from_secs(60),
            },
        )?)),
        (None, None) => None,
        _ => return Err("--cert and --key must be passed together".to_owned()),
    };

    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("bind {bind}: {e}"))?;
    let acceptor = ReverseTunnelAcceptor::new(listener, tls);
    println!("CTRL_LISTENING addr={bind}");
    let _ = io::stdout().flush();

    let uri: Uri = "https://localhost"
        .parse()
        .map_err(|e| format!("bad uri: {e}"))?;
    let mut cfg = ClientConfig::new(uri.clone());
    if let Some(tok) = &token {
        cfg = cfg.with_default_header("authorization", format!("Bearer {tok}"));
    }

    let accepted = tokio::time::timeout(
        Duration::from_secs(15),
        acceptor.accept(uri.clone(), Duration::from_secs(10), Duration::from_secs(5)),
    )
    .await
    .map_err(|_| "timed out waiting for reverse agent".to_owned())??;
    println!("CTRL_ACCEPTED agent={}", accepted.agent_id);
    let _ = io::stdout().flush();

    let ctrl = FirewallControlClient::new(accepted.conn.clone(), cfg.clone());
    let tel = FirewallTelemetryClient::new(accepted.conn.clone(), cfg.clone());
    let st = ctrl
        .get_engine_status(StatusRequest::default())
        .await
        .map_err(|e| format!("GetEngineStatus over reverse failed: {e}"))?
        .into_owned();
    println!(
        "CTRL_STATUS version={} workers={}",
        st.engine_version,
        st.workers.len()
    );
    let _ = io::stdout().flush();

    let mut stream_opt = if expect_verdicts > 0 {
        let s = tel
            .stream_flow_events(TelemetrySubscribe {
                include_allow_verdicts: true,
                max_batch_size: 16,
                ..TelemetrySubscribe::default()
            })
            .await
            .map_err(|e| format!("StreamFlowEvents over reverse failed: {e}"))?;
        println!("CTRL_STREAM_READY");
        let _ = io::stdout().flush();
        Some(s)
    } else {
        None
    };

    if let Some(ip) = ban_ip {
        let receipt = ctrl
            .upsert_flow_override(FlowOverrideRequest {
                target: Some(
                    thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target::Ip(ip.clone()),
                ),
                action: EnumValue::Known(Action::ACTION_DROP),
                ttl_sec,
                reason: "reverse-ctrl-test".to_owned(),
                ..FlowOverrideRequest::default()
            })
            .await
            .map_err(|e| format!("UpsertFlowOverride failed: {e}"))?
            .into_owned();
        if !receipt.accepted {
            return Err(format!("override rejected: {}", receipt.error_detail));
        }
        println!("CTRL_OVERRIDE_OK ip={ip} id={}", receipt.override_id);
        let _ = io::stdout().flush();
    }

    if let Some(stream) = stream_opt.as_mut() {
        let mut got = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while got < expect_verdicts {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err(format!(
                    "timed out waiting for verdicts ({got}/{expect_verdicts})"
                ));
            }
            let batch = tokio::time::timeout(rem, stream.message::<FlowEventBatch>())
                .await
                .map_err(|_| "verdict recv timeout".to_owned())?
                .map_err(|e| format!("verdict stream error: {e}"))?
                .ok_or("verdict stream closed")?
                .to_owned_message();
            got += batch.events.len();
        }
        println!("CTRL_VERDICTS_OK count={got}");
        let _ = io::stdout().flush();
    }

    if test_reconnect {
        drop(stream_opt);
        drop(tel);
        drop(ctrl);
        drop(accepted);
        let accepted2 = tokio::time::timeout(
            Duration::from_secs(10),
            acceptor.accept(uri, Duration::from_secs(10), Duration::from_secs(5)),
        )
        .await
        .map_err(|_| "timed out waiting for reverse reconnect".to_owned())??;
        let ctrl2 = FirewallControlClient::new(accepted2.conn, cfg);
        let _ = ctrl2
            .get_engine_status(StatusRequest::default())
            .await
            .map_err(|e| format!("GetEngineStatus after reconnect failed: {e}"))?;
        println!("CTRL_RECONNECT_OK agent={}", accepted2.agent_id);
        let _ = io::stdout().flush();
    }

    println!("CTRL_ALL_PASS");
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Command::MtlsProbe(args) => run_mtls_probe(args).await,
        Command::ReverseCtrl(args) => run_reverse_ctrl(args).await,
    };
    if let Err(err) = res {
        eprintln!("ERR {err}");
        std::process::exit(1);
    }
}
