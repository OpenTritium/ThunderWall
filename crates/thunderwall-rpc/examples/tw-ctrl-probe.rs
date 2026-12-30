//! Minimal CLI probe for verifying `ThunderWall` mTLS hot-rotation and outbound reverse
//! `ConnectRPC` tunnels on live hosts/VMs (excluded from `thunderwall-loader` builds).

use std::env;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use buffa::EnumValue;
use connectrpc::client::ClientConfig;
use connectrpc::http::Uri;
use thunderwall_rpc::reverse::ReverseTunnelAcceptor;
use thunderwall_rpc::tls::{
    HotReloadClientTls, HotReloadServerTls, TlsClientConfig, TlsServerConfig, connect_h2_tls,
};
use thunderwall_rpc::{
    Action, FirewallControlClient, FirewallTelemetryClient, FlowEventBatch, FlowOverrideRequest,
    StatusRequest, TelemetrySubscribe,
};
use tokio::net::TcpListener;

fn next_val(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    it.next().ok_or_else(|| format!("missing value for {flag}"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    // Use tiny pure-Rust SHA-256 via ring? Wait: avoid extra direct deps; fingerprint via
    // thunderwall_api or FNV/full hex? Actually print exact DER length + FNV-1a-64 hex + prefix
    // unless ring is direct; let's stick to zero extra deps: FNV-1a-64 + len!
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{:016x}:{}", hash, bytes.len())
}

#[expect(clippy::too_many_lines)]
async fn run_mtls_probe(args: Vec<String>) -> Result<(), String> {
    let mut addr: Option<SocketAddr> = None;
    let mut sni = "localhost".to_owned();
    let mut ca: Option<PathBuf> = None;
    let mut cert: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;
    let mut token: Option<String> = None;
    let mut hold_stream = false;
    let mut expect_verdict = false;

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--addr" => {
                let raw = next_val(&mut it, "--addr")?;
                addr = Some(raw.parse().map_err(|e| format!("bad --addr: {e}"))?);
            }
            "--sni" => sni = next_val(&mut it, "--sni")?,
            "--ca" => ca = Some(PathBuf::from(next_val(&mut it, "--ca")?)),
            "--cert" => cert = Some(PathBuf::from(next_val(&mut it, "--cert")?)),
            "--key" => key = Some(PathBuf::from(next_val(&mut it, "--key")?)),
            "--token" => token = Some(next_val(&mut it, "--token")?),
            "--hold-stream" => hold_stream = true,
            "--expect-verdict" => expect_verdict = true,
            other => return Err(format!("unknown mtls-probe flag: {other}")),
        }
    }
    let addr = addr.ok_or("missing --addr")?;
    let ca = ca.ok_or("missing --ca")?;
    let tls = HotReloadClientTls::load(&TlsClientConfig {
        ca_path: ca,
        server_name: Some(sni.clone()),
        client_cert_path: cert,
        client_key_path: key,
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
        .map_or_else(|| "none".to_owned(), |c| sha256_hex(c.as_ref()));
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
async fn run_reverse_ctrl(args: Vec<String>) -> Result<(), String> {
    let mut bind: Option<SocketAddr> = None;
    let mut cert: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;
    let mut client_ca: Option<PathBuf> = None;
    let mut token: Option<String> = None;
    let mut ban_ip: Option<String> = None;
    let mut ttl_sec = 30u32;
    let mut expect_verdicts = 0usize;
    let mut test_reconnect = false;

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--bind" => {
                let raw = next_val(&mut it, "--bind")?;
                bind = Some(raw.parse().map_err(|e| format!("bad --bind: {e}"))?);
            }
            "--cert" => cert = Some(PathBuf::from(next_val(&mut it, "--cert")?)),
            "--key" => key = Some(PathBuf::from(next_val(&mut it, "--key")?)),
            "--client-ca" => client_ca = Some(PathBuf::from(next_val(&mut it, "--client-ca")?)),
            "--token" => token = Some(next_val(&mut it, "--token")?),
            "--ban-ip" => ban_ip = Some(next_val(&mut it, "--ban-ip")?),
            "--ttl" => {
                ttl_sec = next_val(&mut it, "--ttl")?
                    .parse()
                    .map_err(|e| format!("bad --ttl: {e}"))?;
            }
            "--expect-verdicts" => {
                expect_verdicts = next_val(&mut it, "--expect-verdicts")?
                    .parse()
                    .map_err(|e| format!("bad --expect-verdicts: {e}"))?;
            }
            "--test-reconnect" => test_reconnect = true,
            other => return Err(format!("unknown reverse-ctrl flag: {other}")),
        }
    }

    let bind = bind.ok_or("missing --bind")?;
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
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!("usage: tw-ctrl-probe (mtls-probe | reverse-ctrl) [flags...]");
        std::process::exit(2);
    };
    let rest: Vec<String> = args.collect();
    let res = match cmd.as_str() {
        "mtls-probe" => run_mtls_probe(rest).await,
        "reverse-ctrl" => run_reverse_ctrl(rest).await,
        other => Err(format!("unknown subcommand: {other}")),
    };
    if let Err(err) = res {
        eprintln!("ERR {err}");
        std::process::exit(1);
    }
}
