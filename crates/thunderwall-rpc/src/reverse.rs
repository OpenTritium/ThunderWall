//! NAT-traversing outbound reverse `ConnectRPC` HTTP/2 management tunnel.
//!
//! Edge nodes behind NAT dial outbound to a central controller over optional TLS/mTLS, send a
//! compact registration preamble (`TW-REV-1 <agent_id>\n` / `TW-REV-OK\n`), then invert the
//! HTTP/2 role on that same socket so the controller can invoke `FirewallControl` and
//! `FirewallTelemetry` directly without opening inbound ports on the edge firewall.

use std::io::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use connectrpc::client::{Http2Connection, SharedHttp2Connection};
use connectrpc::http::Uri;
use connectrpc::{ConnectionInfo, Router, Server};
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio_rustls::TlsConnector;

use crate::EngineState;
use crate::tls::{
    HotReloadClientTls, HotReloadServerTls, MtlsPeerCerts, TlsClientConfig, one_shot_connector,
};

const PREAMBLE_PREFIX: &str = "TW-REV-1 ";
const PREAMBLE_OK: &[u8] = b"TW-REV-OK\n";
const MAX_PREAMBLE_BYTES: usize = 128;
const MAX_AGENT_ID_LEN: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Configuration for the edge-side outbound reverse management agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReverseAgentConfig {
    pub controller_addr: String,
    pub agent_id: String,
    pub tls: Option<TlsClientConfig>,
    pub unsafe_allow_plaintext_remote: bool,
    pub keepalive_interval: Duration,
    pub keepalive_timeout: Duration,
}

impl ReverseAgentConfig {
    /// Validates `agent_id` and rejects non-loopback plaintext controller addresses unless opted in.
    ///
    /// # Errors
    /// Returns a human-readable validation failure.
    pub fn validate(&self) -> Result<(), String> {
        if self.agent_id.is_empty()
            || self.agent_id.len() > MAX_AGENT_ID_LEN
            || !self.agent_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(format!(
                "invalid reverse agent_id {:?}: must be 1..={MAX_AGENT_ID_LEN} printable ASCII bytes without whitespace",
                self.agent_id
            ));
        }
        let host = extract_host(&self.controller_addr)?;
        if self.tls.is_none() && !self.unsafe_allow_plaintext_remote && !is_loopback_host(host) {
            return Err(format!(
                "refusing plaintext reverse tunnel to non-loopback controller {}; \
                 configure --reverse-tls-ca or pass --unsafe-allow-plaintext-reverse",
                self.controller_addr
            ));
        }
        Ok(())
    }
}

fn extract_host(addr: &str) -> Result<&str, String> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| format!("invalid controller address {addr:?}"))?;
        if host.is_empty() || port_part.parse::<u16>().is_err() {
            return Err(format!("invalid controller address {addr:?}"));
        }
        return Ok(host);
    }
    let (host, port_part) = addr
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid controller address {addr:?}: expected host:port"))?;
    if host.is_empty() || port_part.parse::<u16>().is_err() {
        return Err(format!("invalid controller address {addr:?}"));
    }
    Ok(host)
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

async fn read_line_bounded<S>(stream: &mut S) -> Result<String, String>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|err| format!("preamble read error: {err}"))?;
        if n == 0 {
            return Err("preamble EOF".to_owned());
        }
        if byte[0] == b'\n' {
            break;
        }
        if buf.len() >= MAX_PREAMBLE_BYTES {
            return Err("preamble exceeds maximum length".to_owned());
        }
        buf.push(byte[0]);
    }
    String::from_utf8(buf).map_err(|_| "preamble is not valid UTF-8".to_owned())
}

async fn client_preamble<S>(stream: &mut S, agent_id: &str) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let line = format!("{PREAMBLE_PREFIX}{agent_id}\n");
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        stream
            .write_all(line.as_bytes())
            .await
            .map_err(|err| format!("preamble write: {err}"))?;
        stream
            .flush()
            .await
            .map_err(|err| format!("preamble flush: {err}"))?;
        let ack = read_line_bounded(stream).await?;
        if ack != "TW-REV-OK" {
            return Err(format!("unexpected controller preamble ack {ack:?}"));
        }
        Ok(())
    })
    .await
    .map_err(|_| "reverse preamble timed out".to_owned())?
}

/// Accepted outbound reverse tunnel on the controller side.
#[derive(Clone)]
pub struct ReverseAcceptedAgent {
    pub agent_id: String,
    pub conn: SharedHttp2Connection,
}

impl std::fmt::Debug for ReverseAcceptedAgent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReverseAcceptedAgent")
            .field("agent_id", &self.agent_id)
            .finish_non_exhaustive()
    }
}

/// Performs the controller-side preamble handshake on `stream` and converts it into a shared
/// HTTP/2 `ConnectRPC` client connection targeting the edge agent.
///
/// # Errors
/// Returns an error if the preamble times out, is invalid, or the HTTP/2 handshake fails.
pub async fn accept_reverse_stream<S>(
    mut stream: S,
    authority: Uri,
    keepalive_interval: Duration,
    keepalive_timeout: Duration,
) -> Result<ReverseAcceptedAgent, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let agent_id = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let line = read_line_bounded(&mut stream).await?;
        let Some(id) = line.strip_prefix(PREAMBLE_PREFIX) else {
            return Err(format!("invalid reverse preamble {line:?}"));
        };
        if id.is_empty() || id.len() > MAX_AGENT_ID_LEN || !id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(format!("invalid reverse agent_id {id:?}"));
        }
        stream
            .write_all(PREAMBLE_OK)
            .await
            .map_err(|err| format!("write TW-REV-OK: {err}"))?;
        stream
            .flush()
            .await
            .map_err(|err| format!("flush TW-REV-OK: {err}"))?;
        Ok(id.to_owned())
    })
    .await
    .map_err(|_| "reverse accept preamble timed out".to_owned())??;

    let conn = Http2Connection::builder()
        .keep_alive_interval(keepalive_interval)
        .keep_alive_timeout(keepalive_timeout)
        .keep_alive_while_idle(true)
        .connect_with_connector(one_shot_connector(stream), authority)
        .await
        .map_err(|err| format!("reverse HTTP/2 handshake failed: {err}"))?;
    Ok(ReverseAcceptedAgent {
        agent_id,
        conn: conn.shared(32),
    })
}

/// Controller-side listener accepting outbound reverse `ConnectRPC` tunnels over TCP or TLS/mTLS.
#[derive(Debug)]
pub struct ReverseTunnelAcceptor {
    listener: TcpListener,
    tls: Option<Arc<HotReloadServerTls>>,
}

impl ReverseTunnelAcceptor {
    /// Wraps a bound `listener` with optional hot-reloading server TLS/mTLS.
    pub fn new(listener: TcpListener, tls: Option<Arc<HotReloadServerTls>>) -> Self {
        Self { listener, tls }
    }

    /// Accepts the next inbound edge connection, completing TLS and preamble handshakes.
    ///
    /// # Errors
    /// Returns an error if accept, TLS handshake, preamble, or HTTP/2 preface fails.
    pub async fn accept(
        &self,
        authority: Uri,
        keepalive_interval: Duration,
        keepalive_timeout: Duration,
    ) -> Result<ReverseAcceptedAgent, String> {
        let (tcp, _peer) = self
            .listener
            .accept()
            .await
            .map_err(|err| format!("reverse accept failed: {err}"))?;
        if let Some(tls) = &self.tls {
            let acceptor = tls.current();
            let tls_stream = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
                .await
                .map_err(|_| "reverse TLS handshake timed out".to_owned())?
                .map_err(|err| format!("reverse TLS accept failed: {err}"))?;
            accept_reverse_stream(tls_stream, authority, keepalive_interval, keepalive_timeout)
                .await
        } else {
            accept_reverse_stream(tcp, authority, keepalive_interval, keepalive_timeout).await
        }
    }
}

/// Runs the edge-side outbound reverse management loop until `shutdown` becomes `true`.
#[expect(clippy::too_many_lines)]
pub async fn run_reverse_agent(
    cfg: ReverseAgentConfig,
    router: Router,
    state: Arc<EngineState>,
    reload_notify: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) {
    let client_tls = match cfg.tls.as_ref() {
        Some(t) => match HotReloadClientTls::load(t) {
            Ok(loaded) => Some(Arc::new(loaded)),
            Err(err) => {
                eprintln!("ERR REVERSE_TUNNEL invalid TLS config: {err}");
                return;
            }
        },
        None => None,
    };

    let server = Server::new(router)
        .with_http2_keepalive_interval(cfg.keepalive_interval)
        .with_http2_keepalive_timeout(cfg.keepalive_timeout);
    let mut backoff = INITIAL_BACKOFF;
    let mut ever_connected = false;

    loop {
        if *shutdown.borrow() {
            state.set_reverse_tunnel_connected(false);
            return;
        }
        let host = match extract_host(&cfg.controller_addr) {
            Ok(h) => h.to_owned(),
            Err(err) => {
                eprintln!("ERR REVERSE_TUNNEL {err}");
                return;
            }
        };

        let connect_res: Result<MaybeTls, String> = tokio::select! {
            _ = shutdown.changed() => {
                state.set_reverse_tunnel_connected(false);
                return;
            }
            res = async {
                let tcp = TcpStream::connect(&cfg.controller_addr)
                    .await
                    .map_err(|err| format!("connect {}: {err}", cfg.controller_addr))?;
                if let (Some(tls_cfg), Some(hot_tls)) = (&cfg.tls, &client_tls) {
                    if let Err(err) = hot_tls.reload_if_changed() {
                        eprintln!("WARN REVERSE_TUNNEL TLS reload err={err} keeping LKG");
                    }
                    let sni_str = tls_cfg.server_name.clone().unwrap_or(host);
                    let sni = ServerName::try_from(sni_str.clone())
                        .map_err(|err| format!("invalid SNI {sni_str:?}: {err}"))?;
                    let mut tls_stream = tokio::time::timeout(
                        TLS_HANDSHAKE_TIMEOUT,
                        TlsConnector::from(hot_tls.current()).connect(sni, tcp),
                    )
                    .await
                    .map_err(|_| "reverse TLS connect timed out".to_owned())?
                    .map_err(|err| format!("reverse TLS connect: {err}"))?;
                    client_preamble(&mut tls_stream, &cfg.agent_id).await?;
                    Ok(MaybeTls::Tls(Box::new(tls_stream)))
                } else {
                    let mut tcp = tcp;
                    client_preamble(&mut tcp, &cfg.agent_id).await?;
                    Ok(MaybeTls::Plain(tcp))
                }
            } => res,
        };

        match connect_res {
            Ok(stream) => {
                backoff = INITIAL_BACKOFF;
                if ever_connected {
                    state.inc_reverse_tunnel_reconnects();
                }
                ever_connected = true;
                state.set_reverse_tunnel_connected(true);
                println!(
                    "REVERSE_TUNNEL state=connected agent={} addr={}",
                    cfg.agent_id, cfg.controller_addr
                );
                let _ = std::io::stdout().flush();

                let mut conn_sd = shutdown.clone();
                let shutdown_fut = async move {
                    if !*conn_sd.borrow() {
                        let _ = conn_sd.changed().await;
                    }
                };
                match stream {
                    MaybeTls::Plain(tcp) => {
                        let info = ConnectionInfo::new();
                        let _ = server.serve_connection(tcp, info, shutdown_fut).await;
                    }
                    MaybeTls::Tls(tls_stream) => {
                        let mut info = ConnectionInfo::new();
                        if let Some(certs) = tls_stream.get_ref().1.peer_certificates() {
                            let chain: Arc<[CertificateDer<'static>]> = certs.to_vec().into();
                            info.extensions_mut().insert(MtlsPeerCerts(chain));
                        }
                        let _ = server
                            .serve_connection(*tls_stream, info, shutdown_fut)
                            .await;
                    }
                }
                state.set_reverse_tunnel_connected(false);
                if *shutdown.borrow() {
                    return;
                }
                println!(
                    "REVERSE_TUNNEL state=disconnected agent={} addr={}",
                    cfg.agent_id, cfg.controller_addr
                );
                let _ = std::io::stdout().flush();
            }
            Err(err) => {
                state.set_reverse_tunnel_connected(false);
                eprintln!(
                    "WARN REVERSE_TUNNEL agent={} err={err} retry_ms={}",
                    cfg.agent_id,
                    backoff.as_millis()
                );
            }
        }

        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            () = reload_notify.notified() => {}
            _ = shutdown.changed() => return,
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

enum MaybeTls {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}
