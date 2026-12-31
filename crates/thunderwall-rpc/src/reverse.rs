//! NAT-traversing outbound reverse `ConnectRPC` HTTP/2 management tunnel.
//!
//! Edge nodes behind NAT dial outbound to a central controller over optional TLS/mTLS, send a
//! compact registration preamble (`TW-REV-1 <agent_id>\n` / `TW-REV-OK\n`), then invert the
//! HTTP/2 role on that same socket so the controller can invoke `FirewallControl` and
//! `FirewallTelemetry` directly without opening inbound ports on the edge firewall.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use connectrpc::client::{Http2Connection, SharedHttp2Connection};
use connectrpc::http::Uri;
use connectrpc::{ConnectionInfo, Router, Server};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio_rustls::TlsConnector;

use crate::EngineState;
use crate::tls::{HotReloadClientTls, HotReloadServerTls, TlsClientConfig};
use crate::transport::one_shot_connector;

const PREAMBLE_PREFIX: &str = "TW-REV-1 ";
const PREAMBLE_OK: &[u8] = b"TW-REV-OK\n";
const MAX_PREAMBLE_BYTES: usize = 128;
const PREAMBLE_BUF_CAPACITY: usize = 256;
const MAX_AGENT_ID_LEN: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Validated reverse-tunnel agent identifier (`1..=64` printable ASCII bytes without whitespace).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReverseAgentId(String);

impl ReverseAgentId {
    /// Validates and wraps a reverse-tunnel agent identifier.
    ///
    /// # Errors
    /// Returns an error if `raw` is empty, longer than `64` bytes, or contains any byte outside
    /// printable ASCII (`0x21..=0x7e`).
    pub fn try_new(raw: impl Into<String>) -> Result<Self, String> {
        let value = raw.into();
        if value.is_empty()
            || value.len() > MAX_AGENT_ID_LEN
            || !value.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(format!(
                "invalid reverse agent_id {value:?}: must be 1..={MAX_AGENT_ID_LEN} printable ASCII bytes without whitespace"
            ));
        }
        Ok(Self(value))
    }

    /// Returns the validated agent identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ReverseAgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Pre-parsed and validated outbound reverse-tunnel controller endpoint (`host:port` or `[ipv6]:port`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ControllerEndpoint {
    raw: String,
    host: String,
    port: u16,
}

impl ControllerEndpoint {
    /// Parses and validates a controller endpoint in `host:port` or `[ipv6]:port` form.
    ///
    /// # Errors
    /// Returns a human-readable error if the address lacks a valid host, uses an invalid or zero
    /// port, uses non-IPv6 bracket notation, or contains forbidden URI delimiters or whitespace.
    pub fn parse(addr: &str) -> Result<Self, String> {
        let (host, port_part, bracketed) = if let Some(rest) = addr.strip_prefix('[') {
            let (h, p) = rest
                .split_once("]:")
                .ok_or_else(|| format!("invalid controller address {addr:?}"))?;
            (h, p, true)
        } else {
            let (h, p) = addr.rsplit_once(':').ok_or_else(|| {
                format!("invalid controller address {addr:?}: expected host:port")
            })?;
            (h, p, false)
        };
        if host.is_empty()
            || host
                .bytes()
                .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@'))
            || (bracketed && host.parse::<Ipv6Addr>().is_err())
            || (!bracketed && host.contains(':'))
        {
            return Err(format!("invalid controller address {addr:?}"));
        }
        let port = port_part
            .parse::<u16>()
            .map_err(|_| format!("invalid controller address {addr:?}"))?;
        if port == 0 {
            return Err(format!(
                "invalid controller address {addr:?}: port must be non-zero"
            ));
        }
        Ok(Self {
            raw: addr.to_owned(),
            host: host.to_owned(),
            port,
        })
    }

    /// Returns the original `host:port` (or `[ipv6]:port`) string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the validated host component (without brackets for IPv6 literals).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the validated TCP port.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns `true` when the host is `localhost` or a loopback IP literal.
    pub fn is_loopback(&self) -> bool {
        is_loopback_host(&self.host)
    }
}

impl fmt::Display for ControllerEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Configuration for the edge-side outbound reverse management agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReverseAgentConfig {
    pub controller: ControllerEndpoint,
    pub agent_id: ReverseAgentId,
    pub tls: Option<TlsClientConfig>,
    pub unsafe_allow_plaintext_remote: bool,
    pub keepalive_interval: Duration,
    pub keepalive_timeout: Duration,
}

impl ReverseAgentConfig {
    /// Rejects non-loopback plaintext controller endpoints unless explicitly opted in.
    ///
    /// # Errors
    /// Returns a human-readable validation failure.
    pub fn validate(&self) -> Result<(), String> {
        if self.tls.is_none()
            && !self.unsafe_allow_plaintext_remote
            && !self.controller.is_loopback()
        {
            return Err(format!(
                "refusing plaintext reverse tunnel to non-loopback controller {}; \
                 configure --reverse-tls-ca or pass --unsafe-allow-plaintext-reverse",
                self.controller
            ));
        }
        Ok(())
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

async fn read_line_bounded<S>(stream: &mut BufReader<S>) -> Result<String, String>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(64);
    loop {
        let available = stream
            .fill_buf()
            .await
            .map_err(|err| format!("preamble read error: {err}"))?;
        if available.is_empty() {
            return Err("preamble EOF".to_owned());
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len().saturating_add(nl_pos) > MAX_PREAMBLE_BYTES {
                stream.consume(nl_pos + 1);
                return Err("preamble exceeds maximum length".to_owned());
            }
            buf.extend_from_slice(&available[..nl_pos]);
            stream.consume(nl_pos + 1);
            break;
        }
        let take = available.len();
        if buf.len().saturating_add(take) > MAX_PREAMBLE_BYTES {
            stream.consume(take);
            return Err("preamble exceeds maximum length".to_owned());
        }
        buf.extend_from_slice(available);
        stream.consume(take);
    }
    String::from_utf8(buf).map_err(|_| "preamble is not valid UTF-8".to_owned())
}

async fn client_preamble<S>(
    stream: &mut BufReader<S>,
    agent_id: &ReverseAgentId,
) -> Result<(), String>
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
    pub agent_id: ReverseAgentId,
    pub conn: SharedHttp2Connection,
}

impl fmt::Debug for ReverseAcceptedAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
    stream: S,
    authority: Uri,
    keepalive_interval: Duration,
    keepalive_timeout: Duration,
) -> Result<ReverseAcceptedAgent, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stream = BufReader::with_capacity(PREAMBLE_BUF_CAPACITY, stream);
    let agent_id = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let line = read_line_bounded(&mut stream).await?;
        let Some(id) = line.strip_prefix(PREAMBLE_PREFIX) else {
            return Err(format!("invalid reverse preamble {line:?}"));
        };
        let agent_id = ReverseAgentId::try_new(id)?;
        stream
            .write_all(PREAMBLE_OK)
            .await
            .map_err(|err| format!("write TW-REV-OK: {err}"))?;
        stream
            .flush()
            .await
            .map_err(|err| format!("flush TW-REV-OK: {err}"))?;
        Ok(agent_id)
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
                tracing::error!(error = %err, "REVERSE_TUNNEL invalid TLS config");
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
        let connect_res: Result<MaybeTls, String> = tokio::select! {
            _ = shutdown.changed() => {
                state.set_reverse_tunnel_connected(false);
                return;
            }
            res = async {
                let tcp = TcpStream::connect(cfg.controller.as_str())
                    .await
                    .map_err(|err| format!("connect {}: {err}", cfg.controller))?;
                if let (Some(tls_cfg), Some(hot_tls)) = (&cfg.tls, &client_tls) {
                    if let Err(err) = hot_tls.reload_if_changed() {
                        tracing::warn!(
                            error = %err,
                            "REVERSE_TUNNEL TLS reload failed; keeping LKG"
                        );
                    }
                    let sni_str = tls_cfg
                        .server_name
                        .clone()
                        .unwrap_or_else(|| cfg.controller.host().to_owned());
                    let sni = ServerName::try_from(sni_str.clone())
                        .map_err(|err| format!("invalid SNI {sni_str:?}: {err}"))?;
                    let tls_stream = tokio::time::timeout(
                        TLS_HANDSHAKE_TIMEOUT,
                        TlsConnector::from(hot_tls.current()).connect(sni, tcp),
                    )
                    .await
                    .map_err(|_| "reverse TLS connect timed out".to_owned())?
                    .map_err(|err| format!("reverse TLS connect: {err}"))?;
                    let mut tls_stream = BufReader::with_capacity(PREAMBLE_BUF_CAPACITY, tls_stream);
                    client_preamble(&mut tls_stream, &cfg.agent_id).await?;
                    Ok(MaybeTls::Tls(Box::new(tls_stream)))
                } else {
                    let mut tcp = BufReader::with_capacity(PREAMBLE_BUF_CAPACITY, tcp);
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
                tracing::info!(
                    state = "connected",
                    agent = %cfg.agent_id,
                    addr = %cfg.controller,
                    "REVERSE_TUNNEL connected"
                );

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
                        let info = ConnectionInfo::new();
                        let _ = server
                            .serve_connection(*tls_stream, info, shutdown_fut)
                            .await;
                    }
                }
                state.set_reverse_tunnel_connected(false);
                if *shutdown.borrow() {
                    return;
                }
                tracing::info!(
                    state = "disconnected",
                    agent = %cfg.agent_id,
                    addr = %cfg.controller,
                    "REVERSE_TUNNEL disconnected"
                );
            }
            Err(err) => {
                state.set_reverse_tunnel_connected(false);
                tracing::warn!(
                    agent = %cfg.agent_id,
                    error = %err,
                    retry_ms = backoff.as_millis(),
                    "REVERSE_TUNNEL connect failed; retrying"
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
    Plain(BufReader<TcpStream>),
    Tls(Box<BufReader<tokio_rustls::client::TlsStream<TcpStream>>>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn reverse_agent_id_and_controller_endpoint_validate_once() {
        let id = ReverseAgentId::try_new("edge-nat-1").expect("valid agent id");
        assert_eq!(id.as_str(), "edge-nat-1");
        assert_eq!(id.to_string(), "edge-nat-1");
        assert!(ReverseAgentId::try_new("").is_err());
        assert!(ReverseAgentId::try_new("a".repeat(MAX_AGENT_ID_LEN + 1)).is_err());
        assert!(ReverseAgentId::try_new("bad id").is_err());
        assert!(ReverseAgentId::try_new("bad\nid").is_err());

        let v4 = ControllerEndpoint::parse("127.0.0.1:9443").expect("valid v4");
        assert_eq!(v4.as_str(), "127.0.0.1:9443");
        assert_eq!(v4.host(), "127.0.0.1");
        assert_eq!(v4.port(), 9443);
        assert!(v4.is_loopback());

        let v6 = ControllerEndpoint::parse("[::1]:9443").expect("valid v6");
        assert_eq!(v6.as_str(), "[::1]:9443");
        assert_eq!(v6.host(), "::1");
        assert_eq!(v6.port(), 9443);
        assert!(v6.is_loopback());

        let remote = ControllerEndpoint::parse("ctrl.example:443").expect("valid hostname");
        assert!(!remote.is_loopback());

        for bad in [
            "",
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "::1:9443",
            "[not-ipv6]:443",
            "[127.0.0.1]:443",
            "https://ctrl.example:443",
            "ctrl example:443",
            "ctrl.example/path:443",
            ":443",
        ] {
            assert!(
                ControllerEndpoint::parse(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn read_line_bounded_preserves_pipelined_bytes_and_enforces_bounds() {
        let (mut client, server) = tokio::io::duplex(256);
        let h2_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let mut wire = Vec::from(b"TW-REV-1 edge-1\n".as_slice());
        wire.extend_from_slice(h2_preface);
        client.write_all(&wire).await.expect("write pipelined");

        let mut reader = BufReader::with_capacity(PREAMBLE_BUF_CAPACITY, server);
        let line = read_line_bounded(&mut reader).await.expect("read preamble");
        assert_eq!(line, "TW-REV-1 edge-1");

        let mut tail = vec![0u8; h2_preface.len()];
        reader.read_exact(&mut tail).await.expect("read h2 preface");
        assert_eq!(tail, h2_preface);

        // Exactly MAX_PREAMBLE_BYTES before '\n' succeeds and preserves following bytes.
        let (mut client, server) = tokio::io::duplex(256);
        let mut exact = vec![b'a'; MAX_PREAMBLE_BYTES];
        exact.push(b'\n');
        exact.extend_from_slice(b"tail");
        client.write_all(&exact).await.expect("write exact");
        drop(client);
        let mut reader = BufReader::with_capacity(PREAMBLE_BUF_CAPACITY, server);
        let line = read_line_bounded(&mut reader).await.expect("exact 128");
        assert_eq!(line.len(), MAX_PREAMBLE_BYTES);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.expect("read tail");
        assert_eq!(rest, b"tail");

        // Line exceeding MAX_PREAMBLE_BYTES is rejected.
        let (mut client, server) = tokio::io::duplex(256);
        let mut too_long = vec![b'b'; MAX_PREAMBLE_BYTES + 1];
        too_long.push(b'\n');
        client.write_all(&too_long).await.expect("write too long");
        let mut reader = BufReader::with_capacity(PREAMBLE_BUF_CAPACITY, server);
        let err = read_line_bounded(&mut reader).await.expect_err("too long");
        assert!(err.contains("exceeds maximum length"), "err={err}");

        // EOF before newline is rejected.
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(b"TW-REV-1 half").await.expect("write eof");
        drop(client);
        let mut reader = BufReader::with_capacity(PREAMBLE_BUF_CAPACITY, server);
        assert_eq!(
            read_line_bounded(&mut reader).await.expect_err("eof"),
            "preamble EOF"
        );

        // Invalid UTF-8 is rejected.
        let (mut client, server) = tokio::io::duplex(64);
        client
            .write_all(&[0xff, 0xfe, b'\n'])
            .await
            .expect("write bad utf8");
        let mut reader = BufReader::with_capacity(PREAMBLE_BUF_CAPACITY, server);
        assert_eq!(
            read_line_bounded(&mut reader).await.expect_err("bad utf8"),
            "preamble is not valid UTF-8"
        );

        // Split line across writes succeeds and preserves trailing bytes.
        let (mut client, server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            client.write_all(b"TW-REV-1 ").await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            client.write_all(b"split\nXYZ").await.unwrap();
        });
        let mut reader = BufReader::with_capacity(PREAMBLE_BUF_CAPACITY, server);
        assert_eq!(
            read_line_bounded(&mut reader).await.unwrap(),
            "TW-REV-1 split"
        );
        let mut tail = [0u8; 3];
        reader.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"XYZ");
        writer.await.unwrap();
    }
}
