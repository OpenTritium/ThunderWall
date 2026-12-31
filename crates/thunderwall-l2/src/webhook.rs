//! Bounded HTTP/1.1 JSON webhook bridge translating external WAF/reverse-proxy bans into
//! `ThunderWall` L0 TTL overrides (`UpsertFlowOverride`).

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use thunderwall_api::{OverrideTtl, constant_time_eq};
use thunderwall_common::IpCidr;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::allowlist::IpAllowlist;
use crate::client::{ControlClient, OverrideTargetKind};

const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const SATURATED_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_CONCURRENT_CONNS: usize = 64;

/// Validated listener, authentication, and TTL bounds for the external WAF webhook bridge.
#[derive(Clone, Debug)]
pub struct WebhookConfig {
    bind: SocketAddr,
    unsafe_allow_non_loopback: bool,
    token: Option<String>,
    default_ttl_sec: u32,
    max_ttl_sec: u32,
}

impl WebhookConfig {
    /// Constructs and validates bind exposure rules, auth token presence, and TTL bounds.
    ///
    /// # Errors
    /// Returns an [`io::ErrorKind::InvalidInput`] error if bound to a non-loopback address without
    /// both `unsafe_allow_non_loopback = true` and a non-empty auth token, or if TTL bounds are
    /// zero.
    pub fn new(
        bind: SocketAddr,
        unsafe_allow_non_loopback: bool,
        token: Option<String>,
        default_ttl_sec: u32,
        max_ttl_sec: u32,
    ) -> io::Result<Self> {
        let cfg = Self {
            bind,
            unsafe_allow_non_loopback,
            token,
            default_ttl_sec,
            max_ttl_sec,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Returns the configured listener bind address.
    pub const fn bind(&self) -> SocketAddr {
        self.bind
    }

    /// Returns whether non-loopback binds were explicitly permitted.
    pub const fn unsafe_allow_non_loopback(&self) -> bool {
        self.unsafe_allow_non_loopback
    }

    /// Returns the optional authentication token.
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// Returns the default ban TTL in seconds.
    pub const fn default_ttl_sec(&self) -> u32 {
        self.default_ttl_sec
    }

    /// Returns the maximum allowed ban TTL in seconds.
    pub const fn max_ttl_sec(&self) -> u32 {
        self.max_ttl_sec
    }

    fn validate(&self) -> io::Result<()> {
        if self.default_ttl_sec == 0 || self.max_ttl_sec == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "webhook TTL values must be non-zero",
            ));
        }
        if !self.bind.ip().is_loopback() {
            if !self.unsafe_allow_non_loopback {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing non-loopback webhook bind {}; pass --unsafe-allow-webhook-non-loopback to override",
                        self.bind
                    ),
                ));
            }
            if self.token.as_deref().is_none_or(str::is_empty) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "non-loopback webhook bind requires a non-empty --webhook-token",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct BanRequest {
    ip: Option<String>,
    src_ip: Option<String>,
    client_ip: Option<String>,
    cidr: Option<String>,
    ttl_sec: Option<u32>,
    source: Option<String>,
    reason: Option<String>,
    #[serde(default)]
    send_rst: bool,
}

#[derive(Serialize)]
struct BanResponse {
    accepted: bool,
    override_id: u64,
    expire_unix_sec: u64,
}

#[derive(Serialize)]
struct ErrorResponse<'a> {
    error: &'a str,
}

/// Serves the webhook bridge on `cfg.bind` until `shutdown` resolves.
///
/// # Errors
/// Returns an error if binding or accepting connections fails.
pub async fn serve_webhook<F>(
    cfg: WebhookConfig,
    allowlist: Arc<IpAllowlist>,
    client: Arc<dyn ControlClient>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(cfg.bind).await?;
    serve_webhook_listener(listener, cfg, allowlist, client, shutdown).await
}

/// Serves the webhook bridge on an already-bound [`TcpListener`] (useful for ephemeral test ports).
///
/// # Errors
/// Returns an error if accepting connections fails.
pub async fn serve_webhook_listener<F>(
    listener: TcpListener,
    cfg: WebhookConfig,
    allowlist: Arc<IpAllowlist>,
    client: Arc<dyn ControlClient>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let cfg = Arc::new(cfg);
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            () = &mut shutdown => return Ok(()),
            accepted = listener.accept() => {
                let (stream, _peer) = accepted?;
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    let mut stream = stream;
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(
                            SATURATED_WRITE_TIMEOUT,
                            write_raw_json_response(
                                &mut stream,
                                503,
                                "Service Unavailable",
                                &ErrorResponse {
                                    error: "too many concurrent connections",
                                },
                            ),
                        )
                        .await;
                    });
                    continue;
                };
                let cfg = Arc::clone(&cfg);
                let allowlist = Arc::clone(&allowlist);
                let client = Arc::clone(&client);
                tokio::spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req| {
                        let cfg = Arc::clone(&cfg);
                        let allowlist = Arc::clone(&allowlist);
                        let client = Arc::clone(&client);
                        async move {
                            Ok::<_, Infallible>(
                                handle_request(req, &cfg, &allowlist, &client).await,
                            )
                        }
                    });
                    if let Err(err) = http1::Builder::new()
                        .max_buf_size(MAX_HEADER_BYTES)
                        .header_read_timeout(READ_TIMEOUT)
                        .timer(TokioTimer::new())
                        .keep_alive(false)
                        .serve_connection(io, service)
                        .await
                    {
                        tracing::warn!(
                            target: "thunderwall_l2::webhook",
                            error = %err,
                            "L2_WEBHOOK connection error"
                        );
                    }
                });
            }
        }
    }
}

fn extract_auth_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .or_else(|| {
            headers
                .get("x-thunderwall-token")
                .and_then(|v| v.to_str().ok())
        })
}

async fn handle_request(
    req: Request<Incoming>,
    cfg: &WebhookConfig,
    allowlist: &IpAllowlist,
    client: &Arc<dyn ControlClient>,
) -> Response<Full<Bytes>> {
    if req.headers().contains_key(header::TRANSFER_ENCODING) {
        return json_response(
            StatusCode::BAD_REQUEST,
            &ErrorResponse {
                error: "transfer-encoding not supported",
            },
        );
    }

    let (parts, body) = req.into_parts();
    match (&parts.method, parts.uri.path()) {
        (&Method::GET, "/healthz") => {
            json_response(StatusCode::OK, &serde_json::json!({ "status": "ok" }))
        }
        (&Method::POST, "/v1/ban") => {
            if has_oversized_content_length(&parts.headers) {
                return payload_too_large_response();
            }
            let collected = match tokio::time::timeout(
                READ_TIMEOUT,
                Limited::new(body, MAX_BODY_BYTES).collect(),
            )
            .await
            {
                Ok(Ok(collected)) => collected.to_bytes(),
                Ok(Err(err)) => {
                    if err.is::<LengthLimitError>() {
                        return payload_too_large_response();
                    }
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &ErrorResponse {
                            error: "body read error",
                        },
                    );
                }
                Err(_) => {
                    return json_response(
                        StatusCode::REQUEST_TIMEOUT,
                        &ErrorResponse {
                            error: "request timed out",
                        },
                    );
                }
            };
            handle_ban(cfg, allowlist, client, &parts.headers, &collected).await
        }
        _ => json_response(StatusCode::NOT_FOUND, &ErrorResponse { error: "not found" }),
    }
}

fn has_oversized_content_length(headers: &HeaderMap) -> bool {
    headers.get_all(header::CONTENT_LENGTH).iter().any(|val| {
        val.to_str()
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .is_some_and(|len| len > MAX_BODY_BYTES)
    })
}

fn payload_too_large_response() -> Response<Full<Bytes>> {
    json_response(
        StatusCode::PAYLOAD_TOO_LARGE,
        &ErrorResponse {
            error: "body exceeds 16 KiB limit",
        },
    )
}

#[derive(Debug)]
struct BanCommand {
    target: OverrideTargetKind,
    display_target: String,
    ttl: OverrideTtl,
    send_rst: bool,
    source: String,
    reason_tag: String,
    full_reason: String,
}

fn parse_ban_request(
    payload: BanRequest,
    cfg: &WebhookConfig,
    allowlist: &IpAllowlist,
) -> Result<BanCommand, (StatusCode, &'static str)> {
    let raw_ttl = match payload.ttl_sec {
        None => cfg.default_ttl_sec.min(cfg.max_ttl_sec),
        Some(0) => return Err((StatusCode::BAD_REQUEST, "ttl_sec must be >= 1")),
        Some(v) => v.min(cfg.max_ttl_sec),
    };
    let ttl = OverrideTtl::new(raw_ttl).map_err(|_| {
        if raw_ttl == 0 {
            (StatusCode::BAD_REQUEST, "ttl_sec must be >= 1")
        } else {
            (StatusCode::BAD_REQUEST, "ttl_sec exceeds max override TTL")
        }
    })?;

    let raw_ip = payload
        .ip
        .as_deref()
        .or(payload.src_ip.as_deref())
        .or(payload.client_ip.as_deref());
    let (target, display_target) = match (raw_ip, payload.cidr.as_deref()) {
        (Some(ip_s), None) => {
            let Ok(ip) = ip_s.trim().parse::<IpAddr>() else {
                return Err((StatusCode::BAD_REQUEST, "invalid IP address"));
            };
            if allowlist.is_protected_ip(ip) {
                return Err((StatusCode::FORBIDDEN, "target IP is protected by allowlist"));
            }
            (OverrideTargetKind::Ip(ip), ip.to_string())
        }
        (None, Some(cidr_s)) => {
            let Ok(cidr) = IpCidr::parse(cidr_s.trim()) else {
                return Err((StatusCode::BAD_REQUEST, "invalid CIDR"));
            };
            if allowlist.is_protected_cidr(cidr) {
                return Err((StatusCode::FORBIDDEN, "target CIDR overlaps allowlist"));
            }
            (OverrideTargetKind::Cidr(cidr), cidr.to_string())
        }
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                "provide exactly one of ip/src_ip/client_ip or cidr",
            ));
        }
    };

    let source = payload.source.unwrap_or_else(|| "webhook".to_owned());
    let reason_tag = payload.reason.unwrap_or_else(|| "l7-block".to_owned());
    let full_reason = format!("tw-l2:webhook:{source}:{reason_tag}");
    Ok(BanCommand {
        target,
        display_target,
        ttl,
        send_rst: payload.send_rst,
        source,
        reason_tag,
        full_reason,
    })
}

async fn handle_ban(
    cfg: &WebhookConfig,
    allowlist: &IpAllowlist,
    client: &Arc<dyn ControlClient>,
    headers: &HeaderMap,
    body: &[u8],
) -> Response<Full<Bytes>> {
    if let Some(expected) = cfg.token.as_deref()
        && !expected.is_empty()
    {
        let provided = extract_auth_token(headers).unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            return json_response(
                StatusCode::UNAUTHORIZED,
                &ErrorResponse {
                    error: "invalid or missing webhook token",
                },
            );
        }
    }

    let payload: BanRequest = match serde_json::from_slice(body) {
        Ok(p) => p,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &ErrorResponse {
                    error: "invalid JSON body",
                },
            );
        }
    };

    let cmd = match parse_ban_request(payload, cfg, allowlist) {
        Ok(cmd) => cmd,
        Err((status, error)) => return json_response(status, &ErrorResponse { error }),
    };

    let ttl_sec = cmd.ttl.get();
    match client
        .upsert_override(cmd.target, cmd.ttl, cmd.send_rst, cmd.full_reason)
        .await
    {
        Ok(receipt) if receipt.accepted => {
            println!(
                "L2_WEBHOOK_BAN target={} source={} reason={} ttl={ttl_sec} override_id={}",
                cmd.display_target, cmd.source, cmd.reason_tag, receipt.override_id
            );
            let _ = std::io::Write::flush(&mut std::io::stdout());
            json_response(
                StatusCode::OK,
                &BanResponse {
                    accepted: true,
                    override_id: receipt.override_id,
                    expire_unix_sec: receipt.expire_unix_sec,
                },
            )
        }
        Ok(receipt) => {
            let msg = if receipt.error_detail.is_empty() {
                "override rejected"
            } else {
                receipt.error_detail.as_str()
            };
            json_response(StatusCode::BAD_GATEWAY, &ErrorResponse { error: msg })
        }
        Err(err) => {
            tracing::warn!(
                target: "thunderwall_l2::webhook",
                target_ip = %cmd.display_target,
                error = %err,
                "L2_WEBHOOK_BAN upstream RPC error"
            );
            json_response(
                StatusCode::BAD_GATEWAY,
                &ErrorResponse {
                    error: "upstream RPC error",
                },
            )
        }
    }
}

fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response<Full<Bytes>> {
    let encoded = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(encoded)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"{}"))))
}

async fn write_raw_json_response<T: Serialize>(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &T,
) -> io::Result<()> {
    let encoded = serde_json::to_vec(body).map_err(io::Error::other)?;
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        encoded.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&encoded).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{BoxFuture, OverrideResult};
    use tokio::io::AsyncReadExt;
    use tokio::sync::oneshot;

    #[derive(Debug)]
    struct DummyClient;

    impl ControlClient for DummyClient {
        fn upsert_override(
            &self,
            _target: OverrideTargetKind,
            _ttl: OverrideTtl,
            _send_rst: bool,
            _reason: String,
        ) -> BoxFuture<'_, Result<OverrideResult, String>> {
            Box::pin(async {
                Ok(OverrideResult {
                    accepted: true,
                    override_id: 1,
                    expire_unix_sec: 100,
                    error_detail: String::new(),
                })
            })
        }
    }

    async fn read_response(mut stream: TcpStream) -> String {
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read response");
        String::from_utf8(buf).expect("utf8 response")
    }

    async fn spawn_test_server() -> (
        SocketAddr,
        oneshot::Sender<()>,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let cfg = WebhookConfig::new(addr, false, None, 60, 300).expect("valid webhook config");
        let allowlist = Arc::new(IpAllowlist::from_strings(Vec::<&str>::new()).expect("allowlist"));
        let client: Arc<dyn ControlClient> = Arc::new(DummyClient);
        let (sd_tx, sd_rx) = oneshot::channel::<()>();
        let srv_task = tokio::spawn(async move {
            serve_webhook_listener(listener, cfg, allowlist, client, async move {
                let _ = sd_rx.await;
            })
            .await
        });
        (addr, sd_tx, srv_task)
    }

    #[tokio::test]
    async fn saturated_webhook_returns_503_and_recovers_on_release() {
        let (addr, sd_tx, srv_task) = spawn_test_server().await;

        let mut held = Vec::with_capacity(MAX_CONCURRENT_CONNS);
        for _ in 0..MAX_CONCURRENT_CONNS {
            held.push(TcpStream::connect(addr).await.expect("connect held"));
        }
        // Yield briefly so the server accepts all 64 connections and acquires all permits.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let overflow1 = TcpStream::connect(addr).await.expect("connect overflow 1");
        let overflow2 = TcpStream::connect(addr).await.expect("connect overflow 2");
        let (resp1, resp2) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(2), read_response(overflow1)),
            tokio::time::timeout(Duration::from_secs(2), read_response(overflow2)),
        );
        let resp1 = resp1.expect("timeout 1");
        let resp2 = resp2.expect("timeout 2");
        assert!(
            resp1.starts_with("HTTP/1.1 503 Service Unavailable"),
            "unexpected resp1: {resp1}"
        );
        assert!(resp1.contains("too many concurrent connections"));
        assert!(
            resp2.starts_with("HTTP/1.1 503 Service Unavailable"),
            "unexpected resp2: {resp2}"
        );

        // Release one slot and verify the listener still serves requests.
        drop(held.pop());
        let mut recovered = None;
        for _ in 0..20 {
            let mut s = TcpStream::connect(addr).await.expect("connect healthz");
            s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .expect("write healthz");
            let resp = read_response(s).await;
            if resp.starts_with("HTTP/1.1 200 OK") {
                recovered = Some(resp);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            recovered.is_some(),
            "webhook did not recover after slot release"
        );

        drop(held);
        let _ = sd_tx.send(());
        srv_task.await.expect("join").expect("ok");
    }

    #[tokio::test]
    async fn rejects_chunked_transfer_encoding_and_oversized_body() {
        let (addr, sd_tx, srv_task) = spawn_test_server().await;

        let mut chunked = TcpStream::connect(addr).await.expect("connect chunked");
        chunked
            .write_all(
                b"POST /v1/ban HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            )
            .await
            .expect("write chunked");
        let chunked_resp = read_response(chunked).await;
        assert!(
            chunked_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "unexpected chunked resp: {chunked_resp}"
        );
        assert!(chunked_resp.contains("transfer-encoding not supported"));

        let oversized_body = vec![b'a'; MAX_BODY_BYTES + 1];
        let mut oversized = TcpStream::connect(addr).await.expect("connect oversized");
        let head = format!(
            "POST /v1/ban HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            oversized_body.len()
        );
        oversized
            .write_all(head.as_bytes())
            .await
            .expect("write oversized head");
        let _ = oversized.write_all(&oversized_body).await;
        let oversized_resp = read_response(oversized).await;
        assert!(
            oversized_resp.starts_with("HTTP/1.1 413 Payload Too Large"),
            "unexpected oversized resp: {oversized_resp}"
        );
        assert!(oversized_resp.contains("body exceeds 16 KiB limit"));

        let _ = sd_tx.send(());
        srv_task.await.expect("join").expect("ok");
    }

    #[tokio::test]
    async fn eagerly_rejects_oversized_content_length_without_body() {
        let (addr, sd_tx, srv_task) = spawn_test_server().await;

        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(b"POST /v1/ban HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999\r\n\r\n")
            .await
            .expect("write headers");

        let resp = tokio::time::timeout(Duration::from_secs(1), read_response(stream))
            .await
            .expect("expected immediate 413 without waiting for body");
        assert!(
            resp.starts_with("HTTP/1.1 413 Payload Too Large"),
            "unexpected resp: {resp}"
        );
        assert!(resp.contains("body exceeds 16 KiB limit"));

        let _ = sd_tx.send(());
        srv_task.await.expect("join").expect("ok");
    }

    fn test_webhook_config() -> WebhookConfig {
        WebhookConfig::new("127.0.0.1:0".parse().unwrap(), false, None, 60, 300)
            .expect("valid test webhook config")
    }

    fn empty_ban_request() -> BanRequest {
        BanRequest {
            ip: None,
            src_ip: None,
            client_ip: None,
            cidr: None,
            ttl_sec: None,
            source: None,
            reason: None,
            send_rst: false,
        }
    }

    #[test]
    fn parse_ban_request_canonicalizes_cidr_and_clamps_ttl() {
        let cfg = test_webhook_config();
        let allowlist = IpAllowlist::from_strings(["10.1.0.0/24"]).expect("allowlist");

        let cmd = parse_ban_request(
            BanRequest {
                cidr: Some(" 198.51.100.42/24 ".to_owned()),
                ttl_sec: Some(999_999),
                source: Some("caddy".to_owned()),
                reason: Some("scan".to_owned()),
                send_rst: true,
                ..empty_ban_request()
            },
            &cfg,
            &allowlist,
        )
        .expect("valid CIDR ban request");
        let expected_cidr = IpCidr::parse("198.51.100.0/24").unwrap();
        assert_eq!(cmd.target, OverrideTargetKind::Cidr(expected_cidr));
        assert_eq!(cmd.display_target, "198.51.100.0/24");
        assert_eq!(cmd.ttl.get(), 300);
        assert!(cmd.send_rst);
        assert_eq!(cmd.full_reason, "tw-l2:webhook:caddy:scan");

        let default_cmd = parse_ban_request(
            BanRequest {
                ip: Some("198.51.100.7".to_owned()),
                ..empty_ban_request()
            },
            &cfg,
            &allowlist,
        )
        .expect("default TTL ban request");
        assert_eq!(default_cmd.ttl.get(), 60);
        assert_eq!(default_cmd.full_reason, "tw-l2:webhook:webhook:l7-block");
    }

    #[test]
    fn parse_ban_request_rejects_invalid_and_protected_inputs() {
        let cfg = test_webhook_config();
        let allowlist = IpAllowlist::from_strings(["10.1.0.0/24"]).expect("allowlist");

        let err = parse_ban_request(
            BanRequest {
                cidr: Some("10.1.0.0/16".to_owned()),
                ..empty_ban_request()
            },
            &cfg,
            &allowlist,
        )
        .expect_err("allowlisted supernet must be rejected");
        assert_eq!(
            err,
            (StatusCode::FORBIDDEN, "target CIDR overlaps allowlist")
        );

        let err = parse_ban_request(
            BanRequest {
                cidr: Some("not-a-cidr".to_owned()),
                ..empty_ban_request()
            },
            &cfg,
            &allowlist,
        )
        .expect_err("invalid CIDR must be rejected");
        assert_eq!(err, (StatusCode::BAD_REQUEST, "invalid CIDR"));

        let err = parse_ban_request(
            BanRequest {
                ip: Some("198.51.100.7".to_owned()),
                ttl_sec: Some(0),
                ..empty_ban_request()
            },
            &cfg,
            &allowlist,
        )
        .expect_err("zero TTL must be rejected");
        assert_eq!(err, (StatusCode::BAD_REQUEST, "ttl_sec must be >= 1"));

        let over_max_cfg = WebhookConfig::new(
            cfg.bind,
            false,
            None,
            cfg.default_ttl_sec,
            thunderwall_api::MAX_OVERRIDE_TTL_SEC + 1,
        )
        .expect("valid over-max test config");
        let err = parse_ban_request(
            BanRequest {
                ip: Some("198.51.100.7".to_owned()),
                ttl_sec: Some(thunderwall_api::MAX_OVERRIDE_TTL_SEC + 1),
                ..empty_ban_request()
            },
            &over_max_cfg,
            &allowlist,
        )
        .expect_err("TTL above MAX_OVERRIDE_TTL_SEC must be rejected");
        assert_eq!(
            err,
            (StatusCode::BAD_REQUEST, "ttl_sec exceeds max override TTL")
        );
    }
}
