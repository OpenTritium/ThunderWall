//! Bounded HTTP/1.1 JSON webhook bridge translating external WAF/reverse-proxy bans into
//! `ThunderWall` L0 TTL overrides (`UpsertFlowOverride`).

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thunderwall_api::{constant_time_eq, parse_cidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::allowlist::IpAllowlist;
use crate::client::{ControlClient, OverrideTargetKind};

const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_CONNS: usize = 64;

/// Listener, authentication, and TTL bounds for the external WAF webhook bridge.
#[derive(Clone, Debug)]
pub struct WebhookConfig {
    pub bind: SocketAddr,
    pub unsafe_allow_non_loopback: bool,
    pub token: Option<String>,
    pub default_ttl_sec: u32,
    pub max_ttl_sec: u32,
}

impl WebhookConfig {
    /// Validates bind exposure rules before starting the HTTP listener.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::InvalidInput`] if bound to a non-loopback address without both
    /// `unsafe_allow_non_loopback = true` and a non-empty auth token, or if TTL bounds are zero.
    pub fn validate(&self) -> io::Result<()> {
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
/// Returns an error if validation, binding, or accepting connections fails.
pub async fn serve_webhook<F>(
    cfg: WebhookConfig,
    allowlist: Arc<IpAllowlist>,
    client: Arc<dyn ControlClient>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    cfg.validate()?;
    let listener = TcpListener::bind(cfg.bind).await?;
    serve_webhook_listener(listener, cfg, allowlist, client, shutdown).await
}

/// Serves the webhook bridge on an already-bound [`TcpListener`] (useful for ephemeral test ports).
///
/// # Errors
/// Returns an error if `cfg` validation fails or accepting connections fails.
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
    cfg.validate()?;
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
                    let _ = write_json_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        &ErrorResponse { error: "too many concurrent connections" },
                    )
                    .await;
                    continue;
                };
                let cfg = Arc::clone(&cfg);
                let allowlist = Arc::clone(&allowlist);
                let client = Arc::clone(&client);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_connection(stream, &cfg, &allowlist, &client).await {
                        eprintln!("WARN L2_WEBHOOK conn err={err}");
                    }
                });
            }
        }
    }
}

#[derive(Debug)]
struct ParsedHttpRequest {
    method: String,
    path: String,
    auth_token: Option<String>,
    body: Vec<u8>,
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Result<ParsedHttpRequest, (u16, &'static str, &'static str)> {
    let mut buf = Vec::with_capacity(1_024);
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err((431, "Request Header Fields Too Large", "headers too large"));
        }
        let mut chunk = [0u8; 1_024];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| (400, "Bad Request", "read error"))?;
        if n == 0 {
            return Err((400, "Bad Request", "incomplete request"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HEADER_BYTES && find_header_end(&buf).is_none() {
            return Err((431, "Request Header Fields Too Large", "headers too large"));
        }
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| (400, "Bad Request", "non-utf8 headers"))?;
    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or((400, "Bad Request", "missing request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or((400, "Bad Request", "missing method"))?
        .to_owned();
    let raw_target = parts.next().ok_or((400, "Bad Request", "missing target"))?;
    let _version = parts
        .next()
        .ok_or((400, "Bad Request", "missing HTTP version"))?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_owned();

    let mut content_length: usize = 0;
    let mut seen_content_length = false;
    let mut auth_token: Option<String> = None;
    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            return Err((400, "Bad Request", "malformed header"));
        };
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err((400, "Bad Request", "transfer-encoding not supported"));
        } else if name.eq_ignore_ascii_case("content-length") {
            if seen_content_length {
                return Err((400, "Bad Request", "duplicate content-length header"));
            }
            seen_content_length = true;
            let len = val
                .parse::<usize>()
                .map_err(|_| (400, "Bad Request", "invalid content-length"))?;
            if len > MAX_BODY_BYTES {
                return Err((413, "Payload Too Large", "body exceeds 16 KiB limit"));
            }
            content_length = len;
        } else if name.eq_ignore_ascii_case("authorization") {
            if let Some(tok) = val.strip_prefix("Bearer ") {
                auth_token = Some(tok.trim().to_owned());
            }
        } else if name.eq_ignore_ascii_case("x-thunderwall-token") && auth_token.is_none() {
            auth_token = Some(val.to_owned());
        }
    }

    let body_start = header_end + 4;
    let already_read = &buf[body_start..];
    if already_read.len() > content_length {
        return Err((400, "Bad Request", "unexpected trailing body bytes"));
    }
    let mut body = Vec::with_capacity(content_length);
    body.extend_from_slice(already_read);
    while body.len() < content_length {
        let mut chunk = [0u8; 2_048];
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let n = stream
            .read(&mut chunk[..to_read])
            .await
            .map_err(|_| (400, "Bad Request", "body read error"))?;
        if n == 0 {
            return Err((400, "Bad Request", "truncated request body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(ParsedHttpRequest {
        method,
        path,
        auth_token,
        body,
    })
}

async fn handle_connection(
    mut stream: TcpStream,
    cfg: &WebhookConfig,
    allowlist: &IpAllowlist,
    client: &Arc<dyn ControlClient>,
) -> io::Result<()> {
    let req = match tokio::time::timeout(READ_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(req)) => req,
        Ok(Err((code, reason, msg))) => {
            return write_json_response(&mut stream, code, reason, &ErrorResponse { error: msg })
                .await;
        }
        Err(_) => {
            return write_json_response(
                &mut stream,
                408,
                "Request Timeout",
                &ErrorResponse {
                    error: "request timed out",
                },
            )
            .await;
        }
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/healthz") => {
            write_json_response(
                &mut stream,
                200,
                "OK",
                &serde_json::json!({ "status": "ok" }),
            )
            .await
        }
        ("POST", "/v1/ban") => handle_ban(&mut stream, cfg, allowlist, client, &req).await,
        _ => {
            write_json_response(
                &mut stream,
                404,
                "Not Found",
                &ErrorResponse { error: "not found" },
            )
            .await
        }
    }
}

#[expect(clippy::too_many_lines)]
async fn handle_ban(
    stream: &mut TcpStream,
    cfg: &WebhookConfig,
    allowlist: &IpAllowlist,
    client: &Arc<dyn ControlClient>,
    req: &ParsedHttpRequest,
) -> io::Result<()> {
    if let Some(expected) = cfg.token.as_deref()
        && !expected.is_empty()
    {
        let provided = req.auth_token.as_deref().unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            return write_json_response(
                stream,
                401,
                "Unauthorized",
                &ErrorResponse {
                    error: "invalid or missing webhook token",
                },
            )
            .await;
        }
    }

    let payload: BanRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(_) => {
            return write_json_response(
                stream,
                400,
                "Bad Request",
                &ErrorResponse {
                    error: "invalid JSON body",
                },
            )
            .await;
        }
    };

    let ttl_sec = match payload.ttl_sec {
        None => cfg.default_ttl_sec.min(cfg.max_ttl_sec),
        Some(0) => {
            return write_json_response(
                stream,
                400,
                "Bad Request",
                &ErrorResponse {
                    error: "ttl_sec must be >= 1",
                },
            )
            .await;
        }
        Some(v) => v.min(cfg.max_ttl_sec),
    };

    let raw_ip = payload
        .ip
        .as_deref()
        .or(payload.src_ip.as_deref())
        .or(payload.client_ip.as_deref());
    let (target, display_target) = match (raw_ip, payload.cidr.as_deref()) {
        (Some(ip_s), None) => {
            let Ok(ip) = ip_s.trim().parse::<IpAddr>() else {
                return write_json_response(
                    stream,
                    400,
                    "Bad Request",
                    &ErrorResponse {
                        error: "invalid IP address",
                    },
                )
                .await;
            };
            if allowlist.is_protected_ip(ip) {
                return write_json_response(
                    stream,
                    403,
                    "Forbidden",
                    &ErrorResponse {
                        error: "target IP is protected by allowlist",
                    },
                )
                .await;
            }
            (OverrideTargetKind::Ip(ip), ip.to_string())
        }
        (None, Some(cidr_s)) => {
            let trimmed = cidr_s.trim();
            if parse_cidr(trimmed).is_err() {
                return write_json_response(
                    stream,
                    400,
                    "Bad Request",
                    &ErrorResponse {
                        error: "invalid CIDR",
                    },
                )
                .await;
            }
            if allowlist.is_protected_cidr(trimmed).unwrap_or(true) {
                return write_json_response(
                    stream,
                    403,
                    "Forbidden",
                    &ErrorResponse {
                        error: "target CIDR overlaps allowlist",
                    },
                )
                .await;
            }
            (
                OverrideTargetKind::Cidr(trimmed.to_owned()),
                trimmed.to_owned(),
            )
        }
        _ => {
            return write_json_response(
                stream,
                400,
                "Bad Request",
                &ErrorResponse {
                    error: "provide exactly one of ip/src_ip/client_ip or cidr",
                },
            )
            .await;
        }
    };

    let source = payload.source.as_deref().unwrap_or("webhook");
    let reason_tag = payload.reason.as_deref().unwrap_or("l7-block");
    let full_reason = format!("tw-l2:webhook:{source}:{reason_tag}");

    match client
        .upsert_override(target, ttl_sec, payload.send_rst, full_reason)
        .await
    {
        Ok(receipt) if receipt.accepted => {
            println!(
                "L2_WEBHOOK_BAN target={display_target} source={source} reason={reason_tag} ttl={ttl_sec} override_id={}",
                receipt.override_id
            );
            let _ = std::io::Write::flush(&mut std::io::stdout());
            write_json_response(
                stream,
                200,
                "OK",
                &BanResponse {
                    accepted: true,
                    override_id: receipt.override_id,
                    expire_unix_sec: receipt.expire_unix_sec,
                },
            )
            .await
        }
        Ok(receipt) => {
            let msg = if receipt.error_detail.is_empty() {
                "override rejected"
            } else {
                receipt.error_detail.as_str()
            };
            write_json_response(stream, 502, "Bad Gateway", &ErrorResponse { error: msg }).await
        }
        Err(err) => {
            eprintln!("WARN L2_WEBHOOK_BAN target={display_target} err={err}");
            write_json_response(
                stream,
                502,
                "Bad Gateway",
                &ErrorResponse {
                    error: "upstream RPC error",
                },
            )
            .await
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_json_response<T: Serialize>(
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
