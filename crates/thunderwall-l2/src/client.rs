//! `ConnectRPC` client and auto-reconnecting telemetry escalation loop.

use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use buffa::EnumValue;
use connectrpc::client::{ClientConfig, Http2Connection, SharedHttp2Connection};
use connectrpc::http::Uri;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target as OverrideTarget;
use thunderwall_rpc::{
    Action, FirewallControlClient, FirewallTelemetryClient, FlowEventBatch, FlowOverrideRequest,
    TelemetrySubscribe,
};
use tokio::sync::watch;

use crate::escalator::{AutoEscalator, extract_verdict_signal};
use crate::heuristics::HeuristicEngine;

const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
const TELEMETRY_BATCH_SIZE: u32 = 64;

/// Target accepted by [`ControlClient::upsert_override`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverrideTargetKind {
    Ip(IpAddr),
    Cidr(String),
}

/// Receipt returned by [`ControlClient::upsert_override`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverrideResult {
    pub accepted: bool,
    pub override_id: u64,
    pub expire_unix_sec: u64,
    pub error_detail: String,
}

/// Boxed future alias keeping [`ControlClient`] object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstract `UpsertFlowOverride` control client shared by telemetry escalation and webhook bridge.
pub trait ControlClient: Send + Sync + std::fmt::Debug {
    /// Issues a TTL drop override to `ThunderWall` Core 0.
    fn upsert_override(
        &self,
        target: OverrideTargetKind,
        ttl_sec: u32,
        send_rst: bool,
        reason: String,
    ) -> BoxFuture<'_, Result<OverrideResult, String>>;
}

/// Transport endpoint for connecting to `thunderwall-loader --features rpc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcEndpoint {
    /// Local Unix domain socket (default).
    Uds(PathBuf),
    /// HTTP/2 cleartext URL (for loopback or trusted private links).
    Url(String),
}

/// Configuration for [`ConnectRpcClient`].
#[derive(Clone, Debug)]
pub struct RpcClientConfig {
    pub endpoint: RpcEndpoint,
    pub token: Option<String>,
}

#[derive(Debug)]
struct CachedConn {
    conn: Option<SharedHttp2Connection>,
    authority: Uri,
}

/// Reconnecting `ConnectRPC` client wrapping `FirewallControl` and `FirewallTelemetry`.
#[derive(Clone, Debug)]
pub struct ConnectRpcClient {
    cfg: RpcClientConfig,
    conn_state: Arc<Mutex<CachedConn>>,
}

impl ConnectRpcClient {
    /// Creates a client handle targeting `cfg.endpoint` (connects lazily on first call).
    ///
    /// # Errors
    /// Returns an error if `RpcEndpoint::Url` is not a valid HTTP URI.
    pub fn new(cfg: RpcClientConfig) -> Result<Self, String> {
        let authority: Uri = match &cfg.endpoint {
            RpcEndpoint::Uds(_) => "http://localhost"
                .parse()
                .map_err(|err| format!("invalid UDS authority URI: {err}"))?,
            RpcEndpoint::Url(url) => url
                .parse()
                .map_err(|err| format!("invalid --rpc-url '{url}': {err}"))?,
        };
        Ok(Self {
            cfg,
            conn_state: Arc::new(Mutex::new(CachedConn {
                conn: None,
                authority,
            })),
        })
    }

    fn client_config(&self) -> ClientConfig {
        let authority = self
            .conn_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .authority
            .clone();
        let mut cfg = ClientConfig::new(authority);
        if let Some(token) = &self.cfg.token {
            cfg = cfg.with_default_header("authorization", format!("Bearer {token}"));
        }
        cfg
    }

    async fn get_or_connect(&self) -> Result<SharedHttp2Connection, String> {
        if let Some(conn) = self
            .conn_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .conn
            .clone()
        {
            return Ok(conn);
        }
        let fresh = self.connect_fresh().await?;
        let mut guard = self
            .conn_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.conn = Some(fresh.clone());
        Ok(fresh)
    }

    fn invalidate_conn(&self) {
        self.conn_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .conn = None;
    }

    async fn connect_fresh(&self) -> Result<SharedHttp2Connection, String> {
        let authority = self
            .conn_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .authority
            .clone();
        let conn = match &self.cfg.endpoint {
            RpcEndpoint::Uds(path) => Http2Connection::connect_unix(path, authority)
                .await
                .map_err(|err| format!("connect UDS {}: {err}", path.display()))?,
            RpcEndpoint::Url(url) => Http2Connection::connect_plaintext(authority)
                .await
                .map_err(|err| format!("connect RPC URL {url}: {err}"))?,
        };
        Ok(conn.shared(32))
    }

    async fn send_override(
        &self,
        target: OverrideTargetKind,
        ttl_sec: u32,
        send_rst: bool,
        reason: String,
    ) -> Result<OverrideResult, String> {
        let rpc_target = match target {
            OverrideTargetKind::Ip(ip) => OverrideTarget::Ip(ip.to_string()),
            OverrideTargetKind::Cidr(cidr) => OverrideTarget::Cidr(cidr),
        };
        let req = FlowOverrideRequest {
            target: Some(rpc_target),
            action: EnumValue::Known(Action::ACTION_DROP),
            ttl_sec,
            send_rst,
            reason,
            ..FlowOverrideRequest::default()
        };

        let conn = self.get_or_connect().await?;
        let client = FirewallControlClient::new(conn, self.client_config());
        let resp = match client.upsert_flow_override(req.clone()).await {
            Ok(resp) => resp,
            Err(first_err) => {
                self.invalidate_conn();
                let retry_conn = self.connect_fresh().await?;
                {
                    let mut guard = self
                        .conn_state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    guard.conn = Some(retry_conn.clone());
                }
                let retry_client = FirewallControlClient::new(retry_conn, self.client_config());
                retry_client
                    .upsert_flow_override(req)
                    .await
                    .map_err(|retry_err| {
                        format!("UpsertFlowOverride failed: {first_err}; retry: {retry_err}")
                    })?
            }
        };
        let receipt = resp.into_owned();
        Ok(OverrideResult {
            accepted: receipt.accepted,
            override_id: receipt.override_id,
            expire_unix_sec: receipt.expire_unix_sec,
            error_detail: receipt.error_detail,
        })
    }

    async fn connect_telemetry_client(
        &self,
    ) -> Result<FirewallTelemetryClient<SharedHttp2Connection>, String> {
        let conn = self.connect_fresh().await?;
        Ok(FirewallTelemetryClient::new(conn, self.client_config()))
    }
}

impl ControlClient for ConnectRpcClient {
    fn upsert_override(
        &self,
        target: OverrideTargetKind,
        ttl_sec: u32,
        send_rst: bool,
        reason: String,
    ) -> BoxFuture<'_, Result<OverrideResult, String>> {
        Box::pin(self.send_override(target, ttl_sec, send_rst, reason))
    }
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Continuously consumes `StreamFlowEvents`, escalates qualifying offenders to L0 overrides,
/// and optionally runs Tier C cross-flow heuristics (subscribing with `include_allow_verdicts`
/// when `heuristics` is enabled).
///
/// Reconnects with bounded exponential backoff (`250ms -> 5s`) so loader hot restarts never kill
/// the sidecar loop.
#[expect(clippy::too_many_lines)]
pub async fn run_telemetry_loop(
    client: Arc<ConnectRpcClient>,
    mut escalator: AutoEscalator,
    mut heuristics: Option<HeuristicEngine>,
    mut shutdown: watch::Receiver<bool>,
) {
    let include_allow_verdicts = heuristics.as_ref().is_some_and(HeuristicEngine::is_enabled);
    let mut backoff = INITIAL_BACKOFF;
    loop {
        if *shutdown.borrow() {
            return;
        }
        let stream_res = tokio::select! {
            res = async {
                let tel = client.connect_telemetry_client().await?;
                tel.stream_flow_events(TelemetrySubscribe {
                    include_allow_verdicts,
                    include_interim_updates: false,
                    include_summaries: false,
                    max_batch_size: TELEMETRY_BATCH_SIZE,
                    ..TelemetrySubscribe::default()
                })
                .await
                .map_err(|err| format!("StreamFlowEvents subscribe failed: {err}"))
            } => res,
            _ = shutdown.changed() => return,
        };
        let mut stream = match stream_res {
            Ok(s) => {
                backoff = INITIAL_BACKOFF;
                s
            }
            Err(err) => {
                tracing::warn!(
                    target: "thunderwall_l2::client",
                    error = %err,
                    retry_ms = backoff.as_millis(),
                    "L2_TELEMETRY subscribe failed"
                );
                tokio::select! {
                    () = tokio::time::sleep(backoff) => {}
                    _ = shutdown.changed() => return,
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };

        loop {
            let next_msg = tokio::select! {
                msg = stream.message::<FlowEventBatch>() => msg,
                _ = shutdown.changed() => return,
            };
            let maybe_batch = match next_msg {
                Ok(Some(msg)) => msg.to_owned_message(),
                Ok(None) => {
                    tracing::warn!(
                        target: "thunderwall_l2::client",
                        "L2_TELEMETRY stream closed; reconnecting"
                    );
                    break;
                }
                Err(err) => {
                    tracing::warn!(
                        target: "thunderwall_l2::client",
                        error = %err,
                        "L2_TELEMETRY recv error; reconnecting"
                    );
                    break;
                }
            };

            let now_sec = now_unix_sec();
            for event in &maybe_batch.events {
                if let Some(signal) = extract_verdict_signal(event)
                    && let Some(action) = escalator.observe(signal, now_sec)
                {
                    let reason_text = format!("tw-l2:auto:{}", action.reason);
                    match client
                        .upsert_override(
                            OverrideTargetKind::Ip(action.ip),
                            action.ttl_sec,
                            action.send_rst,
                            reason_text,
                        )
                        .await
                    {
                        Ok(receipt) => {
                            tracing::info!(
                                target: "thunderwall_l2::client",
                                ip = %action.ip,
                                ttl = action.ttl_sec,
                                score = action.score,
                                reason = %action.reason,
                                accepted = receipt.accepted,
                                override_id = receipt.override_id,
                                "L2_ESCALATE"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                target: "thunderwall_l2::client",
                                ip = %action.ip,
                                error = %err,
                                "L2_ESCALATE failed"
                            );
                        }
                    }
                }
                if let Some(engine) = heuristics.as_mut() {
                    for action in engine.observe_event(event, now_sec) {
                        if action.shadow_only {
                            tracing::info!(
                                target: "thunderwall_l2::client",
                                kind = action.kind.as_str(),
                                ip = %action.ip,
                                action = "shadow",
                                reason = %action.reason,
                                "L2_HEURISTIC_ALERT"
                            );
                            continue;
                        }
                        let reason_text =
                            format!("tw-l2:heuristic:{}:{}", action.kind.as_str(), action.reason);
                        match client
                            .upsert_override(
                                OverrideTargetKind::Ip(action.ip),
                                action.ttl_sec,
                                action.send_rst,
                                reason_text,
                            )
                            .await
                        {
                            Ok(receipt) => {
                                tracing::info!(
                                    target: "thunderwall_l2::client",
                                    kind = action.kind.as_str(),
                                    ip = %action.ip,
                                    ttl = action.ttl_sec,
                                    action = "escalate",
                                    reason = %action.reason,
                                    accepted = receipt.accepted,
                                    override_id = receipt.override_id,
                                    "L2_HEURISTIC_ESCALATE"
                                );
                            }
                            Err(err) => {
                                tracing::warn!(
                                    target: "thunderwall_l2::client",
                                    kind = action.kind.as_str(),
                                    ip = %action.ip,
                                    error = %err,
                                    "L2_HEURISTIC_ESCALATE failed"
                                );
                            }
                        }
                    }
                }
            }
        }

        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            _ = shutdown.changed() => return,
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}
