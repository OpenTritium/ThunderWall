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
use thunderwall_api::OverrideTtl;
use thunderwall_common::IpCidr;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target as OverrideTarget;
use thunderwall_rpc::{
    Action, FirewallControlClient, FirewallTelemetryClient, FlowEventBatch, FlowOverrideRequest,
    TelemetrySubscribe,
};
use tokio::sync::{mpsc, watch};

use crate::escalator::{AutoEscalator, extract_verdict_signal};
use crate::heuristics::{HeuristicEngine, HeuristicKind};

const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
const TELEMETRY_BATCH_SIZE: u32 = 64;
const DISPATCH_QUEUE_CAP: usize = 256;
const DISPATCH_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Target accepted by [`ControlClient::upsert_override`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OverrideTargetKind {
    Ip(IpAddr),
    Cidr(IpCidr),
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
        ttl: OverrideTtl,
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
        ttl: OverrideTtl,
        send_rst: bool,
        reason: String,
    ) -> Result<OverrideResult, String> {
        let rpc_target = match target {
            OverrideTargetKind::Ip(ip) => OverrideTarget::Ip(ip.to_string()),
            OverrideTargetKind::Cidr(cidr) => OverrideTarget::Cidr(cidr.to_string()),
        };
        let req = FlowOverrideRequest {
            target: Some(rpc_target),
            action: EnumValue::Known(Action::ACTION_DROP),
            ttl_sec: ttl.get(),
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
        ttl: OverrideTtl,
        send_rst: bool,
        reason: String,
    ) -> BoxFuture<'_, Result<OverrideResult, String>> {
        Box::pin(self.send_override(target, ttl, send_rst, reason))
    }
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug)]
enum DispatchJob {
    Escalate {
        ip: IpAddr,
        ttl_sec: u32,
        send_rst: bool,
        score: u32,
        reason: String,
    },
    Heuristic {
        kind: HeuristicKind,
        ip: IpAddr,
        ttl_sec: u32,
        send_rst: bool,
        reason: String,
    },
}

fn spawn_override_dispatcher(
    client: Arc<dyn ControlClient>,
    capacity: usize,
) -> (mpsc::Sender<DispatchJob>, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<DispatchJob>(capacity);
    let handle = tokio::spawn(async move {
        while let Some(job) = rx.recv().await {
            dispatch_job(client.as_ref(), job).await;
        }
    });
    (tx, handle)
}

async fn send_validated_override(
    client: &dyn ControlClient,
    ip: IpAddr,
    ttl_sec: u32,
    send_rst: bool,
    reason: String,
) -> Result<OverrideResult, String> {
    let ttl = OverrideTtl::new(ttl_sec).map_err(|err| err.to_string())?;
    client
        .upsert_override(OverrideTargetKind::Ip(ip), ttl, send_rst, reason)
        .await
}

async fn dispatch_job(client: &dyn ControlClient, job: DispatchJob) {
    match job {
        DispatchJob::Escalate {
            ip,
            ttl_sec,
            send_rst,
            score,
            reason,
        } => {
            let reason_text = format!("tw-l2:auto:{reason}");
            match send_validated_override(client, ip, ttl_sec, send_rst, reason_text).await {
                Ok(receipt) => {
                    tracing::info!(
                        target: "thunderwall_l2::client",
                        ip = %ip,
                        ttl = ttl_sec,
                        score = score,
                        reason = %reason,
                        accepted = receipt.accepted,
                        override_id = receipt.override_id,
                        "L2_ESCALATE"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        target: "thunderwall_l2::client",
                        ip = %ip,
                        error = %err,
                        "L2_ESCALATE failed"
                    );
                }
            }
        }
        DispatchJob::Heuristic {
            kind,
            ip,
            ttl_sec,
            send_rst,
            reason,
        } => {
            let reason_text = format!("tw-l2:heuristic:{}:{reason}", kind.as_str());
            match send_validated_override(client, ip, ttl_sec, send_rst, reason_text).await {
                Ok(receipt) => {
                    tracing::info!(
                        target: "thunderwall_l2::client",
                        kind = kind.as_str(),
                        ip = %ip,
                        ttl = ttl_sec,
                        action = "escalate",
                        reason = %reason,
                        accepted = receipt.accepted,
                        override_id = receipt.override_id,
                        "L2_HEURISTIC_ESCALATE"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        target: "thunderwall_l2::client",
                        kind = kind.as_str(),
                        ip = %ip,
                        error = %err,
                        "L2_HEURISTIC_ESCALATE failed"
                    );
                }
            }
        }
    }
}

fn enqueue_dispatch_job(tx: &mpsc::Sender<DispatchJob>, job: DispatchJob) {
    match tx.try_send(job) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(dropped_job)) => match dropped_job {
            DispatchJob::Escalate {
                ip,
                ttl_sec,
                score,
                reason,
                ..
            } => {
                tracing::warn!(
                    target: "thunderwall_l2::client",
                    kind = "escalate",
                    ip = %ip,
                    ttl = ttl_sec,
                    score = score,
                    reason = %reason,
                    "L2_DISPATCH_DROPPED"
                );
            }
            DispatchJob::Heuristic {
                kind,
                ip,
                ttl_sec,
                reason,
                ..
            } => {
                tracing::warn!(
                    target: "thunderwall_l2::client",
                    kind = kind.as_str(),
                    ip = %ip,
                    ttl = ttl_sec,
                    reason = %reason,
                    "L2_DISPATCH_DROPPED"
                );
            }
        },
        Err(mpsc::error::TrySendError::Closed(dropped_job)) => match dropped_job {
            DispatchJob::Escalate { ip, reason, .. } => {
                tracing::warn!(
                    target: "thunderwall_l2::client",
                    kind = "escalate",
                    ip = %ip,
                    reason = %reason,
                    "L2_DISPATCH_CLOSED"
                );
            }
            DispatchJob::Heuristic {
                kind, ip, reason, ..
            } => {
                tracing::warn!(
                    target: "thunderwall_l2::client",
                    kind = kind.as_str(),
                    ip = %ip,
                    reason = %reason,
                    "L2_DISPATCH_CLOSED"
                );
            }
        },
    }
}

async fn shutdown_dispatcher(tx: mpsc::Sender<DispatchJob>, handle: tokio::task::JoinHandle<()>) {
    drop(tx);
    let abort_handle = handle.abort_handle();
    match tokio::time::timeout(DISPATCH_SHUTDOWN_TIMEOUT, handle).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::warn!(
                target: "thunderwall_l2::client",
                error = %err,
                "L2_DISPATCH task terminated abnormally during shutdown"
            );
        }
        Err(_) => {
            abort_handle.abort();
            tracing::warn!(
                target: "thunderwall_l2::client",
                timeout_ms = DISPATCH_SHUTDOWN_TIMEOUT.as_millis(),
                "L2_DISPATCH shutdown timed out; aborting dispatcher"
            );
        }
    }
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
    if *shutdown.borrow() {
        return;
    }
    let dispatch_client: Arc<ConnectRpcClient> = Arc::clone(&client);
    let (dispatch_tx, dispatch_handle) =
        spawn_override_dispatcher(dispatch_client, DISPATCH_QUEUE_CAP);

    let include_allow_verdicts = heuristics.as_ref().is_some_and(HeuristicEngine::is_enabled);
    let mut backoff = INITIAL_BACKOFF;
    'outer: loop {
        if *shutdown.borrow() {
            break 'outer;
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
            _ = shutdown.changed() => break 'outer,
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
                    _ = shutdown.changed() => break 'outer,
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };

        loop {
            let next_msg = tokio::select! {
                msg = stream.message::<FlowEventBatch>() => msg,
                _ = shutdown.changed() => break 'outer,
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
                    enqueue_dispatch_job(
                        &dispatch_tx,
                        DispatchJob::Escalate {
                            ip: action.ip,
                            ttl_sec: action.ttl_sec,
                            send_rst: action.send_rst,
                            score: action.score,
                            reason: action.reason,
                        },
                    );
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
                        enqueue_dispatch_job(
                            &dispatch_tx,
                            DispatchJob::Heuristic {
                                kind: action.kind,
                                ip: action.ip,
                                ttl_sec: action.ttl_sec,
                                send_rst: action.send_rst,
                                reason: action.reason,
                            },
                        );
                    }
                }
            }
        }

        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            _ = shutdown.changed() => break 'outer,
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }

    shutdown_dispatcher(dispatch_tx, dispatch_handle).await;
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::oneshot;

    use super::*;

    #[derive(Debug)]
    struct BlockingControlClient {
        first_started: Mutex<Option<oneshot::Sender<()>>>,
        first_release: Mutex<Option<oneshot::Receiver<()>>>,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        seen: Mutex<Vec<(OverrideTargetKind, OverrideTtl, bool, String)>>,
    }

    impl BlockingControlClient {
        fn new() -> (Self, oneshot::Receiver<()>, oneshot::Sender<()>) {
            let (started_tx, started_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            (
                Self {
                    first_started: Mutex::new(Some(started_tx)),
                    first_release: Mutex::new(Some(release_rx)),
                    in_flight: AtomicUsize::new(0),
                    max_in_flight: AtomicUsize::new(0),
                    seen: Mutex::new(Vec::new()),
                },
                started_rx,
                release_tx,
            )
        }
    }

    impl ControlClient for BlockingControlClient {
        fn upsert_override(
            &self,
            target: OverrideTargetKind,
            ttl: OverrideTtl,
            send_rst: bool,
            reason: String,
        ) -> BoxFuture<'_, Result<OverrideResult, String>> {
            let started_tx = self
                .first_started
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let release_rx = self
                .first_release
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();

            Box::pin(async move {
                let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_in_flight.fetch_max(current, Ordering::SeqCst);

                if let Some(tx) = started_tx {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_rx {
                    let _ = rx.await;
                }

                self.seen
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((target, ttl, send_rst, reason));
                self.in_flight.fetch_sub(1, Ordering::SeqCst);

                Ok(OverrideResult {
                    accepted: true,
                    override_id: 7,
                    expire_unix_sec: 123,
                    error_detail: String::new(),
                })
            })
        }
    }

    fn sample_escalate(octet: u8) -> DispatchJob {
        DispatchJob::Escalate {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet)),
            ttl_sec: 120,
            send_rst: true,
            score: 10,
            reason: format!("burst-{octet}"),
        }
    }

    #[tokio::test]
    async fn dispatcher_queues_up_to_capacity_and_drops_overflow_when_blocked() {
        let cap = 4;
        let (mock, started_rx, release_tx) = BlockingControlClient::new();
        let mock = Arc::new(mock);
        let mock_clone = Arc::clone(&mock);
        let (tx, handle) = spawn_override_dispatcher(mock_clone, cap);

        // Send job 0 and wait until the dispatcher is blocked inside upsert_override.
        tx.try_send(sample_escalate(1)).expect("send job 0");
        tokio::time::timeout(Duration::from_secs(1), started_rx)
            .await
            .expect("dispatcher did not start job 0")
            .expect("started sender dropped");

        // While job 0 is blocked, exactly `cap` more jobs must enqueue without stalling.
        for i in 0..cap {
            let job = if i == 0 {
                DispatchJob::Heuristic {
                    kind: HeuristicKind::DnsTunnel,
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                    ttl_sec: 300,
                    send_rst: false,
                    reason: "hll-spike".to_owned(),
                }
            } else {
                sample_escalate(u8::try_from(i + 2).expect("small index"))
            };
            tx.try_send(job)
                .expect("try_send should succeed while queue has capacity");
        }

        // Once the queue is full, overflow must fail immediately with TrySendError::Full.
        let overflow = tx.try_send(sample_escalate(99));
        assert!(
            matches!(
                overflow,
                Err(mpsc::error::TrySendError::Full(DispatchJob::Escalate {
                    score: 10,
                    ..
                }))
            ),
            "expected TrySendError::Full on overflow, got {overflow:?}"
        );
        // Helper path must also drop cleanly without blocking or panicking.
        enqueue_dispatch_job(&tx, sample_escalate(100));

        // Release job 0 and verify all queued jobs drain sequentially in order.
        let _ = release_tx.send(());
        drop(tx);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("dispatcher did not drain after release")
            .expect("dispatcher task panicked");

        assert_eq!(mock.max_in_flight.load(Ordering::SeqCst), 1);
        let seen = mock.seen.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(seen.len(), 1 + cap);
        assert_eq!(seen[0].3, "tw-l2:auto:burst-1");
        assert_eq!(seen[1].3, "tw-l2:heuristic:dns_tunnel:hll-spike");
        assert_eq!(
            seen[1].0,
            OverrideTargetKind::Ip("203.0.113.9".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn dispatcher_handles_closed_channel_and_bounds_shutdown_timeout() {
        let (closed_tx, closed_rx) = mpsc::channel::<DispatchJob>(1);
        drop(closed_rx);
        enqueue_dispatch_job(&closed_tx, sample_escalate(5));

        let (mock, started_rx, _held_release_tx) = BlockingControlClient::new();
        let client: Arc<dyn ControlClient> = Arc::new(mock);
        let (tx, handle) = spawn_override_dispatcher(client, 4);
        tx.try_send(sample_escalate(1)).expect("send blocked job");
        tokio::time::timeout(Duration::from_secs(1), started_rx)
            .await
            .expect("dispatcher did not enter blocked call")
            .expect("started sender dropped");

        let start = tokio::time::Instant::now();
        tokio::time::timeout(
            DISPATCH_SHUTDOWN_TIMEOUT + Duration::from_secs(2),
            shutdown_dispatcher(tx, handle),
        )
        .await
        .expect("shutdown_dispatcher hung instead of timing out");
        assert!(
            start.elapsed() >= DISPATCH_SHUTDOWN_TIMEOUT.saturating_sub(Duration::from_millis(50))
        );
    }
}
