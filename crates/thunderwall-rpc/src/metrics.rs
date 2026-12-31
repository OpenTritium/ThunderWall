//! Bounded Prometheus `/metrics` and `/healthz` HTTP/1.1 exposition endpoint.

use std::convert::Infallible;
use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use crate::{EngineState, WorkerStatus};

const MAX_HEADER_BYTES: usize = 8 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_CONNS: usize = 32;

/// Bind configuration for the Prometheus metrics listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetricsConfig {
    pub bind: SocketAddr,
    pub unsafe_allow_non_loopback: bool,
}

impl MetricsConfig {
    /// Rejects non-loopback binds unless `unsafe_allow_non_loopback` is explicitly set.
    ///
    /// # Errors
    /// Returns an error describing the unsafe non-loopback bind.
    pub fn validate(&self) -> Result<(), String> {
        if !self.unsafe_allow_non_loopback && !self.bind.ip().is_loopback() {
            return Err(format!(
                "refusing plaintext metrics bind on non-loopback address {}; \
                 pass --unsafe-allow-metrics-non-loopback to override",
                self.bind
            ));
        }
        Ok(())
    }
}

fn escape_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// Renders `state` as Prometheus text exposition format (`0.0.4`).
#[expect(clippy::too_many_lines)]
pub fn render_prometheus_metrics(state: &EngineState) -> String {
    let st = state.status_snapshot();
    let version = escape_label_value(&st.engine_version);
    let mut out = String::with_capacity(2048);

    let _ = writeln!(
        out,
        "# HELP thunderwall_build_info Build version metadata.\n\
         # TYPE thunderwall_build_info gauge\n\
         thunderwall_build_info{{version=\"{version}\"}} 1"
    );
    let _ = writeln!(
        out,
        "# HELP thunderwall_policy_generation Accepted RPC policy publications since startup.\n\
         # TYPE thunderwall_policy_generation gauge\n\
         thunderwall_policy_generation {}",
        st.policy_generation
    );
    let _ = writeln!(
        out,
        "# HELP thunderwall_policy_rules Number of compiled rules in active snapshot.\n\
         # TYPE thunderwall_policy_rules gauge\n\
         thunderwall_policy_rules {}",
        state.active_rule_count()
    );
    let _ = writeln!(
        out,
        "# HELP thunderwall_engine_degraded Whether engine health is degraded (0 or 1).\n\
         # TYPE thunderwall_engine_degraded gauge\n\
         thunderwall_engine_degraded {}",
        u8::from(st.degraded)
    );
    let _ = writeln!(
        out,
        "# HELP thunderwall_process_resident_memory_bytes Resident set size in bytes.\n\
         # TYPE thunderwall_process_resident_memory_bytes gauge\n\
         thunderwall_process_resident_memory_bytes {}",
        st.rss_bytes
    );
    let _ = writeln!(
        out,
        "# HELP thunderwall_active_overrides Active flow overrides stored in control state.\n\
         # TYPE thunderwall_active_overrides gauge\n\
         thunderwall_active_overrides {}",
        st.active_overrides
    );
    let _ = writeln!(
        out,
        "# HELP thunderwall_dataset_revision Monotonic dataset revision applied by control plane.\n\
         # TYPE thunderwall_dataset_revision gauge\n\
         thunderwall_dataset_revision {}",
        st.dataset_revision
    );
    let _ = writeln!(
        out,
        "# HELP thunderwall_telemetry_subscribers Active StreamFlowEvents subscribers.\n\
         # TYPE thunderwall_telemetry_subscribers gauge\n\
         thunderwall_telemetry_subscribers {}",
        state.subscriber_count()
    );
    let _ = writeln!(
        out,
        "# HELP thunderwall_tls_cert_generation Generation of active server TLS credentials.\n\
         # TYPE thunderwall_tls_cert_generation gauge\n\
         thunderwall_tls_cert_generation {}",
        state.tls_cert_generation()
    );
    let _ = writeln!(
        out,
        "# HELP thunderwall_tls_cert_reload_total Successful hot reloads of server TLS credentials.\n\
         # TYPE thunderwall_tls_cert_reload_total counter\n\
         thunderwall_tls_cert_reload_total {}",
        state.tls_cert_reload_total()
    );
    let _ = writeln!(
        out,
        "# HELP thunderwall_reverse_tunnel_connected Whether outbound reverse RPC tunnel is connected.\n\
         # TYPE thunderwall_reverse_tunnel_connected gauge\n\
         thunderwall_reverse_tunnel_connected {}",
        state.reverse_tunnel_connected()
    );
    let _ = writeln!(
        out,
        "# HELP thunderwall_reverse_tunnel_reconnects_total Total outbound reverse RPC reconnects.\n\
         # TYPE thunderwall_reverse_tunnel_reconnects_total counter\n\
         thunderwall_reverse_tunnel_reconnects_total {}",
        state.reverse_tunnel_reconnects()
    );

    let _ = writeln!(
        out,
        "# HELP thunderwall_snapshot_generation Last committed inspection generation.\n# TYPE thunderwall_snapshot_generation gauge\nthunderwall_snapshot_generation {}",
        st.snapshot_generation
    );
    if let Some(stats) = st.flow_stats.as_option() {
        for (metric, kind, help, value) in [
            (
                "tracked",
                "gauge",
                "Tracked XDP flow counters.",
                stats.tracked,
            ),
            (
                "overflow_total",
                "counter",
                "Samples skipped at capacity.",
                stats.overflow,
            ),
            (
                "scan_errors_total",
                "counter",
                "Failed or incomplete statistics scans.",
                stats.scan_errors,
            ),
            (
                "reaped_total",
                "counter",
                "Tracking slots reclaimed after complete scans.",
                stats.reaped,
            ),
            (
                "last_scan_microseconds",
                "gauge",
                "Time spent on the last statistics scan.",
                stats.last_scan_us,
            ),
            (
                "dropped_events_total",
                "counter",
                "Dropped statistics events.",
                stats.dropped_events,
            ),
        ] {
            let _ = writeln!(
                out,
                "# HELP thunderwall_stats_{metric} {help}\n# TYPE thunderwall_stats_{metric} {kind}\nthunderwall_stats_{metric} {value}"
            );
        }
    }

    macro_rules! worker_metric {
        ($name:literal,$kind:literal,$help:literal,$value:expr) => {{
            let _ = writeln!(
                out,
                concat!(
                    "# HELP thunderwall_worker_",
                    $name,
                    " ",
                    $help,
                    "\n# TYPE thunderwall_worker_",
                    $name,
                    " ",
                    $kind
                )
            );
            for w in &st.workers {
                let _ = writeln!(
                    out,
                    concat!("thunderwall_worker_", $name, "{{worker_id=\"{}\"}} {}"),
                    w.worker_id,
                    ($value)(w)
                );
            }
        }};
    }
    worker_metric!(
        "heartbeat_age_ms",
        "gauge",
        "Milliseconds since last heartbeat.",
        |w: &WorkerStatus| w.last_heartbeat_age_ms
    );
    worker_metric!(
        "overloaded",
        "gauge",
        "Worker overload state.",
        |w: &WorkerStatus| u8::from(w.overloaded)
    );
    worker_metric!(
        "rx_packets_total",
        "counter",
        "Received packets.",
        |w: &WorkerStatus| w.rx_packets
    );
    worker_metric!(
        "tx_packets_total",
        "counter",
        "Submitted forwarded frames or accepted NFQUEUE packets.",
        |w: &WorkerStatus| w.tx_packets
    );
    worker_metric!(
        "drop_packets_total",
        "counter",
        "Discarded packets including unsuccessful inline submissions.",
        |w: &WorkerStatus| w.drop_packets
    );
    worker_metric!(
        "verdict_errors_total",
        "counter",
        "Failed NFQUEUE verdict submissions.",
        |w: &WorkerStatus| w.verdict_errors
    );
    worker_metric!(
        "tx_errors_total",
        "counter",
        "Failed AF_XDP data submissions or invalid completions.",
        |w: &WorkerStatus| w.tx_errors
    );
    worker_metric!(
        "offload_errors_total",
        "counter",
        "Failed writes of newly decided fast-path entries.",
        |w: &WorkerStatus| w.offload_errors
    );
    worker_metric!(
        "rst_requested_total",
        "counter",
        "NFQUEUE reset requests submitted to nftables.",
        |w: &WorkerStatus| w.rst_requested
    );
    worker_metric!(
        "rst_submitted_total",
        "counter",
        "Reset frames submitted to AF_XDP.",
        |w: &WorkerStatus| w.rst_submitted
    );
    worker_metric!(
        "fragments_buffered_total",
        "counter",
        "Input fragments retained for additional reassembly.",
        |w: &WorkerStatus| w.fragments_buffered
    );
    worker_metric!(
        "fragment_drops_total",
        "counter",
        "Fragment queue errors, rejections and expired datagrams.",
        |w: &WorkerStatus| w.fragment_drops
    );
    worker_metric!(
        "active_flows",
        "gauge",
        "LRU entries including cached decisions.",
        |w: &WorkerStatus| w.active_flows
    );
    worker_metric!(
        "stage2_flows",
        "gauge",
        "Deep inspection slots in use.",
        |w: &WorkerStatus| w.stage2_flows
    );
    worker_metric!(
        "snapshot_generation",
        "gauge",
        "Installed inspection generation.",
        |w: &WorkerStatus| w.snapshot_generation
    );
    worker_metric!(
        "pending_allows",
        "gauge",
        "Allows awaiting peer confirmation or TX completion.",
        |w: &WorkerStatus| w.pending_allows
    );
    worker_metric!(
        "reassembly_pages",
        "gauge",
        "TCP reassembly pages in use.",
        |w: &WorkerStatus| w.reassembly_pages
    );
    worker_metric!(
        "dropped_low_prio_events_total",
        "counter",
        "Dropped low-priority events.",
        |w: &WorkerStatus| w.dropped_low_prio_events
    );
    worker_metric!(
        "dropped_high_prio_events_total",
        "counter",
        "Dropped high-priority events.",
        |w: &WorkerStatus| w.dropped_high_prio_events
    );

    out
}

fn text_response(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body.into()));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    resp
}

fn handle_metrics_request(req: &Request<Incoming>, state: &EngineState) -> Response<Full<Bytes>> {
    if req.method() != Method::GET {
        return text_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain",
            "method not allowed\n",
        );
    }

    match req.uri().path() {
        "/metrics" => text_response(
            StatusCode::OK,
            "text/plain; version=0.0.4; charset=utf-8",
            render_prometheus_metrics(state),
        ),
        "/healthz" => text_response(StatusCode::OK, "text/plain; charset=utf-8", "ok\n"),
        _ => text_response(StatusCode::NOT_FOUND, "text/plain", "not found\n"),
    }
}

async fn handle_metrics_conn(stream: TcpStream, state: Arc<EngineState>) {
    let service = service_fn(move |req: Request<Incoming>| {
        let state = Arc::clone(&state);
        async move { Ok::<_, Infallible>(handle_metrics_request(&req, &state)) }
    });
    let _ = http1::Builder::new()
        .max_buf_size(MAX_HEADER_BYTES)
        .header_read_timeout(READ_TIMEOUT)
        .timer(TokioTimer::new())
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

/// Serves Prometheus `/metrics` and `/healthz` on a pre-bound `listener` until `shutdown` fires.
///
/// # Errors
/// Returns an I/O error on fatal listener accept failures.
pub async fn serve_metrics_listener<F>(
    listener: TcpListener,
    state: Arc<EngineState>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let (sd_tx, mut sd_rx) = watch::channel(false);
    let sd_task = tokio::spawn(async move {
        shutdown.await;
        let _ = sd_tx.send(true);
    });

    let res = loop {
        tokio::select! {
            changed = sd_rx.changed() => {
                if changed.is_err() || *sd_rx.borrow() {
                    break Ok(());
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            continue;
                        };
                        let conn_state = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_metrics_conn(stream, conn_state).await;
                        });
                    }
                    Err(err) => break Err(err),
                }
            }
        }
    };

    sd_task.abort();
    res
}

/// Validates `cfg`, binds TCP listener, and serves Prometheus `/metrics` until `shutdown` fires.
///
/// # Errors
/// Returns an error if `cfg` refuses a non-loopback bind, binding fails, or accept fails.
pub async fn serve_metrics<F>(
    cfg: MetricsConfig,
    state: Arc<EngineState>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    cfg.validate()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    let listener = TcpListener::bind(cfg.bind).await?;
    serve_metrics_listener(listener, state, shutdown).await
}
