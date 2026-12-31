//! Bounded Prometheus `/metrics` and `/healthz` HTTP/1.1 exposition endpoint.

use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use crate::EngineState;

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
        "# HELP thunderwall_policy_generation Current active policy snapshot generation.\n\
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
        "# HELP thunderwall_worker_heartbeat_age_ms Milliseconds since last worker heartbeat.\n\
         # TYPE thunderwall_worker_heartbeat_age_ms gauge"
    );
    for w in &st.workers {
        let _ = writeln!(
            out,
            "thunderwall_worker_heartbeat_age_ms{{worker_id=\"{}\"}} {}",
            w.worker_id, w.last_heartbeat_age_ms
        );
    }

    let _ = writeln!(
        out,
        "# HELP thunderwall_worker_overloaded Whether worker backpressure flag is set.\n\
         # TYPE thunderwall_worker_overloaded gauge"
    );
    for w in &st.workers {
        let _ = writeln!(
            out,
            "thunderwall_worker_overloaded{{worker_id=\"{}\"}} {}",
            w.worker_id,
            u8::from(w.overloaded)
        );
    }

    let _ = writeln!(
        out,
        "# HELP thunderwall_worker_rx_packets_total Total packets received by worker.\n\
         # TYPE thunderwall_worker_rx_packets_total counter"
    );
    for w in &st.workers {
        let _ = writeln!(
            out,
            "thunderwall_worker_rx_packets_total{{worker_id=\"{}\"}} {}",
            w.worker_id, w.rx_packets
        );
    }

    let _ = writeln!(
        out,
        "# HELP thunderwall_worker_active_flows Live flows tracked in worker FlowSlab.\n\
         # TYPE thunderwall_worker_active_flows gauge"
    );
    for w in &st.workers {
        let _ = writeln!(
            out,
            "thunderwall_worker_active_flows{{worker_id=\"{}\"}} {}",
            w.worker_id, w.active_flows
        );
    }

    let _ = writeln!(
        out,
        "# HELP thunderwall_worker_stage2_flows Stage-2 deep inspection slots in use.\n\
         # TYPE thunderwall_worker_stage2_flows gauge"
    );
    for w in &st.workers {
        let _ = writeln!(
            out,
            "thunderwall_worker_stage2_flows{{worker_id=\"{}\"}} {}",
            w.worker_id, w.stage2_flows
        );
    }

    let _ = writeln!(
        out,
        "# HELP thunderwall_worker_dropped_low_prio_events_total Dropped low-priority telemetry events.\n\
         # TYPE thunderwall_worker_dropped_low_prio_events_total counter"
    );
    for w in &st.workers {
        let _ = writeln!(
            out,
            "thunderwall_worker_dropped_low_prio_events_total{{worker_id=\"{}\"}} {}",
            w.worker_id, w.dropped_low_prio_events
        );
    }

    let _ = writeln!(
        out,
        "# HELP thunderwall_worker_dropped_high_prio_events_total Dropped high-priority telemetry events.\n\
         # TYPE thunderwall_worker_dropped_high_prio_events_total counter"
    );
    for w in &st.workers {
        let _ = writeln!(
            out,
            "thunderwall_worker_dropped_high_prio_events_total{{worker_id=\"{}\"}} {}",
            w.worker_id, w.dropped_high_prio_events
        );
    }

    out
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await
}

async fn handle_metrics_conn(mut stream: TcpStream, state: Arc<EngineState>) {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let read_res = tokio::time::timeout(READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }
            if buf.len().saturating_add(n) > MAX_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "headers exceed 8 KiB",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(());
            }
        }
    })
    .await;

    let Ok(Ok(())) = read_res else {
        let _ = write_response(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            "bad request\n",
        )
        .await;
        return;
    };

    let Ok(text) = std::str::from_utf8(&buf) else {
        let _ = write_response(&mut stream, "400 Bad Request", "text/plain", "bad utf8\n").await;
        return;
    };
    let Some(req_line) = text.lines().next() else {
        let _ = write_response(&mut stream, "400 Bad Request", "text/plain", "empty\n").await;
        return;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        let _ = write_response(&mut stream, "400 Bad Request", "text/plain", "malformed\n").await;
        return;
    };
    let path = target.split('?').next().unwrap_or(target);

    if method != "GET" {
        let _ = write_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain",
            "method not allowed\n",
        )
        .await;
        return;
    }

    match path {
        "/metrics" => {
            let body = render_prometheus_metrics(&state);
            let _ = write_response(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &body,
            )
            .await;
        }
        "/healthz" => {
            let _ =
                write_response(&mut stream, "200 OK", "text/plain; charset=utf-8", "ok\n").await;
        }
        _ => {
            let _ = write_response(&mut stream, "404 Not Found", "text/plain", "not found\n").await;
        }
    }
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
