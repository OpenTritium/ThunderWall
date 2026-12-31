//! `ConnectRPC` router builders and Unix domain socket listener transport.

use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use connectrpc::http::Uri;
use connectrpc::{Router, Server};
use hyper_util::rt::TokioIo;
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, watch};

use crate::service::ThunderwallRpcService;
use crate::state::EngineState;
use crate::{FirewallControlExt, FirewallTelemetryExt};

const MAX_CONCURRENT_CONNS: usize = 128;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Builds a `ConnectRPC` [`Router`] serving both `FirewallControl` and `FirewallTelemetry`
/// from the supplied service handler.
pub fn build_router_for_service(service: ThunderwallRpcService) -> Router {
    let svc = Arc::new(service);
    let router = FirewallControlExt::register(Arc::clone(&svc), Router::new());
    FirewallTelemetryExt::register(svc, router)
}

/// Builds a `ConnectRPC` [`Router`] serving both `FirewallControl` and `FirewallTelemetry`.
pub fn build_router(state: Arc<EngineState>) -> Router {
    build_router_for_service(ThunderwallRpcService::new(state))
}

/// Serves `router` over a Unix domain socket until `shutdown` resolves.
///
/// Sets mode `0o600` on the socket on Unix platforms and removes the socket file on exit.
///
/// # Errors
/// Returns an error if binding the Unix socket, updating permissions, or accepting connections fails.
pub async fn serve_uds<F>(socket_path: &Path, router: Router, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let server = Server::new(router);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let shutdown_task = tokio::spawn(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    });

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let mut accept_shutdown = shutdown_rx.clone();
    let result = loop {
        tokio::select! {
            res = accept_shutdown.changed() => {
                if res.is_err() || *accept_shutdown.borrow() {
                    break Ok(());
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            tracing::warn!(
                                max_conns = MAX_CONCURRENT_CONNS,
                                "RPC_UDS max concurrent connections reached; dropping connection"
                            );
                            continue;
                        };
                        let mut conn_shutdown = shutdown_rx.clone();
                        let fut = server.serve_connection(
                            stream,
                            connectrpc::ConnectionInfo::new(),
                            async move {
                                if !*conn_shutdown.borrow() {
                                    let _ = conn_shutdown.changed().await;
                                }
                            },
                        );
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = fut.await;
                        });
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            retry_ms = ACCEPT_ERROR_BACKOFF.as_millis(),
                            "RPC_UDS accept failed; retrying"
                        );
                        tokio::select! {
                            res = accept_shutdown.changed() => {
                                if res.is_err() || *accept_shutdown.borrow() {
                                    break Ok(());
                                }
                            }
                            () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                        }
                    }
                }
            }
        }
    };

    shutdown_task.abort();
    let _ = std::fs::remove_file(socket_path);
    result
}

/// Wraps an already-established async stream as a one-shot `tower::Service<Uri>` connector.
pub fn one_shot_connector<S>(
    stream: S,
) -> impl tower::Service<
    Uri,
    Response = TokioIo<S>,
    Error = io::Error,
    Future = std::future::Ready<Result<TokioIo<S>, io::Error>>,
> + Send
+ 'static
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let slot = Arc::new(Mutex::new(Some(stream)));
    tower::service_fn(move |_uri: Uri| {
        let taken = slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .map(TokioIo::new)
            .ok_or_else(|| io::Error::other("one-shot stream already consumed"));
        std::future::ready(taken)
    })
}
