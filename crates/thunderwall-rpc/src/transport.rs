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
/// Returns an error if binding the Unix socket or updating permissions fails.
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

    serve_connections(
        "uds",
        shutdown_rx,
        || listener.accept(),
        |stream, _, stop| server.serve_connection(stream, connectrpc::ConnectionInfo::new(), until_shutdown(stop)),
    )
    .await;

    shutdown_task.abort();
    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

/// A closed sender also stops the connection, including when the listener task is cancelled.
pub(super) async fn until_shutdown(mut signal: watch::Receiver<bool>) {
    let _ = signal.wait_for(|&stop| stop).await;
}

/// Limits the whole connection lifetime (including a TLS handshake), and keeps shutdown
/// responsive even when the OS repeatedly refuses to accept new connections.
pub(super) async fn serve_connections<S, P, A, F>(
    transport: &'static str, shutdown: watch::Receiver<bool>, accept: impl Fn() -> A,
    serve: impl Fn(S, P, watch::Receiver<bool>) -> F,
) where
    P: std::fmt::Debug,
    A: Future<Output = io::Result<(S, P)>>,
    F: Future + Send + 'static,
{
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let stop = until_shutdown(shutdown.clone());
    tokio::pin!(stop);
    loop {
        let accepted = tokio::select! {
            () = &mut stop => break,
            result = accept() => result,
        };
        let (stream, peer) = match accepted {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(
                    transport,
                    %error,
                    retry_ms = ACCEPT_ERROR_BACKOFF.as_millis(),
                    "RPC accept failed, retrying"
                );
                tokio::select! {
                    () = &mut stop => break,
                    () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => continue,
                }
            }
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            tracing::warn!(
                transport,
                ?peer,
                max_conns = MAX_CONCURRENT_CONNS,
                "RPC connection limit reached, dropping connection"
            );
            continue;
        };
        let connection = serve(stream, peer, shutdown.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _ = connection.await;
        });
    }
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

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::future::{poll_fn, ready};
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;

    #[tokio::test]
    async fn shutdown_interrupts_accept_error_backoff() {
        let (stop, rx) = watch::channel(false);
        let mut listener = pin!(serve_connections(
            "test",
            rx,
            || ready(Err(io::Error::other("transient accept failure"))),
            |(), (), _| ready(()),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(listener.as_mut().poll(&mut cx).is_pending());
        stop.send(true).unwrap();
        assert!(listener.as_mut().poll(&mut cx).is_ready());
    }

    #[tokio::test]
    async fn connection_limit_applies_before_the_handler_can_finish() {
        let (stop, rx) = watch::channel(false);
        let accepted = Cell::new(0);
        let started = Cell::new(0);
        // Offer one connection beyond capacity. No task runs until this test yields.
        let mut listener = pin!(serve_connections(
            "test",
            rx,
            || poll_fn(|_| {
                if accepted.get() > MAX_CONCURRENT_CONNS {
                    return Poll::Pending;
                }
                accepted.set(accepted.get() + 1);
                Poll::Ready(Ok(((), ())))
            }),
            |(), (), shutdown| {
                started.set(started.get() + 1);
                until_shutdown(shutdown)
            },
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(listener.as_mut().poll(&mut cx).is_pending());
        assert_eq!(accepted.get(), MAX_CONCURRENT_CONNS + 1);
        assert_eq!(started.get(), MAX_CONCURRENT_CONNS);
        drop(stop);
        assert!(listener.as_mut().poll(&mut cx).is_ready());
    }
}
