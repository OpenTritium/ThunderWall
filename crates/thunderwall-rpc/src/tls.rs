//! Hot-reloading `rustls` (`ring` backend) TLS / mTLS support for `thunderwall-rpc`.
//!
//! Uses content fingerprinting `(len, fnv1a_64)` so rapid rotations on filesystems with coarse
//! `mtime` granularity are detected reliably, and preserves the last-known-good acceptor/client
//! config whenever a candidate PEM bundle is missing, corrupt, or mismatched.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use connectrpc::client::{Http2Connection, SharedHttp2Connection};
use connectrpc::http::Uri;
use connectrpc::{ConnectionInfo, Server};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::EngineState;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const MAX_CONCURRENT_CONNS: usize = 128;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Server-side TLS / optional mTLS configuration with hot-reload polling interval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsServerConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub client_ca_path: Option<PathBuf>,
    pub reload_interval: Duration,
}

/// Client-side TLS / optional mTLS configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsClientConfig {
    pub ca_path: PathBuf,
    pub server_name: Option<String>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
}

/// Verified client certificate chain attached to `ConnectionInfo::extensions()` on mTLS links.
#[derive(Clone, Debug)]
pub struct MtlsPeerCerts(pub Arc<[CertificateDer<'static>]>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    hash: u64,
}

fn fingerprint_bytes(bytes: &[u8]) -> FileFingerprint {
    FileFingerprint {
        len: bytes.len() as u64,
        hash: thunderwall_common::hash::fnv1a_64(bytes),
    }
}

fn read_bytes(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|err| format!("read {label} {}: {err}", path.display()))
}

fn parse_certs(bytes: &[u8], path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(bytes) {
        let cert = item.map_err(|err| format!("parse cert {}: {err}", path.display()))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(format!("no certificates found in {}", path.display()));
    }
    Ok(certs)
}

fn parse_private_key(bytes: &[u8], path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_slice(bytes)
        .map_err(|err| format!("parse private key {}: {err}", path.display()))
}

fn build_server_acceptor_from_bytes(
    cfg: &TlsServerConfig,
    cert_bytes: &[u8],
    key_bytes: &[u8],
    ca_bytes: Option<&[u8]>,
) -> Result<(Arc<TlsAcceptor>, ServerFingerprints), String> {
    let certs = parse_certs(cert_bytes, &cfg.cert_path)?;
    let key = parse_private_key(key_bytes, &cfg.key_path)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut server_cfg = if let Some(ca_raw) = ca_bytes {
        let ca_path = cfg.client_ca_path.as_deref().unwrap_or(&cfg.cert_path);
        let ca_certs = parse_certs(ca_raw, ca_path)?;
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|err| format!("add client CA {}: {err}", ca_path.display()))?;
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(|err| format!("build mTLS client verifier: {err}"))?;
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| format!("configure TLS versions: {err}"))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|err| format!("invalid server cert/key pair: {err}"))?
    } else {
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| format!("configure TLS versions: {err}"))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|err| format!("invalid server cert/key pair: {err}"))?
    };
    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let fps = ServerFingerprints {
        cert: fingerprint_bytes(cert_bytes),
        key: fingerprint_bytes(key_bytes),
        client_ca: ca_bytes.map(fingerprint_bytes),
    };
    Ok((Arc::new(TlsAcceptor::from(Arc::new(server_cfg))), fps))
}

fn build_server_acceptor(
    cfg: &TlsServerConfig,
) -> Result<(Arc<TlsAcceptor>, ServerFingerprints), String> {
    let cert_bytes = read_bytes(&cfg.cert_path, "server cert")?;
    let key_bytes = read_bytes(&cfg.key_path, "server key")?;
    let ca_bytes = match &cfg.client_ca_path {
        Some(ca_path) => Some(read_bytes(ca_path, "client CA")?),
        None => None,
    };
    build_server_acceptor_from_bytes(cfg, &cert_bytes, &key_bytes, ca_bytes.as_deref())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ServerFingerprints {
    cert: FileFingerprint,
    key: FileFingerprint,
    client_ca: Option<FileFingerprint>,
}

struct ServerTlsInner {
    acceptor: Arc<TlsAcceptor>,
    fingerprints: ServerFingerprints,
    generation: u64,
}

impl std::fmt::Debug for ServerTlsInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerTlsInner")
            .field("fingerprints", &self.fingerprints)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Thread-safe hot-reloading server TLS acceptor preserving existing established sessions.
#[derive(Debug)]
pub struct HotReloadServerTls {
    cfg: TlsServerConfig,
    inner: RwLock<ServerTlsInner>,
}

impl HotReloadServerTls {
    /// Loads and validates initial TLS / mTLS credentials from disk.
    ///
    /// # Errors
    /// Returns an error if any configured PEM file is missing, unreadable, invalid, or mismatched.
    pub fn load(cfg: &TlsServerConfig) -> Result<Self, String> {
        let (acceptor, fingerprints) = build_server_acceptor(cfg)?;
        Ok(Self {
            cfg: cfg.clone(),
            inner: RwLock::new(ServerTlsInner {
                acceptor,
                fingerprints,
                generation: 1,
            }),
        })
    }

    /// Returns the currently active `TlsAcceptor` snapshot for incoming handshakes.
    pub fn current(&self) -> Arc<TlsAcceptor> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&guard.acceptor)
    }

    /// Returns the active credential generation (starts at `1`).
    pub fn generation(&self) -> u64 {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .generation
    }

    /// Returns `true` when mutual TLS client certificate verification is enabled.
    pub fn is_mtls(&self) -> bool {
        self.cfg.client_ca_path.is_some()
    }

    /// Returns the configured background reload polling interval.
    pub fn reload_interval(&self) -> Duration {
        self.cfg.reload_interval
    }

    /// Re-reads PEM files and atomically swaps credentials if their contents changed.
    ///
    /// Returns `Ok(Some(new_gen))` after a swap, `Ok(None)` when unchanged, or `Err(...)` while
    /// preserving the last-known-good acceptor untouched.
    ///
    /// # Errors
    /// Returns an error if any candidate PEM file fails reading, parsing, or key matching.
    pub fn reload_if_changed(&self) -> Result<Option<u64>, String> {
        let cert_bytes = read_bytes(&self.cfg.cert_path, "server cert")?;
        let key_bytes = read_bytes(&self.cfg.key_path, "server key")?;
        let ca_bytes = match &self.cfg.client_ca_path {
            Some(ca_path) => Some(read_bytes(ca_path, "client CA")?),
            None => None,
        };
        let next_fp = ServerFingerprints {
            cert: fingerprint_bytes(&cert_bytes),
            key: fingerprint_bytes(&key_bytes),
            client_ca: ca_bytes.as_deref().map(fingerprint_bytes),
        };
        {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            if guard.fingerprints == next_fp {
                return Ok(None);
            }
        }
        let (acceptor, verified_fp) = build_server_acceptor_from_bytes(
            &self.cfg,
            &cert_bytes,
            &key_bytes,
            ca_bytes.as_deref(),
        )?;
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if guard.fingerprints == verified_fp {
            return Ok(None);
        }
        guard.acceptor = acceptor;
        guard.fingerprints = verified_fp;
        guard.generation = guard.generation.saturating_add(1);
        Ok(Some(guard.generation))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClientFingerprints {
    ca: FileFingerprint,
    cert: Option<FileFingerprint>,
    key: Option<FileFingerprint>,
}

fn build_client_config_from_bytes(
    cfg: &TlsClientConfig,
    ca_bytes: &[u8],
    client_creds: Option<(&Path, &[u8], &Path, &[u8])>,
) -> Result<(Arc<rustls::ClientConfig>, ClientFingerprints), String> {
    let ca_certs = parse_certs(ca_bytes, &cfg.ca_path)?;
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots
            .add(cert)
            .map_err(|err| format!("add CA {}: {err}", cfg.ca_path.display()))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("configure client TLS versions: {err}"))?
        .with_root_certificates(roots);

    let (mut client_cfg, cert_fp, key_fp) = match client_creds {
        Some((cert_path, cert_bytes, key_path, key_bytes)) => {
            let certs = parse_certs(cert_bytes, cert_path)?;
            let key = parse_private_key(key_bytes, key_path)?;
            let built = builder
                .with_client_auth_cert(certs, key)
                .map_err(|err| format!("invalid client cert/key pair: {err}"))?;
            (
                built,
                Some(fingerprint_bytes(cert_bytes)),
                Some(fingerprint_bytes(key_bytes)),
            )
        }
        None => (builder.with_no_client_auth(), None, None),
    };
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let fps = ClientFingerprints {
        ca: fingerprint_bytes(ca_bytes),
        cert: cert_fp,
        key: key_fp,
    };
    Ok((Arc::new(client_cfg), fps))
}

type ClientPemPair = (Vec<u8>, Vec<u8>);

fn read_client_credentials(cfg: &TlsClientConfig) -> Result<Option<ClientPemPair>, String> {
    match (&cfg.client_cert_path, &cfg.client_key_path) {
        (Some(cert_path), Some(key_path)) => Ok(Some((
            read_bytes(cert_path, "client cert")?,
            read_bytes(key_path, "client key")?,
        ))),
        (None, None) => Ok(None),
        _ => Err("client cert path and client key path must be configured together".to_owned()),
    }
}

fn build_client_config(
    cfg: &TlsClientConfig,
) -> Result<(Arc<rustls::ClientConfig>, ClientFingerprints), String> {
    let ca_bytes = read_bytes(&cfg.ca_path, "CA cert")?;
    let client_bytes = read_client_credentials(cfg)?;
    let client_creds = match (
        cfg.client_cert_path.as_deref(),
        cfg.client_key_path.as_deref(),
        client_bytes.as_ref(),
    ) {
        (Some(cp), Some(kp), Some((cb, kb))) => Some((cp, cb.as_slice(), kp, kb.as_slice())),
        _ => None,
    };
    build_client_config_from_bytes(cfg, &ca_bytes, client_creds)
}

#[derive(Debug)]
struct ClientTlsInner {
    config: Arc<rustls::ClientConfig>,
    fingerprints: ClientFingerprints,
}

/// Thread-safe hot-reloading client TLS configuration used by outbound reverse RPC tunnels.
#[derive(Debug)]
pub struct HotReloadClientTls {
    cfg: TlsClientConfig,
    inner: RwLock<ClientTlsInner>,
}

impl HotReloadClientTls {
    /// Loads and validates initial client TLS / mTLS credentials from disk.
    ///
    /// # Errors
    /// Returns an error if any configured PEM file is invalid or mismatched.
    pub fn load(cfg: &TlsClientConfig) -> Result<Self, String> {
        let (config, fingerprints) = build_client_config(cfg)?;
        Ok(Self {
            cfg: cfg.clone(),
            inner: RwLock::new(ClientTlsInner {
                config,
                fingerprints,
            }),
        })
    }

    /// Returns the currently active `rustls::ClientConfig`.
    pub fn current(&self) -> Arc<rustls::ClientConfig> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&guard.config)
    }

    /// Reloads credentials if changed, keeping LKG config on error.
    ///
    /// # Errors
    /// Returns an error if the updated PEM bundle cannot be loaded or validated.
    pub fn reload_if_changed(&self) -> Result<bool, String> {
        let ca_bytes = read_bytes(&self.cfg.ca_path, "CA cert")?;
        let client_bytes = read_client_credentials(&self.cfg)?;
        let next_fp = ClientFingerprints {
            ca: fingerprint_bytes(&ca_bytes),
            cert: client_bytes.as_ref().map(|(c, _)| fingerprint_bytes(c)),
            key: client_bytes.as_ref().map(|(_, k)| fingerprint_bytes(k)),
        };
        {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            if guard.fingerprints == next_fp {
                return Ok(false);
            }
        }
        let client_creds = match (
            self.cfg.client_cert_path.as_deref(),
            self.cfg.client_key_path.as_deref(),
            client_bytes.as_ref(),
        ) {
            (Some(cp), Some(kp), Some((cb, kb))) => Some((cp, cb.as_slice(), kp, kb.as_slice())),
            _ => None,
        };
        let (config, verified_fp) =
            build_client_config_from_bytes(&self.cfg, &ca_bytes, client_creds)?;
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if guard.fingerprints == verified_fp {
            return Ok(false);
        }
        guard.config = config;
        guard.fingerprints = verified_fp;
        Ok(true)
    }
}

fn spawn_tls_reload_watcher(
    watcher_tls: Arc<HotReloadServerTls>,
    watcher_state: Option<Arc<EngineState>>,
    reload_notify: Arc<Notify>,
    mut watcher_sd: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let poll_interval = watcher_tls
        .reload_interval()
        .max(Duration::from_millis(100));
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = watcher_sd.changed() => break,
                () = reload_notify.notified() => {}
                () = tokio::time::sleep(poll_interval) => {}
            }
            let tls_for_reload = Arc::clone(&watcher_tls);
            let reload_res =
                tokio::task::spawn_blocking(move || tls_for_reload.reload_if_changed())
                    .await
                    .unwrap_or_else(|err| Err(format!("TLS reload task panicked: {err}")));
            match reload_res {
                Ok(Some(generation)) => {
                    if let Some(st) = watcher_state.as_ref() {
                        st.record_tls_cert_loaded(generation, true);
                    }
                    println!(
                        "TLS_RELOAD generation={generation} mtls={}",
                        watcher_tls.is_mtls()
                    );
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
                Ok(None) => {}
                Err(err) => {
                    eprintln!("WARN TLS_RELOAD err={err} keeping LKG");
                }
            }
        }
    })
}

/// Serves `router` over TLS / mTLS on `listener` with hot credential rotation.
///
/// Established connections continue running uninterrupted across certificate and CA rotations.
///
/// # Errors
/// Returns an I/O error on fatal accept failures.
pub async fn serve_tls_listener<F>(
    listener: TcpListener,
    router: connectrpc::Router,
    tls: Arc<HotReloadServerTls>,
    reload_notify: Arc<Notify>,
    state: Option<Arc<EngineState>>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let server = Arc::new(Server::new(router).with_http2_keepalive_interval(H2_KEEPALIVE_INTERVAL));
    let (sd_tx, sd_rx) = watch::channel(false);
    let sd_task = tokio::spawn(async move {
        shutdown.await;
        let _ = sd_tx.send(true);
    });

    let watcher_task =
        spawn_tls_reload_watcher(Arc::clone(&tls), state, reload_notify, sd_rx.clone());

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let mut accept_sd = sd_rx.clone();
    let res = loop {
        tokio::select! {
            changed = accept_sd.changed() => {
                if changed.is_err() || *accept_sd.borrow() {
                    break Ok(());
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((tcp, peer_addr)) => {
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            eprintln!(
                                "WARN RPC_TLS max concurrent connections ({MAX_CONCURRENT_CONNS}) reached; dropping peer={peer_addr}"
                            );
                            continue;
                        };
                        let acceptor = tls.current();
                        let srv = Arc::clone(&server);
                        let mut conn_sd = sd_rx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let Ok(Ok(tls_stream)) =
                                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
                            else {
                                return;
                            };
                            let mut info = ConnectionInfo::new().with_peer_addr(peer_addr);
                            if let Some(certs) = tls_stream.get_ref().1.peer_certificates() {
                                let chain: Arc<[CertificateDer<'static>]> = certs.to_vec().into();
                                info.extensions_mut().insert(MtlsPeerCerts(chain));
                            }
                            let _ = srv
                                .serve_connection(tls_stream, info, async move {
                                    if !*conn_sd.borrow() {
                                        let _ = conn_sd.changed().await;
                                    }
                                })
                                .await;
                        });
                    }
                    Err(err) => {
                        eprintln!(
                            "WARN RPC_TLS accept err={err}; retrying in {}ms",
                            ACCEPT_ERROR_BACKOFF.as_millis()
                        );
                        tokio::select! {
                            changed = accept_sd.changed() => {
                                if changed.is_err() || *accept_sd.borrow() {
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

    watcher_task.abort();
    sd_task.abort();
    res
}

/// Binds `addr` and serves `router` over TLS / mTLS with hot credential rotation.
///
/// # Errors
/// Returns an error if binding fails or accept encounters a fatal error.
pub async fn serve_tls<F>(
    addr: SocketAddr,
    router: connectrpc::Router,
    tls: Arc<HotReloadServerTls>,
    reload_notify: Arc<Notify>,
    state: Option<Arc<EngineState>>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(addr).await?;
    serve_tls_listener(listener, router, tls, reload_notify, state, shutdown).await
}

/// Wraps an already-established async stream as a one-shot `tower::Service<Uri>` connector.
pub(crate) fn one_shot_connector<S>(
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

/// Establishes an HTTP/2 `ConnectRPC` client connection over TLS / mTLS using `ring`.
///
/// # Errors
/// Returns an error if TCP connect, SNI validation, TLS handshake, or HTTP/2 preface fails.
pub async fn connect_h2_tls(
    addr: SocketAddr,
    server_name: &str,
    tls_config: Arc<rustls::ClientConfig>,
    authority: Uri,
) -> Result<SharedHttp2Connection, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|err| format!("connect {addr}: {err}"))?;
    let sni = ServerName::try_from(server_name.to_owned())
        .map_err(|err| format!("invalid server name {server_name:?}: {err}"))?;
    let tls_stream = TlsConnector::from(tls_config)
        .connect(sni, tcp)
        .await
        .map_err(|err| format!("TLS handshake to {addr}: {err}"))?;
    let conn = Http2Connection::connect_with_connector(one_shot_connector(tls_stream), authority)
        .await
        .map_err(|err| format!("HTTP/2 handshake to {addr}: {err}"))?;
    Ok(conn.shared(32))
}
