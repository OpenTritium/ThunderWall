//! `thunderwall-rpc` standalone server binary.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use connectrpc::Server;
use thunderwall_api::{Scope, TokenAuthorizer, TokenEntry};
use thunderwall_rpc::{
    BindMode, EngineState, ThunderwallRpcService, build_router_for_service, serve_uds,
};

const DEFAULT_BIND: &str = "127.0.0.1:9443";

#[derive(Debug)]
struct CliConfig {
    bind_mode: BindMode,
    authorizer: Option<TokenAuthorizer>,
}

fn parse_token_flag(flag: &str, value: Option<String>, scope: Scope) -> Result<TokenEntry, String> {
    let token = value.ok_or_else(|| format!("{flag} requires a secret token"))?;
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "{flag} value must be non-empty printable ASCII without whitespace"
        ));
    }
    Ok(TokenEntry { token, scope })
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Option<CliConfig>, String> {
    let mut bind: Option<SocketAddr> = None;
    let mut uds: Option<PathBuf> = None;
    let mut unsafe_allow_plaintext_bind = false;
    let mut tokens: Vec<TokenEntry> = Vec::new();

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--bind" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--bind requires a socket address".to_owned())?;
                let addr = value
                    .parse::<SocketAddr>()
                    .map_err(|err| format!("invalid --bind address {value:?}: {err}"))?;
                bind = Some(addr);
            }
            "--uds" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--uds requires a filesystem path".to_owned())?;
                uds = Some(PathBuf::from(value));
            }
            "--unsafe-allow-plaintext-bind" => {
                unsafe_allow_plaintext_bind = true;
            }
            "--token-admin" => {
                tokens.push(parse_token_flag(
                    "--token-admin",
                    iter.next(),
                    Scope::Admin,
                )?);
            }
            "--token-intel" => {
                tokens.push(parse_token_flag(
                    "--token-intel",
                    iter.next(),
                    Scope::Intel,
                )?);
            }
            "--token-readonly" => {
                tokens.push(parse_token_flag(
                    "--token-readonly",
                    iter.next(),
                    Scope::ReadOnly,
                )?);
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }

    let bind_mode = match (bind, uds) {
        (Some(_), Some(_)) => {
            return Err("--bind and --uds are mutually exclusive".to_owned());
        }
        (None, Some(socket_path)) => BindMode::Uds { socket_path },
        (Some(addr), None) => BindMode::TcpPlaintext {
            bind: addr,
            unsafe_allow_plaintext_bind,
        },
        (None, None) => BindMode::TcpPlaintext {
            bind: DEFAULT_BIND
                .parse()
                .map_err(|err| format!("invalid default bind {DEFAULT_BIND}: {err}"))?,
            unsafe_allow_plaintext_bind,
        },
    };

    bind_mode.validate_bind().map_err(|err| err.to_string())?;
    let authorizer = (!tokens.is_empty()).then(|| TokenAuthorizer::new(tokens));
    Ok(Some(CliConfig {
        bind_mode,
        authorizer,
    }))
}

fn print_usage() {
    eprintln!(
        "Usage: thunderwall-rpc [--bind <ip:port> | --uds <path>] \
         [--unsafe-allow-plaintext-bind] [--token-admin <secret>] \
         [--token-intel <secret>] [--token-readonly <secret>]"
    );
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> ExitCode {
    let config = match parse_args(std::env::args().skip(1)) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("error: {err}");
            print_usage();
            return ExitCode::FAILURE;
        }
    };

    let state = Arc::new(EngineState::default());
    let mut service = ThunderwallRpcService::new(Arc::clone(&state));
    if let Some(authorizer) = config.authorizer {
        service = service.with_authorizer(authorizer);
    }
    let router = build_router_for_service(service);

    let result: Result<(), Box<dyn std::error::Error + Send + Sync>> = match config.bind_mode {
        BindMode::Uds { socket_path } => {
            eprintln!(
                "thunderwall-rpc listening on unix://{}",
                socket_path.display()
            );
            serve_uds(&socket_path, router, shutdown_signal())
                .await
                .map_err(Into::into)
        }
        BindMode::TcpPlaintext { bind, .. } => {
            let bound = match Server::bind(bind).await {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("error: failed to bind {bind}: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let local = bound.local_addr().unwrap_or(bind);
            eprintln!("thunderwall-rpc listening on http://{local}");
            bound
                .serve_with_graceful_shutdown(router, shutdown_signal())
                .await
        }
        BindMode::TcpTls { bind, tls } => {
            let hot_tls = match thunderwall_rpc::tls::HotReloadServerTls::load(&tls) {
                Ok(loaded) => Arc::new(loaded),
                Err(err) => {
                    eprintln!("error: failed to load TLS credentials: {err}");
                    return ExitCode::FAILURE;
                }
            };
            state.record_tls_cert_loaded(hot_tls.generation(), false);
            eprintln!(
                "thunderwall-rpc listening on https://{bind} mtls={}",
                hot_tls.is_mtls()
            );
            thunderwall_rpc::tls::serve_tls(
                bind,
                router,
                hot_tls,
                Arc::new(tokio::sync::Notify::new()),
                Some(state),
                shutdown_signal(),
            )
            .await
            .map_err(Into::into)
        }
    };

    if let Err(err) = result {
        eprintln!("error: server terminated with error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
