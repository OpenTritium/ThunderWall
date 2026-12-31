//! RPC, TLS, metrics, and reverse-connect CLI arguments (`--features rpc`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Args;
use thunderwall_api::{Scope, TokenAuthorizer, TokenEntry};
use thunderwall_rpc::BindMode;
use thunderwall_rpc::metrics::MetricsConfig;
use thunderwall_rpc::reverse::{ControllerEndpoint, ReverseAgentConfig, ReverseAgentId};
use thunderwall_rpc::tls::{ClientCertKeyPair, TlsClientConfig, TlsServerConfig};

use crate::rpc_runtime::RpcRuntimeConfig;

#[derive(Args, Debug)]
pub struct RawRpcArgs {
    #[arg(long = "rpc-bind")]
    bind: Option<SocketAddr>,
    #[arg(long = "rpc-uds")]
    uds: Option<PathBuf>,
    #[arg(long = "unsafe-allow-plaintext-bind")]
    unsafe_allow_plaintext_bind: bool,
    #[arg(long = "rpc-tls-cert")]
    tls_cert: Option<PathBuf>,
    #[arg(long = "rpc-tls-key")]
    tls_key: Option<PathBuf>,
    #[arg(long = "rpc-tls-client-ca")]
    tls_client_ca: Option<PathBuf>,
    #[arg(
        long = "rpc-tls-reload-ms",
        default_value = "1000",
        value_parser = parse_tls_reload_ms
    )]
    tls_reload_ms: u64,
    #[arg(long = "metrics-bind")]
    metrics_bind: Option<SocketAddr>,
    #[arg(long = "unsafe-allow-metrics-non-loopback")]
    unsafe_allow_metrics_non_loopback: bool,
    #[arg(long = "reverse-connect", value_parser = ControllerEndpoint::parse)]
    reverse_connect: Option<ControllerEndpoint>,
    #[arg(
        long = "reverse-agent-id",
        default_value = "thunderwall-edge",
        value_parser = parse_reverse_agent_id
    )]
    reverse_agent_id: ReverseAgentId,
    #[arg(long = "reverse-tls-ca")]
    reverse_tls_ca: Option<PathBuf>,
    #[arg(long = "reverse-tls-sni")]
    reverse_tls_sni: Option<String>,
    #[arg(long = "reverse-tls-cert")]
    reverse_tls_cert: Option<PathBuf>,
    #[arg(long = "reverse-tls-key")]
    reverse_tls_key: Option<PathBuf>,
    #[arg(long = "unsafe-allow-plaintext-reverse")]
    unsafe_allow_plaintext_reverse: bool,
    #[arg(long = "token-admin")]
    token_admin: Vec<String>,
    #[arg(long = "token-intel")]
    token_intel: Vec<String>,
    #[arg(long = "token-readonly")]
    token_readonly: Vec<String>,
}

impl RawRpcArgs {
    pub fn build(self) -> Result<Option<RpcRuntimeConfig>, String> {
        let mut tokens = Vec::with_capacity(
            self.token_admin.len() + self.token_intel.len() + self.token_readonly.len(),
        );
        collect_tokens(&mut tokens, "--token-admin", self.token_admin, Scope::Admin)?;
        collect_tokens(&mut tokens, "--token-intel", self.token_intel, Scope::Intel)?;
        collect_tokens(
            &mut tokens,
            "--token-readonly",
            self.token_readonly,
            Scope::ReadOnly,
        )?;

        let bind_mode = build_bind_mode(
            self.bind,
            self.uds,
            self.unsafe_allow_plaintext_bind,
            self.tls_cert,
            self.tls_key,
            self.tls_client_ca,
            self.tls_reload_ms,
        )?;
        let metrics =
            build_metrics_config(self.metrics_bind, self.unsafe_allow_metrics_non_loopback)?;
        let reverse = build_reverse_config(
            self.reverse_connect,
            self.reverse_agent_id,
            self.reverse_tls_ca,
            self.reverse_tls_sni,
            self.reverse_tls_cert,
            self.reverse_tls_key,
            self.unsafe_allow_plaintext_reverse,
        )?;

        if !tokens.is_empty() && bind_mode.is_none() && reverse.is_none() {
            return Err(
                "--token-* requires --rpc-bind, --rpc-uds, or --reverse-connect".to_owned(),
            );
        }

        if bind_mode.is_some() || metrics.is_some() || reverse.is_some() {
            Ok(Some(RpcRuntimeConfig {
                bind_mode,
                authorizer: (!tokens.is_empty()).then(|| TokenAuthorizer::new(tokens)),
                metrics,
                reverse,
            }))
        } else {
            Ok(None)
        }
    }
}

fn parse_reverse_agent_id(raw: &str) -> Result<ReverseAgentId, String> {
    ReverseAgentId::try_new(raw)
}

fn parse_tls_reload_ms(raw: &str) -> Result<u64, String> {
    let ms = raw
        .parse::<u64>()
        .map_err(|e| format!("bad --rpc-tls-reload-ms: {e}"))?;
    if ms == 0 {
        return Err("--rpc-tls-reload-ms must be > 0".to_owned());
    }
    Ok(ms)
}

fn collect_tokens(
    tokens: &mut Vec<TokenEntry>,
    flag: &str,
    raw_values: Vec<String>,
    scope: Scope,
) -> Result<(), String> {
    for raw in raw_values {
        tokens.push(parse_token_arg(flag, raw, scope)?);
    }
    Ok(())
}

fn parse_token_arg(flag: &str, token: String, scope: Scope) -> Result<TokenEntry, String> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "{flag} must be non-empty printable ASCII without whitespace"
        ));
    }
    Ok(TokenEntry { token, scope })
}

fn build_bind_mode(
    rpc_bind: Option<SocketAddr>,
    rpc_uds: Option<PathBuf>,
    unsafe_allow_plaintext_bind: bool,
    rpc_tls_cert: Option<PathBuf>,
    rpc_tls_key: Option<PathBuf>,
    rpc_tls_client_ca: Option<PathBuf>,
    rpc_tls_reload_ms: u64,
) -> Result<Option<BindMode>, String> {
    if rpc_tls_client_ca.is_some() && rpc_tls_cert.is_none() {
        return Err("--rpc-tls-client-ca requires --rpc-tls-cert and --rpc-tls-key".to_owned());
    }
    let server_tls = match (rpc_tls_cert, rpc_tls_key) {
        (Some(cert_path), Some(key_path)) => {
            if rpc_bind.is_none() {
                return Err("--rpc-tls-cert/--rpc-tls-key require --rpc-bind".to_owned());
            }
            Some(TlsServerConfig {
                cert_path,
                key_path,
                client_ca_path: rpc_tls_client_ca,
                reload_interval: Duration::from_millis(rpc_tls_reload_ms),
            })
        }
        (None, None) => None,
        _ => return Err("--rpc-tls-cert and --rpc-tls-key must be passed together".to_owned()),
    };

    match (rpc_bind, rpc_uds) {
        (Some(_), Some(_)) => Err("--rpc-bind and --rpc-uds are mutually exclusive".to_owned()),
        (Some(bind), None) => {
            let bm = if let Some(tls) = server_tls {
                BindMode::TcpTls { bind, tls }
            } else {
                BindMode::TcpPlaintext {
                    bind,
                    unsafe_allow_plaintext_bind,
                }
            };
            bm.validate_bind().map_err(|e| e.to_string())?;
            Ok(Some(bm))
        }
        (None, Some(socket_path)) => Ok(Some(BindMode::Uds { socket_path })),
        (None, None) => {
            if unsafe_allow_plaintext_bind {
                return Err("--unsafe-allow-plaintext-bind requires --rpc-bind".to_owned());
            }
            Ok(None)
        }
    }
}

fn build_metrics_config(
    metrics_bind: Option<SocketAddr>,
    unsafe_allow_non_loopback: bool,
) -> Result<Option<MetricsConfig>, String> {
    if let Some(bind) = metrics_bind {
        let cfg = MetricsConfig {
            bind,
            unsafe_allow_non_loopback,
        };
        cfg.validate()?;
        Ok(Some(cfg))
    } else {
        if unsafe_allow_non_loopback {
            return Err("--unsafe-allow-metrics-non-loopback requires --metrics-bind".to_owned());
        }
        Ok(None)
    }
}

fn build_reverse_config(
    reverse_connect: Option<ControllerEndpoint>,
    agent_id: ReverseAgentId,
    tls_ca: Option<PathBuf>,
    tls_sni: Option<String>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    unsafe_allow_plaintext_remote: bool,
) -> Result<Option<ReverseAgentConfig>, String> {
    if let Some(controller) = reverse_connect {
        let tls = match (tls_ca, tls_cert, tls_key) {
            (Some(ca_path), Some(c), Some(k)) => Some(TlsClientConfig {
                ca_path,
                server_name: tls_sni,
                client_auth: Some(ClientCertKeyPair::new(c, k)),
            }),
            (Some(ca_path), None, None) => Some(TlsClientConfig {
                ca_path,
                server_name: tls_sni,
                client_auth: None,
            }),
            (None, None, None) => {
                if tls_sni.is_some() {
                    return Err("--reverse-tls-sni requires --reverse-tls-ca".to_owned());
                }
                None
            }
            _ => {
                return Err(
                    "--reverse-tls-cert and --reverse-tls-key must be passed together with --reverse-tls-ca"
                        .to_owned(),
                );
            }
        };
        let rev = ReverseAgentConfig {
            controller,
            agent_id,
            tls,
            unsafe_allow_plaintext_remote,
            keepalive_interval: Duration::from_secs(15),
            keepalive_timeout: Duration::from_secs(10),
        };
        rev.validate()?;
        Ok(Some(rev))
    } else {
        if tls_ca.is_some()
            || tls_cert.is_some()
            || tls_key.is_some()
            || tls_sni.is_some()
            || unsafe_allow_plaintext_remote
        {
            return Err(
                "--reverse-tls-* and --unsafe-allow-plaintext-reverse require --reverse-connect"
                    .to_owned(),
            );
        }
        Ok(None)
    }
}
