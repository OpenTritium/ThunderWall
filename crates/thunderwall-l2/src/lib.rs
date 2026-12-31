//! Out-of-process Tier C sidecar for `ThunderWall`.
//!
//! Consumes `StreamFlowEvents` over `ConnectRPC`, escalates repeated high-confidence attacks
//! to L0 TTL `UpsertFlowOverride` bans, and optionally exposes a bounded HTTP/1.1 JSON webhook
//! bridge for external WAF/reverse proxies (`SafeLine`, `Nginx`, `Caddy`, `Envoy`).

mod allowlist;
mod client;
mod escalator;
pub mod heuristics;
pub mod webhook;
mod window;

pub use allowlist::IpAllowlist;
pub use client::{
    ConnectRpcClient, ControlClient, OverrideResult, OverrideTargetKind, RpcClientConfig,
    RpcEndpoint, run_telemetry_loop,
};
pub use escalator::{
    AutoEscalator, EscalationAction, EscalatorConfig, VerdictSignal, extract_verdict_signal,
};
pub use heuristics::{
    DnsMessageKind, EXACT_SET_CAP, ExactSetThreshold, HeuristicAction, HeuristicConfig,
    HeuristicEngine, HeuristicKind, HeuristicMode, HeuristicSignal, Hll64,
    extract_heuristic_signal,
};
pub use webhook::{WebhookConfig, serve_webhook};
pub use window::parse_ip_pair;
