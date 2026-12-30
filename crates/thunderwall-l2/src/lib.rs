//! Out-of-process Tier C sidecar for `ThunderWall`.
//!
//! Consumes `StreamFlowEvents` over `ConnectRPC`, escalates repeated high-confidence attacks
//! to L0 TTL `UpsertFlowOverride` bans, and optionally exposes a bounded HTTP/1.1 JSON webhook
//! bridge for external WAF/reverse proxies (`SafeLine`, `Nginx`, `Caddy`, `Envoy`).

pub mod allowlist;
pub mod client;
pub mod escalator;
pub mod heuristics;
pub mod webhook;

pub use allowlist::IpAllowlist;
pub use client::{
    ConnectRpcClient, ControlClient, OverrideResult, OverrideTargetKind, RpcClientConfig,
    RpcEndpoint, run_telemetry_loop, run_telemetry_loop_with_heuristics,
};
pub use escalator::{
    AutoEscalator, EscalationAction, EscalatorConfig, VerdictSignal, extract_verdict_signal,
};
pub use heuristics::{
    HeuristicAction, HeuristicConfig, HeuristicEngine, HeuristicKind, HeuristicSignal, Hll64,
    extract_heuristic_signal,
};
pub use webhook::{WebhookConfig, serve_webhook};
