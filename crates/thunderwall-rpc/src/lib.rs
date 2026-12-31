//! `ConnectRPC` + `buffa` control-plane and telemetry server for `ThunderWall`.
//!
//! Service stubs and wire types are generated directly from
//! `proto/thunderwall/v1/engine.proto` at build time via `connectrpc-build`.

#[cfg(feature = "server")]
pub mod metrics;
#[cfg(feature = "server")]
pub mod reverse;
#[cfg(feature = "server")]
pub mod tls;

#[cfg(feature = "server")]
mod dataset;
#[cfg(feature = "server")]
mod service;
#[cfg(feature = "server")]
mod state;
#[cfg(feature = "server")]
mod transport;
#[cfg(feature = "server")]
mod types;

#[cfg(all(test, feature = "server"))]
mod tests;

#[allow(
    clippy::all,
    clippy::pedantic,
    missing_debug_implementations,
    unreachable_pub,
    unused_qualifications
)]
pub mod proto {
    connectrpc::include_generated!();
}

pub use proto::thunderwall::engine::v1::{
    Action, ApplyReceipt, DataSetDelta, DataSetEntry, DataSetKind, EngineStatus, FirewallControl,
    FirewallControlClient, FirewallControlExt, FirewallTelemetry, FirewallTelemetryClient,
    FirewallTelemetryExt, FlowEvent, FlowEventBatch, FlowInterimUpdate, FlowKey,
    FlowOverrideRequest, FlowStatsStatus, FlowSummary, FlowVerdict, OverrideReceipt, PatchReceipt,
    PortRange, Rule, RuleMode, RuleSetSnapshot, StatusRequest, TelemetrySubscribe, WorkerStatus,
};

#[cfg(feature = "server")]
pub use dataset::{DataSetPatch, DataSetPatchPayload};
#[cfg(feature = "server")]
pub use service::ThunderwallRpcService;
#[cfg(feature = "server")]
pub use state::{EngineState, RuntimeStatus};
#[cfg(feature = "server")]
pub use transport::{build_router, build_router_for_service, serve_uds};
#[cfg(feature = "server")]
pub use types::{
    ApplyHookResult, BindMode, BindValidationError, ControlPlaneHook, DEFAULT_ENGINE_VERSION,
    DEFAULT_EVENT_CHANNEL_CAPACITY, HookError, HookErrorCode, MAX_OVERRIDE_TTL_SEC,
    PatchHookResult,
};
