//! Control-plane auth, telemetry ring, file-watch, and shared CIDR/action primitives.
//!
//! `ConnectRPC` + `buffa` server wiring lives in `thunderwall-rpc`.

mod auth;
mod control;
mod file_watch;
mod stage0;
mod telemetry;

pub use auth::{
    AuthError, BearerSecret, ControlMethod, Scope, TokenAuthorizer, TokenEntry, constant_time_eq,
};
pub use control::{
    Action, ControlError, MAX_OVERRIDE_TTL_SEC, OverrideOp, OverrideTarget, OverrideTtl,
    ValidatedOverride,
};
pub use file_watch::{DirSnapshot, FileChangeSet, FileStamp, FileWatchConfig};
pub use stage0::{DeltaSummary, PatchMode, Stage0Map, Stage0Maps, Stage0Patch};
pub use telemetry::{
    CloseReason, DualTelemetryRing, FlowEventBatch, FlowEventKind, FlowEventRecord,
    INTERIM_BYTES_THRESHOLD, INTERIM_INTERVAL_SEC, LOW_PRIO_SHED_DEN, LOW_PRIO_SHED_NUM,
    StatsDeltaTracker, TelemetryFlowKey, TelemetryHub,
};
