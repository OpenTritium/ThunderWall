//! Control-plane auth, telemetry ring, file-watch, and shared CIDR/action primitives.
//!
//! `ConnectRPC` + `buffa` server wiring lives in `thunderwall-rpc`.

pub mod auth;
pub mod control;
pub mod file_watch;
pub mod telemetry;

pub use auth::{AuthError, ControlMethod, Scope, TokenAuthorizer, TokenEntry, constant_time_eq};
pub use control::{Action, ControlError, MAX_OVERRIDE_TTL_SEC, parse_cidr};
pub use file_watch::{DirSnapshot, FileChangeSet, FileStamp, FileWatchConfig};
pub use telemetry::{
    CloseReason, DualTelemetryRing, FlowEventBatch, FlowEventKind, FlowEventRecord,
    INTERIM_BYTES_THRESHOLD, INTERIM_INTERVAL_SEC, LOW_PRIO_SHED_DEN, LOW_PRIO_SHED_NUM,
    StatsDeltaTracker, TelemetryFlowKey,
};
