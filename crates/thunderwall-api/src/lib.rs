//! Control-plane transport/auth configuration matching `proto/thunderwall/v1/engine.proto`.
//!
//! `ConnectRPC` + `buffa` server wiring lives in `thunderwall-rpc`. mTLS is intentionally optional;
//! non-loopback `plaintext` binds are rejected at startup unless explicitly opted in.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

pub mod auth;
pub mod control;
pub mod file_watch;
pub mod telemetry;

pub use auth::{AuthError, ControlMethod, Scope, TokenAuthorizer, TokenEntry, constant_time_eq};
pub use control::{
    Action, ApplyReceipt, ControlDispatcher, ControlError, DataPlaneSink, DataSetDeltaRequest,
    DataSetEntry, DataSetKind, EngineStatusSnapshot, FailMode, FileApplySummary, FlowKey,
    FlowOverrideRequest, InMemoryControlSink, MAX_OVERRIDE_TTL_SEC, OverrideReceipt,
    OverrideTarget, PatchReceipt, PortRange, RuleMode, RuleSetRequest, RuleSpec,
    WorkerStatusSnapshot, parse_cidr, parse_ip, validate_data_set_delta, validate_flow_override,
    validate_rule_set,
};
pub use file_watch::{DirSnapshot, FileChangeSet, FileStamp, FileWatchConfig};
pub use telemetry::{
    CloseReason, DualTelemetryRing, FlowEventBatch, FlowEventKind, FlowEventRecord,
    INTERIM_BYTES_THRESHOLD, INTERIM_INTERVAL_SEC, LOW_PRIO_SHED_DEN, LOW_PRIO_SHED_NUM,
    StatsDeltaTracker, TelemetryFlowKey,
};

/// Selectable RPC transport and authentication mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportAuthMode {
    /// Local default: Unix domain socket with filesystem permissions / `SO_PEERCRED`.
    Uds { socket_path: PathBuf },
    /// Lightweight cross-host mode: server-side TLS 1.3 + Bearer token.
    TlsToken { bind: SocketAddr },
    /// High-assurance cross-host mode: mutual TLS 1.3 with SAN mapping.
    TlsMtls { bind: SocketAddr },
    /// Cleartext HTTP/1.1 & HTTP/2 (loopback only unless explicitly overridden).
    Plaintext {
        bind: SocketAddr,
        unsafe_allow_plaintext_bind: bool,
    },
}

/// Bind safety validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindValidationError {
    NonLoopbackPlaintextRefused { bind: SocketAddr },
}

impl fmt::Display for BindValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackPlaintextRefused { bind } => write!(
                f,
                "refusing plaintext bind on non-loopback address {bind}; pass --unsafe-allow-plaintext-bind to override"
            ),
        }
    }
}

impl std::error::Error for BindValidationError {}

impl TransportAuthMode {
    /// Validates bind safety before opening the control listener.
    ///
    /// # Errors
    /// Returns [`BindValidationError::NonLoopbackPlaintextRefused`] when `Plaintext` targets
    /// a non-loopback IP without `unsafe_allow_plaintext_bind = true`.
    pub fn validate_bind(&self) -> Result<(), BindValidationError> {
        if let Self::Plaintext {
            bind,
            unsafe_allow_plaintext_bind: false,
        } = self
            && !bind.ip().is_loopback()
        {
            return Err(BindValidationError::NonLoopbackPlaintextRefused { bind: *bind });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_bind_allows_loopback_and_rejects_non_loopback_by_default() {
        let lo = TransportAuthMode::Plaintext {
            bind: "127.0.0.1:9443".parse().unwrap(),
            unsafe_allow_plaintext_bind: false,
        };
        assert!(lo.validate_bind().is_ok());

        let lan = TransportAuthMode::Plaintext {
            bind: "0.0.0.0:9443".parse().unwrap(),
            unsafe_allow_plaintext_bind: false,
        };
        assert_eq!(
            lan.validate_bind(),
            Err(BindValidationError::NonLoopbackPlaintextRefused {
                bind: "0.0.0.0:9443".parse().unwrap()
            })
        );

        let lan_override = TransportAuthMode::Plaintext {
            bind: "192.168.1.10:9443".parse().unwrap(),
            unsafe_allow_plaintext_bind: true,
        };
        assert!(lan_override.validate_bind().is_ok());
    }
}
