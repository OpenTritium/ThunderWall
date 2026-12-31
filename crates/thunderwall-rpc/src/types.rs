//! Shared configuration, error, and hook types for the `ThunderWall` RPC server.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use thunderwall_api::ValidatedOverride;
use thunderwall_policy::PolicySnapshot;

use crate::DataSetPatch;
use crate::tls;

#[cfg(doc)]
use crate::EngineState;

/// Default engine version reported by `GetEngineStatus`.
pub const DEFAULT_ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum allowed TTL (in seconds) for an emergency flow override (24 hours).
pub use thunderwall_api::MAX_OVERRIDE_TTL_SEC;

/// Default bounded capacity of the telemetry broadcast channel.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Selectable RPC listener mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindMode {
    /// Local Unix domain socket with owner-only filesystem permissions.
    Uds { socket_path: PathBuf },
    /// Plaintext TCP HTTP/1.1 + HTTP/2 (loopback only unless explicitly overridden).
    TcpPlaintext {
        bind: SocketAddr,
        unsafe_allow_plaintext_bind: bool,
    },
    /// TLS / optional mTLS TCP HTTP/2 + HTTP/1.1 with hot certificate rotation.
    TcpTls {
        bind: SocketAddr,
        tls: tls::TlsServerConfig,
    },
}

/// Bind safety validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindValidationError {
    /// Refused to bind plaintext TCP on a non-loopback address without explicit opt-in.
    NonLoopbackPlaintextRefused { bind: SocketAddr },
}

impl fmt::Display for BindValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackPlaintextRefused { bind } => write!(
                f,
                "refusing plaintext bind on non-loopback address {bind}; \
                 pass --unsafe-allow-plaintext-bind to override"
            ),
        }
    }
}

impl std::error::Error for BindValidationError {}

impl BindMode {
    /// Constructs a validated plaintext TCP bind mode.
    ///
    /// # Errors
    /// Returns [`BindValidationError::NonLoopbackPlaintextRefused`] when `bind` is non-loopback
    /// and `unsafe_allow_plaintext_bind` is `false`.
    pub fn tcp_plaintext(
        bind: SocketAddr,
        unsafe_allow_plaintext_bind: bool,
    ) -> Result<Self, BindValidationError> {
        let mode = Self::TcpPlaintext {
            bind,
            unsafe_allow_plaintext_bind,
        };
        mode.validate_bind()?;
        Ok(mode)
    }

    /// Validates bind safety before opening the control listener.
    ///
    /// # Errors
    /// Returns [`BindValidationError::NonLoopbackPlaintextRefused`] when `TcpPlaintext`
    /// targets a non-loopback IP without `unsafe_allow_plaintext_bind = true`.
    pub fn validate_bind(&self) -> Result<(), BindValidationError> {
        if let Self::TcpPlaintext {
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

/// Machine-readable error code returned by a [`ControlPlaneHook`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HookErrorCode {
    /// Request failed hook-side argument or schema validation (`"INVALID_ARGUMENT"`).
    InvalidArgument,
    /// Data-plane mutation failed (`"DATA_PLANE_ERROR"`).
    DataPlaneError,
    /// Backing data-plane control channel or component is unavailable (`"UNAVAILABLE"`).
    Unavailable,
    /// Control-plane command timed out waiting for the data plane (`"DEADLINE_EXCEEDED"`).
    DeadlineExceeded,
    /// Operation is not supported in the active engine mode (`"UNIMPLEMENTED"`).
    Unimplemented,
    /// Engine state preconditions disallow the mutation (`"FAILED_PRECONDITION"`).
    FailedPrecondition,
    /// Caller lacks priority or permission to mutate the target (`"PERMISSION_DENIED"`).
    PermissionDenied,
    /// Unexpected internal hook failure (`"INTERNAL"`).
    Internal,
}

impl HookErrorCode {
    /// Returns the canonical uppercase wire string for this error code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::DataPlaneError => "DATA_PLANE_ERROR",
            Self::Unavailable => "UNAVAILABLE",
            Self::DeadlineExceeded => "DEADLINE_EXCEEDED",
            Self::Unimplemented => "UNIMPLEMENTED",
            Self::FailedPrecondition => "FAILED_PRECONDITION",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::Internal => "INTERNAL",
        }
    }
}

impl fmt::Display for HookErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned by a [`ControlPlaneHook`] when a data-plane update fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookError {
    /// Machine-readable error code.
    pub code: HookErrorCode,
    /// Human-readable error detail explaining the failure.
    pub detail: String,
}

impl HookError {
    /// Creates a new hook error from a machine-readable code and detail message.
    pub fn new(code: HookErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            f.write_str(self.code.as_str())
        } else {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }
}

impl std::error::Error for HookError {}

/// A committed update. Post-commit warnings must not turn into a rejection
/// that would incorrectly advertise the previous active version.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyHookResult {
    pub evicted_flows: u64,
    pub warnings: Vec<String>,
}

/// Counts applied by the backing store, including implicit replacement deletes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PatchHookResult {
    /// Exact size after normalization, or unknown for a non-enumerated kernel map.
    pub set_len: Option<usize>,
    pub applied_upserts: u32,
    pub applied_deletes: u32,
    pub evicted_flows: u64,
    pub warnings: Vec<String>,
}

/// Synchronous hook invoked when [`EngineState`] applies control-plane mutations.
///
/// Hooks run outside the state mutex and may read state or publish runtime metrics.
///
/// Hooks must **not** re-entrantly call mutating control-plane RPCs on the same [`EngineState`],
/// because mutations are serialized behind an internal operation lock to preserve monotonic
/// generations, dataset revisions, and override IDs.
pub trait ControlPlaneHook: Send + Sync + fmt::Debug {
    /// Propagates a newly compiled policy snapshot to the backing data plane.
    ///
    /// Reports evictions and warnings from the committed update. Counts exceeding
    /// `u32::MAX` are saturatingly clamped when written to `ApplyReceipt::evicted_flows`.
    ///
    /// # Errors
    /// Returns [`HookError`] to reject the update and keep the last-known-good snapshot active.
    fn on_apply_policy(
        &self,
        version: &str,
        generation: u32,
        snapshot: &PolicySnapshot,
        evict_existing: bool,
    ) -> Result<ApplyHookResult, HookError>;

    /// Propagates a validated emergency flow override to the backing data plane.
    ///
    /// # Errors
    /// Returns [`HookError`] to reject the override without modifying stored overrides.
    fn on_upsert_override(
        &self,
        override_id: u64,
        req: &ValidatedOverride,
    ) -> Result<(), HookError>;

    /// Transfers a validated update to the backing data plane, including its owned keys.
    ///
    /// Reports applied counts, evictions and post-commit warnings.
    ///
    /// # Errors
    /// Returns [`HookError`] without advancing the revision. Individual Stage 0
    /// map writes may have succeeded before a backend error.
    fn on_patch_dataset(
        &self,
        patch: DataSetPatch,
        next_revision: u64,
    ) -> Result<PatchHookResult, HookError>;
}
