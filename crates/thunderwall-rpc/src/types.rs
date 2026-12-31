//! Shared configuration, error, and hook types for the `ThunderWall` RPC server.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use thunderwall_api::ValidatedOverride;
use thunderwall_policy::PolicySnapshot;

use crate::DataSetDelta;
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

/// Result returned by [`ControlPlaneHook::on_patch_dataset_ex`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PatchHookResult {
    pub applied_upserts: u32,
    pub applied_deletes: u32,
    pub evicted_flows: u64,
}

/// Synchronous hook invoked when [`EngineState`] applies control-plane mutations.
///
/// The internal state mutex is never held while a hook method runs, so hooks may safely call
/// [`EngineState`] getters and status setters (such as [`EngineState::set_rss_bytes`],
/// [`EngineState::set_workers`], or [`EngineState::set_degraded`]) without deadlocking.
///
/// Hooks must **not** re-entrantly call mutating control-plane RPCs on the same [`EngineState`],
/// because mutations are serialized behind an internal operation lock to preserve monotonic
/// generations, dataset revisions, and override IDs.
pub trait ControlPlaneHook: Send + Sync + fmt::Debug {
    /// Propagates a newly compiled policy snapshot to the backing data plane.
    ///
    /// Returns the number of existing flows evicted during activation. Values exceeding
    /// `u32::MAX` are saturatingly clamped when written to `ApplyReceipt::evicted_flows`.
    ///
    /// # Errors
    /// Returns [`HookError`] to reject the update and keep the last-known-good snapshot active.
    fn on_apply_policy(
        &self,
        version: &str,
        generation: u32,
        snapshot: &Arc<PolicySnapshot>,
        evict_existing: bool,
    ) -> Result<u64, HookError>;

    /// Propagates a validated emergency flow override to the backing data plane.
    ///
    /// # Errors
    /// Returns [`HookError`] to reject the override without modifying stored overrides.
    fn on_upsert_override(
        &self,
        override_id: u64,
        req: &ValidatedOverride,
    ) -> Result<(), HookError>;

    /// Propagates a dataset delta to the backing data plane.
    ///
    /// Returns `(applied_upserts, applied_deletes)` reported by the data plane.
    ///
    /// # Errors
    /// Returns [`HookError`] to reject the patch without modifying stored datasets or revision.
    fn on_patch_dataset(
        &self,
        req: &DataSetDelta,
        next_revision: u64,
    ) -> Result<(u32, u32), HookError>;

    /// Extended dataset patch hook reporting evicted established flows as well as patch counts.
    ///
    /// Defaults to delegating to [`Self::on_patch_dataset`] with `evicted_flows = 0`.
    ///
    /// # Errors
    /// Returns [`HookError`] to reject the patch without modifying stored datasets or revision.
    fn on_patch_dataset_ex(
        &self,
        req: &DataSetDelta,
        next_revision: u64,
    ) -> Result<PatchHookResult, HookError> {
        self.on_patch_dataset(req, next_revision)
            .map(|(applied_upserts, applied_deletes)| PatchHookResult {
                applied_upserts,
                applied_deletes,
                evicted_flows: 0,
            })
    }
}
