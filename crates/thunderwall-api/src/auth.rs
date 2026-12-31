//! Bearer token authentication and least-privilege scope authorization for `thunderwall.engine.v1`.
//!
//! Pure-Rust foundation shared by `ConnectRPC` handlers in `thunderwall-rpc`. Token matching avoids
//! early-exit byte comparisons and scans all configured entries without leaking secrets
//! through [`fmt::Debug`] or [`fmt::Display`].

use std::fmt;

use subtle::{Choice, ConstantTimeEq};

/// Authorization role bound to a control-plane Bearer token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Full control-plane access, including atomic rule snapshot replacement.
    Admin,
    /// Threat-intel / SOAR automation role: datasets, TTL overrides, status, and telemetry.
    Intel,
    /// Observability-only role: status and telemetry streaming.
    ReadOnly,
}

impl Scope {
    /// Returns whether this scope may invoke `method` under least-privilege policy.
    pub const fn allows(self, method: ControlMethod) -> bool {
        match (self, method) {
            (Self::Admin, _)
            | (
                Self::Intel,
                ControlMethod::PatchDataSet
                | ControlMethod::UpsertFlowOverride
                | ControlMethod::GetEngineStatus
                | ControlMethod::StreamFlowEvents,
            )
            | (Self::ReadOnly, ControlMethod::GetEngineStatus | ControlMethod::StreamFlowEvents) => {
                true
            }
            (Self::Intel, ControlMethod::ApplyRuleSet)
            | (
                Self::ReadOnly,
                ControlMethod::ApplyRuleSet
                | ControlMethod::PatchDataSet
                | ControlMethod::UpsertFlowOverride,
            ) => false,
        }
    }

    const fn privilege_rank(self) -> u8 {
        match self {
            Self::ReadOnly => 0,
            Self::Intel => 1,
            Self::Admin => 2,
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Admin => "admin",
            Self::Intel => "intel",
            Self::ReadOnly => "read_only",
        };
        f.write_str(name)
    }
}

/// RPC methods defined by `proto/thunderwall/v1/engine.proto` (`thunderwall.engine.v1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControlMethod {
    /// `FirewallControl/ApplyRuleSet`.
    ApplyRuleSet,
    /// `FirewallControl/PatchDataSet`.
    PatchDataSet,
    /// `FirewallControl/UpsertFlowOverride`.
    UpsertFlowOverride,
    /// `FirewallControl/GetEngineStatus`.
    GetEngineStatus,
    /// `FirewallTelemetry/StreamFlowEvents`.
    StreamFlowEvents,
}

impl ControlMethod {
    /// Returns the canonical `ConnectRPC`/gRPC request path for this method.
    pub const fn rpc_path(self) -> &'static str {
        match self {
            Self::ApplyRuleSet => "/thunderwall.engine.v1.FirewallControl/ApplyRuleSet",
            Self::PatchDataSet => "/thunderwall.engine.v1.FirewallControl/PatchDataSet",
            Self::UpsertFlowOverride => "/thunderwall.engine.v1.FirewallControl/UpsertFlowOverride",
            Self::GetEngineStatus => "/thunderwall.engine.v1.FirewallControl/GetEngineStatus",
            Self::StreamFlowEvents => "/thunderwall.engine.v1.FirewallTelemetry/StreamFlowEvents",
        }
    }
}

impl fmt::Display for ControlMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.rpc_path())
    }
}

/// Authorization failure returned by [`TokenAuthorizer::authorize_bearer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    /// No `Authorization` header value was provided.
    MissingToken,
    /// Header value did not strictly match `Bearer <token>` with printable ASCII non-whitespace bytes.
    MalformedHeader,
    /// Token did not match any non-empty configured [`TokenEntry`].
    InvalidToken,
    /// Token authenticated with `scope`, which is denied for `method`.
    InsufficientScope { scope: Scope, method: ControlMethod },
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingToken => f.write_str("missing authorization token"),
            Self::MalformedHeader => f.write_str("malformed bearer authorization header"),
            Self::InvalidToken => f.write_str("invalid authorization token"),
            Self::InsufficientScope { scope, method } => {
                write!(f, "scope '{scope}' is not permitted to call {method}")
            }
        }
    }
}

impl std::error::Error for AuthError {}

/// Compares two byte slices without returning early on the first differing byte.
///
/// Traverses `max(a.len(), b.len())` bytes and folds both the length comparison and
/// every bytewise comparison into a [`Choice`] accumulator without short-circuiting
/// on length mismatch.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut eq: Choice = a.len().ct_eq(&b.len());
    for i in 0..max_len {
        let lhs = a.get(i).copied().unwrap_or(0);
        let rhs = b.get(i).copied().unwrap_or(0);
        eq &= lhs.ct_eq(&rhs);
    }
    bool::from(eq)
}

/// Validated non-empty printable-ASCII Bearer token secret.
///
/// Rejects empty values, whitespace, control bytes, and non-ASCII bytes (matching
/// `Authorization: Bearer <token>` header parsing). [`fmt::Debug`] always redacts the
/// underlying secret and [`PartialEq`] compares bytes in constant time.
#[derive(Clone)]
pub struct BearerSecret(String);

impl BearerSecret {
    /// Validates and wraps a Bearer token secret.
    ///
    /// # Errors
    /// Returns [`AuthError::MalformedHeader`] when `raw` is empty or contains any byte
    /// outside printable ASCII (`0x21..=0x7e`).
    pub fn try_new(raw: &str) -> Result<Self, AuthError> {
        if !is_valid_bearer_token(raw) {
            return Err(AuthError::MalformedHeader);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the raw secret string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the raw secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for BearerSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerSecret(<redacted>)")
    }
}

impl PartialEq for BearerSecret {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for BearerSecret {}

/// Configured Bearer token paired with its authorized [`Scope`].
///
/// The custom [`fmt::Debug`] implementation redacts `token` so raw secrets are
/// never emitted to logs or panic diagnostics.
#[derive(Clone)]
pub struct TokenEntry {
    pub token: String,
    pub scope: Scope,
}

impl TokenEntry {
    /// Creates a token entry from a pre-validated [`BearerSecret`].
    pub fn from_secret(token: BearerSecret, scope: Scope) -> Self {
        Self {
            token: token.0,
            scope,
        }
    }

    /// Attempts to validate the configured token string as a [`BearerSecret`].
    ///
    /// # Errors
    /// Returns [`AuthError::MalformedHeader`] when `self.token` is empty or contains any byte
    /// outside printable ASCII (`0x21..=0x7e`).
    pub fn secret(&self) -> Result<BearerSecret, AuthError> {
        BearerSecret::try_new(&self.token)
    }
}

impl fmt::Debug for TokenEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenEntry")
            .field("token", &"[REDACTED]")
            .field("scope", &self.scope)
            .finish()
    }
}

/// Bearer token authorizer enforcing least-privilege RPC scopes.
#[derive(Clone, Debug)]
pub struct TokenAuthorizer {
    entries: Vec<TokenEntry>,
}

impl TokenAuthorizer {
    /// Builds an authorizer from the given token entries.
    pub fn new(entries: impl IntoIterator<Item = TokenEntry>) -> Self {
        Self {
            entries: entries.into_iter().collect(),
        }
    }

    /// Parses an `Authorization` header (`Bearer <token>`), authenticates the token,
    /// and verifies scope authorization for `method`.
    ///
    /// Scheme matching is case-sensitive (`"Bearer "`) and rejects empty tokens,
    /// leading/trailing/embedded whitespace, control bytes, and non-ASCII bytes.
    /// Every non-empty configured entry is evaluated before returning; duplicate
    /// matching tokens resolve to the lowest privilege scope (fail-closed).
    ///
    /// # Errors
    /// Returns [`AuthError::MissingToken`] when `header_value` is `None`,
    /// [`AuthError::MalformedHeader`] when the header does not match `Bearer <token>`,
    /// [`AuthError::InvalidToken`] when no configured token matches, or
    /// [`AuthError::InsufficientScope`] when the matched scope cannot invoke `method`.
    pub fn authorize_bearer(
        &self,
        header_value: Option<&str>,
        method: ControlMethod,
    ) -> Result<Scope, AuthError> {
        let token = parse_bearer_header(header_value)?;
        let token_bytes = token.as_bytes();

        let mut matched_scope: Option<Scope> = None;
        for entry in &self.entries {
            if entry.token.is_empty() {
                continue;
            }
            if constant_time_eq(entry.token.as_bytes(), token_bytes) {
                matched_scope = match matched_scope {
                    None => Some(entry.scope),
                    Some(prev) if entry.scope.privilege_rank() < prev.privilege_rank() => {
                        Some(entry.scope)
                    }
                    Some(prev) => Some(prev),
                };
            }
        }

        let Some(scope) = matched_scope else {
            return Err(AuthError::InvalidToken);
        };
        if !scope.allows(method) {
            return Err(AuthError::InsufficientScope { scope, method });
        }
        Ok(scope)
    }
}

fn is_valid_bearer_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic())
}

fn parse_bearer_header(header_value: Option<&str>) -> Result<&str, AuthError> {
    let Some(raw) = header_value else {
        return Err(AuthError::MissingToken);
    };
    let Some(token) = raw.strip_prefix("Bearer ") else {
        return Err(AuthError::MalformedHeader);
    };
    if !is_valid_bearer_token(token) {
        return Err(AuthError::MalformedHeader);
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_METHODS: [ControlMethod; 5] = [
        ControlMethod::ApplyRuleSet,
        ControlMethod::PatchDataSet,
        ControlMethod::UpsertFlowOverride,
        ControlMethod::GetEngineStatus,
        ControlMethod::StreamFlowEvents,
    ];

    fn sample_authorizer() -> TokenAuthorizer {
        TokenAuthorizer::new([
            TokenEntry {
                token: "tok-admin-secret-999".to_string(),
                scope: Scope::Admin,
            },
            TokenEntry {
                token: "tok-intel-secret-888".to_string(),
                scope: Scope::Intel,
            },
            TokenEntry {
                token: "tok-readonly-secret-777".to_string(),
                scope: Scope::ReadOnly,
            },
        ])
    }

    #[test]
    fn scope_matrix_enforces_all_15_role_method_combinations() {
        let auth = sample_authorizer();
        let cases: [(Scope, &str, [bool; 5]); 3] = [
            (
                Scope::Admin,
                "Bearer tok-admin-secret-999",
                [true, true, true, true, true],
            ),
            (
                Scope::Intel,
                "Bearer tok-intel-secret-888",
                [false, true, true, true, true],
            ),
            (
                Scope::ReadOnly,
                "Bearer tok-readonly-secret-777",
                [false, false, false, true, true],
            ),
        ];

        for (scope, header, expected_allowed) in cases {
            for (method, allowed) in ALL_METHODS.into_iter().zip(expected_allowed) {
                assert_eq!(
                    scope.allows(method),
                    allowed,
                    "Scope::allows mismatch for {scope} on {method}"
                );
                let result = auth.authorize_bearer(Some(header), method);
                if allowed {
                    assert_eq!(result, Ok(scope), "expected Ok for {scope} on {method}");
                } else {
                    assert_eq!(
                        result,
                        Err(AuthError::InsufficientScope { scope, method }),
                        "expected InsufficientScope for {scope} on {method}"
                    );
                }
            }
        }
    }

    #[test]
    fn bearer_header_parsing_accepts_valid_and_rejects_malformed_inputs() {
        let auth = sample_authorizer();

        assert_eq!(
            auth.authorize_bearer(
                Some("Bearer tok-admin-secret-999"),
                ControlMethod::ApplyRuleSet
            ),
            Ok(Scope::Admin)
        );
        assert_eq!(
            auth.authorize_bearer(None, ControlMethod::GetEngineStatus),
            Err(AuthError::MissingToken)
        );

        let malformed = [
            "",
            "Bearer",
            "Bearer ",
            "Basic tok-admin-secret-999",
            "bearer tok-admin-secret-999",
            " Bearer tok-admin-secret-999",
            "Bearer  tok-admin-secret-999",
            "Bearer tok-admin-secret-999 ",
            "Bearer tok-admin-secret-999\t",
            "Bearer tok-admin-secret-999\n",
            "Bearer tok-admin-secret-999\r\n",
            "Bearer tok admin",
            "Bearer tok\u{00a0}admin",
        ];
        for header in malformed {
            assert_eq!(
                auth.authorize_bearer(Some(header), ControlMethod::GetEngineStatus),
                Err(AuthError::MalformedHeader),
                "expected MalformedHeader for {header:?}"
            );
        }

        assert_eq!(
            auth.authorize_bearer(Some("Bearer wrong-token"), ControlMethod::GetEngineStatus),
            Err(AuthError::InvalidToken)
        );
    }

    #[test]
    fn empty_configured_token_never_authenticates_and_duplicates_fail_closed() {
        let auth = TokenAuthorizer::new([
            TokenEntry {
                token: String::new(),
                scope: Scope::Admin,
            },
            TokenEntry {
                token: "shared-tok".to_string(),
                scope: Scope::Admin,
            },
            TokenEntry {
                token: "shared-tok".to_string(),
                scope: Scope::ReadOnly,
            },
        ]);

        assert_eq!(
            auth.authorize_bearer(Some("Bearer "), ControlMethod::ApplyRuleSet),
            Err(AuthError::MalformedHeader)
        );
        assert_eq!(
            auth.authorize_bearer(Some("Bearer shared-tok"), ControlMethod::GetEngineStatus),
            Ok(Scope::ReadOnly)
        );
        assert_eq!(
            auth.authorize_bearer(Some("Bearer shared-tok"), ControlMethod::ApplyRuleSet),
            Err(AuthError::InsufficientScope {
                scope: Scope::ReadOnly,
                method: ControlMethod::ApplyRuleSet,
            })
        );
    }

    #[test]
    fn bearer_secret_validates_redacts_and_compares_in_constant_time() {
        let raw = "tok-secret-alpha-1";
        let secret = BearerSecret::try_new(raw).expect("valid printable ASCII secret");
        assert_eq!(secret.as_str(), raw);
        assert_eq!(secret.as_bytes(), raw.as_bytes());
        assert_eq!(format!("{secret:?}"), "BearerSecret(<redacted>)");
        assert!(!format!("{secret:?}").contains(raw));

        let same = BearerSecret::try_new(raw).expect("same secret");
        let diff = BearerSecret::try_new("tok-secret-beta-2").expect("different secret");
        assert_eq!(secret, same);
        assert_ne!(secret, diff);

        for invalid in [
            "",
            " leading",
            "trailing ",
            "with space",
            "with\ttab",
            "with\nnewline",
            "non\u{00a0}ascii",
        ] {
            assert_eq!(
                BearerSecret::try_new(invalid),
                Err(AuthError::MalformedHeader),
                "expected MalformedHeader for {invalid:?}"
            );
        }

        let entry = TokenEntry::from_secret(secret.clone(), Scope::Intel);
        assert_eq!(entry.scope, Scope::Intel);
        assert_eq!(entry.secret(), Ok(secret));
        let empty = TokenEntry {
            token: String::new(),
            scope: Scope::ReadOnly,
        };
        assert_eq!(empty.secret(), Err(AuthError::MalformedHeader));
    }

    #[test]
    fn token_entry_and_authorizer_debug_redact_secret_bytes() {
        let secret = "super-sensitive-bearer-value-42";
        let entry = TokenEntry {
            token: secret.to_string(),
            scope: Scope::Intel,
        };
        let entry_dbg = format!("{entry:?}");
        assert!(!entry_dbg.contains(secret));
        assert!(entry_dbg.contains("[REDACTED]"));
        assert!(entry_dbg.contains("Intel"));

        let auth = TokenAuthorizer::new([entry]);
        let auth_dbg = format!("{auth:?}");
        assert!(!auth_dbg.contains(secret));
        assert!(auth_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn constant_time_eq_handles_equal_unequal_and_mismatched_lengths() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"thunderwall", b"thunderwall"));
        assert!(!constant_time_eq(b"thunderwall", b"Xhunderwall"));
        assert!(!constant_time_eq(b"thunderwall", b"thundXrwall"));
        assert!(!constant_time_eq(b"thunderwall", b"thunderwalX"));
        assert!(!constant_time_eq(b"abc", b"abc\0"));
        assert!(!constant_time_eq(b"abc\0", b"abc"));
        assert!(!constant_time_eq(b"", b"a"));
        // Length difference of 256 guards against truncating `a.len() ^ b.len()` to u8.
        let short = vec![0u8; 1];
        let long = vec![0u8; 257];
        assert!(!constant_time_eq(&short, &long));
    }

    #[test]
    fn control_method_paths_match_engine_proto() {
        assert_eq!(
            ControlMethod::ApplyRuleSet.rpc_path(),
            "/thunderwall.engine.v1.FirewallControl/ApplyRuleSet"
        );
        assert_eq!(
            ControlMethod::PatchDataSet.rpc_path(),
            "/thunderwall.engine.v1.FirewallControl/PatchDataSet"
        );
        assert_eq!(
            ControlMethod::UpsertFlowOverride.rpc_path(),
            "/thunderwall.engine.v1.FirewallControl/UpsertFlowOverride"
        );
        assert_eq!(
            ControlMethod::GetEngineStatus.rpc_path(),
            "/thunderwall.engine.v1.FirewallControl/GetEngineStatus"
        );
        assert_eq!(
            ControlMethod::StreamFlowEvents.rpc_path(),
            "/thunderwall.engine.v1.FirewallTelemetry/StreamFlowEvents"
        );
    }
}
