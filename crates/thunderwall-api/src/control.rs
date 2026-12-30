//! Transport-agnostic `FirewallControl` core matching `proto/thunderwall/v1/engine.proto`.
//!
//! `ConnectRPC` handlers and standalone `FileWatch` reloads both flow through
//! [`ControlDispatcher`], ensuring identical Bearer RBAC checks and input validation before
//! any call reaches a [`DataPlaneSink`].

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;

use crate::auth::{AuthError, ControlMethod, TokenAuthorizer};
use crate::file_watch::FileChangeSet;

/// Maximum permitted TTL for an emergency flow override (24 hours).
pub const MAX_OVERRIDE_TTL_SEC: u32 = 86_400;

/// Verdict / enforcement action matching `thunderwall.engine.v1.Action`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Action {
    #[default]
    Unspecified,
    Allow,
    Drop,
    ShadowLog,
}

/// Rule enforcement mode matching `thunderwall.engine.v1.RuleMode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RuleMode {
    #[default]
    Unspecified,
    Enforce,
    Shadow,
}

/// Fail-mode policy matching `thunderwall.engine.v1.FailMode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FailMode {
    #[default]
    Unspecified,
    Open,
    Closed,
}

/// Inclusive L4 port range matching `thunderwall.engine.v1.PortRange`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PortRange {
    pub start: u32,
    pub end: u32,
}

/// Single firewall rule matching `thunderwall.engine.v1.Rule`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSpec {
    pub priority: u32,
    pub id: String,
    pub src_cidrs: Vec<String>,
    pub dst_cidrs: Vec<String>,
    pub ip_protos: Vec<u32>,
    pub dst_ports: Vec<PortRange>,
    pub cel_expr: String,
    pub action: Action,
    pub mode: RuleMode,
    pub max_packets: u32,
    pub max_bytes: u32,
}

/// Atomic rule-set snapshot request matching `thunderwall.engine.v1.RuleSetSnapshot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetRequest {
    pub version: String,
    pub rules: Vec<RuleSpec>,
    pub evict_existing: bool,
    pub default_fail_mode: FailMode,
}

/// Compilation/application receipt matching `thunderwall.engine.v1.ApplyReceipt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyReceipt {
    pub accepted: bool,
    pub active_version: String,
    pub generation: u32,
    pub error_code: String,
    pub error_detail: String,
    pub evicted_flows: u32,
}

/// `DataSet` kind matching `thunderwall.engine.v1.DataSetKind`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DataSetKind {
    #[default]
    Unspecified,
    Cidr,
    Domain,
    Ja4,
    EntityTag,
}

/// Entry in a `DataSetDelta` matching `thunderwall.engine.v1.DataSetEntry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataSetEntry {
    pub key: String,
    pub tag_bits: u64,
    pub ttl_sec: u32,
}

/// Incremental dataset patch request matching `thunderwall.engine.v1.DataSetDelta`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataSetDeltaRequest {
    pub set_id: String,
    pub kind: DataSetKind,
    pub upserts: Vec<DataSetEntry>,
    pub deletes: Vec<String>,
    pub replace_all: bool,
}

/// Dataset patch receipt matching `thunderwall.engine.v1.PatchReceipt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchReceipt {
    pub accepted: bool,
    pub revision: u64,
    pub applied_upserts: u32,
    pub applied_deletes: u32,
    pub error_detail: String,
}

/// Canonical 5-tuple plus VLAN identifier matching `thunderwall.engine.v1.FlowKey`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_proto: u8,
    pub vlan_id: u16,
}

/// Target selector matching `FlowOverrideRequest.target` in `engine.proto`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverrideTarget {
    Flow(FlowKey),
    Ip(String),
    Cidr(String),
}

/// Emergency TTL override request matching `thunderwall.engine.v1.FlowOverrideRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowOverrideRequest {
    pub target: OverrideTarget,
    pub action: Action,
    pub ttl_sec: u32,
    pub send_rst: bool,
    pub reason: String,
}

/// Override write receipt matching `thunderwall.engine.v1.OverrideReceipt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverrideReceipt {
    pub accepted: bool,
    pub override_id: u64,
    pub expire_unix_sec: u64,
    pub error_detail: String,
}

/// Per-worker status snapshot matching `thunderwall.engine.v1.WorkerStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerStatusSnapshot {
    pub worker_id: u32,
    pub last_heartbeat_age_ms: u64,
    pub overloaded: bool,
    pub rx_packets: u64,
    pub active_flows: u64,
    pub stage2_flows: u64,
    pub dropped_low_prio_events: u64,
    pub dropped_high_prio_events: u64,
}

/// Aggregate engine status snapshot matching `thunderwall.engine.v1.EngineStatus`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineStatusSnapshot {
    pub engine_version: String,
    pub active_policy_version: String,
    pub policy_generation: u32,
    pub degraded: bool,
    pub rss_bytes: u64,
    pub workers: Vec<WorkerStatusSnapshot>,
}

/// Control-plane error returned by validation, authorization, or a [`DataPlaneSink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// Bearer token authentication or scope check failed.
    Auth(AuthError),
    /// Request failed pre-sink contract validation.
    InvalidRequest { field: &'static str, detail: String },
    /// Sink rejected an otherwise well-formed request.
    Rejected { code: String, detail: String },
}

impl ControlError {
    fn invalid(field: &'static str, detail: impl Into<String>) -> Self {
        Self::InvalidRequest {
            field,
            detail: detail.into(),
        }
    }
}

impl From<AuthError> for ControlError {
    fn from(err: AuthError) -> Self {
        Self::Auth(err)
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auth(err) => write!(f, "authorization failed: {err}"),
            Self::InvalidRequest { field, detail } => {
                write!(f, "invalid request field '{field}': {detail}")
            }
            Self::Rejected { code, detail } => write!(f, "request rejected ({code}): {detail}"),
        }
    }
}

impl std::error::Error for ControlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Auth(err) => Some(err),
            Self::InvalidRequest { .. } | Self::Rejected { .. } => None,
        }
    }
}

/// Engine-side sink backing `FirewallControl` RPCs.
pub trait DataPlaneSink {
    /// Atomically validates, compiles, and swaps the active rule snapshot.
    ///
    /// # Errors
    /// Returns [`ControlError`] if the sink rejects the rule set.
    fn apply_rule_set(&mut self, req: &RuleSetRequest) -> Result<ApplyReceipt, ControlError>;

    /// Applies an in-place delta update to a named `DataSet` or `EntityTag` map.
    ///
    /// # Errors
    /// Returns [`ControlError`] if the sink rejects the delta.
    fn patch_data_set(&mut self, req: &DataSetDeltaRequest) -> Result<PatchReceipt, ControlError>;

    /// Inserts or updates a TTL-bounded emergency override entry.
    ///
    /// # Errors
    /// Returns [`ControlError`] if the sink rejects the override.
    fn upsert_flow_override(
        &mut self,
        req: &FlowOverrideRequest,
    ) -> Result<OverrideReceipt, ControlError>;

    /// Returns a point-in-time read-only snapshot of engine and worker health.
    fn engine_status(&self) -> EngineStatusSnapshot;
}

/// Summary of receipts produced when applying a [`FileChangeSet`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileApplySummary {
    pub rule_receipts: Vec<ApplyReceipt>,
    pub dataset_receipts: Vec<PatchReceipt>,
}

/// Validates a [`RuleSetRequest`] before dispatching to a [`DataPlaneSink`].
///
/// # Errors
/// Returns [`ControlError::InvalidRequest`] when `version` is empty/blank, any rule has an
/// empty/blank `id`, or any `PortRange` has `start > end` or `end > 65535`.
pub fn validate_rule_set(req: &RuleSetRequest) -> Result<(), ControlError> {
    if req.version.trim().is_empty() {
        return Err(ControlError::invalid(
            "version",
            "version must not be empty",
        ));
    }
    let max_port = u32::from(u16::MAX);
    for rule in &req.rules {
        if rule.id.trim().is_empty() {
            return Err(ControlError::invalid(
                "rules[].id",
                "rule id must not be empty",
            ));
        }
        for port in &rule.dst_ports {
            if port.start > port.end {
                return Err(ControlError::invalid(
                    "rules[].dst_ports",
                    format!(
                        "port range start {} exceeds end {} in rule '{}'",
                        port.start, port.end, rule.id
                    ),
                ));
            }
            if port.end > max_port {
                return Err(ControlError::invalid(
                    "rules[].dst_ports",
                    format!(
                        "port {} exceeds maximum {max_port} in rule '{}'",
                        port.end, rule.id
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Validates a [`DataSetDeltaRequest`] before dispatching to a [`DataPlaneSink`].
///
/// # Errors
/// Returns [`ControlError::InvalidRequest`] when `set_id` is empty/blank or `kind` is
/// [`DataSetKind::Unspecified`].
pub fn validate_data_set_delta(req: &DataSetDeltaRequest) -> Result<(), ControlError> {
    if req.set_id.trim().is_empty() {
        return Err(ControlError::invalid("set_id", "set_id must not be empty"));
    }
    if req.kind == DataSetKind::Unspecified {
        return Err(ControlError::invalid(
            "kind",
            "dataset kind must be specified",
        ));
    }
    Ok(())
}

/// Validates a [`FlowOverrideRequest`] before dispatching to a [`DataPlaneSink`].
///
/// # Errors
/// Returns [`ControlError::InvalidRequest`] when `action` is [`Action::Unspecified`],
/// `ttl_sec` is `0` or greater than [`MAX_OVERRIDE_TTL_SEC`], or an IP/CIDR target cannot be
/// parsed.
pub fn validate_flow_override(req: &FlowOverrideRequest) -> Result<(), ControlError> {
    if req.action == Action::Unspecified {
        return Err(ControlError::invalid(
            "action",
            "override action must be specified",
        ));
    }
    if req.ttl_sec == 0 || req.ttl_sec > MAX_OVERRIDE_TTL_SEC {
        return Err(ControlError::invalid(
            "ttl_sec",
            format!(
                "ttl_sec {} must be in 1..={MAX_OVERRIDE_TTL_SEC}",
                req.ttl_sec
            ),
        ));
    }
    match &req.target {
        OverrideTarget::Flow(_) => {}
        OverrideTarget::Ip(raw) => {
            parse_ip(raw)?;
        }
        OverrideTarget::Cidr(raw) => {
            parse_cidr(raw)?;
        }
    }
    Ok(())
}

/// Parses a strict IPv4 or IPv6 address string.
///
/// # Errors
/// Returns [`ControlError::InvalidRequest`] if `raw` is not a valid [`IpAddr`].
pub fn parse_ip(raw: &str) -> Result<IpAddr, ControlError> {
    raw.parse::<IpAddr>()
        .map_err(|err| ControlError::invalid("target.ip", format!("invalid IP '{raw}': {err}")))
}

/// Parses a strict CIDR string (`<ip>/<prefix>`).
///
/// # Errors
/// Returns [`ControlError::InvalidRequest`] if the address is invalid, the prefix is missing
/// or contains non-digit characters, or the prefix exceeds the address family width (32/128).
pub fn parse_cidr(raw: &str) -> Result<(IpAddr, u8), ControlError> {
    let Some((addr_str, prefix_str)) = raw.split_once('/') else {
        return Err(ControlError::invalid(
            "target.cidr",
            format!("CIDR '{raw}' must contain '/'"),
        ));
    };
    let addr = addr_str.parse::<IpAddr>().map_err(|err| {
        ControlError::invalid(
            "target.cidr",
            format!("invalid IP '{addr_str}' in CIDR '{raw}': {err}"),
        )
    })?;
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ControlError::invalid(
            "target.cidr",
            format!("invalid prefix '{prefix_str}' in CIDR '{raw}'"),
        ));
    }
    let prefix = prefix_str.parse::<u8>().map_err(|_| {
        ControlError::invalid(
            "target.cidr",
            format!("prefix '{prefix_str}' out of range in CIDR '{raw}'"),
        )
    })?;
    let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(ControlError::invalid(
            "target.cidr",
            format!("prefix {prefix} exceeds max {max_prefix} in CIDR '{raw}'"),
        ));
    }
    Ok((addr, prefix))
}

/// Authorized, validating dispatcher wrapping a [`DataPlaneSink`].
#[derive(Debug)]
pub struct ControlDispatcher<S> {
    authorizer: Option<TokenAuthorizer>,
    sink: S,
}

impl<S: DataPlaneSink> ControlDispatcher<S> {
    /// Creates a dispatcher enforcing `authorizer` when `Some`, or allowing local trusted
    /// calls (such as `uds`) when `None`.
    pub fn new(authorizer: Option<TokenAuthorizer>, sink: S) -> Self {
        Self { authorizer, sink }
    }

    /// Borrows the underlying sink for inspection.
    pub fn sink(&self) -> &S {
        &self.sink
    }

    /// Mutably borrows the underlying sink.
    pub fn sink_mut(&mut self) -> &mut S {
        &mut self.sink
    }

    /// Consumes the dispatcher and returns the underlying sink.
    pub fn into_sink(self) -> S {
        self.sink
    }

    /// Authorizes a `FirewallTelemetry/StreamFlowEvents` subscription.
    ///
    /// # Errors
    /// Returns [`ControlError::Auth`] when Bearer authentication or scope check fails.
    pub fn authorize_telemetry(&self, auth_header: Option<&str>) -> Result<(), ControlError> {
        self.authorize(auth_header, ControlMethod::StreamFlowEvents)
    }

    /// Authorizes, validates, and applies a rule-set snapshot.
    ///
    /// # Errors
    /// Returns [`ControlError::Auth`], [`ControlError::InvalidRequest`], or a sink rejection.
    pub fn apply_rule_set(
        &mut self,
        auth_header: Option<&str>,
        req: &RuleSetRequest,
    ) -> Result<ApplyReceipt, ControlError> {
        self.authorize(auth_header, ControlMethod::ApplyRuleSet)?;
        self.apply_rule_set_internal(req)
    }

    /// Authorizes, validates, and applies a dataset delta patch.
    ///
    /// # Errors
    /// Returns [`ControlError::Auth`], [`ControlError::InvalidRequest`], or a sink rejection.
    pub fn patch_data_set(
        &mut self,
        auth_header: Option<&str>,
        req: &DataSetDeltaRequest,
    ) -> Result<PatchReceipt, ControlError> {
        self.authorize(auth_header, ControlMethod::PatchDataSet)?;
        self.patch_data_set_internal(req)
    }

    /// Authorizes, validates, and upserts an emergency TTL flow override.
    ///
    /// # Errors
    /// Returns [`ControlError::Auth`], [`ControlError::InvalidRequest`], or a sink rejection.
    pub fn upsert_flow_override(
        &mut self,
        auth_header: Option<&str>,
        req: &FlowOverrideRequest,
    ) -> Result<OverrideReceipt, ControlError> {
        self.authorize(auth_header, ControlMethod::UpsertFlowOverride)?;
        validate_flow_override(req)?;
        self.sink.upsert_flow_override(req)
    }

    /// Authorizes and returns a read-only engine status snapshot.
    ///
    /// # Errors
    /// Returns [`ControlError::Auth`] when Bearer authentication or scope check fails.
    pub fn get_engine_status(
        &self,
        auth_header: Option<&str>,
    ) -> Result<EngineStatusSnapshot, ControlError> {
        self.authorize(auth_header, ControlMethod::GetEngineStatus)?;
        Ok(self.sink.engine_status())
    }

    /// Applies standalone `FileWatch` changes through the exact same validation and
    /// [`DataPlaneSink`] path as remote `ApplyRuleSet` / `PatchDataSet` RPCs.
    ///
    /// This in-process path skips remote Bearer token checks while enforcing identical
    /// request validation.
    ///
    /// # Errors
    /// Returns [`ControlError`] if either loader fails, any produced request fails
    /// validation, or the sink rejects an update.
    pub fn apply_file_changes<FR, FD>(
        &mut self,
        changes: &FileChangeSet,
        mut load_rules: FR,
        mut load_dataset: FD,
    ) -> Result<FileApplySummary, ControlError>
    where
        FR: FnMut(&FileChangeSet) -> Result<Option<RuleSetRequest>, ControlError>,
        FD: FnMut(&Path) -> Result<Option<DataSetDeltaRequest>, ControlError>,
    {
        if changes.is_empty() {
            return Ok(FileApplySummary::default());
        }

        let mut summary = FileApplySummary::default();
        if let Some(rules_req) = load_rules(changes)? {
            summary
                .rule_receipts
                .push(self.apply_rule_set_internal(&rules_req)?);
        }

        for path in changes
            .added
            .iter()
            .chain(&changes.modified)
            .chain(&changes.removed)
        {
            if let Some(delta_req) = load_dataset(path)? {
                summary
                    .dataset_receipts
                    .push(self.patch_data_set_internal(&delta_req)?);
            }
        }
        Ok(summary)
    }

    fn apply_rule_set_internal(
        &mut self,
        req: &RuleSetRequest,
    ) -> Result<ApplyReceipt, ControlError> {
        validate_rule_set(req)?;
        self.sink.apply_rule_set(req)
    }

    fn patch_data_set_internal(
        &mut self,
        req: &DataSetDeltaRequest,
    ) -> Result<PatchReceipt, ControlError> {
        validate_data_set_delta(req)?;
        self.sink.patch_data_set(req)
    }

    fn authorize(
        &self,
        auth_header: Option<&str>,
        method: ControlMethod,
    ) -> Result<(), ControlError> {
        if let Some(authorizer) = &self.authorizer {
            authorizer.authorize_bearer(auth_header, method)?;
        }
        Ok(())
    }
}

/// Deterministic in-memory [`DataPlaneSink`] for unit tests and local dry-runs.
#[derive(Clone, Debug)]
pub struct InMemoryControlSink {
    engine_version: String,
    active_policy_version: String,
    policy_generation: u32,
    active_rules: Vec<RuleSpec>,
    datasets: BTreeMap<String, (DataSetKind, BTreeMap<String, DataSetEntry>)>,
    dataset_revision: u64,
    overrides: BTreeMap<u64, FlowOverrideRequest>,
    next_override_id: u64,
    degraded: bool,
    rss_bytes: u64,
    workers: Vec<WorkerStatusSnapshot>,
    now_unix_sec: u64,
}

impl Default for InMemoryControlSink {
    fn default() -> Self {
        Self {
            engine_version: env!("CARGO_PKG_VERSION").to_string(),
            active_policy_version: String::new(),
            policy_generation: 0,
            active_rules: Vec::new(),
            datasets: BTreeMap::new(),
            dataset_revision: 0,
            overrides: BTreeMap::new(),
            next_override_id: 1,
            degraded: false,
            rss_bytes: 0,
            workers: Vec::new(),
            now_unix_sec: 0,
        }
    }
}

impl InMemoryControlSink {
    /// Creates an empty sink reporting `engine_version`.
    pub fn new(engine_version: impl Into<String>) -> Self {
        Self {
            engine_version: engine_version.into(),
            ..Self::default()
        }
    }

    /// Sets the synthetic clock used to compute `expire_unix_sec` on overrides.
    pub fn set_now_unix_sec(&mut self, now_unix_sec: u64) {
        self.now_unix_sec = now_unix_sec;
    }

    /// Returns the currently active rule slice.
    pub fn active_rules(&self) -> &[RuleSpec] {
        &self.active_rules
    }

    /// Returns the stored kind and entries for `set_id`, if present.
    pub fn dataset(&self, set_id: &str) -> Option<(DataSetKind, &BTreeMap<String, DataSetEntry>)> {
        self.datasets
            .get(set_id)
            .map(|(kind, entries)| (*kind, entries))
    }

    /// Returns all stored overrides keyed by `override_id`.
    pub fn overrides(&self) -> &BTreeMap<u64, FlowOverrideRequest> {
        &self.overrides
    }

    /// Returns the current policy generation counter.
    pub fn policy_generation(&self) -> u32 {
        self.policy_generation
    }

    /// Returns the current dataset revision counter.
    pub fn dataset_revision(&self) -> u64 {
        self.dataset_revision
    }
}

impl DataPlaneSink for InMemoryControlSink {
    fn apply_rule_set(&mut self, req: &RuleSetRequest) -> Result<ApplyReceipt, ControlError> {
        self.policy_generation = self.policy_generation.saturating_add(1);
        self.active_policy_version.clone_from(&req.version);
        self.active_rules.clone_from(&req.rules);
        Ok(ApplyReceipt {
            accepted: true,
            active_version: self.active_policy_version.clone(),
            generation: self.policy_generation,
            error_code: String::new(),
            error_detail: String::new(),
            evicted_flows: 0,
        })
    }

    fn patch_data_set(&mut self, req: &DataSetDeltaRequest) -> Result<PatchReceipt, ControlError> {
        let entry = self
            .datasets
            .entry(req.set_id.clone())
            .or_insert_with(|| (req.kind, BTreeMap::new()));
        entry.0 = req.kind;
        if req.replace_all {
            entry.1.clear();
        }

        let mut applied_upserts = 0u32;
        for item in &req.upserts {
            entry.1.insert(item.key.clone(), item.clone());
            applied_upserts = applied_upserts.saturating_add(1);
        }

        let mut applied_deletes = 0u32;
        for key in &req.deletes {
            if entry.1.remove(key).is_some() {
                applied_deletes = applied_deletes.saturating_add(1);
            }
        }

        self.dataset_revision = self.dataset_revision.saturating_add(1);
        Ok(PatchReceipt {
            accepted: true,
            revision: self.dataset_revision,
            applied_upserts,
            applied_deletes,
            error_detail: String::new(),
        })
    }

    fn upsert_flow_override(
        &mut self,
        req: &FlowOverrideRequest,
    ) -> Result<OverrideReceipt, ControlError> {
        let override_id = self.next_override_id;
        self.next_override_id = self.next_override_id.saturating_add(1);
        let expire_unix_sec = self.now_unix_sec.saturating_add(u64::from(req.ttl_sec));
        self.overrides.insert(override_id, req.clone());
        Ok(OverrideReceipt {
            accepted: true,
            override_id,
            expire_unix_sec,
            error_detail: String::new(),
        })
    }

    fn engine_status(&self) -> EngineStatusSnapshot {
        EngineStatusSnapshot {
            engine_version: self.engine_version.clone(),
            active_policy_version: self.active_policy_version.clone(),
            policy_generation: self.policy_generation,
            degraded: self.degraded,
            rss_bytes: self.rss_bytes,
            workers: self.workers.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{Scope, TokenEntry};
    use std::path::PathBuf;

    const ADMIN_HEADER: &str = "Bearer tok-admin";
    const INTEL_HEADER: &str = "Bearer tok-intel";
    const READONLY_HEADER: &str = "Bearer tok-readonly";

    fn dispatcher_with_auth() -> ControlDispatcher<InMemoryControlSink> {
        let auth = TokenAuthorizer::new([
            TokenEntry {
                token: "tok-admin".to_string(),
                scope: Scope::Admin,
            },
            TokenEntry {
                token: "tok-intel".to_string(),
                scope: Scope::Intel,
            },
            TokenEntry {
                token: "tok-readonly".to_string(),
                scope: Scope::ReadOnly,
            },
        ]);
        let mut sink = InMemoryControlSink::new("0.1.0-test");
        sink.set_now_unix_sec(1_700_000_000);
        ControlDispatcher::new(Some(auth), sink)
    }

    fn valid_rule_set() -> RuleSetRequest {
        RuleSetRequest {
            version: "v1".to_string(),
            rules: vec![RuleSpec {
                priority: 10,
                id: "block-bad-dns".to_string(),
                src_cidrs: vec!["10.0.0.0/8".to_string()],
                dst_cidrs: vec!["0.0.0.0/0".to_string()],
                ip_protos: vec![17],
                dst_ports: vec![PortRange { start: 53, end: 53 }],
                cel_expr: "dns.label_max_len > 48".to_string(),
                action: Action::Drop,
                mode: RuleMode::Enforce,
                max_packets: 16,
                max_bytes: 16_384,
            }],
            evict_existing: true,
            default_fail_mode: FailMode::Closed,
        }
    }

    fn valid_dataset_delta() -> DataSetDeltaRequest {
        DataSetDeltaRequest {
            set_id: "deny-cidrs".to_string(),
            kind: DataSetKind::Cidr,
            upserts: vec![DataSetEntry {
                key: "198.51.100.0/24".to_string(),
                tag_bits: 0,
                ttl_sec: 300,
            }],
            deletes: Vec::new(),
            replace_all: false,
        }
    }

    fn valid_override(target: OverrideTarget) -> FlowOverrideRequest {
        FlowOverrideRequest {
            target,
            action: Action::Drop,
            ttl_sec: 300,
            send_rst: true,
            reason: "emergency-block".to_string(),
        }
    }

    #[test]
    fn rbac_matrix_gates_all_control_and_telemetry_methods() {
        let mut dispatcher = dispatcher_with_auth();
        let rules = valid_rule_set();
        let delta = valid_dataset_delta();
        let ovr = valid_override(OverrideTarget::Ip("203.0.113.7".to_string()));

        // ReadOnly cannot invoke any mutating RPC and sink stays untouched.
        assert_eq!(
            dispatcher.apply_rule_set(Some(READONLY_HEADER), &rules),
            Err(ControlError::Auth(AuthError::InsufficientScope {
                scope: Scope::ReadOnly,
                method: ControlMethod::ApplyRuleSet,
            }))
        );
        assert_eq!(
            dispatcher.patch_data_set(Some(READONLY_HEADER), &delta),
            Err(ControlError::Auth(AuthError::InsufficientScope {
                scope: Scope::ReadOnly,
                method: ControlMethod::PatchDataSet,
            }))
        );
        assert_eq!(
            dispatcher.upsert_flow_override(Some(READONLY_HEADER), &ovr),
            Err(ControlError::Auth(AuthError::InsufficientScope {
                scope: Scope::ReadOnly,
                method: ControlMethod::UpsertFlowOverride,
            }))
        );
        assert!(dispatcher.get_engine_status(Some(READONLY_HEADER)).is_ok());
        assert!(
            dispatcher
                .authorize_telemetry(Some(READONLY_HEADER))
                .is_ok()
        );
        assert_eq!(dispatcher.sink().policy_generation(), 0);
        assert_eq!(dispatcher.sink().dataset_revision(), 0);
        assert!(dispatcher.sink().overrides().is_empty());

        // Intel is denied ApplyRuleSet, allowed PatchDataSet / UpsertFlowOverride / status / telemetry.
        assert_eq!(
            dispatcher.apply_rule_set(Some(INTEL_HEADER), &rules),
            Err(ControlError::Auth(AuthError::InsufficientScope {
                scope: Scope::Intel,
                method: ControlMethod::ApplyRuleSet,
            }))
        );
        assert!(
            dispatcher
                .patch_data_set(Some(INTEL_HEADER), &delta)
                .is_ok()
        );
        assert!(
            dispatcher
                .upsert_flow_override(Some(INTEL_HEADER), &ovr)
                .is_ok()
        );
        assert!(dispatcher.get_engine_status(Some(INTEL_HEADER)).is_ok());
        assert!(dispatcher.authorize_telemetry(Some(INTEL_HEADER)).is_ok());
        assert_eq!(dispatcher.sink().policy_generation(), 0);
        assert_eq!(dispatcher.sink().dataset_revision(), 1);
        assert_eq!(dispatcher.sink().overrides().len(), 1);

        // Missing token is rejected when authorizer is configured.
        assert_eq!(
            dispatcher.get_engine_status(None),
            Err(ControlError::Auth(AuthError::MissingToken))
        );

        // Admin is allowed on all methods.
        let receipt = dispatcher
            .apply_rule_set(Some(ADMIN_HEADER), &rules)
            .expect("admin apply");
        assert!(receipt.accepted);
        assert_eq!(receipt.active_version, "v1");
        assert_eq!(receipt.generation, 1);
        assert!(dispatcher.authorize_telemetry(Some(ADMIN_HEADER)).is_ok());

        let status = dispatcher
            .get_engine_status(Some(ADMIN_HEADER))
            .expect("admin status");
        assert_eq!(status.engine_version, "0.1.0-test");
        assert_eq!(status.active_policy_version, "v1");
        assert_eq!(status.policy_generation, 1);
    }

    #[test]
    fn validation_rejects_bad_rule_sets_and_dataset_deltas_without_mutating_sink() {
        let mut dispatcher = dispatcher_with_auth();

        let mut empty_ver = valid_rule_set();
        empty_ver.version = "   ".to_string();
        assert!(matches!(
            dispatcher.apply_rule_set(Some(ADMIN_HEADER), &empty_ver),
            Err(ControlError::InvalidRequest {
                field: "version",
                ..
            })
        ));

        let mut empty_rule_id = valid_rule_set();
        empty_rule_id.rules[0].id.clear();
        assert!(matches!(
            dispatcher.apply_rule_set(Some(ADMIN_HEADER), &empty_rule_id),
            Err(ControlError::InvalidRequest {
                field: "rules[].id",
                ..
            })
        ));

        let mut inverted_port = valid_rule_set();
        inverted_port.rules[0].dst_ports = vec![PortRange {
            start: 443,
            end: 80,
        }];
        assert!(matches!(
            dispatcher.apply_rule_set(Some(ADMIN_HEADER), &inverted_port),
            Err(ControlError::InvalidRequest {
                field: "rules[].dst_ports",
                ..
            })
        ));

        let mut out_of_range_port = valid_rule_set();
        out_of_range_port.rules[0].dst_ports = vec![PortRange {
            start: 1,
            end: 65_536,
        }];
        assert!(matches!(
            dispatcher.apply_rule_set(Some(ADMIN_HEADER), &out_of_range_port),
            Err(ControlError::InvalidRequest {
                field: "rules[].dst_ports",
                ..
            })
        ));

        let mut empty_set = valid_dataset_delta();
        empty_set.set_id = String::new();
        assert!(matches!(
            dispatcher.patch_data_set(Some(ADMIN_HEADER), &empty_set),
            Err(ControlError::InvalidRequest {
                field: "set_id",
                ..
            })
        ));

        let mut unspecified_kind = valid_dataset_delta();
        unspecified_kind.kind = DataSetKind::Unspecified;
        assert!(matches!(
            dispatcher.patch_data_set(Some(ADMIN_HEADER), &unspecified_kind),
            Err(ControlError::InvalidRequest { field: "kind", .. })
        ));

        assert_eq!(dispatcher.sink().policy_generation(), 0);
        assert_eq!(dispatcher.sink().dataset_revision(), 0);
    }

    #[test]
    fn validation_rejects_bad_flow_overrides_without_mutating_sink() {
        let mut dispatcher = dispatcher_with_auth();

        let bad_ttl_zero = FlowOverrideRequest {
            ttl_sec: 0,
            ..valid_override(OverrideTarget::Ip("10.0.0.1".to_string()))
        };
        assert!(matches!(
            dispatcher.upsert_flow_override(Some(ADMIN_HEADER), &bad_ttl_zero),
            Err(ControlError::InvalidRequest {
                field: "ttl_sec",
                ..
            })
        ));

        let bad_ttl_high = FlowOverrideRequest {
            ttl_sec: MAX_OVERRIDE_TTL_SEC + 1,
            ..valid_override(OverrideTarget::Ip("10.0.0.1".to_string()))
        };
        assert!(matches!(
            dispatcher.upsert_flow_override(Some(ADMIN_HEADER), &bad_ttl_high),
            Err(ControlError::InvalidRequest {
                field: "ttl_sec",
                ..
            })
        ));

        let bad_action = FlowOverrideRequest {
            action: Action::Unspecified,
            ..valid_override(OverrideTarget::Ip("10.0.0.1".to_string()))
        };
        assert!(matches!(
            dispatcher.upsert_flow_override(Some(ADMIN_HEADER), &bad_action),
            Err(ControlError::InvalidRequest {
                field: "action",
                ..
            })
        ));

        for bad_ip in ["", "999.0.0.1", "10.0.0.1/24", " 10.0.0.1"] {
            let req = valid_override(OverrideTarget::Ip(bad_ip.to_string()));
            assert!(
                matches!(
                    dispatcher.upsert_flow_override(Some(ADMIN_HEADER), &req),
                    Err(ControlError::InvalidRequest {
                        field: "target.ip",
                        ..
                    })
                ),
                "expected invalid IP rejection for {bad_ip:?}"
            );
        }

        for bad_cidr in [
            "10.0.0.1",
            "10.0.0.0/33",
            "10.0.0.0/+24",
            "10.0.0.0/",
            "10.0.0.0/24/8",
            "2001:db8::/129",
            "not-an-ip/16",
        ] {
            let req = valid_override(OverrideTarget::Cidr(bad_cidr.to_string()));
            assert!(
                matches!(
                    dispatcher.upsert_flow_override(Some(ADMIN_HEADER), &req),
                    Err(ControlError::InvalidRequest {
                        field: "target.cidr",
                        ..
                    })
                ),
                "expected invalid CIDR rejection for {bad_cidr:?}"
            );
        }

        assert!(dispatcher.sink().overrides().is_empty());
    }

    #[test]
    fn valid_overrides_and_dataset_replace_delete_update_in_memory_sink() {
        let mut dispatcher = dispatcher_with_auth();

        let ovr_v4 = valid_override(OverrideTarget::Cidr("192.0.2.0/24".to_string()));
        let r1 = dispatcher
            .upsert_flow_override(Some(INTEL_HEADER), &ovr_v4)
            .expect("valid v4 cidr");
        assert!(r1.accepted);
        assert_eq!(r1.override_id, 1);
        assert_eq!(r1.expire_unix_sec, 1_700_000_300);

        let ovr_v6 = FlowOverrideRequest {
            ttl_sec: MAX_OVERRIDE_TTL_SEC,
            ..valid_override(OverrideTarget::Cidr("2001:db8::/128".to_string()))
        };
        let r2 = dispatcher
            .upsert_flow_override(Some(INTEL_HEADER), &ovr_v6)
            .expect("valid v6 cidr at max ttl");
        assert_eq!(r2.override_id, 2);
        assert_eq!(r2.expire_unix_sec, 1_700_086_400);

        let ovr_flow = valid_override(OverrideTarget::Flow(FlowKey {
            src_ip: "10.0.0.1".parse().unwrap(),
            dst_ip: "10.0.0.2".parse().unwrap(),
            src_port: 12345,
            dst_port: 443,
            ip_proto: 6,
            vlan_id: 100,
        }));
        let r3 = dispatcher
            .upsert_flow_override(Some(ADMIN_HEADER), &ovr_flow)
            .expect("valid flow key override");
        assert_eq!(r3.override_id, 3);

        // Initial upsert + replace_all + delete (including a nonexistent key).
        let p1 = dispatcher
            .patch_data_set(Some(INTEL_HEADER), &valid_dataset_delta())
            .expect("patch 1");
        assert_eq!(p1.revision, 1);
        assert_eq!(p1.applied_upserts, 1);
        assert_eq!(p1.applied_deletes, 0);

        let replace = DataSetDeltaRequest {
            set_id: "deny-cidrs".to_string(),
            kind: DataSetKind::Cidr,
            upserts: vec![DataSetEntry {
                key: "203.0.113.0/24".to_string(),
                tag_bits: 1,
                ttl_sec: 60,
            }],
            deletes: vec!["203.0.113.0/24".to_string(), "missing".to_string()],
            replace_all: true,
        };
        let p2 = dispatcher
            .patch_data_set(Some(INTEL_HEADER), &replace)
            .expect("patch 2");
        assert_eq!(p2.revision, 2);
        assert_eq!(p2.applied_upserts, 1);
        assert_eq!(p2.applied_deletes, 1);
        let (kind, entries) = dispatcher.sink().dataset("deny-cidrs").expect("dataset");
        assert_eq!(kind, DataSetKind::Cidr);
        assert!(entries.is_empty());
    }

    #[test]
    fn apply_file_changes_reuses_validation_and_sink_pipeline() {
        let mut dispatcher = dispatcher_with_auth();
        let empty = FileChangeSet::default();
        let empty_summary = dispatcher
            .apply_file_changes(&empty, |_| unreachable!(), |_| unreachable!())
            .expect("empty changeset");
        assert_eq!(empty_summary, FileApplySummary::default());

        let changes = FileChangeSet {
            added: vec![PathBuf::from("/etc/thunderwall/datasets/deny.txt")],
            modified: vec![PathBuf::from("/etc/thunderwall/rules/base.yaml")],
            removed: Vec::new(),
        };
        let summary = dispatcher
            .apply_file_changes(
                &changes,
                |_| Ok(Some(valid_rule_set())),
                |path| {
                    if path.ends_with("deny.txt") {
                        Ok(Some(valid_dataset_delta()))
                    } else {
                        Ok(None)
                    }
                },
            )
            .expect("valid file changes");
        assert_eq!(summary.rule_receipts.len(), 1);
        assert_eq!(summary.dataset_receipts.len(), 1);
        assert_eq!(dispatcher.sink().active_rules().len(), 1);
        assert_eq!(dispatcher.sink().dataset_revision(), 1);

        // Invalid request emitted by a loader must still be rejected before touching sink.
        let bad_res = dispatcher.apply_file_changes(
            &changes,
            |_| {
                let mut req = valid_rule_set();
                req.version.clear();
                Ok(Some(req))
            },
            |_| Ok(None),
        );
        assert!(matches!(
            bad_res,
            Err(ControlError::InvalidRequest {
                field: "version",
                ..
            })
        ));
        assert_eq!(dispatcher.sink().policy_generation(), 1);
    }
}
