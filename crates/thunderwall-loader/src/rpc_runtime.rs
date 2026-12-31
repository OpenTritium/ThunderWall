//! Optional `ConnectRPC` runtime and bounded control-plane command bridge for `thunderwall-loader`.
//!
//! Runs the async `ConnectRPC` server and telemetry pump on a dedicated `"tw-core0-rpc"` thread
//! so the `AF_XDP` / L1 data-plane thread remains non-blocking and communicates over a bounded
//! [`std::sync::mpsc`] command channel plus [`DualTelemetryRing`].

use std::io;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use buffa::EnumValue;
use thunderwall_api::{
    DualTelemetryRing, FlowEventKind, OverrideOp, OverrideTarget, TelemetryFlowKey,
    TokenAuthorizer, ValidatedOverride,
};
use thunderwall_common::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use thunderwall_policy::PolicySnapshot;
use thunderwall_rpc::metrics::{MetricsConfig, serve_metrics_listener};
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use thunderwall_rpc::reverse::{ReverseAgentConfig, run_reverse_agent};
use thunderwall_rpc::tls::{HotReloadClientTls, HotReloadServerTls, serve_tls_listener};
use thunderwall_rpc::{
    Action as RpcAction, BindMode, ControlPlaneHook, DataSetDelta, DataSetKind, EngineState,
    FlowEvent, FlowEventBatch as RpcFlowEventBatch, FlowInterimUpdate, FlowKey, FlowSummary,
    FlowVerdict, HookError, HookErrorCode, PatchHookResult, ThunderwallRpcService,
    build_router_for_service, serve_uds,
};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};

/// Default bounded capacity of the control-plane-to-L1 command queue.
pub const DEFAULT_CMD_QUEUE_CAPACITY: usize = 64;

/// Default deadline for waiting on an L1 reply to a control-plane command.
pub const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(5);

/// Polling interval for draining [`DualTelemetryRing`] into [`EngineState`].
pub const TELEMETRY_PUMP_INTERVAL: Duration = Duration::from_millis(25);

/// Maximum number of telemetry events drained per pump tick.
pub const TELEMETRY_MAX_BATCH: usize = 64;

/// Validated, target-specific dataset patch payload for Stage 0 eBPF or live in-memory datasets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataSetPatchPayload {
    /// `IP_TAG_V4_MAP` updates pairing IPv4 octets with non-zero entity tags.
    IpTagV4 {
        upserts: Vec<([u8; 4], NonZeroU32)>,
        deletes: Vec<[u8; 4]>,
    },
    /// `STAGE0_DENY_V4` and `STAGE0_DENY_V6` canonical masked CIDR updates.
    Stage0DenyCidr {
        upserts_v4: Vec<Ipv4Cidr>,
        upserts_v6: Vec<Ipv6Cidr>,
        deletes_v4: Vec<Ipv4Cidr>,
        deletes_v6: Vec<Ipv6Cidr>,
    },
    /// `STAGE0_BYPASS_V4` and `STAGE0_BYPASS_V6` canonical masked CIDR updates with non-zero group masks.
    Stage0BypassCidr {
        upserts: Vec<(IpCidr, NonZeroU32)>,
        deletes: Vec<IpCidr>,
    },
    /// Live in-memory `DOMAIN` set updates.
    Domain {
        set_id: String,
        upserts: Vec<String>,
        deletes: Vec<String>,
    },
    /// Live in-memory `JA4` set updates.
    Ja4 {
        set_id: String,
        upserts: Vec<String>,
        deletes: Vec<String>,
    },
}

impl DataSetPatchPayload {
    /// Returns a concise static label identifying the target dataset kind for logs.
    pub const fn kind_label(&self) -> &'static str {
        match self {
            Self::IpTagV4 { .. } => "IpTagV4",
            Self::Stage0DenyCidr { .. } => "Stage0DenyCidr",
            Self::Stage0BypassCidr { .. } => "Stage0BypassCidr",
            Self::Domain { .. } => "Domain",
            Self::Ja4 { .. } => "Ja4",
        }
    }

    /// Returns `(upsert_count, delete_count)` carried by this payload.
    pub fn counts(&self) -> (usize, usize) {
        match self {
            Self::IpTagV4 { upserts, deletes } => (upserts.len(), deletes.len()),
            Self::Stage0DenyCidr {
                upserts_v4,
                upserts_v6,
                deletes_v4,
                deletes_v6,
            } => (
                upserts_v4.len() + upserts_v6.len(),
                deletes_v4.len() + deletes_v6.len(),
            ),
            Self::Stage0BypassCidr { upserts, deletes } => (upserts.len(), deletes.len()),
            Self::Domain {
                upserts, deletes, ..
            }
            | Self::Ja4 {
                upserts, deletes, ..
            } => (upserts.len(), deletes.len()),
        }
    }
}

/// Validated control-plane mutation sent from the RPC thread to the L1 data-plane loop.
#[derive(Debug)]
pub enum ControlCmd {
    ApplyPolicy {
        version: String,
        generation: u32,
        snapshot: Arc<PolicySnapshot>,
        evict_existing: bool,
        reply: mpsc::SyncSender<Result<u64, HookError>>,
    },
    UpsertOverride {
        override_id: u64,
        target: OverrideTarget,
        op: OverrideOp,
        rule_id: u32,
        priority: u32,
        reply: mpsc::SyncSender<Result<(), HookError>>,
    },
    PatchDataSet {
        payload: DataSetPatchPayload,
        replace_all: bool,
        evict_existing: bool,
        reply: mpsc::SyncSender<Result<PatchHookResult, HookError>>,
    },
}

/// [`ControlPlaneHook`] adapter that validates RPC requests and forwards [`ControlCmd`] values
/// over a bounded synchronous channel to the L1 data-plane loop.
#[derive(Debug)]
pub struct ChannelControlHook {
    // `mpsc::SyncSender` is `Send` but not `Sync`; guard only the enqueue call and release before
    // waiting on the reply channel.
    tx: Mutex<mpsc::SyncSender<ControlCmd>>,
    timeout: Duration,
}

impl ChannelControlHook {
    /// Creates a new hook backed by `tx` and waiting up to `timeout` for each L1 reply.
    pub fn new(tx: mpsc::SyncSender<ControlCmd>, timeout: Duration) -> Self {
        Self {
            tx: Mutex::new(tx),
            timeout,
        }
    }

    fn send_and_wait<T>(
        &self,
        cmd: ControlCmd,
        reply_rx: &mpsc::Receiver<Result<T, HookError>>,
    ) -> Result<T, HookError> {
        let send_res = {
            let guard = self.tx.lock().unwrap_or_else(PoisonError::into_inner);
            guard.send(cmd)
        };
        if send_res.is_err() {
            return Err(HookError::new(
                HookErrorCode::Unavailable,
                "data plane control channel closed",
            ));
        }
        match reply_rx.recv_timeout(self.timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(HookError::new(
                HookErrorCode::DeadlineExceeded,
                format!(
                    "data plane control command timed out after {} ms",
                    self.timeout.as_millis()
                ),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(HookError::new(
                HookErrorCode::Unavailable,
                "data plane control channel closed",
            )),
        }
    }
}

impl ControlPlaneHook for ChannelControlHook {
    fn on_apply_policy(
        &self,
        version: &str,
        generation: u32,
        snapshot: &Arc<PolicySnapshot>,
        evict_existing: bool,
    ) -> Result<u64, HookError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let cmd = ControlCmd::ApplyPolicy {
            version: version.to_owned(),
            generation,
            snapshot: Arc::clone(snapshot),
            evict_existing,
            reply: reply_tx,
        };
        self.send_and_wait(cmd, &reply_rx)
    }

    fn on_upsert_override(
        &self,
        override_id: u64,
        req: &ValidatedOverride,
    ) -> Result<(), HookError> {
        let rule_id = u32::try_from(override_id).unwrap_or(u32::MAX);
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let cmd = ControlCmd::UpsertOverride {
            override_id,
            target: req.target,
            op: req.op,
            rule_id,
            priority: req.priority,
            reply: reply_tx,
        };
        self.send_and_wait(cmd, &reply_rx)
    }

    fn on_patch_dataset(
        &self,
        req: &DataSetDelta,
        next_revision: u64,
    ) -> Result<(u32, u32), HookError> {
        self.on_patch_dataset_ex(req, next_revision)
            .map(|r| (r.applied_upserts, r.applied_deletes))
    }

    fn on_patch_dataset_ex(
        &self,
        req: &DataSetDelta,
        _next_revision: u64,
    ) -> Result<PatchHookResult, HookError> {
        let (payload, replace_all) = convert_dataset_delta(req)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let cmd = ControlCmd::PatchDataSet {
            payload,
            replace_all,
            evict_existing: req.evict_existing,
            reply: reply_tx,
        };
        self.send_and_wait(cmd, &reply_rx)
    }
}

fn parse_nonzero_tag_u32(
    kind_label: &str,
    key: &str,
    tag_bits: u64,
) -> Result<NonZeroU32, HookError> {
    let tag = u32::try_from(tag_bits).map_err(|_| {
        HookError::new(
            HookErrorCode::InvalidArgument,
            format!(
                "tag_bits {tag_bits} exceeds {} for {kind_label} entry {key:?}",
                u32::MAX
            ),
        )
    })?;
    NonZeroU32::new(tag).ok_or_else(|| {
        HookError::new(
            HookErrorCode::InvalidArgument,
            format!("tag_bits must be non-zero for {kind_label} entry {key:?}"),
        )
    })
}

fn parse_cidr_arg(kind_label: &str, role: &str, raw: &str) -> Result<IpCidr, HookError> {
    IpCidr::parse(raw).map_err(|err| {
        HookError::new(
            HookErrorCode::InvalidArgument,
            format!("invalid CIDR {raw:?} for {kind_label}{role}: {err}"),
        )
    })
}

fn convert_ip_tag_v4_delta(req: &DataSetDelta) -> Result<DataSetPatchPayload, HookError> {
    let mut upserts = Vec::with_capacity(req.upserts.len());
    for entry in &req.upserts {
        let tag = parse_nonzero_tag_u32("IpTagV4", &entry.key, entry.tag_bits)?;
        let ip = entry.key.parse::<Ipv4Addr>().map_err(|err| {
            HookError::new(
                HookErrorCode::InvalidArgument,
                format!("invalid IPv4 address {:?} for ip_tag_v4: {err}", entry.key),
            )
        })?;
        upserts.push((ip.octets(), tag));
    }
    let mut deletes = Vec::with_capacity(req.deletes.len());
    for ip_str in &req.deletes {
        let ip = ip_str.parse::<Ipv4Addr>().map_err(|err| {
            HookError::new(
                HookErrorCode::InvalidArgument,
                format!("invalid IPv4 address {ip_str:?} for ip_tag_v4 delete: {err}"),
            )
        })?;
        deletes.push(ip.octets());
    }
    Ok(DataSetPatchPayload::IpTagV4 { upserts, deletes })
}

fn convert_stage0_deny_delta(req: &DataSetDelta) -> Result<DataSetPatchPayload, HookError> {
    let mut upserts_v4 = Vec::new();
    let mut upserts_v6 = Vec::new();
    for entry in &req.upserts {
        match parse_cidr_arg("stage0_deny", "", &entry.key)? {
            IpCidr::V4(c) => upserts_v4.push(c),
            IpCidr::V6(c) => upserts_v6.push(c),
        }
    }
    let mut deletes_v4 = Vec::new();
    let mut deletes_v6 = Vec::new();
    for raw in &req.deletes {
        match parse_cidr_arg("stage0_deny", " delete", raw)? {
            IpCidr::V4(c) => deletes_v4.push(c),
            IpCidr::V6(c) => deletes_v6.push(c),
        }
    }
    Ok(DataSetPatchPayload::Stage0DenyCidr {
        upserts_v4,
        upserts_v6,
        deletes_v4,
        deletes_v6,
    })
}

fn convert_stage0_bypass_delta(req: &DataSetDelta) -> Result<DataSetPatchPayload, HookError> {
    let mut upserts = Vec::with_capacity(req.upserts.len());
    for entry in &req.upserts {
        let mask = parse_nonzero_tag_u32("Stage0BypassCidr", &entry.key, entry.tag_bits)?;
        let cidr = parse_cidr_arg("stage0_bypass", "", &entry.key)?;
        upserts.push((cidr, mask));
    }
    let mut deletes = Vec::with_capacity(req.deletes.len());
    for raw in &req.deletes {
        deletes.push(parse_cidr_arg("stage0_bypass", " delete", raw)?);
    }
    Ok(DataSetPatchPayload::Stage0BypassCidr { upserts, deletes })
}

fn convert_dataset_delta(req: &DataSetDelta) -> Result<(DataSetPatchPayload, bool), HookError> {
    let payload = match (req.kind, req.set_id.as_str()) {
        (EnumValue::Known(DataSetKind::DATA_SET_KIND_ENTITY_TAG), "ip_tag_v4") => {
            convert_ip_tag_v4_delta(req)?
        }
        (EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR), "stage0_deny") => {
            convert_stage0_deny_delta(req)?
        }
        (EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR), "stage0_bypass") => {
            convert_stage0_bypass_delta(req)?
        }
        (EnumValue::Known(DataSetKind::DATA_SET_KIND_DOMAIN), id) if !id.is_empty() => {
            DataSetPatchPayload::Domain {
                set_id: id.to_owned(),
                upserts: req.upserts.iter().map(|e| e.key.clone()).collect(),
                deletes: req.deletes.clone(),
            }
        }
        (EnumValue::Known(DataSetKind::DATA_SET_KIND_JA4), id) if !id.is_empty() => {
            DataSetPatchPayload::Ja4 {
                set_id: id.to_owned(),
                upserts: req.upserts.iter().map(|e| e.key.clone()).collect(),
                deletes: req.deletes.clone(),
            }
        }
        _ => {
            return Err(HookError::new(
                HookErrorCode::Unimplemented,
                format!(
                    "unsupported dataset patch target ({:?}, {:?})",
                    req.kind, req.set_id
                ),
            ));
        }
    };

    Ok((payload, req.replace_all))
}

const fn convert_action(action: thunderwall_api::Action) -> RpcAction {
    match action {
        thunderwall_api::Action::Unspecified => RpcAction::ACTION_UNSPECIFIED,
        thunderwall_api::Action::Allow => RpcAction::ACTION_ALLOW,
        thunderwall_api::Action::Drop => RpcAction::ACTION_DROP,
        thunderwall_api::Action::ShadowLog => RpcAction::ACTION_SHADOW_LOG,
    }
}

fn format_hash_label(hash: u64) -> String {
    if hash == 0 {
        String::new()
    } else {
        format!("hash:{hash:016x}")
    }
}

fn convert_telemetry_key(key: Option<TelemetryFlowKey>) -> Option<FlowKey> {
    let key = key?;
    let (src_ip, dst_ip) = match key.ip_version {
        4 => (key.src_ip[..4].to_vec(), key.dst_ip[..4].to_vec()),
        6 => (key.src_ip.to_vec(), key.dst_ip.to_vec()),
        _ => return None,
    };
    Some(FlowKey {
        src_ip,
        dst_ip,
        src_port: u32::from(key.src_port),
        dst_port: u32::from(key.dst_port),
        ip_proto: u32::from(key.ip_proto),
        vlan_id: u32::from(key.vlan_id),
        ..FlowKey::default()
    })
}

/// Converts a compact [`thunderwall_api::FlowEventBatch`] drained from [`DualTelemetryRing`]
/// into the `ConnectRPC` wire [`thunderwall_rpc::FlowEventBatch`].
///
/// Compact `FlowEventRecord` payloads store 64-bit hashes instead of raw strings; non-zero
/// `sni_hash`, `etld1_hash`, and `ja4_hash` values are encoded as `"hash:<16-hex>"`, and
/// non-zero `app_proto_id` values are formatted as decimal strings.
pub fn convert_event_batch(batch: thunderwall_api::FlowEventBatch) -> RpcFlowEventBatch {
    convert_event_batch_with_policy_version(batch, "")
}

/// Converts a compact [`thunderwall_api::FlowEventBatch`] into the wire batch, stamping each
/// [`FlowVerdict`] with `policy_version` for telemetry causal attribution.
pub fn convert_event_batch_with_policy_version(
    batch: thunderwall_api::FlowEventBatch,
    policy_version: &str,
) -> RpcFlowEventBatch {
    let events = batch
        .events
        .into_iter()
        .map(|record| {
            let payload = match record.kind {
                FlowEventKind::Verdict {
                    key,
                    action,
                    rule_id,
                    app_proto_id,
                    sni_hash,
                    etld1_hash,
                    dns_qname_hash,
                    ja4_hash,
                    tls_has_ech,
                    dns_valid_proto,
                    dns_qtype,
                    dns_label_max_len,
                    dns_rcode,
                    fet_yes,
                    evasion_confidence,
                    evasion_signals,
                } => EventPayload::Verdict(Box::new({
                    let mut verdict = FlowVerdict {
                        action: EnumValue::Known(convert_action(action)),
                        rule_id,
                        app_proto: if app_proto_id == 0 {
                            String::new()
                        } else {
                            app_proto_id.to_string()
                        },
                        tls_sni: format_hash_label(sni_hash),
                        tls_ja4: format_hash_label(ja4_hash),
                        tls_has_ech,
                        dns_valid_proto,
                        dns_qname: format_hash_label(dns_qname_hash),
                        dns_etld1: format_hash_label(etld1_hash),
                        dns_qtype: u32::from(dns_qtype),
                        dns_label_max_len: u32::from(dns_label_max_len),
                        dns_rcode: u32::from(dns_rcode),
                        fet_yes,
                        evasion_confidence,
                        evasion_signals,
                        policy_version: policy_version.to_owned(),
                        ..FlowVerdict::default()
                    };
                    if let Some(fk) = convert_telemetry_key(key) {
                        *verdict.key.get_or_insert_default() = fk;
                    }
                    verdict
                })),
                FlowEventKind::InterimUpdate {
                    total_packets,
                    total_bytes,
                    duration_sec,
                } => EventPayload::InterimUpdate(Box::new(FlowInterimUpdate {
                    total_packets,
                    total_bytes,
                    duration_sec,
                    ..FlowInterimUpdate::default()
                })),
                FlowEventKind::Summary {
                    final_action,
                    total_packets,
                    total_bytes,
                    duration_sec,
                    close_reason,
                } => EventPayload::Summary(Box::new(FlowSummary {
                    final_action: EnumValue::Known(convert_action(final_action)),
                    total_packets,
                    total_bytes,
                    duration_sec,
                    close_reason: close_reason.as_str().to_owned(),
                    ..FlowSummary::default()
                })),
            };
            FlowEvent {
                flow_id: record.flow_id,
                timestamp_unix_ms: record.timestamp_unix_ms,
                payload: Some(payload),
                ..FlowEvent::default()
            }
        })
        .collect();

    RpcFlowEventBatch {
        sequence: batch.sequence,
        events,
        dropped_low_prio_since_last: batch.dropped_low_prio_since_last,
        dropped_high_prio_since_last: batch.dropped_high_prio_since_last,
        ..RpcFlowEventBatch::default()
    }
}

/// Configuration for the dedicated `ConnectRPC` server, metrics, reverse tunnel, and telemetry pump.
#[derive(Debug)]
pub struct RpcRuntimeConfig {
    pub bind_mode: Option<BindMode>,
    pub authorizer: Option<TokenAuthorizer>,
    pub metrics: Option<MetricsConfig>,
    pub reverse: Option<ReverseAgentConfig>,
}

/// Handle owning the background `"tw-core0-rpc"` runtime thread and shutdown/reload signals.
#[derive(Debug)]
pub struct RpcRuntimeHandle {
    shutdown_tx: Option<watch::Sender<bool>>,
    tls_reload_notify: Arc<Notify>,
    thread: Option<JoinHandle<()>>,
}

impl RpcRuntimeHandle {
    /// Signals graceful shutdown to the RPC server and telemetry pump, then joins the thread.
    pub fn shutdown(mut self) {
        self.stop();
    }

    /// Wakes background TLS reload watchers (also triggered automatically by `SIGHUP`).
    pub fn trigger_tls_reload(&self) {
        self.tls_reload_notify.notify_waiters();
    }

    fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for RpcRuntimeHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn pump_telemetry_once(ring: &DualTelemetryRing, state: &EngineState) {
    let policy_version = state.active_policy_version();
    for _ in 0..8 {
        let batch = ring.drain_batch(TELEMETRY_MAX_BATCH);
        let has_events = !batch.events.is_empty();
        if has_events
            || batch.dropped_low_prio_since_last > 0
            || batch.dropped_high_prio_since_last > 0
        {
            state.publish_event_batch(convert_event_batch_with_policy_version(
                batch,
                &policy_version,
            ));
        }
        if !has_events {
            break;
        }
    }
}

async fn abort_aux_tasks(
    reverse_task: Option<tokio::task::JoinHandle<()>>,
    metrics_task: Option<tokio::task::JoinHandle<()>>,
    sighup_task: Option<tokio::task::JoinHandle<()>>,
    pump_task: tokio::task::JoinHandle<()>,
) {
    for task in [reverse_task, metrics_task, sighup_task]
        .into_iter()
        .flatten()
    {
        task.abort();
        let _ = task.await;
    }
    pump_task.abort();
    let _ = pump_task.await;
}

#[expect(clippy::too_many_lines)]
fn run_rpc_thread(
    cfg: RpcRuntimeConfig,
    server_tls: Option<Arc<HotReloadServerTls>>,
    state: Arc<EngineState>,
    ring: Arc<DualTelemetryRing>,
    shutdown_rx: watch::Receiver<bool>,
    tls_reload_notify: Arc<Notify>,
    ready_tx: &mpsc::SyncSender<io::Result<()>>,
) {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = ready_tx.send(Err(err));
            return;
        }
    };

    runtime.block_on(async move {
        let mut service = ThunderwallRpcService::new(Arc::clone(&state));
        if let Some(authorizer) = cfg.authorizer {
            service = service.with_authorizer(authorizer);
        }
        let rev_service = service.clone();
        let router = build_router_for_service(service);

        let metrics_listener = match cfg.metrics {
            Some(m) => match TcpListener::bind(m.bind).await {
                Ok(l) => Some((l, m.bind)),
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            },
            None => None,
        };

        let mut shutdown_wait = shutdown_rx.clone();
        let shutdown_fut = async move {
            if !*shutdown_wait.borrow() {
                let _ = shutdown_wait.changed().await;
            }
        };

        let pump_ring = Arc::clone(&ring);
        let pump_state = Arc::clone(&state);
        let pump_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(TELEMETRY_PUMP_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                pump_telemetry_once(&pump_ring, &pump_state);
            }
        });

        let has_tls = matches!(cfg.bind_mode, Some(BindMode::TcpTls { .. }))
            || cfg.reverse.as_ref().is_some_and(|r| r.tls.is_some());
        let sighup_task = if has_tls {
            #[cfg(unix)]
            {
                let notify = Arc::clone(&tls_reload_notify);
                let mut sd = shutdown_rx.clone();
                Some(tokio::spawn(async move {
                    use tokio::signal::unix::{SignalKind, signal};
                    let Ok(mut hup) = signal(SignalKind::hangup()) else {
                        return;
                    };
                    loop {
                        tokio::select! {
                            _ = sd.changed() => break,
                            _ = hup.recv() => notify.notify_waiters(),
                        }
                    }
                }))
            }
            #[cfg(not(unix))]
            {
                None
            }
        } else {
            None
        };

        let metrics_task = metrics_listener.map(|(listener, _bind)| {
            let m_state = Arc::clone(&state);
            let mut m_sd = shutdown_rx.clone();
            tokio::spawn(async move {
                let sd_fut = async move {
                    if !*m_sd.borrow() {
                        let _ = m_sd.changed().await;
                    }
                };
                if let Err(err) = serve_metrics_listener(listener, m_state, sd_fut).await {
                    eprintln!("tw-core0-rpc metrics server error: {err}");
                }
            })
        });

        let reverse_task = cfg.reverse.map(|rev_cfg| {
            let rev_router = build_router_for_service(rev_service);
            let rev_state = Arc::clone(&state);
            let rev_notify = Arc::clone(&tls_reload_notify);
            let rev_sd = shutdown_rx.clone();
            tokio::spawn(run_reverse_agent(
                rev_cfg, rev_router, rev_state, rev_notify, rev_sd,
            ))
        });

        match cfg.bind_mode {
            None => {
                let _ = ready_tx.send(Ok(()));
                shutdown_fut.await;
            }
            Some(BindMode::Uds { socket_path }) => {
                let _ = ready_tx.send(Ok(()));
                if let Err(err) = serve_uds(&socket_path, router, shutdown_fut).await {
                    eprintln!("tw-core0-rpc UDS server error: {err}");
                }
            }
            Some(BindMode::TcpPlaintext { bind, .. }) => {
                let bound = match connectrpc::Server::bind(bind).await {
                    Ok(bound) => bound,
                    Err(err) => {
                        abort_aux_tasks(reverse_task, metrics_task, sighup_task, pump_task).await;
                        let io_err = err
                            .downcast::<io::Error>()
                            .map_or_else(io::Error::other, |boxed| *boxed);
                        let _ = ready_tx.send(Err(io_err));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));
                if let Err(err) = bound
                    .serve_with_graceful_shutdown(router, shutdown_fut)
                    .await
                {
                    eprintln!("tw-core0-rpc TCP server error: {err}");
                }
            }
            Some(BindMode::TcpTls { bind, tls }) => {
                let hot_tls = match server_tls {
                    Some(loaded) => loaded,
                    None => match HotReloadServerTls::load(&tls) {
                        Ok(loaded) => Arc::new(loaded),
                        Err(err) => {
                            abort_aux_tasks(reverse_task, metrics_task, sighup_task, pump_task)
                                .await;
                            let _ = ready_tx
                                .send(Err(io::Error::new(io::ErrorKind::InvalidInput, err)));
                            return;
                        }
                    },
                };
                let listener = match TcpListener::bind(bind).await {
                    Ok(l) => l,
                    Err(err) => {
                        abort_aux_tasks(reverse_task, metrics_task, sighup_task, pump_task).await;
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                state.record_tls_cert_loaded(hot_tls.generation(), false);
                let _ = ready_tx.send(Ok(()));
                if let Err(err) = serve_tls_listener(
                    listener,
                    router,
                    hot_tls,
                    Arc::clone(&tls_reload_notify),
                    Some(Arc::clone(&state)),
                    shutdown_fut,
                )
                .await
                {
                    eprintln!("tw-core0-rpc TLS server error: {err}");
                }
            }
        }

        if let Some(t) = reverse_task {
            let _ = t.await;
        }
        if let Some(t) = metrics_task {
            let _ = t.await;
        }
        if let Some(t) = sighup_task {
            t.abort();
            let _ = t.await;
        }
        pump_task.abort();
        let _ = pump_task.await;
    });
}

/// Validates bind/TLS/metrics/reverse safety and spawns the dedicated `"tw-core0-rpc"` thread
/// serving `ConnectRPC`, Prometheus `/metrics`, outbound reverse management, and telemetry pumping.
///
/// # Errors
/// Returns [`io::ErrorKind::InvalidInput`] for refused non-loopback plaintext binds, invalid
/// reverse-agent configs, or unreadable/invalid TLS PEM bundles, plus any I/O errors during
/// listener creation or thread startup.
pub fn spawn_rpc_runtime(
    cfg: RpcRuntimeConfig,
    state: Arc<EngineState>,
    ring: Arc<DualTelemetryRing>,
) -> io::Result<RpcRuntimeHandle> {
    let mut server_tls = None;
    if let Some(bind_mode) = &cfg.bind_mode {
        bind_mode
            .validate_bind()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        if let BindMode::TcpTls { tls, .. } = bind_mode {
            server_tls =
                Some(Arc::new(HotReloadServerTls::load(tls).map_err(|err| {
                    io::Error::new(io::ErrorKind::InvalidInput, err)
                })?));
        }
        if let BindMode::Uds { socket_path } = bind_mode {
            if let Some(parent) = socket_path.parent()
                && !parent.as_os_str().is_empty()
                && !parent.is_dir()
            {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("UDS parent directory does not exist: {}", parent.display()),
                ));
            }
            if socket_path.exists() {
                std::fs::remove_file(socket_path)?;
            }
        }
    }
    if let Some(metrics) = &cfg.metrics {
        metrics
            .validate()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    }
    if let Some(reverse) = &cfg.reverse {
        reverse
            .validate()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        if let Some(tls) = &reverse.tls {
            let _ = HotReloadClientTls::load(tls)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        }
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tls_reload_notify = Arc::new(Notify::new());
    let thread_notify = Arc::clone(&tls_reload_notify);
    let (ready_tx, ready_rx) = mpsc::sync_channel::<io::Result<()>>(1);

    let thread = std::thread::Builder::new()
        .name("tw-core0-rpc".to_owned())
        .spawn(move || {
            run_rpc_thread(
                cfg,
                server_tls,
                state,
                ring,
                shutdown_rx,
                thread_notify,
                &ready_tx,
            );
        })?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(RpcRuntimeHandle {
            shutdown_tx: Some(shutdown_tx),
            tls_reload_notify,
            thread: Some(thread),
        }),
        Ok(Err(err)) => {
            let _ = thread.join();
            Err(err)
        }
        Err(_) => {
            let _ = thread.join();
            Err(io::Error::other(
                "tw-core0-rpc thread exited before signaling readiness",
            ))
        }
    }
}
