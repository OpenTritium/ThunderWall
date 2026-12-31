//! Optional `ConnectRPC` runtime and bounded control-plane command bridge for `thunderwall-loader`.
//!
//! Runs the async `ConnectRPC` server and telemetry pump on a dedicated `"tw-core0-rpc"` thread
//! so the `AF_XDP` / L1 data-plane thread remains non-blocking and communicates over a bounded
//! [`std::sync::mpsc`] command channel plus [`DualTelemetryRing`].

use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use buffa::EnumValue;
use thunderwall_api::{DualTelemetryRing, FlowEventKind, TelemetryFlowKey, TokenAuthorizer};
use thunderwall_common::CanonicalFlowKey;
use thunderwall_policy::PolicySnapshot;
use thunderwall_rpc::metrics::{MetricsConfig, serve_metrics_listener};
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use thunderwall_rpc::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target as OverrideTarget;
use thunderwall_rpc::reverse::{ReverseAgentConfig, run_reverse_agent};
use thunderwall_rpc::tls::{HotReloadClientTls, HotReloadServerTls, serve_tls_listener};
use thunderwall_rpc::{
    Action as RpcAction, BindMode, ControlPlaneHook, DataSetDelta, DataSetKind, EngineState,
    FlowEvent, FlowEventBatch as RpcFlowEventBatch, FlowInterimUpdate, FlowKey,
    FlowOverrideRequest, FlowSummary, FlowVerdict, HookError, PatchHookResult,
    ThunderwallRpcService, build_router_for_service, serve_uds,
};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};

use crate::control_bridge::{OverrideTargetSpec, parse_cidr_v4, parse_cidr_v6};

/// Default bounded capacity of the control-plane-to-L1 command queue.
pub const DEFAULT_CMD_QUEUE_CAPACITY: usize = 64;

/// Default deadline for waiting on an L1 reply to a control-plane command.
pub const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(5);

/// Polling interval for draining [`DualTelemetryRing`] into [`EngineState`].
pub const TELEMETRY_PUMP_INTERVAL: Duration = Duration::from_millis(25);

/// Maximum number of telemetry events drained per pump tick.
pub const TELEMETRY_MAX_BATCH: usize = 64;

/// Stage 0/1 eBPF or live in-memory dataset target supported by incremental and full patches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataSetPatchKind {
    IpTagV4,
    Stage0DenyCidr,
    Stage0BypassCidr,
    Domain { set_id: String },
    Ja4 { set_id: String },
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
        target: OverrideTargetSpec,
        bypass: bool,
        ttl_sec: u32,
        rule_id: u32,
        send_rst: bool,
        priority: u32,
        reply: mpsc::SyncSender<Result<(), HookError>>,
    },
    PatchDataSet {
        kind: DataSetPatchKind,
        upserts: Vec<(String, u32)>,
        deletes: Vec<String>,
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
                "UNAVAILABLE",
                "data plane control channel closed",
            ));
        }
        match reply_rx.recv_timeout(self.timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(HookError::new(
                "DEADLINE_EXCEEDED",
                format!(
                    "data plane control command timed out after {} ms",
                    self.timeout.as_millis()
                ),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(HookError::new(
                "UNAVAILABLE",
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
        req: &FlowOverrideRequest,
    ) -> Result<(), HookError> {
        let (target, bypass) = convert_override_request(req)?;
        let rule_id = u32::try_from(override_id).unwrap_or(u32::MAX);
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let cmd = ControlCmd::UpsertOverride {
            override_id,
            target,
            bypass,
            ttl_sec: req.ttl_sec,
            rule_id,
            send_rst: req.send_rst,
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
        let (kind, upserts, deletes, replace_all) = convert_dataset_delta(req)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let cmd = ControlCmd::PatchDataSet {
            kind,
            upserts,
            deletes,
            replace_all,
            evict_existing: req.evict_existing,
            reply: reply_tx,
        };
        self.send_and_wait(cmd, &reply_rx)
    }
}

fn convert_override_request(
    req: &FlowOverrideRequest,
) -> Result<(OverrideTargetSpec, bool), HookError> {
    if req.ttl_sec == 0 {
        if req.send_rst {
            return Err(HookError::new(
                "INVALID_ARGUMENT",
                "send_rst cannot be set when revoking an override (ttl_sec == 0)",
            ));
        }
        let target = convert_override_target(req.target.as_ref())?;
        return Ok((target, false));
    }

    let bypass = match req.action {
        EnumValue::Known(RpcAction::ACTION_ALLOW) => true,
        EnumValue::Known(RpcAction::ACTION_DROP) => false,
        EnumValue::Known(RpcAction::ACTION_SHADOW_LOG) => {
            return Err(HookError::new(
                "INVALID_ARGUMENT",
                "override action ACTION_SHADOW_LOG is not supported",
            ));
        }
        EnumValue::Known(RpcAction::ACTION_UNSPECIFIED) => {
            return Err(HookError::new(
                "INVALID_ARGUMENT",
                "override action must be ACTION_ALLOW or ACTION_DROP",
            ));
        }
        EnumValue::Unknown(raw) => {
            return Err(HookError::new(
                "INVALID_ARGUMENT",
                format!("unknown override action value {raw}"),
            ));
        }
    };

    if req.send_rst && bypass {
        return Err(HookError::new(
            "INVALID_ARGUMENT",
            "send_rst cannot be combined with ACTION_ALLOW",
        ));
    }
    let target = convert_override_target(req.target.as_ref())?;
    Ok((target, bypass))
}

fn convert_override_target(
    target: Option<&OverrideTarget>,
) -> Result<OverrideTargetSpec, HookError> {
    match target {
        None => Err(HookError::new(
            "INVALID_ARGUMENT",
            "override target must be specified",
        )),
        Some(OverrideTarget::Ip(raw)) => {
            let ip = raw.parse::<IpAddr>().map_err(|err| {
                HookError::new("INVALID_ARGUMENT", format!("invalid IP {raw:?}: {err}"))
            })?;
            Ok(match ip {
                IpAddr::V4(v4) => OverrideTargetSpec::Ipv4(v4.octets()),
                IpAddr::V6(v6) => OverrideTargetSpec::Ipv6(v6.octets()),
            })
        }
        Some(OverrideTarget::Cidr(raw)) => {
            let (ip, _) = thunderwall_api::parse_cidr(raw)
                .map_err(|err| HookError::new("INVALID_ARGUMENT", err.to_string()))?;
            match ip {
                IpAddr::V4(_) => {
                    let (prefix_len, addr) = parse_cidr_v4(raw)
                        .map_err(|err| HookError::new("INVALID_ARGUMENT", err))?;
                    Ok(OverrideTargetSpec::CidrV4 { prefix_len, addr })
                }
                IpAddr::V6(_) => {
                    let (prefix_len, addr) = parse_cidr_v6(raw)
                        .map_err(|err| HookError::new("INVALID_ARGUMENT", err))?;
                    Ok(OverrideTargetSpec::CidrV6 { prefix_len, addr })
                }
            }
        }
        Some(OverrideTarget::Flow(flow)) => convert_flow_target(flow),
    }
}

fn convert_flow_target(flow: &FlowKey) -> Result<OverrideTargetSpec, HookError> {
    if flow.src_ip.len() != flow.dst_ip.len() {
        return Err(HookError::new(
            "INVALID_ARGUMENT",
            format!(
                "flow src_ip ({} bytes) and dst_ip ({} bytes) must match address family",
                flow.src_ip.len(),
                flow.dst_ip.len()
            ),
        ));
    }

    let src_port = u16::try_from(flow.src_port).map_err(|_| {
        HookError::new(
            "INVALID_ARGUMENT",
            format!("flow.src_port {} exceeds {}", flow.src_port, u16::MAX),
        )
    })?;
    let dst_port = u16::try_from(flow.dst_port).map_err(|_| {
        HookError::new(
            "INVALID_ARGUMENT",
            format!("flow.dst_port {} exceeds {}", flow.dst_port, u16::MAX),
        )
    })?;
    let ip_proto = u8::try_from(flow.ip_proto).map_err(|_| {
        HookError::new(
            "INVALID_ARGUMENT",
            format!("flow.ip_proto {} exceeds {}", flow.ip_proto, u8::MAX),
        )
    })?;
    let vlan_id = u16::try_from(flow.vlan_id).map_err(|_| {
        HookError::new(
            "INVALID_ARGUMENT",
            format!("flow.vlan_id {} exceeds {}", flow.vlan_id, u16::MAX),
        )
    })?;

    let key = match flow.src_ip.len() {
        4 => {
            let mut src = [0u8; 4];
            let mut dst = [0u8; 4];
            src.copy_from_slice(&flow.src_ip);
            dst.copy_from_slice(&flow.dst_ip);
            CanonicalFlowKey::from_ipv4(src, dst, src_port, dst_port, ip_proto, vlan_id).0
        }
        16 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&flow.src_ip);
            dst.copy_from_slice(&flow.dst_ip);
            CanonicalFlowKey::from_endpoints(src, dst, src_port, dst_port, ip_proto, 6, vlan_id).0
        }
        len => {
            return Err(HookError::new(
                "INVALID_ARGUMENT",
                format!("flow IP length must be 4 or 16 bytes, got {len}"),
            ));
        }
    };
    Ok(OverrideTargetSpec::Flow(key))
}

type ConvertedDataSetDelta = (DataSetPatchKind, Vec<(String, u32)>, Vec<String>, bool);

fn convert_dataset_delta(req: &DataSetDelta) -> Result<ConvertedDataSetDelta, HookError> {
    let kind = match (req.kind, req.set_id.as_str()) {
        (EnumValue::Known(DataSetKind::DATA_SET_KIND_ENTITY_TAG), "ip_tag_v4") => {
            DataSetPatchKind::IpTagV4
        }
        (EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR), "stage0_deny") => {
            DataSetPatchKind::Stage0DenyCidr
        }
        (EnumValue::Known(DataSetKind::DATA_SET_KIND_CIDR), "stage0_bypass") => {
            DataSetPatchKind::Stage0BypassCidr
        }
        (EnumValue::Known(DataSetKind::DATA_SET_KIND_DOMAIN), id) if !id.is_empty() => {
            DataSetPatchKind::Domain {
                set_id: id.to_owned(),
            }
        }
        (EnumValue::Known(DataSetKind::DATA_SET_KIND_JA4), id) if !id.is_empty() => {
            DataSetPatchKind::Ja4 {
                set_id: id.to_owned(),
            }
        }
        _ => {
            return Err(HookError::new(
                "UNIMPLEMENTED",
                format!(
                    "unsupported dataset patch target ({:?}, {:?})",
                    req.kind, req.set_id
                ),
            ));
        }
    };

    let requires_tag = matches!(
        kind,
        DataSetPatchKind::IpTagV4 | DataSetPatchKind::Stage0BypassCidr
    );
    let mut upserts = Vec::with_capacity(req.upserts.len());
    for entry in &req.upserts {
        let tag = if requires_tag {
            if entry.tag_bits == 0 {
                return Err(HookError::new(
                    "INVALID_ARGUMENT",
                    format!(
                        "tag_bits must be non-zero for {:?} entry {:?}",
                        kind, entry.key
                    ),
                ));
            }
            u32::try_from(entry.tag_bits).map_err(|_| {
                HookError::new(
                    "INVALID_ARGUMENT",
                    format!(
                        "tag_bits {} exceeds {} for {:?} entry {:?}",
                        entry.tag_bits,
                        u32::MAX,
                        kind,
                        entry.key
                    ),
                )
            })?
        } else {
            0
        };
        upserts.push((entry.key.clone(), tag));
    }

    Ok((kind, upserts, req.deletes.clone(), req.replace_all))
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

#[expect(clippy::too_many_lines)]
fn run_rpc_thread(
    cfg: RpcRuntimeConfig,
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
                        if let Some(t) = reverse_task {
                            t.abort();
                            let _ = t.await;
                        }
                        if let Some(t) = metrics_task {
                            t.abort();
                            let _ = t.await;
                        }
                        if let Some(t) = sighup_task {
                            t.abort();
                            let _ = t.await;
                        }
                        pump_task.abort();
                        let _ = pump_task.await;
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
                let hot_tls = match HotReloadServerTls::load(&tls) {
                    Ok(loaded) => Arc::new(loaded),
                    Err(err) => {
                        if let Some(t) = reverse_task {
                            t.abort();
                            let _ = t.await;
                        }
                        if let Some(t) = metrics_task {
                            t.abort();
                            let _ = t.await;
                        }
                        if let Some(t) = sighup_task {
                            t.abort();
                            let _ = t.await;
                        }
                        pump_task.abort();
                        let _ = pump_task.await;
                        let _ =
                            ready_tx.send(Err(io::Error::new(io::ErrorKind::InvalidInput, err)));
                        return;
                    }
                };
                let listener = match TcpListener::bind(bind).await {
                    Ok(l) => l,
                    Err(err) => {
                        if let Some(t) = reverse_task {
                            t.abort();
                            let _ = t.await;
                        }
                        if let Some(t) = metrics_task {
                            t.abort();
                            let _ = t.await;
                        }
                        if let Some(t) = sighup_task {
                            t.abort();
                            let _ = t.await;
                        }
                        pump_task.abort();
                        let _ = pump_task.await;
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
    if let Some(bind_mode) = &cfg.bind_mode {
        bind_mode
            .validate_bind()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        if let BindMode::TcpTls { tls, .. } = bind_mode {
            let _ = HotReloadServerTls::load(tls)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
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
        .spawn(move || run_rpc_thread(cfg, state, ring, shutdown_rx, thread_notify, &ready_tx))?;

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
