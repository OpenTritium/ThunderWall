//! `ConnectRPC` service handlers, authorization, telemetry filtering, and rule/target conversion.

use std::collections::VecDeque;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use buffa::EnumValue;
use connectrpc::http::HeaderMap;
use connectrpc::http::header::AUTHORIZATION;
use connectrpc::{
    ConnectError, ErrorCode, RequestContext, Response, ServiceRequest, ServiceResult, ServiceStream,
};
use thunderwall_api::{AuthError, ControlMethod, TokenAuthorizer};
use thunderwall_policy::{RuleAction, RuleMode as PolicyRuleMode, RuleSpec};
use tokio::sync::broadcast;
use tokio_stream::Stream;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

use crate::proto::thunderwall::engine::v1::__buffa::oneof::flow_event::Payload as EventPayload;
use crate::proto::thunderwall::engine::v1::__buffa::oneof::flow_override_request::Target as OverrideTarget;
use crate::state::{
    EngineState, apply_rule_set, engine_status, patch_data_set, subscribe_events,
    upsert_flow_override,
};
use crate::{
    Action, ApplyReceipt, DataSetDelta, EngineStatus, FirewallControl, FirewallTelemetry,
    FlowEvent, FlowEventBatch, FlowKey, FlowOverrideRequest, OverrideReceipt, PatchReceipt, Rule,
    RuleMode, RuleSetSnapshot, StatusRequest, TelemetrySubscribe,
};

pub fn canonical_override_target_key(target: Option<&OverrideTarget>) -> String {
    match target {
        None => String::new(),
        Some(OverrideTarget::Ip(raw)) => match raw.parse::<IpAddr>() {
            Ok(ip) => format!("ip:{ip}"),
            Err(_) => format!("ip:{raw}"),
        },
        Some(OverrideTarget::Cidr(raw)) => {
            if let Some((addr_part, prefix_part)) = raw.split_once('/')
                && let (Ok(ip), Ok(prefix)) =
                    (addr_part.parse::<IpAddr>(), prefix_part.parse::<u8>())
            {
                let masked = match ip {
                    IpAddr::V4(v4) if prefix <= 32 => {
                        let mask = if prefix == 0 {
                            0
                        } else {
                            u32::MAX << (32 - prefix)
                        };
                        IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask))
                    }
                    IpAddr::V6(v6) if prefix <= 128 => {
                        let mask = if prefix == 0 {
                            0
                        } else {
                            u128::MAX << (128 - prefix)
                        };
                        IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
                    }
                    _ => ip,
                };
                format!("cidr:{masked}/{prefix}")
            } else {
                format!("cidr:{raw}")
            }
        }
        Some(OverrideTarget::Flow(flow)) => {
            let a = (&flow.src_ip, flow.src_port);
            let b = (&flow.dst_ip, flow.dst_port);
            let (ep0, ep1) = if a <= b { (a, b) } else { (b, a) };
            format!(
                "flow:{:x?}:{}:{:x?}:{}:{}:{}",
                ep0.0, ep0.1, ep1.0, ep1.1, flow.ip_proto, flow.vlan_id
            )
        }
    }
}

pub fn convert_rules(rules: &[Rule]) -> Result<Vec<RuleSpec>, String> {
    let mut specs = Vec::with_capacity(rules.len());
    for (rule_idx, rule) in rules.iter().enumerate() {
        if rule.id.trim().is_empty() {
            return Err(format!("rule {rule_idx} id must not be empty"));
        }

        let action = match rule.action {
            EnumValue::Known(Action::ACTION_ALLOW) => RuleAction::Allow,
            EnumValue::Known(Action::ACTION_DROP) => RuleAction::Drop,
            EnumValue::Known(Action::ACTION_SHADOW_LOG) => RuleAction::ShadowLog,
            EnumValue::Known(Action::ACTION_UNSPECIFIED) => {
                return Err(format!(
                    "rule {rule_idx} ({:?}) action must be specified",
                    rule.id
                ));
            }
            EnumValue::Unknown(raw) => {
                return Err(format!(
                    "rule {rule_idx} ({:?}) has unknown action value {raw}",
                    rule.id
                ));
            }
        };

        let mode = match rule.mode {
            EnumValue::Known(RuleMode::RULE_MODE_ENFORCE) => PolicyRuleMode::Enforce,
            EnumValue::Known(RuleMode::RULE_MODE_SHADOW) => PolicyRuleMode::Shadow,
            EnumValue::Known(RuleMode::RULE_MODE_UNSPECIFIED) => {
                return Err(format!(
                    "rule {rule_idx} ({:?}) mode must be specified",
                    rule.id
                ));
            }
            EnumValue::Unknown(raw) => {
                return Err(format!(
                    "rule {rule_idx} ({:?}) has unknown mode value {raw}",
                    rule.id
                ));
            }
        };

        let mut ip_protos = Vec::with_capacity(rule.ip_protos.len());
        for &proto in &rule.ip_protos {
            let proto_u8 = u8::try_from(proto).map_err(|_| {
                format!(
                    "rule {rule_idx} ({:?}) has ip_proto {proto} exceeding 255",
                    rule.id
                )
            })?;
            ip_protos.push(proto_u8);
        }

        let mut dst_ports = Vec::with_capacity(rule.dst_ports.len());
        for range in &rule.dst_ports {
            let start = u16::try_from(range.start).map_err(|_| {
                format!(
                    "rule {rule_idx} ({:?}) has port {} exceeding {}",
                    rule.id,
                    range.start,
                    u16::MAX
                )
            })?;
            let end = u16::try_from(range.end).map_err(|_| {
                format!(
                    "rule {rule_idx} ({:?}) has port {} exceeding {}",
                    rule.id,
                    range.end,
                    u16::MAX
                )
            })?;
            if start > end {
                return Err(format!(
                    "rule {rule_idx} ({:?}) has inverted port range {start}..={end}",
                    rule.id
                ));
            }
            dst_ports.push((start, end));
        }

        specs.push(RuleSpec {
            priority: rule.priority,
            id: rule.id.clone(),
            src_cidrs: rule.src_cidrs.clone(),
            dst_cidrs: rule.dst_cidrs.clone(),
            ip_protos,
            dst_ports,
            cel_expr: rule.cel_expr.clone(),
            action,
            mode,
            max_packets: rule.max_packets,
            max_bytes: rule.max_bytes,
        });
    }
    Ok(specs)
}

pub fn validate_override_target(target: Option<&OverrideTarget>) -> Result<(), String> {
    match target {
        None => Err("target must be specified".to_owned()),
        Some(OverrideTarget::Ip(ip)) => ip
            .parse::<IpAddr>()
            .map(|_| ())
            .map_err(|err| format!("invalid IP address {ip:?}: {err}")),
        Some(OverrideTarget::Cidr(cidr)) => thunderwall_api::parse_cidr(cidr)
            .map(|_| ())
            .map_err(|err| err.to_string()),
        Some(OverrideTarget::Flow(flow)) => validate_flow_key(flow),
    }
}

pub fn validate_flow_key(flow: &FlowKey) -> Result<(), String> {
    if flow.src_ip.len() != 4 && flow.src_ip.len() != 16 {
        return Err(format!(
            "flow.src_ip must be 4 or 16 bytes, got {}",
            flow.src_ip.len()
        ));
    }
    if flow.dst_ip.len() != 4 && flow.dst_ip.len() != 16 {
        return Err(format!(
            "flow.dst_ip must be 4 or 16 bytes, got {}",
            flow.dst_ip.len()
        ));
    }
    let max_port = u32::from(u16::MAX);
    if flow.src_port > max_port || flow.dst_port > max_port {
        return Err(format!(
            "flow ports must be in 0..={max_port}, got {}:{}",
            flow.src_port, flow.dst_port
        ));
    }
    if flow.ip_proto > u32::from(u8::MAX) {
        return Err(format!(
            "flow.ip_proto must be in 0..=255, got {}",
            flow.ip_proto
        ));
    }
    if flow.vlan_id > 4095 {
        return Err(format!(
            "flow.vlan_id must be in 0..=4095, got {}",
            flow.vlan_id
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct SubscriptionFilter {
    include_allow_verdicts: bool,
    include_interim_updates: bool,
    include_summaries: bool,
}

impl SubscriptionFilter {
    fn from_request(req: &TelemetrySubscribe) -> Self {
        Self {
            include_allow_verdicts: req.include_allow_verdicts,
            include_interim_updates: req.include_interim_updates,
            include_summaries: req.include_summaries,
        }
    }

    fn allows_event(self, event: &FlowEvent) -> bool {
        match event.payload.as_ref() {
            Some(EventPayload::Verdict(verdict)) => {
                self.include_allow_verdicts
                    || verdict.action != EnumValue::Known(Action::ACTION_ALLOW)
            }
            Some(EventPayload::InterimUpdate(_)) => self.include_interim_updates,
            Some(EventPayload::Summary(_)) => self.include_summaries,
            None => true,
        }
    }
}

struct EventBatchStream {
    inner: BroadcastStream<FlowEventBatch>,
    filter: SubscriptionFilter,
    max_batch_size: usize,
    pending_chunks: VecDeque<FlowEventBatch>,
    pending_lagged: u64,
}

impl EventBatchStream {
    fn new(
        rx: broadcast::Receiver<FlowEventBatch>,
        filter: SubscriptionFilter,
        max_batch_size: u32,
    ) -> Self {
        Self {
            inner: BroadcastStream::new(rx),
            filter,
            max_batch_size: usize::try_from(max_batch_size).unwrap_or(usize::MAX),
            pending_chunks: VecDeque::new(),
            pending_lagged: 0,
        }
    }
}

impl Stream for EventBatchStream {
    type Item = Result<FlowEventBatch, ConnectError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(chunk) = self.pending_chunks.pop_front() {
            return Poll::Ready(Some(Ok(chunk)));
        }

        loop {
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(BroadcastStreamRecvError::Lagged(skipped)))) => {
                    self.pending_lagged = self.pending_lagged.saturating_add(skipped);
                }
                Poll::Ready(Some(Ok(mut batch))) => {
                    let was_non_empty = !batch.events.is_empty();
                    batch.events.retain(|ev| self.filter.allows_event(ev));
                    if was_non_empty && batch.events.is_empty() {
                        continue;
                    }
                    if self.pending_lagged > 0 {
                        batch.dropped_low_prio_since_last = batch
                            .dropped_low_prio_since_last
                            .saturating_add(self.pending_lagged);
                        self.pending_lagged = 0;
                    }
                    if self.max_batch_size > 0 && batch.events.len() > self.max_batch_size {
                        let mut iter = batch.events.into_iter();
                        let mut first_chunk = true;
                        loop {
                            let chunk_events: Vec<FlowEvent> =
                                iter.by_ref().take(self.max_batch_size).collect();
                            if chunk_events.is_empty() {
                                break;
                            }
                            let chunk = FlowEventBatch {
                                sequence: batch.sequence,
                                events: chunk_events,
                                dropped_low_prio_since_last: if first_chunk {
                                    batch.dropped_low_prio_since_last
                                } else {
                                    0
                                },
                                dropped_high_prio_since_last: if first_chunk {
                                    batch.dropped_high_prio_since_last
                                } else {
                                    0
                                },
                                ..FlowEventBatch::default()
                            };
                            first_chunk = false;
                            self.pending_chunks.push_back(chunk);
                        }
                        let Some(first) = self.pending_chunks.pop_front() else {
                            continue;
                        };
                        return Poll::Ready(Some(Ok(first)));
                    }
                    return Poll::Ready(Some(Ok(batch)));
                }
            }
        }
    }
}

fn authorize_request(
    authorizer: Option<&TokenAuthorizer>,
    headers: &HeaderMap,
    method: ControlMethod,
) -> Result<(), ConnectError> {
    let Some(authorizer) = authorizer else {
        return Ok(());
    };

    let mut values = headers.get_all(AUTHORIZATION).iter();
    let header_value = match (values.next(), values.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => {
            return Err(ConnectError::new(
                ErrorCode::Unauthenticated,
                "multiple authorization headers",
            ));
        }
        (Some(val), None) => Some(val.to_str().map_err(|_| {
            ConnectError::new(
                ErrorCode::Unauthenticated,
                "malformed bearer authorization header",
            )
        })?),
    };

    authorizer
        .authorize_bearer(header_value, method)
        .map(|_| ())
        .map_err(|err| {
            let code = match err {
                AuthError::MissingToken | AuthError::MalformedHeader | AuthError::InvalidToken => {
                    ErrorCode::Unauthenticated
                }
                AuthError::InsufficientScope { .. } => ErrorCode::PermissionDenied,
            };
            ConnectError::new(code, err.to_string())
        })
}

/// Service handler implementing `FirewallControl` and `FirewallTelemetry`.
#[derive(Clone, Debug)]
pub struct ThunderwallRpcService {
    state: Arc<EngineState>,
    authorizer: Option<Arc<TokenAuthorizer>>,
}

impl ThunderwallRpcService {
    /// Wraps shared engine state in a `ConnectRPC` service handler.
    pub fn new(state: Arc<EngineState>) -> Self {
        Self {
            state,
            authorizer: None,
        }
    }

    /// Enables Bearer token RBAC enforcement on all control and telemetry RPC methods.
    #[must_use]
    pub fn with_authorizer(mut self, authorizer: TokenAuthorizer) -> Self {
        self.authorizer = Some(Arc::new(authorizer));
        self
    }

    /// Returns a clone of the backing engine state handle.
    pub fn state(&self) -> Arc<EngineState> {
        Arc::clone(&self.state)
    }

    fn check_auth(&self, ctx: &RequestContext, method: ControlMethod) -> Result<(), ConnectError> {
        authorize_request(self.authorizer.as_deref(), ctx.headers(), method)
    }
}

async fn run_control_op<T, F>(op: F) -> ServiceResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(op)
        .await
        .map(Response::new)
        .map_err(|err| ConnectError::new(ErrorCode::Internal, format!("control op failed: {err}")))
}

#[allow(refining_impl_trait)]
impl FirewallControl for ThunderwallRpcService {
    fn apply_rule_set(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RuleSetSnapshot>,
    ) -> impl Future<Output = ServiceResult<ApplyReceipt>> + Send {
        let prepared = self
            .check_auth(&ctx, ControlMethod::ApplyRuleSet)
            .map(|()| (Arc::clone(&self.state), request.to_owned_message()));
        async move {
            let (state, req) = prepared?;
            run_control_op(move || apply_rule_set(&state, req)).await
        }
    }

    fn patch_data_set(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DataSetDelta>,
    ) -> impl Future<Output = ServiceResult<PatchReceipt>> + Send {
        let prepared = self
            .check_auth(&ctx, ControlMethod::PatchDataSet)
            .map(|()| (Arc::clone(&self.state), request.to_owned_message()));
        async move {
            let (state, req) = prepared?;
            run_control_op(move || patch_data_set(&state, req)).await
        }
    }

    fn upsert_flow_override(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, FlowOverrideRequest>,
    ) -> impl Future<Output = ServiceResult<OverrideReceipt>> + Send {
        let prepared = self
            .check_auth(&ctx, ControlMethod::UpsertFlowOverride)
            .map(|()| (Arc::clone(&self.state), request.to_owned_message()));
        async move {
            let (state, req) = prepared?;
            run_control_op(move || upsert_flow_override(&state, &req)).await
        }
    }

    fn get_engine_status(
        &self,
        ctx: RequestContext,
        _request: ServiceRequest<'_, StatusRequest>,
    ) -> impl Future<Output = ServiceResult<EngineStatus>> + Send {
        let result = self
            .check_auth(&ctx, ControlMethod::GetEngineStatus)
            .map(|()| Response::new(engine_status(&self.state)));
        std::future::ready(result)
    }
}

#[allow(refining_impl_trait)]
impl FirewallTelemetry for ThunderwallRpcService {
    fn stream_flow_events(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, TelemetrySubscribe>,
    ) -> impl Future<Output = ServiceResult<ServiceStream<FlowEventBatch>>> + Send {
        let result = self
            .check_auth(&ctx, ControlMethod::StreamFlowEvents)
            .map(|()| {
                let sub = request.to_owned_message();
                let filter = SubscriptionFilter::from_request(&sub);
                let rx = subscribe_events(&self.state);
                let stream: ServiceStream<FlowEventBatch> =
                    Box::pin(EventBatchStream::new(rx, filter, sub.max_batch_size));
                Response::new(stream)
            });
        std::future::ready(result)
    }
}
