//! Core 0 live policy, override, dataset, and file-reload coordination.

#[cfg(feature = "rpc")]
use std::net::Ipv4Addr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "rpc")]
use std::sync::mpsc;
use std::time::Duration;

use aya::maps::{HashMap, MapData};
#[cfg(feature = "rpc")]
use thunderwall_api::{OverrideOp, OverrideTarget};
#[cfg(feature = "rpc")]
use thunderwall_common::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use thunderwall_engine::run_eviction_scan_with_datasets;
#[cfg(feature = "rpc")]
use thunderwall_engine::run_stage0_dataset_eviction_scan;
#[cfg(feature = "rpc")]
use thunderwall_policy::{LiveDataSetKind, save_datasets_lkg_atomic};
use thunderwall_policy::{LiveDataSetStore, PolicySnapshot, RuleAction, save_lkg_atomic};
#[cfg(feature = "rpc")]
use thunderwall_rpc::{HookError, PatchHookResult};

use crate::control_bridge::{
    EbpfEvictOps, PodAllow, PodBlock, PodKey, apply_ip_tag_v4_delta, apply_stage0_deny_cidr_delta,
};
#[cfg(feature = "rpc")]
use crate::control_bridge::{
    OverrideError, OverrideTracker, apply_ip_tag_v4_replace, apply_stage0_bypass_cidr_delta,
    apply_stage0_bypass_cidr_replace, apply_stage0_deny_parsed_delta,
    apply_stage0_deny_parsed_replace,
};
use crate::file_reload::FileReloadEvent;
#[cfg(feature = "rpc")]
use crate::rpc_runtime::{ControlCmd, DataSetPatchKind};
use crate::syscall_evict::SyscallEvictProg;
use crate::worker::{self, WorkerHandle};

#[cfg(feature = "rpc")]
use super::PatchCmdArgs;
use super::maps::LiveControlMaps;
use super::warn_policy_diagnostics;

const EVICT_BATCH_SIZE: NonZeroUsize = NonZeroUsize::new(64).unwrap();
const WORKER_ACK_TIMEOUT: Duration = Duration::from_secs(2);

/// Facade bundling Core 0 live map, policy, worker, and eviction handles.
pub struct Core0ControlCtx<'a> {
    pub maps: &'a mut LiveControlMaps,
    pub evict_policy: &'a mut PolicySnapshot,
    pub workers: &'a [WorkerHandle],
    pub syscall_prog: Option<&'a SyscallEvictProg>,
    pub allow_map: &'a mut HashMap<MapData, PodKey, PodAllow>,
    pub block_map: &'a mut HashMap<MapData, PodKey, PodBlock>,
    pub block_ttl_sec: u32,
    #[cfg_attr(not(feature = "rpc"), allow(dead_code))]
    pub watch_dir_owns_policy: bool,
    pub lkg_dir: Option<&'a Path>,
}

impl std::fmt::Debug for Core0ControlCtx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Core0ControlCtx")
            .field("workers", &self.workers.len())
            .field("syscall_prog", &self.syscall_prog.is_some())
            .field("block_ttl_sec", &self.block_ttl_sec)
            .finish_non_exhaustive()
    }
}

impl Core0ControlCtx<'_> {
    fn swap_policy_and_evict(
        &mut self,
        snapshot: &Arc<PolicySnapshot>,
        datasets: Option<&LiveDataSetStore>,
        evict_existing: bool,
        now_sec: u32,
    ) -> u64 {
        warn_policy_diagnostics(snapshot);
        *self.evict_policy = (**snapshot).clone();
        worker::broadcast_policy(self.workers, snapshot, WORKER_ACK_TIMEOUT);
        if evict_existing {
            let mut evict_ops =
                EbpfEvictOps::new(self.allow_map, self.block_map, self.syscall_prog)
                    .with_flow_stats(super::maps::flow_stats_mut(self.maps));
            run_eviction_scan_with_datasets(
                self.evict_policy,
                datasets,
                &mut evict_ops,
                EVICT_BATCH_SIZE,
                now_sec,
                self.block_ttl_sec,
            )
            .evicted
        } else {
            0
        }
    }

    /// Applies a validated [`FileReloadEvent`] on Core 0 and broadcasts policy updates to workers.
    pub fn apply_file_reload_event(
        &mut self,
        event: FileReloadEvent,
        datasets: Option<&LiveDataSetStore>,
        now_sec: u32,
    ) {
        for warning in event.warnings {
            tracing::warn!("WARN WATCH_RELOAD {warning}");
        }
        if let Some(parsed) = event.rules {
            let rule_count = parsed.snapshot.rule_count();
            let snap_arc = Arc::new(parsed.snapshot);
            let evicted =
                self.swap_policy_and_evict(&snap_arc, datasets, parsed.evict_existing, now_sec);
            let default_label = match self.evict_policy.default_action() {
                RuleAction::Allow => "allow",
                RuleAction::Drop => "drop",
                RuleAction::ShadowLog => "shadow",
            };
            println!(
                "WATCH_POLICY rules={rule_count} default={default_label} evict={} evicted={evicted}",
                parsed.evict_existing
            );
            let _ = std::io::Write::flush(&mut std::io::stdout());
            if let Some(dir) = self.lkg_dir
                && let Err(err) = save_lkg_atomic(
                    &dir.join("policy.lkg"),
                    "watch-dir",
                    self.evict_policy.default_action(),
                    self.evict_policy.source_rules(),
                )
            {
                tracing::warn!(kind = "policy", %err, "WARN LKG_SAVE");
            }
        }
        if let Some((upserts, deletes)) = event.ip_tag_v4 {
            match apply_ip_tag_v4_delta(self.maps, &upserts, &deletes) {
                Ok(summary) => {
                    println!(
                        "WATCH_DATASET kind=IpTagV4 upserts={} deletes={}",
                        summary.applied_upserts, summary.applied_deletes
                    );
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
                Err(err) => {
                    tracing::warn!(kind = "IpTagV4", %err, "WARN WATCH_DATASET");
                }
            }
        }
        if let Some((upserts, deletes)) = event.stage0_deny {
            let u: Vec<&str> = upserts.iter().map(String::as_str).collect();
            let d: Vec<&str> = deletes.iter().map(String::as_str).collect();
            match apply_stage0_deny_cidr_delta(self.maps, &u, &d) {
                Ok(summary) => {
                    println!(
                        "WATCH_DATASET kind=Stage0DenyCidr upserts={} deletes={}",
                        summary.applied_upserts, summary.applied_deletes
                    );
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
                Err(err) => {
                    tracing::warn!(kind = "Stage0DenyCidr", %err, "WARN WATCH_DATASET");
                }
            }
        }
    }

    /// Drains all queued Core 0 control commands, broadcasts updates to workers, and replies.
    #[cfg(feature = "rpc")]
    pub fn drain_control_cmds(
        &mut self,
        cmd_rx: &mpsc::Receiver<ControlCmd>,
        override_tracker: &mut OverrideTracker,
        datasets: &mut LiveDataSetStore,
        now_sec: u32,
    ) -> usize {
        let mut processed = 0usize;
        while let Ok(cmd) = cmd_rx.try_recv() {
            processed += 1;
            match cmd {
                ControlCmd::ApplyPolicy {
                    version,
                    generation,
                    snapshot,
                    evict_existing,
                    reply,
                } => {
                    let res = self.handle_apply_policy_cmd(
                        &version,
                        generation,
                        &snapshot,
                        datasets,
                        evict_existing,
                        now_sec,
                    );
                    let _ = reply.send(res);
                }
                ControlCmd::UpsertOverride {
                    override_id,
                    target,
                    op,
                    rule_id,
                    priority,
                    reply,
                } => {
                    let res = self.handle_override_cmd(
                        override_tracker,
                        &OverrideCmdArgs {
                            override_id,
                            target,
                            op,
                            rule_id,
                            priority,
                        },
                        now_sec,
                    );
                    let _ = reply.send(res);
                }
                ControlCmd::PatchDataSet {
                    kind,
                    upserts,
                    deletes,
                    replace_all,
                    evict_existing,
                    reply,
                } => {
                    let res = self.handle_patch_dataset_cmd(
                        datasets,
                        &PatchCmdArgs {
                            kind,
                            upserts,
                            deletes,
                            replace_all,
                            evict_existing,
                        },
                        now_sec,
                    );
                    let _ = reply.send(res);
                }
            }
        }
        processed
    }

    #[cfg(feature = "rpc")]
    fn handle_apply_policy_cmd(
        &mut self,
        version: &str,
        generation: u32,
        snapshot: &Arc<PolicySnapshot>,
        datasets: &LiveDataSetStore,
        evict_existing: bool,
        now_sec: u32,
    ) -> Result<u64, HookError> {
        if self.watch_dir_owns_policy {
            return Err(HookError::new(
                "FAILED_PRECONDITION",
                "ApplyRuleSet is disabled while --watch-dir owns policy",
            ));
        }
        let evicted = self.swap_policy_and_evict(snapshot, Some(datasets), evict_existing, now_sec);
        if let Some(dir) = self.lkg_dir
            && let Err(err) = save_lkg_atomic(
                &dir.join("policy.lkg"),
                version,
                snapshot.default_action(),
                snapshot.source_rules(),
            )
        {
            tracing::warn!(kind = "policy", %err, "WARN LKG_SAVE");
        }
        tracing::info!(
            version,
            generation,
            evict = evict_existing,
            evicted,
            "RPC_POLICY"
        );
        Ok(evicted)
    }

    #[cfg(feature = "rpc")]
    fn handle_patch_dataset_cmd(
        &mut self,
        datasets: &mut LiveDataSetStore,
        cmd: &PatchCmdArgs,
        now_sec: u32,
    ) -> Result<PatchHookResult, HookError> {
        let (applied_upserts, applied_deletes, evict_target) = handle_patch_dataset(
            self.maps,
            datasets,
            self.workers,
            &cmd.kind,
            &cmd.upserts,
            &cmd.deletes,
            cmd.replace_all,
        )?;
        let evicted_flows = if cmd.evict_existing {
            self.evict_for_dataset_patch(datasets, &evict_target, now_sec)
        } else {
            0
        };
        if matches!(
            cmd.kind,
            DataSetPatchKind::Domain { .. } | DataSetPatchKind::Ja4 { .. }
        ) && let Some(dir) = self.lkg_dir
            && let Err(err) = save_datasets_lkg_atomic(&dir.join("datasets.lkg"), datasets)
        {
            tracing::warn!(kind = "datasets", %err, "WARN LKG_SAVE");
        }
        Ok(PatchHookResult {
            applied_upserts,
            applied_deletes,
            evicted_flows,
        })
    }

    #[cfg(feature = "rpc")]
    fn handle_override_cmd(
        &mut self,
        override_tracker: &mut OverrideTracker,
        cmd: &OverrideCmdArgs,
        now_sec: u32,
    ) -> Result<(), HookError> {
        let map_err = |err: OverrideError| {
            let code = match &err {
                OverrideError::HigherPriorityProtected => "PERMISSION_DENIED",
                OverrideError::InvalidArgument(_) => "INVALID_ARGUMENT",
                OverrideError::DataPlane(_) => "DATA_PLANE_ERROR",
            };
            HookError::new(code, err.to_string())
        };
        match cmd.op {
            OverrideOp::Revoke => {
                let result = override_tracker.revoke_and_untrack(
                    self.maps,
                    cmd.target,
                    cmd.priority,
                    now_sec,
                );
                match &result {
                    Ok((removed, mask)) => {
                        tracing::info!(
                            removed,
                            priority = cmd.priority,
                            mask = format_args!("0x{mask:x}"),
                            "RPC_OVERRIDE_REVOKE"
                        );
                    }
                    Err(err) => tracing::warn!(%err, "WARN RPC_OVERRIDE_REVOKE"),
                }
                result.map(|_| ()).map_err(map_err)
            }
            op @ (OverrideOp::Allow { .. } | OverrideOp::Drop { .. }) => {
                let result = override_tracker.apply_and_track_with_priority(
                    self.maps,
                    cmd.target,
                    op,
                    now_sec,
                    cmd.rule_id,
                    cmd.priority,
                );
                match &result {
                    Ok(mask) => {
                        if op.send_rst() {
                            let _ = worker::broadcast_inject_rst(
                                self.workers,
                                cmd.target,
                                WORKER_ACK_TIMEOUT,
                            );
                        }
                        tracing::info!(
                            id = cmd.override_id,
                            bypass = op.is_bypass(),
                            send_rst = op.send_rst(),
                            ttl = op.ttl_sec(),
                            priority = cmd.priority,
                            mask = format_args!("0x{mask:x}"),
                            "RPC_OVERRIDE"
                        );
                    }
                    Err(err) => tracing::warn!(id = cmd.override_id, %err, "WARN RPC_OVERRIDE"),
                }
                result.map(|_| ()).map_err(map_err)
            }
        }
    }

    #[cfg(feature = "rpc")]
    fn evict_for_dataset_patch(
        &mut self,
        datasets: &LiveDataSetStore,
        target: &EvictPatchTarget,
        now_sec: u32,
    ) -> u64 {
        let mut evict_ops = EbpfEvictOps::new(self.allow_map, self.block_map, self.syscall_prog)
            .with_flow_stats(super::maps::flow_stats_mut(self.maps));
        match target {
            EvictPatchTarget::LiveDataSet => {
                run_eviction_scan_with_datasets(
                    self.evict_policy,
                    Some(datasets),
                    &mut evict_ops,
                    EVICT_BATCH_SIZE,
                    now_sec,
                    self.block_ttl_sec,
                )
                .evicted
            }
            EvictPatchTarget::Stage0DenyCidrs { v4, v6 } => {
                run_stage0_dataset_eviction_scan(
                    v4,
                    v6,
                    &[],
                    &mut evict_ops,
                    EVICT_BATCH_SIZE,
                    now_sec,
                    self.block_ttl_sec,
                )
                .evicted
            }
            EvictPatchTarget::IpTagsV4(ips) => {
                run_stage0_dataset_eviction_scan(
                    &[],
                    &[],
                    ips,
                    &mut evict_ops,
                    EVICT_BATCH_SIZE,
                    now_sec,
                    self.block_ttl_sec,
                )
                .evicted
            }
            EvictPatchTarget::None => 0,
        }
    }
}

#[cfg(feature = "rpc")]
struct OverrideCmdArgs {
    override_id: u64,
    target: OverrideTarget,
    op: OverrideOp,
    rule_id: u32,
    priority: u32,
}

#[cfg(feature = "rpc")]
enum EvictPatchTarget {
    LiveDataSet,
    Stage0DenyCidrs {
        v4: Vec<Ipv4Cidr>,
        v6: Vec<Ipv6Cidr>,
    },
    IpTagsV4(Vec<[u8; 4]>),
    None,
}

#[cfg(feature = "rpc")]
type IpTagDelta = (Vec<([u8; 4], u32)>, Vec<[u8; 4]>);

#[cfg(feature = "rpc")]
struct ParsedDenyCidrs {
    upserts_v4: Vec<Ipv4Cidr>,
    upserts_v6: Vec<Ipv6Cidr>,
    deletes_v4: Vec<Ipv4Cidr>,
    deletes_v6: Vec<Ipv6Cidr>,
}

#[cfg(feature = "rpc")]
fn parse_deny_cidrs(
    upserts: &[(String, u32)],
    deletes: &[String],
) -> Result<ParsedDenyCidrs, HookError> {
    let mut upserts_v4 = Vec::new();
    let mut upserts_v6 = Vec::new();
    for (raw, _) in upserts {
        match IpCidr::parse(raw).map_err(|err| {
            HookError::new(
                "INVALID_ARGUMENT",
                format!("invalid CIDR {raw:?} for stage0_deny: {err}"),
            )
        })? {
            IpCidr::V4(c) => upserts_v4.push(c),
            IpCidr::V6(c) => upserts_v6.push(c),
        }
    }
    let mut deletes_v4 = Vec::new();
    let mut deletes_v6 = Vec::new();
    for raw in deletes {
        match IpCidr::parse(raw).map_err(|err| {
            HookError::new(
                "INVALID_ARGUMENT",
                format!("invalid CIDR {raw:?} for stage0_deny delete: {err}"),
            )
        })? {
            IpCidr::V4(c) => deletes_v4.push(c),
            IpCidr::V6(c) => deletes_v6.push(c),
        }
    }
    Ok(ParsedDenyCidrs {
        upserts_v4,
        upserts_v6,
        deletes_v4,
        deletes_v6,
    })
}

#[cfg(feature = "rpc")]
fn parse_ip_tag_delta(
    upserts: &[(String, u32)],
    deletes: &[String],
) -> Result<IpTagDelta, HookError> {
    let mut parsed_upserts = Vec::with_capacity(upserts.len());
    for (ip_str, tag) in upserts {
        let ip = ip_str.parse::<Ipv4Addr>().map_err(|err| {
            HookError::new(
                "INVALID_ARGUMENT",
                format!("invalid IPv4 address {ip_str:?} for ip_tag_v4: {err}"),
            )
        })?;
        parsed_upserts.push((ip.octets(), *tag));
    }
    let mut parsed_deletes = Vec::with_capacity(deletes.len());
    for ip_str in deletes {
        let ip = ip_str.parse::<Ipv4Addr>().map_err(|err| {
            HookError::new(
                "INVALID_ARGUMENT",
                format!("invalid IPv4 address {ip_str:?} for ip_tag_v4 delete: {err}"),
            )
        })?;
        parsed_deletes.push(ip.octets());
    }
    Ok((parsed_upserts, parsed_deletes))
}

#[cfg(feature = "rpc")]
fn apply_deny_cidr_patch(
    maps: &mut LiveControlMaps,
    upserts: &[(String, u32)],
    deletes: &[String],
    replace_all: bool,
) -> Result<(crate::control_bridge::DeltaSummary, EvictPatchTarget), HookError> {
    let parsed = parse_deny_cidrs(upserts, deletes)?;
    let summary = if replace_all {
        apply_stage0_deny_parsed_replace(
            maps,
            &parsed.upserts_v4,
            &parsed.upserts_v6,
            &parsed.deletes_v4,
            &parsed.deletes_v6,
        )
    } else {
        apply_stage0_deny_parsed_delta(
            maps,
            &parsed.upserts_v4,
            &parsed.upserts_v6,
            &parsed.deletes_v4,
            &parsed.deletes_v6,
        )
    }
    .map_err(|err| HookError::new("DATA_PLANE_ERROR", err))?;
    Ok((
        summary,
        EvictPatchTarget::Stage0DenyCidrs {
            v4: parsed.upserts_v4,
            v6: parsed.upserts_v6,
        },
    ))
}

#[cfg(feature = "rpc")]
fn handle_patch_dataset(
    maps: &mut LiveControlMaps,
    datasets: &mut LiveDataSetStore,
    workers: &[WorkerHandle],
    kind: &DataSetPatchKind,
    upserts: &[(String, u32)],
    deletes: &[String],
    replace_all: bool,
) -> Result<(u32, u32, EvictPatchTarget), HookError> {
    let result = match kind {
        DataSetPatchKind::IpTagV4 => parse_ip_tag_delta(upserts, deletes).and_then(|(u, d)| {
            let summary = if replace_all {
                apply_ip_tag_v4_replace(maps, &u, &d)
            } else {
                apply_ip_tag_v4_delta(maps, &u, &d)
            }
            .map_err(|err| HookError::new("DATA_PLANE_ERROR", err))?;
            let ips = u.into_iter().map(|(ip, _)| ip).collect();
            Ok((summary, EvictPatchTarget::IpTagsV4(ips)))
        }),
        DataSetPatchKind::Stage0DenyCidr => {
            apply_deny_cidr_patch(maps, upserts, deletes, replace_all)
        }
        DataSetPatchKind::Stage0BypassCidr => {
            let u: Vec<(&str, u32)> = upserts
                .iter()
                .map(|(s, mask)| (s.as_str(), *mask))
                .collect();
            let d: Vec<&str> = deletes.iter().map(String::as_str).collect();
            if replace_all {
                apply_stage0_bypass_cidr_replace(maps, &u, &d)
            } else {
                apply_stage0_bypass_cidr_delta(maps, &u, &d)
            }
            .map(|s| (s, EvictPatchTarget::None))
            .map_err(|err| HookError::new("DATA_PLANE_ERROR", err))
        }
        DataSetPatchKind::Domain { set_id } | DataSetPatchKind::Ja4 { set_id } => {
            let live_kind = if matches!(kind, DataSetPatchKind::Domain { .. }) {
                LiveDataSetKind::Domain
            } else {
                LiveDataSetKind::Ja4
            };
            let keys: Vec<String> = upserts.iter().map(|(s, _)| s.clone()).collect();
            datasets
                .apply_patch(set_id, live_kind, &keys, deletes, replace_all)
                .map(|(applied_upserts, applied_deletes)| {
                    let ds_arc = Arc::new(datasets.clone());
                    worker::broadcast_datasets(workers, &ds_arc, WORKER_ACK_TIMEOUT);
                    (
                        crate::control_bridge::DeltaSummary {
                            applied_upserts,
                            applied_deletes,
                        },
                        EvictPatchTarget::LiveDataSet,
                    )
                })
                .map_err(|err| HookError::new("INVALID_ARGUMENT", err))
        }
    };
    match &result {
        Ok((summary, _)) => {
            println!(
                "RPC_DATASET kind={kind:?} replace_all={replace_all} upserts={} deletes={}",
                summary.applied_upserts, summary.applied_deletes
            );
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        Err(err) => {
            tracing::warn!(?kind, replace_all, %err, "WARN RPC_DATASET");
        }
    }
    result.map(|(s, target)| (s.applied_upserts, s.applied_deletes, target))
}
