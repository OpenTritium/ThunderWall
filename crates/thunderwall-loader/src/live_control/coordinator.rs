//! Core 0 live policy, override, dataset, and file-reload coordination.

#[cfg(feature = "rpc")]
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "rpc")]
use std::sync::mpsc;
use std::time::Duration;

use aya::maps::{HashMap, MapData};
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
    OverrideError, OverrideTargetSpec, OverrideTracker, apply_ip_tag_v4_replace,
    apply_stage0_bypass_cidr_delta, apply_stage0_bypass_cidr_replace,
    apply_stage0_deny_cidr_replace, parse_cidr,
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

const EVICT_BATCH_SIZE: usize = 64;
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
                    bypass,
                    ttl_sec,
                    rule_id,
                    send_rst,
                    priority,
                    reply,
                } => {
                    let res = self.handle_override_cmd(
                        override_tracker,
                        &OverrideCmdArgs {
                            override_id,
                            target,
                            bypass,
                            ttl_sec,
                            rule_id,
                            send_rst,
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
        let (applied_upserts, applied_deletes) = handle_patch_dataset(
            self.maps,
            datasets,
            self.workers,
            &cmd.kind,
            &cmd.upserts,
            &cmd.deletes,
            cmd.replace_all,
        )?;
        let evicted_flows = if cmd.evict_existing {
            self.evict_for_dataset_patch(datasets, &cmd.kind, &cmd.upserts, now_sec)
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
        if cmd.ttl_sec == 0 {
            let result =
                override_tracker.revoke_and_untrack(self.maps, cmd.target, cmd.priority, now_sec);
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
            return result.map(|_| ()).map_err(map_err);
        }
        let result = override_tracker.apply_and_track_with_priority(
            self.maps,
            cmd.target,
            cmd.bypass,
            cmd.ttl_sec,
            now_sec,
            cmd.rule_id,
            cmd.priority,
        );
        match &result {
            Ok(mask) => {
                if cmd.send_rst {
                    let _ =
                        worker::broadcast_inject_rst(self.workers, cmd.target, WORKER_ACK_TIMEOUT);
                }
                tracing::info!(
                    id = cmd.override_id,
                    bypass = cmd.bypass,
                    send_rst = cmd.send_rst,
                    ttl = cmd.ttl_sec,
                    priority = cmd.priority,
                    mask = format_args!("0x{mask:x}"),
                    "RPC_OVERRIDE"
                );
            }
            Err(err) => tracing::warn!(id = cmd.override_id, %err, "WARN RPC_OVERRIDE"),
        }
        result.map(|_| ()).map_err(map_err)
    }

    #[cfg(feature = "rpc")]
    fn evict_for_dataset_patch(
        &mut self,
        datasets: &LiveDataSetStore,
        kind: &DataSetPatchKind,
        upserts: &[(String, u32)],
        now_sec: u32,
    ) -> u64 {
        let mut evict_ops = EbpfEvictOps::new(self.allow_map, self.block_map, self.syscall_prog)
            .with_flow_stats(super::maps::flow_stats_mut(self.maps));
        match kind {
            DataSetPatchKind::Domain { .. } | DataSetPatchKind::Ja4 { .. } => {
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
            DataSetPatchKind::Stage0DenyCidr => {
                let mut v4 = Vec::new();
                let mut v6 = Vec::new();
                for (raw, _) in upserts {
                    if let Ok(parsed) = parse_cidr(raw) {
                        match parsed {
                            crate::control_bridge::ParsedCidr::V4(p, a) => v4.push((p, a)),
                            crate::control_bridge::ParsedCidr::V6(p, a) => v6.push((p, a)),
                        }
                    }
                }
                run_stage0_dataset_eviction_scan(
                    &v4,
                    &v6,
                    &[],
                    &mut evict_ops,
                    EVICT_BATCH_SIZE,
                    now_sec,
                    self.block_ttl_sec,
                )
                .evicted
            }
            DataSetPatchKind::IpTagV4 => {
                let ips: Vec<[u8; 4]> = upserts
                    .iter()
                    .filter_map(|(s, _)| s.parse::<Ipv4Addr>().ok().map(|ip| ip.octets()))
                    .collect();
                run_stage0_dataset_eviction_scan(
                    &[],
                    &[],
                    &ips,
                    &mut evict_ops,
                    EVICT_BATCH_SIZE,
                    now_sec,
                    self.block_ttl_sec,
                )
                .evicted
            }
            DataSetPatchKind::Stage0BypassCidr => 0,
        }
    }
}

#[cfg(feature = "rpc")]
struct OverrideCmdArgs {
    override_id: u64,
    target: OverrideTargetSpec,
    bypass: bool,
    ttl_sec: u32,
    rule_id: u32,
    send_rst: bool,
    priority: u32,
}

#[cfg(feature = "rpc")]
type IpTagDelta = (Vec<([u8; 4], u32)>, Vec<[u8; 4]>);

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
fn handle_patch_dataset(
    maps: &mut LiveControlMaps,
    datasets: &mut LiveDataSetStore,
    workers: &[WorkerHandle],
    kind: &DataSetPatchKind,
    upserts: &[(String, u32)],
    deletes: &[String],
    replace_all: bool,
) -> Result<(u32, u32), HookError> {
    let result = match kind {
        DataSetPatchKind::IpTagV4 => match parse_ip_tag_delta(upserts, deletes) {
            Ok((u, d)) => if replace_all {
                apply_ip_tag_v4_replace(maps, &u, &d)
            } else {
                apply_ip_tag_v4_delta(maps, &u, &d)
            }
            .map_err(|err| HookError::new("DATA_PLANE_ERROR", err)),
            Err(err) => Err(err),
        },
        DataSetPatchKind::Stage0DenyCidr => {
            let u: Vec<&str> = upserts.iter().map(|(s, _)| s.as_str()).collect();
            let d: Vec<&str> = deletes.iter().map(String::as_str).collect();
            if replace_all {
                apply_stage0_deny_cidr_replace(maps, &u, &d)
            } else {
                apply_stage0_deny_cidr_delta(maps, &u, &d)
            }
            .map_err(|err| HookError::new("DATA_PLANE_ERROR", err))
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
                    crate::control_bridge::DeltaSummary {
                        applied_upserts,
                        applied_deletes,
                    }
                })
                .map_err(|err| HookError::new("INVALID_ARGUMENT", err))
        }
    };
    match &result {
        Ok(summary) => {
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
    result.map(|s| (s.applied_upserts, s.applied_deletes))
}
