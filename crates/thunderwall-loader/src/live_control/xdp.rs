//! XDP-specific map operations. Publication and persistence live in the coordinator.

use aya::maps::{HashMap, MapData};
use std::num::NonZeroUsize;
#[cfg(feature = "rpc")]
use thunderwall_api::OverrideOp;
#[cfg(feature = "rpc")]
use thunderwall_engine::run_stage0_dataset_eviction_scan;
use thunderwall_engine::{EvictionError, FlowInvalidation, InspectionSnapshot, run_eviction_scan};
#[cfg(feature = "rpc")]
use thunderwall_rpc::{HookError, HookErrorCode, PatchHookResult};

#[cfg(feature = "rpc")]
use super::coordinator::OverrideCommand;
use super::coordinator::{CommitReport, ControlBackend};
use super::maps::LiveControlMaps;
#[cfg(feature = "rpc")]
use crate::control_bridge::OverrideError;
use crate::control_bridge::{EbpfEvictOps, OverrideTracker, PodAllow, PodBlock, PodKey};
use crate::syscall_evict::SyscallEvictProg;
use thunderwall_api::{DeltaSummary, PatchMode, Stage0Patch};

const EVICT_BATCH_SIZE: NonZeroUsize = NonZeroUsize::new(64).unwrap();

/// All control-plane access to the XDP maps lives on the coordinator thread.
pub struct XdpBackend {
    pub maps: LiveControlMaps,
    pub override_tracker: OverrideTracker,
    pub syscall_prog: Option<SyscallEvictProg>,
    pub allow_map: HashMap<MapData, PodKey, PodAllow>,
    pub block_map: HashMap<MapData, PodKey, PodBlock>,
    pub block_ttl_sec: u32,
}

impl std::fmt::Debug for XdpBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XdpBackend")
            .field("syscall_prog", &self.syscall_prog.is_some())
            .field("block_ttl_sec", &self.block_ttl_sec)
            .finish_non_exhaustive()
    }
}

impl ControlBackend for XdpBackend {
    const INVALIDATE_ON_EVICTION: FlowInvalidation = FlowInvalidation::MatchingAllows;

    fn evict(
        &mut self,
        active: &InspectionSnapshot,
        now_sec: u32,
    ) -> Result<CommitReport, EvictionError> {
        let mut ops = EbpfEvictOps::new(
            &mut self.allow_map,
            &mut self.block_map,
            self.syscall_prog.as_ref(),
        )
        .with_flow_stats(super::maps::flow_stats_mut(&mut self.maps));
        run_eviction_scan(
            active,
            &mut ops,
            EVICT_BATCH_SIZE,
            now_sec,
            self.block_ttl_sec,
        )
        .map(|report| CommitReport {
            evicted_flows: report.evicted,
            warnings: Vec::new(),
        })
    }

    #[cfg(feature = "rpc")]
    fn active_overrides(&self) -> Option<u32> {
        Some(u32::try_from(self.override_tracker.len()).unwrap_or(u32::MAX))
    }

    fn watch_dataset(&mut self, patch: &Stage0Patch) -> Result<Option<DeltaSummary>, String> {
        patch.apply(&mut self.maps, PatchMode::Merge).map(Some)
    }

    #[cfg(feature = "rpc")]
    fn patch_stage0(
        &mut self,
        payload: &Stage0Patch,
        mode: PatchMode,
        evict_existing: bool,
        now_sec: u32,
    ) -> Result<PatchHookResult, HookError> {
        let summary = payload
            .apply(&mut self.maps, mode)
            .map_err(|err| HookError::new(HookErrorCode::DataPlaneError, err))?;
        let mut warnings = Vec::new();
        let evicted_flows = if evict_existing {
            let mut ops = EbpfEvictOps::new(
                &mut self.allow_map,
                &mut self.block_map,
                self.syscall_prog.as_ref(),
            )
            .with_flow_stats(super::maps::flow_stats_mut(&mut self.maps));
            match run_stage0_dataset_eviction_scan(
                payload.eviction_targets(),
                &mut ops,
                EVICT_BATCH_SIZE,
                now_sec,
                self.block_ttl_sec,
            ) {
                Ok(report) => report.evicted,
                Err(err) => {
                    warnings.push(format!("Stage 0 maps updated, eviction incomplete: {err}"));
                    err.progress.evicted
                }
            }
        } else {
            0
        };
        Ok(PatchHookResult {
            set_len: Some(summary.set_len),
            applied_upserts: summary.applied_upserts,
            applied_deletes: summary.applied_deletes,
            evicted_flows,
            warnings,
        })
    }

    #[cfg(feature = "rpc")]
    fn apply_override(&mut self, cmd: &OverrideCommand, now_sec: u32) -> Result<(), HookError> {
        let map_err = |err: OverrideError| {
            let code = match &err {
                OverrideError::HigherPriorityProtected => HookErrorCode::PermissionDenied,
                OverrideError::InvalidArgument(_) => HookErrorCode::InvalidArgument,
                OverrideError::DataPlane(_) => HookErrorCode::DataPlaneError,
            };
            HookError::new(code, err.to_string())
        };
        match cmd.op {
            OverrideOp::Revoke => {
                let result = self.override_tracker.revoke_and_untrack(
                    &mut self.maps,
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
                let result = self.override_tracker.apply_and_track_with_priority(
                    &mut self.maps,
                    cmd.target,
                    op,
                    now_sec,
                    cmd.rule_id,
                    cmd.priority,
                );
                match &result {
                    Ok(mask) => {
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
}
