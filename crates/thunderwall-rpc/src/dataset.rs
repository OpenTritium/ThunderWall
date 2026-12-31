//! Wire validation precedes the writer lock and all backend hooks.
//! The embedded service and the loader apply the same canonical changes.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::num::NonZeroU32;

use buffa::EnumValue;
use thunderwall_api::{PatchMode, Stage0Map, Stage0Maps, Stage0Patch};
use thunderwall_common::IpCidr;
use thunderwall_policy::{LiveDataSetKind, LiveDataSetPatch, LiveDataSetStore};

use crate::{DataSetDelta, DataSetKind, HookError, HookErrorCode, PatchHookResult};

/// The base revision is consumed by the RPC service. Backends receive only
/// the operation to apply and the revision to acknowledge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataSetPatch {
    pub payload: DataSetPatchPayload,
    pub mode: PatchMode,
    pub evict_existing: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataSetPatchPayload {
    Stage0(Stage0Patch),
    Live(LiveDataSetPatch),
}

impl DataSetPatch {
    pub fn set_id(&self) -> &str {
        match &self.payload {
            DataSetPatchPayload::Stage0(change) => change.set_id(),
            DataSetPatchPayload::Live(change) => change.set_id(),
        }
    }

    pub const fn kind(&self) -> DataSetKind {
        match &self.payload {
            DataSetPatchPayload::Stage0(Stage0Patch::IpTagV4 { .. }) => {
                DataSetKind::DATA_SET_KIND_ENTITY_TAG
            }
            DataSetPatchPayload::Stage0(_) => DataSetKind::DATA_SET_KIND_CIDR,
            DataSetPatchPayload::Live(change) => match change.kind() {
                LiveDataSetKind::Domain => DataSetKind::DATA_SET_KIND_DOMAIN,
                LiveDataSetKind::Ja4 => DataSetKind::DATA_SET_KIND_JA4,
            },
        }
    }
}

impl TryFrom<DataSetDelta> for DataSetPatch {
    type Error = HookError;

    fn try_from(req: DataSetDelta) -> Result<Self, Self::Error> {
        let invalid = |err: String| HookError::new(HookErrorCode::InvalidArgument, err);
        let mode = if req.replace_all {
            PatchMode::Replace
        } else {
            PatchMode::Merge
        };
        let evict_existing = req.evict_existing;
        let kind = match req.kind {
            EnumValue::Known(DataSetKind::DATA_SET_KIND_UNSPECIFIED) => {
                return Err(invalid("kind must be specified".to_owned()));
            }
            EnumValue::Unknown(raw) => {
                return Err(invalid(format!("unknown DataSetKind value {raw}")));
            }
            EnumValue::Known(kind) => kind,
        };

        let id = req.set_id.as_str();
        if !matches!(id, "ip_tag_v4" | "stage0_bypass")
            && req.upserts.iter().any(|entry| entry.tag_bits != 0)
        {
            return Err(invalid(format!(
                "membership set {id:?} does not accept tag_bits"
            )));
        }
        let deletes = req.deletes.iter().map(String::as_str);
        let tagged = req
            .upserts
            .iter()
            .map(|entry| (entry.key.as_str(), entry.tag_bits));
        let payload = match (id, kind) {
            ("ip_tag_v4", DataSetKind::DATA_SET_KIND_ENTITY_TAG) => {
                DataSetPatchPayload::Stage0(Stage0Patch::ip_tags(tagged, deletes).map_err(invalid)?)
            }
            ("stage0_deny", DataSetKind::DATA_SET_KIND_CIDR) => DataSetPatchPayload::Stage0(
                Stage0Patch::deny(tagged.map(|(key, _)| key), deletes).map_err(invalid)?,
            ),
            ("stage0_bypass", DataSetKind::DATA_SET_KIND_CIDR) => {
                DataSetPatchPayload::Stage0(Stage0Patch::bypass(tagged, deletes).map_err(invalid)?)
            }
            (_, DataSetKind::DATA_SET_KIND_DOMAIN | DataSetKind::DATA_SET_KIND_JA4) => {
                let live_kind = if kind == DataSetKind::DATA_SET_KIND_DOMAIN {
                    LiveDataSetKind::Domain
                } else {
                    LiveDataSetKind::Ja4
                };
                DataSetPatchPayload::Live(
                    LiveDataSetPatch::new(
                        req.set_id,
                        live_kind,
                        req.upserts.into_iter().map(|entry| entry.key),
                        req.deletes,
                    )
                    .map_err(invalid)?,
                )
            }
            _ => {
                return Err(invalid(format!(
                    "unsupported dataset {id:?} for kind {kind:?}"
                )));
            }
        };
        Ok(Self {
            payload,
            mode,
            evict_existing,
        })
    }
}

/// Daemons use the writer lock for serialization only. They retain no
/// second copy of the maps or normalized live datasets in the RPC server.
#[derive(Default, Debug)]
pub(crate) struct ControlWriter {
    live: LiveDataSetStore,
    stage0: EmbeddedMaps,
}

impl ControlWriter {
    pub fn patch(&mut self, patch: DataSetPatch) -> Result<PatchHookResult, String> {
        let (applied_upserts, applied_deletes, set_len) = match patch.payload {
            DataSetPatchPayload::Stage0(update) => {
                let summary = update.apply(&mut self.stage0, patch.mode)?;
                (
                    summary.applied_upserts,
                    summary.applied_deletes,
                    summary.set_len,
                )
            }
            DataSetPatchPayload::Live(update) => {
                let summary = self
                    .live
                    .apply_prepared(update, patch.mode == PatchMode::Replace)?;
                (
                    summary.applied_upserts,
                    summary.applied_deletes,
                    summary.set_len,
                )
            }
        };
        Ok(PatchHookResult {
            applied_upserts,
            applied_deletes,
            set_len: Some(set_len),
            ..PatchHookResult::default()
        })
    }
}

#[derive(Default, Debug)]
struct EmbeddedMaps {
    tags: HashMap<Ipv4Addr, NonZeroU32>,
    deny: HashMap<IpCidr, NonZeroU32>,
    bypass: HashMap<IpCidr, NonZeroU32>,
}

impl Stage0Maps for EmbeddedMaps {
    fn ip_tags(&mut self) -> &mut impl Stage0Map<Ipv4Addr> {
        &mut self.tags
    }
    fn deny(&mut self) -> &mut impl Stage0Map<IpCidr> {
        &mut self.deny
    }
    fn bypass(&mut self) -> &mut impl Stage0Map<IpCidr> {
        &mut self.bypass
    }
    // The embedded service has no GLOBAL_CFG kernel map.
    fn set_active(
        &mut self,
        _flag: thunderwall_common::ConfigFlags,
        _active: bool,
    ) -> Result<(), String> {
        Ok(())
    }
}
