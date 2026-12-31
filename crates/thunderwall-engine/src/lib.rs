//! `ThunderWall` L1 inspection pipeline wiring together `thunderwall-io`, `thunderwall-dpi`,
//! `thunderwall-policy`, and `thunderwall-common`.

mod evict_batch;
mod pipeline;
mod watermarks;

pub use evict_batch::{
    AllowEntry, EvictMapOps, EvictionError, EvictionReport, ScanBatch, fingerprint_from_allow,
    run_eviction_scan, run_stage0_dataset_eviction_scan,
};
pub use pipeline::{
    DecisionFlags, DeliveryReceipt, FlowDecision, FlowInvalidation, FlowOffload,
    InspectionPipeline, InspectionSnapshot, NormalizationConfig, PacketOutcome, PacketVerdict,
    PipelineConfig, PipelineReport,
};
pub use watermarks::{
    BackpressureMonitor, OVERLOAD_HIGH_DEN, OVERLOAD_HIGH_NUM, OVERLOAD_LOW_DEN, OVERLOAD_LOW_NUM,
    Occupancy,
};
