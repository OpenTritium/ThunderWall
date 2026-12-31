//! `ThunderWall` L1 inspection pipeline wiring together `thunderwall-io`, `thunderwall-dpi`,
//! `thunderwall-policy`, and `thunderwall-common`.

pub mod evict_batch;
pub mod pipeline;
pub mod watermarks;

pub use evict_batch::{
    AllowEntry, EvictMapOps, EvictionReport, fingerprint_from_allow, run_eviction_scan,
    run_eviction_scan_with_datasets, run_stage0_dataset_eviction_scan,
};
pub use pipeline::{
    FlowDecision, FlowOffload, InspectionPipeline, PacketOutcome, PacketVerdict, PipelineConfig,
    PipelineReport,
};
pub use watermarks::{
    BackpressureMonitor, OVERLOAD_HIGH_DEN, OVERLOAD_HIGH_NUM, OVERLOAD_LOW_DEN, OVERLOAD_LOW_NUM,
    Occupancy,
};
