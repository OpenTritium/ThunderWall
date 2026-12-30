//! L1 DPI data structures and zero-state behavioral classifiers.
//!
//! Includes:
//! - Hot/cold split slab layouts (`FlowEntry` 128B, `Stage2State` 192B, `FlowMeta` 256B)
//! - UB-free 4-way set-associative all-atomic `DnsCache`
//! - `OpenGFW` / USENIX Security 2023 `FET` 5-rule lightweight exemption classifier

pub mod dns_cache;
pub mod fet;
pub mod flow;

pub use dns_cache::{DnsCache, DnsEntry};
pub use fet::{FetResult, classify_fet};
pub use flow::{FlowEntry, FlowEntryHot, FlowEntryMeta, FlowMeta, Stage2State};
