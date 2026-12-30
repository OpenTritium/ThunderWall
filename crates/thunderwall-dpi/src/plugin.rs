//! Zero-dependency application-layer plugin contract shared with optional Tier B runtimes.
//!
//! Implementations (such as `thunderwall-wasm`) attach to `InspectionPipeline` via
//! [`AppPluginDispatcher`] and populate objective [`AppPluginFacts`] only when policy
//! rules request `thunderwall_common::FACT_PLUGIN`.

use core::fmt;

/// Maximum printable ASCII bytes in [`AppPluginFacts::proto_name`].
pub const MAX_PLUGIN_PROTO_LEN: usize = 23;

/// Maximum printable ASCII bytes in [`AppPluginFacts::detail`].
pub const MAX_PLUGIN_DETAIL_LEN: usize = 31;

/// Packet/flow metadata passed to an [`AppPluginDispatcher`] invocation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppPluginInput {
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_proto: u8,
    pub ip_version: u8,
    pub is_reverse: bool,
    pub call_index: u32,
}

/// Evaluation status emitted by an [`AppPluginDispatcher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppPluginStatus {
    NotMatched,
    Matched,
    NeedMore,
}

/// Fixed-size objective facts returned by an optional Tier B plugin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppPluginFacts {
    pub matched: bool,
    pub done: bool,
    pub tag_id: u16,
    pub aux_u32: u32,
    pub proto_name_buf: [u8; MAX_PLUGIN_PROTO_LEN],
    pub proto_name_len: u8,
    pub detail_buf: [u8; MAX_PLUGIN_DETAIL_LEN],
    pub detail_len: u8,
}

impl Default for AppPluginFacts {
    fn default() -> Self {
        Self {
            matched: false,
            done: false,
            tag_id: 0,
            aux_u32: 0,
            proto_name_buf: [0u8; MAX_PLUGIN_PROTO_LEN],
            proto_name_len: 0,
            detail_buf: [0u8; MAX_PLUGIN_DETAIL_LEN],
            detail_len: 0,
        }
    }
}

impl AppPluginFacts {
    /// Returns the validated protocol name slice.
    #[inline]
    pub fn proto_name(&self) -> &str {
        let len = usize::from(self.proto_name_len).min(MAX_PLUGIN_PROTO_LEN);
        core::str::from_utf8(&self.proto_name_buf[..len]).unwrap_or("")
    }

    /// Returns the validated detail string slice.
    #[inline]
    pub fn detail(&self) -> &str {
        let len = usize::from(self.detail_len).min(MAX_PLUGIN_DETAIL_LEN);
        core::str::from_utf8(&self.detail_buf[..len]).unwrap_or("")
    }
}

/// Zero-dependency hook invoked lazily by `InspectionPipeline` when `FACT_PLUGIN` is requested.
pub trait AppPluginDispatcher: fmt::Debug {
    /// Inspects one packet or contiguous TCP prefix for optional plugin facts.
    fn inspect_packet(
        &mut self,
        flow_slot: Option<usize>,
        input: &AppPluginInput,
        payload: &[u8],
    ) -> (AppPluginStatus, AppPluginFacts);

    /// Clears per-flow plugin state when a `FlowSlab` slot is evicted or explicitly reset.
    fn reset_flow(&mut self, flow_slot: usize);
}
