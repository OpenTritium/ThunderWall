//! Zero-dependency application-layer plugin contract shared with optional Tier B runtimes.
//!
//! Implementations (such as `thunderwall-wasm`) attach to `InspectionPipeline` via
//! [`AppPluginDispatcher`] and populate objective [`AppPluginFacts`] only when policy
//! rules request `thunderwall_common::FACT_PLUGIN`.

use core::fmt;

use thunderwall_common::InlineStr;

/// Maximum printable `ASCII` bytes in [`AppPluginFacts::proto_name`].
pub const MAX_PLUGIN_PROTO_LEN: usize = 23;

/// Maximum printable `ASCII` bytes in [`AppPluginFacts::detail`].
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppPluginFacts {
    pub matched: bool,
    pub done: bool,
    pub tag_id: u16,
    pub aux_u32: u32,
    pub proto_name: InlineStr<MAX_PLUGIN_PROTO_LEN>,
    pub detail: InlineStr<MAX_PLUGIN_DETAIL_LEN>,
}

impl AppPluginFacts {
    /// Returns the validated protocol name slice.
    #[inline]
    pub fn proto_name(&self) -> &str {
        self.proto_name.as_str()
    }

    /// Returns the validated detail string slice.
    #[inline]
    pub fn detail(&self) -> &str {
        self.detail.as_str()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_strings_enforce_bounds_and_printable_ascii() {
        let empty = AppPluginFacts::default();
        assert_eq!(empty.proto_name(), "");
        assert_eq!(empty.detail(), "");

        let populated = AppPluginFacts {
            matched: true,
            done: true,
            tag_id: 7,
            aux_u32: 99,
            proto_name: InlineStr::try_from_printable_ascii(b"zerotier").expect("valid proto"),
            detail: InlineStr::from_printable_ascii_clamped(
                b"01234567890123456789012345678901234",
                99,
            ),
        };
        assert_eq!(populated.proto_name(), "zerotier");
        assert_eq!(populated.detail().len(), MAX_PLUGIN_DETAIL_LEN);

        let rejected = AppPluginFacts {
            proto_name: InlineStr::from_printable_ascii_clamped(b"bad\nname", 8),
            detail: InlineStr::from_printable_ascii_clamped(b"ok\x00bad", 6),
            ..AppPluginFacts::default()
        };
        assert_eq!(rejected.proto_name(), "");
        assert_eq!(rejected.detail(), "");
    }
}
