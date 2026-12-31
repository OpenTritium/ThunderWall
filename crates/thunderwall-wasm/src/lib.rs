//! Optional Tier B Wasmtime sandbox runtime for `ThunderWall` application-layer plugins.
//!
//! This crate intentionally lives outside the root zero-dependency core workspace so
//! `wasmtime` is never pulled into `thunderwall-{common,io,dpi,policy,api,engine}`.
//! Plugins execute with:
//! - zero imports (no WASI, no filesystem, no sockets, no host syscalls),
//! - strict per-call fuel quotas to terminate infinite loops deterministically,
//! - strict linear-memory caps via `wasmtime::StoreLimits`, and
//! - a flat fixed-buffer ABI (no JSON/Protobuf across the Wasm boundary).

mod abi;
mod filter;
mod runtime;

pub use abi::{
    ABI_VERSION, INPUT_HEADER_LEN, MAX_DETAIL_LEN, MAX_PAYLOAD_BYTES, MAX_PROTO_NAME_LEN,
    OUTPUT_FACTS_LEN, PluginFacts, PluginInputMeta, PluginStatus, decode_output_facts,
    encode_input_header,
};
pub use filter::{PluginFilter, WasmFuel, WasmMemoryLimit};
pub use runtime::{
    CompiledPlugin, FlowPluginState, MAX_PLUGINS, PluginError, PluginInstance, PluginMatch,
    PluginName, PluginRegistry, SandboxConfig, WasmPluginDispatcher, WasmPluginRuntime,
    load_plugin_file,
};
