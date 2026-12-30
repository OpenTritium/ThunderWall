//! Sandboxed Wasmtime runtime, precompiled `.cwasm` loader, and per-worker registry.

use std::error::Error;
use std::fmt;
use std::path::Path;

use thunderwall_dpi::{AppPluginDispatcher, AppPluginFacts, AppPluginInput, AppPluginStatus};
use wasmtime::{
    Config, Engine, Instance, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, Trap,
    TypedFunc,
};

use crate::abi::{
    ABI_VERSION, INPUT_HEADER_LEN, MAX_PAYLOAD_BYTES, OUTPUT_FACTS_LEN, PluginFacts,
    PluginInputMeta, PluginStatus, decode_output_facts, encode_input_header,
};
use crate::filter::{DEFAULT_FUEL_PER_CALL, DEFAULT_MAX_MEMORY_BYTES, PluginFilter};

/// Minimum linear memory reservation accepted by [`SandboxConfig`].
const MIN_MEMORY_BYTES: usize = 64 * 1024;

/// Default guard region size (64 KiB) to keep virtual address footprint small on edge boxes.
const DEFAULT_MEMORY_GUARD_BYTES: u64 = 64 * 1024;

/// Maximum plugins registered inside a single L1 worker [`PluginRegistry`].
pub const MAX_PLUGINS: usize = 16;

/// Errors returned while configuring, loading, instantiating, or invoking a Wasm plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginError {
    Config(String),
    Compile(String),
    ImportsNotAllowed { count: usize },
    InvalidAbi(String),
    FuelExhausted,
    MemoryLimitExceeded(String),
    BoundsError(String),
    InvalidStatus(i32),
    Trap(String),
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "invalid sandbox config: {msg}"),
            Self::Compile(msg) => write!(f, "wasm compilation/deserialization failed: {msg}"),
            Self::ImportsNotAllowed { count } => {
                write!(
                    f,
                    "plugin declares {count} forbidden import(s); zero imports required"
                )
            }
            Self::InvalidAbi(msg) => write!(f, "invalid plugin ABI: {msg}"),
            Self::FuelExhausted => f.write_str("plugin exceeded fuel quota"),
            Self::MemoryLimitExceeded(msg) => write!(f, "plugin exceeded memory limit: {msg}"),
            Self::BoundsError(msg) => write!(f, "plugin ABI buffer out of bounds: {msg}"),
            Self::InvalidStatus(code) => write!(f, "plugin returned invalid status code {code}"),
            Self::Trap(msg) => write!(f, "plugin trapped: {msg}"),
        }
    }
}

impl Error for PluginError {}

/// Engine-wide memory and fuel defaults for a [`WasmPluginRuntime`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SandboxConfig {
    pub max_memory_bytes: usize,
    pub memory_guard_size: u64,
    pub default_fuel: u64,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            memory_guard_size: DEFAULT_MEMORY_GUARD_BYTES,
            default_fuel: DEFAULT_FUEL_PER_CALL,
        }
    }
}

/// Shared Wasmtime engine configured for zero-capability, fuel-metered execution.
pub struct WasmPluginRuntime {
    engine: Engine,
    config: SandboxConfig,
}

impl fmt::Debug for WasmPluginRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmPluginRuntime")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WasmPluginRuntime {
    /// Creates a new sandboxed Wasmtime runtime.
    ///
    /// # Errors
    /// Returns [`PluginError::Config`] if memory or fuel limits are invalid, or if Wasmtime
    /// rejects the engine configuration.
    pub fn new(config: SandboxConfig) -> Result<Self, PluginError> {
        if config.max_memory_bytes < MIN_MEMORY_BYTES {
            return Err(PluginError::Config(format!(
                "max_memory_bytes {} must be >= {MIN_MEMORY_BYTES}",
                config.max_memory_bytes
            )));
        }
        if config.default_fuel == 0 {
            return Err(PluginError::Config("default_fuel must be > 0".to_owned()));
        }

        let mut wt_cfg = Config::new();
        wt_cfg.consume_fuel(true);
        wt_cfg.memory_reservation(config.max_memory_bytes as u64);
        wt_cfg.memory_guard_size(config.memory_guard_size);

        let engine = Engine::new(&wt_cfg).map_err(|err| PluginError::Config(err.to_string()))?;
        Ok(Self { engine, config })
    }

    /// Returns the sandbox configuration backing this runtime.
    pub const fn config(&self) -> SandboxConfig {
        self.config
    }

    /// Compiles raw `.wasm` bytecode using Cranelift and rejects any module declaring imports.
    ///
    /// # Errors
    /// Returns [`PluginError::Compile`] or [`PluginError::ImportsNotAllowed`].
    #[cfg(feature = "compile")]
    pub fn compile_wasm(
        &self,
        name: impl Into<String>,
        wasm: &[u8],
    ) -> Result<CompiledPlugin, PluginError> {
        let module =
            Module::new(&self.engine, wasm).map_err(|err| PluginError::Compile(err.to_string()))?;
        validate_zero_imports(&module)?;
        Ok(CompiledPlugin {
            name: name.into(),
            module,
        })
    }

    /// Validates zero imports and compiles raw `.wasm` bytecode into an AOT `.cwasm` blob.
    ///
    /// # Errors
    /// Returns [`PluginError::Compile`] or [`PluginError::ImportsNotAllowed`].
    #[cfg(feature = "compile")]
    pub fn precompile_to_cwasm(&self, wasm: &[u8]) -> Result<Vec<u8>, PluginError> {
        let module =
            Module::new(&self.engine, wasm).map_err(|err| PluginError::Compile(err.to_string()))?;
        validate_zero_imports(&module)?;
        module
            .serialize()
            .map_err(|err| PluginError::Compile(err.to_string()))
    }

    /// Loads a trusted precompiled `.cwasm` artifact and rejects any module declaring imports.
    ///
    /// # Safety
    /// As documented by `wasmtime::Module::deserialize`, `cwasm` must have been produced by a
    /// compatible trusted Wasmtime build matching this runtime's engine configuration.
    ///
    /// # Errors
    /// Returns [`PluginError::Compile`] or [`PluginError::ImportsNotAllowed`].
    pub unsafe fn load_cwasm(
        &self,
        name: impl Into<String>,
        cwasm: &[u8],
    ) -> Result<CompiledPlugin, PluginError> {
        // SAFETY: Caller guarantees `cwasm` originates from a trusted compatible Wasmtime
        // precompilation step matching this runtime's configuration.
        let module = unsafe { Module::deserialize(&self.engine, cwasm) }
            .map_err(|err| PluginError::Compile(err.to_string()))?;
        validate_zero_imports(&module)?;
        Ok(CompiledPlugin {
            name: name.into(),
            module,
        })
    }
}

/// Validated zero-import Wasm module ready to instantiate per L1 worker thread.
pub struct CompiledPlugin {
    name: String,
    module: Module,
}

impl fmt::Debug for CompiledPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledPlugin")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl CompiledPlugin {
    /// Returns the human-readable plugin identifier.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Instantiates this validated plugin with an isolated [`Store`] and memory/fuel limits.
    ///
    /// # Errors
    /// Returns [`PluginError`] if imports exist, limits exceed the runtime cap, required ABI
    /// exports are missing or invalid, or ABI buffers fall outside exported linear memory.
    pub fn instantiate(
        &self,
        runtime: &WasmPluginRuntime,
        filter: PluginFilter,
    ) -> Result<PluginInstance, PluginError> {
        validate_zero_imports(&self.module)?;
        if filter.max_memory_bytes == 0 || filter.max_memory_bytes > runtime.config.max_memory_bytes
        {
            return Err(PluginError::MemoryLimitExceeded(format!(
                "filter max_memory_bytes {} outside 1..={}",
                filter.max_memory_bytes, runtime.config.max_memory_bytes
            )));
        }
        if filter.fuel_per_call == 0 {
            return Err(PluginError::Config("fuel_per_call must be > 0".to_owned()));
        }

        let limits = StoreLimitsBuilder::new()
            .memory_size(filter.max_memory_bytes)
            .instances(1)
            .tables(1)
            .build();
        let mut store = Store::new(&runtime.engine, limits);
        store.limiter(|lim: &mut StoreLimits| lim);
        store
            .set_fuel(runtime.config.default_fuel)
            .map_err(|err| PluginError::Config(err.to_string()))?;

        let instance =
            Instance::new(&mut store, &self.module, &[]).map_err(|err| map_wasm_error(&err))?;

        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| PluginError::InvalidAbi("missing exported 'memory'".to_owned()))?;
        let abi_fn: TypedFunc<(), i32> = instance
            .get_typed_func(&mut store, "tw_abi_version")
            .map_err(|err| PluginError::InvalidAbi(format!("missing 'tw_abi_version': {err}")))?;
        let input_ptr_fn: TypedFunc<(), i32> = instance
            .get_typed_func(&mut store, "tw_input_ptr")
            .map_err(|err| PluginError::InvalidAbi(format!("missing 'tw_input_ptr': {err}")))?;
        let output_ptr_fn: TypedFunc<(), i32> = instance
            .get_typed_func(&mut store, "tw_output_ptr")
            .map_err(|err| PluginError::InvalidAbi(format!("missing 'tw_output_ptr': {err}")))?;
        let inspect_fn: TypedFunc<i32, i32> = instance
            .get_typed_func(&mut store, "tw_inspect")
            .map_err(|err| PluginError::InvalidAbi(format!("missing 'tw_inspect': {err}")))?;

        let abi_version = abi_fn
            .call(&mut store, ())
            .map_err(|err| map_wasm_error(&err))?;
        if abi_version != ABI_VERSION {
            return Err(PluginError::InvalidAbi(format!(
                "expected ABI version {ABI_VERSION}, got {abi_version}"
            )));
        }

        let input_ptr_raw = input_ptr_fn
            .call(&mut store, ())
            .map_err(|err| map_wasm_error(&err))?;
        let output_ptr_raw = output_ptr_fn
            .call(&mut store, ())
            .map_err(|err| map_wasm_error(&err))?;
        let input_ptr = usize::try_from(input_ptr_raw)
            .map_err(|_| PluginError::BoundsError(format!("negative input_ptr {input_ptr_raw}")))?;
        let output_ptr = usize::try_from(output_ptr_raw).map_err(|_| {
            PluginError::BoundsError(format!("negative output_ptr {output_ptr_raw}"))
        })?;

        validate_buffer_layout(memory.data_size(&store), input_ptr, output_ptr)?;

        Ok(PluginInstance {
            name: self.name.clone(),
            store,
            memory,
            inspect_fn,
            input_ptr,
            output_ptr,
            filter,
        })
    }
}

/// Reusable per-worker sandboxed plugin instance.
pub struct PluginInstance {
    name: String,
    store: Store<StoreLimits>,
    memory: Memory,
    inspect_fn: TypedFunc<i32, i32>,
    input_ptr: usize,
    output_ptr: usize,
    filter: PluginFilter,
}

impl fmt::Debug for PluginInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginInstance")
            .field("name", &self.name)
            .field("input_ptr", &self.input_ptr)
            .field("output_ptr", &self.output_ptr)
            .field("filter", &self.filter)
            .finish_non_exhaustive()
    }
}

impl PluginInstance {
    /// Returns the plugin identifier.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the native pre-filter and execution budget attached to this instance.
    pub const fn filter(&self) -> &PluginFilter {
        &self.filter
    }

    /// Runs `tw_inspect` on `meta` and `payload` with strict fuel and bounds checks.
    ///
    /// # Errors
    /// Returns [`PluginError`] on out-of-bounds memory layout, fuel exhaustion, Wasm traps,
    /// or invalid return status codes.
    pub fn inspect(
        &mut self,
        meta: &PluginInputMeta,
        payload: &[u8],
    ) -> Result<(PluginStatus, PluginFacts), PluginError> {
        let clamped_len = payload.len().min(MAX_PAYLOAD_BYTES);
        let mem_size = self.memory.data_size(&self.store);
        validate_buffer_layout(mem_size, self.input_ptr, self.output_ptr)?;

        self.store
            .set_fuel(self.filter.fuel_per_call)
            .map_err(|err| PluginError::Config(err.to_string()))?;

        let header = encode_input_header(meta, clamped_len as u32);
        let mem = self.memory.data_mut(&mut self.store);
        let in_hdr_end = self.input_ptr + INPUT_HEADER_LEN;
        let in_payload_end = in_hdr_end + clamped_len;
        let out_end = self.output_ptr + OUTPUT_FACTS_LEN;

        mem[self.output_ptr..out_end].fill(0);
        mem[self.input_ptr..in_hdr_end].copy_from_slice(&header);
        mem[in_hdr_end..in_payload_end].copy_from_slice(&payload[..clamped_len]);

        let status_code = self
            .inspect_fn
            .call(
                &mut self.store,
                i32::try_from(clamped_len).unwrap_or(i32::MAX),
            )
            .map_err(|err| map_wasm_error(&err))?;

        match status_code {
            0 => Ok((PluginStatus::NotMatched, PluginFacts::default())),
            1 => {
                let mem_after = self.memory.data(&self.store);
                if out_end > mem_after.len() {
                    return Err(PluginError::BoundsError(
                        "output buffer outside linear memory after call".to_owned(),
                    ));
                }
                let mut raw = [0u8; OUTPUT_FACTS_LEN];
                raw.copy_from_slice(&mem_after[self.output_ptr..out_end]);
                Ok((PluginStatus::Matched, decode_output_facts(&raw)))
            }
            2 => Ok((PluginStatus::NeedMore, PluginFacts::default())),
            other => Err(PluginError::InvalidStatus(other)),
        }
    }
}

/// Per-flow tracking bitmask and call counters for a [`PluginRegistry`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowPluginState {
    pub finished_mask: u16,
    pub call_counts: [u8; MAX_PLUGINS],
}

/// Positive match emitted by [`PluginRegistry::inspect_flow`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginMatch {
    pub plugin_index: usize,
    pub plugin_name: String,
    pub facts: PluginFacts,
}

/// Per-worker collection of up to [`MAX_PLUGINS`] sandboxed Tier B plugin instances.
#[derive(Debug, Default)]
pub struct PluginRegistry {
    instances: Vec<PluginInstance>,
}

impl PluginRegistry {
    /// Creates an empty plugin registry.
    pub const fn new() -> Self {
        Self {
            instances: Vec::new(),
        }
    }

    /// Returns the number of registered plugin instances.
    pub fn len(&self) -> usize {
        self.instances.len()
    }

    /// Returns `true` when no plugins are registered.
    pub fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }

    /// Registers a plugin instance, returning its slot index.
    ///
    /// # Errors
    /// Returns [`PluginError::Config`] if the registry already holds [`MAX_PLUGINS`] instances.
    pub fn register(&mut self, instance: PluginInstance) -> Result<usize, PluginError> {
        if self.instances.len() >= MAX_PLUGINS {
            return Err(PluginError::Config(format!(
                "plugin registry capacity {MAX_PLUGINS} exceeded"
            )));
        }
        let idx = self.instances.len();
        self.instances.push(instance);
        Ok(idx)
    }

    /// Evaluates active plugins whose native pre-filters match `meta` and `payload`.
    ///
    /// Plugins returning `NotMatched`, setting `facts.done`, exhausting `max_calls_per_flow`,
    /// or trapping/exceeding fuel are marked finished for this flow without affecting siblings.
    pub fn inspect_flow(
        &mut self,
        state: &mut FlowPluginState,
        meta: &PluginInputMeta,
        payload: &[u8],
    ) -> Vec<PluginMatch> {
        let mut matches = Vec::new();
        for (idx, inst) in self.instances.iter_mut().enumerate() {
            let bit = 1u16 << idx;
            if (state.finished_mask & bit) != 0 {
                continue;
            }
            if !inst.filter.matches(meta, payload) {
                continue;
            }
            let call_idx = u32::from(state.call_counts[idx]);
            if call_idx >= inst.filter.max_calls_per_flow {
                state.finished_mask |= bit;
                continue;
            }

            let mut call_meta = *meta;
            call_meta.call_index = call_idx;
            state.call_counts[idx] = state.call_counts[idx].saturating_add(1);
            let calls_done = u32::from(state.call_counts[idx]) >= inst.filter.max_calls_per_flow;

            match inst.inspect(&call_meta, payload) {
                Ok((PluginStatus::Matched, facts)) => {
                    if facts.done || calls_done {
                        state.finished_mask |= bit;
                    }
                    matches.push(PluginMatch {
                        plugin_index: idx,
                        plugin_name: inst.name.clone(),
                        facts,
                    });
                }
                Ok((PluginStatus::NeedMore, _)) => {
                    if calls_done {
                        state.finished_mask |= bit;
                    }
                }
                Ok((PluginStatus::NotMatched, _)) | Err(_) => {
                    state.finished_mask |= bit;
                }
            }
        }
        matches
    }

    /// Evaluates active plugins in registration order and returns the first match with zero heap
    /// allocation, preserving `NeedMore` if any remaining active plugin requested another segment.
    pub fn inspect_flow_first_match(
        &mut self,
        state: &mut FlowPluginState,
        meta: &PluginInputMeta,
        payload: &[u8],
    ) -> (PluginStatus, PluginFacts) {
        let mut any_need_more = false;
        for (idx, inst) in self.instances.iter_mut().enumerate() {
            let bit = 1u16 << idx;
            if (state.finished_mask & bit) != 0 {
                continue;
            }
            if !inst.filter.matches(meta, payload) {
                continue;
            }
            let call_idx = u32::from(state.call_counts[idx]);
            if call_idx >= inst.filter.max_calls_per_flow {
                state.finished_mask |= bit;
                continue;
            }

            let mut call_meta = *meta;
            call_meta.call_index = call_idx;
            state.call_counts[idx] = state.call_counts[idx].saturating_add(1);
            let calls_done = u32::from(state.call_counts[idx]) >= inst.filter.max_calls_per_flow;

            match inst.inspect(&call_meta, payload) {
                Ok((PluginStatus::Matched, facts)) => {
                    if facts.done || calls_done {
                        state.finished_mask |= bit;
                    }
                    return (PluginStatus::Matched, facts);
                }
                Ok((PluginStatus::NeedMore, _)) => {
                    if calls_done {
                        state.finished_mask |= bit;
                    } else {
                        any_need_more = true;
                    }
                }
                Ok((PluginStatus::NotMatched, _)) | Err(_) => {
                    state.finished_mask |= bit;
                }
            }
        }
        if any_need_more {
            (PluginStatus::NeedMore, PluginFacts::default())
        } else {
            (PluginStatus::NotMatched, PluginFacts::default())
        }
    }
}

/// Bridges a per-worker [`PluginRegistry`] into `thunderwall_dpi::AppPluginDispatcher`.
#[derive(Debug)]
pub struct WasmPluginDispatcher {
    registry: PluginRegistry,
    flow_states: Box<[FlowPluginState]>,
}

impl WasmPluginDispatcher {
    /// Creates a new dispatcher sized for `flow_capacity` `FlowSlab` slots.
    pub fn new(registry: PluginRegistry, flow_capacity: usize) -> Self {
        Self {
            registry,
            flow_states: vec![FlowPluginState::default(); flow_capacity].into_boxed_slice(),
        }
    }

    /// Returns the number of registered plugins inside this dispatcher.
    pub fn len(&self) -> usize {
        self.registry.len()
    }

    /// Returns `true` when no plugins are registered.
    pub fn is_empty(&self) -> bool {
        self.registry.is_empty()
    }
}

impl AppPluginDispatcher for WasmPluginDispatcher {
    fn inspect_packet(
        &mut self,
        flow_slot: Option<usize>,
        input: &AppPluginInput,
        payload: &[u8],
    ) -> (AppPluginStatus, AppPluginFacts) {
        let meta = PluginInputMeta {
            src_port: input.src_port,
            dst_port: input.dst_port,
            ip_proto: input.ip_proto,
            ip_version: input.ip_version,
            is_reverse: input.is_reverse,
            call_index: input.call_index,
        };
        let (status, facts) = if let Some(slot) = flow_slot
            && let Some(state) = self.flow_states.get_mut(slot)
        {
            self.registry
                .inspect_flow_first_match(state, &meta, payload)
        } else {
            let mut tmp = FlowPluginState::default();
            self.registry
                .inspect_flow_first_match(&mut tmp, &meta, payload)
        };
        (to_dpi_status(status), to_dpi_facts(&facts))
    }

    fn reset_flow(&mut self, flow_slot: usize) {
        if let Some(state) = self.flow_states.get_mut(flow_slot) {
            *state = FlowPluginState::default();
        }
    }
}

/// Loads a `.wasm` (with `compile` feature) or trusted AOT `.cwasm` plugin file from disk.
///
/// # Safety
/// If `path` has extension `.cwasm`, the file MUST have been produced by a trusted compatible
/// Wasmtime build matching `runtime`'s engine configuration.
///
/// # Errors
/// Returns [`PluginError`] on I/O errors, unsupported extension, disabled `compile` feature,
/// compilation/deserialization failure, or forbidden imports.
pub unsafe fn load_plugin_file(
    runtime: &WasmPluginRuntime,
    name: impl Into<String>,
    path: &Path,
) -> Result<CompiledPlugin, PluginError> {
    let bytes = std::fs::read(path)
        .map_err(|err| PluginError::Compile(format!("read {}: {err}", path.display())))?;
    match path.extension().and_then(|e| e.to_str()) {
        Some("cwasm") => {
            // SAFETY: Caller guarantees `.cwasm` originates from a trusted compatible build.
            unsafe { runtime.load_cwasm(name, &bytes) }
        }
        Some("wasm") => {
            #[cfg(feature = "compile")]
            {
                runtime.compile_wasm(name, &bytes)
            }
            #[cfg(not(feature = "compile"))]
            {
                let _ = (runtime, name);
                Err(PluginError::Compile(format!(
                    "cannot load raw .wasm {} without 'compile' feature",
                    path.display()
                )))
            }
        }
        other => Err(PluginError::Compile(format!(
            "unsupported plugin extension {other:?} for {} (expected .wasm or .cwasm)",
            path.display()
        ))),
    }
}

const fn to_dpi_status(status: PluginStatus) -> AppPluginStatus {
    match status {
        PluginStatus::NotMatched => AppPluginStatus::NotMatched,
        PluginStatus::Matched => AppPluginStatus::Matched,
        PluginStatus::NeedMore => AppPluginStatus::NeedMore,
    }
}

const fn to_dpi_facts(facts: &PluginFacts) -> AppPluginFacts {
    AppPluginFacts {
        matched: facts.matched,
        done: facts.done,
        tag_id: facts.tag_id,
        aux_u32: facts.aux_u32,
        proto_name_buf: facts.proto_name_buf,
        proto_name_len: facts.proto_name_len,
        detail_buf: facts.detail_buf,
        detail_len: facts.detail_len,
    }
}

fn validate_zero_imports(module: &Module) -> Result<(), PluginError> {
    let count = module.imports().count();
    if count > 0 {
        return Err(PluginError::ImportsNotAllowed { count });
    }
    Ok(())
}

fn validate_buffer_layout(
    mem_size: usize,
    input_ptr: usize,
    output_ptr: usize,
) -> Result<(), PluginError> {
    let input_len = INPUT_HEADER_LEN + MAX_PAYLOAD_BYTES;
    let input_end = input_ptr
        .checked_add(input_len)
        .ok_or_else(|| PluginError::BoundsError("input buffer offset overflow".to_owned()))?;
    let output_end = output_ptr
        .checked_add(OUTPUT_FACTS_LEN)
        .ok_or_else(|| PluginError::BoundsError("output buffer offset overflow".to_owned()))?;

    if input_end > mem_size {
        return Err(PluginError::BoundsError(format!(
            "input range {input_ptr}..{input_end} exceeds memory size {mem_size}"
        )));
    }
    if output_end > mem_size {
        return Err(PluginError::BoundsError(format!(
            "output range {output_ptr}..{output_end} exceeds memory size {mem_size}"
        )));
    }
    if input_ptr < output_end && output_ptr < input_end {
        return Err(PluginError::BoundsError(
            "input and output ABI buffers overlap".to_owned(),
        ));
    }
    Ok(())
}

fn map_wasm_error(err: &wasmtime::Error) -> PluginError {
    if err.downcast_ref::<Trap>() == Some(&Trap::OutOfFuel) {
        PluginError::FuelExhausted
    } else {
        PluginError::Trap(err.to_string())
    }
}
