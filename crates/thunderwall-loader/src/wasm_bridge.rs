//! Optional Tier B `thunderwall-wasm` plugin bundle loader for `thunderwall-loader`.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use thunderwall_wasm::{
    CompiledPlugin, PluginFilter, PluginName, PluginRegistry, SandboxConfig, WasmFuel,
    WasmMemoryLimit, WasmPluginDispatcher, WasmPluginRuntime, load_plugin_file,
};

/// Parsed `--wasm-plugin <NAME>:<PATH>[:tcp|udp][:PORT1,PORT2]` specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmPluginSpec {
    pub name: PluginName,
    pub path: PathBuf,
    pub filter: PluginFilter,
}

/// Parses one `--wasm-plugin` CLI argument into a validated [`WasmPluginSpec`].
///
/// Format: `<NAME>:<PATH>[:tcp|udp][:PORT1,PORT2]`
/// - `<NAME>`: non-empty ASCII identifier
/// - `<PATH>`: non-empty `.wasm` or `.cwasm` file path
/// - optional proto: `tcp` (`6`) or `udp` (`17`)
/// - optional comma-separated port list (each `1..=65535`)
///
/// # Errors
/// Returns a descriptive error string when the specification is malformed.
pub fn parse_wasm_plugin_arg(
    raw: &str,
    default_fuel: WasmFuel,
    default_max_memory_bytes: WasmMemoryLimit,
) -> Result<WasmPluginSpec, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() < 2 || parts.len() > 4 {
        return Err(format!(
            "invalid --wasm-plugin {raw:?}: expected <NAME>:<PATH>[:tcp|udp][:PORT1,PORT2]"
        ));
    }
    let name_raw = parts[0].trim();
    if name_raw.is_empty()
        || !name_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("invalid --wasm-plugin name {name_raw:?}"));
    }
    let name = PluginName::new(name_raw)
        .map_err(|e| format!("invalid --wasm-plugin name {name_raw:?}: {e}"))?;
    let path_str = parts[1].trim();
    if path_str.is_empty() {
        return Err(format!("invalid --wasm-plugin path in {raw:?}"));
    }

    let mut filter = PluginFilter {
        fuel_per_call: default_fuel,
        max_memory_bytes: default_max_memory_bytes,
        ..PluginFilter::default()
    };

    for field in &parts[2..] {
        let token = field.trim();
        if token.is_empty() {
            return Err(format!("empty optional segment in --wasm-plugin {raw:?}"));
        }
        match token.to_ascii_lowercase().as_str() {
            "tcp" => {
                if filter.ip_proto.is_some() {
                    return Err(format!("duplicate protocol in --wasm-plugin {raw:?}"));
                }
                filter.ip_proto = Some(6);
            }
            "udp" => {
                if filter.ip_proto.is_some() {
                    return Err(format!("duplicate protocol in --wasm-plugin {raw:?}"));
                }
                filter.ip_proto = Some(17);
            }
            _ => {
                if !filter.ports.is_empty() {
                    return Err(format!("duplicate port list in --wasm-plugin {raw:?}"));
                }
                for p in token.split(',') {
                    let port = p
                        .parse::<u16>()
                        .map_err(|e| format!("bad port {p:?} in --wasm-plugin {raw:?}: {e}"))?;
                    if port == 0 {
                        return Err(format!("port 0 invalid in --wasm-plugin {raw:?}"));
                    }
                    filter.ports.push(port);
                }
            }
        }
    }

    Ok(WasmPluginSpec {
        name,
        path: PathBuf::from(path_str),
        filter,
    })
}

/// Shared compiled Tier B plugin bundle instantiated once per worker thread.
pub struct WasmPluginBundle {
    runtime: Arc<WasmPluginRuntime>,
    plugins: Vec<(Arc<CompiledPlugin>, PluginFilter)>,
}

impl fmt::Debug for WasmPluginBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmPluginBundle")
            .field("plugin_count", &self.plugins.len())
            .finish_non_exhaustive()
    }
}

impl WasmPluginBundle {
    /// Loads and validates all configured `.wasm` / `.cwasm` plugin files once on Core 0.
    ///
    /// # Safety
    /// Any `.cwasm` file in `specs` MUST come from a trusted compatible Wasmtime build matching
    /// this binary's sandbox configuration.
    ///
    /// # Errors
    /// Returns an error if engine creation fails, any plugin fails validation/compilation, or
    /// the plugin count exceeds `thunderwall_wasm::PluginRegistry::MAX_PLUGINS`.
    pub unsafe fn load_bundle(
        specs: &[WasmPluginSpec],
        max_memory_bytes: WasmMemoryLimit,
        default_fuel: WasmFuel,
    ) -> Result<Arc<Self>, String> {
        let runtime = Arc::new(
            WasmPluginRuntime::new(SandboxConfig {
                max_memory_bytes,
                default_fuel,
                ..SandboxConfig::default()
            })
            .map_err(|e| format!("init wasm runtime: {e}"))?,
        );
        let mut plugins = Vec::with_capacity(specs.len());
        for spec in specs {
            // SAFETY: Propagated from caller contract for trusted `.cwasm` inputs.
            let compiled = unsafe { load_plugin_file(&runtime, spec.name.clone(), &spec.path) }
                .map_err(|e| format!("load wasm plugin '{}': {e}", spec.name))?;
            plugins.push((Arc::new(compiled), spec.filter.clone()));
        }
        Ok(Arc::new(Self { runtime, plugins }))
    }

    /// Instantiates one isolated [`WasmPluginDispatcher`] for a worker thread.
    ///
    /// # Errors
    /// Returns an error if any plugin fails instantiation or exceeds registry capacity.
    pub fn instantiate_for_worker(
        &self,
        flow_capacity: usize,
    ) -> Result<WasmPluginDispatcher, String> {
        let mut registry = PluginRegistry::new();
        for (compiled, filter) in &self.plugins {
            let inst = compiled
                .instantiate(&self.runtime, filter.clone())
                .map_err(|e| format!("instantiate wasm plugin '{}': {e}", compiled.name()))?;
            registry
                .register(inst)
                .map_err(|e| format!("register wasm plugin '{}': {e}", compiled.name()))?;
        }
        Ok(WasmPluginDispatcher::new(registry, flow_capacity))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_wasm_plugin_arg_accepts_valid_and_rejects_invalid_specs() {
        let fuel_40k = WasmFuel::new(40_000).unwrap();
        let mem_default = WasmMemoryLimit::DEFAULT;
        let full = parse_wasm_plugin_arg(
            "zerotier:/opt/zt.wasm:udp:9993,41234",
            fuel_40k,
            mem_default,
        )
        .expect("full spec");
        assert_eq!(full.name, "zerotier");
        assert_eq!(full.path, PathBuf::from("/opt/zt.wasm"));
        assert_eq!(full.filter.ip_proto, Some(17));
        assert_eq!(full.filter.ports, vec![9993, 41234]);
        assert_eq!(full.filter.fuel_per_call, fuel_40k);

        let min = parse_wasm_plugin_arg("h2c:/tmp/h2c.cwasm", WasmFuel::DEFAULT, mem_default)
            .expect("min spec");
        assert_eq!(min.filter.ip_proto, None);
        assert_eq!(min.filter.ports, [] as [u16; 0]);

        let ports_only =
            parse_wasm_plugin_arg("socks5:/tmp/s5.wasm:1080", WasmFuel::DEFAULT, mem_default)
                .expect("ports only");
        assert_eq!(ports_only.filter.ip_proto, None);
        assert_eq!(ports_only.filter.ports, vec![1080]);

        for bad in [
            "onlyname",
            ":/tmp/a.wasm",
            "bad name:/tmp/a.wasm",
            "zt:",
            "zt:/tmp/a.wasm:",
            "zt:/tmp/a.wasm:tcp:udp",
            "zt:/tmp/a.wasm:0",
            "zt:/tmp/a.wasm:99999",
            "zt:/tmp/a.wasm:tcp:80:443",
        ] {
            assert!(
                parse_wasm_plugin_arg(bad, WasmFuel::DEFAULT, mem_default).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[cfg(not(feature = "wasm"))]
    #[test]
    fn wasm_aot_rejects_raw_wasm_without_compile_feature() {
        let tmp =
            std::env::temp_dir().join(format!("tw-wasm-aot-test-{}.wasm", std::process::id()));
        std::fs::write(&tmp, b"\x00asm\x01\x00\x00\x00").expect("write dummy wasm");
        let spec = WasmPluginSpec {
            name: PluginName::new("dummy").unwrap(),
            path: tmp.clone(),
            filter: PluginFilter::default(),
        };
        // SAFETY: Test passes a `.wasm` path (never hits `.cwasm` deserialization).
        let err = unsafe {
            WasmPluginBundle::load_bundle(&[spec], WasmMemoryLimit::DEFAULT, WasmFuel::DEFAULT)
        }
        .expect_err("raw .wasm must fail in wasm-aot mode");
        let _ = std::fs::remove_file(&tmp);
        assert!(
            err.contains("without 'compile' feature"),
            "unexpected error: {err}"
        );
    }
}
