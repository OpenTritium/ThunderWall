//! Precompiles and verifies `ThunderWall` Tier B zero-import Wasm plugins into AOT `.cwasm`
//! artifacts with SHA-256 manifests (`sha256sum -c` compatible).
//!
//! Usage:
//! - `tw-wasm-pack build --input-dir <DIR> --out-dir <DIR> [--fuel <N>] [--max-mem-kib <K>] [--emit-wasm]`
//! - `tw-wasm-pack verify --dir <DIR> [--fuel <N>] [--max-mem-kib <K>]`

use std::collections::BTreeSet;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use thunderwall_dpi::sha256;
use thunderwall_wasm::{PluginFilter, SandboxConfig, WasmPluginRuntime};

const DEFAULT_FUEL: u64 = 50_000;
const DEFAULT_MAX_MEM_KIB: usize = 256;
const MANIFEST_NAME: &str = "manifest.sha256";

enum Command {
    Build {
        input_dir: PathBuf,
        out_dir: PathBuf,
        fuel: u64,
        max_mem_bytes: usize,
        emit_wasm: bool,
    },
    Verify {
        dir: PathBuf,
        fuel: u64,
        max_mem_bytes: usize,
    },
}

fn parse_u64_flag(val: Option<String>, flag: &str) -> Result<u64, String> {
    let raw = val.ok_or_else(|| format!("missing value for {flag}"))?;
    let parsed = raw
        .parse::<u64>()
        .map_err(|err| format!("invalid {flag} value {raw:?}: {err}"))?;
    if parsed == 0 {
        return Err(format!("{flag} must be > 0"));
    }
    Ok(parsed)
}

fn parse_max_mem_flag(val: Option<String>) -> Result<usize, String> {
    let raw = val.ok_or_else(|| "missing value for --max-mem-kib".to_owned())?;
    let kib = raw
        .parse::<usize>()
        .map_err(|err| format!("invalid --max-mem-kib value {raw:?}: {err}"))?;
    if kib < 64 {
        return Err("--max-mem-kib must be >= 64".to_owned());
    }
    kib.checked_mul(1024)
        .ok_or_else(|| "--max-mem-kib overflow".to_owned())
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(usage().to_owned());
    };
    let mut it = rest.iter().cloned();
    let mut fuel = DEFAULT_FUEL;
    let mut max_mem_bytes = DEFAULT_MAX_MEM_KIB * 1024;

    match sub.as_str() {
        "build" => {
            let mut input_dir: Option<PathBuf> = None;
            let mut out_dir: Option<PathBuf> = None;
            let mut emit_wasm = false;
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--input-dir" => {
                        input_dir = Some(PathBuf::from(
                            it.next().ok_or("missing value for --input-dir")?,
                        ));
                    }
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(
                            it.next().ok_or("missing value for --out-dir")?,
                        ));
                    }
                    "--fuel" => fuel = parse_u64_flag(it.next(), "--fuel")?,
                    "--max-mem-kib" => max_mem_bytes = parse_max_mem_flag(it.next())?,
                    "--emit-wasm" => emit_wasm = true,
                    other => return Err(format!("unknown flag for build: {other}\n{}", usage())),
                }
            }
            let input_dir = input_dir.ok_or("build requires --input-dir <DIR>")?;
            let out_dir = out_dir.ok_or("build requires --out-dir <DIR>")?;
            Ok(Command::Build {
                input_dir,
                out_dir,
                fuel,
                max_mem_bytes,
                emit_wasm,
            })
        }
        "verify" => {
            let mut dir: Option<PathBuf> = None;
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--dir" => {
                        dir = Some(PathBuf::from(it.next().ok_or("missing value for --dir")?));
                    }
                    "--fuel" => fuel = parse_u64_flag(it.next(), "--fuel")?,
                    "--max-mem-kib" => max_mem_bytes = parse_max_mem_flag(it.next())?,
                    other => return Err(format!("unknown flag for verify: {other}\n{}", usage())),
                }
            }
            let dir = dir.ok_or("verify requires --dir <DIR>")?;
            Ok(Command::Verify {
                dir,
                fuel,
                max_mem_bytes,
            })
        }
        other => Err(format!("unknown subcommand {other:?}\n{}", usage())),
    }
}

const fn usage() -> &'static str {
    "usage:\n  tw-wasm-pack build --input-dir <DIR> --out-dir <DIR> [--fuel <N>] [--max-mem-kib <K>] [--emit-wasm]\n  tw-wasm-pack verify --dir <DIR> [--fuel <N>] [--max-mem-kib <K>]"
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output path {}", dest.display()))?;
    let tmp = dest.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|err| format!("write {}: {err}", tmp.display()))?;
    fs::rename(&tmp, dest).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {err}", tmp.display(), dest.display())
    })
}

fn run_build(
    input_dir: &Path,
    out_dir: &Path,
    fuel: u64,
    max_mem_bytes: usize,
    emit_wasm: bool,
) -> Result<(), String> {
    let mut sources: Vec<PathBuf> = Vec::new();
    let entries = fs::read_dir(input_dir)
        .map_err(|err| format!("read input dir {}: {err}", input_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("read dir entry: {err}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str());
        if matches!(ext, Some("wat" | "wasm")) {
            sources.push(path);
        }
    }
    sources.sort();
    if sources.is_empty() {
        return Err(format!(
            "no .wat or .wasm files found in {}",
            input_dir.display()
        ));
    }

    fs::create_dir_all(out_dir)
        .map_err(|err| format!("create out dir {}: {err}", out_dir.display()))?;

    let rt = WasmPluginRuntime::new(SandboxConfig {
        max_memory_bytes: max_mem_bytes,
        default_fuel: fuel,
        ..SandboxConfig::default()
    })
    .map_err(|err| format!("init runtime: {err}"))?;
    let filter = PluginFilter {
        fuel_per_call: fuel,
        max_memory_bytes: max_mem_bytes,
        ..PluginFilter::default()
    };

    let mut seen_stems = BTreeSet::new();
    let mut manifest = String::new();
    for src in &sources {
        let stem = src
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("invalid plugin filename {}", src.display()))?
            .to_owned();
        if !seen_stems.insert(stem.clone()) {
            return Err(format!(
                "duplicate plugin stem {stem:?} in {}",
                input_dir.display()
            ));
        }
        let raw = fs::read(src).map_err(|err| format!("read {}: {err}", src.display()))?;
        let wasm_bytes = match src.extension().and_then(|e| e.to_str()) {
            Some("wat") => wat::parse_bytes(&raw)
                .map_err(|err| format!("parse WAT {}: {err}", src.display()))?
                .into_owned(),
            Some("wasm") => raw,
            _ => unreachable!("filtered to .wat/.wasm"),
        };

        let cwasm = rt
            .precompile_to_cwasm(&wasm_bytes)
            .map_err(|err| format!("compile {}: {err}", src.display()))?;
        // Validate roundtrip deserialization and ABI v1 instantiation before writing artifacts.
        // SAFETY: `cwasm` was just produced in-process by `rt.precompile_to_cwasm`.
        let compiled = unsafe { rt.load_cwasm(&stem, &cwasm) }
            .map_err(|err| format!("reload {}: {err}", src.display()))?;
        let _inst = compiled
            .instantiate(&rt, filter.clone())
            .map_err(|err| format!("instantiate {}: {err}", src.display()))?;

        if emit_wasm {
            write_atomic(&out_dir.join(format!("{stem}.wasm")), &wasm_bytes)?;
        }
        let out_name = format!("{stem}.cwasm");
        write_atomic(&out_dir.join(&out_name), &cwasm)?;
        let digest = sha256(&cwasm);
        let _ = writeln!(manifest, "{}  {out_name}", hex_lower(&digest));
        println!(
            "PACKED plugin={stem} file={out_name} bytes={} sha256={}",
            cwasm.len(),
            hex_lower(&digest)
        );
    }

    write_atomic(&out_dir.join(MANIFEST_NAME), manifest.as_bytes())?;
    println!(
        "MANIFEST path={} count={}",
        out_dir.join(MANIFEST_NAME).display(),
        sources.len()
    );
    Ok(())
}

fn run_verify(dir: &Path, fuel: u64, max_mem_bytes: usize) -> Result<(), String> {
    let manifest_path = dir.join(MANIFEST_NAME);
    let text = fs::read_to_string(&manifest_path)
        .map_err(|err| format!("read {}: {err}", manifest_path.display()))?;
    let rt = WasmPluginRuntime::new(SandboxConfig {
        max_memory_bytes: max_mem_bytes,
        default_fuel: fuel,
        ..SandboxConfig::default()
    })
    .map_err(|err| format!("init runtime: {err}"))?;
    let filter = PluginFilter {
        fuel_per_call: fuel,
        max_memory_bytes: max_mem_bytes,
        ..PluginFilter::default()
    };

    let mut verified = 0usize;
    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((expected_hex, file_name)) = line.split_once("  ") else {
            return Err(format!("malformed manifest line {}: {line:?}", line_no + 1));
        };
        if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid sha256 on manifest line {}: {expected_hex:?}",
                line_no + 1
            ));
        }
        if file_name.is_empty()
            || file_name.contains('/')
            || file_name.contains('\\')
            || file_name.contains("..")
        {
            return Err(format!("unsafe manifest filename {file_name:?}"));
        }
        let artifact = dir.join(file_name);
        let bytes =
            fs::read(&artifact).map_err(|err| format!("read {}: {err}", artifact.display()))?;
        let actual_hex = hex_lower(&sha256(&bytes));
        if actual_hex != expected_hex.to_ascii_lowercase() {
            return Err(format!(
                "sha256 mismatch for {file_name}: expected {expected_hex}, got {actual_hex}"
            ));
        }
        let stem = artifact
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(file_name);
        // SAFETY: Operator invoked `verify` on a local manifest-verified `.cwasm` bundle.
        let compiled = unsafe { rt.load_cwasm(stem, &bytes) }
            .map_err(|err| format!("deserialize {file_name}: {err}"))?;
        let _inst = compiled
            .instantiate(&rt, filter.clone())
            .map_err(|err| format!("instantiate {file_name}: {err}"))?;
        println!(
            "VERIFIED file={file_name} bytes={} sha256={actual_hex}",
            bytes.len()
        );
        verified += 1;
    }
    if verified == 0 {
        return Err(format!(
            "manifest {} contained zero artifacts",
            manifest_path.display()
        ));
    }
    println!("VERIFY_OK count={verified}");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = parse_args(&args).and_then(|cmd| match cmd {
        Command::Build {
            input_dir,
            out_dir,
            fuel,
            max_mem_bytes,
            emit_wasm,
        } => run_build(&input_dir, &out_dir, fuel, max_mem_bytes, emit_wasm),
        Command::Verify {
            dir,
            fuel,
            max_mem_bytes,
        } => run_verify(&dir, fuel, max_mem_bytes),
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
