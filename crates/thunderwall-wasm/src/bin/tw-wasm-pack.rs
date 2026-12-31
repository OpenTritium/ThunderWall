//! Precompiles and verifies `ThunderWall` Tier B zero-import Wasm plugins into AOT `.cwasm`
//! artifacts with SHA-256 manifests (`sha256sum -c` compatible).
//!
//! Usage:
//! - `tw-wasm-pack build --input-dir <DIR> --out-dir <DIR> [--fuel <N>] [--max-mem-kib <K>] [--emit-wasm]`
//! - `tw-wasm-pack verify --dir <DIR> [--fuel <N>] [--max-mem-kib <K>]`

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use thunderwall_wasm::{
    PluginFilter, PluginName, SandboxConfig, WasmFuel, WasmMemoryLimit, WasmPluginRuntime,
};

const DEFAULT_FUEL: u64 = WasmFuel::DEFAULT.get();
const DEFAULT_MAX_MEM_KIB: usize = WasmMemoryLimit::DEFAULT.get() / 1024;
const MIN_MAX_MEM_KIB: usize = WasmMemoryLimit::MIN.get() / 1024;
const MANIFEST_NAME: &str = "manifest.sha256";

#[derive(Debug, Parser)]
#[command(
    name = "tw-wasm-pack",
    about = "Precompile and verify ThunderWall Tier B zero-import Wasm plugins"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Args)]
struct RuntimeArgs {
    /// Per-call fuel quota (must be >= 1).
    #[arg(
        long,
        default_value_t = DEFAULT_FUEL,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    fuel: u64,
    /// Linear memory limit in KiB (must be >= 64).
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_MEM_KIB,
        value_parser = parse_max_mem_kib
    )]
    max_mem_kib: usize,
}

impl RuntimeArgs {
    fn fuel(&self) -> Result<WasmFuel, String> {
        WasmFuel::new(self.fuel).ok_or_else(|| "--fuel must be >= 1".to_owned())
    }

    fn max_mem_bytes(&self) -> Result<WasmMemoryLimit, String> {
        let bytes = self
            .max_mem_kib
            .checked_mul(1024)
            .ok_or_else(|| "--max-mem-kib overflow".to_owned())?;
        WasmMemoryLimit::new(bytes)
            .ok_or_else(|| format!("--max-mem-kib must be >= {MIN_MAX_MEM_KIB}"))
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compile `.wat`/`.wasm` plugins into AOT `.cwasm` artifacts and `manifest.sha256`.
    Build {
        #[arg(long)]
        input_dir: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
        #[command(flatten)]
        runtime: RuntimeArgs,
        #[arg(long)]
        emit_wasm: bool,
    },
    /// Verify `manifest.sha256` digests and deserialize/instantiate every `.cwasm` artifact.
    Verify {
        #[arg(long)]
        dir: PathBuf,
        #[command(flatten)]
        runtime: RuntimeArgs,
    },
}

fn parse_max_mem_kib(raw: &str) -> Result<usize, String> {
    let kib = raw
        .parse::<usize>()
        .map_err(|err| format!("invalid --max-mem-kib value {raw:?}: {err}"))?;
    if kib < MIN_MAX_MEM_KIB {
        return Err(format!("--max-mem-kib must be >= {MIN_MAX_MEM_KIB}"));
    }
    kib.checked_mul(1024)
        .ok_or_else(|| "--max-mem-kib overflow".to_owned())?;
    Ok(kib)
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    if dest.file_name().is_none() {
        return Err(format!("invalid output path {}", dest.display()));
    }
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut tmp = NamedTempFile::new_in(parent)
        .map_err(|err| format!("create temp file in {}: {err}", parent.display()))?;
    tmp.write_all(bytes)
        .map_err(|err| format!("write temp file for {}: {err}", dest.display()))?;
    tmp.flush()
        .map_err(|err| format!("flush temp file for {}: {err}", dest.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))
            .map_err(|err| format!("set permissions on temp file for {}: {err}", dest.display()))?;
    }
    tmp.persist(dest).map_err(|err| {
        format!(
            "persist {} -> {}: {}",
            err.file.path().display(),
            dest.display(),
            err.error
        )
    })?;
    Ok(())
}

fn run_build(
    input_dir: &Path,
    out_dir: &Path,
    fuel: WasmFuel,
    max_mem_bytes: WasmMemoryLimit,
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
        let plugin_name = PluginName::new(stem.as_str())
            .map_err(|err| format!("invalid plugin name for {}: {err}", src.display()))?;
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
        let compiled = unsafe { rt.load_cwasm(plugin_name, &cwasm) }
            .map_err(|err| format!("reload {}: {err}", src.display()))?;
        let _inst = compiled
            .instantiate(&rt, filter.clone())
            .map_err(|err| format!("instantiate {}: {err}", src.display()))?;

        if emit_wasm {
            write_atomic(&out_dir.join(format!("{stem}.wasm")), &wasm_bytes)?;
        }
        let out_name = format!("{stem}.cwasm");
        write_atomic(&out_dir.join(&out_name), &cwasm)?;
        let digest_hex = hex_lower(&sha256_bytes(&cwasm));
        let _ = writeln!(manifest, "{digest_hex}  {out_name}");
        println!(
            "PACKED plugin={stem} file={out_name} bytes={} sha256={digest_hex}",
            cwasm.len()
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

fn run_verify(dir: &Path, fuel: WasmFuel, max_mem_bytes: WasmMemoryLimit) -> Result<(), String> {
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
        let actual_hex = hex_lower(&sha256_bytes(&bytes));
        if actual_hex != expected_hex.to_ascii_lowercase() {
            return Err(format!(
                "sha256 mismatch for {file_name}: expected {expected_hex}, got {actual_hex}"
            ));
        }
        let stem = artifact
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(file_name);
        let plugin_name = PluginName::new(stem)
            .map_err(|err| format!("invalid plugin name for {file_name}: {err}"))?;
        // SAFETY: Operator invoked `verify` on a local manifest-verified `.cwasm` bundle.
        let compiled = unsafe { rt.load_cwasm(plugin_name, &bytes) }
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
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Build {
            input_dir,
            out_dir,
            runtime,
            emit_wasm,
        } => runtime
            .fuel()
            .and_then(|fuel| runtime.max_mem_bytes().map(|mem| (fuel, mem)))
            .and_then(|(fuel, max_mem_bytes)| {
                run_build(&input_dir, &out_dir, fuel, max_mem_bytes, emit_wasm)
            }),
        Command::Verify { dir, runtime } => runtime
            .fuel()
            .and_then(|fuel| runtime.max_mem_bytes().map(|mem| (fuel, mem)))
            .and_then(|(fuel, max_mem_bytes)| run_verify(&dir, fuel, max_mem_bytes)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_build_defaults_and_overrides() {
        let cli = Cli::try_parse_from([
            "tw-wasm-pack",
            "build",
            "--input-dir",
            "/in",
            "--out-dir",
            "/out",
        ])
        .expect("parse build defaults");
        match cli.command {
            Command::Build {
                input_dir,
                out_dir,
                runtime,
                emit_wasm,
            } => {
                assert_eq!(input_dir, PathBuf::from("/in"));
                assert_eq!(out_dir, PathBuf::from("/out"));
                assert_eq!(runtime.fuel().expect("fuel").get(), DEFAULT_FUEL);
                assert_eq!(runtime.max_mem_kib, DEFAULT_MAX_MEM_KIB);
                assert_eq!(
                    runtime.max_mem_bytes().expect("bytes").get(),
                    DEFAULT_MAX_MEM_KIB * 1024
                );
                assert!(!emit_wasm);
            }
            Command::Verify { .. } => panic!("expected build subcommand"),
        }

        let cli = Cli::try_parse_from([
            "tw-wasm-pack",
            "build",
            "--input-dir",
            "/in",
            "--out-dir",
            "/out",
            "--fuel",
            "1234",
            "--max-mem-kib",
            "128",
            "--emit-wasm",
        ])
        .expect("parse build overrides");
        match cli.command {
            Command::Build {
                runtime, emit_wasm, ..
            } => {
                assert_eq!(runtime.fuel().expect("fuel").get(), 1234);
                assert_eq!(runtime.max_mem_kib, 128);
                assert_eq!(runtime.max_mem_bytes().expect("bytes").get(), 128 * 1024);
                assert!(emit_wasm);
            }
            Command::Verify { .. } => panic!("expected build subcommand"),
        }
    }

    #[test]
    fn cli_parses_verify_defaults_and_overrides() {
        let cli = Cli::try_parse_from(["tw-wasm-pack", "verify", "--dir", "/bundle"])
            .expect("parse verify defaults");
        match cli.command {
            Command::Verify { dir, runtime } => {
                assert_eq!(dir, PathBuf::from("/bundle"));
                assert_eq!(runtime.fuel().expect("fuel").get(), DEFAULT_FUEL);
                assert_eq!(runtime.max_mem_kib, DEFAULT_MAX_MEM_KIB);
            }
            Command::Build { .. } => panic!("expected verify subcommand"),
        }

        let cli = Cli::try_parse_from([
            "tw-wasm-pack",
            "verify",
            "--dir",
            "/bundle",
            "--fuel",
            "1",
            "--max-mem-kib",
            "64",
        ])
        .expect("parse verify min bounds");
        match cli.command {
            Command::Verify { runtime, .. } => {
                assert_eq!(runtime.fuel().expect("fuel").get(), 1);
                assert_eq!(runtime.max_mem_kib, 64);
                assert_eq!(runtime.max_mem_bytes().expect("bytes").get(), 64 * 1024);
            }
            Command::Build { .. } => panic!("expected verify subcommand"),
        }
    }

    #[test]
    fn cli_rejects_invalid_limits_and_missing_args() {
        assert!(Cli::try_parse_from(["tw-wasm-pack"]).is_err());
        assert!(
            Cli::try_parse_from(["tw-wasm-pack", "build", "--input-dir", "/in"]).is_err(),
            "missing --out-dir must fail"
        );
        assert!(
            Cli::try_parse_from(["tw-wasm-pack", "build", "--out-dir", "/out"]).is_err(),
            "missing --input-dir must fail"
        );
        assert!(
            Cli::try_parse_from(["tw-wasm-pack", "verify"]).is_err(),
            "missing --dir must fail"
        );
        assert!(
            Cli::try_parse_from([
                "tw-wasm-pack",
                "build",
                "--input-dir",
                "/in",
                "--out-dir",
                "/out",
                "--fuel",
                "0",
            ])
            .is_err(),
            "build --fuel 0 must fail"
        );
        assert!(
            Cli::try_parse_from(["tw-wasm-pack", "verify", "--dir", "/bundle", "--fuel", "0"])
                .is_err(),
            "verify --fuel 0 must fail"
        );
        assert!(
            Cli::try_parse_from([
                "tw-wasm-pack",
                "build",
                "--input-dir",
                "/in",
                "--out-dir",
                "/out",
                "--max-mem-kib",
                "32",
            ])
            .is_err(),
            "--max-mem-kib 32 must fail"
        );
        let overflow = usize::MAX.to_string();
        let err = Cli::try_parse_from([
            "tw-wasm-pack",
            "verify",
            "--dir",
            "/bundle",
            "--max-mem-kib",
            &overflow,
        ])
        .expect_err("--max-mem-kib overflow must fail");
        assert!(
            err.to_string().contains("overflow"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn write_atomic_roundtrips_replaces_and_leaves_no_tempfiles() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let target = dir.path().join("plugin.cwasm");

        write_atomic(&target, b"first payload").expect("initial atomic write");
        assert_eq!(fs::read(&target).expect("read first"), b"first payload");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target)
                .expect("stat first")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o644,
                "expected 0o644 permissions after initial write, got {mode:#o}"
            );
        }

        write_atomic(&target, b"second payload").expect("replace atomic write");
        assert_eq!(fs::read(&target).expect("read second"), b"second payload");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target)
                .expect("stat second")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o644,
                "expected 0o644 permissions after replace write, got {mode:#o}"
            );
        }

        let entries: Vec<_> = fs::read_dir(dir.path())
            .expect("read tempdir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("plugin.cwasm")]);

        assert!(
            write_atomic(Path::new("/"), b"nope").is_err(),
            "root path without file name must fail"
        );

        let subdir = dir.path().join("existing_dir");
        fs::create_dir(&subdir).expect("create subdir");
        assert!(
            write_atomic(&subdir, b"nope").is_err(),
            "persisting onto an existing directory must fail"
        );
        let mut entries: Vec<_> = fs::read_dir(dir.path())
            .expect("read tempdir after failed persist")
            .map(|e| e.expect("entry").file_name())
            .collect();
        entries.sort();
        assert_eq!(
            entries,
            vec![
                std::ffi::OsString::from("existing_dir"),
                std::ffi::OsString::from("plugin.cwasm"),
            ]
        );
    }

    #[test]
    fn sha2_matches_thunderwall_dpi_sha256() {
        let long = vec![0xabu8; 1024 + 17];
        for sample in [
            b"".as_slice(),
            b"abc".as_slice(),
            b"The quick brown fox jumps over the lazy dog".as_slice(),
            long.as_slice(),
        ] {
            assert_eq!(sha256_bytes(sample), thunderwall_dpi::sha256(sample));
        }
    }
}
