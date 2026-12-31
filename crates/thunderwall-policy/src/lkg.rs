//! Pure-Rust deterministic Last-Known-Good (LKG) snapshot persistence.
//!
//! Format layout (all integers little-endian):
//! - Header (24 bytes):
//!   - `magic`: `[u8; 8]` = `b"TWLKG001"`
//!   - `format_version`: `u32` = `1`
//!   - `body_len`: `u32` (exact byte length of the body section)
//!   - `default_action`: `u8` (`0` = `Allow`, `1` = `Drop`, `2` = `ShadowLog`)
//!   - `reserved`: `[u8; 3]` = `[0, 0, 0]`
//!   - `rule_count`: `u32` (`<= CandidateMask2048::MAX_RULES`)
//! - Body (`body_len` bytes):
//!   - `version`: length-prefixed UTF-8 string (`u32` byte length + bytes)
//!   - `rule_count` × encoded [`RuleSpec`]
//! - Trailer (8 bytes):
//!   - `checksum`: `u64` FNV-1a 64-bit digest over `header || body`

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use thunderwall_common::hash::fnv1a_64;

use crate::dataset::{DEFAULT_MAX_DATASET_ENTRIES, LiveDataSetKind, LiveDataSetStore};
use crate::{CandidateMask2048, RuleAction, RuleMode, RuleSpec};

/// Binary magic header identifying a Thunderwall LKG snapshot.
pub const LKG_MAGIC: &[u8; 8] = b"TWLKG001";

/// Current binary LKG format version.
pub const LKG_FORMAT_VERSION: u32 = 1;

/// Binary magic header identifying a Thunderwall companion dataset LKG snapshot.
pub const LKG_DATASET_MAGIC: &[u8; 8] = b"TWLKGDS1";

/// Current binary dataset LKG format version.
pub const LKG_DATASET_FORMAT_VERSION: u32 = 1;

/// Fixed byte length of the LKG header.
const HEADER_LEN: usize = 24;

/// Fixed byte length of the dataset LKG header (`magic[8] + version[4] + body_len[4] + set_count[4] + reserved[4]`).
const DATASET_HEADER_LEN: usize = 24;

/// Fixed byte length of the trailing FNV-1a 64-bit checksum.
const CHECKSUM_LEN: usize = 8;

/// Maximum permitted rule count in an LKG snapshot.
pub const MAX_LKG_RULES: usize = CandidateMask2048::MAX_RULES;

/// Maximum permitted serialized LKG file size (16 MiB).
pub const MAX_LKG_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum permitted serialized dataset LKG file size (32 MiB).
pub const MAX_LKG_DATASET_BYTES: usize = 32 * 1024 * 1024;

/// Maximum permitted byte length for any single encoded string field (64 KiB).
pub const MAX_LKG_STRING_BYTES: usize = 64 * 1024;

/// Maximum permitted element count for any single encoded list field.
pub const MAX_LKG_LIST_ITEMS: usize = 4096;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Decoded Last-Known-Good policy ruleset loaded from bytes or disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LkgRuleSet {
    pub version: String,
    pub default_action: RuleAction,
    pub rules: Vec<RuleSpec>,
}

/// Errors produced during LKG decoding or atomic file persistence.
#[derive(Debug)]
pub enum LkgError {
    Truncated { expected_min: usize, actual: usize },
    LengthMismatch { expected: usize, actual: usize },
    BadMagic([u8; 8]),
    UnsupportedVersion(u32),
    ChecksumMismatch { expected: u64, actual: u64 },
    InvalidFormat(String),
    LimitExceeded(String),
    InvalidUtf8,
    InvalidPath,
    Io(io::Error),
}

impl fmt::Display for LkgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated {
                expected_min,
                actual,
            } => write!(
                f,
                "LKG snapshot truncated: expected at least {expected_min} bytes, got {actual}"
            ),
            Self::LengthMismatch { expected, actual } => write!(
                f,
                "LKG snapshot length mismatch: expected {expected} bytes, got {actual}"
            ),
            Self::BadMagic(magic) => write!(f, "LKG snapshot invalid magic {magic:?}"),
            Self::UnsupportedVersion(ver) => {
                write!(f, "LKG snapshot unsupported format version {ver}")
            }
            Self::ChecksumMismatch { expected, actual } => write!(
                f,
                "LKG snapshot checksum mismatch: expected {expected:#018x}, got {actual:#018x}"
            ),
            Self::InvalidFormat(msg) => write!(f, "LKG snapshot invalid format: {msg}"),
            Self::LimitExceeded(msg) => write!(f, "LKG snapshot limit exceeded: {msg}"),
            Self::InvalidUtf8 => f.write_str("LKG snapshot contains invalid UTF-8"),
            Self::InvalidPath => f.write_str("LKG snapshot path must include a file name"),
            Self::Io(err) => write!(f, "LKG I/O error: {err}"),
        }
    }
}

impl std::error::Error for LkgError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for LkgError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Deterministically encodes a policy version, default action, and rule list into an
/// integrity-protected LKG binary snapshot.
///
/// # Panics
/// Panics if any length or count exceeds `u32::MAX`.
pub fn encode_lkg(version: &str, default_action: RuleAction, rules: &[RuleSpec]) -> Vec<u8> {
    let mut body = Vec::new();
    write_str(&mut body, version);
    for rule in rules {
        write_u32(&mut body, rule.priority);
        write_str(&mut body, &rule.id);
        write_str_list(&mut body, &rule.src_cidrs);
        write_str_list(&mut body, &rule.dst_cidrs);
        write_u32(
            &mut body,
            u32::try_from(rule.ip_protos.len()).expect("ip_protos len fits in u32"),
        );
        body.extend_from_slice(&rule.ip_protos);
        write_u32(
            &mut body,
            u32::try_from(rule.dst_ports.len()).expect("dst_ports len fits in u32"),
        );
        for &(start, end) in &rule.dst_ports {
            body.extend_from_slice(&start.to_le_bytes());
            body.extend_from_slice(&end.to_le_bytes());
        }
        write_str(&mut body, &rule.cel_expr);
        body.push(encode_action(rule.action));
        body.push(encode_mode(rule.mode));
        write_u32(&mut body, rule.max_packets);
        write_u32(&mut body, rule.max_bytes);
    }

    let body_len = u32::try_from(body.len()).expect("LKG body length fits in u32");
    let rule_count = u32::try_from(rules.len()).expect("LKG rule count fits in u32");

    let mut out = Vec::with_capacity(HEADER_LEN + body.len() + CHECKSUM_LEN);
    out.extend_from_slice(LKG_MAGIC);
    out.extend_from_slice(&LKG_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&body_len.to_le_bytes());
    out.push(encode_action(default_action));
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&rule_count.to_le_bytes());
    out.extend_from_slice(&body);

    let checksum = fnv1a_64(&out);
    out.extend_from_slice(&checksum.to_le_bytes());
    out
}

/// Decodes and strictly validates an LKG binary snapshot produced by [`encode_lkg`].
///
/// Verifies magic bytes, format version, exact length bounds, FNV-1a 64-bit checksum over
/// header + body, reserved header bytes, UTF-8 validity, enum tags, and hard anti-OOM limits.
///
/// # Errors
/// Returns [`LkgError`] if the snapshot is truncated, corrupted, oversized, or malformed.
pub fn decode_lkg(bytes: &[u8]) -> Result<LkgRuleSet, LkgError> {
    let (default_action, rule_count, payload_end) = validate_and_parse_header(bytes)?;

    let mut reader = Reader {
        buf: &bytes[HEADER_LEN..payload_end],
        pos: 0,
    };

    let version = reader.read_str()?;
    // Minimum encoded size per rule is 4+4+4+4+4+4+4+1+1+4+4 = 38 bytes.
    if rule_count > reader.remaining() / 38 {
        return Err(LkgError::InvalidFormat(format!(
            "rule count {rule_count} exceeds remaining payload bytes ({})",
            reader.remaining()
        )));
    }

    let mut rules = Vec::with_capacity(rule_count);
    for _ in 0..rule_count {
        rules.push(reader.read_rule()?);
    }

    if reader.remaining() != 0 {
        return Err(LkgError::InvalidFormat(format!(
            "{} unexpected trailing bytes inside LKG body",
            reader.remaining()
        )));
    }

    Ok(LkgRuleSet {
        version,
        default_action,
        rules,
    })
}

fn validate_and_parse_header(bytes: &[u8]) -> Result<(RuleAction, usize, usize), LkgError> {
    if bytes.len() > MAX_LKG_FILE_BYTES {
        return Err(LkgError::LimitExceeded(format!(
            "snapshot size {} exceeds maximum {MAX_LKG_FILE_BYTES}",
            bytes.len()
        )));
    }
    let min_len = HEADER_LEN + CHECKSUM_LEN;
    if bytes.len() < min_len {
        return Err(LkgError::Truncated {
            expected_min: min_len,
            actual: bytes.len(),
        });
    }

    let mut header = Reader {
        buf: &bytes[..HEADER_LEN],
        pos: 0,
    };
    let magic = header.read_array::<8>()?;
    if &magic != LKG_MAGIC {
        return Err(LkgError::BadMagic(magic));
    }

    let format_version = header.read_u32()?;
    if format_version != LKG_FORMAT_VERSION {
        return Err(LkgError::UnsupportedVersion(format_version));
    }

    let body_len = header.read_u32()? as usize;
    let expected_total = HEADER_LEN
        .checked_add(body_len)
        .and_then(|v| v.checked_add(CHECKSUM_LEN))
        .ok_or_else(|| LkgError::LimitExceeded("LKG body length overflow".to_string()))?;
    if bytes.len() < expected_total {
        return Err(LkgError::Truncated {
            expected_min: expected_total,
            actual: bytes.len(),
        });
    }
    if bytes.len() != expected_total {
        return Err(LkgError::LengthMismatch {
            expected: expected_total,
            actual: bytes.len(),
        });
    }

    let payload_end = HEADER_LEN + body_len;
    let expected_checksum = fnv1a_64(&bytes[..payload_end]);
    let mut trailer = Reader {
        buf: &bytes[payload_end..payload_end + CHECKSUM_LEN],
        pos: 0,
    };
    let actual_checksum = u64::from_le_bytes(trailer.read_array::<8>()?);
    if actual_checksum != expected_checksum {
        return Err(LkgError::ChecksumMismatch {
            expected: expected_checksum,
            actual: actual_checksum,
        });
    }

    let default_action = decode_action(header.read_u8()?)?;
    if header.read_array::<3>()? != [0, 0, 0] {
        return Err(LkgError::InvalidFormat(
            "non-zero reserved header bytes".to_string(),
        ));
    }
    let rule_count = header.read_u32()? as usize;
    if rule_count > MAX_LKG_RULES {
        return Err(LkgError::LimitExceeded(format!(
            "rule count {rule_count} exceeds maximum {MAX_LKG_RULES}"
        )));
    }

    Ok((default_action, rule_count, payload_end))
}

/// Atomically writes an LKG snapshot to `path` via a unique sibling temp file, `sync_all()`,
/// `rename()`, and a parent directory `sync_all()`.
///
/// On failure before rename completes, the temporary sibling file is removed best-effort.
///
/// # Errors
/// Returns [`LkgError`] if `path` lacks a file name, limits are exceeded, or any filesystem
/// operation fails.
pub fn save_lkg_atomic(
    path: &Path,
    version: &str,
    default_action: RuleAction,
    rules: &[RuleSpec],
) -> Result<(), LkgError> {
    if rules.len() > MAX_LKG_RULES {
        return Err(LkgError::LimitExceeded(format!(
            "rule count {} exceeds maximum {MAX_LKG_RULES}",
            rules.len()
        )));
    }
    let bytes = encode_lkg(version, default_action, rules);
    if bytes.len() > MAX_LKG_FILE_BYTES {
        return Err(LkgError::LimitExceeded(format!(
            "snapshot size {} exceeds maximum {MAX_LKG_FILE_BYTES}",
            bytes.len()
        )));
    }
    write_atomic(path, &bytes)
}

const MAX_TEMP_ATTEMPTS: usize = 8;

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), LkgError> {
    write_atomic_with_temp(path, bytes, temp_sibling_path)
}

fn write_atomic_with_temp<F>(path: &Path, bytes: &[u8], mut next_tmp: F) -> Result<(), LkgError>
where
    F: FnMut(&Path) -> Result<PathBuf, LkgError>,
{
    let mut last_err = None;
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let tmp_path = next_tmp(path)?;
        let file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => return Err(LkgError::Io(err)),
        };

        let write_res = (|| -> io::Result<()> {
            let mut file = file;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, path)?;
            let parent = match path.parent() {
                Some(dir) if !dir.as_os_str().is_empty() => dir,
                _ => Path::new("."),
            };
            File::open(parent)?.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(LkgError::Io(err));
        }
        return Ok(());
    }
    Err(LkgError::Io(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted temporary file creation attempts",
        )
    })))
}

/// Reads an LKG snapshot from `path` (bounded by [`MAX_LKG_FILE_BYTES`]) and validates it via
/// [`decode_lkg`].
///
/// # Errors
/// Returns [`LkgError`] on I/O errors, oversized files, or invalid/corrupted contents.
pub fn load_lkg_file(path: &Path) -> Result<LkgRuleSet, LkgError> {
    let file = File::open(path)?;
    let limit = (MAX_LKG_FILE_BYTES as u64) + 1;
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    decode_lkg(&bytes)
}

/// Deterministically encodes all `Domain` and `Ja4` datasets in `datasets` into an
/// integrity-protected binary snapshot.
///
/// # Panics
/// Panics if any length or count exceeds `u32::MAX`.
pub fn encode_datasets_lkg(datasets: &LiveDataSetStore) -> Vec<u8> {
    let mut domain_sets: Vec<(&str, Vec<String>)> = datasets
        .iter_domain_sets()
        .map(|(id, exact, wildcards)| {
            let mut entries = Vec::with_capacity(exact.len() + wildcards.len());
            for e in exact {
                entries.push(e.clone());
            }
            for w in wildcards {
                entries.push(format!("*.{w}"));
            }
            entries.sort_unstable();
            (id, entries)
        })
        .collect();
    domain_sets.sort_unstable_by(|a, b| a.0.cmp(b.0));

    let mut ja4_sets: Vec<(&str, Vec<&str>)> = datasets
        .iter_ja4_sets()
        .map(|(id, entries)| {
            let mut sorted: Vec<&str> = entries.iter().map(String::as_str).collect();
            sorted.sort_unstable();
            (id, sorted)
        })
        .collect();
    ja4_sets.sort_unstable_by(|a, b| a.0.cmp(b.0));

    let mut body = Vec::new();
    for (id, entries) in &domain_sets {
        body.push(0u8);
        write_str(&mut body, id);
        write_u32(
            &mut body,
            u32::try_from(entries.len()).expect("domain set len fits in u32"),
        );
        for entry in entries {
            write_str(&mut body, entry);
        }
    }
    for (id, entries) in &ja4_sets {
        body.push(1u8);
        write_str(&mut body, id);
        write_u32(
            &mut body,
            u32::try_from(entries.len()).expect("ja4 set len fits in u32"),
        );
        for entry in entries {
            write_str(&mut body, entry);
        }
    }

    let set_count =
        u32::try_from(domain_sets.len() + ja4_sets.len()).expect("dataset count fits in u32");
    let body_len = u32::try_from(body.len()).expect("dataset LKG body len fits in u32");

    let mut out = Vec::with_capacity(DATASET_HEADER_LEN + body.len() + CHECKSUM_LEN);
    out.extend_from_slice(LKG_DATASET_MAGIC);
    out.extend_from_slice(&LKG_DATASET_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&set_count.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&body);
    let checksum = fnv1a_64(&out);
    out.extend_from_slice(&checksum.to_le_bytes());
    out
}

/// Decodes and strictly validates a companion dataset LKG snapshot produced by
/// [`encode_datasets_lkg`].
///
/// # Errors
/// Returns [`LkgError`] if the snapshot is truncated, corrupted, oversized, or malformed.
pub fn decode_datasets_lkg(bytes: &[u8]) -> Result<LiveDataSetStore, LkgError> {
    let (set_count, payload_end) = validate_dataset_lkg_header(bytes)?;
    let mut reader = Reader {
        buf: &bytes[DATASET_HEADER_LEN..payload_end],
        pos: 0,
    };
    let mut store = LiveDataSetStore::new();
    let mut total_seen = 0usize;
    for _ in 0..set_count {
        let kind_tag = reader.read_u8()?;
        let kind = match kind_tag {
            0 => LiveDataSetKind::Domain,
            1 => LiveDataSetKind::Ja4,
            other => {
                return Err(LkgError::InvalidFormat(format!(
                    "invalid dataset kind tag {other}"
                )));
            }
        };
        let set_id = reader.read_str()?;
        let entry_count = reader.read_u32()? as usize;
        if entry_count > reader.remaining() / 4 {
            return Err(LkgError::InvalidFormat(format!(
                "dataset '{set_id}' entry count {entry_count} exceeds remaining bytes ({})",
                reader.remaining()
            )));
        }
        total_seen = total_seen.saturating_add(entry_count);
        if total_seen > DEFAULT_MAX_DATASET_ENTRIES {
            return Err(LkgError::LimitExceeded(format!(
                "dataset total entries {total_seen} exceeds maximum {DEFAULT_MAX_DATASET_ENTRIES}"
            )));
        }
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            entries.push(reader.read_str()?);
        }
        store
            .apply_patch(&set_id, kind, &entries, &[], true)
            .map_err(LkgError::InvalidFormat)?;
    }
    if reader.remaining() != 0 {
        return Err(LkgError::InvalidFormat(format!(
            "{} unexpected trailing bytes inside dataset LKG body",
            reader.remaining()
        )));
    }
    Ok(store)
}

fn validate_dataset_lkg_header(bytes: &[u8]) -> Result<(usize, usize), LkgError> {
    if bytes.len() > MAX_LKG_DATASET_BYTES {
        return Err(LkgError::LimitExceeded(format!(
            "dataset snapshot size {} exceeds maximum {MAX_LKG_DATASET_BYTES}",
            bytes.len()
        )));
    }
    let min_len = DATASET_HEADER_LEN + CHECKSUM_LEN;
    if bytes.len() < min_len {
        return Err(LkgError::Truncated {
            expected_min: min_len,
            actual: bytes.len(),
        });
    }

    let mut header = Reader {
        buf: &bytes[..DATASET_HEADER_LEN],
        pos: 0,
    };
    let magic = header.read_array::<8>()?;
    if &magic != LKG_DATASET_MAGIC {
        return Err(LkgError::BadMagic(magic));
    }
    let format_version = header.read_u32()?;
    if format_version != LKG_DATASET_FORMAT_VERSION {
        return Err(LkgError::UnsupportedVersion(format_version));
    }
    let body_len = header.read_u32()? as usize;
    let set_count = header.read_u32()? as usize;
    if header.read_array::<4>()? != [0, 0, 0, 0] {
        return Err(LkgError::InvalidFormat(
            "non-zero reserved dataset header bytes".to_string(),
        ));
    }
    let expected_total = DATASET_HEADER_LEN
        .checked_add(body_len)
        .and_then(|v| v.checked_add(CHECKSUM_LEN))
        .ok_or_else(|| LkgError::LimitExceeded("dataset LKG body length overflow".to_string()))?;
    if bytes.len() < expected_total {
        return Err(LkgError::Truncated {
            expected_min: expected_total,
            actual: bytes.len(),
        });
    }
    if bytes.len() != expected_total {
        return Err(LkgError::LengthMismatch {
            expected: expected_total,
            actual: bytes.len(),
        });
    }

    let payload_end = DATASET_HEADER_LEN + body_len;
    let expected_checksum = fnv1a_64(&bytes[..payload_end]);
    let mut trailer = Reader {
        buf: &bytes[payload_end..payload_end + CHECKSUM_LEN],
        pos: 0,
    };
    let actual_checksum = u64::from_le_bytes(trailer.read_array::<8>()?);
    if actual_checksum != expected_checksum {
        return Err(LkgError::ChecksumMismatch {
            expected: expected_checksum,
            actual: actual_checksum,
        });
    }
    if set_count > DEFAULT_MAX_DATASET_ENTRIES {
        return Err(LkgError::LimitExceeded(format!(
            "dataset count {set_count} exceeds maximum {DEFAULT_MAX_DATASET_ENTRIES}"
        )));
    }
    Ok((set_count, payload_end))
}

/// Atomically writes a companion dataset LKG snapshot to `path`.
///
/// # Errors
/// Returns [`LkgError`] if `path` lacks a file name, size limits are exceeded, or any I/O fails.
pub fn save_datasets_lkg_atomic(path: &Path, datasets: &LiveDataSetStore) -> Result<(), LkgError> {
    let bytes = encode_datasets_lkg(datasets);
    if bytes.len() > MAX_LKG_DATASET_BYTES {
        return Err(LkgError::LimitExceeded(format!(
            "dataset snapshot size {} exceeds maximum {MAX_LKG_DATASET_BYTES}",
            bytes.len()
        )));
    }
    write_atomic(path, &bytes)
}

/// Reads a companion dataset LKG snapshot from `path` and validates it via [`decode_datasets_lkg`].
///
/// # Errors
/// Returns [`LkgError`] on I/O errors, oversized files, or invalid/corrupted contents.
pub fn load_datasets_lkg_file(path: &Path) -> Result<LiveDataSetStore, LkgError> {
    let file = File::open(path)?;
    let limit = (MAX_LKG_DATASET_BYTES as u64) + 1;
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    decode_datasets_lkg(&bytes)
}

fn temp_sibling_path(path: &Path) -> Result<PathBuf, LkgError> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(LkgError::InvalidPath)?;
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let salt = nanos ^ u128::from(pid) ^ u128::from(seq);
    let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}.{salt:x}");
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    Ok(parent.join(tmp_name))
}

const fn encode_action(action: RuleAction) -> u8 {
    match action {
        RuleAction::Allow => 0,
        RuleAction::Drop => 1,
        RuleAction::ShadowLog => 2,
    }
}

fn decode_action(tag: u8) -> Result<RuleAction, LkgError> {
    match tag {
        0 => Ok(RuleAction::Allow),
        1 => Ok(RuleAction::Drop),
        2 => Ok(RuleAction::ShadowLog),
        other => Err(LkgError::InvalidFormat(format!(
            "invalid RuleAction tag {other}"
        ))),
    }
}

const fn encode_mode(mode: RuleMode) -> u8 {
    match mode {
        RuleMode::Enforce => 0,
        RuleMode::Shadow => 1,
    }
}

fn decode_mode(tag: u8) -> Result<RuleMode, LkgError> {
    match tag {
        0 => Ok(RuleMode::Enforce),
        1 => Ok(RuleMode::Shadow),
        other => Err(LkgError::InvalidFormat(format!(
            "invalid RuleMode tag {other}"
        ))),
    }
}

fn write_u32(out: &mut Vec<u8>, val: u32) {
    out.extend_from_slice(&val.to_le_bytes());
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len()).expect("string length fits in u32");
    write_u32(out, len);
    out.extend_from_slice(s.as_bytes());
}

fn write_str_list(out: &mut Vec<u8>, items: &[String]) {
    let count = u32::try_from(items.len()).expect("list length fits in u32");
    write_u32(out, count);
    for item in items {
        write_str(out, item);
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], LkgError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| LkgError::InvalidFormat("reader offset overflow".to_string()))?;
        if end > self.buf.len() {
            return Err(LkgError::Truncated {
                expected_min: end,
                actual: self.buf.len(),
            });
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], LkgError> {
        self.read_bytes(N)?
            .try_into()
            .map_err(|_| LkgError::InvalidFormat("unexpected slice length".to_string()))
    }

    fn read_u8(&mut self) -> Result<u8, LkgError> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16, LkgError> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, LkgError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_rule(&mut self) -> Result<RuleSpec, LkgError> {
        let priority = self.read_u32()?;
        let id = self.read_str()?;
        let src_cidrs = self.read_str_list()?;
        let dst_cidrs = self.read_str_list()?;
        let ip_protos = self.read_u8_list()?;
        let dst_ports = self.read_port_ranges()?;
        let cel_expr = self.read_str()?;
        let action = decode_action(self.read_u8()?)?;
        let mode = decode_mode(self.read_u8()?)?;
        let max_packets = self.read_u32()?;
        let max_bytes = self.read_u32()?;
        Ok(RuleSpec {
            priority,
            id,
            src_cidrs,
            dst_cidrs,
            ip_protos,
            dst_ports,
            cel_expr,
            action,
            mode,
            max_packets,
            max_bytes,
        })
    }

    fn read_str(&mut self) -> Result<String, LkgError> {
        let len = self.read_u32()? as usize;
        if len > MAX_LKG_STRING_BYTES {
            return Err(LkgError::LimitExceeded(format!(
                "string length {len} exceeds maximum {MAX_LKG_STRING_BYTES}"
            )));
        }
        let raw = self.read_bytes(len)?;
        let s = std::str::from_utf8(raw).map_err(|_| LkgError::InvalidUtf8)?;
        Ok(s.to_owned())
    }

    fn read_list_len(&mut self, min_elem_bytes: usize, label: &str) -> Result<usize, LkgError> {
        let count = self.read_u32()? as usize;
        if count > MAX_LKG_LIST_ITEMS {
            return Err(LkgError::LimitExceeded(format!(
                "{label} count {count} exceeds maximum {MAX_LKG_LIST_ITEMS}"
            )));
        }
        if count > self.remaining() / min_elem_bytes {
            return Err(LkgError::InvalidFormat(format!(
                "{label} count {count} exceeds remaining payload bytes ({})",
                self.remaining()
            )));
        }
        Ok(count)
    }

    fn read_str_list(&mut self) -> Result<Vec<String>, LkgError> {
        let count = self.read_list_len(4, "string list")?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_str()?);
        }
        Ok(out)
    }

    fn read_u8_list(&mut self) -> Result<Vec<u8>, LkgError> {
        let count = self.read_list_len(1, "ip_protos")?;
        Ok(self.read_bytes(count)?.to_vec())
    }

    fn read_port_ranges(&mut self) -> Result<Vec<(u16, u16)>, LkgError> {
        let count = self.read_list_len(4, "dst_ports")?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let start = self.read_u16()?;
            let end = self.read_u16()?;
            out.push((start, end));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datasets_lkg_roundtrips_deterministically_and_rejects_corruption() {
        let empty = LiveDataSetStore::new();
        let empty_bytes = encode_datasets_lkg(&empty);
        assert_eq!(decode_datasets_lkg(&empty_bytes).unwrap(), empty);

        let mut store = LiveDataSetStore::new();
        store
            .apply_patch(
                "domain_deny",
                LiveDataSetKind::Domain,
                &[
                    "evil.example".to_owned(),
                    "*.sub.bad.org".to_owned(),
                    "alpha.test".to_owned(),
                ],
                &[],
                false,
            )
            .unwrap();
        store
            .apply_patch(
                "ja4_deny",
                LiveDataSetKind::Ja4,
                &["t13d1516h2_8daaf6152771_e5627efa2ab1".to_owned()],
                &[],
                false,
            )
            .unwrap();

        let encoded1 = encode_datasets_lkg(&store);
        let encoded2 = encode_datasets_lkg(&store);
        assert_eq!(encoded1, encoded2);
        let decoded = decode_datasets_lkg(&encoded1).unwrap();
        assert_eq!(decoded, store);
        assert!(decoded.matches_domain("domain_deny", "a.sub.bad.org"));
        assert!(decoded.matches_ja4("ja4_deny", "t13d1516h2_8daaf6152771_e5627efa2ab1"));

        // Corrupt a single payload byte -> ChecksumMismatch.
        let mut flipped = encoded1.clone();
        flipped[DATASET_HEADER_LEN + 2] ^= 0x01;
        assert!(matches!(
            decode_datasets_lkg(&flipped),
            Err(LkgError::ChecksumMismatch { .. })
        ));

        // Bad magic and truncated input rejected.
        let mut bad_magic = encoded1.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            decode_datasets_lkg(&bad_magic),
            Err(LkgError::BadMagic(_))
        ));
        assert!(matches!(
            decode_datasets_lkg(&encoded1[..8]),
            Err(LkgError::Truncated { .. })
        ));

        // Atomic file roundtrip.
        let dir = std::env::temp_dir().join(format!("tw_ds_lkg_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("datasets.lkg");
        save_datasets_lkg_atomic(&path, &store).unwrap();
        assert_eq!(load_datasets_lkg_file(&path).unwrap(), store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_handles_sibling_temp_collision_without_deleting_existing_file() {
        let dir = std::env::temp_dir().join(format!("tw_lkg_collision_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.lkg");

        let seq = TEMP_COUNTER.load(Ordering::Relaxed);
        let pid = std::process::id();
        let mut decoys = Vec::new();
        for offset in 0..4u64 {
            let decoy = dir.join(format!(".rules.lkg.tmp.{pid}.{}", seq + offset));
            fs::write(&decoy, b"keep-me").unwrap();
            decoys.push(decoy);
        }

        write_atomic(&path, b"new-snapshot").expect("write_atomic must survive temp collision");
        assert_eq!(fs::read(&path).unwrap(), b"new-snapshot");
        for decoy in &decoys {
            assert_eq!(
                fs::read(decoy).unwrap(),
                b"keep-me",
                "colliding file must not be removed"
            );
        }

        let mut remaining: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        remaining.sort();
        let mut expected: Vec<String> = decoys
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        expected.push("rules.lkg".to_owned());
        expected.sort();
        assert_eq!(remaining, expected, "no leftover temp file allowed");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_retries_on_already_exists_and_succeeds() {
        let dir = std::env::temp_dir().join(format!("tw_lkg_retry_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.lkg");
        let existing_tmp = dir.join(".rules.lkg.tmp.colliding");
        let fresh_tmp = dir.join(".rules.lkg.tmp.fresh");
        fs::write(&existing_tmp, b"other-writer").unwrap();

        let mut attempt = 0usize;
        write_atomic_with_temp(&path, b"payload", |_| {
            attempt += 1;
            if attempt == 1 {
                Ok(existing_tmp.clone())
            } else {
                Ok(fresh_tmp.clone())
            }
        })
        .expect("retry should succeed on second temp path");

        assert_eq!(attempt, 2);
        assert_eq!(fs::read(&path).unwrap(), b"payload");
        assert_eq!(fs::read(&existing_tmp).unwrap(), b"other-writer");
        assert!(!fresh_tmp.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
