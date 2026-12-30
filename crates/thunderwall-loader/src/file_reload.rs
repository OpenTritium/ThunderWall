//! Pure-Rust polling directory reloader for standalone `ThunderWall` configuration files.
//!
//! Tracks `rules.conf`, `ip_tag_v4.list`, and `stage0_deny.list` inside a single directory
//! using [`DirSnapshot`] (which skips hidden and `*.tmp` files so atomic `tmp -> rename`
//! updates never expose partial writes). Invalid updates emit warnings while preserving the
//! last-known-good state.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use thunderwall_api::{DirSnapshot, FileWatchConfig, parse_cidr};
use thunderwall_policy::{PolicyCompiler, PolicySnapshot, RuleAction, RuleMode, RuleSpec};

const RULES_FILE_NAME: &str = "rules.conf";
const IP_TAG_V4_FILE_NAME: &str = "ip_tag_v4.list";
const STAGE0_DENY_FILE_NAME: &str = "stage0_deny.list";
const DEFAULT_IP_TAG: u32 = 1;
const DEFAULT_MAX_PACKETS: u32 = 16;
const DEFAULT_MAX_BYTES: u32 = 16_384;

/// Parsed contents of `rules.conf` ready for atomic swap onto the L1 pipeline.
#[derive(Debug)]
pub struct ParsedRulesFile {
    pub evict_existing: bool,
    pub default_action: RuleAction,
    pub snapshot: PolicySnapshot,
}

/// Incremental `(upserts, deletes)` update for `ip_tag_v4.list`.
pub type IpTagV4Delta = (Vec<([u8; 4], u32)>, Vec<[u8; 4]>);

/// Incremental changes produced by a single [`DirReloader::poll`] tick.
#[derive(Debug, Default)]
pub struct FileReloadEvent {
    pub rules: Option<ParsedRulesFile>,
    pub ip_tag_v4: Option<IpTagV4Delta>,
    pub stage0_deny: Option<(Vec<String>, Vec<String>)>,
    pub warnings: Vec<String>,
}

impl FileReloadEvent {
    /// Returns `true` when no tracked rules or dataset updates are present.
    pub fn is_empty(&self) -> bool {
        self.rules.is_none() && self.ip_tag_v4.is_none() && self.stage0_deny.is_none()
    }
}

/// Stateful directory reloader tracking `rules.conf`, `ip_tag_v4.list`, and `stage0_deny.list`.
#[derive(Debug)]
pub struct DirReloader {
    watch_cfg: FileWatchConfig,
    snapshot: DirSnapshot,
    prev_ip_tags: BTreeMap<[u8; 4], u32>,
    prev_deny_cidrs: BTreeSet<String>,
}

impl DirReloader {
    /// Creates a reloader for `dir` with an empty baseline so the first [`Self::poll`] loads
    /// any pre-existing tracked files.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::NotFound`] if `dir` does not exist, or
    /// [`io::ErrorKind::InvalidInput`] if `dir` is not a directory.
    pub fn new(dir: PathBuf, poll_interval: Duration) -> io::Result<Self> {
        if !dir.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("watch directory does not exist: {}", dir.display()),
            ));
        }
        if !dir.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("watch path is not a directory: {}", dir.display()),
            ));
        }
        Ok(Self {
            watch_cfg: FileWatchConfig {
                dirs: vec![dir],
                poll_interval,
            },
            snapshot: DirSnapshot::default(),
            prev_ip_tags: BTreeMap::new(),
            prev_deny_cidrs: BTreeSet::new(),
        })
    }

    /// Returns the configured polling interval.
    pub const fn poll_interval(&self) -> Duration {
        self.watch_cfg.poll_interval
    }

    /// Polls the watched directory and returns incremental changes for tracked files.
    ///
    /// # Errors
    /// Returns [`io::Error`] if capturing the directory snapshot fails.
    pub fn poll(&mut self) -> io::Result<Option<FileReloadEvent>> {
        let next = DirSnapshot::capture(&self.watch_cfg)?;
        let diff = self.snapshot.diff(&next);
        if diff.is_empty() {
            return Ok(None);
        }
        self.snapshot = next;

        let mut event = FileReloadEvent::default();
        for path in diff.added.iter().chain(&diff.modified) {
            self.handle_upsert(path, &mut event);
        }
        for path in &diff.removed {
            self.handle_removal(path, &mut event);
        }

        if event.is_empty() && event.warnings.is_empty() {
            Ok(None)
        } else {
            Ok(Some(event))
        }
    }

    fn handle_upsert(&mut self, path: &Path, event: &mut FileReloadEvent) {
        match path.file_name().and_then(OsStr::to_str) {
            Some(RULES_FILE_NAME) => match fs::read_to_string(path)
                .map_err(|err| format!("failed to read {RULES_FILE_NAME}: {err}"))
                .and_then(|contents| parse_rules_file(&contents))
            {
                Ok(parsed) => event.rules = Some(parsed),
                Err(err) => event
                    .warnings
                    .push(format!("{RULES_FILE_NAME}: {err}; keeping LKG policy")),
            },
            Some(IP_TAG_V4_FILE_NAME) => match fs::read_to_string(path)
                .map_err(|err| format!("failed to read {IP_TAG_V4_FILE_NAME}: {err}"))
                .and_then(|contents| parse_ip_tag_v4_file(&contents))
            {
                Ok(new_map) => {
                    let upserts: Vec<([u8; 4], u32)> = new_map
                        .iter()
                        .filter(|&(ip, tag)| self.prev_ip_tags.get(ip) != Some(tag))
                        .map(|(&ip, &tag)| (ip, tag))
                        .collect();
                    let deletes: Vec<[u8; 4]> = self
                        .prev_ip_tags
                        .keys()
                        .filter(|ip| !new_map.contains_key(*ip))
                        .copied()
                        .collect();
                    self.prev_ip_tags = new_map;
                    if !upserts.is_empty() || !deletes.is_empty() {
                        event.ip_tag_v4 = Some((upserts, deletes));
                    }
                }
                Err(err) => event
                    .warnings
                    .push(format!("{IP_TAG_V4_FILE_NAME}: {err}; keeping LKG entries")),
            },
            Some(STAGE0_DENY_FILE_NAME) => match fs::read_to_string(path)
                .map_err(|err| format!("failed to read {STAGE0_DENY_FILE_NAME}: {err}"))
                .and_then(|contents| parse_cidr_list_file(&contents))
            {
                Ok(new_set) => {
                    let upserts: Vec<String> =
                        new_set.difference(&self.prev_deny_cidrs).cloned().collect();
                    let deletes: Vec<String> =
                        self.prev_deny_cidrs.difference(&new_set).cloned().collect();
                    self.prev_deny_cidrs = new_set;
                    if !upserts.is_empty() || !deletes.is_empty() {
                        event.stage0_deny = Some((upserts, deletes));
                    }
                }
                Err(err) => event.warnings.push(format!(
                    "{STAGE0_DENY_FILE_NAME}: {err}; keeping LKG entries"
                )),
            },
            _ => {}
        }
    }

    fn handle_removal(&mut self, path: &Path, event: &mut FileReloadEvent) {
        match path.file_name().and_then(OsStr::to_str) {
            Some(RULES_FILE_NAME) => {
                event
                    .warnings
                    .push(format!("{RULES_FILE_NAME} removed; keeping LKG policy"));
            }
            Some(IP_TAG_V4_FILE_NAME) if !self.prev_ip_tags.is_empty() => {
                let deletes = self.prev_ip_tags.keys().copied().collect();
                self.prev_ip_tags.clear();
                event.ip_tag_v4 = Some((Vec::new(), deletes));
            }
            Some(STAGE0_DENY_FILE_NAME) if !self.prev_deny_cidrs.is_empty() => {
                let deletes = self.prev_deny_cidrs.iter().cloned().collect();
                self.prev_deny_cidrs.clear();
                event.stage0_deny = Some((Vec::new(), deletes));
            }
            _ => {}
        }
    }
}

/// Parses and compiles a `rules.conf` file into a [`ParsedRulesFile`].
///
/// Format:
/// - Blank lines and `#` comments are ignored.
/// - `@evict_existing true|false` toggles existing-flow eviction on reload (default `false`).
/// - `@default_action allow|drop|shadow` sets the unmatched-flow fallback action (default `allow`).
/// - Rule lines: `<priority:u32> <id> <allow|drop|shadow> <enforce|shadow> <protos> <ports> [cel_expr...]`
///
/// # Errors
/// Returns an error if any directive, field, port range, protocol, duplicate rule ID, or CEL
/// expression is invalid.
pub fn parse_rules_file(contents: &str) -> Result<ParsedRulesFile, String> {
    let mut evict_existing: Option<bool> = None;
    let mut default_action: Option<RuleAction> = None;
    let mut specs = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('@') {
            parse_directive(line, line_no, &mut evict_existing, &mut default_action)?;
            continue;
        }

        let (tokens, cel_expr) = split_rule_tokens(line, line_no)?;
        let priority = parse_strict_u32(tokens[0])
            .map_err(|err| format!("line {line_no}: invalid priority '{}': {err}", tokens[0]))?;
        let id = tokens[1];
        if !seen_ids.insert(id) {
            return Err(format!("line {line_no}: duplicate rule id '{id}'"));
        }
        let action = parse_action(tokens[2], line_no)?;
        let mode = parse_mode(tokens[3], line_no)?;
        let ip_protos = parse_protos(tokens[4], line_no)?;
        let dst_ports = parse_ports(tokens[5], line_no)?;

        specs.push(RuleSpec {
            priority,
            id: id.to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos,
            dst_ports,
            cel_expr: cel_expr.to_owned(),
            action,
            mode,
            max_packets: DEFAULT_MAX_PACKETS,
            max_bytes: DEFAULT_MAX_BYTES,
        });
    }

    let evict_existing = evict_existing.unwrap_or(false);
    let default_action = default_action.unwrap_or(RuleAction::Allow);
    let snapshot = PolicyCompiler::compile(&specs, default_action)
        .map_err(|err| format!("policy compile error: {err}"))?;
    Ok(ParsedRulesFile {
        evict_existing,
        default_action,
        snapshot,
    })
}

/// Parses an `ip_tag_v4.list` file into a map of IPv4 octets to non-zero `u32` tags.
///
/// Blank lines and `#` comments are ignored. Each entry is `<ipv4>` (default tag `1`) or
/// `<ipv4> <tag:u32>`.
///
/// # Errors
/// Returns an error if any line has an invalid IPv4 address, invalid or zero tag, or extra tokens.
pub fn parse_ip_tag_v4_file(contents: &str) -> Result<BTreeMap<[u8; 4], u32>, String> {
    let mut entries = BTreeMap::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let ip_str = parts
            .next()
            .ok_or_else(|| format!("line {line_no}: missing IPv4 address"))?;
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|err| format!("line {line_no}: invalid IPv4 address '{ip_str}': {err}"))?;
        let tag = if let Some(tag_str) = parts.next() {
            let parsed = parse_strict_u32(tag_str)
                .map_err(|err| format!("line {line_no}: invalid tag '{tag_str}': {err}"))?;
            if parsed == 0 {
                return Err(format!("line {line_no}: tag must be non-zero"));
            }
            parsed
        } else {
            DEFAULT_IP_TAG
        };
        if let Some(extra) = parts.next() {
            return Err(format!("line {line_no}: unexpected extra token '{extra}'"));
        }
        entries.insert(ip.octets(), tag);
    }
    Ok(entries)
}

/// Parses a `stage0_deny.list` file into canonical masked `"<net>/<plen>"` CIDR strings.
///
/// Blank lines and `#` comments are ignored. Host bits are masked to zero for both IPv4 and IPv6.
///
/// # Errors
/// Returns an error if any line fails [`parse_cidr`].
pub fn parse_cidr_list_file(contents: &str) -> Result<BTreeSet<String>, String> {
    let mut cidrs = BTreeSet::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (addr, plen) = parse_cidr(line)
            .map_err(|err| format!("line {line_no}: invalid CIDR '{line}': {err}"))?;
        let canonical = match addr {
            IpAddr::V4(v4) => {
                let mask = if plen == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - plen)
                };
                format!("{}/{plen}", Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                let mask = if plen == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - plen)
                };
                format!("{}/{plen}", Ipv6Addr::from(u128::from(v6) & mask))
            }
        };
        cidrs.insert(canonical);
    }
    Ok(cidrs)
}

fn parse_directive(
    line: &str,
    line_no: usize,
    evict_existing: &mut Option<bool>,
    default_action: &mut Option<RuleAction>,
) -> Result<(), String> {
    let mut parts = line.split_whitespace();
    let name = parts.next().unwrap_or_default();
    let val = parts
        .next()
        .ok_or_else(|| format!("line {line_no}: missing value for {name}"))?;
    if let Some(extra) = parts.next() {
        return Err(format!(
            "line {line_no}: unexpected extra token '{extra}' in {name} directive"
        ));
    }
    match name {
        "@evict_existing" => {
            if evict_existing.is_some() {
                return Err(format!(
                    "line {line_no}: duplicate @evict_existing directive"
                ));
            }
            let parsed = match val {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(format!(
                        "line {line_no}: invalid @evict_existing value '{val}', expected 'true' or 'false'"
                    ));
                }
            };
            *evict_existing = Some(parsed);
            Ok(())
        }
        "@default_action" => {
            if default_action.is_some() {
                return Err(format!(
                    "line {line_no}: duplicate @default_action directive"
                ));
            }
            *default_action = Some(parse_action(val, line_no)?);
            Ok(())
        }
        _ => Err(format!("line {line_no}: unknown directive '{name}'")),
    }
}

fn split_rule_tokens(line: &str, line_no: usize) -> Result<([&str; 6], &str), String> {
    let mut tokens = [""; 6];
    let mut cursor = 0usize;
    for (slot_idx, slot) in tokens.iter_mut().enumerate() {
        let rest = &line[cursor..];
        let Some((rel_start, _)) = rest.char_indices().find(|(_, ch)| !ch.is_whitespace()) else {
            return Err(format!(
                "line {line_no}: expected 6 fields before optional CEL expression (got {slot_idx})"
            ));
        };
        let start = cursor + rel_start;
        let after_start = &line[start..];
        let end = after_start
            .char_indices()
            .find(|(_, ch)| ch.is_whitespace())
            .map_or(line.len(), |(rel_end, _)| start + rel_end);
        *slot = &line[start..end];
        cursor = end;
    }
    let cel_expr = line[cursor..].trim_start();
    Ok((tokens, cel_expr))
}

fn parse_action(raw: &str, line_no: usize) -> Result<RuleAction, String> {
    match raw {
        "allow" => Ok(RuleAction::Allow),
        "drop" => Ok(RuleAction::Drop),
        "shadow" => Ok(RuleAction::ShadowLog),
        _ => Err(format!(
            "line {line_no}: invalid action '{raw}', expected allow|drop|shadow"
        )),
    }
}

fn parse_mode(raw: &str, line_no: usize) -> Result<RuleMode, String> {
    match raw {
        "enforce" => Ok(RuleMode::Enforce),
        "shadow" => Ok(RuleMode::Shadow),
        _ => Err(format!(
            "line {line_no}: invalid mode '{raw}', expected enforce|shadow"
        )),
    }
}

fn parse_protos(raw: &str, line_no: usize) -> Result<Vec<u8>, String> {
    if raw == "any" {
        return Ok(Vec::new());
    }
    let mut protos = Vec::new();
    for item in raw.split(',') {
        let proto = match item {
            "tcp" => 6,
            "udp" => 17,
            "icmp" => 1,
            "icmpv6" => 58,
            "ipip" => 4,
            "ip6ip" | "ipv6_encap" => 41,
            "gre" => 47,
            "esp" => 50,
            "" => return Err(format!("line {line_no}: empty protocol in '{raw}'")),
            _ => parse_strict_u8(item)
                .map_err(|err| format!("line {line_no}: invalid protocol '{item}': {err}"))?,
        };
        protos.push(proto);
    }
    Ok(protos)
}

fn parse_ports(raw: &str, line_no: usize) -> Result<Vec<(u16, u16)>, String> {
    if raw == "any" {
        return Ok(Vec::new());
    }
    let mut ports = Vec::new();
    for item in raw.split(',') {
        if item.is_empty() {
            return Err(format!("line {line_no}: empty port entry in '{raw}'"));
        }
        if let Some((start_s, end_s)) = item.split_once('-') {
            let start = parse_strict_u16(start_s)
                .map_err(|err| format!("line {line_no}: invalid port start '{start_s}': {err}"))?;
            let end = parse_strict_u16(end_s)
                .map_err(|err| format!("line {line_no}: invalid port end '{end_s}': {err}"))?;
            if start > end {
                return Err(format!("line {line_no}: inverted port range '{item}'"));
            }
            ports.push((start, end));
        } else {
            let port = parse_strict_u16(item)
                .map_err(|err| format!("line {line_no}: invalid port '{item}': {err}"))?;
            ports.push((port, port));
        }
    }
    Ok(ports)
}

fn parse_strict_u8(raw: &str) -> Result<u8, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected unsigned integer".to_owned());
    }
    raw.parse::<u8>().map_err(|err| err.to_string())
}

fn parse_strict_u16(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected unsigned integer".to_owned());
    }
    raw.parse::<u16>().map_err(|err| err.to_string())
}

fn parse_strict_u32(raw: &str) -> Result<u32, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected unsigned integer".to_owned());
    }
    raw.parse::<u32>().map_err(|err| err.to_string())
}
