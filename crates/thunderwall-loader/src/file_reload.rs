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
use std::net::Ipv4Addr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thunderwall_api::Stage0Patch;

use thunderwall_api::{DirSnapshot, FileWatchConfig};
use thunderwall_policy::{
    IpCidr, PolicyCompiler, PolicySnapshot, PortRange, RuleAction, RuleMode, RuleSpec,
};

const RULES_FILE_NAME: &str = "rules.conf";
const IP_TAG_V4_FILE_NAME: &str = "ip_tag_v4.list";
const STAGE0_DENY_FILE_NAME: &str = "stage0_deny.list";
const DEFAULT_MAX_PACKETS: u32 = 16;
const DEFAULT_MAX_BYTES: u32 = 16_384;

/// Parsed contents of `rules.conf` ready for atomic swap onto the L1 pipeline.
#[derive(Clone, Debug)]
pub struct ParsedRulesFile {
    pub evict_existing: bool,
    pub default_action: RuleAction,
    pub snapshot: PolicySnapshot,
}

/// Incremental changes produced by a single [`DirReloader::poll`] tick.
#[derive(Clone, Debug, Default)]
pub struct FileReloadEvent {
    pub rules: Option<ParsedRulesFile>,
    pub datasets: Vec<Stage0Patch>,
    pub warnings: Vec<String>,
}

impl FileReloadEvent {
    /// Returns `true` when no tracked rules or dataset updates are present.
    pub fn is_empty(&self) -> bool {
        self.rules.is_none() && self.datasets.is_empty()
    }
}

/// Acknowledge each file separately. A failed map update must never replay
/// an already committed policy, or lose the keys that may need repair.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReloadAck {
    pub rules: bool,
    pub ip_tag_v4: bool,
    pub stage0_deny: bool,
}

/// Ties an acknowledgement to exactly one poll. Dropping the handle without
/// acknowledging leaves all changes pending for the next poll.
#[derive(Debug)]
#[must_use]
pub struct PendingReload<'a>(&'a mut DirReloader);

impl PendingReload<'_> {
    pub fn event(&self) -> &FileReloadEvent {
        &self.0.pending
    }

    /// Returns true when all pending changes have been applied.
    pub fn acknowledge(self, applied: ReloadAck) -> bool {
        let r = self.0;
        if applied.rules {
            r.pending.rules = None;
        }
        r.pending.datasets.retain(|patch| match patch {
            Stage0Patch::IpTagV4 { upserts, deletes } if applied.ip_tag_v4 => {
                r.prev_ip_tags.extend(upserts.iter().copied());
                for key in deletes {
                    r.prev_ip_tags.remove(key);
                }
                false
            }
            Stage0Patch::Deny { upserts, deletes } if applied.stage0_deny => {
                r.prev_deny_cidrs.extend(upserts.iter().copied());
                for key in deletes {
                    r.prev_deny_cidrs.remove(key);
                }
                false
            }
            _ => true,
        });
        r.pending.is_empty()
    }
}

/// Stateful directory reloader tracking `rules.conf`, `ip_tag_v4.list`, and `stage0_deny.list`.
#[derive(Debug)]
pub struct DirReloader {
    watch_cfg: FileWatchConfig,
    snapshot: DirSnapshot,
    pending: FileReloadEvent,
    prev_ip_tags: BTreeMap<[u8; 4], NonZeroU32>,
    prev_deny_cidrs: BTreeSet<IpCidr>,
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
            pending: FileReloadEvent::default(),
            prev_ip_tags: BTreeMap::new(),
            prev_deny_cidrs: BTreeSet::new(),
        })
    }

    /// Returns the configured polling interval.
    pub const fn poll_interval(&self) -> Duration {
        self.watch_cfg.poll_interval
    }

    /// Observing a new fingerprint does not advance the applied baseline.
    /// Unacknowledged deltas are retried even if the directory did not change.
    ///
    /// # Errors
    /// Returns an I/O error if capturing the directory snapshot fails.
    pub fn poll(&mut self) -> io::Result<Option<PendingReload<'_>>> {
        let next = DirSnapshot::capture_matching(&self.watch_cfg, |name| {
            matches!(
                name.to_str(),
                Some(RULES_FILE_NAME | IP_TAG_V4_FILE_NAME | STAGE0_DENY_FILE_NAME)
            )
        })?;
        let diff = self.snapshot.diff(&next);
        self.snapshot = next;
        self.pending.warnings.clear();
        for path in diff.added.iter().chain(&diff.modified) {
            self.handle_upsert(path);
        }
        for path in &diff.removed {
            match path.file_name().and_then(OsStr::to_str) {
                Some(RULES_FILE_NAME) => {
                    self.pending.rules = None;
                    self.pending
                        .warnings
                        .push(format!("{RULES_FILE_NAME} removed; keeping LKG policy"));
                }
                Some(IP_TAG_V4_FILE_NAME) => self.plan_tags(&BTreeMap::new()),
                Some(STAGE0_DENY_FILE_NAME) => self.plan_deny(&BTreeSet::new()),
                _ => {}
            }
        }
        if self.pending.is_empty() && self.pending.warnings.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PendingReload(self)))
        }
    }

    fn handle_upsert(&mut self, path: &Path) {
        let Some(name) = path.file_name().and_then(OsStr::to_str) else {
            return;
        };
        let contents =
            fs::read_to_string(path).map_err(|err| format!("failed to read {name}: {err}"));
        let result = match name {
            RULES_FILE_NAME => {
                self.pending.rules = None;
                contents
                    .and_then(|text| parse_rules_file(&text))
                    .map(|parsed| self.pending.rules = Some(parsed))
            }
            IP_TAG_V4_FILE_NAME => contents
                .and_then(|text| parse_ip_tag_v4_file(&text))
                .map(|new| self.plan_tags(&new)),
            STAGE0_DENY_FILE_NAME => contents
                .and_then(|text| parse_cidr_list_file(&text))
                .map(|new| self.plan_deny(&new)),
            _ => return,
        };
        if let Err(err) = result {
            // An invalid replacement must not install an older uncommitted
            // version. Restore any keys that a partial map write may have touched.
            match name {
                IP_TAG_V4_FILE_NAME
                    if self
                        .pending
                        .datasets
                        .iter()
                        .any(|p| matches!(p, Stage0Patch::IpTagV4 { .. })) =>
                {
                    self.plan_tags(&self.prev_ip_tags.clone());
                }
                STAGE0_DENY_FILE_NAME
                    if self
                        .pending
                        .datasets
                        .iter()
                        .any(|p| matches!(p, Stage0Patch::Deny { .. })) =>
                {
                    self.plan_deny(&self.prev_deny_cidrs.clone());
                }
                _ => {}
            }
            let keep = if name == RULES_FILE_NAME {
                "policy"
            } else {
                "entries"
            };
            self.pending
                .warnings
                .push(format!("{name}: {err}; keeping LKG {keep}"));
        }
    }

    fn plan_tags(&mut self, next: &BTreeMap<[u8; 4], NonZeroU32>) {
        let mut dirty = BTreeSet::new();
        self.pending.datasets.retain(|patch| {
            if let Stage0Patch::IpTagV4 { upserts, deletes } = patch {
                dirty.extend(upserts.iter().map(|&(ip, _)| ip));
                dirty.extend(deletes.iter().copied());
                false
            } else {
                true
            }
        });
        dirty.extend(
            next.iter()
                .filter(|&(ip, tag)| self.prev_ip_tags.get(ip) != Some(tag))
                .map(|(&ip, _)| ip),
        );
        dirty.extend(
            self.prev_ip_tags
                .keys()
                .filter(|ip| !next.contains_key(*ip))
                .copied(),
        );
        if !dirty.is_empty() {
            let (mut upserts, mut deletes) = (Vec::new(), Vec::new());
            for ip in dirty {
                if let Some(&tag) = next.get(&ip) {
                    upserts.push((ip, tag));
                } else {
                    deletes.push(ip);
                }
            }
            self.pending
                .datasets
                .push(Stage0Patch::IpTagV4 { upserts, deletes });
        }
    }

    fn plan_deny(&mut self, next: &BTreeSet<IpCidr>) {
        let mut dirty = BTreeSet::new();
        self.pending.datasets.retain(|patch| {
            if let Stage0Patch::Deny { upserts, deletes } = patch {
                dirty.extend(upserts.iter().copied());
                dirty.extend(deletes.iter().copied());
                false
            } else {
                true
            }
        });
        dirty.extend(self.prev_deny_cidrs.symmetric_difference(next).copied());
        if !dirty.is_empty() {
            let (upserts, deletes) = dirty.into_iter().partition(|cidr| next.contains(cidr));
            self.pending
                .datasets
                .push(Stage0Patch::Deny { upserts, deletes });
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
        let priority = parse_strict_uint::<u32>(tokens[0])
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
pub fn parse_ip_tag_v4_file(contents: &str) -> Result<BTreeMap<[u8; 4], NonZeroU32>, String> {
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
            let parsed = parse_strict_uint::<u32>(tag_str)
                .map_err(|err| format!("line {line_no}: invalid tag '{tag_str}': {err}"))?;
            NonZeroU32::new(parsed)
                .ok_or_else(|| format!("line {line_no}: tag must be non-zero"))?
        } else {
            NonZeroU32::MIN
        };
        if let Some(extra) = parts.next() {
            return Err(format!("line {line_no}: unexpected extra token '{extra}'"));
        }
        entries.insert(ip.octets(), tag);
    }
    Ok(entries)
}

/// Parses a `stage0_deny.list` file into canonical IPv4/IPv6 prefixes.
///
/// Blank lines and `#` comments are ignored. Host bits are masked to zero for both IPv4 and IPv6.
///
/// # Errors
/// Returns an error if any line fails [`IpCidr::parse`].
pub fn parse_cidr_list_file(contents: &str) -> Result<BTreeSet<IpCidr>, String> {
    let mut cidrs = BTreeSet::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let canonical = IpCidr::parse(line)
            .map_err(|err| format!("line {line_no}: invalid CIDR '{line}': {err}"))?;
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
            _ => parse_strict_uint::<u8>(item)
                .map_err(|err| format!("line {line_no}: invalid protocol '{item}': {err}"))?,
        };
        protos.push(proto);
    }
    Ok(protos)
}

fn parse_ports(raw: &str, line_no: usize) -> Result<Vec<PortRange>, String> {
    if raw == "any" {
        return Ok(Vec::new());
    }
    let mut ports = Vec::new();
    for item in raw.split(',') {
        if item.is_empty() {
            return Err(format!("line {line_no}: empty port entry in '{raw}'"));
        }
        if let Some((start_s, end_s)) = item.split_once('-') {
            let start = parse_strict_uint::<u16>(start_s)
                .map_err(|err| format!("line {line_no}: invalid port start '{start_s}': {err}"))?;
            let end = parse_strict_uint::<u16>(end_s)
                .map_err(|err| format!("line {line_no}: invalid port end '{end_s}': {err}"))?;
            let range = PortRange::new(start, end)
                .ok_or_else(|| format!("line {line_no}: inverted port range '{item}'"))?;
            ports.push(range);
        } else {
            let port = parse_strict_uint::<u16>(item)
                .map_err(|err| format!("line {line_no}: invalid port '{item}': {err}"))?;
            ports.push(PortRange::single(port));
        }
    }
    Ok(ports)
}

fn parse_strict_uint<T>(raw: &str) -> Result<T, String>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected unsigned integer".to_owned());
    }
    raw.parse::<T>().map_err(|err| err.to_string())
}
