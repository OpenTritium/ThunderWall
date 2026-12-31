//! `nftables` two-chain `ct mark` elephant-flow offload renderer, manager, and sysctl guards.
//!
//! Used by single-interface `host` and `side-router` (`NFQUEUE`) modes so decided flows bypass
//! userspace inside the kernel while traversing `nf_conntrack` and `MASQUERADE` symmetrically.

use std::fmt::{self, Write as _};
use std::io::Write as _;
use std::num::{NonZeroU16, NonZeroU32};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use thunderwall_common::{FailMode, MAX_QUEUES_PER_PORT};

/// Base `ct mark` / `meta mark` value for allowed offloaded flows (low 24 bits hold generation).
pub const NFQ_MARK_ALLOW_BASE: u32 = 0xA000_0000;
/// `ct mark` / `meta mark` value for silently dropped offloaded flows.
pub const NFQ_MARK_BLOCK: u32 = 0xB000_0000;
/// Transient `meta mark` value requesting TCP RST rejection before committing `NFQ_MARK_BLOCK`.
pub const NFQ_MARK_BLOCK_RST: u32 = 0xB000_0001;

const ALLOW_GEN_MASK: u32 = 0x00FF_FFFF;

/// Validated `nftables` table identifier (`1..=63`, starts with ASCII letter or `'_'`,
/// remaining characters in `[a-zA-Z0-9_-]`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NftTableName(String);

impl NftTableName {
    /// Parses and validates an `nftables` table name against safe identifier characters.
    ///
    /// # Errors
    /// Returns an error if `name` is empty, longer than 63 bytes, or contains disallowed characters.
    pub fn parse(name: &str) -> Result<Self, String> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(format!(
                "invalid nftables table name '{name}': length must be in 1..=63"
            ));
        }
        if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
            return Err(format!(
                "invalid nftables table name '{name}': must start with ASCII letter or '_'"
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        {
            return Err(format!(
                "invalid nftables table name '{name}': allowed characters are [a-zA-Z0-9_-]"
            ));
        }
        Ok(Self(name.to_owned()))
    }

    /// Returns the validated table name slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NftTableName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Linux network interface name (`1..=15`, characters in `[a-zA-Z0-9_.:-]`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IfaceName(String);

impl IfaceName {
    /// Parses and validates a Linux network interface name before interpolating into `nft` scripts
    /// or syscall paths.
    ///
    /// # Errors
    /// Returns an error if `iface` is empty, exceeds `IFNAMSIZ - 1`, or contains unsafe characters.
    pub fn parse(iface: &str) -> Result<Self, String> {
        let bytes = iface.as_bytes();
        if bytes.is_empty() || bytes.len() > 15 {
            return Err(format!(
                "invalid interface name '{iface}': length must be in 1..=15"
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b':' | b'-'))
        {
            return Err(format!(
                "invalid interface name '{iface}': allowed characters are [a-zA-Z0-9_.:-]"
            ));
        }
        Ok(Self(iface.to_owned()))
    }

    /// Returns the validated interface name slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IfaceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Linux network interface name guaranteed not to be loopback (`"lo"`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NonLoopbackIface(IfaceName);

impl NonLoopbackIface {
    /// Parses and validates a non-loopback network interface name for `NFQUEUE` modes.
    ///
    /// # Errors
    /// Returns an error if `iface` fails [`IfaceName::parse`] or equals `"lo"`.
    pub fn parse(iface: &str) -> Result<Self, String> {
        let parsed = IfaceName::parse(iface)?;
        if parsed.as_str() == "lo" {
            return Err(
                "--iface cannot be loopback 'lo' (host mode already bypasses 'lo' unconditionally; omit --iface to inspect all non-loopback interfaces)"
                    .to_owned(),
            );
        }
        Ok(Self(parsed))
    }

    /// Returns the inner validated [`IfaceName`].
    #[inline]
    pub fn as_iface(&self) -> &IfaceName {
        &self.0
    }

    /// Returns the validated interface name slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for NonLoopbackIface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Validated worker/queue count in `1..=MAX_QUEUES_PER_PORT`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QueueCount(NonZeroU32);

impl QueueCount {
    /// Single queue (`1`).
    pub const ONE: Self = Self(NonZeroU32::MIN);

    /// Validates that `queues` lies within `1..=MAX_QUEUES_PER_PORT`.
    ///
    /// # Errors
    /// Returns an error if `queues` is `0` or exceeds [`MAX_QUEUES_PER_PORT`].
    pub fn new(queues: u32) -> Result<Self, String> {
        let Some(nz) = NonZeroU32::new(queues) else {
            return Err(format!("--queues must be in 1..={MAX_QUEUES_PER_PORT}"));
        };
        if queues > MAX_QUEUES_PER_PORT {
            return Err(format!("--queues must be in 1..={MAX_QUEUES_PER_PORT}"));
        }
        Ok(Self(nz))
    }

    /// Returns the validated queue count.
    #[inline]
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// Returns the inner [`NonZeroU32`].
    #[inline]
    pub const fn as_non_zero(self) -> NonZeroU32 {
        self.0
    }
}

impl Default for QueueCount {
    fn default() -> Self {
        Self::ONE
    }
}

impl fmt::Display for QueueCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Validated contiguous `NFQUEUE` range `[base, base + queues)` fitting in `0..=65535`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NfqueueRange {
    base: u16,
    queues: QueueCount,
}

impl NfqueueRange {
    /// Constructs a validated `NFQUEUE` range ensuring `base + queues <= 65_536`.
    ///
    /// # Errors
    /// Returns an error if the range exceeds maximum queue ID `65535`.
    pub fn new(base: u16, queues: QueueCount) -> Result<Self, String> {
        let end = u32::from(base) + queues.get();
        if end > 65_536 {
            return Err(format!(
                "NFQUEUE range {base}..{end} exceeds maximum queue id 65535"
            ));
        }
        Ok(Self { base, queues })
    }

    /// Returns the starting queue ID.
    #[inline]
    pub const fn base(self) -> u16 {
        self.base
    }

    /// Returns the number of queues in this range.
    #[inline]
    pub const fn queues(self) -> QueueCount {
        self.queues
    }

    /// Returns the queue number for zero-based worker `offset`, or `None` if out of range.
    #[inline]
    pub fn queue_num(self, offset: u32) -> Option<u16> {
        if offset < self.queues.get() {
            u16::try_from(u32::from(self.base) + offset).ok()
        } else {
            None
        }
    }
}

/// Non-zero 24-bit allow-mark policy generation in `1..=0x00FF_FFFF`.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AllowGen(NonZeroU32);

impl AllowGen {
    /// Initial generation (`1`).
    pub const INITIAL: Self = Self(NonZeroU32::MIN);

    /// Wraps `raw` if it lies within `1..=0x00FF_FFFF`.
    #[inline]
    pub const fn new(raw: u32) -> Option<Self> {
        if raw > ALLOW_GEN_MASK {
            return None;
        }
        let Some(nz) = NonZeroU32::new(raw) else {
            return None;
        };
        Some(Self(nz))
    }

    /// Advances to the next generation within `1..=0x00FF_FFFF`, wrapping past `0x00FF_FFFF` to `1`.
    #[inline]
    #[must_use]
    pub const fn next(self) -> Self {
        let next = (self.0.get() + 1) & ALLOW_GEN_MASK;
        match NonZeroU32::new(next) {
            Some(nz) => Self(nz),
            None => Self::INITIAL,
        }
    }

    /// Returns the raw generation value (`1..=0x00FF_FFFF`).
    #[inline]
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// Returns the full `ct mark` / `meta mark` encoding this generation.
    #[inline]
    pub const fn mark(self) -> u32 {
        NFQ_MARK_ALLOW_BASE | self.0.get()
    }
}

impl Default for AllowGen {
    fn default() -> Self {
        Self::INITIAL
    }
}

impl fmt::Display for AllowGen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Lock-free atomic cell holding a validated [`AllowGen`].
#[derive(Debug)]
pub struct AtomicAllowGen(AtomicU32);

impl AtomicAllowGen {
    /// Creates an atomic generation counter initialized to `initial`.
    #[inline]
    pub const fn new(initial: AllowGen) -> Self {
        Self(AtomicU32::new(initial.get()))
    }

    /// Loads the current generation with relaxed ordering.
    #[inline]
    pub fn load(&self) -> AllowGen {
        AllowGen::new(self.0.load(Ordering::Relaxed)).unwrap_or(AllowGen::INITIAL)
    }

    /// Atomically advances the generation and returns the newly stored value.
    pub fn advance(&self) -> AllowGen {
        let mut current = self.0.load(Ordering::Relaxed);
        loop {
            let next = AllowGen::new(current).unwrap_or(AllowGen::INITIAL).next();
            match self.0.compare_exchange_weak(
                current,
                next.get(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => current = actual,
            }
        }
    }
}

/// Deployment topology rendered into the `inet` `nftables` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NftMode {
    Host {
        iface: Option<NonLoopbackIface>,
        mgmt_tcp_ports: Vec<NonZeroU16>,
    },
    SideRouter {
        iface: NonLoopbackIface,
        snat_ipv4: bool,
    },
}

/// Pre-validated parameters for [`render_nft_ruleset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NftRenderConfig {
    pub table_name: NftTableName,
    pub mode: NftMode,
    pub queue_range: NfqueueRange,
    pub fail_mode: FailMode,
    pub allow_gen: AllowGen,
}

fn format_queue_stmt(queue_range: NfqueueRange, fail_mode: FailMode) -> String {
    let bypass = match fail_mode {
        FailMode::Open => "flags bypass ",
        FailMode::Closed => "",
    };
    let base = queue_range.base();
    let queues = queue_range.queues().get();
    if queues == 1 {
        format!("queue {bypass}to {base}")
    } else {
        format!("queue {bypass}to symhash mod {queues} offset {base}")
    }
}

fn write_commit_chain(out: &mut String, chain_name: &str, hook: &str, a_mark: u32) {
    let _ = writeln!(out, "    chain {chain_name} {{");
    let _ = writeln!(
        out,
        "        type filter hook {hook} priority 5; policy accept;"
    );
    let _ = writeln!(
        out,
        "        meta mark 0x{NFQ_MARK_BLOCK:08x} ct mark set 0x{NFQ_MARK_BLOCK:08x} meta mark set 0 drop"
    );
    let _ = writeln!(
        out,
        "        meta mark 0x{NFQ_MARK_BLOCK_RST:08x} ct mark set 0x{NFQ_MARK_BLOCK:08x} meta mark set 0 meta l4proto tcp reject with tcp reset"
    );
    let _ = writeln!(
        out,
        "        meta mark 0x{NFQ_MARK_BLOCK_RST:08x} ct mark set 0x{NFQ_MARK_BLOCK:08x} meta mark set 0 drop"
    );
    let _ = writeln!(
        out,
        "        meta mark 0x{a_mark:08x} ct mark set 0x{a_mark:08x} meta mark set 0 accept"
    );
    let _ = writeln!(out, "    }}");
}

fn write_host_chains(
    out: &mut String,
    iface: Option<&NonLoopbackIface>,
    mgmt_tcp_ports: &[NonZeroU16],
    a_mark: u32,
    queue_stmt: &str,
) {
    let mut ports: Vec<u16> = mgmt_tcp_ports.iter().map(|p| p.get()).collect();
    ports.sort_unstable();
    ports.dedup();

    for (chain, hook, if_kw, port_kw) in [
        ("input_inspect", "input", "iifname", "dport"),
        ("output_inspect", "output", "oifname", "sport"),
    ] {
        let _ = writeln!(out, "    chain {chain} {{");
        let _ = writeln!(
            out,
            "        type filter hook {hook} priority 0; policy accept;"
        );
        let _ = writeln!(out, "        {if_kw} \"lo\" accept");
        if let Some(ifname) = iface {
            let _ = writeln!(out, "        {if_kw} != \"{ifname}\" accept");
        }
        let _ = writeln!(
            out,
            "        meta l4proto ipv6-icmp icmpv6 type {{ nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept"
        );
        let _ = writeln!(out, "        udp sport 67-68 udp dport 67-68 accept");
        for port in &ports {
            let _ = writeln!(out, "        tcp {port_kw} {port} accept");
        }
        let _ = writeln!(out, "        ct mark 0x{NFQ_MARK_BLOCK:08x} drop");
        let _ = writeln!(out, "        ct mark 0x{a_mark:08x} accept");
        let _ = writeln!(out, "        {queue_stmt}");
        let _ = writeln!(out, "    }}");
        let commit_name = if hook == "input" {
            "input_commit"
        } else {
            "output_commit"
        };
        write_commit_chain(out, commit_name, hook, a_mark);
    }
}

fn write_side_router_chains(
    out: &mut String,
    iface: &NonLoopbackIface,
    snat_ipv4: bool,
    a_mark: u32,
    queue_stmt: &str,
) {
    let _ = writeln!(out, "    chain forward_inspect {{");
    let _ = writeln!(
        out,
        "        type filter hook forward priority 0; policy accept;"
    );
    let _ = writeln!(
        out,
        "        iifname != \"{iface}\" oifname != \"{iface}\" accept"
    );
    let _ = writeln!(out, "        ct mark 0x{NFQ_MARK_BLOCK:08x} drop");
    let _ = writeln!(out, "        ct mark 0x{a_mark:08x} accept");
    let _ = writeln!(out, "        {queue_stmt}");
    let _ = writeln!(out, "    }}");
    write_commit_chain(out, "forward_commit", "forward", a_mark);

    if snat_ipv4 {
        let _ = writeln!(out, "    chain postrouting_nat {{");
        let _ = writeln!(
            out,
            "        type nat hook postrouting priority 100; policy accept;"
        );
        let _ = writeln!(
            out,
            "        oifname \"{iface}\" meta nfproto ipv4 masquerade"
        );
        let _ = writeln!(out, "    }}");
    }
}

/// Renders an idempotent atomic `nft -f -` script implementing two-chain `ct mark` offload.
pub fn render_nft_ruleset(cfg: &NftRenderConfig) -> String {
    let queue_stmt = format_queue_stmt(cfg.queue_range, cfg.fail_mode);
    let a_mark = cfg.allow_gen.mark();

    let mut out = String::new();
    let _ = writeln!(out, "add table inet {}", cfg.table_name);
    let _ = writeln!(out, "flush table inet {}", cfg.table_name);
    let _ = writeln!(out, "table inet {} {{", cfg.table_name);

    match &cfg.mode {
        NftMode::Host {
            iface,
            mgmt_tcp_ports,
        } => {
            write_host_chains(
                &mut out,
                iface.as_ref(),
                mgmt_tcp_ports,
                a_mark,
                &queue_stmt,
            );
        }
        NftMode::SideRouter { iface, snat_ipv4 } => {
            write_side_router_chains(&mut out, iface, *snat_ipv4, a_mark, &queue_stmt);
        }
    }

    let _ = writeln!(out, "}}");
    out
}

const NFT_BIN_CANDIDATES: &[&str] = &["nft", "/usr/sbin/nft", "/sbin/nft"];

fn spawn_nft_cmd(args: &[&str], pipe_stdin: bool) -> Result<std::process::Child, String> {
    let mut last_err = None;
    for bin in NFT_BIN_CANDIDATES {
        let mut cmd = Command::new(bin);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if pipe_stdin {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => last_err = Some(err),
            Err(err) => return Err(format!("spawn {bin} {}: {err}", args.join(" "))),
        }
    }
    Err(format!(
        "nft binary not found in PATH or /usr/sbin/nft or /sbin/nft ({})",
        last_err.map_or_else(|| "not found".to_owned(), |e| e.to_string())
    ))
}

/// Applies an `nftables` script atomically via `nft -f -` (no shell).
///
/// Falls back to `/usr/sbin/nft` and `/sbin/nft` when `nft` is missing from `PATH`.
///
/// # Errors
/// Returns an error if `nft` cannot be spawned or exits non-zero.
pub fn apply_nft_ruleset(script: &str) -> Result<(), String> {
    let mut child = spawn_nft_cmd(&["-f", "-"], true)?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("write nft script: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("wait for nft: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "nft -f - failed (status {}): {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(())
}

/// Deletes `table inet <table_name>` via `nft delete table inet <table_name>`.
///
/// Falls back to `/usr/sbin/nft` and `/sbin/nft` when `nft` is missing from `PATH`.
///
/// # Errors
/// Returns an error if `nft` fails to spawn or deletion fails.
pub fn delete_nft_table(table_name: &NftTableName) -> Result<(), String> {
    let child = spawn_nft_cmd(&["delete", "table", "inet", table_name.as_str()], false)?;
    let output = child
        .wait_with_output()
        .map_err(|e| format!("wait for nft delete table: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "nft delete table inet {table_name} failed (status {}): {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(())
}

fn read_sysctl_u32(path: &Path) -> Result<u32, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("read sysctl {}: {e}", path.display()))?;
    raw.trim()
        .parse::<u32>()
        .map_err(|e| format!("parse sysctl {} ('{}'): {e}", path.display(), raw.trim()))
}

/// Validates required `side-router` sysctls beneath `proc_sys_net` (e.g. `/proc/sys/net`).
///
/// Returns non-fatal warnings (such as strict `rp_filter=1`) when hard prerequisites pass.
///
/// # Errors
/// Returns an error if a required sysctl cannot be read, `ipv4/ip_forward != 1`, or
/// `send_redirects != 0` on `all` or `<iface>`.
pub fn check_side_router_sysctls_in(
    proc_sys_net: &Path,
    iface: &NonLoopbackIface,
) -> Result<Vec<String>, String> {
    let ip_forward = read_sysctl_u32(&proc_sys_net.join("ipv4/ip_forward"))?;
    if ip_forward != 1 {
        return Err(format!(
            "side-router requires net.ipv4.ip_forward=1 (found {ip_forward})"
        ));
    }

    for scope in ["all", iface.as_str()] {
        let path = proc_sys_net.join(format!("ipv4/conf/{scope}/send_redirects"));
        let val = read_sysctl_u32(&path)?;
        if val != 0 {
            return Err(format!(
                "side-router requires net.ipv4.conf.{scope}.send_redirects=0 (found {val}) to prevent ICMP Redirect bypass"
            ));
        }
    }

    let mut warnings = Vec::new();
    for scope in ["all", iface.as_str()] {
        let path = proc_sys_net.join(format!("ipv4/conf/{scope}/rp_filter"));
        if let Ok(val) = read_sysctl_u32(&path)
            && val == 1
        {
            warnings.push(format!(
                "net.ipv4.conf.{scope}.rp_filter=1 (strict) may drop asymmetric traffic; consider 2 (loose) or 0"
            ));
        }
    }
    Ok(warnings)
}

/// Validates live `side-router` sysctls under `/proc/sys/net`.
///
/// # Errors
/// Returns an error if any required sysctl is missing or violates `side-router` invariants.
pub fn check_side_router_sysctls(iface: &NonLoopbackIface) -> Result<Vec<String>, String> {
    check_side_router_sysctls_in(Path::new("/proc/sys/net"), iface)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn allow_gen_and_atomic_wrap_at_24_bits_and_skip_zero() {
        assert_eq!(AllowGen::new(0), None);
        assert_eq!(AllowGen::new(0x0100_0000), None);
        assert_eq!(AllowGen::INITIAL.get(), 1);
        assert_eq!(AllowGen::INITIAL.mark(), 0xA000_0001);
        assert_eq!(AllowGen::new(7).unwrap().mark(), 0xA000_0007);
        assert_eq!(AllowGen::INITIAL.next().get(), 2);
        let max = AllowGen::new(0x00FF_FFFF).unwrap();
        assert_eq!(max.next(), AllowGen::INITIAL);

        let atom = AtomicAllowGen::new(max);
        assert_eq!(atom.load(), max);
        assert_eq!(atom.advance(), AllowGen::INITIAL);
        assert_eq!(atom.load(), AllowGen::INITIAL);
        assert_eq!(atom.advance().get(), 2);
    }

    #[test]
    fn render_host_ruleset_includes_safety_bypasses_ct_mark_and_queue_variants() {
        let cfg = NftRenderConfig {
            table_name: NftTableName::parse("thunderwall").unwrap(),
            mode: NftMode::Host {
                iface: Some(NonLoopbackIface::parse("eth0").unwrap()),
                mgmt_tcp_ports: vec![
                    NonZeroU16::new(2222).unwrap(),
                    NonZeroU16::new(22).unwrap(),
                    NonZeroU16::new(22).unwrap(),
                ],
            },
            queue_range: NfqueueRange::new(10, QueueCount::new(2).unwrap()).unwrap(),
            fail_mode: FailMode::Open,
            allow_gen: AllowGen::new(3).unwrap(),
        };
        let script = render_nft_ruleset(&cfg);
        assert!(script.contains("add table inet thunderwall\nflush table inet thunderwall\n"));
        assert!(script.contains("iifname \"lo\" accept"));
        assert!(script.contains("iifname != \"eth0\" accept"));
        assert!(script.contains("oifname != \"eth0\" accept"));
        assert!(script.contains("nd-neighbor-advert"));
        assert!(script.contains("udp sport 67-68 udp dport 67-68 accept"));
        assert!(script.contains("tcp dport 22 accept"));
        assert!(script.contains("tcp dport 2222 accept"));
        assert!(script.contains("tcp sport 22 accept"));
        assert_eq!(script.matches("tcp dport 22 accept").count(), 1);
        assert!(script.contains("ct mark 0xb0000000 drop"));
        assert!(script.contains("ct mark 0xa0000003 accept"));
        assert!(script.contains("queue flags bypass to symhash mod 2 offset 10"));
        assert!(script.contains("meta mark 0xb0000001 ct mark set 0xb0000000 meta mark set 0 meta l4proto tcp reject with tcp reset"));

        let closed = NftRenderConfig {
            fail_mode: FailMode::Closed,
            queue_range: NfqueueRange::new(10, QueueCount::ONE).unwrap(),
            mode: NftMode::Host {
                iface: None,
                mgmt_tcp_ports: Vec::new(),
            },
            ..cfg
        };
        let closed_script = render_nft_ruleset(&closed);
        assert!(closed_script.contains("queue to 10\n"));
        assert!(!closed_script.contains("flags bypass"));
        assert!(!closed_script.contains("iifname != "));
    }

    #[test]
    fn render_side_router_and_domain_types_reject_invalid_inputs() {
        let eth0 = NonLoopbackIface::parse("eth0").unwrap();
        let with_nat = NftRenderConfig {
            table_name: NftTableName::parse("tw_sr").unwrap(),
            mode: NftMode::SideRouter {
                iface: eth0.clone(),
                snat_ipv4: true,
            },
            queue_range: NfqueueRange::new(0, QueueCount::ONE).unwrap(),
            fail_mode: FailMode::Open,
            allow_gen: AllowGen::INITIAL,
        };
        let nat_script = render_nft_ruleset(&with_nat);
        assert!(nat_script.contains("chain forward_inspect {"));
        assert!(nat_script.contains("iifname != \"eth0\" oifname != \"eth0\" accept"));
        assert!(nat_script.contains("chain forward_commit {"));
        assert!(nat_script.contains("chain postrouting_nat {"));
        assert!(nat_script.contains("oifname \"eth0\" meta nfproto ipv4 masquerade"));

        let no_nat = NftRenderConfig {
            mode: NftMode::SideRouter {
                iface: eth0,
                snat_ipv4: false,
            },
            ..with_nat
        };
        assert!(!render_nft_ruleset(&no_nat).contains("postrouting_nat"));

        // Injection / invalid identifiers / loopback / queue bounds rejected at construction.
        assert!(NftTableName::parse("tw; drop").is_err());
        assert!(NftTableName::parse("1bad").is_err());
        assert!(NftTableName::parse("").is_err());
        assert!(IfaceName::parse("eth0\"; drop").is_err());
        assert!(IfaceName::parse("this_iface_name_is_too_long").is_err());
        assert!(NonLoopbackIface::parse("lo").unwrap_err().contains("'lo'"));
        assert!(QueueCount::new(0).is_err());
        assert!(QueueCount::new(MAX_QUEUES_PER_PORT + 1).is_err());
        assert!(NfqueueRange::new(65_535, QueueCount::new(2).unwrap()).is_err());
        let max_single = NfqueueRange::new(65_535, QueueCount::ONE).unwrap();
        assert_eq!(max_single.queue_num(0), Some(65_535));
        assert_eq!(max_single.queue_num(1), None);
    }

    #[test]
    fn side_router_sysctl_checks_enforce_forward_and_send_redirects_and_warn_rp_filter() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("tw-sysctl-test-{nanos}"));
        let conf_all = root.join("ipv4/conf/all");
        let conf_if = root.join("ipv4/conf/eth0");
        std::fs::create_dir_all(&conf_all).unwrap();
        std::fs::create_dir_all(&conf_if).unwrap();

        let iface = NonLoopbackIface::parse("eth0").unwrap();
        let write = |p: &Path, v: &str| std::fs::write(p, format!("{v}\n")).unwrap();
        write(&root.join("ipv4/ip_forward"), "0");
        write(&conf_all.join("send_redirects"), "0");
        write(&conf_if.join("send_redirects"), "0");
        assert!(
            check_side_router_sysctls_in(&root, &iface)
                .unwrap_err()
                .contains("ip_forward=1")
        );

        write(&root.join("ipv4/ip_forward"), "1");
        write(&conf_all.join("send_redirects"), "1");
        assert!(
            check_side_router_sysctls_in(&root, &iface)
                .unwrap_err()
                .contains("all.send_redirects=0")
        );

        write(&conf_all.join("send_redirects"), "0");
        write(&conf_if.join("send_redirects"), "1");
        assert!(
            check_side_router_sysctls_in(&root, &iface)
                .unwrap_err()
                .contains("eth0.send_redirects=0")
        );

        write(&conf_if.join("send_redirects"), "0");
        write(&conf_all.join("rp_filter"), "1");
        write(&conf_if.join("rp_filter"), "2");
        let warnings = check_side_router_sysctls_in(&root, &iface).unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("all.rp_filter=1"));

        write(&conf_all.join("rp_filter"), "0");
        assert_eq!(
            check_side_router_sysctls_in(&root, &iface).unwrap(),
            Vec::<String>::new()
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
