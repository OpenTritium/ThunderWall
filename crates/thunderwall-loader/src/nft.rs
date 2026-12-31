//! `nftables` two-chain `ct mark` elephant-flow offload renderer, manager, and sysctl guards.
//!
//! Used by single-interface `host` and `side-router` (`NFQUEUE`) modes so decided flows bypass
//! userspace inside the kernel while traversing `nf_conntrack` and `MASQUERADE` symmetrically.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use thunderwall_common::FailMode;

/// Base `ct mark` / `meta mark` value for allowed offloaded flows (low 24 bits hold generation).
pub const NFQ_MARK_ALLOW_BASE: u32 = 0xA000_0000;
/// `ct mark` / `meta mark` value for silently dropped offloaded flows.
pub const NFQ_MARK_BLOCK: u32 = 0xB000_0000;
/// Transient `meta mark` value requesting TCP RST rejection before committing `NFQ_MARK_BLOCK`.
pub const NFQ_MARK_BLOCK_RST: u32 = 0xB000_0001;

const ALLOW_GEN_MASK: u32 = 0x00FF_FFFF;

/// Returns the full `ct mark` / `meta mark` encoding a non-zero policy generation.
#[inline]
pub const fn allow_mark(allow_gen: u32) -> u32 {
    let masked = allow_gen & ALLOW_GEN_MASK;
    NFQ_MARK_ALLOW_BASE | if masked == 0 { 1 } else { masked }
}

/// Advances the allow-mark generation within `1..=0x00FF_FFFF`, skipping `0`.
#[inline]
pub const fn next_allow_gen(current: u32) -> u32 {
    let next = (current & ALLOW_GEN_MASK).wrapping_add(1) & ALLOW_GEN_MASK;
    if next == 0 { 1 } else { next }
}

/// Deployment topology rendered into the `inet` `nftables` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NftMode {
    Host {
        iface: Option<String>,
        mgmt_tcp_ports: Vec<u16>,
    },
    SideRouter {
        iface: String,
        snat_ipv4: bool,
    },
}

/// Parameters for [`render_nft_ruleset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NftRenderConfig {
    pub table_name: String,
    pub mode: NftMode,
    pub nfq_base: u16,
    pub queues: u32,
    pub fail_mode: FailMode,
    pub allow_gen: u32,
}

/// Validates an `nftables` table name against safe identifier characters (`1..=63`).
///
/// # Errors
/// Returns an error if `name` is empty, too long, or contains disallowed characters.
pub fn validate_nft_table_name(name: &str) -> Result<(), String> {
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
    Ok(())
}

/// Validates a Linux network interface name (`1..=15`) before interpolating into `nft` scripts.
///
/// # Errors
/// Returns an error if `iface` is empty, exceeds `IFNAMSIZ - 1`, or contains unsafe characters.
pub fn validate_iface_name(iface: &str) -> Result<(), String> {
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
    Ok(())
}

/// Validates a Linux network interface name for single-interface `NFQUEUE` modes.
///
/// Rejects the loopback interface `'lo'` because `host` mode unconditionally bypasses `'lo'` and
/// `side-router` mode cannot forward across loopback.
///
/// # Errors
/// Returns an error if `iface` fails [`validate_iface_name`] or equals `"lo"`.
pub fn validate_nfqueue_iface(iface: &str) -> Result<(), String> {
    validate_iface_name(iface)?;
    if iface == "lo" {
        return Err(
            "--iface cannot be loopback 'lo' (host mode already bypasses 'lo' unconditionally; omit --iface to inspect all non-loopback interfaces)"
                .to_owned(),
        );
    }
    Ok(())
}

fn format_queue_stmt(nfq_base: u16, queues: u32, fail_mode: FailMode) -> Result<String, String> {
    if queues == 0 {
        return Err("NFQUEUE queue count must be >= 1".to_owned());
    }
    let end = u32::from(nfq_base)
        .checked_add(queues)
        .ok_or_else(|| "NFQUEUE queue range overflow".to_owned())?;
    if end > 65_536 {
        return Err(format!(
            "NFQUEUE range {nfq_base}..{end} exceeds maximum queue id 65535"
        ));
    }
    let bypass = match fail_mode {
        FailMode::Open => "flags bypass ",
        FailMode::Closed => "",
    };
    if queues == 1 {
        Ok(format!("queue {bypass}to {nfq_base}"))
    } else {
        Ok(format!(
            "queue {bypass}to symhash mod {queues} offset {nfq_base}"
        ))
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
    iface: Option<&str>,
    mgmt_tcp_ports: &[u16],
    a_mark: u32,
    queue_stmt: &str,
) {
    let mut ports = mgmt_tcp_ports.to_vec();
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
    iface: &str,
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
///
/// # Errors
/// Returns an error if table/interface names or the NFQUEUE queue range are invalid.
pub fn render_nft_ruleset(cfg: &NftRenderConfig) -> Result<String, String> {
    validate_nft_table_name(&cfg.table_name)?;
    let queue_stmt = format_queue_stmt(cfg.nfq_base, cfg.queues, cfg.fail_mode)?;
    let a_mark = allow_mark(cfg.allow_gen);

    let mut out = String::new();
    let _ = writeln!(out, "add table inet {}", cfg.table_name);
    let _ = writeln!(out, "flush table inet {}", cfg.table_name);
    let _ = writeln!(out, "table inet {} {{", cfg.table_name);

    match &cfg.mode {
        NftMode::Host {
            iface,
            mgmt_tcp_ports,
        } => {
            if let Some(ifname) = iface {
                validate_nfqueue_iface(ifname)?;
            }
            write_host_chains(
                &mut out,
                iface.as_deref(),
                mgmt_tcp_ports,
                a_mark,
                &queue_stmt,
            );
        }
        NftMode::SideRouter { iface, snat_ipv4 } => {
            validate_nfqueue_iface(iface)?;
            write_side_router_chains(&mut out, iface, *snat_ipv4, a_mark, &queue_stmt);
        }
    }

    let _ = writeln!(out, "}}");
    Ok(out)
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
/// Returns an error if `table_name` is invalid, `nft` fails to spawn, or deletion fails.
pub fn delete_nft_table(table_name: &str) -> Result<(), String> {
    validate_nft_table_name(table_name)?;
    let child = spawn_nft_cmd(&["delete", "table", "inet", table_name], false)?;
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
/// Returns an error if `iface` is invalid, a required sysctl cannot be read,
/// `ipv4/ip_forward != 1`, or `send_redirects != 0` on `all` or `<iface>`.
pub fn check_side_router_sysctls_in(
    proc_sys_net: &Path,
    iface: &str,
) -> Result<Vec<String>, String> {
    validate_iface_name(iface)?;

    let ip_forward = read_sysctl_u32(&proc_sys_net.join("ipv4/ip_forward"))?;
    if ip_forward != 1 {
        return Err(format!(
            "side-router requires net.ipv4.ip_forward=1 (found {ip_forward})"
        ));
    }

    for scope in ["all", iface] {
        let path = proc_sys_net.join(format!("ipv4/conf/{scope}/send_redirects"));
        let val = read_sysctl_u32(&path)?;
        if val != 0 {
            return Err(format!(
                "side-router requires net.ipv4.conf.{scope}.send_redirects=0 (found {val}) to prevent ICMP Redirect bypass"
            ));
        }
    }

    let mut warnings = Vec::new();
    for scope in ["all", iface] {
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
pub fn check_side_router_sysctls(iface: &str) -> Result<Vec<String>, String> {
    check_side_router_sysctls_in(Path::new("/proc/sys/net"), iface)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn allow_mark_helpers_skip_zero_and_wrap_at_24_bits() {
        assert_eq!(allow_mark(0), 0xA000_0001);
        assert_eq!(allow_mark(7), 0xA000_0007);
        assert_eq!(allow_mark(0xFF00_0000), 0xA000_0001);
        assert_eq!(next_allow_gen(1), 2);
        assert_eq!(next_allow_gen(0x00FF_FFFF), 1);
    }

    #[test]
    fn render_host_ruleset_includes_safety_bypasses_ct_mark_and_queue_variants() {
        let cfg = NftRenderConfig {
            table_name: "thunderwall".to_owned(),
            mode: NftMode::Host {
                iface: Some("eth0".to_owned()),
                mgmt_tcp_ports: vec![2222, 22, 22],
            },
            nfq_base: 10,
            queues: 2,
            fail_mode: FailMode::Open,
            allow_gen: 3,
        };
        let script = render_nft_ruleset(&cfg).unwrap();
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
            queues: 1,
            mode: NftMode::Host {
                iface: None,
                mgmt_tcp_ports: Vec::new(),
            },
            ..cfg
        };
        let closed_script = render_nft_ruleset(&closed).unwrap();
        assert!(closed_script.contains("queue to 10\n"));
        assert!(!closed_script.contains("flags bypass"));
        assert!(!closed_script.contains("iifname != "));
    }

    #[test]
    fn render_side_router_and_validation_reject_injection() {
        let with_nat = NftRenderConfig {
            table_name: "tw_sr".to_owned(),
            mode: NftMode::SideRouter {
                iface: "eth0".to_owned(),
                snat_ipv4: true,
            },
            nfq_base: 0,
            queues: 1,
            fail_mode: FailMode::Open,
            allow_gen: 1,
        };
        let nat_script = render_nft_ruleset(&with_nat).unwrap();
        assert!(nat_script.contains("chain forward_inspect {"));
        assert!(nat_script.contains("iifname != \"eth0\" oifname != \"eth0\" accept"));
        assert!(nat_script.contains("chain forward_commit {"));
        assert!(nat_script.contains("chain postrouting_nat {"));
        assert!(nat_script.contains("oifname \"eth0\" meta nfproto ipv4 masquerade"));

        let no_nat = NftRenderConfig {
            mode: NftMode::SideRouter {
                iface: "eth0".to_owned(),
                snat_ipv4: false,
            },
            ..with_nat.clone()
        };
        assert!(
            !render_nft_ruleset(&no_nat)
                .unwrap()
                .contains("postrouting_nat")
        );

        // Injection / invalid identifiers / overflow rejected.
        assert!(validate_nft_table_name("tw; drop").is_err());
        assert!(validate_nft_table_name("1bad").is_err());
        assert!(validate_nft_table_name("").is_err());
        assert!(validate_iface_name("eth0\"; drop").is_err());
        assert!(validate_iface_name("this_iface_name_is_too_long").is_err());
        let overflow = NftRenderConfig {
            nfq_base: 65_535,
            queues: 2,
            ..with_nat
        };
        assert!(render_nft_ruleset(&overflow).is_err());

        let host_lo = NftRenderConfig {
            table_name: "tw_lo".to_owned(),
            mode: NftMode::Host {
                iface: Some("lo".to_owned()),
                mgmt_tcp_ports: vec![22],
            },
            nfq_base: 0,
            queues: 1,
            fail_mode: FailMode::Open,
            allow_gen: 1,
        };
        assert!(render_nft_ruleset(&host_lo).unwrap_err().contains("'lo'"));

        let sr_lo = NftRenderConfig {
            mode: NftMode::SideRouter {
                iface: "lo".to_owned(),
                snat_ipv4: true,
            },
            ..host_lo
        };
        assert!(render_nft_ruleset(&sr_lo).unwrap_err().contains("'lo'"));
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

        let write = |p: &Path, v: &str| std::fs::write(p, format!("{v}\n")).unwrap();
        write(&root.join("ipv4/ip_forward"), "0");
        write(&conf_all.join("send_redirects"), "0");
        write(&conf_if.join("send_redirects"), "0");
        assert!(
            check_side_router_sysctls_in(&root, "eth0")
                .unwrap_err()
                .contains("ip_forward=1")
        );

        write(&root.join("ipv4/ip_forward"), "1");
        write(&conf_all.join("send_redirects"), "1");
        assert!(
            check_side_router_sysctls_in(&root, "eth0")
                .unwrap_err()
                .contains("all.send_redirects=0")
        );

        write(&conf_all.join("send_redirects"), "0");
        write(&conf_if.join("send_redirects"), "1");
        assert!(
            check_side_router_sysctls_in(&root, "eth0")
                .unwrap_err()
                .contains("eth0.send_redirects=0")
        );

        write(&conf_if.join("send_redirects"), "0");
        write(&conf_all.join("rp_filter"), "1");
        write(&conf_if.join("rp_filter"), "2");
        let warnings = check_side_router_sysctls_in(&root, "eth0").unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("all.rp_filter=1"));

        write(&conf_all.join("rp_filter"), "0");
        assert_eq!(
            check_side_router_sysctls_in(&root, "eth0").unwrap(),
            Vec::<String>::new()
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
