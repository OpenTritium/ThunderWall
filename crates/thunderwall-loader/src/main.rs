//! Live `thunderwall-ebpf` loader + multi-queue TPC `AF_XDP` coordinator daemon.
//!
//! Loads the Aya eBPF ELF (`thunderwall_xdp`), pins/reuses all 23 maps and XDP `bpf_link`s under
//! bpffs, spawns lock-free per-queue L1 workers (plus an optional dedicated cross-queue fragment
//! worker), loads the `BPF_PROG_TYPE_SYSCALL` atomic eviction helper, and drives Core 0 control
//! plane / telemetry / `--watch-dir` coordination.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use thunderwall_loader::cli;
use thunderwall_loader::nft::render_nft_ruleset;

mod daemon_common;
mod nfq_daemon;
mod xdp_daemon;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    daemon_common::init_tracing();
    #[cfg(feature = "rpc")]
    let mut cfg = cli::parse_args()?;
    #[cfg(not(feature = "rpc"))]
    let cfg = cli::parse_args()?;
    if cfg.print_nft {
        print!(
            "{}",
            render_nft_ruleset(&nfq_daemon::build_nft_render_config(&cfg, 1)?)?
        );
        return Ok(());
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    daemon_common::install_shutdown_handlers(&shutdown)?;
    if cfg.mode.is_nfqueue() {
        #[cfg(feature = "rpc")]
        return nfq_daemon::run_nfqueue_daemon(&mut cfg, &shutdown);
        #[cfg(not(feature = "rpc"))]
        return nfq_daemon::run_nfqueue_daemon(&cfg, &shutdown);
    }
    xdp_daemon::run_xdp_daemon(cfg, &shutdown)
}
