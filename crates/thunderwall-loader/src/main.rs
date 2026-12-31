//! Live `thunderwall-ebpf` loader + multi-queue TPC `AF_XDP` coordinator daemon.
//!
//! Loads the Aya eBPF ELF (`thunderwall_xdp`), pins/reuses all 23 maps and XDP `bpf_link`s under
//! bpffs, spawns lock-free per-queue L1 workers (plus an optional dedicated cross-queue fragment
//! worker), loads the `BPF_PROG_TYPE_SYSCALL` atomic eviction helper, and drives Core 0 control
//! plane / telemetry / `--watch-dir` coordination.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use thunderwall_loader::cli::{self, ModeConfig};
use thunderwall_loader::nft::{AllowGen, render_nft_ruleset};

mod daemon_common;
mod nfq_daemon;
mod xdp_daemon;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    daemon_common::init_tracing();
    #[cfg(feature = "rpc")]
    let mut cfg = cli::parse_args()?;
    #[cfg(not(feature = "rpc"))]
    let cfg = cli::parse_args()?;
    if let ModeConfig::Nfqueue(ref nfq) = cfg.mode
        && nfq.print_nft
    {
        print!(
            "{}",
            render_nft_ruleset(&nfq_daemon::build_nft_render_config(
                nfq,
                cfg.fail_mode,
                AllowGen::INITIAL,
            ))
        );
        return Ok(());
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    daemon_common::install_shutdown_handlers(&shutdown)?;
    #[cfg(feature = "rpc")]
    let rpc = cfg.rpc.take();
    match &cfg.mode {
        ModeConfig::Nfqueue(nfq) => nfq_daemon::run_nfqueue_daemon(
            &cfg,
            nfq,
            #[cfg(feature = "rpc")]
            rpc,
            &shutdown,
        ),
        ModeConfig::Xdp(xdp) => xdp_daemon::run_xdp_daemon(
            &cfg,
            xdp,
            #[cfg(feature = "rpc")]
            rpc,
            &shutdown,
        ),
    }
}
