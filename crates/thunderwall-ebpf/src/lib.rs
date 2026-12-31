#![no_std]
//! Aya eBPF XDP L0 fast-path crate (`bpfel-unknown-none`).
//!
//! The XDP program binary lives in `src/main.rs` and is built with `--features bpf` using
//! `bpf-linker`. It exposes the 23 bpffs-pinned maps listed in
//! `thunderwall_common::PINNED_MAP_NAMES`, including `GLOBAL_CFG`, emergency override maps,
//! `BLOCK_FLOW_MAP`, `ALLOW_FLOW_MAP`, `CTRL_NOTIFY_MAP`, `FLOW_STATS_MAP`, Stage 0 deny/tag/
//! bypass/rate-limit maps, `QUEUE_TO_WORKER_MAP`, `WORKER_STATE_MAP`, `DEVMAP`, `XSKMAP`, and
//! `ARP_RINGBUF`.
//!
//! This library target re-exports `thunderwall_common` and builds on the host without `aya-ebpf`
//! so shared ABI imports remain checkable outside the BPF target.

pub use thunderwall_common;
