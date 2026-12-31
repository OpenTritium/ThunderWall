#![no_std]
//! Aya eBPF XDP L0 fast-path crate (`bpfel-unknown-none`).
//!
//! The XDP program binary lives in `src/main.rs` and is built with `--features bpf` using
//! `bpf-linker`. It exposes the bpffs-pinned maps listed in [`thunderwall_common::PinnedMap::ALL`].
//!
//! This library target re-exports `thunderwall_common` and builds on the host without `aya-ebpf`
//! so shared ABI imports remain checkable outside the BPF target.

pub use thunderwall_common;
