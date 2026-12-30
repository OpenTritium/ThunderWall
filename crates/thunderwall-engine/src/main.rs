//! `thunderwall` binary entry point (Phase 0 offline foundation).

use core::mem::size_of;
use std::path::PathBuf;

use thunderwall_api::TransportAuthMode;
use thunderwall_common::{AllowFlowVal, BlockFlowVal, CanonicalFlowKey};
use thunderwall_dpi::{FlowEntry, FlowMeta, Stage2State};
use thunderwall_io::parse::ParsedIp;
use thunderwall_policy::CandidateMask2048;

fn main() {
    let default_auth = TransportAuthMode::Uds {
        socket_path: PathBuf::from("/run/thunderwall/control.sock"),
    };
    default_auth
        .validate_bind()
        .expect("default UDS bind must always be valid");

    println!(
        "thunderwall {} (phase-0): key={}B allow={}B block={}B flow={}B stage2={}B meta={}B mask={}B parsed_ip={}B",
        env!("CARGO_PKG_VERSION"),
        size_of::<CanonicalFlowKey>(),
        size_of::<AllowFlowVal>(),
        size_of::<BlockFlowVal>(),
        size_of::<FlowEntry>(),
        size_of::<Stage2State>(),
        size_of::<FlowMeta>(),
        size_of::<CandidateMask2048>(),
        size_of::<ParsedIp<'_>>(),
    );
}
