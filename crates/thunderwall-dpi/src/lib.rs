//! L1 DPI data structures, zero-copy protocol parsers, and zero-state behavioral classifiers.
//!
//! Includes:
//! - Hot/cold split slab layouts (`FlowEntry` 128B, `Stage2State` 192B, `FlowMeta` 256B)
//! - UB-free 4-way set-associative all-atomic `DnsCache`
//! - `OpenGFW` / USENIX Security 2023 `FET` 5-rule lightweight exemption classifier
//! - Pure-Rust hashing & `eTLD+1` helpers (`fnv1a_64`, `sha256`, `sha256_trunc12_hex`)
//! - Bounded `ReasmSlab` with strict conflicting-overlap detection
//! - Zero-copy parsers for `DNS`, `HTTP/1.1`, and multi-record TLS `ClientHello` + `JA4`

pub mod dns_cache;
pub mod facts;
pub mod fet;
pub mod flow;
pub mod flow_slab;
pub mod hash;
pub mod parsers;
pub mod reasm;

pub use dns_cache::{DnsCache, DnsEntry};
pub use facts::{
    FACT_DNS, FACT_DNS_CACHE_HIT, FACT_DNS_MISMATCH, FACT_DPI_TRUNCATED, FACT_FET, FACT_HTTP,
    FACT_IP_FRAG, FACT_L3_L4, FACT_TCP_OVERLAP, FACT_TLS, FlowFacts,
};
pub use fet::{FetResult, classify_fet};
pub use flow::{FlowEntry, FlowEntryHot, FlowEntryMeta, FlowMeta, Stage2State};
pub use flow_slab::{EvictedFlow, FlowMetaSlab, FlowSlab, Stage2Slab};
pub use hash::{extract_etld1, fnv1a_64, fnv1a_64_ascii_lower, sha256, sha256_trunc12_hex};
pub use parsers::dns::{DnsAnswer, DnsFacts, parse_dns, parse_dns_tcp};
pub use parsers::http::{HttpFacts, HttpParseStatus, MAX_HTTP_HEADER_BYTES, parse_http1_request};
pub use parsers::tls::{
    MAX_TLS_HANDSHAKE_BYTES, TlsFacts, TlsParseStatus, TlsScratch, parse_tls_client_hello,
    parse_tls_client_hello_buffered,
};
pub use reasm::{
    DEFAULT_MAX_FLOW_BYTES, MAX_PAGES_PER_FLOW, PAGE_SIZE, ReasmError, ReasmSlab, ReasmStream,
};
