//! L1 DPI data structures, zero-copy protocol parsers, and zero-state behavioral classifiers.
//!
//! Includes:
//! - Hot/cold split slab layouts (`FlowEntry` 128B, zero-payload `Stage2Slab` index pool)
//! - UB-free 4-way set-associative all-atomic `DnsCache`
//! - `OpenGFW` / USENIX Security 2023 `FET` 5-rule lightweight exemption classifier
//! - Pure-Rust fingerprint helpers (`sha256`, `sha256_trunc12_hex`)
//! - Bounded `ReasmSlab` with strict conflicting-overlap detection
//! - Bounded `IpFragReasm` for IPv4/IPv6 fragment reassembly with strict overlap detection
//! - Zero-copy parsers for `DNS`, `HTTP/1.1`, multi-record TLS `ClientHello` + `JA4`, QUIC v1/v2
//!   Initial decryption, and outer `SSH` / `WireGuard` / `OpenVPN` headers

mod crypto;
mod dns_cache;
mod fet;
pub mod flow;
pub mod flow_slab;
pub mod frag;
mod hash;
mod hex;
mod lru_map;
pub mod parsers;
mod plugin;
mod presence;
pub mod quic_cid;
pub mod reasm;
mod sha256;
mod types;

pub use thunderwall_common::{
    DomainHash, Etld1Hash, InlineStr, InlineVec, Ja4Hash, MonotonicNs, MonotonicSec,
};

pub use crypto::{
    Aes128, aes128_gcm_decrypt_in_place, hkdf_expand_label, hkdf_extract, hmac_sha256,
};
pub use dns_cache::{DnsCache, DnsEntry};
pub use fet::{FetExemption, FetResult, classify_fet};
pub use flow::{FlowEntry, FlowEntryHot, FlowEntryMeta};
pub use flow_slab::{EvictedFlow, FlowSlab, Stage2Slab};
pub use frag::{FragAddrs, FragError, FragInput, FragKey, FragStatus, IpFragReasm};
pub use hash::{sha256, sha256_trunc12_hex};
pub use lru_map::{FixedLruIter, FixedLruMap};
pub use parsers::dns::{DnsAnswer, DnsFacts, DnsKind, DnssecFlags, parse_dns, parse_dns_tcp};
pub use parsers::http::{
    Http1Version, HttpAnomalies, HttpFacts, HttpParseStatus, MAX_HTTP_HEADER_BYTES,
    parse_http1_request,
};
pub use parsers::ja4t::{Ja4tFacts, MAX_JA4T_LEN, parse_ja4t};
pub use parsers::ndp::{FormattedMac, NdpFacts, NdpMessage, parse_ndp};
pub use parsers::quic::{
    QuicCid, QuicCryptoReasm, QuicError, QuicFacts, QuicInitialKeys, QuicInitialOutcome,
    QuicLongHeader, QuicLongKind, QuicPacketClass, QuicVersion, TrackedQuicCid,
    classify_quic_packet, decode_varint, is_quic_short_header, parse_quic_long_header,
};
pub use parsers::tls::{
    Ja4Fingerprint, Ja4Transport, MAX_TLS_HANDSHAKE_BYTES, SniField, TlsFacts, TlsParseStatus,
    TlsScratch, parse_client_hello_body, parse_tls_client_hello_buffered,
};
pub use parsers::tunnels::{
    OpenVpnFacts, OpenVpnKeyId, OpenVpnOpcode, SshFacts, SshProtoVersion, WireGuardKind,
    parse_openvpn_outer, parse_ssh_banner, parse_wireguard_outer,
};
pub use plugin::{AppPluginDispatcher, AppPluginFacts, AppPluginInput, AppPluginStatus};
pub use quic_cid::{QuicCidEntry, QuicCidKey, QuicCidTable, ServerEndpoint};
pub use reasm::{ReasmError, ReasmSlab, ReasmStream};
pub use types::{FlowIdx, Stage2Idx};
