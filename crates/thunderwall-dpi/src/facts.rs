//! Flat unidirectional extracted flow facts shared between L1 DPI and policy evaluation.

pub use thunderwall_common::{
    FACT_DNS, FACT_DNS_CACHE_HIT, FACT_DNS_MISMATCH, FACT_DPI_TRUNCATED, FACT_FET, FACT_HTTP,
    FACT_IP_FRAG, FACT_JA4T, FACT_L3_L4, FACT_NDP, FACT_PLUGIN, FACT_TCP_OVERLAP, FACT_TLS,
    FACT_TUNNEL,
};

/// Objective atomic facts extracted from one direction of a flow.
///
/// Protocol parsers populate only raw structural observations; policy rules decide verdicts.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowFacts<'a> {
    pub dns_valid_proto: bool,
    pub dns_ad: bool,
    pub dns_cd: bool,
    pub dns_do: bool,
    pub dns_has_rrsig: bool,
    pub dns_qname: Option<&'a str>,
    pub dns_etld1: Option<&'a str>,
    pub dns_qtype: u16,
    pub dns_rcode: u8,
    pub dns_label_max_len: u8,
    pub dns_qname_len: u16,
    pub http_method: Option<&'a str>,
    pub http_uri: Option<&'a str>,
    pub http_host: Option<&'a str>,
    pub http_keep_alive: bool,
    pub tls_sni: Option<&'a str>,
    pub tls_etld1: Option<&'a str>,
    pub tls_alpn: Option<&'a str>,
    pub tls_has_sni: bool,
    pub tls_has_ech: bool,
    pub tls_ja4: Option<[u8; 36]>,
    pub fet_yes: bool,
    pub tcp_overlap: bool,
    pub dpi_truncated: bool,
    pub dns_cache_hit: bool,
    pub dns_mismatch: bool,
    pub present_mask: u32,
}

impl FlowFacts<'_> {
    /// Returns `true` if all bits in `flag` are present in `present_mask`.
    #[inline]
    pub fn has_fact(&self, flag: u32) -> bool {
        (self.present_mask & flag) == flag
    }
}
