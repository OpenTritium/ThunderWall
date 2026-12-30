//! Deterministic offline PCAP replay pipeline for Phase 0 verification.

use std::collections::{HashMap, HashSet};

use thunderwall_common::{
    CanonicalFlowKey, FACT_DNS, FACT_DNS_CACHE_HIT, FACT_DNS_MISMATCH, FACT_DPI_TRUNCATED,
    FACT_FET, FACT_HTTP, FACT_L3_L4, FACT_TCP_OVERLAP, FACT_TLS,
};
use thunderwall_dpi::flow::FlowEntry;
use thunderwall_dpi::flow_slab::{FlowSlab, Stage2Slab};
use thunderwall_dpi::hash::{extract_etld1, fnv1a_64_ascii_lower};
use thunderwall_dpi::parsers::dns::{DnsFacts, parse_dns, parse_dns_tcp};
use thunderwall_dpi::parsers::http::{HttpFacts, HttpParseStatus, parse_http1_request};
use thunderwall_dpi::parsers::tls::{TlsParseStatus, TlsScratch, parse_tls_client_hello_buffered};
use thunderwall_dpi::reasm::{DEFAULT_MAX_FLOW_BYTES, ReasmError, ReasmSlab, ReasmStream};
use thunderwall_dpi::{DnsCache, DnsEntry, classify_fet};
use thunderwall_io::parse::{IP_PROTO_TCP, IP_PROTO_UDP, ParsedFrame, ParsedIp, parse_frame};
use thunderwall_io::{IoError, PacketIo};
use thunderwall_policy::{FactView, FieldId, PacketMeta, PolicySnapshot, RuleAction, RuleMode};

const NONE_IDX: u32 = u32::MAX;
const NO_MATCHED_RULE: u32 = u32::MAX;
const FLOW_DECIDED: u32 = 1 << 0;
const FLOW_ACTION_ALLOW: u32 = 1 << 1;
const FLOW_ACTION_DROP: u32 = 1 << 2;

/// Configuration for [`Phase0Pipeline`].
#[derive(Clone, Debug)]
pub struct PipelineConfig {
    /// Fixed capacity of `FlowSlab` (128B `FlowEntry` records).
    pub flow_capacity: usize,
    /// Fixed capacity of `Stage2Slab` (192B `Stage2State` records) and paired `ReasmStream` slots.
    pub stage2_capacity: usize,
    /// Total 1 KiB pages allocated in `ReasmSlab`.
    pub reasm_pages: usize,
    /// Optional per-source page quota inside `ReasmSlab`.
    pub max_pages_per_source: Option<usize>,
    /// Number of 4-way sets in `DnsCache` (must be a non-zero power of two).
    pub dns_cache_sets: usize,
    /// Seed for `DnsCache` hashing.
    pub dns_cache_seed: u64,
    /// Trusted DNS resolver addresses (empty = accept only matching in-flight queries).
    pub trusted_dns_servers: HashSet<[u8; 16]>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            flow_capacity: 4_096,
            stage2_capacity: 1_024,
            reasm_pages: 4_096,
            max_pages_per_source: Some(64),
            dns_cache_sets: 1_024,
            dns_cache_seed: 0x517c_c1b7_2722_0a95,
            trusted_dns_servers: HashSet::new(),
        }
    }
}

/// Decision emitted for a single evaluated flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)]
pub struct FlowDecision {
    pub flow_key: CanonicalFlowKey,
    pub action: RuleAction,
    pub mode: RuleMode,
    pub matched_rule_id: Option<usize>,
    pub facts_requested: u32,
    pub tls_has_ech: bool,
    pub dns_valid_proto: bool,
    pub fet_yes: bool,
    pub tcp_overlap: bool,
    pub dpi_truncated: bool,
    pub sni_hash: u64,
    pub etld1_hash: u64,
    pub ja4_hash: u64,
}

/// Summary counters produced by [`Phase0Pipeline::run_io`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PipelineReport {
    pub total_packets: u64,
    pub arp_frames: u64,
    pub dropped_malformed: u64,
    pub dropped_bad_csum: u64,
    pub ip_fragments: u64,
    pub pending_segments: u64,
    pub reasm_pool_exhausted: u64,
    pub flow_evictions: u64,
    pub dns_cache_inserts: u64,
    pub decisions: Vec<FlowDecision>,
}

#[derive(Clone, Copy)]
struct PendingDnsQuery {
    qname_hash: u64,
    expire_sec: u32,
}

/// Zero-allocation, 100% safe fact view bridging `thunderwall-dpi` into `thunderwall-policy`.
#[expect(clippy::struct_excessive_bools)]
struct LiveFactView<'a> {
    dns: Option<DnsFacts<'a>>,
    http: Option<HttpFacts<'a>>,
    tls_has_sni: bool,
    tls_has_ech: bool,
    tls_sni_buf: [u8; 255],
    tls_sni_len: usize,
    tls_alpn_buf: [u8; 255],
    tls_alpn_len: usize,
    tls_ja4_buf: [u8; 36],
    has_ja4: bool,
    fet_yes: bool,
    tcp_overlap: bool,
    dpi_truncated: bool,
    dns_cache_hit: bool,
    dns_mismatch: bool,
}

impl Default for LiveFactView<'_> {
    fn default() -> Self {
        Self {
            dns: None,
            http: None,
            tls_has_sni: false,
            tls_has_ech: false,
            tls_sni_buf: [0u8; 255],
            tls_sni_len: 0,
            tls_alpn_buf: [0u8; 255],
            tls_alpn_len: 0,
            tls_ja4_buf: [0u8; 36],
            has_ja4: false,
            fet_yes: false,
            tcp_overlap: false,
            dpi_truncated: false,
            dns_cache_hit: false,
            dns_mismatch: false,
        }
    }
}

impl LiveFactView<'_> {
    fn tls_sni(&self) -> Option<&str> {
        if self.tls_sni_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.tls_sni_buf[..self.tls_sni_len]).ok()
        }
    }

    fn tls_alpn(&self) -> Option<&str> {
        if self.tls_alpn_len == 0 {
            None
        } else {
            core::str::from_utf8(&self.tls_alpn_buf[..self.tls_alpn_len]).ok()
        }
    }
}

impl FactView for LiveFactView<'_> {
    fn get_bool(&self, field: FieldId) -> bool {
        match field {
            FieldId::DnsValidProto => self.dns.is_some_and(|d| d.valid_proto),
            FieldId::TlsHasSni => self.tls_has_sni,
            FieldId::TlsHasEch => self.tls_has_ech,
            FieldId::FetYes => self.fet_yes,
            FieldId::TcpOverlap => self.tcp_overlap,
            FieldId::DpiTruncated => self.dpi_truncated,
            FieldId::DnsCacheHit => self.dns_cache_hit,
            FieldId::DnsMismatch => self.dns_mismatch,
            _ => false,
        }
    }

    fn get_u64(&self, field: FieldId) -> u64 {
        match field {
            FieldId::DnsQtype => self.dns.map_or(0, |d| u64::from(d.qtype)),
            FieldId::DnsRcode => self.dns.map_or(0, |d| u64::from(d.rcode)),
            FieldId::DnsLabelMaxLen => self.dns.map_or(0, |d| u64::from(d.label_max_len)),
            FieldId::DnsQnameLen => self.dns.map_or(0, |d| u64::from(d.qname_len)),
            _ => 0,
        }
    }

    fn get_str(&self, field: FieldId) -> &str {
        match field {
            FieldId::DnsQname => self.dns.as_ref().map_or("", DnsFacts::qname),
            FieldId::DnsEtld1 => self.dns.as_ref().map_or("", DnsFacts::etld1),
            FieldId::HttpMethod => self.http.map_or("", |h| h.method),
            FieldId::HttpHost => self.http.and_then(|h| h.host).unwrap_or(""),
            FieldId::HttpUri => self.http.map_or("", |h| h.uri),
            FieldId::TlsSni => self.tls_sni().unwrap_or(""),
            FieldId::TlsEtld1 => self.tls_sni().map_or("", extract_etld1),
            FieldId::TlsAlpn => self.tls_alpn().unwrap_or(""),
            FieldId::TlsJa4 if self.has_ja4 => {
                core::str::from_utf8(&self.tls_ja4_buf).unwrap_or("")
            }
            _ => "",
        }
    }
}

/// Offline single-worker Phase 0 replay engine.
pub struct Phase0Pipeline {
    policy: PolicySnapshot,
    flows: FlowSlab,
    stage2: Stage2Slab,
    reasm: ReasmSlab,
    reasm_streams: Box<[ReasmStream]>,
    dns_cache: DnsCache,
    trusted_dns_servers: HashSet<[u8; 16]>,
    pending_dns: HashMap<([u8; 16], u16, u16), PendingDnsQuery>,
    scratch: Box<[u8]>,
    tls_scratch: TlsScratch,
}

impl std::fmt::Debug for Phase0Pipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Phase0Pipeline")
            .field("rules", &self.policy.rule_count())
            .field("active_flows", &self.flows.len())
            .field("free_stage2_slots", &self.stage2.free_count())
            .field("free_reasm_pages", &self.reasm.free_pages())
            .field("dns_cache", &self.dns_cache)
            .finish_non_exhaustive()
    }
}

impl Phase0Pipeline {
    /// Creates a new offline pipeline backed by `policy` and `config`.
    pub fn new(policy: PolicySnapshot, config: &PipelineConfig) -> Self {
        let flows = FlowSlab::new(config.flow_capacity);
        let stage2 = Stage2Slab::new(config.stage2_capacity);
        let reasm = ReasmSlab::with_limits(
            config.reasm_pages,
            DEFAULT_MAX_FLOW_BYTES,
            config.max_pages_per_source,
        );
        let reasm_streams = vec![ReasmStream::new(); config.stage2_capacity].into_boxed_slice();
        let dns_cache = DnsCache::new(config.dns_cache_sets, config.dns_cache_seed);
        Self {
            policy,
            flows,
            stage2,
            reasm,
            reasm_streams,
            dns_cache,
            trusted_dns_servers: config.trusted_dns_servers.clone(),
            pending_dns: HashMap::new(),
            scratch: vec![0u8; DEFAULT_MAX_FLOW_BYTES].into_boxed_slice(),
            tls_scratch: TlsScratch::new(),
        }
    }

    /// Returns the number of live flows currently stored in `FlowSlab`.
    #[inline]
    pub const fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Returns the number of free `Stage2Slab` slots available for pending TCP flows.
    #[inline]
    pub const fn free_stage2_slots(&self) -> usize {
        self.stage2.free_count()
    }

    /// Returns the number of free 1 KiB pages available in `ReasmSlab`.
    #[inline]
    pub const fn free_reasm_pages(&self) -> usize {
        self.reasm.free_pages()
    }

    /// Replays all packets from `io` until EOF and returns the deterministic report.
    ///
    /// # Errors
    /// Propagates [`IoError`] returned by `io.next_packet()`.
    pub fn run_io<I: PacketIo>(&mut self, io: &mut I) -> Result<PipelineReport, IoError> {
        let mut report = PipelineReport::default();
        while let Some(view) = io.next_packet()? {
            report.total_packets += 1;
            let now_sec = (view.timestamp_ns / 1_000_000_000) as u32;
            self.process_frame(view.frame, now_sec, &mut report);
        }
        Ok(report)
    }

    fn process_frame(&mut self, frame: &[u8], now_sec: u32, report: &mut PipelineReport) {
        let Ok(parsed) = parse_frame(frame) else {
            report.dropped_malformed += 1;
            return;
        };

        let pkt = match parsed {
            ParsedFrame::Arp(_) => {
                report.arp_frames += 1;
                return;
            }
            ParsedFrame::Ip(ip) => ip,
        };

        // Drop desync / bad-checksum decoys before any DPI or AllowFlowMap insertion.
        if !pkt.csum_valid {
            report.dropped_bad_csum += 1;
            return;
        }
        if pkt.is_fragment {
            report.ip_fragments += 1;
            return;
        }

        let meta = packet_meta_from_parsed(&pkt);
        if pkt.ip_proto == IP_PROTO_UDP {
            self.process_udp(&pkt, &meta, now_sec, report);
        } else if pkt.ip_proto == IP_PROTO_TCP {
            self.process_tcp(&pkt, &meta, now_sec, report);
        } else {
            let _ = evaluate_packet(
                &self.policy,
                &self.dns_cache,
                &mut self.tls_scratch,
                &pkt,
                &meta,
                pkt.l4_payload,
                false,
                false,
                false,
                None,
                now_sec,
                report,
            );
        }
    }

    fn process_udp(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        now_sec: u32,
        report: &mut PipelineReport,
    ) {
        if pkt.dst_port == 53 || pkt.src_port == 53 {
            let dns = parse_dns(pkt.l4_payload);
            if dns.valid_proto {
                if dns.is_response {
                    self.record_dns_response(meta, &dns, now_sec, report);
                } else {
                    let qname_hash = fnv1a_64_ascii_lower(dns.qname().as_bytes());
                    self.pending_dns.insert(
                        (meta.src_ip, pkt.src_port, dns.txid),
                        PendingDnsQuery {
                            qname_hash,
                            expire_sec: now_sec.saturating_add(10),
                        },
                    );
                }
            }
            let _ = evaluate_packet(
                &self.policy,
                &self.dns_cache,
                &mut self.tls_scratch,
                pkt,
                meta,
                pkt.l4_payload,
                false,
                false,
                false,
                Some(&dns),
                now_sec,
                report,
            );
            return;
        }

        let _ = evaluate_packet(
            &self.policy,
            &self.dns_cache,
            &mut self.tls_scratch,
            pkt,
            meta,
            pkt.l4_payload,
            false,
            false,
            false,
            None,
            now_sec,
            report,
        );
    }

    fn record_dns_response(
        &mut self,
        meta: &PacketMeta,
        dns: &DnsFacts<'_>,
        now_sec: u32,
        report: &mut PipelineReport,
    ) {
        if !self.trusted_dns_servers.is_empty() && !self.trusted_dns_servers.contains(&meta.src_ip)
        {
            return;
        }
        let key = (meta.dst_ip, meta.dst_port, dns.txid);
        let Some(pending) = self.pending_dns.remove(&key) else {
            return;
        };
        if pending.expire_sec < now_sec {
            return;
        }
        let qname_hash = fnv1a_64_ascii_lower(dns.qname().as_bytes());
        if qname_hash != pending.qname_hash {
            return;
        }
        let etld1_hash = fnv1a_64_ascii_lower(dns.etld1().as_bytes());
        let max_records = usize::from(dns.answer_count).min(8);
        for ans in &dns.answers[..max_records] {
            let ttl = ans.ttl.max(1);
            let entry = DnsEntry {
                client_ip: meta.dst_ip,
                resolved_ip: ans.ip,
                domain_hash: qname_hash,
                etld1_hash,
                expire_sec: now_sec.saturating_add(ttl),
                flags: 0,
            };
            if self.dns_cache.insert(entry, now_sec, ttl) {
                report.dns_cache_inserts += 1;
            }
        }
    }

    fn release_stage2_slot(&mut self, stage2_idx: u32) {
        if stage2_idx != NONE_IDX {
            if let Some(stream) = self.reasm_streams.get_mut(stage2_idx as usize) {
                self.reasm.release(stream);
            }
            let _ = self.stage2.release(stage2_idx);
        }
    }

    fn process_tcp(
        &mut self,
        pkt: &ParsedIp<'_>,
        meta: &PacketMeta,
        now_sec: u32,
        report: &mut PipelineReport,
    ) {
        if pkt.l4_payload.is_empty() {
            return;
        }

        let (flow_idx, evicted) = self.flows.insert_or_evict(pkt.flow_key, now_sec);
        if let Some(evicted) = evicted {
            report.flow_evictions += 1;
            self.release_stage2_slot(evicted.stage2_idx);
        }

        let existing = self
            .flows
            .get_by_idx(flow_idx)
            .expect("inserted flow slot must be live");
        if (existing.hot.flags & FLOW_DECIDED) != 0 {
            return;
        }

        let src_id = fnv1a_64_ascii_lower(&meta.src_ip);
        let stage2_idx = if existing.hot.stage2_idx == NONE_IDX {
            let Some(new_idx) = self.stage2.alloc() else {
                // Stage2Slab exhausted: fail-closed immediately without buffering.
                report.reasm_pool_exhausted += 1;
                let decision = evaluate_packet(
                    &self.policy,
                    &self.dns_cache,
                    &mut self.tls_scratch,
                    pkt,
                    meta,
                    pkt.l4_payload,
                    true,
                    false,
                    true,
                    None,
                    now_sec,
                    report,
                )
                .expect("truncated evaluation must always emit a decision");
                let entry = self
                    .flows
                    .get_by_idx_mut(flow_idx)
                    .expect("flow slot must remain live");
                record_flow_decision(entry, &decision);
                return;
            };
            self.reasm_streams[new_idx as usize] = ReasmStream::for_source(src_id);
            let entry = self
                .flows
                .get_by_idx_mut(flow_idx)
                .expect("flow slot must remain live");
            entry.hot.stage2_idx = new_idx;
            new_idx
        } else {
            existing.hot.stage2_idx
        };

        let mut overlap = false;
        let mut truncated = false;
        let mut pool_failed = false;
        let copied = {
            let stream = &mut self.reasm_streams[stage2_idx as usize];
            match self.reasm.push(stream, pkt.seq, pkt.l4_payload) {
                Ok(_) => {}
                Err(ReasmError::OverlapDetected) => overlap = true,
                Err(ReasmError::Truncated) => truncated = true,
                Err(ReasmError::PoolExhausted | ReasmError::SourceQuotaExceeded) => {
                    report.reasm_pool_exhausted += 1;
                    truncated = true;
                    pool_failed = true;
                }
            }
            self.reasm.copy_contiguous(stream, &mut self.scratch)
        };

        let eval_payload = if pool_failed && copied == 0 {
            pkt.l4_payload
        } else {
            &self.scratch[..copied]
        };

        let outcome = evaluate_packet(
            &self.policy,
            &self.dns_cache,
            &mut self.tls_scratch,
            pkt,
            meta,
            eval_payload,
            true,
            overlap,
            truncated,
            None,
            now_sec,
            report,
        );

        if let Some(decision) = outcome {
            self.release_stage2_slot(stage2_idx);
            let entry = self
                .flows
                .get_by_idx_mut(flow_idx)
                .expect("flow slot must remain live");
            record_flow_decision(entry, &decision);
        } else {
            report.pending_segments += 1;
        }
    }
}

fn record_flow_decision(entry: &mut FlowEntry, decision: &FlowDecision) {
    let mut flags = FLOW_DECIDED;
    match decision.action {
        RuleAction::Allow => flags |= FLOW_ACTION_ALLOW,
        RuleAction::Drop => flags |= FLOW_ACTION_DROP,
        RuleAction::ShadowLog => {}
    }
    entry.hot.stage2_idx = NONE_IDX;
    entry.hot.flags = flags;
    entry.hot.eval_cursor = decision
        .matched_rule_id
        .and_then(|id| u32::try_from(id).ok())
        .unwrap_or(NO_MATCHED_RULE);
    entry.meta.sni_hash = decision.sni_hash;
    entry.meta.etld1_hash = decision.etld1_hash;
    entry.meta.ja4_hash = decision.ja4_hash;
}

#[expect(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate_packet<'a>(
    policy: &PolicySnapshot,
    dns_cache: &DnsCache,
    tls_scratch: &mut TlsScratch,
    pkt: &ParsedIp<'_>,
    meta: &PacketMeta,
    payload: &'a [u8],
    is_tcp: bool,
    overlap: bool,
    truncated: bool,
    pre_dns: Option<&DnsFacts<'a>>,
    now_sec: u32,
    report: &mut PipelineReport,
) -> Option<FlowDecision> {
    let mut view = LiveFactView {
        tcp_overlap: overlap,
        dpi_truncated: truncated,
        ..LiveFactView::default()
    };
    let mut initial_bits = FACT_L3_L4;
    if is_tcp {
        // TCP reassembly has already run, so overlap/truncation booleans are ready at zero extra cost.
        initial_bits |= FACT_TCP_OVERLAP | FACT_DPI_TRUNCATED;
    } else {
        if overlap {
            initial_bits |= FACT_TCP_OVERLAP;
        }
        if truncated {
            initial_bits |= FACT_DPI_TRUNCATED;
        }
    }
    if let Some(dns) = pre_dns {
        view.dns = Some(*dns);
        initial_bits |= FACT_DNS;
    }

    let mut need_more = false;
    let mut newly_flagged_truncated = false;
    let outcome = policy.eval_lazy(meta, &mut view, initial_bits, |missing, v| {
        let mut provided = 0u32;

        if (missing & FACT_DNS) != 0 {
            let dns = if is_tcp {
                parse_dns_tcp(payload)
            } else {
                parse_dns(payload)
            };
            v.dns = Some(dns);
            provided |= FACT_DNS;
        }

        if (missing & FACT_TLS) != 0 {
            let mut ja4 = [0u8; 36];
            match parse_tls_client_hello_buffered(payload, &mut ja4, tls_scratch) {
                TlsParseStatus::Complete(tls) => {
                    v.tls_has_sni = tls.has_sni;
                    v.tls_has_ech = tls.has_ech;
                    if let Some(sni) = tls.sni {
                        let bytes = sni.as_bytes();
                        let n = bytes.len().min(v.tls_sni_buf.len());
                        v.tls_sni_buf[..n].copy_from_slice(&bytes[..n]);
                        v.tls_sni_len = n;
                    }
                    if let Some(alpn) = tls.alpn {
                        let bytes = alpn.as_bytes();
                        let n = bytes.len().min(v.tls_alpn_buf.len());
                        v.tls_alpn_buf[..n].copy_from_slice(&bytes[..n]);
                        v.tls_alpn_len = n;
                    }
                    v.tls_ja4_buf = tls.ja4;
                    v.has_ja4 = true;
                    provided |= FACT_TLS;
                }
                TlsParseStatus::NeedMore => {
                    need_more = true;
                }
                TlsParseStatus::Truncated => {
                    v.dpi_truncated = true;
                    newly_flagged_truncated = true;
                    provided |= FACT_DPI_TRUNCATED | FACT_TLS;
                }
                TlsParseStatus::NotTls => {}
            }
        }

        if (missing & FACT_HTTP) != 0 {
            match parse_http1_request(payload) {
                HttpParseStatus::Complete(http) => {
                    v.http = Some(http);
                    provided |= FACT_HTTP;
                }
                HttpParseStatus::NeedMore => {
                    need_more = true;
                }
                HttpParseStatus::Truncated => {
                    v.dpi_truncated = true;
                    newly_flagged_truncated = true;
                    provided |= FACT_DPI_TRUNCATED | FACT_HTTP;
                }
                HttpParseStatus::NotHttp => {}
            }
        }

        if (missing & FACT_FET) != 0 {
            v.fet_yes = classify_fet(payload).is_fully_encrypted;
            provided |= FACT_FET;
        }

        if (missing & (FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH)) != 0 {
            if let Some(entry) = dns_cache.lookup(meta.src_ip, meta.dst_ip, now_sec) {
                v.dns_cache_hit = true;
                let domain = v.tls_sni().or_else(|| v.http.and_then(|h| h.host));
                if let Some(dom) = domain {
                    let d_hash = fnv1a_64_ascii_lower(dom.as_bytes());
                    let e_hash = fnv1a_64_ascii_lower(extract_etld1(dom).as_bytes());
                    v.dns_mismatch = d_hash != entry.domain_hash && e_hash != entry.etld1_hash;
                }
            } else {
                v.dns_cache_hit = false;
                v.dns_mismatch = false;
            }
            provided |= FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH;
        }

        provided
    });

    // If a lower-priority parser newly discovered truncation after a higher-priority
    // `dpi.truncated` rule already ran as false, re-evaluate once so First-Match stays exact.
    if newly_flagged_truncated && !truncated {
        return evaluate_packet(
            policy,
            dns_cache,
            tls_scratch,
            pkt,
            meta,
            payload,
            is_tcp,
            overlap,
            true,
            view.dns.as_ref(),
            now_sec,
            report,
        );
    }

    if need_more && outcome.matched_rule_id.is_none() && !overlap && !truncated {
        return None;
    }

    let (sni_hash, etld1_hash) = view.tls_sni().map_or((0, 0), |sni| {
        (
            fnv1a_64_ascii_lower(sni.as_bytes()),
            fnv1a_64_ascii_lower(extract_etld1(sni).as_bytes()),
        )
    });
    let ja4_hash = if view.has_ja4 {
        fnv1a_64_ascii_lower(&view.tls_ja4_buf)
    } else {
        0
    };

    let decision = FlowDecision {
        flow_key: pkt.flow_key,
        action: outcome.action,
        mode: outcome.mode,
        matched_rule_id: outcome.matched_rule_id,
        facts_requested: outcome.facts_requested,
        tls_has_ech: view.tls_has_ech,
        dns_valid_proto: view.dns.is_some_and(|d| d.valid_proto),
        fet_yes: view.fet_yes,
        tcp_overlap: view.tcp_overlap,
        dpi_truncated: view.dpi_truncated,
        sni_hash,
        etld1_hash,
        ja4_hash,
    };
    report.decisions.push(decision);
    Some(decision)
}

fn packet_meta_from_parsed(pkt: &ParsedIp<'_>) -> PacketMeta {
    let (src_ip, dst_ip, src_port, dst_port) = if pkt.is_forward {
        (
            pkt.flow_key.ep0_ip,
            pkt.flow_key.ep1_ip,
            pkt.flow_key.ep0_port,
            pkt.flow_key.ep1_port,
        )
    } else {
        (
            pkt.flow_key.ep1_ip,
            pkt.flow_key.ep0_ip,
            pkt.flow_key.ep1_port,
            pkt.flow_key.ep0_port,
        )
    };
    PacketMeta {
        src_ip,
        dst_ip,
        ip_version: pkt.ip_version,
        ip_proto: pkt.ip_proto,
        src_port,
        dst_port,
        vlan_id: pkt.vlan_id,
    }
}

#[cfg(test)]
mod tests {
    use thunderwall_policy::{PolicyCompiler, RuleSpec};

    use super::*;

    #[test]
    fn record_flow_decision_persists_metadata_and_clears_stage2_idx() {
        let key = CanonicalFlowKey::from_ipv4([10, 0, 0, 1], [1, 1, 1, 1], 50000, 443, 6, 0).0;
        let policy = PolicyCompiler::compile(
            &[RuleSpec {
                priority: 10,
                id: "drop-sni".to_string(),
                src_cidrs: Vec::new(),
                dst_cidrs: Vec::new(),
                ip_protos: vec![6],
                dst_ports: vec![(443, 443)],
                cel_expr: "tls.sni == 'blocked.example'".to_string(),
                action: RuleAction::Drop,
                mode: RuleMode::Enforce,
                max_packets: 16,
                max_bytes: 16_384,
            }],
            RuleAction::Allow,
        )
        .expect("policy compiles");
        let mut pipeline = Phase0Pipeline::new(policy, &PipelineConfig::default());
        let (idx, _) = pipeline.flows.insert_or_evict(key, 1);
        let s2 = pipeline.stage2.alloc().expect("stage2 slot");
        pipeline.flows.get_by_idx_mut(idx).unwrap().hot.stage2_idx = s2;

        let decision = FlowDecision {
            flow_key: key,
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            matched_rule_id: Some(0),
            facts_requested: FACT_TLS,
            tls_has_ech: false,
            dns_valid_proto: false,
            fet_yes: false,
            tcp_overlap: false,
            dpi_truncated: false,
            sni_hash: 0x11,
            etld1_hash: 0x22,
            ja4_hash: 0x33,
        };
        pipeline.release_stage2_slot(s2);
        record_flow_decision(pipeline.flows.get_by_idx_mut(idx).unwrap(), &decision);

        let entry = pipeline.flows.get(&key).expect("flow remains in slab");
        assert_eq!(entry.hot.stage2_idx, u32::MAX);
        assert_eq!(entry.hot.flags, FLOW_DECIDED | FLOW_ACTION_DROP);
        assert_eq!(entry.hot.eval_cursor, 0);
        assert_eq!(entry.meta.sni_hash, 0x11);
        assert_eq!(entry.meta.etld1_hash, 0x22);
        assert_eq!(entry.meta.ja4_hash, 0x33);
        assert_eq!(pipeline.free_stage2_slots(), 1_024);

        let allow_decision = FlowDecision {
            action: RuleAction::Allow,
            matched_rule_id: None,
            ..decision
        };
        record_flow_decision(pipeline.flows.get_by_idx_mut(idx).unwrap(), &allow_decision);
        let entry = pipeline.flows.get(&key).expect("flow remains in slab");
        assert_eq!(entry.hot.flags, FLOW_DECIDED | FLOW_ACTION_ALLOW);
        assert_eq!(entry.hot.eval_cursor, NO_MATCHED_RULE);
    }
}
