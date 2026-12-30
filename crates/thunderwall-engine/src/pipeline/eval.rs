//! Lazy DPI orchestration, policy evaluation, decision tracking, and helpers.

use thunderwall_common::{
    DomainHash, EVASION_SIGNAL_DNS_INVALID_PROTO, EVASION_SIGNAL_DNS_MISMATCH,
    EVASION_SIGNAL_DPI_TRUNCATED, EVASION_SIGNAL_HTTP_CL_TE_CONFLICT,
    EVASION_SIGNAL_HTTP_HOST_CONFLICT, EVASION_SIGNAL_HTTP_INVALID_CTL,
    EVASION_SIGNAL_HTTP_PATH_TRAVERSAL, EVASION_SIGNAL_NDP_MAC_MISMATCH,
    EVASION_SIGNAL_TCP_OVERLAP, Etld1Hash, FACT_DNS, FACT_DNS_CACHE_HIT, FACT_DNS_MISMATCH,
    FACT_DPI_TRUNCATED, FACT_FET, FACT_HTTP, FACT_JA4T, FACT_L3_L4, FACT_NDP, FACT_OPENVPN,
    FACT_PLUGIN, FACT_QUIC, FACT_SSH, FACT_TCP_OVERLAP, FACT_TLS, FACT_TUNNEL, FACT_WIREGUARD,
    Ja4Hash, MonotonicSec,
};
use thunderwall_dpi::flow::FlowEntry;
use thunderwall_dpi::flow_slab::Stage2Slab;
use thunderwall_dpi::hash::{extract_etld1, fnv1a_64, fnv1a_64_ascii_lower};
use thunderwall_dpi::parsers::dns::{DnsFacts, parse_dns, parse_dns_tcp};
use thunderwall_dpi::parsers::http::{HttpParseStatus, parse_http1_request};
use thunderwall_dpi::parsers::ja4t::Ja4tFacts;
use thunderwall_dpi::parsers::ndp::parse_ndp;
use thunderwall_dpi::parsers::quic::{
    QuicCryptoReasm, QuicInitialOutcome, QuicPacketKind, classify_quic_packet,
    parse_quic_long_header,
};
use thunderwall_dpi::parsers::tls::{TlsParseStatus, TlsScratch, parse_tls_client_hello_buffered};
use thunderwall_dpi::parsers::tunnels::{
    parse_openvpn_outer, parse_ssh_banner, parse_wireguard_outer,
};
use thunderwall_dpi::quic_cid::QuicCidEntry;
use thunderwall_dpi::reasm::{ReasmSlab, ReasmStream};
use thunderwall_dpi::{
    AppPluginDispatcher, AppPluginInput, AppPluginStatus, DnsCache, FlowIdx, Stage2Idx,
    classify_fet,
};
use thunderwall_io::parse::{ParsedIp, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, TunnelMeta};
use thunderwall_policy::{LiveDataSetStore, PacketMeta, PolicySnapshot, RuleAction, RuleMode};

use super::fact_view::{LiveFactView, copy_tls_fields_to_view};
use super::quic::{QuicEvalMeta, UdpQuicCtx, capture_client_initial_meta, read_quic_version};
use super::types::{
    EvalResult, FLOW_ACTION_ALLOW, FLOW_ACTION_DROP, FLOW_ALLOW_PENDING, FLOW_DECIDED,
    FLOW_MODE_SHADOW, FlowDecision, FlowOffload, NO_MATCHED_RULE, PacketOutcome, PacketVerdict,
    PendingTcpAllow, PipelineReport,
};

pub(super) fn release_stage2_slot_parts(
    stage2_idx: Stage2Idx,
    stage2: &mut Stage2Slab,
    reasm: &mut ReasmSlab,
    reasm_streams: &mut [ReasmStream],
    quic_reasms: &mut [QuicCryptoReasm],
    quic_active: &mut [bool],
) {
    if stage2_idx.is_none() {
        return;
    }
    let idx = stage2_idx.as_usize();
    if let Some(active) = quic_active.get_mut(idx)
        && *active
    {
        if let Some(quic) = quic_reasms.get_mut(idx) {
            quic.reset();
        }
        *active = false;
    } else if let Some(stream) = reasm_streams.get_mut(idx) {
        reasm.release(stream);
    }
    let _ = stage2.release(stage2_idx);
}

#[inline]
pub(super) fn expected_ack_for(pkt: &ParsedIp<'_>) -> u32 {
    if pkt.l4_payload.is_empty() {
        pkt.seq
            .wrapping_add(u32::from((pkt.tcp_flags & (TCP_SYN | TCP_FIN)) != 0))
    } else {
        pkt.seq.wrapping_add(pkt.l4_payload.len() as u32)
    }
}

#[inline]
pub(super) const fn peer_confirms_allow(pkt: &ParsedIp<'_>, pending: &PendingTcpAllow) -> bool {
    if !pkt.csum_valid || pkt.is_forward == pending.initiator_is_forward {
        return false;
    }
    if (pkt.tcp_flags & TCP_RST) != 0 {
        return false;
    }
    let ack_covers = (pkt.tcp_flags & TCP_ACK) != 0
        && pkt.ack.wrapping_sub(pending.expected_ack).cast_signed() >= 0;
    ack_covers || !pkt.l4_payload.is_empty()
}

pub(super) fn tracked_outcome(
    before: u32,
    after: u32,
    confirmed_allow: Option<FlowOffload>,
    stateless_drop: bool,
    decisions_before: usize,
    zero_rtt_before: u64,
    report: &PipelineReport,
) -> PacketOutcome {
    if stateless_drop {
        return PacketOutcome::drop();
    }
    if after & FLOW_DECIDED == 0 {
        if let Some(decision) = report
            .decisions
            .get(decisions_before..)
            .and_then(<[FlowDecision]>::last)
            && decision.mode == RuleMode::Enforce
            && decision.action == RuleAction::Drop
        {
            return PacketOutcome {
                verdict: PacketVerdict::Drop,
                offload: Some(FlowOffload {
                    flow_key: decision.flow_key,
                    action: RuleAction::Drop,
                    decision: *decision,
                }),
            };
        }
        let verdict = if report.quic_0rtt_held > zero_rtt_before {
            PacketVerdict::Hold
        } else {
            PacketVerdict::Forward
        };
        return PacketOutcome {
            verdict,
            offload: None,
        };
    }
    let enforce = after & FLOW_MODE_SHADOW == 0;
    let drop = enforce && after & FLOW_ACTION_DROP != 0;
    // TCP and QUIC Initial ALLOW decisions set FLOW_ALLOW_PENDING until confirmed by the peer;
    // migrated QUIC short headers (whose CID was previously confirmed) offload immediately.
    let offload = if let Some(off) = confirmed_allow {
        Some(off)
    } else if enforce && before & FLOW_DECIDED == 0 && after & FLOW_ALLOW_PENDING == 0 {
        report
            .decisions
            .get(decisions_before..)
            .and_then(<[FlowDecision]>::last)
            .map(|decision| FlowOffload {
                flow_key: decision.flow_key,
                action: if drop {
                    RuleAction::Drop
                } else {
                    RuleAction::Allow
                },
                decision: *decision,
            })
    } else {
        None
    };
    PacketOutcome {
        verdict: if drop {
            PacketVerdict::Drop
        } else {
            PacketVerdict::Forward
        },
        offload,
    }
}

pub(super) fn record_flow_decision(entry: &mut FlowEntry, decision: &FlowDecision) {
    let mut flags = FLOW_DECIDED;
    if decision.mode == RuleMode::Shadow || decision.action == RuleAction::ShadowLog {
        flags |= FLOW_MODE_SHADOW;
    }
    match decision.action {
        RuleAction::Allow => flags |= FLOW_ACTION_ALLOW,
        RuleAction::Drop => flags |= FLOW_ACTION_DROP,
        RuleAction::ShadowLog => {}
    }
    entry.hot.stage2_idx = Stage2Idx::NONE;
    entry.hot.flags = flags;
    entry.hot.eval_cursor = decision
        .matched_rule_id
        .and_then(|id| u32::try_from(id).ok())
        .unwrap_or(NO_MATCHED_RULE);
    entry.meta.sni_hash = DomainHash::new(decision.sni_hash);
    entry.meta.etld1_hash = Etld1Hash::new(decision.etld1_hash);
    entry.meta.ja4_hash = Ja4Hash::new(decision.ja4_hash);
    entry.meta.ja4t_hash = decision.ja4t_hash;
}

pub(super) fn classify_clear_proto_prefix(data: &[u8]) -> u16 {
    if data.len() >= 3 && (0x14..=0x17).contains(&data[0]) && data[1] == 0x03 && data[2] <= 0x04 {
        return 1; // TLS record
    }
    if data.starts_with(b"GET ")
        || data.starts_with(b"POST ")
        || data.starts_with(b"HEAD ")
        || data.starts_with(b"PUT ")
        || data.starts_with(b"OPTIONS ")
        || data.starts_with(b"HTTP/")
    {
        return 3; // HTTP
    }
    if data.starts_with(b"SSH-") {
        return 6; // SSH
    }
    0
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::fn_params_excessive_bools
)]
pub(super) fn evaluate_packet<'a>(
    policy: &PolicySnapshot,
    datasets: &LiveDataSetStore,
    eager_tls_fingerprints: bool,
    eager_fet_telemetry: bool,
    eager_quic: &mut QuicCryptoReasm,
    dns_cache: &DnsCache,
    tls_scratch: &mut TlsScratch,
    mut quic_ctx: Option<&mut UdpQuicCtx<'_>>,
    mut plugin_dispatcher: Option<&mut (dyn AppPluginDispatcher + '_)>,
    flow_slot: Option<usize>,
    pkt: &ParsedIp<'_>,
    meta: &PacketMeta,
    payload: &'a [u8],
    is_tcp: bool,
    overlap: bool,
    truncated: bool,
    is_syn_no_payload: bool,
    pre_dns: Option<&DnsFacts<'a>>,
    pre_ja4t: Option<Ja4tFacts>,
    quic_short_hint: Option<(bool, Option<&QuicCidEntry>)>,
    now_sec: MonotonicSec,
    report: &mut PipelineReport,
) -> EvalResult {
    const SYN_ALLOWED_FACTS: u32 = FACT_L3_L4 | FACT_JA4T | FACT_TUNNEL;

    let (is_short_hint, migrated_entry) = quic_short_hint.unwrap_or((false, None));
    let mut view = LiveFactView {
        datasets: Some(datasets),
        tcp_overlap: overlap,
        dpi_truncated: truncated,
        ja4t: pre_ja4t,
        tunnel: pkt.tunnel,
        quic_is_short_header: is_short_hint,
        quic_migrated: migrated_entry.is_some(),
        ..LiveFactView::default()
    };
    let mut initial_bits = FACT_L3_L4 | FACT_TUNNEL;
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

    let mut cur_overlap = overlap;
    let mut cur_truncated = truncated;
    let mut quic_attempted = false;
    let mut quic_zero_rtt = false;
    let mut quic_need_more = false;
    let mut quic_slot: Option<(FlowIdx, Option<Stage2Idx>)> = None;
    let mut quic_meta: Option<QuicEvalMeta> = None;
    if let Some(entry) = migrated_entry {
        view.quic_is_quic = true;
        view.quic_version = entry.version;
        view.quic_is_short_header = true;
        view.quic_migrated = true;
        view.tls_has_sni = entry.has_sni;
        view.tls_has_ech = entry.has_ech;
        let sni_n = usize::from(entry.sni_len).min(view.tls_sni_buf.len());
        view.tls_sni_buf[..sni_n].copy_from_slice(&entry.sni_buf[..sni_n]);
        view.tls_sni_len = sni_n;
        let alpn_n = usize::from(entry.alpn_len).min(view.tls_alpn_buf.len());
        view.tls_alpn_buf[..alpn_n].copy_from_slice(&entry.alpn_buf[..alpn_n]);
        view.tls_alpn_len = alpn_n;
        if entry.has_ja4 {
            view.tls_ja4_buf = entry.ja4;
            view.has_ja4 = true;
        }
        initial_bits |= FACT_TLS | FACT_QUIC;
        quic_attempted = true;
        quic_meta = Some(QuicEvalMeta {
            version: entry.version,
            saved: *entry,
            is_migrated: true,
            ..QuicEvalMeta::default()
        });
    }
    let mut total_facts_requested = 0u32;

    let (outcome, need_more) = loop {
        let mut need_more = false;
        let mut newly_flagged_overlap = false;
        let mut newly_flagged_truncated = false;
        let mut pass_attempted = 0u32;

        let outcome = policy.eval_lazy(meta, &mut view, initial_bits, |missing, v| {
            let mut provided = 0u32;
            if is_syn_no_payload {
                if (missing & FACT_JA4T) != 0 {
                    v.ja4t = pre_ja4t;
                    provided |= FACT_JA4T;
                }
                if (missing & !SYN_ALLOWED_FACTS) != 0 {
                    need_more = true;
                }
                pass_attempted |= missing | provided;
                return provided;
            }
            if (missing & FACT_JA4T) != 0 {
                v.ja4t = pre_ja4t;
                provided |= FACT_JA4T;
            }
            if (missing & FACT_NDP) != 0 {
                v.ndp = parse_ndp(
                    pkt.ip_version,
                    pkt.ip_proto,
                    meta.src_ip,
                    meta.dst_ip,
                    pkt.hop_limit,
                    pkt.src_mac,
                    pkt.l4_payload,
                );
                provided |= FACT_NDP;
            }
            let dns_entry = if (missing & (FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH)) != 0 {
                dns_cache.lookup(meta.src_ip, meta.dst_ip, now_sec)
            } else {
                None
            };
            let mut want = missing;
            if (missing & FACT_DNS_MISMATCH) != 0
                && dns_entry.is_some()
                && v.tls_sni().is_none()
                && v.http.is_none()
            {
                if is_tcp {
                    want |= (FACT_TLS | FACT_HTTP) & !(initial_bits | pass_attempted);
                } else if !quic_attempted {
                    want |= FACT_TLS | FACT_QUIC;
                }
            }

            if (want & FACT_DNS) != 0 {
                let dns = if is_tcp {
                    parse_dns_tcp(payload)
                } else {
                    parse_dns(payload)
                };
                v.dns = Some(dns);
                provided |= FACT_DNS;
            }

            if is_tcp {
                if (want & FACT_TLS) != 0 {
                    let mut ja4 = [0u8; 36];
                    match parse_tls_client_hello_buffered(payload, &mut ja4, tls_scratch) {
                        TlsParseStatus::Complete(tls) => {
                            copy_tls_fields_to_view(
                                v,
                                tls.has_sni,
                                tls.has_ech,
                                tls.sni,
                                tls.alpn,
                                tls.ja4,
                            );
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
                if (want & FACT_QUIC) != 0 {
                    v.quic_is_quic = false;
                    v.quic_version = 0;
                    v.quic_is_0rtt = false;
                    provided |= FACT_QUIC;
                }
            } else if (want & (FACT_TLS | FACT_QUIC)) != 0 && !quic_attempted {
                quic_attempted = true;
                if let Some(ctx) = quic_ctx.as_deref_mut() {
                    match classify_quic_packet(payload) {
                        QuicPacketKind::Initial => {
                            let header_version = read_quic_version(payload);
                            v.quic_is_quic = true;
                            v.quic_version = header_version;
                            v.quic_is_0rtt = false;
                            match ctx.ensure_quic_slot(pkt.flow_key, now_sec, report) {
                                Ok((flow_idx, stage2_idx)) => {
                                    quic_slot = Some((flow_idx, Some(stage2_idx)));
                                    let mut ja4 = [0u8; 36];
                                    let reasm = &mut ctx.quic_reasms[stage2_idx.as_usize()];
                                    match reasm.process_initial(payload, &mut ja4, tls_scratch) {
                                        QuicInitialOutcome::Complete(quic) => {
                                            v.quic_version = quic.version;
                                            copy_tls_fields_to_view(
                                                v,
                                                quic.has_sni,
                                                quic.has_ech,
                                                quic.sni,
                                                quic.alpn,
                                                quic.ja4,
                                            );
                                            if let Some(hdr) = parse_quic_long_header(payload) {
                                                quic_meta =
                                                    Some(capture_client_initial_meta(hdr, v));
                                            }
                                            provided |= FACT_TLS | FACT_QUIC;
                                        }
                                        QuicInitialOutcome::NeedMore => {
                                            need_more = true;
                                            quic_need_more = true;
                                            provided |= FACT_QUIC;
                                        }
                                        QuicInitialOutcome::ZeroRtt => {
                                            v.quic_is_0rtt = true;
                                            quic_zero_rtt = true;
                                            need_more = true;
                                            report.quic_0rtt_held += 1;
                                            provided |= FACT_QUIC;
                                        }
                                        QuicInitialOutcome::OverlapDetected => {
                                            v.tcp_overlap = true;
                                            newly_flagged_overlap = true;
                                            if let Some(hdr) = parse_quic_long_header(payload) {
                                                quic_meta =
                                                    Some(capture_client_initial_meta(hdr, v));
                                            }
                                            provided |= FACT_TCP_OVERLAP | FACT_TLS | FACT_QUIC;
                                        }
                                        QuicInitialOutcome::Truncated => {
                                            v.dpi_truncated = true;
                                            newly_flagged_truncated = true;
                                            if let Some(hdr) = parse_quic_long_header(payload) {
                                                quic_meta =
                                                    Some(capture_client_initial_meta(hdr, v));
                                            }
                                            provided |= FACT_DPI_TRUNCATED | FACT_TLS | FACT_QUIC;
                                        }
                                        QuicInitialOutcome::DecryptFailed => {
                                            // Keep waiting if an authenticated Initial fragment is
                                            // already buffered so a spoofed bad-tag datagram cannot
                                            // short-circuit an in-progress handshake.
                                            if reasm.packet_count() > 0 {
                                                need_more = true;
                                                quic_need_more = true;
                                            }
                                            provided |= FACT_QUIC;
                                        }
                                        QuicInitialOutcome::NotQuic => {
                                            v.quic_is_quic = false;
                                            v.quic_version = 0;
                                            provided |= FACT_QUIC;
                                        }
                                    }
                                }
                                Err(flow_idx) => {
                                    quic_slot = Some((flow_idx, None));
                                    v.dpi_truncated = true;
                                    newly_flagged_truncated = true;
                                    provided |= FACT_DPI_TRUNCATED | FACT_TLS | FACT_QUIC;
                                }
                            }
                        }
                        QuicPacketKind::ZeroRtt => {
                            v.quic_is_quic = true;
                            v.quic_version = read_quic_version(payload);
                            v.quic_is_0rtt = true;
                            quic_zero_rtt = true;
                            need_more = true;
                            report.quic_0rtt_held += 1;
                            provided |= FACT_QUIC;
                        }
                        QuicPacketKind::Handshake | QuicPacketKind::Retry => {
                            v.quic_is_quic = true;
                            v.quic_version = read_quic_version(payload);
                            v.quic_is_0rtt = false;
                            provided |= FACT_QUIC;
                        }
                        QuicPacketKind::ShortOrOther | QuicPacketKind::NotQuic => {
                            v.quic_is_quic = false;
                            v.quic_version = 0;
                            v.quic_is_0rtt = false;
                            provided |= FACT_QUIC;
                        }
                    }
                } else if (missing & FACT_QUIC) != 0 {
                    v.quic_is_quic = false;
                    v.quic_version = 0;
                    v.quic_is_0rtt = false;
                    provided |= FACT_QUIC;
                }
            }

            if (want & FACT_HTTP) != 0 && (v.tls_sni().is_none() || (missing & FACT_HTTP) != 0) {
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

            if (missing & FACT_SSH) != 0 {
                v.ssh = parse_ssh_banner(payload);
                provided |= FACT_SSH;
            }

            if (missing & FACT_WIREGUARD) != 0 {
                v.wg_kind = if is_tcp {
                    None
                } else {
                    parse_wireguard_outer(payload)
                };
                provided |= FACT_WIREGUARD;
            }

            if (missing & FACT_OPENVPN) != 0 {
                v.ovpn = parse_openvpn_outer(payload, is_tcp);
                provided |= FACT_OPENVPN;
            }

            if (missing & FACT_PLUGIN) != 0 {
                if let Some(dispatcher) = plugin_dispatcher.as_deref_mut() {
                    let input = AppPluginInput {
                        src_port: meta.src_port,
                        dst_port: meta.dst_port,
                        ip_proto: meta.ip_proto,
                        ip_version: meta.ip_version,
                        is_reverse: !pkt.is_forward,
                        call_index: 0,
                    };
                    match dispatcher.inspect_packet(flow_slot, &input, payload) {
                        (AppPluginStatus::Matched, facts) => {
                            v.plugin = Some(facts);
                            provided |= FACT_PLUGIN;
                        }
                        (AppPluginStatus::NeedMore, _) if is_tcp && !truncated => {
                            need_more = true;
                        }
                        _ => {
                            v.plugin = None;
                            provided |= FACT_PLUGIN;
                        }
                    }
                } else {
                    v.plugin = None;
                    provided |= FACT_PLUGIN;
                }
            }

            if (missing & (FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH)) != 0 {
                if let Some(entry) = dns_entry {
                    v.dns_cache_hit = true;
                    provided |= FACT_DNS_CACHE_HIT;
                    let domain = v.tls_sni().or_else(|| v.http.and_then(|h| h.host));
                    if let Some(dom) = domain {
                        let d_hash = DomainHash::from_domain(dom);
                        let e_hash = Etld1Hash::from_domain(dom);
                        v.dns_mismatch = d_hash != entry.domain_hash && e_hash != entry.etld1_hash;
                        provided |= FACT_DNS_MISMATCH;
                    } else if !need_more {
                        v.dns_mismatch = false;
                        provided |= FACT_DNS_MISMATCH;
                    }
                } else {
                    v.dns_cache_hit = false;
                    v.dns_mismatch = false;
                    provided |= FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH;
                }
            }

            pass_attempted |= if need_more {
                (missing & !FACT_DNS_MISMATCH) | provided
            } else {
                missing | provided
            };
            provided
        });

        total_facts_requested |= outcome.facts_requested;
        initial_bits |= pass_attempted;

        // If a lower-priority parser newly discovered overlap or truncation after a higher-priority
        // rule already ran as false, re-evaluate once iteratively so First-Match stays exact.
        if (newly_flagged_truncated && !cur_truncated) || (newly_flagged_overlap && !cur_overlap) {
            if newly_flagged_truncated {
                cur_truncated = true;
                initial_bits |= FACT_DPI_TRUNCATED;
            }
            if newly_flagged_overlap {
                cur_overlap = true;
                initial_bits |= FACT_TCP_OVERLAP;
            }
            continue;
        }
        break (outcome, need_more);
    };

    let mut outcome = outcome;
    let has_domain_deny = datasets.has_entries("domain_deny");
    let has_ja4_deny = datasets.has_entries("ja4_deny");
    let mut need_more = need_more;
    if is_syn_no_payload {
        if (has_domain_deny || has_ja4_deny) && outcome.action != RuleAction::Drop {
            need_more = true;
        }
        if need_more {
            return EvalResult::Pending {
                quic_buffered: false,
            };
        }
    }
    let need_dataset_tls = !is_syn_no_payload
        && (has_domain_deny || has_ja4_deny)
        && !view.has_ja4
        && pre_dns.is_none();
    let want_eager_tls = !is_syn_no_payload
        && eager_tls_fingerprints
        && !need_more
        && !quic_need_more
        && !quic_zero_rtt
        && !view.has_ja4
        && outcome.action != RuleAction::Drop;
    if (need_dataset_tls || want_eager_tls) && !view.has_ja4 {
        if is_tcp && payload.len() >= 5 && payload[0] == 0x16 && payload[1] == 0x03 {
            let mut ja4 = [0u8; 36];
            match parse_tls_client_hello_buffered(payload, &mut ja4, tls_scratch) {
                TlsParseStatus::Complete(tls) => {
                    copy_tls_fields_to_view(
                        &mut view,
                        tls.has_sni,
                        tls.has_ech,
                        tls.sni,
                        tls.alpn,
                        tls.ja4,
                    );
                }
                TlsParseStatus::NeedMore if need_dataset_tls => {
                    need_more = true;
                }
                TlsParseStatus::NeedMore | TlsParseStatus::Truncated | TlsParseStatus::NotTls => {}
            }
        } else if !is_tcp
            && !quic_attempted
            && classify_quic_packet(payload) == QuicPacketKind::Initial
        {
            if need_dataset_tls
                && let Some(ctx) = quic_ctx
                && let Ok((flow_idx, stage2_idx)) =
                    ctx.ensure_quic_slot(pkt.flow_key, now_sec, report)
            {
                quic_slot = Some((flow_idx, Some(stage2_idx)));
                let mut ja4 = [0u8; 36];
                let reasm = &mut ctx.quic_reasms[stage2_idx.as_usize()];
                match reasm.process_initial(payload, &mut ja4, tls_scratch) {
                    QuicInitialOutcome::Complete(quic) => {
                        view.quic_is_quic = true;
                        view.quic_version = quic.version;
                        copy_tls_fields_to_view(
                            &mut view,
                            quic.has_sni,
                            quic.has_ech,
                            quic.sni,
                            quic.alpn,
                            quic.ja4,
                        );
                        if let Some(hdr) = parse_quic_long_header(payload) {
                            quic_meta = Some(capture_client_initial_meta(hdr, &view));
                        }
                    }
                    QuicInitialOutcome::NeedMore => {
                        need_more = true;
                        quic_need_more = true;
                    }
                    _ => {}
                }
            } else if want_eager_tls {
                let mut ja4 = [0u8; 36];
                eager_quic.reset();
                if let QuicInitialOutcome::Complete(quic) =
                    eager_quic.process_initial(payload, &mut ja4, tls_scratch)
                {
                    view.quic_is_quic = true;
                    view.quic_version = quic.version;
                    copy_tls_fields_to_view(
                        &mut view,
                        quic.has_sni,
                        quic.has_ech,
                        quic.sni,
                        quic.alpn,
                        quic.ja4,
                    );
                    if let Some(hdr) = parse_quic_long_header(payload) {
                        quic_meta = Some(capture_client_initial_meta(hdr, &view));
                    }
                }
            }
        }
    }

    let dataset_hit = (has_domain_deny
        && (view
            .tls_sni()
            .is_some_and(|s| datasets.matches_domain("domain_deny", s))
            || view
                .dns
                .as_ref()
                .is_some_and(|d| datasets.matches_domain("domain_deny", d.qname()))))
        || (has_ja4_deny
            && view.has_ja4
            && datasets.matches_ja4(
                "ja4_deny",
                core::str::from_utf8(&view.tls_ja4_buf).unwrap_or(""),
            ));
    if dataset_hit && outcome.action != RuleAction::Drop {
        outcome.action = RuleAction::Drop;
        outcome.mode = RuleMode::Enforce;
    }
    if let Some(entry) = migrated_entry
        && entry.blocked
        && outcome.action != RuleAction::Drop
    {
        outcome.action = RuleAction::Drop;
        outcome.mode = RuleMode::Enforce;
    }

    let mut explicit_zero_rtt_drop = false;
    if quic_zero_rtt {
        let is_explicit_drop = outcome.action == RuleAction::Drop
            && outcome
                .matched_rule_id
                .is_some_and(|id| (policy.rules()[id].needed_facts & FACT_QUIC) != 0);
        if !is_explicit_drop {
            return EvalResult::Pending {
                quic_buffered: false,
            };
        }
        explicit_zero_rtt_drop = true;
    } else if (need_more || quic_need_more) && !cur_overlap && !cur_truncated {
        let should_hold = outcome.matched_rule_id.is_none()
            || (quic_need_more
                && outcome
                    .matched_rule_id
                    .is_some_and(|id| (policy.rules()[id].needed_facts & FACT_TLS) != 0));
        if should_hold {
            return EvalResult::Pending {
                quic_buffered: matches!(quic_slot, Some((_, Some(_)))),
            };
        }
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

    let mut evasion_signals = 0u32;
    if view.tcp_overlap {
        evasion_signals |= EVASION_SIGNAL_TCP_OVERLAP;
    }
    if view.dpi_truncated {
        evasion_signals |= EVASION_SIGNAL_DPI_TRUNCATED;
    }
    if view.dns_mismatch {
        evasion_signals |= EVASION_SIGNAL_DNS_MISMATCH;
    }
    if view.ndp.mac_mismatch {
        evasion_signals |= EVASION_SIGNAL_NDP_MAC_MISMATCH;
    }
    if let Some(http) = view.http {
        if http.host_conflict {
            evasion_signals |= EVASION_SIGNAL_HTTP_HOST_CONFLICT;
        }
        if http.cl_te_conflict {
            evasion_signals |= EVASION_SIGNAL_HTTP_CL_TE_CONFLICT;
        }
        if http.invalid_ctl {
            evasion_signals |= EVASION_SIGNAL_HTTP_INVALID_CTL;
        }
        if http.path_traversal {
            evasion_signals |= EVASION_SIGNAL_HTTP_PATH_TRAVERSAL;
        }
    }
    if view.dns.is_some_and(|d| !d.valid_proto) {
        evasion_signals |= EVASION_SIGNAL_DNS_INVALID_PROTO;
    }

    let (dns_qname_hash, dns_etld1_hash, dns_qtype, dns_label_max_len, dns_rcode) =
        view.dns.as_ref().map_or((0, 0, 0, 0, 0), |dns| {
            let (qname_hash, etld1_hash) = if dns.valid_proto {
                let q = dns.qname();
                let e = dns.etld1();
                (
                    if q.is_empty() {
                        0
                    } else {
                        fnv1a_64_ascii_lower(q.as_bytes())
                    },
                    if e.is_empty() {
                        0
                    } else {
                        fnv1a_64_ascii_lower(e.as_bytes())
                    },
                )
            } else {
                (0, 0)
            };
            (
                qname_hash,
                etld1_hash,
                dns.qtype,
                dns.label_max_len,
                dns.rcode,
            )
        });
    let mut app_proto_id = if let Some(dns) = view.dns.as_ref()
        && dns.valid_proto
    {
        if dns.is_response { 5 } else { 4 }
    } else if view.quic_is_quic {
        2
    } else if view.has_ja4 {
        1
    } else if view.http.is_some() {
        3
    } else if view.ssh.is_some() {
        6
    } else if view.wg_kind.is_some() {
        7
    } else if view.ovpn.is_some() {
        8
    } else {
        0
    };
    if eager_fet_telemetry && !is_syn_no_payload && !payload.is_empty() {
        if app_proto_id == 0 {
            app_proto_id = classify_clear_proto_prefix(payload);
        }
        if (total_facts_requested & FACT_FET) == 0 && app_proto_id == 0 && view.dns.is_none() {
            view.fet_yes = classify_fet(&payload[..payload.len().min(256)]).is_fully_encrypted;
        }
    }

    let decision = FlowDecision {
        flow_key: pkt.flow_key,
        action: outcome.action,
        mode: outcome.mode,
        matched_rule_id: outcome.matched_rule_id,
        facts_requested: total_facts_requested,
        tls_has_ech: view.tls_has_ech,
        dns_valid_proto: view.dns.is_some_and(|d| d.valid_proto),
        fet_yes: view.fet_yes,
        tcp_overlap: view.tcp_overlap,
        dpi_truncated: view.dpi_truncated,
        sni_hash,
        etld1_hash,
        dns_qname_hash,
        dns_etld1_hash,
        ja4_hash,
        ja4t_hash: pre_ja4t.map_or(0, |j| j.hash),
        app_proto_id,
        dns_qtype,
        dns_label_max_len,
        dns_rcode,
        src_is_ep0: pkt.is_forward,
        evasion_signals,
    };
    let stateless_drop = !is_tcp
        && is_short_hint
        && migrated_entry.is_none()
        && outcome.mode == RuleMode::Enforce
        && outcome.action == RuleAction::Drop
        && (total_facts_requested & FACT_QUIC) != 0;
    report.decisions.push(decision);
    EvalResult::Decided {
        decision,
        quic_slot,
        quic_meta,
        explicit_zero_rtt_drop,
        stateless_drop,
    }
}

pub(super) fn tunnel_identity_hash(tunnel: &TunnelMeta) -> u64 {
    if tunnel.depth == 0 {
        return 0;
    }
    let (ep0, ep1) = if tunnel.outer_src_ip <= tunnel.outer_dst_ip {
        (&tunnel.outer_src_ip, &tunnel.outer_dst_ip)
    } else {
        (&tunnel.outer_dst_ip, &tunnel.outer_src_ip)
    };
    let mut buf = [0u8; 40];
    buf[0] = tunnel.depth;
    buf[1] = tunnel.outer_proto;
    buf[2] = tunnel.outer_ip_version;
    buf[3] = u8::from(tunnel.has_gre_key);
    buf[4..20].copy_from_slice(ep0);
    buf[20..36].copy_from_slice(ep1);
    buf[36..40].copy_from_slice(&tunnel.gre_key.to_be_bytes());
    fnv1a_64(&buf) | 1
}

pub(super) fn packet_meta_from_parsed(pkt: &ParsedIp<'_>) -> PacketMeta {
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
    use thunderwall_common::CanonicalFlowKey;
    use thunderwall_policy::{PolicyCompiler, RuleSpec};

    use super::super::{InspectionPipeline, PipelineConfig};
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
        let mut pipeline = InspectionPipeline::new(policy, &PipelineConfig::default());
        let (idx, _) = pipeline.flows.insert_or_evict(key, MonotonicSec::new(1));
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
            dns_qname_hash: 0,
            dns_etld1_hash: 0,
            ja4_hash: 0x33,
            ja4t_hash: 0x44,
            app_proto_id: 0,
            dns_qtype: 0,
            dns_label_max_len: 0,
            dns_rcode: 0,
            src_is_ep0: true,
            evasion_signals: 0,
        };
        pipeline.release_stage2_slot(s2);
        record_flow_decision(pipeline.flows.get_by_idx_mut(idx).unwrap(), &decision);

        let entry = pipeline.flows.get(&key).expect("flow remains in slab");
        assert_eq!(entry.hot.stage2_idx, Stage2Idx::NONE);
        assert_eq!(entry.hot.flags, FLOW_DECIDED | FLOW_ACTION_DROP);
        assert_eq!(entry.hot.eval_cursor, 0);
        assert_eq!(entry.meta.sni_hash, DomainHash::new(0x11));
        assert_eq!(entry.meta.etld1_hash, Etld1Hash::new(0x22));
        assert_eq!(entry.meta.ja4_hash, Ja4Hash::new(0x33));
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
