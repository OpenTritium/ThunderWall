//! Lazy DPI fact provider methods for [`EvalRunner`].

use thunderwall_common::{
    DomainHash, Etld1Hash, FACT_DNS, FACT_DNS_CACHE_HIT, FACT_DNS_MISMATCH, FACT_DPI_TRUNCATED,
    FACT_FET, FACT_HTTP, FACT_JA4T, FACT_L3_L4, FACT_NDP, FACT_OPENVPN, FACT_PLUGIN, FACT_QUIC,
    FACT_SSH, FACT_TCP_OVERLAP, FACT_TLS, FACT_TUNNEL, FACT_WIREGUARD,
};
use thunderwall_dpi::parsers::dns::{parse_dns, parse_dns_tcp};
use thunderwall_dpi::parsers::http::{HttpParseStatus, parse_http1_request};
use thunderwall_dpi::parsers::ndp::parse_ndp;
use thunderwall_dpi::parsers::quic::{
    QuicInitialOutcome, QuicLongKind, QuicPacketClass, QuicVersion, classify_quic_packet,
    parse_quic_long_header,
};
use thunderwall_dpi::parsers::tls::{TlsParseStatus, parse_tls_client_hello_buffered};
use thunderwall_dpi::parsers::tunnels::{
    parse_openvpn_outer, parse_ssh_banner, parse_wireguard_outer,
};
use thunderwall_dpi::{AppPluginInput, AppPluginStatus, DnsEntry, classify_fet};
use thunderwall_policy::FactEnsureOutcome;

use super::{EvalRunner, PassFlags, QuicPhase};
use crate::pipeline::fact_view::{DnsView, LiveFactView, copy_tls_fields_to_view};
use crate::pipeline::quic::capture_client_initial_meta;

impl<'a> EvalRunner<'_, '_, '_, 'a, '_> {
    pub fn provide_missing(
        &mut self,
        missing: u32,
        initial_bits: u32,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> FactEnsureOutcome {
        const SYN_ALLOWED_FACTS: u32 = FACT_L3_L4 | FACT_JA4T | FACT_TUNNEL;

        let pending_before = pass.pending_facts;
        let mut provided = 0u32;
        if self.spec.transport.is_syn_no_payload() {
            if (missing & FACT_JA4T) != 0 {
                v.ja4t = self.spec.pre_ja4t;
                provided |= FACT_JA4T;
            }
            if (missing & !SYN_ALLOWED_FACTS) != 0 {
                self.mark_need_more(pass, missing & !SYN_ALLOWED_FACTS);
            }
            pass.pass_attempted |= missing | provided;
            let pending = if self.pending_suppressed(pass) {
                pass.pending_facts = 0;
                0
            } else {
                pass.pending_facts & !pending_before
            };
            return FactEnsureOutcome { provided, pending };
        }
        if (missing & FACT_JA4T) != 0 {
            v.ja4t = self.spec.pre_ja4t;
            provided |= FACT_JA4T;
        }
        if (missing & FACT_NDP) != 0 {
            v.ndp = parse_ndp(
                self.pkt.ip_version,
                self.pkt.ip_proto,
                self.meta.src_ip,
                self.meta.dst_ip,
                self.pkt.hop_limit,
                self.pkt.src_mac,
                self.pkt.l4_payload,
            );
            provided |= FACT_NDP;
        }
        let dns_entry = if (missing & (FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH)) != 0 {
            self.dns_cache
                .lookup(self.meta.src_ip, self.meta.dst_ip, self.now_sec)
        } else {
            None
        };
        let mut want = missing;
        if (missing & FACT_DNS_MISMATCH) != 0
            && dns_entry.is_some()
            && v.tls_sni().is_none()
            && v.http.is_none()
        {
            if self.spec.transport.is_tcp() {
                want |= (FACT_TLS | FACT_HTTP) & !(initial_bits | pass.pass_attempted);
            } else if self.state.quic_phase == QuicPhase::Uninspected {
                want |= FACT_TLS | FACT_QUIC;
            }
        }
        if (want & FACT_DNS) != 0 {
            v.dns = DnsView::from_parsed(if self.spec.transport.is_tcp() {
                parse_dns_tcp(self.spec.payload)
            } else {
                parse_dns(self.spec.payload)
            });
            provided |= FACT_DNS;
        }
        if self.spec.transport.is_tcp() {
            provided |= self.provide_tcp_tls_quic(want, v, pass);
        } else if (want & (FACT_TLS | FACT_QUIC)) != 0
            && self.state.quic_phase == QuicPhase::Uninspected
        {
            provided |= self.provide_udp_quic(missing, v, pass);
        }
        provided |= self.provide_aux_facts(missing, want, dns_entry, v, pass);
        pass.pass_attempted |= if pass.need_more {
            (missing & !FACT_DNS_MISMATCH) | provided
        } else {
            missing | provided
        };
        let pending = if self.pending_suppressed(pass) {
            pass.pending_facts = 0;
            0
        } else {
            pass.pending_facts & !pending_before
        };
        FactEnsureOutcome { provided, pending }
    }

    fn provide_tcp_tls_quic(
        &mut self,
        want: u32,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> u32 {
        let mut provided = 0u32;
        if (want & FACT_TLS) != 0 {
            match parse_tls_client_hello_buffered(self.spec.payload, self.tls_scratch) {
                TlsParseStatus::Complete(tls) => {
                    copy_tls_fields_to_view(
                        v,
                        tls.has_sni,
                        tls.sni,
                        tls.has_ech,
                        tls.alpn,
                        tls.ja4,
                    );
                    provided |= FACT_TLS;
                }
                TlsParseStatus::NeedMore => self.mark_need_more(pass, FACT_TLS),
                TlsParseStatus::Truncated => {
                    v.dpi_truncated = true;
                    pass.newly_flagged_truncated = true;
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
        provided
    }

    fn provide_udp_quic(
        &mut self,
        missing: u32,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> u32 {
        self.state.quic_phase = QuicPhase::Done;
        if self.quic_ctx.is_none() {
            if (missing & FACT_QUIC) != 0 {
                v.quic_is_quic = false;
                v.quic_version = 0;
                v.quic_is_0rtt = false;
                return FACT_QUIC;
            }
            return 0;
        }
        let payload = self.spec.payload;
        match classify_quic_packet(payload) {
            QuicPacketClass::Long {
                kind: QuicLongKind::Initial,
                version,
            } => self.handle_quic_initial(version, v, pass),
            QuicPacketClass::Long {
                kind: QuicLongKind::ZeroRtt,
                version,
            } => {
                v.quic_is_quic = true;
                v.quic_version = version.as_u32();
                v.quic_is_0rtt = true;
                self.state.quic_phase = QuicPhase::ZeroRtt;
                pass.need_more = true;
                self.report.quic_0rtt_held += 1;
                FACT_QUIC
            }
            QuicPacketClass::Long {
                kind: QuicLongKind::Handshake | QuicLongKind::Retry,
                version,
            } => {
                v.quic_is_quic = true;
                v.quic_version = version.as_u32();
                v.quic_is_0rtt = false;
                FACT_QUIC
            }
            QuicPacketClass::ShortOrOther | QuicPacketClass::NotQuic => {
                v.quic_is_quic = false;
                v.quic_version = 0;
                v.quic_is_0rtt = false;
                FACT_QUIC
            }
        }
    }

    fn handle_quic_initial(
        &mut self,
        version: QuicVersion,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> u32 {
        let payload = self.spec.payload;
        let ctx = self
            .quic_ctx
            .as_deref_mut()
            .expect("checked Some before handle_quic_initial");
        v.quic_is_quic = true;
        v.quic_version = version.as_u32();
        v.quic_is_0rtt = false;
        match ctx.ensure_quic_slot(self.pkt.flow_key, self.now_sec, self.report) {
            Ok((flow_idx, stage2_idx)) => {
                self.state.quic_slot = Some((flow_idx, Some(stage2_idx)));
                let reasm = &mut ctx.quic_reasms[stage2_idx.as_usize()];
                match reasm.process_initial(payload, self.tls_scratch) {
                    QuicInitialOutcome::Complete(quic) => {
                        v.quic_version = quic.version.as_u32();
                        copy_tls_fields_to_view(
                            v,
                            quic.has_sni,
                            quic.sni,
                            quic.has_ech,
                            quic.alpn,
                            quic.ja4,
                        );
                        if let Some(hdr) = parse_quic_long_header(payload) {
                            self.state.quic_meta = Some(capture_client_initial_meta(hdr, v));
                        }
                        FACT_TLS | FACT_QUIC
                    }
                    QuicInitialOutcome::NeedMore => {
                        self.mark_need_more(pass, FACT_TLS);
                        self.state.quic_phase = QuicPhase::NeedMore;
                        FACT_QUIC
                    }
                    QuicInitialOutcome::ZeroRtt => {
                        v.quic_is_0rtt = true;
                        self.state.quic_phase = QuicPhase::ZeroRtt;
                        pass.need_more = true;
                        self.report.quic_0rtt_held += 1;
                        FACT_QUIC
                    }
                    QuicInitialOutcome::OverlapDetected => {
                        v.tcp_overlap = true;
                        pass.newly_flagged_overlap = true;
                        if let Some(hdr) = parse_quic_long_header(payload) {
                            self.state.quic_meta = Some(capture_client_initial_meta(hdr, v));
                        }
                        FACT_TCP_OVERLAP | FACT_TLS | FACT_QUIC
                    }
                    QuicInitialOutcome::Truncated => {
                        v.dpi_truncated = true;
                        pass.newly_flagged_truncated = true;
                        if let Some(hdr) = parse_quic_long_header(payload) {
                            self.state.quic_meta = Some(capture_client_initial_meta(hdr, v));
                        }
                        FACT_DPI_TRUNCATED | FACT_TLS | FACT_QUIC
                    }
                    QuicInitialOutcome::DecryptFailed => {
                        // Keep waiting if an authenticated Initial fragment is already buffered so
                        // a spoofed bad-tag datagram cannot short-circuit an in-progress handshake.
                        if reasm.packet_count() > 0 {
                            self.mark_need_more(pass, FACT_TLS);
                            self.state.quic_phase = QuicPhase::NeedMore;
                        }
                        FACT_QUIC
                    }
                    QuicInitialOutcome::NotQuic => {
                        v.quic_is_quic = false;
                        v.quic_version = 0;
                        FACT_QUIC
                    }
                }
            }
            Err(flow_idx) => {
                self.state.quic_slot = Some((flow_idx, None));
                v.dpi_truncated = true;
                pass.newly_flagged_truncated = true;
                FACT_DPI_TRUNCATED | FACT_TLS | FACT_QUIC
            }
        }
    }

    fn provide_aux_facts(
        &mut self,
        missing: u32,
        want: u32,
        dns_entry: Option<DnsEntry>,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> u32 {
        let mut provided = 0u32;
        let is_tcp = self.spec.transport.is_tcp();
        let payload = self.spec.payload;
        if (want & FACT_HTTP) != 0 && (v.tls_sni().is_none() || (missing & FACT_HTTP) != 0) {
            match parse_http1_request(payload) {
                HttpParseStatus::Complete(http) => {
                    v.http = Some(http);
                    provided |= FACT_HTTP;
                }
                HttpParseStatus::NeedMore => self.mark_need_more(pass, FACT_HTTP),
                HttpParseStatus::Truncated => {
                    v.dpi_truncated = true;
                    pass.newly_flagged_truncated = true;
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
            match parse_ssh_banner(payload) {
                Some(ssh) => {
                    v.ssh = Some(ssh);
                    provided |= FACT_SSH;
                }
                None if is_tcp && !self.spec.truncated && ssh_banner_needs_more(payload) => {
                    self.mark_need_more(pass, FACT_SSH);
                }
                None => {
                    v.ssh = None;
                    provided |= FACT_SSH;
                }
            }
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
            if let Some(dispatcher) = self.plugin_dispatcher.as_deref_mut() {
                let input = AppPluginInput {
                    src_port: self.meta.src_port,
                    dst_port: self.meta.dst_port,
                    ip_proto: self.meta.ip_proto,
                    ip_version: self.meta.ip_version,
                    is_reverse: !self.pkt.is_forward,
                    call_index: 0,
                };
                match dispatcher.inspect_packet(self.spec.flow_slot, &input, payload) {
                    (AppPluginStatus::Matched, facts) => {
                        v.plugin = Some(facts);
                        provided |= FACT_PLUGIN;
                    }
                    (AppPluginStatus::NeedMore, _) if is_tcp && !self.spec.truncated => {
                        self.mark_need_more(pass, FACT_PLUGIN);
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
                } else if !pass.need_more {
                    v.dns_mismatch = false;
                    provided |= FACT_DNS_MISMATCH;
                } else if !self.pending_suppressed(pass) {
                    pass.pending_facts |= FACT_DNS_MISMATCH;
                }
            } else {
                v.dns_cache_hit = false;
                v.dns_mismatch = false;
                provided |= FACT_DNS_CACHE_HIT | FACT_DNS_MISMATCH;
            }
        }
        provided
    }
}

fn ssh_banner_needs_more(payload: &[u8]) -> bool {
    if payload.is_empty() || b"SSH-2.0-".starts_with(payload) || b"SSH-1.99-".starts_with(payload) {
        return true;
    }
    (payload.starts_with(b"SSH-2.0-") || payload.starts_with(b"SSH-1.99-"))
        && payload.len() < 255
        && !payload.contains(&b'\n')
}
