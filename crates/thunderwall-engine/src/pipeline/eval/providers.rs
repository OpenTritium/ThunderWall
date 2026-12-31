//! Lazy DPI fact provider methods for [`EvalRunner`].

use thunderwall_common::{DomainHash, Etld1Hash, FactMask};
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
use crate::pipeline::fact_view::{DnsView, FactFlags, LiveFactView, copy_tls_fields_to_view};
use crate::pipeline::quic::capture_client_initial_meta;

impl<'a> EvalRunner<'_, '_, '_, 'a, '_> {
    pub fn provide_missing(
        &mut self,
        missing: FactMask,
        initial_bits: FactMask,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> FactEnsureOutcome {
        const SYN_ALLOWED_FACTS: FactMask = FactMask::L3_L4
            .union(FactMask::JA4T)
            .union(FactMask::TUNNEL);

        let pending_before = pass.pending_facts;
        let mut provided = FactMask::EMPTY;
        if self.spec.transport.is_syn_no_payload() {
            if missing.intersects(FactMask::JA4T) {
                v.ja4t = self.spec.pre_ja4t;
                provided |= FactMask::JA4T;
            }
            let deferred = missing.without(SYN_ALLOWED_FACTS);
            if !deferred.is_empty() {
                self.mark_need_more(pass, deferred);
            }
            pass.pass_attempted |= missing | provided;
            let pending = if self.pending_suppressed(pass) {
                pass.pending_facts = FactMask::EMPTY;
                FactMask::EMPTY
            } else {
                pass.pending_facts.without(pending_before)
            };
            return FactEnsureOutcome { provided, pending };
        }
        if missing.intersects(FactMask::JA4T) {
            v.ja4t = self.spec.pre_ja4t;
            provided |= FactMask::JA4T;
        }
        if missing.intersects(FactMask::NDP) {
            v.ndp = parse_ndp(
                self.meta.ips,
                self.pkt.ip_proto,
                self.pkt.hop_limit,
                self.pkt.src_mac,
                self.pkt.l4_payload,
            );
            provided |= FactMask::NDP;
        }
        let dns_entry = if missing.intersects(FactMask::DNS_CACHE_HIT | FactMask::DNS_MISMATCH) {
            self.dns_cache
                .lookup(self.meta.ips.src(), self.meta.ips.dst(), self.now_sec)
        } else {
            None
        };
        let mut want = missing;
        if missing.intersects(FactMask::DNS_MISMATCH)
            && dns_entry.is_some()
            && v.tls_sni().is_none()
            && v.http.is_none()
        {
            if self.spec.transport.is_tcp() {
                want |=
                    (FactMask::TLS | FactMask::HTTP).without(initial_bits | pass.pass_attempted);
            } else if self.state.quic_phase == QuicPhase::Uninspected {
                want |= FactMask::TLS | FactMask::QUIC;
            }
        }
        if want.intersects(FactMask::DNS) {
            v.dns = DnsView::from_parsed(if self.spec.transport.is_tcp() {
                parse_dns_tcp(self.spec.payload)
            } else {
                parse_dns(self.spec.payload)
            });
            provided |= FactMask::DNS;
        }
        if self.spec.transport.is_tcp() {
            provided |= self.provide_tcp_tls_quic(want, v, pass);
        } else if want.intersects(FactMask::TLS | FactMask::QUIC)
            && self.state.quic_phase == QuicPhase::Uninspected
        {
            provided |= self.provide_udp_quic(missing, v, pass);
        }
        provided |= self.provide_aux_facts(missing, want, dns_entry, v, pass);
        pass.pass_attempted |= if pass.need_more {
            missing.without(FactMask::DNS_MISMATCH) | provided
        } else {
            missing | provided
        };
        let pending = if self.pending_suppressed(pass) {
            pass.pending_facts = FactMask::EMPTY;
            FactMask::EMPTY
        } else {
            pass.pending_facts.without(pending_before)
        };
        FactEnsureOutcome { provided, pending }
    }

    fn provide_tcp_tls_quic(
        &mut self,
        want: FactMask,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> FactMask {
        let mut provided = FactMask::EMPTY;
        if want.intersects(FactMask::TLS) {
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
                    provided |= FactMask::TLS;
                }
                TlsParseStatus::NeedMore => self.mark_need_more(pass, FactMask::TLS),
                TlsParseStatus::Truncated => {
                    v.flags.set(FactFlags::DPI_TRUNCATED, true);
                    pass.newly_flagged_truncated = true;
                    provided |= FactMask::DPI_TRUNCATED | FactMask::TLS;
                }
                TlsParseStatus::NotTls => {}
            }
        }
        if want.intersects(FactMask::QUIC) {
            v.quic.set_non_quic();
            provided |= FactMask::QUIC;
        }
        provided
    }

    fn provide_udp_quic(
        &mut self,
        missing: FactMask,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> FactMask {
        self.state.quic_phase = QuicPhase::Done;
        if self.quic_ctx.is_none() {
            if missing.intersects(FactMask::QUIC) {
                v.quic.set_non_quic();
                return FactMask::QUIC;
            }
            return FactMask::EMPTY;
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
                v.quic.set_quic(version.as_u32(), true);
                self.state.quic_phase = QuicPhase::ZeroRtt;
                pass.need_more = true;
                self.report.quic_0rtt_held += 1;
                FactMask::QUIC
            }
            QuicPacketClass::Long {
                kind: QuicLongKind::Handshake | QuicLongKind::Retry,
                version,
            } => {
                v.quic.set_quic(version.as_u32(), false);
                FactMask::QUIC
            }
            QuicPacketClass::ShortOrOther | QuicPacketClass::NotQuic => {
                v.quic.set_non_quic();
                FactMask::QUIC
            }
        }
    }

    fn handle_quic_initial(
        &mut self,
        version: QuicVersion,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> FactMask {
        let payload = self.spec.payload;
        let ctx = self
            .quic_ctx
            .as_deref_mut()
            .expect("checked Some before handle_quic_initial");
        v.quic.set_quic(version.as_u32(), false);
        match ctx.ensure_quic_slot(self.pkt.flow_key, self.now_sec, self.report) {
            Ok((flow_idx, stage2_idx)) => {
                self.state.quic_slot = Some((flow_idx, Some(stage2_idx)));
                let reasm = &mut ctx.store.stage2_slots[stage2_idx.as_usize()].quic_reasm;
                match reasm.process_initial(payload, self.tls_scratch) {
                    QuicInitialOutcome::Complete(quic) => {
                        v.quic.version = quic.version.as_u32();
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
                        FactMask::TLS | FactMask::QUIC
                    }
                    QuicInitialOutcome::NeedMore => {
                        self.mark_need_more(pass, FactMask::TLS);
                        self.state.quic_phase = QuicPhase::NeedMore;
                        FactMask::QUIC
                    }
                    QuicInitialOutcome::ZeroRtt => {
                        v.quic.set_quic(version.as_u32(), true);
                        self.state.quic_phase = QuicPhase::ZeroRtt;
                        pass.need_more = true;
                        self.report.quic_0rtt_held += 1;
                        FactMask::QUIC
                    }
                    QuicInitialOutcome::OverlapDetected => {
                        v.flags.set(FactFlags::TCP_OVERLAP, true);
                        pass.newly_flagged_overlap = true;
                        if let Some(hdr) = parse_quic_long_header(payload) {
                            self.state.quic_meta = Some(capture_client_initial_meta(hdr, v));
                        }
                        FactMask::TCP_OVERLAP | FactMask::TLS | FactMask::QUIC
                    }
                    QuicInitialOutcome::Truncated => {
                        v.flags.set(FactFlags::DPI_TRUNCATED, true);
                        pass.newly_flagged_truncated = true;
                        if let Some(hdr) = parse_quic_long_header(payload) {
                            self.state.quic_meta = Some(capture_client_initial_meta(hdr, v));
                        }
                        FactMask::DPI_TRUNCATED | FactMask::TLS | FactMask::QUIC
                    }
                    QuicInitialOutcome::DecryptFailed => {
                        // Keep waiting if an authenticated Initial fragment is already buffered so
                        // a spoofed bad-tag datagram cannot short-circuit an in-progress handshake.
                        if reasm.packet_count() > 0 {
                            self.mark_need_more(pass, FactMask::TLS);
                            self.state.quic_phase = QuicPhase::NeedMore;
                        }
                        FactMask::QUIC
                    }
                    QuicInitialOutcome::NotQuic => {
                        v.quic.set_non_quic();
                        FactMask::QUIC
                    }
                }
            }
            Err(flow_idx) => {
                self.state.quic_slot = Some((flow_idx, None));
                v.flags.set(FactFlags::DPI_TRUNCATED, true);
                pass.newly_flagged_truncated = true;
                FactMask::DPI_TRUNCATED | FactMask::TLS | FactMask::QUIC
            }
        }
    }

    fn provide_aux_facts(
        &mut self,
        missing: FactMask,
        want: FactMask,
        dns_entry: Option<DnsEntry>,
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> FactMask {
        let mut provided = FactMask::EMPTY;
        let is_tcp = self.spec.transport.is_tcp();
        let payload = self.spec.payload;
        if want.intersects(FactMask::HTTP)
            && (v.tls_sni().is_none() || missing.intersects(FactMask::HTTP))
        {
            match parse_http1_request(payload) {
                HttpParseStatus::Complete(http) => {
                    v.http = Some(http);
                    provided |= FactMask::HTTP;
                }
                HttpParseStatus::NeedMore => self.mark_need_more(pass, FactMask::HTTP),
                HttpParseStatus::Truncated => {
                    v.flags.set(FactFlags::DPI_TRUNCATED, true);
                    pass.newly_flagged_truncated = true;
                    provided |= FactMask::DPI_TRUNCATED | FactMask::HTTP;
                }
                HttpParseStatus::NotHttp => {}
            }
        }
        if missing.intersects(FactMask::FET) {
            v.flags.set(
                FactFlags::FET_YES,
                classify_fet(payload).is_fully_encrypted(),
            );
            provided |= FactMask::FET;
        }
        if missing.intersects(FactMask::SSH) {
            match parse_ssh_banner(payload) {
                Some(ssh) => {
                    v.ssh = Some(ssh);
                    provided |= FactMask::SSH;
                }
                None if is_tcp && !self.spec.truncated && ssh_banner_needs_more(payload) => {
                    self.mark_need_more(pass, FactMask::SSH);
                }
                None => {
                    v.ssh = None;
                    provided |= FactMask::SSH;
                }
            }
        }
        if missing.intersects(FactMask::WIREGUARD) {
            v.wg_kind = if is_tcp {
                None
            } else {
                parse_wireguard_outer(payload)
            };
            provided |= FactMask::WIREGUARD;
        }
        if missing.intersects(FactMask::OPENVPN) {
            v.ovpn = parse_openvpn_outer(payload, is_tcp);
            provided |= FactMask::OPENVPN;
        }
        if missing.intersects(FactMask::PLUGIN) {
            provided |= self.provide_plugin_fact(is_tcp, payload, v, pass);
        }
        if missing.intersects(FactMask::DNS_CACHE_HIT | FactMask::DNS_MISMATCH) {
            if let Some(entry) = dns_entry {
                v.flags.set(FactFlags::DNS_CACHE_HIT, true);
                provided |= FactMask::DNS_CACHE_HIT;
                let domain = v.tls_sni().or_else(|| v.http.and_then(|h| h.host));
                if let Some(dom) = domain {
                    let d_hash = DomainHash::from_domain(dom);
                    let e_hash = Etld1Hash::from_domain(dom);
                    v.flags.set(
                        FactFlags::DNS_MISMATCH,
                        d_hash != entry.domain_hash && e_hash != entry.etld1_hash,
                    );
                    provided |= FactMask::DNS_MISMATCH;
                } else if !pass.need_more {
                    v.flags.set(FactFlags::DNS_MISMATCH, false);
                    provided |= FactMask::DNS_MISMATCH;
                } else if !self.pending_suppressed(pass) {
                    pass.pending_facts |= FactMask::DNS_MISMATCH;
                }
            } else {
                v.flags.set(FactFlags::DNS_CACHE_HIT, false);
                v.flags.set(FactFlags::DNS_MISMATCH, false);
                provided |= FactMask::DNS_CACHE_HIT | FactMask::DNS_MISMATCH;
            }
        }
        provided
    }

    fn provide_plugin_fact(
        &mut self,
        is_tcp: bool,
        payload: &[u8],
        v: &mut LiveFactView<'a, '_>,
        pass: &mut PassFlags,
    ) -> FactMask {
        let Some(dispatcher) = self.plugin_dispatcher.as_deref_mut() else {
            v.plugin = None;
            return FactMask::PLUGIN;
        };
        let input = AppPluginInput {
            src_port: self.meta.src_port,
            dst_port: self.meta.dst_port,
            ip_proto: self.meta.ip_proto,
            ip_version: self.meta.ips.version(),
            is_reverse: !self.pkt.is_forward,
            call_index: 0,
        };
        match dispatcher.inspect_packet(self.spec.flow_slot, &input, payload) {
            (AppPluginStatus::Matched, facts) => {
                v.plugin = Some(facts);
                FactMask::PLUGIN
            }
            (AppPluginStatus::NeedMore, _) if is_tcp && !self.spec.truncated => {
                self.mark_need_more(pass, FactMask::PLUGIN);
                FactMask::EMPTY
            }
            _ => {
                v.plugin = None;
                FactMask::PLUGIN
            }
        }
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
