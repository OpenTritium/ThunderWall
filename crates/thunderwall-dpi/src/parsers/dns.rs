//! Zero-allocation DNS wire parser extracting objective atomic fields.

use core::marker::PhantomData;

use crate::hash::extract_etld1;

const DNS_HEADER_LEN: usize = 12;
const MAX_QUESTIONS: u16 = 4;
const MAX_ANSWERS: usize = 8;
const MAX_PTR_JUMPS: usize = 16;
const MAX_WIRE_NAME_LEN: usize = 255;

/// Parsed A or AAAA answer record (IPv4 occupies bytes `[0..4]`, zero-padded).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsAnswer {
    pub ip: [u8; 16],
    pub ip_version: u8,
    pub ttl: u32,
}

/// Objective atomic facts decoded from one DNS message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsFacts<'a> {
    pub valid_proto: bool,
    pub is_response: bool,
    pub txid: u16,
    pub rcode: u8,
    pub qtype: u16,
    pub qname_buf: [u8; MAX_WIRE_NAME_LEN],
    pub qname_len: u16,
    pub label_max_len: u8,
    pub answers: [DnsAnswer; MAX_ANSWERS],
    pub answer_count: u8,
    _lifetime: PhantomData<&'a [u8]>,
}

impl Default for DnsFacts<'_> {
    fn default() -> Self {
        Self::invalid()
    }
}

impl DnsFacts<'_> {
    const fn invalid() -> Self {
        Self {
            valid_proto: false,
            is_response: false,
            txid: 0,
            rcode: 0,
            qtype: 0,
            qname_buf: [0u8; MAX_WIRE_NAME_LEN],
            qname_len: 0,
            label_max_len: 0,
            answers: [DnsAnswer {
                ip: [0u8; 16],
                ip_version: 0,
                ttl: 0,
            }; MAX_ANSWERS],
            answer_count: 0,
            _lifetime: PhantomData,
        }
    }

    /// Returns the decoded query name (empty when invalid or absent).
    #[inline]
    pub fn qname(&self) -> &str {
        core::str::from_utf8(&self.qname_buf[..usize::from(self.qname_len)]).unwrap_or("")
    }

    /// Returns the registrable domain (`eTLD+1`) extracted from [`Self::qname`].
    #[inline]
    pub fn etld1(&self) -> &str {
        extract_etld1(self.qname())
    }
}

/// Parses a DNS-over-TCP message by validating and stripping its 2-byte length prefix.
pub fn parse_dns_tcp(payload: &[u8]) -> DnsFacts<'_> {
    if payload.len() < 2 {
        return DnsFacts::invalid();
    }
    let msg_len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    let Some(end) = 2usize.checked_add(msg_len) else {
        return DnsFacts::invalid();
    };
    if msg_len < DNS_HEADER_LEN || payload.len() < end {
        return DnsFacts::invalid();
    }
    parse_dns(&payload[2..end])
}

/// Parses a raw UDP DNS message into objective atomic facts (zero heap allocation).
pub fn parse_dns(payload: &[u8]) -> DnsFacts<'_> {
    if payload.len() < DNS_HEADER_LEN {
        return DnsFacts::invalid();
    }

    let txid = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let is_response = (flags & 0x8000) != 0;
    let opcode = ((flags >> 11) & 0x0f) as u8;
    let truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    let ancount = u16::from_be_bytes([payload[6], payload[7]]);

    // Sanity check opcode (QUERY/IQUERY/STATUS/NOTIFY/UPDATE) and question count.
    if opcode > 5 || opcode == 3 || qdcount > MAX_QUESTIONS {
        return DnsFacts::invalid();
    }
    if !is_response && opcode == 0 && qdcount == 0 {
        return DnsFacts::invalid();
    }

    let mut facts = DnsFacts::invalid();
    facts.txid = txid;
    facts.is_response = is_response;
    facts.rcode = rcode;

    let mut offset = DNS_HEADER_LEN;
    for q_idx in 0..qdcount {
        let Some((next, out_len, max_label)) = (if q_idx == 0 {
            decode_name(payload, offset, Some(&mut facts.qname_buf), true)
        } else {
            decode_name(payload, offset, None, false)
        }) else {
            return DnsFacts::invalid();
        };
        let Some(after_q) = next.checked_add(4) else {
            return DnsFacts::invalid();
        };
        if after_q > payload.len() {
            return DnsFacts::invalid();
        }
        if q_idx == 0 {
            facts.qname_len = out_len as u16;
            facts.label_max_len = max_label;
            facts.qtype = u16::from_be_bytes([payload[next], payload[next + 1]]);
        }
        offset = after_q;
    }

    if is_response && !parse_answers(payload, offset, ancount, truncated, &mut facts) {
        return DnsFacts::invalid();
    }

    facts.valid_proto = true;
    facts
}

fn parse_answers(
    payload: &[u8],
    mut offset: usize,
    ancount: u16,
    truncated: bool,
    facts: &mut DnsFacts<'_>,
) -> bool {
    for _ in 0..ancount {
        let Some((name_end, _, _)) = decode_name(payload, offset, None, false) else {
            return truncated;
        };
        let Some(rdata_start) = name_end.checked_add(10) else {
            return false;
        };
        if rdata_start > payload.len() {
            return truncated;
        }
        let rtype = u16::from_be_bytes([payload[name_end], payload[name_end + 1]]);
        let rclass = u16::from_be_bytes([payload[name_end + 2], payload[name_end + 3]]);
        let ttl = u32::from_be_bytes([
            payload[name_end + 4],
            payload[name_end + 5],
            payload[name_end + 6],
            payload[name_end + 7],
        ]);
        let rdlength = usize::from(u16::from_be_bytes([
            payload[name_end + 8],
            payload[name_end + 9],
        ]));
        let Some(rdata_end) = rdata_start.checked_add(rdlength) else {
            return false;
        };
        if rdata_end > payload.len() {
            return truncated;
        }

        let ans_idx = usize::from(facts.answer_count);
        if ans_idx < MAX_ANSWERS && rclass == 1 {
            if rtype == 1 && rdlength == 4 {
                let mut ip = [0u8; 16];
                ip[..4].copy_from_slice(&payload[rdata_start..rdata_end]);
                facts.answers[ans_idx] = DnsAnswer {
                    ip,
                    ip_version: 4,
                    ttl,
                };
                facts.answer_count += 1;
            } else if rtype == 28 && rdlength == 16 {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&payload[rdata_start..rdata_end]);
                facts.answers[ans_idx] = DnsAnswer {
                    ip,
                    ip_version: 6,
                    ttl,
                };
                facts.answer_count += 1;
            }
        }
        offset = rdata_end;
    }
    true
}

fn decode_name(
    msg: &[u8],
    start: usize,
    mut out: Option<&mut [u8; MAX_WIRE_NAME_LEN]>,
    validate_ascii: bool,
) -> Option<(usize, usize, u8)> {
    let mut offset = start;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut wire_len = 0usize;
    let mut out_len = 0usize;
    let mut max_label = 0u8;

    loop {
        if offset >= msg.len() {
            return None;
        }
        let len_byte = msg[offset];
        match len_byte & 0xc0 {
            0xc0 => {
                if offset + 1 >= msg.len() {
                    return None;
                }
                jumps += 1;
                if jumps > MAX_PTR_JUMPS {
                    return None;
                }
                let ptr = usize::from(u16::from_be_bytes([len_byte & 0x3f, msg[offset + 1]]));
                // Reject header jumps, self-loops, and forward compression pointers.
                if ptr < DNS_HEADER_LEN || ptr >= offset {
                    return None;
                }
                if next_offset.is_none() {
                    next_offset = Some(offset + 2);
                }
                offset = ptr;
            }
            0x00 => {
                if len_byte == 0 {
                    wire_len += 1;
                    if wire_len > MAX_WIRE_NAME_LEN {
                        return None;
                    }
                    let end = next_offset.unwrap_or(offset + 1);
                    return Some((end, out_len, max_label));
                }
                let label_len = usize::from(len_byte);
                let label_start = offset + 1;
                let label_end = label_start.checked_add(label_len)?;
                if label_end > msg.len() {
                    return None;
                }
                wire_len += 1 + label_len;
                if wire_len > MAX_WIRE_NAME_LEN {
                    return None;
                }
                let label = &msg[label_start..label_end];
                if validate_ascii && label.iter().any(|&b| !(0x21..=0x7e).contains(&b)) {
                    return None;
                }
                if let Some(buf) = out.as_deref_mut() {
                    let sep = usize::from(out_len > 0);
                    if out_len + sep + label_len > buf.len() {
                        return None;
                    }
                    if sep == 1 {
                        buf[out_len] = b'.';
                        out_len += 1;
                    }
                    buf[out_len..out_len + label_len].copy_from_slice(label);
                    out_len += label_len;
                }
                max_label = max_label.max(len_byte);
                offset = label_end;
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_name(buf: &mut Vec<u8>, name: &str) {
        for label in name.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
    }

    fn build_query(txid: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&txid.to_be_bytes());
        msg.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
        msg.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        msg.extend_from_slice(&0u16.to_be_bytes()); // ancount
        msg.extend_from_slice(&0u16.to_be_bytes()); // nscount
        msg.extend_from_slice(&0u16.to_be_bytes()); // arcount
        push_name(&mut msg, name);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes()); // IN
        msg
    }

    #[test]
    fn parses_standard_query_and_long_txt_tunnel_fields() {
        let q = build_query(0x1234, "www.example.com", 1);
        let facts = parse_dns(&q);
        assert!(facts.valid_proto);
        assert!(!facts.is_response);
        assert_eq!(facts.txid, 0x1234);
        assert_eq!(facts.rcode, 0);
        assert_eq!(facts.qtype, 1);
        assert_eq!(facts.qname(), "www.example.com");
        assert_eq!(facts.etld1(), "example.com");
        assert_eq!(facts.label_max_len, 7);

        let long_label = "a".repeat(52);
        let tunnel_name = format!("{long_label}.sub.evil.com");
        let tq = build_query(0xabcd, &tunnel_name, 16);
        let tf = parse_dns(&tq);
        assert!(tf.valid_proto);
        assert_eq!(tf.qtype, 16);
        assert_eq!(tf.label_max_len, 52);
        assert_eq!(usize::from(tf.qname_len), tunnel_name.len());
        assert_eq!(tf.qname(), tunnel_name);
        assert_eq!(tf.etld1(), "evil.com");
    }

    #[test]
    fn parses_response_with_a_and_aaaa_answers_via_compression_pointer() {
        let mut msg = Vec::new();
        msg.extend_from_slice(&0xbeefu16.to_be_bytes());
        msg.extend_from_slice(&0x8180u16.to_be_bytes()); // response, NOERROR
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&2u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        push_name(&mut msg, "api.sub.co.uk"); // starts at offset 12
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());

        // Answer 1: A record using compression pointer to offset 12
        msg.extend_from_slice(&[0xc0, 0x0c]);
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[93, 184, 216, 34]);

        // Answer 2: AAAA record using compression pointer to offset 12
        msg.extend_from_slice(&[0xc0, 0x0c]);
        msg.extend_from_slice(&28u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&120u32.to_be_bytes());
        msg.extend_from_slice(&16u16.to_be_bytes());
        let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        msg.extend_from_slice(&v6);

        let facts = parse_dns(&msg);
        assert!(facts.valid_proto);
        assert!(facts.is_response);
        assert_eq!(facts.qname(), "api.sub.co.uk");
        assert_eq!(facts.etld1(), "sub.co.uk");
        assert_eq!(facts.answer_count, 2);
        assert_eq!(facts.answers[0].ip_version, 4);
        assert_eq!(&facts.answers[0].ip[..4], &[93, 184, 216, 34]);
        assert_eq!(facts.answers[0].ttl, 300);
        assert_eq!(facts.answers[1].ip_version, 6);
        assert_eq!(facts.answers[1].ip, v6);
        assert_eq!(facts.answers[1].ttl, 120);
    }

    #[test]
    fn rejects_pointer_loops_forward_jumps_and_deep_chains() {
        // Self-loop at offset 12 pointing to offset 12.
        let mut self_loop = vec![0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        self_loop.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert!(!parse_dns(&self_loop).valid_proto);

        // Forward jump at offset 12 pointing to offset 14.
        let mut forward = vec![0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        forward.extend_from_slice(&[0xc0, 0x0e, 0, 0, 1, 0, 1]);
        assert!(!parse_dns(&forward).valid_proto);

        // Indirect loop through prior label caught by MAX_PTR_JUMPS.
        let mut indirect = vec![0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        indirect.extend_from_slice(&[1, b'a', 0xc0, 0x0c, 0, 1, 0, 1]);
        assert!(!parse_dns(&indirect).valid_proto);

        // Chain of 18 backward jumps across answers (exceeds MAX_PTR_JUMPS = 16).
        let mut q2_msg = vec![0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 18, 0, 0, 0, 0];
        q2_msg.extend_from_slice(&[1, b'z', 0, 0, 1, 0, 1]);
        let mut target = 12u16;
        for _ in 0..18 {
            let ptr_offset = q2_msg.len() as u16;
            q2_msg.extend_from_slice(&(0xc000u16 | target).to_be_bytes());
            q2_msg.extend_from_slice(&[0, 16, 0, 1, 0, 0, 0, 1, 0, 0]);
            target = ptr_offset;
        }
        assert!(!parse_dns(&q2_msg).valid_proto);
    }

    #[test]
    fn parses_dns_tcp_and_rejects_truncated_and_ciphertext() {
        let q = build_query(0x4321, "tcp.example.org", 28);
        let mut tcp = Vec::with_capacity(2 + q.len());
        tcp.extend_from_slice(&(q.len() as u16).to_be_bytes());
        tcp.extend_from_slice(&q);
        let facts = parse_dns_tcp(&tcp);
        assert!(facts.valid_proto);
        assert_eq!(facts.qname(), "tcp.example.org");
        assert_eq!(facts.qtype, 28);

        // Truncated TCP length prefix and body.
        assert!(!parse_dns_tcp(&tcp[..1]).valid_proto);
        assert!(!parse_dns_tcp(&tcp[..tcp.len() - 1]).valid_proto);
        // Truncated UDP header and question.
        assert!(!parse_dns(&q[..8]).valid_proto);
        assert!(!parse_dns(&q[..q.len() - 2]).valid_proto);
        // Non-DNS binary ciphertext.
        let garbage = [
            0x1f, 0x8b, 0x08, 0x99, 0xab, 0xcd, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0xfe, 0xff,
        ];
        assert!(!parse_dns(&garbage).valid_proto);
    }
}
