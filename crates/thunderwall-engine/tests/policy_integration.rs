//! Wave 2 cross-crate integration tests:
//! - TLS mid-SNI record-split evasion caught by `parse_tls_client_hello_buffered`
//! - Symbolic DNS `qtype`/`rcode` rule compilation & execution
//! - LKG binary encode/decode -> compile -> replay roundtrip
//! - Cross-crate `EstablishedFingerprint` hash parity (`thunderwall-dpi` -> `thunderwall-policy`)

use std::io::Cursor;

use thunderwall_common::{AppProtoId, DomainHash, Etld1Hash, Ja4Hash, PortRange};
use thunderwall_engine::{InspectionPipeline, PipelineConfig};
use thunderwall_io::{PcapIo, write_pcap};
use thunderwall_policy::{
    EstablishedFingerprint, PolicyCompiler, RuleAction, RuleMode, RuleSpec, decode_lkg, encode_lkg,
};

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < bytes.len() {
        sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    if i < bytes.len() {
        sum += u32::from(bytes[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_eth_ipv4_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ip_len = 20 + 20 + payload.len();
    let mut frame = Vec::with_capacity(14 + ip_len);
    frame.extend_from_slice(&[0xaa; 6]);
    frame.extend_from_slice(&[0xbb; 6]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&ip);

    let tcp_len = 20 + payload.len();
    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x18;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let csum = internet_checksum(&pseudo);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&tcp);
    frame
}

fn build_eth_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let mut frame = Vec::with_capacity(14 + ip_len);
    frame.extend_from_slice(&[0xaa; 6]);
    frame.extend_from_slice(&[0xbb; 6]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&ip);

    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    frame.extend_from_slice(&udp);
    frame
}

fn build_split_sni_client_hello(sni: &str) -> Vec<u8> {
    let mut sni_body = Vec::new();
    let list_len = 1 + 2 + sni.len();
    sni_body.extend_from_slice(&(list_len as u16).to_be_bytes());
    sni_body.push(0);
    sni_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(sni.as_bytes());

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_body);
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&0x0304u16.to_be_bytes());

    let mut ch = Vec::new();
    ch.extend_from_slice(&0x0303u16.to_be_bytes());
    ch.extend_from_slice(&[0x22; 32]);
    ch.push(0);
    ch.extend_from_slice(&2u16.to_be_bytes());
    ch.extend_from_slice(&0x1301u16.to_be_bytes());
    ch.push(1);
    ch.push(0);
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + ch.len());
    hs.push(0x01);
    let len = ch.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&ch);

    // Split right in the middle of the SNI bytes across two TLS records.
    let sni_pos = hs
        .windows(sni.len())
        .position(|w| w == sni.as_bytes())
        .expect("sni must appear in handshake");
    let split = sni_pos + sni.len() / 2;
    let mut records = Vec::new();
    for part in [&hs[..split], &hs[split..]] {
        records.push(0x16);
        records.extend_from_slice(&0x0301u16.to_be_bytes());
        records.extend_from_slice(&(part.len() as u16).to_be_bytes());
        records.extend_from_slice(part);
    }
    records
}

fn build_dns_txt_query(txid: u16, label: &str, domain: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&[0; 6]);
    buf.push(label.len() as u8);
    buf.extend_from_slice(label.as_bytes());
    for part in domain.split('.') {
        buf.push(part.len() as u8);
        buf.extend_from_slice(part.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&16u16.to_be_bytes()); // TXT
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    buf
}

fn rule(
    priority: u32,
    id: &str,
    dst_ports: Vec<PortRange>,
    ip_protos: Vec<u8>,
    cel: &str,
) -> RuleSpec {
    RuleSpec {
        priority,
        id: id.to_string(),
        src_cidrs: Vec::new(),
        dst_cidrs: Vec::new(),
        ip_protos,
        dst_ports,
        cel_expr: cel.to_string(),
        action: RuleAction::Drop,
        mode: RuleMode::Enforce,
        max_packets: 16,
        max_bytes: 16_384,
    }
}

#[test]
fn split_sni_symbolic_dns_lkg_and_eviction_hash_parity() {
    let rules = vec![
        rule(
            10,
            "block-evil-wildcard",
            vec![PortRange::single(443)],
            vec![6],
            "tls.sni.endsWith('.evil.com')",
        ),
        rule(
            20,
            "block-dns-txt-exfil",
            vec![PortRange::single(53)],
            vec![17],
            "dns.qtype in ['TXT', 'NULL'] && dns.label_max_len > 48",
        ),
    ];

    // Roundtrip rules through LKG encoding before compiling.
    let encoded = encode_lkg("v2.0", RuleAction::Allow, &rules);
    let decoded = decode_lkg(&encoded).expect("decode LKG");
    assert_eq!(decoded.version, "v2.0");
    let snapshot =
        PolicyCompiler::compile(&decoded.rules, decoded.default_action).expect("compile");

    let split_evil = build_eth_ipv4_tcp(
        [10, 0, 0, 1],
        [93, 184, 216, 34],
        51001,
        443,
        &build_split_sni_client_hello("Sub.Evil.com"),
    );
    let split_safe = build_eth_ipv4_tcp(
        [10, 0, 0, 1],
        [93, 184, 216, 34],
        51002,
        443,
        &build_split_sni_client_hello("www.allowed.example"),
    );
    let dns_exfil = build_eth_ipv4_udp(
        [10, 0, 0, 2],
        [8, 8, 8, 8],
        51003,
        53,
        &build_dns_txt_query(0x9999, &"a".repeat(52), "tunnel.example"),
    );

    let mut pcap = Vec::new();
    let pkts = [
        (1_000_000_000u64, split_evil.as_slice()),
        (2_000_000_000u64, split_safe.as_slice()),
        (3_000_000_000u64, dns_exfil.as_slice()),
    ];
    write_pcap(&mut pcap, &pkts).expect("write pcap");

    let mut io = PcapIo::from_reader(Cursor::new(pcap)).expect("open pcap");
    let mut pipeline = InspectionPipeline::new(snapshot, &PipelineConfig::default());
    let report = pipeline.run_io(&mut io).expect("run pipeline");

    let by_port = |port: u16| {
        report
            .decisions
            .iter()
            .find(|d| d.flow_key.ep0_port == port || d.flow_key.ep1_port == port)
            .expect("decision present")
    };

    let d_evil = by_port(51001);
    assert_eq!(d_evil.action, RuleAction::Drop);
    assert_ne!(d_evil.sni_hash, 0);
    assert_ne!(d_evil.etld1_hash, 0);
    assert_ne!(d_evil.ja4_hash, 0);

    let d_safe = by_port(51002);
    assert_eq!(d_safe.action, RuleAction::Allow);

    let d_dns = by_port(51003);
    assert_eq!(d_dns.action, RuleAction::Drop);

    // Cross-crate hash parity: feed hashes computed by `thunderwall-dpi` into
    // `thunderwall-policy::should_evict_established` under an updated rule snapshot.
    let updated = PolicyCompiler::compile(&rules, RuleAction::Allow).expect("recompile");
    let mut src_ip = [0u8; 16];
    src_ip[..4].copy_from_slice(&[10, 0, 0, 1]);
    let mut dst_ip = [0u8; 16];
    dst_ip[..4].copy_from_slice(&[93, 184, 216, 34]);

    let fp_evil = EstablishedFingerprint {
        src_ip,
        dst_ip,
        ip_version: 4,
        ip_proto: 6,
        src_port: 51001,
        dst_port: 443,
        vlan_id: 0,
        sni_hash: DomainHash::new(d_evil.sni_hash),
        etld1_hash: Etld1Hash::new(d_evil.etld1_hash),
        ja4_hash: Ja4Hash::new(d_evil.ja4_hash),
        app_proto_id: AppProtoId::Unknown,
    };
    let fp_safe = EstablishedFingerprint {
        src_port: 51002,
        sni_hash: DomainHash::new(d_safe.sni_hash),
        etld1_hash: Etld1Hash::new(d_safe.etld1_hash),
        ja4_hash: Ja4Hash::new(d_safe.ja4_hash),
        ..fp_evil
    };

    assert_eq!(updated.should_evict_established(&fp_evil), Some(0));
    assert_eq!(updated.should_evict_established(&fp_safe), None);
}
