//! Integration tests for the official 10-plugin Tier B pack (`plugins/tier-b/`),
//! AOT `.cwasm` roundtrips, `tw-wasm-pack` manifest verification, and fault isolation.

use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
#[cfg(feature = "pack")]
use std::process::Command;

use thunderwall_engine::{InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport};
use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};
use thunderwall_wasm::{
    PluginFilter, PluginInputMeta, PluginInstance, PluginName, PluginRegistry, PluginStatus,
    SandboxConfig, WasmFuel, WasmPluginDispatcher, WasmPluginRuntime,
};

const PLUGIN_NAMES: [&str; 10] = [
    "zerotier",
    "socks5",
    "socks4",
    "h2c",
    "ike",
    "smb",
    "rdp",
    "dhcp",
    "llmnr_nbns",
    "modbus",
];

fn plugin_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/tier-b")
}

fn load_official_plugin(rt: &WasmPluginRuntime, name: &str) -> PluginInstance {
    let path = plugin_dir().join(format!("{name}.wat"));
    let src = fs::read_to_string(&path).expect("read official .wat");
    let wasm = wat::parse_str(&src).expect("parse official .wat");
    let cwasm = rt.precompile_to_cwasm(&wasm).expect("precompile .cwasm");
    // SAFETY: `cwasm` was just produced in-process by `rt.precompile_to_cwasm`.
    let compiled =
        unsafe { rt.load_cwasm(PluginName::new(name).expect("valid plugin name"), &cwasm) }
            .expect("load .cwasm");
    compiled
        .instantiate(rt, PluginFilter::default())
        .expect("instantiate .cwasm")
}

fn tcp_meta(src_port: u16, dst_port: u16) -> PluginInputMeta {
    PluginInputMeta {
        src_port,
        dst_port,
        ip_proto: 6,

        ..PluginInputMeta::new(thunderwall_common::IpVersion::V4)
    }
}

fn udp_meta(src_port: u16, dst_port: u16) -> PluginInputMeta {
    PluginInputMeta {
        src_port,
        dst_port,
        ip_proto: 17,

        ..PluginInputMeta::new(thunderwall_common::IpVersion::V4)
    }
}

fn build_zerotier_hello(cipher: u8, hops: u8, proto_ver: u8, client_ver: [u8; 3]) -> Vec<u8> {
    let mut pkt = vec![0u8; 42];
    pkt[0..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
    pkt[18] = (cipher & 0x07) << 2;
    pkt[19] = hops;
    pkt[28] = 0x01;
    pkt[29] = proto_ver;
    pkt[30..33].copy_from_slice(&client_ver);
    pkt
}

fn build_ike_pkt(ver: u8, exch: u8, flags: u8, nat_t: bool) -> Vec<u8> {
    let mut ike = vec![0u8; 28];
    ike[0..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // init_spi
    ike[16] = 33; // SA next payload
    ike[17] = ver;
    ike[18] = exch;
    ike[19] = flags;
    let ike_len = ike.len() as u32;
    ike[24..28].copy_from_slice(&ike_len.to_be_bytes());
    if nat_t {
        let mut out = vec![0u8; 4];
        out.extend_from_slice(&ike);
        out
    } else {
        ike
    }
}

fn build_smb2_pkt(cmd: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 4 + 64];
    pkt[0] = 0x00;
    pkt[3] = 64;
    pkt[4..8].copy_from_slice(b"\xfeSMB");
    pkt[8..10].copy_from_slice(&64u16.to_le_bytes());
    pkt[16..18].copy_from_slice(&cmd.to_le_bytes());
    pkt
}

fn build_smb1_pkt(cmd: u8) -> Vec<u8> {
    let mut pkt = vec![0u8; 4 + 32];
    pkt[0] = 0x00;
    pkt[3] = 32;
    pkt[4..8].copy_from_slice(b"\xffSMB");
    pkt[8] = cmd;
    pkt
}

fn build_rdp_neg_req(requested_protos: u32) -> Vec<u8> {
    let mut pkt = Vec::new();
    let total_len: u16 = 4 + 7 + 8;
    pkt.extend_from_slice(&[3, 0]);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[(total_len - 5) as u8, 0xe0, 0x00, 0x00, 0x00, 0x01, 0x00]);
    pkt.extend_from_slice(&[0x01, 0x00, 0x08, 0x00]);
    pkt.extend_from_slice(&requested_protos.to_le_bytes());
    pkt
}

fn build_rdp_cookie(user: &str) -> Vec<u8> {
    let cookie = format!("Cookie: mstshash={user}\r\n");
    let total_len = (4 + 7 + cookie.len()) as u16;
    let mut pkt = vec![3, 0];
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[(total_len - 5) as u8, 0xe0, 0x00, 0x00, 0x00, 0x02, 0x00]);
    pkt.extend_from_slice(cookie.as_bytes());
    pkt
}

fn build_dhcp_pkt(msg_type: Option<u8>) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 1; // BOOTREQUEST
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // hlen
    pkt[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    if let Some(mt) = msg_type {
        pkt.extend_from_slice(&[0, 53, 1, mt, 255]);
    } else {
        pkt.push(255);
    }
    pkt
}

fn build_llmnr_or_nbns(qr: u8, qdcount: u16, label: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; 12];
    pkt[2] = qr << 7;
    pkt[4..6].copy_from_slice(&qdcount.to_be_bytes());
    if qr == 1 {
        pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
    }
    pkt.push(label.len() as u8);
    pkt.extend_from_slice(label);
    pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    pkt
}

fn build_modbus(mbap_len_delta: u16, proto_id: u16, fc: u8, extra: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0x00, 0x01];
    pkt.extend_from_slice(&proto_id.to_be_bytes());
    let real_len = u16::try_from(2 + extra.len()).expect("modbus len fits in u16");
    let wire_len = real_len.wrapping_add(mbap_len_delta);
    pkt.extend_from_slice(&wire_len.to_be_bytes());
    pkt.push(1); // unit_id
    pkt.push(fc);
    pkt.extend_from_slice(extra);
    pkt
}

#[test]
#[expect(clippy::too_many_lines)]
fn all_ten_official_tier_b_plugins_match_positive_variants_and_reject_negatives() {
    let rt = WasmPluginRuntime::new(SandboxConfig::default()).expect("runtime");

    // 1. ZeroTier
    let mut zt = load_official_plugin(&rt, "zerotier");
    let (st, f) = zt
        .inspect(
            &udp_meta(50000, 41234),
            &build_zerotier_hello(0, 1, 12, [1, 14, 2]),
        )
        .expect("zt");
    assert_eq!(st, PluginStatus::Matched);
    assert_eq!(
        (f.proto_name(), f.detail(), f.tag_id, f.aux_u32),
        ("zerotier", "hello", 1, 0x0001_0e02)
    );
    assert_eq!(
        zt.inspect(
            &udp_meta(50000, 9993),
            &build_zerotier_hello(1, 1, 12, [1, 14, 2])
        )
        .unwrap()
        .0,
        PluginStatus::NotMatched
    );

    // 2. SOCKS5 (rejects method 0xff)
    let mut s5 = load_official_plugin(&rt, "socks5");
    let (st, f) = s5
        .inspect(&tcp_meta(50000, 1080), &[0x05, 0x02, 0x00, 0x02])
        .unwrap();
    assert_eq!(st, PluginStatus::Matched);
    assert_eq!(
        (f.proto_name(), f.detail(), f.tag_id, f.aux_u32),
        ("socks5", "greeting", 5, 2)
    );
    assert_eq!(
        s5.inspect(&tcp_meta(50000, 1080), &[0x05, 0x02, 0x00, 0xff])
            .unwrap()
            .0,
        PluginStatus::NotMatched
    );

    // 3. SOCKS4 & SOCKS4a
    let mut s4 = load_official_plugin(&rt, "socks4");
    let (st, f) = s4
        .inspect(
            &tcp_meta(50000, 1080),
            &[4, 1, 0x01, 0xbb, 1, 2, 3, 4, b'u', 0],
        )
        .unwrap();
    assert_eq!(st, PluginStatus::Matched);
    assert_eq!(
        (f.proto_name(), f.detail(), f.tag_id, f.aux_u32),
        ("socks4", "connect", 4, 443)
    );
    let (st, f) = s4
        .inspect(&tcp_meta(50000, 1080), &[4, 2, 0x00, 0x50, 1, 2, 3, 4, 0])
        .unwrap();
    assert_eq!(
        (st, f.detail(), f.aux_u32),
        (PluginStatus::Matched, "bind", 80)
    );
    let mut s4a = vec![4, 1, 0x01, 0xbb, 0, 0, 0, 1, 0];
    s4a.extend_from_slice(b"example.com\0");
    let (st, f) = s4.inspect(&tcp_meta(50000, 1080), &s4a).unwrap();
    assert_eq!(
        (st, f.detail(), f.aux_u32),
        (PluginStatus::Matched, "4a_connect", 443)
    );
    let mut s4a_bind = vec![4, 2, 0x00, 0x50, 0, 0, 0, 9, b'a', 0];
    s4a_bind.extend_from_slice(b"host.local\0");
    assert_eq!(
        s4.inspect(&tcp_meta(50000, 1080), &s4a_bind)
            .unwrap()
            .1
            .detail(),
        "4a_bind"
    );
    // Bad SOCKS4 (zero port, trailing junk, empty 4a host)
    assert_eq!(
        s4.inspect(&tcp_meta(50000, 1080), &[4, 1, 0, 0, 1, 2, 3, 4, 0])
            .unwrap()
            .0,
        PluginStatus::NotMatched
    );
    assert_eq!(
        s4.inspect(&tcp_meta(50000, 1080), &[4, 1, 0, 80, 1, 2, 3, 4, 0, b'x'])
            .unwrap()
            .0,
        PluginStatus::NotMatched
    );
    assert_eq!(
        s4.inspect(&tcp_meta(50000, 1080), &[4, 1, 0, 80, 0, 0, 0, 1, 0, 0])
            .unwrap()
            .0,
        PluginStatus::NotMatched
    );

    // 4. h2c
    let mut h2c = load_official_plugin(&rt, "h2c");
    let (st, f) = h2c
        .inspect(&tcp_meta(50000, 8080), b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .unwrap();
    assert_eq!(
        (st, f.proto_name(), f.detail(), f.tag_id, f.aux_u32),
        (PluginStatus::Matched, "h2c", "preface", 2, 2)
    );

    // 5. IKE (v2, v1 main, v1 aggr, NAT-T)
    let mut ike = load_official_plugin(&rt, "ike");
    let (st, f) = ike
        .inspect(&udp_meta(500, 500), &build_ike_pkt(0x20, 34, 0x08, false))
        .unwrap();
    assert_eq!(
        (st, f.proto_name(), f.detail(), f.tag_id, f.aux_u32),
        (PluginStatus::Matched, "ike", "ikev2_sa_init", 10, 0x20)
    );
    assert_eq!(
        ike.inspect(&udp_meta(4500, 4500), &build_ike_pkt(0x20, 34, 0x08, true))
            .unwrap()
            .1
            .detail(),
        "ikev2_sa_init"
    );
    assert_eq!(
        ike.inspect(&udp_meta(500, 500), &build_ike_pkt(0x10, 2, 0x00, false))
            .unwrap()
            .1
            .detail(),
        "ikev1_main"
    );
    assert_eq!(
        ike.inspect(&udp_meta(500, 500), &build_ike_pkt(0x10, 4, 0x00, false))
            .unwrap()
            .1
            .detail(),
        "ikev1_aggr"
    );
    // Encrypted IKEv1 rejected
    assert_eq!(
        ike.inspect(&udp_meta(500, 500), &build_ike_pkt(0x10, 2, 0x01, false))
            .unwrap()
            .0,
        PluginStatus::NotMatched
    );

    // 6. SMB2/SMB1
    let mut smb = load_official_plugin(&rt, "smb");
    let (st, f) = smb
        .inspect(&tcp_meta(50000, 445), &build_smb2_pkt(0))
        .unwrap();
    assert_eq!(
        (st, f.proto_name(), f.detail(), f.tag_id, f.aux_u32),
        (PluginStatus::Matched, "smb", "smb2_negotiate", 11, 0)
    );
    assert_eq!(
        smb.inspect(&tcp_meta(50000, 445), &build_smb2_pkt(5))
            .unwrap()
            .1
            .detail(),
        "smb2"
    );
    assert_eq!(
        smb.inspect(&tcp_meta(50000, 445), &build_smb1_pkt(0x72))
            .unwrap()
            .1
            .detail(),
        "smb1_negotiate"
    );
    assert_eq!(
        smb.inspect(&tcp_meta(50000, 445), &build_smb1_pkt(0x73))
            .unwrap()
            .1
            .detail(),
        "smb1"
    );

    // 7. RDP (neg_req + cookie)
    let mut rdp = load_official_plugin(&rt, "rdp");
    let (st, f) = rdp
        .inspect(&tcp_meta(50000, 3389), &build_rdp_neg_req(3))
        .unwrap();
    assert_eq!(
        (st, f.proto_name(), f.detail(), f.tag_id, f.aux_u32),
        (PluginStatus::Matched, "rdp", "x224_neg_req", 12, 3)
    );
    let (st, f) = rdp
        .inspect(&tcp_meta(50000, 3389), &build_rdp_cookie("admin"))
        .unwrap();
    assert_eq!(
        (st, f.detail(), f.aux_u32),
        (PluginStatus::Matched, "x224_cookie", 0)
    );

    // 8. DHCP / BOOTP
    let mut dhcp = load_official_plugin(&rt, "dhcp");
    for (mt, detail) in [
        (Some(1), "discover"),
        (Some(2), "offer"),
        (Some(3), "request"),
        (Some(5), "ack"),
        (Some(6), "nak"),
        (Some(7), "dhcp"),
        (None, "bootp"),
    ] {
        let (st, f) = dhcp
            .inspect(&udp_meta(68, 67), &build_dhcp_pkt(mt))
            .unwrap();
        assert_eq!(st, PluginStatus::Matched);
        assert_eq!(
            (f.proto_name(), f.detail(), f.tag_id, f.aux_u32),
            ("dhcp", detail, 13, u32::from(mt.unwrap_or(0)))
        );
    }

    // 9. LLMNR / NBNS
    let mut ln = load_official_plugin(&rt, "llmnr_nbns");
    let (st, f) = ln
        .inspect(
            &udp_meta(50000, 5355),
            &build_llmnr_or_nbns(0, 1, b"printer"),
        )
        .unwrap();
    assert_eq!(
        (st, f.proto_name(), f.detail(), f.tag_id, f.aux_u32),
        (PluginStatus::Matched, "llmnr", "query", 14, 1)
    );
    assert_eq!(
        ln.inspect(
            &udp_meta(5355, 50000),
            &build_llmnr_or_nbns(1, 1, b"printer")
        )
        .unwrap()
        .1
        .detail(),
        "response"
    );
    let nb_name = [b'E'; 32];
    let (st, f) = ln
        .inspect(&udp_meta(137, 137), &build_llmnr_or_nbns(0, 1, &nb_name))
        .unwrap();
    assert_eq!(
        (st, f.proto_name(), f.detail(), f.tag_id),
        (PluginStatus::Matched, "nbns", "query", 15)
    );
    // Wrong port or wrong NBNS query label length rejected
    assert_eq!(
        ln.inspect(&udp_meta(50000, 53), &build_llmnr_or_nbns(0, 1, b"printer"))
            .unwrap()
            .0,
        PluginStatus::NotMatched
    );
    assert_eq!(
        ln.inspect(&udp_meta(137, 137), &build_llmnr_or_nbns(0, 1, b"short"))
            .unwrap()
            .0,
        PluginStatus::NotMatched
    );

    // 10. Modbus/TCP
    let mut modbus = load_official_plugin(&rt, "modbus");
    let (st, f) = modbus
        .inspect(
            &tcp_meta(50000, 502),
            &build_modbus(0, 0, 0x03, &[0, 0, 0, 2]),
        )
        .unwrap();
    assert_eq!(
        (st, f.proto_name(), f.detail(), f.tag_id, f.aux_u32),
        (PluginStatus::Matched, "modbus", "tcp", 16, 3)
    );
    assert_eq!(
        modbus
            .inspect(&tcp_meta(50000, 502), &build_modbus(0, 0, 0x83, &[0x02]))
            .unwrap()
            .1
            .detail(),
        "exception"
    );
    assert_eq!(
        modbus
            .inspect(&tcp_meta(50000, 502), &build_modbus(1, 0, 0x03, &[0, 0]))
            .unwrap()
            .0,
        PluginStatus::NotMatched
    );
    assert_eq!(
        modbus
            .inspect(&tcp_meta(50000, 502), &build_modbus(0, 1, 0x03, &[0, 0]))
            .unwrap()
            .0,
        PluginStatus::NotMatched
    );
}

#[test]
fn all_ten_plugins_have_zero_cross_protocol_false_positives() {
    let rt = WasmPluginRuntime::new(SandboxConfig::default()).expect("runtime");
    let samples: &[(&str, PluginInputMeta, &[u8])] = &[
        ("http", tcp_meta(50000, 80), b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        ("tls", tcp_meta(50000, 443), b"\x16\x03\x01\x00\x30\x01\x00\x00\x2c\x03\x03AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        ("quic_init", udp_meta(50000, 443), &[0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0]),
        ("quic_short", udp_meta(50000, 443), &[0x42; 64]),
        ("dns", udp_meta(50000, 53), b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"),
        ("ssh", tcp_meta(50000, 22), b"SSH-2.0-OpenSSH_9.9\r\n"),
        ("wg", udp_meta(50000, 51820), &[1u8; 148]),
        ("random_tcp", tcp_meta(50000, 9000), &[0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89]),
        ("random_udp", udp_meta(50000, 9000), &[0xde, 0xad, 0xbe, 0xef, 0x00, 0xff, 0x11, 0x22]),
        ("empty_tcp", tcp_meta(50000, 445), b""),
        ("empty_udp", udp_meta(50000, 5355), b""),
    ];

    for name in PLUGIN_NAMES {
        let mut inst = load_official_plugin(&rt, name);
        for &(label, ref meta, payload) in samples {
            let (st, _) = inst.inspect(meta, payload).expect("inspect sample");
            assert_eq!(
                st,
                PluginStatus::NotMatched,
                "false positive: plugin={name} sample={label}"
            );
        }
    }
}

#[cfg(feature = "pack")]
#[test]
fn tw_wasm_pack_builds_verifies_and_detects_tampered_cwasm() {
    let bin = env!("CARGO_BIN_EXE_tw-wasm-pack");
    let out_dir = std::env::temp_dir().join(format!("tw-wasm-pack-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&out_dir);

    let build = Command::new(bin)
        .args(["build", "--input-dir"])
        .arg(plugin_dir())
        .arg("--out-dir")
        .arg(&out_dir)
        .output()
        .expect("run tw-wasm-pack build");
    assert!(
        build.status.success(),
        "build failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    for name in PLUGIN_NAMES {
        assert!(out_dir.join(format!("{name}.cwasm")).is_file());
    }
    assert!(out_dir.join("manifest.sha256").is_file());

    let verify = Command::new(bin)
        .args(["verify", "--dir"])
        .arg(&out_dir)
        .output()
        .expect("run tw-wasm-pack verify");
    assert!(
        verify.status.success(),
        "verify failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );

    // Flip one byte in socks5.cwasm and confirm verify fails loudly.
    let target = out_dir.join("socks5.cwasm");
    let mut bytes = fs::read(&target).expect("read socks5.cwasm");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&target, &bytes).expect("tamper socks5.cwasm");
    let bad = Command::new(bin)
        .args(["verify", "--dir"])
        .arg(&out_dir)
        .output()
        .expect("run tw-wasm-pack verify on tampered artifact");
    assert!(!bad.status.success(), "tampered .cwasm must fail verify");

    let _ = fs::remove_dir_all(&out_dir);
}

fn ipv4_csum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, _) = header.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_frame(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let ip_len = (20 + 20 + payload.len()) as u16;
    let mut frame = vec![0u8; 14 + usize::from(ip_len)];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
    frame[22] = 64;
    frame[23] = 6;
    frame[26..30].copy_from_slice(&src_ip.octets());
    frame[30..34].copy_from_slice(&dst_ip.octets());
    let ip_c = ipv4_csum(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_c.to_be_bytes());
    frame[34..36].copy_from_slice(&sp.to_be_bytes());
    frame[36..38].copy_from_slice(&dp.to_be_bytes());
    frame[42..46].copy_from_slice(&1u32.to_be_bytes());
    frame[46] = 0x50;
    frame[47] = 0x18;
    frame[48..50].copy_from_slice(&65535u16.to_be_bytes());
    frame[54..].copy_from_slice(payload);
    // Compute TCP checksum.
    let tcp_len = 20 + payload.len();
    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&frame[34..]);
    if !pseudo.len().is_multiple_of(2) {
        pseudo.push(0);
    }
    let tcp_c = ipv4_csum(&pseudo);
    frame[50..52].copy_from_slice(&tcp_c.to_be_bytes());
    frame
}

#[test]
fn hostile_fuel_and_trap_plugins_never_crash_or_block_sibling_official_plugins() {
    const SPIN_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))
  (func (export "tw_inspect") (param i32) (result i32)
    (loop $spin (br $spin))
    (i32.const 0))
)"#;
    const TRAP_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))
  (func (export "tw_inspect") (param i32) (result i32)
    (unreachable))
)"#;

    let rt = WasmPluginRuntime::new(SandboxConfig::default()).expect("runtime");
    let mut reg = PluginRegistry::new();
    let spin = rt
        .compile_wasm(
            PluginName::new("spin_loop").expect("valid plugin name"),
            &wat::parse_str(SPIN_WAT).unwrap(),
        )
        .unwrap();
    let trap = rt
        .compile_wasm(
            PluginName::new("trap_abort").expect("valid plugin name"),
            &wat::parse_str(TRAP_WAT).unwrap(),
        )
        .unwrap();
    reg.register(
        spin.instantiate(
            &rt,
            PluginFilter {
                fuel_per_call: WasmFuel::new(2_000).expect("non-zero fuel"),
                ..PluginFilter::default()
            },
        )
        .unwrap(),
    )
    .unwrap();
    reg.register(trap.instantiate(&rt, PluginFilter::default()).unwrap())
        .unwrap();
    reg.register(load_official_plugin(&rt, "socks5")).unwrap();
    reg.register(load_official_plugin(&rt, "zerotier")).unwrap();

    let policy = PolicyCompiler::compile(
        &[RuleSpec {
            priority: 10,
            id: "drop-plugin".to_owned(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: Vec::new(),
            dst_ports: Vec::new(),
            cel_expr: "plugin.matched == true && plugin.proto in ['socks5', 'zerotier']".to_owned(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        }],
        RuleAction::Allow,
    )
    .expect("policy");
    let cfg = PipelineConfig::default();
    let mut pipeline = InspectionPipeline::new(policy, &cfg);
    pipeline.set_plugin_dispatcher(Some(Box::new(WasmPluginDispatcher::new(
        reg,
        cfg.flow_capacity,
    ))));
    let mut rep = PipelineReport::default();

    // Malicious SOCKS5 after spin + trap still drops cleanly.
    let s5_pkt = tcp_frame(
        [10, 0, 0, 10].into(),
        [10, 0, 0, 2].into(),
        51001,
        1080,
        &[0x05, 0x02, 0x00, 0x02],
    );
    let o_s5 = pipeline.inspect_frame(&s5_pkt, 10, &mut rep);
    assert_eq!(o_s5.verdict(), PacketVerdict::Drop);
    assert!(o_s5.offload().is_some());

    // Subsequent benign HTTP continues forwarding cleanly.
    let http_pkt = tcp_frame(
        [10, 0, 0, 10].into(),
        [10, 0, 0, 2].into(),
        51002,
        80,
        b"GET /ok HTTP/1.1\r\nHost: ex\r\n\r\n",
    );
    assert_eq!(
        pipeline.inspect_frame(&http_pkt, 10, &mut rep).verdict(),
        PacketVerdict::Forward
    );
}
