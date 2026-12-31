use std::net::Ipv4Addr;
use std::time::Instant;

use thunderwall_common::IpVersion;
use thunderwall_wasm::{
    ABI_VERSION, FlowPluginState, INPUT_HEADER_LEN, OUTPUT_FACTS_LEN, PluginError, PluginFacts,
    PluginFilter, PluginInputMeta, PluginName, PluginRegistry, PluginStatus, SandboxConfig,
    WasmFuel, WasmPluginRuntime, decode_output_facts, encode_input_header,
};

#[test]
fn plugin_header_keeps_both_ip_versions_at_the_v1_offset() {
    for (version, byte) in [(IpVersion::V4, 4), (IpVersion::V6, 6)] {
        let input = PluginInputMeta {
            src_port: 0x1234,
            dst_port: 443,
            ip_proto: 6,
            ip_version: version,
            is_reverse: true,
            call_index: 2,
        };
        assert_eq!(
            encode_input_header(&input, 257),
            [
                0x34, 0x12, 0xbb, 1, 6, byte, 1, 0, 1, 1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
    }
}

fn plugin_name(name: &str) -> PluginName {
    PluginName::new(name).expect("valid plugin name")
}

fn fuel(limit: u64) -> WasmFuel {
    WasmFuel::new(limit).expect("non-zero fuel")
}

const ZEROTIER_HELLO_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "zerotier")
  (data (i32.const 16400) "hello")

  (func (export "tw_abi_version") (result i32)
    (i32.const 1))
  (func (export "tw_input_ptr") (result i32)
    (i32.const 0))
  (func (export "tw_output_ptr") (result i32)
    (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (local $ver i32)
    ;; Must be UDP (ip_proto == 17) and at least 33 bytes for unencrypted HELLO.
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 17))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 33))
      (then (return (i32.const 0))))
    ;; Packet byte 18 (offset 42): cipher bits (0x1c) must be 0 (plaintext).
    (if (i32.ne (i32.and (i32.load8_u (i32.const 42)) (i32.const 0x1c)) (i32.const 0))
      (then (return (i32.const 0))))
    ;; Packet byte 19 (offset 43): hops <= 7.
    (if (i32.gt_u (i32.load8_u (i32.const 43)) (i32.const 7))
      (then (return (i32.const 0))))
    ;; Packet byte 28 (offset 52): VERB_HELLO == 0x01.
    (if (i32.ne (i32.load8_u (i32.const 52)) (i32.const 0x01))
      (then (return (i32.const 0))))
    ;; Packet byte 29 (offset 53): protocol version >= 4.
    (if (i32.lt_u (i32.load8_u (i32.const 53)) (i32.const 4))
      (then (return (i32.const 0))))

    ;; aux_u32 = (major << 16) | (minor << 8) | rev from packet bytes 30..33 (offsets 54..57).
    (local.set $ver
      (i32.or
        (i32.shl (i32.load8_u (i32.const 54)) (i32.const 16))
        (i32.or
          (i32.shl (i32.load8_u (i32.const 55)) (i32.const 8))
          (i32.load8_u (i32.const 56)))))

    (i32.store8 (i32.const 8192) (i32.const 1))   ;; matched = 1
    (i32.store8 (i32.const 8193) (i32.const 1))   ;; done = 1
    (i32.store16 (i32.const 8194) (i32.const 1))  ;; tag_id = 1
    (i32.store (i32.const 8196) (local.get $ver)) ;; aux_u32 = client version
    (i32.store8 (i32.const 8200) (i32.const 8))   ;; proto_name_len = 8
    (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 8))
    (i32.store8 (i32.const 8224) (i32.const 5))   ;; detail_len = 5
    (memory.copy (i32.const 8225) (i32.const 16400) (i32.const 5))
    (i32.const 1))
)
"#;

const SOCKS5_GREETING_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "socks5")
  (data (i32.const 16400) "greeting")

  (func (export "tw_abi_version") (result i32)
    (i32.const 1))
  (func (export "tw_input_ptr") (result i32)
    (i32.const 0))
  (func (export "tw_output_ptr") (result i32)
    (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (local $nmethods i32)
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 6))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 3))
      (then (return (i32.const 0))))
    (if (i32.ne (i32.load8_u (i32.const 24)) (i32.const 5))
      (then (return (i32.const 0))))
    (local.set $nmethods (i32.load8_u (i32.const 25)))
    (if (i32.eq (local.get $nmethods) (i32.const 0))
      (then (return (i32.const 0))))
    (if (i32.ne (local.get $len) (i32.add (i32.const 2) (local.get $nmethods)))
      (then (return (i32.const 0))))

    (i32.store8 (i32.const 8192) (i32.const 1))
    (i32.store8 (i32.const 8193) (i32.const 1))
    (i32.store16 (i32.const 8194) (i32.const 5))
    (i32.store (i32.const 8196) (local.get $nmethods))
    (i32.store8 (i32.const 8200) (i32.const 6))
    (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 6))
    (i32.store8 (i32.const 8224) (i32.const 8))
    (memory.copy (i32.const 8225) (i32.const 16400) (i32.const 8))
    (i32.const 1))
)
"#;

const H2C_PREFACE_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
  (data (i32.const 16416) "h2c")
  (data (i32.const 16432) "preface")

  (func (export "tw_abi_version") (result i32)
    (i32.const 1))
  (func (export "tw_input_ptr") (result i32)
    (i32.const 0))
  (func (export "tw_output_ptr") (result i32)
    (i32.const 8192))

  (func (export "tw_inspect") (param $len i32) (result i32)
    (if (i32.ne (i32.load8_u (i32.const 4)) (i32.const 6))
      (then (return (i32.const 0))))
    (if (i32.lt_u (local.get $len) (i32.const 24))
      (then (return (i32.const 0))))
    (if (i64.ne (i64.load (i32.const 24)) (i64.load (i32.const 16384)))
      (then (return (i32.const 0))))
    (if (i64.ne (i64.load (i32.const 32)) (i64.load (i32.const 16392)))
      (then (return (i32.const 0))))
    (if (i64.ne (i64.load (i32.const 40)) (i64.load (i32.const 16400)))
      (then (return (i32.const 0))))

    (i32.store8 (i32.const 8192) (i32.const 1))
    (i32.store8 (i32.const 8193) (i32.const 1))
    (i32.store16 (i32.const 8194) (i32.const 2))
    (i32.store (i32.const 8196) (i32.const 2))
    (i32.store8 (i32.const 8200) (i32.const 3))
    (memory.copy (i32.const 8201) (i32.const 16416) (i32.const 3))
    (i32.store8 (i32.const 8224) (i32.const 7))
    (memory.copy (i32.const 8225) (i32.const 16432) (i32.const 7))
    (i32.const 1))
)
"#;

const INFINITE_LOOP_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))
  (func (export "tw_inspect") (param i32) (result i32)
    (loop $spin
      (br $spin))
    (i32.const 0))
)
"#;

const MEMORY_BOMB_WAT: &str = r#"
(module
  (memory (export "memory") 1)
  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))
  (func (export "tw_inspect") (param i32) (result i32)
    (local $res i32)
    (local.set $res (memory.grow (i32.const 100)))
    (i32.store8 (i32.const 8192) (i32.const 1))
    (i32.store8 (i32.const 8193) (i32.const 1))
    (i32.store16 (i32.const 8194) (i32.const 9))
    (i32.store (i32.const 8196) (local.get $res))
    (i32.const 1))
)
"#;

const NEED_MORE_THEN_MATCH_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (data (i32.const 16384) "tw_demo")
  (func (export "tw_abi_version") (result i32) (i32.const 1))
  (func (export "tw_input_ptr") (result i32) (i32.const 0))
  (func (export "tw_output_ptr") (result i32) (i32.const 8192))
  (func (export "tw_inspect") (param $len i32) (result i32)
    ;; First call (call_index == 0 at header offset 12) returns NeedMore (2).
    (if (i32.eq (i32.load (i32.const 12)) (i32.const 0))
      (then (return (i32.const 2))))
    (i32.store8 (i32.const 8192) (i32.const 1))
    (i32.store8 (i32.const 8193) (i32.const 1))
    (i32.store16 (i32.const 8194) (i32.const 77))
    (i32.store (i32.const 8196) (local.get $len))
    (i32.store8 (i32.const 8200) (i32.const 7))
    (memory.copy (i32.const 8201) (i32.const 16384) (i32.const 7))
    (i32.const 1))
)
"#;

fn compile_wat(src: &str) -> Vec<u8> {
    wat::parse_str(src).expect("valid WAT")
}

fn build_zerotier_hello(cipher: u8, hops: u8, proto_ver: u8, client_ver: [u8; 3]) -> Vec<u8> {
    let mut pkt = vec![0u8; 42];
    pkt[0..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes()); // packetId
    pkt[8..13].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee]); // dest 40-bit address
    pkt[13..18].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55]); // src 40-bit address
    pkt[18] = (cipher & 0x07) << 2; // flags/cipher bits [4:2]
    pkt[19] = hops;
    pkt[20..28].copy_from_slice(&[0xde; 8]); // MAC
    pkt[28] = 0x01; // VERB_HELLO
    pkt[29] = proto_ver;
    pkt[30..33].copy_from_slice(&client_ver);
    pkt
}

#[test]
#[expect(clippy::too_many_lines)]
fn real_wat_plugins_detect_zerotier_socks5_and_h2c() {
    let rt = WasmPluginRuntime::new(SandboxConfig::default()).expect("runtime");

    // 1. ZeroTier HELLO (both default port 9993 and non-standard UDP 41234).
    let zt_mod = rt
        .compile_wasm(
            plugin_name("zerotier_hello"),
            &compile_wat(ZEROTIER_HELLO_WAT),
        )
        .expect("compile zt");
    let mut zt = zt_mod
        .instantiate(
            &rt,
            PluginFilter {
                ip_proto: Some(17),
                ..PluginFilter::default()
            },
        )
        .expect("instantiate zt");
    let zt_hello = build_zerotier_hello(0, 1, 12, [1, 14, 2]);
    for dst_port in [9993u16, 41234u16] {
        let meta = PluginInputMeta {
            src_port: 50001,
            dst_port,
            ip_proto: 17,

            ..PluginInputMeta::new(IpVersion::V4)
        };
        let (st, facts) = zt.inspect(&meta, &zt_hello).expect("zt inspect");
        assert_eq!(st, PluginStatus::Matched);
        assert!(facts.matched);
        assert!(facts.done);
        assert_eq!(facts.tag_id, 1);
        assert_eq!(facts.aux_u32, 0x0001_0e02);
        assert_eq!(facts.proto_name(), "zerotier");
        assert_eq!(facts.detail(), "hello");
    }
    let zt_enc = build_zerotier_hello(1, 0, 12, [1, 14, 2]);
    let udp_meta = PluginInputMeta {
        src_port: 50001,
        dst_port: 9993,
        ip_proto: 17,

        ..PluginInputMeta::new(IpVersion::V4)
    };
    assert_eq!(
        zt.inspect(&udp_meta, &zt_enc).unwrap().0,
        PluginStatus::NotMatched
    );
    assert_eq!(
        zt.inspect(&udp_meta, &[0x42; 64]).unwrap().0,
        PluginStatus::NotMatched
    );

    // 2. SOCKS5 greeting.
    let socks_mod = rt
        .compile_wasm(
            plugin_name("socks5_greeting"),
            &compile_wat(SOCKS5_GREETING_WAT),
        )
        .expect("compile socks5");
    let mut socks = socks_mod
        .instantiate(
            &rt,
            PluginFilter {
                ip_proto: Some(6),
                ..PluginFilter::default()
            },
        )
        .expect("instantiate socks5");
    let tcp_meta = PluginInputMeta {
        src_port: 51000,
        dst_port: 1080,
        ip_proto: 6,

        ..PluginInputMeta::new(IpVersion::V4)
    };
    let (st, sf) = socks
        .inspect(&tcp_meta, &[0x05, 0x02, 0x00, 0x02])
        .expect("socks inspect");
    assert_eq!(st, PluginStatus::Matched);
    assert_eq!(sf.proto_name(), "socks5");
    assert_eq!(sf.detail(), "greeting");
    assert_eq!(sf.tag_id, 5);
    assert_eq!(sf.aux_u32, 2);
    assert_eq!(
        socks
            .inspect(&tcp_meta, b"GET / HTTP/1.1\r\n\r\n")
            .unwrap()
            .0,
        PluginStatus::NotMatched
    );
    assert_eq!(
        socks.inspect(&tcp_meta, &[0x05, 0x02, 0x00]).unwrap().0,
        PluginStatus::NotMatched
    );

    // 3. Plaintext h2c connection preface.
    let h2c_mod = rt
        .compile_wasm(plugin_name("h2c_preface"), &compile_wat(H2C_PREFACE_WAT))
        .expect("compile h2c");
    let mut h2c = h2c_mod
        .instantiate(
            &rt,
            PluginFilter {
                ip_proto: Some(6),
                ..PluginFilter::default()
            },
        )
        .expect("instantiate h2c");
    let mut preface_plus = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    preface_plus.extend_from_slice(&[0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]); // empty SETTINGS frame
    let (st, hf) = h2c.inspect(&tcp_meta, &preface_plus).expect("h2c inspect");
    assert_eq!(st, PluginStatus::Matched);
    assert_eq!(hf.proto_name(), "h2c");
    assert_eq!(hf.detail(), "preface");
    assert_eq!(hf.tag_id, 2);
    assert_eq!(
        h2c.inspect(&tcp_meta, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .unwrap()
            .0,
        PluginStatus::NotMatched
    );
    assert_eq!(
        h2c.inspect(&tcp_meta, b"\x16\x03\x01\x00\x20").unwrap().0,
        PluginStatus::NotMatched
    );
}

#[test]
fn aot_cwasm_precompile_and_load_roundtrip_works() {
    let rt1 = WasmPluginRuntime::new(SandboxConfig::default()).expect("rt1");
    let cwasm = rt1
        .precompile_to_cwasm(&compile_wat(ZEROTIER_HELLO_WAT))
        .expect("precompile cwasm");
    assert_ne!(cwasm, [] as [u8; 0]);

    let rt2 = WasmPluginRuntime::new(SandboxConfig::default()).expect("rt2");
    // SAFETY: `cwasm` was just produced by `rt1` with identical Wasmtime build and config.
    let loaded = unsafe { rt2.load_cwasm(plugin_name("zt_aot"), &cwasm) }.expect("load cwasm");
    let mut inst = loaded
        .instantiate(&rt2, PluginFilter::default())
        .expect("instantiate aot");
    let meta = PluginInputMeta {
        ip_proto: 17,
        dst_port: 41000,
        ..PluginInputMeta::new(IpVersion::V4)
    };
    let (st, facts) = inst
        .inspect(&meta, &build_zerotier_hello(0, 0, 12, [1, 14, 0]))
        .expect("aot inspect");
    assert_eq!(st, PluginStatus::Matched);
    assert_eq!(facts.proto_name(), "zerotier");
    assert_eq!(facts.aux_u32, 0x0001_0e00);
}

#[test]
#[expect(clippy::too_many_lines)]
fn fuel_limit_memory_bomb_imports_and_abi_errors_are_enforced() {
    let rt = WasmPluginRuntime::new(SandboxConfig::default()).expect("rt");

    // 1. Fuel exhaustion stops infinite loop deterministically.
    let spin_mod = rt
        .compile_wasm(plugin_name("spin"), &compile_wat(INFINITE_LOOP_WAT))
        .expect("compile spin");
    let mut spin = spin_mod
        .instantiate(
            &rt,
            PluginFilter {
                fuel_per_call: fuel(5_000),
                ..PluginFilter::default()
            },
        )
        .expect("instantiate spin");
    assert_eq!(
        spin.inspect(&PluginInputMeta::new(IpVersion::V4), b"abc"),
        Err(PluginError::FuelExhausted)
    );

    // 2. Memory bomb cannot grow beyond StoreLimits (256 KiB).
    let bomb_mod = rt
        .compile_wasm(plugin_name("bomb"), &compile_wat(MEMORY_BOMB_WAT))
        .expect("compile bomb");
    let mut bomb = bomb_mod
        .instantiate(&rt, PluginFilter::default())
        .expect("instantiate bomb");
    let (st, bf) = bomb
        .inspect(&PluginInputMeta::new(IpVersion::V4), b"")
        .expect("bomb returns -1 cleanly");
    assert_eq!(st, PluginStatus::Matched);
    assert_eq!(bf.aux_u32, u32::MAX); // i32 -1 from failed memory.grow

    // 3. Zero-WASI / forbidden imports rejected before instantiation.
    let wasi_wat = r#"
    (module
      (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (func (export "tw_abi_version") (result i32) (i32.const 1))
      (func (export "tw_input_ptr") (result i32) (i32.const 0))
      (func (export "tw_output_ptr") (result i32) (i32.const 8192))
      (func (export "tw_inspect") (param i32) (result i32) (i32.const 0))
    )"#;
    let host_wat = r#"
    (module
      (import "env" "host_fn" (func))
      (memory (export "memory") 1)
      (func (export "tw_abi_version") (result i32) (i32.const 1))
      (func (export "tw_input_ptr") (result i32) (i32.const 0))
      (func (export "tw_output_ptr") (result i32) (i32.const 8192))
      (func (export "tw_inspect") (param i32) (result i32) (i32.const 0))
    )"#;
    assert_eq!(
        rt.compile_wasm(plugin_name("wasi"), &compile_wat(wasi_wat))
            .unwrap_err(),
        PluginError::ImportsNotAllowed { count: 1 }
    );
    assert_eq!(
        rt.compile_wasm(plugin_name("host"), &compile_wat(host_wat))
            .unwrap_err(),
        PluginError::ImportsNotAllowed { count: 1 }
    );

    // 4. ABI errors: wrong ABI version, OOB input_ptr, overlapping buffers, invalid status.
    let bad_abi = r#"
    (module
      (memory (export "memory") 1)
      (func (export "tw_abi_version") (result i32) (i32.const 99))
      (func (export "tw_input_ptr") (result i32) (i32.const 0))
      (func (export "tw_output_ptr") (result i32) (i32.const 8192))
      (func (export "tw_inspect") (param i32) (result i32) (i32.const 0))
    )"#;
    assert!(matches!(
        rt.compile_wasm(plugin_name("bad_abi"), &compile_wat(bad_abi))
            .unwrap()
            .instantiate(&rt, PluginFilter::default()),
        Err(PluginError::InvalidAbi(_))
    ));

    let oob_ptr = r#"
    (module
      (memory (export "memory") 1)
      (func (export "tw_abi_version") (result i32) (i32.const 1))
      (func (export "tw_input_ptr") (result i32) (i32.const 64000))
      (func (export "tw_output_ptr") (result i32) (i32.const 8192))
      (func (export "tw_inspect") (param i32) (result i32) (i32.const 0))
    )"#;
    assert!(matches!(
        rt.compile_wasm(plugin_name("oob"), &compile_wat(oob_ptr))
            .unwrap()
            .instantiate(&rt, PluginFilter::default()),
        Err(PluginError::BoundsError(_))
    ));

    let overlap = r#"
    (module
      (memory (export "memory") 1)
      (func (export "tw_abi_version") (result i32) (i32.const 1))
      (func (export "tw_input_ptr") (result i32) (i32.const 0))
      (func (export "tw_output_ptr") (result i32) (i32.const 1024))
      (func (export "tw_inspect") (param i32) (result i32) (i32.const 0))
    )"#;
    assert!(matches!(
        rt.compile_wasm(plugin_name("overlap"), &compile_wat(overlap))
            .unwrap()
            .instantiate(&rt, PluginFilter::default()),
        Err(PluginError::BoundsError(_))
    ));

    let bad_status = r#"
    (module
      (memory (export "memory") 1)
      (func (export "tw_abi_version") (result i32) (i32.const 1))
      (func (export "tw_input_ptr") (result i32) (i32.const 0))
      (func (export "tw_output_ptr") (result i32) (i32.const 8192))
      (func (export "tw_inspect") (param i32) (result i32) (i32.const 99))
    )"#;
    let mut bad_st = rt
        .compile_wasm(plugin_name("bad_status"), &compile_wat(bad_status))
        .unwrap()
        .instantiate(&rt, PluginFilter::default())
        .unwrap();
    assert_eq!(
        bad_st.inspect(&PluginInputMeta::new(IpVersion::V4), b""),
        Err(PluginError::InvalidStatus(99))
    );

    // 5. Output decoding sanitizes non-printable ASCII and oversized lengths.
    let mut raw = [0u8; OUTPUT_FACTS_LEN];
    raw[0] = 1;
    raw[8] = 200; // exceeds PluginFacts::MAX_PROTO_NAME_LEN
    raw[9..9 + PluginFacts::MAX_PROTO_NAME_LEN].fill(b'a');
    raw[32] = 2;
    raw[33] = 0x00; // non-printable
    raw[34] = b'x';
    let decoded = decode_output_facts(&raw);
    assert_eq!(decoded.proto_name().len(), PluginFacts::MAX_PROTO_NAME_LEN);
    assert_eq!(decoded.detail(), "");
    assert_eq!(ABI_VERSION, 1);
    assert_eq!(INPUT_HEADER_LEN, 24);
    assert_eq!(PluginFacts::MAX_DETAIL_LEN, 31);
}

#[test]
#[expect(clippy::too_many_lines)]
fn registry_prefilter_done_need_more_isolation_and_warm_latency() {
    let rt = WasmPluginRuntime::new(SandboxConfig::default()).expect("rt");
    let mut reg = PluginRegistry::new();

    // Slot 0: infinite-loop plugin must be isolated when it hits FuelExhausted.
    reg.register(
        rt.compile_wasm(plugin_name("spin"), &compile_wat(INFINITE_LOOP_WAT))
            .unwrap()
            .instantiate(
                &rt,
                PluginFilter {
                    ip_proto: Some(17),
                    fuel_per_call: fuel(2_000),
                    ..PluginFilter::default()
                },
            )
            .unwrap(),
    )
    .unwrap();
    // Slot 1: ZeroTier HELLO (still matches even after slot 0 exhausts fuel).
    reg.register(
        rt.compile_wasm(plugin_name("zt"), &compile_wat(ZEROTIER_HELLO_WAT))
            .unwrap()
            .instantiate(
                &rt,
                PluginFilter {
                    ip_proto: Some(17),
                    ..PluginFilter::default()
                },
            )
            .unwrap(),
    )
    .unwrap();
    // Slot 2: SOCKS5 greeting with prefix pre-filter [0x05].
    reg.register(
        rt.compile_wasm(plugin_name("socks5"), &compile_wat(SOCKS5_GREETING_WAT))
            .unwrap()
            .instantiate(
                &rt,
                PluginFilter {
                    ip_proto: Some(6),
                    prefix: vec![0x05],
                    ..PluginFilter::default()
                },
            )
            .unwrap(),
    )
    .unwrap();
    // Slot 3: NeedMore on call 0, Matched on call 1.
    reg.register(
        rt.compile_wasm(
            plugin_name("two_step"),
            &compile_wat(NEED_MORE_THEN_MATCH_WAT),
        )
        .unwrap()
        .instantiate(
            &rt,
            PluginFilter {
                ip_proto: Some(6),
                ports: vec![7777],
                max_calls_per_flow: 2,
                ..PluginFilter::default()
            },
        )
        .unwrap(),
    )
    .unwrap();

    // UDP flow: spin fails & gets marked finished, zt matches & sets done=1.
    let mut udp_state = FlowPluginState::default();
    let udp_meta = PluginInputMeta {
        ip_proto: 17,
        dst_port: 9993,
        ..PluginInputMeta::new(IpVersion::V4)
    };
    let zt_pkt = build_zerotier_hello(0, 0, 12, [1, 14, 2]);
    let m1 = reg.inspect_flow(&mut udp_state, &udp_meta, &zt_pkt);
    assert_eq!(m1.len(), 1);
    assert_eq!(m1[0].plugin_name, "zt");
    assert_eq!(udp_state.call_counts[0], 1);
    assert_eq!(udp_state.call_counts[1], 1);
    assert_eq!(udp_state.finished_mask & 0b0011, 0b0011);
    // Second packet on same flow skips both finished plugins (zero extra calls).
    assert_eq!(
        reg.inspect_flow(&mut udp_state, &udp_meta, &zt_pkt),
        [] as [thunderwall_wasm::PluginMatch; 0]
    );
    assert_eq!(udp_state.call_counts[0], 1);
    assert_eq!(udp_state.call_counts[1], 1);

    // TCP flow on port 7777: socks5 prefix misses (0 calls), two_step returns NeedMore then Match.
    let mut tcp_state = FlowPluginState::default();
    let tcp_meta = PluginInputMeta {
        ip_proto: 6,
        dst_port: 7777,
        ..PluginInputMeta::new(IpVersion::V4)
    };
    assert_eq!(
        reg.inspect_flow(&mut tcp_state, &tcp_meta, b"abcd"),
        [] as [thunderwall_wasm::PluginMatch; 0]
    );
    assert_eq!(tcp_state.call_counts[2], 0);
    assert_eq!(tcp_state.call_counts[3], 1);
    let m2 = reg.inspect_flow(&mut tcp_state, &tcp_meta, b"efgh");
    assert_eq!(m2.len(), 1);
    assert_eq!(m2[0].plugin_name, "two_step");
    assert_eq!(m2[0].facts.tag_id, 77);
    assert_eq!(tcp_state.finished_mask & 0b1000, 0b1000);

    // Warm latency benchmark across 10,000 invocations (ZeroTier, SOCKS5, h2c).
    let mut zt_inst = rt
        .compile_wasm(plugin_name("zt_bench"), &compile_wat(ZEROTIER_HELLO_WAT))
        .unwrap()
        .instantiate(&rt, PluginFilter::default())
        .unwrap();
    let mut socks_inst = rt
        .compile_wasm(
            plugin_name("socks_bench"),
            &compile_wat(SOCKS5_GREETING_WAT),
        )
        .unwrap()
        .instantiate(&rt, PluginFilter::default())
        .unwrap();
    let mut h2c_inst = rt
        .compile_wasm(plugin_name("h2c_bench"), &compile_wat(H2C_PREFACE_WAT))
        .unwrap()
        .instantiate(&rt, PluginFilter::default())
        .unwrap();

    let socks_pkt = [0x05u8, 0x02, 0x00, 0x02];
    let h2c_pkt = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let tcp_bench_meta = PluginInputMeta {
        ip_proto: 6,
        dst_port: 8080,
        ..PluginInputMeta::new(IpVersion::V4)
    };

    // Warmup
    for _ in 0..100 {
        assert_eq!(
            zt_inst.inspect(&udp_meta, &zt_pkt).unwrap().0,
            PluginStatus::Matched
        );
        assert_eq!(
            socks_inst.inspect(&tcp_bench_meta, &socks_pkt).unwrap().0,
            PluginStatus::Matched
        );
        assert_eq!(
            h2c_inst.inspect(&tcp_bench_meta, h2c_pkt).unwrap().0,
            PluginStatus::Matched
        );
    }

    let iters = 10_000usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let _ = zt_inst.inspect(&udp_meta, &zt_pkt).unwrap();
        let _ = socks_inst.inspect(&tcp_bench_meta, &socks_pkt).unwrap();
        let _ = h2c_inst.inspect(&tcp_bench_meta, h2c_pkt).unwrap();
    }
    let elapsed = t0.elapsed();
    let ns_per_call = elapsed.as_nanos() / (iters as u128 * 3);
    println!(
        "WASM_WARM_BENCH calls={} elapsed_ms={:.2} avg_ns_per_call={}",
        iters * 3,
        elapsed.as_secs_f64() * 1000.0,
        ns_per_call
    );
}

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

fn eth_ipv4_udp_frame(src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let mut f = Vec::new();
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let c = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&ip);
    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&sp.to_be_bytes());
    udp[2..4].copy_from_slice(&dp.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let mut csum = internet_checksum(&pseudo);
    if csum == 0 {
        csum = 0xffff;
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(&udp);
    f
}

fn eth_ipv4_tcp_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sp: u16,
    dp: u16,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = 20 + payload.len();
    let ip_len = 20 + tcp_len;
    let mut f = Vec::new();
    f.extend_from_slice(&[0xaa; 6]);
    f.extend_from_slice(&[0xbb; 6]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let c = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&ip);
    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&sp.to_be_bytes());
    tcp[2..4].copy_from_slice(&dp.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x18;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let csum = internet_checksum(&pseudo);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(&tcp);
    f
}

#[test]
#[expect(clippy::too_many_lines)]
fn end_to_end_pipeline_drops_zerotier_socks5_and_h2c_via_wasm_plugins() {
    use thunderwall_engine::{InspectionPipeline, PacketVerdict, PipelineConfig, PipelineReport};
    use thunderwall_policy::{PolicyCompiler, RuleAction, RuleMode, RuleSpec};
    use thunderwall_wasm::WasmPluginDispatcher;

    let rt = WasmPluginRuntime::new(SandboxConfig::default()).expect("rt");
    let mut reg = PluginRegistry::new();
    reg.register(
        rt.compile_wasm(plugin_name("zerotier"), &compile_wat(ZEROTIER_HELLO_WAT))
            .unwrap()
            .instantiate(
                &rt,
                PluginFilter {
                    ip_proto: Some(17),
                    ..PluginFilter::default()
                },
            )
            .unwrap(),
    )
    .unwrap();
    reg.register(
        rt.compile_wasm(plugin_name("socks5"), &compile_wat(SOCKS5_GREETING_WAT))
            .unwrap()
            .instantiate(
                &rt,
                PluginFilter {
                    ip_proto: Some(6),
                    ..PluginFilter::default()
                },
            )
            .unwrap(),
    )
    .unwrap();
    reg.register(
        rt.compile_wasm(plugin_name("h2c"), &compile_wat(H2C_PREFACE_WAT))
            .unwrap()
            .instantiate(
                &rt,
                PluginFilter {
                    ip_proto: Some(6),
                    ..PluginFilter::default()
                },
            )
            .unwrap(),
    )
    .unwrap();

    let rules = vec![
        RuleSpec {
            priority: 10,
            id: "drop-zt".to_string(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![17],
            dst_ports: Vec::new(),
            cel_expr: "plugin.matched && plugin.proto == 'zerotier'".to_string(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
        RuleSpec {
            priority: 20,
            id: "drop-socks5".to_string(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: Vec::new(),
            cel_expr: "plugin.matched && plugin.proto == 'socks5'".to_string(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
        RuleSpec {
            priority: 30,
            id: "drop-h2c".to_string(),
            src_cidrs: Vec::new(),
            dst_cidrs: Vec::new(),
            ip_protos: vec![6],
            dst_ports: Vec::new(),
            cel_expr: "plugin.matched && plugin.proto == 'h2c'".to_string(),
            action: RuleAction::Drop,
            mode: RuleMode::Enforce,
            max_packets: 16,
            max_bytes: 16_384,
        },
    ];
    let policy = PolicyCompiler::compile(&rules, RuleAction::Allow).expect("compile");
    let cfg = PipelineConfig::default();
    let mut pipeline = InspectionPipeline::new(policy, &cfg);
    pipeline.set_plugin_dispatcher(Some(Box::new(WasmPluginDispatcher::new(
        reg,
        cfg.flow_capacity,
    ))));
    let mut rep = PipelineReport::default();

    let c = Ipv4Addr::new(10, 200, 0, 10);
    let s = Ipv4Addr::new(10, 200, 0, 20);

    // ZeroTier HELLO on non-standard port 41234 drops + offloads; encrypted data forwards.
    let zt_out = pipeline.inspect_frame(
        &eth_ipv4_udp_frame(
            c,
            s,
            50001,
            41234,
            &build_zerotier_hello(0, 1, 12, [1, 14, 2]),
        ),
        100,
        &mut rep,
    );
    assert_eq!(zt_out.verdict(), PacketVerdict::Drop);
    assert_eq!(
        zt_out.offload().expect("zt offload").decision().action,
        RuleAction::Drop
    );

    let zt_enc_out = pipeline.inspect_frame(
        &eth_ipv4_udp_frame(
            c,
            s,
            50002,
            41234,
            &build_zerotier_hello(1, 0, 12, [1, 14, 2]),
        ),
        100,
        &mut rep,
    );
    assert_eq!(zt_enc_out.verdict(), PacketVerdict::Forward);

    // SOCKS5 greeting drops + offloads; HTTP/1.1 forwards.
    let s5_out = pipeline.inspect_frame(
        &eth_ipv4_tcp_frame(c, s, 51001, 1080, 1, &[0x05, 0x02, 0x00, 0x02]),
        100,
        &mut rep,
    );
    assert_eq!(s5_out.verdict(), PacketVerdict::Drop);
    assert_eq!(
        s5_out.offload().expect("s5 offload").decision().action,
        RuleAction::Drop
    );

    let http_out = pipeline.inspect_frame(
        &eth_ipv4_tcp_frame(c, s, 51002, 1080, 1, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
        100,
        &mut rep,
    );
    assert_eq!(http_out.verdict(), PacketVerdict::Forward);

    // h2c preface drops + offloads; TLS ClientHello prefix forwards.
    let h2c_out = pipeline.inspect_frame(
        &eth_ipv4_tcp_frame(c, s, 52001, 8080, 1, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        100,
        &mut rep,
    );
    assert_eq!(h2c_out.verdict(), PacketVerdict::Drop);
    assert_eq!(
        h2c_out.offload().expect("h2c offload").decision().action,
        RuleAction::Drop
    );

    let tls_out = pipeline.inspect_frame(
        &eth_ipv4_tcp_frame(c, s, 52002, 8080, 1, b"\x16\x03\x01\x00\x20hello_tls"),
        100,
        &mut rep,
    );
    assert_eq!(tls_out.verdict(), PacketVerdict::Forward);
}
