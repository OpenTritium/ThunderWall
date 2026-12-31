use super::*;
#[cfg(feature = "rpc")]
use thunderwall_api::Scope;

#[test]
fn parse_xdp_mode_accepts_drv_and_skb_and_rejects_unknown() {
    assert_eq!(parse_xdp_mode("drv"), Ok(XdpMode::Driver));
    assert_eq!(parse_xdp_mode("skb"), Ok(XdpMode::Skb));
    assert!(parse_xdp_mode("offload").is_err());
    assert!(parse_xdp_mode("").is_err());
}

#[test]
fn parse_cpu_assignment_validates_conflicts_and_queue_count() {
    let q1 = QueueCount::ONE;
    let q2 = QueueCount::new(2).unwrap();
    assert!(parse_cpu_assignment(Some(1), Some(vec![1, 2]), q1).is_err());
    assert!(parse_cpu_assignment(None, Some(vec![1]), q2).is_err());
    assert_eq!(parse_cpu_assignment(Some(1), None, q1), Ok(Some(vec![1])));
}

#[test]
fn parse_default_action_accepts_allow_drop_shadow_and_rejects_unknown() {
    assert_eq!(parse_default_action("allow"), Ok(RuleAction::Allow));
    assert_eq!(parse_default_action("drop"), Ok(RuleAction::Drop));
    assert_eq!(parse_default_action("shadow"), Ok(RuleAction::ShadowLog));
    assert!(parse_default_action("deny").is_err());
    assert!(parse_default_action("").is_err());

    let base = [
        "--bpf-obj",
        "/tmp/x.o",
        "--iface-a",
        "eth1",
        "--iface-b",
        "eth2",
    ];
    let default_cfg = parse_args_from(base.into_iter().map(str::to_owned)).unwrap();
    assert_eq!(default_cfg.default_action, RuleAction::Allow);

    let drop_cfg = parse_args_from(
        base.into_iter()
            .chain(["--default-action", "drop"])
            .map(str::to_owned),
    )
    .unwrap();
    assert_eq!(drop_cfg.default_action, RuleAction::Drop);

    let bad_cfg = parse_args_from(
        base.into_iter()
            .chain(["--default-action", "reject"])
            .map(str::to_owned),
    );
    assert!(bad_cfg.is_err());
}

#[test]
fn parse_lkg_dir_and_ssot_rules() {
    let base = [
        "--bpf-obj",
        "/tmp/x.o",
        "--iface-a",
        "eth1",
        "--iface-b",
        "eth2",
    ];
    let with_lkg = parse_args_from(
        base.into_iter()
            .chain(["--lkg-dir", "/var/lib/thunderwall/lkg"])
            .map(str::to_owned),
    )
    .unwrap();
    assert_eq!(
        with_lkg.lkg_dir,
        Some(PathBuf::from("/var/lib/thunderwall/lkg"))
    );

    #[cfg(feature = "rpc")]
    {
        // Allowed: --watch-dir + --rpc-uds (thunderwall-l2 sidecar pattern).
        assert!(
            parse_args_from(
                base.into_iter()
                    .chain([
                        "--watch-dir",
                        "/etc/thunderwall",
                        "--rpc-uds",
                        "/run/thunderwall/control.sock",
                    ])
                    .map(str::to_owned),
            )
            .is_ok()
        );

        // Forbidden: --watch-dir + --reverse-connect (split-brain policy management).
        assert!(
            parse_args_from(
                base.into_iter()
                    .chain([
                        "--watch-dir",
                        "/etc/thunderwall",
                        "--reverse-connect",
                        "127.0.0.1:9443",
                        "--unsafe-allow-plaintext-reverse",
                    ])
                    .map(str::to_owned),
            )
            .is_err()
        );
    }
}

#[test]
fn parse_nfqueue_modes_validate_flags_and_safety_guards() {
    let host = parse_args_from(
        [
            "--mode",
            "host",
            "--manage-nft",
            "--allow-mgmt-port",
            "22",
            "--nfq-base",
            "10",
            "--queues",
            "2",
        ]
        .into_iter()
        .map(str::to_owned),
    )
    .unwrap();
    let ModeConfig::Nfqueue(nfq) = host.mode else {
        panic!("expected nfqueue mode config");
    };
    assert!(nfq.manage_nft);
    match &nfq.topology {
        NfqTopology::Host {
            iface,
            mgmt_tcp_ports,
            allow_host_default_drop,
        } => {
            assert!(iface.is_none());
            assert_eq!(mgmt_tcp_ports, &vec![NonZeroU16::new(22).unwrap()]);
            assert!(!allow_host_default_drop);
        }
        NfqTopology::SideRouter { .. } => panic!("expected host topology"),
    }
    assert_eq!(nfq.queue_range.base(), 10);
    assert_eq!(nfq.queue_range.queues().get(), 2);
    assert_eq!(host.queues.get(), 2);

    // Host default-drop requires explicit confirmation.
    assert!(
        parse_args_from(
            ["--mode", "host", "--default-action", "drop"]
                .into_iter()
                .map(str::to_owned)
        )
        .is_err()
    );
    assert!(
        parse_args_from(
            [
                "--mode",
                "host",
                "--default-action",
                "drop",
                "--allow-host-default-drop",
            ]
            .into_iter()
            .map(str::to_owned)
        )
        .is_ok()
    );

    let sr = parse_args_from(
        [
            "--mode",
            "side-router",
            "--iface",
            "eth0",
            "--manage-nft",
            "--no-snat",
            "--nft-table",
            "tw_sr",
        ]
        .into_iter()
        .map(str::to_owned),
    )
    .unwrap();
    let ModeConfig::Nfqueue(nfq) = sr.mode else {
        panic!("expected nfqueue mode config");
    };
    assert!(matches!(
        nfq.topology,
        NfqTopology::SideRouter {
            snat_ipv4: false,
            ..
        }
    ));
    assert_eq!(nfq.nft_table.as_str(), "tw_sr");
}

#[test]
fn parse_nfqueue_modes_reject_invalid_combinations() {
    // Side-router requires --iface and forbids --frag-worker / --allow-mgmt-port / XDP flags.
    assert!(parse_args_from(["--mode", "side-router"].into_iter().map(str::to_owned)).is_err());
    assert!(
        parse_args_from(
            ["--mode", "side-router", "--iface", "eth0", "--frag-worker"]
                .into_iter()
                .map(str::to_owned)
        )
        .is_err()
    );
    assert!(
        parse_args_from(
            [
                "--mode",
                "side-router",
                "--iface",
                "eth0",
                "--allow-mgmt-port",
                "22",
            ]
            .into_iter()
            .map(str::to_owned)
        )
        .is_err()
    );
    assert!(
        parse_args_from(
            ["--mode", "host", "--bpf-obj", "/tmp/x.o"]
                .into_iter()
                .map(str::to_owned)
        )
        .is_err()
    );
    assert!(
        parse_args_from(
            ["--mode", "host", "--nfq-base", "65535", "--queues", "2"]
                .into_iter()
                .map(str::to_owned)
        )
        .is_err()
    );
    assert!(
        parse_args_from(
            [
                "--bpf-obj",
                "/tmp/x.o",
                "--iface-a",
                "eth1",
                "--iface-b",
                "eth2",
                "--manage-nft",
            ]
            .into_iter()
            .map(str::to_owned)
        )
        .is_err()
    );
}

#[test]
fn xdp_modes_reject_explicit_nfqueue_only_flags() {
    let base_inline = [
        "--bpf-obj",
        "/tmp/x.o",
        "--iface-a",
        "eth1",
        "--iface-b",
        "eth2",
    ];
    let base_span = [
        "--mode",
        "span",
        "--bpf-obj",
        "/tmp/x.o",
        "--iface-a",
        "eth1",
        "--iface-b",
        "eth2",
    ];
    let nfq_only_flags: [&[&str]; 6] = [
        &["--nfq-base", "0"],
        &["--nfq-base", "10"],
        &["--nft-table", "thunderwall"],
        &["--nft-table", "tw_custom"],
        &["--manage-nft"],
        &["--keep-nft-on-exit"],
    ];
    for base in [base_inline.as_slice(), base_span.as_slice()] {
        for extra in nfq_only_flags {
            let res = parse_args_from(base.iter().chain(extra.iter()).copied().map(str::to_owned));
            assert!(
                res.is_err(),
                "expected XDP mode {base:?} to reject {extra:?}"
            );
        }
    }
}

#[test]
fn nfqueue_modes_reject_explicit_xdp_only_flags() {
    let base_host = ["--mode", "host"];
    let base_sr = ["--mode", "side-router", "--iface", "eth0"];
    let xdp_only_flags: [&[&str]; 8] = [
        &["--pin-dir", "/sys/fs/bpf/thunderwall"],
        &["--pin-dir", "/tmp/pin"],
        &["--xdp-mode", "drv"],
        &["--xdp-mode", "skb"],
        &["--allow-stp"],
        &["--allow-lldp"],
        &["--unpin-on-exit"],
        &["--no-promisc"],
    ];
    for base in [base_host.as_slice(), base_sr.as_slice()] {
        for extra in xdp_only_flags {
            let res = parse_args_from(base.iter().chain(extra.iter()).copied().map(str::to_owned));
            assert!(
                res.is_err(),
                "expected NFQUEUE mode {base:?} to reject {extra:?}"
            );
        }
    }
}

#[test]
fn span_alias_repeatable_flags_and_feature_flags_parse_correctly() {
    let base = [
        "--bpf-obj",
        "/tmp/x.o",
        "--iface-a",
        "eth1",
        "--iface-b",
        "eth2",
    ];
    let span_cfg = parse_args_from(
        base.into_iter()
            .chain([
                "--span",
                "--no-eager-tls",
                "--fail-mode",
                "closed",
                "--deny-sni",
                "a.example",
                "--deny-sni",
                "b.example",
            ])
            .map(str::to_owned),
    )
    .unwrap();
    assert!(matches!(
        span_cfg.mode,
        ModeConfig::Xdp(ref x) if x.deploy_mode == XdpDeployMode::PassiveSpan
    ));
    assert!(!span_cfg.eager_tls_fingerprints);
    assert_eq!(span_cfg.fail_mode, FailMode::Closed);
    assert_eq!(span_cfg.deny_snis, vec!["a.example", "b.example"]);

    assert!(
        parse_args_from(
            base.into_iter()
                .chain(["--mode", "inline", "--span"])
                .map(str::to_owned),
        )
        .is_err()
    );
    let ModeConfig::Xdp(span_xdp) = parse_args_from(
        base.into_iter()
            .chain(["--mode", "span", "--span"])
            .map(str::to_owned),
    )
    .unwrap()
    .mode
    else {
        panic!("expected xdp mode config");
    };
    assert_eq!(span_xdp.deploy_mode, XdpDeployMode::PassiveSpan);
    assert!(
        parse_args_from(
            ["--mode", "host", "--allow-mgmt-port", "0"]
                .into_iter()
                .map(str::to_owned)
        )
        .is_err()
    );
    assert!(
        parse_args_from(base.into_iter().chain(["--queues", "0"]).map(str::to_owned),).is_err()
    );
    assert!(
        parse_args_from(
            base.into_iter()
                .chain(["--queues", "33"])
                .map(str::to_owned),
        )
        .is_err()
    );
}

#[cfg(feature = "rpc")]
#[test]
fn rpc_token_flags_preserve_commas_and_repeatability() {
    let base = [
        "--bpf-obj",
        "/tmp/x.o",
        "--iface-a",
        "eth1",
        "--iface-b",
        "eth2",
    ];
    let rpc_cfg = parse_args_from(
        base.into_iter()
            .chain([
                "--rpc-uds",
                "/run/thunderwall/control.sock",
                "--token-admin",
                "tok,with,comma",
                "--token-admin",
                "tok2",
                "--token-readonly",
                "ro1",
            ])
            .map(str::to_owned),
    )
    .unwrap();
    let auth = rpc_cfg.rpc.unwrap().authorizer.unwrap();
    let method = thunderwall_api::ControlMethod::GetEngineStatus;
    assert_eq!(
        auth.authorize_bearer(Some("Bearer tok,with,comma"), method),
        Ok(Scope::Admin)
    );
    assert_eq!(
        auth.authorize_bearer(Some("Bearer tok2"), method),
        Ok(Scope::Admin)
    );
    assert_eq!(
        auth.authorize_bearer(Some("Bearer ro1"), method),
        Ok(Scope::ReadOnly)
    );
}

#[cfg(feature = "wasm-aot")]
#[test]
fn wasm_flags_parse_and_validate_min_memory() {
    let base = [
        "--bpf-obj",
        "/tmp/x.o",
        "--iface-a",
        "eth1",
        "--iface-b",
        "eth2",
    ];
    let defaults = parse_args_from(base.into_iter().map(str::to_owned)).unwrap();
    assert_eq!(defaults.wasm_fuel, WasmFuel::DEFAULT);
    assert_eq!(defaults.wasm_max_mem_bytes, WasmMemoryLimit::DEFAULT);
    let wasm_cfg = parse_args_from(
        base.into_iter()
            .chain([
                "--wasm-plugin",
                "demo:/tmp/demo.cwasm:tcp:443",
                "--wasm-fuel",
                "12345",
                "--wasm-max-mem-kib",
                "128",
            ])
            .map(str::to_owned),
    )
    .unwrap();
    assert_eq!(wasm_cfg.wasm_plugins.len(), 1);
    assert_eq!(wasm_cfg.wasm_fuel, WasmFuel::new(12_345).unwrap());
    assert_eq!(
        wasm_cfg.wasm_max_mem_bytes,
        WasmMemoryLimit::new(128 * 1024).unwrap()
    );
    assert!(
        parse_args_from(
            base.into_iter()
                .chain(["--wasm-max-mem-kib", "32"])
                .map(str::to_owned),
        )
        .is_err()
    );
}

#[test]
fn nfqueue_modes_reject_loopback_iface() {
    let host_err = parse_args_from(
        ["--mode", "host", "--iface", "lo"]
            .into_iter()
            .map(str::to_owned),
    )
    .unwrap_err();
    assert!(host_err.contains("'lo'"), "unexpected error: {host_err}");

    let sr_err = parse_args_from(
        ["--mode", "side-router", "--iface", "lo"]
            .into_iter()
            .map(str::to_owned),
    )
    .unwrap_err();
    assert!(sr_err.contains("'lo'"), "unexpected error: {sr_err}");
}

#[test]
fn deny_cidr_parses_masked_ip_cidrs_and_rejects_invalid_inputs() {
    let cfg = parse_args_from(
        [
            "--mode",
            "host",
            "--deny-cidr",
            "192.0.2.55/24",
            "--deny-cidr",
            "2001:db8:abcd::ffff/48",
        ]
        .into_iter()
        .map(str::to_owned),
    )
    .unwrap();
    assert_eq!(
        cfg.deny_cidrs,
        vec![
            IpCidr::parse("192.0.2.0/24").unwrap(),
            IpCidr::parse("2001:db8:abcd::/48").unwrap(),
        ]
    );
    for bad in ["192.0.2.1", "192.0.2.0/33", "2001:db8::/129", "not-a-cidr"] {
        assert!(
            parse_args_from(
                ["--mode", "host", "--deny-cidr", bad]
                    .into_iter()
                    .map(str::to_owned),
            )
            .is_err(),
            "expected --deny-cidr to reject {bad:?}"
        );
    }
    assert!(
        parse_args_from(
            [
                "--bpf-obj",
                "/tmp/x.o",
                "--iface-a",
                "eth0\"; drop",
                "--iface-b",
                "eth1",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .is_err()
    );
}
