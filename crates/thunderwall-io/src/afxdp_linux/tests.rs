use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::cpu::cpu_set_capacity;
use super::netdev::{poll_rings, promisc_transition, validate_iface_name};
use super::umem::validate_ring_offsets;
use super::*;
use crate::afxdp_abi::{AfXdpConfig, RingDepth, ValidatedAfXdpConfig, XdpDesc};
use crate::umem::{CqFrameAddr, FramePool};

fn test_config() -> ValidatedAfXdpConfig {
    ValidatedAfXdpConfig::new(AfXdpConfig {
        ring_depth: 64,
        total_rx_rings: 1,
        umem_frames: 256,
        ..AfXdpConfig::default()
    })
    .expect("valid test config")
}

#[test]
fn write_chunk_roundtrips_at_headroom_and_returns_valid_desc() {
    let cfg = test_config();
    let umem = UmemRegion::allocate(&cfg).expect("allocate anonymous UMEM");
    let mut pool = FramePool::new(cfg.umem_frames().get() as usize, cfg.chunk_size())
        .expect("valid frame pool");

    let headroom = umem.headroom();
    let chunk_size = umem.chunk_size();
    assert_eq!(umem.max_frame_len(), (chunk_size - headroom) as usize);

    let base = pool.alloc().expect("first chunk");
    let frame: Vec<u8> = (0u8..96).collect();
    // SAFETY: `base` was freshly allocated from the sole `FramePool` and is not shared with any ring.
    let desc = unsafe { umem.write_chunk(base.raw(), &frame) }.expect("valid write");

    assert_eq!(desc.addr, base.raw() + u64::from(headroom));
    assert_eq!(desc.len, 96);
    assert_eq!(desc.options, 0);
    // SAFETY: `umem` is uniquely owned by this test with no kernel rings or concurrent writers.
    unsafe {
        assert_eq!(umem.slice(desc.addr, desc.len), Some(frame.as_slice()));
        assert_eq!(
            umem.slice(base.raw(), headroom),
            Some(vec![0u8; headroom as usize].as_slice())
        );
    }

    let base2 = pool.alloc().expect("second chunk");
    let max_frame = vec![0x5Au8; umem.max_frame_len()];
    // SAFETY: `base2` is freshly allocated and disjoint from `base`.
    let desc2 = unsafe { umem.write_chunk(base2.raw(), &max_frame) }.expect("max-length write");
    assert_eq!(desc2.addr, base2.raw() + u64::from(headroom));
    assert_eq!(desc2.len, chunk_size - headroom);
    assert_eq!(desc2.options, 0);
    // SAFETY: `umem` is uniquely owned by this test with no kernel rings or concurrent writers.
    assert_eq!(
        unsafe { umem.slice(desc2.addr, desc2.len) },
        Some(max_frame.as_slice())
    );

    assert_eq!(pool.release_cq_addr(CqFrameAddr::new(desc.addr)), Ok(()));
    assert_eq!(pool.release_cq_addr(CqFrameAddr::new(desc2.addr)), Ok(()));
    assert_eq!(pool.alloc(), Some(base2));
    assert_eq!(pool.alloc(), Some(base));
}

#[test]
fn write_chunk_rejects_empty_oversize_unaligned_and_oob() {
    let cfg = test_config();
    let umem = UmemRegion::allocate(&cfg).expect("allocate anonymous UMEM");
    let headroom = umem.headroom();
    let sentinel = [0xA5u8; 32];

    // SAFETY: `umem` is uniquely owned by this test with no kernel rings attached.
    let seed = unsafe { umem.write_chunk(0, &sentinel) }.expect("seed chunk 0");
    // SAFETY: `umem` is uniquely owned by this test with no kernel rings or concurrent writers.
    assert_eq!(
        unsafe { umem.slice(seed.addr, seed.len) },
        Some(sentinel.as_slice())
    );

    let oversize = vec![0xCCu8; umem.max_frame_len() + 1];
    let valid = [0x11u8; 64];

    // SAFETY: `umem` is uniquely owned by this test with no kernel rings attached.
    unsafe {
        assert_eq!(umem.write_chunk(0, &[]), None);
        assert_eq!(umem.write_chunk(0, &oversize), None);
        assert_eq!(umem.write_chunk(u64::from(headroom), &valid), None);
        assert_eq!(umem.write_chunk(umem.len() as u64, &valid), None);
        assert_eq!(umem.write_chunk(u64::MAX, &valid), None);
    }

    // Rejected calls must leave existing data and headroom untouched.
    // SAFETY: `umem` is uniquely owned by this test with no kernel rings or concurrent writers.
    unsafe {
        assert_eq!(umem.slice(seed.addr, seed.len), Some(sentinel.as_slice()));
        assert_eq!(
            umem.slice(0, headroom),
            Some(vec![0u8; headroom as usize].as_slice())
        );
    }
}

#[test]
fn promisc_transition_sets_clears_and_preserves_unrelated_flags() {
    let up = libc::IFF_UP as libc::c_short;
    let running = libc::IFF_RUNNING as libc::c_short;
    let promisc = libc::IFF_PROMISC as libc::c_short;
    let high_bit = 0x8000_u16.cast_signed();
    let base = up | running | high_bit;

    assert_eq!(promisc_transition(base, true), (base | promisc, true));
    assert_eq!(
        promisc_transition(base | promisc, true),
        (base | promisc, false)
    );
    assert_eq!(promisc_transition(base | promisc, false), (base, true));
    assert_eq!(promisc_transition(base, false), (base, false));
}

#[test]
fn validate_iface_name_enforces_empty_nul_and_ifnamsiz() {
    assert_eq!(
        validate_iface_name("").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        validate_iface_name("eth0\0x").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    let too_long = "a".repeat(libc::IFNAMSIZ);
    assert_eq!(
        validate_iface_name(&too_long).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    let max_valid = "a".repeat(libc::IFNAMSIZ - 1);
    let c_name = validate_iface_name(&max_valid).expect("15-byte iface name must succeed");
    assert_eq!(c_name.to_str().unwrap(), max_valid);
    assert_eq!(c_name.as_bytes_with_nul().len(), libc::IFNAMSIZ);
}

#[test]
fn promisc_queries_reject_invalid_and_missing_interfaces() {
    let too_long = "x".repeat(libc::IFNAMSIZ);
    for bad in ["", "eth0\0x", too_long.as_str()] {
        assert_eq!(
            is_promisc(bad).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            PromiscGuard::enable(bad).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    let err_get = is_promisc("tw_no_such_nic0").unwrap_err();
    assert_eq!(err_get.raw_os_error(), Some(libc::ENODEV));
    let err_enable = PromiscGuard::enable("tw_no_such_nic0").unwrap_err();
    assert_eq!(err_enable.raw_os_error(), Some(libc::ENODEV));
}

struct AffinityGuard {
    original: libc::cpu_set_t,
}

impl AffinityGuard {
    fn capture() -> io::Result<Self> {
        // SAFETY: `libc::cpu_set_t` is plain-old-data and zero-initialization is valid.
        let mut original: libc::cpu_set_t = unsafe { zeroed() };
        // SAFETY: PID `0` targets the calling thread and `original` is writable.
        let rc =
            unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &raw mut original) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { original })
    }
}

impl Drop for AffinityGuard {
    fn drop(&mut self) {
        // SAFETY: `original` was populated by `sched_getaffinity` for this thread.
        let _ = unsafe {
            libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &raw const self.original)
        };
    }
}

#[test]
fn parse_cpu_list_accepts_valid_specs() {
    assert_eq!(parse_cpu_list("0"), Ok(vec![0]));
    assert_eq!(parse_cpu_list("0,2,4"), Ok(vec![0, 2, 4]));
    assert_eq!(parse_cpu_list("1-3"), Ok(vec![1, 2, 3]));
    assert_eq!(parse_cpu_list(" 0 , 2-3 "), Ok(vec![0, 2, 3]));
    assert_eq!(parse_cpu_list("2-2"), Ok(vec![2]));
    assert_eq!(parse_cpu_list("4,1-2"), Ok(vec![4, 1, 2]));
}

#[test]
fn parse_cpu_list_rejects_invalid_specs() {
    let max_cpus = cpu_set_capacity().expect("valid CPU_SETSIZE");
    let oob_single = max_cpus.to_string();
    let oob_range = format!("0-{max_cpus}");
    for bad in [
        "",
        "   ",
        ",1",
        "1,",
        "1,,2",
        "3-1",
        "1-2-3",
        "-1",
        "1-",
        "+1",
        "1,1",
        "1-3,2",
        "cpu0",
        "0-abc",
        oob_single.as_str(),
        oob_range.as_str(),
    ] {
        assert!(
            parse_cpu_list(bad).is_err(),
            "expected parse_cpu_list({bad:?}) to fail"
        );
    }
}

#[test]
fn pin_current_thread_rejects_out_of_range_cpu() {
    let max_cpus = cpu_set_capacity().expect("valid CPU_SETSIZE");
    for bad in [max_cpus, usize::MAX] {
        assert_eq!(
            pin_current_thread(bad).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[test]
fn pin_current_thread_roundtrips_and_restores_affinity() {
    let guard = AffinityGuard::capture().expect("capture original affinity");
    let allowed = current_thread_allowed_cpus().expect("read allowed CPUs");
    assert!(
        !allowed.is_empty(),
        "calling thread must have at least one allowed CPU"
    );
    let first_cpu = allowed[0];

    pin_current_thread(first_cpu).expect("pin to first allowed CPU");
    assert_eq!(
        current_thread_allowed_cpus().expect("read pinned allowed CPUs"),
        vec![first_cpu]
    );

    drop(guard);
    assert_eq!(
        current_thread_allowed_cpus().expect("read restored allowed CPUs"),
        allowed
    );
}

#[test]
fn iface_mtu_reads_loopback_and_rejects_invalid_names() {
    let lo_mtu = iface_mtu("lo").expect("read lo MTU");
    assert!(lo_mtu >= 1500, "unexpected lo MTU {lo_mtu}");
    assert!(iface_mtu("").is_err());
    assert!(iface_mtu("no_such_tw_if0").is_err());
}

#[test]
fn validate_ring_offsets_accepts_valid_and_rejects_invalid() {
    let valid = libc::xdp_ring_offset {
        producer: 0,
        consumer: 4,
        flags: 8,
        desc: 16,
    };
    assert_eq!(
        validate_ring_offsets(16 + 64 * 16, valid, std::mem::align_of::<XdpDesc>()).unwrap(),
        (0, 4, 8, 16)
    );
    // Exact boundary for metadata words and desc_off == map_len.
    let boundary = libc::xdp_ring_offset {
        producer: 12,
        consumer: 12,
        flags: 12,
        desc: 16,
    };
    assert_eq!(
        validate_ring_offsets(16, boundary, std::mem::align_of::<u64>()).unwrap(),
        (12, 12, 12, 16)
    );

    // Zero and non-power-of-two ring sizes are rejected at RingDepth construction.
    for bad_size in [0, 3, 63, 96] {
        assert!(RingDepth::new(bad_size).is_none(), "size={bad_size}");
    }

    // OOB producer, consumer, flags, and desc offsets (including overflow).
    let oob_cases = [
        libc::xdp_ring_offset {
            producer: 13,
            ..valid
        },
        libc::xdp_ring_offset {
            producer: 16,
            ..valid
        },
        libc::xdp_ring_offset {
            producer: u64::MAX,
            ..valid
        },
        libc::xdp_ring_offset {
            consumer: 16,
            ..valid
        },
        libc::xdp_ring_offset {
            consumer: u64::MAX,
            ..valid
        },
        libc::xdp_ring_offset { flags: 16, ..valid },
        libc::xdp_ring_offset {
            flags: u64::MAX,
            ..valid
        },
        libc::xdp_ring_offset { desc: 24, ..valid },
        libc::xdp_ring_offset {
            desc: u64::MAX,
            ..valid
        },
    ];
    for bad in oob_cases {
        assert_eq!(
            validate_ring_offsets(16, bad, 8).unwrap_err().kind(),
            io::ErrorKind::InvalidData,
            "bad={bad:?}"
        );
    }

    // Misaligned offsets.
    let misaligned_cases = [
        libc::xdp_ring_offset {
            producer: 2,
            ..valid
        },
        libc::xdp_ring_offset {
            consumer: 1,
            ..valid
        },
        libc::xdp_ring_offset { flags: 6, ..valid },
        libc::xdp_ring_offset { desc: 12, ..valid },
    ];
    for bad in misaligned_cases {
        assert_eq!(
            validate_ring_offsets(4096, bad, 8).unwrap_err().kind(),
            io::ErrorKind::InvalidData,
            "misaligned={bad:?}"
        );
    }
}

#[test]
fn poll_rings_only_requests_writability_for_full_tx_rings() {
    let mut sv = [0 as libc::c_int; 2];
    // SAFETY: `sv` is a valid 2-element output array for `socketpair`.
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair failed: {}", io::Error::last_os_error());
    // SAFETY: Both descriptors returned by `socketpair` are freshly owned.
    let r_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let w_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };

    let (r, w) = (r_fd.as_raw_fd(), w_fd.as_raw_fd());
    // Both endpoints are writable, neither is readable.
    assert_eq!(poll_rings([(r, false), (w, false)], 0).unwrap(), 0);
    assert_eq!(poll_rings([(r, true), (w, false)], 0).unwrap(), 1);
    assert_eq!(poll_rings([(r, false), (w, true)], 0).unwrap(), 1);
    assert_eq!(poll_rings([(r, true), (w, true)], 0).unwrap(), 2);

    let byte = [0x42u8; 1];
    // SAFETY: `w_fd` is valid and `byte` holds 1 readable byte.
    let written = unsafe { libc::write(w_fd.as_raw_fd(), byte.as_ptr().cast(), 1) };
    assert_eq!(written, 1);

    assert_eq!(poll_rings([(r, false)], 100).unwrap(), 1);
    assert_eq!(poll_rings([(r, false), (w, false)], 100).unwrap(), 1);
    assert_eq!(poll_rings([(r, false), (w, true)], 100).unwrap(), 2);
}
