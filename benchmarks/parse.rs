//! Measure valid transport checksums and complete L1 parsing on the same independently built packets.

use cpu_time::ThreadTime;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use etherparse::PacketBuilder;
use std::{
    hint::black_box,
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use thunderwall_common::{
    IpVersion, checksum,
    wire::{ETH_HDR_LEN, IPV4_MIN_HDR_LEN, IPV6_HDR_LEN, TCP_MIN_HDR_LEN, UDP_HDR_LEN},
};
use thunderwall_io::{ParsedFrame, parse_frame, parse_ip_packet_with_l4_csum};

const TIMESTAMP: &[u8] = &[1, 1, 8, 10, 0, 1, 2, 3, 0, 4, 5, 6];
const SYN_OPTIONS: &[u8] = &[2, 4, 5, 180, 4, 2, 8, 10, 0, 1, 2, 3, 0, 0, 0, 0, 1, 3, 3, 7];
const FAMILIES: [(IpVersion, usize); 2] = [(IpVersion::V4, IPV4_MIN_HDR_LEN), (IpVersion::V6, IPV6_HDR_LEN)];

fn frames(version: IpVersion, ip_len: usize) -> Vec<(&'static str, Vec<u8>)> {
    let ip = || {
        let eth = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        match version {
            IpVersion::V4 => {
                eth.ipv4(Ipv4Addr::new(192, 0, 2, 1).octets(), Ipv4Addr::new(198, 51, 100, 2).octets(), 64)
            }
            IpVersion::V6 => {
                let src = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
                let dst = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2);
                eth.ipv6(src.octets(), dst.octets(), 64)
            }
        }
    };
    let tcp = |len, options: &[u8], syn| {
        let tcp = ip().tcp(58001, 443, 320, u16::MAX);
        let tcp = if syn { tcp.syn() } else { tcp.ack(1337) };
        let payload = vec![0x45; len - TCP_MIN_HDR_LEN - options.len()];
        let mut frame = Vec::new();
        tcp.options_raw(options).unwrap().write(&mut frame, &payload).unwrap();
        frame
    };
    let udp = |len, port| {
        let mut frame = Vec::new();
        ip().udp(52000, port).write(&mut frame, &vec![0x2a; len - UDP_HDR_LEN]).unwrap();
        frame
    };
    vec![
        ("ack20", tcp(20, &[], false)),
        ("ack32", tcp(32, TIMESTAMP, false)),
        ("syn40", tcp(40, SYN_OPTIONS, true)),
        ("tcp64", tcp(64, &[], false)),
        ("tcp95", tcp(95, &[], false)),
        ("tcp127", tcp(127, &[], false)),
        ("tcp512", tcp(512, &[], false)),
        ("tcp_mtu", tcp(1500 - ip_len, TIMESTAMP, false)),
        ("udp37", udp(37, 53)),
        ("udp53", udp(53, 53)),
        ("udp85", udp(85, 53)),
        ("udp1208", udp(1208, 443)),
    ]
}

fn time<T>(iterations: u64, mut operation: impl FnMut() -> T) -> Duration {
    let start = ThreadTime::now();
    for _ in 0..iterations {
        black_box(operation());
    }
    start.elapsed()
}

fn bench_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("verify_cpu");
    // The pseudo-header is already measured by tcp4_cpu. Time verify() with a dynamic length here.
    let mut measure = |kind: &str, case: &str, pseudo: u64, bytes: &[u8]| {
        let verify = || checksum::verify(black_box(pseudo), black_box(bytes));
        assert!(verify());
        group.bench_function(BenchmarkId::new(kind, case), |b| b.iter_custom(|n| time(n, verify)));
    };
    let start = ETH_HDR_LEN + IPV4_MIN_HDR_LEN;
    let packets = frames(IpVersion::V4, IPV4_MIN_HDR_LEN);
    measure("header", "ipv4", 0, &packets[0].1[ETH_HDR_LEN..start]);
    for (case, frame) in packets {
        let ParsedFrame::Ip(ip) = parse_frame(&frame).unwrap() else { unreachable!() };
        let segment = &frame[start..];
        let pseudo = ip.checksum_ips().pseudo_sum(ip.ip_proto, segment.len() as u16);
        measure("transport", case, pseudo, segment);
    }
    group.finish();
}

// Each input occurs equally often. Keep generation and shuffling outside the timer.
fn shuffled<'a>(inputs: &[&'a [u8]]) -> Vec<&'a [u8]> {
    let mut stream: Vec<_> = inputs.iter().copied().cycle().take(inputs.len() * 128).collect();
    let mut state = 0x531f_3770_bcf2_476au64;
    for i in (1..stream.len()).rev() {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        stream.swap(i, (state >> 32) as usize % (i + 1));
    }
    stream
}

fn bench_parse(c: &mut Criterion) {
    let mut group = c.benchmark_group("parse_cpu");
    group.throughput(Throughput::Elements(1));
    let packets = FAMILIES.map(|(version, len)| (version, frames(version, len)));
    let mut mixed = Vec::new();
    for (version, cases) in &packets {
        let id = |name| BenchmarkId::new(version.to_string(), name);
        let mut short = Vec::new();
        for (name, frame) in cases {
            let bytes = frame.as_slice();
            assert!(matches!(parse_frame(bytes), Ok(ParsedFrame::Ip(ip)) if ip.csum_valid));
            group.bench_function(id(*name), |b| {
                b.iter_custom(|n| time(n, || parse_frame(black_box(bytes)).unwrap()));
            });
            mixed.push(bytes);
            if matches!(*name, "ack20" | "ack32" | "syn40" | "udp37" | "udp53") {
                short.push(bytes);
            }
            if *name == "tcp_mtu" {
                let packet = &bytes[ETH_HDR_LEN..];
                for (case, partial) in [("nfqueue_mtu", false), ("nfqueue_partial", true)] {
                    let parse = || parse_ip_packet_with_l4_csum(black_box(packet), black_box(partial)).unwrap();
                    assert!(parse().csum_valid);
                    group.bench_function(id(case), |b| b.iter_custom(|n| time(n, parse)));
                }
            }
        }
        let stream = shuffled(&short);
        group.bench_function(id("mixed_short"), |b| b.iter_custom(|n| parse_stream(&stream, n)));
    }
    let stream = shuffled(&mixed);
    group.bench_function(BenchmarkId::new("dual", "mixed"), |b| b.iter_custom(|n| parse_stream(&stream, n)));
    group.finish();
}

fn parse_stream(stream: &[&[u8]], n: u64) -> Duration {
    let mut frames = stream.iter().copied().cycle();
    time(n, || parse_frame(black_box(frames.next().unwrap())).unwrap())
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .warm_up_time(Duration::from_millis(350))
        .measurement_time(Duration::from_secs(1))
        .sample_size(60)
        .nresamples(20_000);
    targets = bench_verify, bench_parse
}
criterion_main!(benches);
