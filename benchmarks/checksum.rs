//! RFC 1071 checksums on contiguous slices and TCP segments with an IPv4 pseudo-header.
//! Thread CPU time excludes time descheduled on a shared host.

use cpu_time::ThreadTime;
use criterion::{
    BenchmarkGroup, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main, measurement::WallTime,
};
use etherparse::checksum::Sum16BitWords;
use pnet_packet::ip::IpNextHeaderProtocols;
use std::{hint::black_box, net::Ipv4Addr, time::Duration};
use thunderwall_common::{
    IpProto, checksum,
    wire::{ETH_HDR_LEN, IPV4_MIN_HDR_LEN, TCP_MIN_HDR_LEN},
};

// Exercise the real fallback without adding a public backend selector or a build feature.
#[path = "../crates/thunderwall-common/src/checksum/portable.rs"]
mod portable;

// Packet-sized inputs and both sides of each 16-byte boundary up to AVX2.
const SEGMENT_SIZES: &[usize] = &[
    TCP_MIN_HDR_LEN,
    31,
    32,
    33,
    37,
    40,
    47,
    48,
    49,
    53,
    63,
    64,
    65,
    79,
    80,
    81,
    95,
    96,
    97,
    111,
    112,
    113,
    127,
    128,
    129,
];
const OFFSET: usize = ETH_HDR_LEN + IPV4_MIN_HDR_LEN;

#[repr(align(64))]
struct Frame([u8; OFFSET + 9000]);

impl Frame {
    fn new() -> Self {
        let mut state = 0x1ace_cafeu32;
        Self(core::array::from_fn(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        }))
    }
}

// Independent reference with end-around carry after each word, including an odd final byte.
fn reference(data: &[u8]) -> u16 {
    let mut total = 0u32;
    for pair in data.chunks(2) {
        total += u32::from(u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]));
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}

fn measure<T: ?Sized>(
    group: &mut BenchmarkGroup<'_, WallTime>, name: &str, len: usize, input: &T, expected: u16,
    compute: impl Fn(&T) -> u16,
) {
    assert_eq!(compute(input), expected, "{name} disagrees with RFC 1071 at {len} bytes");
    group.bench_function(BenchmarkId::new(name, len), |b| {
        b.iter_custom(|iterations| {
            let start = ThreadTime::now();
            for _ in 0..iterations {
                black_box(compute(black_box(input)));
            }
            start.elapsed()
        });
    });
}

fn bench_checksum(c: &mut Criterion) {
    #[cfg(target_arch = "x86_64")]
    eprintln!("Runtime AVX2 available: {}", std::is_x86_feature_detected!("avx2"));
    let frame = Frame::new();
    let mut group = c.benchmark_group("checksum_cpu");
    for len in [15, 16, 17]
        .into_iter()
        .chain(SEGMENT_SIZES.iter().copied())
        .chain([159, 160, 161, 256, 512, 1024, 1460, 1480, 1500, 9000])
    {
        let data = &frame.0[OFFSET..OFFSET + len];
        let expected = reference(data);
        group.throughput(Throughput::Bytes(len as u64));
        measure(&mut group, "thunderwall", len, data, expected, |b| checksum::compute(0, b));
        measure(&mut group, "portable", len, data, expected, |b| checksum::finalize(portable::sum_portable(b)));
        measure(&mut group, "ip4sum", len, data, expected, ip4sum::checksum);
        measure(&mut group, "internet-checksum", len, data, expected, |b| {
            u16::from_be_bytes(internet_checksum::checksum(b))
        });
        measure(&mut group, "etherparse", len, data, expected, |b| {
            u16::from_be(Sum16BitWords::new().add_slice(b).ones_complement())
        });
        // An out-of-range skip index includes every word, as in the other implementations.
        measure(&mut group, "pnet_packet", len, data, expected, |b| pnet_packet::util::checksum(b, usize::MAX));
    }
    group.finish();
}

struct Tcp4<'a> {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    segment: &'a [u8],
}

impl Tcp4<'_> {
    fn pseudo_header(&self) -> [u8; 12] {
        let mut header = [0; 12];
        header[..4].copy_from_slice(&self.src.octets());
        header[4..8].copy_from_slice(&self.dst.octets());
        header[9] = IpProto::TCP.raw();
        header[10..].copy_from_slice(&(self.segment.len() as u16).to_be_bytes());
        header
    }
}

fn bench_tcp4(c: &mut Criterion) {
    let mut frame = Frame::new();
    let tcp = &mut frame.0[OFFSET..];
    tcp[12] = 5 << 4;
    tcp[13] = 0x10; // ACK
    tcp[16..18].fill(0);
    let mut group = c.benchmark_group("tcp4_cpu");
    for len in SEGMENT_SIZES.iter().copied().chain([512, 1500 - IPV4_MIN_HDR_LEN]) {
        let input =
            Tcp4 { src: Ipv4Addr::new(192, 0, 2, 1), dst: Ipv4Addr::new(198, 51, 100, 2), segment: &tcp[..len] };
        let expected = reference(&[input.pseudo_header().as_slice(), input.segment].concat());
        group.throughput(Throughput::Bytes(len as u64));
        measure(&mut group, "thunderwall", len, &input, expected, |p| {
            let pseudo = checksum::ipv4_pseudo_sum(p.src, p.dst, IpProto::TCP, p.segment.len() as u16);
            checksum::compute(pseudo, p.segment)
        });
        measure(&mut group, "ip4sum", len, &input, expected, |p| {
            let mut sum = ip4sum::Checksum::new();
            sum.update(&p.pseudo_header());
            sum.update(p.segment);
            sum.finalize()
        });
        measure(&mut group, "internet-checksum", len, &input, expected, |p| {
            let mut sum = internet_checksum::Checksum::new();
            sum.add_bytes(&p.pseudo_header());
            sum.add_bytes(p.segment);
            u16::from_be_bytes(sum.checksum())
        });
        measure(&mut group, "etherparse", len, &input, expected, |p| {
            u16::from_be(Sum16BitWords::new().add_slice(&p.pseudo_header()).add_slice(p.segment).ones_complement())
        });
        measure(&mut group, "pnet_packet", len, &input, expected, |p| {
            pnet_packet::util::ipv4_checksum(p.segment, 8, &[], &p.src, &p.dst, IpNextHeaderProtocols::Tcp)
        });
    }
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .warm_up_time(Duration::from_millis(350))
        .measurement_time(Duration::from_secs(1))
        .sample_size(60)
        .nresamples(20_000);
    targets = bench_checksum, bench_tcp4
}
criterion_main!(benches);
