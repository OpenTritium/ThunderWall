//! Differential check against the public mutable index before finalization.
use thunderwall_common::PacketMeta;
use thunderwall_policy::{BitVectorIndex, PortRange};

#[test]
fn all_ports_match_including_overlaps_and_inserts_after_finalize() {
    let mut idx = BitVectorIndex::new();
    for i in 0..260u16 {
        let start = i.wrapping_mul(7111);
        let end = start.saturating_add(i.wrapping_mul(1241) % 4000);
        let r = PortRange::new(start, end).unwrap();
        idx.insert(
            usize::from(i),
            &[],
            &[],
            &[6],
            &[
                r,
                PortRange::new(start.saturating_add(5), end.saturating_add(88)).unwrap(),
                PortRange::single(start.saturating_sub(10)),
                r,
            ],
        );
    }
    idx.insert(999, &[], &[], &[], &[PortRange::ANY]);
    idx.insert(1999, &[], &[], &[], &[PortRange::new(65530, 65535).unwrap()]);
    idx.insert(2000, &[], &[], &[], &[PortRange::new(0, 5).unwrap()]);
    let mut raw = idx.clone();
    idx.finalize();
    let mut m = PacketMeta::from_ipv4(
        [192, 0, 2, 1].into(),
        [192, 0, 2, 2].into(),
        55000,
        0,
        thunderwall_common::IpProto::TCP,
        thunderwall_common::VlanId::UNTAGGED,
    );
    for port in u16::MIN..=u16::MAX {
        m.dst_port = port;
        assert_eq!(idx.candidates(&m), raw.candidates(&m), "at port {port}");
    }
    m.dst_port = 41;
    for x in [&mut raw, &mut idx] {
        x.insert(2010, &[], &[], &[6], &[PortRange::new(40, 45).unwrap()]);
    }
    assert_eq!(idx.candidates(&m), raw.candidates(&m));
    idx.finalize();
    assert_eq!(idx.candidates(&m), raw.candidates(&m));
}
