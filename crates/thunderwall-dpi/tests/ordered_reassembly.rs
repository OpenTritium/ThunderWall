//! Verify prefix presence across partial words, multiple pages and reuse.
use thunderwall_dpi::{
    DEFAULT_MAX_FLOW_BYTES, MAX_PAGES_PER_FLOW, ReasmError, ReasmSlab, ReasmStream,
};

#[test]
fn prefix_copy_preserves_byte_occupancy() {
    let mut slab = ReasmSlab::new(MAX_PAGES_PER_FLOW);
    let mut stream = ReasmStream::new();
    let mut bytes = vec![0u8; DEFAULT_MAX_FLOW_BYTES];
    let seq = u32::MAX - 41;
    for len in [
        1,
        7,
        63,
        64,
        65,
        127,
        128,
        1023,
        1024,
        1025,
        1460,
        2048,
        DEFAULT_MAX_FLOW_BYTES,
    ] {
        let data: Vec<_> = (0..len).map(|i| i.to_le_bytes()[0]).collect();
        assert_eq!(slab.push(&mut stream, seq, &data), Ok(len));
        assert_eq!(slab.push(&mut stream, seq, &data), Ok(len));
        assert_eq!(slab.copy_contiguous(&stream, &mut bytes), len);
        assert_eq!(&bytes[..len], &data);
        if len < DEFAULT_MAX_FLOW_BYTES {
            let next = seq.wrapping_add(u32::try_from(len).unwrap());
            assert_eq!(slab.push(&mut stream, next, &[0x7c]), Ok(len + 1));
        }
        let end = seq.wrapping_add(u32::try_from(len - 1).unwrap());
        assert_eq!(
            slab.push(&mut stream, end, &[data[len - 1] ^ 1]),
            Err(ReasmError::OverlapDetected)
        );
        slab.release(&mut stream);
        assert_eq!(slab.free_pages(), MAX_PAGES_PER_FLOW);
    }
}
