//! TX ownership. The kernel receives an entire datagram or none of its chunks.
//! A transmitted ALLOW is offloaded only after all of its CQ receipts arrive.

use std::num::NonZeroUsize;

use thunderwall_engine::{DeliveryReceipt, FlowOffload, InspectionPipeline};
use thunderwall_io::afxdp_abi::XdpDesc;
use thunderwall_io::umem::{ChunkBaseAddr, CqFrameAddr, FramePool};

use crate::frag_bridge::MAX_EGRESS_FRAGS;

pub(super) struct Completions {
    shift: u32,
    receipts: Box<[Option<DeliveryReceipt>]>,
}

impl Completions {
    pub fn new(pool: &FramePool) -> Self {
        let mut receipts = Vec::with_capacity(pool.total_frames());
        receipts.resize_with(pool.total_frames(), || None);
        Self {
            shift: pool.chunk_size().get().trailing_zeros(),
            receipts: receipts.into_boxed_slice(),
        }
    }

    /// Both sockets share a pool. Each outstanding UMEM chunk has exactly
    /// one owner, regardless of RX headroom or the order of completions.
    pub fn record(
        &mut self,
        pipeline: &mut InspectionPipeline,
        offload: &FlowOffload,
        descriptors: &[XdpDesc],
    ) {
        let Some(count) = NonZeroUsize::new(descriptors.len()) else {
            return;
        };
        if let Some(receipts) = pipeline.defer_delivery(offload, count) {
            for (desc, receipt) in descriptors.iter().zip(receipts) {
                let cell = &mut self.receipts[(desc.addr >> self.shift) as usize];
                debug_assert!(cell.is_none());
                *cell = Some(receipt);
            }
        }
    }

    /// Call only after the pool accepted the completion address.
    pub fn take(&mut self, addr: CqFrameAddr) -> Option<DeliveryReceipt> {
        self.receipts[(addr.raw() >> self.shift) as usize].take()
    }
}

/// Owns all allocated chunks until the ring atomically accepts the batch.
/// Any allocation, copy, fragmentation or submission failure releases them.
pub(super) struct TxBatch<'a> {
    pool: &'a mut FramePool,
    descriptors: [XdpDesc; MAX_EGRESS_FRAGS],
    count: usize,
    failed: bool,
}

impl<'a> TxBatch<'a> {
    pub fn new(pool: &'a mut FramePool) -> Self {
        Self {
            pool,
            descriptors: [XdpDesc::default(); MAX_EGRESS_FRAGS],
            count: 0,
            failed: false,
        }
    }

    pub fn write(&mut self, write: impl FnOnce(ChunkBaseAddr) -> Option<XdpDesc>) {
        if self.failed || self.count == self.descriptors.len() {
            self.failed = true;
            return;
        }
        let Some(base) = self.pool.alloc() else {
            self.failed = true;
            return;
        };
        let Some(descriptor) = write(base) else {
            let _ = self.pool.release_cq_addr(CqFrameAddr::new(base.raw()));
            self.failed = true;
            return;
        };
        self.descriptors[self.count] = descriptor;
        self.count += 1;
    }

    pub fn submit(mut self, send: impl FnOnce(&[XdpDesc]) -> bool) -> bool {
        if self.failed || self.count == 0 || !send(&self.descriptors[..self.count]) {
            return false;
        }
        self.count = 0;
        true
    }
}

impl Drop for TxBatch<'_> {
    fn drop(&mut self) {
        for descriptor in &self.descriptors[..self.count] {
            let _ = self.pool.release_cq_addr(CqFrameAddr::new(descriptor.addr));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use thunderwall_io::umem::ChunkSize;

    fn descriptor(addr: ChunkBaseAddr) -> XdpDesc {
        XdpDesc {
            addr: addr.raw() + 256,
            len: 80,
            options: 0,
        }
    }

    #[test]
    fn failed_batch_never_submits_a_prefix_or_leaks_chunks() {
        let mut pool = FramePool::new(2, ChunkSize::new(4096).unwrap()).unwrap();
        let mut tx = TxBatch::new(&mut pool);
        tx.write(|addr| Some(descriptor(addr)));
        tx.write(|_| None);
        assert!(!tx.submit(|_| panic!("partial copy submitted")));
        assert_eq!(pool.free_count(), 2);

        let mut tx = TxBatch::new(&mut pool);
        for _ in 0..3 {
            tx.write(|addr| Some(descriptor(addr)));
        }
        assert!(!tx.submit(|_| panic!("partial allocation submitted")));
        assert_eq!(pool.free_count(), 2);

        let mut tx = TxBatch::new(&mut pool);
        tx.write(|addr| Some(descriptor(addr)));
        tx.write(|addr| Some(descriptor(addr)));
        assert!(!tx.submit(|batch| {
            assert_eq!(batch.len(), 2);
            false
        }));
        assert_eq!(pool.free_count(), 2);
    }

    #[test]
    fn success_transfers_every_chunk_to_the_cq_and_early_return_returns_it() {
        let mut pool = FramePool::new(2, ChunkSize::new(4096).unwrap()).unwrap();
        {
            let mut tx = TxBatch::new(&mut pool);
            tx.write(|addr| Some(descriptor(addr)));
        }
        assert_eq!(pool.free_count(), 2);
        let mut tx = TxBatch::new(&mut pool);
        tx.write(|addr| Some(descriptor(addr)));
        tx.write(|addr| Some(descriptor(addr)));
        let mut sent = vec![];
        assert!(tx.submit(|batch| {
            sent.extend_from_slice(batch);
            true
        }));
        assert_eq!(pool.free_count(), 0);
        for desc in sent.into_iter().rev() {
            pool.release_cq_addr(CqFrameAddr::new(desc.addr)).unwrap();
        }
        assert_eq!(pool.free_count(), 2);
    }
}
