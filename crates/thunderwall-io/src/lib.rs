//! Packet I/O abstraction separating offline deterministic PCAP replay (`PcapIo`)
//! from the Phase 1 native `AF_XDP` (`XDP_SHARED_UMEM` + `poll()`) backend.

use std::fmt;

/// Borrowed single-packet view valid only within the current processing call stack.
///
/// Never cache a `PacketView` across packets or batches; copy cross-packet fields
/// into `FlowEntry` / `FlowMeta` before returning.
#[derive(Clone, Copy, Debug)]
pub struct PacketView<'a> {
    pub frame: &'a [u8],
    pub rx_port: u8,
    pub rx_queue: u16,
    pub is_forward: bool,
    pub csum_valid: bool,
    pub timestamp_ns: u64,
}

/// I/O backend error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    NotImplemented,
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotImplemented => f.write_str("packet I/O backend not yet implemented"),
        }
    }
}

impl std::error::Error for IoError {}

/// Abstract packet source/sink shared by offline regression and live TPC workers.
pub trait PacketIo {
    /// Reads the next packet frame into the callback/view without heap allocation.
    ///
    /// # Errors
    /// Returns [`IoError`] when the backend cannot produce a frame.
    fn next_packet(&mut self) -> Result<Option<PacketView<'_>>, IoError>;
}

/// Phase 0 offline PCAP replay backend stub.
#[derive(Debug, Default)]
pub struct PcapIo;

impl PacketIo for PcapIo {
    fn next_packet(&mut self) -> Result<Option<PacketView<'_>>, IoError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcap_io_stub_returns_eof() {
        let mut io = PcapIo;
        assert!(io.next_packet().unwrap().is_none());
    }
}
