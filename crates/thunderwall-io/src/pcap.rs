//! Pure-Rust classic libpcap v2.4 reader ([`PcapIo`]) and writer ([`PcapWriter`], [`write_pcap`]).

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;

use crate::{IoError, PacketIo, PacketView};

/// Libpcap link-layer type for IEEE 802.3 Ethernet.
pub const LINKTYPE_ETHERNET: u32 = 1;

/// Maximum accepted packet capture length (`incl_len`) in bytes.
pub const MAX_PACKET_LEN: u32 = 65_535;

/// Byte order of classic libpcap headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcapByteOrder {
    LittleEndian,
    BigEndian,
}

/// Timestamp fractional unit encoded in classic libpcap record headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcapTimestampUnit {
    Micros,
    Nanos,
}

/// Pure-Rust classic libpcap v2.4 offline replay backend.
///
/// The internal frame buffer is allocated once at construction with capacity
/// [`MAX_PACKET_LEN`] so [`PacketIo::next_packet`] performs zero heap allocation
/// per packet.
pub struct PcapIo<R = BufReader<File>> {
    reader: R,
    byte_order: PcapByteOrder,
    ts_unit: PcapTimestampUnit,
    snaplen: u32,
    buf: Vec<u8>,
}

impl<R> fmt::Debug for PcapIo<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcapIo")
            .field("byte_order", &self.byte_order)
            .field("ts_unit", &self.ts_unit)
            .field("snaplen", &self.snaplen)
            .field("buf_cap", &self.buf.capacity())
            .finish_non_exhaustive()
    }
}

impl PcapIo<BufReader<File>> {
    /// Opens a classic libpcap v2.4 file and validates its 24-byte global header.
    ///
    /// # Errors
    /// Returns [`IoError`] if the file cannot be opened or the global header is invalid.
    pub fn open(path: &Path) -> Result<Self, IoError> {
        let file = File::open(path).map_err(|e| IoError::Io(e.kind()))?;
        Self::from_reader(BufReader::new(file))
    }
}

impl<R: Read> PcapIo<R> {
    /// Wraps any [`Read`] source and validates its 24-byte classic libpcap v2.4 global header.
    ///
    /// # Errors
    /// Returns [`IoError`] if the global header is truncated, malformed, or unsupported.
    pub fn from_reader(mut reader: R) -> Result<Self, IoError> {
        let mut hdr = [0u8; 24];
        read_exact_or_truncated(&mut reader, &mut hdr)?;

        let magic_bytes = [hdr[0], hdr[1], hdr[2], hdr[3]];
        let (byte_order, ts_unit) = match u32::from_le_bytes(magic_bytes) {
            0xa1b2_c3d4 => (PcapByteOrder::LittleEndian, PcapTimestampUnit::Micros),
            0xd4c3_b2a1 => (PcapByteOrder::BigEndian, PcapTimestampUnit::Micros),
            0xa1b2_3c4d => (PcapByteOrder::LittleEndian, PcapTimestampUnit::Nanos),
            0x4d3c_b2a1 => (PcapByteOrder::BigEndian, PcapTimestampUnit::Nanos),
            _ => return Err(IoError::InvalidMagic(u32::from_be_bytes(magic_bytes))),
        };

        let major = read_u16([hdr[4], hdr[5]], byte_order);
        let minor = read_u16([hdr[6], hdr[7]], byte_order);
        if (major, minor) != (2, 4) {
            return Err(IoError::UnsupportedVersion { major, minor });
        }

        let snaplen = read_u32([hdr[16], hdr[17], hdr[18], hdr[19]], byte_order);
        let linktype = read_u32([hdr[20], hdr[21], hdr[22], hdr[23]], byte_order);
        if linktype != LINKTYPE_ETHERNET {
            return Err(IoError::UnsupportedLinkType(linktype));
        }

        Ok(Self {
            reader,
            byte_order,
            ts_unit,
            snaplen,
            buf: Vec::with_capacity(MAX_PACKET_LEN as usize),
        })
    }

    /// Returns the snapshot length declared in the libpcap global header.
    pub fn snaplen(&self) -> u32 {
        self.snaplen
    }
}

impl<R: Read> PacketIo for PcapIo<R> {
    fn next_packet(&mut self) -> Result<Option<PacketView<'_>>, IoError> {
        let mut hdr = [0u8; 16];
        if !read_header_or_eof(&mut self.reader, &mut hdr)? {
            return Ok(None);
        }

        let ts_sec = read_u32([hdr[0], hdr[1], hdr[2], hdr[3]], self.byte_order);
        let ts_subsec = read_u32([hdr[4], hdr[5], hdr[6], hdr[7]], self.byte_order);
        let incl_len = read_u32([hdr[8], hdr[9], hdr[10], hdr[11]], self.byte_order);
        if incl_len > MAX_PACKET_LEN {
            return Err(IoError::InvalidPacketLen(incl_len));
        }

        let len = incl_len as usize;
        self.buf.resize(len, 0);
        read_exact_or_truncated(&mut self.reader, &mut self.buf[..len])?;

        let subsec_ns = match self.ts_unit {
            PcapTimestampUnit::Micros => u64::from(ts_subsec).saturating_mul(1_000),
            PcapTimestampUnit::Nanos => u64::from(ts_subsec),
        };
        let timestamp_ns = u64::from(ts_sec)
            .saturating_mul(1_000_000_000)
            .saturating_add(subsec_ns);

        Ok(Some(PacketView {
            frame: &self.buf[..len],
            rx_port: 0,
            rx_queue: 0,
            is_forward: true,
            // Classic libpcap carries no hardware checksum offload status; callers verify via `parse_frame`.
            csum_valid: false,
            timestamp_ns,
        }))
    }
}

fn read_u16(bytes: [u8; 2], byte_order: PcapByteOrder) -> u16 {
    match byte_order {
        PcapByteOrder::LittleEndian => u16::from_le_bytes(bytes),
        PcapByteOrder::BigEndian => u16::from_be_bytes(bytes),
    }
}

fn read_u32(bytes: [u8; 4], byte_order: PcapByteOrder) -> u32 {
    match byte_order {
        PcapByteOrder::LittleEndian => u32::from_le_bytes(bytes),
        PcapByteOrder::BigEndian => u32::from_be_bytes(bytes),
    }
}

fn write_u16(dst: &mut [u8], value: u16, byte_order: PcapByteOrder) {
    let bytes = match byte_order {
        PcapByteOrder::LittleEndian => value.to_le_bytes(),
        PcapByteOrder::BigEndian => value.to_be_bytes(),
    };
    dst.copy_from_slice(&bytes);
}

fn write_u32(dst: &mut [u8], value: u32, byte_order: PcapByteOrder) {
    let bytes = match byte_order {
        PcapByteOrder::LittleEndian => value.to_le_bytes(),
        PcapByteOrder::BigEndian => value.to_be_bytes(),
    };
    dst.copy_from_slice(&bytes);
}

fn read_header_or_eof<R: Read>(reader: &mut R, buf: &mut [u8; 16]) -> Result<bool, IoError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => return Err(IoError::Truncated),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(IoError::Io(e.kind())),
        }
    }
    Ok(true)
}

fn read_exact_or_truncated<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), IoError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Err(IoError::Truncated),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(IoError::Io(e.kind())),
        }
    }
    Ok(())
}

/// Pure-Rust classic libpcap v2.4 writer for deterministic offline test fixtures.
#[derive(Debug)]
pub struct PcapWriter<W: Write> {
    writer: W,
    byte_order: PcapByteOrder,
    ts_unit: PcapTimestampUnit,
}

impl<W: Write> PcapWriter<W> {
    /// Creates a little-endian, nanosecond-precision Ethernet libpcap v2.4 writer.
    ///
    /// # Errors
    /// Returns any [`io::Error`] emitted while writing the global header.
    pub fn new(writer: W) -> io::Result<Self> {
        Self::with_format(
            writer,
            PcapByteOrder::LittleEndian,
            PcapTimestampUnit::Nanos,
        )
    }

    /// Creates an Ethernet libpcap v2.4 writer with explicit byte order and timestamp unit.
    ///
    /// # Errors
    /// Returns any [`io::Error`] emitted while writing the global header.
    pub fn with_format(
        mut writer: W,
        byte_order: PcapByteOrder,
        ts_unit: PcapTimestampUnit,
    ) -> io::Result<Self> {
        let magic = match ts_unit {
            PcapTimestampUnit::Micros => 0xa1b2_c3d4u32,
            PcapTimestampUnit::Nanos => 0xa1b2_3c4du32,
        };
        let mut hdr = [0u8; 24];
        write_u32(&mut hdr[0..4], magic, byte_order);
        write_u16(&mut hdr[4..6], 2, byte_order);
        write_u16(&mut hdr[6..8], 4, byte_order);
        write_u32(&mut hdr[16..20], MAX_PACKET_LEN, byte_order);
        write_u32(&mut hdr[20..24], LINKTYPE_ETHERNET, byte_order);
        writer.write_all(&hdr)?;
        Ok(Self {
            writer,
            byte_order,
            ts_unit,
        })
    }

    /// Appends one packet record with timestamp in nanoseconds since the Unix epoch.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::InvalidInput`] if `frame.len()` exceeds [`MAX_PACKET_LEN`]
    /// or `timestamp_ns` seconds exceed `u32::MAX`, or propagates writer errors.
    pub fn write_packet(&mut self, timestamp_ns: u64, frame: &[u8]) -> io::Result<()> {
        if frame.len() > MAX_PACKET_LEN as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame exceeds MAX_PACKET_LEN",
            ));
        }
        let ts_sec = u32::try_from(timestamp_ns / 1_000_000_000).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "timestamp seconds exceed u32::MAX",
            )
        })?;
        let rem_ns = timestamp_ns % 1_000_000_000;
        let ts_subsec = match self.ts_unit {
            PcapTimestampUnit::Micros => (rem_ns / 1_000) as u32,
            PcapTimestampUnit::Nanos => rem_ns as u32,
        };
        let len = frame.len() as u32;

        let mut hdr = [0u8; 16];
        write_u32(&mut hdr[0..4], ts_sec, self.byte_order);
        write_u32(&mut hdr[4..8], ts_subsec, self.byte_order);
        write_u32(&mut hdr[8..12], len, self.byte_order);
        write_u32(&mut hdr[12..16], len, self.byte_order);
        self.writer.write_all(&hdr)?;
        self.writer.write_all(frame)
    }

    /// Flushes the underlying writer.
    ///
    /// # Errors
    /// Propagates any [`io::Error`] from the underlying writer.
    pub fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }

    /// Consumes the writer and returns the inner sink.
    pub fn into_inner(self) -> W {
        self.writer
    }
}

/// Writes Ethernet packets into a little-endian nanosecond-precision libpcap v2.4 stream.
///
/// # Errors
/// Returns [`io::Error`] if any packet fails validation or writing fails.
pub fn write_pcap<W: Write>(writer: &mut W, packets: &[(u64, &[u8])]) -> io::Result<()> {
    let mut pcap_writer = PcapWriter::new(writer)?;
    for &(ts_ns, frame) in packets {
        pcap_writer.write_packet(ts_ns, frame)?;
    }
    pcap_writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_global_header(
        magic_le_val: u32,
        endian: PcapByteOrder,
        major: u16,
        minor: u16,
        snaplen: u32,
        linktype: u32,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(24);
        match endian {
            PcapByteOrder::LittleEndian => {
                out.extend_from_slice(&magic_le_val.to_le_bytes());
                out.extend_from_slice(&major.to_le_bytes());
                out.extend_from_slice(&minor.to_le_bytes());
                out.extend_from_slice(&0i32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&snaplen.to_le_bytes());
                out.extend_from_slice(&linktype.to_le_bytes());
            }
            PcapByteOrder::BigEndian => {
                out.extend_from_slice(&magic_le_val.to_be_bytes());
                out.extend_from_slice(&major.to_be_bytes());
                out.extend_from_slice(&minor.to_be_bytes());
                out.extend_from_slice(&0i32.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&snaplen.to_be_bytes());
                out.extend_from_slice(&linktype.to_be_bytes());
            }
        }
        out
    }

    fn append_record(
        out: &mut Vec<u8>,
        endian: PcapByteOrder,
        ts_sec: u32,
        ts_subsec: u32,
        incl_len: u32,
        orig_len: u32,
        body: &[u8],
    ) {
        match endian {
            PcapByteOrder::LittleEndian => {
                out.extend_from_slice(&ts_sec.to_le_bytes());
                out.extend_from_slice(&ts_subsec.to_le_bytes());
                out.extend_from_slice(&incl_len.to_le_bytes());
                out.extend_from_slice(&orig_len.to_le_bytes());
            }
            PcapByteOrder::BigEndian => {
                out.extend_from_slice(&ts_sec.to_be_bytes());
                out.extend_from_slice(&ts_subsec.to_be_bytes());
                out.extend_from_slice(&incl_len.to_be_bytes());
                out.extend_from_slice(&orig_len.to_be_bytes());
            }
        }
        out.extend_from_slice(body);
    }

    fn roundtrip_with_format(
        byte_order: PcapByteOrder,
        ts_unit: PcapTimestampUnit,
        expected_ts: &[u64],
    ) {
        let p1 = [0xaa; 60];
        let p2 = [0xbb; 128];
        let input = [
            (1_700_000_000_123_456_789u64, &p1[..]),
            (1_700_000_005_000_042_000u64, &p2[..]),
        ];

        let mut raw = Vec::new();
        let mut writer = PcapWriter::with_format(&mut raw, byte_order, ts_unit).unwrap();
        for &(ts, frame) in &input {
            writer.write_packet(ts, frame).unwrap();
        }
        writer.flush().unwrap();

        let mut reader = PcapIo::from_reader(raw.as_slice()).unwrap();
        assert_eq!(reader.snaplen(), MAX_PACKET_LEN);

        let pkt1 = reader.next_packet().unwrap().unwrap();
        assert_eq!(pkt1.timestamp_ns, expected_ts[0]);
        assert_eq!(pkt1.frame, &p1[..]);
        assert!(!pkt1.csum_valid);

        let pkt2 = reader.next_packet().unwrap().unwrap();
        assert_eq!(pkt2.timestamp_ns, expected_ts[1]);
        assert_eq!(pkt2.frame, &p2[..]);

        assert!(reader.next_packet().unwrap().is_none());
    }

    #[test]
    fn roundtrip_le_nanos() {
        let p1 = vec![0x11u8; 64];
        let p2 = vec![0x22u8; 1500];
        let mut raw = Vec::new();
        write_pcap(&mut raw, &[(42_987_654_321, &p1), (43_000_000_001, &p2)]).unwrap();

        let mut io = PcapIo::from_reader(raw.as_slice()).unwrap();
        let v1 = io.next_packet().unwrap().unwrap();
        assert_eq!(v1.timestamp_ns, 42_987_654_321);
        assert_eq!(v1.frame, p1.as_slice());

        let v2 = io.next_packet().unwrap().unwrap();
        assert_eq!(v2.timestamp_ns, 43_000_000_001);
        assert_eq!(v2.frame, p2.as_slice());

        assert!(io.next_packet().unwrap().is_none());
    }

    #[test]
    fn roundtrip_be_nanos() {
        roundtrip_with_format(
            PcapByteOrder::BigEndian,
            PcapTimestampUnit::Nanos,
            &[1_700_000_000_123_456_789, 1_700_000_005_000_042_000],
        );
    }

    #[test]
    fn roundtrip_le_micros() {
        roundtrip_with_format(
            PcapByteOrder::LittleEndian,
            PcapTimestampUnit::Micros,
            &[1_700_000_000_123_456_000, 1_700_000_005_000_042_000],
        );
    }

    #[test]
    fn roundtrip_be_micros() {
        roundtrip_with_format(
            PcapByteOrder::BigEndian,
            PcapTimestampUnit::Micros,
            &[1_700_000_000_123_456_000, 1_700_000_005_000_042_000],
        );
    }

    #[test]
    fn open_file_roundtrip() {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "thunderwall-io-test-{}-{id}.pcap",
            std::process::id()
        ));
        let frame = [0x5au8; 74];
        {
            let mut file = File::create(&path).unwrap();
            write_pcap(&mut file, &[(1_234_567_890, &frame)]).unwrap();
        }
        let mut io = PcapIo::open(&path).unwrap();
        let pkt = io.next_packet().unwrap().unwrap();
        assert_eq!(pkt.timestamp_ns, 1_234_567_890);
        assert_eq!(pkt.frame, &frame[..]);
        assert!(io.next_packet().unwrap().is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn eof_on_empty_pcap() {
        let hdr = make_global_header(
            0xa1b2_c3d4,
            PcapByteOrder::LittleEndian,
            2,
            4,
            MAX_PACKET_LEN,
            LINKTYPE_ETHERNET,
        );
        let mut io = PcapIo::from_reader(hdr.as_slice()).unwrap();
        assert!(io.next_packet().unwrap().is_none());
    }

    #[test]
    fn rejects_empty_and_truncated_global_header() {
        let full = make_global_header(
            0xa1b2_c3d4,
            PcapByteOrder::LittleEndian,
            2,
            4,
            MAX_PACKET_LEN,
            LINKTYPE_ETHERNET,
        );
        for len in [0usize, 1, 4, 23] {
            let err = PcapIo::from_reader(&full[..len]).unwrap_err();
            assert_eq!(err, IoError::Truncated, "len={len}");
        }
    }

    #[test]
    fn rejects_invalid_magic() {
        let hdr = make_global_header(
            0xdead_beef,
            PcapByteOrder::BigEndian,
            2,
            4,
            MAX_PACKET_LEN,
            LINKTYPE_ETHERNET,
        );
        assert_eq!(
            PcapIo::from_reader(hdr.as_slice()).unwrap_err(),
            IoError::InvalidMagic(0xdead_beef)
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        let hdr = make_global_header(
            0xa1b2_c3d4,
            PcapByteOrder::LittleEndian,
            2,
            3,
            MAX_PACKET_LEN,
            LINKTYPE_ETHERNET,
        );
        assert_eq!(
            PcapIo::from_reader(hdr.as_slice()).unwrap_err(),
            IoError::UnsupportedVersion { major: 2, minor: 3 }
        );
    }

    #[test]
    fn rejects_unsupported_linktype() {
        for linktype in [0u32, 101, 113] {
            let hdr = make_global_header(
                0xa1b2_c3d4,
                PcapByteOrder::LittleEndian,
                2,
                4,
                MAX_PACKET_LEN,
                linktype,
            );
            assert_eq!(
                PcapIo::from_reader(hdr.as_slice()).unwrap_err(),
                IoError::UnsupportedLinkType(linktype)
            );
        }
    }

    #[test]
    fn rejects_truncated_record_header() {
        let mut raw = make_global_header(
            0xa1b2_c3d4,
            PcapByteOrder::LittleEndian,
            2,
            4,
            MAX_PACKET_LEN,
            LINKTYPE_ETHERNET,
        );
        raw.extend_from_slice(&[0u8; 5]);
        let mut io = PcapIo::from_reader(raw.as_slice()).unwrap();
        assert_eq!(io.next_packet().unwrap_err(), IoError::Truncated);
    }

    #[test]
    fn rejects_truncated_packet_body() {
        let mut raw = make_global_header(
            0xa1b2_c3d4,
            PcapByteOrder::LittleEndian,
            2,
            4,
            MAX_PACKET_LEN,
            LINKTYPE_ETHERNET,
        );
        append_record(
            &mut raw,
            PcapByteOrder::LittleEndian,
            1,
            0,
            100,
            100,
            &[0u8; 40],
        );
        let mut io = PcapIo::from_reader(raw.as_slice()).unwrap();
        assert_eq!(io.next_packet().unwrap_err(), IoError::Truncated);
    }

    #[test]
    fn rejects_oversized_incl_len() {
        for bad_len in [MAX_PACKET_LEN + 1, u32::MAX] {
            let mut raw = make_global_header(
                0xa1b2_c3d4,
                PcapByteOrder::LittleEndian,
                2,
                4,
                MAX_PACKET_LEN,
                LINKTYPE_ETHERNET,
            );
            append_record(
                &mut raw,
                PcapByteOrder::LittleEndian,
                1,
                0,
                bad_len,
                bad_len,
                &[],
            );
            let mut io = PcapIo::from_reader(raw.as_slice()).unwrap();
            assert_eq!(
                io.next_packet().unwrap_err(),
                IoError::InvalidPacketLen(bad_len)
            );
        }
    }

    #[test]
    fn reuses_frame_buffer_across_packets_up_to_max_len() {
        let sizes = [60usize, 1514, 9000, MAX_PACKET_LEN as usize, 64];
        let frames: Vec<Vec<u8>> = sizes
            .iter()
            .enumerate()
            .map(|(i, &sz)| vec![i as u8; sz])
            .collect();
        let pairs: Vec<(u64, &[u8])> = frames
            .iter()
            .enumerate()
            .map(|(i, f)| (i as u64 * 1_000, f.as_slice()))
            .collect();

        let mut raw = Vec::new();
        write_pcap(&mut raw, &pairs).unwrap();

        let mut io = PcapIo::from_reader(raw.as_slice()).unwrap();
        let base_ptr = io.buf.as_ptr();
        let base_cap = io.buf.capacity();
        assert_eq!(base_cap, MAX_PACKET_LEN as usize);

        for (i, expected) in frames.iter().enumerate() {
            let pkt = io.next_packet().unwrap().unwrap();
            assert_eq!(
                pkt.frame.as_ptr(),
                base_ptr,
                "packet {i} reallocated buffer"
            );
            assert_eq!(pkt.frame.len(), expected.len());
            assert_eq!(pkt.frame, expected.as_slice());
            assert_eq!(io.buf.capacity(), base_cap);
        }
        assert!(io.next_packet().unwrap().is_none());
    }

    #[test]
    fn writer_rejects_oversized_packet_and_timestamp_overflow() {
        let mut raw = Vec::new();
        let mut writer = PcapWriter::new(&mut raw).unwrap();
        let oversized = vec![0u8; MAX_PACKET_LEN as usize + 1];
        assert_eq!(
            writer.write_packet(0, &oversized).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let overflow_ts = (u64::from(u32::MAX) + 1) * 1_000_000_000;
        assert_eq!(
            writer
                .write_packet(overflow_ts, &[0u8; 60])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn handles_one_byte_short_reads() {
        struct OneByteReader<'a>(&'a [u8]);
        impl Read for OneByteReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.0[0];
                self.0 = &self.0[1..];
                Ok(1)
            }
        }

        let frame = [0x33u8; 60];
        let mut raw = Vec::new();
        write_pcap(&mut raw, &[(987_654_321, &frame)]).unwrap();
        let mut io = PcapIo::from_reader(OneByteReader(&raw)).unwrap();
        let pkt = io.next_packet().unwrap().unwrap();
        assert_eq!(pkt.timestamp_ns, 987_654_321);
        assert_eq!(pkt.frame, &frame[..]);
        assert!(io.next_packet().unwrap().is_none());
    }
}
