//! Fixed-buffer ABI shared between the `ThunderWall` host and Tier B Wasm plugins.
//!
//! Input region layout (`INPUT_HEADER_LEN + payload_len` bytes, little-endian):
//! - `[0..2]`: `src_port: u16`
//! - `[2..4]`: `dst_port: u16`
//! - `[4]`: `ip_proto: u8`
//! - `[5]`: `ip_version: u8`
//! - `[6]`: `flags: u8` (bit 0 = `is_reverse`)
//! - `[7]`: reserved (`0`)
//! - `[8..12]`: `payload_len: u32`
//! - `[12..16]`: `call_index: u32`
//! - `[16..24]`: reserved (`0`)
//! - `[24..24 + payload_len]`: raw payload bytes (clamped to [`MAX_PAYLOAD_BYTES`])
//!
//! Output region layout (`OUTPUT_FACTS_LEN` = 64 bytes, little-endian):
//! - `[0]`: `matched: u8` (`!= 0`)
//! - `[1]`: `done: u8` (`!= 0`, plugin requests self-unregister for this flow)
//! - `[2..4]`: `tag_id: u16`
//! - `[4..8]`: `aux_u32: u32`
//! - `[8]`: `proto_name_len: u8` (clamped to [`MAX_PROTO_NAME_LEN`])
//! - `[9..32]`: `proto_name` printable ASCII bytes
//! - `[32]`: `detail_len: u8` (clamped to [`MAX_DETAIL_LEN`])
//! - `[33..64]`: `detail` printable ASCII bytes

/// Current Tier B Wasm plugin ABI version.
pub const ABI_VERSION: i32 = 1;

/// Maximum payload bytes copied into a plugin's input buffer per call.
pub const MAX_PAYLOAD_BYTES: usize = 4096;

/// Fixed byte length of the input metadata header preceding payload bytes.
pub const INPUT_HEADER_LEN: usize = 24;

/// Fixed byte length of the plugin output facts struct.
pub const OUTPUT_FACTS_LEN: usize = 64;

/// Maximum printable ASCII bytes in [`PluginFacts::proto_name`].
pub const MAX_PROTO_NAME_LEN: usize = thunderwall_dpi::MAX_PLUGIN_PROTO_LEN;

/// Maximum printable ASCII bytes in [`PluginFacts::detail`].
pub const MAX_DETAIL_LEN: usize = thunderwall_dpi::MAX_PLUGIN_DETAIL_LEN;

/// Packet/flow metadata encoded into the input header for each plugin call.
pub type PluginInputMeta = thunderwall_dpi::AppPluginInput;

/// Return code produced by a plugin's exported `tw_inspect(payload_len) -> i32`.
pub type PluginStatus = thunderwall_dpi::AppPluginStatus;

/// Objective fixed-size facts decoded from a plugin's 64-byte output buffer.
pub type PluginFacts = thunderwall_dpi::AppPluginFacts;

/// Encodes [`PluginInputMeta`] and `payload_len` into the 24-byte ABI input header.
pub fn encode_input_header(meta: &PluginInputMeta, payload_len: u32) -> [u8; INPUT_HEADER_LEN] {
    let mut hdr = [0u8; INPUT_HEADER_LEN];
    hdr[0..2].copy_from_slice(&meta.src_port.to_le_bytes());
    hdr[2..4].copy_from_slice(&meta.dst_port.to_le_bytes());
    hdr[4] = meta.ip_proto;
    hdr[5] = meta.ip_version;
    hdr[6] = u8::from(meta.is_reverse);
    hdr[8..12].copy_from_slice(&payload_len.to_le_bytes());
    hdr[12..16].copy_from_slice(&meta.call_index.to_le_bytes());
    hdr
}

/// Decodes a 64-byte ABI output buffer into [`PluginFacts`], clamping lengths and
/// rejecting non-printable ASCII string fields cleanly.
pub fn decode_output_facts(raw: &[u8; OUTPUT_FACTS_LEN]) -> PluginFacts {
    let mut facts = PluginFacts {
        matched: raw[0] != 0,
        done: raw[1] != 0,
        tag_id: u16::from_le_bytes([raw[2], raw[3]]),
        aux_u32: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        ..PluginFacts::default()
    };

    let (proto_buf, proto_len) = copy_printable_ascii(&raw[9..9 + MAX_PROTO_NAME_LEN], raw[8]);
    facts.proto_name_buf = proto_buf;
    facts.proto_name_len = proto_len;

    let (detail_buf, detail_len) = copy_printable_ascii(&raw[33..33 + MAX_DETAIL_LEN], raw[32]);
    facts.detail_buf = detail_buf;
    facts.detail_len = detail_len;

    facts
}

fn copy_printable_ascii<const N: usize>(src: &[u8], raw_len: u8) -> ([u8; N], u8) {
    let mut out = [0u8; N];
    let len = usize::from(raw_len).min(N);
    let slice = &src[..len];
    if slice.iter().any(|&b| !(0x20..=0x7e).contains(&b)) {
        return (out, 0);
    }
    out[..len].copy_from_slice(slice);
    (out, len as u8)
}
