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
//! - `[8]`: `proto_name_len: u8` (clamped to [`PluginFacts::MAX_PROTO_NAME_LEN`])
//! - `[9..32]`: `proto_name` printable ASCII bytes
//! - `[32]`: `detail_len: u8` (clamped to [`PluginFacts::MAX_DETAIL_LEN`])
//! - `[33..64]`: `detail` printable ASCII bytes

use thunderwall_dpi::InlineStr;

/// Current Tier B Wasm plugin ABI version.
pub const ABI_VERSION: i32 = 1;

/// Maximum payload bytes copied into a plugin's input buffer per call.
pub const MAX_PAYLOAD_BYTES: usize = 4096;

/// Fixed byte length of the input metadata header preceding payload bytes.
pub const INPUT_HEADER_LEN: usize = 24;

/// Fixed byte length of the plugin output facts struct.
pub const OUTPUT_FACTS_LEN: usize = 64;

// Changing a host string capacity must not silently shift the v1 guest ABI.
const _: () = assert!(9 + PluginFacts::MAX_PROTO_NAME_LEN == 32);
const _: () = assert!(33 + PluginFacts::MAX_DETAIL_LEN == OUTPUT_FACTS_LEN);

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
    hdr[5] = meta.ip_version.as_u8();
    hdr[6] = u8::from(meta.is_reverse);
    hdr[8..12].copy_from_slice(&payload_len.to_le_bytes());
    hdr[12..16].copy_from_slice(&meta.call_index.to_le_bytes());
    hdr
}

/// Decodes a 64-byte ABI output buffer into [`PluginFacts`], clamping lengths and
/// rejecting non-printable ASCII string fields cleanly.
pub fn decode_output_facts(raw: &[u8; OUTPUT_FACTS_LEN]) -> PluginFacts {
    PluginFacts {
        matched: raw[0] != 0,
        done: raw[1] != 0,
        tag_id: u16::from_le_bytes([raw[2], raw[3]]),
        aux_u32: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        proto_name: InlineStr::from_printable_ascii_clamped(
            &raw[9..9 + PluginFacts::MAX_PROTO_NAME_LEN],
            raw[8],
        ),
        detail: InlineStr::from_printable_ascii_clamped(
            &raw[33..33 + PluginFacts::MAX_DETAIL_LEN],
            raw[32],
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_output_facts_clamps_and_validates_printable_ascii() {
        let mut raw = [0u8; OUTPUT_FACTS_LEN];
        raw[0] = 2;
        raw[1] = 1;
        raw[2..4].copy_from_slice(&0x1234u16.to_le_bytes());
        raw[4..8].copy_from_slice(&0xdead_beef_u32.to_le_bytes());
        // Include printable ASCII boundaries (0x20, 0x7e) and ignore non-printable trailing bytes.
        raw[8] = 4;
        raw[9..13].copy_from_slice(b" a~z");
        raw[13] = 0x00;
        raw[32] = 0;
        raw[33] = 0x7f;

        let facts = decode_output_facts(&raw);
        assert!(facts.matched);
        assert!(facts.done);
        assert_eq!(facts.tag_id, 0x1234);
        assert_eq!(facts.aux_u32, 0xdead_beef);
        assert_eq!(facts.proto_name(), " a~z");
        assert_eq!(facts.detail(), "");

        // Lengths above field capacity clamp to PluginFacts::MAX_PROTO_NAME_LEN / PluginFacts::MAX_DETAIL_LEN.
        let mut clamped = [0u8; OUTPUT_FACTS_LEN];
        clamped[8] = u8::MAX;
        clamped[9..9 + PluginFacts::MAX_PROTO_NAME_LEN].fill(b'p');
        clamped[32] = u8::MAX;
        clamped[33..33 + PluginFacts::MAX_DETAIL_LEN].fill(b'd');
        let clamped_facts = decode_output_facts(&clamped);
        assert_eq!(
            clamped_facts.proto_name().as_bytes(),
            &[b'p'; PluginFacts::MAX_PROTO_NAME_LEN]
        );
        assert_eq!(
            clamped_facts.detail().as_bytes(),
            &[b'd'; PluginFacts::MAX_DETAIL_LEN]
        );

        // Non-printable bytes inside the clamped length clear only that field.
        for bad in [0x00u8, 0x1f, 0x7f, 0x80] {
            let mut invalid = [0u8; OUTPUT_FACTS_LEN];
            invalid[8] = 3;
            invalid[9..12].copy_from_slice(&[b'o', bad, b'k']);
            invalid[32] = 2;
            invalid[33..35].copy_from_slice(b"ok");
            let parsed = decode_output_facts(&invalid);
            assert_eq!(parsed.proto_name(), "");
            assert_eq!(parsed.detail(), "ok");

            let mut invalid_detail = [0u8; OUTPUT_FACTS_LEN];
            invalid_detail[8] = 2;
            invalid_detail[9..11].copy_from_slice(b"ok");
            invalid_detail[32] = 3;
            invalid_detail[33..36].copy_from_slice(&[b'o', bad, b'k']);
            let parsed_detail = decode_output_facts(&invalid_detail);
            assert_eq!(parsed_detail.proto_name(), "ok");
            assert_eq!(parsed_detail.detail(), "");
        }
    }
}
