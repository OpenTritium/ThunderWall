//! Emit the v1 envelope in one buffer. Every length must be acceptable to
//! the reader before an atomic save can replace a previous snapshot.

use super::{
    CHECKSUM_LEN, DEFAULT_MAX_DATASET_ENTRIES, HEADER_LEN, LKG_DATASET_FORMAT_VERSION,
    LKG_DATASET_MAGIC, LKG_FORMAT_VERSION, LKG_MAGIC, LiveDataSetKind, LiveDataSetStore, LkgError,
    MAX_LKG_DATASET_BYTES, MAX_LKG_FILE_BYTES, MAX_LKG_LIST_ITEMS, MAX_LKG_RULES,
    MAX_LKG_STRING_BYTES, RuleAction, RuleSpec, checked_len, encode_action, encode_mode, fnv1a_64,
};

/// Encodes deterministic policy bytes suitable for [`super::decode_lkg`].
///
/// # Errors
/// Rejects oversized fields, lists, rule counts or snapshots.
pub fn encode_lkg(
    version: &str,
    default_action: RuleAction,
    rules: &[RuleSpec],
) -> Result<Vec<u8>, LkgError> {
    let count = checked_len("rule count", rules.len(), MAX_LKG_RULES)?;
    let mut tail = [0u8; 8];
    tail[0] = encode_action(default_action);
    tail[4..].copy_from_slice(&count.to_le_bytes());
    let mut out = Encoder::new(*LKG_MAGIC, LKG_FORMAT_VERSION, tail, MAX_LKG_FILE_BYTES);
    out.string(version)?;
    for rule in rules {
        out.rule(rule)?;
    }
    out.finish()
}

/// Encodes deterministic domain and JA4 bytes suitable for [`super::decode_datasets_lkg`].
///
/// # Errors
/// Rejects snapshots exceeding the reader's field, entry or byte limits.
pub fn encode_datasets_lkg(datasets: &LiveDataSetStore) -> Result<Vec<u8>, LkgError> {
    checked_len(
        "dataset total entries",
        datasets.total_entries(),
        DEFAULT_MAX_DATASET_ENTRIES,
    )?;
    let mut sets: Vec<_> = datasets.sets().collect();
    let count = checked_len("dataset count", sets.len(), DEFAULT_MAX_DATASET_ENTRIES)?;
    let mut tail = [0u8; 8];
    tail[..4].copy_from_slice(&count.to_le_bytes());
    let mut out = Encoder::new(
        *LKG_DATASET_MAGIC,
        LKG_DATASET_FORMAT_VERSION,
        tail,
        MAX_LKG_DATASET_BYTES,
    );
    // Preserve the v1 wire order: domains before JA4, then set ID and key.
    sets.sort_unstable_by_key(|(id, kind)| (*kind == LiveDataSetKind::Ja4, *id));
    let mut entries = Vec::new();
    for (id, kind) in sets {
        out.bytes(&[u8::from(kind == LiveDataSetKind::Ja4)])?;
        out.string(id)?;
        entries.clear();
        entries.extend(datasets.entries(id));
        entries.sort_unstable();
        let len = checked_len(
            "dataset entries",
            entries.len(),
            DEFAULT_MAX_DATASET_ENTRIES,
        )?;
        out.u32(len)?;
        for name in &entries {
            out.string(name)?;
        }
    }
    out.finish()
}

struct Encoder {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl Encoder {
    fn new(magic: [u8; 8], version: u32, tail: [u8; 8], max_bytes: usize) -> Self {
        let mut buf = Vec::with_capacity(HEADER_LEN + CHECKSUM_LEN);
        buf.extend_from_slice(&magic);
        buf.extend_from_slice(&version.to_le_bytes());
        buf.extend_from_slice(&[0; 4]); // body length, filled in at finish
        buf.extend_from_slice(&tail);
        Self { buf, max_bytes }
    }

    fn bytes(&mut self, data: &[u8]) -> Result<(), LkgError> {
        let size = self.buf.len() + data.len() + CHECKSUM_LEN;
        if size > self.max_bytes {
            return Err(LkgError::LimitExceeded(format!(
                "snapshot size {size} exceeds maximum {}",
                self.max_bytes
            )));
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn u32(&mut self, x: u32) -> Result<(), LkgError> {
        self.bytes(&x.to_le_bytes())
    }

    fn string(&mut self, s: &str) -> Result<(), LkgError> {
        self.u32(checked_len("string length", s.len(), MAX_LKG_STRING_BYTES)?)?;
        self.bytes(s.as_bytes())
    }

    fn list_len(&mut self, label: &str, len: usize) -> Result<(), LkgError> {
        self.u32(checked_len(label, len, MAX_LKG_LIST_ITEMS)?)
    }

    fn rule(&mut self, rule: &RuleSpec) -> Result<(), LkgError> {
        self.u32(rule.priority)?;
        self.string(&rule.id)?;
        for cidrs in [&rule.src_cidrs, &rule.dst_cidrs] {
            self.list_len("CIDR list", cidrs.len())?;
            for item in cidrs {
                self.string(item)?;
            }
        }
        self.list_len("ip_protos", rule.ip_protos.len())?;
        self.bytes(&rule.ip_protos)?;
        self.list_len("dst_ports", rule.dst_ports.len())?;
        for range in &rule.dst_ports {
            self.bytes(&range.start().to_le_bytes())?;
            self.bytes(&range.end().to_le_bytes())?;
        }
        self.string(&rule.cel_expr)?;
        self.bytes(&[encode_action(rule.action), encode_mode(rule.mode)])?;
        self.u32(rule.max_packets)?;
        self.u32(rule.max_bytes)
    }

    fn finish(mut self) -> Result<Vec<u8>, LkgError> {
        let body_len = checked_len(
            "body length",
            self.buf.len() - HEADER_LEN,
            self.max_bytes - HEADER_LEN - CHECKSUM_LEN,
        )?;
        self.buf[12..16].copy_from_slice(&body_len.to_le_bytes());
        let checksum = fnv1a_64(&self.buf);
        self.buf.extend_from_slice(&checksum.to_le_bytes());
        Ok(self.buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_limit_includes_the_header_and_checksum() {
        let limit = HEADER_LEN + CHECKSUM_LEN + 5;
        let mut out = Encoder::new(*LKG_MAGIC, LKG_FORMAT_VERSION, [0; 8], limit);
        out.string("v").unwrap();
        assert!(matches!(out.bytes(&[0]), Err(LkgError::LimitExceeded(_))));
        let bytes = out.finish().unwrap();
        assert_eq!(bytes.len(), limit);
        assert_eq!(crate::decode_lkg(&bytes).unwrap().version, "v");
    }
}
