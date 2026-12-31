//! Shared IP-byte parsing and two-bucket sliding-window helpers for `thunderwall-l2`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use buffa::EnumValue;
use thunderwall_api::Action as ApiAction;
use thunderwall_rpc::Action;

/// Maps a wire `proto::Action` enum value onto [`thunderwall_api::Action`].
pub fn proto_action_to_api(action: EnumValue<Action>) -> ApiAction {
    match action {
        EnumValue::Known(Action::ACTION_ALLOW) => ApiAction::Allow,
        EnumValue::Known(Action::ACTION_DROP) => ApiAction::Drop,
        EnumValue::Known(Action::ACTION_SHADOW_LOG) => ApiAction::ShadowLog,
        EnumValue::Known(Action::ACTION_UNSPECIFIED) | EnumValue::Unknown(_) => {
            ApiAction::Unspecified
        }
    }
}

/// Parses a raw 4-byte IPv4 or 16-byte IPv6 slice into an [`IpAddr`].
pub fn parse_ip_bytes(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(bytes);
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Parses a raw `(src, dst)` IP byte-slice pair into `(IpAddr, IpAddr)`.
pub fn parse_ip_pair(src: &[u8], dst: &[u8]) -> Option<(IpAddr, IpAddr)> {
    Some((parse_ip_bytes(src)?, parse_ip_bytes(dst)?))
}

/// Fixed-size two-bucket sliding window retaining the current and immediately preceding bucket.
#[derive(Clone, Copy, Debug)]
pub struct DualBucket<B: Default + Copy> {
    pub cur: B,
    pub prev: B,
    cur_bucket: u64,
    last_sec: u64,
}

impl<B: Default + Copy> DualBucket<B> {
    /// Creates an empty sliding window anchored at `(bucket, now_sec)`.
    pub fn new(bucket: u64, now_sec: u64) -> Self {
        Self {
            cur: B::default(),
            prev: B::default(),
            cur_bucket: bucket,
            last_sec: now_sec,
        }
    }

    /// Advances the window to `(bucket, now_sec)`, returning `false` if `now_sec` regressed.
    pub fn advance(&mut self, bucket: u64, now_sec: u64) -> bool {
        if now_sec < self.last_sec {
            return false;
        }
        if bucket != self.cur_bucket {
            if bucket == self.cur_bucket.saturating_add(1) {
                self.prev = self.cur;
            } else {
                self.prev = B::default();
            }
            self.cur = B::default();
            self.cur_bucket = bucket;
        }
        self.last_sec = now_sec;
        true
    }

    /// Clears both the current and previous buckets.
    pub fn clear(&mut self) {
        self.cur = B::default();
        self.prev = B::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_bucket_rolls_resets_gaps_and_guards_backwards_clock() {
        let mut db = DualBucket::<u32>::new(1, 10);
        db.cur = 11;
        assert!(db.advance(1, 12));
        db.cur = 22;
        assert_eq!((db.cur, db.prev), (22, 0));

        // Backwards clock is ignored without mutating window state.
        assert!(!db.advance(0, 11));
        assert_eq!(db.cur_bucket, 1);
        assert_eq!(db.last_sec, 12);
        assert_eq!(db.cur, 22);

        // Contiguous bucket rolls cur into prev.
        assert!(db.advance(2, 20));
        assert_eq!((db.cur, db.prev), (0, 22));
        db.cur = 33;
        assert_eq!((db.cur, db.prev), (33, 22));

        // Multi-bucket gap clears prev completely.
        assert!(db.advance(5, 50));
        assert_eq!((db.cur, db.prev), (0, 0));

        db.cur = 44;
        db.clear();
        assert_eq!((db.cur, db.prev), (0, 0));
    }

    #[test]
    fn parse_ip_bytes_handles_v4_v6_and_rejects_other_lengths() {
        assert_eq!(
            parse_ip_bytes(&[192, 0, 2, 1]),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        assert_eq!(parse_ip_bytes(&v6.octets()), Some(IpAddr::V6(v6)));
        assert_eq!(parse_ip_bytes(&[]), None);
        assert_eq!(parse_ip_bytes(&[1, 2, 3]), None);
    }

    #[test]
    fn parse_ip_pair_requires_both_endpoints_valid() {
        let v4_a = [192, 0, 2, 1];
        let v4_b = [198, 51, 100, 2];
        assert_eq!(
            parse_ip_pair(&v4_a, &v4_b),
            Some((
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            ))
        );
        assert_eq!(parse_ip_pair(&[1, 2, 3], &v4_b), None);
        assert_eq!(parse_ip_pair(&v4_a, &[]), None);
    }
}
