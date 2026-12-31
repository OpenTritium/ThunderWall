//! Shared control-plane action, override TTL cap, and CIDR parsing primitives.

use std::fmt;
use std::net::IpAddr;

/// Maximum permitted TTL for an emergency flow override (24 hours).
pub const MAX_OVERRIDE_TTL_SEC: u32 = 86_400;

/// Verdict / enforcement action matching `thunderwall.engine.v1.Action`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Action {
    #[default]
    Unspecified,
    Allow,
    Drop,
    ShadowLog,
}

/// Control-plane validation error returned by [`parse_cidr`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// Request failed contract validation.
    InvalidRequest { field: &'static str, detail: String },
}

impl ControlError {
    fn invalid(field: &'static str, detail: impl Into<String>) -> Self {
        Self::InvalidRequest {
            field,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest { field, detail } => {
                write!(f, "invalid request field '{field}': {detail}")
            }
        }
    }
}

impl std::error::Error for ControlError {}

/// Parses a strict CIDR string (`<ip>/<prefix>`).
///
/// # Errors
/// Returns [`ControlError::InvalidRequest`] if the address is invalid, the prefix is missing
/// or contains non-digit characters, or the prefix exceeds the address family width (32/128).
pub fn parse_cidr(raw: &str) -> Result<(IpAddr, u8), ControlError> {
    let Some((addr_str, prefix_str)) = raw.split_once('/') else {
        return Err(ControlError::invalid(
            "target.cidr",
            format!("CIDR '{raw}' must contain '/'"),
        ));
    };
    let addr = addr_str.parse::<IpAddr>().map_err(|err| {
        ControlError::invalid(
            "target.cidr",
            format!("invalid IP '{addr_str}' in CIDR '{raw}': {err}"),
        )
    })?;
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ControlError::invalid(
            "target.cidr",
            format!("invalid prefix '{prefix_str}' in CIDR '{raw}'"),
        ));
    }
    let prefix = prefix_str.parse::<u8>().map_err(|_| {
        ControlError::invalid(
            "target.cidr",
            format!("prefix '{prefix_str}' out of range in CIDR '{raw}'"),
        )
    })?;
    let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(ControlError::invalid(
            "target.cidr",
            format!("prefix {prefix} exceeds max {max_prefix} in CIDR '{raw}'"),
        ));
    }
    Ok((addr, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cidr_accepts_valid_ipv4_and_ipv6() {
        assert_eq!(
            parse_cidr("192.0.2.0/24"),
            Ok(("192.0.2.0".parse().unwrap(), 24))
        );
        assert_eq!(parse_cidr("0.0.0.0/0"), Ok(("0.0.0.0".parse().unwrap(), 0)));
        assert_eq!(
            parse_cidr("10.0.0.1/32"),
            Ok(("10.0.0.1".parse().unwrap(), 32))
        );
        assert_eq!(
            parse_cidr("2001:db8::/128"),
            Ok(("2001:db8::".parse().unwrap(), 128))
        );
        assert_eq!(parse_cidr("::/0"), Ok(("::".parse().unwrap(), 0)));
    }

    #[test]
    fn parse_cidr_rejects_malformed_and_out_of_range_inputs() {
        for bad_cidr in [
            "10.0.0.1",
            "10.0.0.0/33",
            "10.0.0.0/256",
            "10.0.0.0/+24",
            "10.0.0.0/",
            "10.0.0.0/24/8",
            "2001:db8::/129",
            "not-an-ip/16",
            "",
        ] {
            let err = parse_cidr(bad_cidr).expect_err(&format!("expected error for {bad_cidr:?}"));
            assert!(
                matches!(
                    err,
                    ControlError::InvalidRequest {
                        field: "target.cidr",
                        ..
                    }
                ),
                "unexpected error for {bad_cidr:?}: {err:?}"
            );
            assert!(err.to_string().contains("target.cidr"));
        }
    }
}
