//! Time over `std::time` and `affinidi-time`, writing the exact text the vault
//! wrote before it dropped chrono: stored envelopes and signed consent records
//! are unchanged.

use std::time::SystemTime;

/// `time` as RFC 3339 with `+00:00` and as many fractional digits as needed
/// (none, 3, 6 or 9): the text chrono's `to_rfc3339()` wrote, which a stored
/// credential's `received_at`, `valid_from` and `valid_until` carry. Empty
/// outside years 0000–9999.
pub(crate) fn rfc3339_offset(time: SystemTime) -> String {
    let text = affinidi_time::format_rfc3339(time).unwrap_or_default();
    match text.strip_suffix('Z') {
        Some(head) => format!("{head}+00:00"),
        None => text,
    }
}

/// `time` as RFC 3339 to whole seconds with `Z`: the credential plane's
/// timestamp shape (chrono's `SecondsFormat::Secs` with `Z`). Empty outside
/// years 0000–9999.
pub(crate) fn rfc3339_secs(time: SystemTime) -> String {
    affinidi_time::format_rfc3339_secs(time).unwrap_or_default()
}

/// Parse an RFC 3339 `date-time` into the instant it names.
pub(crate) fn parse_rfc3339(text: &str) -> Result<SystemTime, affinidi_time::TimeError> {
    affinidi_time::parse_rfc3339(text)
}

/// Unix seconds (negative before the epoch).
pub(crate) fn unix_seconds(time: SystemTime) -> i64 {
    affinidi_time::unix_seconds(time)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    /// The forms chrono wrote: `to_rfc3339()` (`+00:00`, auto fraction) and
    /// `to_rfc3339_opts(Secs, true)`.
    #[test]
    fn forms_match_what_chrono_wrote() {
        let t = UNIX_EPOCH + Duration::new(1_800_000_000, 0);
        assert_eq!(rfc3339_offset(t), "2027-01-15T08:00:00+00:00");
        let f = UNIX_EPOCH + Duration::new(1_800_000_000, 123_456_000);
        assert_eq!(rfc3339_offset(f), "2027-01-15T08:00:00.123456+00:00");
        assert_eq!(rfc3339_secs(f), "2027-01-15T08:00:00Z");
        assert_eq!(
            parse_rfc3339("2027-01-15T08:00:00.123456+00:00").unwrap(),
            f
        );
        assert_eq!(unix_seconds(f), 1_800_000_000);
    }
}
