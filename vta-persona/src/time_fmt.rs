//! Time helpers over `std::time` and `affinidi-time`, producing the exact text
//! the crate wrote before it dropped chrono (stored forms are unchanged).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `time` as RFC 3339 with a `+00:00` offset and as many fractional digits as
/// needed (none, 3, 6 or 9): the text chrono's `to_rfc3339()` wrote, which the
/// persona records store. Empty for an instant outside years 0000–9999.
pub(crate) fn rfc3339_offset(time: SystemTime) -> String {
    let text = affinidi_time::format_rfc3339(time).unwrap_or_default();
    match text.strip_suffix('Z') {
        Some(head) => format!("{head}+00:00"),
        None => text,
    }
}

/// Parse an RFC 3339 `date-time` into the instant it names.
pub(crate) fn parse_rfc3339(text: &str) -> Option<SystemTime> {
    affinidi_time::parse_rfc3339(text).ok()
}

/// `time` shifted by `seconds` (earlier when negative). Where the platform's
/// `SystemTime` cannot hold the result it saturates (at the Unix epoch going
/// back, far in the future going forward) instead of panicking.
pub(crate) fn shift(time: SystemTime, seconds: i64) -> SystemTime {
    let span = Duration::from_secs(seconds.unsigned_abs());
    if seconds >= 0 {
        time.checked_add(span)
            .unwrap_or_else(|| UNIX_EPOCH + Duration::from_secs(i64::MAX as u64 / 2))
    } else {
        time.checked_sub(span).unwrap_or(UNIX_EPOCH)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The text chrono's `to_rfc3339()` wrote, so records written before and
    /// after the migration match byte for byte.
    #[test]
    fn rfc3339_offset_matches_chrono_to_rfc3339() {
        let at = |s, n| UNIX_EPOCH + Duration::new(s, n);
        assert_eq!(
            rfc3339_offset(at(1_797_138_000, 0)),
            "2026-12-13T05:00:00+00:00"
        );
        assert_eq!(
            rfc3339_offset(at(1_797_138_000, 500_000_000)),
            "2026-12-13T05:00:00.500+00:00"
        );
        assert_eq!(
            rfc3339_offset(at(1_797_138_000, 123_456_789)),
            "2026-12-13T05:00:00.123456789+00:00"
        );
        assert_eq!(
            parse_rfc3339("2026-12-13T05:00:00.500+00:00"),
            Some(at(1_797_138_000, 500_000_000))
        );
    }

    #[test]
    fn shift_saturates_instead_of_panicking() {
        assert_eq!(shift(UNIX_EPOCH, -1), UNIX_EPOCH - Duration::from_secs(1));
        assert!(shift(SystemTime::now(), i64::MIN) < SystemTime::now());
        assert!(shift(SystemTime::now(), i64::MAX) > SystemTime::now());
        assert_eq!(shift(UNIX_EPOCH, 60), UNIX_EPOCH + Duration::from_secs(60));
    }
}
