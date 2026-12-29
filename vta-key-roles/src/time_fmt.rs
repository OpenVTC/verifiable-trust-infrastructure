//! RFC 3339 text for the instants this crate writes, in exactly the forms it
//! wrote before it dropped chrono (documents and messages are unchanged).

use std::time::SystemTime;

/// `time` as RFC 3339 to whole seconds with `Z` (a fraction is dropped);
/// `None` outside years 0000–9999.
pub(crate) fn rfc3339_secs(time: SystemTime) -> Option<String> {
    affinidi_time::format_rfc3339_secs(time).ok()
}

/// Unix seconds as RFC 3339 to whole seconds with `Z`; `None` where no
/// RFC 3339 date can state them.
pub(crate) fn unix_rfc3339_secs(secs: i64) -> Option<String> {
    affinidi_time::from_unix_seconds(secs).and_then(rfc3339_secs)
}

/// `time` as RFC 3339 with `+00:00` and as many fractional digits as needed:
/// the text chrono's `to_rfc3339()` wrote. Empty outside years 0000–9999.
pub(crate) fn rfc3339_offset(time: SystemTime) -> String {
    let text = affinidi_time::format_rfc3339(time).unwrap_or_default();
    match text.strip_suffix('Z') {
        Some(head) => format!("{head}+00:00"),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn forms_match_what_chrono_wrote() {
        let t = UNIX_EPOCH + Duration::new(1_797_138_000, 250_000_000);
        assert_eq!(rfc3339_secs(t).unwrap(), "2026-12-13T05:00:00Z");
        assert_eq!(
            unix_rfc3339_secs(1_797_138_000).unwrap(),
            "2026-12-13T05:00:00Z"
        );
        assert_eq!(rfc3339_offset(t), "2026-12-13T05:00:00.250+00:00");
        assert_eq!(unix_rfc3339_secs(i64::MAX), None);
    }
}
