//! Time in this crate: instants are [`SystemTime`] and spans [`Duration`].
//!
//! Every instant written into a document or a stored record keeps the text it
//! had before the crate dropped chrono from its API: RFC 3339 in UTC with `Z`
//! and as many fractional digits as it needs (none, 3, 6 or 9) for a field or
//! a member, whole seconds where chrono wrote `SecondsFormat::Secs`.
//! `dtg-credentials` takes and returns [`SystemTime`] too, so nothing converts
//! at its boundary.

use std::time::{Duration, SystemTime};

/// `time` as RFC 3339 with `Z` and as many fractional digits as needed: the
/// form chrono's serde wrote for a `DateTime<Utc>`.
pub(crate) fn rfc3339(time: SystemTime) -> crate::error::Result<String> {
    affinidi_time::format_rfc3339(time)
        .map_err(|e| crate::VtnError::Rejected(format!("time out of range: {e}")))
}

/// `time` as RFC 3339 to whole seconds with `Z`.
pub(crate) fn rfc3339_secs(time: SystemTime) -> crate::error::Result<String> {
    affinidi_time::format_rfc3339_secs(time)
        .map_err(|e| crate::VtnError::Rejected(format!("time out of range: {e}")))
}

/// `time + span`, or an error where the platform cannot hold the sum.
pub(crate) fn add(time: SystemTime, span: Duration) -> crate::error::Result<SystemTime> {
    time.checked_add(span)
        .ok_or_else(|| crate::VtnError::Rejected("time out of range".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    #[test]
    fn forms_match_what_chrono_wrote() {
        let t = UNIX_EPOCH + Duration::new(1_797_138_000, 500_000_000);
        assert_eq!(rfc3339(t).unwrap(), "2026-12-13T05:00:00.500Z");
        assert_eq!(rfc3339_secs(t).unwrap(), "2026-12-13T05:00:00Z");
    }
}
