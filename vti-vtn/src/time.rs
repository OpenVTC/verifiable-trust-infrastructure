//! Time in this crate: instants are [`SystemTime`] and spans [`Duration`].
//!
//! Every instant written into a document or a stored record keeps the text it
//! had before the crate dropped chrono from its API: RFC 3339 in UTC with `Z`
//! and as many fractional digits as it needs (none, 3, 6 or 9) for a field or
//! a member, whole seconds where chrono wrote `SecondsFormat::Secs`.
//!
//! `dtg-credentials` still takes and returns chrono's `DateTime<Utc>`; the two
//! conversions here are the only place this crate names chrono.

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

/// `time` for `dtg-credentials`, which takes chrono's `DateTime<Utc>`.
/// Saturates, rather than panicking, at the range chrono holds (±262,000
/// years), which no credential window reaches.
pub(crate) fn to_dtg(time: SystemTime) -> chrono::DateTime<chrono::Utc> {
    let secs = affinidi_time::unix_seconds(time);
    let nanos = match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => d.subsec_nanos(),
        Err(e) => {
            let sub = e.duration().subsec_nanos();
            if sub == 0 { 0 } else { 1_000_000_000 - sub }
        }
    };
    chrono::DateTime::from_timestamp(secs, nanos).unwrap_or(if secs < 0 {
        chrono::DateTime::<chrono::Utc>::MIN_UTC
    } else {
        chrono::DateTime::<chrono::Utc>::MAX_UTC
    })
}

/// An instant `dtg-credentials` returned, as a [`SystemTime`].
pub(crate) fn from_dtg(time: chrono::DateTime<chrono::Utc>) -> SystemTime {
    let secs = time.timestamp();
    let nanos = time.timestamp_subsec_nanos();
    affinidi_time::from_unix_seconds(secs)
        .and_then(|t| t.checked_add(Duration::from_nanos(u64::from(nanos))))
        .unwrap_or(if secs < 0 {
            SystemTime::UNIX_EPOCH
        } else {
            SystemTime::UNIX_EPOCH + Duration::from_secs(i64::MAX as u64 / 2)
        })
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
        let dt = to_dtg(t);
        assert_eq!(
            dt.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
            "2026-12-13T05:00:00.500Z"
        );
        assert_eq!(from_dtg(dt), t);
        let before = UNIX_EPOCH - Duration::new(1, 250_000_000);
        assert_eq!(from_dtg(to_dtg(before)), before);
    }
}
