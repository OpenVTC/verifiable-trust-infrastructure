//! The `dtg-credentials` boundary: its constructors and accessors take and
//! return chrono's `DateTime<Utc>`. Everything else in this crate is
//! [`SystemTime`]; these two conversions are the only place it names chrono.

use std::time::{Duration, SystemTime};

/// `time` for `dtg-credentials`. Saturates, rather than panicking, at the
/// range chrono holds (±262,000 years).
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

/// An instant `dtg-credentials` returned, as a [`SystemTime`] (saturating at
/// what the platform holds).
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
    fn round_trips_through_chrono() {
        for t in [
            UNIX_EPOCH + Duration::new(1_797_138_000, 500_000_000),
            UNIX_EPOCH - Duration::new(1, 250_000_000),
        ] {
            assert_eq!(from_dtg(to_dtg(t)), t);
        }
    }
}
