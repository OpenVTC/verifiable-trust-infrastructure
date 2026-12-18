//! Instants as [`SystemTime`], spans as [`Duration`].
//!
//! The core reads no clock: every instant is handed in. Every stored and wire
//! instant is RFC 3339 with `Z` (the form chrono wrote): a serde field goes
//! through `affinidi_time::serde_rfc3339` (or `serde_rfc3339_option`), never
//! as a bare [`SystemTime`], whose own serde form is a
//! `{secs_since_epoch, …}` struct.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `n` minutes.
#[must_use]
pub const fn minutes(n: u64) -> Duration {
    Duration::from_secs(n * 60)
}

/// `n` hours.
#[must_use]
pub const fn hours(n: u64) -> Duration {
    Duration::from_secs(n * 3_600)
}

/// `n` days.
#[must_use]
pub const fn days(n: u64) -> Duration {
    Duration::from_secs(n * 86_400)
}

/// `t` plus `d`, saturating at the latest instant this platform holds, so a
/// remote span never panics; a saturated instant still compares as later.
#[must_use]
pub fn add(t: SystemTime, d: Duration) -> SystemTime {
    t.checked_add(d).unwrap_or_else(|| {
        // The latest instant RFC 3339 can write.
        UNIX_EPOCH + Duration::new(253_402_300_799, 999_999_999)
    })
}

/// `t` minus `d`, saturating at the earliest instant RFC 3339 can write.
#[must_use]
pub fn sub(t: SystemTime, d: Duration) -> SystemTime {
    let earliest = UNIX_EPOCH - Duration::from_secs(62_167_219_200);
    t.checked_sub(d)
        .filter(|at| *at >= earliest)
        .unwrap_or(earliest)
}

/// RFC 3339 with `Z`, with the fraction digits chrono's serde chose.
#[must_use]
pub fn rfc3339(t: SystemTime) -> String {
    affinidi_time::format_rfc3339(t).unwrap_or_default()
}

/// RFC 3339 with `Z`, in whole seconds.
#[must_use]
pub fn rfc3339_secs(t: SystemTime) -> String {
    affinidi_time::format_rfc3339_secs(t).unwrap_or_default()
}

/// Read RFC 3339 text (any offset).
#[must_use]
pub fn parse(text: &str) -> Option<SystemTime> {
    affinidi_time::parse_rfc3339(text).ok()
}

/// Seconds since the Unix epoch, negative before it.
#[must_use]
pub fn unix_secs(t: SystemTime) -> i64 {
    affinidi_time::unix_seconds(t)
}

/// The instant `secs` after the Unix epoch.
#[must_use]
pub fn from_unix_secs(secs: i64) -> Option<SystemTime> {
    affinidi_time::from_unix_seconds(secs)
}

/// The calendar day (UTC) `t` falls on.
#[must_use]
pub fn utc_day(t: SystemTime) -> jiff::civil::Date {
    let at = jiff::Timestamp::try_from(t).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    jiff::tz::Offset::UTC.to_datetime(at).date()
}

/// 00:00 UTC on `day`.
#[must_use]
pub fn start_of_day(day: jiff::civil::Date) -> SystemTime {
    jiff::tz::Offset::UTC
        .to_timestamp(day.to_datetime(jiff::civil::Time::midnight()))
        .ok()
        .and_then(|at| from_unix_secs(at.as_second()))
        .unwrap_or(UNIX_EPOCH)
}

/// `#[serde(with = "crate::time::serde_stamped")]` for a `Vec<(SystemTime, T)>`:
/// each pair as `[instant, value]`, the instant RFC 3339 (the form a
/// `Vec<(DateTime<Utc>, T)>` had).
pub mod serde_stamped {
    use std::time::SystemTime;

    use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeSeq};

    #[derive(Serialize, Deserialize)]
    struct Stamped<T>(
        #[serde(with = "affinidi_time::serde_rfc3339")] SystemTime,
        T,
    );

    /// Write each pair as `[instant, value]`.
    pub fn serialize<S: Serializer, T: Serialize>(
        items: &[(SystemTime, T)],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(items.len()))?;
        for (at, value) in items {
            seq.serialize_element(&Stamped(*at, value))?;
        }
        seq.end()
    }

    /// Read pairs written by [`serialize`].
    pub fn deserialize<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
        deserializer: D,
    ) -> Result<Vec<(SystemTime, T)>, D::Error> {
        Ok(Vec::<Stamped<T>>::deserialize(deserializer)?
            .into_iter()
            .map(|Stamped(at, value)| (at, value))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instants_read_and_write_as_chrono_wrote_them() {
        let at = parse("2026-12-16T12:05:00Z").unwrap();
        assert_eq!(rfc3339(at), "2026-12-16T12:05:00Z");
        assert_eq!(
            rfc3339(at + Duration::from_millis(250)),
            "2026-12-16T12:05:00.250Z"
        );
        assert_eq!(
            rfc3339_secs(at + Duration::from_millis(250)),
            "2026-12-16T12:05:00Z"
        );
        assert_eq!(parse("2026-12-16T13:05:00+01:00"), Some(at));
        assert_eq!(from_unix_secs(unix_secs(at)), Some(at));
        assert_eq!(
            start_of_day(utc_day(at)),
            parse("2026-12-16T00:00:00Z").unwrap()
        );
        assert_eq!(rfc3339(sub(UNIX_EPOCH, days(1))), "1969-12-31T00:00:00Z");
        assert_eq!(
            rfc3339(sub(UNIX_EPOCH, Duration::MAX)),
            "0000-01-01T00:00:00Z"
        );
        assert!(add(at, Duration::MAX) > at);
    }
}
