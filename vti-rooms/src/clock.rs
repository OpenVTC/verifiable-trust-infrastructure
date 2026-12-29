//! Instants, spans and calendar days over std types.
//!
//! Every instant this crate takes, stores or returns is a [`SystemTime`] and every span a
//! [`Duration`]; the text forms are written here, once, so they stay the ones the stored
//! and wire records have always carried:
//!
//! - [`rfc3339_secs`]: whole seconds in UTC with `Z` (`2026-12-16T09:30:00Z`).
//! - [`rfc3339`]: UTC with `Z` and as many fractional digits as the instant needs (none,
//!   3, 6 or 9) — the form every stored `DateTime` field was serialized in, which
//!   [`serde_rfc3339`] keeps.
//!
//! Arithmetic saturates rather than panics: a span read from a request or a stored record
//! can never overflow an instant, and an instant before another is a span of zero.
//!
//! [`now`] reads the JavaScript clock on `wasm32-unknown-unknown`, where
//! [`SystemTime::now`] panics; call it, never `SystemTime::now()`, in this crate.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use affinidi_time::serde_rfc3339;

/// `9999-12-31T23:59:59Z`: the latest instant RFC 3339 can write.
const LATEST_SECS: u64 = 253_402_300_799;

/// The current time; safe on `wasm32-unknown-unknown`.
pub fn now() -> SystemTime {
    affinidi_time::now()
}

/// The latest instant RFC 3339 can write, which saturating arithmetic stops at.
pub fn latest() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(LATEST_SECS)
}

/// Seconds since the Unix epoch; `0` for an instant before it.
pub fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The instant `secs` after the Unix epoch, saturating at [`latest`].
pub fn from_unix_secs(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs.min(LATEST_SECS))
}

/// `t + d`, saturating at [`latest`].
pub fn add(t: SystemTime, d: Duration) -> SystemTime {
    t.checked_add(d).map_or_else(latest, |r| r.min(latest()))
}

/// `t - d`, saturating at the Unix epoch.
pub fn sub(t: SystemTime, d: Duration) -> SystemTime {
    t.checked_sub(d).map_or(UNIX_EPOCH, |r| r.max(UNIX_EPOCH))
}

/// How long after `earlier` `later` is; zero when it is not after it.
pub fn since(later: SystemTime, earlier: SystemTime) -> Duration {
    later.duration_since(earlier).unwrap_or_default()
}

/// Parse an RFC 3339 `date-time` with any offset; `None` when it is not one.
pub fn parse_rfc3339(text: &str) -> Option<SystemTime> {
    affinidi_time::parse_rfc3339(text).ok()
}

/// Clamp into the range RFC 3339 writes, so formatting never fails.
fn writable(t: SystemTime) -> SystemTime {
    t.clamp(UNIX_EPOCH, latest())
}

/// `t` in UTC to whole seconds with `Z`, a fraction dropped. An instant before the epoch
/// writes as the epoch, one past year 9999 as the last second of it.
pub fn rfc3339_secs(t: SystemTime) -> String {
    affinidi_time::format_rfc3339_secs(writable(t)).unwrap_or_default()
}

/// `t` in UTC with `Z` and as many fractional digits as it needs (none, 3, 6 or 9),
/// clamped as [`rfc3339_secs`] is.
pub fn rfc3339(t: SystemTime) -> String {
    affinidi_time::format_rfc3339(writable(t)).unwrap_or_default()
}

/// A calendar day in UTC, written and read as `YYYY-MM-DD` in every serde format and in
/// every key it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day(time::Date);

impl Day {
    /// The day `year-month-day`, or `None` when there is none.
    pub fn from_ymd(year: i32, month: u8, day: u8) -> Option<Self> {
        let month = time::Month::try_from(month).ok()?;
        time::Date::from_calendar_date(year, month, day)
            .ok()
            .map(Self)
    }

    /// The year, month (1–12) and day of the month.
    pub fn ymd(self) -> (i32, u8, u8) {
        (self.0.year(), self.0.month() as u8, self.0.day())
    }

    /// The UTC day `t` falls on.
    pub fn of(t: SystemTime) -> Self {
        let secs = i64::try_from(unix_secs(writable(t))).unwrap_or(0);
        let date = time::OffsetDateTime::from_unix_timestamp(secs)
            .map_or(time::Date::MIN, time::OffsetDateTime::date);
        Self(date)
    }

    /// Today in UTC.
    pub fn today() -> Self {
        Self::of(now())
    }

    /// `n` days later, or `None` past the last representable day.
    pub fn checked_add_days(self, n: u64) -> Option<Self> {
        let n = i64::try_from(n).ok()?;
        self.0.checked_add(time::Duration::days(n)).map(Self)
    }

    /// `n` days earlier, or `None` before the first representable day.
    pub fn checked_sub_days(self, n: u64) -> Option<Self> {
        let n = i64::try_from(n).ok()?;
        self.0.checked_sub(time::Duration::days(n)).map(Self)
    }

    /// `n` days earlier, stopping at the first representable day.
    pub fn saturating_sub_days(self, n: u64) -> Self {
        self.checked_sub_days(n).unwrap_or(Self(time::Date::MIN))
    }

    /// `n` days later, stopping at the last representable day.
    pub fn saturating_add_days(self, n: u64) -> Self {
        self.checked_add_days(n).unwrap_or(Self(time::Date::MAX))
    }

    /// The next day, or `None` after the last representable one.
    pub fn succ(self) -> Option<Self> {
        self.0.next_day().map(Self)
    }

    /// How many days `self` is after `earlier`; negative when it is before it.
    pub fn days_since(self, earlier: Self) -> i64 {
        i64::from(self.0.to_julian_day()) - i64::from(earlier.0.to_julian_day())
    }
}

impl std::fmt::Display for Day {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (y, m, d) = self.ymd();
        write!(f, "{y:04}-{m:02}-{d:02}")
    }
}

/// Why text is not a `YYYY-MM-DD` day.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a YYYY-MM-DD day: {0:?}")]
pub struct DayParseError(String);

impl std::str::FromStr for Day {
    type Err = DayParseError;

    /// `YYYY-MM-DD`, four digits of year and two each of month and day.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let fail = || DayParseError(s.to_owned());
        let b = s.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return Err(fail());
        }
        let digits = |r: std::ops::Range<usize>| -> Option<u32> {
            let part = s.get(r)?;
            if !part.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            part.parse().ok()
        };
        let year = digits(0..4).ok_or_else(fail)?;
        let month = digits(5..7).ok_or_else(fail)?;
        let day = digits(8..10).ok_or_else(fail)?;
        Self::from_ymd(
            i32::try_from(year).map_err(|_| fail())?,
            u8::try_from(month).map_err(|_| fail())?,
            u8::try_from(day).map_err(|_| fail())?,
        )
        .ok_or_else(fail)
    }
}

impl serde::Serialize for Day {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Day {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = Day;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a YYYY-MM-DD day")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Day, E> {
                v.parse().map_err(E::custom)
            }
        }
        deserializer.deserialize_str(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_match_the_stored_forms() {
        let t = UNIX_EPOCH + Duration::from_secs(1_797_138_000);
        assert_eq!(rfc3339_secs(t), "2026-12-13T05:00:00Z");
        assert_eq!(rfc3339(t), "2026-12-13T05:00:00Z");
        let ms = t + Duration::from_millis(250);
        assert_eq!(rfc3339(ms), "2026-12-13T05:00:00.250Z");
        assert_eq!(rfc3339_secs(ms), "2026-12-13T05:00:00Z");
        let ns = t + Duration::from_nanos(1);
        assert_eq!(rfc3339(ns), "2026-12-13T05:00:00.000000001Z");
    }

    #[test]
    fn arithmetic_saturates() {
        assert_eq!(sub(UNIX_EPOCH, Duration::from_secs(5)), UNIX_EPOCH);
        assert_eq!(add(latest(), Duration::MAX), latest());
        assert_eq!(since(UNIX_EPOCH, now()), Duration::ZERO);
        assert_eq!(
            rfc3339_secs(add(now(), Duration::MAX)),
            "9999-12-31T23:59:59Z"
        );
        assert_eq!(from_unix_secs(u64::MAX), latest());
    }

    #[test]
    fn a_day_round_trips_as_chrono_wrote_it() {
        let d: Day = serde_json::from_str("\"2026-02-28\"").unwrap();
        assert_eq!(serde_json::to_string(&d).unwrap(), "\"2026-02-28\"");
        assert_eq!(d.succ().unwrap().to_string(), "2026-03-01");
        assert_eq!(d.checked_sub_days(400).unwrap().to_string(), "2025-01-24");
        assert_eq!(d.saturating_add_days(1).days_since(d), 1);
        for bad in [
            "2026-2-28",
            "2026-02-30",
            "26-02-28",
            "2026/02/28",
            "2026-02-28Z",
        ] {
            assert!(bad.parse::<Day>().is_err(), "{bad}");
        }
        let t = UNIX_EPOCH + Duration::from_secs(1_797_138_000);
        assert_eq!(Day::of(t).to_string(), "2026-12-13");
    }
}
