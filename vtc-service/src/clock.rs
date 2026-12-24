//! Instants as [`SystemTime`], spans as [`Duration`], written as this crate
//! wrote them with chrono.
//!
//! Every stored, wire, signed and hashed instant keeps its text:
//!
//! - a serde field is RFC 3339 through `affinidi_time::serde_rfc3339` (or
//!   `serde_rfc3339_option` with `default`): `Z`, with the fraction digits
//!   chrono's serde chose (none, 3, 6 or 9) — [`rfc3339`] here;
//! - [`secs`]: whole seconds with `Z` (chrono's
//!   `to_rfc3339_opts(SecondsFormat::Secs, true)`);
//! - [`rfc3339_offset`]: chrono's `to_rfc3339()` (`+00:00`);
//! - [`date`], [`local_secs`], [`ical`]: the `format` strings it used.
//!
//! Arithmetic saturates at the instants RFC 3339 can write, so a remote span
//! or a far instant never panics; a saturated instant still compares as
//! later, so an expiry stays fail-closed. Never let an instant reach serde as
//! a bare [`SystemTime`]: its own form is a `{secs_since_epoch, …}` struct.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `9999-12-31T23:59:59.999999999Z`: the latest instant RFC 3339 can write.
const LATEST_SECS: u64 = 253_402_300_799;
/// `0000-01-01T00:00:00Z`: the earliest.
const EARLIEST_SECS_BEFORE_EPOCH: u64 = 62_167_219_200;

const SECS_PER_DAY: u64 = 86_400;

/// The latest instant RFC 3339 can write.
#[must_use]
pub fn latest() -> SystemTime {
    UNIX_EPOCH + Duration::new(LATEST_SECS, 999_999_999)
}

/// The earliest instant RFC 3339 can write.
#[must_use]
pub fn earliest() -> SystemTime {
    UNIX_EPOCH - Duration::from_secs(EARLIEST_SECS_BEFORE_EPOCH)
}

fn clamp(t: SystemTime) -> SystemTime {
    t.clamp(earliest(), latest())
}

/// The clock.
#[must_use]
pub fn now() -> SystemTime {
    affinidi_time::now()
}

/// `n` days (negative is none).
#[must_use]
pub const fn days(n: i64) -> Duration {
    Duration::from_secs(non_negative(n).saturating_mul(SECS_PER_DAY))
}

/// `n` hours (negative is none).
#[must_use]
pub const fn hours(n: i64) -> Duration {
    Duration::from_secs(non_negative(n).saturating_mul(3_600))
}

/// `n` minutes (negative is none).
#[must_use]
pub const fn minutes(n: i64) -> Duration {
    Duration::from_secs(non_negative(n).saturating_mul(60))
}

/// `n` seconds (negative is none).
#[must_use]
pub const fn seconds(n: i64) -> Duration {
    Duration::from_secs(non_negative(n))
}

const fn non_negative(n: i64) -> u64 {
    if n < 0 { 0 } else { n.unsigned_abs() }
}

/// `t + d`, saturating at [`latest`].
#[must_use]
pub fn add(t: SystemTime, d: Duration) -> SystemTime {
    t.checked_add(d).map_or_else(latest, |t| t.min(latest()))
}

/// `t - d`, saturating at [`earliest`].
#[must_use]
pub fn sub(t: SystemTime, d: Duration) -> SystemTime {
    t.checked_sub(d)
        .map_or_else(earliest, |t| t.max(earliest()))
}

/// `t` moved by a signed number of seconds (chrono's `t + Duration::seconds(n)`
/// for an `n` of either sign), saturating.
#[must_use]
pub fn add_secs(t: SystemTime, n: i64) -> SystemTime {
    if n >= 0 {
        add(t, Duration::from_secs(n.unsigned_abs()))
    } else {
        sub(t, Duration::from_secs(n.unsigned_abs()))
    }
}

/// How long after `earlier` `later` is; zero when it is not after.
#[must_use]
pub fn since(later: SystemTime, earlier: SystemTime) -> Duration {
    later.duration_since(earlier).unwrap_or(Duration::ZERO)
}

fn signed_nanos(t: SystemTime) -> i128 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(after) => i128::try_from(after.as_nanos()).unwrap_or(i128::MAX),
        Err(before) => -i128::try_from(before.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

fn to_i64(n: i128) -> i64 {
    i64::try_from(n).unwrap_or(if n < 0 { i64::MIN } else { i64::MAX })
}

/// `(a - b).abs()`: how far apart two instants are, either way round.
#[must_use]
pub fn abs_diff(a: SystemTime, b: SystemTime) -> Duration {
    a.duration_since(b).unwrap_or_else(|e| e.duration())
}

/// `(later - earlier).num_seconds()`: whole seconds between them, negative
/// when `later` is before `earlier`, truncated toward zero.
#[must_use]
pub fn secs_between(later: SystemTime, earlier: SystemTime) -> i64 {
    to_i64((signed_nanos(later) - signed_nanos(earlier)) / 1_000_000_000)
}

/// `(later - earlier).num_milliseconds()`, truncated toward zero.
#[must_use]
pub fn millis_between(later: SystemTime, earlier: SystemTime) -> i64 {
    to_i64((signed_nanos(later) - signed_nanos(earlier)) / 1_000_000)
}

/// Seconds since the epoch, floored (chrono's `timestamp()`).
#[must_use]
pub fn unix_secs(t: SystemTime) -> i64 {
    affinidi_time::unix_seconds(t)
}

/// Milliseconds since the epoch, floored (chrono's `timestamp_millis()`).
#[must_use]
pub fn unix_millis(t: SystemTime) -> i64 {
    to_i64(signed_nanos(t).div_euclid(1_000_000))
}

/// The instant `secs` seconds after the epoch (chrono's
/// `DateTime::from_timestamp(secs, 0)`); `None` outside what RFC 3339 can
/// write.
#[must_use]
pub fn from_unix_secs(secs: i64) -> Option<SystemTime> {
    affinidi_time::from_unix_seconds(secs).filter(|t| (earliest()..=latest()).contains(t))
}

/// `t` moved by `n` days, either way (chrono's `t + Duration::days(n)` for a
/// signed `n`), saturating at what RFC 3339 can write.
#[must_use]
pub fn shift_days(t: SystemTime, n: i64) -> SystemTime {
    add_secs(t, n.saturating_mul(86_400))
}

/// The UTC instant `year-month-day hour:minute:second` (chrono's
/// `Utc.with_ymd_and_hms(..).single()`); `None` when it names no instant.
#[must_use]
pub fn utc(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<SystemTime> {
    let dt = jiff::civil::DateTime::new(
        i16::try_from(year).ok()?,
        i8::try_from(month).ok()?,
        i8::try_from(day).ok()?,
        i8::try_from(hour).ok()?,
        i8::try_from(minute).ok()?,
        i8::try_from(second).ok()?,
        0,
    )
    .ok()?;
    jiff::tz::TimeZone::UTC
        .to_timestamp(dt)
        .ok()
        .map(from_timestamp)
}

/// `t` with any fraction of a second dropped (chrono's `trunc_subsecs(0)`).
#[must_use]
pub fn whole_seconds(t: SystemTime) -> SystemTime {
    vta_sdk::tt_time::truncate_to_seconds(t)
}

/// RFC 3339 with `Z` and the fraction digits chrono's serde chose (none, 3,
/// 6 or 9). An instant RFC 3339 cannot write is written at the nearest one it
/// can.
#[must_use]
pub fn rfc3339(t: SystemTime) -> String {
    affinidi_time::format_rfc3339(clamp(t)).unwrap_or_default()
}

/// RFC 3339 in whole seconds with `Z`, as chrono's
/// `to_rfc3339_opts(SecondsFormat::Secs, true)` wrote it (the fraction
/// truncated).
#[must_use]
pub fn secs(t: SystemTime) -> String {
    affinidi_time::format_rfc3339_secs(clamp(t)).unwrap_or_default()
}

/// RFC 3339 as chrono's `to_rfc3339()` wrote it: the fraction digits of
/// [`rfc3339`], and `+00:00` for `Z`.
#[must_use]
pub fn rfc3339_offset(t: SystemTime) -> String {
    let text = rfc3339(t);
    match text.strip_suffix('Z') {
        Some(head) => format!("{head}+00:00"),
        None => text,
    }
}

/// The UTC day of `t` as `YYYY-MM-DD` (chrono's `format("%Y-%m-%d")`).
#[must_use]
pub fn date(t: SystemTime) -> String {
    let mut text = secs(t);
    text.truncate(10);
    text
}

/// `t` in UTC as `YYYY-MM-DDTHH:MM:SS`, no offset (chrono's
/// `format("%Y-%m-%dT%H:%M:%S")`).
#[must_use]
pub fn local_secs(t: SystemTime) -> String {
    let mut text = secs(t);
    text.truncate(19);
    text
}

/// `t` as an iCalendar UTC date-time, `YYYYMMDDTHHMMSSZ` (chrono's
/// `format("%Y%m%dT%H%M%SZ")`).
#[must_use]
pub fn ical(t: SystemTime) -> String {
    let mut text: String = secs(t)
        .chars()
        .filter(|c| !matches!(c, '-' | ':'))
        .collect();
    // `YYYYMMDDTHHMMSSZ`, already.
    text.truncate(16);
    text
}

/// `t` as chrono's `Display` wrote a `DateTime<Utc>`, for a person to read:
/// `2026-12-13 05:00:00 UTC`, with the fraction digits of [`rfc3339`].
#[must_use]
pub fn display(t: SystemTime) -> String {
    let text = rfc3339(t);
    let text = text.strip_suffix('Z').unwrap_or(&text);
    format!("{} UTC", text.replacen('T', " ", 1))
}

/// An RFC 3339 date-time, any offset, as an instant; `None` when it is not
/// one (chrono's `DateTime::parse_from_rfc3339`).
#[must_use]
pub fn parse(text: &str) -> Option<SystemTime> {
    affinidi_time::parse_rfc3339(text).ok()
}

/// `t` as a [`jiff::Timestamp`], saturating at what RFC 3339 can write.
#[must_use]
pub fn timestamp(t: SystemTime) -> jiff::Timestamp {
    jiff::Timestamp::try_from(clamp(t)).unwrap_or(jiff::Timestamp::UNIX_EPOCH)
}

/// A [`jiff::Timestamp`] as an instant.
#[must_use]
pub fn from_timestamp(t: jiff::Timestamp) -> SystemTime {
    SystemTime::try_from(t).unwrap_or_else(|_| {
        if t.as_second() < 0 {
            earliest()
        } else {
            latest()
        }
    })
}

/// The UTC calendar day `t` falls on.
#[must_use]
pub fn utc_day(t: SystemTime) -> jiff::civil::Date {
    jiff::tz::TimeZone::UTC.to_datetime(timestamp(t)).date()
}

/// Midnight UTC at the start of `day`.
#[must_use]
pub fn start_of_day(day: jiff::civil::Date) -> SystemTime {
    jiff::tz::TimeZone::UTC
        .to_timestamp(day.to_datetime(jiff::civil::Time::midnight()))
        .map_or_else(|_| earliest(), from_timestamp)
}

/// Digits only, between one and `max` of them (chrono's numeric fields read
/// that way when parsing).
fn field<T: std::str::FromStr>(text: &str, max: usize) -> Option<T> {
    (!text.is_empty() && text.len() <= max && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// A `YYYY-MM-DD` calendar day as chrono's
/// `NaiveDate::parse_from_str(s, "%Y-%m-%d")` read one: the month and day may
/// be one digit or two.
#[must_use]
pub fn parse_date(text: &str) -> Option<jiff::civil::Date> {
    let (y, rest) = text.split_once('-')?;
    let (m, d) = rest.split_once('-')?;
    jiff::civil::Date::new(field(y, 4)?, field(m, 2)?, field(d, 2)?).ok()
}

/// An `HH:MM` time of day (chrono's `NaiveTime::parse_from_str(s, "%H:%M")`).
#[must_use]
pub fn parse_hm(text: &str) -> Option<jiff::civil::Time> {
    let (h, m) = text.split_once(':')?;
    jiff::civil::Time::new(field(h, 2)?, field(m, 2)?, 0, 0).ok()
}

/// A local date-time `YYYY-MM-DDTHH:MM:SS`, no offset and no fraction
/// (chrono's `NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S")`).
#[must_use]
pub fn parse_local(text: &str) -> Option<jiff::civil::DateTime> {
    let (date, time) = text.split_once('T')?;
    let (h, rest) = time.split_once(':')?;
    let (m, sec) = rest.split_once(':')?;
    let time = jiff::civil::Time::new(field(h, 2)?, field(m, 2)?, field(sec, 2)?, 0).ok()?;
    Some(parse_date(date)?.to_datetime(time))
}

/// A local date-time as `YYYY-MM-DDTHH:MM:SS` (chrono's
/// `format("%Y-%m-%dT%H:%M:%S")`; a fraction of a second is not written).
#[must_use]
pub fn format_local(t: jiff::civil::DateTime) -> String {
    format!(
        "{}T{:02}:{:02}:{:02}",
        format_date(t.date()),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// The IANA zone named exactly `name`, as chrono-tz's `Tz::from_str` read one:
/// the case matters, and only a zone of the database is one.
#[must_use]
pub fn zone(name: &str) -> Option<jiff::tz::TimeZone> {
    if name.eq_ignore_ascii_case("Etc/Unknown") {
        return None;
    }
    let tz = jiff::tz::db().get(name).ok()?;
    (tz.iana_name() == Some(name)).then_some(tz)
}

/// The name of a zone [`zone`] found.
#[must_use]
pub fn zone_name(tz: &jiff::tz::TimeZone) -> &str {
    tz.iana_name().unwrap_or("UTC")
}

/// The calendar day `t` falls on in `tz` (chrono's
/// `t.with_timezone(&tz).date_naive()`).
#[must_use]
pub fn day_in(t: SystemTime, tz: &jiff::tz::TimeZone) -> jiff::civil::Date {
    tz.to_datetime(timestamp(t)).date()
}

/// The local date-time `t` is in `tz` (chrono's
/// `t.with_timezone(&tz).naive_local()`).
#[must_use]
pub fn local_in(t: SystemTime, tz: &jiff::tz::TimeZone) -> jiff::civil::DateTime {
    tz.to_datetime(timestamp(t))
}

/// `day` moved by `n` days, or `None` past the calendar's range.
#[must_use]
pub fn add_days(day: jiff::civil::Date, n: i64) -> Option<jiff::civil::Date> {
    day.checked_add(jiff::Span::new().try_days(n).ok()?).ok()
}

/// A local time in `tz` as an instant (RFC 5545 §3.3.5, VTI-EVT-005): the first of two where
/// the zone repeats it, and — where the zone skips it — read with the offset in force before
/// the gap, which moves it forward by the gap's length (02:30 on a spring-forward night in New
/// York is 02:30 EST, 03:30 EDT). That is jiff's `compatible` disambiguation, the RFC 5545 and
/// Temporal rule. `None` only past the representable range.
#[must_use]
pub fn resolve_local(tz: &jiff::tz::TimeZone, local: jiff::civil::DateTime) -> Option<SystemTime> {
    tz.to_ambiguous_timestamp(local)
        .compatible()
        .ok()
        .map(from_timestamp)
}

/// `day` as `YYYY-MM-DD` (chrono's `NaiveDate` `Display`).
#[must_use]
pub fn format_date(day: jiff::civil::Date) -> String {
    format!("{:04}-{:02}-{:02}", day.year(), day.month(), day.day())
}

/// Serde for an optional calendar day as chrono's `NaiveDate` wrote it
/// (`YYYY-MM-DD`). Use with `default`.
pub mod serde_date_option {
    use serde::{Deserialize, Deserializer, Serializer};

    /// # Errors
    /// The serializer's.
    pub fn serialize<S: Serializer>(
        day: &Option<jiff::civil::Date>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match day {
            Some(day) => serializer.serialize_str(&super::format_date(*day)),
            None => serializer.serialize_none(),
        }
    }

    /// # Errors
    /// Text that is not a `YYYY-MM-DD` day.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<jiff::civil::Date>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| {
                super::parse_date(&text)
                    .ok_or_else(|| serde::de::Error::custom(format!("{text} is not a date")))
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64, nanos: u32) -> SystemTime {
        affinidi_time::from_unix_seconds(secs).unwrap() + Duration::from_nanos(u64::from(nanos))
    }

    #[test]
    fn writes_as_chrono_did() {
        let t = at(1_797_138_000, 500_000_000);
        assert_eq!(secs(t), "2026-12-13T05:00:00Z");
        assert_eq!(rfc3339(t), "2026-12-13T05:00:00.500Z");
        assert_eq!(rfc3339_offset(t), "2026-12-13T05:00:00.500+00:00");
        assert_eq!(
            rfc3339_offset(at(1_797_138_000, 0)),
            "2026-12-13T05:00:00+00:00"
        );
        assert_eq!(date(t), "2026-12-13");
        assert_eq!(display(t), "2026-12-13 05:00:00.500 UTC");
        assert_eq!(display(at(1_797_138_000, 0)), "2026-12-13 05:00:00 UTC");
        assert_eq!(local_secs(t), "2026-12-13T05:00:00");
        assert_eq!(ical(t), "20261213T050000Z");
        assert_eq!(format_date(utc_day(t)), "2026-12-13");
        assert_eq!(start_of_day(utc_day(t)), at(1_797_120_000, 0));
    }

    #[test]
    fn signed_spans_truncate_toward_zero() {
        let a = at(100, 0);
        let b = at(98, 500_000_000);
        assert_eq!(secs_between(a, b), 1);
        assert_eq!(secs_between(b, a), -1);
        assert_eq!(millis_between(a, b), 1_500);
        assert_eq!(unix_secs(at(-2, 500_000_000)), -2);
        assert_eq!(unix_millis(at(-2, 500_000_000)), -1_500);
    }

    #[test]
    fn arithmetic_saturates() {
        assert_eq!(add(latest(), days(1)), latest());
        assert_eq!(sub(earliest(), days(1)), earliest());
        assert_eq!(add_secs(at(100, 0), -40), at(60, 0));
        assert_eq!(days(-3), Duration::ZERO);
        assert_eq!(shift_days(at(200_000, 0), -1), at(113_600, 0));
        assert_eq!(shift_days(at(0, 0), 2), at(172_800, 0));
        assert_eq!(secs(add(now(), Duration::MAX)), "9999-12-31T23:59:59Z");
        assert!(from_unix_secs(i64::MAX).is_none());
    }

    #[test]
    fn vti_evt_005_resolves_local_times_as_rfc_5545_does() {
        let ny = zone("America/New_York").unwrap();
        // 2026-03-08 02:30 does not exist in New York: it is read with the offset in force
        // before the gap (EST, -05:00), so 07:30Z — 03:30 EDT, moved forward by the gap's hour
        // (RFC 5545 §3.3.5).
        let gap = parse_local("2026-03-08T02:30:00").unwrap();
        assert_eq!(
            secs(resolve_local(&ny, gap).unwrap()),
            "2026-03-08T07:30:00Z"
        );
        // A gap of half an hour (Lord Howe Island: 02:00 → 02:30): 02:15 is 02:45 after it.
        let lhi = zone("Australia/Lord_Howe").unwrap();
        let gap = parse_local("2026-10-04T02:15:00").unwrap();
        assert_eq!(
            secs(resolve_local(&lhi, gap).unwrap()),
            "2026-10-03T15:45:00Z"
        );
        // 2026-11-01 01:30 happens twice: the first is EDT (05:30Z).
        let fold = parse_local("2026-11-01T01:30:00").unwrap();
        assert_eq!(
            secs(resolve_local(&ny, fold).unwrap()),
            "2026-11-01T05:30:00Z"
        );
        let plain = parse_local("2026-07-01T09:00:00").unwrap();
        assert_eq!(
            secs(resolve_local(&ny, plain).unwrap()),
            "2026-07-01T13:00:00Z"
        );
        assert_eq!(
            format_local(local_in(at(1_797_138_000, 0), &ny)),
            "2026-12-13T00:00:00"
        );
        assert_eq!(format_date(day_in(at(1_797_138_000, 0), &ny)), "2026-12-13");
    }

    #[test]
    fn reads_zones_as_chrono_tz_did() {
        assert!(zone("America/New_York").is_some());
        assert!(zone("Etc/UTC").is_some());
        assert!(zone("UTC").is_some());
        assert!(zone("america/new_york").is_none());
        assert!(zone("utc").is_none());
        assert!(zone("Etc/Unknown").is_none());
        assert!(zone("Mars/Olympus").is_none());
        assert_eq!(zone_name(&zone("Europe/Paris").unwrap()), "Europe/Paris");
    }

    #[test]
    fn parses_local_times_as_chrono_did() {
        let t = parse_local("2026-12-13T05:06:07").unwrap();
        assert_eq!(format_local(t), "2026-12-13T05:06:07");
        assert_eq!(
            format_local(parse_local("2026-1-2T3:04:05").unwrap()),
            "2026-01-02T03:04:05"
        );
        assert!(parse_local("2026-12-13T05:06").is_none());
        assert!(parse_local("2026-12-13T05:06:07Z").is_none());
        assert!(parse_local("2026-12-13 05:06:07").is_none());
        assert!(parse_local("2026-12-13T24:00:00").is_none());
        assert_eq!(parse_hm("09:30").unwrap(), jiff::civil::time(9, 30, 0, 0));
        assert!(parse_hm("9:30:00").is_none());
        assert!(parse_hm("25:00").is_none());
    }

    #[test]
    fn parses_dates_as_chrono_did() {
        let d = parse_date("2026-02-28").unwrap();
        assert_eq!(format_date(d), "2026-02-28");
        assert_eq!(format_date(parse_date("2026-2-3").unwrap()), "2026-02-03");
        assert!(parse_date("2026-02-30").is_none());
        assert!(parse_date("2026-02-28T00:00").is_none());
        assert!(parse_date("").is_none());
    }
}
