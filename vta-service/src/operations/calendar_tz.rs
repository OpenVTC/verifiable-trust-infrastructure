//! Calendar civil time: IANA zones, local wall-clock times and the text forms calendars write.
//!
//! The zone database is the IANA one bundled into the binary by `jiff` (its
//! `tzdb-bundle-always`, as `chrono-tz` compiled its own in): the same zones on every host,
//! whatever its `/usr/share/zoneinfo` holds. This module is the only place `jiff` is named:
//! everything it offers is in [`SystemTime`] and `time`'s civil types ([`PrimitiveDateTime`],
//! [`Date`], [`Time`]), so the calendar code around it is independent of the zone database.
//!
//! A zone name is read as `chrono-tz`'s `Tz::from_str` read it: exactly, case and all
//! (`Europe/London`, never `europe/london`), any name of the database (links such as
//! `US/Eastern` too), and nothing else (`Etc/Unknown`, jiff's own marker, and `Factory` are
//! refused). Every name chrono-tz 0.10 knew is still known.
//!
//! The rules are those of the IANA release jiff bundles (2026f with jiff-tzdb 1.0), newer than
//! chrono-tz 0.10.4's (2025b): where a government changed its clocks between the two
//! (western and central Canada — `America/Vancouver`, `Edmonton`, `Winnipeg` and their links —
//! from November 2026, Cuba, Morocco, Moldova), times follow the newer rules. Past the last listed transition the zone's
//! standing rule is applied for every year, where chrono-tz stopped applying it.
//!
//! A local time names an instant as chrono's `from_local_datetime(..).earliest()` did: the one
//! instant where the offset is unambiguous, the earlier of the two in a repeated hour (an
//! autumn overlap), and none in a skipped one (a spring gap).
//!
//! The parsers read exactly what chrono's `parse_from_str` read for the patterns used here
//! (`%Y %m %d %H %M %S %.f` and literal characters), lenient where chrono was: a number may
//! be unpadded (`9:05`, `2026125`) and may be preceded by whitespace, a year may carry a sign,
//! and a second of `60` (chrono's leap second) is read as the last nanosecond of `:59`. A year
//! outside -9999..=9999 is refused (chrono read out to ±262143; no calendar here reaches it).

use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jiff::tz::{AmbiguousOffset, TimeZone, TimeZoneDatabase};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

use crate::clock;

// ─── zones ───────────────────────────────────────────────────────────────

/// The bundled IANA database, opened once.
fn database() -> &'static TimeZoneDatabase {
    static DB: OnceLock<TimeZoneDatabase> = OnceLock::new();
    DB.get_or_init(TimeZoneDatabase::bundled)
}

/// An IANA time zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Zone(TimeZone);

impl Zone {
    /// UTC.
    pub(crate) const UTC: Self = Self(TimeZone::UTC);

    /// The zone named exactly `name` (`Europe/London`), or `None` when the database has no
    /// zone of that name in that case.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        // `Etc/Unknown` is jiff's answer for a zone it cannot find, and `Factory` (a zone
        // whose time is not yet set) is not compiled into chrono-tz: neither is a zone here.
        if name.eq_ignore_ascii_case("Etc/Unknown") || name == "Factory" {
            return None;
        }
        // jiff looks names up without regard to case and reports the database's own
        // spelling; chrono-tz's lookup was exact.
        let tz = database().get(name).ok()?;
        (tz.iana_name() == Some(name)).then_some(Self(tz))
    }

    /// The instant the wall-clock time `local` names here: the earlier one in an overlap, and
    /// `None` in a gap (chrono's `from_local_datetime(..).earliest()`).
    pub(crate) fn local_to_instant(&self, local: PrimitiveDateTime) -> Option<SystemTime> {
        let dt = to_civil(local)?;
        let at = |offset: jiff::tz::Offset| offset.to_timestamp(dt).ok();
        let ts = match self.0.to_ambiguous_timestamp(dt).offset() {
            AmbiguousOffset::Unambiguous { offset } => at(offset)?,
            AmbiguousOffset::Fold { before, after } => at(before)?.min(at(after)?),
            AmbiguousOffset::Gap { .. } => return None,
        };
        let (secs, nanos) = (ts.as_second(), ts.subsec_nanosecond());
        // jiff gives a negative instant's fraction a negative sign; carry it into the seconds.
        if nanos < 0 {
            instant_of(
                secs.checked_sub(1)?,
                u32::try_from(nanos + 1_000_000_000).ok()?,
            )
        } else {
            instant_of(secs, u32::try_from(nanos).ok()?)
        }
    }

    /// The wall-clock time here at `t`; `None` only outside the years jiff and `time` hold.
    pub(crate) fn instant_to_local(&self, t: SystemTime) -> Option<PrimitiveDateTime> {
        let (secs, nanos) = unix_parts(t)?;
        let ts = jiff::Timestamp::new(secs, i32::try_from(nanos).ok()?).ok()?;
        from_civil(self.0.to_datetime(ts))
    }
}

/// Whether `name` is a zone the database knows.
pub(crate) fn zone_is_valid(name: &str) -> bool {
    Zone::parse(name).is_some()
}

#[cfg(test)]
/// The instant the wall-clock time `local` names in the zone `name`, as
/// [`Zone::local_to_instant`]; `None` when the zone is unknown too.
pub(crate) fn local_to_instant(name: &str, local: PrimitiveDateTime) -> Option<SystemTime> {
    Zone::parse(name)?.local_to_instant(local)
}

#[cfg(test)]
/// The wall-clock time in the zone `name` at `t`, as [`Zone::instant_to_local`]; `None` when
/// the zone is unknown too.
pub(crate) fn instant_to_local(name: &str, t: SystemTime) -> Option<PrimitiveDateTime> {
    Zone::parse(name)?.instant_to_local(t)
}

fn to_civil(p: PrimitiveDateTime) -> Option<jiff::civil::DateTime> {
    jiff::civil::DateTime::new(
        i16::try_from(p.year()).ok()?,
        i8::try_from(u8::from(p.month())).ok()?,
        i8::try_from(p.day()).ok()?,
        i8::try_from(p.hour()).ok()?,
        i8::try_from(p.minute()).ok()?,
        i8::try_from(p.second()).ok()?,
        i32::try_from(p.nanosecond()).ok()?,
    )
    .ok()
}

fn from_civil(c: jiff::civil::DateTime) -> Option<PrimitiveDateTime> {
    let month = Month::try_from(u8::try_from(c.month()).ok()?).ok()?;
    let date =
        Date::from_calendar_date(i32::from(c.year()), month, u8::try_from(c.day()).ok()?).ok()?;
    let time = Time::from_hms_nano(
        u8::try_from(c.hour()).ok()?,
        u8::try_from(c.minute()).ok()?,
        u8::try_from(c.second()).ok()?,
        u32::try_from(c.subsec_nanosecond()).ok()?,
    )
    .ok()?;
    Some(PrimitiveDateTime::new(date, time))
}

// ─── UTC civil time ──────────────────────────────────────────────────────

/// Seconds (floored) and nanoseconds since the epoch (chrono's `timestamp()` and
/// `timestamp_subsec_nanos()`).
fn unix_parts(t: SystemTime) -> Option<(i64, u32)> {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => Some((i64::try_from(d.as_secs()).ok()?, d.subsec_nanos())),
        Err(e) => {
            let d = e.duration();
            let secs = i64::try_from(d.as_secs()).ok()?;
            if d.subsec_nanos() == 0 {
                Some((secs.checked_neg()?, 0))
            } else {
                Some((
                    secs.checked_neg()?.checked_sub(1)?,
                    1_000_000_000 - d.subsec_nanos(),
                ))
            }
        }
    }
}

fn instant_of(secs: i64, nanos: u32) -> Option<SystemTime> {
    let base = if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs.unsigned_abs()))?
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))?
    };
    base.checked_add(Duration::from_nanos(u64::from(nanos)))
}

/// The UTC wall-clock time at `t` (chrono's `naive_utc()`), held within the years RFC 3339
/// writes (as every writer in [`clock`] is).
pub(crate) fn utc_local(t: SystemTime) -> PrimitiveDateTime {
    let t = t.clamp(clock::earliest(), clock::latest());
    unix_parts(t)
        .and_then(|(s, n)| {
            let at = OffsetDateTime::from_unix_timestamp(s)
                .ok()?
                .replace_nanosecond(n)
                .ok()?;
            Some(PrimitiveDateTime::new(at.date(), at.time()))
        })
        .unwrap_or(PrimitiveDateTime::MIN)
}

/// The instant the UTC wall-clock time `p` names (chrono's `and_utc()`).
pub(crate) fn utc_instant(p: PrimitiveDateTime) -> SystemTime {
    let at = p.assume_utc();
    instant_of(at.unix_timestamp(), at.nanosecond()).unwrap_or_else(|| {
        if at.unix_timestamp() < 0 {
            clock::earliest()
        } else {
            clock::latest()
        }
    })
}

/// The UTC date at `t` (chrono's `date_naive()`).
pub(crate) fn utc_date(t: SystemTime) -> Date {
    utc_local(t).date()
}

/// `d` moved by `days`, or `None` past the years `time` holds (chrono's `d + Duration::days`,
/// without its panic).
pub(crate) fn add_days(d: Date, days: i64) -> Option<Date> {
    let jd = i64::from(d.to_julian_day()).checked_add(days)?;
    Date::from_julian_day(i32::try_from(jd).ok()?).ok()
}

/// A local time moved by a signed span, or `None` past the years `time` holds (chrono's
/// `NaiveDateTime + TimeDelta`, without its panic).
pub(crate) fn add_local(p: PrimitiveDateTime, d: time::Duration) -> Option<PrimitiveDateTime> {
    p.checked_add(d)
}

// ─── text forms ──────────────────────────────────────────────────────────

/// `YYYYMMDDTHHMMSSZ`, UTC (chrono's `format("%Y%m%dT%H%M%SZ")`).
pub(crate) fn ical_utc(t: SystemTime) -> String {
    let p = utc_local(t);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        p.year(),
        u8::from(p.month()),
        p.day(),
        p.hour(),
        p.minute(),
        p.second()
    )
}

/// `YYYY-MM-DDTHH:MM:SS`, no zone and no fraction (chrono's `format("%Y-%m-%dT%H:%M:%S")`).
pub(crate) fn local_text(p: PrimitiveDateTime) -> String {
    format!(
        "{}T{:02}:{:02}:{:02}",
        date_text(p.date()),
        p.hour(),
        p.minute(),
        p.second()
    )
}

/// `YYYY-MM-DD` (chrono's `format("%Y-%m-%d")`).
pub(crate) fn date_text(d: Date) -> String {
    let y = d.year();
    // chrono's `%Y`: four digits, zero-padded, in 0..=9999; a sign and the digits otherwise.
    let year = if (0..=9999).contains(&y) {
        format!("{y:04}")
    } else {
        format!("{y:+}")
    };
    format!("{year}-{:02}-{:02}", u8::from(d.month()), d.day())
}

/// The fields a pattern set.
#[derive(Default)]
struct Fields {
    year: Option<i32>,
    month: Option<u8>,
    day: Option<u8>,
    hour: Option<u8>,
    minute: Option<u8>,
    second: Option<u8>,
    nanos: Option<u32>,
}

/// chrono's `scan::number`: `min..=max` ASCII digits.
fn number(s: &str, min: usize, max: usize) -> Option<(&str, i64)> {
    let mut n = 0i64;
    let mut used = 0;
    for c in s.bytes().take(max) {
        if !c.is_ascii_digit() {
            break;
        }
        n = n.checked_mul(10)?.checked_add(i64::from(c - b'0'))?;
        used += 1;
    }
    (used >= min).then(|| (&s[used..], n))
}

/// Read `s` against a chrono strftime `pattern` of `%Y %m %d %H %M %S %.f` and literals, as
/// chrono's `parse_from_str` did; the whole input must be read.
fn fields(s: &str, pattern: &str) -> Option<Fields> {
    let mut f = Fields::default();
    let mut s = s;
    let mut pat = pattern.chars();
    while let Some(c) = pat.next() {
        if c != '%' {
            s = s.strip_prefix(c)?;
            continue;
        }
        let spec = pat.next()?;
        if spec == '.' {
            // `%.f`: an optional `.` and at least one digit; past nine, digits are skipped.
            if pat.next()? != 'f' {
                return None;
            }
            if let Some(rest) = s.strip_prefix('.') {
                let before = rest.len();
                let (rest, v) = number(rest, 1, 9)?;
                let used = before - rest.len();
                let scale = 10u32.pow(u32::try_from(9 - used).ok()?);
                f.nanos = Some(u32::try_from(v).ok()?.checked_mul(scale)?);
                s = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            }
            continue;
        }
        s = s.trim_start();
        let (rest, v) = if spec == 'Y' {
            if let Some(r) = s.strip_prefix('-') {
                let (r, v) = number(r, 1, usize::MAX)?;
                (r, v.checked_neg()?)
            } else if let Some(r) = s.strip_prefix('+') {
                number(r, 1, usize::MAX)?
            } else {
                number(s, 1, 4)?
            }
        } else {
            number(s, 1, 2)?
        };
        s = rest;
        let small = |max: i64, min: i64| {
            (min..=max)
                .contains(&v)
                .then(|| u8::try_from(v).ok())
                .flatten()
        };
        match spec {
            'Y' => f.year = Some(i32::try_from(v).ok()?),
            'm' => f.month = Some(small(12, 1)?),
            'd' => f.day = Some(small(31, 1)?),
            'H' => f.hour = Some(small(23, 0)?),
            'M' => f.minute = Some(small(59, 0)?),
            'S' => f.second = Some(small(60, 0)?),
            _ => return None,
        }
    }
    s.is_empty().then_some(f)
}

impl Fields {
    fn date(&self) -> Option<Date> {
        let month = Month::try_from(self.month?).ok()?;
        Date::from_calendar_date(self.year?, month, self.day?).ok()
    }

    fn time(&self) -> Option<Time> {
        let (second, nanos) = match self.second.unwrap_or(0) {
            60 => (59, 999_999_999),
            s => (s, self.nanos.unwrap_or(0)),
        };
        Time::from_hms_nano(self.hour?, self.minute?, second, nanos).ok()
    }
}

/// A date in `s` per `pattern` (chrono's `NaiveDate::parse_from_str`).
pub(crate) fn parse_date(s: &str, pattern: &str) -> Option<Date> {
    fields(s, pattern)?.date()
}

/// A time of day in `s` per `pattern` (chrono's `NaiveTime::parse_from_str`).
pub(crate) fn parse_time(s: &str, pattern: &str) -> Option<Time> {
    fields(s, pattern)?.time()
}

/// A local date-time in `s` per `pattern` (chrono's `NaiveDateTime::parse_from_str`).
pub(crate) fn parse_local(s: &str, pattern: &str) -> Option<PrimitiveDateTime> {
    let f = fields(s, pattern)?;
    Some(PrimitiveDateTime::new(f.date()?, f.time()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn at(s: &str) -> SystemTime {
        clock::parse(s).unwrap()
    }

    #[test]
    fn utc_reads_and_writes_as_itself() {
        let local = datetime!(2026-12-05 10:30:15.25);
        let t = Zone::UTC.local_to_instant(local).unwrap();
        assert_eq!(t, at("2026-12-05T10:30:15.25Z"));
        assert_eq!(Zone::UTC.instant_to_local(t), Some(local));
        assert_eq!(utc_local(t), local);
        assert_eq!(utc_instant(local), t);
        assert_eq!(local_to_instant("UTC", local), Some(t));
    }

    #[test]
    fn a_dst_gap_names_no_instant() {
        // London skipped 01:00–02:00 on 2026-03-29.
        assert_eq!(
            local_to_instant("Europe/London", datetime!(2026-03-29 01:30)),
            None
        );
        assert_eq!(
            local_to_instant("Europe/London", datetime!(2026-03-29 02:00)),
            Some(at("2026-03-29T01:00:00Z"))
        );
        assert_eq!(
            local_to_instant("Europe/London", datetime!(2026-03-29 00:59:59)),
            Some(at("2026-03-29T00:59:59Z"))
        );
    }

    #[test]
    fn a_dst_overlap_names_the_earlier_instant() {
        // New York repeated 01:00–02:00 on 2026-11-01: EDT (-4) first, then EST (-5).
        assert_eq!(
            local_to_instant("America/New_York", datetime!(2026-11-01 01:30)),
            Some(at("2026-11-01T05:30:00Z"))
        );
        assert_eq!(
            instant_to_local("America/New_York", at("2026-11-01T06:30:00Z")),
            Some(datetime!(2026-11-01 01:30))
        );
        assert_eq!(
            instant_to_local("Asia/Kolkata", at("2026-11-01T06:30:00.5Z")),
            Some(datetime!(2026-11-01 12:00:00.5))
        );
    }

    #[test]
    fn new_york_resolves_its_gap_and_fold_as_chrono_tz_did() {
        let ny = "America/New_York";
        // Spring 2026-03-08: 02:00–03:00 is skipped; nothing in it names an instant.
        assert_eq!(local_to_instant(ny, datetime!(2026-03-08 02:00)), None);
        assert_eq!(local_to_instant(ny, datetime!(2026-03-08 02:30)), None);
        assert_eq!(
            local_to_instant(ny, datetime!(2026-03-08 01:59:59.5)),
            Some(at("2026-03-08T06:59:59.5Z"))
        );
        assert_eq!(
            local_to_instant(ny, datetime!(2026-03-08 03:00)),
            Some(at("2026-03-08T07:00:00Z"))
        );
        // Autumn 2026-11-01: 01:00–02:00 happens twice; the first (EDT) is named.
        assert_eq!(
            local_to_instant(ny, datetime!(2026-11-01 01:00)),
            Some(at("2026-11-01T05:00:00Z"))
        );
        assert_eq!(
            local_to_instant(ny, datetime!(2026-11-01 01:59:59)),
            Some(at("2026-11-01T05:59:59Z"))
        );
        assert_eq!(
            local_to_instant(ny, datetime!(2026-11-01 02:00)),
            Some(at("2026-11-01T07:00:00Z"))
        );
        // Both instants of the repeated hour read back as the same wall-clock time.
        assert_eq!(
            instant_to_local(ny, at("2026-11-01T05:30:00Z")),
            Some(datetime!(2026-11-01 01:30))
        );
        assert_eq!(
            instant_to_local(ny, at("2026-03-08T07:00:00Z")),
            Some(datetime!(2026-03-08 03:00))
        );
    }

    #[test]
    fn london_names_the_earlier_instant_of_its_repeated_hour() {
        // 2026-10-25: 01:00–02:00 happens in BST (+1), then in GMT.
        assert_eq!(
            local_to_instant("Europe/London", datetime!(2026-10-25 01:30)),
            Some(at("2026-10-25T00:30:00Z"))
        );
        assert_eq!(
            instant_to_local("Europe/London", at("2026-10-25T01:30:00Z")),
            Some(datetime!(2026-10-25 01:30))
        );
        assert_eq!(
            instant_to_local("Europe/London", at("2026-07-01T12:00:00Z")),
            Some(datetime!(2026-07-01 13:00))
        );
    }

    #[test]
    fn zone_names_are_read_exactly() {
        // chrono-tz's `Tz::from_str` was case-sensitive; jiff's lookup is not.
        for wrong in [
            "europe/london",
            "EUROPE/LONDON",
            "America/New_york",
            "utc",
            "Utc",
            " UTC",
            "UTC ",
            "Etc/Unknown",
            "etc/unknown",
            "Factory",
            "Europe/London\0",
            "../zoneinfo/UTC",
            "/usr/share/zoneinfo/UTC",
        ] {
            assert!(!zone_is_valid(wrong), "{wrong:?}");
        }
        // Links and the fixed zones are names of the database, as in chrono-tz.
        for right in [
            "UTC",
            "Etc/UTC",
            "GMT",
            "Etc/GMT+5",
            "US/Eastern",
            "Asia/Calcutta",
            "EST5EDT",
            "America/Argentina/Buenos_Aires",
        ] {
            assert!(zone_is_valid(right), "{right:?}");
        }
        // A link reads as its target.
        assert_eq!(
            local_to_instant("US/Eastern", datetime!(2026-11-01 01:30)),
            local_to_instant("America/New_York", datetime!(2026-11-01 01:30))
        );
        assert_eq!(
            local_to_instant("Etc/GMT+5", datetime!(2026-07-01 12:00)),
            Some(at("2026-07-01T17:00:00Z"))
        );
    }

    #[test]
    fn instants_before_the_epoch_keep_their_fraction() {
        assert_eq!(
            local_to_instant("UTC", datetime!(1969-12-31 23:59:59.25)),
            Some(at("1969-12-31T23:59:59.25Z"))
        );
        assert_eq!(
            instant_to_local("Asia/Kolkata", at("1969-12-31T23:59:59.25Z")),
            Some(datetime!(1970-01-01 05:29:59.25))
        );
    }

    #[test]
    fn unknown_zones_are_refused() {
        assert!(zone_is_valid("Europe/London"));
        assert!(zone_is_valid("UTC"));
        assert!(!zone_is_valid("Mars/Olympus"));
        assert!(!zone_is_valid(""));
        assert_eq!(
            local_to_instant("Mars/Olympus", datetime!(2026-01-01 0:00)),
            None
        );
    }

    #[test]
    fn writes_as_chrono_did() {
        assert_eq!(ical_utc(at("2026-12-01T09:00:00.75Z")), "20261201T090000Z");
        assert_eq!(ical_utc(at("0001-02-03T04:05:06Z")), "00010203T040506Z");
        assert_eq!(
            local_text(datetime!(2026-12-05 08:07:06.5)),
            "2026-12-05T08:07:06"
        );
        assert_eq!(date_text(datetime!(0099-01-02 0:00).date()), "0099-01-02");
        assert_eq!(
            utc_date(at("2026-12-31T23:59:59.9Z")),
            datetime!(2026-12-31 0:00).date()
        );
        assert_eq!(
            utc_local(at("1969-12-31T23:59:59.5Z")),
            datetime!(1969-12-31 23:59:59.5)
        );
    }

    #[test]
    fn reads_as_leniently_as_chrono_did() {
        assert_eq!(
            parse_time("09:05", "%H:%M"),
            Some(time::macros::time!(9:05))
        );
        assert_eq!(parse_time("9:5", "%H:%M"), Some(time::macros::time!(9:05)));
        assert_eq!(
            parse_time(" 9: 5", "%H:%M"),
            Some(time::macros::time!(9:05))
        );
        assert_eq!(parse_time("24:00", "%H:%M"), None);
        assert_eq!(parse_time("09:05 ", "%H:%M"), None);
        assert_eq!(parse_time("09:05:00", "%H:%M"), None);
        assert_eq!(parse_time("0905", "%H:%M"), None);
        assert_eq!(
            parse_date("20261205", "%Y%m%d"),
            Some(datetime!(2026-12-05 0:00).date())
        );
        assert_eq!(
            parse_date("2026125", "%Y%m%d"),
            Some(datetime!(2026-12-05 0:00).date())
        );
        assert_eq!(parse_date("20260230", "%Y%m%d"), None);
        assert_eq!(
            parse_date("+2026-12-05", "%Y-%m-%d"),
            Some(datetime!(2026-12-05 0:00).date())
        );
        assert_eq!(
            parse_local("20261205T093000", "%Y%m%dT%H%M%S"),
            Some(datetime!(2026-12-05 09:30))
        );
        assert_eq!(
            parse_local("2026-12-05T09:30:00", "%Y-%m-%dT%H:%M:%S"),
            Some(datetime!(2026-12-05 09:30))
        );
        assert_eq!(parse_local("2026-12-05T09:30", "%Y-%m-%dT%H:%M:%S"), None);
        assert_eq!(parse_local("2026-12-05", "%Y-%m-%dT%H:%M:%S"), None);
        assert_eq!(
            parse_local("2026-12-05T23:59:60", "%Y-%m-%dT%H:%M:%S"),
            Some(datetime!(2026-12-05 23:59:59.999_999_999))
        );
        // `%.f`: optional, any number of digits, the tenth on skipped.
        let f = "%Y-%m-%dT%H:%M:%S%.f";
        assert_eq!(
            parse_local("2026-12-05T09:30:00", f),
            Some(datetime!(2026-12-05 09:30))
        );
        assert_eq!(
            parse_local("2026-12-05T09:30:00.0000000", f),
            Some(datetime!(2026-12-05 09:30))
        );
        assert_eq!(
            parse_local("2026-12-05T09:30:00.1234567891", f),
            Some(datetime!(2026-12-05 09:30:00.123_456_789))
        );
        assert_eq!(parse_local("2026-12-05T09:30:00.", f), None);
    }

    #[test]
    fn arithmetic_never_panics() {
        let d = datetime!(2026-12-05 0:00).date();
        assert_eq!(add_days(d, 26), Some(datetime!(2026-12-31 0:00).date()));
        assert_eq!(add_days(d, -5), Some(datetime!(2026-11-30 0:00).date()));
        assert_eq!(add_days(d, i64::MAX), None);
        assert_eq!(add_days(d, 10_000 * 366), None);
        assert_eq!(
            add_local(datetime!(9999-12-31 23:00), time::Duration::hours(2)),
            None
        );
    }
}
