//! Instants at the Trust Task boundary, and the RFC 3339 forms this crate
//! writes.
//!
//! `trust-tasks-rs` 0.46 carries every document instant as an
//! [`affinidi_time::Rfc3339Timestamp`] and every clock reading as a
//! [`std::time::SystemTime`]. This crate's API speaks [`SystemTime`] and
//! [`std::time::Duration`] too: no third-party time type crosses it.
//!
//! A received [`Rfc3339Timestamp`] keeps the text it arrived with, and its
//! equality is on that text: compare instants through
//! [`Rfc3339Timestamp::system_time`], never `==` on two timestamps.
//!
//! The helpers that take `impl Into<SystemTime>` accept any time type that
//! converts to one (chrono's `DateTime<Utc>` does), so a caller still on
//! another time library converts at the call, not here.
//!
//! This is also the workspace's one home for the time helpers crates leaving
//! chrono need (it sits under every crate that does, `vti-common` included):
//! the forms chrono wrote ([`rfc3339_secs`], [`rfc3339_offset`], [`utc_date`],
//! [`display_utc`]), and [`truncate_to_seconds`]. For serde, use
//! `#[serde(with = "affinidi_time::serde_rfc3339")]` (or `serde_rfc3339_option`
//! with `default`): it writes and reads exactly what chrono's serde did for a
//! `DateTime<Utc>`, never `SystemTime`'s own `{secs_since_epoch, …}` struct.

use std::time::SystemTime;

use affinidi_time::{Rfc3339Timestamp, TimeError};

/// The document form of `instant`: `Z`, with as many fractional digits as it
/// needs (none, 3, 6 or 9) — the form chrono wrote for a `DateTime<Utc>`, so
/// the wire is byte-for-byte what it was. Fails only for a year outside
/// 0000–9999, which RFC 3339 cannot write.
pub fn to_timestamp(instant: impl Into<SystemTime>) -> Result<Rfc3339Timestamp, TimeError> {
    Rfc3339Timestamp::from_system_time(instant.into())
}

/// [`to_timestamp`] for an instant this process made (its clock, or its clock
/// plus a bounded interval), where failing is not a case to handle.
///
/// # Panics
///
/// Only for a year outside 0000–9999, as `trust_tasks_rs::issued_at_now`
/// does.
pub fn stamp(instant: impl Into<SystemTime>) -> Rfc3339Timestamp {
    let instant = instant.into();
    match to_timestamp(instant) {
        Ok(timestamp) => timestamp,
        Err(e) => panic!("{instant:?} cannot be written as RFC 3339: {e}"),
    }
}

/// `instant` as RFC 3339 in UTC to whole seconds (`2026-12-13T05:00:00Z`), the
/// form chrono's `to_rfc3339_opts(SecondsFormat::Secs, true)` wrote. A
/// fraction of a second is dropped, not rounded. Fails only for a year outside
/// 0000–9999.
pub fn rfc3339_secs(instant: SystemTime) -> Result<String, TimeError> {
    affinidi_time::format_rfc3339_secs(instant)
}

/// The current time as [`rfc3339_secs`] writes it: the `issuedAt` of a
/// document this process stamps.
///
/// # Panics
///
/// Only when the clock reads a year past 9999, as [`stamp`] does.
pub fn now_rfc3339_secs() -> String {
    stamp_secs(affinidi_time::now())
}

/// [`rfc3339_secs`] for an instant this process made, where failing is not a
/// case to handle.
///
/// # Panics
///
/// Only for a year outside 0000–9999.
pub fn stamp_secs(instant: SystemTime) -> String {
    match rfc3339_secs(instant) {
        Ok(text) => text,
        Err(e) => panic!("{instant:?} cannot be written as RFC 3339: {e}"),
    }
}

/// `instant` as chrono's `DateTime<Utc>::to_rfc3339()` wrote it: as many
/// fractional digits as it needs and a `+00:00` offset rather than `Z`. Only
/// for places that wrote that form and must keep writing it. Fails only for a
/// year outside 0000–9999.
pub fn rfc3339_offset(instant: SystemTime) -> Result<String, TimeError> {
    let mut text = affinidi_time::format_rfc3339(instant)?;
    // `format_rfc3339` always ends in `Z`.
    if text.ends_with('Z') {
        text.pop();
        text.push_str("+00:00");
    }
    Ok(text)
}

/// [`rfc3339_offset`] for an instant this process made or read back from its
/// own store, where failing is not a case to handle.
///
/// # Panics
///
/// Only for a year outside 0000–9999.
pub fn stamp_offset(instant: SystemTime) -> String {
    match rfc3339_offset(instant) {
        Ok(text) => text,
        Err(e) => panic!("{instant:?} cannot be written as RFC 3339: {e}"),
    }
}

/// The current time as [`rfc3339_offset`] writes it (chrono's
/// `Utc::now().to_rfc3339()`).
///
/// # Panics
///
/// Only when the clock reads a year past 9999, as [`stamp`] does.
pub fn now_rfc3339_offset() -> String {
    let now = affinidi_time::now();
    match rfc3339_offset(now) {
        Ok(text) => text,
        Err(e) => panic!("{now:?} cannot be written as RFC 3339: {e}"),
    }
}

/// `instant` with any fraction of a second dropped (toward the earlier
/// second, before the epoch too): what chrono's `trunc_subsecs(0)` did. An
/// instant the platform cannot hold in whole seconds is returned unchanged.
pub fn truncate_to_seconds(instant: SystemTime) -> SystemTime {
    affinidi_time::from_unix_seconds(affinidi_time::unix_seconds(instant)).unwrap_or(instant)
}

/// The UTC calendar day `instant` falls on, as `YYYY-MM-DD`: what chrono's
/// `format("%Y-%m-%d")` wrote for a `DateTime<Utc>` (a day-keyed counter, a
/// dated file name). Fails only for a year outside 0000–9999.
pub fn utc_date(instant: SystemTime) -> Result<String, TimeError> {
    let mut text = affinidi_time::format_rfc3339_secs(instant)?;
    // `YYYY-MM-DDTHH:MM:SSZ`: the date is the first ten characters.
    text.truncate(10);
    Ok(text)
}

/// `instant` for a person to read in a message or a log line, in UTC to whole
/// seconds: `2026-12-13 05:00:00 UTC`, the layout of chrono's `Display` for a
/// `DateTime<Utc>` without its fraction of a second. Never fails: an instant
/// RFC 3339 cannot write (a year past 9999) shows its `Debug` form. Not for
/// anything stored, signed or parsed back — use [`to_timestamp`] or
/// [`rfc3339_secs`] there.
pub fn display_utc(instant: SystemTime) -> String {
    match affinidi_time::format_rfc3339_secs(instant) {
        // `YYYY-MM-DDTHH:MM:SSZ`
        Ok(text) => format!("{} {} UTC", &text[..10], &text[11..19]),
        Err(_) => format!("{instant:?}"),
    }
}

/// An HTTP-date (RFC 9110 §5.6.7: `Sun, 06 Nov 1994 08:49:37 GMT`, the form of
/// `Retry-After` and `Date`), as the instant it names.
///
/// A recipient's reading, through [`affinidi_time::parse_http_date_lenient`]:
/// IMF-fixdate, plus the obsolete RFC 850 and asctime forms RFC 9110 requires a
/// recipient to accept. Surrounding whitespace is trimmed first, as a header
/// field value's optional whitespace is. Names and `GMT` are case-sensitive, the
/// day name must match the date, and anything else — numeric offsets, other
/// zones, a date that does not exist — is `None`.
pub fn parse_http_date(text: &str) -> Option<SystemTime> {
    affinidi_time::parse_http_date_lenient(text.trim()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn at(secs: u64, nanos: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(secs, nanos)
    }

    #[test]
    fn round_trips_in_the_form_chrono_wrote() {
        let t = affinidi_time::parse_rfc3339("2026-12-13T05:00:00.250Z").unwrap();
        let ts = to_timestamp(t).unwrap();
        assert_eq!(ts.as_str(), "2026-12-13T05:00:00.250Z");
        assert_eq!(ts.system_time(), t);
    }

    #[test]
    fn an_offset_spelling_names_the_same_instant() {
        let z = Rfc3339Timestamp::parse("2026-12-13T05:00:00Z").unwrap();
        let offset = Rfc3339Timestamp::parse("2026-12-13T07:00:00+02:00").unwrap();
        assert_ne!(z, offset, "equality is on the text");
        assert_eq!(z.system_time(), offset.system_time());
    }

    #[test]
    fn writes_the_forms_chrono_wrote() {
        // 2026-12-13T05:00:00Z
        let t = at(1_797_138_000, 0);
        assert_eq!(rfc3339_secs(t).unwrap(), "2026-12-13T05:00:00Z");
        // `to_rfc3339_opts(Secs, true)` truncated, never rounded.
        assert_eq!(
            rfc3339_secs(at(1_797_138_000, 999_999_999)).unwrap(),
            "2026-12-13T05:00:00Z"
        );
        // `to_rfc3339()`: `+00:00`, as many fractional digits as needed.
        assert_eq!(rfc3339_offset(t).unwrap(), "2026-12-13T05:00:00+00:00");
        assert_eq!(stamp_offset(t), "2026-12-13T05:00:00+00:00");
        assert_eq!(
            rfc3339_offset(at(1_797_138_000, 250_000_000)).unwrap(),
            "2026-12-13T05:00:00.250+00:00"
        );
        assert_eq!(
            rfc3339_offset(at(1_797_138_000, 1_000)).unwrap(),
            "2026-12-13T05:00:00.000001+00:00"
        );
        assert!(now_rfc3339_secs().ends_with('Z'));
    }

    #[test]
    fn writes_dates_and_display_forms() {
        let t = at(1_797_138_000, 999_999_999); // 2026-12-13T05:00:00.999999999Z
        assert_eq!(utc_date(t).unwrap(), "2026-12-13");
        assert_eq!(display_utc(t), "2026-12-13 05:00:00 UTC");
        // The day before the epoch is a whole day earlier, not truncated to it.
        assert_eq!(
            utc_date(UNIX_EPOCH - Duration::from_secs(1)).unwrap(),
            "1969-12-31"
        );
    }

    #[test]
    fn truncates_toward_the_earlier_second() {
        assert_eq!(truncate_to_seconds(at(10, 999_999_999)), at(10, 0));
        assert_eq!(truncate_to_seconds(at(10, 0)), at(10, 0));
        assert_eq!(
            truncate_to_seconds(UNIX_EPOCH - Duration::from_millis(500)),
            UNIX_EPOCH - Duration::from_secs(1)
        );
    }

    #[test]
    fn reads_http_dates() {
        let t = at(784_111_777, 0); // Sun, 06 Nov 1994 08:49:37 GMT
        for text in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "  Sun, 06 Nov 1994 08:49:37 GMT ",
            "Sunday, 06-Nov-94 08:49:37 GMT", // RFC 850, which a recipient accepts
            "Sun Nov  6 08:49:37 1994",       // asctime, likewise
        ] {
            assert_eq!(parse_http_date(text), Some(t), "{text}");
        }
    }

    #[test]
    fn refuses_what_is_not_an_http_date() {
        for text in [
            "",
            "120",
            "Sun, 06 Nov 1994 08:49:37 +0000", // a numeric offset is RFC 5322, not HTTP
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "sun, 06 nov 1994 08:49:37 gmt",
            "Mon, 06 Nov 1994 08:49:37 GMT", // the day name does not match
            "06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49 GMT",
            "Sun, 06 Nov 1994 08:49:37 EST",
            "Sun, 06 Nov 1994 08:49:37",
            "Sun, 31 Feb 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 25:49:37 GMT",
            "Sun, 06 Foo 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT extra",
            "2026-12-13T05:00:00Z",
        ] {
            assert_eq!(parse_http_date(text), None, "{text:?}");
        }
    }
}
