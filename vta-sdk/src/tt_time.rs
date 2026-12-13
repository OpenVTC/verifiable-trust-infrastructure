//! Instants at the Trust Task boundary.
//!
//! `trust-tasks-rs` 0.46 carries every document instant as an
//! [`affinidi_time::Rfc3339Timestamp`] and every clock reading as a
//! [`std::time::SystemTime`]. This crate's own API still speaks chrono, so the
//! two meet here, and only here.
//!
//! A received [`Rfc3339Timestamp`] keeps the text it arrived with, and its
//! equality is on that text: compare instants through
//! [`Rfc3339Timestamp::system_time`] (or [`to_chrono`]), never `==` on two
//! timestamps.

use affinidi_time::{Rfc3339Date, Rfc3339Timestamp};
use chrono::{DateTime, NaiveDate, Utc};

/// The document form of `instant`, written as chrono wrote a `DateTime<Utc>`
/// (`Z`, with as many fractional digits as it needs), so the wire is
/// byte-for-byte what it was. Fails only for a year outside 0000–9999, which
/// RFC 3339 cannot write.
pub fn to_timestamp(instant: DateTime<Utc>) -> Result<Rfc3339Timestamp, affinidi_time::TimeError> {
    Rfc3339Timestamp::from_system_time(instant.into())
}

/// [`to_timestamp`] for an instant this process made (its clock, or its clock
/// plus a bounded interval), where failing is not a case to handle.
///
/// # Panics
///
/// Only for a year outside 0000–9999, as `trust_tasks_rs::issued_at_now`
/// does.
pub fn stamp(instant: DateTime<Utc>) -> Rfc3339Timestamp {
    match to_timestamp(instant) {
        Ok(timestamp) => timestamp,
        Err(e) => panic!("{instant} cannot be written as RFC 3339: {e}"),
    }
}

/// The instant a document timestamp names, whatever offset it was written in.
pub fn to_chrono(timestamp: &Rfc3339Timestamp) -> DateTime<Utc> {
    DateTime::<Utc>::from(timestamp.system_time())
}

/// The calendar date a document `full-date` names.
pub fn to_naive_date(date: &Rfc3339Date) -> NaiveDate {
    let (year, month, day) = date.ymd();
    // `Rfc3339Date` only holds a valid `YYYY-MM-DD`, which chrono can hold.
    NaiveDate::from_ymd_opt(year, u32::from(month), u32::from(day)).unwrap_or(NaiveDate::MIN)
}

/// The document form of `date`. Fails only for a year outside 0000–9999.
pub fn to_rfc3339_date(date: NaiveDate) -> Result<Rfc3339Date, affinidi_time::TimeError> {
    Rfc3339Date::parse(date.format("%Y-%m-%d").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_in_the_form_chrono_wrote() {
        let t = DateTime::parse_from_rfc3339("2026-12-13T05:00:00.250Z")
            .unwrap()
            .with_timezone(&Utc);
        let ts = to_timestamp(t).unwrap();
        assert_eq!(
            serde_json::to_value(&ts).unwrap(),
            serde_json::to_value(t).unwrap()
        );
        assert_eq!(to_chrono(&ts), t);
    }

    #[test]
    fn a_date_round_trips() {
        let d = NaiveDate::from_ymd_opt(2026, 2, 28).unwrap();
        let wire = to_rfc3339_date(d).unwrap();
        assert_eq!(wire.as_str(), "2026-02-28");
        assert_eq!(to_naive_date(&wire), d);
    }

    #[test]
    fn an_offset_spelling_names_the_same_instant() {
        let z = Rfc3339Timestamp::parse("2026-12-13T05:00:00Z").unwrap();
        let offset = Rfc3339Timestamp::parse("2026-12-13T07:00:00+02:00").unwrap();
        assert_ne!(z, offset, "equality is on the text");
        assert_eq!(to_chrono(&z), to_chrono(&offset));
    }
}
