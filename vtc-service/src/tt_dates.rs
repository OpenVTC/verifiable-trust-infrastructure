//! Document dates as this crate's calendar reads them: a `full-date` is a
//! [`Day`] (`vti_rooms::clock`), which counts and compares days and writes the
//! same `YYYY-MM-DD` back.

use affinidi_time::Rfc3339Date;
use vti_rooms::clock::Day;

/// The calendar day a document `full-date` names.
pub(crate) fn to_day(date: &Rfc3339Date) -> Day {
    let (year, month, day) = date.ymd();
    // `Rfc3339Date` only holds a valid `YYYY-MM-DD`, which a `Day` can hold.
    Day::from_ymd(year, month, day).unwrap_or_else(|| Day::of(std::time::UNIX_EPOCH))
}

/// The document form of `day`. Fails only for a year outside 0000–9999.
// Its callers are the `vetting-pcs` tasks and the conformance tests.
#[cfg_attr(not(feature = "vetting-pcs"), allow(dead_code))]
pub(crate) fn to_rfc3339_date(day: Day) -> Result<Rfc3339Date, affinidi_time::TimeError> {
    Rfc3339Date::parse(day.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_date_reads_and_writes_back_unchanged() {
        let date = Rfc3339Date::parse("2026-10-14").unwrap();
        let day = to_day(&date);
        assert_eq!(day, Day::from_ymd(2026, 10, 14).unwrap());
        assert_eq!(to_rfc3339_date(day).unwrap().as_str(), "2026-10-14");
    }
}
