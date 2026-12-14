//! Document dates as this crate's chrono calendar reads them. `vta-sdk` no
//! longer depends on chrono, so the conversion lives with the code that still
//! counts days in it.

use affinidi_time::Rfc3339Date;
use chrono::NaiveDate;

/// The calendar date a document `full-date` names.
pub(crate) fn to_naive_date(date: &Rfc3339Date) -> NaiveDate {
    let (year, month, day) = date.ymd();
    // `Rfc3339Date` only holds a valid `YYYY-MM-DD`, which chrono can hold.
    NaiveDate::from_ymd_opt(year, u32::from(month), u32::from(day)).unwrap_or(NaiveDate::MIN)
}

/// The document form of `date`. Fails only for a year outside 0000–9999.
// Its callers are the `vetting-pcs` tasks and the conformance tests.
#[cfg_attr(not(feature = "vetting-pcs"), allow(dead_code))]
pub(crate) fn to_rfc3339_date(date: NaiveDate) -> Result<Rfc3339Date, affinidi_time::TimeError> {
    Rfc3339Date::parse(date.format("%Y-%m-%d").to_string())
}
