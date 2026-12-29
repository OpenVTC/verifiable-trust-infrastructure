//! Recurring series (VTI-EVT-190 – 198): an event whose `recurrence` holds one JSCalendar rule
//! (a limited subset) and the changes to single occurrences, keyed by each one's original start.
//!
//! Occurrences are expanded on read, within a window of at most 400 days, in the series' own
//! zone (VTI-EVT-192): never stored ahead. Each local start is turned into an instant as every
//! event's is ([`super::When::interval`]), so a skipped local time moves forward and a repeated
//! one takes the first.

use std::time::SystemTime;

use jiff::civil::{Date, DateTime as NaiveDateTime, Weekday};
use serde_json::{Value, json};

use crate::clock;

use super::{EventRecord, When, WhenError};

/// The widest window a read expands (VTI-EVT-192).
pub const MAX_WINDOW_DAYS: i64 = 400;
/// The most occurrences a rule may name (`count`'s maximum).
const MAX_OCCURRENCES: usize = 1000;
/// Periods walked before giving up, so a rule that never matches cannot loop for ever.
const MAX_PERIODS: usize = 20_000;

/// Why a recurrence is refused (`recurrenceInvalid`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecurrenceError(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Freq {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NDay {
    day: Weekday,
    nth: Option<i32>,
}

/// The parsed rule.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    freq: Freq,
    interval: u32,
    by_day: Vec<NDay>,
    by_month_day: Vec<i32>,
    count: Option<usize>,
    until: Option<NaiveDateTime>,
}

fn local(s: &str) -> Option<NaiveDateTime> {
    clock::parse_local(s)
}

/// A local date-time in JSCalendar's form.
#[must_use]
pub fn local_text(t: NaiveDateTime) -> String {
    clock::format_local(t)
}

fn weekday(s: &str) -> Option<Weekday> {
    Some(match s {
        "mo" => Weekday::Monday,
        "tu" => Weekday::Tuesday,
        "we" => Weekday::Wednesday,
        "th" => Weekday::Thursday,
        "fr" => Weekday::Friday,
        "sa" => Weekday::Saturday,
        "su" => Weekday::Sunday,
        _ => return None,
    })
}

fn parse_rule(recurrence: &Value) -> Result<Rule, RecurrenceError> {
    let bad = |m: &str| RecurrenceError(m.to_string());
    let rules = recurrence
        .get("recurrenceRules")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("`recurrenceRules` holds exactly one rule"))?;
    let [r] = rules.as_slice() else {
        return Err(bad("`recurrenceRules` holds exactly one rule"));
    };
    let freq = match r.get("frequency").and_then(Value::as_str) {
        Some("daily") => Freq::Daily,
        Some("weekly") => Freq::Weekly,
        Some("monthly") => Freq::Monthly,
        Some("yearly") => Freq::Yearly,
        _ => return Err(bad("`frequency` is daily, weekly, monthly or yearly")),
    };
    let interval = r
        .get("interval")
        .and_then(Value::as_u64)
        .map_or(1, |n| n as u32)
        .max(1);
    let mut by_day = Vec::new();
    for d in r
        .get("byDay")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let day = d
            .get("day")
            .and_then(Value::as_str)
            .and_then(weekday)
            .ok_or_else(|| bad("a `byDay` entry names a weekday"))?;
        let nth = d
            .get("nthOfPeriod")
            .and_then(Value::as_i64)
            .map(|n| n as i32);
        if nth.is_some() && !matches!(freq, Freq::Monthly | Freq::Yearly) {
            return Err(bad("`nthOfPeriod` only on a monthly or yearly series"));
        }
        if nth == Some(0) {
            return Err(bad("`nthOfPeriod` is never 0"));
        }
        by_day.push(NDay { day, nth });
    }
    let by_month_day: Vec<i32> = r
        .get("byMonthDay")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_i64)
        .map(|n| n as i32)
        .collect();
    if by_month_day.contains(&0) {
        return Err(bad("`byMonthDay` is never 0"));
    }
    let count = r.get("count").and_then(Value::as_u64).map(|n| n as usize);
    let until = match r.get("until").and_then(Value::as_str) {
        Some(s) => Some(local(s).ok_or_else(|| bad("`until` is a local date-time"))?),
        None => None,
    };
    if count.is_some() == until.is_some() {
        return Err(bad("exactly one of `count` and `until` ends the series"));
    }
    Ok(Rule {
        freq,
        interval,
        by_day,
        by_month_day,
        count,
        until,
    })
}

/// The day `d` of month `m` (1-based) of year `y`, if the calendar has it.
fn ymd(y: i32, m: i32, d: i32) -> Option<Date> {
    Date::new(
        i16::try_from(y).ok()?,
        i8::try_from(m).ok()?,
        i8::try_from(d).ok()?,
    )
    .ok()
}

fn days_in_month(y: i32, m: i32) -> i32 {
    ymd(y, m, 1).map_or(28, |d| i32::from(d.days_in_month()))
}

fn month_day(y: i32, m: i32, md: i32) -> Option<Date> {
    let dim = days_in_month(y, m);
    let d = if md > 0 { md } else { dim + md + 1 };
    (1..=dim).contains(&d).then(|| ymd(y, m, d)).flatten()
}

/// Days since Monday of `d`'s weekday.
fn from_monday(d: Weekday) -> i64 {
    i64::from(d.to_monday_zero_offset())
}

/// The dates in `days` matching `nday` (every such weekday, or the nth / nth-from-last).
fn nth_weekdays(days: &[Date], nday: &NDay) -> Vec<Date> {
    let matching: Vec<Date> = days
        .iter()
        .copied()
        .filter(|d| d.weekday() == nday.day)
        .collect();
    match nday.nth {
        None => matching,
        Some(n) if n > 0 => matching.get(n as usize - 1).copied().into_iter().collect(),
        Some(n) => {
            let i = matching.len() as i32 + n;
            if i >= 0 {
                matching.get(i as usize).copied().into_iter().collect()
            } else {
                Vec::new()
            }
        }
    }
}

/// The candidate dates of period `k` (0 = the period holding `start`), sorted. A period past the
/// calendar's range has none.
fn period_dates(rule: &Rule, start: Date, k: i64) -> Vec<Date> {
    let step = k.saturating_mul(i64::from(rule.interval));
    let year = i32::from(start.year());
    let month = i32::from(start.month());
    let mut out = match rule.freq {
        Freq::Daily => {
            let Some(d) = clock::add_days(start, step) else {
                return Vec::new();
            };
            let ok_day = rule.by_day.is_empty() || rule.by_day.iter().any(|n| n.day == d.weekday());
            let ok_md = rule.by_month_day.is_empty()
                || rule
                    .by_month_day
                    .iter()
                    .any(|md| month_day(i32::from(d.year()), i32::from(d.month()), *md) == Some(d));
            if ok_day && ok_md { vec![d] } else { Vec::new() }
        }
        Freq::Weekly => {
            let Some(week_start) = clock::add_days(start, -from_monday(start.weekday()))
                .and_then(|d| clock::add_days(d, step.saturating_mul(7)))
            else {
                return Vec::new();
            };
            if rule.by_day.is_empty() {
                clock::add_days(week_start, from_monday(start.weekday()))
                    .into_iter()
                    .collect()
            } else {
                rule.by_day
                    .iter()
                    .filter_map(|n| clock::add_days(week_start, from_monday(n.day)))
                    .collect()
            }
        }
        Freq::Monthly => {
            let months = i64::from(month - 1).saturating_add(step);
            let Ok(y) = i32::try_from(i64::from(year).saturating_add(months.div_euclid(12))) else {
                return Vec::new();
            };
            let m = months.rem_euclid(12) as i32 + 1;
            if !rule.by_month_day.is_empty() {
                rule.by_month_day
                    .iter()
                    .filter_map(|md| month_day(y, m, *md))
                    .collect()
            } else if !rule.by_day.is_empty() {
                let days: Vec<Date> = (1..=days_in_month(y, m))
                    .filter_map(|d| ymd(y, m, d))
                    .collect();
                rule.by_day
                    .iter()
                    .flat_map(|n| nth_weekdays(&days, n))
                    .collect()
            } else {
                ymd(y, m, i32::from(start.day())).into_iter().collect()
            }
        }
        Freq::Yearly => {
            let Ok(y) = i32::try_from(i64::from(year).saturating_add(step)) else {
                return Vec::new();
            };
            if !rule.by_day.is_empty() {
                let days: Vec<Date> = ymd(y, 1, 1)
                    .into_iter()
                    .flat_map(|first| {
                        (0..i64::from(first.days_in_year()))
                            .filter_map(move |n| clock::add_days(first, n))
                    })
                    .collect();
                rule.by_day
                    .iter()
                    .flat_map(|n| nth_weekdays(&days, n))
                    .collect()
            } else if !rule.by_month_day.is_empty() {
                rule.by_month_day
                    .iter()
                    .filter_map(|md| month_day(y, month, *md))
                    .collect()
            } else {
                ymd(y, month, i32::from(start.day())).into_iter().collect()
            }
        }
    };
    out.sort();
    out.dedup();
    out
}

/// Every original local start the rule generates, in order, from the series' start — the whole
/// series (bounded by `count` or `until`).
fn original_starts(rule: &Rule, start: NaiveDateTime) -> Vec<NaiveDateTime> {
    let time = start.time();
    let mut out = Vec::new();
    for k in 0..MAX_PERIODS as i64 {
        for d in period_dates(rule, start.date(), k) {
            let t = d.to_datetime(time);
            if t < start {
                continue;
            }
            if rule.until.is_some_and(|u| t > u) {
                return out;
            }
            out.push(t);
            if rule.count.is_some_and(|c| out.len() >= c) || out.len() >= MAX_OCCURRENCES {
                return out;
            }
        }
    }
    out
}

/// Check a recurrence against the series' time (VTI-EVT-190): one rule of the supported subset,
/// overrides keyed by occurrences the rule generates.
///
/// # Errors
/// What is wrong with it.
pub fn check(recurrence: &Value, when: &When) -> Result<(), RecurrenceError> {
    let rule = parse_rule(recurrence)?;
    let start = local(&when.start).ok_or_else(|| RecurrenceError("`start` is malformed".into()))?;
    let originals = original_starts(&rule, start);
    if originals.is_empty() {
        return Err(RecurrenceError("the rule generates no occurrence".into()));
    }
    if let Some(over) = recurrence
        .get("recurrenceOverrides")
        .and_then(Value::as_object)
    {
        for key in over.keys() {
            let t = local(key)
                .ok_or_else(|| RecurrenceError(format!("{key} is not a local date-time")))?;
            if !originals.contains(&t) {
                return Err(RecurrenceError(format!(
                    "{key} is not an occurrence of the series"
                )));
            }
        }
    }
    Ok(())
}

/// One occurrence as read.
#[derive(Debug, Clone, PartialEq)]
pub struct Occurrence {
    /// Its original start: the name it keeps however it is changed (VTI-EVT-191).
    pub original: String,
    pub when: When,
    pub start: SystemTime,
    pub end: SystemTime,
    pub cancelled: bool,
    pub title: Option<String>,
    pub place_summary: Option<String>,
    pub access: Option<Value>,
}

impl Occurrence {
    /// `EventOccurrence` as the wire states it.
    #[must_use]
    pub fn wire(&self) -> Value {
        let mut o = json!({
            "occurrence": self.original,
            "when": serde_json::to_value(&self.when).unwrap_or(Value::Null),
            "status": if self.cancelled { "cancelled" } else { "scheduled" },
        });
        if let Some(t) = &self.title {
            o["title"] = json!(t);
        }
        if let Some(p) = &self.place_summary {
            o["placeSummary"] = json!(p);
        }
        o
    }
}

/// Whether `ev` is a series.
#[must_use]
pub fn is_series(ev: &EventRecord) -> bool {
    ev.recurrence.is_some()
}

/// Every occurrence of the series, with its overrides applied (in order of original start).
///
/// # Errors
/// A stored recurrence that no longer reads, or a zone the database no longer knows.
pub fn all(ev: &EventRecord) -> Result<Vec<Occurrence>, WhenError> {
    let Some(recurrence) = &ev.recurrence else {
        let (start, end) = ev.when.interval()?;
        return Ok(vec![Occurrence {
            original: ev.when.start.clone(),
            when: ev.when.clone(),
            start,
            end,
            cancelled: false,
            title: None,
            place_summary: None,
            access: None,
        }]);
    };
    let rule = parse_rule(recurrence).map_err(|e| WhenError::Invalid(e.0))?;
    let start = local(&ev.when.start).ok_or_else(|| WhenError::Invalid("`start`".into()))?;
    let overrides = recurrence
        .get("recurrenceOverrides")
        .and_then(Value::as_object);
    let mut out = Vec::new();
    for orig in original_starts(&rule, start) {
        let key = local_text(orig);
        let ov = overrides.and_then(|o| o.get(&key));
        let mut when = When {
            start: key.clone(),
            ..ev.when.clone()
        };
        if let Some(ov) = ov {
            if let Some(s) = ov.get("start").and_then(Value::as_str) {
                when.start = s.to_string();
            }
            if let Some(d) = ov.get("duration").and_then(Value::as_str) {
                when.duration = d.to_string();
            }
        }
        let (s, e) = when.interval()?;
        out.push(Occurrence {
            original: key,
            when,
            start: s,
            end: e,
            cancelled: ov
                .and_then(|o| o.get("cancelled"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            title: ov
                .and_then(|o| o.get("title"))
                .and_then(Value::as_str)
                .map(str::to_string),
            place_summary: ov
                .and_then(|o| o.get("placeSummary"))
                .and_then(Value::as_str)
                .map(str::to_string),
            access: ov.and_then(|o| o.get("access")).cloned(),
        });
    }
    Ok(out)
}

/// The occurrences running in `[from, to)`, earliest first (VTI-EVT-192).
///
/// # Errors
/// As [`all`].
pub fn within(
    ev: &EventRecord,
    from: SystemTime,
    to: SystemTime,
) -> Result<Vec<Occurrence>, WhenError> {
    let mut v: Vec<Occurrence> = all(ev)?
        .into_iter()
        .filter(|o| o.end > from && o.start < to)
        .collect();
    v.sort_by(|a, b| (a.start, &a.original).cmp(&(b.start, &b.original)));
    Ok(v)
}

/// The occurrence whose original start is `original`.
///
/// # Errors
/// As [`all`].
pub fn find(ev: &EventRecord, original: &str) -> Result<Option<Occurrence>, WhenError> {
    Ok(all(ev)?.into_iter().find(|o| o.original == original))
}

/// The instant the series (or event) ends: its last occurrence's end.
#[must_use]
pub fn last_end(ev: &EventRecord) -> Option<SystemTime> {
    all(ev)
        .ok()?
        .iter()
        .filter(|o| !o.cancelled)
        .map(|o| o.end)
        .max()
}

/// The recurrence of the series ending before `from`: `until` set to the occurrence before it,
/// overrides from `from` on dropped (VTI-EVT-197). `None` when `from` is the first occurrence.
#[must_use]
pub fn ended_before(recurrence: &Value, all: &[Occurrence], from: &str) -> Option<Value> {
    let idx = all.iter().position(|o| o.original == from)?;
    let prev = all.get(idx.checked_sub(1)?)?;
    let mut r = recurrence.clone();
    if let Some(rule) = r
        .get_mut("recurrenceRules")
        .and_then(Value::as_array_mut)
        .and_then(|a| a.get_mut(0))
        .and_then(Value::as_object_mut)
    {
        rule.remove("count");
        rule.insert("until".into(), json!(prev.original));
    }
    if let Some(over) = r
        .get_mut("recurrenceOverrides")
        .and_then(Value::as_object_mut)
    {
        over.retain(|k, _| local(k).zip(local(from)).is_some_and(|(a, b)| a < b));
    }
    Some(r)
}

/// The continuation's recurrence when the caller gives none: the series' rule from `from`, with
/// `count` reduced by the occurrences before it, and the overrides from `from` on.
#[must_use]
pub fn continued_from(recurrence: &Value, all: &[Occurrence], from: &str) -> Value {
    let before = all.iter().take_while(|o| o.original != from).count();
    let mut r = recurrence.clone();
    if let Some(rule) = r
        .get_mut("recurrenceRules")
        .and_then(Value::as_array_mut)
        .and_then(|a| a.get_mut(0))
        .and_then(Value::as_object_mut)
        && let Some(c) = rule.get("count").and_then(Value::as_u64)
    {
        rule.insert(
            "count".into(),
            json!(c.saturating_sub(before as u64).max(1)),
        );
    }
    if let Some(over) = r
        .get_mut("recurrenceOverrides")
        .and_then(Value::as_object_mut)
    {
        over.retain(|k, _| local(k).zip(local(from)).is_some_and(|(a, b)| a >= b));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn when(start: &str) -> When {
        When {
            start: start.into(),
            time_zone: "Europe/London".into(),
            duration: "PT2H".into(),
            show_without_time: None,
        }
    }

    fn starts(rec: Value, start: &str) -> Vec<String> {
        let rule = parse_rule(&rec).unwrap();
        original_starts(&rule, local(start).unwrap())
            .into_iter()
            .map(local_text)
            .collect()
    }

    /// VTI-EVT-190: a weekly rule on chosen weekdays, ended by `count`.
    #[test]
    fn vti_evt_190_weekly_by_day_with_count() {
        let rec = json!({ "recurrenceRules": [{ "frequency": "weekly", "byDay": [{ "day": "tu" }, { "day": "th" }], "count": 4 }] });
        assert_eq!(
            starts(rec, "2026-12-01T18:00:00"),
            [
                "2026-12-01T18:00:00",
                "2026-12-03T18:00:00",
                "2026-12-08T18:00:00",
                "2026-12-10T18:00:00"
            ]
        );
    }

    /// VTI-EVT-190: the second Tuesday of each month, ended by `until`; the last Friday.
    #[test]
    fn vti_evt_190_monthly_nth_weekday() {
        let rec = json!({ "recurrenceRules": [{ "frequency": "monthly", "byDay": [{ "day": "tu", "nthOfPeriod": 2 }], "until": "2027-02-28T23:59:59" }] });
        assert_eq!(
            starts(rec, "2026-12-08T19:00:00"),
            [
                "2026-12-08T19:00:00",
                "2027-01-12T19:00:00",
                "2027-02-09T19:00:00"
            ]
        );
        let rec = json!({ "recurrenceRules": [{ "frequency": "monthly", "byDay": [{ "day": "fr", "nthOfPeriod": -1 }], "count": 2 }] });
        assert_eq!(
            starts(rec, "2026-12-25T10:00:00"),
            ["2026-12-25T10:00:00", "2027-01-29T10:00:00"]
        );
    }

    /// VTI-EVT-190: a rule needs exactly one end; `nthOfPeriod` only monthly or yearly.
    #[test]
    fn vti_evt_190_refuses_what_it_cannot_state() {
        let w = when("2026-12-01T18:00:00");
        for bad in [
            json!({ "recurrenceRules": [{ "frequency": "weekly" }] }),
            json!({ "recurrenceRules": [{ "frequency": "weekly", "count": 2, "until": "2027-01-01T00:00:00" }] }),
            json!({ "recurrenceRules": [{ "frequency": "weekly", "byDay": [{ "day": "tu", "nthOfPeriod": 1 }], "count": 2 }] }),
            json!({ "recurrenceRules": [] }),
        ] {
            assert!(check(&bad, &w).is_err(), "{bad}");
        }
        let ok =
            json!({ "recurrenceRules": [{ "frequency": "daily", "interval": 2, "count": 3 }] });
        assert!(check(&ok, &w).is_ok());
        let foreign_override = json!({ "recurrenceRules": [{ "frequency": "daily", "count": 3 }], "recurrenceOverrides": { "2026-12-02T09:00:00": { "cancelled": true } } });
        assert!(check(&foreign_override, &w).is_err());
    }

    fn series(rec: Value, start: &str) -> EventRecord {
        let t = SystemTime::now();
        serde_json::from_value(json!({
            "eventId": "evt_x", "calendarId": "cal_x", "kind": "event", "status": "published",
            "title": "t", "when": when(start), "audience": { "scope": "members" },
            "registration": { "mode": "open" }, "roster": "hidden", "listed": true,
            "sequence": 0, "createdAt": crate::clock::rfc3339(t), "updatedAt": crate::clock::rfc3339(t), "createdBy": "dir_x",
            "recurrence": rec,
        }))
        .unwrap()
    }

    /// VTI-EVT-191, 192, 193: occurrences keyed by original start, an override moves one, a
    /// cancellation marks it; daylight saving moves nothing a host chose.
    #[test]
    fn vti_evt_192_expansion_keeps_local_time_across_daylight_saving() {
        let rec = json!({
            "recurrenceRules": [{ "frequency": "weekly", "count": 3 }],
            "recurrenceOverrides": {
                "2026-10-27T18:00:00": { "start": "2026-10-28T19:00:00" },
                "2026-11-03T18:00:00": { "cancelled": true }
            }
        });
        let ev = series(rec, "2026-10-20T18:00:00");
        let occ = all(&ev).unwrap();
        assert_eq!(occ.len(), 3);
        // BST: 18:00 local is 17:00 UTC; after 25 October, GMT: 18:00 is 18:00 UTC.
        assert_eq!(
            clock::rfc3339_offset(occ[0].start),
            "2026-10-20T17:00:00+00:00"
        );
        assert_eq!(occ[1].original, "2026-10-27T18:00:00");
        assert_eq!(occ[1].when.start, "2026-10-28T19:00:00");
        assert_eq!(
            clock::rfc3339_offset(occ[1].start),
            "2026-10-28T19:00:00+00:00"
        );
        assert!(occ[2].cancelled);
        let from = affinidi_time::parse_rfc3339("2026-10-25T00:00:00Z").unwrap();
        let to = from + clock::days(30);
        assert_eq!(within(&ev, from, to).unwrap().len(), 2);
    }

    /// VTI-EVT-197: "this and following" ends the series before `from` and continues it.
    #[test]
    fn vti_evt_197_split_ends_and_continues() {
        let rec = json!({ "recurrenceRules": [{ "frequency": "weekly", "count": 4 }] });
        let ev = series(rec.clone(), "2026-12-01T18:00:00");
        let occ = all(&ev).unwrap();
        let ended = ended_before(&rec, &occ, "2026-12-15T18:00:00").unwrap();
        assert_eq!(ended["recurrenceRules"][0]["until"], "2026-12-08T18:00:00");
        assert!(ended["recurrenceRules"][0].get("count").is_none());
        let cont = continued_from(&rec, &occ, "2026-12-15T18:00:00");
        assert_eq!(cont["recurrenceRules"][0]["count"], 2);
        assert!(ended_before(&rec, &occ, "2026-12-01T18:00:00").is_none());
    }
}
