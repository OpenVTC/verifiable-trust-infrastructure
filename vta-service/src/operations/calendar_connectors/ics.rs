//! Busy time from a private iCalendar address (`icsBusy`, VTI-CAL-123, 124).
//!
//! What a published calendar answers is read for each event's start, end, recurrence and
//! whether it is marked free or cancelled — and nothing else: a title, a place, a description
//! or an attendee is never kept, passed on or logged (VTI-CAL-124). Recurring events are
//! expanded within the window asked for, in the event's own time zone, by a deliberately small
//! RRULE reader (RFC 5545 §3.3.10): `FREQ` daily, weekly, monthly or yearly, with `INTERVAL`,
//! `COUNT`, `UNTIL`, `BYDAY` (weekdays, and in a monthly rule an ordinal weekday such as `2TU`
//! or `-1FR`) and `BYMONTHDAY`, less each `EXDATE`, with an overridden instance
//! (`RECURRENCE-ID`) read as its own event. A rule using anything else counts its first
//! instance only — under-counting busy time, never inventing it — and every expansion is
//! bounded, so no published calendar can make the reader loop.

use std::time::{Duration, SystemTime};

use time::{Date, Month, PrimitiveDateTime, Time, Weekday};

use crate::operations::calendar_tz::{self, add_days, add_local};

use super::provider::{ical_instant, unfold};

/// The most instances one rule is stepped through, inside or before the window.
const MAX_STEPS: usize = 4000;
/// The most busy intervals one calendar yields.
const MAX_INTERVALS: usize = 5000;

/// Whether `body` is an iCalendar object (VTI-CAL-124: an address answering anything else is
/// refused).
#[must_use]
pub fn is_calendar(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(&body[..body.len().min(512)]);
    let t = text.trim_start_matches('\u{feff}').trim_start();
    t.len() >= 15 && t[..15].eq_ignore_ascii_case("BEGIN:VCALENDAR")
}

/// When an instant was written: a UTC or zoned date-time, a floating one, or a date.
#[derive(Clone)]
enum Zone {
    Universal,
    Tz(calendar_tz::Zone),
    /// Floating, or a date: read as UTC.
    Floating,
}

impl Zone {
    fn of(params: &str, value: &str) -> Self {
        if value.trim().ends_with('Z') {
            return Self::Universal;
        }
        match params
            .split(';')
            .find_map(|p| p.strip_prefix("TZID="))
            .and_then(|t| calendar_tz::Zone::parse(t.trim_matches('"')))
        {
            Some(tz) => Self::Tz(tz),
            None => Self::Floating,
        }
    }

    fn to_utc(&self, n: PrimitiveDateTime) -> Option<SystemTime> {
        match self {
            Self::Universal | Self::Floating => Some(calendar_tz::utc_instant(n)),
            Self::Tz(tz) => tz.local_to_instant(n),
        }
    }
}

/// The local date-time an iCalendar value names, without its zone.
fn local(value: &str) -> Option<PrimitiveDateTime> {
    let v = value.trim().trim_end_matches('Z');
    if v.len() == 8 {
        return calendar_tz::parse_date(v, "%Y%m%d").map(Date::midnight);
    }
    calendar_tz::parse_local(v, "%Y%m%dT%H%M%S")
}

/// One `VEVENT`, as far as busy time needs it.
#[derive(Default)]
struct Event {
    uid: String,
    start: Option<(Zone, PrimitiveDateTime)>,
    end: Option<(Zone, PrimitiveDateTime)>,
    duration: Option<Duration>,
    free: bool,
    rrule: Option<String>,
    exdates: Vec<SystemTime>,
    recurrence_id: Option<SystemTime>,
}

impl Event {
    /// How long each instance lasts, in local time where both ends share a zone (so an
    /// instance across a change of offset keeps its wall-clock length). Signed: an end
    /// before its start is a negative length, which yields no interval.
    fn length(&self) -> time::Duration {
        match (&self.start, &self.end, self.duration) {
            (Some((_, s)), Some((_, e)), _) => *e - *s,
            // Past what a local time can be moved by: no instance ends, so none is counted.
            (_, _, Some(d)) => time::Duration::try_from(d).unwrap_or(time::Duration::MAX),
            // A date with no end is one day; a date-time with no end, no time (RFC 5545).
            (Some((_, s)), None, None) if s.time() == Time::MIDNIGHT => time::Duration::DAY,
            _ => time::Duration::ZERO,
        }
    }
}

fn events(text: &str) -> Vec<Event> {
    let mut out = Vec::new();
    let mut cur: Option<Event> = None;
    let mut depth = 0usize; // components nested inside the VEVENT (VALARM)
    for line in unfold(text) {
        if line == "BEGIN:VEVENT" {
            cur = Some(Event::default());
            depth = 0;
            continue;
        }
        let Some(ev) = cur.as_mut() else {
            continue;
        };
        if line == "END:VEVENT" {
            out.extend(cur.take());
            continue;
        }
        if line.starts_with("BEGIN:") {
            depth += 1;
            continue;
        }
        if line.starts_with("END:") {
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth > 0 {
            continue;
        }
        let Some((head, value)) = line.split_once(':') else {
            continue;
        };
        let (name, params) = head.split_once(';').unwrap_or((head, ""));
        match name.to_ascii_uppercase().as_str() {
            "UID" => ev.uid = value.trim().to_string(),
            "DTSTART" => ev.start = local(value).map(|n| (Zone::of(params, value), n)),
            "DTEND" => ev.end = local(value).map(|n| (Zone::of(params, value), n)),
            "DURATION" => ev.duration = super::super::calendar::parse_duration(value.trim()),
            "TRANSP" => ev.free |= value.trim().eq_ignore_ascii_case("TRANSPARENT"),
            "STATUS" => ev.free |= value.trim().eq_ignore_ascii_case("CANCELLED"),
            "RRULE" => ev.rrule = Some(value.trim().to_string()),
            "EXDATE" => {
                for v in value.split(',') {
                    if let Some(t) = ical_instant(params, v) {
                        ev.exdates.push(t);
                    }
                }
            }
            "RECURRENCE-ID" => ev.recurrence_id = ical_instant(params, value),
            _ => {}
        }
    }
    out
}

/// A parsed `RRULE`, or `None` where it uses anything this reader does not expand.
struct Rule {
    freq: Freq,
    interval: u32,
    count: Option<usize>,
    until: Option<SystemTime>,
    /// `(ordinal, weekday)`; ordinal 0 means every such weekday.
    by_day: Vec<(i32, Weekday)>,
    by_month_day: Vec<i32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Freq {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

fn weekday(s: &str) -> Option<Weekday> {
    Some(match s {
        "MO" => Weekday::Monday,
        "TU" => Weekday::Tuesday,
        "WE" => Weekday::Wednesday,
        "TH" => Weekday::Thursday,
        "FR" => Weekday::Friday,
        "SA" => Weekday::Saturday,
        "SU" => Weekday::Sunday,
        _ => return None,
    })
}

fn rule(s: &str) -> Option<Rule> {
    let mut r = Rule {
        freq: Freq::Daily,
        interval: 1,
        count: None,
        until: None,
        by_day: Vec::new(),
        by_month_day: Vec::new(),
    };
    let mut freq = None;
    for part in s.split(';') {
        let (k, v) = part.split_once('=')?;
        match k.to_ascii_uppercase().as_str() {
            "FREQ" => {
                freq = Some(match v.to_ascii_uppercase().as_str() {
                    "DAILY" => Freq::Daily,
                    "WEEKLY" => Freq::Weekly,
                    "MONTHLY" => Freq::Monthly,
                    "YEARLY" => Freq::Yearly,
                    _ => return None,
                });
            }
            "INTERVAL" => r.interval = v.parse().ok().filter(|n| *n >= 1)?,
            "COUNT" => r.count = Some(v.parse().ok()?),
            "UNTIL" => r.until = Some(ical_instant("", v)?),
            "BYDAY" => {
                for d in v.split(',') {
                    let d = d.trim().to_ascii_uppercase();
                    let (n, wd) = d.split_at(d.len().checked_sub(2)?);
                    let ord = if n.is_empty() { 0 } else { n.parse().ok()? };
                    r.by_day.push((ord, weekday(wd)?));
                }
            }
            "BYMONTHDAY" => {
                for d in v.split(',') {
                    r.by_month_day.push(d.trim().parse().ok()?);
                }
            }
            // The week starts on Monday unless said otherwise; only the default is read.
            "WKST" if v.eq_ignore_ascii_case("MO") => {}
            _ => return None,
        }
    }
    r.freq = freq?;
    // What each frequency reads: an ordinal weekday only in a monthly rule, a month day
    // only in a monthly one, and a yearly rule only as "this date each year".
    let ordinal = r.by_day.iter().any(|(n, _)| *n != 0);
    let ok = match r.freq {
        Freq::Daily | Freq::Weekly => !ordinal && r.by_month_day.is_empty(),
        Freq::Monthly => r.by_day.is_empty() || r.by_month_day.is_empty(),
        Freq::Yearly => r.by_day.is_empty() && r.by_month_day.is_empty(),
    };
    ok.then_some(r)
}

/// The date `y`-`m`-`d`, where it exists.
fn ymd(y: i32, m: u32, d: u32) -> Option<Date> {
    let month = Month::try_from(u8::try_from(m).ok()?).ok()?;
    Date::from_calendar_date(y, month, u8::try_from(d).ok()?).ok()
}

fn days_in_month(y: i32, m: u32) -> u32 {
    u8::try_from(m)
        .ok()
        .and_then(|m| Month::try_from(m).ok())
        .map_or(28, |m| u32::from(m.length(y)))
}

/// The month of `d`, 0 for January.
fn month0(d: Date) -> u32 {
    u32::from(u8::from(d.month())) - 1
}

/// The days of one month a monthly rule names, in order.
fn month_days(r: &Rule, y: i32, m: u32, dtstart_day: u32) -> Vec<Date> {
    let last = days_in_month(y, m);
    let mut days: Vec<u32> = Vec::new();
    if !r.by_month_day.is_empty() {
        for d in &r.by_month_day {
            let day = if *d > 0 {
                u32::try_from(*d).ok()
            } else {
                i64::from(last)
                    .checked_add(i64::from(*d) + 1)
                    .and_then(|v| u32::try_from(v).ok())
            };
            if let Some(day) = day.filter(|d| (1..=last).contains(d)) {
                days.push(day);
            }
        }
    } else if !r.by_day.is_empty() {
        for (ord, wd) in &r.by_day {
            let all: Vec<u32> = (1..=last)
                .filter(|d| ymd(y, m, *d).is_some_and(|x| x.weekday() == *wd))
                .collect();
            match *ord {
                0 => days.extend(all),
                n if n > 0 => days.extend(usize::try_from(n - 1).ok().and_then(|i| all.get(i))),
                n => days.extend(
                    usize::try_from(-n)
                        .ok()
                        .and_then(|i| all.len().checked_sub(i))
                        .and_then(|i| all.get(i)),
                ),
            }
        }
    } else if dtstart_day <= last {
        days.push(dtstart_day);
    }
    days.sort_unstable();
    days.dedup();
    days.into_iter().filter_map(|d| ymd(y, m, d)).collect()
}

/// Each instance's local start, in order, from `dtstart`: stops at `COUNT`, `UNTIL`, `to`
/// or [`MAX_STEPS`]. A rule with no `COUNT` starts stepping just before `from`, so a weekly
/// meeting begun years ago still counts this week.
fn instances(
    r: &Rule,
    zone: &Zone,
    dtstart: PrimitiveDateTime,
    from: SystemTime,
    to: SystemTime,
) -> Vec<PrimitiveDateTime> {
    let time = dtstart.time();
    let start_date = dtstart.date();
    let mut out = Vec::new();
    let mut steps = 0usize;
    let interval = i64::from(r.interval);
    // Each period's candidate dates; a period past the dates `time` holds has none.
    let period = |k: i64| -> Option<Vec<Date>> {
        let moved = k.checked_mul(interval)?;
        Some(match r.freq {
            Freq::Daily => {
                let d = add_days(start_date, moved)?;
                if r.by_day.is_empty() || r.by_day.iter().any(|(_, w)| *w == d.weekday()) {
                    vec![d]
                } else {
                    Vec::new()
                }
            }
            Freq::Weekly => {
                let back = i64::from(start_date.weekday().number_days_from_monday());
                let monday = add_days(start_date, moved.checked_mul(7)?.checked_sub(back)?)?;
                let mut days: Vec<Date> = if r.by_day.is_empty() {
                    vec![add_days(monday, back)?]
                } else {
                    r.by_day
                        .iter()
                        .map(|(_, w)| add_days(monday, i64::from(w.number_days_from_monday())))
                        .collect::<Option<_>>()?
                };
                days.sort_unstable();
                days.dedup();
                days
            }
            Freq::Monthly => {
                let months = i64::from(month0(start_date)).checked_add(moved)?;
                let y = start_date
                    .year()
                    .checked_add(i32::try_from(months.div_euclid(12)).unwrap_or(0))?;
                let m = u32::try_from(months.rem_euclid(12)).unwrap_or(0) + 1;
                month_days(r, y, m, u32::from(start_date.day()))
            }
            Freq::Yearly => {
                let y = start_date
                    .year()
                    .checked_add(i32::try_from(moved).unwrap_or(0))?;
                Date::from_calendar_date(y, start_date.month(), start_date.day())
                    .into_iter()
                    .collect()
            }
        })
    };
    // Periods wholly before `from` are skipped where no `COUNT` needs them counted.
    let mut k = 0i64;
    if r.count.is_none() {
        let from_date = calendar_tz::utc_date(from);
        let days = i64::from(from_date.to_julian_day()) - i64::from(start_date.to_julian_day());
        let years = i64::from(from_date.year()) - i64::from(start_date.year());
        let span = match r.freq {
            Freq::Daily => days,
            Freq::Weekly => days / 7,
            Freq::Monthly => {
                years * 12 + i64::from(month0(from_date)) - i64::from(month0(start_date))
            }
            Freq::Yearly => years,
        };
        k = (span / interval - 1).max(0);
    }
    'periods: loop {
        for d in period(k).unwrap_or_default() {
            steps += 1;
            if steps > MAX_STEPS {
                break 'periods;
            }
            let at = PrimitiveDateTime::new(d, time);
            if at < dtstart {
                continue;
            }
            let Some(utc) = zone.to_utc(at) else {
                continue;
            };
            if r.until.is_some_and(|u| utc > u) || utc > to {
                break 'periods;
            }
            out.push(at);
            if r.count.is_some_and(|c| out.len() >= c) {
                break 'periods;
            }
        }
        k += 1;
        // A period with no candidate still counts against the bound.
        steps += 1;
        if steps > MAX_STEPS {
            break;
        }
    }
    out
}

/// Every busy interval `text` holds that overlaps `[from, to)`: an event marked free or
/// cancelled is not busy, a recurring one is expanded (module docs). Nothing but times is
/// kept (VTI-CAL-124).
#[must_use]
pub fn busy(text: &str, from: SystemTime, to: SystemTime) -> Vec<(SystemTime, SystemTime)> {
    let evs = events(text);
    // Instances an override replaces, by event and original start.
    let overridden: std::collections::HashSet<(String, SystemTime)> = evs
        .iter()
        .filter_map(|e| e.recurrence_id.map(|r| (e.uid.clone(), r)))
        .collect();
    let mut out = Vec::new();
    for e in &evs {
        let Some((zone, start)) = &e.start else {
            continue;
        };
        let length = e.length();
        let starts: Vec<PrimitiveDateTime> = match (&e.rrule, e.recurrence_id) {
            (Some(r), None) => match rule(r) {
                Some(r) => instances(&r, zone, *start, from, to),
                None => vec![*start],
            },
            _ => vec![*start],
        };
        for s in starts {
            let Some(su) = zone.to_utc(s) else {
                continue;
            };
            if e.recurrence_id.is_none()
                && (e.exdates.contains(&su) || overridden.contains(&(e.uid.clone(), su)))
            {
                continue;
            }
            if e.free {
                continue;
            }
            let Some(local_end) = add_local(s, length) else {
                continue;
            };
            let eu = match &e.end {
                Some((ez, _)) => ez.to_utc(local_end),
                None => zone.to_utc(local_end),
            };
            let Some(eu) = eu else {
                continue;
            };
            if eu > su && eu > from && su < to {
                out.push((su, eu));
                if out.len() >= MAX_INTERVALS {
                    return out;
                }
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> SystemTime {
        crate::clock::parse(s).unwrap()
    }

    fn cal(events: &str) -> String {
        format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{events}END:VCALENDAR\r\n")
    }

    #[test]
    fn vti_cal_124_only_an_icalendar_object_is_a_calendar() {
        assert!(is_calendar(b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"));
        assert!(is_calendar("\u{feff}begin:vcalendar\r\n".as_bytes()));
        assert!(!is_calendar(b"<!doctype html><html>sign in</html>"));
        assert!(!is_calendar(b""));
    }

    #[test]
    fn vti_cal_124_free_and_cancelled_events_are_not_busy() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:a\r\nSUMMARY:Secret\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:b\r\nDTSTART:20261201T110000Z\r\nDTEND:20261201T120000Z\r\nTRANSP:TRANSPARENT\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:c\r\nDTSTART:20261201T130000Z\r\nDTEND:20261201T140000Z\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\n",
        );
        let b = busy(
            &text,
            at("2026-11-30T00:00:00Z"),
            at("2026-12-31T00:00:00Z"),
        );
        assert_eq!(
            b,
            vec![(at("2026-12-01T09:00:00Z"), at("2026-12-01T10:00:00Z"))]
        );
    }

    #[test]
    fn a_weekly_rule_expands_in_local_time_across_a_change_of_offset() {
        // 09:00 London every Tuesday: 09:00Z in winter, 08:00Z after the clocks go forward.
        let text = cal(
            "BEGIN:VEVENT\r\nUID:w\r\nDTSTART;TZID=Europe/London:20260317T090000\r\nDTEND;TZID=Europe/London:20260317T100000\r\nRRULE:FREQ=WEEKLY;BYDAY=TU;COUNT=3\r\nEND:VEVENT\r\n",
        );
        let b = busy(
            &text,
            at("2026-03-01T00:00:00Z"),
            at("2026-06-01T00:00:00Z"),
        );
        assert_eq!(
            b,
            vec![
                (at("2026-03-17T09:00:00Z"), at("2026-03-17T10:00:00Z")),
                (at("2026-03-24T09:00:00Z"), at("2026-03-24T10:00:00Z")),
                (at("2026-03-31T08:00:00Z"), at("2026-03-31T09:00:00Z")),
            ]
        );
    }

    #[test]
    fn a_tzid_is_read_exactly_and_an_unknown_one_floats() {
        // Quoted or bare, a known zone places the time; a zone in the wrong case or an
        // unknown one is no zone, and the time floats (read as UTC), as under chrono-tz.
        let ev = |uid: &str, tzid: &str| {
            format!(
                "BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTART;TZID={tzid}:20261201T090000\r\nDTEND;TZID={tzid}:20261201T100000\r\nEND:VEVENT\r\n"
            )
        };
        for (tzid, start) in [
            ("\"America/New_York\"", "2026-12-01T14:00:00Z"),
            ("America/New_York", "2026-12-01T14:00:00Z"),
            ("US/Eastern", "2026-12-01T14:00:00Z"),
            ("america/new_york", "2026-12-01T09:00:00Z"),
            ("Mars/Olympus", "2026-12-01T09:00:00Z"),
            ("Etc/Unknown", "2026-12-01T09:00:00Z"),
        ] {
            let b = busy(
                &cal(&ev("z", tzid)),
                at("2026-11-30T00:00:00Z"),
                at("2026-12-31T00:00:00Z"),
            );
            let s = at(start);
            assert_eq!(b, vec![(s, crate::clock::add_secs(s, 3600))], "{tzid}");
        }
    }

    #[test]
    fn a_daily_rule_skips_the_time_a_spring_gap_removes() {
        // 02:30 New York daily: 2026-03-08 02:30 does not exist and is no instance; the
        // rule's count is met by the days after it.
        let text = cal(
            "BEGIN:VEVENT\r\nUID:g\r\nDTSTART;TZID=America/New_York:20260307T023000\r\nDTEND;TZID=America/New_York:20260307T033000\r\nRRULE:FREQ=DAILY;COUNT=3\r\nEND:VEVENT\r\n",
        );
        let b = busy(
            &text,
            at("2026-03-01T00:00:00Z"),
            at("2026-04-01T00:00:00Z"),
        );
        assert_eq!(
            b,
            vec![
                (at("2026-03-07T07:30:00Z"), at("2026-03-07T08:30:00Z")),
                (at("2026-03-09T06:30:00Z"), at("2026-03-09T07:30:00Z")),
                (at("2026-03-10T06:30:00Z"), at("2026-03-10T07:30:00Z")),
            ]
        );
    }

    #[test]
    fn a_start_in_an_autumn_fold_is_its_first_occurrence() {
        // New York 2026-11-01 01:30 happens twice; the event starts at the first (EDT)
        // and ends at 02:00 EST, so it is busy for ninety minutes.
        let text = cal(
            "BEGIN:VEVENT\r\nUID:f\r\nDTSTART;TZID=America/New_York:20261101T013000\r\nDTEND;TZID=America/New_York:20261101T020000\r\nEND:VEVENT\r\n",
        );
        let b = busy(
            &text,
            at("2026-10-31T00:00:00Z"),
            at("2026-11-02T00:00:00Z"),
        );
        assert_eq!(
            b,
            vec![(at("2026-11-01T05:30:00Z"), at("2026-11-01T07:00:00Z"))]
        );
    }

    #[test]
    fn exdates_and_overrides_replace_their_instances() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:d\r\nDTSTART:20261201T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY;UNTIL=20261205T090000Z\r\nEXDATE:20261202T090000Z\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:d\r\nRECURRENCE-ID:20261203T090000Z\r\nDTSTART:20261203T150000Z\r\nDTEND:20261203T160000Z\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:d\r\nRECURRENCE-ID:20261204T090000Z\r\nDTSTART:20261204T090000Z\r\nDTEND:20261204T100000Z\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\n",
        );
        let b = busy(
            &text,
            at("2026-11-30T00:00:00Z"),
            at("2026-12-31T00:00:00Z"),
        );
        let starts: Vec<String> = b
            .iter()
            .map(|(s, _)| {
                let p = calendar_tz::utc_local(*s);
                format!("{:02} {:02}", p.day(), p.hour())
            })
            .collect();
        assert_eq!(starts, vec!["01 09", "03 15", "05 09"]);
    }

    #[test]
    fn a_monthly_rule_reads_an_ordinal_weekday_and_a_month_day() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:m\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T093000Z\r\nRRULE:FREQ=MONTHLY;BYDAY=-1FR\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:n\r\nDTSTART:20261231T090000Z\r\nDTEND:20261231T093000Z\r\nRRULE:FREQ=MONTHLY\r\nEND:VEVENT\r\n",
        );
        let b = busy(
            &text,
            at("2026-12-01T00:00:00Z"),
            at("2027-04-01T00:00:00Z"),
        );
        let days: Vec<String> = b
            .iter()
            .map(|(s, _)| calendar_tz::date_text(calendar_tz::utc_date(*s)))
            .collect();
        // Last Fridays; and the 31st only in months that have one.
        assert_eq!(
            days,
            vec![
                "2026-12-25",
                "2026-12-31",
                "2027-01-29",
                "2027-01-31",
                "2027-02-26",
                "2027-03-26",
                "2027-03-31",
            ]
        );
    }

    #[test]
    fn a_rule_this_reader_cannot_expand_counts_its_first_instance_only() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:h\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nRRULE:FREQ=HOURLY\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:p\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nRRULE:FREQ=MONTHLY;BYDAY=MO,TU;BYSETPOS=1\r\nEND:VEVENT\r\n",
        );
        let b = busy(
            &text,
            at("2026-11-30T00:00:00Z"),
            at("2027-12-31T00:00:00Z"),
        );
        assert_eq!(b.len(), 2);
    }

    #[test]
    fn an_endless_daily_rule_stops_at_the_window_and_the_bound() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:x\r\nDTSTART:20000101T090000Z\r\nDTEND:20000101T100000Z\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\n",
        );
        // Begun long ago: stepped from just before the window, so it still counts.
        let b = busy(
            &text,
            at("2026-12-01T00:00:00Z"),
            at("2027-03-01T00:00:00Z"),
        );
        assert_eq!(b.len(), 90);
        assert_eq!(b[0].0, at("2026-12-01T09:00:00Z"));
        // With a COUNT it is counted from its start, and ended long ago.
        let counted = cal(
            "BEGIN:VEVENT\r\nUID:c\r\nDTSTART:20000101T090000Z\r\nDTEND:20000101T100000Z\r\nRRULE:FREQ=WEEKLY;COUNT=10\r\nEND:VEVENT\r\n",
        );
        assert!(
            busy(
                &counted,
                at("2026-12-01T00:00:00Z"),
                at("2027-03-01T00:00:00Z")
            )
            .is_empty()
        );
        let near = cal(
            "BEGIN:VEVENT\r\nUID:y\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nRRULE:FREQ=DAILY;INTERVAL=2\r\nEND:VEVENT\r\n",
        );
        let b = busy(
            &near,
            at("2026-12-01T00:00:00Z"),
            at("2026-12-11T00:00:00Z"),
        );
        assert_eq!(b.len(), 5);
    }

    #[test]
    fn an_all_day_event_with_no_end_is_one_day_and_alarms_are_ignored() {
        let text = cal(
            "BEGIN:VEVENT\r\nUID:z\r\nDTSTART;VALUE=DATE:20261201\r\nBEGIN:VALARM\r\nTRIGGER:-PT15M\r\nDTSTART:19700101T000000Z\r\nEND:VALARM\r\nEND:VEVENT\r\n",
        );
        let b = busy(
            &text,
            at("2026-11-30T00:00:00Z"),
            at("2026-12-31T00:00:00Z"),
        );
        assert_eq!(
            b,
            vec![(at("2026-12-01T00:00:00Z"), at("2026-12-02T00:00:00Z"))]
        );
    }
}
