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

use chrono::{
    DateTime, Datelike as _, Duration, NaiveDate, NaiveDateTime, TimeZone as _, Utc, Weekday,
};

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
#[derive(Clone, Copy)]
enum Zone {
    Utc,
    Tz(chrono_tz::Tz),
    /// Floating, or a date: read as UTC.
    Floating,
}

impl Zone {
    fn of(params: &str, value: &str) -> Self {
        if value.trim().ends_with('Z') {
            return Self::Utc;
        }
        match params
            .split(';')
            .find_map(|p| p.strip_prefix("TZID="))
            .and_then(|t| t.trim_matches('"').parse::<chrono_tz::Tz>().ok())
        {
            Some(tz) => Self::Tz(tz),
            None => Self::Floating,
        }
    }

    fn to_utc(self, n: NaiveDateTime) -> Option<DateTime<Utc>> {
        match self {
            Self::Utc | Self::Floating => Some(Utc.from_utc_datetime(&n)),
            Self::Tz(tz) => tz
                .from_local_datetime(&n)
                .earliest()
                .map(|t| t.with_timezone(&Utc)),
        }
    }
}

/// The local date-time an iCalendar value names, without its zone.
fn local(value: &str) -> Option<NaiveDateTime> {
    let v = value.trim().trim_end_matches('Z');
    if v.len() == 8 {
        return NaiveDate::parse_from_str(v, "%Y%m%d")
            .ok()?
            .and_hms_opt(0, 0, 0);
    }
    NaiveDateTime::parse_from_str(v, "%Y%m%dT%H%M%S").ok()
}

/// One `VEVENT`, as far as busy time needs it.
#[derive(Default)]
struct Event {
    uid: String,
    start: Option<(Zone, NaiveDateTime)>,
    end: Option<(Zone, NaiveDateTime)>,
    duration: Option<Duration>,
    free: bool,
    rrule: Option<String>,
    exdates: Vec<DateTime<Utc>>,
    recurrence_id: Option<DateTime<Utc>>,
}

impl Event {
    /// How long each instance lasts, in local time where both ends share a zone (so an
    /// instance across a change of offset keeps its wall-clock length).
    fn length(&self) -> Duration {
        match (self.start, self.end, self.duration) {
            (Some((_, s)), Some((_, e)), _) => e - s,
            (_, _, Some(d)) => d,
            // A date with no end is one day; a date-time with no end, no time (RFC 5545).
            (Some((_, s)), None, None) if s.time() == chrono::NaiveTime::MIN => Duration::days(1),
            _ => Duration::zero(),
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
    until: Option<DateTime<Utc>>,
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
        "MO" => Weekday::Mon,
        "TU" => Weekday::Tue,
        "WE" => Weekday::Wed,
        "TH" => Weekday::Thu,
        "FR" => Weekday::Fri,
        "SA" => Weekday::Sat,
        "SU" => Weekday::Sun,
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

fn days_in_month(y: i32, m: u32) -> u32 {
    let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    NaiveDate::from_ymd_opt(ny, nm, 1)
        .and_then(|d| d.pred_opt())
        .map_or(28, |d| d.day())
}

/// The days of one month a monthly rule names, in order.
fn month_days(r: &Rule, y: i32, m: u32, dtstart_day: u32) -> Vec<NaiveDate> {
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
                .filter(|d| NaiveDate::from_ymd_opt(y, m, *d).is_some_and(|x| x.weekday() == *wd))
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
    days.into_iter()
        .filter_map(|d| NaiveDate::from_ymd_opt(y, m, d))
        .collect()
}

/// Each instance's local start, in order, from `dtstart`: stops at `COUNT`, `UNTIL`, `to`
/// or [`MAX_STEPS`]. A rule with no `COUNT` starts stepping just before `from`, so a weekly
/// meeting begun years ago still counts this week.
fn instances(
    r: &Rule,
    zone: Zone,
    dtstart: NaiveDateTime,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Vec<NaiveDateTime> {
    let time = dtstart.time();
    let start_date = dtstart.date();
    let mut out = Vec::new();
    let mut steps = 0usize;
    let interval = i64::from(r.interval);
    // Each period's candidate dates.
    let period = |k: i64| -> Vec<NaiveDate> {
        match r.freq {
            Freq::Daily => {
                let d = start_date + Duration::days(k * interval);
                if r.by_day.is_empty() || r.by_day.iter().any(|(_, w)| *w == d.weekday()) {
                    vec![d]
                } else {
                    Vec::new()
                }
            }
            Freq::Weekly => {
                let monday = start_date
                    - Duration::days(i64::from(start_date.weekday().num_days_from_monday()))
                    + Duration::weeks(k * interval);
                let mut days: Vec<NaiveDate> = if r.by_day.is_empty() {
                    vec![
                        monday
                            + Duration::days(i64::from(
                                start_date.weekday().num_days_from_monday(),
                            )),
                    ]
                } else {
                    r.by_day
                        .iter()
                        .map(|(_, w)| monday + Duration::days(i64::from(w.num_days_from_monday())))
                        .collect()
                };
                days.sort_unstable();
                days.dedup();
                days
            }
            Freq::Monthly => {
                let months = i64::from(start_date.month0()) + k * interval;
                let y = start_date.year() + i32::try_from(months.div_euclid(12)).unwrap_or(0);
                let m = u32::try_from(months.rem_euclid(12)).unwrap_or(0) + 1;
                month_days(r, y, m, start_date.day())
            }
            Freq::Yearly => {
                let y = start_date.year() + i32::try_from(k * interval).unwrap_or(0);
                NaiveDate::from_ymd_opt(y, start_date.month(), start_date.day())
                    .into_iter()
                    .collect()
            }
        }
    };
    // Periods wholly before `from` are skipped where no `COUNT` needs them counted.
    let mut k = 0i64;
    if r.count.is_none() {
        let from_date = from.date_naive();
        let span = match r.freq {
            Freq::Daily => (from_date - start_date).num_days(),
            Freq::Weekly => (from_date - start_date).num_weeks(),
            Freq::Monthly => {
                i64::from(from_date.year() - start_date.year()) * 12 + i64::from(from_date.month0())
                    - i64::from(start_date.month0())
            }
            Freq::Yearly => i64::from(from_date.year() - start_date.year()),
        };
        k = (span / interval - 1).max(0);
    }
    'periods: loop {
        for d in period(k) {
            steps += 1;
            if steps > MAX_STEPS {
                break 'periods;
            }
            let at = d.and_time(time);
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
pub fn busy(
    text: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
    let evs = events(text);
    // Instances an override replaces, by event and original start.
    let overridden: std::collections::HashSet<(String, DateTime<Utc>)> = evs
        .iter()
        .filter_map(|e| e.recurrence_id.map(|r| (e.uid.clone(), r)))
        .collect();
    let mut out = Vec::new();
    for e in &evs {
        let Some((zone, start)) = e.start else {
            continue;
        };
        let length = e.length();
        let starts: Vec<NaiveDateTime> = match (&e.rrule, e.recurrence_id) {
            (Some(r), None) => match rule(r) {
                Some(r) => instances(&r, zone, start, from, to),
                None => vec![start],
            },
            _ => vec![start],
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
            let eu = match e.end {
                Some((ez, _)) => ez.to_utc(s + length),
                None => zone.to_utc(s + length),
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

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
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
            .map(|(s, _)| s.format("%d %H").to_string())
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
            .map(|(s, _)| s.format("%Y-%m-%d").to_string())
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
