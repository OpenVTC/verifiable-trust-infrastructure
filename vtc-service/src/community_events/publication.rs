//! Public pages (`vtc/events/publication/set`, VTI-EVT-280 – 282): a calendar or one event made
//! public, projected to the community's website as schema.org `Event` data and to a public
//! calendar feed (iCalendar, RFC 5545), read without a Trust Task
//! (`routes::events_public`).
//!
//! Only an event that is published, `listed`, and whose audience is every active member with
//! no rule is ever projected (VTI-EVT-280); a cancelled one is shown as cancelled until it
//! ends (VTI-EVT-281). The projection is computed on every read, so an event that stops being
//! public, or stops meeting VTI-EVT-280, is gone from the next one (VTI-EVT-282). It carries
//! the title, the description, the time, the coarse place summary (VTI-EVT-062) and whether
//! the event is cancelled — never its access details, whatever their own `public` setting,
//! never a registrant or a host, and no count (VTI-EVT-281).
//!
//! # Records (`events` keyspace)
//!
//! | Key | Value |
//! |---|---|
//! | `epub:cal:<calendarId>` | present while the calendar is public |
//! | `epub:evt:<eventId>` | present while the event is public |

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::{EventRecord, Lifecycle};
use crate::server::AppState;

fn cal_key(id: &str) -> String {
    format!("epub:cal:{id}")
}
fn evt_key(id: &str) -> String {
    format!("epub:evt:{id}")
}

/// The most events one projection carries.
pub const MAX_PROJECTED: usize = 500;

/// How long after it ends an event stays in the projection.
const KEEP_ENDED_DAYS: i64 = 30;

/// How far ahead a series is expanded.
const SERIES_AHEAD_DAYS: i64 = 400;

/// # Errors
/// A store failure.
pub async fn set_calendar(ks: &KeyspaceHandle, id: &str, public: bool) -> Result<(), AppError> {
    set(ks, cal_key(id), public).await
}

/// # Errors
/// A store failure.
pub async fn set_event(ks: &KeyspaceHandle, id: &str, public: bool) -> Result<(), AppError> {
    set(ks, evt_key(id), public).await
}

async fn set(ks: &KeyspaceHandle, key: String, public: bool) -> Result<(), AppError> {
    if public {
        ks.insert_raw(key, b"1".to_vec()).await
    } else {
        ks.remove(key).await
    }
}

/// Whether the calendar is public.
///
/// # Errors
/// A store failure.
pub async fn calendar_public(ks: &KeyspaceHandle, id: &str) -> Result<bool, AppError> {
    Ok(ks.get_raw(cal_key(id)).await?.is_some())
}

/// Whether the event is public, by its own setting or its calendar's.
///
/// # Errors
/// A store failure.
pub async fn event_public(ks: &KeyspaceHandle, ev: &EventRecord) -> Result<bool, AppError> {
    Ok(ks.get_raw(evt_key(&ev.event_id)).await?.is_some()
        || calendar_public(ks, &ev.calendar_id).await?)
}

/// Whether `ev` meets VTI-EVT-280 — published (or cancelled, VTI-EVT-281), `listed`, its
/// audience every active member with no rule — whatever its public setting.
#[must_use]
pub fn projectable(ev: &EventRecord) -> bool {
    let named = |k: &str| {
        ev.audience
            .get(k)
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    };
    matches!(ev.status, Lifecycle::Published | Lifecycle::Cancelled)
        && ev.listed
        && ev.audience.get("scope").and_then(Value::as_str) == Some("members")
        && ev.audience.get("rule").is_none()
        && !named("groups")
        && !named("roles")
}

/// One projected occurrence: what a public page may say of it (VTI-EVT-281).
#[derive(Debug, Clone, PartialEq)]
pub struct Projected {
    /// `<eventId>`, or `<eventId>/<occurrence>` for an occurrence of a series.
    pub uid: String,
    pub title: String,
    pub description: Option<String>,
    pub place_summary: Option<String>,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub cancelled: bool,
}

/// What `ev` projects: each occurrence still to end, or ended within the last month; a
/// cancelled event or occurrence only until it ends (VTI-EVT-281). Never its access details.
#[must_use]
pub fn project_event(ev: &EventRecord, now: DateTime<Utc>) -> Vec<Projected> {
    let from = now - Duration::days(KEEP_ENDED_DAYS);
    let to = now + Duration::days(SERIES_AHEAD_DAYS);
    let event_cancelled = ev.status == Lifecycle::Cancelled;
    let Ok(occurrences) = super::series::within(ev, from, to) else {
        return Vec::new();
    };
    let series = ev.recurrence.is_some();
    occurrences
        .into_iter()
        .filter_map(|o| {
            let cancelled = event_cancelled || o.cancelled;
            if cancelled && o.end <= now {
                return None;
            }
            Some(Projected {
                uid: if series {
                    format!("{}/{}", ev.event_id, o.original)
                } else {
                    ev.event_id.clone()
                },
                title: o.title.clone().unwrap_or_else(|| ev.title.clone()),
                description: ev.description.clone(),
                place_summary: o.place_summary.clone().or_else(|| ev.place_summary.clone()),
                start: o.start,
                end: o.end,
                cancelled,
            })
        })
        .collect()
}

/// The community's public projection, earliest first: every event that is public and meets
/// VTI-EVT-280, read now (VTI-EVT-282). Empty while events are turned off.
///
/// # Errors
/// A store failure.
pub async fn projection(state: &AppState, now: DateTime<Utc>) -> Result<Vec<Projected>, AppError> {
    if !state.config.read().await.events.enabled {
        return Ok(Vec::new());
    }
    let ks = &state.events_ks;
    let mut out = Vec::new();
    for ev in super::events(ks).await? {
        if projectable(&ev) && event_public(ks, &ev).await? {
            out.extend(project_event(&ev, now));
        }
    }
    out.sort_by(|a, b| (a.start, &a.uid).cmp(&(b.start, &b.uid)));
    // The nearest first: what has ended goes before what is still to come.
    let upcoming = out.iter().position(|p| p.end > now).unwrap_or(out.len());
    let keep_ended = upcoming.saturating_sub(MAX_PROJECTED / 10);
    out.drain(..keep_ended);
    out.truncate(MAX_PROJECTED);
    Ok(out)
}

fn ics_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace("\r\n", "\\n")
        .replace('\n', "\\n")
}

fn ics_time(t: DateTime<Utc>) -> String {
    t.format("%Y%m%dT%H%M%SZ").to_string()
}

/// Fold a content line at 75 octets (RFC 5545 §3.1), never inside a character.
fn fold(line: &str) -> String {
    let mut out = String::new();
    let mut width = 0;
    for ch in line.chars() {
        let n = ch.len_utf8();
        if width + n > 75 {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(ch);
        width += n;
    }
    out.push_str("\r\n");
    out
}

/// The projection as an iCalendar object (RFC 5545).
#[must_use]
pub fn to_ics(items: &[Projected], calendar_name: &str, host: &str, now: DateTime<Utc>) -> String {
    let mut out = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//OpenVTC//VTC public events//EN\r\nCALSCALE:GREGORIAN\r\nMETHOD:PUBLISH\r\n",
    );
    out.push_str(&fold(&format!(
        "X-WR-CALNAME:{}",
        ics_escape(calendar_name)
    )));
    for p in items {
        out.push_str("BEGIN:VEVENT\r\n");
        out.push_str(&fold(&format!("UID:{}@{}", p.uid, host)));
        out.push_str(&format!("DTSTAMP:{}\r\n", ics_time(now)));
        out.push_str(&format!("DTSTART:{}\r\n", ics_time(p.start)));
        out.push_str(&format!("DTEND:{}\r\n", ics_time(p.end)));
        out.push_str(&fold(&format!("SUMMARY:{}", ics_escape(&p.title))));
        if let Some(d) = &p.description {
            out.push_str(&fold(&format!("DESCRIPTION:{}", ics_escape(d))));
        }
        if let Some(l) = &p.place_summary {
            out.push_str(&fold(&format!("LOCATION:{}", ics_escape(l))));
        }
        out.push_str(if p.cancelled {
            "STATUS:CANCELLED\r\n"
        } else {
            "STATUS:CONFIRMED\r\n"
        });
        out.push_str("END:VEVENT\r\n");
    }
    out.push_str("END:VCALENDAR\r\n");
    out
}

/// The projection as schema.org `Event` data (JSON-LD), for the community's website.
#[must_use]
pub fn to_json_ld(items: &[Projected]) -> Value {
    let stamp = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let graph: Vec<Value> = items
        .iter()
        .map(|p| {
            let mut e = json!({
                "@type": "Event",
                "identifier": p.uid,
                "name": p.title,
                "startDate": stamp(p.start),
                "endDate": stamp(p.end),
                "eventStatus": if p.cancelled {
                    "https://schema.org/EventCancelled"
                } else {
                    "https://schema.org/EventScheduled"
                },
            });
            if let Some(d) = &p.description {
                e["description"] = json!(d);
            }
            if let Some(l) = &p.place_summary {
                e["location"] = json!({ "@type": "Place", "name": l });
            }
            e
        })
        .collect();
    json!({ "@context": "https://schema.org", "@graph": graph })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(cancelled: bool) -> Projected {
        Projected {
            uid: "evt_AGM2026HarbourRowing".into(),
            title: "AGM, 2026; all welcome".into(),
            description: Some("Line one\nline two".into()),
            place_summary: Some("Harbour clubhouse".into()),
            start: "2026-12-05T10:00:00Z".parse().unwrap(),
            end: "2026-12-05T13:00:00Z".parse().unwrap(),
            cancelled,
        }
    }

    #[test]
    fn vti_evt_280_ics_is_a_folded_rfc_5545_object() {
        let now: DateTime<Utc> = "2026-11-28T00:00:00Z".parse().unwrap();
        let ics = to_ics(
            &[item(false), item(true)],
            "Harbour Rowing",
            "harbour.example",
            now,
        );
        assert!(ics.starts_with("BEGIN:VCALENDAR\r\n"));
        assert!(ics.ends_with("END:VCALENDAR\r\n"));
        assert!(ics.contains("SUMMARY:AGM\\, 2026\\; all welcome\r\n"));
        assert!(ics.contains("DESCRIPTION:Line one\\nline two\r\n"));
        assert!(ics.contains("DTSTART:20261205T100000Z\r\n"));
        assert!(ics.contains("STATUS:CANCELLED\r\n"));
        assert!(
            ics.split("\r\n").all(|l| l.len() <= 75),
            "every line is folded"
        );
    }

    #[test]
    fn a_long_line_folds_without_splitting_a_character() {
        let long = format!("SUMMARY:{}", "é".repeat(60));
        let folded = fold(&long);
        assert!(folded.split("\r\n").all(|l| l.len() <= 75));
        assert_eq!(folded.replace("\r\n ", "").trim_end(), long);
    }

    #[test]
    fn vti_evt_281_json_ld_shows_cancellation_and_names_no_one() {
        let ld = to_json_ld(&[item(true)]);
        let e = &ld["@graph"][0];
        assert_eq!(e["eventStatus"], "https://schema.org/EventCancelled");
        assert_eq!(e["location"]["name"], "Harbour clubhouse");
        for absent in ["organizer", "attendee", "performer", "url"] {
            assert!(e.get(absent).is_none());
        }
    }
}
