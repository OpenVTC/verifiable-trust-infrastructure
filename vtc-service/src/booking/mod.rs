//! Booking pages (`vtc/booking/*`, VTI-BKG-001 – 053): pages where others book time with a
//! member — "book a meeting with me".
//!
//! # A booking is an event
//!
//! Booking a slot makes an unlisted `meeting` in the community's calendar
//! ([`crate::community_events`]), with a hidden roster, whose audience is the page's host and
//! the booker only: its only host is the page's host (`EventRecord::created_by`), nobody is
//! admitted by its `audience`, and its calendar's runners do not run it
//! (`EventRecord::booking`, VTI-BKG-050). The booker is registered `going`, or `pending` where
//! their tier needs the host's approval; the host is registered `going` too, so the booking
//! reaches the host's own agent through `vtc/events/mine/list` as it reaches the booker's. Its
//! access details are the meeting type's place, released as any event's are (VTI-EVT-060); its
//! answers are the booker's registration's, read by the host and deleted on the events'
//! retention schedule (VTI-EVT-090). A change of time raises the event's `sequence`; a
//! cancellation cancels the event.
//!
//! # Tiers are proven
//!
//! A booker is placed in the most trusted tier they prove — `members` by membership, `known`
//! by a partner's membership credential presented with the request and verified before the
//! page is read, or by a relationship in force the community's records hold, `guests` by the
//! page's link code — never on their word (VTI-BKG-031). [`placement`] decides it; a meeting
//! type offers each tier what its rule for that tier says.
//!
//! # Busy time is never disclosed
//!
//! The host's agent supplies merged, quarter-hour busy intervals with
//! `vtc/booking/busy/put` (VTI-BKG-040). They are read only as the absence of slots: no answer
//! carries them, says they exist, or says why a slot is not offered (VTI-BKG-041).
//!
//! # Storage
//!
//! Pages, bookings and busy time live in the `events` keyspace beside the events they become,
//! under their own prefixes, and are backed up with it.

use std::collections::BTreeMap;

use chrono::{DateTime, Datelike, Duration, LocalResult, NaiveDate, NaiveTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::community_events::{self as ce, EventRecord, Lifecycle, RegStatus, Registration};
use crate::directory::model::FieldDef;
use crate::directory::project::Subject;
use crate::server::AppState;

/// How far ahead a host's agent may supply busy time (VTI-CAL-061, VTI-BKG-040).
pub const BUSY_HORIZON_DAYS: i64 = 90;

/// The default horizon of a meeting type that names none (`horizonDays`).
pub const DEFAULT_HORIZON_DAYS: i64 = 60;

/// The widest range `vtc/booking/slots/list` answers.
pub const MAX_SLOT_RANGE_DAYS: i64 = 62;

/// The most slots one answer carries.
pub const MAX_SLOTS: usize = 2000;

// ─── records ─────────────────────────────────────────────────────────────

/// `BookingTier` (VTI-BKG-030).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Tier {
    Members,
    Known,
    Guests,
}

impl Tier {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Members => "members",
            Self::Known => "known",
            Self::Guests => "guests",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "members" => Some(Self::Members),
            "known" => Some(Self::Known),
            "guests" => Some(Self::Guests),
            _ => None,
        }
    }
}

/// One booking page (VTI-BKG-001). Its availability and meeting types are kept as received
/// and checked ([`availability_problem`], [`meeting_types_problem`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page {
    pub page_id: String,
    /// The host's directory entry.
    pub host_entry: String,
    /// The host's membership identifier: the only signer of their busy time (VTI-BKG-040).
    pub host_did: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub availability: Value,
    pub meeting_types: Vec<Value>,
    /// The handle of the page's link (VTI-BKG-004, VTI-LNK-033): what a guest presents as
    /// `linkCode`. The host is shown it in the link; nobody else.
    pub link_code: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Page {
    /// The meeting type `id`, if the page offers it.
    #[must_use]
    pub fn meeting_type(&self, id: &str) -> Option<&Value> {
        self.meeting_types
            .iter()
            .find(|m| str_of(m, "meetingTypeId") == Some(id))
    }
}

/// One busy interval the host's agent supplied (VTI-BKG-040).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Interval {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

/// The busy time the host's agent last supplied for a page: the whole set, replacing the last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Busy {
    pub page_id: String,
    pub intervals: Vec<Interval>,
    pub supplied_at: DateTime<Utc>,
}

/// One booking (VTI-BKG-050). Its time is its event's and its status its booker's
/// registration's, read when it is answered — so a host's change through `vtc/events/*` is
/// what the booking says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Booking {
    pub booking_id: String,
    pub page_id: String,
    pub meeting_type_id: String,
    pub event_id: String,
    pub tier: Tier,
    /// The key the booker's registration is kept under: their directory entry, or the DID they
    /// signed as.
    pub booker_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub booker_entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub booker_did: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// ─── identifiers ─────────────────────────────────────────────────────────

#[must_use]
pub fn new_page_id() -> String {
    ce::new_id_with("bkp")
}

#[must_use]
pub fn new_booking_id() -> String {
    ce::new_id_with("bkg")
}

/// A new link handle: 32 random bytes, unpadded base64url (VTI-LNK-033, 034).
#[must_use]
pub fn new_link_code() -> String {
    ce::invitations::new_code()
}

/// The page's link (VTI-BKG-004): an `https` trigger link from the community, whose handle is
/// the page's link code (VTI-LNK-010, 033).
#[must_use]
pub fn link(link_host: &str, community_did: &str, page: &Page) -> String {
    format!(
        "https://{link_host}/t#_from={community_did}&_id={}",
        page.link_code
    )
}

// ─── storage ─────────────────────────────────────────────────────────────

fn page_key(id: &str) -> String {
    format!("bkp:{id}")
}
fn host_page_key(entry: &str, id: &str) -> String {
    format!("bkph:{entry}:{id}")
}
fn booking_key(id: &str) -> String {
    format!("bkg:{id}")
}
fn page_booking_key(page: &str, id: &str) -> String {
    format!("bkgp:{page}:{id}")
}
fn booker_booking_key(booker: &str, id: &str) -> String {
    format!("bkgb:{booker}:{id}")
}
fn busy_key(page: &str) -> String {
    format!("bkbusy:{page}")
}

async fn ids_under(ks: &KeyspaceHandle, prefix: &str) -> Result<Vec<String>, AppError> {
    let mut out = Vec::new();
    for key in ks.prefix_keys(prefix.as_bytes().to_vec()).await? {
        if let Ok(k) = String::from_utf8(key)
            && let Some(id) = k.strip_prefix(prefix)
        {
            out.push(id.to_string());
        }
    }
    Ok(out)
}

/// # Errors
/// A store failure.
pub async fn get_page(ks: &KeyspaceHandle, id: &str) -> Result<Option<Page>, AppError> {
    ks.get(page_key(id)).await
}

/// # Errors
/// A store failure.
pub async fn put_page(ks: &KeyspaceHandle, page: &Page) -> Result<(), AppError> {
    ks.insert_raw(host_page_key(&page.host_entry, &page.page_id), Vec::new())
        .await?;
    ks.insert(page_key(&page.page_id), page).await
}

/// Remove a page, its index and its busy time; its bookings stay as the record of what was
/// booked.
///
/// # Errors
/// A store failure.
pub async fn remove_page(ks: &KeyspaceHandle, page: &Page) -> Result<(), AppError> {
    ks.remove(busy_key(&page.page_id)).await?;
    ks.remove(host_page_key(&page.host_entry, &page.page_id))
        .await?;
    ks.remove(page_key(&page.page_id)).await
}

/// Every page, unordered.
///
/// # Errors
/// A store failure.
pub async fn pages(ks: &KeyspaceHandle) -> Result<Vec<Page>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in ks.prefix_iter_raw(b"bkp:".to_vec()).await? {
        match serde_json::from_slice(&raw) {
            Ok(p) => out.push(p),
            Err(e) => tracing::warn!(error = %e, "a booking page could not be read; skipped"),
        }
    }
    Ok(out)
}

/// The pages `entry` hosts.
///
/// # Errors
/// A store failure.
pub async fn pages_of(ks: &KeyspaceHandle, entry: &str) -> Result<Vec<Page>, AppError> {
    let mut out = Vec::new();
    for id in ids_under(ks, &format!("bkph:{entry}:")).await? {
        if let Some(p) = get_page(ks, &id).await? {
            out.push(p);
        }
    }
    Ok(out)
}

/// # Errors
/// A store failure.
pub async fn get_booking(ks: &KeyspaceHandle, id: &str) -> Result<Option<Booking>, AppError> {
    ks.get(booking_key(id)).await
}

/// # Errors
/// A store failure.
pub async fn put_booking(ks: &KeyspaceHandle, b: &Booking) -> Result<(), AppError> {
    ks.insert_raw(page_booking_key(&b.page_id, &b.booking_id), Vec::new())
        .await?;
    ks.insert_raw(booker_booking_key(&b.booker_key, &b.booking_id), Vec::new())
        .await?;
    ks.insert(booking_key(&b.booking_id), b).await
}

async fn bookings_under(ks: &KeyspaceHandle, prefix: &str) -> Result<Vec<Booking>, AppError> {
    let mut out = Vec::new();
    for id in ids_under(ks, prefix).await? {
        if let Some(b) = get_booking(ks, &id).await? {
            out.push(b);
        }
    }
    Ok(out)
}

/// Every booking made on `page`.
///
/// # Errors
/// A store failure.
pub async fn bookings_on(ks: &KeyspaceHandle, page: &str) -> Result<Vec<Booking>, AppError> {
    bookings_under(ks, &format!("bkgp:{page}:")).await
}

/// Every booking `booker` (a directory entry or a DID) made.
///
/// # Errors
/// A store failure.
pub async fn bookings_by(ks: &KeyspaceHandle, booker: &str) -> Result<Vec<Booking>, AppError> {
    bookings_under(ks, &format!("bkgb:{booker}:")).await
}

/// # Errors
/// A store failure.
pub async fn get_busy(ks: &KeyspaceHandle, page: &str) -> Result<Option<Busy>, AppError> {
    ks.get(busy_key(page)).await
}

/// Replace a page's busy time; an empty set withdraws it (VTI-CAL-060, VTI-BKG-040).
///
/// # Errors
/// A store failure.
pub async fn put_busy(ks: &KeyspaceHandle, busy: &Busy) -> Result<(), AppError> {
    ks.insert(busy_key(&busy.page_id), busy).await
}

// ─── a booking's state ───────────────────────────────────────────────────

/// A booking with its event and its booker's registration, read now.
#[derive(Debug, Clone)]
pub struct Held {
    pub booking: Booking,
    pub event: EventRecord,
    pub registration: Option<Registration>,
}

impl Held {
    /// When it starts and ends: its event's.
    #[must_use]
    pub fn interval(&self) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        self.event.interval().ok()
    }

    /// Cancelled: its event was (VTI-BKG-052).
    #[must_use]
    pub fn cancelled(&self) -> bool {
        self.event.status == Lifecycle::Cancelled
    }

    /// Still holding its slot: its event stands and its booker is going or pending.
    #[must_use]
    pub fn live(&self) -> bool {
        self.event.status == Lifecycle::Published
            && self
                .registration
                .as_ref()
                .is_some_and(|r| matches!(r.status, RegStatus::Going | RegStatus::Pending))
    }
}

/// `b` with its event and its booker's registration. `None` where its event is gone.
///
/// # Errors
/// A store failure.
pub async fn held(ks: &KeyspaceHandle, b: Booking) -> Result<Option<Held>, AppError> {
    let Some(event) = ce::get_event(ks, &b.event_id).await? else {
        return Ok(None);
    };
    let registration = ce::get_registration(ks, &b.event_id, &b.booker_key).await?;
    Ok(Some(Held {
        booking: b,
        event,
        registration,
    }))
}

/// Each of `bs` with its event and registration.
///
/// # Errors
/// A store failure.
pub async fn held_all(ks: &KeyspaceHandle, bs: Vec<Booking>) -> Result<Vec<Held>, AppError> {
    let mut out = Vec::with_capacity(bs.len());
    for b in bs {
        if let Some(h) = held(ks, b).await? {
            out.push(h);
        }
    }
    Ok(out)
}

// ─── checking what a host sends ──────────────────────────────────────────

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn u64_of(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

fn local_time(s: &str) -> Option<NaiveTime> {
    NaiveTime::parse_from_str(s, "%H:%M").ok()
}

fn weekday(s: &str) -> Option<chrono::Weekday> {
    use chrono::Weekday::*;
    Some(match s {
        "monday" => Mon,
        "tuesday" => Tue,
        "wednesday" => Wed,
        "thursday" => Thu,
        "friday" => Fri,
        "saturday" => Sat,
        "sunday" => Sun,
        _ => return None,
    })
}

/// A `BookingAvailability`, read for computing with.
#[derive(Debug, Clone)]
pub struct Availability {
    pub tz: chrono_tz::Tz,
    weekly: Vec<(chrono::Weekday, NaiveTime, NaiveTime)>,
    exceptions: BTreeMap<NaiveDate, Vec<(NaiveTime, NaiveTime)>>,
}

/// Why an availability cannot be used (VTI-BKG-020): the member it names and the reason.
pub type Problem = (String, String);

fn bad(field: &str, reason: impl Into<String>) -> Problem {
    (field.to_string(), reason.into())
}

/// Read `v` as an availability, or say why it cannot be used (VTI-BKG-020): an unknown time
/// zone, a range that ends before it starts, or two exceptions on one date.
///
/// # Errors
/// The member at fault, prefixed with `at`, and the reason.
pub fn read_availability(v: &Value, at: &str) -> Result<Availability, Problem> {
    let zone = str_of(v, "timeZone").unwrap_or_default();
    let tz: chrono_tz::Tz = zone.parse().map_err(|_| {
        bad(
            &format!("{at}timeZone"),
            format!("{zone} is not an IANA time zone"),
        )
    })?;
    let range = |r: &Value, field: &str| -> Result<(NaiveTime, NaiveTime), Problem> {
        let (Some(s), Some(e)) = (
            str_of(r, "startTime").and_then(local_time),
            str_of(r, "endTime").and_then(local_time),
        ) else {
            return Err(bad(field, "a time is not HH:MM"));
        };
        if e <= s {
            return Err(bad(field, "a range ends after it starts"));
        }
        Ok((s, e))
    };
    let mut weekly = Vec::new();
    for (i, w) in v
        .get("weekly")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let field = format!("{at}weekly[{i}]");
        let day = str_of(w, "day")
            .and_then(weekday)
            .ok_or_else(|| bad(&field, "not a day of the week"))?;
        let (s, e) = range(w, &field)?;
        weekly.push((day, s, e));
    }
    let mut exceptions = BTreeMap::new();
    for (i, x) in v
        .get("exceptions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let field = format!("{at}exceptions[{i}]");
        let date = str_of(x, "date")
            .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
            .ok_or_else(|| bad(&field, "not a date"))?;
        let mut ranges = Vec::new();
        for r in x
            .get("ranges")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            ranges.push(range(r, &field)?);
        }
        if exceptions.insert(date, ranges).is_some() {
            return Err(bad(&field, format!("two exceptions name {date}")));
        }
    }
    Ok(Availability {
        tz,
        weekly,
        exceptions,
    })
}

/// [`read_availability`] for a page's availability and every tier's.
#[must_use]
pub fn availability_problem(availability: &Value, meeting_types: &[Value]) -> Option<Problem> {
    if let Err(p) = read_availability(availability, "availability.") {
        return Some(p);
    }
    for (i, m) in meeting_types.iter().enumerate() {
        for (j, rule) in m
            .get("tiers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            if let Some(a) = rule.get("availability")
                && let Err(p) =
                    read_availability(a, &format!("meetingTypes[{i}].tiers[{j}].availability."))
            {
                return Some(p);
            }
        }
    }
    None
}

/// Why the meeting types cannot be used (VTI-BKG-010, 030): a duplicate `meetingTypeId`, a
/// tier named twice, `audience` on a tier other than `members`, `partners` / `relationships` on
/// one other than `known`, or a question named twice.
#[must_use]
pub fn meeting_types_problem(meeting_types: &[Value]) -> Option<Problem> {
    let mut ids = std::collections::BTreeSet::new();
    for (i, m) in meeting_types.iter().enumerate() {
        let id = str_of(m, "meetingTypeId").unwrap_or_default();
        if !ids.insert(id) {
            return Some(bad(
                &format!("meetingTypes[{i}].meetingTypeId"),
                format!("{id} is named twice"),
            ));
        }
        let mut tiers = std::collections::BTreeSet::new();
        for (j, rule) in m
            .get("tiers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let field = format!("meetingTypes[{i}].tiers[{j}]");
            let Some(tier) = str_of(rule, "tier").and_then(Tier::parse) else {
                return Some(bad(&field, "not a tier"));
            };
            if !tiers.insert(tier) {
                return Some(bad(&field, format!("{} is named twice", tier.as_str())));
            }
            if rule.get("audience").is_some() && tier != Tier::Members {
                return Some(bad(&field, "`audience` narrows only the members tier"));
            }
            if (rule.get("partners").is_some() || rule.get("relationships").is_some())
                && tier != Tier::Known
            {
                return Some(bad(
                    &field,
                    "`partners` and `relationships` belong to the known tier",
                ));
            }
        }
        let mut questions = std::collections::BTreeSet::new();
        for q in m
            .get("questions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let qid = str_of(q, "questionId").unwrap_or_default();
            if !questions.insert(qid) {
                return Some(bad(
                    &format!("meetingTypes[{i}].questions"),
                    format!("question {qid} is named twice"),
                ));
            }
            if (str_of(q, "kind") == Some("choice")) != q.get("choices").is_some() {
                return Some(bad(
                    &format!("meetingTypes[{i}].questions"),
                    format!("question {qid}: `choices` is present exactly for a choice"),
                ));
            }
        }
    }
    None
}

/// The tiers any meeting type of `meeting_types` offers, most trusted first.
#[must_use]
pub fn tiers_offered(meeting_types: &[Value]) -> Vec<Tier> {
    let mut t: Vec<Tier> = meeting_types
        .iter()
        .flat_map(|m| {
            m.get("tiers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|r| str_of(r, "tier").and_then(Tier::parse))
        })
        .collect();
    t.sort();
    t.dedup();
    t
}

/// Why busy intervals cannot be stored (VTI-CAL-061, VTI-BKG-040): one that does not start and
/// end on a quarter hour, ends before it starts, overlaps or touches another, or ends more than
/// ninety days after `now`. Sorted when they can.
///
/// # Errors
/// The reason.
pub fn check_busy(
    mut intervals: Vec<Interval>,
    now: DateTime<Utc>,
) -> Result<Vec<Interval>, String> {
    let quarter = |t: DateTime<Utc>| t.timestamp() % 900 == 0 && t.timestamp_subsec_nanos() == 0;
    let horizon = now + Duration::days(BUSY_HORIZON_DAYS);
    for i in &intervals {
        if !quarter(i.start) || !quarter(i.end) {
            return Err("every interval starts and ends on a quarter hour".into());
        }
        if i.end <= i.start {
            return Err("an interval ends after it starts".into());
        }
        if i.end > horizon {
            return Err("busy time reaches at most ninety days ahead".into());
        }
    }
    intervals.sort_by_key(|i| i.start);
    for w in intervals.windows(2) {
        if w[1].start <= w[0].end {
            return Err("intervals are merged: none overlaps or touches another".into());
        }
    }
    Ok(intervals)
}

// ─── who the caller is to a page ─────────────────────────────────────────

/// What a caller proved, for placing them in a tier (VTI-BKG-031).
#[derive(Debug, Clone, Default)]
pub struct Proven {
    /// An active member: what the community's records say of them.
    pub member: Option<Subject>,
    /// The partner whose membership credential they presented with this request, verified.
    pub partner: Option<String>,
    /// A relationship in force with the community, in its records.
    pub relationship: bool,
    /// The page's link code, presented with this request.
    pub link: bool,
}

fn rules(m: &Value) -> impl Iterator<Item = &Value> {
    m.get("tiers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// `m`'s rule for `tier`, if it offers that tier.
#[must_use]
pub fn rule_for(m: &Value, tier: Tier) -> Option<&Value> {
    rules(m).find(|r| str_of(r, "tier").and_then(Tier::parse) == Some(tier))
}

fn known_admits(rule: &Value, proven: &Proven) -> bool {
    let partner = proven.partner.as_deref().is_some_and(|p| {
        rule.get("partners")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(p)))
    });
    let related = proven.relationship
        && rule
            .get("relationships")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    partner || related
}

/// Whether `rule` (for `tier`) admits the caller (VTI-BKG-030).
#[must_use]
pub fn rule_admits(rule: &Value, tier: Tier, proven: &Proven, schema: &[FieldDef]) -> bool {
    match tier {
        Tier::Members => proven.member.as_ref().is_some_and(|s| {
            rule.get("audience")
                .is_none_or(|a| ce::audience_admits(a, s, schema))
        }),
        Tier::Known => known_admits(rule, proven),
        Tier::Guests => proven.link,
    }
}

/// The most trusted tier the caller proves for `page` (VTI-BKG-031): `members` by membership;
/// else `known` where a known rule of the page admits the partner or relationship they proved;
/// else `guests` with the page's link code. `None`: no tier.
#[must_use]
pub fn placement(page: &Page, proven: &Proven) -> Option<Tier> {
    if proven.member.is_some() {
        return Some(Tier::Members);
    }
    let known = page
        .meeting_types
        .iter()
        .filter_map(|m| rule_for(m, Tier::Known))
        .any(|r| known_admits(r, proven));
    if known {
        return Some(Tier::Known);
    }
    proven.link.then_some(Tier::Guests)
}

/// Whether any known rule of `page` names `partner`: a presentation naming none is refused
/// `presentationInvalid`.
#[must_use]
pub fn names_partner(page: &Page, partner: &str) -> bool {
    page.meeting_types
        .iter()
        .filter_map(|m| rule_for(m, Tier::Known))
        .any(|r| {
            r.get("partners")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(partner)))
        })
}

/// The meeting types of `page` that `tier` may book, for this caller.
#[must_use]
pub fn bookable<'a>(
    page: &'a Page,
    tier: Tier,
    proven: &Proven,
    schema: &[FieldDef],
) -> Vec<&'a Value> {
    page.meeting_types
        .iter()
        .filter(|m| rule_for(m, tier).is_some_and(|r| rule_admits(r, tier, proven, schema)))
        .collect()
}

/// Whether a booking by `tier` waits for the host (VTI-BKG-032): the rule's
/// `approvalRequired`, absent false — except for guests, where absent means true.
#[must_use]
pub fn needs_approval(rule: &Value, tier: Tier) -> bool {
    rule.get("approvalRequired")
        .and_then(Value::as_bool)
        .unwrap_or(tier == Tier::Guests)
}

/// The least notice `rule` (of meeting type `m`) asks, in minutes (VTI-BKG-021).
#[must_use]
pub fn notice_minutes(m: &Value, rule: &Value) -> i64 {
    u64_of(rule, "minimumNoticeMinutes")
        .or_else(|| u64_of(m, "minimumNoticeMinutes"))
        .unwrap_or(0) as i64
}

// ─── slots ───────────────────────────────────────────────────────────────

/// A local time in `tz` as an instant: the first of two where the zone repeats it, the first
/// time that exists after a gap where it skips it.
fn instant(tz: &chrono_tz::Tz, date: NaiveDate, t: NaiveTime) -> Option<DateTime<Utc>> {
    let local = date.and_time(t);
    for step in 0..=16 {
        let candidate = local + Duration::minutes(15 * step);
        match tz.from_local_datetime(&candidate) {
            LocalResult::Single(x) | LocalResult::Ambiguous(x, _) => {
                return Some(x.with_timezone(&Utc));
            }
            LocalResult::None => continue,
        }
    }
    None
}

impl Availability {
    /// The time offered on `date`: its exception, which overrides the weekly windows, or the
    /// weekly windows for its day (VTI-BKG-020).
    fn ranges_on(&self, date: NaiveDate) -> Vec<(NaiveTime, NaiveTime)> {
        if let Some(x) = self.exceptions.get(&date) {
            return x.clone();
        }
        self.weekly
            .iter()
            .filter(|(d, _, _)| *d == date.weekday())
            .map(|(_, s, e)| (*s, *e))
            .collect()
    }

    /// The instants offered in `[from, to)`, merged and in order.
    #[must_use]
    pub fn intervals(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> Vec<Interval> {
        let first = from.with_timezone(&self.tz).date_naive() - Duration::days(1);
        let last = to.with_timezone(&self.tz).date_naive() + Duration::days(1);
        let mut out = Vec::new();
        let mut d = first;
        while d <= last {
            for (s, e) in self.ranges_on(d) {
                if let (Some(a), Some(b)) = (instant(&self.tz, d, s), instant(&self.tz, d, e))
                    && b > a
                    && b > from
                    && a < to
                {
                    out.push(Interval { start: a, end: b });
                }
            }
            d += Duration::days(1);
        }
        merge(out)
    }
}

fn merge(mut v: Vec<Interval>) -> Vec<Interval> {
    v.sort_by_key(|i| i.start);
    let mut out: Vec<Interval> = Vec::with_capacity(v.len());
    for i in v {
        match out.last_mut() {
            Some(last) if i.start <= last.end => last.end = last.end.max(i.end),
            _ => out.push(i),
        }
    }
    out
}

fn intersect(a: &[Interval], b: &[Interval]) -> Vec<Interval> {
    let mut out = Vec::new();
    for x in a {
        for y in b {
            let start = x.start.max(y.start);
            let end = x.end.min(y.end);
            if start < end {
                out.push(Interval { start, end });
            }
        }
    }
    merge(out)
}

fn overlaps(a: &Interval, b: &Interval) -> bool {
    a.start < b.end && b.start < a.end
}

/// A booking already on the host's pages, as it bears on a new slot.
#[derive(Debug, Clone)]
pub struct Taken {
    pub booking_id: String,
    pub page_id: String,
    pub meeting_type_id: String,
    pub booker_key: String,
    pub interval: Interval,
    /// Its own buffers, kept free around it.
    pub before: Duration,
    pub after: Duration,
}

/// Everything a slot must be clear of, gathered by the caller (VTI-BKG-022).
#[derive(Debug, Clone, Default)]
pub struct Clear {
    /// Live bookings on every page the host keeps in the community.
    pub bookings: Vec<Taken>,
    /// The host's events in the community: those they host and those they are going to.
    pub events: Vec<Interval>,
    /// The busy time the host's agent supplied for this page.
    pub busy: Vec<Interval>,
}

/// Why one start is not offered — never told to a booker beyond the refusal it maps to
/// (VTI-BKG-041).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Offered,
    /// Outside the availability, the notice or the horizon, or not clear of the host's events
    /// or busy time.
    NotOffered,
    /// Another's booking holds it, or its buffers do.
    Taken,
    /// The day's cap, or the booker's limit.
    Limit,
}

/// One meeting type's offer to one tier, ready to judge starts against.
pub struct Offer<'a> {
    pub page: &'a Page,
    pub meeting_type: &'a Value,
    pub rule: &'a Value,
    pub page_availability: Availability,
    pub rule_availability: Option<Availability>,
    /// The booker's key, for their limit; and the booking being moved, which is never in its
    /// own way.
    pub booker_key: Option<&'a str>,
    pub moving: Option<&'a str>,
    pub now: DateTime<Utc>,
}

impl<'a> Offer<'a> {
    /// The offer of `m` to `tier` on `page`.
    ///
    /// # Errors
    /// A stored availability that no longer reads (a zone a later database dropped).
    pub fn new(
        page: &'a Page,
        meeting_type: &'a Value,
        rule: &'a Value,
        booker_key: Option<&'a str>,
        moving: Option<&'a str>,
        now: DateTime<Utc>,
    ) -> Result<Self, Problem> {
        Ok(Self {
            page,
            meeting_type,
            rule,
            page_availability: read_availability(&page.availability, "availability.")?,
            rule_availability: rule
                .get("availability")
                .map(|a| read_availability(a, "availability."))
                .transpose()?,
            booker_key,
            moving,
            now,
        })
    }

    fn length(&self) -> Duration {
        Duration::minutes(u64_of(self.meeting_type, "lengthMinutes").unwrap_or(30) as i64)
    }

    fn buffers(&self) -> (Duration, Duration) {
        (
            Duration::minutes(u64_of(self.meeting_type, "bufferBeforeMinutes").unwrap_or(0) as i64),
            Duration::minutes(u64_of(self.meeting_type, "bufferAfterMinutes").unwrap_or(0) as i64),
        )
    }

    fn earliest(&self) -> DateTime<Utc> {
        self.now + Duration::minutes(notice_minutes(self.meeting_type, self.rule))
    }

    fn horizon(&self) -> DateTime<Utc> {
        let days =
            u64_of(self.meeting_type, "horizonDays").map_or(DEFAULT_HORIZON_DAYS, |d| d as i64);
        self.now + Duration::days(days)
    }

    /// The candidate starts in `[from, to)` that fit the availability (the tier's within the
    /// page's), the notice and the horizon, stepping by the meeting's length from each window's
    /// start.
    fn candidates(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> Vec<DateTime<Utc>> {
        let len = self.length();
        let lo = from.max(self.earliest());
        let hi = to.min(self.horizon());
        if lo >= hi {
            return Vec::new();
        }
        // Wide enough to hold a meeting starting just before `hi`.
        let mut windows = self.page_availability.intervals(lo - len, hi + len);
        if let Some(r) = &self.rule_availability {
            windows = intersect(&windows, &r.intervals(lo - len, hi + len));
        }
        let mut out = Vec::new();
        for w in windows {
            let mut t = w.start;
            while t + len <= w.end {
                if t >= lo && t < hi {
                    out.push(t);
                }
                t += len;
            }
        }
        out
    }

    /// Judge one start (VTI-BKG-021, 022, 051).
    #[must_use]
    pub fn judge(&self, start: DateTime<Utc>, clear: &Clear) -> Verdict {
        if !self
            .candidates(start, start + Duration::seconds(1))
            .contains(&start)
        {
            return Verdict::NotOffered;
        }
        self.judge_candidate(start, clear)
    }

    fn judge_candidate(&self, start: DateTime<Utc>, clear: &Clear) -> Verdict {
        let len = self.length();
        let slot = Interval {
            start,
            end: start + len,
        };
        let (before, after) = self.buffers();
        let padded = Interval {
            start: start - before,
            end: slot.end + after,
        };
        if clear
            .events
            .iter()
            .chain(clear.busy.iter())
            .any(|b| overlaps(&padded, b))
        {
            return Verdict::NotOffered;
        }
        let others = clear
            .bookings
            .iter()
            .filter(|b| Some(b.booking_id.as_str()) != self.moving);
        for b in others.clone() {
            let theirs = Interval {
                start: b.interval.start - b.before,
                end: b.interval.end + b.after,
            };
            if overlaps(&padded, &b.interval) || overlaps(&slot, &theirs) {
                return Verdict::Taken;
            }
        }
        let mt_id = str_of(self.meeting_type, "meetingTypeId").unwrap_or_default();
        let same_type: Vec<&Taken> = others
            .filter(|b| b.page_id == self.page.page_id && b.meeting_type_id == mt_id)
            .collect();
        if let Some(cap) = u64_of(self.meeting_type, "dailyCap") {
            let tz = self.page_availability.tz;
            let day = start.with_timezone(&tz).date_naive();
            let that_day = same_type
                .iter()
                .filter(|b| b.interval.start.with_timezone(&tz).date_naive() == day)
                .count() as u64;
            if that_day >= cap {
                return Verdict::Limit;
            }
        }
        if let (Some(limit), Some(key)) = (self.rule.get("bookerLimit"), self.booker_key) {
            let count = u64_of(limit, "count").unwrap_or(u64::MAX);
            let period = Duration::days(u64_of(limit, "periodDays").unwrap_or(1) as i64);
            // Every window of `period` days holding this start: those within a period of it.
            let near = same_type
                .iter()
                .filter(|b| b.booker_key == key)
                .filter(|b| (b.interval.start - start).abs() < period)
                .count() as u64;
            if near >= count {
                return Verdict::Limit;
            }
        }
        Verdict::Offered
    }

    /// The free slots starting in `[from, to)`, earliest first, at most [`MAX_SLOTS`]
    /// (VTI-BKG-022).
    #[must_use]
    pub fn slots(&self, from: DateTime<Utc>, to: DateTime<Utc>, clear: &Clear) -> Vec<Interval> {
        let len = self.length();
        self.candidates(from, to)
            .into_iter()
            .filter(|t| self.judge_candidate(*t, clear) == Verdict::Offered)
            .take(MAX_SLOTS)
            .map(|t| Interval {
                start: t,
                end: t + len,
            })
            .collect()
    }
}

// ─── what is answered ────────────────────────────────────────────────────

fn stamp(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// `BookingSlot` / `BookingBusyInterval` as the wire states them.
#[must_use]
pub fn interval_wire(i: &Interval) -> Value {
    json!({ "start": stamp(i.start), "end": stamp(i.end) })
}

/// How a page is shown.
pub enum View<'a> {
    /// Its host: all of it, with its link and when busy time was last supplied.
    Host {
        link: Option<String>,
        busy_supplied_at: Option<DateTime<Utc>>,
    },
    /// A booker in `tier`: the meeting types they may book (by id), each without its place
    /// and with only their own tier's rule (VTI-BKG-030, show item 4).
    Booker { tier: Tier, may_book: &'a [String] },
}

/// `BookingPage` as `view` may see it.
#[must_use]
pub fn page_wire(page: &Page, view: &View<'_>) -> Value {
    let mut o = Map::new();
    o.insert("pageId".into(), json!(page.page_id));
    o.insert("host".into(), json!(page.host_entry));
    o.insert("title".into(), json!(page.title));
    if let Some(d) = &page.description {
        o.insert("description".into(), json!(d));
    }
    o.insert("availability".into(), page.availability.clone());
    let types: Vec<Value> = match view {
        View::Host { .. } => page.meeting_types.clone(),
        View::Booker { tier, may_book } => page
            .meeting_types
            .iter()
            .filter(|m| {
                str_of(m, "meetingTypeId").is_some_and(|id| may_book.iter().any(|x| x == id))
            })
            .map(|m| {
                let mut m = m.clone();
                if let Some(obj) = m.as_object_mut() {
                    obj.remove("place");
                    let own: Vec<Value> = obj
                        .get("tiers")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter(|r| str_of(r, "tier") == Some(tier.as_str()))
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();
                    obj.insert("tiers".into(), Value::Array(own));
                }
                m
            })
            .collect(),
    };
    o.insert("meetingTypes".into(), Value::Array(types));
    if let View::Host {
        link,
        busy_supplied_at,
    } = view
    {
        if let Some(l) = link {
            o.insert("link".into(), json!(l));
        }
        if let Some(t) = busy_supplied_at {
            o.insert("busySuppliedAt".into(), json!(stamp(*t)));
        }
    }
    o.insert("createdAt".into(), json!(stamp(page.created_at)));
    o.insert("updatedAt".into(), json!(stamp(page.updated_at)));
    Value::Object(o)
}

/// `Booking` as its booker (`host == false`) or its host sees it; `answers` the host only
/// (VTI-BKG-011).
#[must_use]
pub fn booking_wire(h: &Held, host: bool) -> Value {
    let b = &h.booking;
    let mut o = Map::new();
    o.insert("bookingId".into(), json!(b.booking_id));
    o.insert("pageId".into(), json!(b.page_id));
    o.insert("meetingTypeId".into(), json!(b.meeting_type_id));
    o.insert("eventId".into(), json!(b.event_id));
    if let Some((s, e)) = h.interval() {
        o.insert("start".into(), json!(stamp(s)));
        o.insert("end".into(), json!(stamp(e)));
    }
    o.insert("tier".into(), json!(b.tier.as_str()));
    let status = h
        .registration
        .as_ref()
        .map_or(RegStatus::Removed, |r| r.status);
    o.insert("status".into(), json!(status.as_str()));
    match (&b.booker_entry, &b.booker_did) {
        (Some(e), _) => o.insert("bookerEntryId".into(), json!(e)),
        (None, Some(d)) => o.insert("bookerDid".into(), json!(d)),
        (None, None) => None,
    };
    if host && let Some(a) = h.registration.as_ref().and_then(|r| r.answers.as_ref()) {
        o.insert("answers".into(), a.clone());
    }
    o.insert("createdAt".into(), json!(stamp(b.created_at)));
    o.insert("updatedAt".into(), json!(stamp(b.updated_at)));
    Value::Object(o)
}

// ─── the host leaves ─────────────────────────────────────────────────────

/// Cancel `h`'s event, as `vtc/events/cancel` cancels an event (VTI-BKG-003, 052): its status,
/// its reason, its `sequence`. The booker's registration is marked as `by_host` says. The caller
/// holds `community_events::WRITE_LOCK`. `false`: it was cancelled already.
///
/// # Errors
/// A store failure.
pub async fn cancel(
    ks: &KeyspaceHandle,
    h: &mut Held,
    reason: Option<String>,
    by_host: bool,
    now: DateTime<Utc>,
) -> Result<bool, AppError> {
    if h.cancelled() {
        return Ok(false);
    }
    h.event.status = Lifecycle::Cancelled;
    h.event.cancelled_at = Some(now);
    h.event.cancel_reason = reason;
    h.event.sequence += 1;
    h.event.updated_at = now;
    ce::put_event(ks, &h.event).await?;
    if let Some(r) = h.registration.as_mut()
        && r.status.is_live()
    {
        r.status = if by_host {
            RegStatus::Removed
        } else {
            RegStatus::Withdrawn
        };
        r.note = Some(if by_host {
            "The host cancelled this booking.".into()
        } else {
            "You cancelled this booking.".into()
        });
        r.event_sequence = h.event.sequence;
        r.updated_at = now;
        ce::put_registration(ks, r).await?;
    }
    h.booking.updated_at = now;
    put_booking(ks, &h.booking).await?;
    ce::kick();
    Ok(true)
}

/// Remove `page`, cancelling every booking on it that has not started; those that started or
/// ended stand (VTI-BKG-003). Its busy time goes with it (VTI-BKG-040). The caller holds
/// `community_events::WRITE_LOCK`. Returns the bookings cancelled.
///
/// # Errors
/// A store failure.
pub async fn delete_page(
    ks: &KeyspaceHandle,
    page: &Page,
    reason: Option<String>,
    now: DateTime<Utc>,
) -> Result<Vec<Held>, AppError> {
    let mut cancelled = Vec::new();
    for mut h in held_all(ks, bookings_on(ks, &page.page_id).await?).await? {
        let not_started = h.interval().is_some_and(|(s, _)| s > now);
        if not_started
            && h.event.status == Lifecycle::Published
            && cancel(ks, &mut h, reason.clone(), true, now).await?
        {
            cancelled.push(h);
        }
    }
    remove_page(ks, page).await?;
    Ok(cancelled)
}

/// A member leaves the community: every page they host goes, cancelling what was booked on it
/// and has not started (VTI-BKG-003). Returns the bookings cancelled.
///
/// # Errors
/// A store failure.
pub async fn on_departure(state: &AppState, entry_id: &str) -> Result<usize, AppError> {
    let _guard = ce::WRITE_LOCK.lock().await;
    let ks = &state.events_ks;
    let now = Utc::now();
    let mut cancelled = 0;
    for page in pages_of(ks, entry_id).await? {
        cancelled += delete_page(ks, &page, Some("The host left the community.".into()), now)
            .await?
            .len();
    }
    Ok(cancelled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn page(availability: Value, mt: Value) -> Page {
        Page {
            page_id: "bkp_AAAAAAAAAAAAAAAAAAAAAA".into(),
            host_entry: "dir_host".into(),
            host_did: "did:key:host".into(),
            title: "t".into(),
            description: None,
            availability,
            meeting_types: vec![mt],
            link_code: new_link_code(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// VTI-BKG-020: weekly windows in the page's zone, an exception overriding its date.
    #[test]
    fn vti_bkg_020_weekly_windows_and_exceptions() {
        let a = read_availability(
            &json!({
                "timeZone": "Europe/London",
                "weekly": [{ "day": "tuesday", "startTime": "14:00", "endTime": "15:00" }],
                "exceptions": [{ "date": "2026-12-08", "ranges": [] }]
            }),
            "",
        )
        .unwrap();
        // Tuesday 1 December 2026 (GMT) offers 14:00 – 15:00; Tuesday 8 December is off.
        let got = a.intervals(at("2026-11-30T00:00:00Z"), at("2026-12-10T00:00:00Z"));
        assert_eq!(
            got,
            vec![Interval {
                start: at("2026-12-01T14:00:00Z"),
                end: at("2026-12-01T15:00:00Z")
            }]
        );
        assert!(read_availability(&json!({ "timeZone": "Mars/Base", "weekly": [] }), "").is_err());
        let twice = json!({ "timeZone": "UTC", "weekly": [], "exceptions": [
            { "date": "2026-12-08", "ranges": [] }, { "date": "2026-12-08", "ranges": [] }] });
        assert!(read_availability(&twice, "").is_err());
        let backwards = json!({ "timeZone": "UTC", "weekly": [
            { "day": "monday", "startTime": "15:00", "endTime": "14:00" }] });
        assert!(read_availability(&backwards, "").is_err());
    }

    /// VTI-BKG-021, 022: notice, buffers around a booking, busy time and the daily cap.
    #[test]
    fn vti_bkg_022_slots_clear_of_bookings_events_and_busy() {
        let p = page(
            json!({ "timeZone": "UTC", "weekly": [
                { "day": "tuesday", "startTime": "09:00", "endTime": "12:00" }] }),
            json!({ "meetingTypeId": "intro", "title": "Intro", "lengthMinutes": 30,
                    "bufferAfterMinutes": 15, "dailyCap": 2,
                    "tiers": [{ "tier": "members" }] }),
        );
        let mt = &p.meeting_types[0];
        let rule = rule_for(mt, Tier::Members).unwrap();
        let now = at("2026-11-30T00:00:00Z");
        let offer = Offer::new(&p, mt, rule, Some("dir_b"), None, now).unwrap();
        let (from, to) = (at("2026-12-01T00:00:00Z"), at("2026-12-02T00:00:00Z"));
        let all = offer.slots(from, to, &Clear::default());
        assert_eq!(all.len(), 6, "09:00 – 12:00 in half hours");
        let clear = Clear {
            bookings: vec![Taken {
                booking_id: "bkg_x".into(),
                page_id: p.page_id.clone(),
                meeting_type_id: "intro".into(),
                booker_key: "dir_c".into(),
                interval: Interval {
                    start: at("2026-12-01T09:30:00Z"),
                    end: at("2026-12-01T10:00:00Z"),
                },
                before: Duration::zero(),
                after: Duration::minutes(15),
            }],
            events: Vec::new(),
            busy: vec![Interval {
                start: at("2026-12-01T11:30:00Z"),
                end: at("2026-12-01T11:45:00Z"),
            }],
        };
        let starts: Vec<String> = offer
            .slots(from, to, &clear)
            .iter()
            .map(|s| stamp(s.start))
            .collect();
        // 09:00's own 15-minute buffer after reaches 09:45, into the booking at 09:30. 10:00
        // sits in the booking's buffer after. 11:00's buffer reaches 11:45, into the busy time.
        assert_eq!(starts, vec!["2026-12-01T10:30:00Z"]);
        assert_eq!(
            offer.judge(at("2026-12-01T09:30:00Z"), &clear),
            Verdict::Taken
        );
        assert_eq!(
            offer.judge(at("2026-12-01T11:30:00Z"), &clear),
            Verdict::NotOffered
        );
        assert_eq!(
            offer.judge(at("2026-12-01T09:10:00Z"), &clear),
            Verdict::NotOffered
        );
    }

    /// VTI-CAL-061, VTI-BKG-040: merged, quarter hours, ninety days.
    #[test]
    fn vti_bkg_040_busy_intervals_are_checked() {
        let now = at("2026-11-30T00:00:00Z");
        let i = |s: &str, e: &str| Interval {
            start: at(s),
            end: at(e),
        };
        assert!(check_busy(vec![i("2026-12-01T09:00:00Z", "2026-12-01T10:00:00Z")], now).is_ok());
        assert!(check_busy(vec![i("2026-12-01T09:05:00Z", "2026-12-01T10:00:00Z")], now).is_err());
        assert!(
            check_busy(
                vec![
                    i("2026-12-01T09:00:00Z", "2026-12-01T10:00:00Z"),
                    i("2026-12-01T10:00:00Z", "2026-12-01T11:00:00Z")
                ],
                now
            )
            .is_err(),
            "touching intervals are not merged"
        );
        assert!(check_busy(vec![i("2027-03-30T09:00:00Z", "2027-03-30T10:00:00Z")], now).is_err());
    }

    /// VTI-BKG-031: membership, then a partner or relationship a known rule admits, then the
    /// link — never the booker's word.
    #[test]
    fn vti_bkg_031_most_trusted_tier_proven() {
        let p = page(
            json!({ "timeZone": "UTC", "weekly": [] }),
            json!({ "meetingTypeId": "intro", "title": "Intro", "lengthMinutes": 30, "tiers": [
                { "tier": "known", "partners": ["did:example:partner"] },
                { "tier": "guests" }] }),
        );
        assert_eq!(placement(&p, &Proven::default()), None);
        let link = Proven {
            link: true,
            ..Proven::default()
        };
        assert_eq!(placement(&p, &link), Some(Tier::Guests));
        let partner = Proven {
            partner: Some("did:example:partner".into()),
            link: true,
            ..Proven::default()
        };
        assert_eq!(placement(&p, &partner), Some(Tier::Known));
        let related = Proven {
            relationship: true,
            ..Proven::default()
        };
        assert_eq!(
            placement(&p, &related),
            None,
            "no known rule admits relationships"
        );
        assert!(needs_approval(
            rule_for(&p.meeting_types[0], Tier::Guests).unwrap(),
            Tier::Guests
        ));
        assert!(!needs_approval(
            rule_for(&p.meeting_types[0], Tier::Known).unwrap(),
            Tier::Known
        ));
    }
}
