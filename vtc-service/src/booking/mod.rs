//! Booking pages (`vtc/booking/*`, VTI-BKG-001 – 067): pages where others book time with a
//! member — "book a meeting with me" — or with a team of them.
//!
//! # A booking is an event
//!
//! Booking a slot makes an unlisted `meeting` in the community's calendar
//! ([`crate::community_events`]), with a hidden roster, whose audience is its hosts and the
//! booker only: its hosts are the page's owner (`EventRecord::created_by`) and the hosts it books
//! (`EventRecord::booking_hosts`), nobody is admitted by its `audience`, and its calendar's
//! runners do not run it (`EventRecord::booking`, VTI-BKG-050, 067). The booker is registered
//! `going`, or `pending` where their tier needs approval; each host is registered `going` too, so
//! the booking reaches every host's own agent through `vtc/events/mine/list` as it reaches the
//! booker's. Its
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
//! # Team pages
//!
//! A team page ([`Team`], VTI-BKG-060 – 067) names up to seven hosts besides its owner, each a
//! host only from their own acceptance. A `roundRobin` page offers a slot where one accepted
//! host is free — each judged by their own time ([`clear_for`]) — and books the one
//! [`round_robin_choice`] names; a `collective` page needs and books every one. A host who
//! leaves hands on their round-robin bookings or has them cancelled ([`remove_host`]).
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

pub mod notices;

use std::time::{Duration, SystemTime};

use crate::clock;
use jiff::civil::{Date as NaiveDate, Time as NaiveTime, Weekday};
use jiff::tz::TimeZone;
use std::collections::BTreeMap;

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

/// The most hosts a team page names besides its owner (VTI-BKG-060).
pub const MAX_TEAM_HOSTS: usize = 7;

/// `BookingTeamMode` (VTI-BKG-060), fixed when the page is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TeamMode {
    /// One accepted host free for the slot, chosen by the community (VTI-BKG-063).
    RoundRobin,
    /// Every accepted host at once (VTI-BKG-064).
    Collective,
}

impl TeamMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "roundRobin",
            Self::Collective => "collective",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "roundRobin" => Some(Self::RoundRobin),
            "collective" => Some(Self::Collective),
            _ => None,
        }
    }
}

/// One host of a team page other than its owner (`BookingTeamHost`). Named by the owner, a host
/// only from their own acceptance (VTI-BKG-061).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamHost {
    /// Their directory entry; their identifier is read from it when it is needed, so a rotation
    /// moves with them.
    pub entry_id: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub named_at: SystemTime,
    /// When they accepted. `None`: invited — offered nothing, read for nothing and booked for
    /// nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub accepted_at: Option<SystemTime>,
}

/// A team page's mode and its hosts besides the owner, in the order they were named
/// (`BookingTeam`, VTI-BKG-060).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Team {
    pub mode: TeamMode,
    pub hosts: Vec<TeamHost>,
}

/// What a member is to a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Owner,
    Accepted,
    Invited,
}

/// One booking page (VTI-BKG-001). Its availability and meeting types are kept as received
/// and checked ([`availability_problem`], [`meeting_types_problem`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page {
    pub page_id: String,
    /// The owner's directory entry: the member who created the page, who alone changes and
    /// deletes it, and who hosts every booking on it (VTI-BKG-060, 067).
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
    /// A team page's mode and other hosts (VTI-BKG-060). A page created without one never gains
    /// one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<Team>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
}

impl Page {
    /// The meeting type `id`, if the page offers it.
    #[must_use]
    pub fn meeting_type(&self, id: &str) -> Option<&Value> {
        self.meeting_types
            .iter()
            .find(|m| str_of(m, "meetingTypeId") == Some(id))
    }

    /// What `entry` is to the page: its owner, an accepted host, an invitee, or nothing.
    #[must_use]
    pub fn standing(&self, entry: &str) -> Option<Standing> {
        if entry == self.host_entry {
            return Some(Standing::Owner);
        }
        let h = self
            .team
            .as_ref()?
            .hosts
            .iter()
            .find(|h| h.entry_id == entry)?;
        Some(if h.accepted_at.is_some() {
            Standing::Accepted
        } else {
            Standing::Invited
        })
    }

    /// The page's hosts who may be booked, with when each accepted — the owner first, at the
    /// page's creation, then the accepted hosts in the order they accepted (VTI-BKG-061, 063).
    #[must_use]
    pub fn bookable_hosts(&self) -> Vec<(String, SystemTime)> {
        let mut out = vec![(self.host_entry.clone(), self.created_at)];
        let mut accepted: Vec<(String, SystemTime)> = self
            .team
            .iter()
            .flat_map(|t| &t.hosts)
            .filter_map(|h| h.accepted_at.map(|at| (h.entry_id.clone(), at)))
            .collect();
        accepted.sort_by_key(|(_, at)| *at);
        out.extend(accepted);
        out
    }

    /// The mode, on a team page.
    #[must_use]
    pub fn mode(&self) -> Option<TeamMode> {
        self.team.as_ref().map(|t| t.mode)
    }
}

/// One busy interval the host's agent supplied (VTI-BKG-040).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Interval {
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub start: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub end: SystemTime,
}

/// The busy time one host's agent last supplied for a page: the whole set, replacing that
/// host's last, and applied to that host alone (VTI-BKG-065).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Busy {
    pub page_id: String,
    /// The host whose time it is: absent for the owner (and on a record that predates team
    /// pages).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_entry: Option<String>,
    pub intervals: Vec<Interval>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub supplied_at: SystemTime,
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
    pub booker_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub booker_entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub booker_did: Option<String>,
    /// The hosts whose time it takes: on a round-robin page the one the community chose, on a
    /// collective page every accepted host (VTI-BKG-063, 064). Empty on a record that predates
    /// team pages: the owner.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub booked: Vec<String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
}

impl Booking {
    /// The hosts whose time it takes, given its page's owner.
    #[must_use]
    pub fn booked_hosts(&self, owner: &str) -> Vec<String> {
        if self.booked.is_empty() {
            vec![owner.to_string()]
        } else {
            self.booked.clone()
        }
    }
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
/// A team page's other hosts, invited or accepted: `bkpt:<entry>:<page>`.
fn team_page_key(entry: &str, id: &str) -> String {
    format!("bkpt:{entry}:{id}")
}
/// The owner's busy time keeps the key it had before team pages; each other host's has its own.
fn busy_key(page: &Page, host: &str) -> String {
    if host == page.host_entry {
        format!("bkbusy:{}", page.page_id)
    } else {
        format!("bkbusyh:{}:{host}", page.page_id)
    }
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
    for h in page.team.iter().flat_map(|t| &t.hosts) {
        ks.insert_raw(team_page_key(&h.entry_id, &page.page_id), Vec::new())
            .await?;
    }
    ks.insert(page_key(&page.page_id), page).await
}

/// Take `entry` off a team page's index, and discard the busy time their agent supplied for it
/// (VTI-BKG-066). The page itself is stored by the caller.
///
/// # Errors
/// A store failure.
pub async fn unindex_host(ks: &KeyspaceHandle, page: &Page, entry: &str) -> Result<(), AppError> {
    ks.remove(busy_key(page, entry)).await?;
    ks.remove(team_page_key(entry, &page.page_id)).await
}

/// Remove a page, its indexes and every host's busy time; its bookings stay as the record of
/// what was booked.
///
/// # Errors
/// A store failure.
pub async fn remove_page(ks: &KeyspaceHandle, page: &Page) -> Result<(), AppError> {
    ks.remove(busy_key(page, &page.host_entry)).await?;
    for h in page.team.iter().flat_map(|t| &t.hosts) {
        unindex_host(ks, page, &h.entry_id).await?;
    }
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

/// The pages `entry` owns.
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

/// The team pages that name `entry` besides their owner, invited or accepted.
///
/// # Errors
/// A store failure.
pub async fn team_pages_of(ks: &KeyspaceHandle, entry: &str) -> Result<Vec<Page>, AppError> {
    let mut out = Vec::new();
    for id in ids_under(ks, &format!("bkpt:{entry}:")).await? {
        if let Some(p) = get_page(ks, &id).await?
            && p.standing(entry).is_some()
        {
            out.push(p);
        }
    }
    Ok(out)
}

/// The pages `entry` hosts: those they own and those they accepted to host (VTI-BKG-062).
///
/// # Errors
/// A store failure.
pub async fn pages_hosted_by(ks: &KeyspaceHandle, entry: &str) -> Result<Vec<Page>, AppError> {
    let mut out = pages_of(ks, entry).await?;
    out.extend(
        team_pages_of(ks, entry)
            .await?
            .into_iter()
            .filter(|p| p.standing(entry) == Some(Standing::Accepted)),
    );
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
    ks.insert_raw(booker_booking_key(&b.booker_id, &b.booking_id), Vec::new())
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

/// The busy time `host`'s agent last supplied for `page`.
///
/// # Errors
/// A store failure.
pub async fn get_busy(
    ks: &KeyspaceHandle,
    page: &Page,
    host: &str,
) -> Result<Option<Busy>, AppError> {
    ks.get(busy_key(page, host)).await
}

/// Replace one host's busy time for `page`, leaving every other host's as it was; an empty set
/// withdraws it (VTI-CAL-060, VTI-BKG-040, 065).
///
/// # Errors
/// A store failure.
pub async fn put_busy(ks: &KeyspaceHandle, page: &Page, busy: &Busy) -> Result<(), AppError> {
    let host = busy.host_entry.as_deref().unwrap_or(&page.host_entry);
    ks.insert(busy_key(page, host), busy).await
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
    pub fn interval(&self) -> Option<(SystemTime, SystemTime)> {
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

/// Decline the guest's pending booking `booking_id`, displaced by a member's booking of its slot
/// (VTI-BKG-051): its registration becomes `declined`, telling the guest only that the slot is
/// no longer available (VTI-BKG-041). `None` where it is gone or no longer pending. The caller
/// holds the events write lock.
///
/// # Errors
/// A store failure.
pub async fn decline_displaced(
    ks: &KeyspaceHandle,
    booking_id: &str,
    now: SystemTime,
) -> Result<Option<Held>, AppError> {
    let Some(b) = get_booking(ks, booking_id).await? else {
        return Ok(None);
    };
    let Some(mut h) = held(ks, b).await? else {
        return Ok(None);
    };
    let Some(reg) = h.registration.as_mut() else {
        return Ok(None);
    };
    if h.booking.tier != Tier::Guests || reg.status != RegStatus::Pending {
        return Ok(None);
    }
    reg.status = RegStatus::Declined;
    reg.note = Some(SLOT_NO_LONGER_AVAILABLE.to_string());
    reg.event_sequence = h.event.sequence;
    reg.updated_at = now;
    ce::put_registration(ks, reg).await?;
    Ok(Some(h))
}

/// `b` with its event and its booker's registration. `None` where its event is gone.
///
/// # Errors
/// A store failure.
pub async fn held(ks: &KeyspaceHandle, b: Booking) -> Result<Option<Held>, AppError> {
    let Some(event) = ce::get_event(ks, &b.event_id).await? else {
        return Ok(None);
    };
    let registration = ce::get_registration(ks, &b.event_id, &b.booker_id).await?;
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
    clock::parse_hm(s)
}

fn weekday(s: &str) -> Option<Weekday> {
    use Weekday::*;
    Some(match s {
        "monday" => Monday,
        "tuesday" => Tuesday,
        "wednesday" => Wednesday,
        "thursday" => Thursday,
        "friday" => Friday,
        "saturday" => Saturday,
        "sunday" => Sunday,
        _ => return None,
    })
}

/// A `BookingAvailability`, read for computing with.
#[derive(Debug, Clone)]
pub struct Availability {
    pub tz: TimeZone,
    weekly: Vec<(Weekday, NaiveTime, NaiveTime)>,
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
    let tz = clock::zone(zone).ok_or_else(|| {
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
            .and_then(clock::parse_date)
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
pub fn check_busy(mut intervals: Vec<Interval>, now: SystemTime) -> Result<Vec<Interval>, String> {
    let quarter = |t: SystemTime| clock::unix_secs(t) % 900 == 0 && clock::whole_seconds(t) == t;
    let horizon = now + clock::days(BUSY_HORIZON_DAYS);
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
fn instant(tz: &TimeZone, date: NaiveDate, t: NaiveTime) -> Option<SystemTime> {
    clock::resolve_local(tz, date.to_datetime(t))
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
    pub fn intervals(&self, from: SystemTime, to: SystemTime) -> Vec<Interval> {
        let (Some(first), Some(last)) = (
            clock::add_days(clock::day_in(from, &self.tz), -1),
            clock::add_days(clock::day_in(to, &self.tz), 1),
        ) else {
            return Vec::new();
        };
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
            let Some(next) = clock::add_days(d, 1) else {
                break;
            };
            d = next;
        }
        merge(out)
    }
}

pub(crate) fn merge(mut v: Vec<Interval>) -> Vec<Interval> {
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

pub(crate) fn intersect(a: &[Interval], b: &[Interval]) -> Vec<Interval> {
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

pub(crate) fn overlaps(a: &Interval, b: &Interval) -> bool {
    a.start < b.end && b.start < a.end
}

/// Whether a slot (`slot`, and `padded` by its own buffers) collides with booking `b`, or the
/// buffers kept around `b`.
fn collides(slot: &Interval, padded: &Interval, b: &Taken) -> bool {
    let theirs = Interval {
        start: b.interval.start - b.before,
        end: b.interval.end + b.after,
    };
    overlaps(padded, &b.interval) || overlaps(slot, &theirs)
}

/// The most pending bookings one booker holds on one page (VTI-BKG-051): a booker waiting on
/// the host does not hold more of the host's time than this.
pub const MAX_PENDING_PER_BOOKER: usize = 3;

/// The most pending bookings in the `guests` tier one page holds (VTI-BKG-051): parties the
/// community does not know cannot fill a host's week with requests.
pub const MAX_GUEST_PENDING_PER_PAGE: usize = 10;

/// The note a guest's pending booking carries when a member's booking displaces it: that the
/// slot is no longer available, and nothing of why (VTI-BKG-051, 041).
pub const SLOT_NO_LONGER_AVAILABLE: &str = "The slot is no longer available.";

/// A booking already on the host's pages, as it bears on a new slot.
#[derive(Debug, Clone)]
pub struct Taken {
    pub booking_id: String,
    pub page_id: String,
    pub meeting_type_id: String,
    pub booker_id: String,
    pub interval: Interval,
    /// Its own buffers, kept free around it.
    pub before: Duration,
    pub after: Duration,
    /// A `pending` booking in the `guests` tier: it holds its slot against every booker but one
    /// in the `members` tier, to whom it yields (VTI-BKG-051, 022).
    pub yields_to_members: bool,
}

/// Everything a slot must be clear of for one host, gathered by the caller (VTI-BKG-022, 062).
#[derive(Debug, Clone, Default)]
pub struct Clear {
    /// Live bookings that take this host's time, on every page they host in the community.
    pub bookings: Vec<Taken>,
    /// Live bookings on this page, whoever hosts them: what its daily cap and a booker's limit
    /// count.
    pub on_page: Vec<Taken>,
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
    pub booker_id: Option<&'a str>,
    pub moving: Option<&'a str>,
    pub now: SystemTime,
    /// The booker is in the `members` tier: a guest's pending booking does not hold a slot
    /// against them (VTI-BKG-051). Set with [`Offer::for_tier`].
    pub members_booker: bool,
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
        booker_id: Option<&'a str>,
        moving: Option<&'a str>,
        now: SystemTime,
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
            booker_id,
            moving,
            now,
            members_booker: false,
        })
    }

    /// The same offer, judged for a booker in `tier` (VTI-BKG-051, 022).
    #[must_use]
    pub fn for_tier(mut self, tier: Tier) -> Self {
        self.members_booker = tier == Tier::Members;
        self
    }

    /// Whether `b` holds its time against this booker: every live booking but a guest's
    /// pending one, against a booker in the `members` tier (VTI-BKG-051).
    #[must_use]
    pub fn held_against(&self, b: &Taken) -> bool {
        !(self.members_booker && b.yields_to_members)
    }

    /// The guests' pending bookings in `clear` a booking of `start` by this booker would
    /// displace: those it yields to and would otherwise collide with (VTI-BKG-051).
    #[must_use]
    pub fn displaced<'c>(&self, start: SystemTime, clear: &'c Clear) -> Vec<&'c Taken> {
        if !self.members_booker {
            return Vec::new();
        }
        let (slot, padded) = self.slot_at(start);
        clear
            .bookings
            .iter()
            .filter(|b| b.yields_to_members && Some(b.booking_id.as_str()) != self.moving)
            .filter(|b| collides(&slot, &padded, b))
            .collect()
    }

    /// `[start, start + length)` and the same widened by the meeting's own buffers.
    fn slot_at(&self, start: SystemTime) -> (Interval, Interval) {
        let slot = Interval {
            start,
            end: start + self.length(),
        };
        let (before, after) = self.buffers();
        let padded = Interval {
            start: start - before,
            end: slot.end + after,
        };
        (slot, padded)
    }

    fn length(&self) -> Duration {
        clock::minutes(u64_of(self.meeting_type, "lengthMinutes").unwrap_or(30) as i64)
    }

    fn buffers(&self) -> (Duration, Duration) {
        (
            clock::minutes(u64_of(self.meeting_type, "bufferBeforeMinutes").unwrap_or(0) as i64),
            clock::minutes(u64_of(self.meeting_type, "bufferAfterMinutes").unwrap_or(0) as i64),
        )
    }

    fn earliest(&self) -> SystemTime {
        self.now + clock::minutes(notice_minutes(self.meeting_type, self.rule))
    }

    fn horizon(&self) -> SystemTime {
        let days =
            u64_of(self.meeting_type, "horizonDays").map_or(DEFAULT_HORIZON_DAYS, |d| d as i64);
        self.now + clock::days(days)
    }

    /// The candidate starts in `[from, to)` that fit the availability (the tier's within the
    /// page's), the notice and the horizon, stepping by the meeting's length from each window's
    /// start.
    fn candidates(&self, from: SystemTime, to: SystemTime) -> Vec<SystemTime> {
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
    pub fn judge(&self, start: SystemTime, clear: &Clear) -> Verdict {
        if !self
            .candidates(start, start + clock::seconds(1))
            .contains(&start)
        {
            return Verdict::NotOffered;
        }
        self.judge_candidate(start, clear)
    }

    fn judge_candidate(&self, start: SystemTime, clear: &Clear) -> Verdict {
        let (slot, padded) = self.slot_at(start);
        if clear
            .events
            .iter()
            .chain(clear.busy.iter())
            .any(|b| overlaps(&padded, b))
        {
            return Verdict::NotOffered;
        }
        let not_moving = |b: &&Taken| Some(b.booking_id.as_str()) != self.moving;
        let holds = |b: &&Taken| self.held_against(b);
        for b in clear.bookings.iter().filter(not_moving).filter(holds) {
            if collides(&slot, &padded, b) {
                return Verdict::Taken;
            }
        }
        let mt_id = str_of(self.meeting_type, "meetingTypeId").unwrap_or_default();
        let same_type: Vec<&Taken> = clear
            .on_page
            .iter()
            .filter(not_moving)
            .filter(holds)
            .filter(|b| b.page_id == self.page.page_id && b.meeting_type_id == mt_id)
            .collect();
        if let Some(cap) = u64_of(self.meeting_type, "dailyCap") {
            let tz = &self.page_availability.tz;
            let day = clock::day_in(start, tz);
            let that_day = same_type
                .iter()
                .filter(|b| clock::day_in(b.interval.start, tz) == day)
                .count() as u64;
            if that_day >= cap {
                return Verdict::Limit;
            }
        }
        if let (Some(limit), Some(key)) = (self.rule.get("bookerLimit"), self.booker_id) {
            let count = u64_of(limit, "count").unwrap_or(u64::MAX);
            let period = clock::days(u64_of(limit, "periodDays").unwrap_or(1) as i64);
            // Every window of `period` days holding this start: those within a period of it.
            let near = same_type
                .iter()
                .filter(|b| b.booker_id == key)
                .filter(|b| clock::abs_diff(b.interval.start, start) < period)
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
    pub fn slots(&self, from: SystemTime, to: SystemTime, clear: &Clear) -> Vec<Interval> {
        let team = [Clearing {
            entry: String::new(),
            clear: clear.clone(),
        }];
        self.team_slots(from, to, &team, TeamMode::Collective)
    }

    /// Judge one start for a page's bookable hosts, each with what their own time must be clear
    /// of (VTI-BKG-062): a round-robin slot is offered where at least one host is free, a
    /// collective one only where every host is. Answers the verdict and the hosts free for it.
    #[must_use]
    pub fn team_judge(
        &self,
        start: SystemTime,
        hosts: &[Clearing],
        mode: TeamMode,
    ) -> (Verdict, Vec<String>) {
        if !self
            .candidates(start, start + clock::seconds(1))
            .contains(&start)
        {
            return (Verdict::NotOffered, Vec::new());
        }
        self.team_judge_candidate(start, hosts, mode)
    }

    fn team_judge_candidate(
        &self,
        start: SystemTime,
        hosts: &[Clearing],
        mode: TeamMode,
    ) -> (Verdict, Vec<String>) {
        let verdicts: Vec<(Verdict, &str)> = hosts
            .iter()
            .map(|h| (self.judge_candidate(start, &h.clear), h.entry.as_str()))
            .collect();
        let free: Vec<String> = verdicts
            .iter()
            .filter(|(v, _)| *v == Verdict::Offered)
            .map(|(_, e)| (*e).to_string())
            .collect();
        let all_free = !hosts.is_empty() && free.len() == hosts.len();
        let enough = match mode {
            TeamMode::RoundRobin => !free.is_empty(),
            TeamMode::Collective => all_free,
        };
        if enough {
            return (Verdict::Offered, free);
        }
        // The page's own limits bind every host alike; then a booking in the way; else nothing.
        let any = |want: Verdict| verdicts.iter().any(|(v, _)| *v == want);
        let verdict = if any(Verdict::Limit) {
            Verdict::Limit
        } else if any(Verdict::Taken) {
            Verdict::Taken
        } else {
            Verdict::NotOffered
        };
        (verdict, Vec::new())
    }

    /// [`Offer::slots`] for a page's bookable hosts (VTI-BKG-062).
    #[must_use]
    pub fn team_slots(
        &self,
        from: SystemTime,
        to: SystemTime,
        hosts: &[Clearing],
        mode: TeamMode,
    ) -> Vec<Interval> {
        let len = self.length();
        self.candidates(from, to)
            .into_iter()
            .filter(|t| self.team_judge_candidate(*t, hosts, mode).0 == Verdict::Offered)
            .take(MAX_SLOTS)
            .map(|t| Interval {
                start: t,
                end: t + len,
            })
            .collect()
    }
}

/// One bookable host of a page, with what their time must be clear of.
#[derive(Debug, Clone)]
pub struct Clearing {
    pub entry: String,
    pub clear: Clear,
}

/// The round-robin host for a booking (VTI-BKG-063): of the hosts free for the slot, the one with
/// the fewest bookings on the page that have not started, and of those the one who accepted
/// first, the owner before every other host. `free` names the free hosts; `hosts` gives each
/// one's acceptance, owner first (`Page::bookable_hosts`); `upcoming` counts each host's
/// bookings on the page not yet started.
#[must_use]
pub fn round_robin_choice(
    free: &[String],
    hosts: &[(String, SystemTime)],
    upcoming: &BTreeMap<String, usize>,
) -> Option<String> {
    hosts
        .iter()
        .enumerate()
        .filter(|(_, (e, _))| free.contains(e))
        .min_by_key(|(i, (e, at))| {
            (
                upcoming.get(e).copied().unwrap_or(0),
                // The owner (index 0) before every other host, whatever the clock says.
                *i != 0,
                *at,
                *i,
            )
        })
        .map(|(_, (e, _))| e.clone())
}

// ─── what is answered ────────────────────────────────────────────────────

fn stamp(t: SystemTime) -> String {
    clock::secs(t)
}

/// `BookingSlot` / `BookingBusyInterval` as the wire states them.
#[must_use]
pub fn interval_wire(i: &Interval) -> Value {
    json!({ "start": stamp(i.start), "end": stamp(i.end) })
}

/// How a page is shown.
pub enum View<'a> {
    /// Its hosts — owner, accepted and invited (VTI-BKG-060): all of it, with its link, when the
    /// owner's agent last supplied busy time, and every other host with their state and when
    /// their agent last supplied theirs.
    Host {
        link: Option<String>,
        busy_supplied_at: Option<SystemTime>,
        team_busy: BTreeMap<String, SystemTime>,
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
    if let Some(team) = &page.team {
        o.insert("team".into(), team_wire(team, view));
    }
    if let View::Host {
        link,
        busy_supplied_at,
        ..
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

/// `BookingTeam` as `view` may see it (VTI-BKG-060, 064): the hosts every host and their state;
/// a booker the mode and, on a collective page, the accepted hosts — never an invitee, and never
/// which host a round-robin page will book (VTI-BKG-063).
fn team_wire(team: &Team, view: &View<'_>) -> Value {
    let hosts: Vec<Value> = match view {
        View::Host { team_busy, .. } => team
            .hosts
            .iter()
            .map(|h| {
                let mut o = Map::new();
                o.insert("entryId".into(), json!(h.entry_id));
                o.insert(
                    "state".into(),
                    json!(if h.accepted_at.is_some() {
                        "accepted"
                    } else {
                        "invited"
                    }),
                );
                if let Some(at) = h.accepted_at {
                    o.insert("acceptedAt".into(), json!(stamp(at)));
                }
                if let Some(at) = team_busy.get(&h.entry_id) {
                    o.insert("busySuppliedAt".into(), json!(stamp(*at)));
                }
                Value::Object(o)
            })
            .collect(),
        View::Booker { .. } if team.mode == TeamMode::Collective => team
            .hosts
            .iter()
            .filter(|h| h.accepted_at.is_some())
            .map(|h| json!({ "entryId": h.entry_id, "state": "accepted" }))
            .collect(),
        View::Booker { .. } => Vec::new(),
    };
    json!({ "mode": team.mode.as_str(), "hosts": hosts })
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

// ─── what a host's time must be clear of ─────────────────────────────────

fn taken_of(page: &Page, h: &Held) -> Option<Taken> {
    let (start, end) = h.interval()?;
    let mins = |k: &str| {
        page.meeting_type(&h.booking.meeting_type_id)
            .and_then(|m| m.get(k))
            .and_then(Value::as_u64)
            .unwrap_or(0) as i64
    };
    Some(Taken {
        booking_id: h.booking.booking_id.clone(),
        page_id: h.booking.page_id.clone(),
        meeting_type_id: h.booking.meeting_type_id.clone(),
        booker_id: h.booking.booker_id.clone(),
        interval: Interval { start, end },
        before: clock::minutes(mins("bufferBeforeMinutes")),
        after: clock::minutes(mins("bufferAfterMinutes")),
        yields_to_members: h.booking.tier == Tier::Guests
            && h.registration
                .as_ref()
                .is_some_and(|r| r.status == RegStatus::Pending),
    })
}

/// The identifier `entry` is a member by now, read from their directory entry.
async fn did_of(state: &AppState, entry: &str) -> Result<Option<String>, AppError> {
    Ok(crate::directory::read::subject_by_entry(state, entry)
        .await?
        .map(|s| s.card.did))
}

/// Everything a slot of `page` must be clear of for `host` (VTI-BKG-022, 062): the live bookings
/// that take their time on every page they host here, with their buffers; their events here —
/// those they host and those they are going to; and the busy time their own agent supplied for
/// `page`. The page's live bookings, whoever hosts them, are what its limits count.
///
/// # Errors
/// A store failure.
pub async fn clear_for(state: &AppState, page: &Page, host: &str) -> Result<Clear, AppError> {
    let ks = &state.events_ks;
    let mut clear = Clear::default();
    for p in pages_hosted_by(ks, host).await? {
        for h in held_all(ks, bookings_on(ks, &p.page_id).await?).await? {
            if !h.live() {
                continue;
            }
            let Some(t) = taken_of(&p, &h) else {
                continue;
            };
            if p.page_id == page.page_id {
                clear.on_page.push(t.clone());
            }
            if h.booking
                .booked_hosts(&p.host_entry)
                .iter()
                .any(|e| e == host)
            {
                clear.bookings.push(t);
            }
        }
    }
    if !pages_hosted_by(ks, host)
        .await?
        .iter()
        .any(|p| p.page_id == page.page_id)
    {
        // A host not yet on the page still counts toward its limits.
        for h in held_all(ks, bookings_on(ks, &page.page_id).await?).await? {
            if h.live()
                && let Some(t) = taken_of(page, &h)
            {
                clear.on_page.push(t);
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    let add = |ev: &EventRecord, occurrence: Option<&str>, clear: &mut Clear| {
        if ev.is_booking() || ev.status != Lifecycle::Published {
            return;
        }
        if ev.recurrence.is_some() {
            for o in ce::series::all(ev).unwrap_or_default() {
                if !o.cancelled && occurrence.is_none_or(|x| x == o.original) {
                    clear.events.push(Interval {
                        start: o.start,
                        end: o.end,
                    });
                }
            }
        } else if let Ok((start, end)) = ev.interval() {
            clear.events.push(Interval { start, end });
        }
    };
    for reg in ce::registrations_by(ks, host).await? {
        if !matches!(
            reg.status,
            RegStatus::Going | RegStatus::Maybe | RegStatus::Pending
        ) {
            continue;
        }
        if let Some(ev) = ce::get_event(ks, &reg.event_id).await? {
            seen.insert(ev.event_id.clone());
            add(&ev, reg.occurrence.as_deref(), &mut clear);
        }
    }
    let did = if host == page.host_entry {
        Some(page.host_did.clone())
    } else {
        did_of(state, host).await?
    };
    if let Some(did) = did
        && let Some(entry) = crate::acl::get_acl_entry(&state.acl_ks, &did).await?
    {
        for g in &entry.resource_grants {
            if let Some(id) = crate::acl::appointment::Kind::EventHost.of(g)
                && seen.insert(id.to_string())
                && let Some(ev) = ce::get_event(ks, id).await?
            {
                add(&ev, None, &mut clear);
            }
        }
    }
    if let Some(b) = get_busy(ks, page, host).await? {
        clear.busy = b.intervals;
    }
    Ok(clear)
}

/// Each bookable host of `page` — the owner and the accepted hosts, owner first — with what
/// their time must be clear of (VTI-BKG-062). Never an invitee (VTI-BKG-061).
///
/// # Errors
/// A store failure.
pub async fn clearings(state: &AppState, page: &Page) -> Result<Vec<Clearing>, AppError> {
    let mut out = Vec::new();
    for (entry, _) in page.bookable_hosts() {
        let clear = clear_for(state, page, &entry).await?;
        out.push(Clearing { entry, clear });
    }
    Ok(out)
}

/// How a page books: its mode, or — on a page that is not a team page — its one host.
#[must_use]
pub fn mode_of(page: &Page) -> TeamMode {
    page.mode().unwrap_or(TeamMode::Collective)
}

/// Each host's live bookings on `page` that have not started (VTI-BKG-063).
///
/// # Errors
/// A store failure.
pub async fn upcoming_by_host(
    ks: &KeyspaceHandle,
    page: &Page,
    now: SystemTime,
) -> Result<BTreeMap<String, usize>, AppError> {
    let mut out = BTreeMap::new();
    for h in held_all(ks, bookings_on(ks, &page.page_id).await?).await? {
        if h.live() && h.interval().is_some_and(|(s, _)| s > now) {
            for e in h.booking.booked_hosts(&page.host_entry) {
                *out.entry(e).or_insert(0) += 1;
            }
        }
    }
    Ok(out)
}

/// The hosts a booking at `start` books (VTI-BKG-063, 064): on a round-robin page the host
/// [`round_robin_choice`] names among `free`, keeping `keep` where they are free; on a collective
/// page, or one that is not a team page, every bookable host.
#[must_use]
pub fn hosts_to_book(
    page: &Page,
    free: &[String],
    upcoming: &BTreeMap<String, usize>,
    keep: Option<&str>,
) -> Vec<String> {
    match page.mode() {
        Some(TeamMode::RoundRobin) => {
            if let Some(k) = keep
                && free.iter().any(|f| f == k)
            {
                return vec![k.to_string()];
            }
            round_robin_choice(free, &page.bookable_hosts(), upcoming)
                .into_iter()
                .collect()
        }
        _ => free.to_vec(),
    }
}

/// A host's own registration on a booking, `going`, so the booking reaches their agent as it
/// reaches the booker's (VTI-BKG-050). `None` where they hold one already.
///
/// # Errors
/// A store failure.
pub async fn add_host_registration(
    ks: &KeyspaceHandle,
    ev: &EventRecord,
    entry: &str,
    now: SystemTime,
) -> Result<(), AppError> {
    if let Some(mut r) = ce::get_registration(ks, &ev.event_id, entry).await? {
        if r.status != RegStatus::Going {
            r.status = RegStatus::Going;
            r.note = None;
            r.event_sequence = ev.sequence;
            r.updated_at = now;
            ce::put_registration(ks, &r).await?;
        }
        return Ok(());
    }
    ce::put_registration(ks, &host_registration(ev, entry, now)).await
}

/// A host's registration on a booking: `going`, hidden, answering nothing.
#[must_use]
pub fn host_registration(ev: &EventRecord, entry: &str, now: SystemTime) -> Registration {
    Registration {
        registration_id: ce::new_registration_id(),
        event_id: ev.event_id.clone(),
        entry_id: entry.to_string(),
        guest: false,
        registrant_did: None,
        persona: false,
        checked_in: None,
        ticket: None,
        ticket_slot: None,
        occurrence: None,
        occurrence_check_ins: Default::default(),
        status: RegStatus::Going,
        guests: 0,
        answers: None,
        code_of_conduct_acknowledged: None,
        waitlisted_at: None,
        roster: ce::Roster::Hidden,
        event_sequence: ev.sequence,
        note: None,
        created_at: now,
        updated_at: now,
    }
}

/// Mark a host who no longer hosts a booking removed from it, so it leaves their calendar.
async fn drop_host_registration(
    ks: &KeyspaceHandle,
    ev: &EventRecord,
    entry: &str,
    now: SystemTime,
) -> Result<(), AppError> {
    if let Some(mut r) = ce::get_registration(ks, &ev.event_id, entry).await?
        && r.status.is_live()
    {
        r.status = RegStatus::Removed;
        r.note = Some("You no longer host this booking.".into());
        r.event_sequence = ev.sequence;
        r.updated_at = now;
        ce::put_registration(ks, &r).await?;
    }
    Ok(())
}

/// Book `hosts` on `h`: its event names them (the owner as `created_by`, the rest as
/// `booking_hosts`), each holds a `going` registration, and each host it no longer books has
/// theirs marked removed (VTI-BKG-067). The caller raises the `sequence` and stores the event
/// first; this stores the booking.
///
/// # Errors
/// A store failure.
pub async fn set_booked(
    ks: &KeyspaceHandle,
    page: &Page,
    h: &mut Held,
    hosts: Vec<String>,
    now: SystemTime,
) -> Result<(), AppError> {
    let before = h.booking.booked_hosts(&page.host_entry);
    for e in &before {
        if *e != page.host_entry && !hosts.contains(e) {
            drop_host_registration(ks, &h.event, e, now).await?;
        }
    }
    for e in &hosts {
        add_host_registration(ks, &h.event, e, now).await?;
    }
    // The owner hosts every booking on the page, booked or not (VTI-BKG-067).
    add_host_registration(ks, &h.event, &page.host_entry, now).await?;
    h.booking.booked = hosts;
    h.booking.updated_at = now;
    put_booking(ks, &h.booking).await
}

/// What taking a host off a team page did to its bookings (VTI-BKG-066).
#[derive(Debug, Clone, Default)]
pub struct Departed {
    pub reassigned: Vec<Held>,
    pub cancelled: Vec<Held>,
    pub changed: Vec<Held>,
}

/// Take `entry` off `page` (VTI-BKG-066): discard the busy time their agent supplied for it and,
/// for each live booking with them that has not started, move a round-robin booking to another
/// accepted host free for its slot — keeping its event and raising its `sequence` — or cancel it
/// where none is free, and take them off a collective booking's hosts, raising its `sequence`.
/// The page is stored without them. The caller holds `community_events::WRITE_LOCK`; `page` is
/// the page as stored, still naming them. `None`: they were not on it.
///
/// # Errors
/// A store failure.
pub async fn remove_host(
    state: &AppState,
    page: &mut Page,
    entry: &str,
    now: SystemTime,
) -> Result<Option<Departed>, AppError> {
    let ks = &state.events_ks;
    let Some(team) = page.team.as_mut() else {
        return Ok(None);
    };
    let Some(at) = team.hosts.iter().position(|h| h.entry_id == entry) else {
        return Ok(None);
    };
    team.hosts.remove(at);
    page.updated_at = now;
    put_page(ks, page).await?;
    unindex_host(ks, page, entry).await?;
    let mut out = Departed::default();
    let bookings = held_all(ks, bookings_on(ks, &page.page_id).await?).await?;
    for mut h in bookings {
        let not_started = h.interval().is_some_and(|(s, _)| s > now);
        let booked = h.booking.booked_hosts(&page.host_entry);
        if !not_started || !h.live() || !booked.iter().any(|e| e == entry) {
            continue;
        }
        let rest: Vec<String> = booked.into_iter().filter(|e| e != entry).collect();
        match page.mode() {
            Some(TeamMode::RoundRobin) => {
                let Some((start, _)) = h.interval() else {
                    continue;
                };
                let next = match reassignment(state, page, &h, start, now).await? {
                    Some(n) => n,
                    None => {
                        if cancel(
                            ks,
                            &mut h,
                            Some("No other host of the page is free for this booking.".into()),
                            true,
                            now,
                        )
                        .await?
                        {
                            drop_host_registration(ks, &h.event, entry, now).await?;
                            out.cancelled.push(h);
                        }
                        continue;
                    }
                };
                h.event.booking_hosts = event_hosts(page, std::slice::from_ref(&next));
                h.event.sequence += 1;
                h.event.updated_at = now;
                ce::put_event(ks, &h.event).await?;
                set_booked(ks, page, &mut h, vec![next], now).await?;
                sync_booker(ks, &mut h, now).await?;
                out.reassigned.push(h);
            }
            _ => {
                h.event.booking_hosts = event_hosts(page, &rest);
                h.event.sequence += 1;
                h.event.updated_at = now;
                ce::put_event(ks, &h.event).await?;
                set_booked(ks, page, &mut h, rest, now).await?;
                sync_booker(ks, &mut h, now).await?;
                out.changed.push(h);
            }
        }
    }
    ce::kick();
    Ok(Some(out))
}

/// The booker's registration follows its event's `sequence`.
async fn sync_booker(ks: &KeyspaceHandle, h: &mut Held, now: SystemTime) -> Result<(), AppError> {
    if let Some(r) = h.registration.as_mut() {
        r.event_sequence = h.event.sequence;
        r.updated_at = now;
        ce::put_registration(ks, r).await?;
    }
    Ok(())
}

/// A booking's event's hosts besides the page's owner.
#[must_use]
pub fn event_hosts(page: &Page, booked: &[String]) -> Vec<String> {
    booked
        .iter()
        .filter(|e| **e != page.host_entry)
        .cloned()
        .collect()
}

/// Another accepted host of a round-robin `page` free for `h`'s slot, chosen as
/// [`round_robin_choice`] chooses (VTI-BKG-066, 063).
async fn reassignment(
    state: &AppState,
    page: &Page,
    h: &Held,
    start: SystemTime,
    now: SystemTime,
) -> Result<Option<String>, AppError> {
    let Some(mt) = page.meeting_type(&h.booking.meeting_type_id) else {
        return Ok(None);
    };
    let Some(rule) = rule_for(mt, h.booking.tier) else {
        return Ok(None);
    };
    // A host's own notice and horizon no longer bind a booking already made: judge it as of
    // the moment it was made, so only being free decides.
    let then = h.booking.created_at.min(now);
    let Ok(offer) = Offer::new(page, mt, rule, None, Some(&h.booking.booking_id), then) else {
        return Ok(None);
    };
    let mut free = Vec::new();
    for c in clearings(state, page).await? {
        if offer.judge_candidate(start, &c.clear) == Verdict::Offered {
            free.push(c.entry);
        }
    }
    let upcoming = upcoming_by_host(&state.events_ks, page, now).await?;
    Ok(round_robin_choice(&free, &page.bookable_hosts(), &upcoming))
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
    now: SystemTime,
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
    now: SystemTime,
) -> Result<Vec<Held>, AppError> {
    // VTI-BKG-068: each invitee who had not accepted has their notification withdrawn.
    notices::withdraw_page(ks, page).await?;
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

/// A member leaves the community: every page they own goes, cancelling what was booked on it
/// and has not started (VTI-BKG-003); and they leave every team page that names them, as a host
/// who leaves does (VTI-BKG-061, 066). Returns the bookings cancelled.
///
/// # Errors
/// A store failure.
pub async fn on_departure(state: &AppState, entry_id: &str) -> Result<usize, AppError> {
    let _guard = ce::WRITE_LOCK.lock().await;
    let ks = &state.events_ks;
    let now = SystemTime::now();
    let mut cancelled = 0;
    for page in pages_of(ks, entry_id).await? {
        cancelled += delete_page(ks, &page, Some("The host left the community.".into()), now)
            .await?
            .len();
    }
    for mut page in team_pages_of(ks, entry_id).await? {
        // VTI-BKG-068: no longer an active member before accepting — withdrawn.
        if page.standing(entry_id) == Some(Standing::Invited) {
            notices::withdraw(ks, &page.page_id, entry_id).await?;
        }
        if let Some(d) = remove_host(state, &mut page, entry_id, now).await? {
            cancelled += d.cancelled.len();
        }
    }
    Ok(cancelled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> SystemTime {
        affinidi_time::parse_rfc3339(s).unwrap()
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
            team: None,
            created_at: SystemTime::now(),
            updated_at: SystemTime::now(),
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
        let taken = Taken {
            booking_id: "bkg_x".into(),
            page_id: p.page_id.clone(),
            meeting_type_id: "intro".into(),
            booker_id: "dir_c".into(),
            interval: Interval {
                start: at("2026-12-01T09:30:00Z"),
                end: at("2026-12-01T10:00:00Z"),
            },
            before: Duration::ZERO,
            after: clock::minutes(15),
            yields_to_members: false,
        };
        let clear = Clear {
            bookings: vec![taken.clone()],
            on_page: vec![taken],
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

    /// VTI-BKG-062: a round-robin slot is offered where one host is free, a collective slot
    /// only where every host is; each host is judged by their own time alone.
    #[test]
    fn vti_bkg_062_each_host_free_by_their_own_time() {
        let p = page(
            json!({ "timeZone": "UTC", "weekly": [
                { "day": "tuesday", "startTime": "09:00", "endTime": "10:00" }] }),
            json!({ "meetingTypeId": "intro", "title": "Intro", "lengthMinutes": 30,
                    "tiers": [{ "tier": "members" }] }),
        );
        let mt = &p.meeting_types[0];
        let rule = rule_for(mt, Tier::Members).unwrap();
        let offer = Offer::new(&p, mt, rule, None, None, at("2026-11-30T00:00:00Z")).unwrap();
        let busy_nine = Clear {
            busy: vec![Interval {
                start: at("2026-12-01T09:00:00Z"),
                end: at("2026-12-01T09:30:00Z"),
            }],
            ..Clear::default()
        };
        let hosts = [
            Clearing {
                entry: "dir_owner".into(),
                clear: busy_nine,
            },
            Clearing {
                entry: "dir_sam".into(),
                clear: Clear::default(),
            },
        ];
        let nine = at("2026-12-01T09:00:00Z");
        assert_eq!(
            offer.team_judge(nine, &hosts, TeamMode::RoundRobin),
            (Verdict::Offered, vec!["dir_sam".to_string()]),
            "the owner's busy time leaves Sam free"
        );
        assert_eq!(
            offer.team_judge(nine, &hosts, TeamMode::Collective).0,
            Verdict::NotOffered,
            "a collective slot needs every host"
        );
        let (from, to) = (at("2026-12-01T00:00:00Z"), at("2026-12-02T00:00:00Z"));
        assert_eq!(
            offer
                .team_slots(from, to, &hosts, TeamMode::RoundRobin)
                .len(),
            2
        );
        assert_eq!(
            offer
                .team_slots(from, to, &hosts, TeamMode::Collective)
                .len(),
            1
        );
    }

    /// VTI-BKG-063: fewest bookings on the page not yet started, then the earliest acceptance,
    /// the owner before every other host.
    #[test]
    fn vti_bkg_063_round_robin_chooses_fewest_then_earliest() {
        let hosts = vec![
            ("dir_owner".to_string(), at("2026-11-01T00:00:00Z")),
            ("dir_sam".to_string(), at("2026-11-02T00:00:00Z")),
            ("dir_ana".to_string(), at("2026-11-03T00:00:00Z")),
        ];
        let all: Vec<String> = hosts.iter().map(|(e, _)| e.clone()).collect();
        let none = BTreeMap::new();
        assert_eq!(
            round_robin_choice(&all, &hosts, &none).as_deref(),
            Some("dir_owner"),
            "a tie goes to the owner"
        );
        let busy_owner = BTreeMap::from([("dir_owner".to_string(), 2), ("dir_sam".to_string(), 1)]);
        assert_eq!(
            round_robin_choice(&all, &hosts, &busy_owner).as_deref(),
            Some("dir_ana"),
            "the fewest upcoming bookings first"
        );
        let even = BTreeMap::from([("dir_owner".to_string(), 1)]);
        assert_eq!(
            round_robin_choice(&all, &hosts, &even).as_deref(),
            Some("dir_sam"),
            "then whoever accepted first"
        );
        assert_eq!(
            round_robin_choice(&["dir_ana".to_string()], &hosts, &none).as_deref(),
            Some("dir_ana"),
            "only a free host is chosen"
        );
        assert_eq!(round_robin_choice(&[], &hosts, &none), None);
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
