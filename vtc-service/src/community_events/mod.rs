//! Community events (`vtc/events/*`, VTI-EVT-001 – 095): calendars, the events in them, who
//! registered for each, and reports of an event to the community's administrators.
//!
//! # What is kept here, and what is not
//!
//! Calendars, events, registrations and reports live in the `events` keyspace. An event's
//! hosts are access-control appointments (`vtc.events.manage` at `event:<eventId>`,
//! [`hosts`]), never a list on the event. Whether a published event has ended is read from its
//! time, never stored (VTI-EVT-004). The community sends no reminder: the hosts' suggested
//! reminders are for the member's own agent (VTI-EVT-040).
//!
//! # Who may do what
//!
//! A calendar is run by whoever holds `vtc.events.manage` unqualified (the community's
//! calendars) or for its group — `vtc.events.manage` at `group:<groupId>`, or managing that
//! group (VTI-EVT-013). An event is run by its calendar's runners and by its appointed hosts
//! (VTI-EVT-070). Members see the events whose audience admits them (VTI-EVT-020, checked
//! live, VTI-EVT-021), and an event they hold a registration for; a draft is seen only by
//! those who run it (VTI-EVT-004). Anything else is `notFound`, as if it did not exist
//! (VTI-EVT-023).
//!
//! # Time
//!
//! An event's time is JSCalendar's: a local `start` read in an IANA `timeZone`, and a
//! `duration` (VTI-EVT-005). The instant it starts is computed when it is read, so a change in
//! a zone's rules moves nothing a host chose. A local time a zone skips (the hour clocks go
//! forward) moves forward to the first time that exists; one it repeats takes the first.

#[cfg(feature = "vetting-pcs")]
pub mod anonymity;
pub mod attachments;
pub mod door;
pub mod feedback;
pub mod hosts;
pub mod identity;
pub mod invitations;
pub mod meetings;
pub mod policy;
pub mod poll_notices;
pub mod polls;
pub mod publication;
pub mod series;
pub mod sessions;
pub mod ticket_door;
pub mod tickets;

use crate::clock;
use std::collections::BTreeSet;
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::acl::{Capability, ResourceQualifier, VtcAclEntry};
use crate::directory::model::FieldDef;
use crate::directory::project::Subject;
use crate::server::AppState;

/// Serialises every write that reads registrations and writes them back (capacity, the
/// waitlist), so two registrations never both take the last place.
pub static WRITE_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

/// `[events]`: host configuration for the community's events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct EventsConfig {
    /// Events on or off (VTI-EVT-007). Off, every event task answers as if no event existed,
    /// and a change is refused `eventsOff`. Default on.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The most reports one member may make in a day (VTI-EVT-081). Default 10.
    #[serde(default = "ten")]
    pub reports_per_day: u32,
    /// Days after an event ends that registration answers are kept (VTI-EVT-090). Default 30.
    #[serde(default = "thirty")]
    pub answers_retention_days: u32,
    /// The most invitations one member may make in a day, where an event lets members invite
    /// (VTI-EVT-105). Default 20.
    #[serde(default = "twenty")]
    pub invitations_per_day: u32,
    /// The most announcements an event's hosts may post to it in a day (VTI-EVT-120).
    /// Default 10.
    #[serde(default = "ten")]
    pub announcements_per_day: u32,
    /// **Experimental.** Anonymous registration (VTI-EVT-210 – 218): whether this community
    /// runs its predicate credential system for its members, so an event may have the roster
    /// setting `anonymous`. Off by default, and set only in the configuration file — never by
    /// `config/patch`. Class credentials, anonymous and persona registration are served only in
    /// a build with `vetting-pcs` (`community_events::anonymity`); without it no member holds a
    /// class credential and an `anonymous` event's publication is refused
    /// `anonymitySetTooSmall` (VTI-EVT-217).
    #[serde(default)]
    pub anonymous: bool,
    /// The fewest holders of a live class of an `anonymous` event's audience for it to be
    /// published (VTI-EVT-217). Never below 10, whatever is configured.
    #[serde(default = "ten")]
    pub anonymity_floor: u32,
    /// Days after an event ends that a room bound to its roster stays bound (VTI-EVT-241):
    /// what was said there is what the event produced. Then the binding is removed, and each
    /// admission nothing else covers is withdrawn. Default 90.
    #[serde(default = "ninety")]
    pub room_retention_days: u32,
    /// Booking pages (`vtc/booking/*`, VTI-BKG-001 – 053, [`crate::booking`]): whether members
    /// may offer pages where others book time with them. Default on, wherever events are.
    #[serde(default = "yes")]
    pub booking_pages: bool,
    /// Bookable resources (`vtc/resources/*`, VTI-RES-001 – 063, [`crate::resources`]): whether
    /// the community lets its members book the rooms, equipment and vehicles it owns. Default
    /// on, wherever events are (a community offering resources offers events, VTI-RES preamble).
    #[serde(default = "yes")]
    pub resources: bool,
}

fn twenty() -> u32 {
    20
}

fn yes() -> bool {
    true
}
fn ten() -> u32 {
    10
}
fn thirty() -> u32 {
    30
}
fn ninety() -> u32 {
    90
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            reports_per_day: 10,
            answers_retention_days: 30,
            invitations_per_day: 20,
            announcements_per_day: 10,
            anonymous: false,
            anonymity_floor: 10,
            room_retention_days: 90,
            booking_pages: true,
            resources: true,
        }
    }
}

impl EventsConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The floor VTI-EVT-217 applies: the configured one, never below 10.
    #[must_use]
    pub fn floor(&self) -> u32 {
        self.anonymity_floor.max(MIN_ANONYMITY_FLOOR)
    }
}

/// The lowest floor an `anonymous` event's audience may have (VTI-EVT-217).
pub const MIN_ANONYMITY_FLOOR: u32 = 10;

/// How many members hold a class credential for a live class of `audience` in the current
/// period (VTI-EVT-217), in a build without `vetting-pcs`: no class credential is issued
/// there, so none, and an `anonymous` event is never published. With the feature the count
/// is `anonymity::holders`.
#[must_use]
pub fn class_holders(_audience: &Value) -> u64 {
    0
}

/// The count threshold when an event names none (VTI-EVT-054).
pub const DEFAULT_COUNT_THRESHOLD: u32 = 5;

// ─── identifiers ─────────────────────────────────────────────────────────

fn new_id(prefix: &str) -> String {
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes);
    use base64::Engine as _;
    format!(
        "{prefix}_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

/// A new identifier with `prefix`, for the records of this module's submodules.
#[must_use]
pub fn new_id_with(prefix: &str) -> String {
    new_id(prefix)
}

#[must_use]
pub fn new_calendar_id() -> String {
    new_id("cal")
}
#[must_use]
pub fn new_event_id() -> String {
    new_id("evt")
}
#[must_use]
pub fn new_registration_id() -> String {
    new_id("reg")
}
#[must_use]
pub fn new_report_id() -> String {
    new_id("rpt")
}

// ─── time ────────────────────────────────────────────────────────────────

/// Why an event's time cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhenError {
    /// The zone is not an IANA zone this community knows.
    TimeZoneUnknown(String),
    /// The start, the duration or the all-day shape is malformed.
    Invalid(String),
}

/// A JSCalendar duration (`P1W2DT3H4M5S`, no months or years).
#[must_use]
pub fn parse_duration(s: &str) -> Option<Duration> {
    let rest = s.strip_prefix('P')?;
    if rest.is_empty() {
        return None;
    }
    let (date, time) = match rest.split_once('T') {
        Some((d, t)) => {
            if t.is_empty() {
                return None;
            }
            (d, Some(t))
        }
        None => (rest, None),
    };
    let mut total = Duration::ZERO;
    let mut take = |part: &str, units: &[(char, i64)]| -> Option<()> {
        let mut num = String::new();
        let mut last = None;
        for c in part.chars() {
            if c.is_ascii_digit() {
                num.push(c);
                continue;
            }
            let pos = units.iter().position(|(u, _)| *u == c)?;
            if last.is_some_and(|l| l >= pos) || num.is_empty() {
                return None;
            }
            let n: i64 = num.parse().ok()?;
            total = total.checked_add(clock::seconds(n.checked_mul(units[pos].1)?))?;
            num.clear();
            last = Some(pos);
        }
        num.is_empty().then_some(())
    };
    take(date, &[('W', 604_800), ('D', 86_400)])?;
    if let Some(t) = time {
        take(t, &[('H', 3_600), ('M', 60), ('S', 1)])?;
    }
    Some(total)
}

/// `When` (event.schema.json): JSCalendar's start, zone and duration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct When {
    pub start: String,
    pub time_zone: String,
    pub duration: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_without_time: Option<bool>,
}

impl When {
    /// The instants the event starts and ends (VTI-EVT-005).
    ///
    /// # Errors
    /// An unknown zone, a malformed start or duration, or an all-day event whose start is not
    /// midnight or whose duration is not whole days.
    pub fn interval(&self) -> Result<(SystemTime, SystemTime), WhenError> {
        let tz = clock::zone(&self.time_zone)
            .ok_or_else(|| WhenError::TimeZoneUnknown(self.time_zone.clone()))?;
        let local = clock::parse_local(&self.start)
            .ok_or_else(|| WhenError::Invalid("`start` is not a local date-time".into()))?;
        let duration = parse_duration(&self.duration)
            .ok_or_else(|| WhenError::Invalid("`duration` is not a JSCalendar duration".into()))?;
        if self.show_without_time == Some(true) {
            if local.time() != jiff::civil::Time::midnight() {
                return Err(WhenError::Invalid(
                    "an all-day event starts at T00:00:00".into(),
                ));
            }
            if duration.as_secs() % 86_400 != 0 || duration.is_zero() {
                return Err(WhenError::Invalid(
                    "an all-day event lasts whole days".into(),
                ));
            }
        }
        let start = clock::resolve_local(&tz, local)
            .ok_or_else(|| WhenError::Invalid("`start` does not exist in the zone".into()))?;
        let end = start
            .checked_add(duration)
            .filter(|end| *end <= clock::latest())
            .ok_or_else(|| WhenError::Invalid("`duration` is too long".into()))?;
        Ok((start, end))
    }
}

// ─── records ─────────────────────────────────────────────────────────────

/// `RosterSetting` (VTI-EVT-050).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Roster {
    Visible,
    Hidden,
    /// `hidden`, and no registration names a member (VTI-EVT-210).
    Anonymous,
}

impl Roster {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Visible => "visible",
            Self::Hidden => "hidden",
            Self::Anonymous => "anonymous",
        }
    }
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "visible" => Some(Self::Visible),
            "hidden" => Some(Self::Hidden),
            "anonymous" => Some(Self::Anonymous),
            _ => None,
        }
    }
}

/// A calendar's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CalendarState {
    Active,
    Archived,
}

/// One calendar (VTI-EVT-010 – 014).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Calendar {
    pub calendar_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default)]
    pub community: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_roster: Option<Roster>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_reminder_minutes: Vec<u32>,
    /// Whether its events allow check-in without a door challenge, and whether such a
    /// check-in counts toward attendance (VTI-EVT-164, VTI-EVT-181).
    #[serde(default)]
    pub self_check_in: SelfCheckIn,
    /// The attendance default for its events (VTI-EVT-180); absent, they count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts_attendance: Option<bool>,
    pub state: CalendarState,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
}

/// `EventSelfCheckIn` (VTI-EVT-164).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SelfCheckIn {
    /// Never without a door challenge.
    #[default]
    None,
    /// Allowed during the event; it does not count toward attendance.
    Allowed,
    /// Allowed during the event, and it counts.
    Counting,
}

impl SelfCheckIn {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Allowed => "allowed",
            Self::Counting => "counting",
        }
    }
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "none" => Self::None,
            "allowed" => Self::Allowed,
            "counting" => Self::Counting,
            _ => return None,
        })
    }
}

/// `EventGuestAdmission` (VTI-EVT-150).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GuestAdmission {
    #[default]
    None,
    Invited,
    Open,
}

impl GuestAdmission {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Invited => "invited",
            Self::Open => "open",
        }
    }
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "none" => Self::None,
            "invited" => Self::Invited,
            "open" => Self::Open,
            _ => return None,
        })
    }
}

/// An event's own identity (VTI-EVT-140 – 145): the DID the community's VTA minted from the
/// `vtc-event` template, the key it signs with there, and the community's authority
/// credential to it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventIdentity {
    pub did: String,
    pub signing_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_log_path: Option<String>,
    pub authority: crate::groups::Authority,
    /// When the authority was revoked, if it was (VTI-EVT-142).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub revoked_at: Option<SystemTime>,
}

/// `EventLifecycle` (VTI-EVT-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Lifecycle {
    Draft,
    Published,
    Cancelled,
}

impl Lifecycle {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Published => "published",
            Self::Cancelled => "cancelled",
        }
    }
}

/// One event (VTI-EVT-001). Members whose shape the specification gives in full
/// (`access`, `audience`, `registration`, `accessibility`) are kept as received and checked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventRecord {
    pub event_id: String,
    pub calendar_id: String,
    /// `event` or `meeting`, fixed for life (VTI-EVT-003).
    pub kind: String,
    pub status: Lifecycle,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub when: When,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Value>,
    pub audience: Value,
    pub registration: Value,
    pub roster: Roster,
    #[serde(default)]
    pub show_count: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count_threshold: Option<u32>,
    pub listed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accessibility: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_reminder_minutes: Vec<u32>,
    /// How it invites its audience (VTI-EVT-100).
    #[serde(default)]
    pub invite: invitations::InviteMode,
    /// Members of the audience may invite other members of it (VTI-EVT-105).
    #[serde(default)]
    pub members_may_invite: bool,
    /// Its own identity, where it was given one at creation (VTI-EVT-140).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<EventIdentity>,
    /// Whether it admits guests (VTI-EVT-150).
    #[serde(default)]
    pub guests: GuestAdmission,
    /// Whether registrants going are issued tickets (VTI-EVT-170).
    #[serde(default)]
    pub tickets: bool,
    /// Whether it counts toward attendance; absent, the calendar's default (VTI-EVT-180).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts_attendance: Option<bool>,
    /// The badge offered on check-in (VTI-EVT-186).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attendance_badge: Option<String>,
    /// On a series: its rule and the changes to single occurrences, as received and checked
    /// (VTI-EVT-190, 193).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recurrence: Option<Value>,
    /// On a series: what a registration is for, fixed at publish (VTI-EVT-194).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_scope: Option<RegScope>,
    /// Registration must be identified, fixed at publish (VTI-EVT-231).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub identified: bool,
    /// The series this one continues, or that continues it (VTI-EVT-197): `EventSeriesLink`s.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_to: Vec<Value>,
    /// On a published `anonymous` event: `EventAnonymity` (VTI-EVT-213).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anonymity: Option<Value>,
    /// On a booking: the booking it is (VTI-BKG-050, [`crate::booking`]). Its audience is its
    /// hosts and the booker only: nobody is admitted by its `audience`, its calendar's runners
    /// do not run it, and its hosts are `created_by` — the page's owner, who hosts every booking
    /// on it — and [`EventRecord::booking_hosts`] (VTI-BKG-067).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub booking: Option<String>,
    /// On a booking of a team page: the hosts it books besides the page's owner (VTI-BKG-063,
    /// 064, 067).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub booking_hosts: Vec<String>,
    pub sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub published_at: Option<SystemTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub cancelled_at: Option<SystemTime>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
    /// The creator's directory entry.
    pub created_by: String,
}

/// `EventRegistrationScope` (VTI-EVT-194).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RegScope {
    Series,
    Occurrence,
}

impl RegScope {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Series => "series",
            Self::Occurrence => "occurrence",
        }
    }
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "series" => Some(Self::Series),
            "occurrence" => Some(Self::Occurrence),
            _ => None,
        }
    }
}

/// `RegistrationMode` (VTI-EVT-031).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Open,
    Approval,
    Closed,
}

/// An event's registration settings, read from its `registration` member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub mode: Mode,
    pub capacity: Option<u32>,
    pub waitlist: bool,
    pub plus_ones: u32,
    pub opens_at: Option<SystemTime>,
    pub closes_at: Option<SystemTime>,
    pub questions: Vec<Value>,
    pub code_of_conduct: Option<String>,
}

fn instant(v: Option<&Value>) -> Option<SystemTime> {
    v.and_then(Value::as_str)
        .and_then(|s| affinidi_time::parse_rfc3339(s).ok())
}

impl Settings {
    #[must_use]
    pub fn read(registration: &Value) -> Self {
        let mode = match registration.get("mode").and_then(Value::as_str) {
            Some("approval") => Mode::Approval,
            Some("closed") => Mode::Closed,
            _ => Mode::Open,
        };
        let u = |k: &str| {
            registration
                .get(k)
                .and_then(Value::as_u64)
                .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
        };
        Settings {
            mode,
            capacity: u("capacity"),
            waitlist: registration
                .get("waitlist")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            plus_ones: u("plusOnes").unwrap_or(0),
            opens_at: instant(registration.get("opensAt")),
            closes_at: instant(registration.get("closesAt")),
            questions: registration
                .get("questions")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            code_of_conduct: registration
                .pointer("/codeOfConduct/sha256")
                .and_then(Value::as_str)
                .map(str::to_string),
        }
    }
}

impl EventRecord {
    /// The event's start and end (VTI-EVT-005).
    ///
    /// # Errors
    /// As [`When::interval`]; a stored event was checked when written, so only a zone a later
    /// database no longer knows fails here.
    pub fn interval(&self) -> Result<(SystemTime, SystemTime), WhenError> {
        self.when.interval()
    }

    /// Whether it has ended at `now` — read from its time, never stored (VTI-EVT-004).
    #[must_use]
    pub fn ended(&self, now: SystemTime) -> bool {
        if self.recurrence.is_some() {
            // A series has ended when its last occurrence has (VTI-EVT-194).
            return series::all(self).is_ok_and(|all| all.iter().all(|o| o.end <= now));
        }
        self.interval().is_ok_and(|(_, end)| end <= now)
    }

    /// Whether this is a series registered by occurrence (VTI-EVT-194).
    #[must_use]
    pub fn by_occurrence(&self) -> bool {
        self.recurrence.is_some() && self.registration_scope == Some(RegScope::Occurrence)
    }

    #[must_use]
    pub fn settings(&self) -> Settings {
        Settings::read(&self.registration)
    }

    /// When registrations close: `closesAt`, or the event's start (VTI-EVT-038).
    #[must_use]
    pub fn closes_at(&self) -> Option<SystemTime> {
        self.closes_at_for(None)
    }

    /// When registrations for `occurrence` close: `closesAt`, or that occurrence's start. A
    /// registration for a whole series stays open until its last occurrence starts, since it
    /// counts for every occurrence not yet ended (VTI-EVT-194).
    #[must_use]
    pub fn closes_at_for(&self, occurrence: Option<&series::Occurrence>) -> Option<SystemTime> {
        if let Some(t) = self.settings().closes_at {
            return Some(t);
        }
        match (occurrence, &self.recurrence) {
            (Some(o), _) => Some(o.start),
            (None, Some(_)) => series::all(self)
                .ok()?
                .iter()
                .filter(|o| !o.cancelled)
                .map(|o| o.start)
                .max(),
            (None, None) => self.interval().ok().map(|(s, _)| s),
        }
    }

    #[must_use]
    pub fn threshold(&self) -> u32 {
        self.count_threshold.unwrap_or(DEFAULT_COUNT_THRESHOLD)
    }

    /// Whether this event is a booking (VTI-BKG-050): seen only by its page's host and its
    /// booker, never through its audience.
    #[must_use]
    pub fn is_booking(&self) -> bool {
        self.booking.is_some()
    }

    /// Whether `entry` hosts this booking: its page's owner, or a host it books (VTI-BKG-067).
    #[must_use]
    pub fn booking_hosted_by(&self, entry: &str) -> bool {
        self.is_booking()
            && (self.created_by == entry || self.booking_hosts.iter().any(|h| h == entry))
    }
}

/// `RegistrationStatus` (VTI-EVT-032).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RegStatus {
    Going,
    Maybe,
    Pending,
    Waitlisted,
    Withdrawn,
    Declined,
    Removed,
}

impl RegStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Going => "going",
            Self::Maybe => "maybe",
            Self::Pending => "pending",
            Self::Waitlisted => "waitlisted",
            Self::Withdrawn => "withdrawn",
            Self::Declined => "declined",
            Self::Removed => "removed",
        }
    }
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "going" => Self::Going,
            "maybe" => Self::Maybe,
            "pending" => Self::Pending,
            "waitlisted" => Self::Waitlisted,
            "withdrawn" => Self::Withdrawn,
            "declined" => Self::Declined,
            "removed" => Self::Removed,
            _ => return None,
        })
    }
    /// Still in play: going, maybe, pending or waitlisted.
    #[must_use]
    pub fn is_live(self) -> bool {
        matches!(
            self,
            Self::Going | Self::Maybe | Self::Pending | Self::Waitlisted
        )
    }
}

/// One registrant's registration for one event (VTI-EVT-030).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Registration {
    pub registration_id: String,
    pub event_id: String,
    /// The member's directory entry — or, for a partner's member (VTI-EVT-134), the DID they
    /// presented as, which is also `registrant_did`. The registration's key either way.
    pub entry_id: String,
    /// A registrant who is not a member: a partner's member, by the DID they presented as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registrant_did: Option<String>,
    /// A guest — a party who is no member (VTI-EVT-151); `registrant_did` names them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guest: bool,
    /// A member registered under a persona (VTI-EVT-230); `registrant_did` is the persona
    /// identifier, and nothing here leads to the member. Named on a `visible` roster by that
    /// identifier, where a partner's member or a guest is only counted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub persona: bool,
    /// Their check-in, where one is recorded (VTI-EVT-165). Who did not check in is never
    /// recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_in: Option<CheckIn>,
    /// Their ticket, kept exactly as issued (VTI-EVT-170, VTI-EVT-174).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<Ticket>,
    /// The revocation slot an owed ticket names, recorded **before** the ticket is signed
    /// and reused by every attempt until a ticket is stored (R2.1): an attempt the VTA
    /// never answered spends no further slot, and a slot a lost ticket may name always has
    /// an owner to revoke it ([`tickets::sweep`] sets its bit once the ticket is no longer
    /// owed). `None` once the ticket is stored, which then holds the slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_slot: Option<u32>,
    /// On a series registered by occurrence: the occurrence, by its original start
    /// (VTI-EVT-194). Part of the registration's key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence: Option<String>,
    /// On a registration for a whole series: its check-in to each occurrence, by original
    /// start (VTI-EVT-195). `checked_in` is used for every other registration.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub occurrence_check_ins: std::collections::BTreeMap<String, CheckIn>,
    pub status: RegStatus,
    pub guests: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_of_conduct_acknowledged: Option<String>,
    /// When it joined the waitlist: the queue's order (VTI-EVT-033).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub waitlisted_at: Option<SystemTime>,
    pub roster: Roster,
    pub event_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
}

/// `EventCheckInMethod` (VTI-EVT-162 – 164).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckInMethod {
    Challenge,
    Staff,
    #[serde(rename = "self")]
    SelfCheckIn,
    /// A ticket presented at the door over OpenID4VP (VTI-EVT-173).
    Ticket,
}

impl CheckInMethod {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Challenge => "challenge",
            Self::Staff => "staff",
            Self::SelfCheckIn => "self",
            Self::Ticket => "ticket",
        }
    }
}

/// A recorded check-in (VTI-EVT-165).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckIn {
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub at: SystemTime,
    pub method: CheckInMethod,
    /// Door staff who checked them in by name (VTI-EVT-163), by entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// Whether it counts toward the registrant's attendance (VTI-EVT-181 – 183).
    pub counts: bool,
}

/// A ticket issued to a registrant (VTI-EVT-170 – 172).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ticket {
    /// The signed credential, exactly as issued.
    pub credential: Value,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub valid_until: SystemTime,
    /// Its slot in the community's revocation list.
    pub status_list_index: u32,
    #[serde(default)]
    pub revoked: bool,
}

/// One member's report of an event (VTI-EVT-081).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub report_id: String,
    pub event_id: String,
    pub entry_id: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(default)]
    pub closed: bool,
}

// ─── storage ─────────────────────────────────────────────────────────────

const COMMUNITY_CALENDAR: &str = "calcomm";

fn cal_key(id: &str) -> String {
    format!("cal:{id}")
}
fn calgrp_key(group: &str) -> String {
    format!("calgrp:{group}")
}
fn evt_key(id: &str) -> String {
    format!("evt:{id}")
}
fn reg_key(event: &str, entry: &str) -> String {
    format!("reg:{event}:{entry}")
}
fn rid_key(id: &str) -> String {
    format!("rid:{id}")
}
fn mreg_key(entry: &str, event: &str) -> String {
    format!("mreg:{entry}:{event}")
}
fn rpt_key(id: &str) -> String {
    format!("rpt:{id}")
}
fn rptm_key(event: &str, entry: &str) -> String {
    format!("rptm:{event}:{entry}")
}

async fn values<T: serde::de::DeserializeOwned>(
    ks: &KeyspaceHandle,
    prefix: &str,
) -> Result<Vec<T>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in ks.prefix_iter_raw(prefix.as_bytes().to_vec()).await? {
        match serde_json::from_slice(&raw) {
            Ok(v) => out.push(v),
            Err(e) => {
                tracing::warn!(prefix, error = %e, "an events record could not be read; skipped");
            }
        }
    }
    Ok(out)
}

async fn text(ks: &KeyspaceHandle, key: String) -> Result<Option<String>, AppError> {
    Ok(ks
        .get_raw(key)
        .await?
        .and_then(|b| String::from_utf8(b).ok()))
}

/// # Errors
/// A store failure.
pub async fn get_calendar(ks: &KeyspaceHandle, id: &str) -> Result<Option<Calendar>, AppError> {
    ks.get(cal_key(id)).await
}

/// # Errors
/// A store failure.
pub async fn put_calendar(ks: &KeyspaceHandle, cal: &Calendar) -> Result<(), AppError> {
    if let Some(g) = &cal.group_id {
        ks.insert_raw(calgrp_key(g), cal.calendar_id.clone().into_bytes())
            .await?;
    }
    if cal.community {
        ks.insert_raw(
            COMMUNITY_CALENDAR.to_string(),
            cal.calendar_id.clone().into_bytes(),
        )
        .await?;
    }
    ks.insert(cal_key(&cal.calendar_id), cal).await
}

/// # Errors
/// A store failure.
pub async fn calendars(ks: &KeyspaceHandle) -> Result<Vec<Calendar>, AppError> {
    values(ks, "cal:").await
}

/// The group's active calendar, if it has one (VTI-EVT-012).
///
/// # Errors
/// A store failure.
pub async fn group_calendar(
    ks: &KeyspaceHandle,
    group: &str,
) -> Result<Option<Calendar>, AppError> {
    let Some(id) = text(ks, calgrp_key(group)).await? else {
        return Ok(None);
    };
    Ok(get_calendar(ks, &id)
        .await?
        .filter(|c| c.state == CalendarState::Active))
}

/// The community's own calendar, made on first need (VTI-EVT-011).
///
/// # Errors
/// A store failure.
pub async fn community_calendar(ks: &KeyspaceHandle) -> Result<Calendar, AppError> {
    if let Some(id) = text(ks, COMMUNITY_CALENDAR.to_string()).await?
        && let Some(cal) = get_calendar(ks, &id).await?
    {
        return Ok(cal);
    }
    let cal = Calendar {
        calendar_id: new_calendar_id(),
        name: "Community".into(),
        description: None,
        color: None,
        group_id: None,
        community: true,
        default_roster: None,
        default_reminder_minutes: Vec::new(),
        self_check_in: SelfCheckIn::None,
        counts_attendance: None,
        state: CalendarState::Active,
        created_at: SystemTime::now(),
    };
    put_calendar(ks, &cal).await?;
    Ok(cal)
}

/// # Errors
/// A store failure.
pub async fn get_event(ks: &KeyspaceHandle, id: &str) -> Result<Option<EventRecord>, AppError> {
    ks.get(evt_key(id)).await
}

/// # Errors
/// A store failure.
pub async fn put_event(ks: &KeyspaceHandle, ev: &EventRecord) -> Result<(), AppError> {
    ks.insert(evt_key(&ev.event_id), ev).await
}

/// Every event, unordered.
///
/// # Errors
/// A store failure.
pub async fn events(ks: &KeyspaceHandle) -> Result<Vec<EventRecord>, AppError> {
    values(ks, "evt:").await
}

/// Remove a draft and anything recorded against it (VTI-EVT-093).
///
/// # Errors
/// A store failure.
pub async fn delete_event(ks: &KeyspaceHandle, id: &str) -> Result<(), AppError> {
    for reg in registrations_of(ks, id).await? {
        ks.remove(rid_key(&reg.registration_id)).await?;
        let held = match &reg.occurrence {
            Some(o) => format!("{id}@{o}"),
            None => id.to_string(),
        };
        ks.remove(mreg_key(&reg.entry_id, &held)).await?;
        ks.remove(reg_key(id, &reg.slot())).await?;
    }
    ticket_door::forget_used(ks, id).await?;
    attachments::on_event_deleted(ks, id).await?;
    // Its programme, its requests to speak and its seats (VTI-EVT-311).
    sessions::on_event_deleted(ks, id).await?;
    ks.remove(evt_key(id)).await
}

/// # Errors
/// A store failure.
pub async fn get_registration(
    ks: &KeyspaceHandle,
    event: &str,
    entry: &str,
) -> Result<Option<Registration>, AppError> {
    ks.get(reg_key(event, entry)).await
}

/// # Errors
/// A store failure.
pub async fn registration_by_id(
    ks: &KeyspaceHandle,
    id: &str,
) -> Result<Option<Registration>, AppError> {
    let Some(at) = text(ks, rid_key(id)).await? else {
        return Ok(None);
    };
    let Some((event, entry)) = at.split_once(' ') else {
        return Ok(None);
    };
    get_registration(ks, event, entry).await
}

/// # Errors
/// A store failure.
pub async fn put_registration(ks: &KeyspaceHandle, reg: &Registration) -> Result<(), AppError> {
    let slot = reg.slot();
    ks.insert_raw(
        rid_key(&reg.registration_id),
        format!("{} {slot}", reg.event_id).into_bytes(),
    )
    .await?;
    let held = match &reg.occurrence {
        Some(o) => format!("{}@{o}", reg.event_id),
        None => reg.event_id.clone(),
    };
    ks.insert_raw(mreg_key(&reg.entry_id, &held), Vec::new())
        .await?;
    ks.insert(reg_key(&reg.event_id, &slot), reg).await?;
    // A seat is held only while its registration is `going` (VTI-EVT-308).
    if reg.status != RegStatus::Going {
        sessions::release_seats_of(ks, &reg.registration_id).await?;
    }
    // A room bound to the event follows its roster (VTI-EVT-241).
    crate::groups::bindings::kick();
    Ok(())
}

/// Remove one registration and its indexes, as moving it to a series' continuation does
/// (VTI-EVT-197).
///
/// # Errors
/// A store failure.
pub async fn remove_registration(ks: &KeyspaceHandle, reg: &Registration) -> Result<(), AppError> {
    let held = match &reg.occurrence {
        Some(o) => format!("{}@{o}", reg.event_id),
        None => reg.event_id.clone(),
    };
    sessions::release_seats_of(ks, &reg.registration_id).await?;
    ks.remove(rid_key(&reg.registration_id)).await?;
    ks.remove(mreg_key(&reg.entry_id, &held)).await?;
    ks.remove(reg_key(&reg.event_id, &reg.slot())).await
}

/// Where a registration is kept within its event: the registrant, and on a series registered
/// by occurrence the occurrence too (VTI-EVT-194), so one registrant holds one registration
/// per occurrence.
#[must_use]
pub fn slot(entry: &str, occurrence: Option<&str>) -> String {
    match occurrence {
        Some(o) => format!("{entry}@{o}"),
        None => entry.to_string(),
    }
}

impl Registration {
    /// Its key within its event ([`slot`]).
    #[must_use]
    pub fn slot(&self) -> String {
        slot(&self.entry_id, self.occurrence.as_deref())
    }

    /// Its check-in to `occurrence` (VTI-EVT-195): on a registration for a whole series, the
    /// one recorded against that occurrence; otherwise its own.
    #[must_use]
    pub fn check_in_for(&self, occurrence: Option<&str>) -> Option<&CheckIn> {
        match occurrence {
            Some(o) if self.occurrence.is_none() => self.occurrence_check_ins.get(o),
            _ => self.checked_in.as_ref(),
        }
    }
}

/// Every registration for `event`.
///
/// # Errors
/// A store failure.
pub async fn registrations_of(
    ks: &KeyspaceHandle,
    event: &str,
) -> Result<Vec<Registration>, AppError> {
    values(ks, &format!("reg:{event}:")).await
}

/// Every registration `entry` holds.
///
/// # Errors
/// A store failure.
pub async fn registrations_by(
    ks: &KeyspaceHandle,
    entry: &str,
) -> Result<Vec<Registration>, AppError> {
    let prefix = format!("mreg:{entry}:");
    let mut out = Vec::new();
    for key in ks.prefix_keys(prefix.as_bytes().to_vec()).await? {
        let Ok(key) = String::from_utf8(key) else {
            continue;
        };
        let Some(held) = key.strip_prefix(&prefix) else {
            continue;
        };
        let (event, occurrence) = match held.split_once('@') {
            Some((e, o)) => (e, Some(o)),
            None => (held, None),
        };
        if let Some(r) = get_registration(ks, event, &slot(entry, occurrence)).await? {
            out.push(r);
        }
    }
    Ok(out)
}

/// # Errors
/// A store failure.
pub async fn put_report(ks: &KeyspaceHandle, r: &Report) -> Result<(), AppError> {
    if r.closed {
        ks.remove(rptm_key(&r.event_id, &r.entry_id)).await?;
    } else {
        ks.insert_raw(
            rptm_key(&r.event_id, &r.entry_id),
            r.report_id.clone().into_bytes(),
        )
        .await?;
    }
    ks.insert(rpt_key(&r.report_id), r).await
}

/// The member's open report of `event`, if any (VTI-EVT-081).
///
/// # Errors
/// A store failure.
pub async fn open_report(
    ks: &KeyspaceHandle,
    event: &str,
    entry: &str,
) -> Result<Option<Report>, AppError> {
    let Some(id) = text(ks, rptm_key(event, entry)).await? else {
        return Ok(None);
    };
    ks.get(rpt_key(&id)).await
}

/// # Errors
/// A store failure.
pub async fn reports(ks: &KeyspaceHandle) -> Result<Vec<Report>, AppError> {
    values(ks, "rpt:").await
}

// ─── places and the waitlist ─────────────────────────────────────────────

/// People going, plus-ones included (VTI-EVT-033).
#[must_use]
pub fn places_taken(regs: &[Registration]) -> u32 {
    regs.iter()
        .filter(|r| r.status == RegStatus::Going)
        .map(|r| 1 + r.guests)
        .sum()
}

/// The registrations that hold places in `occurrence` (VTI-EVT-195): every one for the whole
/// series, and those for that occurrence. `None` is the event itself (or a series registered
/// as a whole), which every registration concerns.
#[must_use]
pub fn regs_for(regs: &[Registration], occurrence: Option<&str>) -> Vec<Registration> {
    regs.iter()
        .filter(|r| match (occurrence, &r.occurrence) {
            (None, _) | (_, None) => true,
            (Some(o), Some(ro)) => o == ro,
        })
        .cloned()
        .collect()
}

/// [`promote`], applied to each occurrence on its own where the series is registered by
/// occurrence (VTI-EVT-195), else to the event.
#[must_use]
pub fn promote_all(ev: &EventRecord, regs: &[Registration], now: SystemTime) -> Vec<Registration> {
    if ev.registration_scope != Some(RegScope::Occurrence) {
        return promote(ev, regs, now);
    }
    let mut occurrences: Vec<&str> = regs
        .iter()
        .filter_map(|r| r.occurrence.as_deref())
        .collect();
    occurrences.sort_unstable();
    occurrences.dedup();
    occurrences
        .into_iter()
        .flat_map(|o| promote(ev, &regs_for(regs, Some(o)), now))
        .collect()
}

/// Whether `extra` more people fit.
#[must_use]
pub fn fits(settings: &Settings, regs: &[Registration], extra: u32) -> bool {
    settings
        .capacity
        .is_none_or(|cap| places_taken(regs) + extra <= cap)
}

/// The waitlist, first first.
#[must_use]
pub fn waitlist(regs: &[Registration]) -> Vec<&Registration> {
    let mut w: Vec<&Registration> = regs
        .iter()
        .filter(|r| r.status == RegStatus::Waitlisted)
        .collect();
    w.sort_by(|a, b| {
        (a.waitlisted_at.unwrap_or(a.created_at), &a.registration_id)
            .cmp(&(b.waitlisted_at.unwrap_or(b.created_at), &b.registration_id))
    });
    w
}

/// A registrant's place on the waitlist, 1 first.
#[must_use]
pub fn waitlist_position(regs: &[Registration], registration_id: &str) -> Option<u32> {
    waitlist(regs)
        .iter()
        .position(|r| r.registration_id == registration_id)
        .map(|p| p as u32 + 1)
}

/// Move the waitlisted who now fit to going, in order — each that fits, skipping one that does
/// not (VTI-EVT-033). Joining a waitlist is consent to be moved. Returns the registrations
/// changed; the caller stores them.
#[must_use]
pub fn promote(ev: &EventRecord, regs: &[Registration], now: SystemTime) -> Vec<Registration> {
    let settings = ev.settings();
    let mut taken = places_taken(regs);
    let mut changed = Vec::new();
    for r in waitlist(regs) {
        let need = 1 + r.guests;
        if settings.capacity.is_none_or(|cap| taken + need <= cap) {
            let mut moved = r.clone();
            moved.status = RegStatus::Going;
            moved.waitlisted_at = None;
            moved.event_sequence = ev.sequence;
            moved.updated_at = now;
            taken += need;
            changed.push(moved);
        }
    }
    changed
}

// ─── departure and retention ─────────────────────────────────────────────

/// A member leaves the community (VTI-EVT-039): each registration still in play is removed,
/// freeing its places for the waitlist; a purge also erases their answers. Their host
/// appointments go with their access-control entry. Returns the registrations removed.
///
/// # Errors
/// A store failure.
pub async fn on_departure(
    state: &AppState,
    entry_id: &str,
    erase: bool,
) -> Result<usize, AppError> {
    let _guard = WRITE_LOCK.lock().await;
    let ks = &state.events_ks;
    let now = SystemTime::now();
    let mut removed = 0;
    for mut reg in registrations_by(ks, entry_id).await? {
        let live = reg.status.is_live();
        if !live && !(erase && reg.answers.is_some()) {
            continue;
        }
        if live {
            reg.status = RegStatus::Removed;
            reg.waitlisted_at = None;
            reg.note = Some("Left the community.".into());
            removed += 1;
        }
        if erase {
            reg.answers = None;
        }
        reg.updated_at = now;
        put_registration(ks, &reg).await?;
        if live
            && let Some(ev) = get_event(ks, &reg.event_id).await?
            && ev.status == Lifecycle::Published
            && !ev.ended(now)
        {
            let regs = registrations_of(ks, &ev.event_id).await?;
            for moved in promote_all(&ev, &regs, now) {
                put_registration(ks, &moved).await?;
            }
        }
    }
    Ok(removed)
}

/// One retention pass (VTI-EVT-090): answers to an event's questions are deleted
/// `retention_days` after it ends; the registrations' statuses stay. Returns the
/// registrations whose answers were deleted.
///
/// # Errors
/// A store failure.
pub async fn sweep_answers(state: &AppState, retention_days: u32) -> Result<usize, AppError> {
    let ks = &state.events_ks;
    let now = SystemTime::now();
    let mut cleared = 0;
    for ev in events(ks).await? {
        let Ok((_, end)) = ev.interval() else {
            continue;
        };
        if end + clock::days(i64::from(retention_days)) > now {
            continue;
        }
        let _guard = WRITE_LOCK.lock().await;
        for mut reg in registrations_of(ks, &ev.event_id).await? {
            // Check-in records go on the same schedule; the monthly tallies stay
            // (VTI-EVT-166, VTI-EVT-185).
            let answers = reg.answers.take().is_some();
            let check_in = reg.checked_in.take().is_some();
            if answers || check_in {
                put_registration(ks, &reg).await?;
                cleared += 1;
            }
        }
    }
    Ok(cleared)
}

/// Wakes the events sweeper now: an event published, changed or cancelled, an invitation
/// made or revoked, a member's standing moved.
static KICK: LazyLock<tokio::sync::Notify> = LazyLock::new(tokio::sync::Notify::new);

/// Wake the events sweeper, so invitations and their notifications follow a change at once.
pub fn kick() {
    KICK.notify_one();
}

/// The events sweeper: answers past their retention and host appointments whose granter
/// departed (VTI-EVT-074, VTI-EVT-090), once an hour.
pub fn spawn_sweeper(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut last_hourly: Option<std::time::Instant> = None;
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                _ = KICK.notified() => {}
            }
            // Invitations and their notifications: the one sender (VTI-EVT-102).
            if let Err(e) = invitations::settle(&state, SystemTime::now()).await {
                tracing::warn!(error = %e, "event invitations could not be settled; the next pass tries again");
            }
            // Scheduling polls: the one sender of `schedulingPoll` (VTI-EVT-274).
            if let Err(e) = poll_notices::settle(&state, SystemTime::now()).await {
                tracing::warn!(error = %e, "scheduling poll notifications could not be settled; the next pass tries again");
            }
            // Feedback forms: opened as their events end, and the one sender of
            // `eventFeedback` (VTI-EVT-293, VTI-NTF-076).
            if let Err(e) = feedback::settle(&state).await {
                tracing::warn!(error = %e, "feedback forms could not be settled; the next pass tries again");
            }
            // Team booking page invitations: the one sender of `bookingHost` (VTI-BKG-068).
            if let Err(e) = crate::booking::notices::settle(&state).await {
                tracing::warn!(error = %e, "booking host notifications could not be settled; the next pass tries again");
            }
            // Requests to speak at a session: the one sender of `eventSpeaker` (VTI-EVT-306).
            if let Err(e) = sessions::notices::settle(&state).await {
                tracing::warn!(error = %e, "speaker notifications could not be settled; the next pass tries again");
            }
            // Tickets owed, and tickets no longer valid: the one issuer and revoker
            // (VTI-EVT-170, VTI-EVT-172).
            if let Err(e) = tickets::sweep(&state, SystemTime::now()).await {
                tracing::warn!(error = %e, "event tickets could not be settled; the next pass tries again");
            }
            if let Err(e) = door::sweep_challenges(&state.events_ks, SystemTime::now()).await {
                tracing::warn!(error = %e, "expired door challenges could not be removed");
            }
            if last_hourly.is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(3600)) {
                continue;
            }
            last_hourly = Some(std::time::Instant::now());
            let days = state.config.read().await.events.answers_retention_days;
            if let Err(e) = sweep_answers(&state, days).await {
                tracing::warn!(error = %e, "events retention sweep failed; it runs again within the hour");
            }
            // A closed poll's answers, on the same schedule (VTI-EVT-273).
            if let Err(e) = polls::sweep_answers(&state, days).await {
                tracing::warn!(error = %e, "poll retention sweep failed; it runs again within the hour");
            }
            // Resource bookings that are over, on the same schedule (VTI-RES-061).
            if let Err(e) = crate::resources::sweep(&state, days).await {
                tracing::warn!(error = %e, "resource retention sweep failed; it runs again within the hour");
            }
            // A closed feedback form's answers, on the same schedule (VTI-EVT-298).
            if let Err(e) = feedback::sweep(&state, days).await {
                tracing::warn!(error = %e, "feedback retention sweep failed; it runs again within the hour");
            }
            if let Err(e) = reconcile_reports(&state).await {
                tracing::warn!(error = %e, "event reports could not be raised on the action list; the next pass tries again");
            }
            if let Err(e) = hosts::sweep(&state).await {
                tracing::warn!(error = %e, "event host review sweep failed; it runs again within the hour");
            }
            if let Err(e) = renew_identities(&state, SystemTime::now()).await {
                tracing::warn!(error = %e, "event identities could not be renewed; the next pass tries again");
            }
        }
    });
}

/// Renew each live event identity's authority once half its life is spent, in the slot it
/// holds (VTI-EVT-142), as groups renew theirs. The sweeper is the one retry owner.
///
/// # Errors
/// A store failure.
pub async fn renew_identities(state: &AppState, now: SystemTime) -> Result<usize, AppError> {
    let ks = &state.events_ks;
    let mut renewed = 0;
    for ev in events(ks).await? {
        if ev.identity.is_none() || ev.status == Lifecycle::Cancelled || ev.ended(now) {
            continue;
        }
        let mut id = ev.identity.clone().expect("checked");
        match identity::renew_if_due(state, &mut id, now).await {
            Ok(true) => {
                let _guard = WRITE_LOCK.lock().await;
                if let Some(mut fresh) = get_event(ks, &ev.event_id).await? {
                    fresh.identity = Some(id);
                    put_event(ks, &fresh).await?;
                    renewed += 1;
                }
            }
            Ok(false) => {}
            Err(why) => {
                tracing::warn!(event = %ev.event_id, why, "an event identity's authority could not be renewed");
            }
        }
    }
    Ok(renewed)
}

// ─── reports ─────────────────────────────────────────────────────────────

async fn close_reports(ks: &KeyspaceHandle, event_id: &str) -> Result<usize, AppError> {
    let mut closed = 0;
    for mut r in reports(ks).await? {
        if r.event_id == event_id && !r.closed {
            r.closed = true;
            put_report(ks, &r).await?;
            closed += 1;
        }
    }
    Ok(closed)
}

async fn audit_as(
    state: &AppState,
    actor: &str,
    event_id: &str,
    change: &str,
) -> Result<(), AppError> {
    let writer = state
        .audit_writer
        .as_ref()
        .ok_or_else(|| AppError::ServiceError {
            status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
            message: "audit writer not configured: event changes are refused rather than made \
                      unaudited"
                .into(),
        })?;
    writer
        .write(
            actor,
            None,
            vtc_audit::AuditEvent::EventChanged(vtc_audit::EventChangedData {
                event_id: Some(event_id.to_string()),
                calendar_id: None,
                registration_id: None,
                entry_id: None,
                change: change.to_string(),
                fields: Vec::new(),
            }),
        )
        .await
        .map(drop)
}

/// An administrator upholds the reports of `event_id` from the action list (VTI-EVT-081):
/// the event is cancelled as `vtc/events/cancel` cancels it, and every open report closes.
///
/// # Errors
/// A store failure, or an event that cannot be cancelled now (not published, or ended) —
/// which leaves the item open.
pub async fn uphold_reports(
    state: &AppState,
    event_id: &str,
    decider: &str,
    reason: Option<&str>,
) -> Result<Value, AppError> {
    let ks = &state.events_ks;
    let now = SystemTime::now();
    {
        let _guard = WRITE_LOCK.lock().await;
        let mut ev = get_event(ks, event_id)
            .await?
            .ok_or_else(|| AppError::NotFound("the event no longer exists".into()))?;
        if ev.status != Lifecycle::Published || ev.ended(now) {
            return Err(AppError::Conflict(
                "only a published event that has not ended is cancelled; dismiss the report \
                 instead"
                    .into(),
            ));
        }
        ev.status = Lifecycle::Cancelled;
        ev.cancelled_at = Some(now);
        ev.cancel_reason = Some(
            reason
                .map(str::to_string)
                .unwrap_or_else(|| "Cancelled by the community's administrators.".into()),
        );
        ev.sequence += 1;
        ev.updated_at = now;
        put_event(ks, &ev).await?;
    }
    let closed = close_reports(ks, event_id).await?;
    audit_as(state, decider, event_id, "cancelled").await?;
    Ok(json!({ "eventId": event_id, "cancelled": true, "reportsClosed": closed }))
}

/// An administrator dismisses the reports of `event_id`: every open report closes and the
/// event stands.
///
/// # Errors
/// A store failure.
pub async fn dismiss_reports(state: &AppState, event_id: &str) -> Result<Value, AppError> {
    let closed = close_reports(&state.events_ks, event_id).await?;
    Ok(json!({ "eventId": event_id, "cancelled": false, "reportsClosed": closed }))
}

/// Raise a review for every event with an open report and no open item (the crash between a
/// report and its item, a restored backup).
///
/// # Errors
/// A store failure.
pub async fn reconcile_reports(state: &AppState) -> Result<(), AppError> {
    let mut seen = BTreeSet::new();
    for r in reports(&state.events_ks).await? {
        if r.closed || !seen.insert(r.event_id.clone()) {
            continue;
        }
        let title = get_event(&state.events_ks, &r.event_id)
            .await?
            .map(|e| e.title)
            .unwrap_or_default();
        crate::admin_actions::queues::raise_event_report(state, &r, &title).await?;
    }
    Ok(())
}

// ─── who is looking ──────────────────────────────────────────────────────

/// The caller as the events module sees them.
#[derive(Debug, Clone)]
pub struct Viewer {
    pub did: String,
    pub entry_id: Option<String>,
    pub active_member: bool,
    /// What the community's records say of them, for the audience (VTI-EVT-020).
    pub subject: Option<Subject>,
    /// For a party who is not a member: the partner community whose membership credential
    /// they presented with this request, verified before any event was looked up
    /// (VTI-EVT-132, VTI-EVT-133). Never kept beyond the request.
    pub partner: Option<String>,
    /// A party who is no member, acting as a guest (VTI-EVT-151): they see only an event they
    /// hold a registration for, or the one this request admits them to.
    pub guest: bool,
    /// Set by `guests/register` once the event's admission (VTI-EVT-150, 151) let this guest in.
    pub guest_admitted: bool,
    /// A member acting under a persona identifier (VTI-EVT-230): the signer is the persona,
    /// and the community never learns whose it is.
    pub persona: bool,
    /// Set by `personas/register` once the attestation proved the persona a member of the
    /// event's audience (VTI-EVT-230).
    pub persona_admitted: bool,
    entry: Option<VtcAclEntry>,
}

impl Viewer {
    /// # Errors
    /// A store failure.
    pub async fn read(state: &AppState, did: &str) -> Result<Self, AppError> {
        let entry = crate::acl::get_acl_entry(&state.acl_ks, did).await?;
        let active_member = crate::member_portal::active::active_member(state, did)
            .await?
            .is_some();
        let mut subject = crate::directory::read::subject_by_did(state, did).await?;
        // An active member with no directory entry yet gets one, as groups and boards make it
        // on a member's first act: the audience reads what the entry says of them.
        if subject.is_none() && active_member {
            let dir = &state.directory;
            let own = entry
                .as_ref()
                .filter(|e| e.label_set_by_subject)
                .and_then(|e| e.label.clone());
            crate::directory::cards::ensure(dir.ks(), did, &dir.settings(), own.as_deref()).await?;
            subject = crate::directory::read::subject_by_did(state, did).await?;
        }
        let entry_id = match &subject {
            Some(s) => Some(s.card.entry_id.clone()),
            None => crate::directory::cards::entry_of(state.directory.ks(), did).await?,
        };
        Ok(Self {
            did: did.to_string(),
            entry_id,
            active_member,
            subject,
            partner: None,
            guest: false,
            guest_admitted: false,
            persona: false,
            persona_admitted: false,
            entry,
        })
    }

    /// Whether the partner they proved, if any, is one `audience` names (VTI-EVT-132).
    #[must_use]
    pub fn partner_admitted(&self, audience: &Value) -> bool {
        let Some(p) = &self.partner else {
            return false;
        };
        audience
            .get("partners")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(p)))
    }

    fn can(&self, cap: Capability, at: Option<&ResourceQualifier>) -> bool {
        self.entry.as_ref().is_some_and(|e| e.can(cap, at))
    }

    /// Runs the community's calendars and every event (`vtc.events.manage` unqualified).
    #[must_use]
    pub fn runs_all(&self) -> bool {
        self.can(Capability::EventsManage, None)
    }

    /// May create and run events in `cal` (VTI-EVT-013).
    #[must_use]
    pub fn runs_calendar(&self, cal: &Calendar) -> bool {
        if self.runs_all() {
            return true;
        }
        let Some(g) = &cal.group_id else {
            return false;
        };
        let at = ResourceQualifier::Group(g.clone());
        self.can(Capability::EventsManage, Some(&at))
            || self.can(Capability::GroupsManage, Some(&at))
    }

    /// Runs `ev`: its calendar's runners, or a host by appointment (VTI-EVT-070). A booking is
    /// run by its hosts alone — its page's owner and the hosts it books (VTI-BKG-050, 067): its
    /// audience is its hosts and the booker, so neither a calendar runner nor an appointment
    /// reaches it, and no other host of a team page does.
    #[must_use]
    pub fn hosts(&self, ev: &EventRecord, cal: Option<&Calendar>) -> bool {
        if ev.is_booking() {
            return self.active_member
                && self
                    .entry_id
                    .as_deref()
                    .is_some_and(|e| ev.booking_hosted_by(e));
        }
        cal.is_some_and(|c| self.runs_calendar(c))
            || self.can(
                Capability::EventsManage,
                Some(&ResourceQualifier::Event(ev.event_id.clone())),
            )
    }

    /// Manages the resource `id` — `vtc.resources.manage` unqualified or qualified by it — or, for
    /// `None`, may create resources: the capability unqualified (VTI-RES-002).
    #[must_use]
    pub fn manages_resource(&self, id: Option<&str>) -> bool {
        self.can(Capability::ResourcesManage, None)
            || id.is_some_and(|id| {
                self.can(
                    Capability::ResourcesManage,
                    Some(&ResourceQualifier::Resource(id.to_string())),
                )
            })
    }

    /// Door staff for `ev`: its hosts, and holders of `vtc.events.checkin` at it
    /// (VTI-EVT-160).
    #[must_use]
    pub fn door_staff(&self, ev: &EventRecord, cal: Option<&Calendar>) -> bool {
        self.hosts(ev, cal)
            || self.can(
                Capability::EventsCheckIn,
                Some(&ResourceQualifier::Event(ev.event_id.clone())),
            )
    }

    /// Holds `role` at the meeting `ev` by appointment (VTI-EVT-257) — never by a role's
    /// ceiling: an administrator chairs no meeting they were not appointed to.
    #[must_use]
    pub fn holds_meeting_role(&self, ev: &EventRecord, role: meetings::Role) -> bool {
        self.entry
            .as_ref()
            .is_some_and(|e| crate::acl::appointment::appointed(e, role.kind(), &ev.event_id))
    }

    /// `ev`'s audience admits them (VTI-EVT-020). A booking's audience is its two parties, whom
    /// a host's standing and a registration admit; nobody else (VTI-BKG-050).
    #[must_use]
    pub fn in_audience_of(&self, ev: &EventRecord, schema: &[FieldDef]) -> bool {
        !ev.is_booking() && self.in_audience(&ev.audience, schema)
    }

    /// The audience admits them (VTI-EVT-020): an active member whom the scope and the rule
    /// both admit.
    #[must_use]
    pub fn in_audience(&self, audience: &Value, schema: &[FieldDef]) -> bool {
        self.active_member
            && self
                .subject
                .as_ref()
                .is_some_and(|s| audience_admits(audience, s, schema))
    }
}

/// Whether `audience` admits `subject` (VTI-EVT-020).
#[must_use]
pub fn audience_admits(audience: &Value, subject: &Subject, schema: &[FieldDef]) -> bool {
    if !subject.active {
        return false;
    }
    let names = |k: &str| -> BTreeSet<String> {
        audience
            .get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    let scope = match audience.get("scope").and_then(Value::as_str) {
        Some("members") => true,
        Some("groups") => names("groups").iter().any(|g| subject.groups.contains(g)),
        Some("roles") => names("roles").contains(&subject.role),
        _ => false,
    };
    scope
        && audience
            .get("rule")
            .is_none_or(|rule| crate::groups::dynamic::admits(rule, subject, schema))
}

// ─── what is answered ────────────────────────────────────────────────────

fn stamp(t: SystemTime) -> String {
    clock::secs(t)
}

/// `Calendar` as the wire states it.
#[must_use]
pub fn calendar_wire(cal: &Calendar) -> Value {
    let mut o = Map::new();
    o.insert("calendarId".into(), json!(cal.calendar_id));
    o.insert("name".into(), json!(cal.name));
    if let Some(d) = &cal.description {
        o.insert("description".into(), json!(d));
    }
    if let Some(c) = &cal.color {
        o.insert("color".into(), json!(c));
    }
    if let Some(g) = &cal.group_id {
        o.insert("groupId".into(), json!(g));
    }
    if cal.community {
        o.insert("community".into(), json!(true));
    }
    if let Some(r) = cal.default_roster {
        o.insert("defaultRoster".into(), json!(r.as_str()));
    }
    if cal.self_check_in != SelfCheckIn::None {
        o.insert("selfCheckIn".into(), json!(cal.self_check_in.as_str()));
    }
    if let Some(c) = cal.counts_attendance {
        o.insert("countsAttendance".into(), json!(c));
    }
    if !cal.default_reminder_minutes.is_empty() {
        o.insert(
            "defaultReminderMinutes".into(),
            json!(cal.default_reminder_minutes),
        );
    }
    o.insert(
        "state".into(),
        json!(match cal.state {
            CalendarState::Active => "active",
            CalendarState::Archived => "archived",
        }),
    );
    o.insert("createdAt".into(), json!(stamp(cal.created_at)));
    Value::Object(o)
}

/// `Count` for someone who is not a host (VTI-EVT-054); `None` where it is not shown.
#[must_use]
pub fn count_for(ev: &EventRecord, going: u32, host: bool) -> Option<Value> {
    if host {
        return Some(json!({ "exact": going }));
    }
    if !ev.show_count {
        return None;
    }
    let k = ev.threshold();
    Some(if going >= k {
        json!({ "exact": going })
    } else {
        json!({ "fewerThan": k })
    })
}

/// `Event` as the caller may see it.
#[must_use]
pub fn event_wire(ev: &EventRecord, host: bool, regs: &[Registration], hosts: &[String]) -> Value {
    let mut o = Map::new();
    o.insert("eventId".into(), json!(ev.event_id));
    o.insert("calendarId".into(), json!(ev.calendar_id));
    o.insert("kind".into(), json!(ev.kind));
    o.insert("status".into(), json!(ev.status.as_str()));
    o.insert("title".into(), json!(ev.title));
    if let Some(d) = &ev.description {
        o.insert("description".into(), json!(d));
    }
    o.insert(
        "when".into(),
        serde_json::to_value(&ev.when).unwrap_or(Value::Null),
    );
    if let Some(p) = &ev.place_summary {
        o.insert("placeSummary".into(), json!(p));
    }
    if let Some(a) = &ev.access {
        let public = a.get("public").and_then(Value::as_bool).unwrap_or(false);
        if host || public {
            o.insert("access".into(), a.clone());
        }
    }
    // VTI-BKG-050: a booking's audience is its parties alone (`vtc/events/show` and `list`
    // 0.5), whatever an older record stored; it is never answered as every member.
    let audience = if ev.is_booking() {
        json!({ "scope": "parties" })
    } else {
        ev.audience.clone()
    };
    o.insert("audience".into(), audience);
    o.insert("registration".into(), ev.registration.clone());
    o.insert("roster".into(), json!(ev.roster.as_str()));
    if ev.show_count {
        o.insert("showCount".into(), json!(true));
    }
    if let Some(k) = ev.count_threshold {
        o.insert("countThreshold".into(), json!(k));
    }
    o.insert("listed".into(), json!(ev.listed));
    if let Some(a) = &ev.accessibility {
        o.insert("accessibility".into(), a.clone());
    }
    if !ev.suggested_reminder_minutes.is_empty() {
        o.insert(
            "suggestedReminderMinutes".into(),
            json!(ev.suggested_reminder_minutes),
        );
    }
    if !hosts.is_empty() {
        o.insert("hosts".into(), json!(hosts));
    }
    if ev.invite != invitations::InviteMode::None {
        o.insert("invite".into(), json!(ev.invite.as_str()));
    }
    if ev.members_may_invite {
        o.insert("membersMayInvite".into(), json!(true));
    }
    if let Some(id) = &ev.identity {
        // The authority's expiry is the hosts' to see (VTI-EVT-142).
        let mut identity = json!({ "did": id.did });
        if host {
            identity["authorityValidUntil"] = json!(stamp(id.authority.valid_until));
        }
        o.insert("identity".into(), identity);
    }
    if ev.guests != GuestAdmission::None {
        o.insert("guests".into(), json!(ev.guests.as_str()));
    }
    if ev.tickets {
        o.insert("tickets".into(), json!(true));
    }
    if let Some(c) = ev.counts_attendance {
        o.insert("countsAttendance".into(), json!(c));
    }
    if let Some(b) = &ev.attendance_badge {
        o.insert("attendanceBadge".into(), json!(b));
    }
    if let Some(r) = &ev.recurrence {
        o.insert("recurrence".into(), recurrence_wire(r, host));
        o.insert(
            "registrationScope".into(),
            json!(ev.registration_scope.unwrap_or(RegScope::Series).as_str()),
        );
    }
    if ev.identified {
        o.insert("identified".into(), json!(true));
    }
    if !ev.related_to.is_empty() {
        o.insert("relatedTo".into(), json!(ev.related_to));
    }
    if let Some(a) = &ev.anonymity {
        o.insert("anonymity".into(), a.clone());
    }
    // On a series registered by occurrence, the counts are its next occurrence's
    // (VTI-EVT-195): each occurrence has its places on its own.
    let counted = match (ev.registration_scope, &ev.recurrence) {
        (Some(RegScope::Occurrence), Some(_)) => {
            let now = SystemTime::now();
            let next = series::all(ev).ok().and_then(|all| {
                all.into_iter()
                    .find(|o| !o.cancelled && o.end > now)
                    .map(|o| o.original)
            });
            regs_for(regs, Some(next.as_deref().unwrap_or("")))
        }
        _ => regs.to_vec(),
    };
    let going = places_taken(&counted);
    if let Some(c) = count_for(ev, going, host) {
        o.insert("goingCount".into(), c);
    }
    let settings = ev.settings();
    if let Some(cap) = settings.capacity {
        o.insert("full".into(), json!(going >= cap));
    }
    o.insert("sequence".into(), json!(ev.sequence));
    if let Some(r) = &ev.cancel_reason {
        o.insert("cancelReason".into(), json!(r));
    }
    if let Some(t) = ev.published_at {
        o.insert("publishedAt".into(), json!(stamp(t)));
    }
    if let Some(t) = ev.cancelled_at {
        o.insert("cancelledAt".into(), json!(stamp(t)));
    }
    o.insert("createdAt".into(), json!(stamp(ev.created_at)));
    o.insert("updatedAt".into(), json!(stamp(ev.updated_at)));
    Value::Object(o)
}

/// A series' recurrence as `host` may see it: an occurrence's access details only where the
/// reader would see the event's (VTI-EVT-060).
#[must_use]
pub fn recurrence_wire(recurrence: &Value, host: bool) -> Value {
    let mut r = recurrence.clone();
    if !host
        && let Some(over) = r
            .get_mut("recurrenceOverrides")
            .and_then(Value::as_object_mut)
    {
        for o in over.values_mut() {
            let public = o
                .pointer("/access/public")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !public && let Some(m) = o.as_object_mut() {
                m.remove("access");
            }
        }
    }
    r
}

/// `Registration` in full: the registrant's and the hosts' view (VTI-EVT-053).
#[must_use]
pub fn registration_wire(reg: &Registration, regs: &[Registration]) -> Value {
    let mut o = Map::new();
    o.insert("registrationId".into(), json!(reg.registration_id));
    o.insert("eventId".into(), json!(reg.event_id));
    if let Some(occ) = &reg.occurrence {
        o.insert("occurrence".into(), json!(occ));
    }
    match (&reg.registrant_did, reg.entry_id.strip_prefix("tag:")) {
        (Some(did), _) => o.insert("registrantDid".into(), json!(did)),
        // An anonymous registration's only identifier is its tag (VTI-EVT-213).
        (None, Some(tag)) => o.insert("tag".into(), json!(tag)),
        (None, None) => o.insert("entryId".into(), json!(reg.entry_id)),
    };
    o.insert("status".into(), json!(reg.status.as_str()));
    o.insert("guests".into(), json!(reg.guests));
    if let Some(a) = &reg.answers {
        o.insert("answers".into(), a.clone());
    }
    if let Some(c) = &reg.code_of_conduct_acknowledged {
        o.insert("codeOfConductAcknowledged".into(), json!(c));
    }
    if reg.status == RegStatus::Waitlisted
        && let Some(p) = waitlist_position(
            &regs_for(regs, reg.occurrence.as_deref()),
            &reg.registration_id,
        )
    {
        o.insert("waitlistPosition".into(), json!(p));
    }
    o.insert("roster".into(), json!(reg.roster.as_str()));
    o.insert("eventSequence".into(), json!(reg.event_sequence));
    if let Some(n) = &reg.note {
        o.insert("note".into(), json!(n));
    }
    o.insert("createdAt".into(), json!(stamp(reg.created_at)));
    o.insert("updatedAt".into(), json!(stamp(reg.updated_at)));
    Value::Object(o)
}

/// What another registrant sees of one on a `visible` roster (VTI-EVT-053).
#[must_use]
pub fn roster_item(reg: &Registration) -> Value {
    // VTI-EVT-230: a persona is named by its persona identifier, never by the member.
    let mut item = json!({
        "status": reg.status.as_str(),
        "guests": reg.guests,
    });
    match (&reg.registrant_did, reg.persona) {
        (Some(did), true) => item["registrantDid"] = json!(did),
        _ => item["entryId"] = json!(reg.entry_id),
    }
    item
}

/// Who a `visible` roster names (VTI-EVT-053, 134, 153, 213, 230): a member registered by
/// the identifier they are a member by, or a member registered under a persona. A partner's
/// member and a guest are counted in `othersGoing`; an anonymous registration is neither
/// named nor counted there.
#[must_use]
pub fn roster_names(reg: &Registration) -> bool {
    // Only the PCS door (feature `vetting-pcs`) makes an anonymous registration.
    #[cfg(feature = "vetting-pcs")]
    if anonymity::is_anonymous_key(&reg.entry_id) {
        return false;
    }
    match &reg.registrant_did {
        None => true,
        Some(_) => reg.persona && !reg.guest,
    }
}

/// Whether a `visible` roster counts `reg` in `othersGoing` rather than naming it: a
/// partner's member or a guest (VTI-EVT-134, VTI-EVT-153).
#[must_use]
pub fn roster_counts_only(reg: &Registration) -> bool {
    reg.registrant_did.is_some() && !roster_names(reg)
}

/// `EventRef`: what a receipt says of the event (VTI-EVT-092).
#[must_use]
pub fn event_ref(ev: &EventRecord) -> Value {
    event_ref_for(ev, None)
}

/// `EventCheckIn` as door staff and the registrant see it.
/// A registrant's check-in to `occurrence` (VTI-EVT-195), or to the event.
#[must_use]
pub fn check_in_wire_for(reg: &Registration, occurrence: Option<&str>) -> Value {
    let Some(c) = reg.check_in_for(occurrence) else {
        return Value::Null;
    };
    let kind = if reg.guest {
        "guest"
    } else if reg.registrant_did.is_some() {
        "partner"
    } else {
        "member"
    };
    let mut o = Map::new();
    o.insert("registrationId".into(), json!(reg.registration_id));
    o.insert("registrantKind".into(), json!(kind));
    match &reg.registrant_did {
        Some(did) => o.insert("registrantDid".into(), json!(did)),
        None => o.insert("entryId".into(), json!(reg.entry_id)),
    };
    o.insert("method".into(), json!(c.method.as_str()));
    o.insert("checkedInAt".into(), json!(stamp(c.at)));
    if let Some(by) = &c.by {
        o.insert("checkedInBy".into(), json!(by));
    }
    o.insert("counts".into(), json!(c.counts));
    Value::Object(o)
}

/// `EventRef` for a receipt concerning one occurrence of a series registered by occurrence
/// (VTI-EVT-194): the occurrence named, and its time after any change to it.
#[must_use]
pub fn event_ref_for(ev: &EventRecord, occurrence: Option<&str>) -> Value {
    let occ = occurrence.and_then(|o| series::find(ev, o).ok().flatten());
    let when = occ.as_ref().map_or(&ev.when, |o| &o.when);
    let mut r = json!({
        "eventId": ev.event_id,
        "title": occ.as_ref().and_then(|o| o.title.clone()).unwrap_or_else(|| ev.title.clone()),
        "when": serde_json::to_value(when).unwrap_or(Value::Null),
        "status": ev.status.as_str(),
        "sequence": ev.sequence,
    });
    if let Some(o) = occurrence {
        r["occurrence"] = json!(o);
    }
    // What a registrant's agent needs to remind and to show where, without reading the event
    // itself (VTI-CAL-041, VTI-CAL-011): the hosts' suggested reminders and the coarse place.
    if !ev.suggested_reminder_minutes.is_empty() {
        r["suggestedReminderMinutes"] = json!(ev.suggested_reminder_minutes);
    }
    if let Some(p) = &ev.place_summary {
        r["placeSummary"] = json!(p);
    }
    r
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn durations_parse_as_jscalendar_states_them() {
        assert_eq!(parse_duration("PT1H30M"), Some(clock::minutes(90)));
        assert_eq!(parse_duration("P1D"), Some(clock::days(1)));
        assert_eq!(parse_duration("P2W"), Some(7 * clock::days(2)));
        assert_eq!(
            parse_duration("P1DT2H"),
            Some(clock::days(1) + clock::hours(2))
        );
        for bad in ["P", "PT", "1H", "PT1H1H", "PM1T", "P1M", "PT30M1H", "P1DT"] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
    }

    fn when(start: &str, tz: &str, duration: &str) -> When {
        When {
            start: start.into(),
            time_zone: tz.into(),
            duration: duration.into(),
            show_without_time: None,
        }
    }

    /// VTI-EVT-005: local time in its zone, so London in winter is UTC and in summer an hour
    /// ahead.
    #[test]
    fn vti_evt_005_local_time_is_read_in_its_zone() {
        let (s, e) = when("2026-11-30T18:30:00", "Europe/London", "PT1H30M")
            .interval()
            .unwrap();
        assert_eq!(stamp(s), "2026-11-30T18:30:00Z");
        assert_eq!(stamp(e), "2026-11-30T20:00:00Z");
        let (s, _) = when("2026-07-01T18:30:00", "Europe/London", "PT1H")
            .interval()
            .unwrap();
        assert_eq!(stamp(s), "2026-07-01T17:30:00Z");
    }

    /// A skipped local time moves forward; a repeated one takes the first (RFC 5545 §3.3.5).
    #[test]
    fn vti_evt_005_daylight_saving_gaps_and_folds() {
        // Clocks go forward at 01:00 on 29 March 2026 in London: 01:30 does not exist. It is
        // read with the offset before the gap (GMT), so 01:30Z — 02:30 BST, moved forward by
        // the gap's hour — never the gap's end (RFC 5545 §3.3.5).
        let (s, _) = when("2026-03-29T01:30:00", "Europe/London", "PT1H")
            .interval()
            .unwrap();
        assert_eq!(stamp(s), "2026-03-29T01:30:00Z");
        // Clocks go back at 02:00 on 25 October 2026: 01:30 happens twice; the first is BST.
        let (s, _) = when("2026-10-25T01:30:00", "Europe/London", "PT1H")
            .interval()
            .unwrap();
        assert_eq!(stamp(s), "2026-10-25T00:30:00Z");
    }

    #[test]
    fn vti_evt_005_unknown_zones_and_all_day_shape_are_refused() {
        assert_eq!(
            when("2026-11-30T18:30:00", "Mars/Olympus", "PT1H").interval(),
            Err(WhenError::TimeZoneUnknown("Mars/Olympus".into()))
        );
        let mut w = when("2026-11-30T09:00:00", "Europe/London", "P1D");
        w.show_without_time = Some(true);
        assert!(matches!(w.interval(), Err(WhenError::Invalid(_))));
        let mut w = when("2026-11-30T00:00:00", "Europe/London", "PT5H");
        w.show_without_time = Some(true);
        assert!(matches!(w.interval(), Err(WhenError::Invalid(_))));
        let mut w = when("2026-11-30T00:00:00", "Europe/London", "P2D");
        w.show_without_time = Some(true);
        assert!(w.interval().is_ok());
    }

    pub(crate) fn reg(id: &str, status: RegStatus, guests: u32, at: i64) -> Registration {
        let t = clock::from_unix_secs(1_800_000_000 + at).unwrap();
        Registration {
            registration_id: id.into(),
            event_id: "evt_x".into(),
            entry_id: format!("dir_{id}"),
            registrant_did: None,
            status,
            guests,
            answers: None,
            code_of_conduct_acknowledged: None,
            waitlisted_at: (status == RegStatus::Waitlisted).then_some(t),
            roster: Roster::Hidden,
            event_sequence: 0,
            note: None,
            guest: false,
            persona: false,
            checked_in: None,
            ticket: None,
            ticket_slot: None,
            occurrence: None,
            occurrence_check_ins: Default::default(),
            created_at: t,
            updated_at: t,
        }
    }

    /// VTI-EVT-053, 134, 153, 213, 230: who a `visible` roster names, and who it only counts.
    #[test]
    fn vti_evt_230_roster_names_members_and_personas_and_counts_the_rest() {
        let member = reg("m", RegStatus::Going, 0, 0);
        assert!(roster_names(&member) && !roster_counts_only(&member));
        assert_eq!(roster_item(&member)["entryId"], "dir_m");

        let mut persona = reg("p", RegStatus::Going, 0, 0);
        persona.entry_id = "did:key:zPersona".into();
        persona.registrant_did = Some("did:key:zPersona".into());
        persona.persona = true;
        assert!(roster_names(&persona) && !roster_counts_only(&persona));
        let item = roster_item(&persona);
        assert_eq!(item["registrantDid"], "did:key:zPersona");
        assert!(item.get("entryId").is_none());

        let mut partner = reg("q", RegStatus::Going, 0, 0);
        partner.registrant_did = Some("did:key:zPartner".into());
        assert!(!roster_names(&partner) && roster_counts_only(&partner));

        let mut guest = partner.clone();
        guest.guest = true;
        assert!(!roster_names(&guest) && roster_counts_only(&guest));

        #[cfg(feature = "vetting-pcs")]
        {
            let mut anonymous = reg("a", RegStatus::Going, 0, 0);
            anonymous.entry_id = anonymity::anonymous_key("tag0");
            assert!(!roster_names(&anonymous) && !roster_counts_only(&anonymous));
        }
    }

    pub(crate) fn event_with(registration: Value) -> EventRecord {
        let t = SystemTime::now();
        EventRecord {
            event_id: "evt_x".into(),
            calendar_id: "cal_x".into(),
            kind: "event".into(),
            status: Lifecycle::Published,
            title: "t".into(),
            description: None,
            when: when("2026-11-30T18:30:00", "Europe/London", "PT1H"),
            place_summary: None,
            access: None,
            audience: json!({ "scope": "members" }),
            registration,
            roster: Roster::Hidden,
            show_count: false,
            count_threshold: None,
            listed: true,
            accessibility: None,
            suggested_reminder_minutes: Vec::new(),
            invite: Default::default(),
            members_may_invite: false,
            sequence: 3,
            cancel_reason: None,
            published_at: None,
            cancelled_at: None,
            created_at: t,
            updated_at: t,
            identity: None,
            guests: Default::default(),
            tickets: false,
            counts_attendance: None,
            attendance_badge: None,
            recurrence: None,
            registration_scope: None,
            identified: false,
            related_to: Vec::new(),
            anonymity: None,
            booking: None,
            booking_hosts: Vec::new(),
            created_by: "dir_creator".into(),
        }
    }

    /// VTI-EVT-033: places count plus-ones; maybe holds none; the waitlist moves in order, each
    /// that fits.
    #[test]
    fn vti_evt_033_capacity_and_the_waitlist() {
        let ev = event_with(json!({ "mode": "open", "capacity": 4, "waitlist": true }));
        let regs = vec![
            reg("a", RegStatus::Going, 1, 0),
            reg("b", RegStatus::Maybe, 3, 1),
            reg("c", RegStatus::Waitlisted, 2, 2),
            reg("d", RegStatus::Waitlisted, 0, 3),
            reg("e", RegStatus::Waitlisted, 0, 4),
        ];
        assert_eq!(places_taken(&regs), 2);
        assert_eq!(waitlist_position(&regs, "d"), Some(2));
        let moved = promote(&ev, &regs, SystemTime::now());
        // c (3 people) does not fit beside 2 going; d and e do, in order.
        let ids: Vec<&str> = moved.iter().map(|r| r.registration_id.as_str()).collect();
        assert_eq!(ids, ["d", "e"]);
        assert!(
            moved
                .iter()
                .all(|r| r.status == RegStatus::Going && r.event_sequence == 3)
        );
    }

    /// VTI-CAL-041: the receipt's and `mine/list`'s `EventRef` carries the hosts' suggested
    /// reminders and the place hint, so a registrant's agent need not read the event; neither
    /// appears when the event has none.
    #[test]
    fn vti_cal_041_event_ref_carries_reminders_and_place() {
        let mut ev = event_with(json!({ "mode": "open" }));
        let bare = event_ref(&ev);
        assert!(bare.get("suggestedReminderMinutes").is_none());
        assert!(bare.get("placeSummary").is_none());
        ev.suggested_reminder_minutes = vec![1440, 60];
        ev.place_summary = Some("Central London".into());
        let r = event_ref(&ev);
        assert_eq!(r["suggestedReminderMinutes"], json!([1440, 60]));
        assert_eq!(r["placeSummary"], json!("Central London"));
    }

    /// VTI-EVT-054: hosts see the exact count; others only with `showCount`, and below the
    /// threshold as `fewerThan`.
    #[test]
    fn vti_evt_054_counts_below_the_threshold_are_not_exact() {
        let mut ev = event_with(json!({ "mode": "open" }));
        assert_eq!(count_for(&ev, 3, true), Some(json!({ "exact": 3 })));
        assert_eq!(count_for(&ev, 3, false), None);
        ev.show_count = true;
        assert_eq!(count_for(&ev, 3, false), Some(json!({ "fewerThan": 5 })));
        assert_eq!(count_for(&ev, 5, false), Some(json!({ "exact": 5 })));
        ev.count_threshold = Some(10);
        assert_eq!(count_for(&ev, 9, false), Some(json!({ "fewerThan": 10 })));
    }
}
