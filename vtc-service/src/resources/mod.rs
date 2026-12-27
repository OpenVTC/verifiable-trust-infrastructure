//! Bookable resources (`vtc/resources/*`, VTI-RES-001 – 063): the rooms, equipment and vehicles
//! a community owns, booked by its members.
//!
//! # A resource is a community-owned booking page
//!
//! A resource offers time as a booking page does ([`crate::booking`], VTI-BKG-020 – 032): weekly
//! windows of local time with dated exceptions, buffers, a minimum notice and a horizon, and the
//! same tiers — `members`, `known`, `guests` — each proven, never asserted (VTI-RES-010, 011). Its
//! availability is read with [`bk::read_availability`] and its tiers checked and applied with
//! the booking pages' own rules ([`bk::meeting_types_problem`], [`bk::rule_admits`]); only what
//! differs — a booking of any length within the resource's bounds, starting on its step, and a
//! community rather than a member as the host — lives here.
//!
//! # A booking is for an event, or standalone
//!
//! A booking **for an event** is made by one of its hosts and takes the event's span, or one
//! occurrence's (VTI-RES-012, 020). It follows the event: [`moves_for`] moves it with the event or
//! the move is refused `resourceTaken`, and [`release`] ends it when the event or occurrence is
//! cancelled or deleted (VTI-RES-040, 041). A **standalone** booking is made by a booker the
//! resource's tiers admit; a member's is an unlisted event of its own — a booking event whose only
//! host and party is the member — so it reaches their calendar, and a non-member's is a booking
//! alone, the community's signed reply its receipt (VTI-RES-023).
//!
//! # Who booked is not public
//!
//! A booking is read only by the resource's managers, its booker and — for an event — that
//! event's hosts (VTI-RES-050); everyone else sees the resource's time as merged booked intervals
//! and free slots ([`booked`], VTI-RES-051). A manager learns an event only by its identifier
//! (VTI-RES-052).
//!
//! # Storage
//!
//! Resources and their bookings live in the `events` keyspace beside the events they are booked
//! for, under their own prefixes, written under the events' write lock — so a booking and the
//! event it follows change together — and are backed up with them.

use crate::clock;
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::booking::{self as bk, Interval, Proven, Tier};
use crate::community_events::{self as ce, EventRecord, Lifecycle};
use crate::directory::model::FieldDef;
use crate::server::AppState;

/// The widest range `vtc/resources/slots/list` answers.
pub const MAX_SLOT_RANGE_DAYS: i64 = 62;

/// The widest range `vtc/resources/bookings/list` answers.
pub const MAX_LIST_RANGE_DAYS: i64 = 366;

/// The most slots one answer carries.
pub const MAX_SLOTS: usize = 2000;

/// A resource's defaults where it names none (`Resource` in `vtc/resources/_shared/0.1`).
pub const DEFAULT_MINIMUM_LENGTH: u32 = 15;
pub const DEFAULT_MAXIMUM_LENGTH: u32 = 1440;
pub const DEFAULT_STEP: u32 = 15;
pub const DEFAULT_HORIZON_DAYS: u32 = 90;

// ─── records ─────────────────────────────────────────────────────────────

/// `ResourceStatus` (VTI-RES-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    Active,
    Retired,
}

impl Status {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retired => "retired",
        }
    }
}

/// One resource (VTI-RES-001). Its availability and tiers are kept as received and checked
/// ([`settings_problem`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resource {
    pub resource_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `ResourceKind`, fixed when it is created.
    pub kind: String,
    pub status: Status,
    /// `ResourceUse`: `events`, `standalone` or `both`.
    #[serde(rename = "use")]
    pub use_: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place_summary: Option<String>,
    pub availability: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_before_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_after_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_length_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_length_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_step_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_notice_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub horizon_days: Option<u32>,
    /// `BookingTierRule`s, as received. Empty: the `members` tier alone (VTI-RES-011).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tiers: Vec<Value>,
    /// The handle of the resource's guest link, which a guest presents as `linkCode`
    /// (VTI-RES-013). Held only while the resource offers the `guests` tier: issued when it first
    /// does, replaced on rotation, cleared when it stops or the resource is retired (VTI-RES-014).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_code: Option<String>,
    /// The manager who created it, by their identifier.
    pub created_by: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub retired_at: Option<SystemTime>,
}

/// The members of a resource a manager sets (`vtc/resources/create`, `update`): what `update`
/// replaces where present and leaves where absent (item 4). `kind` is fixed at creation.
pub const SETTINGS: &[&str] = &[
    "name",
    "description",
    "use",
    "capacity",
    "placeSummary",
    "availability",
    "bufferBeforeMinutes",
    "bufferAfterMinutes",
    "minimumLengthMinutes",
    "maximumLengthMinutes",
    "slotStepMinutes",
    "minimumNoticeMinutes",
    "horizonDays",
    "tiers",
];

impl Resource {
    /// May be booked for events (VTI-RES-012).
    #[must_use]
    pub fn for_events(&self) -> bool {
        self.use_ != "standalone"
    }

    /// May be booked standalone (VTI-RES-012).
    #[must_use]
    pub fn standalone(&self) -> bool {
        self.use_ != "events"
    }

    #[must_use]
    pub fn active(&self) -> bool {
        self.status == Status::Active
    }

    /// Whether it offers the `guests` tier (VTI-RES-013).
    #[must_use]
    pub fn offers_guests(&self) -> bool {
        self.tiers
            .iter()
            .any(|rule| rule.get("tier").and_then(Value::as_str) == Some(Tier::Guests.as_str()))
    }

    /// Bring the guest link in line with the tiers and status (VTI-RES-013, 014): issued when an
    /// active resource first offers `guests`, cleared when it stops or the resource is retired.
    /// Returns whether a new link was issued.
    pub fn settle_link(&mut self) -> bool {
        if self.active() && self.offers_guests() {
            if self.link_code.is_none() {
                self.link_code = Some(bk::new_link_code());
                return true;
            }
        } else {
            self.link_code = None;
        }
        false
    }

    /// Issue a new guest link and revoke the old in the same change (VTI-RES-014). `false`, and
    /// nothing changed, where the resource does not offer `guests`.
    pub fn rotate_link(&mut self) -> bool {
        if !(self.active() && self.offers_guests()) {
            return false;
        }
        self.link_code = Some(bk::new_link_code());
        true
    }

    /// Whether `code` is the current guest link's code (VTI-RES-014): a revoked or stale code,
    /// or one presented while `guests` is not offered, proves nothing.
    #[must_use]
    pub fn link_matches(&self, code: &str) -> bool {
        self.offers_guests() && self.link_code.as_deref() == Some(code)
    }

    #[must_use]
    pub fn min_len(&self) -> u32 {
        self.minimum_length_minutes
            .unwrap_or(DEFAULT_MINIMUM_LENGTH)
    }

    #[must_use]
    pub fn max_len(&self) -> u32 {
        self.maximum_length_minutes
            .unwrap_or(DEFAULT_MAXIMUM_LENGTH)
    }

    #[must_use]
    pub fn step(&self) -> u32 {
        self.slot_step_minutes.unwrap_or(DEFAULT_STEP).max(1)
    }

    /// Kept free before and after each booking (VTI-RES-010).
    #[must_use]
    pub fn buffers(&self) -> (Duration, Duration) {
        (
            clock::minutes(i64::from(self.buffer_before_minutes.unwrap_or(0))),
            clock::minutes(i64::from(self.buffer_after_minutes.unwrap_or(0))),
        )
    }

    /// The tier rules, read as a booking page's meeting type reads them: the stated ones, or the
    /// `members` tier alone (VTI-RES-011).
    #[must_use]
    pub fn as_type(&self) -> Value {
        let tiers = if self.tiers.is_empty() {
            vec![json!({ "tier": "members" })]
        } else {
            self.tiers.clone()
        };
        json!({ "meetingTypeId": "resource", "tiers": tiers })
    }

    /// Whether `length` minutes is a booking it takes (VTI-RES-012).
    #[must_use]
    pub fn takes(&self, length: Duration) -> bool {
        let m = i64::try_from(length.as_secs() / 60).unwrap_or(i64::MAX);
        length.as_secs().is_multiple_of(60)
            && m >= i64::from(self.min_len())
            && m <= i64::from(self.max_len())
    }
}

/// `ResourceBookingStatus` (VTI-RES-021, 022, 024, 041).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BookingStatus {
    Pending,
    Confirmed,
    Declined,
    Cancelled,
    Released,
}

impl BookingStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::Declined => "declined",
            Self::Cancelled => "cancelled",
            Self::Released => "released",
        }
    }
}

/// `ResourceReleaseReason` (VTI-RES-041).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ReleaseReason {
    EventCancelled,
    EventDeleted,
    OccurrenceCancelled,
    ResourceRetired,
}

impl ReleaseReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EventCancelled => "eventCancelled",
            Self::EventDeleted => "eventDeleted",
            Self::OccurrenceCancelled => "occurrenceCancelled",
            Self::ResourceRetired => "resourceRetired",
        }
    }
}

/// One booking of a resource (VTI-RES-020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Booking {
    pub booking_id: String,
    pub resource_id: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub start: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub end: SystemTime,
    /// The event it is for; for a member's standalone booking, the event it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// For a booking for one occurrence of a series: its original start (VTI-EVT-191).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub standalone: bool,
    pub tier: Tier,
    pub status: BookingStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_because: Option<ReleaseReason>,
    /// The key it is kept under for its booker: their directory entry, or the DID they signed as.
    pub booker_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub booker_entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub booker_did: Option<String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
}

impl Booking {
    /// Still holding its slot: `pending` or `confirmed` (VTI-RES-021).
    #[must_use]
    pub fn live(&self) -> bool {
        matches!(
            self.status,
            BookingStatus::Pending | BookingStatus::Confirmed
        )
    }

    #[must_use]
    pub fn interval(&self) -> Interval {
        Interval {
            start: self.start,
            end: self.end,
        }
    }

    /// A member's standalone booking: one that is an event of its own (VTI-RES-023).
    #[must_use]
    pub fn own_event(&self) -> Option<&str> {
        self.event_id.as_deref().filter(|_| self.standalone)
    }
}

// ─── identifiers ─────────────────────────────────────────────────────────

#[must_use]
pub fn new_resource_id() -> String {
    ce::new_id_with("res")
}

#[must_use]
pub fn new_booking_id() -> String {
    ce::new_id_with("rbk")
}

// ─── storage ─────────────────────────────────────────────────────────────

fn resource_key(id: &str) -> String {
    format!("res:{id}")
}
fn booking_key(id: &str) -> String {
    format!("rbk:{id}")
}
fn resource_booking_key(res: &str, id: &str) -> String {
    format!("rbkr:{res}:{id}")
}
fn event_booking_key(ev: &str, id: &str) -> String {
    format!("rbke:{ev}:{id}")
}
fn booker_booking_key(booker: &str, id: &str) -> String {
    format!("rbkb:{booker}:{id}")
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
pub async fn get_resource(ks: &KeyspaceHandle, id: &str) -> Result<Option<Resource>, AppError> {
    ks.get(resource_key(id)).await
}

/// # Errors
/// A store failure.
pub async fn put_resource(ks: &KeyspaceHandle, r: &Resource) -> Result<(), AppError> {
    ks.insert(resource_key(&r.resource_id), r).await
}

/// Every resource, unordered.
///
/// # Errors
/// A store failure.
pub async fn resources(ks: &KeyspaceHandle) -> Result<Vec<Resource>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in ks.prefix_iter_raw(b"res:".to_vec()).await? {
        match serde_json::from_slice(&raw) {
            Ok(r) => out.push(r),
            Err(e) => tracing::warn!(error = %e, "a resource could not be read; skipped"),
        }
    }
    Ok(out)
}

/// # Errors
/// A store failure.
pub async fn get_booking(ks: &KeyspaceHandle, id: &str) -> Result<Option<Booking>, AppError> {
    ks.get(booking_key(id)).await
}

/// Store `b` and its indexes.
///
/// # Errors
/// A store failure.
pub async fn put_booking(ks: &KeyspaceHandle, b: &Booking) -> Result<(), AppError> {
    ks.insert_raw(
        resource_booking_key(&b.resource_id, &b.booking_id),
        Vec::new(),
    )
    .await?;
    ks.insert_raw(booker_booking_key(&b.booker_id, &b.booking_id), Vec::new())
        .await?;
    if let Some(ev) = &b.event_id {
        ks.insert_raw(event_booking_key(ev, &b.booking_id), Vec::new())
            .await?;
    }
    ks.insert(booking_key(&b.booking_id), b).await
}

/// Remove `b` and its indexes (VTI-RES-061).
///
/// # Errors
/// A store failure.
pub async fn remove_booking(ks: &KeyspaceHandle, b: &Booking) -> Result<(), AppError> {
    ks.remove(resource_booking_key(&b.resource_id, &b.booking_id))
        .await?;
    ks.remove(booker_booking_key(&b.booker_id, &b.booking_id))
        .await?;
    if let Some(ev) = &b.event_id {
        ks.remove(event_booking_key(ev, &b.booking_id)).await?;
    }
    ks.remove(booking_key(&b.booking_id)).await
}

async fn bookings_under(ks: &KeyspaceHandle, prefix: &str) -> Result<Vec<Booking>, AppError> {
    let mut out = Vec::new();
    for id in ids_under(ks, prefix).await? {
        if let Some(b) = get_booking(ks, &id).await? {
            out.push(b);
        }
    }
    out.sort_by_key(|b| b.start);
    Ok(out)
}

/// Every booking of `resource`, earliest first.
///
/// # Errors
/// A store failure.
pub async fn bookings_of(ks: &KeyspaceHandle, resource: &str) -> Result<Vec<Booking>, AppError> {
    bookings_under(ks, &format!("rbkr:{resource}:")).await
}

/// Every booking for `event` (or that is it), earliest first.
///
/// # Errors
/// A store failure.
pub async fn bookings_for(ks: &KeyspaceHandle, event: &str) -> Result<Vec<Booking>, AppError> {
    bookings_under(ks, &format!("rbke:{event}:")).await
}

/// Every booking `booker` (a directory entry or a DID) made, earliest first.
///
/// # Errors
/// A store failure.
pub async fn bookings_by(ks: &KeyspaceHandle, booker: &str) -> Result<Vec<Booking>, AppError> {
    bookings_under(ks, &format!("rbkb:{booker}:")).await
}

// ─── checking what a manager sends ───────────────────────────────────────

/// Why a resource's settings cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// VTI-RES-010, VTI-BKG-020: the member at fault and the reason.
    Availability(String, String),
    /// VTI-RES-011, VTI-BKG-030.
    Tiers(String, String),
    /// VTI-RES-012: the shortest booking is longer than the longest.
    Length,
}

/// Why `r`'s availability, tiers or lengths cannot be used.
#[must_use]
pub fn settings_problem(r: &Resource) -> Option<Problem> {
    if let Err((field, reason)) = bk::read_availability(&r.availability, "availability.") {
        return Some(Problem::Availability(field, reason));
    }
    for (i, rule) in r.tiers.iter().enumerate() {
        if let Some(a) = rule.get("availability")
            && let Err((field, reason)) =
                bk::read_availability(a, &format!("tiers[{i}].availability."))
        {
            return Some(Problem::Availability(field, reason));
        }
    }
    if let Some((field, reason)) = bk::meeting_types_problem(&[r.as_type()]) {
        return Some(Problem::Tiers(
            field.replace("meetingTypes[0].", ""),
            reason,
        ));
    }
    if r.min_len() > r.max_len() {
        return Some(Problem::Length);
    }
    None
}

// ─── who the caller is to a resource ─────────────────────────────────────

/// The most trusted tier the caller proves for `r` (VTI-RES-011, VTI-BKG-031): `members` by
/// membership; else `known` where a known rule admits the partner or relationship they proved;
/// else `guests` with its link code. `None`: no tier.
#[must_use]
pub fn placement(r: &Resource, proven: &Proven, schema: &[FieldDef]) -> Option<Tier> {
    if proven.member.is_some() {
        return Some(Tier::Members);
    }
    let t = r.as_type();
    if bk::rule_for(&t, Tier::Known)
        .is_some_and(|rule| bk::rule_admits(rule, Tier::Known, proven, schema))
    {
        return Some(Tier::Known);
    }
    proven.link.then_some(Tier::Guests)
}

/// `r`'s rule for `tier`, if it offers that tier and the rule admits this caller.
#[must_use]
pub fn admitting_rule(
    r: &Resource,
    tier: Tier,
    proven: &Proven,
    schema: &[FieldDef],
) -> Option<Value> {
    let t = r.as_type();
    bk::rule_for(&t, tier)
        .filter(|rule| bk::rule_admits(rule, tier, proven, schema))
        .cloned()
}

/// Whether any known rule of `r` names `partner`: a presentation naming none is refused
/// `presentationInvalid`.
#[must_use]
pub fn names_partner(r: &Resource, partner: &str) -> bool {
    bk::rule_for(&r.as_type(), Tier::Known).is_some_and(|rule| {
        rule.get("partners")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(partner)))
    })
}

// ─── time ────────────────────────────────────────────────────────────────

/// The time `bookings` hold, as anyone who may book the resource sees it (VTI-RES-051): every
/// live booking but `except`, widened by the buffers, merged.
#[must_use]
pub fn booked(r: &Resource, bookings: &[Booking], except: &BTreeSet<String>) -> Vec<Interval> {
    let (before, after) = r.buffers();
    bk::merge(
        bookings
            .iter()
            .filter(|b| b.live() && !except.contains(&b.booking_id))
            .map(|b| Interval {
                start: b.start - before,
                end: b.end + after,
            })
            .collect(),
    )
}

/// Whether `[start, end)` is clear of every live booking of `r` but `except`, buffers and all
/// (VTI-RES-010, 021).
#[must_use]
pub fn free(
    r: &Resource,
    bookings: &[Booking],
    except: &BTreeSet<String>,
    start: SystemTime,
    end: SystemTime,
) -> bool {
    let (before, after) = r.buffers();
    let padded = Interval {
        start: start - before,
        end: end + after,
    };
    let slot = Interval { start, end };
    !bookings
        .iter()
        .filter(|b| b.live() && !except.contains(&b.booking_id))
        .any(|b| {
            let theirs = Interval {
                start: b.start - before,
                end: b.end + after,
            };
            bk::overlaps(&padded, &b.interval()) || bk::overlaps(&slot, &theirs)
        })
}

/// Why a time is not offered — never told to a booker beyond the refusal it maps to
/// (VTI-BKG-041).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Offered,
    /// Outside the availability, the notice or the horizon, or off the step.
    NotOffered,
    /// Another booking holds it, or its buffers do.
    Taken,
    /// The booker's limit for the period.
    Limit,
}

/// A resource's offer to one tier (or, for a booking for an event, the resource's own), ready to
/// judge times against.
pub struct Offer<'a> {
    pub resource: &'a Resource,
    rule: Option<&'a Value>,
    availability: bk::Availability,
    rule_availability: Option<bk::Availability>,
    now: SystemTime,
}

impl<'a> Offer<'a> {
    /// `r`'s offer under `rule` (`None`: the resource's own, for a booking for an event).
    ///
    /// # Errors
    /// A stored availability that no longer reads (a zone a later database dropped).
    pub fn new(
        r: &'a Resource,
        rule: Option<&'a Value>,
        now: SystemTime,
    ) -> Result<Self, (String, String)> {
        Ok(Self {
            resource: r,
            rule,
            availability: bk::read_availability(&r.availability, "availability.")?,
            rule_availability: rule
                .and_then(|x| x.get("availability"))
                .map(|a| bk::read_availability(a, "availability."))
                .transpose()?,
            now,
        })
    }

    #[must_use]
    pub fn tz(&self) -> &jiff::tz::TimeZone {
        &self.availability.tz
    }

    /// The least notice, in minutes: the tier's, else the resource's (VTI-RES-011).
    #[must_use]
    pub fn notice(&self) -> Duration {
        let rule = self
            .rule
            .and_then(|r| r.get("minimumNoticeMinutes"))
            .and_then(Value::as_u64);
        clock::minutes(
            rule.unwrap_or(u64::from(self.resource.minimum_notice_minutes.unwrap_or(0))) as i64,
        )
    }

    fn earliest(&self) -> SystemTime {
        self.now + self.notice()
    }

    fn horizon(&self) -> SystemTime {
        self.now
            + clock::days(i64::from(
                self.resource.horizon_days.unwrap_or(DEFAULT_HORIZON_DAYS),
            ))
    }

    /// The windows offered across `[from, to)`: the resource's, within the tier's where it
    /// states its own.
    fn windows(&self, from: SystemTime, to: SystemTime) -> Vec<Interval> {
        let w = self.availability.intervals(from, to);
        match &self.rule_availability {
            Some(r) => bk::intersect(&w, &r.intervals(from, to)),
            None => w,
        }
    }

    /// Whether `[start, end)` fits wholly inside the availability, after the notice and before
    /// the horizon (VTI-RES-010).
    #[must_use]
    pub fn fits(&self, start: SystemTime, end: SystemTime) -> bool {
        if start < self.earliest() || end > self.horizon() || end <= start {
            return false;
        }
        self.windows(start - clock::days(1), end + clock::days(1))
            .iter()
            .any(|w| w.start <= start && end <= w.end)
    }

    /// Whether `start` is on the resource's step: a whole number of steps after local midnight
    /// in its zone (`slotStepMinutes`).
    #[must_use]
    pub fn on_step(&self, start: SystemTime) -> bool {
        let local = clock::local_in(start, &self.availability.tz);
        let minute_of_day = u32::try_from(i32::from(local.hour()) * 60 + i32::from(local.minute()))
            .unwrap_or_default();
        local.second() == 0
            && local.subsec_nanosecond() == 0
            && minute_of_day.is_multiple_of(self.resource.step())
    }

    /// The booker's limit for the period (`bookerLimit`): how many of their live bookings of
    /// the resource — standalone or for an event, since the tier's limit applies to both
    /// (VTI-RES-020) — start within a period of `start`, and how many it allows.
    #[must_use]
    pub fn over_limit(
        &self,
        booker: Option<&str>,
        start: SystemTime,
        bookings: &[Booking],
    ) -> bool {
        let (Some(limit), Some(key)) = (self.rule.and_then(|r| r.get("bookerLimit")), booker)
        else {
            return false;
        };
        let count = limit
            .get("count")
            .and_then(Value::as_u64)
            .unwrap_or(u64::MAX);
        let period =
            clock::days(limit.get("periodDays").and_then(Value::as_u64).unwrap_or(1) as i64);
        let near = bookings
            .iter()
            .filter(|b| b.live() && b.booker_id == key)
            .filter(|b| clock::abs_diff(b.start, start) < period)
            .count() as u64;
        near >= count
    }

    /// Judge a standalone booking of `[start, end)` by `booker` (VTI-RES-010, 011, 021).
    #[must_use]
    pub fn judge(
        &self,
        start: SystemTime,
        end: SystemTime,
        booker: Option<&str>,
        bookings: &[Booking],
    ) -> Verdict {
        if !self.on_step(start) || !self.fits(start, end) {
            return Verdict::NotOffered;
        }
        if !free(self.resource, bookings, &BTreeSet::new(), start, end) {
            return Verdict::Taken;
        }
        if self.over_limit(booker, start, bookings) {
            return Verdict::Limit;
        }
        Verdict::Offered
    }

    /// The free slots of `length` starting in `[from, to)`, earliest first, at most
    /// [`MAX_SLOTS`] (VTI-RES-010, `vtc/resources/slots/list` item 3).
    #[must_use]
    pub fn slots(
        &self,
        from: SystemTime,
        to: SystemTime,
        length: Duration,
        booker: Option<&str>,
        bookings: &[Booking],
    ) -> Vec<Interval> {
        let lo = from.max(self.earliest());
        let hi = to.min(self.horizon());
        if lo >= hi {
            return Vec::new();
        }
        let step = clock::minutes(i64::from(self.resource.step()));
        let mut out = Vec::new();
        for w in self.windows(lo - length, hi + length) {
            // The first start on the step at or after the window opens.
            let mut t = w.start.max(lo);
            let mut guard = 0;
            while !self.on_step(t) && guard < 24 * 60 {
                t += clock::seconds(60 - clock::unix_secs(t).rem_euclid(60));
                guard += 1;
            }
            while t < hi && t + length <= w.end {
                if self.judge(t, t + length, booker, bookings) == Verdict::Offered {
                    out.push(Interval {
                        start: t,
                        end: t + length,
                    });
                    if out.len() >= MAX_SLOTS {
                        return out;
                    }
                }
                t += step;
            }
        }
        out
    }
}

// ─── an event's bookings ─────────────────────────────────────────────────

/// The span a booking for `ev` takes: the event's whole span, or the occurrence's for a series
/// (VTI-RES-012). `Ok(None)`: `occurrence` names none of the series' (or was given for an event
/// that is not a series, or is missing for one that is).
///
/// # Errors
/// The event's time no longer reads.
pub fn span_of(
    ev: &EventRecord,
    occurrence: Option<&str>,
) -> Result<Option<(SystemTime, SystemTime)>, AppError> {
    let bad = |e: ce::WhenError| AppError::Internal(format!("event time: {e:?}"));
    match (&ev.recurrence, occurrence) {
        (None, None) => ev.interval().map(Some).map_err(bad),
        (Some(_), Some(o)) => Ok(ce::series::find(ev, o)
            .map_err(bad)?
            .filter(|x| !x.cancelled)
            .map(|x| (x.start, x.end))),
        _ => Ok(None),
    }
}

/// A booking moved to a new span.
#[derive(Debug, Clone)]
pub struct Move {
    pub booking: Booking,
    pub start: SystemTime,
    pub end: SystemTime,
    /// Renamed to another event, for a series split (VTI-RES-040).
    pub event_id: Option<String>,
    pub occurrence: Option<String>,
}

/// Whether every move in `moves` finds its resource free at the new time, the bookings being
/// moved apart (VTI-RES-040). Read under the events' write lock.
///
/// # Errors
/// A store failure.
pub async fn moves_fit(ks: &KeyspaceHandle, moves: &[Move]) -> Result<bool, AppError> {
    let moving: BTreeSet<String> = moves.iter().map(|m| m.booking.booking_id.clone()).collect();
    for m in moves {
        let Some(r) = get_resource(ks, &m.booking.resource_id).await? else {
            continue;
        };
        let bookings = bookings_of(ks, &r.resource_id).await?;
        if !free(&r, &bookings, &moving, m.start, m.end) {
            return Ok(false);
        }
        // Two moved bookings of one resource must clear each other too.
        let (before, after) = r.buffers();
        for o in moves {
            if o.booking.booking_id != m.booking.booking_id
                && o.booking.resource_id == r.resource_id
                && bk::overlaps(
                    &Interval {
                        start: m.start - before,
                        end: m.end + after,
                    },
                    &Interval {
                        start: o.start,
                        end: o.end,
                    },
                )
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Store each move (VTI-RES-040).
///
/// # Errors
/// A store failure.
pub async fn apply_moves(
    ks: &KeyspaceHandle,
    moves: &[Move],
    now: SystemTime,
) -> Result<(), AppError> {
    for m in moves {
        let mut b = m.booking.clone();
        if m.event_id.is_some() && m.event_id != b.event_id {
            // Renamed: drop the old event's index before storing the new one.
            remove_booking(ks, &b).await?;
            b.event_id.clone_from(&m.event_id);
        }
        if m.occurrence.is_some() {
            b.occurrence.clone_from(&m.occurrence);
        }
        b.start = m.start;
        b.end = m.end;
        b.updated_at = now;
        put_booking(ks, &b).await?;
    }
    Ok(())
}

/// The live bookings for `ev` (and `occurrence`, where given) that have not started.
///
/// # Errors
/// A store failure.
pub async fn upcoming_for(
    ks: &KeyspaceHandle,
    event_id: &str,
    occurrence: Option<&str>,
    now: SystemTime,
) -> Result<Vec<Booking>, AppError> {
    Ok(bookings_for(ks, event_id)
        .await?
        .into_iter()
        .filter(|b| b.live() && b.start > now && !b.standalone)
        .filter(|b| occurrence.is_none_or(|o| b.occurrence.as_deref() == Some(o)))
        .collect())
}

/// The moves an event's change of time asks for (VTI-RES-040): each upcoming booking for
/// `after` (or one occurrence of it) to its new span. A booking whose occurrence the change
/// leaves without a span is left for [`release`].
///
/// # Errors
/// A store failure, or the event's time no longer reads.
pub async fn moves_for(
    ks: &KeyspaceHandle,
    after: &EventRecord,
    occurrence: Option<&str>,
    now: SystemTime,
) -> Result<Vec<Move>, AppError> {
    let mut out = Vec::new();
    for b in upcoming_for(ks, &after.event_id, occurrence, now).await? {
        if let Some((start, end)) = span_of(after, b.occurrence.as_deref())?
            && (start != b.start || end != b.end)
        {
            out.push(Move {
                booking: b,
                start,
                end,
                event_id: None,
                occurrence: None,
            });
        }
    }
    Ok(out)
}

/// A room booked for `ev` whose capacity its places could exceed (VTI-RES-030): an event with no
/// capacity has no bound, so any room with one is exceeded. Returns the resource and its
/// capacity.
///
/// # Errors
/// A store failure.
pub async fn capacity_problem(
    ks: &KeyspaceHandle,
    ev: &EventRecord,
) -> Result<Option<(String, u32)>, AppError> {
    let places = ev.settings().capacity;
    for b in bookings_for(ks, &ev.event_id).await? {
        if !b.live() || b.standalone {
            continue;
        }
        if let Some(r) = get_resource(ks, &b.resource_id).await?
            && let Some(cap) = r.capacity
            && places.is_none_or(|p| p > cap)
        {
            return Ok(Some((r.resource_id, cap)));
        }
    }
    Ok(None)
}

/// End each of `bookings` that has not started, freeing its slot and recording why
/// (VTI-RES-041); a member's standalone booking among them has its event cancelled. Returns the
/// bookings released. Called under the events' write lock.
///
/// # Errors
/// A store failure.
pub async fn release(
    ks: &KeyspaceHandle,
    bookings: Vec<Booking>,
    reason: ReleaseReason,
    now: SystemTime,
) -> Result<Vec<Booking>, AppError> {
    let mut out = Vec::new();
    for mut b in bookings {
        if !b.live() || b.start <= now {
            continue;
        }
        b.status = BookingStatus::Released;
        b.released_because = Some(reason);
        b.updated_at = now;
        put_booking(ks, &b).await?;
        if let Some(ev) = b.own_event() {
            cancel_own_event(ks, ev, now).await?;
        }
        out.push(b);
    }
    Ok(out)
}

/// Release every upcoming booking for `event_id` (or one occurrence of it) (VTI-RES-041).
///
/// # Errors
/// A store failure.
pub async fn release_for_event(
    ks: &KeyspaceHandle,
    event_id: &str,
    occurrence: Option<&str>,
    reason: ReleaseReason,
    now: SystemTime,
) -> Result<Vec<Booking>, AppError> {
    let upcoming = upcoming_for(ks, event_id, occurrence, now).await?;
    release(ks, upcoming, reason, now).await
}

/// Cancel the event a member's standalone booking is (VTI-RES-023, 024, VTI-EVT-004).
///
/// # Errors
/// A store failure.
pub async fn cancel_own_event(
    ks: &KeyspaceHandle,
    event_id: &str,
    now: SystemTime,
) -> Result<(), AppError> {
    if let Some(mut ev) = ce::get_event(ks, event_id).await?
        && ev.status == Lifecycle::Published
    {
        ev.status = Lifecycle::Cancelled;
        ev.cancelled_at = Some(now);
        ev.sequence += 1;
        ev.updated_at = now;
        ce::put_event(ks, &ev).await?;
        ce::kick();
    }
    Ok(())
}

// ─── what is answered ────────────────────────────────────────────────────

fn stamp(t: SystemTime) -> String {
    clock::secs(t)
}

/// A resource's guest link (VTI-RES-013): an `https` trigger link from the community whose
/// handle is the link code (VTI-LNK-010, 033), as a booking page's is (VTI-BKG-004).
#[must_use]
pub fn link(link_host: &str, community_did: &str, code: &str) -> String {
    format!("https://{link_host}/t#_from={community_did}&_id={code}")
}

/// `Resource` as its managers see it (`tier == None`), or a booker in `tier` — with their own
/// tier's rule only (VTI-RES-051). The guest link is added by the caller, for managers only.
#[must_use]
pub fn resource_wire(r: &Resource, tier: Option<Tier>) -> Value {
    let mut o = Map::new();
    o.insert("resourceId".into(), json!(r.resource_id));
    o.insert("name".into(), json!(r.name));
    if let Some(d) = &r.description {
        o.insert("description".into(), json!(d));
    }
    o.insert("kind".into(), json!(r.kind));
    o.insert("status".into(), json!(r.status.as_str()));
    o.insert("use".into(), json!(r.use_));
    if let Some(c) = r.capacity {
        o.insert("capacity".into(), json!(c));
    }
    if let Some(p) = &r.place_summary {
        o.insert("placeSummary".into(), json!(p));
    }
    o.insert("availability".into(), r.availability.clone());
    for (k, v) in [
        ("bufferBeforeMinutes", r.buffer_before_minutes),
        ("bufferAfterMinutes", r.buffer_after_minutes),
        ("minimumLengthMinutes", r.minimum_length_minutes),
        ("maximumLengthMinutes", r.maximum_length_minutes),
        ("slotStepMinutes", r.slot_step_minutes),
        ("minimumNoticeMinutes", r.minimum_notice_minutes),
        ("horizonDays", r.horizon_days),
    ] {
        if let Some(v) = v {
            o.insert(k.into(), json!(v));
        }
    }
    let all = r
        .as_type()
        .get("tiers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let tiers: Vec<Value> = match tier {
        None => all,
        Some(t) => all
            .into_iter()
            .filter(|rule| rule.get("tier").and_then(Value::as_str) == Some(t.as_str()))
            .collect(),
    };
    o.insert("tiers".into(), Value::Array(tiers));
    o.insert("createdAt".into(), json!(stamp(r.created_at)));
    o.insert("updatedAt".into(), json!(stamp(r.updated_at)));
    if let Some(t) = r.retired_at {
        o.insert("retiredAt".into(), json!(stamp(t)));
    }
    Value::Object(o)
}

/// `ResourceBooking`, as those VTI-RES-050 lets read it see it: an event only by its identifier
/// (VTI-RES-052).
#[must_use]
pub fn booking_wire(b: &Booking) -> Value {
    let mut o = Map::new();
    o.insert("bookingId".into(), json!(b.booking_id));
    o.insert("resourceId".into(), json!(b.resource_id));
    o.insert("start".into(), json!(stamp(b.start)));
    o.insert("end".into(), json!(stamp(b.end)));
    if let Some(e) = &b.event_id {
        o.insert("eventId".into(), json!(e));
    }
    if let Some(occ) = &b.occurrence {
        o.insert("occurrence".into(), json!(occ));
    }
    if b.standalone {
        o.insert("standalone".into(), json!(true));
    }
    o.insert("tier".into(), json!(b.tier.as_str()));
    o.insert("status".into(), json!(b.status.as_str()));
    if let Some(r) = b.released_because {
        o.insert("releasedBecause".into(), json!(r.as_str()));
    }
    match (&b.booker_entry, &b.booker_did) {
        (Some(e), _) => o.insert("bookerEntryId".into(), json!(e)),
        (None, Some(d)) => o.insert("bookerDid".into(), json!(d)),
        (None, None) => None,
    };
    o.insert("createdAt".into(), json!(stamp(b.created_at)));
    o.insert("updatedAt".into(), json!(stamp(b.updated_at)));
    Value::Object(o)
}

/// `ResourceBookedInterval`s.
#[must_use]
pub fn booked_wire(intervals: &[Interval]) -> Vec<Value> {
    intervals.iter().map(bk::interval_wire).collect()
}

// ─── retention ───────────────────────────────────────────────────────────

/// One retention pass (VTI-RES-061): a booking that ended, was declined, cancelled or released is
/// deleted `retention_days` after its end, keeping only what its audit records; a retired
/// resource goes once its retention has passed and none of its bookings remains (VTI-RES-003).
/// Returns how many records were deleted.
///
/// # Errors
/// A store failure.
pub async fn sweep(state: &AppState, retention_days: u32) -> Result<usize, AppError> {
    let ks = &state.events_ks;
    let now = SystemTime::now();
    let keep = clock::days(i64::from(retention_days));
    let mut gone = 0;
    let _guard = ce::WRITE_LOCK.lock().await;
    for r in resources(ks).await? {
        let mut left = 0;
        for b in bookings_of(ks, &r.resource_id).await? {
            let over = !b.live() || b.end <= now;
            if over && b.end + keep <= now {
                remove_booking(ks, &b).await?;
                gone += 1;
            } else {
                left += 1;
            }
        }
        if left == 0 && r.retired_at.is_some_and(|t| t + keep <= now) {
            ks.remove(resource_key(&r.resource_id)).await?;
            gone += 1;
        }
    }
    Ok(gone)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource() -> Resource {
        let now = SystemTime::now();
        Resource {
            resource_id: "res_test".into(),
            name: "Workshop".into(),
            description: None,
            kind: "room".into(),
            status: Status::Active,
            use_: "both".into(),
            capacity: Some(20),
            place_summary: None,
            availability: {
                let weekly: Vec<Value> = [
                    "monday",
                    "tuesday",
                    "wednesday",
                    "thursday",
                    "friday",
                    "saturday",
                    "sunday",
                ]
                .iter()
                .map(|d| json!({ "day": d, "startTime": "08:00", "endTime": "20:00" }))
                .collect();
                json!({ "timeZone": "Etc/UTC", "weekly": weekly })
            },
            buffer_before_minutes: None,
            buffer_after_minutes: Some(30),
            minimum_length_minutes: Some(30),
            maximum_length_minutes: Some(240),
            slot_step_minutes: Some(30),
            minimum_notice_minutes: None,
            horizon_days: None,
            tiers: Vec::new(),
            link_code: None,
            created_by: "did:example:m".into(),
            created_at: now,
            updated_at: now,
            retired_at: None,
        }
    }

    fn booking(start: SystemTime, end: SystemTime) -> Booking {
        Booking {
            booking_id: "rbk_a".into(),
            resource_id: "res_test".into(),
            start,
            end,
            event_id: None,
            occurrence: None,
            standalone: true,
            tier: Tier::Members,
            status: BookingStatus::Confirmed,
            released_because: None,
            booker_id: "dir_a".into(),
            booker_entry: Some("dir_a".into()),
            booker_did: None,
            created_at: start,
            updated_at: start,
        }
    }

    fn tomorrow(h: i8, m: i8) -> SystemTime {
        let day = clock::utc_day(SystemTime::now() + clock::days(1));
        clock::start_of_day(day)
            + Duration::from_secs(u64::try_from(i32::from(h) * 3600 + i32::from(m) * 60).unwrap())
    }

    #[test]
    fn vti_res_010_a_slot_clears_the_buffers_of_every_other_booking() {
        let r = resource();
        let taken = vec![booking(tomorrow(10, 0), tomorrow(11, 0))];
        let none = BTreeSet::new();
        // The 30 minutes after the booking are kept free.
        assert!(!free(&r, &taken, &none, tomorrow(11, 0), tomorrow(12, 0)));
        assert!(free(&r, &taken, &none, tomorrow(11, 30), tomorrow(12, 30)));
        // Before it, a booking keeps its own buffer clear of it: 09:00 – 10:00 would run its
        // half hour into the booking; 09:00 – 09:30 does not.
        assert!(!free(&r, &taken, &none, tomorrow(9, 0), tomorrow(10, 0)));
        assert!(free(&r, &taken, &none, tomorrow(9, 0), tomorrow(9, 30)));
    }

    #[test]
    fn vti_res_012_a_booking_is_within_the_lengths_the_resource_takes() {
        let r = resource();
        assert!(r.takes(clock::minutes(30)));
        assert!(!r.takes(clock::minutes(15)));
        assert!(!r.takes(clock::minutes(241)));
    }

    #[test]
    fn vti_res_010_slots_fit_the_availability_and_the_step() {
        let r = resource();
        let offer = Offer::new(&r, None, SystemTime::now()).unwrap();
        let from = tomorrow(0, 0);
        let slots = offer.slots(from, from + clock::days(1), clock::hours(2), None, &[]);
        assert!(!slots.is_empty());
        assert_eq!(slots[0].start, tomorrow(8, 0));
        assert!(slots.iter().all(|s| s.end <= tomorrow(20, 0)));
        assert!(!offer.on_step(tomorrow(8, 10)));
        assert!(offer.on_step(tomorrow(8, 30)));
        assert_eq!(
            offer.judge(tomorrow(7, 0), tomorrow(8, 0), None, &[]),
            Verdict::NotOffered
        );
    }

    #[test]
    fn vti_res_011_a_resource_naming_no_tier_admits_members_alone() {
        let r = resource();
        let tiers = bk::tiers_offered(&[r.as_type()]);
        assert_eq!(tiers, vec![Tier::Members]);
    }

    #[test]
    fn vti_res_012_settings_are_checked() {
        let mut r = resource();
        r.minimum_length_minutes = Some(300);
        assert_eq!(settings_problem(&r), Some(Problem::Length));
        let mut r = resource();
        r.availability = json!({"timeZone": "Not/AZone", "weekly": []});
        assert!(matches!(
            settings_problem(&r),
            Some(Problem::Availability(..))
        ));
        let mut r = resource();
        r.tiers = vec![json!({"tier": "members"}), json!({"tier": "members"})];
        assert!(matches!(settings_problem(&r), Some(Problem::Tiers(..))));
    }
}
