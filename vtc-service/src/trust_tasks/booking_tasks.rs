//! Booking pages on the signed-document spine (`vtc/booking/*`, VTI-BKG-001 – 053;
//! [`crate::booking`]).
//!
//! | task | authority (read now) |
//! |---|---|
//! | `pages/create/0.1` | an active member, for themselves — the signer's own key (VTI-BKG-001, 002) |
//! | `pages/update`, `pages/delete/0.1` | the page's host — the signer's own key; anyone else `notFound` |
//! | `pages/show/0.1` | the host, or a booker in a tier the page admits (VTI-BKG-031); anyone else `notFound` (VTI-BKG-004) |
//! | `pages/list/0.1` | an active member: the pages a tier admits them to, and their own |
//! | `slots/list/0.1` | a booker in a tier the meeting type offers (VTI-BKG-022, 041) |
//! | `bookings/book/0.1` | a booker in a tier the meeting type offers, never the host (VTI-BKG-050 – 053) |
//! | `bookings/reschedule/0.1` | the booker (VTI-BKG-052) |
//! | `bookings/cancel/0.1` | the booker, within the tier's notice, or the host at any time (VTI-BKG-052) |
//! | `bookings/list/0.1` | a booker their own; a host the bookings on their pages, with answers |
//! | `busy/put/0.1` | the page's host, signed as their membership identifier — the host's agent (VTI-BKG-040) |
//!
//! A booker who is not a member signs as themselves: a partner's member presenting their
//! membership credential, verified before the page is read (VTI-BKG-031, VTI-EVT-133), a party
//! with a relationship in force, or a guest with the page's link code. A signer without
//! standing is charged to the spine's bound for such senders before any of this runs
//! (VTI-BKG-032, VTI-TRN-029). Member acts as a booker accept the member portal's delegated key
//! for the member's live session (VTI-EVT-095); a host's acts take the signer's own key only.

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use vtc_audit::EventChangedData;
use vti_common::error::AppError;
use vti_specs::vtc::booking::{
    bookings::{
        book::v0_1 as bk_book, cancel::v0_1 as bk_cancel, list::v0_1 as bk_list,
        reschedule::v0_1 as bk_resched,
    },
    busy::put::v0_1 as busy_put,
    pages::{
        create::v0_1 as pg_create, delete::v0_1 as pg_delete, list::v0_1 as pg_list,
        show::v0_1 as pg_show, update::v0_1 as pg_update,
    },
    slots::list::v0_1 as slots_list,
};

// A not-found answers the task's declared `notFound` where its specification
// declares one (trustoverip/dtgwg-trust-tasks-tf#1433), on every path.
use super::super::helpers::{reject_declaring_not_found as app_error_to_reject, reject_with_code};
use super::super::routing::{Routes, on};
use super::super::{JoinAuthCtx, parse_spec_payload};
use super::{
    Doc, Invalid, TrustTaskOutcome, answers_problem, audit, check_audience, declared,
    declared_with, denied, malformed, member, member_signer, not_found, page, partner_problem,
    schema, str_of, success_response,
};
use crate::acl::appointment::Kind;
use crate::booking::{
    self as bk, Booking, Clear, Held, Interval, Offer, Page, Proven, Taken, Tier, Verdict, View,
};
use crate::community_events::{
    self as ce, EventRecord, Lifecycle, RegStatus, Registration, Roster, Viewer, When,
};
use crate::server::AppState;

macro_rules! codes {
    ($($name:ident = $module:ident :: $code:ident;)*) => {
        $(pub(crate) const $name: &str = $module::error_codes::$code.code;)*
    };
}

codes! {
    PG_CREATE_ERR_BOOKING_OFF = pg_create::BOOKING_OFF;
    PG_CREATE_ERR_AVAILABILITY_INVALID = pg_create::AVAILABILITY_INVALID;
    PG_CREATE_ERR_MEETING_TYPE_INVALID = pg_create::MEETING_TYPE_INVALID;
    PG_CREATE_ERR_POLICY_REFUSED = pg_create::POLICY_REFUSED;
    PG_UPDATE_ERR_BOOKING_OFF = pg_update::BOOKING_OFF;
    PG_UPDATE_ERR_AVAILABILITY_INVALID = pg_update::AVAILABILITY_INVALID;
    PG_UPDATE_ERR_MEETING_TYPE_INVALID = pg_update::MEETING_TYPE_INVALID;
    PG_UPDATE_ERR_POLICY_REFUSED = pg_update::POLICY_REFUSED;
    PG_DELETE_ERR_BOOKING_OFF = pg_delete::BOOKING_OFF;
    PG_SHOW_ERR_PRESENTATION_INVALID = pg_show::PRESENTATION_INVALID;
    SLOTS_ERR_RANGE_INVALID = slots_list::RANGE_INVALID;
    SLOTS_ERR_TIER_NOT_OFFERED = slots_list::TIER_NOT_OFFERED;
    SLOTS_ERR_PRESENTATION_INVALID = slots_list::PRESENTATION_INVALID;
    BOOK_ERR_SLOT_TAKEN = bk_book::SLOT_TAKEN;
    BOOK_ERR_SLOT_NOT_OFFERED = bk_book::SLOT_NOT_OFFERED;
    BOOK_ERR_TIER_NOT_OFFERED = bk_book::TIER_NOT_OFFERED;
    BOOK_ERR_LIMIT_REACHED = bk_book::LIMIT_REACHED;
    BOOK_ERR_ANSWERS_INVALID = bk_book::ANSWERS_INVALID;
    BOOK_ERR_OWN_PAGE = bk_book::OWN_PAGE;
    BOOK_ERR_PRESENTATION_INVALID = bk_book::PRESENTATION_INVALID;
    RESCHED_ERR_SLOT_TAKEN = bk_resched::SLOT_TAKEN;
    RESCHED_ERR_SLOT_NOT_OFFERED = bk_resched::SLOT_NOT_OFFERED;
    RESCHED_ERR_NOTICE_PASSED = bk_resched::NOTICE_PASSED;
    RESCHED_ERR_BOOKING_CANCELLED = bk_resched::BOOKING_CANCELLED;
    CANCEL_ERR_NOTICE_PASSED = bk_cancel::NOTICE_PASSED;
    BK_LIST_ERR_RANGE_INVALID = bk_list::RANGE_INVALID;
    BUSY_ERR_INTERVALS_INVALID = busy_put::INTERVALS_INVALID;
}

/// Register the booking tasks.
pub(super) fn register(routes: Routes) -> Routes {
    let routes =
        on!(routes, pg_create::Payload => |state, ctx, doc| handle_page_create(state, ctx, doc));
    let routes =
        on!(routes, pg_update::Payload => |state, ctx, doc| handle_page_update(state, ctx, doc));
    let routes =
        on!(routes, pg_delete::Payload => |state, ctx, doc| handle_page_delete(state, ctx, doc));
    let routes =
        on!(routes, pg_show::Payload => |state, ctx, doc| handle_page_show(state, ctx, doc));
    let routes =
        on!(routes, pg_list::Payload => |state, ctx, doc| handle_page_list(state, ctx, doc));
    let routes =
        on!(routes, slots_list::Payload => |state, ctx, doc| handle_slots(state, ctx, doc));
    let routes = on!(routes, bk_book::Payload => |state, ctx, doc| handle_book(state, ctx, doc));
    let routes =
        on!(routes, bk_resched::Payload => |state, ctx, doc| handle_reschedule(state, ctx, doc));
    let routes =
        on!(routes, bk_cancel::Payload => |state, ctx, doc| handle_cancel(state, ctx, doc));
    let routes =
        on!(routes, bk_list::Payload => |state, ctx, doc| handle_bookings(state, ctx, doc));
    on!(routes, busy_put::Payload => |state, ctx, doc| handle_busy_put(state, ctx, doc))
}

macro_rules! tri {
    ($doc:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return app_error_to_reject($doc, &e),
        }
    };
}

// ─── shared ──────────────────────────────────────────────────────────────

/// Booking pages are offered: events on, and `[events] booking_pages` (VTI-BKG-* preamble).
async fn booking_on(state: &AppState) -> bool {
    let cfg = state.config.read().await;
    cfg.events.enabled && cfg.events.booking_pages
}

fn instant(v: &Value, key: &str) -> Option<DateTime<Utc>> {
    str_of(v, key)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&Utc))
}

fn change(page_id: &str, what: &str) -> EventChangedData {
    EventChangedData {
        event_id: None,
        calendar_id: None,
        registration_id: None,
        entry_id: None,
        change: what.to_string(),
        fields: vec![format!("page:{page_id}")],
    }
}

fn booking_change(h: &Held, what: &str) -> EventChangedData {
    EventChangedData {
        event_id: Some(h.booking.event_id.clone()),
        calendar_id: None,
        registration_id: h.registration.as_ref().map(|r| r.registration_id.clone()),
        entry_id: h.booking.booker_entry.clone(),
        change: what.to_string(),
        fields: vec![
            format!("page:{}", h.booking.page_id),
            format!("booking:{}", h.booking.booking_id),
            format!("tier:{}", h.booking.tier.as_str()),
        ],
    }
}

/// Whether `who` hosts `page`: an active member signing as the page's host.
fn hosts_page(who: &Viewer, page: &Page) -> bool {
    who.active_member && who.entry_id.as_deref() == Some(page.host_entry.as_str())
}

/// A host's act on their page: the signer's own key, an active member (VTI-BKG-001).
async fn host(state: &AppState, ctx: &JoinAuthCtx, doc: &Doc) -> Result<Viewer, TrustTaskOutcome> {
    let did = member_signer(state, ctx, doc).await?.did;
    let who = Viewer::read(state, &did)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
    if !who.active_member {
        return Err(denied(doc, "booking pages are kept by active members"));
    }
    Ok(who)
}

/// The caller as themselves: a member (their own key or the portal's for their live
/// session), or anyone else as the signer.
async fn signer_viewer(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &Doc,
) -> Result<Viewer, TrustTaskOutcome> {
    match member(state, ctx, doc).await {
        Ok(w) => Ok(w),
        Err(refusal) => {
            let Some(signer) = ctx.verified_signer.as_deref() else {
                return Err(refusal);
            };
            Viewer::read(state, signer)
                .await
                .map_err(|e| app_error_to_reject(doc, &e))
        }
    }
}

/// The caller as a booker: a member (their own key or the portal's for their live session), or
/// anyone else as the signer. A presentation is verified here, before any page is read and
/// without reference to one (VTI-BKG-031, VTI-EVT-133); one that fails is refused
/// `presentation_invalid`. Returns the caller and the partner the presentation proved.
async fn booker(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &Doc,
    presentation_invalid: &str,
) -> Result<(Viewer, Option<String>), TrustTaskOutcome> {
    use crate::elections::presentation::{Outcome, check};
    let who = signer_viewer(state, ctx, doc).await?;
    let Some(p) = doc.payload.get("presentation") else {
        return Ok((who, None));
    };
    // A member is placed by membership; a presentation adds nothing.
    if who.active_member {
        return Ok((who, None));
    }
    let community = crate::notifications::own_did(state)
        .await
        .unwrap_or_default();
    match check(
        state,
        p,
        &doc.id.to_string(),
        &community,
        &who.did,
        Utc::now(),
    )
    .await
    {
        Outcome::Passed(presented) => Ok((who, Some(presented.issuer))),
        Outcome::Failed { .. } => Err(declared(
            doc,
            presentation_invalid,
            "The presentation does not verify; it is never used to see a page.",
        )),
        Outcome::Indeterminate { reference } => Err(reject_with_code(
            doc,
            "indeterminate"
                .parse()
                .expect("indeterminate is a standard code"),
            "the presented credential could not be checked now; send the same document again \
             later",
            Some(json!({ "reference": reference })),
        )),
    }
}

/// What the caller proves for `page` (VTI-BKG-031).
async fn proven(
    state: &AppState,
    who: &Viewer,
    partner: Option<String>,
    page: &Page,
    link_code: Option<&str>,
) -> Result<Proven, AppError> {
    let member = who.active_member.then(|| who.subject.clone()).flatten();
    let relationship = if member.is_some() {
        false
    } else {
        match crate::notifications::own_did(state).await {
            Some(community) => crate::relationships::storage::counterparties_in_force(
                &state.relationships_ks,
                &state.relationships_by_did_ks,
                &community,
                Utc::now(),
            )
            .await?
            .contains(&who.did),
            None => false,
        }
    };
    Ok(Proven {
        member,
        partner,
        relationship,
        link: link_code.is_some_and(|c| c == page.link_code),
    })
}

/// The key the caller's registrations and bookings are kept under: their directory entry as a
/// member, else the DID they sign as.
async fn booker_id_of(state: &AppState, who: &Viewer) -> Result<String, AppError> {
    if !who.active_member {
        return Ok(who.did.clone());
    }
    if let Some(e) = &who.entry_id {
        return Ok(e.clone());
    }
    super::own_entry(state, who).await
}

/// The page as the caller may see it, and the tier they are placed in (`None` for the host):
/// `Err(None)` where it is `notFound` to them (VTI-BKG-004), `Err(Some(_))` for a presentation
/// naming no partner the page's known tier admits.
struct Placed {
    page: Page,
    proven: Proven,
    tier: Option<Tier>,
    host: bool,
}

async fn place(
    state: &AppState,
    doc: &Doc,
    who: &Viewer,
    partner: Option<String>,
    page_id: &str,
    presentation_invalid: &str,
) -> Result<Placed, TrustTaskOutcome> {
    let page = match bk::get_page(&state.events_ks, page_id).await {
        Ok(Some(p)) if booking_on(state).await => p,
        Ok(_) => return Err(not_found(doc, "booking page")),
        Err(e) => return Err(app_error_to_reject(doc, &e)),
    };
    if hosts_page(who, &page) {
        return Ok(Placed {
            page,
            proven: Proven::default(),
            tier: None,
            host: true,
        });
    }
    if let Some(p) = &partner
        && !bk::names_partner(&page, p)
    {
        return Err(declared(
            doc,
            presentation_invalid,
            "The presentation names no partner this page admits; it is never used to see the \
             page.",
        ));
    }
    let proven = proven(state, who, partner, &page, str_of(&doc.payload, "linkCode"))
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
    let schema = schema(state)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
    let Some(tier) = bk::placement(&page, &proven) else {
        return Err(not_found(doc, "booking page"));
    };
    if bk::bookable(&page, tier, &proven, &schema).is_empty() {
        return Err(not_found(doc, "booking page"));
    }
    Ok(Placed {
        page,
        proven,
        tier: Some(tier),
        host: false,
    })
}

async fn host_view<'a>(state: &AppState, page: &Page) -> Result<View<'a>, AppError> {
    let link_host = state
        .config
        .read()
        .await
        .admin_ui
        .sign_in_link_host()
        .to_string();
    let link = crate::notifications::own_did(state)
        .await
        .map(|did| bk::link(&link_host, &did, page));
    let busy = bk::get_busy(&state.events_ks, &page.page_id).await?;
    Ok(View::Host {
        link,
        busy_supplied_at: busy.map(|b| b.supplied_at),
    })
}

/// The page as `tier` sees it, for this caller.
async fn booker_wire(
    state: &AppState,
    page: &Page,
    tier: Tier,
    proven: &Proven,
) -> Result<Value, AppError> {
    let schema = schema(state).await?;
    let may: Vec<String> = bk::bookable(page, tier, proven, &schema)
        .iter()
        .filter_map(|m| str_of(m, "meetingTypeId").map(str::to_string))
        .collect();
    Ok(bk::page_wire(
        page,
        &View::Booker {
            tier,
            may_book: &may,
        },
    ))
}

/// Everything a slot of `page` must be clear of (VTI-BKG-022): the live bookings on every page
/// its host keeps here, the host's events here — those they host and those they are going to —
/// and the busy time the host's agent supplied for `page`. A booking's own event is read
/// through its booking, with its buffers.
async fn clear_for(state: &AppState, page: &Page) -> Result<Clear, AppError> {
    let ks = &state.events_ks;
    let mut clear = Clear::default();
    for p in bk::pages_of(ks, &page.host_entry).await? {
        for h in bk::held_all(ks, bk::bookings_on(ks, &p.page_id).await?).await? {
            if !h.live() {
                continue;
            }
            let Some((start, end)) = h.interval() else {
                continue;
            };
            let mins = |k: &str| {
                p.meeting_type(&h.booking.meeting_type_id)
                    .and_then(|m| m.get(k))
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as i64
            };
            clear.bookings.push(Taken {
                booking_id: h.booking.booking_id.clone(),
                page_id: h.booking.page_id.clone(),
                meeting_type_id: h.booking.meeting_type_id.clone(),
                booker_id: h.booking.booker_id.clone(),
                interval: Interval { start, end },
                before: Duration::minutes(mins("bufferBeforeMinutes")),
                after: Duration::minutes(mins("bufferAfterMinutes")),
            });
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
    for reg in ce::registrations_by(ks, &page.host_entry).await? {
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
    if let Some(entry) = crate::acl::get_acl_entry(&state.acl_ks, &page.host_did).await? {
        for g in &entry.resource_grants {
            if let Some(id) = Kind::EventHost.of(g)
                && seen.insert(id.to_string())
                && let Some(ev) = ce::get_event(ks, id).await?
            {
                add(&ev, None, &mut clear);
            }
        }
    }
    if let Some(b) = bk::get_busy(ks, &page.page_id).await? {
        clear.busy = b.intervals;
    }
    Ok(clear)
}

/// A booking's `when`: the slot's start as local time in the page's zone, or — where that local
/// time does not name the instant exactly (the hour a zone repeats) — in UTC.
fn when_for(start: DateTime<Utc>, tz: chrono_tz::Tz, minutes: u64) -> When {
    let duration = format!("PT{minutes}M");
    let local = When {
        start: start
            .with_timezone(&tz)
            .naive_local()
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string(),
        time_zone: tz.name().to_string(),
        duration: duration.clone(),
        show_without_time: None,
    };
    if local.interval().is_ok_and(|(s, _)| s == start) {
        return local;
    }
    When {
        start: start.naive_utc().format("%Y-%m-%dT%H:%M:%S").to_string(),
        time_zone: "Etc/UTC".into(),
        duration,
        show_without_time: None,
    }
}

/// `details.nextSlots` for `slotTaken`: the next free slots after `start`, at most five.
fn next_slots(offer: &Offer<'_>, start: DateTime<Utc>, clear: &Clear) -> Value {
    let next: Vec<Value> = offer
        .slots(start, start + Duration::days(14), clear)
        .iter()
        .take(5)
        .map(bk::interval_wire)
        .collect();
    json!({ "nextSlots": next })
}

fn receipt(h: &Held, regs: &[Registration], host: bool) -> Value {
    let registration = h
        .registration
        .as_ref()
        .map_or(Value::Null, |r| ce::registration_wire(r, regs));
    json!({
        "booking": bk::booking_wire(h, host),
        "event": ce::event_ref(&h.event),
        "registration": registration,
    })
}

// ─── pages ───────────────────────────────────────────────────────────────

/// Why a page's settings cannot be used, refused with the task's own codes.
async fn page_problem(
    state: &AppState,
    doc: &Doc,
    availability: &Value,
    meeting_types: &[Value],
    availability_invalid: &str,
    meeting_type_invalid: &str,
) -> Option<TrustTaskOutcome> {
    if let Some((field, reason)) = bk::availability_problem(availability, meeting_types) {
        return Some(declared_with(
            doc,
            availability_invalid,
            format!("The availability is not usable: {reason}."),
            json!({ "field": field, "reason": reason }),
        ));
    }
    let refuse = |field: String, reason: String| {
        declared_with(
            doc,
            meeting_type_invalid,
            format!("A meeting type is not usable: {reason}."),
            json!({ "field": field, "reason": reason }),
        )
    };
    if let Some((field, reason)) = bk::meeting_types_problem(meeting_types) {
        return Some(refuse(field, reason));
    }
    let schema = match schema(state).await {
        Ok(s) => s,
        Err(e) => return Some(app_error_to_reject(doc, &e)),
    };
    for (i, m) in meeting_types.iter().enumerate() {
        if let Some(rule) = bk::rule_for(m, Tier::Members)
            && let Some(a) = rule.get("audience")
        {
            match check_audience(state, a, &schema).await {
                Ok(Ok(())) => {}
                Ok(Err(Invalid::Audience(why))) => {
                    return Some(refuse(format!("meetingTypes[{i}].audience"), why));
                }
                Ok(Err(_)) => {
                    return Some(refuse(
                        format!("meetingTypes[{i}].audience"),
                        "the audience is not usable".into(),
                    ));
                }
                Err(e) => return Some(app_error_to_reject(doc, &e)),
            }
        }
        if let Some(rule) = bk::rule_for(m, Tier::Known)
            && let Some(partners) = rule.get("partners")
        {
            match partner_problem(state, &json!({ "partners": partners })).await {
                Ok(None) => {}
                Ok(Some(p)) => {
                    return Some(refuse(
                        format!("meetingTypes[{i}].partners"),
                        format!(
                            "{p} is neither a member community nor one this community holds a \
                             relationship in force with"
                        ),
                    ));
                }
                Err(e) => return Some(app_error_to_reject(doc, &e)),
            }
        }
    }
    None
}

async fn page_policy(
    state: &AppState,
    who: &Viewer,
    operation: &'static str,
    page_id: &str,
    meeting_types: &[Value],
) -> Result<Option<String>, AppError> {
    let tiers = bk::tiers_offered(meeting_types);
    ce::policy::decide_page(
        state,
        &ce::policy::PageFacts {
            operation,
            now: Utc::now(),
            actor_did: &who.did,
            actor_role: who.subject.as_ref().map(|s| s.role.as_str()),
            actor_runs_all: who.runs_all(),
            page_id,
            tiers: tiers.iter().map(|t| t.as_str()).collect(),
            meeting_types: meeting_types.len(),
        },
    )
    .await
}

fn meeting_types_of(p: &Value) -> Option<Vec<Value>> {
    p.get("meetingTypes").and_then(Value::as_array).cloned()
}

/// `pages/create/0.1` (items 1 – 5).
async fn handle_page_create(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<pg_create::Payload>(&doc) {
        return r;
    }
    if !booking_on(state).await {
        return declared(
            &doc,
            PG_CREATE_ERR_BOOKING_OFF,
            "This community offers no booking pages.",
        );
    }
    let p = &doc.payload;
    let availability = p.get("availability").cloned().unwrap_or(Value::Null);
    let meeting_types = meeting_types_of(p).unwrap_or_default();
    if let Some(r) = page_problem(
        state,
        &doc,
        &availability,
        &meeting_types,
        PG_CREATE_ERR_AVAILABILITY_INVALID,
        PG_CREATE_ERR_MEETING_TYPE_INVALID,
    )
    .await
    {
        return r;
    }
    if let Some(why) = tri!(
        &doc,
        page_policy(state, &who, "bookingPageCreate", "", &meeting_types).await
    ) {
        return declared(&doc, PG_CREATE_ERR_POLICY_REFUSED, why);
    }
    let entry = tri!(&doc, booker_id_of(state, &who).await);
    let now = Utc::now();
    let page = Page {
        page_id: bk::new_page_id(),
        host_entry: entry,
        host_did: who.did.clone(),
        title: str_of(p, "title").unwrap_or_default().to_string(),
        description: str_of(p, "description").map(str::to_string),
        availability,
        meeting_types,
        link_code: bk::new_link_code(),
        created_at: now,
        updated_at: now,
    };
    tri!(&doc, bk::put_page(&state.events_ks, &page).await);
    tri!(
        &doc,
        audit(state, &who.did, change(&page.page_id, "bookingPageCreated")).await
    );
    let view = tri!(&doc, host_view(state, &page).await);
    success_response(&doc, json!({ "page": bk::page_wire(&page, &view) }))
}

/// The page a host acts on: `notFound` for one the signer does not host, as for one that does
/// not exist (VTI-BKG-001).
async fn hosted_page(state: &AppState, doc: &Doc, who: &Viewer) -> Result<Page, TrustTaskOutcome> {
    let id = str_of(&doc.payload, "pageId").unwrap_or_default();
    match bk::get_page(&state.events_ks, id).await {
        Ok(Some(p)) if hosts_page(who, &p) => Ok(p),
        Ok(_) => Err(not_found(doc, "booking page")),
        Err(e) => Err(app_error_to_reject(doc, &e)),
    }
}

/// `pages/update/0.1` (items 1 – 3): each member present is replaced; no booking moves.
async fn handle_page_update(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<pg_update::Payload>(&doc) {
        return r;
    }
    if !booking_on(state).await {
        return declared(
            &doc,
            PG_UPDATE_ERR_BOOKING_OFF,
            "This community offers no booking pages.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let mut page = match hosted_page(state, &doc, &who).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let p = &doc.payload;
    if let Some(t) = str_of(p, "title") {
        page.title = t.to_string();
    }
    if let Some(d) = p.get("description") {
        page.description = d.as_str().map(str::to_string);
    }
    if let Some(a) = p.get("availability") {
        page.availability = a.clone();
    }
    if let Some(m) = meeting_types_of(p) {
        page.meeting_types = m;
    }
    if let Some(r) = page_problem(
        state,
        &doc,
        &page.availability,
        &page.meeting_types,
        PG_UPDATE_ERR_AVAILABILITY_INVALID,
        PG_UPDATE_ERR_MEETING_TYPE_INVALID,
    )
    .await
    {
        return r;
    }
    if let Some(why) = tri!(
        &doc,
        page_policy(
            state,
            &who,
            "bookingPageUpdate",
            &page.page_id,
            &page.meeting_types
        )
        .await
    ) {
        return declared(&doc, PG_UPDATE_ERR_POLICY_REFUSED, why);
    }
    page.updated_at = Utc::now();
    tri!(&doc, bk::put_page(&state.events_ks, &page).await);
    drop(_guard);
    tri!(
        &doc,
        audit(state, &who.did, change(&page.page_id, "bookingPageUpdated")).await
    );
    let view = tri!(&doc, host_view(state, &page).await);
    success_response(&doc, json!({ "page": bk::page_wire(&page, &view) }))
}

/// `pages/delete/0.1` (items 1 – 3).
async fn handle_page_delete(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<pg_delete::Payload>(&doc) {
        return r;
    }
    if !booking_on(state).await {
        return declared(
            &doc,
            PG_DELETE_ERR_BOOKING_OFF,
            "This community offers no booking pages.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let page = match hosted_page(state, &doc, &who).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let reason = str_of(&doc.payload, "reason").map(str::to_string);
    let cancelled = tri!(
        &doc,
        bk::delete_page(&state.events_ks, &page, reason, Utc::now()).await
    );
    drop(_guard);
    for h in &cancelled {
        tri!(
            &doc,
            audit(state, &who.did, booking_change(h, "bookingCancelled")).await
        );
    }
    tri!(
        &doc,
        audit(state, &who.did, change(&page.page_id, "bookingPageDeleted")).await
    );
    success_response(
        &doc,
        json!({ "pageId": page.page_id, "bookingsCancelled": cancelled.len() }),
    )
}

/// `pages/show/0.1` (items 1 – 4).
async fn handle_page_show(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (who, partner) = match booker(state, ctx, &doc, PG_SHOW_ERR_PRESENTATION_INVALID).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<pg_show::Payload>(&doc) {
        return r;
    }
    let id = str_of(&doc.payload, "pageId").unwrap_or_default();
    let placed = match place(
        state,
        &doc,
        &who,
        partner,
        id,
        PG_SHOW_ERR_PRESENTATION_INVALID,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    match placed.tier {
        None => {
            let view = tri!(&doc, host_view(state, &placed.page).await);
            success_response(&doc, json!({ "page": bk::page_wire(&placed.page, &view) }))
        }
        Some(tier) => {
            let page = tri!(
                &doc,
                booker_wire(state, &placed.page, tier, &placed.proven).await
            );
            success_response(&doc, json!({ "page": page, "tier": tier.as_str() }))
        }
    }
}

/// `pages/list/0.1` (items 1, 2).
async fn handle_page_list(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<pg_list::Payload>(&doc) {
        return r;
    }
    if !who.active_member {
        return denied(
            &doc,
            "booking pages are listed to members; others reach a page by its link",
        );
    }
    if !booking_on(state).await {
        return success_response(&doc, json!({ "items": [] }));
    }
    let p = &doc.payload;
    let only_host = str_of(p, "host");
    let mine = p.get("mine").and_then(Value::as_bool).unwrap_or(false);
    let proven = Proven {
        member: who.subject.clone(),
        ..Proven::default()
    };
    let schema = tri!(&doc, schema(state).await);
    let mut all = tri!(&doc, bk::pages(&state.events_ks).await);
    all.retain(|pg| {
        only_host.is_none_or(|h| h == pg.host_entry) && (!mine || hosts_page(&who, pg))
    });
    all.sort_by(|a, b| (&a.title, &a.page_id).cmp(&(&b.title, &b.page_id)));
    let mut shown = Vec::new();
    for pg in all {
        if hosts_page(&who, &pg) {
            let view = tri!(&doc, host_view(state, &pg).await);
            shown.push(bk::page_wire(&pg, &view));
            continue;
        }
        let may: Vec<String> = bk::bookable(&pg, Tier::Members, &proven, &schema)
            .iter()
            .filter_map(|m| str_of(m, "meetingTypeId").map(str::to_string))
            .collect();
        if may.is_empty() {
            continue;
        }
        shown.push(bk::page_wire(
            &pg,
            &View::Booker {
                tier: Tier::Members,
                may_book: &may,
            },
        ));
    }
    let binding = format!("booking-pages|{}|{only_host:?}|{mine}", who.did);
    let (items, next) = match page(state, &doc, &binding, &shown, 100).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut body = json!({ "items": items });
    if let Some(n) = next {
        body["nextCursor"] = json!(n);
    }
    success_response(&doc, body)
}

// ─── slots and bookings ──────────────────────────────────────────────────

/// `slots/list/0.1` (items 1 – 3).
async fn handle_slots(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (who, partner) = match booker(state, ctx, &doc, SLOTS_ERR_PRESENTATION_INVALID).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<slots_list::Payload>(&doc) {
        return r;
    }
    let p = &doc.payload;
    let (Some(from), Some(to)) = (instant(p, "from"), instant(p, "to")) else {
        return malformed(&doc, "`from` and `to` are instants");
    };
    if to <= from || to - from > Duration::days(bk::MAX_SLOT_RANGE_DAYS) {
        return declared(
            &doc,
            SLOTS_ERR_RANGE_INVALID,
            "`to` is after `from`, and at most 62 days after it.",
        );
    }
    let id = str_of(p, "pageId").unwrap_or_default();
    let placed = match place(
        state,
        &doc,
        &who,
        partner,
        id,
        SLOTS_ERR_PRESENTATION_INVALID,
    )
    .await
    {
        Ok(x) => x,
        Err(r) => return r,
    };
    // The host previews their own page as a member would.
    let tier = placed.tier.unwrap_or(Tier::Members);
    let proven = if placed.host {
        Proven {
            member: who.subject.clone(),
            ..Proven::default()
        }
    } else {
        placed.proven.clone()
    };
    let mt_id = str_of(p, "meetingTypeId").unwrap_or_default();
    let Some(mt) = placed.page.meeting_type(mt_id) else {
        return not_found(&doc, "meeting type");
    };
    let schema = tri!(&doc, schema(state).await);
    let Some(rule) = bk::rule_for(mt, tier).filter(|r| bk::rule_admits(r, tier, &proven, &schema))
    else {
        return declared(
            &doc,
            SLOTS_ERR_TIER_NOT_OFFERED,
            "Your tier may not book this meeting type.",
        );
    };
    let key = tri!(&doc, booker_id_of(state, &who).await);
    let offer = match Offer::new(&placed.page, mt, rule, Some(&key), None, Utc::now()) {
        Ok(o) => o,
        Err((_, why)) => return app_error_to_reject(&doc, &AppError::Internal(why)),
    };
    let clear = tri!(&doc, clear_for(state, &placed.page).await);
    let slots: Vec<Value> = offer
        .slots(from, to, &clear)
        .iter()
        .map(bk::interval_wire)
        .collect();
    success_response(
        &doc,
        json!({
            "meetingTypeId": mt_id,
            "tier": tier.as_str(),
            "timeZone": offer.page_availability.tz.name(),
            "slots": slots,
        }),
    )
}

/// `bookings/book/0.1` (items 1 – 4).
async fn handle_book(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (who, partner) = match booker(state, ctx, &doc, BOOK_ERR_PRESENTATION_INVALID).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<bk_book::Payload>(&doc) {
        return r;
    }
    let p = doc.payload.clone();
    let Some(start) = instant(&p, "start") else {
        return malformed(&doc, "`start` is an instant");
    };
    let id = str_of(&p, "pageId").unwrap_or_default();
    // One lock with every other booking of the host's pages (item 2).
    let _guard = ce::WRITE_LOCK.lock().await;
    let placed = match place(
        state,
        &doc,
        &who,
        partner,
        id,
        BOOK_ERR_PRESENTATION_INVALID,
    )
    .await
    {
        Ok(x) => x,
        Err(r) => return r,
    };
    // Item 1, VTI-BKG-053.
    let Some(tier) = placed.tier.filter(|_| !placed.host) else {
        return declared(&doc, BOOK_ERR_OWN_PAGE, "Nobody books a page they host.");
    };
    let page = &placed.page;
    let mt_id = str_of(&p, "meetingTypeId").unwrap_or_default();
    let Some(mt) = page.meeting_type(mt_id) else {
        return not_found(&doc, "meeting type");
    };
    let schema = tri!(&doc, schema(state).await);
    let Some(rule) =
        bk::rule_for(mt, tier).filter(|r| bk::rule_admits(r, tier, &placed.proven, &schema))
    else {
        return declared(
            &doc,
            BOOK_ERR_TIER_NOT_OFFERED,
            "Your tier may not book this meeting type.",
        );
    };
    let questions: Vec<Value> = mt
        .get("questions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(problem) = answers_problem(&questions, p.get("answers")) {
        return declared(&doc, BOOK_ERR_ANSWERS_INVALID, problem);
    }
    let key = tri!(&doc, booker_id_of(state, &who).await);
    let now = Utc::now();
    let offer = match Offer::new(page, mt, rule, Some(&key), None, now) {
        Ok(o) => o,
        Err((_, why)) => return app_error_to_reject(&doc, &AppError::Internal(why)),
    };
    let clear = tri!(&doc, clear_for(state, page).await);
    match offer.judge(start, &clear) {
        Verdict::Offered => {}
        Verdict::NotOffered => {
            return declared(
                &doc,
                BOOK_ERR_SLOT_NOT_OFFERED,
                "That slot is not one your tier is offered now.",
            );
        }
        Verdict::Taken => {
            return declared_with(
                &doc,
                BOOK_ERR_SLOT_TAKEN,
                "Someone booked that slot first; nothing was stored.",
                next_slots(&offer, start, &clear),
            );
        }
        Verdict::Limit => {
            return declared(
                &doc,
                BOOK_ERR_LIMIT_REACHED,
                "The limit of bookings for that period or day is reached.",
            );
        }
    }
    // Item 3: the booking is an event in the community's calendar (VTI-BKG-050).
    let ks = &state.events_ks;
    let cal = tri!(&doc, ce::community_calendar(ks).await);
    let pending = bk::needs_approval(rule, tier);
    let minutes = mt
        .get("lengthMinutes")
        .and_then(Value::as_u64)
        .unwrap_or(30);
    let booking_id = bk::new_booking_id();
    let mut registration = json!({ "mode": if pending { "approval" } else { "closed" } });
    if !questions.is_empty() {
        registration["questions"] = Value::Array(questions);
    }
    let ev = EventRecord {
        event_id: ce::new_event_id(),
        calendar_id: cal.calendar_id.clone(),
        kind: "meeting".into(),
        status: Lifecycle::Published,
        title: str_of(mt, "title").unwrap_or("Meeting").to_string(),
        description: str_of(mt, "description").map(str::to_string),
        when: when_for(start, offer.page_availability.tz, minutes),
        place_summary: None,
        access: mt.get("place").cloned(),
        // VTI-BKG-050: answered as its parties alone, never as every member.
        audience: json!({ "scope": "parties" }),
        registration,
        roster: Roster::Hidden,
        show_count: false,
        count_threshold: None,
        listed: false,
        accessibility: None,
        suggested_reminder_minutes: cal.default_reminder_minutes.clone(),
        invite: ce::invitations::InviteMode::default(),
        members_may_invite: false,
        identity: None,
        guests: ce::GuestAdmission::None,
        tickets: false,
        counts_attendance: None,
        attendance_badge: None,
        recurrence: None,
        registration_scope: None,
        identified: false,
        related_to: Vec::new(),
        anonymity: None,
        booking: Some(booking_id.clone()),
        sequence: 0,
        cancel_reason: None,
        published_at: Some(now),
        cancelled_at: None,
        created_at: now,
        updated_at: now,
        created_by: page.host_entry.clone(),
    };
    let member_booker = who.active_member;
    let reg = |entry: String, status: RegStatus, answers: Option<Value>, did: Option<String>| {
        Registration {
            registration_id: ce::new_registration_id(),
            event_id: ev.event_id.clone(),
            entry_id: entry,
            guest: did.is_some(),
            registrant_did: did,
            persona: false,
            checked_in: None,
            ticket: None,
            occurrence: None,
            occurrence_check_ins: Default::default(),
            status,
            guests: 0,
            answers,
            code_of_conduct_acknowledged: None,
            waitlisted_at: None,
            roster: Roster::Hidden,
            event_sequence: 0,
            note: None,
            created_at: now,
            updated_at: now,
        }
    };
    let booker_reg = reg(
        key.clone(),
        if pending {
            RegStatus::Pending
        } else {
            RegStatus::Going
        },
        p.get("answers").cloned(),
        (!member_booker).then(|| who.did.clone()),
    );
    // The host holds a registration too, so the booking reaches their own agent as it reaches
    // the booker's (VTI-BKG-050: both agents remind them).
    let host_reg = reg(page.host_entry.clone(), RegStatus::Going, None, None);
    let booking = Booking {
        booking_id,
        page_id: page.page_id.clone(),
        meeting_type_id: mt_id.to_string(),
        event_id: ev.event_id.clone(),
        tier,
        booker_id: key,
        booker_entry: member_booker.then(|| who.entry_id.clone()).flatten(),
        booker_did: (!member_booker).then(|| who.did.clone()),
        created_at: now,
        updated_at: now,
    };
    tri!(&doc, ce::put_event(ks, &ev).await);
    tri!(&doc, ce::put_registration(ks, &host_reg).await);
    tri!(&doc, ce::put_registration(ks, &booker_reg).await);
    tri!(&doc, bk::put_booking(ks, &booking).await);
    let regs = tri!(&doc, ce::registrations_of(ks, &ev.event_id).await);
    drop(_guard);
    ce::kick();
    let h = Held {
        booking,
        event: ev,
        registration: Some(booker_reg),
    };
    tri!(
        &doc,
        audit(state, &who.did, booking_change(&h, "booked")).await
    );
    // Item 4: the booker's receipt (VTI-EVT-092).
    success_response(&doc, receipt(&h, &regs, false))
}

/// The booking `bookingId` and what the caller is to it: its booker, its host, or neither.
async fn booking_for(
    state: &AppState,
    doc: &Doc,
    who: &Viewer,
) -> Result<(Held, bool), TrustTaskOutcome> {
    let ks = &state.events_ks;
    let id = str_of(&doc.payload, "bookingId").unwrap_or_default();
    let found = match bk::get_booking(ks, id).await {
        Ok(Some(b)) => bk::held(ks, b).await,
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    };
    let h = match found {
        Ok(Some(h)) => h,
        Ok(None) => return Err(not_found(doc, "booking")),
        Err(e) => return Err(app_error_to_reject(doc, &e)),
    };
    let key = booker_id_of(state, who)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
    let host = who.active_member && who.entry_id.as_deref() == Some(h.event.created_by.as_str());
    if key != h.booking.booker_id && !host {
        return Err(not_found(doc, "booking"));
    }
    Ok((h, host))
}

/// `bookings/reschedule/0.1` (items 1 – 4).
async fn handle_reschedule(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // The booking's tier was proven when it was made; the booker's signature is what proves
    // the booking theirs.
    let who = match signer_viewer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<bk_resched::Payload>(&doc) {
        return r;
    }
    let Some(start) = instant(&doc.payload, "start") else {
        return malformed(&doc, "`start` is an instant");
    };
    let _guard = ce::WRITE_LOCK.lock().await;
    let (mut h, _) = match booking_for(state, &doc, &who).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    // Item 1: the booker only.
    let key = tri!(&doc, booker_id_of(state, &who).await);
    if key != h.booking.booker_id {
        return not_found(&doc, "booking");
    }
    if h.cancelled() {
        return declared(
            &doc,
            RESCHED_ERR_BOOKING_CANCELLED,
            "This booking was cancelled.",
        );
    }
    let ks = &state.events_ks;
    let Some(page) = tri!(&doc, bk::get_page(ks, &h.booking.page_id).await) else {
        return declared(
            &doc,
            RESCHED_ERR_SLOT_NOT_OFFERED,
            "Its page offers no slots now.",
        );
    };
    let Some(mt) = page.meeting_type(&h.booking.meeting_type_id) else {
        return declared(
            &doc,
            RESCHED_ERR_SLOT_NOT_OFFERED,
            "Its meeting type is offered no more.",
        );
    };
    let tier = h.booking.tier;
    // A member's tier stands only while they are one.
    let Some(rule) = bk::rule_for(mt, tier).filter(|_| tier != Tier::Members || who.active_member)
    else {
        return declared(
            &doc,
            RESCHED_ERR_SLOT_NOT_OFFERED,
            "Your tier is offered this meeting type no more.",
        );
    };
    let now = Utc::now();
    // Item 2 (VTI-BKG-052).
    let notice = Duration::minutes(bk::notice_minutes(mt, rule));
    if h.interval().is_none_or(|(s, _)| s - now < notice) {
        return declared(
            &doc,
            RESCHED_ERR_NOTICE_PASSED,
            "This booking starts sooner than your tier's notice; the host may still cancel it.",
        );
    }
    let offer = match Offer::new(
        &page,
        mt,
        rule,
        Some(&key),
        Some(&h.booking.booking_id),
        now,
    ) {
        Ok(o) => o,
        Err((_, why)) => return app_error_to_reject(&doc, &AppError::Internal(why)),
    };
    let clear = tri!(&doc, clear_for(state, &page).await);
    match offer.judge(start, &clear) {
        Verdict::Offered => {}
        Verdict::Taken => {
            return declared_with(
                &doc,
                RESCHED_ERR_SLOT_TAKEN,
                "Someone booked that slot first; the booking is unchanged.",
                next_slots(&offer, start, &clear),
            );
        }
        Verdict::NotOffered | Verdict::Limit => {
            return declared(
                &doc,
                RESCHED_ERR_SLOT_NOT_OFFERED,
                "That slot is not one your tier is offered now.",
            );
        }
    }
    // Item 3: the event moves, and its sequence rises (VTI-EVT-006).
    let minutes = mt
        .get("lengthMinutes")
        .and_then(Value::as_u64)
        .unwrap_or(30);
    h.event.when = when_for(start, offer.page_availability.tz, minutes);
    h.event.sequence += 1;
    h.event.updated_at = now;
    tri!(&doc, ce::put_event(ks, &h.event).await);
    if let Some(r) = h.registration.as_mut() {
        r.event_sequence = h.event.sequence;
        r.updated_at = now;
        tri!(&doc, ce::put_registration(ks, r).await);
    }
    h.booking.updated_at = now;
    tri!(&doc, bk::put_booking(ks, &h.booking).await);
    let regs = tri!(&doc, ce::registrations_of(ks, &h.event.event_id).await);
    drop(_guard);
    ce::kick();
    tri!(
        &doc,
        audit(state, &who.did, booking_change(&h, "rescheduled")).await
    );
    // Item 4: a new receipt.
    success_response(&doc, receipt(&h, &regs, false))
}

/// `bookings/cancel/0.1` (items 1 – 3).
async fn handle_cancel(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match signer_viewer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<bk_cancel::Payload>(&doc) {
        return r;
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let (mut h, host) = match booking_for(state, &doc, &who).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let ks = &state.events_ks;
    if h.cancelled() {
        return success_response(
            &doc,
            json!({ "booking": bk::booking_wire(&h, host), "changed": false }),
        );
    }
    let now = Utc::now();
    // Item 2: the booker within the tier's notice; never the host.
    if !host {
        let page = tri!(&doc, bk::get_page(ks, &h.booking.page_id).await);
        let notice = page
            .as_ref()
            .and_then(|p| p.meeting_type(&h.booking.meeting_type_id))
            .and_then(|mt| bk::rule_for(mt, h.booking.tier).map(|r| bk::notice_minutes(mt, r)))
            .unwrap_or(0);
        if h.interval()
            .is_some_and(|(s, _)| s - now < Duration::minutes(notice))
        {
            return declared(
                &doc,
                CANCEL_ERR_NOTICE_PASSED,
                "This booking starts sooner than your tier's notice; only the host may cancel it \
                 now.",
            );
        }
    }
    let reason = str_of(&doc.payload, "reason").map(str::to_string);
    let changed = tri!(&doc, bk::cancel(ks, &mut h, reason, host, now).await);
    drop(_guard);
    if changed {
        tri!(
            &doc,
            audit(state, &who.did, booking_change(&h, "bookingCancelled")).await
        );
    }
    success_response(
        &doc,
        json!({ "booking": bk::booking_wire(&h, host), "changed": changed }),
    )
}

/// `bookings/list/0.1` (items 1, 2).
async fn handle_bookings(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match signer_viewer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<bk_list::Payload>(&doc) {
        return r;
    }
    let p = &doc.payload;
    let (from, to) = (instant(p, "from"), instant(p, "to"));
    if let (Some(f), Some(t)) = (from, to)
        && t <= f
    {
        return declared(&doc, BK_LIST_ERR_RANGE_INVALID, "`to` is after `from`.");
    }
    let ks = &state.events_ks;
    let as_host = str_of(p, "role") == Some("host");
    let only_page = str_of(p, "pageId");
    let mut bookings = Vec::new();
    if as_host {
        if who.active_member
            && let Some(entry) = &who.entry_id
        {
            for pg in tri!(&doc, bk::pages_of(ks, entry).await) {
                if only_page.is_none_or(|x| x == pg.page_id) {
                    bookings.extend(tri!(&doc, bk::bookings_on(ks, &pg.page_id).await));
                }
            }
        }
    } else {
        let key = tri!(&doc, booker_id_of(state, &who).await);
        bookings = tri!(&doc, bk::bookings_by(ks, &key).await);
    }
    let mut rows: Vec<(DateTime<Utc>, Held)> = Vec::new();
    for h in tri!(&doc, bk::held_all(ks, bookings).await) {
        let Some((s, e)) = h.interval() else {
            continue;
        };
        if from.is_some_and(|f| e < f) || to.is_some_and(|t| s >= t) {
            continue;
        }
        rows.push((s, h));
    }
    rows.sort_by(|a, b| (a.0, &a.1.booking.booking_id).cmp(&(b.0, &b.1.booking.booking_id)));
    let items: Vec<Value> = rows
        .iter()
        .map(|(_, h)| bk::booking_wire(h, as_host))
        .collect();
    let binding = format!(
        "booking-bookings|{}|{as_host}|{only_page:?}|{from:?}|{to:?}",
        who.did
    );
    let (items, next) = match page(state, &doc, &binding, &items, 100).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut body = json!({ "items": items });
    if let Some(n) = next {
        body["nextCursor"] = json!(n);
    }
    success_response(&doc, body)
}

// ─── busy time ───────────────────────────────────────────────────────────

/// `busy/put/0.1` (items 1 – 4): the host's agent, signed as the host's membership identifier.
async fn handle_busy_put(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let Ok(signer) = member_signer(state, ctx, &doc).await.map(|s| s.did) else {
        return not_found(&doc, "booking page");
    };
    if let Err(r) = parse_spec_payload::<busy_put::Payload>(&doc) {
        return r;
    }
    let ks = &state.events_ks;
    let id = str_of(&doc.payload, "pageId").unwrap_or_default();
    // Item 1: the page's host, as the identifier they are a member by; anyone else notFound.
    let page = match bk::get_page(ks, id).await {
        Ok(Some(p)) if p.host_did == signer && booking_on(state).await => p,
        Ok(_) => return not_found(&doc, "booking page"),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let mut intervals = Vec::new();
    for i in doc
        .payload
        .get("intervals")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(start), Some(end)) = (instant(i, "start"), instant(i, "end")) else {
            return malformed(&doc, "an interval's `start` and `end` are instants");
        };
        intervals.push(Interval { start, end });
    }
    let now = Utc::now();
    // Item 2 (VTI-CAL-061).
    let intervals = match bk::check_busy(intervals, now) {
        Ok(v) => v,
        Err(why) => {
            return declared(
                &doc,
                BUSY_ERR_INTERVALS_INVALID,
                format!("The busy time is not usable: {why}. Nothing was stored."),
            );
        }
    };
    // Item 3: the supply replaces the last; an empty one withdraws it.
    let held = intervals.len();
    let busy = bk::Busy {
        page_id: page.page_id.clone(),
        intervals,
        supplied_at: now,
    };
    tri!(&doc, bk::put_busy(ks, &busy).await);
    // Item 4: the intervals themselves are disclosed to no one, the audit trail included.
    tri!(
        &doc,
        audit(state, &signer, change(&page.page_id, "bookingBusySupplied")).await
    );
    success_response(
        &doc,
        json!({
            "pageId": page.page_id,
            "intervals": held,
            "suppliedAt": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }),
    )
}
