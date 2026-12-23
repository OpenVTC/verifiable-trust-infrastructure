//! Bookable resources on the signed-document spine (`vtc/resources/*`, VTI-RES-001 – 063;
//! [`crate::resources`]).
//!
//! | task | authority (read now) |
//! |---|---|
//! | `create/0.2` | `vtc.resources.manage` unqualified — the signer's own key, never a portal's (VTI-RES-002, 063) |
//! | `update/0.2`, `retire/0.1` | `vtc.resources.manage` unqualified or `resource:<id>` — the signer's own key; one who may book it but not manage it `permissionDenied`, anyone else `notFound` |
//! | `show/0.2`, `list/0.2`, `slots/list/0.1` | a booker in a tier the resource admits, or its manager (VTI-RES-011, 051) |
//! | `bookings/book/0.1` | for an event, a host of the event — the signer's own key (VTI-RES-020, 063); standalone, a booker in a tier the resource admits |
//! | `bookings/decide/0.1` | a manager of the booking's resource — the signer's own key (VTI-RES-022, 063) |
//! | `bookings/cancel/0.1` | the booker within their tier's notice, a host of the event it is for, or a manager (VTI-RES-024) |
//! | `bookings/list/0.1` | a manager of the resource, a host of the event, or the booker for their own (VTI-RES-050) |
//!
//! A booker who is not a member signs as themselves — a partner's member presenting their
//! membership credential, verified before the resource is read, or a party with a relationship
//! in force — and a signer without standing is charged to the spine's bound for such senders
//! before any of this runs (VTI-RES-011, 062, VTI-TRN-029). A member booking standalone may use
//! the member portal's delegated key; a manager's or a host's act takes the signer's own key only.

use crate::clock;
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use vtc_audit::EventChangedData;
use vti_common::error::AppError;
use vti_specs::vtc::resources::{
    bookings::{
        book::v0_1 as rb_book, cancel::v0_1 as rb_cancel, decide::v0_1 as rb_decide,
        list::v0_1 as rb_list,
    },
    create::v0_2 as r_create,
    list::v0_2 as r_list,
    retire::v0_1 as r_retire,
    show::v0_2 as r_show,
    slots::list::v0_1 as r_slots,
    update::v0_2 as r_update,
};

use super::super::routing::{Routes, on};
use super::super::{JoinAuthCtx, parse_spec_payload};
use super::booking::{booker, booker_id_of, signer_viewer, when_for};
use super::{
    Doc, TrustTaskOutcome, audit, declared, declared_with, denied, event_reject, host_signer,
    malformed, not_found, schema, str_of, success_response,
};

use crate::booking::{self as bk, Proven, Tier};
use crate::community_events::{self as ce, EventRecord, Lifecycle, Roster, Viewer};
use crate::resources::{
    self as rs, Booking, BookingStatus, Offer, Problem, ReleaseReason, Resource, Verdict,
};
use crate::server::AppState;

macro_rules! codes {
    ($($name:ident = $module:ident :: $code:ident;)*) => {
        $(pub(crate) const $name: &str = $module::error_codes::$code.code;)*
    };
}

codes! {
    CREATE_ERR_RESOURCES_OFF = r_create::RESOURCES_OFF;
    CREATE_ERR_AVAILABILITY_INVALID = r_create::AVAILABILITY_INVALID;
    CREATE_ERR_TIERS_INVALID = r_create::TIERS_INVALID;
    CREATE_ERR_LENGTH_INVALID = r_create::LENGTH_INVALID;
    UPDATE_ERR_RESOURCES_OFF = r_update::RESOURCES_OFF;
    UPDATE_ERR_RESOURCE_RETIRED = r_update::RESOURCE_RETIRED;
    UPDATE_ERR_AVAILABILITY_INVALID = r_update::AVAILABILITY_INVALID;
    UPDATE_ERR_TIERS_INVALID = r_update::TIERS_INVALID;
    UPDATE_ERR_LENGTH_INVALID = r_update::LENGTH_INVALID;
    UPDATE_ERR_CAPACITY_BELOW_BOOKED = r_update::CAPACITY_BELOW_BOOKED;
    RETIRE_ERR_RESOURCES_OFF = r_retire::RESOURCES_OFF;
    RETIRE_ERR_RESOURCE_RETIRED = r_retire::RESOURCE_RETIRED;
    SHOW_ERR_PRESENTATION_INVALID = r_show::PRESENTATION_INVALID;
    LIST_ERR_PRESENTATION_INVALID = r_list::PRESENTATION_INVALID;
    SLOTS_ERR_RANGE_INVALID = r_slots::RANGE_INVALID;
    SLOTS_ERR_LENGTH_INVALID = r_slots::LENGTH_INVALID;
    SLOTS_ERR_NOT_STANDALONE = r_slots::NOT_STANDALONE;
    SLOTS_ERR_PRESENTATION_INVALID = r_slots::PRESENTATION_INVALID;
    BOOK_ERR_RESOURCES_OFF = rb_book::RESOURCES_OFF;
    BOOK_ERR_RESOURCE_RETIRED = rb_book::RESOURCE_RETIRED;
    BOOK_ERR_NOT_FOR_EVENTS = rb_book::NOT_FOR_EVENTS;
    BOOK_ERR_NOT_STANDALONE = rb_book::NOT_STANDALONE;
    BOOK_ERR_EVENT_UNAVAILABLE = rb_book::EVENT_UNAVAILABLE;
    BOOK_ERR_OCCURRENCE_UNKNOWN = rb_book::OCCURRENCE_UNKNOWN;
    BOOK_ERR_LENGTH_INVALID = rb_book::LENGTH_INVALID;
    BOOK_ERR_TIER_NOT_OFFERED = rb_book::TIER_NOT_OFFERED;
    BOOK_ERR_SLOT_NOT_OFFERED = rb_book::SLOT_NOT_OFFERED;
    BOOK_ERR_SLOT_TAKEN = rb_book::SLOT_TAKEN;
    BOOK_ERR_LIMIT_REACHED = rb_book::LIMIT_REACHED;
    BOOK_ERR_CAPACITY_EXCEEDED = rb_book::CAPACITY_EXCEEDED;
    BOOK_ERR_PRESENTATION_INVALID = rb_book::PRESENTATION_INVALID;
    DECIDE_ERR_NOT_PENDING = rb_decide::NOT_PENDING;
    DECIDE_ERR_CAPACITY_EXCEEDED = rb_decide::CAPACITY_EXCEEDED;
    CANCEL_ERR_NOT_ACTIVE = rb_cancel::NOT_ACTIVE;
    CANCEL_ERR_BOOKING_STARTED = rb_cancel::BOOKING_STARTED;
    CANCEL_ERR_NOTICE_TOO_SHORT = rb_cancel::NOTICE_TOO_SHORT;
    BK_LIST_ERR_RANGE_INVALID = rb_list::RANGE_INVALID;
}

/// Register the resource tasks.
pub(super) fn register(routes: Routes) -> Routes {
    let routes = on!(routes, r_create::Payload => |state, ctx, doc| handle_create(state, ctx, doc));
    let routes = on!(routes, r_update::Payload => |state, ctx, doc| handle_update(state, ctx, doc));
    let routes = on!(routes, r_retire::Payload => |state, ctx, doc| handle_retire(state, ctx, doc));
    let routes = on!(routes, r_show::Payload => |state, ctx, doc| handle_show(state, ctx, doc));
    let routes = on!(routes, r_list::Payload => |state, ctx, doc| handle_list(state, ctx, doc));
    let routes = on!(routes, r_slots::Payload => |state, ctx, doc| handle_slots(state, ctx, doc));
    let routes = on!(routes, rb_book::Payload => |state, ctx, doc| handle_book(state, ctx, doc));
    let routes =
        on!(routes, rb_decide::Payload => |state, ctx, doc| handle_decide(state, ctx, doc));
    let routes =
        on!(routes, rb_cancel::Payload => |state, ctx, doc| handle_cancel(state, ctx, doc));
    on!(routes, rb_list::Payload => |state, ctx, doc| handle_bookings(state, ctx, doc))
}

macro_rules! tri {
    ($doc:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return event_reject($doc, &e),
        }
    };
}

// ─── shared ──────────────────────────────────────────────────────────────

/// Resources are offered: events on, and `[events] resources` (VTI-RES preamble).
async fn resources_on(state: &AppState) -> bool {
    let cfg = state.config.read().await;
    cfg.events.enabled && cfg.events.resources
}

fn instant(v: &Value, key: &str) -> Option<SystemTime> {
    str_of(v, key).and_then(|s| affinidi_time::parse_rfc3339(s).ok())
}

fn resource_change(id: &str, what: &str, extra: Vec<String>) -> EventChangedData {
    let mut fields = vec![format!("resource:{id}")];
    fields.extend(extra);
    EventChangedData {
        event_id: None,
        calendar_id: None,
        registration_id: None,
        entry_id: None,
        change: what.to_string(),
        fields,
    }
}

fn booking_change(b: &Booking, what: &str) -> EventChangedData {
    let mut fields = vec![
        format!("resource:{}", b.resource_id),
        format!("booking:{}", b.booking_id),
        format!("tier:{}", b.tier.as_str()),
    ];
    if let Some(r) = b.released_because {
        fields.push(format!("released:{}", r.as_str()));
    }
    EventChangedData {
        event_id: b.event_id.clone(),
        calendar_id: None,
        registration_id: None,
        entry_id: b.booker_entry.clone(),
        change: what.to_string(),
        fields,
    }
}

/// Audit each booking released by a change to its event or its resource (VTI-RES-060).
///
/// # Errors
/// The audit writer refused.
pub(super) async fn audit_released(
    state: &AppState,
    actor: &str,
    released: &[Booking],
) -> Result<(), AppError> {
    for b in released {
        audit(state, actor, booking_change(b, "resourceBookingReleased")).await?;
    }
    Ok(())
}

/// What the caller proves for `r` (VTI-RES-011, VTI-BKG-031).
async fn proven_for(
    state: &AppState,
    who: &Viewer,
    partner: Option<String>,
    r: &Resource,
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
                SystemTime::now(),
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
        link: link_code.is_some_and(|c| r.link_matches(c)),
    })
}

/// The caller as a booker of `r`: their proven tier and the rule admitting them, or why not.
enum Placed {
    /// A tier the resource offers this caller, and its rule.
    Booker(Tier, Value),
    /// A tier the caller proves, which the resource does not offer them.
    TierNotOffered,
    /// No tier at all.
    Nothing,
}

async fn place(
    state: &AppState,
    who: &Viewer,
    partner: Option<String>,
    r: &Resource,
    link_code: Option<&str>,
) -> Result<Placed, AppError> {
    let proven = proven_for(state, who, partner, r, link_code).await?;
    let schema = schema(state).await?;
    let Some(tier) = rs::placement(r, &proven, &schema) else {
        return Ok(Placed::Nothing);
    };
    Ok(match rs::admitting_rule(r, tier, &proven, &schema) {
        Some(rule) => Placed::Booker(tier, rule),
        None => Placed::TierNotOffered,
    })
}

/// The resource `id`, if resources are offered.
async fn resource(state: &AppState, id: &str) -> Result<Option<Resource>, AppError> {
    if !resources_on(state).await {
        return Ok(None);
    }
    rs::get_resource(&state.events_ks, id).await
}

/// `r` as its managers see it: all of it, with its guest link while it offers the `guests` tier
/// (VTI-RES-013) — never answered to a booker.
async fn manager_wire(state: &AppState, r: &Resource) -> Value {
    let mut wire = rs::resource_wire(r, None);
    if let Some(code) = r.link_code.as_deref().filter(|_| r.offers_guests()) {
        let link_host = state
            .config
            .read()
            .await
            .admin_ui
            .sign_in_link_host()
            .to_string();
        if let Some(did) = crate::notifications::own_did(state).await
            && let Some(o) = wire.as_object_mut()
        {
            o.insert("link".into(), json!(rs::link(&link_host, &did, code)));
        }
    }
    wire
}

/// A manager's act: the signer's own key, never a portal's (VTI-RES-063).
async fn manager(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &Doc,
) -> Result<Viewer, TrustTaskOutcome> {
    host_signer(state, ctx, doc).await
}

/// The resource a manager acts on (`update`, `retire` item 1): `notFound` alike for one that
/// does not exist and one the signer may neither manage nor book, `permissionDenied` to one who
/// may book it but not manage it (VTI-RES-002).
async fn managed(state: &AppState, doc: &Doc, who: &Viewer) -> Result<Resource, TrustTaskOutcome> {
    let id = str_of(&doc.payload, "resourceId").unwrap_or_default();
    let r = match rs::get_resource(&state.events_ks, id).await {
        Ok(Some(r)) => r,
        Ok(None) => return Err(not_found(doc, "resource")),
        Err(e) => return Err(event_reject(doc, &e)),
    };
    if who.manages_resource(Some(&r.resource_id)) {
        return Ok(r);
    }
    let may_book = r.active()
        && matches!(
            place(state, who, None, &r, None)
                .await
                .map_err(|e| event_reject(doc, &e))?,
            Placed::Booker(..)
        );
    if may_book {
        Err(denied(
            doc,
            "managing a resource takes vtc.resources.manage over it",
        ))
    } else {
        Err(not_found(doc, "resource"))
    }
}

/// Read a resource's settings from a payload onto `r` — every member present replaces the
/// stored one (`update` item 4).
fn apply(r: &mut Resource, p: &Value) -> Vec<String> {
    let mut changed = Vec::new();
    let u = |k: &str| {
        p.get(k)
            .and_then(Value::as_u64)
            .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
    };
    let s = |k: &str| p.get(k).and_then(Value::as_str).map(str::to_string);
    for key in rs::SETTINGS {
        if p.get(*key).is_none() {
            continue;
        }
        changed.push((*key).to_string());
        match *key {
            "name" => r.name = s("name").unwrap_or_default(),
            "description" => r.description = s("description"),
            "use" => r.use_ = s("use").unwrap_or_else(|| "both".into()),
            "capacity" => r.capacity = u("capacity"),
            "placeSummary" => r.place_summary = s("placeSummary"),
            "availability" => r.availability = p["availability"].clone(),
            "bufferBeforeMinutes" => r.buffer_before_minutes = u(key),
            "bufferAfterMinutes" => r.buffer_after_minutes = u(key),
            "minimumLengthMinutes" => r.minimum_length_minutes = u(key),
            "maximumLengthMinutes" => r.maximum_length_minutes = u(key),
            "slotStepMinutes" => r.slot_step_minutes = u(key),
            "minimumNoticeMinutes" => r.minimum_notice_minutes = u(key),
            "horizonDays" => r.horizon_days = u(key),
            "tiers" => {
                r.tiers = p
                    .get("tiers")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
            }
            _ => {}
        }
    }
    changed
}

fn refuse_problem(
    doc: &Doc,
    problem: Problem,
    availability: &str,
    tiers: &str,
    length: &str,
) -> TrustTaskOutcome {
    match problem {
        Problem::Availability(field, reason) => declared_with(
            doc,
            availability,
            format!("The availability is not usable: {reason}."),
            json!({ "field": field, "reason": reason }),
        ),
        Problem::Tiers(field, reason) => declared_with(
            doc,
            tiers,
            format!("The tiers are not usable: {reason}."),
            json!({ "field": field, "reason": reason }),
        ),
        Problem::Length => declared(
            doc,
            length,
            "The shortest booking is longer than the longest.",
        ),
    }
}

// ─── resources ───────────────────────────────────────────────────────────

async fn handle_create(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match manager(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<r_create::Payload>(&doc) {
        return r;
    }
    // Item 1.
    if !who.manages_resource(None) {
        return denied(&doc, "creating a resource takes vtc.resources.manage");
    }
    // Item 2.
    if !resources_on(state).await {
        return declared(
            &doc,
            CREATE_ERR_RESOURCES_OFF,
            "This community offers no bookable resources.",
        );
    }
    let p = doc.payload.clone();
    let now = SystemTime::now();
    let mut r = Resource {
        resource_id: rs::new_resource_id(),
        name: String::new(),
        description: None,
        kind: str_of(&p, "kind").unwrap_or("other").to_string(),
        status: rs::Status::Active,
        use_: "both".into(),
        capacity: None,
        place_summary: None,
        availability: Value::Null,
        buffer_before_minutes: None,
        buffer_after_minutes: None,
        minimum_length_minutes: None,
        maximum_length_minutes: None,
        slot_step_minutes: None,
        minimum_notice_minutes: None,
        horizon_days: None,
        tiers: Vec::new(),
        link_code: None,
        created_by: who.did.clone(),
        created_at: now,
        updated_at: now,
        retired_at: None,
    };
    apply(&mut r, &p);
    // Item 3.
    if let Some(problem) = rs::settings_problem(&r) {
        return refuse_problem(
            &doc,
            problem,
            CREATE_ERR_AVAILABILITY_INVALID,
            CREATE_ERR_TIERS_INVALID,
            CREATE_ERR_LENGTH_INVALID,
        );
    }
    // VTI-RES-013: the guest link is issued along with the `guests` tier.
    r.settle_link();
    {
        let _guard = ce::WRITE_LOCK.lock().await;
        tri!(&doc, rs::put_resource(&state.events_ks, &r).await);
    }
    // Item 5.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            resource_change(
                &r.resource_id,
                "resourceCreated",
                vec![format!("kind:{}", r.kind)]
            )
        )
        .await
    );
    success_response(&doc, json!({ "resource": manager_wire(state, &r).await }))
}

async fn handle_update(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match manager(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<r_update::Payload>(&doc) {
        return r;
    }
    if !resources_on(state).await {
        return declared(
            &doc,
            UPDATE_ERR_RESOURCES_OFF,
            "This community offers no bookable resources.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let mut r = match managed(state, &doc, &who).await {
        Ok(r) => r,
        Err(refusal) => return refusal,
    };
    // Item 2.
    if !r.active() {
        return declared(
            &doc,
            UPDATE_ERR_RESOURCE_RETIRED,
            "A retired resource takes no change.",
        );
    }
    let p = doc.payload.clone();
    let mut changed = apply(&mut r, &p);
    if let Some(problem) = rs::settings_problem(&r) {
        return refuse_problem(
            &doc,
            problem,
            UPDATE_ERR_AVAILABILITY_INVALID,
            UPDATE_ERR_TIERS_INVALID,
            UPDATE_ERR_LENGTH_INVALID,
        );
    }
    // Item 3, VTI-RES-004: no lower than the places of an event a booking of it holds.
    if p.get("capacity").is_some()
        && let Some(cap) = r.capacity
    {
        let ks = &state.events_ks;
        for b in tri!(&doc, rs::bookings_of(ks, &r.resource_id).await) {
            if !b.live() || b.standalone {
                continue;
            }
            let Some(ev_id) = &b.event_id else { continue };
            if let Some(ev) = tri!(&doc, ce::get_event(ks, ev_id).await)
                && ev.settings().capacity.is_none_or(|places| places > cap)
            {
                return declared(
                    &doc,
                    UPDATE_ERR_CAPACITY_BELOW_BOOKED,
                    "An event booked into this resource has more places than that capacity.",
                );
            }
        }
    }
    // VTI-RES-013, 014: issued when `guests` is first offered, revoked when it is withdrawn; a
    // rotation issues a new link and revokes the old in this same change. The audit records that
    // the link changed, never the link.
    let rotate = p.get("rotateLink").and_then(Value::as_bool) == Some(true);
    if rotate {
        if !r.rotate_link() {
            return declared_with(
                &doc,
                UPDATE_ERR_TIERS_INVALID,
                "A guest link is rotated only while the resource offers the guests tier.",
                json!({ "field": "rotateLink", "reason": "the guests tier is not offered" }),
            );
        }
        changed.push("linkRotated".into());
    } else {
        let had = r.link_code.is_some();
        if r.settle_link() {
            changed.push("linkIssued".into());
        } else if had && r.link_code.is_none() {
            changed.push("linkRevoked".into());
        }
    }
    r.updated_at = SystemTime::now();
    tri!(&doc, rs::put_resource(&state.events_ks, &r).await);
    drop(_guard);
    // Item 5.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            resource_change(&r.resource_id, "resourceUpdated", changed)
        )
        .await
    );
    success_response(&doc, json!({ "resource": manager_wire(state, &r).await }))
}

async fn handle_retire(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match manager(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<r_retire::Payload>(&doc) {
        return r;
    }
    if !resources_on(state).await {
        return declared(
            &doc,
            RETIRE_ERR_RESOURCES_OFF,
            "This community offers no bookable resources.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let mut r = match managed(state, &doc, &who).await {
        Ok(r) => r,
        Err(refusal) => return refusal,
    };
    // Item 2.
    if !r.active() {
        return declared(
            &doc,
            RETIRE_ERR_RESOURCE_RETIRED,
            "This resource is already retired.",
        );
    }
    let now = SystemTime::now();
    // Item 3.
    r.status = rs::Status::Retired;
    r.retired_at = Some(now);
    r.updated_at = now;
    // VTI-RES-014: retiring revokes the guest link.
    r.settle_link();
    let ks = &state.events_ks;
    tri!(&doc, rs::put_resource(ks, &r).await);
    // Item 4: every booking that has not started is released; one that has stands.
    let bookings = tri!(&doc, rs::bookings_of(ks, &r.resource_id).await);
    let released = tri!(
        &doc,
        rs::release(ks, bookings, ReleaseReason::ResourceRetired, now).await
    );
    drop(_guard);
    // Item 5.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            resource_change(
                &r.resource_id,
                "resourceRetired",
                vec![format!("released:{}", released.len())]
            )
        )
        .await
    );
    tri!(&doc, audit_released(state, &who.did, &released).await);
    success_response(
        &doc,
        json!({
            "resource": manager_wire(state, &r).await,
            "released": released.len(),
        }),
    )
}

async fn handle_show(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (who, partner) = match booker(state, ctx, &doc, SHOW_ERR_PRESENTATION_INVALID).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<r_show::Payload>(&doc) {
        return r;
    }
    let id = str_of(&doc.payload, "resourceId").unwrap_or_default();
    let Some(r) = tri!(&doc, resource(state, id).await) else {
        return not_found(&doc, "resource");
    };
    // Item 3: a manager sees all of it.
    if who.manages_resource(Some(&r.resource_id)) {
        return success_response(&doc, json!({ "resource": manager_wire(state, &r).await }));
    }
    // Item 2.
    if !r.active() {
        return not_found(&doc, "resource");
    }
    // VTI-RES-014: a partner this resource does not admit learns nothing of it — the answer
    // is the one for a resource that does not exist.
    if let Some(p) = &partner
        && !rs::names_partner(&r, p)
    {
        return not_found(&doc, "resource");
    }
    match tri!(
        &doc,
        place(state, &who, partner, &r, str_of(&doc.payload, "linkCode")).await
    ) {
        Placed::Booker(tier, _) => success_response(
            &doc,
            json!({ "resource": rs::resource_wire(&r, Some(tier)) }),
        ),
        _ => not_found(&doc, "resource"),
    }
}

async fn handle_list(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (who, partner) = match booker(state, ctx, &doc, LIST_ERR_PRESENTATION_INVALID).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<r_list::Payload>(&doc) {
        return r;
    }
    // Item 3.
    if !resources_on(state).await {
        return success_response(&doc, json!({ "resources": [] }));
    }
    let p = doc.payload.clone();
    let all = tri!(&doc, rs::resources(&state.events_ks).await);
    if let Some(partner) = &partner
        && !all.iter().any(|r| rs::names_partner(r, partner))
    {
        return declared(
            &doc,
            LIST_ERR_PRESENTATION_INVALID,
            "The presentation names no partner any resource admits.",
        );
    }
    let include_retired = p
        .get("includeRetired")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let kind = str_of(&p, "kind");
    let mut out = Vec::new();
    for r in &all {
        if kind.is_some_and(|k| k != r.kind) {
            continue;
        }
        if who.manages_resource(Some(&r.resource_id)) {
            if r.active() || include_retired {
                out.push((r.name.clone(), manager_wire(state, r).await));
            }
            continue;
        }
        if !r.active() {
            continue;
        }
        if let Placed::Booker(tier, _) = tri!(
            &doc,
            place(state, &who, partner.clone(), r, str_of(&p, "linkCode")).await
        ) {
            out.push((r.name.clone(), rs::resource_wire(r, Some(tier))));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    let resources: Vec<Value> = out.into_iter().map(|(_, w)| w).collect();
    success_response(&doc, json!({ "resources": resources }))
}

/// `from` and `to` as a range no wider than `max_days`, or `None` where it is not one.
fn range(p: &Value, max_days: i64) -> Option<(SystemTime, SystemTime)> {
    let from = instant(p, "from")?;
    let to = instant(p, "to")?;
    (to > from && clock::since(to, from) <= clock::days(max_days)).then_some((from, to))
}

async fn handle_slots(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (who, partner) = match booker(state, ctx, &doc, SLOTS_ERR_PRESENTATION_INVALID).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<r_slots::Payload>(&doc) {
        return r;
    }
    let p = doc.payload.clone();
    let id = str_of(&p, "resourceId").unwrap_or_default();
    let Some(r) = tri!(&doc, resource(state, id).await) else {
        return not_found(&doc, "resource");
    };
    let manages = who.manages_resource(Some(&r.resource_id));
    if !r.active() && !manages {
        return not_found(&doc, "resource");
    }
    // VTI-RES-014: as for a resource that does not exist.
    if let Some(pt) = &partner
        && !manages
        && !rs::names_partner(&r, pt)
    {
        return not_found(&doc, "resource");
    }
    let placed = tri!(
        &doc,
        place(state, &who, partner, &r, str_of(&p, "linkCode")).await
    );
    let booker = match &placed {
        Placed::Booker(tier, rule) => Some((*tier, rule.clone())),
        _ if manages => None,
        _ => return not_found(&doc, "resource"),
    };
    let Some((from, to)) = range(&p, rs::MAX_SLOT_RANGE_DAYS) else {
        return declared(
            &doc,
            SLOTS_ERR_RANGE_INVALID,
            "`to` is after `from`, and at most 62 days after it.",
        );
    };
    let ks = &state.events_ks;
    let bookings = tri!(&doc, rs::bookings_of(ks, &r.resource_id).await);
    // Item 2: the merged booked time in the range, with its buffers, and nothing else of it.
    let booked: Vec<_> = rs::booked(&r, &bookings, &BTreeSet::new())
        .into_iter()
        .filter(|i| i.end > from && i.start < to)
        .collect();
    let mut answer = json!({
        "resourceId": r.resource_id,
        "timeZone": r.availability.get("timeZone").cloned().unwrap_or(json!("Etc/UTC")),
        "booked": rs::booked_wire(&booked),
    });
    if let Some((tier, _)) = &booker {
        answer["tier"] = json!(tier.as_str());
    }
    // Item 3.
    if let Some(minutes) = p.get("lengthMinutes").and_then(Value::as_u64) {
        if !r.standalone() {
            return declared(
                &doc,
                SLOTS_ERR_NOT_STANDALONE,
                "This resource is booked for events only; it offers no standalone slots.",
            );
        }
        let length = clock::minutes(minutes as i64);
        if !r.takes(length) {
            return declared(
                &doc,
                SLOTS_ERR_LENGTH_INVALID,
                format!(
                    "This resource takes bookings of {} to {} minutes.",
                    r.min_len(),
                    r.max_len()
                ),
            );
        }
        let key = tri!(&doc, booker_id_of(state, &who).await);
        let rule = booker.as_ref().map(|(_, rule)| rule);
        let offer = match Offer::new(&r, rule, SystemTime::now()) {
            Ok(o) => o,
            Err((_, why)) => return event_reject(&doc, &AppError::Internal(why)),
        };
        let slots: Vec<Value> = offer
            .slots(from, to, length, Some(&key), &bookings)
            .iter()
            .map(bk::interval_wire)
            .collect();
        answer["slots"] = Value::Array(slots);
    }
    success_response(&doc, answer)
}

// ─── bookings ────────────────────────────────────────────────────────────

/// `details.nextSlots` for `slotTaken`: the next free slots of the same length, at most five.
fn next_slots(
    offer: &Offer<'_>,
    start: SystemTime,
    length: Duration,
    key: &str,
    bookings: &[Booking],
) -> Value {
    let next: Vec<Value> = offer
        .slots(start, start + clock::days(14), length, Some(key), bookings)
        .iter()
        .take(5)
        .map(bk::interval_wire)
        .collect();
    json!({ "nextSlots": next })
}

async fn handle_book(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let p = doc.payload.clone();
    // Item 1: exactly one of `eventId` and `start` with `end`.
    let for_event = p.get("eventId").is_some();
    let standalone = p.get("start").is_some() || p.get("end").is_some();
    if for_event == standalone
        || (standalone && (p.get("start").is_none() || p.get("end").is_none()))
        || (p.get("occurrence").is_some() && !for_event)
        || (p.get("title").is_some() && !standalone)
    {
        return malformed(
            &doc,
            "a booking names exactly one of `eventId` and `start` with `end`; `occurrence` goes \
             with `eventId` and `title` with `start`",
        );
    }
    if for_event {
        book_for_event(state, ctx, doc).await
    } else {
        book_standalone(state, ctx, doc).await
    }
}

/// The resource a booking names. `resourcesOff` and `resourceRetired` are answered only to a
/// manager of it: to anyone else both are the answer for a resource that does not exist, so
/// the refusal reveals neither the resource nor what became of it (VTI-RES-014).
async fn bookable(state: &AppState, who: &Viewer, doc: &Doc) -> Result<Resource, TrustTaskOutcome> {
    let id = str_of(&doc.payload, "resourceId").unwrap_or_default();
    let manages = who.manages_resource(Some(id));
    if !resources_on(state).await {
        if !manages {
            return Err(not_found(doc, "resource"));
        }
        return Err(declared(
            doc,
            BOOK_ERR_RESOURCES_OFF,
            "This community offers no bookable resources.",
        ));
    }
    match rs::get_resource(&state.events_ks, id).await {
        Ok(Some(r)) if r.active() => Ok(r),
        Ok(Some(_)) if manages => Err(declared(
            doc,
            BOOK_ERR_RESOURCE_RETIRED,
            "This resource is retired.",
        )),
        Ok(_) => Err(not_found(doc, "resource")),
        Err(e) => Err(event_reject(doc, &e)),
    }
}

/// The tier `who` books `r` in, and its rule (VTI-RES-011, 020): a caller the resource's tiers
/// do not admit is answered `tierNotOffered` only when they manage it, and otherwise as for a
/// resource that does not exist (VTI-RES-014).
async fn booker_tier(
    state: &AppState,
    doc: &Doc,
    who: &Viewer,
    partner: Option<String>,
    r: &Resource,
    link_code: Option<&str>,
) -> Result<(Tier, Value), TrustTaskOutcome> {
    match place(state, who, partner, r, link_code).await {
        Ok(Placed::Booker(tier, rule)) => Ok((tier, rule)),
        Ok(Placed::TierNotOffered | Placed::Nothing)
            if who.manages_resource(Some(&r.resource_id)) =>
        {
            Err(declared(
                doc,
                BOOK_ERR_TIER_NOT_OFFERED,
                "Your tier may not book this resource.",
            ))
        }
        Ok(_) => Err(not_found(doc, "resource")),
        Err(e) => Err(event_reject(doc, &e)),
    }
}

/// Store a new booking and answer it (items 6 – 8).
async fn store_and_answer(
    state: &AppState,
    doc: &Doc,
    actor: &str,
    booking: Booking,
    event: Option<EventRecord>,
) -> TrustTaskOutcome {
    tri!(doc, rs::put_booking(&state.events_ks, &booking).await);
    tri!(
        doc,
        audit(state, actor, booking_change(&booking, "resourceBooked")).await
    );
    let mut answer = json!({ "booking": rs::booking_wire(&booking) });
    if let Some(ev) = &event {
        answer["event"] = ce::event_ref_for(ev, booking.occurrence.as_deref());
    }
    success_response(doc, answer)
}

async fn book_for_event(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // Item 2: a host's act — the signer's own key (VTI-RES-063).
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<rb_book::Payload>(&doc) {
        return r;
    }
    let p = doc.payload.clone();
    let _guard = ce::WRITE_LOCK.lock().await;
    let r = match bookable(state, &who, &doc).await {
        Ok(r) => r,
        Err(refusal) => return refusal,
    };
    // VTI-RES-020: a host books for an event in a tier of the resource that admits them, and
    // that tier's windows, notice, approval and limit apply as to a standalone booking.
    let (tier, rule) = match booker_tier(state, &doc, &who, None, &r, None).await {
        Ok(x) => x,
        Err(refusal) => return refusal,
    };
    if !r.for_events() {
        return declared(
            &doc,
            BOOK_ERR_NOT_FOR_EVENTS,
            "This resource is booked standalone only.",
        );
    }
    let ks = &state.events_ks;
    let ev_id = str_of(&p, "eventId").unwrap_or_default();
    let ev = match tri!(&doc, ce::get_event(ks, ev_id).await) {
        Some(ev) if !ev.is_booking() => ev,
        _ => return not_found(&doc, "event"),
    };
    let cal = tri!(&doc, ce::get_calendar(ks, &ev.calendar_id).await);
    if !who.hosts(&ev, cal.as_ref()) {
        return not_found(&doc, "event");
    }
    let now = SystemTime::now();
    if ev.status == Lifecycle::Cancelled || ev.ended(now) {
        return declared(
            &doc,
            BOOK_ERR_EVENT_UNAVAILABLE,
            "The event is cancelled or has ended.",
        );
    }
    let occurrence = str_of(&p, "occurrence");
    let Some((start, end)) = tri!(&doc, rs::span_of(&ev, occurrence)) else {
        return declared(
            &doc,
            BOOK_ERR_OCCURRENCE_UNKNOWN,
            "A series is booked one occurrence at a time, named by the original start its rule \
             gives it; an event that is not a series names none.",
        );
    };
    // VTI-RES-012.
    if !r.takes(end.duration_since(start).unwrap_or_default()) {
        return declared(
            &doc,
            BOOK_ERR_LENGTH_INVALID,
            format!(
                "This resource takes bookings of {} to {} minutes.",
                r.min_len(),
                r.max_len()
            ),
        );
    }
    let offer = match Offer::new(&r, Some(&rule), now) {
        Ok(o) => o,
        Err((_, why)) => return event_reject(&doc, &AppError::Internal(why)),
    };
    // Item 4: within the tier's windows and notice (VTI-RES-020).
    if !offer.fits(start, end) {
        return declared(
            &doc,
            BOOK_ERR_SLOT_NOT_OFFERED,
            "The event's time is not one your tier is offered this resource.",
        );
    }
    let key = tri!(&doc, booker_id_of(state, &who).await);
    let bookings = tri!(&doc, rs::bookings_of(ks, &r.resource_id).await);
    if !rs::free(&r, &bookings, &BTreeSet::new(), start, end) {
        return declared(
            &doc,
            BOOK_ERR_SLOT_TAKEN,
            "Another booking holds that time; nothing was stored.",
        );
    }
    if offer.over_limit(Some(&key), start, &bookings) {
        return declared(
            &doc,
            BOOK_ERR_LIMIT_REACHED,
            "You have made your tier's limit of bookings for the period.",
        );
    }
    // Item 5, VTI-RES-030.
    if ev.status == Lifecycle::Published
        && let Some(cap) = r.capacity
        && ev.settings().capacity.is_none_or(|places| places > cap)
    {
        return declared(
            &doc,
            BOOK_ERR_CAPACITY_EXCEEDED,
            format!("This room holds {cap}; the event's places could be more."),
        );
    }
    // Item 6: under the booker's tier's approval (VTI-RES-020, 022).
    let pending = bk::needs_approval(&rule, tier);
    let booking = Booking {
        booking_id: rs::new_booking_id(),
        resource_id: r.resource_id.clone(),
        start,
        end,
        event_id: Some(ev.event_id.clone()),
        occurrence: occurrence.map(str::to_string),
        standalone: false,
        tier,
        status: if pending {
            BookingStatus::Pending
        } else {
            BookingStatus::Confirmed
        },
        released_because: None,
        booker_id: key,
        booker_entry: who.entry_id.clone(),
        booker_did: who.entry_id.is_none().then(|| who.did.clone()),
        created_at: now,
        updated_at: now,
    };
    let out = store_and_answer(state, &doc, &who.did, booking, Some(ev)).await;
    drop(_guard);
    out
}

async fn book_standalone(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let (who, partner) = match booker(state, ctx, &doc, BOOK_ERR_PRESENTATION_INVALID).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<rb_book::Payload>(&doc) {
        return r;
    }
    let p = doc.payload.clone();
    let (Some(start), Some(end)) = (instant(&p, "start"), instant(&p, "end")) else {
        return malformed(&doc, "`start` and `end` are instants");
    };
    let _guard = ce::WRITE_LOCK.lock().await;
    let r = match bookable(state, &who, &doc).await {
        Ok(r) => r,
        Err(refusal) => return refusal,
    };
    // Item 3; VTI-RES-014: a partner this resource does not admit is answered as for a
    // resource that does not exist.
    if let Some(pt) = &partner
        && !rs::names_partner(&r, pt)
        && !who.manages_resource(Some(&r.resource_id))
    {
        return not_found(&doc, "resource");
    }
    let (tier, rule) =
        match booker_tier(state, &doc, &who, partner, &r, str_of(&p, "linkCode")).await {
            Ok(x) => x,
            Err(refusal) => return refusal,
        };
    if !r.standalone() {
        return declared(
            &doc,
            BOOK_ERR_NOT_STANDALONE,
            "This resource is booked for events only.",
        );
    }
    let now = SystemTime::now();
    let offer = match Offer::new(&r, Some(&rule), now) {
        Ok(o) => o,
        Err((_, why)) => return event_reject(&doc, &AppError::Internal(why)),
    };
    // Item 4, VTI-RES-012.
    let length = end.duration_since(start).unwrap_or_default();
    if !r.takes(length) || !offer.on_step(start) {
        return declared(
            &doc,
            BOOK_ERR_LENGTH_INVALID,
            format!(
                "This resource takes bookings of {} to {} minutes, starting on a multiple of {} \
                 minutes.",
                r.min_len(),
                r.max_len(),
                r.step()
            ),
        );
    }
    let ks = &state.events_ks;
    let key = tri!(&doc, booker_id_of(state, &who).await);
    let bookings = tri!(&doc, rs::bookings_of(ks, &r.resource_id).await);
    match offer.judge(start, end, Some(&key), &bookings) {
        Verdict::Offered => {}
        Verdict::NotOffered => {
            return declared(
                &doc,
                BOOK_ERR_SLOT_NOT_OFFERED,
                "That time is not one your tier is offered now.",
            );
        }
        Verdict::Taken => {
            return declared_with(
                &doc,
                BOOK_ERR_SLOT_TAKEN,
                "Another booking holds that time; nothing was stored.",
                next_slots(&offer, start, length, &key, &bookings),
            );
        }
        Verdict::Limit => {
            return declared(
                &doc,
                BOOK_ERR_LIMIT_REACHED,
                "You have made your tier's limit of bookings for the period.",
            );
        }
    }
    // Item 6.
    let pending = bk::needs_approval(&rule, tier);
    let booking_id = rs::new_booking_id();
    let member = who.active_member;
    // Item 7, VTI-RES-023: a member's standalone booking is an unlisted event of its own.
    let event = if member {
        let entry = tri!(&doc, super::own_entry(state, &who).await);
        let cal = tri!(&doc, ce::community_calendar(ks).await);
        let minutes = (length.as_secs() / 60).max(1);
        let ev = EventRecord {
            event_id: ce::new_event_id(),
            calendar_id: cal.calendar_id.clone(),
            kind: "event".into(),
            status: Lifecycle::Published,
            title: str_of(&p, "title").unwrap_or(&r.name).to_string(),
            description: None,
            when: when_for(start, offer.tz(), minutes),
            place_summary: r.place_summary.clone().or_else(|| Some(r.name.clone())),
            access: None,
            // VTI-RES-023: its only party is the booker.
            audience: json!({ "scope": "parties" }),
            registration: json!({ "mode": "closed" }),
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
            counts_attendance: Some(false),
            attendance_badge: None,
            recurrence: None,
            registration_scope: None,
            identified: false,
            related_to: Vec::new(),
            anonymity: None,
            booking: Some(booking_id.clone()),
            booking_hosts: Vec::new(),
            sequence: 0,
            cancel_reason: None,
            published_at: Some(now),
            cancelled_at: None,
            created_at: now,
            updated_at: now,
            // The booker is its only host (VTI-RES-023).
            created_by: entry.clone(),
        };
        tri!(&doc, ce::put_event(ks, &ev).await);
        tri!(
            &doc,
            ce::put_registration(ks, &bk::host_registration(&ev, &entry, now)).await
        );
        Some(ev)
    } else {
        None
    };
    let booking = Booking {
        booking_id,
        resource_id: r.resource_id.clone(),
        start,
        end,
        event_id: event.as_ref().map(|e| e.event_id.clone()),
        occurrence: None,
        standalone: true,
        tier,
        status: if pending {
            BookingStatus::Pending
        } else {
            BookingStatus::Confirmed
        },
        released_because: None,
        booker_id: key,
        booker_entry: member.then(|| who.entry_id.clone()).flatten(),
        booker_did: (!member).then(|| who.did.clone()),
        created_at: now,
        updated_at: now,
    };
    let out = store_and_answer(state, &doc, &who.did, booking, event).await;
    drop(_guard);
    ce::kick();
    out
}

/// The booking `bookingId`, with its resource.
async fn booking_of(
    state: &AppState,
    doc: &Doc,
) -> Result<Option<(Booking, Option<Resource>)>, AppError> {
    if !resources_on(state).await {
        return Ok(None);
    }
    let ks = &state.events_ks;
    let id = str_of(&doc.payload, "bookingId").unwrap_or_default();
    let Some(b) = rs::get_booking(ks, id).await? else {
        return Ok(None);
    };
    let r = rs::get_resource(ks, &b.resource_id).await?;
    Ok(Some((b, r)))
}

async fn handle_decide(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // Item 1: a manager's act — the signer's own key (VTI-RES-063).
    let who = match manager(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<rb_decide::Payload>(&doc) {
        return r;
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let Some((mut b, r)) = tri!(&doc, booking_of(state, &doc).await) else {
        return not_found(&doc, "booking");
    };
    let Some(r) = r.filter(|r| who.manages_resource(Some(&r.resource_id))) else {
        return not_found(&doc, "booking");
    };
    // Item 2.
    if b.status != BookingStatus::Pending {
        return declared(&doc, DECIDE_ERR_NOT_PENDING, "This booking is not pending.");
    }
    let ks = &state.events_ks;
    let now = SystemTime::now();
    let approve = str_of(&doc.payload, "decision") == Some("approve");
    if approve {
        // Item 3, VTI-RES-030.
        if !b.standalone
            && let (Some(cap), Some(ev_id)) = (r.capacity, b.event_id.as_deref())
            && let Some(ev) = tri!(&doc, ce::get_event(ks, ev_id).await)
            && ev.status == Lifecycle::Published
            && ev.settings().capacity.is_none_or(|places| places > cap)
        {
            return declared(
                &doc,
                DECIDE_ERR_CAPACITY_EXCEEDED,
                format!("This room holds {cap}; the event's places could now be more."),
            );
        }
        b.status = BookingStatus::Confirmed;
    } else {
        // Item 4.
        b.status = BookingStatus::Declined;
        if let Some(ev) = b.own_event() {
            tri!(&doc, rs::cancel_own_event(ks, ev, now).await);
        }
    }
    b.updated_at = now;
    tri!(&doc, rs::put_booking(ks, &b).await);
    drop(_guard);
    // Item 5.
    let mut change = booking_change(
        &b,
        if approve {
            "resourceBookingApproved"
        } else {
            "resourceBookingDeclined"
        },
    );
    if let Some(reason) = str_of(&doc.payload, "reason") {
        change.fields.push(format!(
            "reason:{}",
            reason.chars().take(200).collect::<String>()
        ));
    }
    tri!(&doc, audit(state, &who.did, change).await);
    success_response(&doc, json!({ "booking": rs::booking_wire(&b) }))
}

/// What the caller is to a booking: its booker, a host of its event, a manager of its resource
/// (VTI-RES-050, 024).
struct Standing {
    booker: bool,
    host: bool,
    manager: bool,
}

async fn standing(
    state: &AppState,
    who: &Viewer,
    b: &Booking,
    r: Option<&Resource>,
) -> Result<Standing, AppError> {
    let key = booker_id_of(state, who).await?;
    let host = match (&b.event_id, b.standalone) {
        (Some(ev_id), false) => match ce::get_event(&state.events_ks, ev_id).await? {
            Some(ev) => {
                let cal = ce::get_calendar(&state.events_ks, &ev.calendar_id).await?;
                who.hosts(&ev, cal.as_ref())
            }
            None => false,
        },
        _ => false,
    };
    Ok(Standing {
        booker: b.booker_id == key || b.booker_did.as_deref() == Some(who.did.as_str()),
        host,
        manager: r.is_some_and(|r| who.manages_resource(Some(&r.resource_id))),
    })
}

async fn handle_cancel(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match signer_viewer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<rb_cancel::Payload>(&doc) {
        return r;
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let Some((mut b, r)) = tri!(&doc, booking_of(state, &doc).await) else {
        return not_found(&doc, "booking");
    };
    // Item 1.
    let s = tri!(&doc, standing(state, &who, &b, r.as_ref()).await);
    if !(s.booker || s.host || s.manager) {
        return not_found(&doc, "booking");
    }
    // Item 2.
    if !b.live() {
        return declared(
            &doc,
            CANCEL_ERR_NOT_ACTIVE,
            "This booking is already declined, cancelled or released.",
        );
    }
    let now = SystemTime::now();
    if b.start <= now {
        return declared(
            &doc,
            CANCEL_ERR_BOOKING_STARTED,
            "This booking has started; it stands.",
        );
    }
    if s.booker
        && !s.host
        && !s.manager
        && let Some(r) = &r
        && let Ok(offer) = Offer::new(r, bk::rule_for(&r.as_type(), b.tier), now)
        && now + offer.notice() > b.start
    {
        return declared(
            &doc,
            CANCEL_ERR_NOTICE_TOO_SHORT,
            "Your tier's minimum notice no longer lets you cancel; a manager still may.",
        );
    }
    // Item 3.
    let ks = &state.events_ks;
    b.status = BookingStatus::Cancelled;
    b.updated_at = now;
    tri!(&doc, rs::put_booking(ks, &b).await);
    if let Some(ev) = b.own_event() {
        tri!(&doc, rs::cancel_own_event(ks, ev, now).await);
    }
    drop(_guard);
    // Item 4.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            booking_change(&b, "resourceBookingCancelled")
        )
        .await
    );
    success_response(&doc, json!({ "booking": rs::booking_wire(&b) }))
}

async fn handle_bookings(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match signer_viewer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<rb_list::Payload>(&doc) {
        return r;
    }
    let p = doc.payload.clone();
    // Item 1.
    let by_resource = str_of(&p, "resourceId");
    let by_event = str_of(&p, "eventId");
    let mine = p.get("mine").and_then(Value::as_bool) == Some(true);
    if usize::from(by_resource.is_some()) + usize::from(by_event.is_some()) + usize::from(mine) != 1
    {
        return malformed(
            &doc,
            "name exactly one of `resourceId`, `eventId` and `mine`",
        );
    }
    let window = if p.get("from").is_some() || p.get("to").is_some() {
        match range(&p, rs::MAX_LIST_RANGE_DAYS) {
            Some(w) => Some(w),
            None => {
                return declared(
                    &doc,
                    BK_LIST_ERR_RANGE_INVALID,
                    "`to` is after `from`, and at most 366 days after it.",
                );
            }
        }
    } else {
        None
    };
    if !resources_on(state).await {
        return not_found(&doc, "resource");
    }
    let ks = &state.events_ks;
    // Item 2.
    let bookings = if let Some(id) = by_resource {
        let Some(r) = tri!(&doc, rs::get_resource(ks, id).await) else {
            return not_found(&doc, "resource");
        };
        if !who.manages_resource(Some(&r.resource_id)) {
            return not_found(&doc, "resource");
        }
        tri!(&doc, rs::bookings_of(ks, id).await)
    } else if let Some(id) = by_event {
        let Some(ev) = tri!(&doc, ce::get_event(ks, id).await) else {
            return not_found(&doc, "event");
        };
        let cal = tri!(&doc, ce::get_calendar(ks, &ev.calendar_id).await);
        if ev.is_booking() || !who.hosts(&ev, cal.as_ref()) {
            return not_found(&doc, "event");
        }
        tri!(&doc, rs::bookings_for(ks, id).await)
            .into_iter()
            .filter(|b| !b.standalone)
            .collect()
    } else {
        let key = tri!(&doc, booker_id_of(state, &who).await);
        tri!(&doc, rs::bookings_by(ks, &key).await)
    };
    // Item 4: overlapping the range, earliest first.
    let mut out: Vec<&Booking> = bookings
        .iter()
        .filter(|b| window.is_none_or(|(from, to)| b.end > from && b.start < to))
        .collect();
    out.sort_by_key(|b| b.start);
    let wire: Vec<Value> = out.into_iter().map(rs::booking_wire).collect();
    success_response(&doc, json!({ "bookings": wire }))
}
