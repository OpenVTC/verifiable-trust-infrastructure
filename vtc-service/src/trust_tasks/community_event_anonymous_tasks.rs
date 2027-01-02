//! Anonymous and persona registration (VTI-EVT-210 – 218, 230 – 232), on the community's
//! predicate credential system ([`crate::community_events::anonymity`]). Experimental: built
//! with `vetting-pcs`, served only under `[events] anonymous`.
//!
//! | task | who signs |
//! |---|---|
//! | `classes/show/0.1` | an active member (the portal's key too: it reads) |
//! | `classes/enrol/0.1` | the member, with their own key — the member's agent signs it |
//! | `anonymous/{register,withdraw,checkin}/0.1` | a key made for that document alone: never a key the community knows, never the portal's (VTI-EVT-214) |
//! | `personas/{register,withdraw}/0.1` | the persona — any identifier of the member's but the one they are a member by (VTI-EVT-230) |
//!
//! The sessionless door — every anonymous task and every persona task — is signed by a party
//! with no access-control entry, so the spine has already charged the document to the budget
//! for signers without standing (VTI-TRN-029), exactly as a guest's.
//!
//! An attestation is checked before anything about the event's registrations is read, bound
//! to this document's type, `id` and signer (VTI-EVT-214), and recorded as carried before the
//! registration changes; a refusal after that point still spends it, and the member's agent
//! makes a fresh one for every document.

use crate::clock;
use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_audit::EventChangedData;
use vti_common::error::AppError;
use vti_specs::vtc::events::{
    anonymous::{
        checkin::v0_1 as anon_checkin, register::v0_1 as anon_register,
        withdraw::v0_1 as anon_withdraw,
    },
    classes::{enrol::v0_1 as cls_enrol, show::v0_1 as cls_show},
    personas::{register::v0_1 as persona_register, withdraw::v0_1 as persona_withdraw},
};

use super::super::routing::{Routes, on};
use super::super::{JoinAuthCtx, parse_spec_payload};
use super::{
    Doc, OccProblem, RegCodes, Seen, TrustTaskOutcome, audit, declared, declared_with, denied,
    door_scope, member, member_signer, named_occurrence, not_found, own_entry, receipt,
    refuse_occurrence, register_as, str_of, success_response, withdraw_as,
};
use crate::community_events::{
    self as ce, EventRecord, Lifecycle, Mode, RegStatus, Registration, Roster, Viewer,
    anonymity as anon,
};
use crate::server::AppState;

macro_rules! codes {
    ($($name:ident = $module:ident :: $code:ident;)*) => {
        $(pub(crate) const $name: &str = $module::error_codes::$code.code;)*
    };
}

codes! {
    CLASSES_SHOW_ERR_ANONYMITY_UNAVAILABLE = cls_show::ANONYMITY_UNAVAILABLE;
    CLASSES_ENROL_ERR_ANONYMITY_UNAVAILABLE = cls_enrol::ANONYMITY_UNAVAILABLE;
    CLASSES_ENROL_ERR_PERIOD_NOT_CURRENT = cls_enrol::PERIOD_NOT_CURRENT;
    CLASSES_ENROL_ERR_CLASS_NOT_HELD = cls_enrol::CLASS_NOT_HELD;
    CLASSES_ENROL_ERR_ALREADY_ISSUED = cls_enrol::ALREADY_ISSUED;
    CLASSES_ENROL_ERR_REQUEST_INVALID = cls_enrol::REQUEST_INVALID;
    ANON_REGISTER_ERR_NOT_ANONYMOUS = anon_register::NOT_ANONYMOUS;
    ANON_REGISTER_ERR_ATTESTATION_INVALID = anon_register::ATTESTATION_INVALID;
    ANON_REGISTER_ERR_CLASS_NOT_IN_AUDIENCE = anon_register::CLASS_NOT_IN_AUDIENCE;
    ANON_REGISTER_ERR_ATTESTATION_REPLAYED = anon_register::ATTESTATION_REPLAYED;
    ANON_REGISTER_ERR_EVENT_CANCELLED = anon_register::EVENT_CANCELLED;
    ANON_REGISTER_ERR_NOT_OPEN = anon_register::NOT_OPEN;
    ANON_REGISTER_ERR_WINDOW_CLOSED = anon_register::WINDOW_CLOSED;
    ANON_REGISTER_ERR_FULL = anon_register::FULL;
    ANON_REGISTER_ERR_TOO_MANY_GUESTS = anon_register::TOO_MANY_GUESTS;
    ANON_REGISTER_ERR_OCCURRENCE_REQUIRED = anon_register::OCCURRENCE_REQUIRED;
    ANON_REGISTER_ERR_OCCURRENCE_UNKNOWN = anon_register::OCCURRENCE_UNKNOWN;
    ANON_REGISTER_ERR_OCCURRENCE_CANCELLED = anon_register::OCCURRENCE_CANCELLED;
    ANON_WITHDRAW_ERR_NOT_ANONYMOUS = anon_withdraw::NOT_ANONYMOUS;
    ANON_WITHDRAW_ERR_ATTESTATION_INVALID = anon_withdraw::ATTESTATION_INVALID;
    ANON_WITHDRAW_ERR_CLASS_NOT_IN_AUDIENCE = anon_withdraw::CLASS_NOT_IN_AUDIENCE;
    ANON_WITHDRAW_ERR_ATTESTATION_REPLAYED = anon_withdraw::ATTESTATION_REPLAYED;
    ANON_WITHDRAW_ERR_NOT_REGISTERED = anon_withdraw::NOT_REGISTERED;
    ANON_WITHDRAW_ERR_OCCURRENCE_REQUIRED = anon_withdraw::OCCURRENCE_REQUIRED;
    ANON_WITHDRAW_ERR_OCCURRENCE_UNKNOWN = anon_withdraw::OCCURRENCE_UNKNOWN;
    ANON_CHECKIN_ERR_NOT_ANONYMOUS = anon_checkin::NOT_ANONYMOUS;
    ANON_CHECKIN_ERR_ATTESTATION_INVALID = anon_checkin::ATTESTATION_INVALID;
    ANON_CHECKIN_ERR_CLASS_NOT_IN_AUDIENCE = anon_checkin::CLASS_NOT_IN_AUDIENCE;
    ANON_CHECKIN_ERR_ATTESTATION_REPLAYED = anon_checkin::ATTESTATION_REPLAYED;
    ANON_CHECKIN_ERR_CHALLENGE_INVALID = anon_checkin::CHALLENGE_INVALID;
    ANON_CHECKIN_ERR_NOT_GOING = anon_checkin::NOT_GOING;
    ANON_CHECKIN_ERR_ALREADY_CHECKED_IN = anon_checkin::ALREADY_CHECKED_IN;
    ANON_CHECKIN_ERR_NOT_DURING_EVENT = anon_checkin::NOT_DURING_EVENT;
    ANON_CHECKIN_ERR_OCCURRENCE_REQUIRED = anon_checkin::OCCURRENCE_REQUIRED;
    ANON_CHECKIN_ERR_OCCURRENCE_UNKNOWN = anon_checkin::OCCURRENCE_UNKNOWN;
    PERSONA_ERR_IDENTIFIED_REQUIRED = persona_register::IDENTIFIED_REQUIRED;
    PERSONA_ERR_AUDIENCE_NOT_PROVABLE = persona_register::AUDIENCE_NOT_PROVABLE;
    PERSONA_ERR_ATTESTATION_INVALID = persona_register::ATTESTATION_INVALID;
    PERSONA_ERR_CLASS_NOT_IN_AUDIENCE = persona_register::CLASS_NOT_IN_AUDIENCE;
    PERSONA_ERR_ATTESTATION_REPLAYED = persona_register::ATTESTATION_REPLAYED;
    PERSONA_ERR_ALREADY_REGISTERED = persona_register::ALREADY_REGISTERED;
    PERSONA_ERR_EVENT_CANCELLED = persona_register::EVENT_CANCELLED;
    PERSONA_ERR_NOT_OPEN = persona_register::NOT_OPEN;
    PERSONA_ERR_WINDOW_CLOSED = persona_register::WINDOW_CLOSED;
    PERSONA_ERR_FULL = persona_register::FULL;
    PERSONA_ERR_TOO_MANY_GUESTS = persona_register::TOO_MANY_GUESTS;
    PERSONA_ERR_ANSWERS_INVALID = persona_register::ANSWERS_INVALID;
    PERSONA_ERR_CODE_OF_CONDUCT_REQUIRED = persona_register::CODE_OF_CONDUCT_REQUIRED;
    PERSONA_ERR_MAYBE_NOT_ACCEPTED = persona_register::MAYBE_NOT_ACCEPTED;
    PERSONA_ERR_HOST_DECIDED = persona_register::HOST_DECIDED;
    PERSONA_ERR_OCCURRENCE_REQUIRED = persona_register::OCCURRENCE_REQUIRED;
    PERSONA_ERR_OCCURRENCE_UNKNOWN = persona_register::OCCURRENCE_UNKNOWN;
    PERSONA_ERR_OCCURRENCE_CANCELLED = persona_register::OCCURRENCE_CANCELLED;
    PERSONA_WITHDRAW_ERR_NOT_REGISTERED = persona_withdraw::NOT_REGISTERED;
    PERSONA_WITHDRAW_ERR_OCCURRENCE_UNKNOWN = persona_withdraw::OCCURRENCE_UNKNOWN;
}

const PERSONA_CODES: RegCodes = RegCodes {
    event_cancelled: PERSONA_ERR_EVENT_CANCELLED,
    not_open: PERSONA_ERR_NOT_OPEN,
    window_closed: PERSONA_ERR_WINDOW_CLOSED,
    full: PERSONA_ERR_FULL,
    too_many_guests: PERSONA_ERR_TOO_MANY_GUESTS,
    answers_invalid: PERSONA_ERR_ANSWERS_INVALID,
    code_of_conduct_required: PERSONA_ERR_CODE_OF_CONDUCT_REQUIRED,
    maybe_not_accepted: PERSONA_ERR_MAYBE_NOT_ACCEPTED,
    host_decided: PERSONA_ERR_HOST_DECIDED,
};

/// The attestation codes of one task.
pub(crate) struct AttCodes {
    pub(crate) invalid: &'static str,
    pub(crate) class_not_in_audience: &'static str,
    pub(crate) replayed: &'static str,
}

const REGISTER_ATT: AttCodes = AttCodes {
    invalid: ANON_REGISTER_ERR_ATTESTATION_INVALID,
    class_not_in_audience: ANON_REGISTER_ERR_CLASS_NOT_IN_AUDIENCE,
    replayed: ANON_REGISTER_ERR_ATTESTATION_REPLAYED,
};
const WITHDRAW_ATT: AttCodes = AttCodes {
    invalid: ANON_WITHDRAW_ERR_ATTESTATION_INVALID,
    class_not_in_audience: ANON_WITHDRAW_ERR_CLASS_NOT_IN_AUDIENCE,
    replayed: ANON_WITHDRAW_ERR_ATTESTATION_REPLAYED,
};
const CHECKIN_ATT: AttCodes = AttCodes {
    invalid: ANON_CHECKIN_ERR_ATTESTATION_INVALID,
    class_not_in_audience: ANON_CHECKIN_ERR_CLASS_NOT_IN_AUDIENCE,
    replayed: ANON_CHECKIN_ERR_ATTESTATION_REPLAYED,
};
const PERSONA_ATT: AttCodes = AttCodes {
    invalid: PERSONA_ERR_ATTESTATION_INVALID,
    class_not_in_audience: PERSONA_ERR_CLASS_NOT_IN_AUDIENCE,
    replayed: PERSONA_ERR_ATTESTATION_REPLAYED,
};

macro_rules! tri {
    ($doc:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return super::event_reject($doc, &e),
        }
    };
}

/// Register the anonymous and persona tasks.
pub(super) fn register(routes: Routes) -> Routes {
    let routes =
        on!(routes, cls_show::Payload => |state, ctx, doc| handle_classes_show(state, ctx, doc));
    let routes =
        on!(routes, cls_enrol::Payload => |state, ctx, doc| handle_classes_enrol(state, ctx, doc));
    let routes = on!(routes, anon_register::Payload => |state, ctx, doc| handle_anon_register(state, ctx, doc));
    let routes = on!(routes, anon_withdraw::Payload => |state, ctx, doc| handle_anon_withdraw(state, ctx, doc));
    let routes = on!(routes, anon_checkin::Payload => |state, ctx, doc| handle_anon_checkin(state, ctx, doc));
    let routes = on!(routes, persona_register::Payload => |state, ctx, doc| handle_persona_register(state, ctx, doc));
    on!(routes, persona_withdraw::Payload => |state, ctx, doc| handle_persona_withdraw(state, ctx, doc))
}

/// Where `classes/show` says how many classes it left out (`classesOmitted`).
const CLASSES_EXT: &str = "org.openvtc.events";

async fn running(state: &AppState) -> bool {
    let c = state.config.read().await;
    c.events.enabled && c.events.anonymous
}

// ─── classes ─────────────────────────────────────────────────────────────

/// `vtc/events/classes/show` (VTI-EVT-212, 217, 218): the parameters and the classes the
/// caller may hold this period. The answer names at most [`anon::CLASSES_PER_ANSWER`]; how many
/// more the caller may hold is said beside them, in `ext`.
async fn handle_classes_show(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<cls_show::Payload>(&doc) {
        return r;
    }
    if !running(state).await {
        return declared(
            &doc,
            CLASSES_SHOW_ERR_ANONYMITY_UNAVAILABLE,
            "This community does not run anonymous registration now.",
        );
    }
    if !who.active_member {
        return denied(&doc, "class credentials are for active members");
    }
    let entry = tri!(&doc, own_entry(state, &who).await);
    let issuer = tri!(&doc, anon::issuer(state).await);
    let (period, ends) = anon::period(SystemTime::now());
    let mut classes = tri!(
        &doc,
        anon::classes_of(state, &entry, who.active_member, &period).await
    );
    let omitted = classes.len().saturating_sub(anon::CLASSES_PER_ANSWER);
    classes.truncate(anon::CLASSES_PER_ANSWER);
    // One key per class, published as a list naming each key's class.
    let key = tri!(
        &doc,
        issuer
            .verification_key(&classes)
            .map_err(|e| AppError::Internal(format!("encode the class keys: {e}")))
    );
    let floor = state.config.read().await.events.floor();
    let mut answer = json!({
        "suite": anon::SUITE,
        "verificationKey": key,
        "deployment": anon::deployment(issuer.community()),
        "period": period,
        "periodEndsAt": crate::clock::secs(ends),
        "classes": classes,
        "floor": floor,
    });
    if omitted > 0 {
        answer["ext"] = json!({ CLASSES_EXT: { "classesOmitted": omitted } });
    }
    success_response(&doc, answer)
}

/// `vtc/events/classes/enrol` (VTI-EVT-212): blind class credentials for the current period,
/// each for a class the member holds now, once per class and period, to the one identifier the
/// member is bound to.
async fn handle_classes_enrol(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // The member's agent signs it as the member — never the portal's key.
    let did = match member_signer(state, ctx, &doc).await {
        Ok(s) => s.did,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<cls_enrol::Payload>(&doc) {
        return r;
    }
    if !running(state).await {
        return declared(
            &doc,
            CLASSES_ENROL_ERR_ANONYMITY_UNAVAILABLE,
            "This community does not run anonymous registration now.",
        );
    }
    let who = tri!(&doc, Viewer::read(state, &did).await);
    let p = &doc.payload;
    let now = SystemTime::now();
    let (current, _) = anon::period(now);
    let period = str_of(p, "period").unwrap_or_default();
    if period != current {
        return declared_with(
            &doc,
            CLASSES_ENROL_ERR_PERIOD_NOT_CURRENT,
            format!("The current period is {current}."),
            json!({ "period": current }),
        );
    }
    let entry = tri!(&doc, own_entry(state, &who).await);
    let held = tri!(
        &doc,
        anon::classes_of(state, &entry, who.active_member, &current).await
    );
    let identity = str_of(p, "pcsIdentity").unwrap_or_default();
    let requests: Vec<(String, String)> = p
        .get("requests")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|r| {
                    (
                        str_of(r, "classLabel").unwrap_or_default().to_string(),
                        str_of(r, "request").unwrap_or_default().to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let ks = &state.events_ks;
    let _guard = ce::WRITE_LOCK.lock().await;
    // One identifier per member for life: a second would be a second tag (VTI-EVT-213).
    if let Some(bound) = tri!(&doc, anon::bound_identity(ks, &entry).await)
        && bound != identity
    {
        return declared(
            &doc,
            CLASSES_ENROL_ERR_REQUEST_INVALID,
            "This membership is bound to another PCS identifier; enrol with the one it holds.",
        );
    }
    let mut seen = std::collections::BTreeSet::new();
    for (label, _) in &requests {
        let parsed = anon::ClassLabel::parse(label);
        if !seen.insert(label.clone()) || parsed.is_none_or(|c| c.period() != current) {
            return declared(
                &doc,
                CLASSES_ENROL_ERR_REQUEST_INVALID,
                format!("{label} is not a class of the current period, or is asked for twice."),
            );
        }
        if !held.contains(label) {
            return declared_with(
                &doc,
                CLASSES_ENROL_ERR_CLASS_NOT_HELD,
                format!("You are not an active member of {label} now."),
                json!({ "classLabel": label }),
            );
        }
        if tri!(&doc, anon::issued(ks, label, &entry).await) {
            return declared_with(
                &doc,
                CLASSES_ENROL_ERR_ALREADY_ISSUED,
                format!("A credential for {label} was issued to you this period."),
                json!({ "classLabel": label }),
            );
        }
    }
    let issuer = tri!(&doc, anon::issuer(state).await);
    let mut rng = vti_vetting_pcs::rand::rngs::OsRng;
    let mut pre = Vec::with_capacity(requests.len());
    for (label, request) in &requests {
        match issuer.issue(label, identity, request, &mut rng) {
            Ok(c) => pre.push(json!({ "classLabel": label, "preCredential": c })),
            Err(_) => {
                return declared_with(
                    &doc,
                    CLASSES_ENROL_ERR_REQUEST_INVALID,
                    format!("The request for {label} does not verify for that identifier."),
                    json!({ "classLabel": label }),
                );
            }
        }
    }
    // Recorded before answering: an answer lost in transit is not a second credential.
    if !tri!(&doc, anon::bind_identity(ks, &entry, identity).await) {
        return declared(
            &doc,
            CLASSES_ENROL_ERR_REQUEST_INVALID,
            "This membership is bound to another PCS identifier.",
        );
    }
    for (label, _) in &requests {
        tri!(&doc, anon::record_issued(ks, label, &entry, now).await);
    }
    drop(_guard);
    tri!(
        &doc,
        audit(
            state,
            &did,
            EventChangedData {
                entry_id: Some(entry),
                fields: requests.iter().map(|(l, _)| l.clone()).collect(),
                ..super::change("classesIssued")
            }
        )
        .await
    );
    success_response(&doc, json!({ "period": current, "preCredentials": pre }))
}

// ─── the sessionless door ───────────────────────────────────────────────

/// The signer of a document on the sessionless door (VTI-EVT-214): a key made for this document
/// alone. A key the community knows — an access-control entry — or the portal's delegated key
/// would name the member, so both are refused.
pub(crate) async fn door_signer(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &Doc,
) -> Result<String, TrustTaskOutcome> {
    let Some(signer) = ctx.verified_signer.clone() else {
        return Err(denied(
            doc,
            "sign this document with a key made for it alone",
        ));
    };
    let portal = crate::member_portal::delegation::member_for(
        &state.member_sessions_ks,
        &signer,
        &doc.type_uri.to_string(),
    )
    .await
    .map_err(|e| super::super::helpers::app_error_to_reject(doc, &e))?;
    let known = crate::acl::get_acl_entry(&state.acl_ks, &signer)
        .await
        .map_err(|e| super::super::helpers::app_error_to_reject(doc, &e))?;
    if portal.is_some() || known.is_some() {
        return Err(denied(
            doc,
            "an anonymous document is signed by a key made for it alone, never one this \
             community knows",
        ));
    }
    Ok(signer)
}

/// The event an anonymous or persona document names, published or cancelled. A draft, an
/// unknown event and events switched off are the one `notFound`.
async fn door_event(state: &AppState, doc: &Doc) -> Result<Seen, TrustTaskOutcome> {
    let id = str_of(&doc.payload, "eventId").unwrap_or_default();
    let fail = |e: AppError| super::super::helpers::app_error_to_reject(doc, &e);
    let ev = if state.config.read().await.events.enabled {
        ce::get_event(&state.events_ks, id).await.map_err(fail)?
    } else {
        None
    };
    let Some(ev) = ev.filter(|e| e.status != Lifecycle::Draft) else {
        return Err(not_found(doc, "event"));
    };
    let cal = ce::get_calendar(&state.events_ks, &ev.calendar_id)
        .await
        .map_err(fail)?;
    Ok(Seen {
        ev,
        cal,
        host: false,
        own: None,
    })
}

/// Check the attestation `doc` carries against `ev` (VTI-EVT-213 – 215) and record it as
/// carried. `challenge` is the door's, for a check-in.
pub(crate) async fn checked_attestation(
    state: &AppState,
    doc: &Doc,
    signer: &str,
    ev: &EventRecord,
    challenge: Option<&str>,
    codes: &AttCodes,
) -> Result<anon::VerifiedEventAttestation, TrustTaskOutcome> {
    let fail = |e: AppError| super::super::helpers::app_error_to_reject(doc, &e);
    let Some(att) = doc
        .payload
        .get("attestation")
        .cloned()
        .and_then(|a| serde_json::from_value::<anon::EventAttestation>(a).ok())
    else {
        return Err(declared(
            doc,
            codes.invalid,
            "The attestation cannot be read.",
        ));
    };
    let issuer = anon::issuer(state).await.map_err(fail)?;
    let binding = anon::Binding {
        community: issuer.community().to_string(),
        event_identity: anon::event_identity(state, ev).await.map_err(fail)?,
        event_id: ev.event_id.clone(),
        operation: doc.type_uri.to_string(),
        document_id: doc.id.to_string(),
        signer: signer.to_string(),
        challenge: challenge.map(str::to_string),
    };
    let (period, _) = anon::period(SystemTime::now());
    let live = anon::live_classes(&ev.audience, &period);
    let verified = match issuer.verify(&binding, &att, &live) {
        Ok(v) => v,
        Err(anon::AttestationError::ClassNotLive(label)) => {
            return Err(declared_with(
                doc,
                codes.class_not_in_audience,
                format!("{label} is not a live class of this event's audience."),
                json!({ "classes": live }),
            ));
        }
        Err(_) => {
            return Err(declared(
                doc,
                codes.invalid,
                "The attestation does not verify for this event and this document.",
            ));
        }
    };
    if !anon::record_carried(&state.events_ks, &verified, SystemTime::now())
        .await
        .map_err(fail)?
    {
        return Err(declared(
            doc,
            codes.replayed,
            "This attestation was carried before; make a fresh one.",
        ));
    }
    Ok(verified)
}

/// The occurrence an anonymous document names, checked (VTI-EVT-194).
fn occurrence_of(
    doc: &Doc,
    ev: &EventRecord,
    required: &str,
    unknown: &str,
) -> Result<Option<ce::series::Occurrence>, TrustTaskOutcome> {
    named_occurrence(ev, &doc.payload)
        .map_err(|p: OccProblem| refuse_occurrence(doc, p, required, unknown))
}

fn anon_body(reg: &Registration, ev: &EventRecord, tag: &str) -> Value {
    let mut body = json!({
        "tag": tag,
        "status": reg.status.as_str(),
        "guests": reg.guests,
        "event": ce::event_ref_for(ev, reg.occurrence.as_deref()),
    });
    if let Some(o) = &reg.occurrence {
        body["occurrence"] = json!(o);
    }
    body
}

fn anon_change(reg: &Registration, tag: &str, what: &str) -> EventChangedData {
    // By tag only: the registration names nobody (VTI-EVT-210).
    EventChangedData {
        event_id: Some(reg.event_id.clone()),
        registration_id: Some(reg.registration_id.clone()),
        entry_id: Some(anon::anonymous_key(tag)),
        fields: vec![reg.status.as_str().to_string()],
        ..super::change(what)
    }
}

/// `vtc/events/anonymous/register` (VTI-EVT-213 – 216): one registration per tag, naming
/// nobody.
async fn handle_anon_register(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let signer = match door_signer(state, ctx, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<anon_register::Payload>(&doc) {
        return r;
    }
    let seen = match door_event(state, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let ev = &seen.ev;
    if ev.roster != Roster::Anonymous || !running(state).await {
        return declared(
            &doc,
            ANON_REGISTER_ERR_NOT_ANONYMOUS,
            "This event is not anonymous: register with vtc/events/registrations/register.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let att = match checked_attestation(state, &doc, &signer, ev, None, &REGISTER_ATT).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let tag = att.tag().to_string();
    if ev.status == Lifecycle::Cancelled {
        return declared(
            &doc,
            ANON_REGISTER_ERR_EVENT_CANCELLED,
            "This event was cancelled.",
        );
    }
    let occurrence = match occurrence_of(
        &doc,
        ev,
        ANON_REGISTER_ERR_OCCURRENCE_REQUIRED,
        ANON_REGISTER_ERR_OCCURRENCE_UNKNOWN,
    ) {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(o) = occurrence.as_ref().filter(|o| o.cancelled) {
        return declared_with(
            &doc,
            ANON_REGISTER_ERR_OCCURRENCE_CANCELLED,
            "This occurrence was cancelled.",
            json!({ "occurrence": o.original }),
        );
    }
    let occurrence = occurrence.filter(|_| ev.by_occurrence());
    let settings = ev.settings();
    if settings.mode == Mode::Closed {
        return declared(
            &doc,
            ANON_REGISTER_ERR_NOT_OPEN,
            "This event takes no registrations.",
        );
    }
    let now = SystemTime::now();
    if settings.opens_at.is_some_and(|o| now < o)
        || ev
            .closes_at_for(occurrence.as_ref())
            .is_some_and(|c| now >= c)
    {
        return declared(
            &doc,
            ANON_REGISTER_ERR_WINDOW_CLOSED,
            "Registrations are not open now.",
        );
    }
    let guests = doc
        .payload
        .get("guests")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    if guests > settings.plus_ones {
        return declared_with(
            &doc,
            ANON_REGISTER_ERR_TOO_MANY_GUESTS,
            format!(
                "This event admits at most {} guests each.",
                settings.plus_ones
            ),
            json!({ "plusOnes": settings.plus_ones }),
        );
    }
    let wanted = match str_of(&doc.payload, "status") {
        Some("maybe") => RegStatus::Maybe,
        _ => RegStatus::Going,
    };
    let ks = &state.events_ks;
    let mut regs = tri!(&doc, ce::registrations_of(ks, &ev.event_id).await);
    let key = anon::anonymous_key(&tag);
    let original = occurrence.as_ref().map(|o| o.original.as_str());
    let slot = ce::slot(&key, original);
    let previous = regs.iter().position(|r| r.slot() == slot);
    let prior = previous.map(|i| regs[i].clone());
    let others: Vec<Registration> = ce::regs_for(&regs, original)
        .into_iter()
        .filter(|r| r.slot() != slot)
        .collect();
    let status = match wanted {
        RegStatus::Maybe => RegStatus::Maybe,
        _ => match prior.as_ref().map(|r| r.status) {
            Some(RegStatus::Waitlisted) => RegStatus::Waitlisted,
            _ if ce::fits(&settings, &others, 1 + guests) => RegStatus::Going,
            _ if settings.waitlist => RegStatus::Waitlisted,
            _ => return declared(&doc, ANON_REGISTER_ERR_FULL, "This event is full."),
        },
    };
    let reg = Registration {
        registration_id: prior
            .as_ref()
            .map_or_else(ce::new_registration_id, |r| r.registration_id.clone()),
        event_id: ev.event_id.clone(),
        entry_id: key,
        registrant_did: None,
        guest: false,
        persona: false,
        checked_in: prior.as_ref().and_then(|r| r.checked_in.clone()),
        ticket: None,
        ticket_slot: None,
        occurrence: original.map(str::to_string),
        occurrence_check_ins: prior
            .as_ref()
            .map(|r| r.occurrence_check_ins.clone())
            .unwrap_or_default(),
        status,
        guests,
        answers: None,
        code_of_conduct_acknowledged: None,
        waitlisted_at: match (status, prior.as_ref()) {
            (RegStatus::Waitlisted, Some(r)) if r.status == RegStatus::Waitlisted => {
                r.waitlisted_at
            }
            (RegStatus::Waitlisted, _) => Some(now),
            _ => None,
        },
        roster: ev.roster,
        event_sequence: ev.sequence,
        note: None,
        created_at: prior.as_ref().map_or(now, |r| r.created_at),
        updated_at: now,
    };
    tri!(&doc, ce::put_registration(ks, &reg).await);
    match previous {
        Some(i) => regs[i] = reg.clone(),
        None => regs.push(reg.clone()),
    }
    for moved in ce::promote_all(ev, &regs, now) {
        tri!(&doc, ce::put_registration(ks, &moved).await);
    }
    drop(_guard);
    let what = if prior.is_some() {
        "registrationChanged"
    } else {
        "registered"
    };
    tri!(
        &doc,
        audit(state, &signer, anon_change(&reg, &tag, what)).await
    );
    success_response(&doc, anon_body(&reg, ev, &tag))
}

/// `vtc/events/anonymous/withdraw` (VTI-EVT-215, 037): with a fresh attestation carrying the
/// registration's tag.
async fn handle_anon_withdraw(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let signer = match door_signer(state, ctx, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<anon_withdraw::Payload>(&doc) {
        return r;
    }
    let seen = match door_event(state, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let ev = &seen.ev;
    if ev.roster != Roster::Anonymous || !running(state).await {
        return declared(
            &doc,
            ANON_WITHDRAW_ERR_NOT_ANONYMOUS,
            "This event is not anonymous.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let att = match checked_attestation(state, &doc, &signer, ev, None, &WITHDRAW_ATT).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let tag = att.tag().to_string();
    let occurrence = match occurrence_of(
        &doc,
        ev,
        ANON_WITHDRAW_ERR_OCCURRENCE_REQUIRED,
        ANON_WITHDRAW_ERR_OCCURRENCE_UNKNOWN,
    ) {
        Ok(o) => o.filter(|_| ev.by_occurrence()),
        Err(r) => return r,
    };
    let ks = &state.events_ks;
    let slot = ce::slot(
        &anon::anonymous_key(&tag),
        occurrence.as_ref().map(|o| o.original.as_str()),
    );
    let Some(mut reg) = tri!(&doc, ce::get_registration(ks, &ev.event_id, &slot).await) else {
        return declared(
            &doc,
            ANON_WITHDRAW_ERR_NOT_REGISTERED,
            "No registration at this event carries this tag.",
        );
    };
    let now = SystemTime::now();
    let changed = reg.status.is_live() && !occurrence.as_ref().is_some_and(|o| o.cancelled);
    if changed {
        reg.status = RegStatus::Withdrawn;
        reg.waitlisted_at = None;
        reg.event_sequence = ev.sequence;
        reg.updated_at = now;
        tri!(&doc, ce::put_registration(ks, &reg).await);
        if ev.status == Lifecycle::Published && !ev.ended(now) {
            let regs = tri!(&doc, ce::registrations_of(ks, &ev.event_id).await);
            for moved in ce::promote_all(ev, &regs, now) {
                tri!(&doc, ce::put_registration(ks, &moved).await);
            }
        }
    }
    drop(_guard);
    if changed {
        tri!(
            &doc,
            audit(state, &signer, anon_change(&reg, &tag, "withdrawn")).await
        );
    }
    let mut body = anon_body(&reg, ev, &tag);
    body["changed"] = json!(changed);
    success_response(&doc, body)
}

/// `vtc/events/anonymous/checkin` (VTI-EVT-215, 216): a fresh attestation bound also to the
/// door's challenge, while the event runs. Never counted toward anyone's attendance.
async fn handle_anon_checkin(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let signer = match door_signer(state, ctx, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<anon_checkin::Payload>(&doc) {
        return r;
    }
    let seen = match door_event(state, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let ev = &seen.ev;
    if ev.roster != Roster::Anonymous || !running(state).await {
        return declared(
            &doc,
            ANON_CHECKIN_ERR_NOT_ANONYMOUS,
            "This event is not anonymous.",
        );
    }
    let challenge = str_of(&doc.payload, "challenge")
        .unwrap_or_default()
        .to_string();
    let _guard = ce::WRITE_LOCK.lock().await;
    let att =
        match checked_attestation(state, &doc, &signer, ev, Some(&challenge), &CHECKIN_ATT).await {
            Ok(a) => a,
            Err(r) => return r,
        };
    let tag = att.tag().to_string();
    let now = SystemTime::now();
    let occurrence = match named_occurrence(ev, &doc.payload) {
        Ok(Some(o)) => Some(o),
        Ok(None) => super::current_occurrence(ev, now),
        Err(p) => {
            return refuse_occurrence(
                &doc,
                p,
                ANON_CHECKIN_ERR_OCCURRENCE_REQUIRED,
                ANON_CHECKIN_ERR_OCCURRENCE_UNKNOWN,
            );
        }
    };
    let ks = &state.events_ks;
    if !tri!(
        &doc,
        ce::door::challenge_accepted(ks, &door_scope(ev, occurrence.as_ref()), &challenge, now)
            .await
    ) {
        return declared(
            &doc,
            ANON_CHECKIN_ERR_CHALLENGE_INVALID,
            "This door challenge is not accepted.",
        );
    }
    let during = match &occurrence {
        Some(o) => o.start <= now && now < o.end,
        None => ev.interval().is_ok_and(|(s, e)| s <= now && now < e),
    };
    if ev.status != Lifecycle::Published || !during {
        return declared(
            &doc,
            ANON_CHECKIN_ERR_NOT_DURING_EVENT,
            "Check-in is open while the event runs.",
        );
    }
    let key = anon::anonymous_key(&tag);
    let by_occ = occurrence.as_ref().filter(|_| ev.by_occurrence());
    let slot = ce::slot(&key, by_occ.map(|o| o.original.as_str()));
    let Some(mut reg) = tri!(&doc, ce::get_registration(ks, &ev.event_id, &slot).await)
        .filter(|r| r.status == RegStatus::Going)
    else {
        return declared(
            &doc,
            ANON_CHECKIN_ERR_NOT_GOING,
            "Check-in is for registrants who are going.",
        );
    };
    let original = occurrence.as_ref().map(|o| o.original.clone());
    if reg.check_in_for(original.as_deref()).is_some() {
        return declared(
            &doc,
            ANON_CHECKIN_ERR_ALREADY_CHECKED_IN,
            "Already checked in.",
        );
    }
    tri!(
        &doc,
        ce::door::record(
            ks,
            ev,
            seen.cal.as_ref(),
            &mut reg,
            ce::CheckInMethod::Challenge,
            None,
            now,
            occurrence.as_ref()
        )
        .await
    );
    drop(_guard);
    tri!(
        &doc,
        audit(state, &signer, anon_change(&reg, &tag, "checkedIn")).await
    );
    let mut body = json!({
        "tag": tag,
        "checkedInAt": clock::secs(now),
    });
    if let Some(o) = original {
        body["occurrence"] = json!(o);
    }
    success_response(&doc, body)
}

// ─── personas ────────────────────────────────────────────────────────────

/// The persona signing a persona document: any identifier but one the community knows as a
/// member's, and never the portal's key (VTI-EVT-230).
async fn persona_signer(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &Doc,
) -> Result<Viewer, TrustTaskOutcome> {
    let signer = door_signer(state, ctx, doc).await?;
    let mut who = Viewer::read(state, &signer)
        .await
        .map_err(|e| super::super::helpers::app_error_to_reject(doc, &e))?;
    if who.active_member {
        return Err(denied(
            doc,
            "a member registers as themselves with registrations/register",
        ));
    }
    who.persona = true;
    Ok(who)
}

/// `vtc/events/personas/register` (VTI-EVT-230 – 232): a registration under a persona, proven a
/// member of the audience by an attestation whose tag keeps one member to one place.
async fn handle_persona_register(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: Doc,
) -> TrustTaskOutcome {
    let mut who = match persona_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<persona_register::Payload>(&doc) {
        return r;
    }
    let mut seen = match door_event(state, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // VTI-EVT-231: an identified event refuses a persona.
    if seen.ev.identified {
        return declared(
            &doc,
            PERSONA_ERR_IDENTIFIED_REQUIRED,
            "This event requires identified registration: register as yourself.",
        );
    }
    // VTI-EVT-232: only an audience a member can prove anonymously, in a community that runs it.
    if !anon::provable_here(state, &seen.ev).await {
        return declared(
            &doc,
            PERSONA_ERR_AUDIENCE_NOT_PROVABLE,
            "This event's audience cannot be proven anonymously here, so it takes no persona \
             registration.",
        );
    }
    if seen.ev.roster == Roster::Anonymous {
        return declared(
            &doc,
            PERSONA_ERR_NOT_OPEN,
            "This event is registered for anonymously, with vtc/events/anonymous/register.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let att = match checked_attestation(state, &doc, &who.did, &seen.ev, None, &PERSONA_ATT).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let occurrence = match occurrence_of(
        &doc,
        &seen.ev,
        PERSONA_ERR_OCCURRENCE_REQUIRED,
        PERSONA_ERR_OCCURRENCE_UNKNOWN,
    ) {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(o) = occurrence.as_ref().filter(|o| o.cancelled) {
        return declared_with(
            &doc,
            PERSONA_ERR_OCCURRENCE_CANCELLED,
            "This occurrence was cancelled.",
            json!({ "occurrence": o.original }),
        );
    }
    let occurrence = occurrence.filter(|_| seen.ev.by_occurrence());
    let original = occurrence.as_ref().map(|o| o.original.clone());
    let ks = &state.events_ks;
    // One member, one place: a tag already registered under another persona, still live.
    if let Some(other) = tri!(
        &doc,
        anon::persona_of_tag(ks, &seen.ev.event_id, att.tag(), original.as_deref()).await
    ) && other != who.did
    {
        let live = tri!(
            &doc,
            ce::get_registration(
                ks,
                &seen.ev.event_id,
                &ce::slot(&other, original.as_deref())
            )
            .await
        )
        .is_some_and(|r| r.status.is_live());
        if live {
            return declared(
                &doc,
                PERSONA_ERR_ALREADY_REGISTERED,
                "You hold a registration for this event under another identifier.",
            );
        }
    }
    who.persona_admitted = true;
    seen.own = tri!(
        &doc,
        ce::get_registration(
            ks,
            &seen.ev.event_id,
            &ce::slot(&who.did, original.as_deref())
        )
        .await
    );
    let wanted = match str_of(&doc.payload, "status") {
        Some("maybe") => RegStatus::Maybe,
        _ => RegStatus::Going,
    };
    let p = doc.payload.clone();
    let (reg, regs, created) = match register_as(
        state,
        &doc,
        &who,
        &seen,
        wanted,
        &p,
        &PERSONA_CODES,
        occurrence.as_ref(),
    )
    .await
    {
        Ok(x) => x,
        Err(r) => return r,
    };
    tri!(
        &doc,
        anon::put_persona_tag(
            ks,
            &seen.ev.event_id,
            att.tag(),
            original.as_deref(),
            &who.did
        )
        .await
    );
    drop(_guard);
    let mut body = receipt(&reg, &regs, &seen.ev);
    body["wasCreated"] = json!(created);
    success_response(&doc, body)
}

/// `vtc/events/personas/withdraw` (VTI-EVT-037, 230): the persona withdraws its own
/// registration — always allowed, no attestation needed.
async fn handle_persona_withdraw(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: Doc,
) -> TrustTaskOutcome {
    let mut who = match persona_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<persona_withdraw::Payload>(&doc) {
        return r;
    }
    // Answered `notRegistered` whether or not the persona holds anything here, as a guest's.
    who.persona_admitted = true;
    withdraw_as(
        state,
        &doc,
        &who,
        PERSONA_WITHDRAW_ERR_NOT_REGISTERED,
        Some((
            PERSONA_WITHDRAW_ERR_NOT_REGISTERED,
            PERSONA_WITHDRAW_ERR_OCCURRENCE_UNKNOWN,
        )),
    )
    .await
}
