//! Feedback forms after an event (`vtc/events/feedback/*` 0.1, VTI-EVT-290 – 299;
//! [`crate::community_events::feedback`]).
//!
//! | task | who |
//! |---|---|
//! | `create/0.1`, `close/0.1` | a host of the event — never a portal key (VTI-EVT-095) |
//! | `results/0.1` | a host of the event — never a portal key: this community does not let hosts read through it |
//! | `show/0.1` | the event's hosts and the form's respondents; on an `anonymous` event anyone its audience admits; a portal key may sign it |
//! | `answer/0.1` | a respondent of an `identified` or `hostsOnly` form; a portal key may sign it |
//! | `enrol/0.1` | a respondent's own agent: the identifier the check-in was recorded under, or on an `anonymous` event an attestation whose tag a checked-in registration holds (`vetting-pcs`) |
//! | `anonymous/answer/0.1` | a key made for that document alone, with an attestation to the form's identity under its class (`vetting-pcs`) |
//!
//! A form or event the caller may not see is `notFound`, as one that does not exist. A
//! `hostsOnly` or `anonymous` answer is audited by the form alone, with the community as the
//! actor: never its respondent or tag (VTI-EVT-299).

use crate::clock;
use serde_json::{Map, Value, json};
use std::time::SystemTime;
use vtc_audit::EventChangedData;
use vti_specs::vtc::events::feedback::{
    answer::v0_1 as fb_answer, close::v0_1 as fb_close, create::v0_1 as fb_create,
    results::v0_1 as fb_results, show::v0_2 as fb_show_02,
};
// 0.1 is superseded by 0.2 (VTI-EVT-313: an anonymous form's verification key) and still
// answered, at its own version, for the console and portal that send it.
#[allow(deprecated)]
use vti_specs::vtc::events::feedback::show::v0_1 as fb_show;

use super::super::routing::{Routes, on};
use super::super::{JoinAuthCtx, parse_spec_payload};
use super::{
    Doc, OccProblem, TrustTaskOutcome, anonymity_available, audit, change, declared, denied,
    events_on, host_signer, member_partner_or_guest, named_occurrence, not_found, str_of,
    success_response, visible_event,
};
use crate::community_events::feedback::{
    self as fb, Answer, Form, Mode, Reader, Respondent, State,
};
use crate::community_events::{self as ce, Lifecycle, Roster, Viewer};
use crate::server::AppState;

macro_rules! codes {
    ($($name:ident = $module:ident :: $code:ident;)*) => {
        $(pub(crate) const $name: &str = $module::error_codes::$code.code;)*
    };
}

codes! {
    FB_CREATE_ERR_EVENTS_OFF = fb_create::EVENTS_OFF;
    FB_CREATE_ERR_EVENT_CANCELLED = fb_create::EVENT_CANCELLED;
    FB_CREATE_ERR_OCCURRENCE_UNKNOWN = fb_create::OCCURRENCE_UNKNOWN;
    FB_CREATE_ERR_QUESTIONS_INVALID = fb_create::QUESTIONS_INVALID;
    FB_CREATE_ERR_ANONYMITY_UNAVAILABLE = fb_create::ANONYMITY_UNAVAILABLE;
    FB_CREATE_ERR_CLOSES_AT_INVALID = fb_create::CLOSES_AT_INVALID;
    FB_SHOW_ERR_EVENTS_OFF = fb_show::EVENTS_OFF;
    FB_ANSWER_ERR_EVENTS_OFF = fb_answer::EVENTS_OFF;
    FB_ANSWER_ERR_ANONYMOUS_FORM = fb_answer::ANONYMOUS_FORM;
    FB_ANSWER_ERR_NOT_RESPONDENT = fb_answer::NOT_RESPONDENT;
    FB_ANSWER_ERR_FORM_NOT_OPEN = fb_answer::FORM_NOT_OPEN;
    FB_ANSWER_ERR_ANSWER_INVALID = fb_answer::ANSWER_INVALID;
    FB_ANSWER_ERR_NOT_ANSWERED = fb_answer::NOT_ANSWERED;
    FB_CLOSE_ERR_EVENTS_OFF = fb_close::EVENTS_OFF;
    FB_CLOSE_ERR_ALREADY_CLOSED = fb_close::ALREADY_CLOSED;
    FB_RESULTS_ERR_EVENTS_OFF = fb_results::EVENTS_OFF;
    FB_RESULTS_ERR_RESULTS_WITHHELD = fb_results::RESULTS_WITHHELD;
}

/// Register the feedback tasks.
#[allow(deprecated)] // show 0.1 is superseded by 0.2 and still answered
pub(super) fn register(routes: Routes) -> Routes {
    #[cfg(feature = "vetting-pcs")]
    let routes = anonymous::register(routes);
    let routes =
        on!(routes, fb_create::Payload => |state, ctx, doc| handle_create(state, ctx, doc));
    let routes =
        on!(routes, fb_show::Payload => |state, ctx, doc| handle_show(state, ctx, doc, false));
    let routes =
        on!(routes, fb_show_02::Payload => |state, ctx, doc| handle_show(state, ctx, doc, true));
    let routes =
        on!(routes, fb_answer::Payload => |state, ctx, doc| handle_answer(state, ctx, doc));
    let routes = on!(routes, fb_close::Payload => |state, ctx, doc| handle_close(state, ctx, doc));
    on!(routes, fb_results::Payload => |state, ctx, doc| handle_results(state, ctx, doc))
}

macro_rules! tri {
    ($doc:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return super::event_reject($doc, &e),
        }
    };
}

/// The predicate-credential-system suite an `anonymous` form is answered under.
fn suite() -> Option<&'static str> {
    #[cfg(feature = "vetting-pcs")]
    {
        Some(ce::anonymity::SUITE)
    }
    #[cfg(not(feature = "vetting-pcs"))]
    {
        None
    }
}

/// Whether a form may be `anonymous` here (VTI-EVT-292): the community runs its predicate
/// credential system for its members, in a build that has it.
async fn anonymous_available(state: &AppState) -> bool {
    cfg!(feature = "vetting-pcs") && anonymity_available(state).await
}

/// A form's change, audited by the form alone (VTI-EVT-299).
fn form_change(form: &Form, what: &str) -> EventChangedData {
    EventChangedData {
        event_id: Some(form.event_id.clone()),
        fields: vec![format!("feedback:{}", form.form_id)],
        ..change(what)
    }
}

/// Which respondent `who` is to `form`, if any: the registration with a recorded check-in for
/// what the form is for, held by them — a member by their directory entry, anyone else by the
/// identifier they registered as (VTI-EVT-291).
async fn respondent_for(
    state: &AppState,
    form: &Form,
    who: &Viewer,
) -> Result<Option<Respondent>, vti_common::error::AppError> {
    for reg in ce::registrations_of(&state.events_ks, &form.event_id).await? {
        if !fb::checked_in(form, &reg) {
            continue;
        }
        let r = fb::respondent_of(&reg);
        let mine = match &r {
            Respondent::Entry(e) => !who.persona && who.entry_id.as_deref() == Some(e.as_str()),
            Respondent::Did(d) => d == &who.did,
            Respondent::Tag(_) => false,
        };
        if mine {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// What the caller is to a form.
struct Standing {
    form: Form,
    host: bool,
    respondent: Option<Respondent>,
}

/// The form `formId` as `who` may see it (VTI-EVT-294, `show` item 1): its event's hosts and
/// its respondents; on an `anonymous` event anyone its audience admits. Opened first, if its
/// event has ended (VTI-EVT-293). `Err` is the task's `notFound`.
async fn form_for(
    state: &AppState,
    who: &Viewer,
    doc: &Doc,
    form_id: &str,
) -> Result<Standing, TrustTaskOutcome> {
    let fail = |e: vti_common::error::AppError| super::event_reject(doc, &e);
    let ks = &state.events_ks;
    let mut form = match fb::get(ks, form_id).await.map_err(fail)? {
        Some(f) => f,
        None => return Err(not_found(doc, "feedback form")),
    };
    standing(state, who, doc, &mut form)
        .await
        .map(|(host, respondent)| Standing {
            form,
            host,
            respondent,
        })
}

/// What `who` is to `form`, opening it first; `Err` for one they may not see.
async fn standing(
    state: &AppState,
    who: &Viewer,
    doc: &Doc,
    form: &mut Form,
) -> Result<(bool, Option<Respondent>), TrustTaskOutcome> {
    let fail = |e: vti_common::error::AppError| super::event_reject(doc, &e);
    let Some(seen) = visible_event(state, who, &form.event_id)
        .await
        .map_err(fail)?
    else {
        return Err(not_found(doc, "feedback form"));
    };
    {
        let _guard = ce::WRITE_LOCK.lock().await;
        if let Some(fresh) = fb::get(&state.events_ks, &form.form_id)
            .await
            .map_err(fail)?
        {
            *form = fresh;
        }
        fb::ensure_opened(state, form, SystemTime::now())
            .await
            .map_err(fail)?;
    }
    let respondent = respondent_for(state, form, who).await.map_err(fail)?;
    let anonymous_event = seen.ev.roster == Roster::Anonymous;
    if !(seen.host || respondent.is_some() || anonymous_event) {
        return Err(not_found(doc, "feedback form"));
    }
    Ok((seen.host, respondent))
}

/// `FeedbackForm` as `who` is shown it (VTI-EVT-294).
async fn wire_for(
    state: &AppState,
    doc: &Doc,
    form: &Form,
    host: bool,
    respondent: Option<&Respondent>,
    class_key: Option<&(String, String)>,
) -> Result<Value, TrustTaskOutcome> {
    let fail = |e: vti_common::error::AppError| super::event_reject(doc, &e);
    let ks = &state.events_ks;
    let mut reader = Reader {
        host,
        class_key: class_key.cloned(),
        ..Reader::default()
    };
    if host {
        reader.respondents = Some(fb::respondents(ks, form).await.map_err(fail)?.len() as u64);
        reader.answers = Some(fb::answers_of(ks, &form.form_id).await.map_err(fail)?.len() as u64);
    }
    if form.mode != Mode::Anonymous
        && let Some(r) = respondent
    {
        reader.own = Some(fb::answer_by(ks, &form.form_id, r).await.map_err(fail)?);
    }
    Ok(fb::wire(form, &reader, suite(), SystemTime::now()))
}

// ─── create ──────────────────────────────────────────────────────────────

/// `feedback/create/0.1` (items 1 – 6).
async fn handle_create(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // Item 1: a host's own key, never the portal's.
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<fb_create::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            FB_CREATE_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let p = &doc.payload;
    let event_id = str_of(p, "eventId").unwrap_or_default();
    let Some(seen) = tri!(&doc, visible_event(state, &who, event_id).await) else {
        return not_found(&doc, "event");
    };
    if !seen.host {
        return denied(&doc, "a feedback form is made by the event's hosts");
    }
    // Item 2.
    if seen.ev.status == Lifecycle::Cancelled {
        return declared(
            &doc,
            FB_CREATE_ERR_EVENT_CANCELLED,
            "This event is cancelled.",
        );
    }
    let occurrence = if str_of(p, "occurrence").is_some() {
        match named_occurrence(&seen.ev, p) {
            Ok(o) => o,
            Err(OccProblem::Required | OccProblem::Unknown) => {
                return declared(
                    &doc,
                    FB_CREATE_ERR_OCCURRENCE_UNKNOWN,
                    "That is not an occurrence of this event: an occurrence is named by the \
                     original start its series' rule gives it.",
                );
            }
        }
    } else {
        None
    };
    let questions = p["questions"].as_array().cloned().unwrap_or_default();
    if let Err(why) = fb::check_questions(&questions) {
        return super::declared_with(
            &doc,
            FB_CREATE_ERR_QUESTIONS_INVALID,
            format!("The questions are not usable: {why}."),
            json!({ "reason": why }),
        );
    }
    // Item 3 (VTI-EVT-292).
    let available = anonymous_available(state).await;
    let mode = match str_of(p, "mode") {
        Some(m) => match Mode::parse(m) {
            Some(m) => m,
            None => return super::malformed(&doc, "`mode` does not read"),
        },
        None if available => Mode::Anonymous,
        None => Mode::HostsOnly,
    };
    if mode == Mode::Anonymous && !available {
        return declared(
            &doc,
            FB_CREATE_ERR_ANONYMITY_UNAVAILABLE,
            "This community runs no predicate credential system for its members: make the form \
             `hostsOnly` or `identified`.",
        );
    }
    let opens_at: SystemTime = tri!(&doc, fb::end_of(&seen.ev, occurrence.as_ref()));
    let closes_at = match str_of(p, "closesAt") {
        Some(t) => match affinidi_time::parse_rfc3339(t) {
            Ok(t) if t > opens_at && t <= opens_at + clock::days(fb::MAX_OPEN_DAYS) => t,
            _ => {
                return declared(
                    &doc,
                    FB_CREATE_ERR_CLOSES_AT_INVALID,
                    format!(
                        "A form closes after its event ends and at most {} days later.",
                        fb::MAX_OPEN_DAYS
                    ),
                );
            }
        },
        None => opens_at + clock::days(fb::DEFAULT_OPEN_DAYS),
    };
    let form_id = fb::new_form_id();
    // Item 4: an identity of its own (VTI-EVT-295).
    let pcs_identity = if mode == Mode::Anonymous {
        Some(tri!(&doc, form_identity(state, &form_id).await))
    } else {
        None
    };
    let now = SystemTime::now();
    let floor = state.config.read().await.events.floor();
    // Item 5.
    let mut form = Form {
        form_id,
        event_id: seen.ev.event_id.clone(),
        occurrence: occurrence.map(|o| o.original),
        title: str_of(p, "title").map(str::to_string),
        questions,
        mode,
        opens_at,
        closes_at,
        created_at: now,
        created_by: who.did.clone(),
        opened_at: None,
        below_floor: false,
        issued: None,
        checked_in: None,
        closed_at: None,
        pcs_identity,
        floor: Some(floor),
        kept: None,
    };
    {
        let _guard = ce::WRITE_LOCK.lock().await;
        tri!(&doc, fb::put(&state.events_ks, &form).await);
        // An event already over: the form opens now.
        tri!(&doc, fb::ensure_opened(state, &mut form, now).await);
    }
    // Item 6.
    tri!(
        &doc,
        audit(state, &who.did, form_change(&form, "feedbackCreated")).await
    );
    let wire = match wire_for(state, &doc, &form, true, None, None).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    success_response(&doc, json!({ "form": wire }))
}

/// An `anonymous` form's identity in the PCS (VTI-EVT-295).
async fn form_identity(
    state: &AppState,
    form_id: &str,
) -> Result<String, vti_common::error::AppError> {
    #[cfg(feature = "vetting-pcs")]
    {
        ce::anonymity::issuer(state)
            .await?
            .form_identity(form_id)
            .map_err(|e| vti_common::error::AppError::Internal(format!("form identity: {e}")))
    }
    #[cfg(not(feature = "vetting-pcs"))]
    {
        let _ = (state, form_id);
        Err(vti_common::error::AppError::Internal(
            "anonymous forms need the predicate credential system".into(),
        ))
    }
}

// ─── show ────────────────────────────────────────────────────────────────

/// The verification key of an anonymous form's class (its own key, published as a one-entry
/// class-key list) and the deployment label (VTI-EVT-313).
async fn class_key(
    state: &AppState,
    label: &str,
) -> Result<(String, String), vti_common::error::AppError> {
    #[cfg(feature = "vetting-pcs")]
    {
        let issuer = ce::anonymity::issuer(state).await?;
        let key = issuer.verification_key(&[label.to_string()]).map_err(|e| {
            vti_common::error::AppError::Internal(format!("encode the class key: {e}"))
        })?;
        Ok((key, ce::anonymity::deployment(issuer.community())))
    }
    #[cfg(not(feature = "vetting-pcs"))]
    {
        let _ = (state, label);
        Err(vti_common::error::AppError::Internal(
            "anonymous forms need the predicate credential system".into(),
        ))
    }
}

/// `feedback/show/0.1` and `0.2` (items 1 – 4), each answered at its own version; 0.2 also
/// shows an `anonymous` form's verification key and deployment (item 4, VTI-EVT-313).
#[allow(deprecated)] // show 0.1 is superseded by 0.2 and still answered
async fn handle_show(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: Doc,
    v0_2: bool,
) -> TrustTaskOutcome {
    // A portal key may sign it.
    let who = match member_partner_or_guest(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    let parsed = if v0_2 {
        parse_spec_payload::<fb_show_02::Payload>(&doc).map(|_| ())
    } else {
        parse_spec_payload::<fb_show::Payload>(&doc).map(|_| ())
    };
    if let Err(r) = parsed {
        return r;
    }
    // Only for 0.2 and an anonymous form: each form's class has its own key.
    macro_rules! key_for {
        ($form:expr) => {
            if v0_2 && $form.mode == Mode::Anonymous {
                Some(tri!(&doc, class_key(state, &$form.class_label()).await))
            } else {
                None
            }
        };
    }
    if !events_on(state).await {
        return declared(
            &doc,
            FB_SHOW_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let p = &doc.payload;
    let mut forms = Vec::new();
    // Item 2.
    if let Some(id) = str_of(p, "formId") {
        let st = match form_for(state, &who, &doc, id).await {
            Ok(s) => s,
            Err(r) => return r,
        };
        if let Some(e) = str_of(p, "eventId")
            && e != st.form.event_id
        {
            return not_found(&doc, "feedback form");
        }
        let k = key_for!(st.form);
        match wire_for(
            state,
            &doc,
            &st.form,
            st.host,
            st.respondent.as_ref(),
            k.as_ref(),
        )
        .await
        {
            Ok(w) => forms.push(w),
            Err(r) => return r,
        }
    } else if let Some(event_id) = str_of(p, "eventId") {
        if tri!(&doc, visible_event(state, &who, event_id).await).is_none() {
            return not_found(&doc, "event");
        }
        for mut form in tri!(&doc, fb::of_event(&state.events_ks, event_id).await) {
            // Item 1: the forms this caller may see.
            let Ok((host, respondent)) = standing(state, &who, &doc, &mut form).await else {
                continue;
            };
            let k = key_for!(form);
            match wire_for(state, &doc, &form, host, respondent.as_ref(), k.as_ref()).await {
                Ok(w) => forms.push(w),
                Err(r) => return r,
            }
        }
    } else {
        return super::malformed(&doc, "name a form or an event");
    }
    forms.truncate(100);
    success_response(&doc, json!({ "forms": forms }))
}

// ─── answer ──────────────────────────────────────────────────────────────

/// `feedback/answer/0.1` (items 1 – 7).
async fn handle_answer(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // Item 6: a portal key may sign it; a guest's is charged to their own bound by the spine.
    let who = match member_partner_or_guest(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<fb_answer::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            FB_ANSWER_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let p = &doc.payload;
    let st = match form_for(state, &who, &doc, str_of(p, "formId").unwrap_or_default()).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 1.
    if st.form.mode == Mode::Anonymous {
        return declared(
            &doc,
            FB_ANSWER_ERR_ANONYMOUS_FORM,
            "This form is anonymous: answer it with vtc/events/feedback/anonymous/answer, made by \
             your agent.",
        );
    }
    // Item 2.
    let Some(respondent) = st.respondent else {
        return declared(
            &doc,
            FB_ANSWER_ERR_NOT_RESPONDENT,
            "This form is answered by those with a recorded check-in for what it is for.",
        );
    };
    let _guard = ce::WRITE_LOCK.lock().await;
    let now = SystemTime::now();
    if st.form.state(now) != State::Open {
        return declared(
            &doc,
            FB_ANSWER_ERR_FORM_NOT_OPEN,
            "This form is not taking answers now.",
        );
    }
    let ks = &state.events_ks;
    let withdraw = p.get("withdraw").and_then(Value::as_bool).unwrap_or(false);
    // Item 3.
    let body = if withdraw {
        if !tri!(
            &doc,
            fb::remove_answer(ks, &st.form.form_id, &respondent).await
        ) {
            return declared(
                &doc,
                FB_ANSWER_ERR_NOT_ANSWERED,
                "You hold no answer to this form.",
            );
        }
        json!({ "formId": st.form.form_id, "answered": false })
    } else {
        let answers = p
            .get("answers")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if let Err(why) = fb::check_answers(&st.form, &answers) {
            return super::declared_with(
                &doc,
                FB_ANSWER_ERR_ANSWER_INVALID,
                format!("The answer does not fit this form: {why}."),
                json!({ "reason": why }),
            );
        }
        // Item 4: one answer per respondent, replacing the earlier one; item 5: their
        // notification lapses.
        let held = Answer {
            form_id: st.form.form_id.clone(),
            respondent: respondent.key(),
            answers,
            answered_at: now,
        };
        tri!(&doc, fb::put_answer(ks, &held).await);
        json!({
            "formId": held.form_id,
            "answered": true,
            "answeredAt": clock::secs(now),
        })
    };
    drop(_guard);
    // Item 7: by the form alone; under `hostsOnly` the community, never the respondent, acts.
    let actor = if st.form.mode == Mode::Identified {
        who.did.clone()
    } else {
        crate::notifications::own_did(state)
            .await
            .unwrap_or_default()
    };
    let what = if withdraw {
        "feedbackWithdrawn"
    } else {
        "feedbackAnswered"
    };
    tri!(
        &doc,
        audit(state, &actor, form_change(&st.form, what)).await
    );
    success_response(&doc, body)
}

// ─── close ───────────────────────────────────────────────────────────────

/// `feedback/close/0.1` (items 1 – 4).
async fn handle_close(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // Item 1: a host's own key, never the portal's.
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<fb_close::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            FB_CLOSE_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let st = match form_for(
        state,
        &who,
        &doc,
        str_of(&doc.payload, "formId").unwrap_or_default(),
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !st.host {
        return denied(&doc, "a feedback form is closed by the event's hosts");
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let ks = &state.events_ks;
    let mut form = match tri!(&doc, fb::get(ks, &st.form.form_id).await) {
        Some(f) => f,
        None => return not_found(&doc, "feedback form"),
    };
    let now = SystemTime::now();
    if form.state(now) == State::Closed {
        return declared(
            &doc,
            FB_CLOSE_ERR_ALREADY_CLOSED,
            "This form is already closed.",
        );
    }
    // Items 2, 3: closed whatever its state; the retention period runs from now.
    form.closed_at = Some(now);
    tri!(&doc, fb::put(ks, &form).await);
    tri!(&doc, fb::withdraw_all(ks, &form.form_id).await);
    drop(_guard);
    // Item 4.
    tri!(
        &doc,
        audit(state, &who.did, form_change(&form, "feedbackClosed")).await
    );
    let wire = match wire_for(state, &doc, &form, true, None, None).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    success_response(&doc, json!({ "form": wire }))
}

// ─── results ─────────────────────────────────────────────────────────────

/// `feedback/results/0.1` (items 1 – 5).
async fn handle_results(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // Item 5: this community does not let hosts read through a portal key.
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<fb_results::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            FB_RESULTS_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let st = match form_for(
        state,
        &who,
        &doc,
        str_of(&doc.payload, "formId").unwrap_or_default(),
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 1.
    if !st.host {
        return denied(&doc, "a form's results are shown to the event's hosts");
    }
    let now = SystemTime::now();
    // Item 2 (VTI-EVT-297).
    if st.form.mode != Mode::Identified && st.form.state(now) != State::Closed {
        return declared(
            &doc,
            FB_RESULTS_ERR_RESULTS_WITHHELD,
            "This form's results are shown once it closes.",
        );
    }
    let ks = &state.events_ks;
    // VTI-EVT-296: an `anonymous` form that closed with fewer class credentials issued than
    // the floor shows no results — an answer is hidden only among those it was issued to.
    if tri!(&doc, fb::below_issued_floor(ks, &st.form).await) {
        return declared(
            &doc,
            FB_RESULTS_ERR_RESULTS_WITHHELD,
            "This anonymous form closed with fewer class credentials issued than the \
             community's floor, so its results are not shown.",
        );
    }
    let answers = tri!(&doc, fb::answers_of(ks, &st.form.form_id).await);
    let respondents = tri!(&doc, fb::respondents(ks, &st.form).await).len() as u64;
    // Items 3, 4.
    let results = fb::results(&st.form, &answers, Some(respondents), now);
    success_response(&doc, json!({ "results": results }))
}

/// Whether `answers` were sent as an object, for the anonymous answer.
#[cfg_attr(not(feature = "vetting-pcs"), allow(dead_code))]
fn answers_of(p: &Value) -> Map<String, Value> {
    p.get("answers")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// Enrolment for an `anonymous` form's class and its anonymous answers (VTI-EVT-295, 296):
/// experimental, on the predicate credential system, built only with `vetting-pcs`.
#[cfg(feature = "vetting-pcs")]
pub(crate) mod anonymous {
    use serde_json::{Value, json};
    use std::time::SystemTime;
    use vti_specs::vtc::events::feedback::{
        anonymous::answer::v0_1 as fb_anon_answer, enrol::v0_1 as fb_enrol,
    };

    use super::super::super::routing::{Routes, on};
    use super::super::super::{JoinAuthCtx, parse_spec_payload};
    use super::super::anonymous::{AttCodes, checked_attestation, door_signer};
    use super::super::{Doc, TrustTaskOutcome, audit, declared, denied, str_of, success_response};
    use super::{answers_of, form_change};
    use crate::community_events::anonymity as anon;
    use crate::community_events::feedback::{self as fb, Answer, Mode, Respondent, State};
    use crate::community_events::{self as ce, Roster, Viewer};
    use crate::server::AppState;

    macro_rules! codes {
        ($($name:ident = $module:ident :: $code:ident;)*) => {
            $(pub(crate) const $name: &str = $module::error_codes::$code.code;)*
        };
    }

    codes! {
        FB_ENROL_ERR_EVENTS_OFF = fb_enrol::EVENTS_OFF;
        FB_ENROL_ERR_NOT_FOUND = fb_enrol::NOT_FOUND;
        FB_ENROL_ERR_NOT_ANONYMOUS_FORM = fb_enrol::NOT_ANONYMOUS_FORM;
        FB_ENROL_ERR_FORM_NOT_OPEN = fb_enrol::FORM_NOT_OPEN;
        FB_ENROL_ERR_NOT_RESPONDENT = fb_enrol::NOT_RESPONDENT;
        FB_ENROL_ERR_ALREADY_ISSUED = fb_enrol::ALREADY_ISSUED;
        FB_ENROL_ERR_REQUEST_INVALID = fb_enrol::REQUEST_INVALID;
        FB_ENROL_ERR_ATTESTATION_INVALID = fb_enrol::ATTESTATION_INVALID;
        FB_ENROL_ERR_ATTESTATION_REPLAYED = fb_enrol::ATTESTATION_REPLAYED;
        FB_ANON_ERR_EVENTS_OFF = fb_anon_answer::EVENTS_OFF;
        FB_ANON_ERR_NOT_FOUND = fb_anon_answer::NOT_FOUND;
        FB_ANON_ERR_NOT_ANONYMOUS_FORM = fb_anon_answer::NOT_ANONYMOUS_FORM;
        FB_ANON_ERR_FORM_NOT_OPEN = fb_anon_answer::FORM_NOT_OPEN;
        FB_ANON_ERR_ATTESTATION_INVALID = fb_anon_answer::ATTESTATION_INVALID;
        FB_ANON_ERR_ATTESTATION_REPLAYED = fb_anon_answer::ATTESTATION_REPLAYED;
        FB_ANON_ERR_ANSWER_INVALID = fb_anon_answer::ANSWER_INVALID;
        FB_ANON_ERR_NOT_ANSWERED = fb_anon_answer::NOT_ANSWERED;
    }

    // `enrol` on an `anonymous` event proves the respondent's registration as anonymous check-in
    // does: an attestation to the event's identity. It declares no `classNotInAudience`.
    const ENROL_ATT: AttCodes = AttCodes {
        invalid: FB_ENROL_ERR_ATTESTATION_INVALID,
        class_not_in_audience: FB_ENROL_ERR_ATTESTATION_INVALID,
        replayed: FB_ENROL_ERR_ATTESTATION_REPLAYED,
    };

    pub(super) fn register(routes: Routes) -> Routes {
        let routes =
            on!(routes, fb_enrol::Payload => |state, ctx, doc| handle_enrol(state, ctx, doc));
        on!(routes, fb_anon_answer::Payload => |state, ctx, doc| handle_anon_answer(state, ctx, doc))
    }

    macro_rules! tri {
        ($doc:expr, $e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => return super::super::event_reject($doc, &e),
            }
        };
    }

    async fn running(state: &AppState) -> bool {
        let c = state.config.read().await;
        c.events.enabled && c.events.anonymous
    }

    /// The form a document names, opened first (VTI-EVT-293); `None` when there is none, or
    /// events or anonymous registration are off.
    async fn the_form(
        state: &AppState,
        doc: &Doc,
    ) -> Result<Option<(fb::Form, ce::EventRecord)>, TrustTaskOutcome> {
        let fail = |e: vti_common::error::AppError| super::super::event_reject(doc, &e);
        if !running(state).await {
            return Ok(None);
        }
        let ks = &state.events_ks;
        let _guard = ce::WRITE_LOCK.lock().await;
        let Some(mut form) = fb::get(ks, str_of(&doc.payload, "formId").unwrap_or_default())
            .await
            .map_err(fail)?
        else {
            return Ok(None);
        };
        let Some(ev) = ce::get_event(ks, &form.event_id).await.map_err(fail)? else {
            return Ok(None);
        };
        fb::ensure_opened(state, &mut form, SystemTime::now())
            .await
            .map_err(fail)?;
        Ok(Some((form, ev)))
    }

    /// `feedback/enrol/0.1` (items 1 – 5).
    async fn handle_enrol(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
        if let Err(r) = parse_spec_payload::<fb_enrol::Payload>(&doc) {
            return r;
        }
        if !state.config.read().await.events.enabled {
            return declared(
                &doc,
                FB_ENROL_ERR_EVENTS_OFF,
                "Events are turned off in this community.",
            );
        }
        let Some(signer) = ctx.verified_signer.clone() else {
            return denied(&doc, "a respondent's own agent signs its enrolment");
        };
        // Item 1.
        let (form, ev) = match the_form(state, &doc).await {
            Ok(Some(x)) => x,
            Ok(None) => {
                return declared(
                    &doc,
                    FB_ENROL_ERR_NOT_FOUND,
                    "No feedback form you may see has this identifier.",
                );
            }
            Err(r) => return r,
        };
        if form.mode != Mode::Anonymous {
            return declared(
                &doc,
                FB_ENROL_ERR_NOT_ANONYMOUS_FORM,
                "This form is not anonymous: answer it with vtc/events/feedback/answer.",
            );
        }
        if form.state(SystemTime::now()) != State::Open {
            return declared(
                &doc,
                FB_ENROL_ERR_FORM_NOT_OPEN,
                "This form is not taking answers now.",
            );
        }
        let ks = &state.events_ks;
        // Item 2: who the respondent is.
        let respondent = if ev.roster == Roster::Anonymous {
            let signer = match door_signer(state, ctx, &doc).await {
                Ok(s) => s,
                Err(r) => return r,
            };
            let att = match checked_attestation(state, &doc, &signer, &ev, None, &ENROL_ATT).await {
                Ok(a) => a,
                Err(r) => return r,
            };
            Respondent::Tag(att.tag().to_string())
        } else {
            // Never a portal's delegated key: enrolment is the respondent's agent's act.
            let portal = tri!(
                &doc,
                crate::member_portal::delegation::member_for(
                    &state.member_sessions_ks,
                    &signer,
                    &doc.type_uri.to_string(),
                )
                .await
            );
            if portal.is_some() {
                return denied(
                    &doc,
                    "enrolment is the respondent's agent's act, never a portal's",
                );
            }
            let who = tri!(&doc, Viewer::read(state, &signer).await);
            match tri!(&doc, super::respondent_for(state, &form, &who).await) {
                Some(r) => r,
                None => {
                    return declared(
                        &doc,
                        FB_ENROL_ERR_NOT_RESPONDENT,
                        "Sign as the identifier your check-in was recorded under.",
                    );
                }
            }
        };
        if !tri!(&doc, fb::respondents(ks, &form).await).contains(&respondent) {
            return declared(
                &doc,
                FB_ENROL_ERR_NOT_RESPONDENT,
                "No checked-in registration for what this form is for holds this tag.",
            );
        }
        let _guard = ce::WRITE_LOCK.lock().await;
        // Item 3.
        if tri!(&doc, fb::issued(ks, &form.form_id, &respondent).await) {
            return declared(
                &doc,
                FB_ENROL_ERR_ALREADY_ISSUED,
                "This form's credential was issued to you already.",
            );
        }
        // Item 4: blind, under the form's class label.
        let label = form.class_label();
        let issuer = tri!(&doc, anon::issuer(state).await);
        let mut rng = vti_vetting_pcs::rand::rngs::OsRng;
        let pre = match issuer.issue(
            &label,
            str_of(&doc.payload, "pcsIdentity").unwrap_or_default(),
            str_of(&doc.payload, "request").unwrap_or_default(),
            &mut rng,
        ) {
            Ok(p) => p,
            Err(_) => {
                return declared(
                    &doc,
                    FB_ENROL_ERR_REQUEST_INVALID,
                    "The request does not verify for that identifier.",
                );
            }
        };
        // Recorded before answering: an answer lost in transit is not a second credential.
        if !tri!(
            &doc,
            fb::record_issued(ks, &form.form_id, &respondent, SystemTime::now()).await
        ) {
            return declared(
                &doc,
                FB_ENROL_ERR_ALREADY_ISSUED,
                "This form's credential was issued to you already.",
            );
        }
        drop(_guard);
        // By the form alone: never who enrolled (VTI-EVT-299).
        let actor = crate::notifications::own_did(state)
            .await
            .unwrap_or_default();
        tri!(
            &doc,
            audit(state, &actor, form_change(&form, "feedbackEnrolled")).await
        );
        success_response(
            &doc,
            json!({ "formId": form.form_id, "classLabel": label, "preCredential": pre }),
        )
    }

    /// `feedback/anonymous/answer/0.1` (items 1 – 6).
    async fn handle_anon_answer(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
        // Item 1: a key made for this document alone.
        let signer = match door_signer(state, ctx, &doc).await {
            Ok(s) => s,
            Err(r) => return r,
        };
        if let Err(r) = parse_spec_payload::<fb_anon_answer::Payload>(&doc) {
            return r;
        }
        if !state.config.read().await.events.enabled {
            return declared(
                &doc,
                FB_ANON_ERR_EVENTS_OFF,
                "Events are turned off in this community.",
            );
        }
        // Item 2.
        let (form, _) = match the_form(state, &doc).await {
            Ok(Some(x)) => x,
            Ok(None) => {
                return declared(
                    &doc,
                    FB_ANON_ERR_NOT_FOUND,
                    "No feedback form has this identifier.",
                );
            }
            Err(r) => return r,
        };
        if form.mode != Mode::Anonymous {
            return declared(
                &doc,
                FB_ANON_ERR_NOT_ANONYMOUS_FORM,
                "This form is not anonymous: answer it with vtc/events/feedback/answer.",
            );
        }
        let _guard = ce::WRITE_LOCK.lock().await;
        let now = SystemTime::now();
        if form.state(now) != State::Open {
            return declared(
                &doc,
                FB_ANON_ERR_FORM_NOT_OPEN,
                "This form is not taking answers now.",
            );
        }
        let ks = &state.events_ks;
        // VTI-EVT-296, VTI-CRD-053: an answer is hidden only among the respondents issued the
        // form's class credential, so none is taken until that many reach the floor; the
        // respondent's agent may hold it and send it once they do.
        if tri!(&doc, fb::below_issued_floor(ks, &form).await) {
            return declared(
                &doc,
                FB_ANON_ERR_FORM_NOT_OPEN,
                "Fewer of this form's class credentials have been issued than the community's \
                 floor; it takes answers once the floor is reached.",
            );
        }
        // Item 3: before anything else, to the form's identity under its class.
        let Some(att) = doc
            .payload
            .get("attestation")
            .cloned()
            .and_then(|a| serde_json::from_value::<anon::EventAttestation>(a).ok())
        else {
            return declared(
                &doc,
                FB_ANON_ERR_ATTESTATION_INVALID,
                "The attestation cannot be read.",
            );
        };
        let issuer = tri!(&doc, anon::issuer(state).await);
        let binding = anon::Binding {
            community: issuer.community().to_string(),
            event_identity: form.pcs_identity.clone().unwrap_or_default(),
            event_id: form.form_id.clone(),
            operation: doc.type_uri.to_string(),
            document_id: doc.id.to_string(),
            signer: signer.clone(),
            challenge: None,
        };
        let verified = match issuer.verify(&binding, &att, &[form.class_label()]) {
            Ok(v) => v,
            Err(_) => {
                return declared(
                    &doc,
                    FB_ANON_ERR_ATTESTATION_INVALID,
                    "The attestation does not verify for this form and this document.",
                );
            }
        };
        if !tri!(&doc, anon::record_carried(ks, &verified, now).await) {
            return declared(
                &doc,
                FB_ANON_ERR_ATTESTATION_REPLAYED,
                "This attestation was carried before; make a fresh one.",
            );
        }
        // Item 5: held by the tag alone.
        let respondent = Respondent::Tag(verified.tag().to_string());
        let withdraw = doc
            .payload
            .get("withdraw")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        // Item 4.
        let answered = if withdraw {
            if !tri!(
                &doc,
                fb::remove_answer(ks, &form.form_id, &respondent).await
            ) {
                return declared(
                    &doc,
                    FB_ANON_ERR_NOT_ANSWERED,
                    "No answer to this form is held under this tag.",
                );
            }
            false
        } else {
            let answers = answers_of(&doc.payload);
            if let Err(why) = fb::check_answers(&form, &answers) {
                return declared(
                    &doc,
                    FB_ANON_ERR_ANSWER_INVALID,
                    format!("The answer does not fit this form: {why}."),
                );
            }
            tri!(
                &doc,
                fb::put_answer(
                    ks,
                    &Answer {
                        form_id: form.form_id.clone(),
                        respondent: respondent.key(),
                        answers,
                        answered_at: now,
                    },
                )
                .await
            );
            true
        };
        drop(_guard);
        // Item 6: by the form alone, the one-time key as actor; never the tag.
        let what = if answered {
            "feedbackAnswered"
        } else {
            "feedbackWithdrawn"
        };
        tri!(&doc, audit(state, &signer, form_change(&form, what)).await);
        success_response(
            &doc,
            json!({ "formId": form.form_id, "answered": answered }),
        )
    }
}
