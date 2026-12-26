//! Feedback forms after an event (`vtc/events/feedback/*` 0.1, VTI-EVT-290 – 299,
//! VTI-NTF-076): `identified` and `hostsOnly` forms end to end. The `anonymous` mode, on the
//! predicate credential system, is in `community_events_feedback_anonymous.rs`.
//!
//! Every declared refusal of these tasks is driven here and asserted by its code (the
//! error-code census names these tests).

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_service::clock;
use vtc_service::community_events::{self as ce, feedback as fb};
use vtc_service::test_support::TestVtc;
use vti_rooms_dtg::test_support::Party;

use crate::common::signed::{admin, call, payload};
use crate::community_events_meetings::{check_in, community, going, meeting, member, start_ago};

use vti_specs::vtc::events::feedback as f;

const FB_CREATE_ERR_EVENTS_OFF: &str = f::create::v0_1::error_codes::EVENTS_OFF.code;
const FB_CREATE_ERR_EVENT_CANCELLED: &str = f::create::v0_1::error_codes::EVENT_CANCELLED.code;
const FB_CREATE_ERR_OCCURRENCE_UNKNOWN: &str =
    f::create::v0_1::error_codes::OCCURRENCE_UNKNOWN.code;
const FB_CREATE_ERR_QUESTIONS_INVALID: &str = f::create::v0_1::error_codes::QUESTIONS_INVALID.code;
const FB_CREATE_ERR_ANONYMITY_UNAVAILABLE: &str =
    f::create::v0_1::error_codes::ANONYMITY_UNAVAILABLE.code;
const FB_CREATE_ERR_CLOSES_AT_INVALID: &str = f::create::v0_1::error_codes::CLOSES_AT_INVALID.code;
const FB_SHOW_ERR_EVENTS_OFF: &str = f::show::v0_1::error_codes::EVENTS_OFF.code;
const FB_ANSWER_ERR_EVENTS_OFF: &str = f::answer::v0_1::error_codes::EVENTS_OFF.code;
const FB_ANSWER_ERR_ANONYMOUS_FORM: &str = f::answer::v0_1::error_codes::ANONYMOUS_FORM.code;
const FB_ANSWER_ERR_NOT_RESPONDENT: &str = f::answer::v0_1::error_codes::NOT_RESPONDENT.code;
const FB_ANSWER_ERR_FORM_NOT_OPEN: &str = f::answer::v0_1::error_codes::FORM_NOT_OPEN.code;
const FB_ANSWER_ERR_ANSWER_INVALID: &str = f::answer::v0_1::error_codes::ANSWER_INVALID.code;
const FB_ANSWER_ERR_NOT_ANSWERED: &str = f::answer::v0_1::error_codes::NOT_ANSWERED.code;
const FB_CLOSE_ERR_EVENTS_OFF: &str = f::close::v0_1::error_codes::EVENTS_OFF.code;
const FB_CLOSE_ERR_ALREADY_CLOSED: &str = f::close::v0_1::error_codes::ALREADY_CLOSED.code;
const FB_RESULTS_ERR_EVENTS_OFF: &str = f::results::v0_1::error_codes::EVENTS_OFF.code;
const FB_RESULTS_ERR_RESULTS_WITHHELD: &str = f::results::v0_1::error_codes::RESULTS_WITHHELD.code;

const SPEC: &str = "https://trusttasks.org/spec/";

pub(crate) fn uri(task: &str) -> String {
    format!("{SPEC}vtc/events/feedback/{task}/0.1")
}

pub(crate) fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn assert_not_found(doc: &Value) {
    let uri = doc
        .pointer("/payload/inResponseTo/typeUri")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let slug = uri
        .trim_start_matches(SPEC)
        .rsplit_once('/')
        .map(|(slug, _)| slug)
        .unwrap_or_default();
    assert_eq!(tt_error_code(doc), format!("{slug}:notFound"), "{doc}");
}

pub(crate) fn questions() -> Value {
    json!([
        { "questionId": "overall", "label": "How was it?", "kind": "rating", "scale": 5,
          "required": true },
        { "questionId": "again", "label": "Would you come again?", "kind": "boolean" },
        { "questionId": "best", "label": "What was best?", "kind": "text" },
        { "questionId": "track", "label": "Your track", "kind": "choice",
          "choices": ["hardware", "software"] },
    ])
}

/// An event `host` published, which `attendees` registered for and were checked in to, and
/// which has since ended.
pub(crate) async fn ended_event(tv: &TestVtc, host: &Party, attendees: &[&Party]) -> String {
    ended_event_with(tv, host, attendees, &[]).await
}

/// As [`ended_event`], with `no_shows` registered going but never checked in.
async fn ended_event_with(
    tv: &TestVtc,
    host: &Party,
    attendees: &[&Party],
    no_shows: &[&Party],
) -> String {
    let id = meeting(tv, host, "event", true).await;
    for n in no_shows {
        going(tv, n, &id).await;
    }
    // Registration closes when the event starts: register first, check in while it runs.
    let mut regs = Vec::new();
    for a in attendees {
        regs.push(going(tv, a, &id).await);
    }
    start_ago(tv, &id, 30).await;
    for reg in &regs {
        check_in(tv, host, &id, reg).await;
    }
    start_ago(tv, &id, 180).await;
    id
}

/// A form `host` makes for `event` with `extra` merged in; the whole answer.
async fn create(tv: &TestVtc, host: &Party, event: &str, extra: Value) -> Value {
    let mut body = json!({ "eventId": event, "questions": questions() });
    if let Some(o) = extra.as_object() {
        for (k, v) in o {
            body[k] = v.clone();
        }
    }
    call(tv, host, &uri("create"), body).await.1
}

async fn form_id(tv: &TestVtc, host: &Party, event: &str, mode: &str) -> String {
    let doc = create(tv, host, event, json!({ "mode": mode })).await;
    payload(&doc)["form"]["formId"]
        .as_str()
        .unwrap_or_else(|| panic!("{doc}"))
        .to_string()
}

async fn answer_as(tv: &TestVtc, who: &Party, body: Value) -> Value {
    call(tv, who, &uri("answer"), body).await.1
}

async fn events_off(tv: &TestVtc) {
    tv.state.config.write().await.events.enabled = false;
}
async fn events_on(tv: &TestVtc) {
    tv.state.config.write().await.events.enabled = true;
}

// ─── VTI-EVT-290, 292, 293 ───────────────────────────────────────────────

/// VTI-EVT-290, 292, 293: who makes a form, what `create` refuses, and the mode an absent
/// `mode` takes where the community runs no predicate credential system.
#[tokio::test]
async fn vti_evt_290_create_refusals() {
    let tv = community().await;
    let host = admin(&tv).await;
    let ada = member(&tv).await;
    let id = ended_event(&tv, &host, &[&ada]).await;

    // A member who is not a host is refused; one who cannot see the event is told nothing.
    let doc = create(&tv, &ada, &id, json!({})).await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    let doc = create(&tv, &host, "evt_DoesNotExist00000000", json!({})).await;
    assert_not_found(&doc);

    let doc = create(
        &tv,
        &host,
        &id,
        json!({ "occurrence": "2026-12-10T19:00:00" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        FB_CREATE_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );
    let doc = create(
        &tv,
        &host,
        &id,
        json!({ "questions": [{ "questionId": "r", "label": "R", "kind": "rating" }] }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        FB_CREATE_ERR_QUESTIONS_INVALID,
        "{doc}"
    );
    // VTI-EVT-292: no predicate credential system here.
    let doc = create(&tv, &host, &id, json!({ "mode": "anonymous" })).await;
    assert_eq!(
        tt_error_code(&doc),
        FB_CREATE_ERR_ANONYMITY_UNAVAILABLE,
        "{doc}"
    );
    // VTI-EVT-293: at most 30 days after the end.
    let late = clock::rfc3339_offset(SystemTime::now() + clock::days(40));
    let doc = create(&tv, &host, &id, json!({ "closesAt": late })).await;
    assert_eq!(
        tt_error_code(&doc),
        FB_CREATE_ERR_CLOSES_AT_INVALID,
        "{doc}"
    );
    let early = clock::rfc3339_offset(SystemTime::now() - clock::days(1));
    let doc = create(&tv, &host, &id, json!({ "closesAt": early })).await;
    assert_eq!(
        tt_error_code(&doc),
        FB_CREATE_ERR_CLOSES_AT_INVALID,
        "{doc}"
    );

    // Absent `mode`: `hostsOnly` here. The event has ended, so the form is open at once.
    let doc = create(&tv, &host, &id, json!({ "title": "Build night" })).await;
    let form = &payload(&doc)["form"];
    assert_eq!(form["mode"], "hostsOnly", "{doc}");
    assert_eq!(form["state"], "open", "{doc}");
    assert_eq!(form["respondents"], 1, "{doc}");
    assert_eq!(form["answers"], 0, "{doc}");

    events_off(&tv).await;
    let doc = create(&tv, &host, &id, json!({})).await;
    assert_eq!(tt_error_code(&doc), FB_CREATE_ERR_EVENTS_OFF, "{doc}");
    events_on(&tv).await;

    // An event that ended cannot be cancelled: one still to come is.
    let upcoming = meeting(&tv, &host, "event", true).await;
    let (status, doc) = call(
        &tv,
        &host,
        &crate::community_events_meetings::uri("cancel"),
        json!({ "eventId": upcoming }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let doc = create(&tv, &host, &upcoming, json!({})).await;
    assert_eq!(tt_error_code(&doc), FB_CREATE_ERR_EVENT_CANCELLED, "{doc}");
}

// ─── VTI-EVT-291, 294 ────────────────────────────────────────────────────

/// VTI-EVT-291, 294: only a party with a recorded check-in answers, once, changeably and
/// withdrawably; each sees only their own answer, and only while the form is open.
#[tokio::test]
async fn vti_evt_291_answer_refusals_and_one_answer_each() {
    let tv = community().await;
    let host = admin(&tv).await;
    let ada = member(&tv).await;
    let bob = member(&tv).await;
    let stay_home = member(&tv).await;
    // Stay-home registered but never checked in: no respondent.
    let id = ended_event_with(&tv, &host, &[&ada, &bob], &[&stay_home]).await;
    let form = form_id(&tv, &host, &id, "identified").await;

    let doc = answer_as(
        &tv,
        &stay_home,
        json!({ "formId": form, "answers": { "overall": 3 } }),
    )
    .await;
    // They may see the event, not the form: theirs is no check-in.
    assert_not_found(&doc);
    let doc = answer_as(
        &tv,
        &ada,
        json!({ "formId": form, "answers": { "overall": 9 } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), FB_ANSWER_ERR_ANSWER_INVALID, "{doc}");
    let doc = answer_as(&tv, &ada, json!({ "formId": form, "withdraw": true })).await;
    assert_eq!(tt_error_code(&doc), FB_ANSWER_ERR_NOT_ANSWERED, "{doc}");

    let doc = answer_as(
        &tv,
        &ada,
        json!({ "formId": form, "answers": { "overall": 4, "best": "the talks" } }),
    )
    .await;
    assert_eq!(payload(&doc)["answered"], true, "{doc}");
    // A later answer replaces the earlier one.
    let doc = answer_as(
        &tv,
        &ada,
        json!({ "formId": form, "answers": { "overall": 5, "best": "the people" } }),
    )
    .await;
    assert_eq!(payload(&doc)["answered"], true, "{doc}");
    let (_, doc) = call(&tv, &ada, &uri("show"), json!({ "formId": form })).await;
    let shown = &payload(&doc)["forms"][0];
    assert_eq!(shown["answered"], true, "{doc}");
    assert_eq!(shown["myAnswers"]["overall"], 5, "{doc}");
    assert!(shown.get("answers").is_none(), "hosts only: {doc}");
    // Bob sees his own state, never Ada's answer.
    let (_, doc) = call(&tv, &bob, &uri("show"), json!({ "eventId": id })).await;
    let shown = &payload(&doc)["forms"][0];
    assert_eq!(shown["answered"], false, "{doc}");
    assert!(shown.get("myAnswers").is_none(), "{doc}");

    // A host who checked nobody in is no respondent.
    let doc = answer_as(
        &tv,
        &host,
        json!({ "formId": form, "answers": { "overall": 1 } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), FB_ANSWER_ERR_NOT_RESPONDENT, "{doc}");

    events_off(&tv).await;
    let doc = answer_as(
        &tv,
        &ada,
        json!({ "formId": form, "answers": { "overall": 2 } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), FB_ANSWER_ERR_EVENTS_OFF, "{doc}");
    let (_, doc) = call(&tv, &ada, &uri("show"), json!({ "formId": form })).await;
    assert_eq!(tt_error_code(&doc), FB_SHOW_ERR_EVENTS_OFF, "{doc}");
    events_on(&tv).await;

    // Withdrawn while open.
    let doc = answer_as(&tv, &ada, json!({ "formId": form, "withdraw": true })).await;
    assert_eq!(payload(&doc)["answered"], false, "{doc}");

    // VTI-EVT-293: a form whose event has not ended is waiting, and takes no answer.
    let later = meeting(&tv, &host, "event", true).await;
    let waiting = form_id(&tv, &host, &later, "identified").await;
    // Bob checked in to nothing there: he cannot see it. The host sees it waiting.
    let (_, doc) = call(&tv, &host, &uri("show"), json!({ "formId": waiting })).await;
    assert_eq!(payload(&doc)["forms"][0]["state"], "waiting", "{doc}");
    // Ada is checked in to the later event while it runs; its form still waits for its end.
    let reg = going(&tv, &ada, &later).await;
    start_ago(&tv, &later, 30).await;
    check_in(&tv, &host, &later, &reg).await;
    let doc = answer_as(
        &tv,
        &ada,
        json!({ "formId": waiting, "answers": { "overall": 2 } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), FB_ANSWER_ERR_FORM_NOT_OPEN, "{doc}");

    // VTI-EVT-295: an `anonymous` form is never answered by name. One stored directly: this
    // build may run no predicate credential system to make one.
    let mut anon = fb::get(&tv.state.events_ks, &form).await.unwrap().unwrap();
    anon.form_id = "fbk_AnonymousFormStoredHere0".into();
    anon.mode = fb::Mode::Anonymous;
    fb::put(&tv.state.events_ks, &anon).await.unwrap();
    let doc = answer_as(
        &tv,
        &ada,
        json!({ "formId": anon.form_id, "answers": { "overall": 2 } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), FB_ANSWER_ERR_ANONYMOUS_FORM, "{doc}");
}

// ─── VTI-EVT-297, 298 ────────────────────────────────────────────────────

/// VTI-EVT-297, 298, 299: results to hosts alone; under `hostsOnly` only once closed, text
/// answers without respondents and out of arrival order; closing withdraws the form's
/// notifications; the counts outlive the answers.
#[tokio::test]
async fn vti_evt_297_results_close_and_retention() {
    let tv = community().await;
    let host = admin(&tv).await;
    let ada = member(&tv).await;
    let bob = member(&tv).await;
    let id = ended_event(&tv, &host, &[&ada, &bob]).await;
    let form = form_id(&tv, &host, &id, "hostsOnly").await;
    for (who, n, best) in [(&ada, 5, "the talks"), (&bob, 3, "the pizza")] {
        let (status, doc) = call(
            &tv,
            who,
            &uri("answer"),
            json!({ "formId": form, "answers": { "overall": n, "best": best, "again": true } }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
    }

    // A respondent is no host.
    let (_, doc) = call(&tv, &ada, &uri("results"), json!({ "formId": form })).await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    let (_, doc) = call(&tv, &host, &uri("results"), json!({ "formId": form })).await;
    assert_eq!(
        tt_error_code(&doc),
        FB_RESULTS_ERR_RESULTS_WITHHELD,
        "{doc}"
    );

    let (_, doc) = call(&tv, &ada, &uri("close"), json!({ "formId": form })).await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    events_off(&tv).await;
    let (_, doc) = call(&tv, &host, &uri("close"), json!({ "formId": form })).await;
    assert_eq!(tt_error_code(&doc), FB_CLOSE_ERR_EVENTS_OFF, "{doc}");
    let (_, doc) = call(&tv, &host, &uri("results"), json!({ "formId": form })).await;
    assert_eq!(tt_error_code(&doc), FB_RESULTS_ERR_EVENTS_OFF, "{doc}");
    events_on(&tv).await;
    let (status, doc) = call(&tv, &host, &uri("close"), json!({ "formId": form })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["form"]["state"], "closed", "{doc}");
    let (_, doc) = call(&tv, &host, &uri("close"), json!({ "formId": form })).await;
    assert_eq!(tt_error_code(&doc), FB_CLOSE_ERR_ALREADY_CLOSED, "{doc}");

    let (status, doc) = call(&tv, &host, &uri("results"), json!({ "formId": form })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let r = &payload(&doc)["results"];
    assert_eq!(r["answers"], 2, "{doc}");
    assert_eq!(r["respondents"], 2, "{doc}");
    assert_eq!(r["questions"][0]["counts"]["5"], 1, "{doc}");
    assert_eq!(r["questions"][1]["counts"]["true"], 2, "{doc}");
    let texts = r["questions"][2]["texts"].as_array().unwrap();
    assert_eq!(texts.len(), 2, "{doc}");
    for t in texts {
        assert!(
            t.get("respondent").is_none(),
            "hostsOnly names nobody: {doc}"
        );
    }

    // VTI-EVT-298: past the retention period the answers go, the counts stay.
    let mut stored = fb::get(&tv.state.events_ks, &form).await.unwrap().unwrap();
    stored.closed_at = Some(SystemTime::now() - clock::days(400));
    fb::put(&tv.state.events_ks, &stored).await.unwrap();
    assert_eq!(fb::sweep(&tv.state, 90).await.unwrap(), 1);
    assert!(
        fb::answers_of(&tv.state.events_ks, &form)
            .await
            .unwrap()
            .is_empty()
    );
    let (_, doc) = call(&tv, &host, &uri("results"), json!({ "formId": form })).await;
    let r = &payload(&doc)["results"];
    assert_eq!(r["answersDeleted"], true, "{doc}");
    assert_eq!(r["questions"][0]["counts"]["3"], 1, "{doc}");
    assert!(r["questions"][2].get("texts").is_none(), "{doc}");
}

/// VTI-EVT-292: an `identified` form's results name each text answer's respondent, by entry
/// for a member, in the order the answers came.
#[tokio::test]
async fn vti_evt_292_identified_results_name_respondents() {
    let tv = community().await;
    let host = admin(&tv).await;
    let ada = member(&tv).await;
    let id = ended_event(&tv, &host, &[&ada]).await;
    let form = form_id(&tv, &host, &id, "identified").await;
    let (status, doc) = call(
        &tv,
        &ada,
        &uri("answer"),
        json!({ "formId": form, "answers": { "overall": 4, "best": "all of it" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    // `identified`: shown while open.
    let (status, doc) = call(&tv, &host, &uri("results"), json!({ "formId": form })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let entry = crate::community_events_meetings::entry_of(&tv, &ada).await;
    assert_eq!(
        payload(&doc)["results"]["questions"][2]["texts"][0]["respondent"]["entryId"],
        entry.as_str(),
        "{doc}"
    );
}

/// VTI-EVT-293, VTI-NTF-076: opening a form records an `eventFeedback` notification for each
/// respondent; answering lapses it, and closing withdraws one never queued by dropping it.
#[tokio::test]
async fn vti_ntf_076_feedback_notifications_follow_the_form() {
    let tv = community().await;
    let host = admin(&tv).await;
    let ada = member(&tv).await;
    let bob = member(&tv).await;
    let id = ended_event(&tv, &host, &[&ada, &bob]).await;
    let form = form_id(&tv, &host, &id, "hostsOnly").await;
    let notes = |tv: &TestVtc| {
        let ks = tv.state.events_ks.clone();
        let prefix = format!("fbnote:{form}:");
        async move { ks.prefix_iter_raw(prefix.into_bytes()).await.unwrap().len() }
    };
    assert_eq!(notes(&tv).await, 2, "one per respondent");
    let (status, doc) = call(
        &tv,
        &ada,
        &uri("answer"),
        json!({ "formId": form, "answers": { "overall": 4 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(notes(&tv).await, 1, "Ada's lapsed");
    let (status, _) = call(&tv, &host, &uri("close"), json!({ "formId": form })).await;
    assert_eq!(status, StatusCode::OK);
    // Never queued in this harness: the withdrawal is dropped, nothing having been told.
    fb::settle(&tv.state).await.unwrap();
    assert_eq!(notes(&tv).await, 0);
    let _ = ce::get_event(&tv.state.events_ks, &id).await.unwrap();
}

/// VTI-EVT-023: every feedback task answers its declared `notFound` for a form nobody may see.
#[tokio::test]
async fn every_feedback_task_answers_its_declared_not_found() {
    let tv = community().await;
    let host = admin(&tv).await;
    const FORM: &str = "fbk_NoSuchFormHere0000000";
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "create",
            json!({ "eventId": "evt_NoSuchEventHere00000", "questions": questions() }),
            f::create::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "show",
            json!({ "formId": FORM }),
            f::show::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "answer",
            json!({ "formId": FORM, "answers": { "overall": 1 } }),
            f::answer::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "close",
            json!({ "formId": FORM }),
            f::close::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "results",
            json!({ "formId": FORM }),
            f::results::v0_1::error_codes::NOT_FOUND.code,
        ),
    ];
    for (task, body, code) in cases {
        let (_, doc) = call(&tv, &host, &uri(task), body).await;
        assert_eq!(tt_error_code(&doc), code, "{task}: {doc}");
    }
}
