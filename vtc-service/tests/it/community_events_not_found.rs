//! Every events task answers its declared `notFound` for an identifier nothing the signer may
//! see carries (VTI-EVT-023): an event, calendar, registration, poll, occurrence or attachment
//! that does not exist answers exactly as one the signer is not entitled to see, and by the
//! code the task's own specification declares (`vtc/events/<task>:notFound`) rather than a
//! generic `taskFailed`.
//!
//! The error-code census names this test for each of those codes (`show`'s is driven with
//! its other refusals in `community_events.rs`).

use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_service::clock;

use crate::common::signed::{admin, call};
use crate::community_events_meetings::{community, member};

use vti_specs::vtc::events as e;

const SPEC: &str = "https://trusttasks.org/spec/vtc/events/";

const EVT: &str = "evt_NoSuchEventAnywhere0001";
const CAL: &str = "cal_NoSuchCalendarAnywhere01";
const POLL: &str = "pol_NoSuchPollAnywhere00001";
const REG: &str = "reg_NoSuchRegistration00001";
const ATT: &str = "att_NoSuchAttachment000001";
const DIR: &str = "dir_NoSuchDirectoryEntry0001";
const LNK: &str = "lnk_NoSuchLinkAnywhere00001";
const INV: &str = "inv_NoSuchInvitation000001";
const DIGEST: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn when_in(days: i64) -> Value {
    let start = clock::local_secs(clock::shift_days(SystemTime::now(), days));
    json!({ "start": start.to_string(), "timeZone": "Etc/UTC", "duration": "PT1H" })
}

fn local_in(days: i64) -> String {
    format!(
        "{}T19:00:00",
        clock::date(clock::shift_days(SystemTime::now(), days))
    )
}

fn template() -> Value {
    json!({
        "questions": [{ "key": "carried", "type": "choice", "text": "Carry the motion?",
            "options": [{ "key": "yes", "label": "Yes" }, { "key": "no", "label": "No" }],
            "minSelections": 1, "maxSelections": 1, "optional": false }],
        "secrecy": "open", "revote": "replace",
        "board": { "visibility": "public", "auditors": [] },
        "ballotBox": "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG",
        "allowEarlyClose": true, "resultsBeforeClose": false, "textReleaseThreshold": 10
    })
}

/// Who signs: an administrator for the hosts' and calendar-runners' tasks, a member for a
/// member's own act.
#[derive(Clone, Copy)]
enum By {
    Admin,
    Member,
}

#[tokio::test]
async fn vti_evt_023_every_events_task_answers_its_declared_not_found() {
    let tv = community().await;
    let adm = admin(&tv).await;
    let mem = member(&tv).await;

    let cases: Vec<(&str, By, Value, &str)> = vec![
        (
            "access/show/0.2",
            By::Member,
            json!({ "eventId": EVT }),
            e::access::show::v0_2::error_codes::NOT_FOUND.code,
        ),
        (
            "announcements/list/0.1",
            By::Member,
            json!({ "eventId": EVT }),
            e::announcements::list::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "announcements/send/0.1",
            By::Admin,
            json!({ "eventId": EVT, "text": "Doors at seven." }),
            e::announcements::send::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "attachments/add/0.1",
            By::Admin,
            json!({ "eventId": EVT, "kind": "material",
                "material": { "name": "Slides", "url": "https://example.org/slides" } }),
            e::attachments::add::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "attachments/enter/0.1",
            By::Member,
            json!({ "eventId": EVT, "attachmentId": ATT, "disclosureDigest": DIGEST }),
            e::attachments::enter::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "attachments/leave/0.1",
            By::Member,
            json!({ "eventId": EVT, "attachmentId": ATT }),
            e::attachments::leave::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "attachments/list/0.1",
            By::Member,
            json!({ "eventId": EVT }),
            e::attachments::list::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "calendars/update/0.2",
            By::Admin,
            json!({ "calendarId": CAL, "name": "Workshop nights" }),
            e::calendars::update::v0_2::error_codes::NOT_FOUND.code,
        ),
        (
            "create/0.4",
            By::Admin,
            json!({ "calendarId": CAL, "title": "Soldering night", "when": when_in(7) }),
            e::create::v0_4::error_codes::NOT_FOUND.code,
        ),
        (
            "hosts/appoint/0.1",
            By::Admin,
            json!({ "eventId": EVT, "entryId": DIR }),
            e::hosts::appoint::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "hosts/list/0.1",
            By::Admin,
            json!({ "eventId": EVT }),
            e::hosts::list::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "hosts/remove/0.1",
            By::Admin,
            json!({ "eventId": EVT, "entryId": DIR }),
            e::hosts::remove::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "invitations/links/create/0.2",
            By::Admin,
            json!({ "eventId": EVT, "maxRedemptions": 5,
                "expiresAt": clock::rfc3339_offset(SystemTime::now() + clock::days(3)) }),
            e::invitations::links::create::v0_2::error_codes::NOT_FOUND.code,
        ),
        (
            "invitations/links/revoke/0.1",
            By::Admin,
            json!({ "eventId": EVT, "linkId": LNK }),
            e::invitations::links::revoke::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "invitations/list/0.1",
            By::Admin,
            json!({ "eventId": EVT }),
            e::invitations::list::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "invitations/respond/0.1",
            By::Member,
            json!({ "eventId": EVT, "answer": "going" }),
            e::invitations::respond::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "invitations/revoke/0.1",
            By::Admin,
            json!({ "eventId": EVT, "invitationId": INV }),
            e::invitations::revoke::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "invitations/send/0.1",
            By::Admin,
            json!({ "eventId": EVT, "entryIds": [DIR] }),
            e::invitations::send::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "meeting/actions/add/0.1",
            By::Admin,
            json!({ "eventId": EVT, "title": "Order solder", "assignee": DIR }),
            e::meeting::actions::add::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "meeting/actions/list/0.1",
            By::Admin,
            json!({ "eventId": EVT }),
            e::meeting::actions::list::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "meeting/agenda/update/0.1",
            By::Admin,
            json!({ "eventId": EVT, "agenda": [] }),
            e::meeting::agenda::update::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "meeting/minutes/approve/0.1",
            By::Admin,
            json!({ "eventId": EVT }),
            e::meeting::minutes::approve::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "meeting/minutes/record/0.1",
            By::Admin,
            json!({ "eventId": EVT, "text": "Opened at seven." }),
            e::meeting::minutes::record::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "meeting/motions/open/0.1",
            By::Admin,
            json!({ "eventId": EVT, "title": "Adopt the budget", "template": template() }),
            e::meeting::motions::open::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "meeting/quorum/set/0.1",
            By::Admin,
            json!({ "eventId": EVT, "quorumRule": null }),
            e::meeting::quorum::set::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "meeting/quorum/show/0.1",
            By::Admin,
            json!({ "eventId": EVT }),
            e::meeting::quorum::show::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "meeting/roles/appoint/0.1",
            By::Admin,
            json!({ "eventId": EVT, "role": "chair", "entryId": DIR }),
            e::meeting::roles::appoint::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "meeting/roles/remove/0.1",
            By::Admin,
            json!({ "eventId": EVT, "role": "chair" }),
            e::meeting::roles::remove::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "meeting/show/0.1",
            By::Admin,
            json!({ "eventId": EVT }),
            e::meeting::show::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "occurrences/update/0.1",
            By::Admin,
            json!({ "eventId": EVT, "occurrence": local_in(7), "cancelled": true }),
            e::occurrences::update::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "optouts/set/0.1",
            By::Member,
            json!({ "scope": "event", "eventId": EVT, "optedOut": true }),
            e::optouts::set::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "polls/answer/0.2",
            By::Member,
            json!({ "pollId": POLL, "answers": { "sat-5": "yes" } }),
            e::polls::answer::v0_2::error_codes::NOT_FOUND.code,
        ),
        (
            "polls/close/0.1",
            By::Admin,
            json!({ "pollId": POLL }),
            e::polls::close::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "polls/create/0.1",
            By::Admin,
            json!({ "calendarId": CAL, "title": "When shall we meet?", "voters": "visible",
                "slots": [{ "slotId": "sat-5", "when": when_in(7) },
                          { "slotId": "sun-6", "when": when_in(8) }] }),
            e::polls::create::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "polls/show/0.2",
            By::Admin,
            json!({ "pollId": POLL }),
            e::polls::show::v0_2::error_codes::NOT_FOUND.code,
        ),
        (
            "publication/set/0.1",
            By::Admin,
            json!({ "eventId": EVT, "public": true }),
            e::publication::set::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "registrations/decide/0.3",
            By::Admin,
            json!({ "registrationId": REG, "decision": "approve" }),
            e::registrations::decide::v0_3::error_codes::NOT_FOUND.code,
        ),
        (
            "registrations/list/0.4",
            By::Admin,
            json!({ "eventId": EVT }),
            e::registrations::list::v0_4::error_codes::NOT_FOUND.code,
        ),
        (
            "registrations/register/0.3",
            By::Member,
            json!({ "eventId": EVT, "status": "going" }),
            e::registrations::register::v0_3::error_codes::NOT_FOUND.code,
        ),
        (
            "registrations/remove/0.3",
            By::Admin,
            json!({ "registrationId": REG }),
            e::registrations::remove::v0_3::error_codes::NOT_FOUND.code,
        ),
        (
            "registrations/withdraw/0.3",
            By::Member,
            json!({ "eventId": EVT }),
            e::registrations::withdraw::v0_3::error_codes::NOT_FOUND.code,
        ),
        (
            "report/0.1",
            By::Member,
            json!({ "eventId": EVT, "reason": "spam" }),
            e::report::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "series/split/0.1",
            By::Admin,
            json!({ "eventId": EVT, "from": local_in(14) }),
            e::series::split::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "update/0.4",
            By::Admin,
            json!({ "eventId": EVT, "title": "Soldering night, again" }),
            e::update::v0_4::error_codes::NOT_FOUND.code,
        ),
    ];

    let mut wrong = Vec::new();
    for (task, by, body, code) in cases {
        let signer = match by {
            By::Admin => &adm,
            By::Member => &mem,
        };
        let (_, doc) = call(&tv, signer, &format!("{SPEC}{task}"), body).await;
        if tt_error_code(&doc) != code {
            wrong.push(format!("{task}: wanted {code}, got {doc}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
