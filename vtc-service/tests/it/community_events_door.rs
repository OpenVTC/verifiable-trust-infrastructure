//! Community events, phase 4 (`vtc/events/*`, VTI-EVT-140 – 186): an event's own identity,
//! guests, the door (challenges and check-in), tickets and attendance.
//!
//! The community's VTA is a stand-in, as in `groups.rs`: it mints a `did:key` identity and
//! answers `keys/sign-document` with the document it was given and a proof. Every declared
//! refusal of the phase-4 tasks is driven here and asserted by its code (the error-code census
//! names these tests).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;
use std::time::SystemTime;
use vtc_service::clock;

use async_trait::async_trait;
use axum::http::StatusCode;
use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vtc_service::acl::VtcRole;
use vtc_service::community_events as ce;
use vtc_service::config::GroupsConfig;
use vtc_service::rooms::vta_storage::{PeerError, VtaChannel};
use vtc_service::test_support::{TEST_VTC_DID, TestVtc};
use vti_rooms_dtg::test_support::Party;

use crate::common::signed::{admin, call, party_with_role, payload};

use vti_specs::vtc::events as e;

const CREATE_ERR_BADGE_NOT_FOUND: &str = e::create::v0_4::error_codes::BADGE_NOT_FOUND.code;
const CREATE_ERR_NO_KEY_HOLDER: &str = e::create::v0_4::error_codes::NO_KEY_HOLDER.code;
const CREATE_ERR_KEY_HOLDER_UNAVAILABLE: &str =
    e::create::v0_4::error_codes::KEY_HOLDER_UNAVAILABLE.code;
const UPDATE_ERR_BADGE_NOT_FOUND: &str = e::update::v0_4::error_codes::BADGE_NOT_FOUND.code;
const LINKS_CREATE_ERR_GUESTS_NOT_ADMITTED: &str =
    e::invitations::links::create::v0_2::error_codes::GUESTS_NOT_ADMITTED.code;
const CHALLENGE_ERR_NOT_PUBLISHED: &str =
    e::checkin::challenge::v0_2::error_codes::NOT_PUBLISHED.code;
const CHALLENGE_ERR_EVENT_CANCELLED: &str =
    e::checkin::challenge::v0_2::error_codes::EVENT_CANCELLED.code;
const CHALLENGE_ERR_EVENT_ENDED: &str = e::checkin::challenge::v0_2::error_codes::EVENT_ENDED.code;
const CHECKIN_ERR_ALREADY_CHECKED_IN: &str =
    e::checkin::record::v0_2::error_codes::ALREADY_CHECKED_IN.code;
const CHECKIN_ERR_CHALLENGE_INVALID: &str =
    e::checkin::record::v0_2::error_codes::CHALLENGE_INVALID.code;
const CHECKIN_ERR_EVENT_CANCELLED: &str =
    e::checkin::record::v0_2::error_codes::EVENT_CANCELLED.code;
const CHECKIN_ERR_NOT_DURING_EVENT: &str =
    e::checkin::record::v0_2::error_codes::NOT_DURING_EVENT.code;
const CHECKIN_ERR_NOT_GOING: &str = e::checkin::record::v0_2::error_codes::NOT_GOING.code;
const CHECKIN_ERR_SELF_NOT_ALLOWED: &str =
    e::checkin::record::v0_2::error_codes::SELF_CHECK_IN_NOT_ALLOWED.code;
const TICKETS_ERR_NO_TICKETS: &str = e::tickets::show::v0_1::error_codes::NO_TICKETS.code;
const TICKETS_ERR_NOT_GOING: &str = e::tickets::show::v0_1::error_codes::NOT_GOING.code;
const ATTENDANCE_ERR_RANGE_INVALID: &str =
    e::attendance::show::v0_1::error_codes::RANGE_INVALID.code;
const GUEST_ERR_ALREADY_MEMBER: &str = e::guests::register::v0_1::error_codes::ALREADY_MEMBER.code;
const GUEST_ERR_ANSWERS_INVALID: &str =
    e::guests::register::v0_1::error_codes::ANSWERS_INVALID.code;
const GUEST_ERR_CODE_OF_CONDUCT_REQUIRED: &str =
    e::guests::register::v0_1::error_codes::CODE_OF_CONDUCT_REQUIRED.code;
const GUEST_ERR_EVENT_CANCELLED: &str =
    e::guests::register::v0_1::error_codes::EVENT_CANCELLED.code;
const GUEST_ERR_FULL: &str = e::guests::register::v0_1::error_codes::FULL.code;
const GUEST_ERR_GUESTS_NOT_ADMITTED: &str =
    e::guests::register::v0_1::error_codes::GUESTS_NOT_ADMITTED.code;
const GUEST_ERR_HOST_DECIDED: &str = e::guests::register::v0_1::error_codes::HOST_DECIDED.code;
const GUEST_ERR_MAYBE_NOT_ACCEPTED: &str =
    e::guests::register::v0_1::error_codes::MAYBE_NOT_ACCEPTED.code;
const GUEST_ERR_NOT_OPEN: &str = e::guests::register::v0_1::error_codes::NOT_OPEN.code;
const GUEST_ERR_TOO_MANY_GUESTS: &str =
    e::guests::register::v0_1::error_codes::TOO_MANY_GUESTS.code;
const GUEST_ERR_WINDOW_CLOSED: &str = e::guests::register::v0_1::error_codes::WINDOW_CLOSED.code;
const GUEST_WITHDRAW_ERR_NOT_REGISTERED: &str =
    e::guests::withdraw::v0_1::error_codes::NOT_REGISTERED.code;

const SPEC: &str = "https://trusttasks.org/spec/";
const GROUP: &str = "grp_EngineeringGroup0001";
const COC_SHA: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const MINT: &str = "https://trusttasks.org/spec/vta/webvh/dids/create/1.2";
const SIGN_DOCUMENT: &str = "https://trusttasks.org/spec/keys/sign-document/0.1";

/// The served version of each task this file sends.
fn uri(task: &str) -> String {
    let v = match task {
        "show" | "list" => "0.5",
        "create" | "update" | "publish" | "cancel" | "registrations/list" => "0.4",
        "registrations/register"
        | "registrations/withdraw"
        | "registrations/decide"
        | "registrations/remove"
        | "mine/list" => "0.3",
        "calendars/create"
        | "invitations/links/create"
        | "checkin/challenge"
        | "checkin/record"
        | "checkin/list"
        | "access/show" => "0.2",
        _ => "0.1",
    };
    format!("{SPEC}vtc/events/{task}/{v}")
}

fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn stamp(t: SystemTime) -> String {
    clock::secs(t)
}

/// A `when` starting `days` from now, an hour long, in UTC.
fn when_in(days: i64) -> Value {
    let start = clock::local_secs(clock::shift_days(SystemTime::now(), days));
    json!({ "start": start.to_string(), "timeZone": "Etc/UTC", "duration": "PT1H" })
}

// ─── the community's VTA, standing in ───────────────────────────────────

#[derive(Clone)]
enum Script {
    Silent,
    /// No answer to any request of the type until cleared.
    Down,
    Refuse(&'static str),
    /// An answer of the wrong type: this one request's trouble, not an outage.
    Garble,
}

#[derive(Default)]
struct VtaState {
    calls: Vec<(String, Value)>,
    scripted: HashMap<String, Script>,
}

#[derive(Clone, Default)]
struct FakeVta(Arc<Mutex<VtaState>>);

impl FakeVta {
    fn script(&self, type_uri: &str, s: Script) {
        self.0
            .lock()
            .unwrap()
            .scripted
            .insert(type_uri.to_string(), s);
    }

    fn clear(&self, type_uri: &str) {
        self.0.lock().unwrap().scripted.remove(type_uri);
    }

    fn calls_of(&self, type_uri: &str) -> Vec<Value> {
        self.0
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|(t, _)| t == type_uri)
            .map(|(_, p)| p.clone())
            .collect()
    }
}

fn reply(type_uri: &str, payload: Value) -> TrustTask<Value> {
    serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "threadId": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "issuer": "did:example:community-vta",
        "recipient": TEST_VTC_DID,
        "issuedAt": clock::rfc3339_offset(SystemTime::now()),
        "payload": payload,
    }))
    .unwrap()
}

#[async_trait]
impl VtaChannel for FakeVta {
    async fn exchange(
        &self,
        type_uri: &str,
        payload: &Value,
        _timeout: StdDuration,
    ) -> Result<TrustTask<Value>, PeerError> {
        let scripted = {
            let mut st = self.0.lock().unwrap();
            st.calls.push((type_uri.to_string(), payload.clone()));
            match st.scripted.get(type_uri) {
                Some(Script::Down) => Some(Script::Down),
                _ => st.scripted.remove(type_uri),
            }
        };
        match scripted {
            Some(Script::Silent | Script::Down) => {
                return Err(PeerError::Transient("no answer within the timeout".into()));
            }
            Some(Script::Garble) => {
                return Ok(reply(&format!("{MINT}#response"), json!({})));
            }
            Some(Script::Refuse(code)) => {
                return Ok(reply(
                    "https://trusttasks.org/spec/trust-task-error/0.5",
                    json!({ "code": code, "message": "refused by the stand-in" }),
                ));
            }
            None => {}
        }
        let answer = match type_uri {
            MINT => {
                let did = Party::new().did;
                json!({
                    "did": did,
                    "contextId": payload["contextId"],
                    "scid": "QmScid",
                    "portable": true,
                    "signingKeyId": format!("{did}#key-1"),
                    "kaKeyId": format!("{did}#key-2"),
                    "preRotationKeyCount": 0,
                    "createdAt": clock::rfc3339_offset(SystemTime::now()),
                    "serverId": payload["serverId"],
                })
            }
            SIGN_DOCUMENT => {
                let mut document = payload["document"].clone();
                document["proof"] = json!({
                    "type": "DataIntegrityProof",
                    "cryptosuite": "eddsa-jcs-2022",
                    "verificationMethod": payload["keyId"],
                    "proofPurpose": "assertionMethod",
                    "created": clock::rfc3339_offset(SystemTime::now()),
                    "proofValue": "z3a4b5c6d7e8f9",
                });
                json!({
                    "proof": document["proof"].clone(),
                    "document": document,
                    "keyId": payload["keyId"],
                    "signerDid": payload["document"]["issuer"],
                })
            }
            other => panic!("the stand-in serves no {other}"),
        };
        Ok(reply(&format!("{type_uri}#response"), answer))
    }
}

// ─── fixtures ────────────────────────────────────────────────────────────

/// A community with events, optionally a VTA holding identities' keys.
async fn community_with(vta: Option<&FakeVta>) -> TestVtc {
    let mut builder = TestVtc::builder()
        .vtc_did(TEST_VTC_DID)
        .with_public_url("https://vtc.example.com")
        .with_signers(true)
        .with_audit(true)
        .with_groups(GroupsConfig {
            context: Some("vtc".into()),
            webvh_server: Some("hosting".into()),
            ..Default::default()
        });
    if let Some(v) = vta {
        builder = builder.with_community_key_holder(Arc::new(v.clone()));
    }
    let tv = builder.build().await;
    vtc_service::status_list::ensure_initial(
        &tv.state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        "https://vtc.example.com/v1/status-lists/revocation".to_string(),
    )
    .await
    .unwrap();
    vtc_service::policy::default::install_defaults(
        &tv.state.policies_ks,
        &tv.state.active_policies_ks,
    )
    .await
    .unwrap();
    tv
}

async fn community() -> TestVtc {
    community_with(None).await
}

async fn entry_of(tv: &TestVtc, who: &Party) -> String {
    vtc_service::directory::cards::ensure(
        tv.state.directory.ks(),
        &who.did,
        &vtc_service::directory::model::Settings::default(),
        None,
    )
    .await
    .unwrap()
    .entry_id
}

/// An active member with a directory card.
async fn member(tv: &TestVtc) -> Party {
    let m = party_with_role(tv, VtcRole::Member, &[]).await;
    vtc_service::members::store_member(
        &tv.state.members_ks,
        &vtc_service::members::Member::fresh(m.did.clone()),
    )
    .await
    .unwrap();
    entry_of(tv, &m).await;
    m
}

/// A static group `GROUP` with `who` as its member.
async fn group_with(tv: &TestVtc, who: &[&Party]) {
    let ks = tv.state.directory.ks();
    let now = SystemTime::now();
    let g: vtc_service::groups::Group = serde_json::from_value(json!({
        "groupId": GROUP,
        "groupDid": Party::new().did,
        "signingKeyId": "k",
        "name": "Engineering",
        "joinPolicy": "closed",
        "visibility": "members",
        "showMembers": "members",
        "issuesCredentials": false,
        "createdAt": vtc_service::clock::rfc3339(now),
        "updatedAt": vtc_service::clock::rfc3339(now),
    }))
    .unwrap();
    vtc_service::groups::put(ks, &g).await.unwrap();
    for p in who {
        let entry = entry_of(tv, p).await;
        vtc_service::groups::put_membership(
            ks,
            &vtc_service::groups::Membership {
                group_id: GROUP.into(),
                entry_id: entry,
                source: "added".into(),
                since: now,
                state: "active".into(),
                credential_id: None,
                credential_valid_until: None,
            },
        )
        .await
        .unwrap();
    }
}

async fn create(tv: &TestVtc, who: &Party, body: Value) -> String {
    let (status, doc) = call(tv, who, &uri("create"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["event"]["eventId"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn published(tv: &TestVtc, who: &Party, body: Value) -> String {
    let id = create(tv, who, body).await;
    let (status, doc) = call(tv, who, &uri("publish"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    id
}

async fn cancel(tv: &TestVtc, who: &Party, id: &str) {
    let (status, doc) = call(tv, who, &uri("cancel"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// Register `who`, going; the registration's identifier.
async fn going(tv: &TestVtc, who: &Party, id: &str) -> String {
    let (status, doc) = call(
        tv,
        who,
        &uri("registrations/register"),
        json!({ "eventId": id, "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["registration"]["registrationId"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Move a stored event so it began `minutes_ago` and runs an hour, as time passing would.
async fn start_ago(tv: &TestVtc, id: &str, minutes_ago: i64) {
    let ks = &tv.state.events_ks;
    let mut ev = ce::get_event(ks, id).await.unwrap().unwrap();
    let start = clock::local_secs(SystemTime::now() - clock::minutes(minutes_ago));
    ev.when = serde_json::from_value(
        json!({ "start": start.to_string(), "timeZone": "Etc/UTC", "duration": "PT1H" }),
    )
    .unwrap();
    ce::put_event(ks, &ev).await.unwrap();
}

async fn event_count(tv: &TestVtc) -> usize {
    ce::events(&tv.state.events_ks).await.unwrap().len()
}

// ─── identity (VTI-EVT-140 – 145) ────────────────────────────────────────

/// VTI-EVT-141, 142: an event's identity is minted from `vtc-event` and authorised by the
/// community before the event is stored; cancelling revokes the authority.
#[tokio::test]
async fn vti_evt_141_an_event_identity_is_minted_before_it_is_stored() {
    let vta = FakeVta::default();
    let tv = community_with(Some(&vta)).await;
    let chair = admin(&tv).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Hack night", "when": when_in(7), "identity": true }),
    )
    .await;
    let mint = vta.calls_of(MINT);
    assert_eq!(mint.len(), 1);
    assert_eq!(mint[0]["template"], "vtc-event");
    let signed = vta.calls_of(SIGN_DOCUMENT);
    assert_eq!(signed.len(), 1);
    let vac = &signed[0]["document"];
    assert_eq!(vac["issuer"], TEST_VTC_DID);
    assert!(vac["credentialStatus"].is_object(), "{vac}");
    assert!(
        vac.to_string().contains("issue-tickets"),
        "the authority grants issuing tickets: {vac}"
    );

    let (_, doc) = call(&tv, &chair, &uri("show"), json!({ "eventId": id })).await;
    let did = payload(&doc)["event"]["identity"]["did"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(vac["credentialSubject"]["id"], did.as_str());
    assert!(
        payload(&doc)["event"]["identity"]["authorityValidUntil"].is_string(),
        "a host sees the authority's expiry: {doc}"
    );
    // A member sees the identity, never its authority's expiry.
    let alice = member(&tv).await;
    let (_, doc) = call(&tv, &alice, &uri("show"), json!({ "eventId": id })).await;
    assert_eq!(payload(&doc)["event"]["identity"]["did"], did.as_str());
    assert!(
        payload(&doc)["event"]["identity"]
            .get("authorityValidUntil")
            .is_none()
    );

    cancel(&tv, &chair, &id).await;
    let ev = ce::get_event(&tv.state.events_ks, &id)
        .await
        .unwrap()
        .unwrap();
    assert!(ev.identity.unwrap().revoked_at.is_some(), "cancel revokes");
}

/// VTI-EVT-141: Remote first — no key holder, an unanswered mint, or a refused authority store
/// nothing.
#[tokio::test]
async fn vti_evt_141_an_identity_that_cannot_be_made_stores_nothing() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("create"),
        json!({ "title": "Hack night", "when": when_in(7), "identity": true }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_NO_KEY_HOLDER, "{doc}");
    assert_eq!(event_count(&tv).await, 0);

    let vta = FakeVta::default();
    let tv = community_with(Some(&vta)).await;
    let chair = admin(&tv).await;
    vta.script(MINT, Script::Silent);
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("create"),
        json!({ "title": "Hack night", "when": when_in(7), "identity": true }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CREATE_ERR_KEY_HOLDER_UNAVAILABLE,
        "{doc}"
    );
    assert_eq!(event_count(&tv).await, 0);

    // Minted, but the authority refused: the DID it minted is named, nothing kept.
    vta.script(SIGN_DOCUMENT, Script::Refuse("forbidden"));
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("create"),
        json!({ "title": "Hack night", "when": when_in(7), "identity": true }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CREATE_ERR_KEY_HOLDER_UNAVAILABLE,
        "{doc}"
    );
    assert_eq!(event_count(&tv).await, 0);

    // Without an identity, no VTA is asked.
    let before = vta.calls_of(MINT).len();
    create(&tv, &chair, json!({ "title": "Plain", "when": when_in(7) })).await;
    assert_eq!(vta.calls_of(MINT).len(), before);
}

/// VTI-EVT-186: an attendance badge names an active community badge.
#[tokio::test]
async fn vti_evt_186_the_attendance_badge_is_a_community_badge() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("create"),
        json!({ "title": "Meetup", "when": when_in(7), "attendanceBadge": "bdg_NoSuchBadge00000001" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_BADGE_NOT_FOUND, "{doc}");
    let id = create(
        &tv,
        &chair,
        json!({ "title": "Meetup", "when": when_in(7) }),
    )
    .await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("update"),
        json!({ "eventId": id, "attendanceBadge": "bdg_NoSuchBadge00000001" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), UPDATE_ERR_BADGE_NOT_FOUND, "{doc}");
}

// ─── the door (VTI-EVT-160 – 166) ────────────────────────────────────────

/// VTI-EVT-160, 161: a door challenge is issued by door staff for a published event that has
/// not ended.
#[tokio::test]
async fn vti_evt_161_door_challenges() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let draft = create(&tv, &chair, json!({ "title": "Draft", "when": when_in(7) })).await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/challenge"),
        json!({ "eventId": draft }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CHALLENGE_ERR_NOT_PUBLISHED, "{doc}");

    let off = published(&tv, &chair, json!({ "title": "Off", "when": when_in(7) })).await;
    cancel(&tv, &chair, &off).await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/challenge"),
        json!({ "eventId": off }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CHALLENGE_ERR_EVENT_CANCELLED, "{doc}");

    let past = published(&tv, &chair, json!({ "title": "Past", "when": when_in(7) })).await;
    start_ago(&tv, &past, 24 * 60).await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/challenge"),
        json!({ "eventId": past }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CHALLENGE_ERR_EVENT_ENDED, "{doc}");

    let id = published(&tv, &chair, json!({ "title": "On", "when": when_in(7) })).await;
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("checkin/challenge"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let challenge = payload(&doc)["challenge"].as_str().unwrap();
    assert!(challenge.len() >= 22, "{challenge}");
    assert!(payload(&doc)["expiresAt"].is_string());
    // Only door staff: a member is answered as if there were no such event.
    let (status, _) = call(
        &tv,
        &alice,
        &uri("checkin/challenge"),
        json!({ "eventId": id }),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
}

/// VTI-EVT-162, 163, 165: check-in over a door challenge and by door staff, once, for a
/// registrant who is going; the check-in list is door staff's.
#[tokio::test]
async fn vti_evt_162_check_in_over_a_challenge_and_by_staff() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let bob = member(&tv).await;
    let carol = member(&tv).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Build night", "when": when_in(7) }),
    )
    .await;
    going(&tv, &alice, &id).await;
    let carol_reg = going(&tv, &carol, &id).await;

    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/challenge"),
        json!({ "eventId": id }),
    )
    .await;
    let challenge = payload(&doc)["challenge"].as_str().unwrap().to_string();

    // A challenge never issued, and one issued and past its time: one refusal.
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("checkin/record"),
        json!({ "eventId": id, "challenge": "AAAAAAAAAAAAAAAAAAAAAA" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CHECKIN_ERR_CHALLENGE_INVALID, "{doc}");
    let (stale, _) = ce::door::issue_challenge(
        &tv.state.events_ks,
        &id,
        SystemTime::now() - clock::minutes(10),
    )
    .await
    .unwrap();
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("checkin/record"),
        json!({ "eventId": id, "challenge": stale }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CHECKIN_ERR_CHALLENGE_INVALID, "{doc}");

    let (status, doc) = call(
        &tv,
        &alice,
        &uri("checkin/record"),
        json!({ "eventId": id, "challenge": challenge }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["checkIn"]["method"], "challenge");
    assert_eq!(payload(&doc)["checkIn"]["registrantKind"], "member");
    assert_eq!(payload(&doc)["checkIn"]["counts"], true);
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("checkin/record"),
        json!({ "eventId": id, "challenge": challenge }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CHECKIN_ERR_ALREADY_CHECKED_IN, "{doc}");
    // Bob never registered.
    let (_, doc) = call(
        &tv,
        &bob,
        &uri("checkin/record"),
        json!({ "eventId": id, "challenge": challenge }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CHECKIN_ERR_NOT_GOING, "{doc}");

    // Door staff check Carol in by name.
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("checkin/record"),
        json!({ "eventId": id, "registrationId": carol_reg }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["checkIn"]["method"], "staff");
    assert!(payload(&doc)["checkIn"]["checkedInBy"].is_string(), "{doc}");

    let (status, doc) = call(&tv, &chair, &uri("checkin/list"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["checkedIn"], 2);
    assert_eq!(payload(&doc)["items"].as_array().unwrap().len(), 2);
    let (status, _) = call(&tv, &alice, &uri("checkin/list"), json!({ "eventId": id })).await;
    assert_ne!(status, StatusCode::OK, "the list is door staff's");

    // The member's attendance: one counted event this month.
    let (status, doc) = call(&tv, &alice, &uri("attendance/show"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["total"], 1, "{doc}");
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("attendance/show"),
        json!({ "sinceMonth": "2026-12", "untilMonth": "2026-01" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ATTENDANCE_ERR_RANGE_INVALID, "{doc}");

    // A cancelled event checks nobody in.
    let off = published(&tv, &chair, json!({ "title": "Off", "when": when_in(7) })).await;
    let bob_reg = going(&tv, &bob, &off).await;
    cancel(&tv, &chair, &off).await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/record"),
        json!({ "eventId": off, "registrationId": bob_reg }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CHECKIN_ERR_EVENT_CANCELLED, "{doc}");
}

/// VTI-EVT-164, 183: check-in without a challenge only where the calendar allows it, only while
/// the event runs, and it counts only where the calendar says so.
#[tokio::test]
async fn vti_evt_164_self_check_in_follows_the_calendar() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    group_with(&tv, &[&alice]).await;

    // The community's calendar admits no self check-in.
    let id = published(&tv, &chair, json!({ "title": "Talk", "when": when_in(7) })).await;
    going(&tv, &alice, &id).await;
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("checkin/record"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CHECKIN_ERR_SELF_NOT_ALLOWED, "{doc}");

    // A calendar that lets self check-in count.
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("calendars/create"),
        json!({ "name": "Engineering", "groupId": GROUP, "selfCheckIn": "counting" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["calendar"]["selfCheckIn"], "counting");
    let cal = payload(&doc)["calendar"]["calendarId"]
        .as_str()
        .unwrap()
        .to_string();
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Standup", "when": when_in(7), "calendarId": cal }),
    )
    .await;
    going(&tv, &alice, &id).await;
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("checkin/record"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CHECKIN_ERR_NOT_DURING_EVENT, "{doc}");
    start_ago(&tv, &id, 10).await;
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("checkin/record"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["checkIn"]["method"], "self");
    assert_eq!(payload(&doc)["checkIn"]["counts"], true);
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("attendance/show"),
        json!({ "calendarId": cal }),
    )
    .await;
    assert_eq!(payload(&doc)["total"], 1, "{doc}");

    // An event that does not count leaves the tally alone.
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Social", "when": when_in(7), "calendarId": cal, "countsAttendance": false }),
    )
    .await;
    going(&tv, &alice, &id).await;
    start_ago(&tv, &id, 10).await;
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("checkin/record"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(payload(&doc)["checkIn"]["counts"], false, "{doc}");
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("attendance/show"),
        json!({ "calendarId": cal }),
    )
    .await;
    assert_eq!(payload(&doc)["total"], 1, "{doc}");
}

// ─── tickets (VTI-EVT-170 – 174) ─────────────────────────────────────────

/// VTI-EVT-170 – 174: a ticket for a registrant who is going, signed by the event's identity
/// where it has one and by the community otherwise, with a slot in the community's revocation
/// list, revoked when its registrant withdraws.
#[tokio::test]
async fn vti_evt_171_tickets_are_issued_and_revoked() {
    let vta = FakeVta::default();
    let tv = community_with(Some(&vta)).await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let bob = member(&tv).await;

    let plain = published(
        &tv,
        &chair,
        json!({ "title": "No tickets", "when": when_in(7) }),
    )
    .await;
    going(&tv, &alice, &plain).await;
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("tickets/show"),
        json!({ "eventId": plain }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), TICKETS_ERR_NO_TICKETS, "{doc}");

    let id = published(
        &tv,
        &chair,
        json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
    )
    .await;
    let (_, doc) = call(&tv, &alice, &uri("tickets/show"), json!({ "eventId": id })).await;
    assert_eq!(tt_error_code(&doc), TICKETS_ERR_NOT_GOING, "{doc}");
    going(&tv, &alice, &id).await;
    let (status, doc) = call(&tv, &alice, &uri("tickets/show"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let vc = &payload(&doc)["credential"];
    assert!(vc.to_string().contains("EventTicketCredential"), "{vc}");
    assert_eq!(
        vc["issuer"], TEST_VTC_DID,
        "no identity: the community signs"
    );
    assert!(vc["credentialStatus"].is_object(), "{vc}");
    assert!(vc["proof"].is_object(), "{vc}");
    // Asked again: the same ticket, not a second.
    let signed = vta.calls_of(SIGN_DOCUMENT).len();
    let (_, again) = call(&tv, &alice, &uri("tickets/show"), json!({ "eventId": id })).await;
    assert_eq!(payload(&again)["credential"], *vc);
    assert_eq!(vta.calls_of(SIGN_DOCUMENT).len(), signed);

    // Withdrawing revokes it at the next sweep.
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/withdraw"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    ce::tickets::sweep(&tv.state, SystemTime::now())
        .await
        .unwrap();
    let entry = entry_of(&tv, &alice).await;
    let reg = ce::get_registration(&tv.state.events_ks, &id, &entry)
        .await
        .unwrap()
        .unwrap();
    assert!(
        reg.ticket.unwrap().revoked,
        "a withdrawn registrant's ticket is revoked"
    );

    // An event with an identity signs as that identity.
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Summit", "when": when_in(7), "tickets": true, "identity": true }),
    )
    .await;
    going(&tv, &bob, &id).await;
    let (status, doc) = call(&tv, &bob, &uri("tickets/show"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ev = ce::get_event(&tv.state.events_ks, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        payload(&doc)["credential"]["issuer"],
        ev.identity.unwrap().did.as_str()
    );
}

async fn revocation_list(tv: &TestVtc) -> vtc_service::status_list::StatusListState {
    vtc_service::status_list::get_state(
        &tv.state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await
    .unwrap()
    .unwrap()
}

async fn registrations(tv: &TestVtc, id: &str) -> Vec<ce::Registration> {
    ce::registrations_of(&tv.state.events_ks, id).await.unwrap()
}

/// R2.1, VTI-EVT-170: while the community's VTA does not answer, the ticket sweep spends no
/// revocation slot a pass and asks the VTA once a pass however many tickets are owed (the
/// first unanswered request ends the pass's issuing); a registration that just failed waits
/// before it is tried again; once the VTA answers, each owed ticket is issued in the slot
/// recorded for it before it was first signed.
#[tokio::test]
async fn an_unanswering_vta_costs_the_ticket_sweep_no_slot_and_one_request_a_pass() {
    let vta = FakeVta::default();
    let tv = community_with(Some(&vta)).await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let bob = member(&tv).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
    )
    .await;
    going(&tv, &alice, &id).await;
    going(&tv, &bob, &id).await;
    vta.script(SIGN_DOCUMENT, Script::Down);
    let recorded = |regs: Vec<ce::Registration>| -> std::collections::BTreeMap<String, u32> {
        regs.into_iter()
            .filter_map(|r| r.ticket_slot.map(|s| (r.registration_id, s)))
            .collect()
    };

    let mut now = SystemTime::now();
    let (issued, _) = ce::tickets::sweep(&tv.state, now).await.unwrap();
    assert_eq!(issued, 0);
    assert_eq!(
        vta.calls_of(SIGN_DOCUMENT).len(),
        1,
        "one request, then the pass stops"
    );
    assert_eq!(
        recorded(registrations(&tv, &id).await).len(),
        1,
        "the slot is recorded before signing"
    );

    // Straight away: the registration that failed waits; the other is tried, once.
    ce::tickets::sweep(&tv.state, now).await.unwrap();
    assert_eq!(vta.calls_of(SIGN_DOCUMENT).len(), 2);
    ce::tickets::sweep(&tv.state, now).await.unwrap();
    assert_eq!(
        vta.calls_of(SIGN_DOCUMENT).len(),
        2,
        "both back off: nothing is asked"
    );
    let slots = recorded(registrations(&tv, &id).await);
    assert_eq!(slots.len(), 2, "{slots:?}");
    let assigned = revocation_list(&tv).await.count_assigned();

    for pass in 1..=5 {
        now += StdDuration::from_secs(301);
        let (issued, _) = ce::tickets::sweep(&tv.state, now).await.unwrap();
        assert_eq!(issued, 0);
        assert_eq!(
            vta.calls_of(SIGN_DOCUMENT).len(),
            2 + pass,
            "one request a pass"
        );
        assert_eq!(
            revocation_list(&tv).await.count_assigned(),
            assigned,
            "no slot spent by pass {pass}"
        );
        assert_eq!(recorded(registrations(&tv, &id).await), slots);
    }

    vta.clear(SIGN_DOCUMENT);
    now += StdDuration::from_secs(301);
    let (issued, _) = ce::tickets::sweep(&tv.state, now).await.unwrap();
    assert_eq!(issued, 2);
    assert_eq!(revocation_list(&tv).await.count_assigned(), assigned);
    for reg in registrations(&tv, &id).await {
        let ticket = reg.ticket.expect("issued");
        assert!(!ticket.revoked);
        assert_eq!(reg.ticket_slot, None, "the ticket holds the slot now");
        assert_eq!(
            Some(&ticket.status_list_index),
            slots.get(&reg.registration_id),
            "issued in the recorded slot"
        );
    }
}

/// R2.1, VTI-EVT-172: a slot recorded for a ticket the VTA never answered for is revoked once
/// the ticket is no longer owed — the VTA may have signed one naming it — and the record goes.
#[tokio::test]
async fn a_recorded_ticket_slot_no_longer_owed_is_revoked() {
    let vta = FakeVta::default();
    let tv = community_with(Some(&vta)).await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
    )
    .await;
    going(&tv, &alice, &id).await;
    vta.script(SIGN_DOCUMENT, Script::Silent);
    ce::tickets::sweep(&tv.state, SystemTime::now())
        .await
        .unwrap();
    let slot = registrations(&tv, &id).await[0]
        .ticket_slot
        .expect("recorded before signing");
    assert!(!revocation_list(&tv).await.is_set(slot as usize));

    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/withdraw"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    ce::tickets::sweep(&tv.state, SystemTime::now())
        .await
        .unwrap();
    let reg = registrations(&tv, &id).await.remove(0);
    assert_eq!(reg.ticket_slot, None);
    assert!(reg.ticket.is_none());
    assert!(
        revocation_list(&tv).await.is_set(slot as usize),
        "kept: its bit is set"
    );
}

/// A ticket whose own signing fails (an answer of the wrong shape, here) waits alone: it never
/// ends the pass, so another event's tickets are still issued. Only the VTA not answering at
/// all does.
#[tokio::test]
async fn a_ticket_failing_on_its_own_never_holds_up_another_events_tickets() {
    let vta = FakeVta::default();
    let tv = community_with(Some(&vta)).await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let bob = member(&tv).await;
    let first = published(
        &tv,
        &chair,
        json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
    )
    .await;
    let second = published(
        &tv,
        &chair,
        json!({ "title": "Ball", "when": when_in(8), "tickets": true }),
    )
    .await;
    going(&tv, &alice, &first).await;
    going(&tv, &bob, &second).await;
    vta.script(SIGN_DOCUMENT, Script::Garble);
    let (issued, _) = ce::tickets::sweep(&tv.state, SystemTime::now())
        .await
        .unwrap();
    assert_eq!(vta.calls_of(SIGN_DOCUMENT).len(), 2, "both were asked");
    assert_eq!(issued, 1, "the other event's ticket is issued");
}

/// A ticket is stored only in the slot its registration still records; issued in one it no
/// longer owes, it is revoked, never stored as live. A spare in the held ticket's own slot is
/// dropped, never revoked (that would revoke the ticket held).
#[tokio::test]
async fn keep_stores_only_a_ticket_in_the_recorded_slot() {
    let vta = FakeVta::default();
    let tv = community_with(Some(&vta)).await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
    )
    .await;
    going(&tv, &alice, &id).await;
    let ev = ce::get_event(&tv.state.events_ks, &id)
        .await
        .unwrap()
        .unwrap();
    let now = SystemTime::now();
    let reg = registrations(&tv, &id).await.remove(0);
    let ticket = ce::tickets::issue(&tv.state, &ev, &reg, now).await.unwrap();
    let slot = ticket.status_list_index;

    // The registration moved on to another slot while the VTA signed.
    let mut moved = registrations(&tv, &id).await.remove(0);
    assert_eq!(moved.ticket_slot, Some(slot));
    moved.ticket_slot = Some(slot + 1000);
    ce::put_registration(&tv.state.events_ks, &moved)
        .await
        .unwrap();
    let kept = ce::tickets::keep(&tv.state, &reg, ticket, now)
        .await
        .unwrap();
    assert!(matches!(kept, ce::tickets::Kept::Revoked), "{kept:?}");
    assert!(revocation_list(&tv).await.is_set(slot as usize));
    let after = registrations(&tv, &id).await.remove(0);
    assert!(after.ticket.is_none());
    assert_eq!(
        after.ticket_slot,
        Some(slot + 1000),
        "the other slot stands"
    );

    // Issued and stored in its slot, then a spare in that same slot comes back.
    let mut owed = after;
    owed.ticket_slot = None;
    ce::put_registration(&tv.state.events_ks, &owed)
        .await
        .unwrap();
    let ticket = ce::tickets::issue(&tv.state, &ev, &owed, now)
        .await
        .unwrap();
    let held_slot = ticket.status_list_index;
    let spare = ticket.clone();
    assert!(matches!(
        ce::tickets::keep(&tv.state, &owed, ticket, now)
            .await
            .unwrap(),
        ce::tickets::Kept::Stored(_)
    ));
    let kept = ce::tickets::keep(&tv.state, &owed, spare, now)
        .await
        .unwrap();
    assert!(matches!(kept, ce::tickets::Kept::Existing(_)), "{kept:?}");
    assert!(
        !revocation_list(&tv).await.is_set(held_slot as usize),
        "the held ticket is not revoked"
    );
}

/// VTI-EVT-172: a registrant going again is issued a new ticket once, and later passes revoke
/// nothing — the replaced ticket is not revoked again each pass.
#[tokio::test]
async fn a_registrant_going_again_is_not_revoked_each_pass() {
    let vta = FakeVta::default();
    let tv = community_with(Some(&vta)).await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
    )
    .await;
    going(&tv, &alice, &id).await;
    let now = SystemTime::now();
    assert_eq!(ce::tickets::sweep(&tv.state, now).await.unwrap(), (1, 0));
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/withdraw"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(ce::tickets::sweep(&tv.state, now).await.unwrap(), (0, 1));
    going(&tv, &alice, &id).await;
    assert_eq!(ce::tickets::sweep(&tv.state, now).await.unwrap(), (1, 0));
    for _ in 0..3 {
        assert_eq!(ce::tickets::sweep(&tv.state, now).await.unwrap(), (0, 0));
    }
    let reg = registrations(&tv, &id).await.remove(0);
    assert!(!reg.ticket.expect("held").revoked);
}

/// R2.1, VTI-EVT-172: a recorded slot whose bit is already set was given up (its flip landed,
/// the write clearing the record did not). A ticket in it would be revoked on arrival, so the
/// ticket is issued in a fresh slot and is live.
#[tokio::test]
async fn a_recorded_slot_already_revoked_is_not_reused() {
    let vta = FakeVta::default();
    let tv = community_with(Some(&vta)).await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
    )
    .await;
    going(&tv, &alice, &id).await;
    let given_up = 4000u32;
    vtc_service::status_list::with_locked(
        &tv.state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        move |row| {
            vtc_service::status_list::flip(row, given_up, true).unwrap();
            row.assigned[given_up as usize] = true;
            Ok(())
        },
    )
    .await
    .unwrap();
    let mut reg = registrations(&tv, &id).await.remove(0);
    reg.ticket_slot = Some(given_up);
    ce::put_registration(&tv.state.events_ks, &reg)
        .await
        .unwrap();

    let (issued, _) = ce::tickets::sweep(&tv.state, SystemTime::now())
        .await
        .unwrap();
    assert_eq!(issued, 1);
    let reg = registrations(&tv, &id).await.remove(0);
    let ticket = reg.ticket.expect("issued");
    assert_ne!(ticket.status_list_index, given_up, "a fresh slot");
    assert!(!ticket.revoked);
    assert!(
        !revocation_list(&tv)
            .await
            .is_set(ticket.status_list_index as usize)
    );
    assert_eq!(reg.ticket_slot, None);
}

/// R2.1, VTI-EVT-172: a held ticket whose bit is set while its record says live (a flip that
/// landed before a write that did not) is recorded revoked, and an owed one is reissued live in
/// a fresh slot — once, not every pass.
#[tokio::test]
async fn a_held_ticket_whose_bit_is_set_is_reissued_live() {
    let vta = FakeVta::default();
    let tv = community_with(Some(&vta)).await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
    )
    .await;
    going(&tv, &alice, &id).await;
    let now = SystemTime::now();
    assert_eq!(ce::tickets::sweep(&tv.state, now).await.unwrap(), (1, 0));
    let dead = registrations(&tv, &id).await[0]
        .ticket
        .as_ref()
        .unwrap()
        .status_list_index;
    vtc_service::status_list::with_locked(
        &tv.state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        move |row| {
            vtc_service::status_list::flip(row, dead, true).unwrap();
            Ok(())
        },
    )
    .await
    .unwrap();

    assert_eq!(ce::tickets::sweep(&tv.state, now).await.unwrap(), (1, 0));
    let ticket = registrations(&tv, &id).await.remove(0).ticket.unwrap();
    assert_ne!(ticket.status_list_index, dead, "a fresh slot");
    assert!(!ticket.revoked);
    assert!(
        !revocation_list(&tv)
            .await
            .is_set(ticket.status_list_index as usize)
    );
    for _ in 0..2 {
        assert_eq!(ce::tickets::sweep(&tv.state, now).await.unwrap(), (0, 0));
    }
}

// ─── guests (VTI-EVT-150 – 154) ──────────────────────────────────────────

/// VTI-EVT-150 – 153: a guest is a party who is not a member, admitted by the event's guest
/// setting — never by its audience — and signing their own requests.
#[tokio::test]
async fn vti_evt_151_guests_register_and_withdraw() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let guest = Party::new();

    let none = published(
        &tv,
        &chair,
        json!({ "title": "Members only", "when": when_in(7) }),
    )
    .await;
    let (_, doc) = call(
        &tv,
        &guest,
        &uri("guests/register"),
        json!({ "eventId": none, "status": "going" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_GUESTS_NOT_ADMITTED, "{doc}");

    let open = published(
        &tv,
        &chair,
        json!({ "title": "Open house", "when": when_in(7), "guests": "open" }),
    )
    .await;
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("guests/register"),
        json!({ "eventId": open, "status": "going" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_ALREADY_MEMBER, "{doc}");
    let (_, doc) = call(
        &tv,
        &guest,
        &uri("guests/withdraw"),
        json!({ "eventId": open }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        GUEST_WITHDRAW_ERR_NOT_REGISTERED,
        "{doc}"
    );
    let (status, doc) = call(
        &tv,
        &guest,
        &uri("guests/register"),
        json!({ "eventId": open, "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["wasCreated"], true);
    assert_eq!(payload(&doc)["registration"]["status"], "going");
    // The guest sees the event they registered for.
    let (status, doc) = call(&tv, &guest, &uri("show"), json!({ "eventId": open })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    // …and nothing else.
    let (status, _) = call(&tv, &guest, &uri("show"), json!({ "eventId": none })).await;
    assert_ne!(status, StatusCode::OK);
    let (status, doc) = call(
        &tv,
        &guest,
        &uri("guests/withdraw"),
        json!({ "eventId": open }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["registration"]["status"], "withdrawn");

    // `invited`: only a link made for guests admits one, and only for an event admitting them.
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("invitations/links/create"),
        json!({ "eventId": open, "maxRedemptions": 1, "forGuests": true,
                "expiresAt": stamp(SystemTime::now() + clock::days(2)) }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        LINKS_CREATE_ERR_GUESTS_NOT_ADMITTED,
        "{doc}"
    );
    let invited = published(
        &tv,
        &chair,
        json!({ "title": "Supper", "when": when_in(7), "guests": "invited" }),
    )
    .await;
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("invitations/links/create"),
        json!({ "eventId": invited, "maxRedemptions": 1, "forGuests": true,
                "expiresAt": stamp(SystemTime::now() + clock::days(2)) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["link"]["forGuests"], true);
    let code = payload(&doc)["code"].as_str().unwrap().to_string();
    let friend = Party::new();
    let (_, doc) = call(
        &tv,
        &friend,
        &uri("guests/register"),
        json!({ "eventId": invited, "status": "going" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_GUESTS_NOT_ADMITTED, "{doc}");
    // A member cannot redeem a guest link.
    let (status, _) = call(
        &tv,
        &alice,
        &uri("invitations/links/redeem"),
        json!({ "code": code }),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    let (status, doc) = call(
        &tv,
        &friend,
        &uri("guests/register"),
        json!({ "eventId": invited, "status": "going", "linkCode": code }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    // Spent: another guest is not admitted by it.
    let (_, doc) = call(
        &tv,
        &Party::new(),
        &uri("guests/register"),
        json!({ "eventId": invited, "status": "going", "linkCode": code }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_GUESTS_NOT_ADMITTED, "{doc}");
}

/// VTI-EVT-152: a guest's registration is held to the event's registration rules as a
/// member's is, each refused with the guest task's own code.
#[tokio::test]
async fn vti_evt_152_guest_registration_follows_the_rules() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let register = |p: Value| {
        let tv = &tv;
        async move {
            let (_, doc) = call(tv, &Party::new(), &uri("guests/register"), p).await;
            doc
        }
    };

    let closed = published(
        &tv,
        &chair,
        json!({ "title": "Info", "when": when_in(3), "guests": "open", "registration": { "mode": "closed" } }),
    )
    .await;
    let doc = register(json!({ "eventId": closed, "status": "going" })).await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_NOT_OPEN, "{doc}");

    let later = stamp(SystemTime::now() + clock::days(1));
    let not_yet = published(
        &tv,
        &chair,
        json!({ "title": "Soon", "when": when_in(3), "guests": "open", "registration": { "mode": "open", "opensAt": later } }),
    )
    .await;
    let doc = register(json!({ "eventId": not_yet, "status": "going" })).await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_WINDOW_CLOSED, "{doc}");

    let tiny = published(
        &tv,
        &chair,
        json!({ "title": "Tiny", "when": when_in(3), "guests": "open", "registration": { "mode": "open", "capacity": 1 } }),
    )
    .await;
    going(&tv, &alice, &tiny).await;
    let doc = register(json!({ "eventId": tiny, "status": "going" })).await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_FULL, "{doc}");

    let workshop = published(
        &tv,
        &chair,
        json!({ "title": "Workshop", "when": when_in(3), "guests": "open", "registration": {
            "mode": "open", "plusOnes": 1,
            "questions": [
                { "questionId": "diet", "label": "Dietary needs", "kind": "choice", "choices": ["none", "vegetarian"], "required": true }
            ],
            "codeOfConduct": { "url": "https://riverside.example/conduct", "sha256": COC_SHA }
        } }),
    )
    .await;
    let doc = register(json!({ "eventId": workshop, "status": "going", "guests": 2 })).await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_TOO_MANY_GUESTS, "{doc}");
    let doc = register(
        json!({ "eventId": workshop, "status": "going", "answers": { "diet": "carnivore" } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_ANSWERS_INVALID, "{doc}");
    let doc =
        register(json!({ "eventId": workshop, "status": "going", "answers": { "diet": "none" } }))
            .await;
    assert_eq!(
        tt_error_code(&doc),
        GUEST_ERR_CODE_OF_CONDUCT_REQUIRED,
        "{doc}"
    );

    let approval = published(
        &tv,
        &chair,
        json!({ "title": "Curated", "when": when_in(3), "guests": "open", "registration": { "mode": "approval" } }),
    )
    .await;
    let doc = register(json!({ "eventId": approval, "status": "maybe" })).await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_MAYBE_NOT_ACCEPTED, "{doc}");
    let declined = Party::new();
    let (_, doc) = call(
        &tv,
        &declined,
        &uri("guests/register"),
        json!({ "eventId": approval, "status": "going" }),
    )
    .await;
    assert_eq!(payload(&doc)["registration"]["status"], "pending", "{doc}");
    let rid = payload(&doc)["registration"]["registrationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("registrations/decide"),
        json!({ "registrationId": rid, "decision": "decline" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(
        &tv,
        &declined,
        &uri("guests/register"),
        json!({ "eventId": approval, "status": "going" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_HOST_DECIDED, "{doc}");

    // A guest registered before the event was cancelled is refused with the guest's code.
    let off = published(
        &tv,
        &chair,
        json!({ "title": "Off", "when": when_in(3), "guests": "open" }),
    )
    .await;
    let early = Party::new();
    let (status, doc) = call(
        &tv,
        &early,
        &uri("guests/register"),
        json!({ "eventId": off, "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    cancel(&tv, &chair, &off).await;
    let doc = register(json!({ "eventId": off, "status": "going" })).await;
    assert_eq!(tt_error_code(&doc), GUEST_ERR_EVENT_CANCELLED, "{doc}");
}
