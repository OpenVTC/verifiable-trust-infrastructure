//! Management Client tokens (hcp.md §4.4, "Management tokens"; H0): minted
//! only for the Management Client, honoured only from it and only while it
//! manages, never a Context Client's credential; and the Management Client's
//! `hcp/entries/{get,revise,withdraw}` by `entryId`. Every response is
//! validated against its pinned schema.

#![allow(deprecated)] // the superseded versions are still served and still tested.

use serde_json::{Value, json};
use std::time::{Duration, SystemTime};

use crate::VtaHcp;
use crate::check::{Demand, sweep_ended_tokens, verify_grant};
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::entry_ops::NAME_ONE;
use crate::entry_ops_tests::{assert_valid, disclose, person_creates};
use crate::error::{HcpError, InvalidTokenCause, NotPermittedCause, RefusalCode};
use crate::events::{EventOutcome, HcpEventKind};
use crate::management::{IssuedManagementToken, authority, issue};
use crate::model::{EntryId, EntryStatus};
use crate::provider::HcpProvider;
use crate::tests::{ADMIN, AGENT, Harness, OTHER, PURPOSE, agent_origin, assert_permission_denied};
use crate::token::AccessToken;
use crate::wire::{entries_get, entries_get_0_3, entries_revise_0_2, entries_withdraw_0_2};

fn origin_from(vid: &str, proven: bool) -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(vid),
        proven.then(|| Vid::new(vid)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    )
}

fn admin() -> Vid {
    Vid::new(ADMIN)
}

async fn mint(h: &Harness, now: SystemTime) -> IssuedManagementToken {
    let origin = origin_from(ADMIN, true);
    let by = ManagementAuthority::from_enrolled_admin(&origin, &admin()).unwrap();
    issue(&h.ctx(&origin, now), &by).await.unwrap()
}

async fn by_token(
    h: &Harness,
    token: &AccessToken,
    from: &RequestOrigin,
    now: SystemTime,
) -> Result<Option<ManagementAuthority>, HcpError> {
    authority(
        &h.ctx(from, now),
        token,
        Some(&crate::management_client::Enrolled::single(admin())),
    )
    .await
}

#[allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).
fn invalid_token(err: &HcpError) {
    let uri = <entries_get::Payload as trust_tasks_rs::Payload>::TYPE_URI;
    let RefusalCode::Declared(code) = err.refusal(uri).code() else {
        panic!("hcp:invalidToken is declared, got {err:?}");
    };
    assert_eq!(code.code, "hcp:invalidToken");
}

// ---- the token ---------------------------------------------------------------

#[tokio::test]
async fn hcp_3_2_3_a_management_token_is_honoured_from_its_holder_and_stored_hashed() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = mint(&h, now).await;
    assert_eq!(
        issued.expires_at,
        now + crate::policy::MANAGEMENT_TOKEN_LIFETIME
    );
    let by = by_token(&h, &issued.token, &origin_from(ADMIN, true), now)
        .await
        .unwrap()
        .expect("a management token");
    assert_eq!(by.admin(), &admin());

    // Only the hash is kept, under `mgmt:`; the grant-token listing never
    // sees it, and no row holds the plaintext.
    let rows = h.stores.management_token_rows().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1.management_client, admin());
    assert!(h.stores.token_rows().await.unwrap().is_empty());
    let raw = serde_json::to_string(&rows[0].1).unwrap();
    assert!(!raw.contains(issued.token.expose()));
}

#[tokio::test]
async fn question_53_a_management_token_without_a_proof_is_refused() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = mint(&h, now).await;
    let err = by_token(&h, &issued.token, &origin_from(ADMIN, false), now)
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::ProofRequired));
}

#[tokio::test]
async fn question_49_a_management_token_from_another_vid_is_permission_denied_live_or_not() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = mint(&h, now).await;
    for at in [now, now + Duration::from_hours(24)] {
        let err = by_token(&h, &issued.token, &origin_from(OTHER, true), at)
            .await
            .unwrap_err();
        assert!(matches!(err, HcpError::WrongClient), "{err:?}");
        assert_permission_denied(&err);
    }
}

#[tokio::test]
async fn hcp_9_3_an_expired_management_token_is_invalid_token_and_swept() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = mint(&h, now).await;
    let later = issued.expires_at;
    let err = by_token(&h, &issued.token, &origin_from(ADMIN, true), later)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::InvalidToken(InvalidTokenCause::Expired)
    ));
    invalid_token(&err);

    assert_eq!(sweep_ended_tokens(&h.stores, now).await.unwrap(), 0);
    assert_eq!(sweep_ended_tokens(&h.stores, later).await.unwrap(), 1);
    // Forgotten, it is no management token at all.
    assert!(
        by_token(&h, &issued.token, &origin_from(ADMIN, true), later)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn hcp_4_4_a_token_minted_for_a_did_that_no_longer_manages_is_permission_denied() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = mint(&h, now).await;
    let origin = origin_from(ADMIN, true);
    for enrolled in [
        Some(crate::management_client::Enrolled::single(Vid::new(OTHER))),
        None,
    ] {
        let err = authority(&h.ctx(&origin, now), &issued.token, enrolled.as_ref())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            HcpError::NotPermitted(NotPermittedCause::NotManagementClient)
        ));
    }
}

#[tokio::test]
async fn hcp_6_1_9_a_grant_token_is_never_a_management_token_and_the_reverse() {
    let h = Harness::new();
    let now = crate::clock::now();
    let grant = crate::tests::issue(&h, "t-g", now).await;
    // A grant token is not found as a management token: the caller goes on to
    // the per-request check.
    assert!(
        by_token(&h, &grant.token, &agent_origin("t-g"), now)
            .await
            .unwrap()
            .is_none()
    );
    // A management token is no grant token.
    let issued = mint(&h, now).await;
    let err = verify_grant(
        &h.ctx(&origin_from(ADMIN, true), now),
        &issued.token,
        &Demand::read(None, PURPOSE),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        HcpError::InvalidToken(InvalidTokenCause::Unknown)
    ));
}

// ---- the Management Client's entry operations ------------------------------------

async fn managed(h: &Harness, now: SystemTime) -> (ManagementAuthority, RequestOrigin) {
    let issued = mint(h, now).await;
    let origin = origin_from(ADMIN, true);
    let by = by_token(h, &issued.token, &origin, now)
        .await
        .unwrap()
        .unwrap();
    (by, origin)
}

/// The Management Client's request names no token (question 56), here with a
/// purpose, which 0.3 lets it leave out (question 60).
fn get_body(name: Value) -> entries_get_0_3::Payload {
    let mut body = name;
    body["purpose"] = json!(PURPOSE);
    serde_json::from_value(body).unwrap()
}

/// `hcp/entries/get/0.3`, question 60: the Management Client's read need name
/// no purpose. Its `context.read` then carries none; a stated one is recorded,
/// never checked against any grant.
#[tokio::test]
async fn question_60_the_management_client_reads_with_or_without_a_purpose() {
    let h = Harness::new();
    let now = crate::clock::now();
    let id = person_creates(&h, "Prefers an aisle seat", &["preferences"], now).await;
    let (by, origin) = managed(&h, now).await;
    let ctx = h.ctx(&origin, now);

    let bare: entries_get_0_3::Payload =
        serde_json::from_value(json!({ "entryId": id.as_str() })).unwrap();
    let r = VtaHcp.get_entry_managed(&ctx, &by, &bare).await.unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["entry"]["id"], id.as_str());
    let row = h
        .index()
        .await
        .into_iter()
        .find(|r| r.event.retrieval_id.as_deref() == v["retrievalId"].as_str())
        .expect("the get's context.read");
    assert_eq!(row.event.kind, HcpEventKind::ContextRead);
    assert!(
        row.event.purpose.is_none(),
        "no purpose stated, none recorded"
    );

    let r = VtaHcp
        .get_entry_managed(&ctx, &by, &get_body(json!({ "entryId": id.as_str() })))
        .await
        .unwrap();
    let v = serde_json::to_value(&r).unwrap();
    let row = h
        .index()
        .await
        .into_iter()
        .find(|r| r.event.retrieval_id.as_deref() == v["retrievalId"].as_str())
        .expect("the get's context.read");
    assert_eq!(
        row.event.purpose.as_deref(),
        Some(PURPOSE),
        "a stated purpose is recorded"
    );
}

#[tokio::test]
async fn hcp_5_2_2_the_management_client_gets_any_entry_whole_by_its_id_in_every_state() {
    let h = Harness::new();
    let now = crate::clock::now();
    let id = person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    let (by, origin) = managed(&h, now).await;
    let ctx = h.ctx(&origin, now);

    let r = VtaHcp
        .get_entry_managed(&ctx, &by, &get_body(json!({ "entryId": id.as_str() })))
        .await
        .unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["entry"]["id"], id.as_str());
    assert!(
        v["entry"].get("ref").is_none(),
        "the whole Entry, not a Disclosure"
    );
    assert_eq!(
        v["directives"],
        Value::Null,
        "no directives for the Management Client"
    );

    // Recorded as a read for no client, so the disclosure summary never
    // counts it.
    let row = h
        .index()
        .await
        .into_iter()
        .find(|r| r.event.retrieval_id.as_deref() == v["retrievalId"].as_str())
        .expect("the get's context.read");
    assert_eq!(row.event.outcome, EventOutcome::Success);
    assert!(row.event.client.is_none() && row.event.grant_id.is_none());

    // Withdrawn, it is still the person's to see.
    let w: entries_withdraw_0_2::Payload = serde_json::from_value(json!({
        "entryId": id.as_str(), "reason": "Forget it.",
    }))
    .unwrap();
    VtaHcp.withdraw_entry_managed(&ctx, &by, &w).await.unwrap();
    let v = serde_json::to_value(
        VtaHcp
            .get_entry_managed(&ctx, &by, &get_body(json!({ "entryId": id.as_str() })))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(v["entry"]["id"], id.as_str());
}

#[tokio::test]
async fn question_6_the_management_client_naming_a_ref_is_permission_denied() {
    let h = Harness::new();
    let now = crate::clock::now();
    let id = person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    let grant = crate::tests::issue(&h, "t-1", now).await;
    let refs = disclose(&h, &grant, "seat", now).await;
    let (by, origin) = managed(&h, now).await;
    let ctx = h.ctx(&origin, now);

    let err = VtaHcp
        .get_entry_managed(&ctx, &by, &get_body(json!({ "ref": refs[0] })))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::RefFromManagementClient)
    ));
    assert_permission_denied(&err);
    for body in [json!({ "ref": refs[0], "entryId": id.as_str() }), json!({})] {
        let err = VtaHcp
            .get_entry_managed(&ctx, &by, &get_body(body))
            .await
            .unwrap_err();
        assert!(matches!(err, HcpError::Malformed(m) if m == NAME_ONE));
    }
    // An unknown id reads as any refusal does.
    let err = VtaHcp
        .get_entry_managed(
            &ctx,
            &by,
            &get_body(json!({ "entryId": "urn:uuid:00000000-0000-4000-8000-000000000000" })),
        )
        .await
        .unwrap_err();
    assert_permission_denied(&err);
}

#[tokio::test]
async fn hcp_5_2_4_the_management_client_revises_an_entry_by_id_under_no_grant() {
    let h = Harness::new();
    let now = crate::clock::now();
    let id = person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    let (by, origin) = managed(&h, now).await;
    let ctx = h.ctx(&origin, now);
    let body = |expected: u64| -> entries_revise_0_2::Payload {
        serde_json::from_value(json!({
            "entryId": id.as_str(),
            "expectedVersion": expected,
            "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Prefers an aisle seat" },
            "reason": "The person changed their mind.",
        }))
        .unwrap()
    };

    let r = VtaHcp
        .revise_entry_managed(&ctx, &by, &body(1))
        .await
        .unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["entry"]["id"], id.as_str());
    assert_eq!(v["entry"]["content"]["value"], "Prefers an aisle seat");
    assert_eq!(v["entry"]["record"]["version"], 2);
    // The prior version is kept whole.
    let prior = h.stores.entry_version(&id, 1).await.unwrap().unwrap();
    assert_eq!(prior.version.get(), 1);

    // A stale version is a conflict, nothing changed.
    let err = VtaHcp
        .revise_entry_managed(&ctx, &by, &body(1))
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::VersionConflict));
    let row = h
        .index()
        .await
        .into_iter()
        .filter(|r| r.event.kind == HcpEventKind::ContextRevised)
        .find(|r| r.event.outcome == EventOutcome::Success)
        .expect("context.revised");
    assert_eq!(
        row.event.reason.as_deref(),
        Some("The person changed their mind.")
    );
    assert_eq!(row.actor, ADMIN, "the Management Client acted");
}

#[tokio::test]
async fn hcp_5_2_5_the_management_client_withdraws_by_id_and_a_repeat_succeeds() {
    let h = Harness::new();
    let now = crate::clock::now();
    let id = person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    let (by, origin) = managed(&h, now).await;
    let ctx = h.ctx(&origin, now);
    let body: entries_withdraw_0_2::Payload = serde_json::from_value(json!({
        "entryId": id.as_str(), "reason": "Forget it.",
    }))
    .unwrap();
    for _ in 0..2 {
        let r = VtaHcp
            .withdraw_entry_managed(&ctx, &by, &body)
            .await
            .unwrap();
        assert_valid(&r);
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["entryId"], id.as_str());
        assert!(v.get("ref").is_none());
        assert_eq!(v["status"], "deleted");
    }
    let stored = h.stores.entry(&id).await.unwrap().unwrap();
    assert_eq!(stored.status, EntryStatus::Deleted);
    let withdrawn = h
        .index()
        .await
        .into_iter()
        .filter(|r| {
            r.event.kind == HcpEventKind::ContextWithdrawn
                && r.event.outcome == EventOutcome::Success
        })
        .count();
    assert_eq!(withdrawn, 2, "a repeat is audited again");

    // A withdrawn entry cannot be revised.
    let revise: entries_revise_0_2::Payload = serde_json::from_value(json!({
        "entryId": id.as_str(), "expectedVersion": 1,
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "x" },
        "reason": "r",
    }))
    .unwrap();
    let err = VtaHcp
        .revise_entry_managed(&ctx, &by, &revise)
        .await
        .unwrap_err();
    assert_permission_denied(&err);
    let _ = EntryId::new(AGENT);
}

/// The Management Client's `entryId` becomes a segment of the entry's store
/// keys (`version:<entryId>\0<n>`, the one store's `hcpver:<ctx>\0<id>\0<n>`).
/// The pinned schema already holds it to `urn:uuid:` (so NUL or another
/// control character never reaches the provider through the generated
/// payload); `entry_ops::named_id` refuses one again as `malformedRequest`
/// (its own unit test).
#[test]
fn a_control_character_in_the_management_clients_entry_id_never_parses() {
    for bad in [
        "urn:uuid:00000000-0000-4000-8000-000000000000\0",
        "urn:uuid:00000000-0000-4000-8000-00000000000\u{1}",
    ] {
        let mut body = json!({ "entryId": bad });
        body["purpose"] = json!(PURPOSE);
        assert!(serde_json::from_value::<entries_get_0_3::Payload>(body).is_err());
    }
}
