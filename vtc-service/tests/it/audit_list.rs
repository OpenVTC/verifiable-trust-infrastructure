//! Integration coverage for the signed `spec/audit/list/0.2` document
//! (phase 2b(ii)).
//!
//! What matters here is not the URI swap but the three things the
//! repoint introduced: the canonical response/envelope shape, filters
//! that are actually applied (rather than accepted and ignored), and a
//! cursor that refuses to be reused under a different filter set.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;

use vtc_service::server::AppState;
use vtc_service::test_support::TestVtc;

const LIST_TASK: &str = "https://trusttasks.org/spec/audit/list/0.2";
const PROFILE_TASK: &str = "https://trusttasks.org/spec/vtc/community/profile/update/0.1";

struct Fixture {
    router: axum::Router,
    state: AppState,
    vtc: TestVtc,
}

async fn build() -> Fixture {
    let vtc = TestVtc::builder().with_audit(true).build().await;
    Fixture {
        router: vtc.router.clone(),
        state: vtc.state.clone(),
        vtc,
    }
}

/// Who a `list` call is signed by: `"admin"` for an unrestricted
/// administrator, anything else for a member.
async fn super_admin_token(_fix: &Fixture) -> String {
    "admin".into()
}

/// `audit/list/0.2` signed by the party `who` names, with the filters in
/// `query` (`a=b&c=d`, as the bearer route read them) as the payload: the
/// reply's status and payload.
async fn list(fix: &Fixture, who: &str, query: &str) -> (StatusCode, Value) {
    let mut payload = serde_json::Map::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').expect("key=value");
        let v = match k {
            "limit" => json!(v.parse::<u64>().unwrap()),
            _ => json!(v),
        };
        payload.insert(k.to_string(), v);
    }
    let party = if who == "admin" {
        crate::common::signed::admin(&fix.vtc).await
    } else {
        crate::common::signed::party_with_role(&fix.vtc, vtc_service::acl::VtcRole::Member, &[])
            .await
    };
    let (status, doc) =
        crate::common::signed::call(&fix.vtc, &party, LIST_TASK, Value::Object(payload)).await;
    (status, doc["payload"].clone())
}

/// Emit real `CommunityProfileUpdated` envelopes through the live document
/// endpoint: signed `vtc/community/profile/update/0.1` documents from an
/// administrator with a real key. Returns that administrator's DID — the
/// envelopes' actor.
async fn seed(fix: &Fixture, _token: &str, count: usize) -> String {
    let profile = vtc_service::community::CommunityProfile::new(
        "did:webvh:vtc.example.com:abc",
        "Example Community",
    );
    vtc_service::community::store_profile(&fix.state.community_ks, &profile)
        .await
        .unwrap();
    let admin = vti_rooms_dtg::test_support::Party::new();
    vtc_service::acl::store_acl_entry(
        &fix.state.acl_ks,
        &vtc_service::acl::VtcAclEntry {
            did: admin.did.clone(),
            role: vtc_service::acl::VtcRole::Admin,
            label: None,
            admin: vtc_service::acl::VtcRole::Admin.implied_authority(),
            delegated_by: None,
            created_at: vti_common::auth::session::now_epoch(),
            created_by: "test".into(),
            updated_at: None,
            updated_by: None,
            expires_at: None,
            resource_grants: Vec::new(),
            group_grants: Vec::new(),
            label_set_by_subject: false,
            lineage: Default::default(),
            suspension: None,
        },
    )
    .await
    .unwrap();
    let key =
        vta_sdk::trust_task_sign::HolderKey::from_did_key(&admin.did, &admin.secret_multibase)
            .unwrap();
    for i in 0..count {
        let mut doc = vta_sdk::trust_task_sign::build_unsigned(
            PROFILE_TASK,
            json!({ "name": format!("Rename {i}") }),
            &admin.did,
            vtc_service::test_support::TEST_VTC_DID,
        )
        .unwrap();
        vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
            .await
            .unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/v1/trust-tasks")
            .header("Content-Type", "application/json")
            .body(Body::from(serde_json::to_vec(&doc).unwrap()))
            .unwrap();
        let resp = fix.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "seed write {i}");
    }
    admin.did
}

#[tokio::test]
async fn response_and_entries_are_the_canonical_shape() {
    let fix = build().await;
    let token = super_admin_token(&fix).await;
    seed(&fix, &token, 2).await;

    let (status, body) = list(&fix, &token, "").await;
    assert_eq!(status, StatusCode::OK);

    // Canonical response envelope, not the old Paginated wrapper.
    assert!(body.get("entries").is_some(), "entries: {body}");
    assert!(
        body.get("items").is_none() && body.get("next_cursor").is_none(),
        "the pre-migration Paginated shape must be gone: {body}"
    );
    assert!(
        body.get("truncated").is_none() && body.get("cursor").is_none(),
        "0.1's `truncated` / `cursor` are gone in 0.2: {body}"
    );

    let entry = &body["entries"][0];
    for field in ["eventId", "recordedAt", "action", "schemaVersion"] {
        assert!(entry.get(field).is_some(), "{field} missing: {entry}");
    }
    // Maintainer-specific fields moved under ext — canonical
    // AuditEnvelope is additionalProperties:false.
    assert!(entry.get("actor_did_hash").is_none(), "{entry}");
    assert!(entry.get("timestamp").is_none(), "{entry}");
    assert!(
        entry["ext"]["org.openvtc"].get("actorDidHash").is_some(),
        "keyed hash should ride in ext: {entry}"
    );
    // action is the serde tag; detail is the variant payload.
    assert_eq!(entry["action"], "CommunityProfileUpdated");
    assert!(entry["detail"].is_object(), "{entry}");
}

/// `verify`'s `head` and `list`'s newest `entryHash` must be the same string.
///
/// The invariant is that the two agree, not what they are encoded as — this
/// test was named `..._are_hex_...` and its doc asserted hex, which is how a
/// test comes to pin an encoding nobody chose deliberately. Both are now
/// multibase-wrapped multihash, which is what the canonical schema's digest
/// pattern accepts; the agreement is unchanged and is the thing worth testing.
#[tokio::test]
async fn entry_hash_and_audit_verify_head_agree() {
    let fix = build().await;
    let token = super_admin_token(&fix).await;
    seed(&fix, &token, 2).await;

    let (_, list_body) = list(&fix, &token, "").await;
    let newest = list_body["entries"][0]["entryHash"].as_str().unwrap();

    let admin = crate::common::signed::admin(&fix.vtc).await;
    let (_, verify_doc) = crate::common::signed::call(
        &fix.vtc,
        &admin,
        "https://trusttasks.org/spec/audit/verify/0.1",
        json!({}),
    )
    .await;
    let verify_body = &verify_doc["payload"];

    assert_eq!(
        verify_body["head"].as_str().unwrap(),
        newest,
        "audit/verify head and audit/list entryHash must agree"
    );
}

#[tokio::test]
async fn action_filter_is_actually_applied() {
    let fix = build().await;
    let token = super_admin_token(&fix).await;
    seed(&fix, &token, 3).await;

    let (status, body) = list(&fix, &token, "action=CommunityProfileUpdated").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body["entries"].as_array().unwrap().is_empty());

    // A filter that matches nothing must return nothing — not the
    // unfiltered log.
    let (status, body) = list(&fix, &token, "action=NoSuchEvent").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["entries"].as_array().unwrap().is_empty(),
        "an unmatched action filter must not fall back to everything: {body}"
    );
    assert!(body.get("nextCursor").is_none(), "{body}");
}

#[tokio::test]
async fn actor_filter_is_actually_applied() {
    let fix = build().await;
    let token = super_admin_token(&fix).await;
    let actor = seed(&fix, &token, 2).await;

    let (_, body) = list(&fix, &token, &format!("actor={actor}")).await;
    assert!(!body["entries"].as_array().unwrap().is_empty());

    let (_, body) = list(&fix, &token, "actor=did:key:z6MkSomeoneElse").await;
    assert!(
        body["entries"].as_array().unwrap().is_empty(),
        "unmatched actor filter must return nothing: {body}"
    );
}

#[tokio::test]
async fn time_window_filters_are_applied() {
    let fix = build().await;
    let token = super_admin_token(&fix).await;
    seed(&fix, &token, 2).await;

    // Everything was written just now, so a window that closes in the
    // past must be empty and one that opens in the past must not be.
    let (_, past) = list(&fix, &token, "to=2000-01-01T00:00:00Z").await;
    assert!(
        past["entries"].as_array().unwrap().is_empty(),
        "`to` in the far past should exclude everything: {past}"
    );

    let (_, since) = list(&fix, &token, "from=2000-01-01T00:00:00Z").await;
    assert!(!since["entries"].as_array().unwrap().is_empty());
}

/// Canonical defines `outcome` and `contextId`; VTC tracks neither.
/// Accepting them silently would hand back unfiltered rows to a caller
/// who believes they filtered.
#[tokio::test]
async fn unsupported_filters_are_refused_not_ignored() {
    let fix = build().await;
    let token = super_admin_token(&fix).await;
    seed(&fix, &token, 1).await;

    for q in ["outcome=denied", "contextId=ctx-1"] {
        let (status, body) = list(&fix, &token, q).await;
        assert_eq!(
            body["code"], "malformedRequest",
            "{q} must be refused, got {status}: {body}"
        );
        // The refusal has to name the offending filter, or an operator
        // cannot tell which of their filters this maintainer dropped.
        let msg = body["message"].as_str().unwrap_or_default();
        let named = q.split('=').next().unwrap();
        assert!(msg.contains(named), "error should name `{named}`: {body}");
    }
}

/// Canonical: "A consumer that supplies a `cursor` MUST NOT also change
/// the filters, which are bound into the cursor's position." Changing
/// them mid-pagination would silently skip entries.
#[tokio::test]
async fn a_cursor_cannot_be_replayed_under_different_filters() {
    let fix = build().await;
    let token = super_admin_token(&fix).await;
    seed(&fix, &token, 4).await;

    // Page 1 of 2, filtered.
    let (status, page1) = list(&fix, &token, "action=CommunityProfileUpdated&limit=1").await;
    assert_eq!(status, StatusCode::OK);
    let cursor = page1["nextCursor"]
        .as_str()
        .unwrap_or_else(|| panic!("expected more pages: {page1}"))
        .to_string();

    // Same filters → resumes.
    let (status, page2) = list(
        &fix,
        &token,
        &format!("action=CommunityProfileUpdated&limit=1&cursor={cursor}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "same filters must resume: {page2}");

    // Different filters, same cursor → rejected.
    let (status, body) = list(
        &fix,
        &token,
        &format!("action=MemberAdded&limit=1&cursor={cursor}"),
    )
    .await;
    assert_ne!(
        status,
        StatusCode::OK,
        "a cursor must not carry across a filter change: {body}"
    );

    // Dropping the filter entirely is also a change.
    let (status, body) = list(&fix, &token, &format!("limit=1&cursor={cursor}")).await;
    assert_ne!(
        status,
        StatusCode::OK,
        "dropping the filter must invalidate the cursor: {body}"
    );
}

#[tokio::test]
async fn next_cursor_reflects_matching_entries_not_raw_rows() {
    let fix = build().await;
    let token = super_admin_token(&fix).await;
    seed(&fix, &token, 3).await;

    // A filter matching nothing, with rows still unread behind the
    // page: there must be no `nextCursor`, or the caller pages forever
    // into an empty tail believing results were withheld.
    let (_, body) = list(&fix, &token, "action=NoSuchEvent&limit=1").await;
    assert!(body.get("nextCursor").is_none(), "{body}");
}

#[tokio::test]
async fn non_super_admin_is_refused() {
    let fix = build().await;
    let (_, body) = list(&fix, "member", "").await;
    assert_eq!(body["code"], "permissionDenied", "{body}");
}
