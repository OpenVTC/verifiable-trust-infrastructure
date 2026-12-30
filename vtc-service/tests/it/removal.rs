//! Integration coverage for the M1.11 + M1.12 removal endpoints.
//!
//! - `vtc/members/self-remove/0.1` (a signed document at
//!   `POST /v1/trust-tasks`): happy path per disposition, sole-admin
//!   protection, an unsigned document refused.
//! - `DELETE /v1/members/{did}` (admin-remove): admin auth,
//!   self-target refused, last-admin protection.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use vti_common::auth::jwt::JwtKeys;
use vti_common::auth::session::{Session, SessionState, store_session};
use vti_common::store::KeyspaceHandle;

use vti_rooms_dtg::test_support::Party;

use vtc_service::acl::{VtcAclEntry, VtcRole, get_acl_entry, store_acl_entry};
use vtc_service::members::{Member, get_member, store_member};
use vtc_service::test_support::TestVtc;

const RP_ORIGIN: &str = "https://vtc.example.com";
const SELF_REMOVE_TASK: &str = "https://trusttasks.org/spec/vtc/members/self-remove/0.1";
const ADMIN_REMOVE_TASK: &str = "https://trusttasks.org/spec/vtc/members/admin-remove/0.1";
const POLICY_UPLOAD_TASK: &str = "https://trusttasks.org/spec/policy/upsert/0.3";
const POLICY_ACTIVATE_TASK: &str = "https://trusttasks.org/spec/policy/activate/0.1";

struct Fixture {
    router: axum::Router,
    /// The fixture's built-in "primary admin". A real key, not a bearer
    /// session — admin-remove (and the policy upload/activate it exercises)
    /// is a signed document now (#1834), with no REST route left.
    admin: Party,
    acl_ks: KeyspaceHandle,
    members_ks: KeyspaceHandle,
    sessions_ks: KeyspaceHandle,
    status_lists_ks: KeyspaceHandle,
    jwt_keys: Arc<JwtKeys>,
    // Owns the temp data dir + serves `router`'s state; must outlive them.
    _vtc: TestVtc,
}

async fn build_fixture() -> Fixture {
    let vtc = TestVtc::builder()
        .with_audit(true)
        .with_public_url(RP_ORIGIN)
        // Signers, for the consent requests a removal-policy change sends.
        .with_signers(true)
        .build()
        .await;

    // Install workspace default policies the same way `server::run` does
    // at boot (M2.5). The admin-remove handler consults `removal.rego`;
    // an empty policy set would fail closed.
    vtc_service::policy::default::install_defaults(
        &vtc.state.policies_ks,
        &vtc.state.active_policies_ks,
    )
    .await
    .expect("install default policies");

    // M2.14: seed the revocation status list so the flip-on-removal path
    // has somewhere to land. Suspension seeded for parity.
    for purpose in [
        affinidi_status_list::StatusPurpose::Revocation,
        affinidi_status_list::StatusPurpose::Suspension,
    ] {
        let url = format!("{RP_ORIGIN}/v1/status-lists/{purpose}");
        vtc_service::status_list::ensure_initial(&vtc.state.status_lists_ks, purpose, url)
            .await
            .expect("ensure_initial status list");
    }

    let now = vtc_service::auth::session::now_epoch();
    let admin = Party::new();
    store_acl_entry(
        &vtc.state.acl_ks,
        &VtcAclEntry {
            did: admin.did.clone(),
            role: VtcRole::Admin,
            label: Some("primary admin".into()),
            admin: VtcRole::Admin.implied_authority(),
            delegated_by: None,
            created_at: now,
            created_by: "did:key:vtc-install".into(),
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
    store_member(&vtc.state.members_ks, &Member::fresh(&admin.did))
        .await
        .unwrap();

    let acl_ks = vtc.state.acl_ks.clone();
    let members_ks = vtc.state.members_ks.clone();
    let sessions_ks = vtc.state.sessions_ks.clone();
    let status_lists_ks = vtc.state.status_lists_ks.clone();
    let jwt_keys = vtc.jwt_keys.clone();
    let router = vtc.router.clone();

    Fixture {
        router,
        admin,
        acl_ks,
        members_ks,
        sessions_ks,
        status_lists_ks,
        jwt_keys,
        _vtc: vtc,
    }
}

/// Mint a `Member`-role session token for a freshly-seeded
/// member. The auth layer still uses vti-common's Role taxonomy
/// (PR-1's M1.2 plumbing note), so the token's `role` claim is
/// the lowercase Role string the JWT decoder accepts —
/// `"reader"` maps to the lowest privilege bucket, which lets
/// the AuthClaims extractor populate `auth.did` without
/// gating-by-role at the route layer. Self-remove only checks
/// auth.did, so this is sufficient for the wire test.
async fn seed_member_with_session(fix: &Fixture, did: &str, role: VtcRole) -> String {
    let now = vtc_service::auth::session::now_epoch();
    store_acl_entry(
        &fix.acl_ks,
        &VtcAclEntry {
            did: did.into(),
            admin: role.implied_authority(),
            delegated_by: None,
            role: role.clone(),
            label: None,
            created_at: now,
            created_by: "did:key:vtc-install".into(),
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
    store_member(&fix.members_ks, &Member::fresh(did))
        .await
        .unwrap();

    let session_id = format!("session-{}", did.replace([':', '/'], "-"));
    store_session(
        &fix.sessions_ks,
        &Session {
            session_id: session_id.clone(),
            did: did.into(),
            challenge: "test".into(),
            state: SessionState::Authenticated,
            created_at: now,
            last_seen: now,
            refresh_token: None,
            refresh_expires_at: None,
            tee_attested: false,
            amr: Vec::new(),
            acr: String::new(),
            acr_expires_at: None,
            token_id: Some("test-jti".into()),
            session_pubkey_b58btc: None,
            not_after: None,
        },
    )
    .await
    .unwrap();

    // Map VtcRole → vti-common's Role string for the JWT.
    let vti_role = match role {
        VtcRole::Admin => "admin",
        // Every non-Admin VtcRole degrades to vti-common's
        // `reader` for the JWT — AuthClaims uses vti-common Role
        // until the auth layer is rewritten. Self-remove doesn't
        // gate on role beyond "authenticated" so this is fine.
        _ => "reader",
    };
    let claims = fix
        .jwt_keys
        .new_claims(did.into(), session_id, vti_role.into(), vec![], 3600, true)
        .with_jti("test-jti");
    fix.jwt_keys.encode(&claims).unwrap()
}

// ---------------------------------------------------------------------------
// M1.11.1 — vtc/members/self-remove, a signed document
// ---------------------------------------------------------------------------

/// A member with a real key and an ACL row of `role`.
async fn seed_party(fix: &Fixture, role: VtcRole) -> Party {
    let who = Party::new();
    let _ = seed_member_with_session(fix, &who.did, role).await;
    who
}

/// `from` leaves, with `payload`; the reply's status and payload.
async fn self_remove(fix: &Fixture, from: &Party, payload: Value) -> (StatusCode, Value) {
    let mut doc = vta_sdk::trust_task_sign::build_unsigned(
        SELF_REMOVE_TASK,
        payload,
        &from.did,
        vtc_service::test_support::TEST_VTC_DID,
    )
    .unwrap();
    let key = vta_sdk::trust_task_sign::HolderKey::from_did_key(&from.did, &from.secret_multibase)
        .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
        .await
        .unwrap();
    post_document(fix, serde_json::to_value(doc).unwrap()).await
}

async fn post_document(fix: &Fixture, doc: Value) -> (StatusCode, Value) {
    let res = fix
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/trust-tasks")
                .header("content-type", "application/json")
                .body(Body::from(doc.to_string()))
                .unwrap(),
        )
        .await
        .expect("oneshot");
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let doc: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, doc["payload"].clone())
}

/// Sign `payload` as the fixture's admin and post it — the signed door every
/// admin verb moved to (#1834), replacing the bearer routes this suite used
/// to drive.
async fn admin_document(fix: &Fixture, type_uri: &str, payload: Value) -> (StatusCode, Value) {
    let mut doc = vta_sdk::trust_task_sign::build_unsigned(
        type_uri,
        payload,
        &fix.admin.did,
        vtc_service::test_support::TEST_VTC_DID,
    )
    .unwrap();
    let key = vta_sdk::trust_task_sign::HolderKey::from_did_key(
        &fix.admin.did,
        &fix.admin.secret_multibase,
    )
    .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
        .await
        .unwrap();
    post_document(fix, serde_json::to_value(doc).unwrap()).await
}

/// `vtc/members/admin-remove/0.1`, signed by the fixture's admin.
async fn admin_remove(fix: &Fixture, did: &str, mut body: Value) -> (StatusCode, Value) {
    body["did"] = json!(did);
    admin_document(fix, ADMIN_REMOVE_TASK, body).await
}

#[tokio::test]
async fn self_remove_tombstones_member_by_default() {
    let fix = build_fixture().await;
    let member = seed_party(&fix, VtcRole::Member).await;
    let member_did = member.did.as_str();

    let (status, body) = self_remove(&fix, &member, json!({})).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(body["disposition"], "tombstone");
    assert_eq!(body["removed"], true);

    assert!(
        get_acl_entry(&fix.acl_ks, member_did)
            .await
            .unwrap()
            .is_none()
    );
    let tomb = get_member(&fix.members_ks, member_did)
        .await
        .unwrap()
        .expect("Tombstone Member row retained");
    assert!(tomb.removed_at.is_some());
    assert!(tomb.current_vmc_id.is_none());
}

#[tokio::test]
async fn self_remove_with_purge_deletes_member_row() {
    let fix = build_fixture().await;
    let member = seed_party(&fix, VtcRole::Member).await;
    let member_did = member.did.as_str();

    let (status, body) = self_remove(&fix, &member, json!({ "disposition": "purge" })).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(body["disposition"], "purge");

    assert!(
        get_acl_entry(&fix.acl_ks, member_did)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        get_member(&fix.members_ks, member_did)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn self_remove_with_historical_keeps_row_verbatim() {
    let fix = build_fixture().await;
    let member = seed_party(&fix, VtcRole::Member).await;
    let member_did = member.did.as_str();
    // Stamp a credential pointer so we can confirm Historical
    // retains it.
    let mut m = get_member(&fix.members_ks, member_did)
        .await
        .unwrap()
        .unwrap();
    m.current_vmc_id = Some("vmc-test".into());
    store_member(&fix.members_ks, &m).await.unwrap();

    let (status, _) = self_remove(&fix, &member, json!({ "disposition": "historical" })).await;
    assert_eq!(status, StatusCode::OK);
    let kept = get_member(&fix.members_ks, member_did)
        .await
        .unwrap()
        .unwrap();
    assert!(kept.removed_at.is_some());
    assert_eq!(kept.current_vmc_id.as_deref(), Some("vmc-test"));
}

#[tokio::test]
async fn self_remove_refused_for_sole_admin() {
    let fix = build_fixture().await;
    // Make a real-keyed admin the sole admin, then have them leave. The
    // no-last-admin invariant guards this case in `remove_inner`: the
    // refusal is the only way a caller could end up with zero admins, and
    // the audit + admin UX rely on the message pointing at "last admin" so
    // the operator knows to promote someone first.
    vtc_service::acl::delete_acl_entry(&fix.acl_ks, &fix.admin.did)
        .await
        .unwrap();
    let admin = seed_party(&fix, VtcRole::Admin).await;
    let (status, body) = self_remove(&fix, &admin, json!({})).await;
    assert!(!status.is_success(), "got {body}");
    let message = body["message"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(
        message.contains("last admin"),
        "expected error to name the last-admin invariant; got {body}"
    );
    // Both ACL and member rows must survive the refused
    // removal — the operator needs to be able to retry after
    // promoting another admin.
    assert!(
        get_acl_entry(&fix.acl_ks, &admin.did)
            .await
            .unwrap()
            .is_some(),
        "ACL row was deleted despite the refusal"
    );
    assert!(
        get_member(&fix.members_ks, &admin.did)
            .await
            .unwrap()
            .is_some(),
        "member row was deleted despite the refusal"
    );
}

#[tokio::test]
async fn self_remove_works_when_second_admin_exists() {
    let fix = build_fixture().await;
    // The fixture's admin stays, so the no-last-admin invariant is
    // satisfied when this second admin leaves.
    let admin = seed_party(&fix, VtcRole::Admin).await;

    let (status, body) = self_remove(&fix, &admin, json!({})).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert!(
        get_acl_entry(&fix.acl_ks, &admin.did)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn self_remove_requires_a_signed_document() {
    let fix = build_fixture().await;
    let member = seed_party(&fix, VtcRole::Member).await;
    let doc = vta_sdk::trust_task_sign::build_unsigned(
        SELF_REMOVE_TASK,
        json!({}),
        &member.did,
        vtc_service::test_support::TEST_VTC_DID,
    )
    .unwrap();
    let (status, body) = post_document(&fix, serde_json::to_value(doc).unwrap()).await;
    assert!(!status.is_success(), "got {body}");
    assert_eq!(body["code"], "proofRequired", "got {body}");
    assert!(
        get_acl_entry(&fix.acl_ks, &member.did)
            .await
            .unwrap()
            .is_some()
    );
}

// ---------------------------------------------------------------------------
// M1.12.1 — DELETE /v1/members/{did}
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_remove_member_works() {
    let fix = build_fixture().await;
    let target = "did:key:zVictim";
    let _ = seed_member_with_session(&fix, target, VtcRole::Member).await;

    let (status, body) = admin_remove(&fix, target, json!({ "reason": "policy violation" })).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(body["disposition"], "tombstone");
    assert!(get_acl_entry(&fix.acl_ks, target).await.unwrap().is_none());
}

#[tokio::test]
async fn admin_remove_self_refused_with_self_remove_hint() {
    let fix = build_fixture().await;
    let admin_did = fix.admin.did.clone();
    let (status, body) = admin_remove(&fix, &admin_did, json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
    let msg = body.to_string();
    assert!(msg.contains("vtc/members/self-remove"), "got {msg}");
}

#[tokio::test]
async fn admin_remove_of_admin_target_is_denied_by_default_policy() {
    let fix = build_fixture().await;
    // Phase 2 M2.7 wires `removal.rego` into the admin-remove
    // path. The default removal policy (spec §7.1) denies
    // `target_role == "admin"` — admins should only be removed
    // via promotion + step-up UV (spec §10.4 / §5.3), never via
    // a casual admin-remove. This used to be a 200 in Phase 1
    // because there was no policy step.
    //
    // The no-last-admin invariant is now unreachable through
    // admin-remove for a different reason: every removable
    // target has role != "admin", so the invariant guard never
    // fires in this path.
    let second_admin = "did:key:zSecondAdmin";
    let _ = seed_member_with_session(&fix, second_admin, VtcRole::Admin).await;

    let (status, body) = admin_remove(&fix, second_admin, json!({ "reason": "ouster" })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "got {body}");
    let msg = body["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("removal denied by policy"),
        "error body should explain the policy denial: {body}"
    );
    // Both admins still present — the policy denied the change.
    assert!(
        get_acl_entry(&fix.acl_ks, &fix.admin.did)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        get_acl_entry(&fix.acl_ks, second_admin)
            .await
            .unwrap()
            .is_some()
    );
}

/// The signed door has no REST status of its own to answer with — an
/// extended error code is always `422` at the transport (the HTTPS
/// binding's flat bucket, `trust-tasks-https::status::status_for_code`), so
/// what used to be a `404` is read off the error `code` instead.
#[tokio::test]
async fn admin_remove_404_for_unknown_did() {
    let fix = build_fixture().await;
    let (status, body) = admin_remove(&fix, "did:key:zNobody", json!({})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "got {body}");
    assert!(
        body["code"]
            .as_str()
            .unwrap_or_default()
            .ends_with(":notFound"),
        "got {body}"
    );
}

/// OBS-02: removing a member who has already departed is `notFound`, not a
/// second removal — it used to re-run the ceremony, audit a second removal
/// and push the member a second removal notice.
#[tokio::test]
async fn admin_remove_of_a_departed_member_is_not_found() {
    let fix = build_fixture().await;
    let target = "did:key:zDepartedTwice";
    let _ = seed_member_with_session(&fix, target, VtcRole::Member).await;

    let (status, body) = admin_remove(&fix, target, json!({ "reason": "first" })).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(body["disposition"], "tombstone");

    let (status, body) = admin_remove(&fix, target, json!({ "reason": "again" })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "got {body}");
    assert!(
        body["code"]
            .as_str()
            .unwrap_or_default()
            .ends_with(":notFound"),
        "got {body}"
    );
}

/// VTI-B125: concurrent removals of one member. Each passed the not-found
/// check before either wrote, and both ran the departure — two removals
/// audited, two notices pushed. The executor re-reads under its lock now, so
/// exactly one removes and the rest are `notFound`.
#[tokio::test]
async fn vti_b125_concurrent_removals_of_one_member_remove_it_once() {
    let fix = build_fixture().await;
    let target = "did:key:zRemovedConcurrently";
    let _ = seed_member_with_session(&fix, target, VtcRole::Member).await;

    let (a, b, c, d) = tokio::join!(
        admin_remove(&fix, target, json!({ "reason": "a" })),
        admin_remove(&fix, target, json!({ "reason": "b" })),
        admin_remove(&fix, target, json!({ "reason": "c" })),
        admin_remove(&fix, target, json!({ "reason": "d" })),
    );
    let mut removed = 0;
    for (status, body) in [a, b, c, d] {
        if status == StatusCode::OK {
            removed += 1;
        } else {
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "got {body}");
            assert!(
                body["code"]
                    .as_str()
                    .unwrap_or_default()
                    .ends_with(":notFound"),
                "a losing removal is notFound: {body}"
            );
        }
    }
    assert_eq!(
        removed, 1,
        "exactly one concurrent removal runs the departure"
    );
}

#[tokio::test]
async fn admin_remove_overlong_reason_rejected() {
    let fix = build_fixture().await;
    let target = "did:key:zV";
    let _ = seed_member_with_session(&fix, target, VtcRole::Member).await;

    let (status, body) = admin_remove(&fix, target, json!({ "reason": "x".repeat(1025) })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
}

// ---------------------------------------------------------------------------
// M2.7 — policy step at admin-remove time
// ---------------------------------------------------------------------------

/// Upload + activate a removal policy, signed by the fixture's admin
/// (`policy/upsert/0.3` + `policy/activate/0.1` — no REST route either).
/// `source` is the full Rego module body.
///
/// The removal policy decides authority, so changing it takes an unrestricted
/// administrator's passkey gesture and a second one's consent (VTI-VTC-022).
/// A pair of administrators who can give both makes the change.
async fn activate_removal_policy(fix: &Fixture, source: &str) {
    let gated = crate::common::second_party::GatedAdmin::new(&fix._vtc).await;
    let (status, doc) = gated
        .call(
            &fix._vtc,
            POLICY_UPLOAD_TASK,
            json!({ "name": "removal", "module": source, "ext": { "org.openvtc.purpose": "removal" } }),
        )
        .await;
    // Canonical upsert: 201 when this is the first revision for the
    // purpose, 200 when it revises an existing one. Fixtures may have
    // seeded a policy already, so both are success here.
    assert!(
        status == StatusCode::CREATED || status == StatusCode::OK,
        "upload failed ({status}): {doc}"
    );
    let id = doc["payload"]["policy"]["id"].as_str().unwrap().to_string();
    let (status, doc) = gated
        .call(
            &fix._vtc,
            POLICY_ACTIVATE_TASK,
            json!({ "id": id, "purpose": "removal" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "activate failed: {doc}");
}

/// A deny-all custom removal.rego blocks admin-remove even for
/// non-admin targets. Confirms the policy gate runs in front of
/// the legacy disposition path.
#[tokio::test]
async fn admin_remove_member_blocked_by_deny_all_policy() {
    let fix = build_fixture().await;
    activate_removal_policy(
        &fix,
        "package vtc.removal\nimport rego.v1\n\ndefault allow := false\n",
    )
    .await;

    let target = "did:key:zVictim2";
    let _ = seed_member_with_session(&fix, target, VtcRole::Member).await;

    let (status, body) = admin_remove(&fix, target, json!({ "reason": "policy gate test" })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "got {body}");
    let msg = body["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("removal denied by policy"),
        "error body should explain the policy denial: {body}"
    );
    // Target still present — policy denied the change.
    assert!(get_acl_entry(&fix.acl_ks, target).await.unwrap().is_some());
}

/// A leave decision policy whose `allow` carries
/// `with.disposition: "purge"` resolves `PolicyDefault` → `Purge`,
/// feeding the policy's chosen disposition into the effect.
#[tokio::test]
async fn admin_remove_uses_policy_disposition_for_default() {
    let fix = build_fixture().await;
    activate_removal_policy(
        &fix,
        "package vtc.removal\nimport rego.v1\n\n\
         default decision := {\"effect\": \"deny\", \"with\": {\"code\": \"removal-denied\"}}\n\
         decision := {\"effect\": \"allow\", \"with\": {\"disposition\": \"purge\"}} if {\n  \
           input.actor.did == input.subject.did\n}\n\
         else := {\"effect\": \"allow\", \"with\": {\"disposition\": \"purge\"}} if {\n  \
           input.state.subject_member.role != \"admin\"\n}\n",
    )
    .await;

    let target = "did:key:zPurgeMe";
    let _ = seed_member_with_session(&fix, target, VtcRole::Member).await;

    // Caller does not pass `disposition`; member's preference is
    // `PolicyDefault` (the join-time default) → resolver consults
    // the policy → resolves to Purge → Member row is deleted.
    let (status, body) = admin_remove(&fix, target, json!({})).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(body["disposition"], "purge");
    // ACL and member both gone (purge semantic).
    assert!(get_acl_entry(&fix.acl_ks, target).await.unwrap().is_none());
}

// ---------------------------------------------------------------------------
// M2.14 — status-list flip on removal
// ---------------------------------------------------------------------------

/// Removing a member whose `status_list_index` is populated
/// flips the revocation bit. The slot remains assigned (spec
/// §6.2's never-reallocate invariant) so subsequent
/// allocations skip it.
#[tokio::test]
async fn admin_remove_flips_revocation_bit() {
    let fix = build_fixture().await;
    let target = "did:key:zHasSlot";
    let _ = seed_member_with_session(&fix, target, VtcRole::Member).await;

    // Pre-allocate a slot for the target by hand (the
    // approve-path that normally does this isn't exercised
    // here). The flip-on-removal path then has a real slot
    // to consult.
    let mut state = vtc_service::status_list::get_state(
        &fix.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await
    .unwrap()
    .expect("revocation state seeded");
    let slot = vtc_service::status_list::allocate(&mut state).expect("status list has capacity");
    vtc_service::status_list::store_state(&fix.status_lists_ks, &state)
        .await
        .unwrap();

    let mut member = vtc_service::members::get_member(&fix.members_ks, target)
        .await
        .unwrap()
        .expect("member seeded");
    member.status_list_index = Some(slot);
    vtc_service::members::store_member(&fix.members_ks, &member)
        .await
        .unwrap();

    // Before removal, the bit at `slot` is `0`.
    let pre = vtc_service::status_list::get_state(
        &fix.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!pre.is_set(slot as usize), "bit should start cleared");

    // Admin-remove.
    let (status, _) = admin_remove(&fix, target, json!({})).await;
    assert_eq!(status, StatusCode::OK);

    // Post: the bit is set + the slot remains assigned.
    let post = vtc_service::status_list::get_state(
        &fix.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        post.is_set(slot as usize),
        "bit must be flipped after remove"
    );
    assert!(
        post.assigned[slot as usize],
        "slot must stay assigned (no-reallocate invariant)"
    );
}

/// Self-remove flips the bit too — the flip lives in
/// `remove_inner` which both paths share.
#[tokio::test]
async fn self_remove_flips_revocation_bit() {
    let fix = build_fixture().await;
    let leaver = seed_party(&fix, VtcRole::Member).await;
    let target = leaver.did.as_str();

    // Pre-allocate a slot.
    let mut state = vtc_service::status_list::get_state(
        &fix.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await
    .unwrap()
    .unwrap();
    let slot = vtc_service::status_list::allocate(&mut state).unwrap();
    vtc_service::status_list::store_state(&fix.status_lists_ks, &state)
        .await
        .unwrap();
    let mut member = vtc_service::members::get_member(&fix.members_ks, target)
        .await
        .unwrap()
        .unwrap();
    member.status_list_index = Some(slot);
    vtc_service::members::store_member(&fix.members_ks, &member)
        .await
        .unwrap();

    let (status, _) = self_remove(&fix, &leaver, json!({})).await;
    assert_eq!(status, StatusCode::OK);

    let post = vtc_service::status_list::get_state(
        &fix.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(post.is_set(slot as usize));
}
