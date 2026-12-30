//! Integration coverage for `/v1/members/*` (Phase 1 M1.4–M1.6).
//!
//! Tests the wire shapes + auth gates of the list/show/update endpoints.
//!
//! Promotion to admin is **not** here: `vtc/members/update/0.1` declares
//! `adminRoleForbidden` and refuses `role: admin` (#1645). What remains of it
//! on this route is that refusal; the operation itself is `vtc/members/role/set`
//! (`tests/acl_canonical.rs`), and the passkey ceremony that elevates a
//! session for it lives in `tests/passkey_step_up.rs`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use vtc_audit::{AuditEnvelope, AuditEvent};
use vti_common::auth::session::{Session, SessionState, store_session};
use vti_common::store::KeyspaceHandle;

use vti_rooms_dtg::test_support::Party;

use vtc_service::acl::{VtcAclEntry, VtcRole, get_acl_entry, store_acl_entry};
use vtc_service::members::{Member, store_member};
use vtc_service::test_support::TestVtc;

/// The code `vtc/members/credentials/0.1` declares for an unknown member, read
/// from the generated bindings rather than spelled out (#1600).
const MEMBER_CREDENTIALS_ERR_NOT_FOUND: &str =
    vti_specs::vtc::members::credentials::v0_1::error_codes::NOT_FOUND.code;

use vti_specs::vtc::members as members_spec;

/// The codes the other `vtc/members/*` tasks declare, likewise generated.
const SHOW_ERR_NOT_FOUND: &str = members_spec::show::v0_1::error_codes::NOT_FOUND.code;
const UPDATE_ERR_NOT_FOUND: &str = members_spec::update::v0_1::error_codes::NOT_FOUND.code;
const UPDATE_ERR_ADMIN_ROLE_FORBIDDEN: &str =
    members_spec::update::v0_1::error_codes::ADMIN_ROLE_FORBIDDEN.code;
/// Consumer-minted (SPEC §8.5): the specification declares no code for an
/// administrator granting registry consent, so the service's own constant.
const UPDATE_ERR_CONSENT_GRANT_FORBIDDEN: &str =
    vta_sdk::protocols::members::MEMBER_UPDATE_ERR_CONSENT_GRANT_FORBIDDEN;
const ADMIN_REMOVE_ERR_NOT_FOUND: &str =
    members_spec::admin_remove::v0_1::error_codes::NOT_FOUND.code;
const PURGE_ERR_NOT_FOUND: &str = members_spec::purge::v0_1::error_codes::NOT_FOUND.code;
const PURGE_ERR_LAST_ADMINISTRATOR: &str =
    members_spec::purge::v0_1::error_codes::LAST_ADMINISTRATOR.code;
const SOLICIT_VMC_ERR_NOT_FOUND: &str =
    members_spec::solicit_vmc::v0_1::error_codes::NOT_FOUND.code;

/// The extended error code carried by a REST error body (`{"error", "code"}`).
fn rest_error_code(body: &Value) -> &str {
    body["code"].as_str().unwrap_or_default()
}

/// The error code carried by a `trust-task-error` payload.
fn tt_error_code(payload: &Value) -> &str {
    payload["code"].as_str().unwrap_or_default()
}

const RP_ORIGIN: &str = "https://vtc.example.com";
const LIST_TASK: &str = "https://trusttasks.org/spec/vtc/members/list/0.2";
const REMOVED_TASK: &str = "https://trusttasks.org/spec/vtc/members/removed/0.1";
const PURGE_TASK: &str = "https://trusttasks.org/spec/vtc/members/purge/0.1";
const SHOW_TASK: &str = "https://trusttasks.org/spec/vtc/members/show/0.1";
const UPDATE_TASK: &str = "https://trusttasks.org/spec/vtc/members/update/0.1";
const CREDENTIALS_TASK: &str = "https://trusttasks.org/spec/vtc/members/credentials/0.1";

const ADMIN_DID: &str = "did:key:zAdmin1";

struct Fixture {
    router: axum::Router,
    /// The key `admin_token`'s administrator signs with on the signed door.
    signer: Party,
    /// An ordinary admin session: `aal1`, no step-up elevation. Enough for
    /// every members operation *except* promotion to admin.
    admin_token: String,
    acl_ks: KeyspaceHandle,
    members_ks: KeyspaceHandle,
    #[allow(dead_code)]
    join_requests_ks: KeyspaceHandle,
    jwt_keys: std::sync::Arc<vti_common::auth::jwt::JwtKeys>,
    sessions_ks: KeyspaceHandle,
    // Owns the temp data dir + serves `router`'s state; must outlive them.
    _vtc: TestVtc,
}

async fn build_fixture() -> Fixture {
    // Role changes run through the role-change ceremony, which needs the
    // active decision policy + a credential signer to re-mint the role VAC
    // (with_signers) and webauthn for the promote UV ceremony (public_url).
    let vtc = TestVtc::builder()
        .with_audit(true)
        .with_signers(true)
        .with_public_url(RP_ORIGIN)
        .build()
        .await;

    vtc_service::policy::default::install_defaults(
        &vtc.state.policies_ks,
        &vtc.state.active_policies_ks,
    )
    .await
    .expect("install default policies");

    // Seed an admin ACL row so the admin DID resolves to a community admin.
    let now = vtc_service::auth::session::now_epoch();
    store_acl_entry(
        &vtc.state.acl_ks,
        &VtcAclEntry {
            did: ADMIN_DID.into(),
            role: VtcRole::Admin,
            label: Some("test admin".into()),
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

    // Mint a session row that matches the JWT we hand back. The
    // AuthClaims extractor requires both a valid JWT AND a matching
    // `session_id` row in the sessions keyspace. The claim is
    // tee-attested with a 1h TTL (the promote ceremony reads these).
    let session_id = "test-admin-session";
    let session = Session {
        session_id: session_id.into(),
        did: ADMIN_DID.into(),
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
    };
    store_session(&vtc.state.sessions_ks, &session)
        .await
        .unwrap();

    let admin_claims = vtc
        .jwt_keys
        .new_claims(
            ADMIN_DID.into(),
            session_id.into(),
            "admin".into(),
            vec![],
            3600,
            true,
        )
        .with_jti("test-jti");
    let admin_token = vtc.jwt_keys.encode(&admin_claims).unwrap();

    let acl_ks = vtc.state.acl_ks.clone();
    let members_ks = vtc.state.members_ks.clone();
    let join_requests_ks = vtc.state.join_requests_ks.clone();
    let router = vtc.router.clone();

    let jwt_keys = vtc.jwt_keys.clone();
    let sessions_ks = vtc.state.sessions_ks.clone();

    let signer = crate::common::signed::party_with_role(&vtc, VtcRole::Admin, &[]).await;
    Fixture {
        router,
        signer,
        admin_token,
        acl_ks,
        members_ks,
        join_requests_ks,
        jwt_keys,
        sessions_ks,
        _vtc: vtc,
    }
}

/// A second admin session carrying a **live step-up elevation** — what the
/// passkey step-up ceremony leaves behind, and the only thing that can promote
/// someone to admin. `elevation` is the window's remaining lifetime; pass a
/// past instant to build a lapsed one.
async fn stepped_up_admin_token(fix: &Fixture, remaining_secs: i64) -> String {
    let now = vtc_service::auth::session::now_epoch();
    let session_id = format!("stepped-up-{remaining_secs}");
    store_session(
        &fix.sessions_ks,
        &Session {
            session_id: session_id.clone(),
            did: ADMIN_DID.into(),
            challenge: String::new(),
            state: SessionState::Authenticated,
            created_at: now,
            last_seen: now,
            refresh_token: None,
            refresh_expires_at: None,
            tee_attested: false,
            amr: vec!["passkey".into()],
            acr: "aal2".into(),
            acr_expires_at: Some(now.saturating_add_signed(remaining_secs)),
            token_id: Some("test-jti".into()),
            session_pubkey_b58btc: None,
            not_after: None,
        },
    )
    .await
    .unwrap();
    let claims = fix
        .jwt_keys
        .new_claims(
            ADMIN_DID.into(),
            session_id,
            "admin".into(),
            vec![],
            3600,
            true,
        )
        .with_jti("test-jti")
        .with_aal(vec!["passkey".into()], "aal2");
    fix.jwt_keys.encode(&claims).unwrap()
}

async fn seed_member(fix: &Fixture, did: &str, role: VtcRole) {
    let now = vtc_service::auth::session::now_epoch();
    store_acl_entry(
        &fix.acl_ks,
        &VtcAclEntry {
            did: did.into(),
            admin: role.implied_authority(),
            delegated_by: None,
            role,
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
}

/// A super-admin (Admin, no contexts) with a real key, to sign as.
async fn super_admin(fix: &Fixture) -> Party {
    let who = Party::new();
    seed_member(fix, &who.did, VtcRole::Admin).await;
    who
}

/// `vtc/members/purge/0.1` for `did`, signed by `from`; the reply's status
/// and payload. The purge has no REST route.
async fn purge(fix: &Fixture, from: &Party, did: &str) -> (StatusCode, Value) {
    let mut doc = vta_sdk::trust_task_sign::build_unsigned(
        PURGE_TASK,
        json!({ "did": did }),
        &from.did,
        vtc_service::test_support::TEST_VTC_DID,
    )
    .unwrap();
    let key = vta_sdk::trust_task_sign::HolderKey::from_did_key(&from.did, &from.secret_multibase)
        .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
        .await
        .unwrap();
    let res = fix
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/trust-tasks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&doc).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let doc: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, doc["payload"].clone())
}

/// A request the suite sends; one to a route that is now a signed document
/// only is sent as that document (`crate::common::legacy`), signed by the
/// administrator `fix.admin_token` stands for.
async fn send(
    fix: &Fixture,
    method: &str,
    uri: &str,
    trust_task: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    send_signed_by(fix, method, uri, trust_task, token, body, &[]).await
}

/// [`send`], with further sessions the legacy shim may sign for: each
/// `(token, party)` maps a bearer token to the key its document is signed with.
async fn send_signed_by(
    fix: &Fixture,
    method: &str,
    uri: &str,
    trust_task: &str,
    token: Option<&str>,
    body: Option<Value>,
    extra: &[(&str, &Party)],
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("Trust-Task", trust_task);
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    let req = req
        .body(
            body.map(|v| Body::from(v.to_string()))
                .unwrap_or(Body::empty()),
        )
        .unwrap();
    let mut signers: Vec<(&str, &Party)> = vec![(fix.admin_token.as_str(), &fix.signer)];
    signers.extend_from_slice(extra);
    crate::common::legacy::send_json(&fix._vtc, &signers, req).await
}

// ---------------------------------------------------------------------------
// M1.4 — list + show
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_members_empty_returns_empty_items() {
    let fix = build_fixture().await;
    let (status, body) = send(
        &fix,
        "GET",
        "/v1/members",
        LIST_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(body["items"], json!([]));
    assert!(body["nextCursor"].is_null());
}

#[tokio::test]
async fn list_members_returns_seeded_members() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zMember1", VtcRole::Member).await;
    seed_member(&fix, "did:key:zMember2", VtcRole::Moderator).await;

    let (status, body) = send(
        &fix,
        "GET",
        "/v1/members",
        LIST_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let roles: Vec<&str> = items.iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert!(roles.contains(&"member"));
    assert!(roles.contains(&"moderator"));
}

#[tokio::test]
async fn list_members_skips_tombstoned_member_with_no_acl() {
    // A Tombstone/Historical departure deletes the ACL row but keeps the Member
    // row (`removed_at` set). The list join must skip it cleanly (not 500, not
    // surface it) — and, per the read path, without a corruption warning.
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zLive", VtcRole::Member).await;
    // A tombstoned member: Member row only (no ACL entry), `removed_at` set.
    let mut gone = Member::fresh("did:key:zGone");
    gone.tombstone();
    store_member(&fix.members_ks, &gone).await.unwrap();

    let (status, body) = send(
        &fix,
        "GET",
        "/v1/members",
        LIST_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "tombstoned member is skipped");
    assert_eq!(items[0]["did"], "did:key:zLive");
}

#[tokio::test]
async fn list_removed_returns_tombstoned_members_and_purge_deletes_them() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zLive", VtcRole::Member).await;
    // A tombstone: Member row only (no ACL), removed_at set.
    let mut gone = Member::fresh("did:key:zGone");
    gone.tombstone();
    store_member(&fix.members_ks, &gone).await.unwrap();

    // The removed list surfaces the tombstone (and only it).
    let (status, body) = send(
        &fix,
        "GET",
        "/v1/members/removed",
        REMOVED_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // `{removed: [...]}` since #1059 — the handler returned a bare array
    // until the witness compared it with its published schema.
    let removed = body["removed"].as_array().unwrap();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0]["did"], "did:key:zGone");
    assert_eq!(removed[0]["status"], "removed");

    // Purge it, signed by a super-admin (Admin role + no contexts). Every
    // purge first asks for the signer's passkey gesture, bound to it (VTI-B126).
    let admin = super_admin(&fix).await;
    let mut gesturer = crate::common::second_party::Gesturer::new();
    gesturer.enrol(&fix._vtc, &admin.did).await;
    let (status, body) = purge(&fix, &admin, "did:key:zGone").await;
    assert!(!status.is_success(), "{body}");
    gesturer
        .gesture(&fix._vtc, &admin, &json!({ "payload": body }))
        .await;
    let (status, body) = purge(&fix, &admin, "did:key:zGone").await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Now the removed list is empty — the row is gone for good.
    let (_, body) = send(
        &fix,
        "GET",
        "/v1/members/removed",
        REMOVED_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert!(body["removed"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn list_members_filter_by_role_drops_non_matching() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zMember1", VtcRole::Member).await;
    seed_member(&fix, "did:key:zMod1", VtcRole::Moderator).await;

    let (status, body) = send(
        &fix,
        "GET",
        "/v1/members?role=moderator",
        LIST_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["did"], "did:key:zMod1");
}

#[tokio::test]
async fn list_members_requires_admin_role() {
    let fix = build_fixture().await;
    let (status, _) = send(&fix, "GET", "/v1/members", LIST_TASK, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn show_member_returns_joined_response() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zM1", VtcRole::Issuer).await;

    let (status, body) = send(
        &fix,
        "GET",
        "/v1/members/did:key:zM1",
        SHOW_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    // `show` wraps the row as `{member: …}` (#1093).
    let body = &body["member"];
    assert_eq!(body["did"], "did:key:zM1");
    assert_eq!(body["role"], "issuer");
    assert!(body["joinedAt"].is_string());
    assert_eq!(body["publishConsent"], false);
    assert_eq!(body["departurePreference"], "policydefault");
}

#[tokio::test]
async fn show_member_rejects_malformed_did_path_param() {
    // P3.13: a path-param that isn't a well-formed DID is rejected at
    // the handler before it's ever used as a store key.
    let fix = build_fixture().await;
    let (status, _) = send(
        &fix,
        "GET",
        "/v1/members/not-a-did",
        SHOW_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn show_member_returns_404_for_unknown_did() {
    let fix = build_fixture().await;
    let (status, body) = send(
        &fix,
        "GET",
        "/v1/members/did:key:zNobody",
        SHOW_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(rest_error_code(&body), SHOW_ERR_NOT_FOUND, "{body}");
}

// ---------------------------------------------------------------------------
// #1215 — `vtc/members/credentials/0.1`
// ---------------------------------------------------------------------------

/// A signed-VC-shaped body, distinct per `id` so the test can tell which
/// stored document came back in which response member.
fn vc(id: &str, issuer: &str, subject: Value) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": id,
        "type": ["VerifiableCredential", "MembershipCredential"],
        "issuer": issuer,
        "credentialSubject": subject,
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "proofValue": "z3FXQdBGauhBXNZeYPvKjDkxU8vJmYKq1LrGe4tHnGZk9",
        },
    })
}

/// Every `MemberCredentialsRead` envelope in the store.
async fn credentials_read_events(fix: &Fixture) -> Vec<AuditEnvelope> {
    let raw = fix
        ._vtc
        .state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap();
    raw.iter()
        .filter_map(|(_, v)| serde_json::from_slice::<AuditEnvelope>(v).ok())
        .filter(|e| matches!(e.event, AuditEvent::MemberCredentialsRead(_)))
        .collect()
}

#[tokio::test]
async fn member_credentials_returns_the_stored_bodies_and_audits_the_read() {
    let fix = build_fixture().await;
    let did = "did:key:zCredHolder";
    seed_member(&fix, did, VtcRole::Member).await;

    // Populate the row the way issuance and receipt do.
    let grant = vc(
        "urn:uuid:grant-1",
        "did:web:community.example",
        json!({ "id": did }),
    );
    let role = vc(
        "urn:uuid:role-1",
        "did:web:community.example",
        json!({ "id": did }),
    );
    let ack = vc(
        "urn:uuid:ack-1",
        did,
        json!({ "id": "did:web:community.example", "digestMultibase": "zQmAck" }),
    );
    let mut member = vtc_service::members::get_member(&fix.members_ks, did)
        .await
        .unwrap()
        .unwrap();
    member.record_issued_credentials(grant.clone(), role.clone());
    member.record_member_vmc("urn:uuid:ack-1", ack.clone(), true);
    store_member(&fix.members_ks, &member).await.unwrap();

    let (status, body) = send(
        &fix,
        "GET",
        &format!("/v1/members/{did}/credentials"),
        CREDENTIALS_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(body["did"], did);
    assert_eq!(body["membershipCredential"], grant, "the grant, as stored");
    assert_eq!(body["roleCredential"], role, "the role VAC, as stored");
    assert_eq!(body["memberVmc"], ack, "the acknowledgement, as stored");
    assert!(body["memberVmcReceivedAt"].is_string(), "{body}");
    assert_eq!(body["memberVmcBound"], true);

    // The specification says a maintainer SHOULD record the read: one row,
    // naming the documents disclosed and never the bodies.
    let events = credentials_read_events(&fix).await;
    assert_eq!(events.len(), 1, "exactly one audit row per read");
    let AuditEvent::MemberCredentialsRead(data) = &events[0].event else {
        unreachable!("filtered on the variant");
    };
    assert_eq!(
        data.disclosed,
        vec!["membershipCredential", "roleCredential", "memberVmc"]
    );
    assert!(
        events[0].target_did_hash.is_some(),
        "the member is the target"
    );
}

/// A member holding nothing is a successful answer, not `notFound` — the
/// specification draws that line explicitly, and it is the case the task exists
/// to make visible.
#[tokio::test]
async fn member_credentials_for_a_member_holding_nothing_is_ok_and_unbound() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zBare", VtcRole::Member).await;

    let (status, body) = send(
        &fix,
        "GET",
        "/v1/members/did:key:zBare/credentials",
        CREDENTIALS_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(
        body,
        json!({ "did": "did:key:zBare", "memberVmcBound": false })
    );
}

#[tokio::test]
async fn member_credentials_for_an_unknown_member_is_the_declared_not_found() {
    let fix = build_fixture().await;
    let (status, body) = send(
        &fix,
        "GET",
        "/v1/members/did:key:zNobody/credentials",
        CREDENTIALS_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "got {body}");
    assert_eq!(
        rest_error_code(&body),
        MEMBER_CREDENTIALS_ERR_NOT_FOUND,
        "{body}"
    );
    assert!(
        credentials_read_events(&fix).await.is_empty(),
        "nothing was disclosed, so nothing is audited as a read"
    );
}

/// A departed member keeps a tombstoned row but no ACL entry. `members/show`
/// calls that not-found; this route must agree rather than answer for them.
#[tokio::test]
async fn member_credentials_for_a_departed_member_is_not_found() {
    let fix = build_fixture().await;
    let mut gone = Member::fresh("did:key:zGone");
    gone.tombstone();
    store_member(&fix.members_ks, &gone).await.unwrap();

    let (status, body) = send(
        &fix,
        "GET",
        "/v1/members/did:key:zGone/credentials",
        CREDENTIALS_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "got {body}");
    assert_eq!(
        rest_error_code(&body),
        MEMBER_CREDENTIALS_ERR_NOT_FOUND,
        "{body}"
    );
}

#[tokio::test]
async fn member_credentials_requires_authentication() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zM1", VtcRole::Member).await;
    let (status, _) = send(
        &fix,
        "GET",
        "/v1/members/did:key:zM1/credentials",
        CREDENTIALS_TASK,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Credential bodies are admin-only. A member — including the member whose
/// credentials they are — is refused: the task is an administrator's read.
#[tokio::test]
async fn member_credentials_refuses_a_non_admin() {
    let fix = build_fixture().await;
    let member = Party::new();
    seed_member(&fix, &member.did, VtcRole::Member).await;
    let token = fix._vtc.token(&member.did, "application", vec![]).await;
    let (status, body) = send_signed_by(
        &fix,
        "GET",
        &format!("/v1/members/{}/credentials", member.did),
        CREDENTIALS_TASK,
        Some(&token),
        None,
        &[(token.as_str(), &member)],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "got {body}");
    assert!(credentials_read_events(&fix).await.is_empty());
}

// ---------------------------------------------------------------------------
// M1.5 — PATCH
// ---------------------------------------------------------------------------

/// A community role carrying no administrative authority moves here, through
/// the role-change ceremony.
#[tokio::test]
async fn patch_member_role_member_to_a_custom_role_succeeds_and_emits_audit() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zM1", VtcRole::Member).await;

    let (status, body) = send(
        &fix,
        "PATCH",
        "/v1/members/did:key:zM1",
        UPDATE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "role": "custom:editor" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    // `update` wraps the row as `{member: …}` (#1094).
    let body = &body["member"];
    assert_eq!(body["role"], "custom:editor");

    // Confirm the on-disk ACL row reflects the change.
    let entry = vtc_service::acl::get_acl_entry(&fix.acl_ks, "did:key:zM1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.role, VtcRole::Custom("editor".into()));
    assert!(!entry.is_administrator());
}

/// `moderator` implies the `moderator` administrative role, so moving to it
/// changes administrative authority (VTI-ACL-030): this metadata door refuses
/// it with `adminRoleForbidden`, naming `vtc/members/role/set`, which carries the
/// passkey gesture bound to the move — and changes nothing.
#[tokio::test]
async fn patch_member_role_to_a_role_implying_admin_authority_is_refused() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zM1", VtcRole::Member).await;

    let (status, body) = send(
        &fix,
        "PATCH",
        "/v1/members/did:key:zM1",
        UPDATE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "role": "moderator" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
    assert_eq!(
        rest_error_code(&body),
        UPDATE_ERR_ADMIN_ROLE_FORBIDDEN,
        "{body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("vtc/members/role/set"),
        "{body}"
    );
    let entry = vtc_service::acl::get_acl_entry(&fix.acl_ks, "did:key:zM1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.role, VtcRole::Member);
}

/// `vtc/members/update/0.1` declares `adminRoleForbidden` and its consumer
/// conformance is "if `role` is `admin`, return it and change nothing".
///
/// This route carried the promotion — and its step-up — until #1645. What made
/// that untenable was not the wire shape: the community-role move reached the same
/// ACL row with no step-up at all, so the gate bounded one route rather than
/// the operation. Promotion now lives on the task defined for role
/// transitions, and the refusal here names it.
#[tokio::test]
async fn the_update_task_answers_with_the_admin_role_forbidden_code_its_spec_declares() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zM1", VtcRole::Member).await;

    // Even a session carrying a live step-up gets the refusal: it is the
    // field that is forbidden here, not the caller's authentication.
    let token = stepped_up_admin_token(&fix, 900).await;
    let (status, body) = send_signed_by(
        &fix,
        "PATCH",
        "/v1/members/did:key:zM1",
        UPDATE_TASK,
        Some(&token),
        Some(json!({ "role": "admin" })),
        &[(token.as_str(), &fix.signer)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
    assert_eq!(
        rest_error_code(&body),
        UPDATE_ERR_ADMIN_ROLE_FORBIDDEN,
        "{body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("vtc/members/role/set"),
        "the refusal must name the replacement task: {body}"
    );

    // "and change nothing".
    let entry = vtc_service::acl::get_acl_entry(&fix.acl_ks, "did:key:zM1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.role, VtcRole::Member);
}

/// The refusal is about the requested value, so it fires before the member
/// lookup — an unknown DID gets `adminRoleForbidden`, not `notFound`.
#[tokio::test]
async fn admin_role_forbidden_is_answered_before_the_member_is_looked_up() {
    let fix = build_fixture().await;
    let (status, body) = send(
        &fix,
        "PATCH",
        "/v1/members/did:key:zNobody",
        UPDATE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "role": "admin" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
    assert_eq!(
        rest_error_code(&body),
        UPDATE_ERR_ADMIN_ROLE_FORBIDDEN,
        "{body}"
    );
}

#[tokio::test]
async fn patch_member_profile_only_emits_member_updated() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zM1", VtcRole::Member).await;
    set_consent(&fix, "did:key:zM1", true).await;

    let (status, body) = send(
        &fix,
        "PATCH",
        "/v1/members/did:key:zM1",
        UPDATE_TASK,
        Some(&fix.admin_token),
        Some(json!({
            "publishConsent": false,
            "departurePreference": "purge",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    // `update` wraps the row as `{member: …}` (#1094).
    let body = &body["member"];
    assert_eq!(body["publishConsent"], false);
    assert_eq!(body["departurePreference"], "purge");
    // Role unchanged.
    assert_eq!(body["role"], "member");
}

// ─── registry consent: an administrator may withdraw it, never grant it ───
//
// Consent to trust-registry publication is the member's own privacy decision,
// given with `registryConsent` on `vtc/join-requests/submit`. An administrator
// may take a member down (`true → false`); `false → true` is refused with the
// consumer-minted `vtc/members/update:consentGrantForbidden` (SPEC §8.5).

/// Write `publish_consent` on a seeded member directly — what an admission
/// carrying `registryConsent` leaves behind.
async fn set_consent(fix: &Fixture, did: &str, consent: bool) {
    let mut m = vtc_service::members::get_member(&fix.members_ks, did)
        .await
        .unwrap()
        .unwrap();
    m.publish_consent = consent;
    store_member(&fix.members_ks, &m).await.unwrap();
}

async fn consent_of(fix: &Fixture, did: &str) -> bool {
    vtc_service::members::get_member(&fix.members_ks, did)
        .await
        .unwrap()
        .unwrap()
        .publish_consent
}

async fn patch_consent(fix: &Fixture, did: &str, body: Value) -> (StatusCode, Value) {
    send(
        fix,
        "PATCH",
        &format!("/v1/members/{did}"),
        UPDATE_TASK,
        Some(&fix.admin_token),
        Some(body),
    )
    .await
}

/// `false → true` is refused with the code, and the request changes nothing —
/// not the consent, and not the other fields it carried.
#[tokio::test]
async fn the_update_task_refuses_to_grant_registry_consent() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zM1", VtcRole::Member).await;

    let (status, body) = patch_consent(
        &fix,
        "did:key:zM1",
        json!({ "publishConsent": true, "departurePreference": "purge" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
    assert_eq!(
        rest_error_code(&body),
        UPDATE_ERR_CONSENT_GRANT_FORBIDDEN,
        "{body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("registryConsent"),
        "the refusal must say where consent comes from: {body}"
    );

    assert!(
        !consent_of(&fix, "did:key:zM1").await,
        "consent not granted"
    );
    let m = vtc_service::members::get_member(&fix.members_ks, "did:key:zM1")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        m.departure_preference,
        vtc_service::members::Disposition::Purge,
        "and nothing else in the request was applied"
    );
}

/// `true → false` — the takedown — is the administrator's to make.
#[tokio::test]
async fn the_update_task_withdraws_registry_consent() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zM1", VtcRole::Member).await;
    set_consent(&fix, "did:key:zM1", true).await;

    let (status, body) =
        patch_consent(&fix, "did:key:zM1", json!({ "publishConsent": false })).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(body["member"]["publishConsent"], false);
    assert!(!consent_of(&fix, "did:key:zM1").await);
}

/// Re-stating the current value is a no-op, not a grant, whichever value it
/// is: `true` on a consenting member is accepted, as is `false` on one who
/// has not consented.
#[tokio::test]
async fn restating_registry_consent_is_a_no_op() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zYes", VtcRole::Member).await;
    set_consent(&fix, "did:key:zYes", true).await;
    seed_member(&fix, "did:key:zNo", VtcRole::Member).await;

    let (status, body) =
        patch_consent(&fix, "did:key:zYes", json!({ "publishConsent": true })).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert!(consent_of(&fix, "did:key:zYes").await);

    let (status, body) =
        patch_consent(&fix, "did:key:zNo", json!({ "publishConsent": false })).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert!(!consent_of(&fix, "did:key:zNo").await);
}

/// The withdrawal reaches the registry: a published member whose consent an
/// administrator withdraws is removed on the next sync tick, and a refused
/// re-grant does not put them back.
#[tokio::test]
async fn withdrawn_registry_consent_unpublishes_the_member() {
    use vtc_service::registry::{
        MembershipSyncer, MockRegistryClient, RegistryHealth, SyncJob, SyncJobKind, get_record,
        store_sync_job,
    };

    let fix = build_fixture().await;
    let did = "did:key:zPublished";
    seed_member(&fix, did, VtcRole::Member).await;
    set_consent(&fix, did, true).await;

    let state = &fix._vtc.state;
    let mock = MockRegistryClient::new();
    let syncer = MembershipSyncer::new(
        state.audit_ks.clone(),
        state.sync_queue_ks.clone(),
        state.sync_cursor_ks.clone(),
        state.registry_records_ks.clone(),
        state.policies_ks.clone(),
        state.active_policies_ks.clone(),
        state.members_ks.clone(),
        std::sync::Arc::new(mock.clone()),
        RegistryHealth::new(),
        state.audit_writer.clone(),
        "did:webvh:vtc.example",
    );

    // Published, as an admission with consent would leave it.
    store_sync_job(
        &state.sync_queue_ks,
        &SyncJob::fresh(SyncJobKind::PublishMember, did),
    )
    .await
    .unwrap();
    syncer.tick().await.unwrap();
    assert!(mock.snapshot().await.contains_key(did), "published");
    assert!(
        get_record(&state.registry_records_ks, did)
            .await
            .unwrap()
            .is_some()
    );

    // The takedown: the route writes `MemberUpdated { publishConsent }`, which
    // the syncer's audit tail turns into a re-decision — and the record goes.
    let (status, body) = patch_consent(&fix, did, json!({ "publishConsent": false })).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    syncer.tick().await.unwrap();
    assert!(!mock.snapshot().await.contains_key(did), "unpublished");
    assert!(
        get_record(&state.registry_records_ks, did)
            .await
            .unwrap()
            .is_none(),
        "the local mirror no longer claims the record"
    );
    assert_eq!(mock.call_counts().await.delete, 1);

    // An administrator cannot put them back.
    let (status, body) = patch_consent(&fix, did, json!({ "publishConsent": true })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
    assert_eq!(
        rest_error_code(&body),
        UPDATE_ERR_CONSENT_GRANT_FORBIDDEN,
        "{body}"
    );
    syncer.tick().await.unwrap();
    assert!(
        !mock.snapshot().await.contains_key(did),
        "still unpublished"
    );
}

/// Re-review R2: a member's linked forge accounts are written only by
/// `git-ns/account/link`. An admin PATCH may neither set them — which would
/// hand the member any forge account, and the bridge that account's forge
/// role — nor wipe them by replacing `extensions`.
#[tokio::test]
async fn patch_member_extensions_cannot_write_or_wipe_linked_forge_accounts() {
    let fix = build_fixture().await;
    seed_member(&fix, "did:key:zM1", VtcRole::Member).await;
    let mut m = vtc_service::members::get_member(&fix.members_ks, "did:key:zM1")
        .await
        .unwrap()
        .unwrap();
    let linked = json!({ "github.com": { "id": "9120045", "login": "bob-builds", "linkedAt": "2026-09-23T10:02:14Z" } });
    m.extensions = json!({ "forges": linked.clone(), "org": "acme" });
    store_member(&fix.members_ks, &m).await.unwrap();

    let (status, body) = send(&fix,
        "PATCH",
        "/v1/members/did:key:zM1",
        UPDATE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "extensions": { "forges": { "github.com": { "id": "1", "login": "mallory" } } } })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");

    let (status, body) = send(
        &fix,
        "PATCH",
        "/v1/members/did:key:zM1",
        UPDATE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "extensions": { "org": "beta" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    let m = vtc_service::members::get_member(&fix.members_ks, "did:key:zM1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.extensions["org"], "beta");
    assert_eq!(
        m.extensions["forges"], linked,
        "the link survives a replace"
    );
}

#[tokio::test]
async fn patch_member_404_for_unknown_did() {
    let fix = build_fixture().await;
    let (status, body) = send(
        &fix,
        "PATCH",
        "/v1/members/did:key:zNobody",
        UPDATE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "publishConsent": true })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(rest_error_code(&body), UPDATE_ERR_NOT_FOUND, "{body}");
}

// ---------------------------------------------------------------------------
// Admin promotion is no longer reachable from this route (#1645). The checks
// the retired fused `promote-to-admin` endpoint carried — self-promotion
// refused, serialised, policy-governed, behind a live elevation — moved with
// it to `vtc/members/role/set` and are covered in `tests/acl_canonical.rs`; the
// invariants themselves are unit-tested in `ceremony::invariant`.
// ---------------------------------------------------------------------------

/// Removal must work on a member whose ACL entry is already gone.
///
/// `remove_inner` used to read the ACL entry first and 404 `member not found`
/// without one — which closed the only exit from the exact state an
/// `acl/revoke` aimed at a member leaves behind: a live member row, no
/// authorization, credentials unrevoked. The operator was told the member did
/// not exist while `members list` was warning about that very row, which is two
/// surfaces disagreeing about whether somebody is here.
#[tokio::test]
async fn removing_a_member_whose_acl_is_already_gone_succeeds() {
    let fix = build_fixture().await;
    // A live member row with no ACL entry — what an `acl/revoke` leaves.
    store_member(&fix.members_ks, &Member::fresh("did:key:zOrphan"))
        .await
        .unwrap();

    let (status, body) = send(
        &fix,
        "DELETE",
        "/v1/members/did:key:zOrphan",
        "https://trusttasks.org/spec/vtc/members/admin-remove/0.1",
        Some(&fix.admin_token),
        Some(json!({ "reason": "clearing an orphaned member row" })),
    )
    .await;
    assert_ne!(
        status,
        StatusCode::NOT_FOUND,
        "a member row with no ACL entry is still a member to remove: {body}"
    );
    assert!(
        status.is_success(),
        "removal should succeed: {status} {body}"
    );
}

/// A DID with neither row is still genuinely absent — the guard must not turn
/// "not found" into "removed nothing, successfully".
#[tokio::test]
async fn removing_a_did_with_no_rows_at_all_is_still_not_found() {
    let fix = build_fixture().await;
    let (status, body) = send(
        &fix,
        "DELETE",
        "/v1/members/did:key:zNeverExisted",
        "https://trusttasks.org/spec/vtc/members/admin-remove/0.1",
        Some(&fix.admin_token),
        Some(json!({ "reason": "clearing an orphaned member row" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(rest_error_code(&body), ADMIN_REMOVE_ERR_NOT_FOUND, "{body}");
}

/// `purge/0.1` declares both refusals: nothing to purge, and a purge that
/// would leave the community with no administrator.
#[tokio::test]
async fn the_purge_task_answers_with_the_codes_its_spec_declares() {
    let fix = build_fixture().await;
    // The signer is made the community's only administrator.
    for did in [ADMIN_DID, fix.signer.did.as_str()] {
        vtc_service::acl::delete_acl_entry(&fix.acl_ks, did)
            .await
            .unwrap();
    }
    let admin = super_admin(&fix).await;

    let (status, body) = purge(&fix, &admin, "did:key:zNeverHere").await;
    assert!(!status.is_success(), "{body}");
    assert_eq!(tt_error_code(&body), PURGE_ERR_NOT_FOUND, "{body}");

    let (status, body) = purge(&fix, &admin, &admin.did).await;
    assert!(!status.is_success(), "{body}");
    assert_eq!(tt_error_code(&body), PURGE_ERR_LAST_ADMINISTRATOR, "{body}");
    assert!(
        get_acl_entry(&fix.acl_ks, &admin.did)
            .await
            .unwrap()
            .is_some(),
        "the refusal wrote nothing"
    );
}

/// `solicit-vmc:notFound` — no active member, including one who has left.
#[tokio::test]
async fn soliciting_a_vmc_from_a_non_member_is_the_declared_not_found() {
    let fix = build_fixture().await;
    let mut gone = Member::fresh("did:key:zDeparted");
    gone.tombstone();
    store_member(&fix.members_ks, &gone).await.unwrap();
    for did in ["did:key:zNobody", "did:key:zDeparted"] {
        let (status, body) = send(
            &fix,
            "POST",
            &format!("/v1/members/{did}/request-vmc"),
            "https://trusttasks.org/spec/vtc/members/solicit-vmc/0.1",
            Some(&fix.admin_token),
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{did}: {body}");
        assert_eq!(rest_error_code(&body), SOLICIT_VMC_ERR_NOT_FOUND, "{body}");
    }
}
