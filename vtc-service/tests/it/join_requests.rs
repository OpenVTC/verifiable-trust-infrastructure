//! Integration coverage for `/v1/join-requests/*` (M1.7–M1.10).
//!
//! Exercises the REST surface end-to-end through `Router::oneshot`.
//! DIDComm twin is covered separately by unit-testing the
//! handler's `submit_inner` invocation pattern; an end-to-end
//! DIDComm round-trip needs the mediator harness and lives in
//! `vti-e2e-tests`.

use std::sync::Arc;
use std::time::SystemTime;

use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_tdk::secrets_resolver::secrets::Secret;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vtc_audit::{AuditEnvelope, AuditEvent, CredentialIssuedData, MemberAddedData};
use vti_common::auth::session::{Session, SessionState, store_session};
use vti_common::store::KeyspaceHandle;

use vtc_service::acl::{VtcAclEntry, VtcRole, get_acl_entry, store_acl_entry};
use vtc_service::members::get_member;
use vtc_service::server::AppState;
use vtc_service::test_support::TestVtc;

/// Mirror of the constant in `vtc_service::join::ops::submit`
/// — the route module is `pub(crate)` so we can't import it from a
/// test. Keeping a single-line copy here is cheaper than widening
/// the module's visibility for one test.
const RP_ORIGIN: &str = "https://vtc.example.com";
// The holder-facing verbs are now Trust Task **document** types (the `/spec/`
// canonical form the dispatcher routes on).
const SUBMIT_TASK: &str = "https://trusttasks.org/spec/vtc/join-requests/submit/0.3";
// `accept` is retired — the join close-the-loop is `members/vmc` with a
// `requestId` (one credential-delivery path).
const VMC_TASK: &str = "https://trusttasks.org/spec/vtc/members/vmc/0.1";
const MANIFEST_TASK: &str = "https://trusttasks.org/spec/vtc/join-requests/manifest/0.4";
const STATUS_TASK: &str = "https://trusttasks.org/spec/vtc/join-requests/status/0.1";
// The admin verbs remain header-gated REST routes (unchanged) — flat URIs.
// The admin GET list shares the submit mount, so it gates on the flat submit URI.
const LIST_TASK: &str = "https://trusttasks.org/spec/vtc/join-requests/list/0.2";
const SHOW_TASK: &str = "https://trusttasks.org/spec/vtc/join-requests/show/0.1";
const DECIDE_TASK: &str = "https://trusttasks.org/spec/vtc/join-requests/decide/0.1";
// The vetting admin reads and the community branding + requested-attributes
// reads/writes are signed documents only since #1858 — their admin-bearer
// REST mounts (`GET/PUT /v1/vetting/{vetters,auto-grant,revocations}`,
// `GET/PUT /v1/community/{branding,requested-attributes}`) had no caller left
// once `vtc-client` and the admin console signed them instead.
const VETTER_GRANTS_LIST_TASK: &str =
    "https://trusttasks.org/spec/vtc/vetting/vetters/grants/list/0.1";
const AUTO_GRANT_SHOW_TASK: &str = "https://trusttasks.org/spec/vtc/vetting/auto-grant/show/0.1";
const AUTO_GRANT_UPDATE_TASK: &str =
    "https://trusttasks.org/spec/vtc/vetting/auto-grant/update/0.1";
const REVOCATIONS_LIST_TASK: &str = "https://trusttasks.org/spec/vtc/vetting/revocations/list/0.1";
const BRANDING_SHOW_TASK: &str = "https://trusttasks.org/spec/vtc/community/branding/show/0.1";
const BRANDING_UPDATE_TASK: &str = "https://trusttasks.org/spec/vtc/community/branding/update/0.1";
const REQUESTED_ATTRIBUTES_UPDATE_TASK: &str =
    "https://trusttasks.org/spec/vtc/community/requested-attributes/update/0.1";
/// The VTC DID the fixture configures — the issuer of every VMC and the
/// community a reciprocal VC must acknowledge.
const VTC_DID: &str = "did:webvh:vtc.example.com:abc";
/// Member seed shared by `applicant_pair` (so a `LocalSigner` over the
/// same seed signs reciprocal VCs that verify against the member did:key).
const MEMBER_SEED: [u8; 32] = [0xCD; 32];
const POLICY_UPLOAD_TASK: &str = "https://trusttasks.org/spec/policy/upsert/0.3";
const POLICY_ACTIVATE_TASK: &str = "https://trusttasks.org/spec/policy/activate/0.1";

const ADMIN_DID: &str = "did:key:zAdmin1";

struct Fixture {
    router: axum::Router,
    state: AppState,
    /// The key `admin_token`'s administrator signs with on the signed door.
    signer: vti_rooms_dtg::test_support::Party,
    admin_token: String,
    acl_ks: KeyspaceHandle,
    members_ks: KeyspaceHandle,
    #[allow(dead_code)]
    join_requests_ks: KeyspaceHandle,
    // Owns the temp data dir + serves `router`'s state; must outlive them.
    _vtc: TestVtc,
}

async fn build_fixture() -> Fixture {
    // M2.12 credential signer — deterministic seed so the tests can
    // reconstruct it and verify issued VMC/VAC proofs against it.
    let credential_signer = Arc::new(vtc_service::credentials::LocalSigner::from_ed25519_seed(
        "did:webvh:vtc.example.com:abc".into(),
        &[0xCC; 32],
    ));
    let vtc = TestVtc::builder()
        .with_audit(true)
        .with_public_url(RP_ORIGIN)
        .with_credential_signer(credential_signer)
        .build()
        .await;

    // Install workspace-shipped default policies the same way
    // `server::run` does at boot (M2.5). The submit handler evaluates
    // `join.rego` against every submission, so an empty active-policy set
    // would fail closed.
    vtc_service::policy::default::install_defaults(
        &vtc.state.policies_ks,
        &vtc.state.active_policies_ks,
    )
    .await
    .expect("install default policies");

    // M2.10 + M2.12: seed both status lists so the approve handler can
    // allocate a slot when issuing the VMC.
    for purpose in [
        affinidi_status_list::StatusPurpose::Revocation,
        affinidi_status_list::StatusPurpose::Suspension,
    ] {
        let url = format!("{RP_ORIGIN}/v1/status-lists/{purpose}");
        vtc_service::status_list::ensure_initial(&vtc.state.status_lists_ks, purpose.clone(), url)
            .await
            .expect("ensure_initial status list");
    }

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

    let session_id = "test-admin-session";
    store_session(
        &vtc.state.sessions_ks,
        &Session {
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
        },
    )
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

    let state = vtc.state.clone();
    let acl_ks = vtc.state.acl_ks.clone();
    let members_ks = vtc.state.members_ks.clone();
    let join_requests_ks = vtc.state.join_requests_ks.clone();
    let router = vtc.router.clone();

    let signer = crate::common::signed::party_with_role(&vtc, VtcRole::Admin, &[]).await;
    Fixture {
        router,
        state,
        signer,
        admin_token,
        acl_ks,
        members_ks,
        join_requests_ks,
        _vtc: vtc,
    }
}

/// The single Trust Task document endpoint the holder-facing join verbs now
/// post to (routing is by the document `type`, not the URL).
const TRUST_TASKS_URI: &str = "/v1/trust-tasks";

/// An `issuedAt` inside the spine's acceptance window (VTI-OPS-024).
///
/// This was the literal `2026-01-01T00:00:00Z` until #1641, which is a date
/// that has since passed: a fixture that predates the window it is now
/// measured against is refused as `expired`, whatever the test is about.
/// `now` is also what every real producer stamps.
fn issued_now() -> String {
    vtc_service::clock::secs(SystemTime::now())
}

/// Sign a Trust Task **document** (`type` = `typ`, `payload` = `payload`) with
/// the shared applicant key, producing the `eddsa-jcs-2022` holder proof the
/// REST path authenticates on. `recipient` = the test VTC DID (the replay
/// binding) and a far-future `expiresAt`. Returns `(applicant_did, document)`.
async fn signed_trust_task(typ: &str, payload: Value) -> (String, Value) {
    signed_trust_task_seed(&[0xCD; 32], typ, payload).await
}

/// As [`signed_trust_task`] but with an explicit Ed25519 seed — lets a test
/// sign as a *different* holder (e.g. to exercise the issuer/signer mismatch
/// rejection).
async fn signed_trust_task_seed(seed: &[u8; 32], typ: &str, payload: Value) -> (String, Value) {
    let mut secret = Secret::generate_ed25519(None, Some(seed));
    let pub_mb = secret
        .get_public_keymultibase()
        .expect("applicant pubkey multibase");
    let did = format!("did:key:{pub_mb}");
    // For did:key the verification method fragment is the multibase itself —
    // what `DidKeyResolver` resolves during proof verification.
    secret.id = format!("{did}#{pub_mb}");
    let mut doc = json!({
        "type": typ,
        "id": format!("urn:uuid:{}", Uuid::new_v4()),
        "issuer": did,
        "recipient": vtc_service::test_support::TEST_VTC_DID,
        "issuedAt": issued_now(),
        "expiresAt": "2099-01-01T00:00:00Z",
        "payload": payload,
    });
    let proof = DataIntegrityProof::sign(&doc, &secret, SignOptions::new())
        .await
        .expect("sign Trust Task document");
    doc.as_object_mut()
        .unwrap()
        .insert("proof".into(), serde_json::to_value(proof).unwrap());
    (did, doc)
}

/// A signed submit Trust Task document for `vp` (the common case:
/// `registryConsent = false`, no extensions).
async fn submit_doc(vp: &Value) -> (String, Value) {
    signed_trust_task(
        SUBMIT_TASK,
        json!({ "vp": vp, "registryConsent": false, "extensions": null }),
    )
    .await
}

/// POST a Trust Task document to the single `/v1/trust-tasks` endpoint. No
/// `Trust-Task` header — the document's own `type` is the verb.
async fn post_tt(router: &axum::Router, doc: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(TRUST_TASKS_URI)
        .header("content-type", "application/json")
        .body(Body::from(doc.to_string()))
        .unwrap();
    let res = router.clone().oneshot(req).await.expect("oneshot");
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json)
}

/// The `payload` of a Trust Task `#response` document.
fn tt_payload(doc: &Value) -> Value {
    doc.get("payload")
        .cloned()
        .unwrap_or_else(|| panic!("Trust Task response has no payload: {doc}"))
}

/// The `verdict.effect` string of a submit `#response` document.
fn verdict_effect(doc: &Value) -> String {
    doc.pointer("/payload/verdict/effect")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("no verdict.effect in {doc}"))
        .to_string()
}

/// The framework error `code` of a `trust-task-error` document.
fn tt_error_code(doc: &Value) -> String {
    doc.pointer("/payload/code")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("no payload.code in {doc}"))
        .to_string()
}

fn applicant_pair() -> (SigningKey, String) {
    let sk = SigningKey::from_bytes(&[0xCD; 32]);
    let pub_bytes = sk.verifying_key().to_bytes();
    let did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&pub_bytes);
    (sk, did)
}

/// A request to a route that is now a signed document only, sent as that
/// document (`crate::common::legacy`), signed by the administrator `admin_token`
/// stands for.
async fn send_as_admin(
    fix: &Fixture,
    method: &str,
    uri: &str,
    _trust_task: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    let req = req
        .body(
            body.map(|v| Body::from(v.to_string()))
                .unwrap_or(Body::empty()),
        )
        .unwrap();
    crate::common::legacy::send_json(&fix._vtc, &[(fix.admin_token.as_str(), &fix.signer)], req)
        .await
}

async fn send(
    router: &axum::Router,
    method: &str,
    uri: &str,
    trust_task: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("Trust-Task", trust_task);
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    let res = router
        .clone()
        .oneshot(
            req.body(
                body.map(|v| Body::from(v.to_string()))
                    .unwrap_or(Body::empty()),
            )
            .unwrap(),
        )
        .await
        .expect("oneshot");
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json)
}

// ---------------------------------------------------------------------------
// M1.8.1 — REST submit
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rest_submit_happy_path_persists_pending() {
    let fix = build_fixture().await;
    let vp = json!({ "type": "VerifiablePresentation" });
    let (_did, doc) = submit_doc(&vp).await;

    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    // The default policy refers the request to an admin (request persisted
    // Pending); the document proof authenticated the holder.
    assert_eq!(verdict_effect(&body), "refer");
    assert!(tt_payload(&body)["requestId"].is_string());
}

#[tokio::test]
async fn rest_submit_rejects_wrong_signer() {
    // The document proof verifies, but its signer (the real `did:key`) does not
    // match the document `issuer` — an impersonation attempt. The dispatcher
    // rejects it `permissionDenied` (403).
    let fix = build_fixture().await;
    let vp = json!({});
    let (_did, mut doc) = submit_doc(&vp).await;
    doc["issuer"] = json!("did:key:z6MkpwrongIssuerDidThatIsNotTheSigner");

    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "got {body}");
    assert_eq!(tt_error_code(&body), "permissionDenied");
}

#[tokio::test]
async fn rest_submit_rejects_missing_holder_proof() {
    // `vtc/join-requests/submit/0.3` declares `proof` REQUIRED, so a document
    // carrying none is refused by the spine before any handler runs, with the
    // framework's own code for exactly that (SPEC §7.2 item 7, VTI-OPS-020).
    //
    // It used to reach `resolve_holder` and come back `permissionDenied` (403)
    // — "nobody is authenticated" rather than "you did not sign this", which
    // sent an applicant looking at their credentials instead of at their
    // client. The refusal is the same; the reason it gives is now the true
    // one. 422 is the flat "understood, well-formed, and refused" bucket the
    // HTTPS binding §4 puts every such code in — see
    // `rest_submit_rejects_a_foreign_recipient` for why that matters.
    let fix = build_fixture().await;
    let vp = json!({});
    let (_did, mut doc) = submit_doc(&vp).await;
    doc.as_object_mut().unwrap().remove("proof");

    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "got {body}");
    assert_eq!(tt_error_code(&body), "proofRequired");
}

// P0.13 — replay / freshness / audience binding + per-applicant dedup.

#[tokio::test]
async fn rest_submit_dedups_an_open_request_for_the_same_applicant() {
    // A captured document replayed while a request is still open is refused, and
    // a second concurrent submit can't accumulate a second open row.
    let fix = build_fixture().await;
    let vp = json!({ "type": "VerifiablePresentation" });

    let (_did, doc) = submit_doc(&vp).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(verdict_effect(&body), "refer");

    // Duplicate while the first request is still open → a business-rule
    // conflict (422), carrying the consumer-minted code that names the request
    // in the way. A client that does not know the code reads `taskFailed`
    // instead, by SPEC.md §8.5's fallback rule.
    let (_did2, doc2) = submit_doc(&vp).await;
    let (status2, body2) = post_tt(&fix.router, doc2).await;
    assert_eq!(
        status2,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a second open request for one applicant must be a business-rule conflict: {body2}"
    );
    assert_eq!(
        tt_error_code(&body2),
        vta_sdk::protocols::join_requests::JOIN_REQUEST_SUBMIT_ERR_REQUEST_ALREADY_OPEN
    );
    // `pending` here, not `deferred`: the default policy refers this request to
    // an admin, so it is the community that owes the next move.
    assert_eq!(body2.pointer("/payload/details/status").unwrap(), "pending");
}

/// VTI-B132: concurrent submissions by one applicant. The open-request check
/// and the store were separated by awaits, so every concurrent submission
/// found no open request and each stored one. They are serialised per
/// applicant now: one is stored and the rest are `requestAlreadyOpen`.
#[tokio::test]
async fn vti_b132_concurrent_submissions_store_one_open_request() {
    let fix = build_fixture().await;
    let vp = json!({ "type": "VerifiablePresentation" });
    let (did, d1) = submit_doc(&vp).await;
    let (_, d2) = submit_doc(&vp).await;
    let (_, d3) = submit_doc(&vp).await;
    let (_, d4) = submit_doc(&vp).await;

    let (a, b, c, d) = tokio::join!(
        post_tt(&fix.router, d1),
        post_tt(&fix.router, d2),
        post_tt(&fix.router, d3),
        post_tt(&fix.router, d4),
    );
    let mut stored = 0;
    for (status, body) in [a, b, c, d] {
        if status == StatusCode::OK {
            stored += 1;
        } else {
            assert_eq!(
                tt_error_code(&body),
                vta_sdk::protocols::join_requests::JOIN_REQUEST_SUBMIT_ERR_REQUEST_ALREADY_OPEN,
                "a losing submission is answered requestAlreadyOpen: {body}"
            );
        }
    }
    assert_eq!(stored, 1, "exactly one concurrent submission is stored");
    let open = vtc_service::join::list_join_requests(&fix.join_requests_ks)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.applicant_did == did)
        .count();
    assert_eq!(open, 1, "one request row for the applicant");
}

#[tokio::test]
async fn rest_submit_refuses_a_current_member_before_review() {
    // A current (ACL-present) member applying again is refused at submit with
    // the consumer-minted `alreadyMember`, and nothing is queued: before this,
    // the request reached an administrator and failed only when they approved
    // it (`approve_409_when_duplicate_acl_exists`).
    let fix = build_fixture().await;
    let (_sk, applicant_did) = applicant_pair();
    let now = vtc_service::auth::session::now_epoch();
    store_acl_entry(
        &fix.acl_ks,
        &VtcAclEntry {
            did: applicant_did.clone(),
            role: VtcRole::Member,
            label: None,
            admin: VtcRole::Member.implied_authority(),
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

    let (_did, doc) = submit_doc(&json!({ "type": "VerifiablePresentation" })).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "got {body}");
    assert_eq!(
        tt_error_code(&body),
        vta_sdk::protocols::join_requests::JOIN_REQUEST_SUBMIT_ERR_ALREADY_MEMBER
    );
    assert!(
        vtc_service::join::orchestrate::find_open_request(&fix.join_requests_ks, &applicant_did)
            .await
            .unwrap()
            .is_none(),
        "a refused member's application must not be queued for review"
    );
}

#[tokio::test]
async fn rest_submit_rejects_a_foreign_recipient() {
    // The replay binding is the document `recipient`: a document addressed to a
    // different community is rejected `wrongRecipient` (422), replacing the
    // bespoke `audience` field.
    //
    // 422, not 403: the HTTPS binding spec §4 puts every "understood,
    // well-formed, and refused" code in one flat bucket, so a prober cannot
    // tell wrongRecipient from expired from proofInvalid by status line alone.
    let fix = build_fixture().await;
    let vp = json!({});
    let (_did, mut doc) = submit_doc(&vp).await;
    doc["recipient"] = json!("did:webvh:other.example.com:xyz");

    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a document addressed to another community must be rejected: {body}"
    );
    assert_eq!(tt_error_code(&body), "wrongRecipient");
}

#[tokio::test]
async fn rest_submit_rejects_an_expired_document() {
    // Freshness is the document `expiresAt`: a stale (expired) document is
    // rejected `expired` (422), replacing the bespoke `created` window. Same
    // flat bucket as `wrongRecipient` above — see that test for why.
    //
    // Both timestamps are set, and the order between them is the point.
    // `expired` names a document that **was** once acceptable; SPEC §7.2 item
    // 13 makes an `expiresAt` at or before its `issuedAt` `malformedRequest`
    // instead, because such a document was never acceptable at any instant. A
    // lone far-past `expiresAt` beside a fresh `issuedAt` is that second case,
    // and asserting `expired` on it would pin the wrong rule.
    let fix = build_fixture().await;
    let vp = json!({});
    let (_did, mut doc) = submit_doc(&vp).await;
    let now = SystemTime::now();
    doc["issuedAt"] = json!(vtc_service::clock::secs(
        now - vtc_service::clock::minutes(5)
    ));
    doc["expiresAt"] = json!(vtc_service::clock::secs(
        now - vtc_service::clock::minutes(1)
    ));

    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "an expired document must be rejected: {body}"
    );
    assert_eq!(tt_error_code(&body), "expired");
}

// ---------------------------------------------------------------------------
// M1.9.1 — list + show
// ---------------------------------------------------------------------------

async fn submit_pending(fix: &Fixture) -> Uuid {
    let vp = json!({"a":"b"});
    let (_did, doc) = submit_doc(&vp).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "submit_pending: {body}");
    Uuid::parse_str(tt_payload(&body)["requestId"].as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn list_returns_pending_by_default() {
    let fix = build_fixture().await;
    let id = submit_pending(&fix).await;
    let (status, body) = send_as_admin(
        &fix,
        "GET",
        "/v1/join-requests",
        LIST_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], id.to_string());
    assert_eq!(items[0]["status"], "pending");
}

#[tokio::test]
async fn show_returns_full_request_including_vp() {
    let fix = build_fixture().await;
    let id = submit_pending(&fix).await;
    let (status, body) = send_as_admin(
        &fix,
        "GET",
        &format!("/v1/join-requests/{id}"),
        SHOW_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    // `show` wraps the row as `{request: …}` (#1093).
    let body = &body["request"];
    assert_eq!(body["status"], "pending");
    assert!(body["vp"].is_object());
}

// ---------------------------------------------------------------------------
// M1.10.1 — decide (approved / rejected); supersedes approve + reject
// ---------------------------------------------------------------------------

#[tokio::test]
async fn approve_writes_acl_and_member_atomically() {
    let fix = build_fixture().await;
    let (_sk, applicant_did) = applicant_pair();
    let (_d, doc) = submit_doc(&json!({})).await;
    let (_, body) = post_tt(&fix.router, doc).await;
    let id = body["payload"]["requestId"].as_str().unwrap();

    let (status, body) = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "approved" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(body["status"], "approved");

    let acl = get_acl_entry(&fix.acl_ks, &applicant_did)
        .await
        .unwrap()
        .expect("ACL row written");
    assert_eq!(acl.role, VtcRole::Member);

    let member = get_member(&fix.members_ks, &applicant_did)
        .await
        .unwrap()
        .expect("Member row written");
    assert_eq!(member.did, applicant_did);

    // M2.12: approve now mints a VMC + role VAC and stamps the
    // pointers on the Member row.
    assert!(
        member.status_list_index.is_some(),
        "approve must allocate a status-list slot"
    );
    let vmc_id = member.current_vmc_id.as_deref().expect("VMC id stamped");
    let credential_id = member
        .current_role_vac_id
        .as_deref()
        .expect("VAC id stamped");
    assert!(vmc_id.starts_with("urn:uuid:"), "got {vmc_id}");
    assert!(
        credential_id.starts_with("urn:uuid:"),
        "got {credential_id}"
    );

    // Response carries the signed VCs inline.
    let vmc = &body["vmc"];
    let role_vac = &body["roleVac"];
    assert_eq!(vmc["id"], vmc_id);
    assert_eq!(credential_id, role_vac["id"].as_str().unwrap());

    // VMC carries the credentialStatus block pointing at the
    // allocated slot.
    let slot = member.status_list_index.unwrap();
    let cs = &vmc["credentialStatus"];
    assert_eq!(cs["statusPurpose"], "revocation");
    assert_eq!(cs["statusListIndex"], slot.to_string());

    // Both VCs verify against the fixture's signer.
    let signer = vtc_service::credentials::LocalSigner::from_ed25519_seed(
        "did:webvh:vtc.example.com:abc".into(),
        &[0xCC; 32],
    );
    let vmc_vc: affinidi_vc::VerifiableCredential =
        serde_json::from_value(vmc.clone()).expect("VMC parses");
    signer.verify(&vmc_vc).expect("VMC proof must verify");
    let vec_vc: affinidi_vc::VerifiableCredential =
        serde_json::from_value(role_vac.clone()).expect("VAC parses");
    signer.verify(&vec_vc).expect("VAC proof must verify");
}

#[tokio::test]
async fn approve_409_when_duplicate_acl_exists() {
    let fix = build_fixture().await;
    let (_sk, applicant_did) = applicant_pair();
    let (_d, doc) = submit_doc(&json!({})).await;
    let (_, body) = post_tt(&fix.router, doc).await;
    let id = body["payload"]["requestId"].as_str().unwrap();

    // Pre-existing ACL row collides with the approve write.
    let now = vtc_service::auth::session::now_epoch();
    store_acl_entry(
        &fix.acl_ks,
        &VtcAclEntry {
            did: applicant_did.clone(),
            role: VtcRole::Member,
            label: None,
            admin: VtcRole::Member.implied_authority(),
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

    let (status, _) = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "approved" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn reject_leaves_no_acl_or_member_rows() {
    let fix = build_fixture().await;
    let (_sk, applicant_did) = applicant_pair();
    let (_d, doc) = submit_doc(&json!({})).await;
    let (_, body) = post_tt(&fix.router, doc).await;
    let id = body["payload"]["requestId"].as_str().unwrap();

    let (status, body) = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "rejected", "reason": "policy says no" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(body["status"], "rejected");

    assert!(
        get_acl_entry(&fix.acl_ks, &applicant_did)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        get_member(&fix.members_ks, &applicant_did)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn approve_404_for_unknown_id() {
    let fix = build_fixture().await;
    let id = Uuid::new_v4();
    let (status, _) = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "approved" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn approve_409_when_request_already_decided() {
    let fix = build_fixture().await;
    let (_d, doc) = submit_doc(&json!({})).await;
    let (_, body) = post_tt(&fix.router, doc).await;
    let id = body["payload"]["requestId"].as_str().unwrap();

    // First approve — succeeds.
    let _ = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "approved" })),
    )
    .await;
    // Second approve — 409.
    let (status, _) = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "approved" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn reject_rejects_overlong_reason() {
    let fix = build_fixture().await;
    let id = submit_pending(&fix).await;

    let huge = "x".repeat(1025);
    let (status, _) = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "rejected", "reason": huge })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// Auth gating sanity check
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// M2.6 — Policy step at submit time
// ---------------------------------------------------------------------------

/// Make this community admit automatically on a criterion that asks for
/// nothing, and nothing else: the policy under test is then what decides.
/// Without it a submission meets only the default `review` criterion, which no
/// policy can turn into an admission.
async fn admit_automatically(fix: &Fixture) {
    use vtc_service::schemas::accepts::{AcceptsCriterion, Admission, store_accepts};
    clear_criteria(fix).await;
    store_accepts(
        &fix.state.schemas_ks,
        &AcceptsCriterion::new("open", Admission::Automatic, ADMIN_DID),
    )
    .await
    .expect("store the open criterion");
}

/// Remove every published criterion — the defaults included.
async fn clear_criteria(fix: &Fixture) {
    for c in vtc_service::schemas::list_accepts(&fix.state.schemas_ks)
        .await
        .unwrap()
    {
        vtc_service::schemas::delete_accepts(&fix.state.schemas_ks, &c.id)
            .await
            .unwrap();
    }
}

/// Upload + activate a join policy. The active pointer is flipped
/// server-side; subsequent submits see the new policy's semantics.
///
/// The join policy decides authority, so changing it takes an unrestricted
/// administrator's passkey gesture and a second one's consent (VTI-VTC-022).
/// A pair of administrators who can give both makes the change.
async fn activate_join_policy(fix: &Fixture, source: &str) {
    let gated = crate::common::second_party::GatedAdmin::new(&fix._vtc).await;
    let (status, doc) = gated
        .call(
            &fix._vtc,
            POLICY_UPLOAD_TASK,
            json!({ "name": "join", "module": source, "ext": { "org.openvtc.purpose": "join" } }),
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
            json!({ "id": id, "purpose": "join" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "activate failed: {doc}");
}

async fn activate_deny_all_join_policy(fix: &Fixture) {
    activate_join_policy(
        fix,
        "package vtc.join\nimport rego.v1\n\n\
         default decision := {\"effect\": \"deny\", \"with\": {\"code\": \"closed\"}}\n",
    )
    .await;
}

/// An `allow` join policy auto-admits: the submit handler runs the
/// Admit effect, the row lands `approved`, the membership credentials
/// come back inline, and the applicant is now a member.
#[tokio::test]
async fn rest_submit_under_allow_policy_auto_admits() {
    let fix = build_fixture().await;
    activate_join_policy(
        &fix,
        "package vtc.join\nimport rego.v1\n\n\
         default decision := {\"effect\": \"allow\", \"with\": {\"role\": \"member\"}}\n",
    )
    .await;
    admit_automatically(&fix).await;

    let (_sk, applicant_did) = applicant_pair();
    let vp = json!({ "type": "VerifiablePresentation" });
    let (_d, doc) = submit_doc(&vp).await;

    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(verdict_effect(&body), "allow", "allow policy auto-admits");
    let with = &tt_payload(&body)["verdict"]["with"];
    assert!(with["vmc"]["id"].is_string(), "VMC returned inline: {body}");
    assert!(
        with["roleVac"]["id"].is_string(),
        "role VAC returned: {body}"
    );

    // The applicant is now a member (ACL + Member rows exist).
    let acl = vtc_service::acl::get_acl_entry(&fix.acl_ks, &applicant_did)
        .await
        .unwrap()
        .expect("auto-admitted applicant has an ACL row");
    assert_eq!(acl.role, VtcRole::Member);
    assert!(
        vtc_service::members::get_member(&fix.members_ks, &applicant_did)
            .await
            .unwrap()
            .is_some(),
        "auto-admitted applicant has a Member row"
    );
}

/// The three audit envelopes an admit effect must emit, collected from the
/// audit keyspace.
#[derive(Default)]
struct AdmitAudit {
    member_added: Vec<MemberAddedData>,
    vmc_issued: Vec<CredentialIssuedData>,
    vec_issued: Vec<CredentialIssuedData>,
}

async fn collect_admit_audit(audit_ks: &KeyspaceHandle) -> AdmitAudit {
    let pairs = audit_ks.prefix_iter_raw(Vec::new()).await.unwrap();
    let mut out = AdmitAudit::default();
    for (_k, raw) in pairs {
        let env: AuditEnvelope = serde_json::from_slice(&raw).unwrap();
        match env.event {
            AuditEvent::MemberAdded(d) => out.member_added.push(d),
            AuditEvent::VmcIssued(d) => out.vmc_issued.push(d),
            AuditEvent::VecIssued(d) => out.vec_issued.push(d),
            _ => {}
        }
    }
    out
}

/// Regression for the auto-admit audit gap: policy auto-admit runs the same
/// Admit effect as a manual approve (mints a VMC + role VAC, burns a status
/// slot), so it must emit the same `MemberAdded` + `VmcIssued` + `VecIssued`
/// envelopes. Before the shared `audit::emit_admit_audit` helper, the
/// auto-admit path emitted none of them — credentials were issued with no
/// audit trail.
#[tokio::test]
async fn auto_admit_emits_membership_issuance_audit() {
    let fix = build_fixture().await;
    activate_join_policy(
        &fix,
        "package vtc.join\nimport rego.v1\n\n\
         default decision := {\"effect\": \"allow\", \"with\": {\"role\": \"member\"}}\n",
    )
    .await;
    admit_automatically(&fix).await;

    let vp = json!({ "type": "VerifiablePresentation" });
    let (_d, doc) = submit_doc(&vp).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(verdict_effect(&body), "allow");

    let audit = collect_admit_audit(&fix.state.audit_ks).await;
    assert_eq!(
        audit.member_added.len(),
        1,
        "auto-admit must emit exactly one MemberAdded"
    );
    assert_eq!(audit.member_added[0].role, "member");
    assert!(
        audit.member_added[0].via_join_request_id.is_some(),
        "MemberAdded must link the originating join request"
    );
    assert_eq!(audit.vmc_issued.len(), 1, "auto-admit must emit VmcIssued");
    assert!(
        audit.vmc_issued[0].status_list_index.is_some(),
        "the VMC carries its allocated status-list slot"
    );
    assert_eq!(audit.vec_issued.len(), 1, "auto-admit must emit VecIssued");
    assert!(
        audit.vec_issued[0].status_list_index.is_none(),
        "the role VAC has no status-list slot"
    );
}

/// The manual-approve path emits the same admit-effect audit set, now via the
/// shared helper — pins parity with the auto-admit path so the two cannot drift
/// again.
#[tokio::test]
async fn manual_approve_emits_membership_issuance_audit() {
    let fix = build_fixture().await;
    let (_d, doc) = submit_doc(&json!({})).await;
    let (_, body) = post_tt(&fix.router, doc).await;
    let id = body["payload"]["requestId"].as_str().unwrap();

    let (status, body) = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "approved" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");

    let audit = collect_admit_audit(&fix.state.audit_ks).await;
    assert_eq!(audit.member_added.len(), 1, "approve emits one MemberAdded");
    assert_eq!(audit.member_added[0].role, "member");
    assert!(audit.member_added[0].via_join_request_id.is_some());
    assert_eq!(audit.vmc_issued.len(), 1, "approve emits VmcIssued");
    assert!(audit.vmc_issued[0].status_list_index.is_some());
    assert_eq!(audit.vec_issued.len(), 1, "approve emits VecIssued");
    assert!(audit.vec_issued[0].status_list_index.is_none());
}

/// With the default `policies.open` join policy the submit
/// handler routes through the policy step and lands the row as
/// Pending. The `vpClaims` projection is populated from the VP
/// on the request row.
#[tokio::test]
async fn rest_submit_under_default_join_policy_lands_pending_with_vp_claims() {
    let fix = build_fixture().await;
    let (_sk, applicant_did) = applicant_pair();
    let vp = json!({
        "type": "VerifiablePresentation",
        "holder": applicant_did,
        "verifiableCredential": [
            {
                "issuer": "did:key:zIssuerA",
                "type": ["VerifiableCredential", "EmailCredential"],
                "credentialSubject": { "email": "applicant@example.com" }
            }
        ]
    });
    let (_d, doc) = submit_doc(&vp).await;

    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(verdict_effect(&body), "refer");
    let id = body["payload"]["requestId"].as_str().unwrap();

    // Fetch via admin show — `vpClaims` is on the persisted row.
    let (status, row) = send_as_admin(
        &fix,
        "GET",
        &format!("/v1/join-requests/{id}"),
        SHOW_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // `show` wraps the row as `{request: …}` (#1093).
    let row = &row["request"];
    assert_eq!(row["status"], "pending");
    assert!(
        row["policyDecision"].is_null(),
        "allow path must not populate policy_decision: {row}"
    );
    assert_eq!(row["vpClaims"]["holder"], applicant_did);
    let creds = row["vpClaims"]["credentials"].as_array().unwrap();
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0]["issuer"], "did:key:zIssuerA");
    assert_eq!(
        creds[0]["credentialSubject"]["email"],
        "applicant@example.com"
    );
}

/// After activating a deny-all join policy, a fresh submission
/// lands as Rejected and `policy_decision` carries the regorus
/// QueryResults shape so admins can see why.
#[tokio::test]
async fn rest_submit_under_deny_all_policy_persists_rejected_with_decision() {
    let fix = build_fixture().await;
    activate_deny_all_join_policy(&fix).await;

    let vp = json!({ "type": "VerifiablePresentation" });
    let (_d, doc) = submit_doc(&vp).await;

    let (status, body) = post_tt(&fix.router, doc).await;
    // A policy `deny` is a verdict (not a framework error): the request reached
    // the policy and was refused. The reply is a `#response` (200) carrying a
    // `deny` Verdict, and the row persists Rejected.
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(verdict_effect(&body), "deny");
    let id = body["payload"]["requestId"].as_str().unwrap();

    let (status, row) = send_as_admin(
        &fix,
        "GET",
        &format!("/v1/join-requests/{id}"),
        SHOW_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // `show` wraps the row as `{request: …}` (#1093).
    let row = &row["request"];
    assert_eq!(row["status"], "rejected");
    // `policyDecision` now carries the four-valued verdict the policy
    // returned — a deny with the policy's code.
    assert_eq!(
        row["policyDecision"],
        json!({ "effect": "deny", "with": { "code": "closed" } }),
    );
}

/// Trying to re-approve a policy-rejected row fails the same way
/// admin-rejected ones do (409 already decided). Confirms the
/// policy-deny path uses the same JoinStatus::Rejected sink.
#[tokio::test]
async fn policy_rejected_row_cannot_be_approved() {
    let fix = build_fixture().await;
    activate_deny_all_join_policy(&fix).await;

    let vp = json!({ "type": "VerifiablePresentation" });
    let (_d, doc) = submit_doc(&vp).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(verdict_effect(&body), "deny");
    let id = body["payload"]["requestId"].as_str().unwrap();

    let (status, _body) = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "approved" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

// ---------------------------------------------------------------------------
// Auth gating sanity check
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_requires_authentication() {
    let fix = build_fixture().await;
    let (status, _) = send_as_admin(&fix, "GET", "/v1/join-requests", LIST_TASK, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// Credential-exchange present → join decision (close-the-join-loop, part 2)
// ---------------------------------------------------------------------------

/// Build a real SD-JWT-VC `MembershipCredential` presentation bound to
/// `aud` + `nonce`, framed as an OID4VP DCQL `vp_token` map (keyed by
/// credential-query id) — exactly the shape `vta-service`'s `present_query`
/// emits. Returns `(holder_did, vp_token)`.
fn build_vp_token(
    holder_seed: u8,
    aud: &str,
    nonce: &str,
    now_ts: i64,
    vct: &str,
    extra_claims: &[(&str, Value)],
) -> (String, Value) {
    use affinidi_sd_jwt::error::SdJwtError;
    use affinidi_sd_jwt::hasher::Sha256Hasher;
    use affinidi_sd_jwt::holder::{KbJwtInput, present, select_disclosures};
    use affinidi_sd_jwt::signer::JwtSigner;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    struct SdSigner {
        key: SigningKey,
        kid: String,
    }
    impl JwtSigner for SdSigner {
        fn algorithm(&self) -> &str {
            "EdDSA"
        }
        fn key_id(&self) -> Option<&str> {
            Some(&self.kid)
        }
        fn sign_jwt(&self, header: &Value, payload: &Value) -> Result<String, SdJwtError> {
            let h = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(header).map_err(|e| SdJwtError::Verification(e.to_string()))?,
            );
            let p = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(payload).map_err(|e| SdJwtError::Verification(e.to_string()))?,
            );
            let input = format!("{h}.{p}");
            let sig = self.key.sign(input.as_bytes());
            Ok(format!(
                "{input}.{}",
                URL_SAFE_NO_PAD.encode(sig.to_bytes())
            ))
        }
    }

    let issuer = SigningKey::from_bytes(&[9u8; 32]);
    let issuer_did =
        affinidi_crypto::did_key::ed25519_pub_to_did_key(issuer.verifying_key().as_bytes());
    let issuer_signer = SdSigner {
        key: SigningKey::from_bytes(&[9u8; 32]),
        kid: format!(
            "{issuer_did}#{}",
            issuer_did.strip_prefix("did:key:").unwrap()
        ),
    };

    let holder = SigningKey::from_bytes(&[holder_seed; 32]);
    let holder_vk = holder.verifying_key();
    let holder_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(holder_vk.as_bytes());
    let holder_signer = SdSigner {
        key: SigningKey::from_bytes(&[holder_seed; 32]),
        kid: format!(
            "{holder_did}#{}",
            holder_did.strip_prefix("did:key:").unwrap()
        ),
    };

    let mut claims = json!({
        "iss": issuer_did, "sub": holder_did, "vct": vct,
        "iat": now_ts, "exp": now_ts + 3600, "givenName": "Alice"
    });
    // Issuer-protected and always disclosed — `taskContext` rides here, not in
    // the `_sd` frame, because a selectively-disclosable binding is one the
    // holder can withhold from the verifier that has to enforce it.
    // A claim named `~key` is selectively disclosable, and left out.
    let mut hidden = vec!["givenName"];
    for (key, value) in extra_claims {
        let name = key.trim_start_matches('~');
        claims[name] = value.clone();
        if name != *key {
            hidden.push(name);
        }
    }
    let frame = json!({ "_sd": hidden });
    let hasher = Sha256Hasher;
    let holder_jwk = json!({
        "kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(holder_vk.to_bytes())
    });
    let sd =
        affinidi_sd_jwt::issuer::issue(&claims, &frame, &issuer_signer, &hasher, Some(&holder_jwk))
            .unwrap();
    let selected = select_disclosures(&sd, &["givenName"]);
    let kb = KbJwtInput {
        audience: aud,
        nonce,
        signer: &holder_signer,
        iat: now_ts as u64,
    };
    let presentation = present(&sd, &selected, Some(&kb), &hasher).unwrap();
    (
        holder_did,
        json!({ "membership": presentation.serialize() }),
    )
}

/// The membership presentation every pre-existing test in this file uses.
fn build_membership_vp_token(
    holder_seed: u8,
    aud: &str,
    nonce: &str,
    now_ts: i64,
) -> (String, Value) {
    build_vp_token(
        holder_seed,
        aud,
        nonce,
        now_ts,
        "https://openvtc.org/credentials/MembershipCredential",
        &[],
    )
}

/// A `witnessed/1` statement presentation, optionally carrying the `taskContext`
/// DTG Credentials marks REQUIRED on that type.
fn build_witness_vp_token(
    holder_seed: u8,
    aud: &str,
    nonce: &str,
    now_ts: i64,
    task_context: Option<&str>,
) -> (String, Value) {
    // A `witnessed/1` statement, classified by its predicate — the SD-JWT-VC
    // projection keeps the subject's members at the top level.
    let mut extra: Vec<(&str, Value)> = vec![
        ("predicate", json!(dtg_credentials::WITNESSED_V1)),
        ("object", json!({ "digestMultibase": "zQmNoEdgeHeldHere" })),
    ];
    if let Some(t) = task_context {
        extra.push(("taskContext", json!(t)));
        extra.push(("taskDigestMultibase", json!("zQmSessionDigest")));
    }
    build_vp_token(
        holder_seed,
        aud,
        nonce,
        now_ts,
        "StatementCredential",
        &extra,
    )
}

const VTC_AUD: &str = "did:webvh:vtc.example.com:abc";

/// A cryptographically-verified credential-exchange presentation drives the join
/// decision: under an `allow` policy the holder is auto-admitted and the
/// MembershipCredential is issued inline.
#[tokio::test]
async fn credential_exchange_present_auto_admits_under_allow_policy() {
    use vtc_service::join::ops::present::present_and_decide_join;
    use vtc_service::join::{JoinStatus, JoinTransport};

    let fix = build_fixture().await;
    activate_join_policy(
        &fix,
        "package vtc.join\nimport rego.v1\n\n\
         default decision := {\"effect\": \"allow\", \"with\": {\"role\": \"member\"}}\n",
    )
    .await;
    admit_automatically(&fix).await;

    let now = vti_rooms::clock::now();
    let nonce = "vtc-issued-nonce-1";
    let (holder_did, vp_token) =
        build_membership_vp_token(0x42, VTC_AUD, nonce, affinidi_time::unix_seconds(now));

    let outcome = present_and_decide_join(
        &fix.state,
        &vp_token,
        VTC_AUD,
        nonce,
        "query-thread",
        None,
        JoinTransport::DIDComm,
        now,
    )
    .await
    .expect("present and decide");

    assert_eq!(outcome.request.status, JoinStatus::Approved);
    assert!(
        outcome.admit.is_some(),
        "MembershipCredential issued on allow"
    );
    // The proven holder is now a member.
    let acl = vtc_service::acl::get_acl_entry(&fix.acl_ks, &holder_did)
        .await
        .unwrap()
        .expect("auto-admitted holder has an ACL row");
    assert_eq!(acl.role, VtcRole::Member);
    assert!(
        vtc_service::members::get_member(&fix.members_ks, &holder_did)
            .await
            .unwrap()
            .is_some(),
        "auto-admitted holder has a Member row"
    );
}

/// A `witnessed/1` statement is one by its predicate alone, and counts only on
/// the host's verdict. The claims a presentation is read by are the
/// credential's subject, where a `type` or a `credentialSubject` is a claim like
/// any other.
#[tokio::test]
async fn a_witness_credential_is_known_by_its_predicate_alone() {
    use vtc_service::join::JoinTransport;
    use vtc_service::join::ops::present::present_and_decide_join;
    use vtc_service::schemas::accepts::{
        AcceptsCriterion, Admission, CredentialIssuers, store_accepts,
    };

    let mut admitted = Vec::new();
    for (n, extra) in [
        json!({}),
        json!({ "type": "Other" }),
        json!({ "credentialSubject": { "id": "did:example:x" } }),
    ]
    .into_iter()
    .enumerate()
    {
        let fix = build_fixture().await;
        vtc_service::endorsement_types::seed_defaults(&fix.state.endorsement_types_ks)
            .await
            .unwrap();
        vtc_service::schemas::defaults::seed_default_issues(&fix.state.schemas_ks)
            .await
            .unwrap();
        let mut criterion =
            AcceptsCriterion::new("witnessed", Admission::Automatic, "did:key:zAdmin");
        criterion.query = Some(json!({
            "credentials": [{
                "id": "membership",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": ["StatementCredential"] },
                "claims": [{ "path": ["predicate"], "values": [dtg_credentials::WITNESSED_V1] }]
            }]
        }));
        criterion.credential_issuers = Some(CredentialIssuers::Any);
        store_accepts(&fix.state.schemas_ks, &criterion)
            .await
            .unwrap();

        let now = vti_rooms::clock::now();
        let mut claims = vec![
            ("predicate", json!(dtg_credentials::WITNESSED_V1)),
            ("object", json!({ "digestMultibase": "zQmNoEdgeHeldHere" })),
            ("taskContext", json!("query-thread")),
            ("taskDigestMultibase", json!("zQmSessionDigest")),
        ];
        claims.extend(
            extra
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.as_str(), v.clone())),
        );
        let (_, vp_token) = build_vp_token(
            0x60 + n as u8,
            VTC_AUD,
            "n",
            affinidi_time::unix_seconds(now),
            "StatementCredential",
            &claims,
        );
        let outcome = present_and_decide_join(
            &fix.state,
            &vp_token,
            VTC_AUD,
            "n",
            "query-thread",
            Some("witnessed"),
            JoinTransport::DIDComm,
            now,
        )
        .await
        .expect("present and decide");
        if outcome.admit.is_some() {
            admitted.push(extra);
        }
    }
    assert!(admitted.is_empty(), "admitted by {admitted:?}");
}

/// A Data Integrity credential counts toward a criterion only for its subject:
/// the holder proof says who presents it, the credential whom it is about, and
/// the applicant must be both — as an embedded credential's subject must be on
/// `join-requests/submit`.
#[tokio::test]
async fn a_presented_credential_counts_only_for_its_subject() {
    use crate::common::signed::data_integrity_vp;
    use vtc_service::join::JoinTransport;
    use vtc_service::join::ops::present::present_and_decide_join;
    use vtc_service::schemas::accepts::{
        AcceptsCriterion, Admission, CredentialIssuers, store_accepts,
    };
    use vti_rooms_dtg::test_support::Party;
    const CREDENTIAL: &str = "MembershipCredential";

    let (issuer, holder, other) = (Party::new(), Party::new(), Party::new());
    let mut wrong = Vec::new();
    for (subject, counts) in [
        (json!({ "id": holder.did, "givenName": "Alice" }), true),
        (json!({ "id": other.did, "givenName": "Alice" }), false),
        (json!({ "givenName": "Alice" }), false),
        (json!([{ "id": other.did, "givenName": "Alice" }]), false),
    ] {
        let fix = build_fixture().await;
        clear_criteria(&fix).await;
        vtc_service::schemas::defaults::seed_default_issues(&fix.state.schemas_ks)
            .await
            .unwrap();
        let mut criterion = AcceptsCriterion::new("employee", Admission::Automatic, ADMIN_DID);
        criterion.query = Some(json!({
            "credentials": [{
                "id": "employee",
                "format": "ldp_vc",
                "meta": { "type_values": [CREDENTIAL] }
            }]
        }));
        criterion.credential_issuers = Some(CredentialIssuers::Any);
        store_accepts(&fix.state.schemas_ks, &criterion)
            .await
            .unwrap();

        let now = vti_rooms::clock::now();
        let vp = data_integrity_vp(&issuer, &holder, CREDENTIAL, &subject, "n", VTC_AUD).await;

        let outcome = present_and_decide_join(
            &fix.state,
            &json!({ "employee": vp }),
            VTC_AUD,
            "n",
            "query-thread",
            Some("employee"),
            JoinTransport::DIDComm,
            now,
        )
        .await
        .expect("present and decide");
        let member = get_acl_entry(&fix.acl_ks, &holder.did)
            .await
            .unwrap()
            .is_some();
        if (outcome.admit.is_some(), member) != (counts, counts) {
            wrong.push(format!("{subject}: member {member}, expected {counts}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A statement is read by every predicate its claims state: beside them, or in a
/// `credentialSubject` among them. One the community has not registered, or one
/// whose profile requires a `taskContext` the credential lacks, is refused
/// wherever it is stated. A credential of another type may state none.
#[tokio::test]
async fn a_presented_statement_is_read_by_every_predicate_it_states() {
    use vtc_service::join::JoinTransport;
    use vtc_service::join::ops::present::present_and_decide_join;

    let unregistered = "https://community.example/predicates/unregistered/1";
    let endorses = dtg_credentials::ENDORSES_V1;
    let vetted = dtg_credentials::VETTED_V1;
    let mut wrong = Vec::new();
    let of_a_statement = [
        (json!({ "predicate": endorses }), true),
        (
            json!({ "predicate": endorses, "credentialSubject": { "id": "did:example:x" } }),
            true,
        ),
        (json!({ "predicate": unregistered }), false),
        (
            json!({ "predicate": unregistered, "credentialSubject": { "id": "did:example:x" } }),
            false,
        ),
        (
            json!({ "predicate": unregistered, "credentialSubject": { "predicate": endorses } }),
            false,
        ),
        (
            json!({ "credentialSubject": [{ "predicate": unregistered }] }),
            false,
        ),
        (
            json!({ "predicate": vetted, "credentialSubject": { "id": "did:example:x" } }),
            false,
        ),
        (
            json!({ "vc": { "credentialSubject": { "predicate": endorses } } }),
            true,
        ),
        (
            json!({ "vc": { "credentialSubject": { "predicate": unregistered } } }),
            false,
        ),
        // No predicate that can be read: as a list, left out, or none at all.
        (json!({ "predicate": [endorses] }), false),
        (json!({ "~predicate": endorses }), false),
        (json!({}), false),
    ];
    let of_another_type = [
        (json!({ "predicate": endorses }), true),
        (json!({ "predicate": unregistered }), false),
        (
            json!({ "credentialSubject": { "predicate": unregistered } }),
            false,
        ),
        (json!({ "predicate": { "op": "gte" } }), false),
        (json!({ "~predicate": unregistered }), true),
        (json!({}), true),
    ];
    for (n, (vct, (stated, accepted))) in of_a_statement
        .into_iter()
        .map(|case| ("StatementCredential", case))
        .chain(of_another_type.into_iter().map(|case| ("Permit", case)))
        .enumerate()
    {
        let fix = build_fixture().await;
        admit_automatically(&fix).await;
        let now = vti_rooms::clock::now();
        let claims: Vec<(&str, Value)> = stated
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        let (_, vp_token) = build_vp_token(
            0x70 + n as u8,
            VTC_AUD,
            "n",
            affinidi_time::unix_seconds(now),
            vct,
            &claims,
        );
        let outcome = present_and_decide_join(
            &fix.state,
            &vp_token,
            VTC_AUD,
            "n",
            "query-thread",
            None,
            JoinTransport::DIDComm,
            now,
        )
        .await;
        if outcome.is_ok() != accepted {
            wrong.push(format!(
                "{vct} {stated}: accepted {}, expected {accepted}",
                outcome.is_ok()
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A community's own policy is shown only the credentials that are about the
/// one who presents them: the policy builder's questions about a credential
/// don't ask whom it is about.
#[tokio::test]
async fn a_policy_sees_only_credentials_about_their_presenter() {
    use crate::common::signed::data_integrity_vp;
    use vtc_service::join::JoinTransport;
    use vtc_service::join::ops::present::present_and_decide_join;
    use vti_rooms_dtg::test_support::Party;
    // As `admin-ui/src/lib/rule-ir.ts` writes them.
    const HELPERS: &str = "cred_held(t) if {\n\tsome c in input.evidence.presentation.credentials\n\tc.type == t\n\tc.status == \"valid\"\n}\n\
        cred_trusted(t) if {\n\tsome c in input.evidence.presentation.credentials\n\tc.type == t\n\tc.issuer_trusted\n\tc.status == \"valid\"\n}\n\
        statement_trusted(p) if {\n\tsome c in input.evidence.presentation.credentials\n\tc.type == \"StatementCredential\"\n\tc.predicate == p\n\tc.issuer_trusted\n\tc.status == \"valid\"\n}\n\
        cred_any_trusted if {\n\tsome c in input.evidence.presentation.credentials\n\tc.issuer_trusted\n\tc.status == \"valid\"\n}\n";

    let (issuer, holder, other) = (Party::new(), Party::new(), Party::new());
    let endorses = dtg_credentials::ENDORSES_V1;
    let mut wrong = Vec::new();
    for (question, credential, stated) in [
        (
            "cred_held(\"MembershipCredential\")".to_string(),
            "MembershipCredential",
            json!({}),
        ),
        (
            "cred_trusted(\"MembershipCredential\")".to_string(),
            "MembershipCredential",
            json!({}),
        ),
        (
            "cred_any_trusted".to_string(),
            "MembershipCredential",
            json!({}),
        ),
        (
            format!("statement_trusted(\"{endorses}\")"),
            "StatementCredential",
            json!({ "predicate": endorses }),
        ),
    ] {
        for (id, admitted) in [
            (Some(&holder.did), true),
            (Some(&other.did), false),
            (None, false),
        ] {
            let fix = build_fixture().await;
            vtc_service::endorsement_types::seed_defaults(&fix.state.endorsement_types_ks)
                .await
                .unwrap();
            // The community's own credentials are trusted without a registry.
            fix.state.config.write().await.vtc_did = Some(issuer.did.clone());
            activate_join_policy(
                &fix,
                &format!(
                    "package vtc.join\nimport rego.v1\n\n\
                     default decision := {{\"effect\": \"deny\", \"with\": {{\"code\": \"closed\"}}}}\n\
                     decision := {{\"effect\": \"allow\", \"with\": {{\"role\": \"member\"}}}} if {question}\n\
                     {HELPERS}"
                ),
            )
            .await;
            admit_automatically(&fix).await;
            let mut subject = stated.clone();
            subject["givenName"] = json!("Alice");
            if let Some(id) = id {
                subject["id"] = json!(id);
            }
            let vp = data_integrity_vp(&issuer, &holder, credential, &subject, "n", VTC_AUD).await;
            let outcome = present_and_decide_join(
                &fix.state,
                &json!({ "any": vp }),
                VTC_AUD,
                "n",
                "query-thread",
                None,
                JoinTransport::DIDComm,
                vti_rooms::clock::now(),
            )
            .await
            .expect("present and decide");
            if outcome.admit.is_some() != admitted {
                wrong.push(format!("{question} {id:?}: expected {admitted}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A witness statement embedded in a submission counts only on the host's
/// verdict, whatever type it names and wherever it states its predicate.
#[tokio::test]
async fn an_embedded_witness_statement_is_known_by_its_predicate() {
    use vtc_service::schemas::accepts::{
        AcceptsCriterion, Admission, CredentialIssuers, store_accepts,
    };
    use vti_rooms_dtg::test_support::{Party, sign_as};

    let witnessed = dtg_credentials::WITNESSED_V1;
    let endorses = dtg_credentials::ENDORSES_V1;
    let iri = "https://example.org/t#StatementCredential";
    let (_sk, me) = applicant_pair();
    let mut wrong = Vec::new();
    for (types, predicate, counts) in [
        (
            json!([
                "VerifiableCredential",
                "DTGCredential",
                "StatementCredential"
            ]),
            json!(witnessed),
            false,
        ),
        (
            json!(["VerifiableCredential", "Other"]),
            json!(witnessed),
            false,
        ),
        (
            json!(["VerifiableCredential", "Other", "StatementCredential"]),
            json!([witnessed]),
            false,
        ),
        (
            json!(["VerifiableCredential", iri]),
            json!(witnessed),
            false,
        ),
        (
            json!(["VerifiableCredential", "Other"]),
            json!(endorses),
            true,
        ),
    ] {
        let fix = build_fixture().await;
        clear_criteria(&fix).await;
        vtc_service::schemas::defaults::seed_default_issues(&fix.state.schemas_ks)
            .await
            .unwrap();
        let mut c = AcceptsCriterion::new("statement", Admission::Automatic, ADMIN_DID);
        c.query = Some(json!({
            "credentials": [{
                "id": "statement",
                "format": "ldp_vc",
                "claims": [{ "path": ["credentialSubject", "predicate"] }]
            }]
        }));
        c.credential_issuers = Some(CredentialIssuers::Any);
        store_accepts(&fix.state.schemas_ks, &c).await.unwrap();
        let issuer = Party::new();
        let vc = sign_as(
            &issuer,
            json!({
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "type": types,
                "issuer": issuer.did,
                "validFrom": "2026-01-01T00:00:00Z",
                "taskContext": "session",
                "credentialSubject": { "id": me, "predicate": predicate }
            }),
        )
        .await;
        let vp = json!({
            "type": "VerifiablePresentation", "holder": me, "verifiableCredential": [vc]
        });
        let (_, doc) = submit_doc(&vp).await;
        let (status, body) = post_tt(&fix.router, doc).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let member = get_acl_entry(&fix.acl_ks, &me).await.unwrap().is_some();
        if member != counts {
            wrong.push(format!(
                "{types} {predicate}: admitted {member}, expected {counts}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A credential embedded in a join request is held to the community's list of
/// predicates as one presented any other way: on submit, on a supplement and
/// again once the list has changed.
#[tokio::test]
async fn an_embedded_credential_counts_only_under_a_registered_predicate() {
    use vtc_service::join::{JoinStatus, JoinTransport, supplement_inner};
    use vtc_service::schemas::accepts::{
        AcceptsCriterion, Admission, CredentialIssuers, store_accepts,
    };
    use vti_rooms_dtg::test_support::{Party, sign_as};

    let own = "https://community.example/predicates/resident/1";
    let endorses = dtg_credentials::ENDORSES_V1;
    let statement = json!(["VerifiableCredential", "StatementCredential"]);
    let other = json!(["VerifiableCredential", "Permit"]);
    let (_sk, me) = applicant_pair();
    let mut wrong = Vec::new();
    // Whether it counts, and whether it does once `own` is registered.
    for (types, stated, counts, later) in [
        (&statement, json!({ "predicate": endorses }), true, true),
        (&statement, json!({ "predicate": own }), false, true),
        (&statement, json!({}), false, false),
        (&other, json!({ "predicate": endorses }), true, true),
        (&other, json!({ "predicate": own }), false, true),
        (&other, json!({ "predicate": [endorses, own] }), false, true),
        (
            &other,
            json!({ "predicate": { "op": "gte" } }),
            false,
            false,
        ),
        (&other, json!({}), true, true),
    ] {
        let fix = build_fixture().await;
        clear_criteria(&fix).await;
        let mut c = AcceptsCriterion::new("credential", Admission::Automatic, ADMIN_DID);
        c.query = Some(json!({
            "credentials": [{
                "id": "credential",
                "format": "ldp_vc",
                "claims": [{ "path": ["credentialSubject", "id"] }]
            }]
        }));
        c.credential_issuers = Some(CredentialIssuers::Any);
        store_accepts(&fix.state.schemas_ks, &c).await.unwrap();
        let issuer = Party::new();
        let mut subject = stated.clone();
        subject["id"] = json!(me);
        let vc = sign_as(
            &issuer,
            json!({
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "type": types,
                "issuer": issuer.did,
                "validFrom": "2026-01-01T00:00:00Z",
                "credentialSubject": subject
            }),
        )
        .await;
        let vp = json!({
            "type": "VerifiablePresentation", "holder": me, "verifiableCredential": [vc]
        });
        let (_, doc) = submit_doc(&vp).await;
        let (status, body) = post_tt(&fix.router, doc).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut got = vec![get_acl_entry(&fix.acl_ks, &me).await.unwrap().is_some()];
        let mut expected = vec![counts];
        if !got[0] {
            let request: uuid::Uuid = body["payload"]["requestId"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            for registered in [false, true] {
                if registered {
                    register_predicate(&fix, own).await;
                }
                supplement_inner(
                    &fix.state,
                    &me,
                    Some(request),
                    vp.clone(),
                    json!({}),
                    JoinTransport::Rest,
                )
                .await
                .expect("a deferred request accepts a supplement");
                let stored =
                    vtc_service::join::get_join_request(&fix.state.join_requests_ks, request)
                        .await
                        .unwrap()
                        .unwrap();
                got.push(stored.status == JoinStatus::Approved);
                expected.push(registered && later);
                if got.last() == Some(&true) {
                    break;
                }
            }
        }
        if got != expected {
            wrong.push(format!(
                "{types} {stated}: counted {got:?}, expected {expected:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

async fn register_predicate(fix: &Fixture, iri: &str) {
    vtc_service::endorsement_types::storage::store_type(
        &fix.state.endorsement_types_ks,
        &vtc_service::endorsement_types::EndorsementType {
            type_uri: iri.to_string(),
            claim_schema: None,
            description: None,
            created_at: std::time::SystemTime::now(),
            created_by_did: "did:key:zAdmin".into(),
        },
    )
    .await
    .unwrap();
}

/// Under the default join policy a verified presentation lands `pending` (the
/// decision pipeline routed it; no auto-admit).
#[tokio::test]
async fn credential_exchange_present_defers_under_default_policy() {
    use vtc_service::join::ops::present::present_and_decide_join;
    use vtc_service::join::{JoinStatus, JoinTransport};

    let fix = build_fixture().await;
    let now = vti_rooms::clock::now();
    let nonce = "n";
    let (_holder, vp_token) =
        build_membership_vp_token(0x43, VTC_AUD, nonce, affinidi_time::unix_seconds(now));

    let outcome = present_and_decide_join(
        &fix.state,
        &vp_token,
        VTC_AUD,
        nonce,
        "query-thread",
        None,
        JoinTransport::DIDComm,
        now,
    )
    .await
    .expect("present and decide");

    assert_eq!(outcome.request.status, JoinStatus::Pending);
    assert!(outcome.admit.is_none());
}

/// A presentation bound to a different nonce than the verifier expects is
/// refused — no decision runs (replay / wrong-challenge protection at the
/// crypto layer).
#[tokio::test]
async fn credential_exchange_present_rejects_a_wrong_nonce() {
    use vtc_service::join::JoinTransport;
    use vtc_service::join::ops::present::present_and_decide_join;

    let fix = build_fixture().await;
    let now = vti_rooms::clock::now();
    let (_holder, vp_token) = build_membership_vp_token(
        0x44,
        VTC_AUD,
        "right-nonce",
        affinidi_time::unix_seconds(now),
    );

    let refused = matches!(
        present_and_decide_join(
            &fix.state,
            &vp_token,
            VTC_AUD,
            "wrong-nonce",
            "query-thread",
            None,
            JoinTransport::DIDComm,
            now,
        )
        .await,
        Err(vti_common::error::AppError::Validation(_))
    );
    assert!(
        refused,
        "a presentation bound to a different nonce must be refused"
    );
}

/// The wire freshness model end to end: the VTC issues a single-use challenge
/// (nonce keyed by the query's thread), the holder presents bound to it, the
/// `present` handler consumes the challenge and decides — and a replay on the
/// same thread is refused (single-use). Exercises the same path the
/// `credential-exchange/present` DIDComm handler drives.
#[tokio::test]
async fn credential_exchange_present_over_a_single_use_challenge_closes_the_loop() {
    use vtc_service::credentials::present_challenge::{DEFAULT_CHALLENGE_TTL, consume, issue};
    use vtc_service::join::ops::present::present_and_decide_join;
    use vtc_service::join::{JoinStatus, JoinTransport};

    let fix = build_fixture().await;
    activate_join_policy(
        &fix,
        "package vtc.join\nimport rego.v1\n\n\
         default decision := {\"effect\": \"allow\", \"with\": {\"role\": \"member\"}}\n",
    )
    .await;
    admit_automatically(&fix).await;

    let now = vti_rooms::clock::now();
    let thread = "query-thread-1";

    // VTC issues the single-use challenge it sent with its DCQL query.
    let nonce = issue(
        &fix.state.join_requests_ks,
        thread,
        VTC_AUD,
        None,
        DEFAULT_CHALLENGE_TTL,
        now,
    )
    .await
    .expect("issue challenge");

    // Holder presents bound to (aud, nonce).
    let (holder_did, vp_token) =
        build_membership_vp_token(0x45, VTC_AUD, &nonce, affinidi_time::unix_seconds(now));

    // Handler: consume the challenge (freshness/replay), then decide.
    let challenge = consume(&fix.state.join_requests_ks, thread, now)
        .await
        .expect("consume challenge");
    assert_eq!(challenge.nonce, nonce);
    assert_eq!(challenge.aud, VTC_AUD);

    let outcome = present_and_decide_join(
        &fix.state,
        &vp_token,
        &challenge.aud,
        &challenge.nonce,
        thread,
        None,
        JoinTransport::DIDComm,
        now,
    )
    .await
    .expect("present and decide");
    assert_eq!(outcome.request.status, JoinStatus::Approved);
    assert!(outcome.admit.is_some(), "VMC issued on allow");
    assert!(
        vtc_service::acl::get_acl_entry(&fix.acl_ks, &holder_did)
            .await
            .unwrap()
            .is_some(),
        "admitted holder has an ACL row"
    );

    // Replay: the challenge for this thread is gone — single-use.
    assert!(
        consume(&fix.state.join_requests_ks, thread, now)
            .await
            .is_err(),
        "a replayed presentation finds no challenge"
    );
}

// ── Trust Task Context Binding (#1065) ──────────────────────────────────────

/// A join policy that admits only on a credential issued **inside this
/// exchange**. This is what the ceremony facts have to make expressible: the
/// same credential, cryptographically identical, decides differently depending
/// on which exchange it came out of.
const SAME_EXCHANGE_ONLY_JOIN_REGO: &str = "package vtc.join\nimport rego.v1\n\n\
     default decision := {\"effect\": \"deny\", \"with\": {\"code\": \"foreign-exchange\"}}\n\n\
     decision := {\"effect\": \"allow\", \"with\": {\"role\": \"member\"}} if {\n\
     \tsome c in input.evidence.presentation.credentials\n\
     \tc.task_context.state == \"sameExchange\"\n\
     }\n";

/// DTG Credentials marks `taskContext` REQUIRED on the VWC. A witness presented
/// without one is refused at receipt — and refused rather than defaulted to the
/// thread it happened to arrive on, which would manufacture the binding the
/// verifier exists to check. The `allow`-everything policy is deliberate: if the
/// refusal were happening in the policy rather than at receipt, this would admit.
#[tokio::test]
async fn credential_exchange_present_refuses_a_witness_with_no_task_context() {
    use vtc_service::join::JoinTransport;
    use vtc_service::join::ops::present::present_and_decide_join;

    let fix = build_fixture().await;
    activate_join_policy(
        &fix,
        "package vtc.join\nimport rego.v1\n\n\
         default decision := {\"effect\": \"allow\", \"with\": {\"role\": \"member\"}}\n",
    )
    .await;
    admit_automatically(&fix).await;

    let now = vti_rooms::clock::now();
    let nonce = "n";
    let (holder_did, vp_token) =
        build_witness_vp_token(0x51, VTC_AUD, nonce, affinidi_time::unix_seconds(now), None);

    let err = present_and_decide_join(
        &fix.state,
        &vp_token,
        VTC_AUD,
        nonce,
        "urn:uuid:this-exchange",
        None,
        JoinTransport::DIDComm,
        now,
    )
    .await
    .err()
    .expect("a witness with no taskContext must be refused");
    assert!(
        matches!(&err, vti_common::error::AppError::Validation(m) if m.contains("taskContext")),
        "{err:?}"
    );
    assert!(
        vtc_service::acl::get_acl_entry(&fix.acl_ks, &holder_did)
            .await
            .unwrap()
            .is_none(),
        "the refusal must land before the decision, so nothing is admitted"
    );
}

/// The bound case: a witness naming this exchange satisfies a policy that
/// requires it.
#[tokio::test]
async fn a_witness_from_this_exchange_satisfies_a_same_exchange_policy() {
    use vtc_service::join::ops::present::present_and_decide_join;
    use vtc_service::join::{JoinStatus, JoinTransport};

    let fix = build_fixture().await;
    activate_join_policy(&fix, SAME_EXCHANGE_ONLY_JOIN_REGO).await;
    admit_automatically(&fix).await;

    let now = vti_rooms::clock::now();
    let nonce = "n";
    let thread = "urn:uuid:this-exchange";
    let (holder_did, vp_token) = build_witness_vp_token(
        0x52,
        VTC_AUD,
        nonce,
        affinidi_time::unix_seconds(now),
        Some(thread),
    );

    let outcome = present_and_decide_join(
        &fix.state,
        &vp_token,
        VTC_AUD,
        nonce,
        thread,
        None,
        JoinTransport::DIDComm,
        now,
    )
    .await
    .expect("present and decide");

    assert_eq!(outcome.request.status, JoinStatus::Approved);
    assert!(
        vtc_service::acl::get_acl_entry(&fix.acl_ks, &holder_did)
            .await
            .unwrap()
            .is_some(),
        "a witness bound to this exchange admits under the same-exchange policy"
    );
}

/// Context collapse, and the whole point of #1065: the *same* well-formed,
/// signed, in-date witness — differing only in the exchange its `taskContext`
/// names — cannot satisfy the rule it satisfies above. Without the binding in
/// the facts these two presentations are indistinguishable to the policy.
#[tokio::test]
async fn a_witness_from_another_exchange_cannot_satisfy_this_one() {
    use vtc_service::join::ops::present::present_and_decide_join;
    use vtc_service::join::{JoinStatus, JoinTransport};

    let fix = build_fixture().await;
    activate_join_policy(&fix, SAME_EXCHANGE_ONLY_JOIN_REGO).await;
    admit_automatically(&fix).await;

    let now = vti_rooms::clock::now();
    let nonce = "n";
    let (holder_did, vp_token) = build_witness_vp_token(
        0x53,
        VTC_AUD,
        nonce,
        affinidi_time::unix_seconds(now),
        Some("urn:uuid:some-other-exchange"),
    );

    let outcome = present_and_decide_join(
        &fix.state,
        &vp_token,
        VTC_AUD,
        nonce,
        "urn:uuid:this-exchange",
        None,
        JoinTransport::DIDComm,
        now,
    )
    .await
    .expect("a foreign taskContext is not a rejection at receipt — the policy decides");

    assert_eq!(
        outcome.request.status,
        JoinStatus::Rejected,
        "a witness from another exchange must not satisfy a same-exchange rule"
    );
    assert!(
        vtc_service::acl::get_acl_entry(&fix.acl_ks, &holder_did)
            .await
            .unwrap()
            .is_none(),
        "and must not admit"
    );
}

/// The query-send side: an admin asks the VTC to prepare a credential-exchange
/// query from a registered Accepts criterion. The VTC issues a single-use
/// challenge (bound to its own DID) and returns the DCQL `QueryBody` to deliver;
/// the challenge is then consumable on the returned thread.
#[tokio::test]
async fn admin_query_send_prepares_a_dcql_query_and_issues_a_challenge() {
    use vtc_service::credentials::present_challenge::consume;
    use vtc_service::schemas::accepts::{AcceptsCriterion, store_accepts};

    let fix = build_fixture().await;

    // A `type_values` DCQL query references no `vct_values` types, so it stores
    // without registering schemas first.
    let criterion = AcceptsCriterion {
        id: "join-evidence".into(),
        admission: vtc_service::schemas::Admission::Automatic,
        credential_issuers: Some(vtc_service::schemas::CredentialIssuers::Any),
        invitation_required: false,
        position: 0,
        query: Some(json!({
            "credentials": [{
                "id": "membership",
                "format": "ldp_vc",
                "meta": { "type_values": ["MembershipCredential"] }
            }]
        })),
        description: Some("present a MembershipCredential to join".into()),
        vetting: None,
        hidden_vetting: None,
        created_at: SystemTime::now(),
        created_by_did: ADMIN_DID.into(),
    };
    store_accepts(&fix.state.schemas_ks, &criterion)
        .await
        .expect("store accepts criterion");

    let (status, body) = send_as_admin(
        &fix,
        "POST",
        "/v1/join-requests/query",
        "x",
        Some(&fix.admin_token),
        Some(json!({ "holderDid": "did:key:zHolder", "criterionId": "join-evidence" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    let thread_id = body["threadId"].as_str().expect("threadId").to_string();
    assert_eq!(body["holderDid"], "did:key:zHolder");
    assert!(
        body["query"]["dcql_query"]["credentials"].is_array(),
        "DCQL query present: {body}"
    );
    let nonce = body["query"]["nonce"].as_str().expect("nonce").to_string();
    assert_eq!(
        body["query"]["purpose"],
        "present a MembershipCredential to join"
    );
    // No mediator is configured in the fixture, so the DIDComm push is skipped —
    // the query is returned for relay delivery.
    assert_eq!(body["delivered"], false, "no mediator → not pushed: {body}");

    // The single-use challenge is consumable on that thread, bound to the VTC DID.
    let challenge = consume(
        &fix.state.join_requests_ks,
        &thread_id,
        vti_rooms::clock::now(),
    )
    .await
    .expect("consume challenge");
    assert_eq!(challenge.aud, VTC_AUD);
    assert_eq!(challenge.nonce, nonce);
}

/// An unregistered criterion id is a 404 (no challenge issued).
#[tokio::test]
async fn admin_query_send_404s_an_unknown_criterion() {
    let fix = build_fixture().await;
    let (status, _body) = send_as_admin(
        &fix,
        "POST",
        "/v1/join-requests/query",
        "x",
        Some(&fix.admin_token),
        Some(json!({ "holderDid": "did:key:zHolder", "criterionId": "does-not-exist" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The query-send route is admin-gated.
#[tokio::test]
async fn admin_query_send_requires_admin() {
    let fix = build_fixture().await;
    let (status, _body) = send_as_admin(
        &fix,
        "POST",
        "/v1/join-requests/query",
        "x",
        None,
        Some(json!({ "holderDid": "did:key:zHolder", "criterionId": "join-evidence" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// Close-the-loop — `members/vmc` with `requestId` (supersedes the retired
// `join-requests/accept`): the admitted member delivers their member-issued
// MembershipCredential and names the approved request it reciprocates.
// ---------------------------------------------------------------------------

/// Submit then admin-approve an applicant, returning
/// `(member sk, member_did, request_id, vmc_id)`.
async fn admit_member(fix: &Fixture) -> (SigningKey, String, Uuid, String) {
    let (sk, member_did) = applicant_pair();
    let (_d, doc) = submit_doc(&json!({})).await;
    let (_, body) = post_tt(&fix.router, doc).await;
    let id = Uuid::parse_str(body["payload"]["requestId"].as_str().unwrap()).unwrap();

    let (status, body) = send_as_admin(
        fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "approved" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "approve failed: {body}");
    let vmc_id = body["vmc"]["id"].as_str().unwrap().to_string();
    (sk, member_did, id, vmc_id)
}

/// Build + sign a member-issued MembershipCredential (the member → community
/// half of the pair, and — when delivered with a `requestId` — the reciprocal
/// that closes the join).
async fn build_member_vmc(member_did: &str, community_did: &str, id: &str) -> Value {
    let signer = vtc_service::credentials::LocalSigner::from_ed25519_seed(
        member_did.to_string(),
        &MEMBER_SEED,
    );
    let mut vc = json!({
        "@context": [
            dtg_credentials::W3C_VC_V2_CONTEXT,
            dtg_credentials::DTG_CONTEXT_V1
        ],
        "type": ["VerifiableCredential", "DTGCredential", "MembershipCredential"],
        "issuerScope": "directed",
        "id": id,
        "issuer": member_did,
        "credentialSubject": { "id": community_did },
    });
    signer.sign_doc(&mut vc).await.expect("sign member vmc");
    vc
}

/// POST a `members/vmc` Trust Task document (with a `requestId`) to
/// `/v1/trust-tasks`, signed by the member's holder key (`MEMBER_SEED`) so the
/// proof's issuer is the member DID.
async fn post_vmc(fix: &Fixture, id: Uuid, vc: &Value) -> (StatusCode, Value) {
    post_vmc_signed_by(fix, &MEMBER_SEED, id, vc).await
}

/// As [`post_vmc`] but signed by `seed` — to exercise a wrong-holder proof.
async fn post_vmc_signed_by(
    fix: &Fixture,
    seed: &[u8; 32],
    id: Uuid,
    vc: &Value,
) -> (StatusCode, Value) {
    let (_did, doc) =
        signed_trust_task_seed(seed, VMC_TASK, json!({ "requestId": id, "vc": vc })).await;
    post_tt(&fix.router, doc).await
}

#[tokio::test]
async fn vmc_with_request_id_records_the_reciprocal_edge() {
    let fix = build_fixture().await;
    let (_sk, member_did, id, _vmc_id) = admit_member(&fix).await;
    let recip_id = "urn:uuid:recip-1";
    let vc = build_member_vmc(&member_did, VTC_DID, recip_id).await;

    let (status, body) = post_vmc(&fix, id, &vc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(body["payload"]["status"], "stored");
    assert_eq!(body["payload"]["vmcId"], recip_id);
    assert_eq!(body["payload"]["requestId"], id.to_string());

    let member = get_member(&fix.members_ks, &member_did)
        .await
        .unwrap()
        .unwrap();
    // The delivered credential is stored as the member's half of the pair AND
    // recorded as the reciprocal that closed the join.
    assert_eq!(member.member_vmc_id.as_deref(), Some(recip_id));
    assert_eq!(member.reciprocal_vc_id.as_deref(), Some(recip_id));
    assert!(member.accepted_at.is_some(), "accepted_at stamped");
}

#[tokio::test]
async fn vmc_with_request_id_is_idempotent_for_the_same_vc() {
    let fix = build_fixture().await;
    let (_sk, member_did, id, _vmc_id) = admit_member(&fix).await;
    let vc = build_member_vmc(&member_did, VTC_DID, "urn:uuid:recip-1").await;

    let (s1, _) = post_vmc(&fix, id, &vc).await;
    assert_eq!(s1, StatusCode::OK);
    let (s2, b2) = post_vmc(&fix, id, &vc).await;
    assert_eq!(
        s2,
        StatusCode::OK,
        "re-delivery of the same VC is a no-op: {b2}"
    );
    assert_eq!(b2["payload"]["vmcId"], "urn:uuid:recip-1");
    assert_eq!(b2["payload"]["requestId"], id.to_string());
}

#[tokio::test]
async fn vmc_with_request_id_replaces_on_a_different_vc() {
    // The vmc task's renewal semantics carry over to the merged path: a
    // *different* credential re-delivered with the same requestId replaces
    // the stored half (the member rotated/reissued), it does not conflict
    // the way the retired accept task did.
    let fix = build_fixture().await;
    let (_sk, member_did, id, _vmc_id) = admit_member(&fix).await;
    let vc1 = build_member_vmc(&member_did, VTC_DID, "urn:uuid:recip-1").await;
    let (s1, _) = post_vmc(&fix, id, &vc1).await;
    assert_eq!(s1, StatusCode::OK);

    let vc2 = build_member_vmc(&member_did, VTC_DID, "urn:uuid:recip-2").await;
    let (s2, _) = post_vmc(&fix, id, &vc2).await;
    assert_eq!(s2, StatusCode::OK, "renewal replaces the stored half");

    let member = get_member(&fix.members_ks, &member_did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(member.member_vmc_id.as_deref(), Some("urn:uuid:recip-2"));
    assert_eq!(member.reciprocal_vc_id.as_deref(), Some("urn:uuid:recip-2"));
}

#[tokio::test]
async fn vmc_rejects_a_wrong_holder_signature() {
    let fix = build_fixture().await;
    let (_sk, member_did, id, _vmc_id) = admit_member(&fix).await;
    let vc = build_member_vmc(&member_did, VTC_DID, "urn:uuid:recip-1").await;

    // Signed by a different holder than the admitted member → the proven
    // holder is not the credential's issuer, so the delivery is refused as a
    // credential that does not verify for its sender (#1600).
    let (status, body) = post_vmc_signed_by(&fix, &[0xEE; 32], id, &vc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(tt_error_code(&body), VMC_ERR_INVALID_CREDENTIAL, "{body}");
}

#[tokio::test]
async fn vmc_conflicts_when_request_not_yet_approved() {
    let fix = build_fixture().await;
    let id = submit_pending(&fix).await;
    let (_sk, member_did) = applicant_pair();
    let vc = build_member_vmc(&member_did, VTC_DID, "urn:uuid:recip-1").await;

    let (status, _) = post_vmc(&fix, id, &vc).await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "not-yet-approved → taskFailed conflict"
    );
}

#[tokio::test]
async fn vmc_taskfailed_for_an_unknown_request_id() {
    let fix = build_fixture().await;
    let (_sk, member_did, _id, _vmc_id) = admit_member(&fix).await;
    let vc = build_member_vmc(&member_did, VTC_DID, "urn:uuid:recip-1").await;

    let (status, _) = post_vmc(&fix, Uuid::new_v4(), &vc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn vmc_rejects_a_credential_for_another_community() {
    let fix = build_fixture().await;
    let (_sk, member_did, id, _vmc_id) = admit_member(&fix).await;
    // Subject names a different community than this VTC.
    let vc = build_member_vmc(&member_did, "did:web:evil.example", "urn:uuid:recip-1").await;

    let (status, body) = post_vmc(&fix, id, &vc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(tt_error_code(&body), VMC_ERR_SUBJECT_MISMATCH, "{body}");
}

#[tokio::test]
async fn vmc_rejects_a_tampered_credential() {
    let fix = build_fixture().await;
    let (_sk, member_did, id, _vmc_id) = admit_member(&fix).await;
    let mut vc = build_member_vmc(&member_did, VTC_DID, "urn:uuid:recip-1").await;
    // Mutate the signed `id` after signing — the issuer proof no longer covers it.
    vc["id"] = json!("urn:uuid:swapped");

    let (status, body) = post_vmc(&fix, id, &vc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(tt_error_code(&body), VMC_ERR_INVALID_CREDENTIAL, "{body}");
}

#[tokio::test]
async fn retired_accept_type_is_no_longer_dispatched() {
    // Clean cutover: `join-requests/accept/0.1` is retired upstream and the
    // dispatcher no longer routes it — an accept document gets the framework
    // `UnsupportedType` reject, not a handler.
    let fix = build_fixture().await;
    let (_sk, member_did, id, vmc_id) = admit_member(&fix).await;
    let vc = build_member_vmc(&member_did, VTC_DID, "urn:uuid:recip-1").await;
    let (_did, doc) = signed_trust_task_seed(
        &MEMBER_SEED,
        "https://trusttasks.org/spec/vtc/join-requests/accept/0.1",
        json!({ "requestId": id, "vmcId": vmc_id, "vc": vc }),
    )
    .await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_ne!(status, StatusCode::OK, "accept must not dispatch: {body}");
}

// ---------------------------------------------------------------------------
// Manifest — pre-submit discovery (join-requests/manifest/1.0)
// ---------------------------------------------------------------------------

async fn store_join_criterion(fix: &Fixture) {
    use vtc_service::schemas::accepts::{AcceptsCriterion, store_accepts};
    let criterion = AcceptsCriterion {
        id: "join-evidence".into(),
        admission: vtc_service::schemas::Admission::Automatic,
        credential_issuers: Some(vtc_service::schemas::CredentialIssuers::Any),
        invitation_required: false,
        position: 0,
        query: Some(json!({
            "credentials": [{
                "id": "membership",
                "format": "ldp_vc",
                "meta": { "type_values": ["MembershipCredential"] }
            }]
        })),
        description: Some("present a MembershipCredential to join".into()),
        vetting: None,
        hidden_vetting: None,
        created_at: SystemTime::now(),
        created_by_did: ADMIN_DID.into(),
    };
    store_accepts(&fix.state.schemas_ks, &criterion)
        .await
        .expect("store accepts criterion");
}

#[tokio::test]
async fn manifest_lists_registered_criteria() {
    let fix = build_fixture().await;
    store_join_criterion(&fix).await;

    let (status, body) = post_tt(&fix.router, manifest_doc()).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    let payload = tt_payload(&body);
    assert_eq!(payload["communityDid"], VTC_DID);
    let criteria = payload["criteria"].as_array().unwrap();
    // The three a new community starts with, then the one registered here: a
    // new criterion goes last in the order the community decides by.
    let ids: Vec<_> = criteria.iter().map(|c| c["id"].clone()).collect();
    assert_eq!(
        ids,
        [
            json!("invited"),
            json!("member-credential"),
            json!("review"),
            json!("join-evidence")
        ]
    );
    let c = &criteria[3];
    assert_eq!(c["admission"], "automatic");
    assert_eq!(c["credentialIssuers"], "any");
    assert!(c["presentationDefinition"]["credentials"].is_array());
    assert_eq!(c["description"], "present a MembershipCredential to join");
    assert!(c["requirementsDigest"].is_string());
}

/// No criteria is a manifest: the community accepts no applications.
#[tokio::test]
async fn manifest_is_empty_when_no_criteria_are_published() {
    let fix = build_fixture().await;
    for c in vtc_service::schemas::list_accepts(&fix.state.schemas_ks)
        .await
        .unwrap()
    {
        vtc_service::schemas::delete_accepts(&fix.state.schemas_ks, &c.id)
            .await
            .unwrap();
    }
    let (status, body) = post_tt(&fix.router, manifest_doc()).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    let payload = tt_payload(&body);
    assert_eq!(payload["communityDid"], VTC_DID);
    assert_eq!(payload["criteria"].as_array().unwrap().len(), 0);
}

/// The manifest advertises a criterion's vetting requirements with a digest the
/// applicant can recompute from what it received.
#[tokio::test]
async fn the_manifest_advertises_vetting_requirements_and_their_digest() {
    use vta_sdk::protocols::join_requests::JOIN_REQUEST_MANIFEST_TYPE;
    use vta_sdk::vetting::requirements::requirements_digest;
    use vtc_service::schemas::accepts::{AcceptsCriterion, store_accepts};

    let fix = build_fixture().await;
    let criterion = AcceptsCriterion {
        id: "kernel-developer".into(),
        admission: vtc_service::schemas::Admission::Automatic,
        credential_issuers: Some(vtc_service::schemas::CredentialIssuers::Any),
        invitation_required: false,
        position: 0,
        query: Some(json!({
            "credentials": [{
                "id": "vetting",
                "format": "ldp_vc",
                "meta": { "type_values": ["StatementCredential"] }
            }]
        })),
        description: Some("Two vetters, one in person".into()),
        hidden_vetting: None,
        vetting: Some(
            serde_json::from_value(json!({
                "version": "0.1",
                "statementType": "https://registry.trustoverip.org/dtg/vsc/vetted/1",
                "minStatements": 2,
                "minByMethod": { "inPerson": 1 },
                "acceptedMethods": ["inPerson", "video"],
                "eligibleVetters": { "role": "vetter" }
            }))
            .unwrap(),
        ),
        created_at: SystemTime::now(),
        created_by_did: ADMIN_DID.into(),
    };
    store_accepts(&fix.state.schemas_ks, &criterion)
        .await
        .expect("store vetting criterion");

    let mut doc = manifest_doc();
    doc["type"] = json!(JOIN_REQUEST_MANIFEST_TYPE);
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    let c = tt_payload(&body)["criteria"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "kernel-developer")
        .cloned()
        .expect("the vetting criterion is published");
    let c = &c;
    assert_eq!(c["vetting"]["minStatements"], 2);
    assert_eq!(c["vetting"]["minByMethod"]["inPerson"], 1);
    assert_eq!(
        c["requirementsDigest"]
            .as_str()
            .expect("every criterion carries a digest"),
        requirements_digest(c).unwrap(),
        "the applicant must be able to recompute the digest from the criterion it received"
    );
}

// ---------------------------------------------------------------------------
// Peer identity vetting — statements counted at submit (OpenVTC vetting design §10)
// ---------------------------------------------------------------------------

/// A `did:key` secret from a fixed seed, as `signed_trust_task_seed` builds one.
fn did_key_secret(seed: [u8; 32]) -> (String, Secret) {
    let mut secret = Secret::generate_ed25519(None, Some(&seed));
    let pub_mb = secret.get_public_keymultibase().expect("pubkey multibase");
    let did = format!("did:key:{pub_mb}");
    secret.id = format!("{did}#{pub_mb}");
    (did, secret)
}

const VETTER_GRANT_TASK: &str = "https://trusttasks.org/spec/vtc/vetting/vetters/grant/0.1";
const ENDORSEMENT_REVOKE_TASK: &str = "https://trusttasks.org/spec/vtc/endorsements/revoke/0.1";

/// Name `did` a vetter through `POST /v1/vetting/vetters`, as the admin.
async fn grant_vetter(fix: &Fixture, did: &str) -> (StatusCode, Value) {
    send_as_admin(
        fix,
        "POST",
        "/v1/vetting/vetters",
        VETTER_GRANT_TASK,
        Some(&fix.admin_token),
        Some(json!({ "memberDid": did })),
    )
    .await
}

/// A community member the admin has named a vetter through a real grant.
/// Returns the grant's endorsement id.
async fn seed_vetter(fix: &Fixture, did: &str) -> String {
    seed_member(fix, did).await;
    let (status, body) = grant_vetter(fix, did).await;
    assert_eq!(status, StatusCode::CREATED, "grant vetter: {body}");
    body["endorsementId"]
        .as_str()
        .expect("endorsementId")
        .to_string()
}

/// The community's grant rows for `did`.
async fn grants_of(fix: &Fixture, did: &str) -> Vec<vtc_service::endorsements::Endorsement> {
    vtc_service::endorsements::endorsements_for_subject(
        &fix.state.endorsements_ks,
        did,
        vta_sdk::protocols::vetting::VETTER_ROLE_ACTION,
    )
    .await
    .expect("read grants")
}

/// A community member, admitted a month ago. Holding no vetter grant.
async fn seed_member(fix: &Fixture, did: &str) {
    let mut member = vtc_service::members::Member::fresh(did);
    member.joined_at = SystemTime::now() - vtc_service::clock::days(30);
    vtc_service::members::storage::store_member(&fix.members_ks, &member)
        .await
        .expect("store member");
    store_acl_entry(
        &fix.acl_ks,
        &VtcAclEntry {
            did: did.into(),
            role: VtcRole::Member,
            label: None,
            admin: VtcRole::Member.implied_authority(),
            delegated_by: None,
            created_at: vtc_service::auth::session::now_epoch(),
            created_by: ADMIN_DID.into(),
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
    .expect("store acl");
    // As an administrator's direct admission leaves on record.
    fix.state
        .audit_writer
        .as_ref()
        .expect("audit writer")
        .write(
            ADMIN_DID,
            Some(did),
            AuditEvent::MemberAdmittedDirectly(vtc_audit::MemberAdmittedDirectlyData::new(
                "add",
                "member",
                "policyAllowed",
            )),
        )
        .await
        .expect("audit the admission");
}

/// Two distinct eligible vetters, video or in person, `name.legal` verified —
/// the community's only way in, so a submission naming no criterion is decided
/// under it.
async fn store_vetting_criterion(fix: &Fixture) {
    store_vetting_criterion_with(fix, None).await;
}

/// As [`store_vetting_criterion`], publishing `hidden_vetting` parameters.
async fn store_vetting_criterion_with(fix: &Fixture, hidden_vetting: Option<Value>) {
    use vtc_service::schemas::accepts::{AcceptsCriterion, store_accepts};
    clear_criteria(fix).await;
    store_accepts(
        &fix.state.schemas_ks,
        &AcceptsCriterion {
            id: "kernel-developer".into(),
            admission: vtc_service::schemas::Admission::Automatic,
            credential_issuers: None,
            invitation_required: false,
            position: 0,
            query: None,
            description: Some("Two vetters".into()),
            hidden_vetting,
            vetting: Some(
                serde_json::from_value(json!({
                    "version": "0.1",
                    "statementType": vta_sdk::protocols::vetting::VETTED_PREDICATE,
                    "minStatements": 2,
                    "acceptedMethods": ["inPerson", "video"],
                    "requiredClaims": ["name.legal"],
                    "eligibleVetters": { "role": "vetter" },
                    "independence": { "requireConsistentIdentityCommitment": true }
                }))
                .unwrap(),
            ),
            created_at: SystemTime::now(),
            created_by_did: ADMIN_DID.into(),
        },
    )
    .await
    .expect("store vetting criterion");
}

/// A Vetting Statement signed by `vetter` about `applicant`, valid from now —
/// after any grant the test made first.
async fn vetting_statement(vetter: &Secret, applicant: &str, n: u8) -> Value {
    vetting_statement_from(vetter, applicant, n, SystemTime::now()).await
}

/// As [`vetting_statement`], valid from `valid_from`.
async fn vetting_statement_from(
    vetter: &Secret,
    applicant: &str,
    n: u8,
    valid_from: SystemTime,
) -> Value {
    use vta_sdk::protocols::vetting::{VettedObjectValue, VettingMethod, VettingRelationship};
    use vta_sdk::vetting::statement::{IssuerScope, StatementDraft, sign_statement};
    let now = valid_from;
    let issuer = vetter.id.split('#').next().unwrap().to_string();
    let session_id = format!("urn:uuid:session-{n}");
    sign_statement(
        StatementDraft {
            id: format!("urn:uuid:statement-{n}"),
            issuer: issuer.clone(),
            issuer_scope: IssuerScope::Directed,
            subject: applicant.to_string(),
            value: VettedObjectValue {
                community: vtc_service::test_support::TEST_VTC_DID.into(),
                method: VettingMethod::Video,
                document_classes: vec!["passport".try_into().unwrap()],
                claims_verified: vec!["name.legal".try_into().unwrap()],
                liveness_confirmed: true,
                identity_commitment: Some("zSameCommitment".into()),
                // base58btc has no `0`: spell the card by letter.
                card_digest_multibase: Some(format!("zCard{}", char::from(b'a' + n % 26))),
                declared_relationship: Some(VettingRelationship::None),
                attestation_text_digest: None,
            },
            valid_from: now,
            valid_until: (now + vtc_service::clock::days(90)),
            session: json!({
                "id": session_id,
                "type": "https://trusttasks.org/spec/vetting/session/0.1",
                "threadId": session_id,
                "issuer": issuer,
                "recipient": applicant,
                "issuedAt": vtc_service::clock::rfc3339_offset(now),
                "payload": { "method": "video" }
            }),
        },
        vetter,
    )
    .await
    .expect("sign vetting statement")
}

fn vetting_vp(applicant: &str, statements: Vec<Value>) -> Value {
    json!({
        "type": "VerifiablePresentation",
        "holder": applicant,
        "verifiableCredential": statements,
    })
}

#[tokio::test]
async fn vetted_applicant_with_two_eligible_vetters_is_admitted() {
    let fix = build_fixture().await;
    store_vetting_criterion(&fix).await;
    let (applicant, _) = did_key_secret(MEMBER_SEED);
    let (carol, carol_key) = did_key_secret([0x11; 32]);
    let (dave, dave_key) = did_key_secret([0x22; 32]);
    seed_vetter(&fix, &carol).await;
    seed_vetter(&fix, &dave).await;

    let vp = vetting_vp(
        &applicant,
        vec![
            vetting_statement(&carol_key, &applicant, 1).await,
            vetting_statement(&dave_key, &applicant, 2).await,
        ],
    );
    let (_did, doc) = submit_doc(&vp).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(verdict_effect(&body), "allow", "got {body}");
    assert!(
        get_member(&fix.members_ks, &applicant)
            .await
            .unwrap()
            .is_some(),
        "an allowed vetted join admits the applicant"
    );
}

/// A criterion that publishes hidden-vetting parameters counts vetting from a hidden-vetting
/// proof only (`vetting-hidden-vetters-pcs.md` §12.1: a criterion is named or hidden, never
/// both). The same two statements that admit under the named criterion
/// ([`vetted_applicant_with_two_eligible_vetters_is_admitted`]) admit nobody here, and the
/// applicant is told a proof is what is missing.
#[tokio::test]
async fn named_statements_never_satisfy_a_hidden_vetting_criterion() {
    let fix = build_fixture().await;
    // Parameters a hidden community publishes. The keys are never read: a submission with no
    // proof is refused before anything is verified against them.
    store_vetting_criterion_with(
        &fix,
        Some(json!({
            "suite": "ps-ddh-bls12381",
            "hvk": "zUnreadHvk",
            "tvk": "zUnreadTvk",
            "livePeriods": ["2026-10"],
            "liveTokenLabels": ["token/2026-10"],
        })),
    )
    .await;
    let (applicant, _) = did_key_secret(MEMBER_SEED);
    let (carol, carol_key) = did_key_secret([0x11; 32]);
    let (dave, dave_key) = did_key_secret([0x22; 32]);
    seed_vetter(&fix, &carol).await;
    seed_vetter(&fix, &dave).await;

    let vp = vetting_vp(
        &applicant,
        vec![
            vetting_statement(&carol_key, &applicant, 1).await,
            vetting_statement(&dave_key, &applicant, 2).await,
        ],
    );
    let (_did, doc) = submit_doc(&vp).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(verdict_effect(&body), "requestMore", "got {body}");
    let reason = if cfg!(feature = "vetting-pcs") {
        vtc_service::vetting::HIDDEN_NO_PROOF
    } else {
        vtc_service::vetting::HIDDEN_UNSUPPORTED
    };
    assert_eq!(
        body.pointer("/payload/verdict/with/needs"),
        Some(&json!([format!(
            "{}{reason}",
            vtc_service::vetting::NEED_HIDDEN_PREFIX
        )])),
        "a hidden criterion asks for a proof, never for named statements: {body}"
    );
    assert!(
        get_member(&fix.members_ks, &applicant)
            .await
            .unwrap()
            .is_none(),
        "named statements do not admit under a hidden criterion"
    );
}

#[tokio::test]
async fn one_statement_short_asks_for_exactly_what_is_missing() {
    let fix = build_fixture().await;
    store_vetting_criterion(&fix).await;
    let (applicant, _) = did_key_secret(MEMBER_SEED);
    let (carol, carol_key) = did_key_secret([0x11; 32]);
    seed_vetter(&fix, &carol).await;

    let vp = vetting_vp(
        &applicant,
        vec![vetting_statement(&carol_key, &applicant, 1).await],
    );
    let (_did, doc) = submit_doc(&vp).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    // The wire spells the effect lowerCamelCase; Rego authors it `request_more`.
    assert_eq!(verdict_effect(&body), "requestMore", "got {body}");
    assert_eq!(
        body.pointer("/payload/verdict/with/needs"),
        Some(&json!(["vetting:statements:1"])),
        "the host expands the policy's generic need into the shortfall: {body}"
    );
    assert!(
        get_member(&fix.members_ks, &applicant)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_statement_from_a_member_who_is_not_a_vetter_does_not_count() {
    let fix = build_fixture().await;
    store_vetting_criterion(&fix).await;
    let (applicant, _) = did_key_secret(MEMBER_SEED);
    let (carol, carol_key) = did_key_secret([0x11; 32]);
    let (erin, erin_key) = did_key_secret([0x33; 32]);
    seed_vetter(&fix, &carol).await;
    seed_member(&fix, &erin).await;

    let vp = vetting_vp(
        &applicant,
        vec![
            vetting_statement(&carol_key, &applicant, 1).await,
            vetting_statement(&erin_key, &applicant, 2).await,
        ],
    );
    let (_did, doc) = submit_doc(&vp).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    // The wire spells the effect lowerCamelCase; Rego authors it `request_more`.
    assert_eq!(verdict_effect(&body), "requestMore", "got {body}");
    assert_eq!(
        body.pointer("/payload/verdict/with/needs"),
        Some(&json!(["vetting:statements:1"])),
        "{body}"
    );
}

#[tokio::test]
async fn a_withdrawn_statement_stops_counting() {
    let fix = build_fixture().await;
    store_vetting_criterion(&fix).await;
    let (applicant, _) = did_key_secret(MEMBER_SEED);
    let (carol, carol_key) = did_key_secret([0x11; 32]);
    let (dave, dave_key) = did_key_secret([0x22; 32]);
    seed_vetter(&fix, &carol).await;
    seed_vetter(&fix, &dave).await;
    let from_carol = vetting_statement(&carol_key, &applicant, 1).await;
    let from_dave = vetting_statement(&dave_key, &applicant, 2).await;

    let (status, body) = post_tt(&fix.router, withdrawal_doc([0x11; 32], &from_carol).await).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert!(tt_payload(&body)["recordedAt"].is_string(), "{body}");

    let (_did, doc) = submit_doc(&vetting_vp(&applicant, vec![from_carol, from_dave])).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(verdict_effect(&body), "requestMore", "got {body}");
    assert_eq!(
        body.pointer("/payload/verdict/with/needs"),
        Some(&json!(["vetting:statements:1"])),
        "the withdrawn statement no longer counts: {body}"
    );
}

#[tokio::test]
async fn nobody_can_withdraw_a_statement_someone_else_signed() {
    let fix = build_fixture().await;
    store_vetting_criterion(&fix).await;
    let (applicant, _) = did_key_secret(MEMBER_SEED);
    let (carol, carol_key) = did_key_secret([0x11; 32]);
    let (dave, dave_key) = did_key_secret([0x22; 32]);
    let (erin, _) = did_key_secret([0x33; 32]);
    seed_vetter(&fix, &carol).await;
    seed_vetter(&fix, &dave).await;
    seed_member(&fix, &erin).await;
    let from_carol = vetting_statement(&carol_key, &applicant, 1).await;
    let from_dave = vetting_statement(&dave_key, &applicant, 2).await;

    // Erin is a member, so the notice is accepted — and recorded under Erin,
    // where it matches no statement Erin signed.
    let (status, body) = post_tt(&fix.router, withdrawal_doc([0x33; 32], &from_carol).await).await;
    assert_eq!(status, StatusCode::OK, "got {body}");

    let (_did, doc) = submit_doc(&vetting_vp(&applicant, vec![from_carol, from_dave])).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(
        verdict_effect(&body),
        "allow",
        "Carol's statement still counts: {body}"
    );
}

#[tokio::test]
async fn a_non_member_cannot_send_a_withdrawal() {
    let fix = build_fixture().await;
    let (applicant, _) = did_key_secret(MEMBER_SEED);
    let (_carol, carol_key) = did_key_secret([0x11; 32]);
    let statement = vetting_statement(&carol_key, &applicant, 1).await;
    let (status, body) = post_tt(&fix.router, withdrawal_doc([0x44; 32], &statement).await).await;
    assert_ne!(
        status,
        StatusCode::OK,
        "a stranger's notice must be refused: {body}"
    );
}

#[tokio::test]
async fn a_revoked_vetter_grant_stops_a_statement_counting() {
    let fix = build_fixture().await;
    store_vetting_criterion(&fix).await;
    let (applicant, _) = did_key_secret(MEMBER_SEED);
    let (carol, carol_key) = did_key_secret([0x11; 32]);
    let (dave, dave_key) = did_key_secret([0x22; 32]);
    seed_vetter(&fix, &carol).await;
    let daves_grant = seed_vetter(&fix, &dave).await;
    let from_carol = vetting_statement(&carol_key, &applicant, 1).await;
    let from_dave = vetting_statement(&dave_key, &applicant, 2).await;

    // Withdrawn after Dave signed: revocation is read as it stands at submit.
    let (status, body) = send_as_admin(
        &fix,
        "DELETE",
        &format!("/v1/credentials/endorsements/{daves_grant}"),
        ENDORSEMENT_REVOKE_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "revoke grant: {body}");

    let (_did, doc) = submit_doc(&vetting_vp(&applicant, vec![from_carol, from_dave])).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(verdict_effect(&body), "requestMore", "got {body}");
    assert_eq!(
        body.pointer("/payload/verdict/with/needs"),
        Some(&json!(["vetting:statements:1"])),
        "a statement from a vetter whose grant was revoked no longer counts: {body}"
    );
}

#[tokio::test]
async fn a_grant_made_after_a_statement_was_signed_does_not_count_it() {
    let fix = build_fixture().await;
    store_vetting_criterion(&fix).await;
    let (applicant, _) = did_key_secret(MEMBER_SEED);
    let (carol, carol_key) = did_key_secret([0x11; 32]);
    let (dave, dave_key) = did_key_secret([0x22; 32]);
    seed_vetter(&fix, &carol).await;
    seed_member(&fix, &dave).await;
    let from_carol = vetting_statement(&carol_key, &applicant, 1).await;
    // Signed an hour before Dave was named a vetter.
    let from_dave = vetting_statement_from(
        &dave_key,
        &applicant,
        2,
        SystemTime::now() - vtc_service::clock::hours(1),
    )
    .await;
    let (status, body) = grant_vetter(&fix, &dave).await;
    assert_eq!(status, StatusCode::CREATED, "got {body}");

    let (_did, doc) = submit_doc(&vetting_vp(&applicant, vec![from_carol, from_dave])).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    assert_eq!(verdict_effect(&body), "requestMore", "got {body}");
    assert_eq!(
        body.pointer("/payload/verdict/with/needs"),
        Some(&json!(["vetting:statements:1"])),
        "a grant does not reach back to a statement signed before it: {body}"
    );
}

#[tokio::test]
async fn a_non_member_cannot_be_named_a_vetter() {
    let fix = build_fixture().await;
    let (stranger, _) = did_key_secret([0x44; 32]);
    let (status, body) = grant_vetter(&fix, &stranger).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
    assert!(grants_of(&fix, &stranger).await.is_empty());
}

/// The grant is also a Trust Task document. A member who is not an admin sends
/// one and is refused; nothing is issued.
#[tokio::test]
async fn only_an_admin_can_name_a_vetter() {
    let fix = build_fixture().await;
    let (carol, _) = did_key_secret([0x11; 32]);
    let (erin, _) = did_key_secret([0x33; 32]);
    seed_member(&fix, &carol).await;
    seed_member(&fix, &erin).await;
    let (_did, doc) = signed_trust_task_seed(
        &[0x33; 32],
        VETTER_GRANT_TASK,
        json!({ "memberDid": carol }),
    )
    .await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_ne!(
        status,
        StatusCode::OK,
        "a member's grant must be refused: {body}"
    );
    assert!(grants_of(&fix, &carol).await.is_empty());
}

/// What the member receives: a vetter role credential with a revocation entry,
/// which they can present to an applicant who checks it offline with
/// `vta_sdk::vetting::eligibility`.
#[tokio::test]
async fn the_vetter_role_credential_is_revocable_and_verifies_for_an_applicant() {
    use vta_sdk::protocols::vetting::vetters::grant::v0_1 as grant_wire;
    use vta_sdk::trust_task_proof::TrustTaskVmResolver;
    use vta_sdk::vetting::eligibility::{
        EligibilityExpectations, build_eligibility_vp, verify_eligibility_vp,
    };

    // A did:key community, so the applicant's check resolves without a network.
    let (community, community_key) = did_key_secret([0xC0; 32]);
    let signer = Arc::new(vtc_service::credentials::LocalSigner::new(
        community.clone(),
        community_key,
    ));
    let vtc = TestVtc::builder()
        .with_audit(true)
        .with_public_url(RP_ORIGIN)
        .with_credential_signer(signer)
        .build()
        .await;
    let purpose = affinidi_status_list::StatusPurpose::Revocation;
    vtc_service::status_list::ensure_initial(
        &vtc.state.status_lists_ks,
        purpose.clone(),
        format!("{RP_ORIGIN}/v1/status-lists/{purpose}"),
    )
    .await
    .expect("ensure_initial status list");
    store_acl_entry(
        &vtc.state.acl_ks,
        &VtcAclEntry {
            did: ADMIN_DID.into(),
            role: VtcRole::Admin,
            label: None,
            admin: VtcRole::Admin.implied_authority(),
            delegated_by: None,
            created_at: vtc_service::auth::session::now_epoch(),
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
    let (vetter, vetter_key) = did_key_secret([0x11; 32]);
    vtc_service::members::storage::store_member(
        &vtc.state.members_ks,
        &vtc_service::members::Member::fresh(&vetter),
    )
    .await
    .unwrap();

    let grant = vtc_service::vetting::vetters::grant(
        &vtc.state,
        ADMIN_DID,
        &serde_json::from_value::<grant_wire::Payload>(
            json!({ "memberDid": vetter, "validitySeconds": 30 * 86_400 }),
        )
        .unwrap(),
    )
    .await
    .expect("grant");
    let credential = grant
        .credential
        .expect("a new grant carries its credential");
    assert_eq!(credential["id"], json!(grant.response.credential_id));
    assert_eq!(
        credential["credentialStatus"]["statusPurpose"],
        "revocation"
    );
    assert!(
        credential["credentialStatus"]["statusListIndex"].is_string(),
        "{credential}"
    );
    // vtc/vetting/vetters/grant/0.1 step 4: a community VAC conferring
    // `role:vetter`, unattenuable.
    assert_eq!(credential["issuerScope"], "public");
    assert_eq!(
        credential["credentialSubject"]["authority"],
        json!({ "scope": community, "actions": ["role:vetter"], "maxAttenuation": 0 })
    );
    assert_eq!(
        vtc_service::clock::since(
            grant.response.valid_until.system_time(),
            grant.response.valid_from.system_time()
        ),
        vtc_service::clock::days(30)
    );

    // The vetter answers an applicant's `vetting/request`: `nonce` is that
    // request document's `id`, `domain` its `joinDid`.
    let (join_did, _) = did_key_secret(MEMBER_SEED);
    let request_id = "urn:uuid:3f1c9a52-8c1e-4f2b-9d7a-0b6e5c4d3a21";
    let vp = build_eligibility_vp(&vetter_key, vec![credential], request_id, &join_did)
        .await
        .expect("present");
    let verified = verify_eligibility_vp(
        &vp,
        &EligibilityExpectations {
            vetter: &vetter,
            community: &community,
            role: "vetter",
            challenge: request_id,
            domain: &join_did,
            now: SystemTime::now(),
        },
        &TrustTaskVmResolver::did_key_only(),
    )
    .await
    .expect("the applicant's check accepts the community's credential");
    assert_eq!(
        verified.credential_id(),
        Some(grant.response.credential_id.as_str())
    );
    assert!(verified.credential_status().is_some());
}

#[tokio::test]
async fn naming_a_vetter_twice_returns_the_same_grant() {
    let fix = build_fixture().await;
    let (carol, _) = did_key_secret([0x11; 32]);
    seed_member(&fix, &carol).await;
    let (status, first) = grant_vetter(&fix, &carol).await;
    assert_eq!(status, StatusCode::CREATED, "got {first}");
    let (status, second) = grant_vetter(&fix, &carol).await;
    assert_eq!(status, StatusCode::OK, "a live grant is returned: {second}");
    assert_eq!(first["endorsementId"], second["endorsementId"]);
    assert_eq!(first["credentialId"], second["credentialId"]);
    assert_eq!(first["validUntil"], second["validUntil"]);
    assert_eq!(grants_of(&fix, &carol).await.len(), 1, "one slot, one row");
}

/// A member named a vetter in the same second they joined holds a live grant,
/// so naming them again returns it rather than issuing a duplicate.
///
/// The grant's recorded time is its credential's second-precision `validFrom`;
/// `joined_at` keeps sub-seconds. Compared as they were, a grant from the second
/// the member joined sorted before the membership and never read as live.
#[tokio::test]
async fn a_vetter_named_in_the_second_they_joined_is_not_granted_twice() {
    let fix = build_fixture().await;
    let (carol, _) = did_key_secret([0x11; 32]);
    seed_member(&fix, &carol).await;
    // Joined late in the current second: the grant that follows is stamped
    // with this second, and so sorts before a sub-second `joined_at`.
    let mut member = vtc_service::members::storage::get_member(&fix.members_ks, &carol)
        .await
        .unwrap()
        .expect("seeded member");
    member.joined_at = vtc_service::clock::whole_seconds(SystemTime::now())
        + std::time::Duration::from_nanos(999_999_999);
    vtc_service::members::storage::store_member(&fix.members_ks, &member)
        .await
        .unwrap();

    let (status, first) = grant_vetter(&fix, &carol).await;
    assert_eq!(status, StatusCode::CREATED, "got {first}");
    let (status, second) = grant_vetter(&fix, &carol).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the grant from the joining second is live and is returned: {second}"
    );
    assert_eq!(first["endorsementId"], second["endorsementId"]);
    assert_eq!(grants_of(&fix, &carol).await.len(), 1, "no duplicate grant");
}

/// A `vtc/vetting/revoke-statement/0.1` document for `statement`, signed by `seed`.
async fn withdrawal_doc(seed: [u8; 32], statement: &Value) -> Value {
    let digest = dtg_credentials::digest_multibase_json(statement).expect("statement digest");
    let (_did, doc) = signed_trust_task_seed(
        &seed,
        vta_sdk::protocols::vetting::VETTING_REVOKE_STATEMENT_TYPE,
        json!({
            "statementId": statement["id"],
            "statementDigestMultibase": digest,
            "reason": "mistake",
        }),
    )
    .await;
    doc
}

// ---------------------------------------------------------------------------
// The vetter registry: profiles, listing, resend, branding, automatic grants,
// and the admin views of vetting facts and withdrawals.
// ---------------------------------------------------------------------------

use vta_sdk::protocols::join_requests::JOIN_REQUEST_MANIFEST_TYPE;
use vta_sdk::protocols::vetting::{
    VETTING_VETTER_LIST_TYPE, VETTING_VETTER_PROFILE_ERR_NOT_ELIGIBLE, VETTING_VETTER_PROFILE_TYPE,
    VETTING_VETTER_RESEND_ERR_NOT_GRANTED, VETTING_VETTER_RESEND_TYPE,
};

/// An admin verb that is a signed document only (the vetting admin reads and
/// the community branding + requested-attributes reads/writes, all moved off
/// their admin-bearer REST mounts by #1858): signed by `fix.signer`, the
/// reply's status and its `#response` payload.
async fn admin_document(fix: &Fixture, typ: &str, payload: Value) -> (StatusCode, Value) {
    let (status, doc) = crate::common::signed::call(&fix._vtc, &fix.signer, typ, payload).await;
    (status, doc["payload"].clone())
}

fn day(offset: i64) -> String {
    vtc_service::clock::date(vtc_service::clock::shift_days(SystemTime::now(), offset))
}

/// A profile with one event already over and one to come.
fn carols_profile(listed: bool) -> Value {
    json!({
        "listed": listed,
        "displayName": "Carol M.",
        "languages": ["en", "de-AT"],
        "location": { "country": "AT", "city": "Vienna" },
        "methods": ["inPerson", "video"],
        "acceptsDocumentation": ["passport", "none"],
        "contactHint": "Ask at the kernel-vtc table.",
        "events": [
            { "name": "Last Month's Meetup", "startDate": day(-40), "endDate": day(-38) },
            { "name": "Kernel Maintainers Meetup", "startDate": day(20), "endDate": day(22) }
        ]
    })
}

async fn publish_profile(fix: &Fixture, seed: [u8; 32], profile: Value) -> (StatusCode, Value) {
    let (_did, doc) = signed_trust_task_seed(&seed, VETTING_VETTER_PROFILE_TYPE, profile).await;
    post_tt(&fix.router, doc).await
}

/// List vetters as the applicant — not a member of the community.
async fn list_vetters(fix: &Fixture, filters: Value) -> Value {
    let (_did, doc) = signed_trust_task(VETTING_VETTER_LIST_TYPE, filters).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "list: {body}");
    tt_payload(&body)
}

fn listed_dids(page: &Value) -> Vec<String> {
    page["vetters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["vetterDid"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn a_vetter_publishes_a_profile_that_applicants_find_by_filter() {
    let fix = build_fixture().await;
    let (carol, _) = did_key_secret([0x11; 32]);
    seed_vetter(&fix, &carol).await;

    let (status, body) = publish_profile(&fix, [0x11; 32], carols_profile(true)).await;
    assert_eq!(status, StatusCode::OK, "publish: {body}");
    let stored = tt_payload(&body);
    assert_eq!(stored["listed"], true);
    assert!(stored["updatedAt"].is_string());

    let page = list_vetters(&fix, json!({})).await;
    assert_eq!(listed_dids(&page), vec![carol.clone()]);
    let entry = &page["vetters"][0];
    assert_eq!(entry["displayName"], "Carol M.");
    assert_eq!(entry["acceptsDocumentation"], json!(["passport", "none"]));
    assert!(entry["grantValidUntil"].is_string());
    assert_eq!(entry["updatedAt"], stored["updatedAt"]);
    let events = entry["events"].as_array().unwrap();
    assert_eq!(
        events.len(),
        1,
        "an event already over is not listed: {entry}"
    );
    assert_eq!(events[0]["name"], "Kernel Maintainers Meetup");
    assert!(entry.get("listed").is_none() && page.get("nextCursor").is_none());

    // One filtered request over the wire; the rest of the matrix straight
    // through the listing, since `/v1/trust-tasks` is rate limited per caller.
    assert!(listed_dids(&list_vetters(&fix, json!({ "language": "fr" })).await).is_empty());
    for (filters, found) in [
        (json!({ "language": "de" }), true),
        (json!({ "language": "DE-at" }), true),
        (
            json!({ "country": "AT", "city": "vienna", "method": "video" }),
            true,
        ),
        (json!({ "country": "DE" }), false),
        (json!({ "method": "priorAcquaintance" }), false),
        (
            json!({ "eventFrom": day(21), "eventName": "maintainers" }),
            true,
        ),
        (json!({ "eventFrom": day(-40), "eventTo": day(-38) }), false),
        (json!({ "eventName": "last month" }), false),
    ] {
        let body = serde_json::from_value(filters.clone()).unwrap();
        let page = vtc_service::vetting::profiles::list(&fix.state, &body)
            .await
            .unwrap();
        assert_eq!(
            !page.vetters.is_empty(),
            found,
            "filters {filters} gave {page:?}"
        );
    }

    // The admin view carries the profile summary.
    let (status, body) = admin_document(&fix, VETTER_GRANTS_LIST_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row = &body["items"][0];
    assert_eq!(row["memberDid"], carol);
    assert_eq!(row["origin"], "manual");
    assert_eq!(row["live"], true);
    assert_eq!(row["profile"]["displayName"], "Carol M.");
    assert_eq!(row["profile"]["eventCount"], 2);
}

#[tokio::test]
async fn listings_page_in_order_with_cursors_bound_to_their_filters() {
    let fix = build_fixture().await;
    let names = [
        ([0x41; 32], Some("Zed")),
        ([0x42; 32], None),
        ([0x43; 32], Some("Anna")),
    ];
    for (seed, name) in names {
        let (did, _) = did_key_secret(seed);
        seed_vetter(&fix, &did).await;
        let mut profile = carols_profile(true);
        match name {
            Some(n) => profile["displayName"] = json!(n),
            None => {
                profile.as_object_mut().unwrap().remove("displayName");
            }
        }
        let (status, body) = publish_profile(&fix, seed, profile).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (anna, _) = did_key_secret([0x43; 32]);
    let (zed, _) = did_key_secret([0x41; 32]);
    let (nameless, _) = did_key_secret([0x42; 32]);

    let first = list_vetters(&fix, json!({ "limit": 2 })).await;
    assert_eq!(listed_dids(&first), vec![anna, zed]);
    let cursor = first["nextCursor"]
        .as_str()
        .expect("a second page")
        .to_string();
    let second = list_vetters(&fix, json!({ "limit": 2, "cursor": cursor })).await;
    assert_eq!(listed_dids(&second), vec![nameless]);
    assert!(second.get("nextCursor").is_none());

    // The same cursor with other filters is refused.
    let (_did, doc) = signed_trust_task(
        VETTING_VETTER_LIST_TYPE,
        json!({ "language": "en", "cursor": cursor }),
    )
    .await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(tt_error_code(&body), "malformedRequest");
}

#[tokio::test]
async fn only_an_identified_caller_may_list_vetters() {
    let fix = build_fixture().await;
    let unsigned = json!({
        "type": VETTING_VETTER_LIST_TYPE,
        "id": format!("urn:uuid:{}", Uuid::new_v4()),
        "recipient": vtc_service::test_support::TEST_VTC_DID,
        "issuedAt": issued_now(),
        "expiresAt": "2099-01-01T00:00:00Z",
        "payload": {},
    });
    let (status, body) = post_tt(&fix.router, unsigned).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert_eq!(tt_error_code(&body), "permissionDenied", "{body}");
}

#[tokio::test]
async fn only_a_member_holding_a_live_grant_may_publish_a_profile() {
    let fix = build_fixture().await;
    let (erin, _) = did_key_secret([0x33; 32]);
    seed_member(&fix, &erin).await;
    let (status, body) = publish_profile(&fix, [0x33; 32], carols_profile(true)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        tt_error_code(&body),
        VETTING_VETTER_PROFILE_ERR_NOT_ELIGIBLE
    );

    // A profile that breaks its bounds is malformed, grant or not.
    let (carol, _) = did_key_secret([0x11; 32]);
    seed_vetter(&fix, &carol).await;
    let mut too_long = carols_profile(true);
    too_long["events"][1]["endDate"] = json!(day(60));
    let (status, body) = publish_profile(&fix, [0x11; 32], too_long).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(tt_error_code(&body), "malformedRequest");
}

#[tokio::test]
async fn a_profile_whose_event_url_is_not_an_absolute_https_uri_is_malformed() {
    // An event `url` is `format: uri`, which the schema validator does not
    // assert: the community refuses one by hand.
    let fix = build_fixture().await;
    let (carol, _) = did_key_secret([0x11; 32]);
    seed_vetter(&fix, &carol).await;
    for url in [
        "https://kernel.example/maintainers meetup",
        "https://kernel.example/meetup\u{7}",
        "http://kernel.example/meetup",
    ] {
        let mut profile = carols_profile(true);
        profile["events"][1]["url"] = json!(url);
        let (status, body) = publish_profile(&fix, [0x11; 32], profile).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url:?}: {body}");
        assert_eq!(tt_error_code(&body), "malformedRequest", "{url:?}");
    }
}

#[tokio::test]
async fn unlisting_hides_a_profile_and_revoking_the_grant_deletes_it() {
    use vtc_service::vetting::profiles::get_profile;
    let fix = build_fixture().await;
    let (carol, _) = did_key_secret([0x11; 32]);
    let grant = seed_vetter(&fix, &carol).await;

    publish_profile(&fix, [0x11; 32], carols_profile(false)).await;
    assert!(listed_dids(&list_vetters(&fix, json!({})).await).is_empty());
    assert!(
        get_profile(&fix.state.vetter_profiles_ks, &carol)
            .await
            .unwrap()
            .is_some(),
        "an unlisted profile is kept"
    );

    publish_profile(&fix, [0x11; 32], carols_profile(true)).await;
    assert_eq!(listed_dids(&list_vetters(&fix, json!({})).await).len(), 1);

    let (status, body) = send_as_admin(
        &fix,
        "DELETE",
        &format!("/v1/credentials/endorsements/{grant}"),
        ENDORSEMENT_REVOKE_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "revoke grant: {body}");
    assert!(
        get_profile(&fix.state.vetter_profiles_ks, &carol)
            .await
            .unwrap()
            .is_none(),
        "revoking the grant deletes the profile"
    );
    assert!(listed_dids(&list_vetters(&fix, json!({})).await).is_empty());
}

#[tokio::test]
async fn an_older_profile_document_does_not_replace_a_newer_one() {
    use vta_sdk::protocols::vetting::vetters::profile::v0_1::Payload as VetterProfile;
    use vtc_service::vetting::profiles::publish;
    let fix = build_fixture().await;
    let (carol, _) = did_key_secret([0x11; 32]);
    seed_vetter(&fix, &carol).await;
    let body: VetterProfile = serde_json::from_value(carols_profile(true)).unwrap();
    let now = vti_rooms::clock::now();

    publish(&fix.state, &carol, &body, Some(now)).await.unwrap();
    let stale = publish(
        &fix.state,
        &carol,
        &body,
        Some(now - std::time::Duration::from_secs(3600)),
    )
    .await;
    assert!(
        matches!(stale, Err(vti_common::error::AppError::Validation(_))),
        "{stale:?}"
    );
    publish(
        &fix.state,
        &carol,
        &body,
        Some(now + std::time::Duration::from_secs(3600)),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_vetter_asks_for_the_grant_credential_again() {
    let fix = build_fixture().await;
    let (carol, _) = did_key_secret([0x11; 32]);
    let (erin, _) = did_key_secret([0x33; 32]);
    seed_vetter(&fix, &carol).await;
    seed_member(&fix, &erin).await;

    // Carol holds a grant; this test community has no messaging, so the
    // delivery cannot be handed to a transport.
    let (_did, doc) =
        signed_trust_task_seed(&[0x11; 32], VETTING_VETTER_RESEND_TYPE, json!({})).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(tt_error_code(&body), "unavailable");

    let (_did, doc) =
        signed_trust_task_seed(&[0x33; 32], VETTING_VETTER_RESEND_TYPE, json!({})).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(tt_error_code(&body), VETTING_VETTER_RESEND_ERR_NOT_GRANTED);

    let (_did, doc) = signed_trust_task_seed(
        &[0x11; 32],
        VETTING_VETTER_RESEND_TYPE,
        json!({ "memberDid": erin }),
    )
    .await;
    let (status, body) = post_tt(&fix.router, doc).await;
    // Naming another member is the administrator's route; a vetter who is not
    // one is refused (`vtc/vetting/vetters/resend/0.2`, Conformance item 2).
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(tt_error_code(&body), "permissionDenied");

    // An administrator, naming the vetter in `memberDid`, answers the same
    // way (`vtc/vetting/vetters/resend/0.2` — what replaced the admin-only
    // REST route, tt-tf#689).
    let (status, doc) = crate::common::signed::call(
        &fix._vtc,
        &fix.signer,
        VETTING_VETTER_RESEND_TYPE,
        json!({ "memberDid": carol }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{doc}");
    let (status, doc) = crate::common::signed::call(
        &fix._vtc,
        &fix.signer,
        VETTING_VETTER_RESEND_TYPE,
        json!({ "memberDid": erin }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{doc}");
    assert_eq!(tt_error_code(&doc), VETTING_VETTER_RESEND_ERR_NOT_GRANTED);
}

#[tokio::test]
async fn branding_is_published_on_the_manifest() {
    let fix = build_fixture().await;
    let (status, body) = admin_document(&fix, BRANDING_SHOW_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["branding"], json!({}));

    let (status, body) = admin_document(
        &fix,
        BRANDING_UPDATE_TASK,
        json!({ "branding": { "displayName": "Kernel", "accentColor": "#1A2B3C" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["branding"]["accentColor"], "#1a2b3c",
        "stored in lower case"
    );

    // `logoUrl` is `format: uri`: an absolute https URI, which the schema
    // validator does not assert and the community checks by hand.
    for logo in [
        "http://kernel.example/logo.svg",
        "https://kernel.example/my logo.svg",
        "https://kernel.example/logo\u{7}.svg",
    ] {
        let (status, body) = admin_document(
            &fix,
            BRANDING_UPDATE_TASK,
            json!({ "branding": { "logoUrl": logo } }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{logo:?}: {body}");
    }

    let (_did, doc) = signed_trust_task(JOIN_REQUEST_MANIFEST_TYPE, json!({})).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        tt_payload(&body)["branding"],
        json!({ "displayName": "Kernel", "accentColor": "#1a2b3c" })
    );
}

/// Make `source` the active `vetterEligibility` policy.
async fn activate_vetter_policy(fix: &Fixture, source: &str) {
    use sha2::{Digest, Sha256};
    use vtc_service::policy::{Policy, PolicyPurpose, set_active_policy_id, store_policy};
    let id = Uuid::new_v4();
    let now = SystemTime::now();
    store_policy(
        &fix.state.policies_ks,
        &Policy {
            id,
            purpose: PolicyPurpose::VetterEligibility,
            rego_source: source.into(),
            sha256: Sha256::digest(source.as_bytes()).into(),
            activated_at: Some(now),
            author_did: ADMIN_DID.into(),
            created_at: now,
            version: 99,
            name: None,
            description: None,
        },
    )
    .await
    .unwrap();
    set_active_policy_id(
        &fix.state.active_policies_ks,
        PolicyPurpose::VetterEligibility,
        id,
    )
    .await
    .unwrap();
}

const DENY_ALL_VETTERS: &str =
    "package vtc.vetter_eligibility\nimport rego.v1\ndecision := {\"effect\": \"deny\"}\n";

#[tokio::test]
async fn the_sweep_grants_by_policy_and_revokes_only_its_own_grants() {
    use vtc_service::vetting::auto_grant::run_sweep;
    let fix = build_fixture().await;
    let (founder, _) = did_key_secret([0x51; 32]);
    let (dave, _) = did_key_secret([0x22; 32]);
    seed_member(&fix, &founder).await;
    seed_vetter(&fix, &dave).await;

    let (status, body) = admin_document(
        &fix,
        AUTO_GRANT_UPDATE_TASK,
        json!({ "enabled": true, "sweepMinutes": 5 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["autoGrant"]["enabled"], true);
    assert_eq!(body["autoGrant"]["sweepMinutes"], 5);
    assert_eq!(body["autoGrant"]["validitySeconds"], 31_536_000);
    assert!(body["autoGrant"].get("lastSweep").is_none());
    let (status, _) = admin_document(
        &fix,
        AUTO_GRANT_UPDATE_TASK,
        json!({ "enabled": true, "sweepMinutes": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The shipped policy names genesis members; Dave already holds a grant.
    let sweep = run_sweep(&fix.state).await.expect("sweep");
    assert_eq!((sweep.granted, sweep.revoked, sweep.errors), (1, 0, 0));
    let grants = grants_of(&fix, &founder).await;
    assert_eq!(grants.len(), 1);
    assert!(grants[0].auto_granted);
    assert!(
        grants[0].credential.is_some(),
        "the credential is kept for resend"
    );
    let (_, body) = admin_document(&fix, VETTER_GRANTS_LIST_TASK, json!({})).await;
    let origin_of = |did: &str| {
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["memberDid"] == did)
            .map(|r| r["origin"].clone())
    };
    assert_eq!(origin_of(&founder), Some(json!("auto")));
    assert_eq!(origin_of(&dave), Some(json!("manual")));

    // A sweep that finds nothing to change changes nothing.
    let again = run_sweep(&fix.state).await.unwrap();
    assert_eq!((again.granted, again.revoked), (0, 0));

    activate_vetter_policy(&fix, DENY_ALL_VETTERS).await;
    let sweep = run_sweep(&fix.state).await.unwrap();
    assert_eq!((sweep.granted, sweep.revoked, sweep.errors), (0, 1, 0));
    assert!(grants_of(&fix, &founder).await[0].is_revoked());
    assert!(
        !grants_of(&fix, &dave).await[0].is_revoked(),
        "the sweep never revokes an admin's grant"
    );

    let (_, body) = admin_document(&fix, AUTO_GRANT_SHOW_TASK, json!({})).await;
    assert_eq!(body["autoGrant"]["lastSweep"]["revoked"], 1, "{body}");
    assert!(body["autoGrant"]["lastSweep"]["ranAt"].is_string());
}

#[tokio::test]
async fn an_admin_who_grants_an_automatic_vetter_adopts_the_grant() {
    use vtc_service::vetting::auto_grant::run_sweep;
    let fix = build_fixture().await;
    let (founder, _) = did_key_secret([0x51; 32]);
    seed_member(&fix, &founder).await;
    run_sweep(&fix.state).await.unwrap();
    let auto = grants_of(&fix, &founder).await;
    assert!(auto[0].auto_granted);

    let (status, body) = grant_vetter(&fix, &founder).await;
    assert_eq!(status, StatusCode::OK, "the live grant is returned: {body}");
    assert_eq!(body["endorsementId"], auto[0].id.to_string());
    assert!(!grants_of(&fix, &founder).await[0].auto_granted);

    activate_vetter_policy(&fix, DENY_ALL_VETTERS).await;
    let sweep = run_sweep(&fix.state).await.unwrap();
    assert_eq!(sweep.revoked, 0);
    assert!(!grants_of(&fix, &founder).await[0].is_revoked());
}

#[tokio::test]
async fn admins_see_the_vetting_facts_and_the_withdrawals_that_touch_a_membership() {
    use vtc_service::vetting::auto_grant::{AdmittedVia, eligibility_facts};
    let fix = build_fixture().await;
    store_vetting_criterion(&fix).await;
    let (applicant, _) = did_key_secret(MEMBER_SEED);
    let (carol, carol_key) = did_key_secret([0x11; 32]);
    let (dave, dave_key) = did_key_secret([0x22; 32]);
    seed_vetter(&fix, &carol).await;
    seed_vetter(&fix, &dave).await;
    let from_carol = vetting_statement(&carol_key, &applicant, 1).await;
    let from_dave = vetting_statement(&dave_key, &applicant, 2).await;

    let (_did, doc) =
        submit_doc(&vetting_vp(&applicant, vec![from_carol.clone(), from_dave])).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(verdict_effect(&body), "allow", "{body}");
    let request_id = body["payload"]["requestId"].as_str().unwrap().to_string();

    let (status, facts) = send_as_admin(
        &fix,
        "GET",
        &format!("/v1/join-requests/{request_id}/vetting"),
        "x",
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{facts}");
    assert_eq!(facts["vetting"]["satisfied"], true, "{facts}");
    assert_eq!(facts["vetting"]["distinctCountedVetters"], 2);
    assert_eq!(facts["vetting"]["statements"][0]["withdrawnNow"], false);

    let member_facts = |all: Vec<vtc_service::vetting::auto_grant::EligibilityFacts>| {
        all.into_iter()
            .find(|f| f.did == applicant)
            .expect("the applicant is a member")
    };
    let admitted = member_facts(
        eligibility_facts(&fix.state, vti_rooms::clock::now())
            .await
            .unwrap(),
    );
    assert_eq!(admitted.admitted_via, AdmittedVia::Vetting);
    assert_eq!(admitted.depth, Some(1), "vetted by genesis members");
    assert!(!admitted.under_review);

    let (status, body) = post_tt(&fix.router, withdrawal_doc([0x11; 32], &from_carol).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = admin_document(&fix, REVOCATIONS_LIST_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let notice = &body["items"][0];
    assert_eq!(notice["issuer"], carol);
    assert_eq!(notice["reviewState"], "needsReview");
    assert_eq!(notice["affectedMembers"], json!([applicant.clone()]));
    assert_eq!(notice["affectedJoinRequests"], json!([request_id.clone()]));

    let (_, facts) = send_as_admin(
        &fix,
        "GET",
        &format!("/v1/join-requests/{request_id}/vetting"),
        "x",
        Some(&fix.admin_token),
        None,
    )
    .await;
    let withdrawn: Vec<bool> = facts["vetting"]["statements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["withdrawnNow"].as_bool().unwrap())
        .collect();
    assert!(withdrawn.contains(&true), "{facts}");
    let under_review = member_facts(
        eligibility_facts(&fix.state, vti_rooms::clock::now())
            .await
            .unwrap(),
    );
    assert!(under_review.under_review);

    let (status, _) = send_as_admin(
        &fix,
        "GET",
        &format!("/v1/join-requests/{}/vetting", Uuid::new_v4()),
        "x",
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let _ = dave;
}

// ---------------------------------------------------------------------------
// Automatic vetter grants and a member who moves to a new key
// ---------------------------------------------------------------------------

/// A community that admits whoever asks.
async fn open_community() -> Fixture {
    let fix = build_fixture().await;
    admit_automatically(&fix).await;
    fix
}

/// The holder of `from` moves their own entry to the key of `to`, by
/// `acl/swap-key` or by `vtc/members/rotate`.
async fn change_key(fix: &Fixture, swapped: bool, from: [u8; 32], to: [u8; 32]) {
    let (old, new) = (did_key_secret(from).0, did_key_secret(to).0);
    let key = SigningKey::from_bytes;
    let (typ, body) = if swapped {
        let proof = vta_sdk::protocols::acl_management::swap::build_swap_presentation(
            &key(&to),
            &new,
            vtc_service::test_support::TEST_VTC_DID,
            vtc_service::auth::session::now_epoch(),
            300,
            None,
        );
        (
            "https://trusttasks.org/spec/acl/swap-key/0.1",
            json!({ "currentSubject": old, "newSubject": new, "linkProof": proof }),
        )
    } else {
        let (_, doc) = signed_trust_task_seed(
            &from,
            "https://trusttasks.org/spec/vtc/members/rotate-challenge/0.1",
            json!({}),
        )
        .await;
        let (status, reply) = post_tt(&fix.router, doc).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        let id = reply["payload"]["rotationId"].as_str().unwrap();
        let expires_at = vtc_service::clock::unix_secs(
            affinidi_time::parse_rfc3339(reply["payload"]["expiresAt"].as_str().unwrap()).unwrap(),
        );
        let mut signed = b"vtc-did-rotation/v1\0".to_vec();
        signed.extend_from_slice(
            format!(
                r#"{{"rotationId":"{id}","oldDid":"{old}","newDid":"{new}","expiresAt":{expires_at}}}"#
            )
            .as_bytes(),
        );
        let sig = |seed: &[u8; 32]| hex::encode(key(seed).sign(&signed).to_bytes());
        (
            "https://trusttasks.org/spec/vtc/members/rotate/0.1",
            json!({
                "rotationId": id,
                "oldDid": old,
                "newDid": new,
                "oldSignature": sig(&from),
                "newSignature": sig(&to),
            }),
        )
    };
    let (_, doc) = signed_trust_task_seed(&from, typ, body).await;
    let (_, reply) = post_tt(&fix.router, doc).await;
    // Read from what is stored, not from the reply: a seeded member has no
    // status slot, so a rotation cannot issue them new credentials.
    assert!(
        get_member(&fix.members_ks, &new).await.unwrap().is_some(),
        "the member record followed: {reply}"
    );
}

/// `seed` asks to join with `vp` and is answered with this verdict.
async fn join(fix: &Fixture, seed: [u8; 32], statements: Vec<Value>) -> String {
    let did = did_key_secret(seed).0;
    let (_, doc) = signed_trust_task_seed(
        &seed,
        SUBMIT_TASK,
        json!({ "vp": vetting_vp(&did, statements), "registryConsent": false, "extensions": null }),
    )
    .await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    verdict_effect(&body)
}

/// What the automatic grants know about the member who holds `seed`.
async fn eligibility_of(
    fix: &Fixture,
    seed: [u8; 32],
) -> vtc_service::vetting::auto_grant::EligibilityFacts {
    let did = did_key_secret(seed).0;
    vtc_service::vetting::auto_grant::eligibility_facts(&fix.state, SystemTime::now())
        .await
        .unwrap()
        .into_iter()
        .find(|f| f.did == did)
        .expect("a current member")
}

/// How a member was admitted is a fact about the member, not about the key they
/// used that day: it is the same after every key change.
#[tokio::test]
async fn a_key_change_makes_no_member_a_founder() {
    use vtc_service::vetting::auto_grant::{AdmittedVia, run_sweep};
    for swapped in [true, false] {
        let fix = open_community().await;
        let (first, second, third) = ([0x61; 32], [0x62; 32], [0x63; 32]);
        assert_eq!(join(&fix, first, vec![]).await, "allow");
        assert_eq!(run_sweep(&fix.state).await.unwrap().granted, 0);

        for (from, to) in [(first, second), (second, third)] {
            change_key(&fix, swapped, from, to).await;
            let facts = eligibility_of(&fix, to).await;
            assert_eq!(facts.admitted_via, AdmittedVia::Open, "swapped {swapped}");
            assert_eq!(facts.depth, None);
            let sweep = run_sweep(&fix.state).await.unwrap();
            assert_eq!((sweep.granted, sweep.errors), (0, 0), "swapped {swapped}");
            assert!(grants_of(&fix, &facts.did).await.is_empty());
        }
    }
}

/// A founder is one under every key.
#[tokio::test]
async fn a_founder_stays_one_after_a_key_change() {
    use vtc_service::vetting::auto_grant::{AdmittedVia, run_sweep};
    for swapped in [true, false] {
        let fix = open_community().await;
        let (first, second) = ([0x64; 32], [0x65; 32]);
        // Someone else joined by request, and moved: it says nothing of the founder.
        assert_eq!(join(&fix, [0x66; 32], vec![]).await, "allow");
        change_key(&fix, swapped, [0x66; 32], [0x67; 32]).await;
        seed_member(&fix, &did_key_secret(first).0).await;

        change_key(&fix, swapped, first, second).await;
        let facts = eligibility_of(&fix, second).await;
        assert_eq!(facts.admitted_via, AdmittedVia::Genesis);
        assert_eq!(facts.depth, Some(0));
        assert_eq!(run_sweep(&fix.state).await.unwrap().granted, 1);
        assert_eq!(grants_of(&fix, &facts.did).await.len(), 1);
    }
}

/// A statement withdrawn from under an admission is in question under the
/// member's new key too.
#[tokio::test]
async fn a_member_under_review_stays_so_after_a_key_change() {
    use vtc_service::vetting::auto_grant::{AdmittedVia, run_sweep};
    for swapped in [true, false] {
        let fix = open_community().await;
        store_vetting_criterion(&fix).await;
        let (applicant, _) = did_key_secret(MEMBER_SEED);
        let (carol, carol_key) = did_key_secret([0x11; 32]);
        let (dave, dave_key) = did_key_secret([0x22; 32]);
        seed_vetter(&fix, &carol).await;
        seed_vetter(&fix, &dave).await;
        let from_carol = vetting_statement(&carol_key, &applicant, 1).await;
        let from_dave = vetting_statement(&dave_key, &applicant, 2).await;
        let verdict = join(&fix, MEMBER_SEED, vec![from_carol.clone(), from_dave]).await;
        assert_eq!(verdict, "allow");
        let doc = withdrawal_doc([0x11; 32], &from_carol).await;
        assert_eq!(post_tt(&fix.router, doc).await.0, StatusCode::OK);

        change_key(&fix, swapped, MEMBER_SEED, [0x68; 32]).await;
        let facts = eligibility_of(&fix, [0x68; 32]).await;
        assert_eq!(
            facts.admitted_via,
            AdmittedVia::Vetting,
            "swapped {swapped}"
        );
        assert!(facts.under_review);
        run_sweep(&fix.state).await.unwrap();
        assert!(grants_of(&fix, &facts.did).await.is_empty());
    }
}

/// Without the record of an admission nobody is taken for a founder: not one
/// who was admitted by request and moved, and not a founder either. An
/// administrator can still name them.
#[tokio::test]
async fn an_origin_that_is_not_on_record_is_unknown() {
    use vtc_service::vetting::auto_grant::run_sweep;
    for swapped in [true, false] {
        let fix = open_community().await;
        let (founder, joined, moved) = ([0x69; 32], [0x6A; 32], [0x6B; 32]);
        seed_member(&fix, &did_key_secret(founder).0).await;
        assert_eq!(join(&fix, joined, vec![]).await, "allow");
        change_key(&fix, swapped, joined, moved).await;
        assert_eq!(run_sweep(&fix.state).await.unwrap().granted, 1);

        // A restore without the audit log.
        for ks in [&fix.state.audit_ks, &fix.state.audit_index_ks] {
            for key in ks.prefix_keys(Vec::new()).await.unwrap() {
                ks.remove(key).await.unwrap();
            }
        }
        // The move itself is on record beside the member records.
        for (seed, via) in [(founder, "unknown"), (moved, "open")] {
            let facts = eligibility_of(&fix, seed).await;
            assert_eq!(serde_json::to_value(&facts).unwrap()["admittedVia"], via);
            assert_eq!(facts.depth, None);
        }
        let sweep = run_sweep(&fix.state).await.unwrap();
        assert_eq!((sweep.granted, sweep.revoked, sweep.errors), (0, 1, 0));

        // The one who was a vetter is put to the administrators, once: also when
        // the question could not be stored at first.
        let asked = fix.state.admin_actions_ks.prefix_keys(b"action:".to_vec());
        for key in asked.await.unwrap() {
            fix.state.admin_actions_ks.remove(key).await.unwrap();
        }
        for _ in 0..2 {
            assert_eq!(run_sweep(&fix.state).await.unwrap().revoked, 0);
        }
        let review = async || {
            let items = fix
                .state
                .admin_actions_ks
                .prefix_iter_raw(b"action:".to_vec());
            let mut reviews: Vec<Value> = items
                .await
                .unwrap()
                .iter()
                .map(|(_, v)| serde_json::from_slice(v).unwrap())
                .filter(|r: &Value| r["kind"] == "vetting.vetter.review")
                .collect();
            assert_eq!(reviews.len(), 1, "{reviews:?}");
            reviews.remove(0)
        };
        let item = review().await;
        assert_eq!(item["subject"], did_key_secret(founder).0);
        assert_eq!(item["status"], "open");

        let (status, body) = grant_vetter(&fix, &did_key_secret(founder).0).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(run_sweep(&fix.state).await.unwrap().revoked, 0);
    }
}

/// What an administrator took back the sweep does not give again: not at the
/// next sweep, not after a key change, and not to one it had named itself. Only
/// an administrator's new grant ends that.
#[tokio::test]
async fn a_vetter_grant_taken_back_by_hand_stays_taken_back() {
    use vtc_service::vetting::auto_grant::run_sweep;
    let live = async |fix: &Fixture, seed: [u8; 32]| {
        let grants = grants_of(fix, &did_key_secret(seed).0).await;
        grants.into_iter().find(|g| !g.is_revoked())
    };
    for (swapped, by_hand) in [(true, true), (true, false), (false, true), (false, false)] {
        let fix = open_community().await;
        let (first, second) = ([0x6C; 32], [0x6D; 32]);
        let did = did_key_secret(first).0;
        seed_member(&fix, &did).await;
        if by_hand {
            assert_eq!(grant_vetter(&fix, &did).await.0, StatusCode::CREATED);
        } else {
            assert_eq!(run_sweep(&fix.state).await.unwrap().granted, 1);
        }
        let id = live(&fix, first).await.expect("a vetter").id.to_string();
        let (status, body) = admin_document(
            &fix,
            ENDORSEMENT_REVOKE_TASK,
            json!({ "endorsementId": id }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        assert_eq!(run_sweep(&fix.state).await.unwrap().granted, 0);
        change_key(&fix, swapped, first, second).await;
        assert_eq!(run_sweep(&fix.state).await.unwrap().granted, 0);
        assert!(live(&fix, second).await.is_none(), "swapped {swapped}");

        // An administrator thinks again: from here the sweep decides as before.
        let did = did_key_secret(second).0;
        assert_eq!(grant_vetter(&fix, &did).await.0, StatusCode::CREATED);
        let sweep = run_sweep(&fix.state).await.unwrap();
        assert_eq!((sweep.granted, sweep.revoked), (0, 0));
        assert!(live(&fix, second).await.is_some());
    }
}

/// What the sweep itself revoked it may give again.
#[tokio::test]
async fn a_vetter_grant_the_sweep_revoked_it_may_give_again() {
    use vtc_service::vetting::auto_grant::run_sweep;
    let fix = open_community().await;
    let founder = did_key_secret([0x6E; 32]).0;
    seed_member(&fix, &founder).await;
    assert_eq!(run_sweep(&fix.state).await.unwrap().granted, 1);
    activate_vetter_policy(&fix, DENY_ALL_VETTERS).await;
    assert_eq!(run_sweep(&fix.state).await.unwrap().revoked, 1);
    activate_vetter_policy(
        &fix,
        vtc_service::policy::default::default_source(
            vtc_service::policy::PolicyPurpose::VetterEligibility,
        ),
    )
    .await;
    assert_eq!(run_sweep(&fix.state).await.unwrap().granted, 1);
}

// ---------------------------------------------------------------------------
// Status — applicant poll (join-requests/status/1.0)
// ---------------------------------------------------------------------------

/// POST a status-poll Trust Task document signed by the applicant
/// (`MEMBER_SEED`, the same key `submit_doc`/`applicant_pair` use).
async fn post_status(fix: &Fixture, id: Uuid) -> (StatusCode, Value) {
    post_status_signed_by(fix, &[0xCD; 32], id).await
}

/// As [`post_status`] but signed by `seed` — to exercise a wrong-holder proof.
async fn post_status_signed_by(fix: &Fixture, seed: &[u8; 32], id: Uuid) -> (StatusCode, Value) {
    let (_did, doc) = signed_trust_task_seed(seed, STATUS_TASK, json!({ "requestId": id })).await;
    post_tt(&fix.router, doc).await
}

/// An unsigned (public) manifest Trust Task document — manifest is a public
/// read, so it carries no holder proof, only the recipient + expiry the
/// framework's `validate_basic` checks.
fn manifest_doc() -> Value {
    json!({
        "type": MANIFEST_TASK,
        "issuedAt": vtc_service::clock::secs(SystemTime::now()),
        "id": format!("urn:uuid:{}", Uuid::new_v4()),
        "recipient": vtc_service::test_support::TEST_VTC_DID,
        "expiresAt": "2099-01-01T00:00:00Z",
        "payload": {},
    })
}

#[tokio::test]
async fn status_returns_pending_for_the_applicant() {
    let fix = build_fixture().await;
    let id = submit_pending(&fix).await;

    let (status, body) = post_status(&fix, id).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    let payload = tt_payload(&body);
    assert_eq!(payload["requestId"], id.to_string());
    assert_eq!(payload["status"], "pending");
    assert!(payload.get("needs").is_none() || payload["needs"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn status_rejects_a_wrong_signer() {
    let fix = build_fixture().await;
    let id = submit_pending(&fix).await;

    // Signed by a different holder than the applicant → the proven holder does
    // not match the request's applicant, so the poll is refused — as the
    // spec's `notFound`, the answer a missing request gets (#1600).
    let (status, body) = post_status_signed_by(&fix, &[0xEE; 32], id).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(tt_error_code(&body), STATUS_ERR_NOT_FOUND, "{body}");
}

#[tokio::test]
async fn status_taskfailed_for_an_unknown_request() {
    let fix = build_fixture().await;
    let unknown = Uuid::new_v4();

    // A not-found maps to the framework `taskFailed` reject (422) over the
    // Trust Task endpoint, not a bare 404.
    let (status, _) = post_status(&fix, unknown).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn status_deferred_returns_needs_and_presentation_definition() {
    let fix = build_fixture().await;
    // A join policy that defers, asking for more evidence.
    activate_join_policy(
        &fix,
        r#"
package vtc.join
import future.keywords.if
default decision := {"effect": "deny", "with": {"code": "closed"}}
decision := {"effect": "request_more", "with": {
    "needs": ["agreed:code-of-conduct"],
    "presentation_definition": {"id": "pd-coc"}
}} if { true }
"#,
    )
    .await;

    let (_d, doc) = submit_doc(&json!({})).await;
    let (_, body) = post_tt(&fix.router, doc).await;
    assert_eq!(
        verdict_effect(&body),
        // The policy at line 1737 authors `request_more` — Rego idiom — and
        // the wire publishes `requestMore`, per SPEC §4.10 rule 4. The two
        // vocabularies differ on purpose; `VerdictEffect` is the boundary.
        "requestMore",
        "expected requestMore verdict: {body}"
    );
    let id = Uuid::parse_str(body["payload"]["requestId"].as_str().unwrap()).unwrap();

    let (status, body) = post_status(&fix, id).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    let payload = tt_payload(&body);
    assert_eq!(payload["status"], "deferred");
    assert_eq!(payload["needs"][0], "agreed:code-of-conduct");
    assert_eq!(payload["presentationDefinition"]["id"], "pd-coc");
}

// ---------------------------------------------------------------------------
// #1052 — a rejected applicant can recover *why* from the poll.
//
// The correlated ceremony reply is the only place a `{code, reason}` ever
// reached an applicant, which makes it a one-shot delivery: a dropped socket,
// a lost reply, or a rejection an admin took hours later, and the reason was
// gone for good. The poll is the recovery path, and it was the one path that
// stripped the evidence — projecting `needs`/`presentationDefinition` for
// `deferred` and bare `{requestId, status}` for `rejected`.
//
// Both rejection paths are covered, because they source the refusal
// differently: the policy auto-deny has a verdict to quote, the admin reject
// has only the operator's words.
// ---------------------------------------------------------------------------

/// Auto-deny: the poll returns the policy's own `code` and `reason`.
#[tokio::test]
async fn status_rejected_by_policy_returns_the_deny_code_and_reason() {
    let fix = build_fixture().await;
    activate_join_policy(
        &fix,
        r#"
package vtc.join
import future.keywords.if
default decision := {"effect": "deny", "with": {
    "code": "membership-required",
    "reason": "this community admits members of did:web:parent.example only"
}}
"#,
    )
    .await;

    let (_d, doc) = submit_doc(&json!({})).await;
    let (_, body) = post_tt(&fix.router, doc).await;
    assert_eq!(verdict_effect(&body), "deny", "expected a deny: {body}");
    let id = Uuid::parse_str(body["payload"]["requestId"].as_str().unwrap()).unwrap();

    let (status, body) = post_status(&fix, id).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    let payload = tt_payload(&body);
    assert_eq!(payload["status"], "rejected");
    assert_eq!(
        payload["code"], "membership-required",
        "the policy's refusal code must survive the poll: {payload}"
    );
    assert_eq!(
        payload["reason"], "this community admits members of did:web:parent.example only",
        "the policy's reason must survive the poll: {payload}"
    );
    assert!(
        payload["decidedAt"].is_string(),
        "a rejection must say when it was decided: {payload}"
    );
}

/// Admin reject: the poll returns the operator's reason under the stable
/// `admin-reject` code.
///
/// This is the path that was unrecoverable end to end — `reject_pending`
/// sends the applicant nothing, and the reason reached only the audit log,
/// which no applicant can read. A code distinct from any policy code is what
/// lets a client tell "the rules refused you, satisfy them and re-apply" from
/// "a human refused you, re-applying changes nothing".
#[tokio::test]
async fn status_rejected_by_admin_returns_the_operator_reason() {
    let fix = build_fixture().await;
    let id = submit_pending(&fix).await;

    let (status, _body) = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({
            "decision": "rejected",
            "reason": "duplicate application — see request 4b1f",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = post_status(&fix, id).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    let payload = tt_payload(&body);
    assert_eq!(payload["status"], "rejected");
    assert_eq!(
        payload["code"], "admin-reject",
        "an operator decision carries the admin code, not a policy one: {payload}"
    );
    assert_eq!(
        payload["reason"], "duplicate application — see request 4b1f",
        "the operator's reason must reach the applicant: {payload}"
    );
    assert!(
        payload["decidedAt"].is_string(),
        "a rejection must say when it was decided: {payload}"
    );
}

/// An admin who supplies no reason yields a code and no `reason` field —
/// never an empty string, which a client would render as a blank explanation.
#[tokio::test]
async fn status_rejected_by_admin_without_a_reason_omits_the_field() {
    let fix = build_fixture().await;
    let id = submit_pending(&fix).await;

    let (status, _body) = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "rejected" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = post_status(&fix, id).await;
    let payload = tt_payload(&body);
    assert_eq!(payload["code"], "admin-reject");
    assert!(
        payload.get("reason").is_none(),
        "no reason given means the field is absent, not empty: {payload}"
    );
}

/// `decidedAt` is the decision's time, not the document's.
///
/// The two are indistinguishable on an auto-deny polled immediately, which is
/// exactly why asserting "they differ" would prove nothing. What separates
/// them is that one is fixed and the other is not: poll twice and `issuedAt`
/// moves — a fresh `#response` document each time — while `decidedAt` names
/// the same moment it always will. An admin reject makes the gap arbitrary;
/// the applicant may poll days later.
#[tokio::test]
async fn status_decided_at_is_the_decision_time_not_the_document_time() {
    let fix = build_fixture().await;
    let id = submit_pending(&fix).await;

    let (status, _body) = send_as_admin(
        &fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": "rejected", "reason": "not this time" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, first) = post_status(&fix, id).await;
    // A measurable gap, so `issuedAt` cannot coincidentally match.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (_, second) = post_status(&fix, id).await;

    let decided_first = tt_payload(&first)["decidedAt"]
        .as_str()
        .unwrap()
        .to_string();
    let decided_second = tt_payload(&second)["decidedAt"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        decided_first, decided_second,
        "the decision happened once; every poll must report the same time"
    );

    let issued_first = first["issuedAt"].as_str().unwrap().to_string();
    let issued_second = second["issuedAt"].as_str().unwrap().to_string();
    assert_ne!(
        issued_first, issued_second,
        "each poll is a fresh document, so issuedAt must move — if it does \
         not, this test cannot tell the two timestamps apart"
    );
    assert_ne!(
        decided_second, issued_second,
        "decidedAt must not be an alias for the document's issuedAt"
    );
}

/// A non-rejected request carries no refusal fields at all — a `pending`
/// applicant must not be shown a code or reason.
#[tokio::test]
async fn status_pending_carries_no_refusal_fields() {
    let fix = build_fixture().await;
    let id = submit_pending(&fix).await;

    let (_, body) = post_status(&fix, id).await;
    let payload = tt_payload(&body);
    assert_eq!(payload["status"], "pending");
    assert!(
        payload.get("code").is_none() && payload.get("reason").is_none(),
        "a pending request has not been refused: {payload}"
    );
    assert!(
        payload.get("decidedAt").is_none(),
        "a pending request has no decision to time: {payload}"
    );
}

// ---------------------------------------------------------------------------
// P0.5 — the unauthenticated join-request POSTs (submit / status)
// must sit on the governed branch (burst 10, then one per 5 s per source IP), like the
// recognise route — they run attacker-driven crypto + Rego eval and were
// previously on the ungoverned 1 MiB main chain. The governor is the
// outermost layer, so a flood trips 429 before the handler runs; the admin
// GET list stays on the JWT-gated `api` chain (no governor).
// ---------------------------------------------------------------------------

/// Fire rapid requests at `uri` and report whether any returned 429 — proof
/// the endpoint sits behind the unauth governor. The governor (burst 10) trips
/// well within 40 sequential in-memory requests.
async fn floods_to_429(router: &axum::Router, method: &str, uri: &str, task: &str) -> bool {
    for _ in 0..40 {
        let (status, _) = send(router, method, uri, task, None, Some(json!({}))).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            return true;
        }
    }
    false
}

#[tokio::test]
async fn trust_tasks_post_is_rate_limited() {
    // All holder-facing join verbs (submit/manifest/status) arrive on the
    // single `POST /v1/trust-tasks` document endpoint, which must sit on the
    // governed branch — a flood trips 429 before the dispatcher runs.
    let fix = build_fixture().await;
    assert!(
        floods_to_429(&fix.router, "POST", "/v1/trust-tasks", SUBMIT_TASK).await,
        "POST /v1/trust-tasks must be on the governed branch (no 429 in 40 requests)"
    );
}

/// The admin GET list stays on the `api` chain (JWT-gated, no governor): 40
/// rapid unauthenticated GETs stay `401` and never trip `429`. This is the
/// other half of the split — the POST moved, the GET did not.
#[tokio::test]
async fn admin_list_get_is_not_rate_limited() {
    let fix = build_fixture().await;
    for _ in 0..40 {
        let (status, _) =
            send_as_admin(&fix, "GET", "/v1/join-requests", LIST_TASK, None, None).await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "the admin GET list must stay off the governor (got 429)"
        );
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "unauthenticated GET list should be 401, got {status}"
        );
    }
}

// ─── vtc/join-requests/withdraw/0.1 ────────────────────────────────────────
//
// The KR-03 / VTI-03 regression. A request answered `requestMore` becomes
// `Deferred`, and before this task there was no transition out of it: the
// dedup guard kept matching the row, so the applicant could neither resolve
// it nor replace it, and only the retention sweeper ever closed it — on a
// schedule neither party controls.

use vtc_service::join::JoinStatus;
use vtc_service::join::orchestrate::withdraw_inner;
use vtc_service::join::storage::{get_join_request, store_join_request};
use vti_common::error::AppError;

/// Put a request in `status` for `applicant`, the way the policy step would.
async fn seed_request(f: &Fixture, applicant: &str, status: JoinStatus) -> uuid::Uuid {
    let mut request =
        vtc_service::join::JoinRequest::new(applicant.to_string(), serde_json::json!({"vp": "x"}));
    request.status = status;
    store_join_request(&f.state.join_requests_ks, &request)
        .await
        .expect("seed the request");
    request.id
}

/// The whole point of the task: a deferred request closes, and closing it is
/// what lets the applicant apply again.
#[tokio::test]
async fn withdrawing_a_deferred_request_closes_it_and_frees_the_applicant() {
    let f = build_fixture().await;
    let applicant = "did:key:zWithdrawApplicant";
    let id = seed_request(&f, applicant, JoinStatus::Deferred).await;

    let out = withdraw_inner(
        &f.state,
        applicant,
        Some(id),
        Some("changed my mind".into()),
    )
    .await
    .expect("the applicant may withdraw their own deferred request");
    assert_eq!(out.status, JoinStatus::Withdrawn);

    let stored = get_join_request(&f.state.join_requests_ks, id)
        .await
        .expect("read back")
        .expect("row still exists");
    assert_eq!(
        stored.status,
        JoinStatus::Withdrawn,
        "the transition is persisted, not just returned"
    );

    // The release is the half that matters to the applicant: the dedup guard
    // matches only Pending|Deferred, so a withdrawn row stops blocking them.
    assert!(
        vtc_service::join::orchestrate::find_open_request(&f.state.join_requests_ks, applicant)
            .await
            .expect("guard lookup")
            .is_none(),
        "a withdrawn request must not keep blocking a fresh application"
    );
}

/// A pending request — waiting on the community rather than the applicant —
/// is withdrawable too. The applicant is allowed to change their mind before
/// a decision, not only when asked for more.
#[tokio::test]
async fn a_pending_request_can_also_be_withdrawn() {
    let f = build_fixture().await;
    let applicant = "did:key:zPendingApplicant";
    let id = seed_request(&f, applicant, JoinStatus::Pending).await;

    let out = withdraw_inner(&f.state, applicant, Some(id), None)
        .await
        .expect("pending is withdrawable");
    assert_eq!(out.status, JoinStatus::Withdrawn);
}

/// With no id, the request is resolved from the authenticated applicant —
/// the only form available to someone whose submit response was lost.
#[tokio::test]
async fn the_id_less_form_resolves_the_applicants_own_request() {
    let f = build_fixture().await;
    let applicant = "did:key:zIdLessApplicant";
    let id = seed_request(&f, applicant, JoinStatus::Deferred).await;

    let out = withdraw_inner(&f.state, applicant, None, None)
        .await
        .expect("the id-less form resolves from the caller");
    assert_eq!(out.id, id, "it resolved the applicant's own request");
    assert_eq!(out.status, JoinStatus::Withdrawn);
}

/// Ownership is the entitlement, and a stranger naming a real id learns
/// nothing about whether it exists.
#[tokio::test]
async fn only_the_applicant_may_withdraw_and_a_stranger_cannot_probe() {
    let f = build_fixture().await;
    let applicant = "did:key:zOwnerApplicant";
    let stranger = "did:key:zStranger";
    let id = seed_request(&f, applicant, JoinStatus::Deferred).await;

    let err = withdraw_inner(&f.state, stranger, Some(id), None)
        .await
        .expect_err("a stranger cannot withdraw someone else's request");
    assert!(
        matches!(err, AppError::NotFound(_)),
        "a request that is not yours answers NotFound, the same as one that \
         does not exist — telling them apart would let a caller probe whether \
         an id exists on this community. Got: {err:?}"
    );

    // And it really did not act.
    let stored = get_join_request(&f.state.join_requests_ks, id)
        .await
        .expect("read back")
        .expect("row still exists");
    assert_eq!(
        stored.status,
        JoinStatus::Deferred,
        "the refused withdrawal must not have changed the row"
    );
}

/// A decided request answers `Gone`, not `NotFound`: the applicant is
/// entitled to know the outcome of their own request, and no retry changes it.
#[tokio::test]
async fn a_decided_request_cannot_be_withdrawn() {
    let f = build_fixture().await;
    for decided in [
        JoinStatus::Approved,
        JoinStatus::Rejected,
        JoinStatus::Withdrawn,
    ] {
        let applicant = format!("did:key:zDecided{decided}");
        let id = seed_request(&f, &applicant, decided).await;

        let err = withdraw_inner(&f.state, &applicant, Some(id), None)
            .await
            .expect_err("a decided request is not withdrawable");
        assert!(
            matches!(err, AppError::Gone(_)),
            "{decided} should answer Gone — the applicant may know the outcome \
             of their own request, and retrying will never change it. Got: {err:?}"
        );
    }
}

/// The dispatcher path, which is the only one that shows what an applicant's
/// client actually receives.
///
/// The unit tests above assert `withdraw_inner`'s `AppError`s; those say
/// nothing about the wire, because the generic `AppError` → reject mapping
/// flattens both `NotFound` and `Gone` into a bare `taskFailed`. The spec
/// declares two codes precisely so a client can tell "nothing to withdraw"
/// from "already decided" without parsing English, so the codes are what this
/// test pins.
#[tokio::test]
async fn the_withdraw_task_answers_with_the_codes_its_spec_declares() {
    use vta_sdk::protocols::join_requests::{
        JOIN_REQUEST_WITHDRAW_ERR_ALREADY_DECIDED, JOIN_REQUEST_WITHDRAW_ERR_NOT_FOUND,
        JOIN_REQUEST_WITHDRAW_TYPE,
    };

    let f = build_fixture().await;
    let seed = [0x5A; 32];

    // Nothing open: `notFound`, and the id-less form is what an applicant who
    // never received a submit response is left with.
    let (applicant, doc) =
        signed_trust_task_seed(&seed, JOIN_REQUEST_WITHDRAW_TYPE, json!({})).await;
    let (status, body) = post_tt(&f.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(tt_error_code(&body), JOIN_REQUEST_WITHDRAW_ERR_NOT_FOUND);

    // Open: it closes, and the response names the request even though the
    // payload did not — the spec's reason for returning `requestId`.
    let id = seed_request(&f, &applicant, JoinStatus::Deferred).await;
    let (_did, doc) = signed_trust_task_seed(
        &seed,
        JOIN_REQUEST_WITHDRAW_TYPE,
        json!({ "reason": "applying elsewhere" }),
    )
    .await;
    let (status, body) = post_tt(&f.router, doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.pointer("/payload/status").unwrap(), "withdrawn");
    assert_eq!(
        body.pointer("/payload/requestId").unwrap(),
        &json!(id.to_string()),
    );

    // Withdrawn is decided, so a second attempt is `alreadyDecided` — not
    // `notFound`, which would tell the applicant their own request never
    // existed.
    let (_did, doc) = signed_trust_task_seed(
        &seed,
        JOIN_REQUEST_WITHDRAW_TYPE,
        json!({ "requestId": id.to_string() }),
    )
    .await;
    let (status, body) = post_tt(&f.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        tt_error_code(&body),
        JOIN_REQUEST_WITHDRAW_ERR_ALREADY_DECIDED
    );
}

/// KR-04, the other side of the withdraw task: when the dedup guard refuses a
/// second application, the refusal must say *which* request is in the way and
/// what state it is in — otherwise the applicant cannot tell whether to wait
/// or to withdraw, which is the position Keyring's applicants were left in.
///
/// `deferred` is the case that matters. A `pending` request is waiting on the
/// community and resolves on its own; a `deferred` one is waiting on the
/// applicant, so "await its decision" is advice that would never come true.
#[tokio::test]
async fn a_duplicate_submit_names_the_open_request_and_its_status() {
    use vta_sdk::protocols::join_requests::{
        JOIN_REQUEST_SUBMIT_ERR_REQUEST_ALREADY_OPEN, JOIN_REQUEST_SUBMIT_TYPE,
    };

    let f = build_fixture().await;
    let seed = [0x6B; 32];
    let (applicant, _) = signed_trust_task_seed(&seed, JOIN_REQUEST_SUBMIT_TYPE, json!({})).await;
    let id = seed_request(&f, &applicant, JoinStatus::Deferred).await;

    let (_did, doc) = signed_trust_task_seed(
        &seed,
        JOIN_REQUEST_SUBMIT_TYPE,
        json!({
            "vp": { "type": ["VerifiablePresentation"] },
            "registryConsent": false,
            "extensions": {}
        }),
    )
    .await;
    let (status, body) = post_tt(&f.router, doc).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        tt_error_code(&body),
        JOIN_REQUEST_SUBMIT_ERR_REQUEST_ALREADY_OPEN
    );
    let details = body
        .pointer("/payload/details")
        .unwrap_or_else(|| panic!("no payload.details in {body}"));
    assert_eq!(details["requestId"], json!(id.to_string()));
    assert_eq!(
        details["status"], "deferred",
        "the annex distinguishes the request waiting on the applicant from one \
         waiting on the community: {body}"
    );
}

// ─── vtc/join-requests/supplement/0.1 ──────────────────────────────────────
//
// KR-03's second half. A deferral used to be a dead end dressed as a
// question: the community asked for more and the applicant had nowhere to put
// it, because the dedup guard refused a second application and the only exits
// were withdrawing or waiting for a retention sweep.

/// The task's reason for existing: a deferred request takes new evidence and
/// is re-decided, in place, without a second row.
#[tokio::test]
async fn supplementing_a_deferred_request_re_decides_it_in_place() {
    let f = build_fixture().await;
    let applicant = "did:key:zSupplementApplicant";
    let id = seed_request(&f, applicant, JoinStatus::Deferred).await;

    let before = vtc_service::join::list_join_requests(&f.state.join_requests_ks)
        .await
        .unwrap()
        .len();

    let out = vtc_service::join::supplement_inner(
        &f.state,
        applicant,
        Some(id),
        serde_json::json!({ "type": ["VerifiablePresentation"] }),
        serde_json::json!({}),
        vtc_service::join::JoinTransport::Rest,
    )
    .await
    .expect("a deferred request accepts new evidence");

    assert_eq!(
        out.request.id, id,
        "the same row is re-decided, not a new one"
    );
    let after = vtc_service::join::list_join_requests(&f.state.join_requests_ks)
        .await
        .unwrap()
        .len();
    assert_eq!(after, before, "no second request row is created");

    let stored = get_join_request(&f.state.join_requests_ks, id)
        .await
        .unwrap()
        .expect("row still exists");
    assert_eq!(
        stored.vp,
        serde_json::json!({ "type": ["VerifiablePresentation"] }),
        "the presentation is replaced, and the replacement is what persisted"
    );
}

/// A presentation carries at most 32 credentials, however it reaches a join
/// decision, and is counted before any of them is looked at.
#[tokio::test]
async fn a_presentation_past_the_credential_limit_is_refused_unread() {
    use vtc_service::join::ops::present::present_and_decide_join;
    use vtc_service::join::{JoinTransport, submit_inner, supplement_inner};
    use vti_common::error::AppError;

    let f = build_fixture().await;
    let refused = |e: AppError| e.to_string().contains("carries 33 credentials");
    // No one signed it, which an invitation is refused for when it is read.
    let invitation = json!({
        "type": ["VerifiableCredential", "InvitationCredential"],
        "issuer": "did:key:zNobody",
    });
    let unsigned = json!({ "type": ["VerifiableCredential"], "issuer": "did:key:zNobody" });
    let vp = |credentials: Vec<Value>| json!({ "type": ["VerifiablePresentation"], "verifiableCredential": credentials });
    let mut over = vec![unsigned.clone(); 32];
    over.push(invitation);
    let over = vp(over);
    let at_limit = vp(vec![unsigned.clone(); 32]);

    let submit = |vp: Value| {
        let state = f.state.clone();
        async move {
            submit_inner(
                &state,
                "did:key:zLimitApplicant".into(),
                vp,
                false,
                json!({}),
                Vec::new(),
                None,
                None,
                JoinTransport::DIDComm,
            )
            .await
            .map(|out| out.request.id)
            .map_err(AppError::from)
        }
    };
    assert!(refused(submit(over.clone()).await.unwrap_err()));
    submit(at_limit.clone()).await.expect("at the limit");

    let applicant = "did:key:zLimitSupplement";
    let id = seed_request(&f, applicant, JoinStatus::Deferred).await;
    let supplement = |vp: Value| {
        let state = f.state.clone();
        async move {
            supplement_inner(
                &state,
                applicant,
                Some(id),
                vp,
                json!({}),
                JoinTransport::Rest,
            )
            .await
            .map(|out| out.request.id)
            .map_err(AppError::from)
        }
    };
    assert!(refused(supplement(over.clone()).await.unwrap_err()));
    let stored = get_join_request(&f.state.join_requests_ks, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, JoinStatus::Deferred);
    assert_ne!(stored.vp, over, "the request keeps the presentation it had");
    supplement(at_limit.clone()).await.expect("at the limit");

    let present = |vp_token: Value| {
        let state = f.state.clone();
        async move {
            present_and_decide_join(
                &state,
                &vp_token,
                VTC_AUD,
                "nonce",
                "query-thread",
                None,
                JoinTransport::DIDComm,
                vti_rooms::clock::now(),
            )
            .await
            .map(|out| out.request.id)
            .unwrap_err()
        }
    };
    assert!(refused(present(json!({ "q": over })).await));
    assert!(refused(
        present(json!({ "q": at_limit, "r": ["eyJ.not.read"] })).await
    ));
    // At the limit it is read, and found to be nobody's.
    let read = present(json!({ "q": at_limit })).await;
    assert!(!read.to_string().contains("credentials; at most"), "{read}");
}

/// The precondition that is not an authorization rule. A `Pending` request
/// waits on the community; accepting evidence into it would swap what a
/// maintainer is mid-review on.
#[tokio::test]
async fn a_pending_request_is_not_awaiting_evidence() {
    use vtc_service::join::SupplementRefusal;

    let f = build_fixture().await;
    let applicant = "did:key:zPendingNotDeferred";
    let id = seed_request(&f, applicant, JoinStatus::Pending).await;

    let Err(err) = vtc_service::join::supplement_inner(
        &f.state,
        applicant,
        Some(id),
        serde_json::json!({ "type": ["VerifiablePresentation"] }),
        serde_json::json!({}),
        vtc_service::join::JoinTransport::Rest,
    )
    .await
    else {
        panic!("nothing has been asked of this applicant, so this must refuse");
    };
    assert!(
        matches!(err, SupplementRefusal::NotAwaitingEvidence { .. }),
        "got {err:?}"
    );
}

/// Ownership is the entitlement, and a stranger learns nothing about whether
/// the id exists — the same conflation `withdraw` makes.
#[tokio::test]
async fn only_the_applicant_may_supplement_and_a_stranger_cannot_probe() {
    use vtc_service::join::SupplementRefusal;

    let f = build_fixture().await;
    let owner = "did:key:zSupplementOwner";
    let stranger = "did:key:zSupplementStranger";
    let id = seed_request(&f, owner, JoinStatus::Deferred).await;

    let Err(theirs) = vtc_service::join::supplement_inner(
        &f.state,
        stranger,
        Some(id),
        serde_json::json!({ "type": ["VerifiablePresentation"] }),
        serde_json::json!({}),
        vtc_service::join::JoinTransport::Rest,
    )
    .await
    else {
        panic!("a stranger may not supplement someone else's request");
    };

    let Err(absent) = vtc_service::join::supplement_inner(
        &f.state,
        stranger,
        Some(uuid::Uuid::new_v4()),
        serde_json::json!({ "type": ["VerifiablePresentation"] }),
        serde_json::json!({}),
        vtc_service::join::JoinTransport::Rest,
    )
    .await
    else {
        panic!("a request that does not exist refuses too");
    };

    // Same variant and same message: the two are indistinguishable to the
    // caller, which is what stops the task being an id oracle.
    assert!(
        matches!(theirs, SupplementRefusal::NotFound(_)),
        "{theirs:?}"
    );
    assert!(
        matches!(absent, SupplementRefusal::NotFound(_)),
        "{absent:?}"
    );
    assert_eq!(
        vti_common::error::AppError::from(theirs).to_string(),
        vti_common::error::AppError::from(absent).to_string(),
    );
}

/// A decided request is terminal, and is told apart from an absent one
/// because the applicant is entitled to their own outcome.
#[tokio::test]
async fn a_decided_request_cannot_be_supplemented() {
    use vtc_service::join::SupplementRefusal;

    let f = build_fixture().await;
    let applicant = "did:key:zSupplementDecided";
    let id = seed_request(&f, applicant, JoinStatus::Withdrawn).await;

    let Err(err) = vtc_service::join::supplement_inner(
        &f.state,
        applicant,
        Some(id),
        serde_json::json!({ "type": ["VerifiablePresentation"] }),
        serde_json::json!({}),
        vtc_service::join::JoinTransport::Rest,
    )
    .await
    else {
        panic!("a withdrawn request has no open decision to supplement");
    };
    assert!(
        matches!(err, SupplementRefusal::AlreadyDecided { .. }),
        "got {err:?}"
    );
}

/// The dispatcher path, and the three codes the spec declares. The unit tests
/// above assert `SupplementRefusal`s, which say nothing about the wire.
#[tokio::test]
async fn the_supplement_task_answers_with_the_codes_its_spec_declares() {
    use vta_sdk::protocols::join_requests::{
        JOIN_REQUEST_SUPPLEMENT_ERR_ALREADY_DECIDED,
        JOIN_REQUEST_SUPPLEMENT_ERR_NOT_AWAITING_EVIDENCE, JOIN_REQUEST_SUPPLEMENT_ERR_NOT_FOUND,
        JOIN_REQUEST_SUPPLEMENT_TYPE,
    };

    let f = build_fixture().await;
    let seed = [0x7C; 32];
    let vp = json!({ "vp": { "type": ["VerifiablePresentation"] } });

    // Nothing open at all.
    let (applicant, doc) =
        signed_trust_task_seed(&seed, JOIN_REQUEST_SUPPLEMENT_TYPE, vp.clone()).await;
    let (status, body) = post_tt(&f.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(tt_error_code(&body), JOIN_REQUEST_SUPPLEMENT_ERR_NOT_FOUND);

    // Open, but queued for the community rather than deferred to the applicant.
    let pending = seed_request(&f, &applicant, JoinStatus::Pending).await;
    let (_did, doc) = signed_trust_task_seed(&seed, JOIN_REQUEST_SUPPLEMENT_TYPE, vp.clone()).await;
    let (status, body) = post_tt(&f.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        tt_error_code(&body),
        JOIN_REQUEST_SUPPLEMENT_ERR_NOT_AWAITING_EVIDENCE
    );
    assert_eq!(
        body.pointer("/payload/details/requestId").unwrap(),
        &json!(pending.to_string()),
        "the annex names the request in the way: {body}"
    );

    // Terminal.
    let mut row = get_join_request(&f.state.join_requests_ks, pending)
        .await
        .unwrap()
        .unwrap();
    row.status = JoinStatus::Withdrawn;
    store_join_request(&f.state.join_requests_ks, &row)
        .await
        .unwrap();
    let (_did, doc) = signed_trust_task_seed(
        &seed,
        JOIN_REQUEST_SUPPLEMENT_TYPE,
        json!({ "vp": { "type": ["VerifiablePresentation"] },
                "requestId": pending.to_string() }),
    )
    .await;
    let (status, body) = post_tt(&f.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        tt_error_code(&body),
        JOIN_REQUEST_SUPPLEMENT_ERR_ALREADY_DECIDED
    );
}

/// The client half of the coded rejects: a `details.reason` marker rides
/// alongside the extended code so a caller that does not know the code still
/// recovers the right typed `VtaError`.
///
/// SPEC §8.5 says an unrecognised extended code degrades to `taskFailed` —
/// which is exactly the point at which a caller needs the marker to tell an
/// absent row from a genuine failure. #1602 recovered `NotFound` for codes
/// whose local part is literally `notFound`; nothing recovered `Conflict` or
/// `Gone`, so `:alreadyDecided` and `:requestAlreadyOpen` arrived as an opaque
/// `Protocol(String)` — the collapse CLAUDE.md names by name.
#[tokio::test]
async fn a_coded_reject_carries_the_reason_marker_a_client_reads() {
    use vta_sdk::protocols::join_requests::{
        JOIN_REQUEST_SUPPLEMENT_TYPE, JOIN_REQUEST_WITHDRAW_TYPE,
    };
    use vta_sdk::protocols::trust_task_reject_reasons as reasons;

    let f = build_fixture().await;
    let seed = [0x8D; 32];

    // `notFound` — belt and braces with #1602's local-part rule.
    let (applicant, doc) =
        signed_trust_task_seed(&seed, JOIN_REQUEST_WITHDRAW_TYPE, json!({})).await;
    let (_status, body) = post_tt(&f.router, doc).await;
    assert_eq!(
        body.pointer("/payload/details/reason").unwrap(),
        reasons::NOT_FOUND,
        "{body}"
    );

    // `alreadyDecided` → Gone. Nothing else recovers this one.
    let id = seed_request(&f, &applicant, JoinStatus::Withdrawn).await;
    let (_did, doc) = signed_trust_task_seed(
        &seed,
        JOIN_REQUEST_WITHDRAW_TYPE,
        json!({ "requestId": id.to_string() }),
    )
    .await;
    let (_status, body) = post_tt(&f.router, doc).await;
    assert_eq!(
        body.pointer("/payload/details/reason").unwrap(),
        reasons::GONE,
        "{body}"
    );

    // `notAwaitingEvidence` → Conflict, and the spec'd annex survives the
    // merge — a marker that overwrote `requestId` would take away the thing
    // the applicant acts on.
    let pending = seed_request(&f, &applicant, JoinStatus::Pending).await;
    let (_did, doc) = signed_trust_task_seed(
        &seed,
        JOIN_REQUEST_SUPPLEMENT_TYPE,
        json!({ "vp": { "type": ["VerifiablePresentation"] },
                "requestId": pending.to_string() }),
    )
    .await;
    let (_status, body) = post_tt(&f.router, doc).await;
    let details = body.pointer("/payload/details").unwrap();
    assert_eq!(details["reason"], reasons::CONFLICT, "{body}");
    assert_eq!(details["requestId"], json!(pending.to_string()), "{body}");
    assert_eq!(details["status"], "pending", "{body}");
}

// ---------------------------------------------------------------------------
// Requested attributes — what a community asks an applicant to tell it
// ---------------------------------------------------------------------------

/// A community asks for a display name (required) and a country (optional).
/// The manifest says so; a submission missing the name, or answering what was
/// never asked, is refused with the specification's code and stores nothing;
/// a submission answering as asked is stored with its answers, which a
/// reviewer then reads on `show`.
#[tokio::test]
async fn requested_attributes_are_published_enforced_and_kept_with_the_request() {
    use vta_sdk::protocols::join_requests::{
        JOIN_REQUEST_MANIFEST_TYPE, JOIN_REQUEST_SUBMIT_ERR_ATTRIBUTES_MISSING,
        JOIN_REQUEST_SUBMIT_ERR_ATTRIBUTES_UNREQUESTED,
    };

    let fix = build_fixture().await;
    let (status, body) = admin_document(
        &fix,
        REQUESTED_ATTRIBUTES_UPDATE_TASK,
        json!({ "requestedAttributes": [
            { "type": "name.display", "purpose": "So other members know what to call you" },
            { "type": "address.country", "required": false },
        ] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "PUT requested attributes: {body}");

    // Published on manifest 0.2, and the answer conforms.
    let mut doc = manifest_doc();
    doc["type"] = json!(JOIN_REQUEST_MANIFEST_TYPE);
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "manifest: {body}");
    let asked = tt_payload(&body)["requestedAttributes"].clone();
    assert_eq!(asked[0]["type"], "name.display");
    assert_eq!(asked[0]["required"], true, "required defaults to true");
    assert_eq!(asked[1]["required"], false);

    let submit = |attributes: Value| async move {
        let (_did, doc) = signed_trust_task(
            SUBMIT_TASK,
            json!({ "vp": { "a": "b" }, "registryConsent": false, "attributes": attributes }),
        )
        .await;
        doc
    };

    // Missing the required one.
    let (status, body) = post_tt(
        &fix.router,
        submit(json!([{ "type": "address.country", "value": "SG" }])).await,
    )
    .await;
    assert_ne!(
        status,
        StatusCode::OK,
        "a missing required attribute was accepted: {body}"
    );
    assert_eq!(
        tt_error_code(&body),
        JOIN_REQUEST_SUBMIT_ERR_ATTRIBUTES_MISSING
    );
    assert_eq!(
        body.pointer("/payload/details/types"),
        Some(&json!(["name.display"]))
    );

    // Answering what was never asked: refused, not trimmed.
    let (status, body) = post_tt(
        &fix.router,
        submit(json!([
            { "type": "name.display", "value": "Ada" },
            { "type": "person.birthDate", "value": "1815-12-10" },
        ]))
        .await,
    )
    .await;
    assert_ne!(
        status,
        StatusCode::OK,
        "an unrequested attribute was accepted: {body}"
    );
    assert_eq!(
        tt_error_code(&body),
        JOIN_REQUEST_SUBMIT_ERR_ATTRIBUTES_UNREQUESTED
    );
    assert_eq!(
        body.pointer("/payload/details/types"),
        Some(&json!(["person.birthDate"]))
    );

    // Neither refusal stored anything.
    let (_, body) = send_as_admin(
        &fix,
        "GET",
        "/v1/join-requests",
        LIST_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(body["items"].as_array().map(Vec::len), Some(0), "{body}");

    // As asked — the optional one declined.
    let (status, body) = post_tt(
        &fix.router,
        submit(json!([{ "type": "name.display", "value": "Ada" }])).await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "submit: {body}");
    let id = tt_payload(&body)["requestId"].as_str().unwrap().to_string();

    let (status, body) = send_as_admin(
        &fix,
        "GET",
        &format!("/v1/join-requests/{id}"),
        SHOW_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "show: {body}");
    assert_eq!(
        body["request"]["attributes"],
        json!([{ "type": "name.display", "value": "Ada" }]),
        "a reviewer must see what the applicant said"
    );
}

// ---------------------------------------------------------------------------
// #1600 — the error codes each task's specification declares, emitted.
//
// Every constant is read from the generated `error_codes` of the task's own
// specification, never spelled here, and named as the service names it so the
// census in `src/trust_tasks/error_code_census.rs` can check that each witness
// test looks at the constant it claims to.
// ---------------------------------------------------------------------------

use vti_specs::vtc as spec;

const DECIDE_ERR_NOT_FOUND: &str = spec::join_requests::decide::v0_1::error_codes::NOT_FOUND.code;
const DECIDE_ERR_NOT_PENDING: &str =
    spec::join_requests::decide::v0_1::error_codes::NOT_PENDING.code;
const SHOW_ERR_NOT_FOUND: &str = spec::join_requests::show::v0_1::error_codes::NOT_FOUND.code;
const STATUS_ERR_NOT_FOUND: &str = spec::join_requests::status::v0_1::error_codes::NOT_FOUND.code;
const SUBMIT_ERR_PRESENTATION_INVALID: &str =
    spec::join_requests::submit::v0_3::error_codes::PRESENTATION_INVALID.code;
const SELF_REMOVE_ERR_NOT_MEMBER: &str =
    spec::members::self_remove::v0_1::error_codes::NOT_MEMBER.code;
const VMC_ERR_SUBJECT_MISMATCH: &str = spec::members::vmc::v0_1::error_codes::SUBJECT_MISMATCH.code;
const VMC_ERR_NOT_A_MEMBER: &str = spec::members::vmc::v0_1::error_codes::NOT_A_MEMBER.code;
const VMC_ERR_INVALID_CREDENTIAL: &str =
    spec::members::vmc::v0_1::error_codes::INVALID_CREDENTIAL.code;
const VMC_ERR_REQUEST_NOT_FOUND: &str =
    spec::members::vmc::v0_1::error_codes::REQUEST_NOT_FOUND.code;
const VMC_ERR_REQUEST_NOT_APPROVED: &str =
    spec::members::vmc::v0_1::error_codes::REQUEST_NOT_APPROVED.code;
const VMC_ERR_REQUEST_APPLICANT_MISMATCH: &str =
    spec::members::vmc::v0_1::error_codes::REQUEST_APPLICANT_MISMATCH.code;
const GRANT_ERR_NOT_MEMBER: &str =
    spec::vetting::vetters::grant::v0_1::error_codes::NOT_MEMBER.code;
const REVOKE_STATEMENT_ERR_NOT_MEMBER: &str =
    spec::vetting::revoke_statement::v0_1::error_codes::NOT_MEMBER.code;

/// The extended error code carried by a REST error body (`{"error", "code"}`).
fn rest_error_code(body: &Value) -> &str {
    body["code"].as_str().unwrap_or_default()
}

/// POST a `decide` for `id` as the admin.
async fn decide(fix: &Fixture, id: Uuid, decision: &str) -> (StatusCode, Value) {
    send_as_admin(
        fix,
        "POST",
        &format!("/v1/join-requests/{id}/decide"),
        DECIDE_TASK,
        Some(&fix.admin_token),
        Some(json!({ "decision": decision })),
    )
    .await
}

/// `decide/0.1` declares two refusals, and they are two different next steps
/// for an operator: nothing to decide, and already decided. The status and the
/// `error` message are what they always were; `code` is added.
#[tokio::test]
async fn the_decide_task_answers_with_the_codes_its_spec_declares() {
    let fix = build_fixture().await;

    let (status, body) = decide(&fix, Uuid::new_v4(), "approved").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(rest_error_code(&body), DECIDE_ERR_NOT_FOUND, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("join request not found"),
        "the message is unchanged: {body}"
    );

    let id = submit_pending(&fix).await;
    let (status, body) = decide(&fix, id, "rejected").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = decide(&fix, id, "approved").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(rest_error_code(&body), DECIDE_ERR_NOT_PENDING, "{body}");
}

#[tokio::test]
async fn show_for_an_unknown_request_is_the_declared_not_found() {
    let fix = build_fixture().await;
    let (status, body) = send_as_admin(
        &fix,
        "GET",
        &format!("/v1/join-requests/{}", Uuid::new_v4()),
        SHOW_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(rest_error_code(&body), SHOW_ERR_NOT_FOUND, "{body}");
}

/// The `message` of a Trust Task error document, with `id` masked.
fn masked_message(doc: &Value, id: Uuid) -> String {
    doc.pointer("/payload/message")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .replace(&id.to_string(), "<id>")
}

/// `status/0.1`'s `notFound` covers both "no such request" and "not yours".
/// They must be one answer, message included — otherwise the poll tells any
/// identified caller which request ids exist on this community. A foreign
/// request used to be a `malformedRequest` naming the mismatch.
#[tokio::test]
async fn status_is_not_found_alike_for_an_unknown_and_a_foreign_request() {
    let fix = build_fixture().await;

    let unknown_id = Uuid::new_v4();
    let (status, unknown) = post_status(&fix, unknown_id).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{unknown}");
    assert_eq!(tt_error_code(&unknown), STATUS_ERR_NOT_FOUND, "{unknown}");

    // The id-less form with nothing open is the same code.
    let (_did, doc) = signed_trust_task_seed(&[0x7C; 32], STATUS_TASK, json!({})).await;
    let (status, nothing_open) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{nothing_open}");
    assert_eq!(tt_error_code(&nothing_open), STATUS_ERR_NOT_FOUND);

    // Somebody else's request: indistinguishable from one that does not exist.
    let id = submit_pending(&fix).await;
    let (status, foreign) = post_status_signed_by(&fix, &[0xEE; 32], id).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{foreign}");
    assert_eq!(tt_error_code(&foreign), STATUS_ERR_NOT_FOUND, "{foreign}");
    assert_eq!(
        masked_message(&foreign, id),
        masked_message(&unknown, unknown_id),
        "a foreign request must read exactly like a missing one"
    );
}

/// `submit/0.2`: the presentation's holder MUST be the proof signer. One naming
/// somebody else is refused as `presentationInvalid` and nothing is stored —
/// before this it was decided on, admitting one party on another's evidence.
#[tokio::test]
async fn a_submitted_presentation_held_by_someone_else_is_presentation_invalid() {
    let fix = build_fixture().await;
    let (_applicant, doc) = submit_doc(&json!({
        "type": "VerifiablePresentation",
        "holder": "did:key:zSomebodyElse",
    }))
    .await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        tt_error_code(&body),
        SUBMIT_ERR_PRESENTATION_INVALID,
        "{body}"
    );

    let (status, list) = send_as_admin(
        &fix,
        "GET",
        "/v1/join-requests",
        LIST_TASK,
        Some(&fix.admin_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        list["items"].as_array().unwrap().is_empty(),
        "a refused presentation leaves no request behind: {list}"
    );

    // The applicant's own holder — as an object carrying `id` — is accepted.
    let (_sk, applicant) = applicant_pair();
    let (_d, doc) = submit_doc(&json!({
        "type": "VerifiablePresentation",
        "holder": { "id": applicant },
    }))
    .await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn self_remove_by_a_non_member_is_the_declared_not_member() {
    let fix = build_fixture().await;
    let (_did, doc) = signed_trust_task_seed(
        &[0x7D; 32],
        vta_sdk::protocols::join_requests::MEMBER_SELF_REMOVE_TYPE,
        json!({}),
    )
    .await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(tt_error_code(&body), SELF_REMOVE_ERR_NOT_MEMBER, "{body}");
}

/// Every code `members/vmc/0.1` declares, each driven by the situation its
/// meaning names.
#[tokio::test]
async fn the_vmc_task_answers_with_the_codes_its_spec_declares() {
    let fix = build_fixture().await;
    let (_sk, member_did) = applicant_pair();

    // requestNotApproved: the member's own request, still pending.
    let request = submit_pending(&fix).await;
    let vc = build_member_vmc(&member_did, VTC_DID, "urn:uuid:recip-1").await;
    let (_, body) = post_vmc(&fix, request, &vc).await;
    assert_eq!(tt_error_code(&body), VMC_ERR_REQUEST_NOT_APPROVED, "{body}");

    // Admit them for the rest.
    let (status, body) = decide(&fix, request, "approved").await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // requestNotFound: a `requestId` naming nothing.
    let (_, body) = post_vmc(&fix, Uuid::new_v4(), &vc).await;
    assert_eq!(tt_error_code(&body), VMC_ERR_REQUEST_NOT_FOUND, "{body}");

    // requestApplicantMismatch: an approved request belonging to someone else.
    let other = seed_request(&fix, "did:key:zSomeoneElse", JoinStatus::Approved).await;
    let (_, body) = post_vmc(&fix, other, &vc).await;
    assert_eq!(
        tt_error_code(&body),
        VMC_ERR_REQUEST_APPLICANT_MISMATCH,
        "{body}"
    );

    // subjectMismatch: the credential acknowledges another community.
    let elsewhere = build_member_vmc(&member_did, "did:web:elsewhere.example", "urn:uuid:x").await;
    let (_, body) = post_vmc(&fix, request, &elsewhere).await;
    assert_eq!(tt_error_code(&body), VMC_ERR_SUBJECT_MISMATCH, "{body}");

    // invalidCredential: the signed `id` changed after signing.
    let mut tampered = build_member_vmc(&member_did, VTC_DID, "urn:uuid:recip-2").await;
    tampered["id"] = json!("urn:uuid:swapped");
    let (_, body) = post_vmc(&fix, request, &tampered).await;
    assert_eq!(tt_error_code(&body), VMC_ERR_INVALID_CREDENTIAL, "{body}");

    // notAMember: a valid credential from somebody the community never
    // admitted, with no `requestId` at all.
    let seed = [0x7E; 32];
    let (stranger, _) = did_key_secret(seed);
    let signer = vtc_service::credentials::LocalSigner::from_ed25519_seed(stranger.clone(), &seed);
    let mut stranger_vc = json!({
        "@context": [
            dtg_credentials::W3C_VC_V2_CONTEXT,
            dtg_credentials::DTG_CONTEXT_V1
        ],
        "type": ["VerifiableCredential", "DTGCredential", "MembershipCredential"],
        "issuerScope": "directed",
        "id": "urn:uuid:stranger",
        "issuer": stranger,
        "credentialSubject": { "id": VTC_DID },
    });
    signer.sign_doc(&mut stranger_vc).await.expect("sign");
    let (_did, doc) = signed_trust_task_seed(&seed, VMC_TASK, json!({ "vc": stranger_vc })).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(tt_error_code(&body), VMC_ERR_NOT_A_MEMBER, "{body}");
}

#[tokio::test]
async fn granting_a_non_member_is_the_declared_not_member() {
    let fix = build_fixture().await;
    let (status, body) = grant_vetter(&fix, "did:key:zNotHere").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "status unchanged: {body}");
    assert_eq!(rest_error_code(&body), GRANT_ERR_NOT_MEMBER, "{body}");
    assert!(grants_of(&fix, "did:key:zNotHere").await.is_empty());
}

#[tokio::test]
async fn withdrawing_a_statement_as_a_non_member_is_the_declared_not_member() {
    let fix = build_fixture().await;
    let statement = json!({ "id": "urn:uuid:statement-1", "type": ["VerifiableCredential"] });
    let doc = withdrawal_doc([0x7F; 32], &statement).await;
    let (status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        tt_error_code(&body),
        REVOKE_STATEMENT_ERR_NOT_MEMBER,
        "{body}"
    );
}

// ─── registryConsent → Member::publish_consent (Keyring Q14) ───────────────
//
// `registryConsent` is the applicant's opt-in to trust-registry publication.
// It used to be stored on the join request and read by nothing: every
// admission wrote `publish_consent: false`, so the only way a member ever
// became publishable was an operator flipping it. Each admission path now
// carries the applicant's answer onto the member row.

const ALLOW_JOIN_POLICY: &str = "package vtc.join\nimport rego.v1\n\n\
     default decision := {\"effect\": \"allow\", \"with\": {\"role\": \"member\"}}\n";

/// Submit under an `allow` policy as the holder of `seed`, with `payload`'s
/// `registryConsent` as given, and return the admitted member's
/// `publish_consent`.
async fn auto_admitted_publish_consent(f: &Fixture, seed: [u8; 32], payload: Value) -> bool {
    let (did, doc) = signed_trust_task_seed(&seed, SUBMIT_TASK, payload).await;
    let (status, body) = post_tt(&f.router, doc).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(verdict_effect(&body), "allow", "{body}");
    get_member(&f.members_ks, &did)
        .await
        .unwrap()
        .expect("auto-admitted applicant has a member row")
        .publish_consent
}

#[tokio::test]
async fn auto_admit_carries_registry_consent_onto_the_member() {
    let f = build_fixture().await;
    activate_join_policy(&f, ALLOW_JOIN_POLICY).await;
    admit_automatically(&f).await;
    let vp = json!({ "type": "VerifiablePresentation" });

    assert!(
        auto_admitted_publish_consent(&f, [0x71; 32], json!({ "vp": vp, "registryConsent": true }))
            .await,
        "an applicant who consented is publishable"
    );
    assert!(
        !auto_admitted_publish_consent(
            &f,
            [0x72; 32],
            json!({ "vp": vp, "registryConsent": false })
        )
        .await,
        "an applicant who declined is not"
    );
    assert!(
        !auto_admitted_publish_consent(&f, [0x73; 32], json!({ "vp": vp })).await,
        "silence is not consent"
    );
}

/// The referred path: the policy leaves the request `pending`, an operator
/// approves it, and the approval admits with the applicant's answer — an
/// operator admits the applicant, it does not consent on their behalf.
#[tokio::test]
async fn an_approved_referral_carries_registry_consent_onto_the_member() {
    let f = build_fixture().await;
    for (seed, consent) in [([0x74; 32], true), ([0x75; 32], false)] {
        let (did, doc) = signed_trust_task_seed(
            &seed,
            SUBMIT_TASK,
            json!({ "vp": {}, "registryConsent": consent }),
        )
        .await;
        let (status, body) = post_tt(&f.router, doc).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let id = tt_payload(&body)["requestId"].as_str().unwrap().to_string();

        let (status, body) = send_as_admin(
            &f,
            "POST",
            &format!("/v1/join-requests/{id}/decide"),
            DECIDE_TASK,
            Some(&f.admin_token),
            Some(json!({ "decision": "approved" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let member = get_member(&f.members_ks, &did)
            .await
            .unwrap()
            .expect("approved applicant has a member row");
        assert_eq!(member.publish_consent, consent, "registryConsent={consent}");
    }
}

/// The supplement path admits through the same verdict application as a
/// submission, off the row being re-decided — whose consent is the one the
/// applicant gave when they applied.
#[tokio::test]
async fn a_supplement_that_admits_carries_registry_consent_onto_the_member() {
    let f = build_fixture().await;
    activate_join_policy(&f, ALLOW_JOIN_POLICY).await;
    admit_automatically(&f).await;
    let applicant = "did:key:zSupplementConsent";
    let mut request =
        vtc_service::join::JoinRequest::new(applicant.to_string(), json!({ "vp": "x" }));
    request.status = JoinStatus::Deferred;
    request.registry_consent = true;
    store_join_request(&f.state.join_requests_ks, &request)
        .await
        .unwrap();

    let out = vtc_service::join::supplement_inner(
        &f.state,
        applicant,
        Some(request.id),
        json!({ "type": ["VerifiablePresentation"] }),
        json!({}),
        vtc_service::join::JoinTransport::Rest,
    )
    .await
    .expect("the supplement is accepted");
    assert!(
        out.admit.is_some(),
        "the allow policy admits on re-decision"
    );

    let member = get_member(&f.members_ks, applicant)
        .await
        .unwrap()
        .expect("admitted applicant has a member row");
    assert!(member.publish_consent);
}

// ---------------------------------------------------------------------------
// Join criteria (vtc/join-requests/submit/0.3 §Deciding a submission)
// ---------------------------------------------------------------------------

/// A submit document signed by the holder of `seed`, naming `criterion` when
/// given.
async fn submit_under(seed: &[u8; 32], criterion: Option<&str>) -> (String, Value) {
    let mut payload =
        json!({ "vp": { "type": "VerifiablePresentation" }, "registryConsent": false });
    if let Some(c) = criterion {
        payload["criterion"] = json!(c);
    }
    signed_trust_task_seed(seed, SUBMIT_TASK, payload).await
}

/// The published `requirementsDigest` of criterion `id`.
async fn published_digest(fix: &Fixture, id: &str) -> String {
    let (status, body) = post_tt(&fix.router, manifest_doc()).await;
    assert_eq!(status, StatusCode::OK, "got {body}");
    tt_payload(&body)["criteria"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .and_then(|c| c["requirementsDigest"].as_str())
        .unwrap_or_else(|| panic!("criterion {id} is not published: {body}"))
        .to_string()
}

/// No criteria: the community accepts no applications, and says so.
#[tokio::test]
async fn a_community_with_no_criteria_is_not_accepting() {
    let fix = build_fixture().await;
    clear_criteria(&fix).await;
    let (_did, doc) = submit_under(&[0x51; 32], None).await;
    let (_status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(
        tt_error_code(&body),
        vta_sdk::protocols::join_requests::JOIN_REQUEST_SUBMIT_ERR_NOT_ACCEPTING,
        "{body}"
    );
}

#[tokio::test]
async fn a_submission_naming_an_unpublished_criterion_is_criterion_unknown() {
    let fix = build_fixture().await;
    let unknown = "zQmUnpublishedCriterionDigestXyz";
    let (_did, doc) = submit_under(&[0x52; 32], Some(unknown)).await;
    let (_status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(
        tt_error_code(&body),
        vta_sdk::protocols::join_requests::JOIN_REQUEST_SUBMIT_ERR_CRITERION_UNKNOWN,
        "{body}"
    );
    assert_eq!(body["payload"]["details"]["criterion"], unknown, "{body}");
}

/// A new community reviews what it does not admit outright: a submission that
/// presents nothing meets only `review`, and is referred.
#[tokio::test]
async fn by_default_a_submission_presenting_nothing_is_reviewed() {
    let fix = build_fixture().await;
    let (_did, doc) = submit_under(&[0x53; 32], None).await;
    let (_status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(verdict_effect(&body), "refer", "{body}");
    assert_eq!(body["payload"]["verdict"]["with"]["queue"], "admin-review");
}

/// Order decides among criteria met; naming one decides it outright. Here the
/// default `review` (asks nothing) comes before an `open` automatic criterion
/// (asks nothing): unnamed, `review` governs; named, `open` does.
#[tokio::test]
async fn a_named_criterion_governs_and_order_decides_otherwise() {
    use vtc_service::schemas::accepts::{AcceptsCriterion, Admission, store_accepts};
    let fix = build_fixture().await;
    store_accepts(
        &fix.state.schemas_ks,
        &AcceptsCriterion::new("open", Admission::Automatic, ADMIN_DID),
    )
    .await
    .unwrap();

    let (_did, doc) = submit_under(&[0x54; 32], None).await;
    let (_status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(
        verdict_effect(&body),
        "refer",
        "unnamed, the first met governs: {body}"
    );

    let open = published_digest(&fix, "open").await;
    let (_did, doc) = submit_under(&[0x55; 32], Some(&open)).await;
    let (_status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(verdict_effect(&body), "allow", "named, it governs: {body}");
}

/// A criterion that is not met is never admitted, nor referred: the applicant
/// is asked for exactly what it lacks.
#[tokio::test]
async fn an_unmet_criterion_asks_for_what_it_lacks() {
    let fix = build_fixture().await;
    let invited = published_digest(&fix, "invited").await;
    let (_did, doc) = submit_under(&[0x56; 32], Some(&invited)).await;
    let (_status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(verdict_effect(&body), "requestMore", "{body}");
    assert_eq!(
        body["payload"]["verdict"]["with"]["needs"],
        json!(["invitation"]),
        "{body}"
    );
}

/// Review only: with every automatic criterion removed, nothing admits on the
/// submission, whatever the policy says.
#[tokio::test]
async fn a_review_only_community_admits_nobody_on_submission_even_under_an_allow_policy() {
    let fix = build_fixture().await;
    for id in ["invited", "member-credential"] {
        vtc_service::schemas::delete_accepts(&fix.state.schemas_ks, id)
            .await
            .unwrap();
    }
    activate_join_policy(&fix, ALLOW_JOIN_POLICY).await;
    let (_did, doc) = submit_under(&[0x57; 32], None).await;
    let (_status, body) = post_tt(&fix.router, doc).await;
    assert_eq!(verdict_effect(&body), "refer", "{body}");
}

/// A founder whose key change was interrupted stays one: the change is carried
/// to its end, its audit row included.
#[tokio::test]
async fn a_founder_whose_key_change_was_interrupted_stays_one() {
    use vtc_service::acl::{get_acl_entry, move_acl_entry};
    let fix = open_community().await;
    let (old, new) = (did_key_secret([0x70; 32]).0, did_key_secret([0x71; 32]).0);
    seed_member(&fix, &old).await;
    let acl_ks = &fix.state.acl_ks;
    let mut entry = get_acl_entry(acl_ks, &old).await.unwrap().unwrap();
    entry.did = new.clone();
    move_acl_entry(acl_ks, &old, None, &entry).await.unwrap();
    // Longer ago than a move takes.
    let rows = acl_ks.prefix_iter_raw(b"move-pending:".to_vec()).await;
    for (key, raw) in rows.unwrap() {
        let mut row: Value = serde_json::from_slice(&raw).unwrap();
        row["at"] = json!(row["at"].as_u64().unwrap() - 600);
        let raw = serde_json::to_vec(&row).unwrap();
        acl_ks.insert_raw(key, raw).await.unwrap();
    }
    vtc_service::admin_actions::sweep_once(&fix.state)
        .await
        .unwrap();
    let facts = eligibility_of(&fix, [0x71; 32]).await;
    assert_eq!(
        serde_json::to_value(&facts).unwrap()["admittedVia"],
        "genesis"
    );
}

/// A grant taken back holds under a policy that asks nothing about how a
/// member came in, also when another swap was audited and never made, and when
/// the audit log is lost.
#[tokio::test]
async fn a_vetter_grant_taken_back_holds_under_any_policy() {
    use vtc_service::vetting::auto_grant::run_sweep;
    const ALLOW_ALL: &str =
        "package vtc.vetter_eligibility\nimport rego.v1\ndecision := {\"effect\": \"allow\"}\n";
    for swapped in [true, false] {
        let fix = open_community().await;
        let (first, second) = ([0x72; 32], [0x73; 32]);
        let (old, new) = (did_key_secret(first).0, did_key_secret(second).0);
        assert_eq!(join(&fix, first, vec![]).await, "allow");
        assert_eq!(grant_vetter(&fix, &old).await.0, StatusCode::CREATED);
        let id = grants_of(&fix, &old).await[0].id.to_string();
        let (status, body) = admin_document(
            &fix,
            ENDORSEMENT_REVOKE_TASK,
            json!({ "endorsementId": id }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        activate_vetter_policy(&fix, ALLOW_ALL).await;

        let writer = fix.state.audit_writer.as_ref().unwrap();
        let elsewhere = did_key_secret([0x74; 32]).0;
        let data = vtc_audit::AclKeyRotatedData {
            old_did: old.clone(),
            new_did: elsewhere.clone(),
            role: "member".into(),
            reason: None,
        };
        let event = vtc_audit::AuditEvent::AclKeyRotated(data);
        writer.write(&old, Some(&elsewhere), event).await.unwrap();
        change_key(&fix, swapped, first, second).await;

        run_sweep(&fix.state).await.unwrap();
        assert!(grants_of(&fix, &new).await.is_empty(), "swapped {swapped}");
        for ks in [&fix.state.audit_ks, &fix.state.audit_index_ks] {
            for key in ks.prefix_keys(Vec::new()).await.unwrap() {
                ks.remove(key).await.unwrap();
            }
        }
        run_sweep(&fix.state).await.unwrap();
        assert!(grants_of(&fix, &new).await.is_empty(), "swapped {swapped}");
    }
}
