//! Wallet sign-in started by a trigger link (`auth/oob/*`,
//! `trust_tasks::oob_tasks`, `member_portal::oob`): the state machine and the
//! checks of base design §7, with the trigger-link contract's C5 and C9.
//!
//! Every document goes through `POST /v1/trust-tasks`, the door a wallet
//! reaches through the community's trust-task HTTPS service.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use affinidi_data_integrity::{DataIntegrityProof, SignOptions, VerifyOptions};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use vti_common::auth::session::now_epoch;
use vti_rooms_dtg::test_support::Party;

use vtc_service::acl::{VtcAclEntry, VtcRole, store_acl_entry};
use vtc_service::credentials::LocalSigner;
use vtc_service::member_portal::oob::{self, OobRequest, OobState};
use vtc_service::members::{Member, store_member};
use vtc_service::test_support::TestVtc;

const VTC_DID: &str = "did:webvh:scidoob:vtc.example.com";
const PORTAL: &str = "https://vtc.example.com";
const BASE: &str = "https://trusttasks.org/spec/auth/oob";
const UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                  (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";
const SEED: [u8; 32] = [42; 32];

/// The served version of each `auth/oob` task.
fn t(task: &str) -> String {
    let version = match task {
        "request" | "claim" | "redeem" => "0.2",
        "prove" | "respond" | "grant" => "0.3",
        _ => "0.1", // identify, cancel
    };
    format!("{BASE}/{task}/{version}")
}

/// What a member sign-in's step 2 offers, and so what its grant must carry.
fn portal_scope() -> Value {
    #[allow(unused_mut)]
    let mut scope = json!([
        "vtc/directory",
        "vtc/groups",
        "vtc/boards",
        "vtc/badges",
        "vtc/events",
        "git-ns/view",
        "git-ns/account/link-status"
    ]);
    // A build with community payment cards lets the portal read them.
    #[cfg(feature = "payments")]
    scope.as_array_mut().unwrap().extend([
        json!("payments/community/mine"),
        json!("payments/community/status"),
        json!("payments/community/pay"),
        json!("payments/community/approvers/list"),
        json!("payments/community/approvers/revoke"),
    ]);
    scope
}

/// An RFC 3339 instant from epoch seconds.
fn at(epoch: u64) -> String {
    oob::rfc3339(epoch)
}

/// Epoch seconds from an RFC 3339 instant in a reply.
fn epoch(v: &Value) -> u64 {
    oob::epoch_of(v).unwrap_or_else(|| panic!("an RFC 3339 instant, got {v}"))
}

struct Fixture {
    vtc: TestVtc,
    signer: LocalSigner,
}

async fn fixture() -> Fixture {
    oob::set_redeem_hold_for_tests(Duration::from_millis(300));
    let signer = LocalSigner::from_ed25519_seed(VTC_DID.into(), &SEED);
    let vtc = TestVtc::builder()
        .vtc_did(VTC_DID)
        .with_public_url(PORTAL)
        // Directory writes are never unaudited.
        .with_audit(true)
        .with_credential_signer(std::sync::Arc::new(LocalSigner::from_ed25519_seed(
            VTC_DID.into(),
            &SEED,
        )))
        .build()
        .await;
    Fixture { vtc, signer }
}

async fn enrol_member(vtc: &TestVtc, did: &str, label: Option<&str>) {
    enrol_as(vtc, did, label, VtcRole::Member).await;
}

async fn enrol_as(vtc: &TestVtc, did: &str, label: Option<&str>, role: VtcRole) {
    store_acl_entry(
        &vtc.state.acl_ks,
        &VtcAclEntry {
            did: did.into(),
            admin: role.implied_authority(),
            role,
            label: label.map(str::to_string),
            delegated_by: None,
            created_at: now_epoch(),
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
    store_member(&vtc.state.members_ks, &Member::fresh(did))
        .await
        .unwrap();
}

/// A document from `from`, signed for `purpose`, with an optional
/// `parentThreadId`.
async fn doc(
    from: &Party,
    type_uri: &str,
    payload: Value,
    parent: Option<&str>,
    purpose: &str,
) -> Value {
    let mut d = vta_sdk::trust_task_sign::build_unsigned(type_uri, payload, &from.did, VTC_DID)
        .expect("build");
    d.parent_thread_id = parent.map(str::to_string);
    let mut v = serde_json::to_value(&d).unwrap();
    v.as_object_mut().unwrap().remove("proof");
    let proof = DataIntegrityProof::sign(
        &v,
        &from.secret,
        SignOptions::new()
            .with_proof_purpose(purpose)
            .with_created(std::time::SystemTime::now() - std::time::Duration::from_secs(5)),
    )
    .await
    .expect("sign");
    v["proof"] = serde_json::to_value(proof).unwrap();
    v
}

async fn op(from: &Party, task: &str, payload: Value, parent: Option<&str>) -> Value {
    doc(from, &t(task), payload, parent, "authentication").await
}

struct Reply {
    status: StatusCode,
    body: Value,
    cookies: Vec<String>,
    cache_control: Option<String>,
}

async fn post(vtc: &TestVtc, body: &Value, ip: &str, origin: Option<&str>) -> Reply {
    let peer = SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 40_000);
    let mut req = Request::builder()
        .method("POST")
        .uri("/v1/trust-tasks")
        .header("content-type", "application/json")
        .header("user-agent", UA)
        .header("host", "vtc.example.com");
    if let Some(o) = origin {
        req = req.header("origin", o);
    }
    let mut req = req
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    let res = vtc.router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let cookies = res
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    let cache_control = res
        .headers()
        .get(axum::http::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    Reply {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        cookies,
        cache_control,
    }
}

fn code(r: &Reply) -> &str {
    r.body["payload"]["code"].as_str().unwrap_or_default()
}

/// The browser: `K_b` and its address.
struct Browser {
    key: Party,
    ip: &'static str,
}

/// The phone: `K_a` and its address.
struct Phone {
    key: Party,
    ip: &'static str,
}

async fn start(f: &Fixture, b: &Browser) -> String {
    let r = post(
        &f.vtc,
        &op(
            &b.key,
            "request",
            json!({ "purpose": "login", "mode": "scan" }),
            None,
        )
        .await,
        b.ip,
        Some(PORTAL),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.cache_control.as_deref(), Some("no-store"));
    let p = &r.body["payload"];
    let id = p["requestId"].as_str().unwrap().to_string();
    assert_eq!(id.len(), 22);
    // RFC 3339 (`claimClosesAt`), inside the 120 s window; the trigger
    // link's `_exp` is its epoch seconds.
    let deadline = epoch(&p["claimClosesAt"]);
    assert!(deadline > now_epoch() && deadline <= now_epoch() + 120);
    id
}

async fn claim(f: &Fixture, p: &Phone, id: &str) -> Reply {
    post(
        &f.vtc,
        &op(&p.key, "claim", json!({ "requestId": id }), Some(id)).await,
        p.ip,
        None,
    )
    .await
}

async fn redeem(f: &Fixture, b: &Browser, id: &str) -> Reply {
    post(
        &f.vtc,
        &op(&b.key, "redeem", json!({ "requestId": id }), None).await,
        b.ip,
        Some(PORTAL),
    )
    .await
}

async fn identify(member: &Party, id: &str, approver: &str, number: &str) -> Value {
    doc(
        member,
        &t("identify"),
        json!({ "requestId": id, "approverKey": approver, "enteredNumber": number }),
        None,
        "authentication",
    )
    .await
}

async fn prove(f: &Fixture, p: &Phone, identify: Value) -> Reply {
    post(
        &f.vtc,
        &op(&p.key, "prove", json!({ "identify": identify }), None).await,
        p.ip,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn grant(
    member: &Party,
    id: &str,
    decision: &str,
    session_key: &str,
    approver: &str,
    origin: &str,
    context_digest: &str,
    purpose: &str,
) -> Value {
    grant_until(
        member,
        id,
        decision,
        session_key,
        approver,
        origin,
        context_digest,
        purpose,
        now_epoch() + 3600,
        Some(portal_scope()),
    )
    .await
}

/// [`grant`] for an operator-console sign-in, whose step 2 offers no scope.
#[allow(clippy::too_many_arguments)]
async fn admin_grant(
    member: &Party,
    id: &str,
    decision: &str,
    session_key: &str,
    approver: &str,
    origin: &str,
    context_digest: &str,
    purpose: &str,
) -> Value {
    grant_until(
        member,
        id,
        decision,
        session_key,
        approver,
        origin,
        context_digest,
        purpose,
        now_epoch() + 3600,
        None,
    )
    .await
}

/// [`grant`] with the `sessionEndsAt` the member approves the session until,
/// and the `signingScope` step 2 offered (`None` when it offered none).
#[allow(clippy::too_many_arguments)]
async fn grant_until(
    member: &Party,
    id: &str,
    decision: &str,
    session_key: &str,
    approver: &str,
    origin: &str,
    context_digest: &str,
    purpose: &str,
    not_after: u64,
    scope: Option<Value>,
) -> Value {
    let mut payload = json!({
        "requestId": id,
        "decision": decision,
        "sessionKey": session_key,
        "approverKey": approver,
        "origin": origin,
        "contextDigest": context_digest,
        "sessionEndsAt": at(not_after),
    });
    if let Some(scope) = scope {
        payload["signingScope"] = scope;
    }
    doc(member, &t("grant"), payload, None, purpose).await
}

async fn respond(f: &Fixture, p: &Phone, grant: Value) -> Reply {
    post(
        &f.vtc,
        &op(&p.key, "respond", json!({ "grant": grant }), None).await,
        p.ip,
        None,
    )
    .await
}

async fn record(f: &Fixture, id: &str) -> OobRequest {
    oob::load(&f.vtc.state.member_sessions_ks, id)
        .await
        .unwrap()
        .expect("request row")
}

/// The VTC's step 1, step 2, respond and cancel responses are signed for
/// `assertionMethod` by its own key (contract C5): the wallet refuses an
/// unsigned reply.
fn assert_vtc_attested(f: &Fixture, doc: &Value) {
    let proof: DataIntegrityProof = serde_json::from_value(doc["proof"].clone()).unwrap();
    assert_eq!(proof.proof_purpose, "assertionMethod");
    assert!(proof.verification_method.starts_with(VTC_DID));
    let mut unsigned = doc.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    proof
        .verify_with_public_key(&unsigned, f.signer.public_bytes(), VerifyOptions::new())
        .expect("the VTC's signature verifies");
}

/// Claim, read the number from the browser's poll, and return it.
async fn claim_and_number(f: &Fixture, b: &Browser, p: &Phone, id: &str) -> (Value, String) {
    let c = claim(f, p, id).await;
    assert_eq!(c.status, StatusCode::OK, "{}", c.body);
    let r = redeem(f, b, id).await;
    assert_eq!(code(&r), "auth/oob/redeem:pending", "{}", r.body);
    assert_eq!(r.body["payload"]["details"]["state"], "claimed");
    let n = r.body["payload"]["details"]["matchNumber"]
        .as_str()
        .expect("number once claimed")
        .to_string();
    (c.body, n)
}

#[tokio::test]
async fn wallet_sign_in_end_to_end_sets_a_member_session_bound_to_k_b() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, Some("Alice")).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.7",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.7",
    };

    let id = start(&f, &b).await;
    // Before a claim the browser learns only that it waits — no number.
    let r = redeem(&f, &b, &id).await;
    assert_eq!(code(&r), "auth/oob/redeem:pending");
    assert_eq!(r.body["payload"]["details"]["state"], "pending");
    assert!(r.body["payload"]["details"].get("matchNumber").is_none());

    let (step1, number) = claim_and_number(&f, &b, &p, &id).await;
    assert_vtc_attested(&f, &step1);
    let s1 = &step1["payload"];
    assert_eq!(s1["requestId"], id.as_str());
    assert_eq!(s1["service"]["did"], VTC_DID);
    assert_eq!(s1["origin"], PORTAL);
    assert_eq!(s1["purpose"], "login");
    assert!(oob::epoch_of(&s1["decisionClosesAt"]).is_some());
    // Step 1 says nothing about the browser.
    assert!(s1.get("sessionKey").is_none() && s1.get("requester").is_none());

    let pr = prove(&f, &p, identify(&member, &id, &p.key.did, &number).await).await;
    assert_eq!(pr.status, StatusCode::OK, "{}", pr.body);
    assert_vtc_attested(&f, &pr.body);
    let s2 = &pr.body["payload"];
    for k in [
        "requestId",
        "service",
        "origin",
        "purpose",
        "decisionClosesAt",
    ] {
        assert_eq!(s2[k], s1[k], "step 2 repeats step 1's {k}");
    }
    assert_eq!(s2["sessionKey"], b.key.did.as_str());
    assert_eq!(s2["identifiedAs"], member.did.as_str());
    assert_eq!(s2["requester"]["browser"], "Chrome");
    assert_eq!(s2["requester"]["os"], "macOS");
    assert_eq!(s2["requester"]["location"], "unknown");
    assert_eq!(s2["requester"]["sameNetwork"], true);
    assert!(
        !pr.body.to_string().contains("198.51.100.7"),
        "never the address"
    );

    let digest = oob::context_digest(&pr.body).unwrap();
    assert!(digest.starts_with('z'));
    let g = grant(
        &member,
        &id,
        "approve",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &digest,
        "assertionMethod",
    )
    .await;
    let rs = respond(&f, &p, g).await;
    assert_eq!(rs.status, StatusCode::OK, "{}", rs.body);
    assert_eq!(rs.body["payload"]["status"], "approved");
    assert_vtc_attested(&f, &rs.body);
    assert!(!rs.body.to_string().contains("vtc_member_session"));

    let done = redeem(&f, &b, &id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(done.cache_control.as_deref(), Some("no-store"));
    let body = &done.body["payload"];
    assert_eq!(body["subject"], member.did.as_str());
    assert_eq!(body["displayName"], "Alice");
    assert_eq!(body["amr"], json!(["did", "oob", "uv"]));
    assert!(epoch(&body["sessionEndsAt"]) <= now_epoch() + 3600);
    // No tokens in the body; the session is in HttpOnly cookies.
    assert!(body.get("accessToken").is_none() && body.get("sessionId").is_none());
    let session = done
        .cookies
        .iter()
        .find(|c| c.starts_with("vtc_member_session="))
        .expect("session cookie");
    assert!(session.contains("HttpOnly") && session.contains("Secure"));
    assert_eq!(record(&f, &id).await.state, OobState::Consumed);

    // The cookie opens the portal as the member, wallet-proven.
    let token = session
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("vtc_member_session=");
    let req = Request::builder()
        .uri("/v1/member/me")
        .header("cookie", format!("vtc_member_session={token}"))
        .body(Body::empty())
        .unwrap();
    let res = f.vtc.router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let me: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(me["did"], member.did.as_str());
    assert_eq!(me["canManagePasskeys"], true);

    // Single use: a second redeem gets nothing.
    let again = redeem(&f, &b, &id).await;
    assert_eq!(code(&again), "auth/oob:alreadyDecided");
    assert!(again.cookies.is_empty());
}

#[tokio::test]
async fn request_only_from_the_portal_origin_and_only_by_an_ed25519_did_key() {
    let f = fixture().await;
    let b = Party::new();
    let body = op(
        &b,
        "request",
        json!({ "purpose": "login", "mode": "scan" }),
        None,
    )
    .await;
    let r = post(&f.vtc, &body, "203.0.113.1", Some("https://evil.example")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let body = op(
        &b,
        "request",
        json!({ "purpose": "login", "mode": "scan" }),
        None,
    )
    .await;
    let r = post(&f.vtc, &body, "203.0.113.1", None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let body = op(
        &b,
        "request",
        json!({ "purpose": "step-up", "mode": "scan" }),
        None,
    )
    .await;
    let r = post(&f.vtc, &body, "203.0.113.1", Some(PORTAL)).await;
    assert_eq!(code(&r), "auth/oob/request:purposeUnsupported");

    // T21: a did:webvh signer is refused before its proof is read.
    let mut forged = op(
        &b,
        "request",
        json!({ "purpose": "login", "mode": "scan" }),
        None,
    )
    .await;
    forged["issuer"] = json!("did:webvh:abc:attacker.example");
    let r = post(&f.vtc, &forged, "203.0.113.1", Some(PORTAL)).await;
    assert_eq!(code(&r), "auth/oob:keyUnsupported", "{}", r.body);
}

#[tokio::test]
async fn bystander_claim_locks_the_request_and_cannot_pass_step_2() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.10",
    };
    let bystander = Phone {
        key: Party::new(),
        ip: "203.0.113.20",
    };
    let owner = Phone {
        key: Party::new(),
        ip: "198.51.100.10",
    };
    let id = start(&f, &b).await;

    // The bystander claims first; the member's own scan is refused with no
    // details (T3).
    let (_, number) = claim_and_number(&f, &b, &bystander, &id).await;
    let second = claim(&f, &owner, &id).await;
    assert_eq!(
        code(&second),
        "auth/oob/claim:alreadyClaimed",
        "{}",
        second.body
    );
    assert!(second.body["payload"].get("details").is_none());

    // Not a member: generic refusal, and the request ends (T15).
    let stranger = Party::new();
    let r = prove(
        &f,
        &bystander,
        identify(&stranger, &id, &bystander.key.did, &number).await,
    )
    .await;
    assert_eq!(code(&r), "auth/oob:notAuthorized", "{}", r.body);
    assert!(r.body["payload"].get("details").is_none(), "{}", r.body);
    assert_eq!(record(&f, &id).await.state, OobState::Declined);
    let r = redeem(&f, &b, &id).await;
    assert_eq!(code(&r), "auth/oob/redeem:declined");
    assert!(
        r.body["payload"]["details"].get("reason").is_none(),
        "{}",
        r.body
    );
}

#[tokio::test]
async fn a_wrong_number_declines_the_request() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.11",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.12",
    };
    let id = start(&f, &b).await;
    let (_, number) = claim_and_number(&f, &b, &p, &id).await;
    let wrong = format!("{:02}", (number.parse::<u32>().unwrap() + 1) % 100);

    let r = prove(&f, &p, identify(&member, &id, &p.key.did, &wrong).await).await;
    assert_eq!(code(&r), "auth/oob/prove:numberMismatch", "{}", r.body);
    assert_eq!(record(&f, &id).await.state, OobState::Declined);
    // One attempt per request: the right number afterwards does not help.
    let r = prove(&f, &p, identify(&member, &id, &p.key.did, &number).await).await;
    assert_ne!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn only_the_lock_holder_k_a_may_prove() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.13",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.14",
    };
    let other = Phone {
        key: Party::new(),
        ip: "198.51.100.15",
    };
    let id = start(&f, &b).await;
    let (_, number) = claim_and_number(&f, &b, &p, &id).await;

    // Another key wrapping the member's identify: refused, nothing changes (T6).
    let r = prove(
        &f,
        &other,
        identify(&member, &id, &p.key.did, &number).await,
    )
    .await;
    assert_eq!(code(&r), "auth/oob:notClaimant", "{}", r.body);
    assert_eq!(record(&f, &id).await.state, OobState::Claimed);

    // An identify naming a different lock, from the lock holder: declined.
    let r = prove(
        &f,
        &p,
        identify(&member, &id, &other.key.did, &number).await,
    )
    .await;
    assert_eq!(code(&r), "auth/oob:notAuthorized");
    assert_eq!(record(&f, &id).await.state, OobState::Declined);
}

#[tokio::test]
async fn identify_signed_for_assertion_method_is_refused() {
    // Contract C5: identify is verified against `authentication`.
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.16",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.17",
    };
    let id = start(&f, &b).await;
    let (_, number) = claim_and_number(&f, &b, &p, &id).await;
    let wrong_purpose = doc(
        &member,
        &t("identify"),
        json!({ "requestId": id, "approverKey": p.key.did, "enteredNumber": number }),
        None,
        "assertionMethod",
    )
    .await;
    let r = prove(&f, &p, wrong_purpose).await;
    assert_eq!(code(&r), "auth/oob:notAuthorized");
}

/// Claim and prove; returns the step 2 digest.
async fn to_identified(f: &Fixture, b: &Browser, p: &Phone, member: &Party, id: &str) -> String {
    let (_, number) = claim_and_number(f, b, p, id).await;
    let pr = prove(f, p, identify(member, id, &p.key.did, &number).await).await;
    assert_eq!(pr.status, StatusCode::OK, "{}", pr.body);
    oob::context_digest(&pr.body).unwrap()
}

#[tokio::test]
async fn a_grant_for_another_context_is_refused_and_ends_the_request() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.18",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.19",
    };
    let id = start(&f, &b).await;
    let _digest = to_identified(&f, &b, &p, &member, &id).await;

    // A digest of something the member was not shown (T9).
    let other_digest = oob::context_digest(&json!({ "not": "step 2" })).unwrap();
    let g = grant(
        &member,
        &id,
        "approve",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &other_digest,
        "assertionMethod",
    )
    .await;
    let r = respond(&f, &p, g).await;
    assert_eq!(code(&r), "auth/oob/respond:contextMismatch", "{}", r.body);
    assert_eq!(record(&f, &id).await.state, OobState::Declined);
    let r = redeem(&f, &b, &id).await;
    assert_eq!(code(&r), "auth/oob/redeem:declined");
}

#[tokio::test]
async fn a_grant_naming_another_browser_key_is_refused() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.20",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.21",
    };
    let id = start(&f, &b).await;
    let digest = to_identified(&f, &b, &p, &member, &id).await;
    let attacker = Party::new();
    let g = grant(
        &member,
        &id,
        "approve",
        &attacker.did,
        &p.key.did,
        PORTAL,
        &digest,
        "assertionMethod",
    )
    .await;
    let r = respond(&f, &p, g).await;
    assert_eq!(code(&r), "auth/oob/respond:contextMismatch");
}

#[tokio::test]
async fn a_grant_must_be_an_assertion_method_attestation() {
    // Contract C5: the grant is verified against `assertionMethod`.
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.22",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.23",
    };
    let id = start(&f, &b).await;
    let digest = to_identified(&f, &b, &p, &member, &id).await;
    let g = grant(
        &member,
        &id,
        "approve",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &digest,
        "authentication",
    )
    .await;
    let r = respond(&f, &p, g).await;
    assert_eq!(code(&r), "auth/oob:notAuthorized", "{}", r.body);
    assert_eq!(record(&f, &id).await.state, OobState::Declined);
}

#[tokio::test]
async fn a_member_decline_ends_the_request() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.24",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.25",
    };
    let id = start(&f, &b).await;
    let digest = to_identified(&f, &b, &p, &member, &id).await;
    let g = grant(
        &member,
        &id,
        "decline",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &digest,
        "assertionMethod",
    )
    .await;
    let r = respond(&f, &p, g).await;
    assert_eq!(r.body["payload"]["status"], "declined", "{}", r.body);
    let r = redeem(&f, &b, &id).await;
    assert_eq!(code(&r), "auth/oob/redeem:declined");
    assert_eq!(r.body["payload"]["details"]["state"], "declined");
}

#[tokio::test]
async fn replays_are_refused() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.26",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.27",
    };
    let id = start(&f, &b).await;

    // A claim's handle must travel as parentThreadId (VTI-LNK-054).
    let unthreaded = op(&p.key, "claim", json!({ "requestId": id }), None).await;
    let r = post(&f.vtc, &unthreaded, p.ip, None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(record(&f, &id).await.state, OobState::Pending);

    // The same claim document twice is one claim: the redelivery is answered
    // with the original response, and the lock does not move.
    let first = op(&p.key, "claim", json!({ "requestId": id }), Some(&id)).await;
    let a = post(&f.vtc, &first, p.ip, None).await;
    let again = post(&f.vtc, &first, p.ip, None).await;
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(again.body, a.body);
    let number = record(&f, &id).await.match_number.unwrap();

    // A carried identify is spent once: replaying it in a fresh prove from
    // the lock holder ends the request.
    let ident = identify(&member, &id, &p.key.did, &number).await;
    let ok = prove(&f, &p, ident.clone()).await;
    assert_eq!(ok.status, StatusCode::OK);
    let digest = oob::context_digest(&ok.body).unwrap();
    // A second prove on an identified request is refused.
    let r = prove(&f, &p, ident).await;
    assert_eq!(code(&r), "auth/oob:notAuthorized");

    // A grant is decided once.
    let g = grant(
        &member,
        &id,
        "approve",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &digest,
        "assertionMethod",
    )
    .await;
    assert_eq!(respond(&f, &p, g.clone()).await.status, StatusCode::OK);
    let r = respond(&f, &p, g).await;
    assert_eq!(code(&r), "auth/oob:alreadyDecided", "{}", r.body);

    // Only the starter's key redeems.
    let thief = Browser {
        key: Party::new(),
        ip: "203.0.113.99",
    };
    let r = redeem(&f, &thief, &id).await;
    assert_eq!(code(&r), "auth/oob:notStarter");
    assert!(r.cookies.is_empty());
    assert_eq!(redeem(&f, &b, &id).await.status, StatusCode::OK);
}

/// Move a request's clocks into the past.
async fn age(f: &Fixture, id: &str, claim: bool) {
    let mut rec = record(f, id).await;
    let past = now_epoch() - 1;
    if claim {
        rec.claim_deadline = past;
    } else {
        rec.decision_deadline = Some(past);
    }
    f.vtc
        .state
        .member_sessions_ks
        .insert(oob::record_key(id), &rec)
        .await
        .unwrap();
}

#[tokio::test]
async fn the_claim_window_expires() {
    let f = fixture().await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.28",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.29",
    };
    let id = start(&f, &b).await;
    age(&f, &id, true).await;
    let r = claim(&f, &p, &id).await;
    assert_eq!(code(&r), "auth/oob:requestExpired", "{}", r.body);
    let rec = record(&f, &id).await;
    assert_eq!(rec.state, OobState::Expired);
    assert!(
        rec.start_network.is_none(),
        "the address is dropped when it ends (T22)"
    );
    let r = redeem(&f, &b, &id).await;
    assert_eq!(code(&r), "auth/oob:requestExpired");
}

#[tokio::test]
async fn the_decision_window_expires_after_a_claim() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.30",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.31",
    };
    let id = start(&f, &b).await;
    let (_, number) = claim_and_number(&f, &b, &p, &id).await;
    age(&f, &id, false).await;
    let r = prove(&f, &p, identify(&member, &id, &p.key.did, &number).await).await;
    assert_eq!(code(&r), "auth/oob:requestExpired", "{}", r.body);
    assert_eq!(record(&f, &id).await.state, OobState::Expired);
}

#[tokio::test]
async fn a_cancelled_request_redeems_as_declined_with_state_cancelled() {
    let f = fixture().await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.32",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.33",
    };
    let id = start(&f, &b).await;
    claim_and_number(&f, &b, &p, &id).await;
    // A stranger cannot cancel.
    let stranger = Party::new();
    let r = post(
        &f.vtc,
        &op(&stranger, "cancel", json!({ "requestId": id }), None).await,
        "203.0.113.40",
        None,
    )
    .await;
    assert_eq!(code(&r), "auth/oob:notAuthorized");
    // The starter can.
    let r = post(
        &f.vtc,
        &op(&b.key, "cancel", json!({ "requestId": id }), None).await,
        b.ip,
        Some(PORTAL),
    )
    .await;
    assert_eq!(r.body["payload"]["status"], "cancelled", "{}", r.body);
    assert_vtc_attested(&f, &r.body);
    let r = redeem(&f, &b, &id).await;
    assert_eq!(code(&r), "auth/oob/redeem:declined");
    assert_eq!(r.body["payload"]["details"]["state"], "cancelled");
}

#[tokio::test]
async fn bare_identify_and_grant_documents_are_not_tasks() {
    let f = fixture().await;
    let member = Party::new();
    let r = post(
        &f.vtc,
        &identify(&member, "x", "did:key:z6Mkx", "00").await,
        "203.0.113.41",
        None,
    )
    .await;
    assert_eq!(code(&r), "unsupportedType", "{}", r.body);
}

#[tokio::test]
async fn sign_in_config_names_the_link_host_and_the_member_page_is_hardened() {
    let f = fixture().await;
    let req = Request::builder()
        .uri("/v1/member/sign-in/config")
        .body(Body::empty())
        .unwrap();
    let res = f.vtc.router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let v: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(v["vtcDid"], VTC_DID);
    assert_eq!(v["linkHost"], "link.trustoverip.org");
    assert_eq!(v["flow"], "/vti/flow/sign-in/0.1");
    // The DID self-check: no resolver here, so the published document is
    // unknown — never reported as missing, and nothing beyond the status.
    assert_eq!(v["didDocument"], json!({ "status": "unknown" }), "{v}");

    // Both pages that show a trigger link: the portal, and the console's
    // login page (VTI-LNK-082).
    for page in ["/members/", "/admin/"] {
        let req = Request::builder().uri(page).body(Body::empty()).unwrap();
        let res = f.vtc.router.clone().oneshot(req).await.unwrap();
        let h = res.headers();
        assert_eq!(h["referrer-policy"], "no-referrer", "{page}");
        assert_eq!(h["cache-control"], "no-store", "{page}");
        assert!(
            h["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'"),
            "{page}"
        );
    }
}

/// Sign-in from one address is not held to the anonymous governor (a burst of
/// 10): the page reads its config on every load, and one sign-in alone sends
/// about ten `auth/oob/*` documents from the same address when the wallet is on
/// the same device (`routing::trust_task_admission`, "Sign-in traffic").
#[tokio::test]
async fn sign_in_from_one_address_is_not_held_to_the_anonymous_governor() {
    let f = fixture().await;
    for n in 0..25 {
        let mut req = Request::builder()
            .uri("/v1/member/sign-in/config")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::new(
                "198.51.100.77".parse::<IpAddr>().unwrap(),
                40_000,
            )));
        let res = f.vtc.router.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "config read {n}");
    }

    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.78",
    };
    let id = start(&f, &b).await;
    for n in 0..20 {
        let r = redeem(&f, &b, &id).await;
        assert_ne!(
            r.status,
            StatusCode::TOO_MANY_REQUESTS,
            "redeem {n}: {}",
            r.body
        );
        assert_eq!(
            code(&r),
            "auth/oob/redeem:pending",
            "redeem {n}: {}",
            r.body
        );
    }
}

// ── Operator console: the `admin` session audience ──────────────────────────
//
// The console's login page asks for an admin session by putting
// `ext["org.openvtc.session"].audience = "admin"` on the request. The VTC
// repeats it, signed, in step 1 and step 2, so the grant's `contextDigest`
// covers it, and `redeem` issues the console's session — for an administrator
// only — and never the portal's. A request without it is a member sign-in,
// exactly as before (T19).

const SESSION_EXT: &str = "org.openvtc.session";
const WHOAMI_TASK: &str = "https://trusttasks.org/spec/auth/whoami/0.1";

fn admin_ext() -> Value {
    json!({ SESSION_EXT: { "audience": "admin" } })
}

/// An administrator's ACL entry, with no member record: the console's gate
/// is the ACL role, not membership.
async fn enrol_admin(vtc: &TestVtc, did: &str, label: Option<&str>) {
    store_acl_entry(
        &vtc.state.acl_ks,
        &VtcAclEntry {
            did: did.into(),
            admin: VtcRole::Admin.implied_authority(),
            role: VtcRole::Admin,
            label: label.map(str::to_string),
            delegated_by: None,
            created_at: now_epoch(),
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
}

/// Open a request with the given `ext`, from the portal's origin.
async fn start_with(f: &Fixture, b: &Browser, ext: Option<Value>) -> Reply {
    let mut payload = json!({ "purpose": "login", "mode": "scan" });
    if let Some(ext) = ext {
        payload["ext"] = ext;
    }
    post(
        &f.vtc,
        &op(&b.key, "request", payload, None).await,
        b.ip,
        Some(PORTAL),
    )
    .await
}

/// Open an operator-console request; the VTC echoes the audience it read.
async fn start_admin(f: &Fixture, b: &Browser) -> String {
    let r = start_with(f, b, Some(admin_ext())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        r.body["payload"]["ext"],
        admin_ext(),
        "the audience is echoed"
    );
    r.body["payload"]["requestId"].as_str().unwrap().to_string()
}

/// Claim, prove, and approve with a grant over the real step 2.
async fn approve(f: &Fixture, b: &Browser, p: &Phone, who: &Party, id: &str) -> Value {
    approve_until(f, b, p, who, id, now_epoch() + 3600).await
}

/// [`approve`] with a grant whose `sessionEndsAt` is `not_after`.
async fn approve_until(
    f: &Fixture,
    b: &Browser,
    p: &Phone,
    who: &Party,
    id: &str,
    not_after: u64,
) -> Value {
    let (_, number) = claim_and_number(f, b, p, id).await;
    let pr = prove(f, p, identify(who, id, &p.key.did, &number).await).await;
    assert_eq!(pr.status, StatusCode::OK, "{}", pr.body);
    let digest = oob::context_digest(&pr.body).unwrap();
    let g = grant_until(
        who,
        id,
        "approve",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &digest,
        "assertionMethod",
        not_after,
        pr.body["payload"].get("signingScope").cloned(),
    )
    .await;
    let rs = respond(f, p, g).await;
    assert_eq!(rs.status, StatusCode::OK, "{}", rs.body);
    pr.body
}

fn cookie_value<'a>(r: &'a Reply, name: &str) -> Option<&'a str> {
    r.cookies.iter().find_map(|c| {
        c.split(';')
            .next()
            .and_then(|kv| kv.strip_prefix(&format!("{name}=")))
    })
}

/// Whether the console's access-token extractor admits `token` as its cookie
/// (`common::session_probe`).
async fn console_admits_cookie(f: &Fixture, token: &str) -> StatusCode {
    crate::common::session_probe::probe(
        &f.vtc,
        &[("cookie", format!("__Host-vtc_admin_session={token}"))],
    )
    .await
    .0
}

/// `auth/whoami/0.1` signed by `key`: the status and reply.
async fn signed_whoami(f: &Fixture, key: &Party) -> (StatusCode, Value) {
    let doc = crate::common::signed::signed_to(key, VTC_DID, WHOAMI_TASK, json!({})).await;
    let (status, _, reply) = crate::common::signed::post_for_cookies(&f.vtc, &doc).await;
    (status, reply)
}

async fn member_me_with_cookie(f: &Fixture, token: &str) -> StatusCode {
    let req = Request::builder()
        .uri("/v1/member/me")
        .header("cookie", format!("vtc_member_session={token}"))
        .body(Body::empty())
        .unwrap();
    f.vtc.router.clone().oneshot(req).await.unwrap().status()
}

fn browser(ip: &'static str) -> Browser {
    Browser {
        key: Party::new(),
        ip,
    }
}

fn phone(ip: &'static str) -> Phone {
    Phone {
        key: Party::new(),
        ip,
    }
}

#[tokio::test]
async fn an_admin_request_by_an_administrator_opens_a_console_session() {
    let f = fixture().await;
    let admin = Party::new();
    enrol_admin(&f.vtc, &admin.did, Some("Operator Olu")).await;
    let b = browser("198.51.100.60");
    let p = phone("198.51.100.60");

    let id = start_admin(&f, &b).await;
    assert_eq!(record(&f, &id).await.audience, oob::SessionAudience::Admin);

    // Step 1 says so, signed: the wallet can show "operator console".
    let (step1, number) = claim_and_number(&f, &b, &p, &id).await;
    assert_vtc_attested(&f, &step1);
    assert_eq!(step1["payload"]["ext"], admin_ext());
    assert_eq!(step1["payload"]["purpose"], "login", "purpose is unchanged");

    // Step 2 repeats it, so the grant's contextDigest covers it.
    let pr = prove(&f, &p, identify(&admin, &id, &p.key.did, &number).await).await;
    assert_eq!(pr.status, StatusCode::OK, "{}", pr.body);
    assert_vtc_attested(&f, &pr.body);
    assert_eq!(pr.body["payload"]["ext"], admin_ext());
    let digest = oob::context_digest(&pr.body).unwrap();
    let g = admin_grant(
        &admin,
        &id,
        "approve",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &digest,
        "assertionMethod",
    )
    .await;
    let rs = respond(&f, &p, g).await;
    assert_eq!(rs.status, StatusCode::OK, "{}", rs.body);

    let done = redeem(&f, &b, &id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let body = &done.body["payload"];
    assert_eq!(body["subject"], admin.did.as_str());
    assert_eq!(body["displayName"], "Operator Olu");
    assert_eq!(body["amr"], json!(["did", "oob", "uv"]));
    assert_eq!(
        body["ext"],
        admin_ext(),
        "the redeem says which session it is"
    );
    assert!(body.get("accessToken").is_none(), "no tokens in the body");

    // The console's cookie trio, as passkey login sets it — and nothing of
    // the portal's.
    let session = done
        .cookies
        .iter()
        .find(|c| c.starts_with("__Host-vtc_admin_session="))
        .expect("admin session cookie");
    for flag in ["Path=/;", "SameSite=Strict", "Secure", "HttpOnly"] {
        assert!(session.contains(flag), "{flag} in {session}");
    }
    assert!(cookie_value(&done, "__Host-csrf").is_some(), "csrf cookie");
    assert!(
        done.cookies
            .iter()
            .any(|c| c.starts_with(vti_common::auth::extractor::ADMIN_REFRESH_COOKIE)),
        "refresh cookie"
    );
    assert!(cookie_value(&done, "vtc_member_session").is_none());
    assert_eq!(record(&f, &id).await.state, OobState::Consumed);

    // It opens the console (audience `VTC`) and not the portal.
    let token = cookie_value(&done, "__Host-vtc_admin_session").unwrap();
    assert_eq!(console_admits_cookie(&f, token).await, StatusCode::OK);
    // `K_b` is bound to the session it redeemed: it signs `whoami` for it.
    let (status, who) = signed_whoami(&f, &b.key).await;
    assert_eq!(status, StatusCode::OK, "{who}");
    assert_eq!(who["payload"]["session"]["subject"], admin.did.as_str());
    assert_eq!(
        member_me_with_cookie(&f, token).await,
        StatusCode::UNAUTHORIZED
    );

    // The session row is a console session, in the console's keyspace.
    let sessions = vtc_service::auth::session::list_sessions(&f.vtc.state.sessions_ks)
        .await
        .unwrap();
    let s = sessions
        .iter()
        .find(|s| s.did == admin.did)
        .expect("console session row");
    assert_eq!(s.amr, vec!["did", "oob", "uv"]);
    assert_eq!(s.acr, "aal2");
}

/// VTI-OPS-035: a member who is not an administrator passes `prove` like any
/// member and is shown step 2. Only once they approve is the console told why
/// it is refused (`details.reason: notAdministrator`); the wallet's
/// `notAuthorized` stays generic, without `details`.
#[tokio::test]
async fn an_admin_request_approved_by_a_member_only_did_is_declined_with_no_session() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = browser("198.51.100.61");
    let p = phone("198.51.100.62");

    let id = start_admin(&f, &b).await;
    let (_, number) = claim_and_number(&f, &b, &p, &id).await;
    // Prove: nothing is decided yet — the member sees step 2 like any member.
    let pr = prove(&f, &p, identify(&member, &id, &p.key.did, &number).await).await;
    assert_eq!(pr.status, StatusCode::OK, "{}", pr.body);
    assert_eq!(pr.body["payload"]["identifiedAs"], member.did.as_str());
    assert_eq!(record(&f, &id).await.decline_reason, None);

    // They approve: now the console's gate refuses.
    let digest = oob::context_digest(&pr.body).unwrap();
    let g = admin_grant(
        &member,
        &id,
        "approve",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &digest,
        "assertionMethod",
    )
    .await;
    let rs = respond(&f, &p, g).await;
    assert_eq!(code(&rs), "auth/oob:notAuthorized", "{}", rs.body);
    assert!(rs.body["payload"].get("details").is_none(), "{}", rs.body);
    // The wallet is told no reason, in the message either.
    assert_eq!(
        rs.body["payload"]["message"],
        "this sign-in was not authorised"
    );
    // The request is spent.
    let rec = record(&f, &id).await;
    assert_eq!(rec.state, OobState::Declined);
    assert_eq!(rec.decline_reason.as_deref(), Some("notAdministrator"));

    // The console is told why, and gets no session of either kind.
    let r = redeem(&f, &b, &id).await;
    assert_eq!(code(&r), "auth/oob/redeem:declined", "{}", r.body);
    assert_eq!(r.body["payload"]["details"]["state"], "declined");
    assert_eq!(r.body["payload"]["details"]["reason"], "notAdministrator");
    assert_eq!(
        r.body["payload"]["message"],
        "This identity is not an administrator of this community."
    );
    assert!(r.cookies.is_empty(), "{:?}", r.cookies);
    let sessions = vtc_service::auth::session::list_sessions(&f.vtc.state.sessions_ks)
        .await
        .unwrap();
    assert!(sessions.iter().all(|s| s.did != member.did));
}

/// A member who is not an administrator and declines reveals nothing: the
/// console sees a plain decline, no reason (VTI-OPS-035).
#[tokio::test]
async fn an_admin_request_declined_by_a_member_only_did_tells_no_reason() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = browser("198.51.100.65");
    let p = phone("198.51.100.66");

    let id = start_admin(&f, &b).await;
    let (_, number) = claim_and_number(&f, &b, &p, &id).await;
    let pr = prove(&f, &p, identify(&member, &id, &p.key.did, &number).await).await;
    assert_eq!(pr.status, StatusCode::OK, "{}", pr.body);
    let digest = oob::context_digest(&pr.body).unwrap();
    let g = admin_grant(
        &member,
        &id,
        "decline",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &digest,
        "assertionMethod",
    )
    .await;
    let rs = respond(&f, &p, g).await;
    assert_eq!(rs.status, StatusCode::OK, "{}", rs.body);
    let rec = record(&f, &id).await;
    assert_eq!(rec.state, OobState::Declined);
    assert_eq!(rec.decline_reason, None);
    let r = redeem(&f, &b, &id).await;
    assert_eq!(code(&r), "auth/oob/redeem:declined", "{}", r.body);
    assert_eq!(r.body["payload"]["details"], json!({ "state": "declined" }));
    assert!(r.cookies.is_empty(), "{:?}", r.cookies);
}

#[tokio::test]
async fn an_administrator_removed_after_approving_is_declined_at_redeem() {
    let f = fixture().await;
    let admin = Party::new();
    enrol_admin(&f.vtc, &admin.did, None).await;
    let b = browser("198.51.100.63");
    let p = phone("198.51.100.64");
    let id = start_admin(&f, &b).await;
    approve(&f, &b, &p, &admin, &id).await;

    vtc_service::acl::delete_acl_entry(&f.vtc.state.acl_ks, &admin.did)
        .await
        .unwrap();
    let r = redeem(&f, &b, &id).await;
    assert_eq!(code(&r), "auth/oob/redeem:declined", "{}", r.body);
    assert_eq!(r.body["payload"]["details"]["reason"], "notAdministrator");
    assert!(r.cookies.is_empty());
    // Spent: it cannot be redeemed again once the entry is back.
    enrol_admin(&f.vtc, &admin.did, None).await;
    assert_eq!(record(&f, &id).await.state, OobState::Consumed);
    let again = redeem(&f, &b, &id).await;
    assert_eq!(code(&again), "auth/oob:alreadyDecided");
    assert!(again.cookies.is_empty());
}

#[tokio::test]
async fn a_member_request_by_an_administrator_gives_a_member_session_only() {
    let f = fixture().await;
    let both = Party::new();
    // An administrator who is also a member.
    enrol_admin(&f.vtc, &both.did, Some("Both")).await;
    store_member(&f.vtc.state.members_ks, &Member::fresh(&both.did))
        .await
        .unwrap();
    let b = browser("198.51.100.65");
    let p = phone("198.51.100.66");

    let r = start_with(&f, &b, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body["payload"].get("ext").is_none(),
        "unchanged for members"
    );
    let id = r.body["payload"]["requestId"].as_str().unwrap().to_string();
    let step2 = approve(&f, &b, &p, &both, &id).await;
    // A member sign-in's responses carry no extension, as before.
    assert!(step2["payload"].get("ext").is_none());

    let done = redeem(&f, &b, &id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(done.body["payload"].get("ext").is_none());
    let token = cookie_value(&done, "vtc_member_session").expect("member session");
    assert!(cookie_value(&done, "__Host-vtc_admin_session").is_none());
    assert!(
        cookie_value(&done, "__Host-csrf").is_none(),
        "the console's csrf is not set"
    );
    // The member token does not open the console (T19).
    assert_eq!(
        console_admits_cookie(&f, token).await,
        StatusCode::UNAUTHORIZED
    );
    // Nor does its `K_b`: a member session is no console session, so the key
    // bound to it speaks for nothing `whoami` answers.
    assert_eq!(signed_whoami(&f, &b.key).await.0, StatusCode::FORBIDDEN);
    let sessions = vtc_service::auth::session::list_sessions(&f.vtc.state.sessions_ks)
        .await
        .unwrap();
    assert!(
        sessions.iter().all(|s| s.did != both.did),
        "no console session"
    );

    // `"member"` named explicitly is the same.
    let r = start_with(
        &f,
        &browser("198.51.100.67"),
        Some(json!({ SESSION_EXT: { "audience": "member" } })),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let id = r.body["payload"]["requestId"].as_str().unwrap();
    assert_eq!(record(&f, id).await.audience, oob::SessionAudience::Member);
}

#[tokio::test]
async fn an_unknown_audience_is_refused_and_other_ext_members_are_ignored() {
    let f = fixture().await;
    let b = browser("198.51.100.68");
    for bad in [
        json!({ SESSION_EXT: { "audience": "superuser" } }),
        json!({ SESSION_EXT: "admin" }),
        json!({ SESSION_EXT: {} }),
    ] {
        let r = start_with(&f, &b, Some(bad.clone())).await;
        assert_eq!(code(&r), "malformedRequest", "{bad}: {}", r.body);
    }
    // Someone else's namespace is carried through unread.
    let r = start_with(
        &f,
        &b,
        Some(json!({ "com.example": { "audience": "admin" } })),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let id = r.body["payload"]["requestId"].as_str().unwrap();
    assert_eq!(record(&f, id).await.audience, oob::SessionAudience::Member);
}

#[tokio::test]
async fn the_audience_cannot_be_altered_after_the_claim() {
    let f = fixture().await;
    let admin = Party::new();
    enrol_admin(&f.vtc, &admin.did, None).await;
    store_member(&f.vtc.state.members_ks, &Member::fresh(&admin.did))
        .await
        .unwrap();

    // 1. A wallet's documents cannot ask for another audience: an `ext` on
    //    the claim or prove is not read.
    let b = browser("198.51.100.70");
    let p = phone("198.51.100.71");
    let r = start_with(&f, &b, None).await;
    let id = r.body["payload"]["requestId"].as_str().unwrap().to_string();
    let c = post(
        &f.vtc,
        &op(
            &p.key,
            "claim",
            json!({ "requestId": id, "ext": admin_ext() }),
            Some(&id),
        )
        .await,
        p.ip,
        None,
    )
    .await;
    assert_eq!(c.status, StatusCode::OK, "{}", c.body);
    assert!(c.body["payload"].get("ext").is_none());
    assert_eq!(record(&f, &id).await.audience, oob::SessionAudience::Member);

    // 2. A grant over a step 2 whose audience was changed is a grant for
    //    something the member was not shown: refused, and the request ends.
    let rr = redeem(&f, &b, &id).await;
    let number = rr.body["payload"]["details"]["matchNumber"]
        .as_str()
        .unwrap()
        .to_string();
    let pr = prove(&f, &p, identify(&admin, &id, &p.key.did, &number).await).await;
    assert_eq!(pr.status, StatusCode::OK, "{}", pr.body);
    let mut altered = pr.body.clone();
    altered["payload"]["ext"] = admin_ext();
    let g = admin_grant(
        &admin,
        &id,
        "approve",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &oob::context_digest(&altered).unwrap(),
        "assertionMethod",
    )
    .await;
    let rs = respond(&f, &p, g).await;
    assert_eq!(code(&rs), "auth/oob/respond:contextMismatch", "{}", rs.body);
    assert_eq!(record(&f, &id).await.state, OobState::Declined);

    // 3. A record altered after the approval issues nothing: the audience
    //    `redeem` acts on must be the one the member's grant covered.
    //    A member approval can't become a console session…
    let b = browser("198.51.100.72");
    let p = phone("198.51.100.73");
    let r = start_with(&f, &b, None).await;
    let id = r.body["payload"]["requestId"].as_str().unwrap().to_string();
    approve(&f, &b, &p, &admin, &id).await;
    oob::transition(&f.vtc.state.member_sessions_ks, &id, |r| {
        r.audience = oob::SessionAudience::Admin;
        Ok::<_, ()>(())
    })
    .await
    .unwrap();
    let done = redeem(&f, &b, &id).await;
    assert_eq!(code(&done), "auth/oob:notAuthorized", "{}", done.body);
    assert!(done.cookies.is_empty(), "{:?}", done.cookies);

    //    …nor a console approval a member session.
    let b = browser("198.51.100.74");
    let p = phone("198.51.100.75");
    let id = start_admin(&f, &b).await;
    approve(&f, &b, &p, &admin, &id).await;
    oob::transition(&f.vtc.state.member_sessions_ks, &id, |r| {
        r.audience = oob::SessionAudience::Member;
        Ok::<_, ()>(())
    })
    .await
    .unwrap();
    let done = redeem(&f, &b, &id).await;
    assert_eq!(code(&done), "auth/oob:notAuthorized", "{}", done.body);
    assert!(done.cookies.is_empty(), "{:?}", done.cookies);
    let sessions = vtc_service::auth::session::list_sessions(&f.vtc.state.sessions_ks)
        .await
        .unwrap();
    assert!(sessions.iter().all(|s| s.did != admin.did));
}

#[tokio::test]
async fn a_request_stored_before_the_audience_existed_loads_as_a_member_sign_in() {
    let f = fixture().await;
    // A row exactly as the previous release wrote it: no `audience`, no
    // `declineReason`.
    let id = oob::new_request_id();
    let old = json!({
        "requestId": id,
        "state": "pending",
        "startKey": Party::new().did,
        "startNetwork": "198.51.100.80",
        "purpose": "login",
        "mode": "scan",
        "origin": PORTAL,
        "matchNumberDelivered": false,
        "requester": {
            "location": "unknown",
            "browser": "Chrome",
            "os": "macOS",
            "createdAt": "2026-10-10T00:00:00Z"
        },
        "createdAt": now_epoch(),
        "claimDeadline": now_epoch() + 120
    });
    f.vtc
        .state
        .member_sessions_ks
        .insert(oob::record_key(&id), &old)
        .await
        .unwrap();
    let rec = record(&f, &id).await;
    assert_eq!(rec.audience, oob::SessionAudience::Member);
    assert_eq!(rec.decline_reason, None);
    // And a member row is still written without the new fields.
    let written = serde_json::to_value(&rec).unwrap();
    assert!(written.get("audience").is_none() && written.get("declineReason").is_none());

    // The old row is claimable, and its step 1 is the member one.
    let p = phone("198.51.100.81");
    let c = claim(&f, &p, &id).await;
    assert_eq!(c.status, StatusCode::OK, "{}", c.body);
    assert!(c.body["payload"].get("ext").is_none());
}

/// [`fixture`], with what a direct admission writes: the audit trail, the
/// revocation list and the default policies.
async fn fixture_for_admission() -> Fixture {
    oob::set_redeem_hold_for_tests(Duration::from_millis(300));
    let signer = LocalSigner::from_ed25519_seed(VTC_DID.into(), &SEED);
    let vtc = TestVtc::builder()
        .vtc_did(VTC_DID)
        .with_public_url(PORTAL)
        .with_audit(true)
        .with_credential_signer(std::sync::Arc::new(LocalSigner::from_ed25519_seed(
            VTC_DID.into(),
            &SEED,
        )))
        .build()
        .await;
    vtc_service::policy::default::install_defaults(
        &vtc.state.policies_ks,
        &vtc.state.active_policies_ks,
    )
    .await
    .unwrap();
    for purpose in [
        affinidi_status_list::StatusPurpose::Revocation,
        affinidi_status_list::StatusPurpose::Suspension,
    ] {
        vtc_service::status_list::ensure_initial(
            &vtc.state.status_lists_ks,
            purpose.clone(),
            format!("{PORTAL}/v1/status-lists/{purpose}"),
        )
        .await
        .unwrap();
    }
    Fixture { vtc, signer }
}

/// The bootstrap administrator — an Admin ACL entry, no member record — is no
/// active member, so its wallet sign-in to the member portal is declined.
/// Once its entry is made a membership (`vtc/members/make-membership/0.1`) the
/// same wallet signs in, with no change to the entry.
#[tokio::test]
async fn a_bootstrap_admin_made_a_member_signs_in_to_the_member_portal() {
    let f = fixture_for_admission().await;
    let founder = Party::new();
    enrol_admin(&f.vtc, &founder.did, Some("Founder")).await;

    // Before: not an active member.
    let b = browser("198.51.100.91");
    let p = phone("198.51.100.92");
    let id = start(&f, &b).await;
    let (_, number) = claim_and_number(&f, &b, &p, &id).await;
    let pr = prove(&f, &p, identify(&founder, &id, &p.key.did, &number).await).await;
    assert_eq!(code(&pr), "auth/oob:notAuthorized", "{}", pr.body);
    assert_eq!(record(&f, &id).await.state, OobState::Declined);

    // Make this a membership — the founder asks for its own.
    let doc = crate::common::signed::signed_to(
        &founder,
        VTC_DID,
        "https://trusttasks.org/spec/vtc/members/make-membership/0.1",
        json!({ "subject": founder.did }),
    )
    .await;
    let (status, reply) = crate::common::signed::post(&f.vtc, &doc).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(
        vtc_service::member_portal::active::active_member(&f.vtc.state, &founder.did)
            .await
            .unwrap()
            .is_some()
    );

    // After: the same wallet signs in.
    let b = browser("198.51.100.93");
    let p = phone("198.51.100.94");
    let id = start(&f, &b).await;
    approve(&f, &b, &p, &founder, &id).await;
    let done = redeem(&f, &b, &id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(done.body["payload"]["subject"], founder.did.as_str());
    assert_eq!(done.body["payload"]["displayName"], "Founder");
    assert!(
        done.cookies
            .iter()
            .any(|c| c.starts_with("vtc_member_session=")),
        "{:?}",
        done.cookies
    );
}

// ─── The grant's `sessionEndsAt` bounds the whole session ─────────────
//
// A wallet sign-in's grant carries `sessionEndsAt`, the latest moment the member
// approved the session for. Refresh rotation must stay inside it — not only
// the first window — and be refused once it has passed, for both audiences.

const REFRESH_TASK: &str = "https://trusttasks.org/spec/auth/refresh/0.2";

/// `Max-Age` of the named cookie among `cookies`.
fn max_age(cookies: &[String], name: &str) -> u64 {
    let c = cookies
        .iter()
        .find(|c| c.starts_with(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name} cookie in {cookies:?}"));
    c.split(';')
        .find_map(|kv| kv.trim().strip_prefix("Max-Age="))
        .unwrap_or_else(|| panic!("no Max-Age on {c}"))
        .parse()
        .unwrap()
}

fn cookie_in<'a>(cookies: &'a [String], name: &str) -> Option<&'a str> {
    cookies.iter().find_map(|c| {
        c.split(';')
            .next()
            .and_then(|kv| kv.strip_prefix(&format!("{name}=")))
    })
}

/// Sign a member in by wallet with a grant ending at `not_after`; the
/// redeem reply.
async fn member_signed_in_until(f: &Fixture, ip: &'static str, not_after: u64) -> (Party, Reply) {
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = browser(ip);
    let p = phone(ip);
    let id = start(f, &b).await;
    approve_until(f, &b, &p, &member, &id, not_after).await;
    let done = redeem(f, &b, &id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    (member, done)
}

/// Sign an administrator in to the console by wallet with a grant ending at
/// `not_after`; the redeem reply.
async fn admin_signed_in_until(f: &Fixture, ip: &'static str, not_after: u64) -> (Party, Reply) {
    let admin = Party::new();
    enrol_admin(&f.vtc, &admin.did, None).await;
    let b = browser(ip);
    let p = phone(ip);
    let id = start_admin(f, &b).await;
    approve_until(f, &b, &p, &admin, &id, not_after).await;
    let done = redeem(f, &b, &id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    (admin, done)
}

struct Renewed {
    status: StatusCode,
    body: Value,
    cookies: Vec<String>,
}

async fn send_renewal(f: &Fixture, req: Request<Body>) -> Renewed {
    let res = f.vtc.router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let cookies = res
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    Renewed {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        cookies,
    }
}

/// The portal's cookie renewal, `POST /v1/member/auth/refresh`.
async fn member_refresh(f: &Fixture, refresh: &str) -> Renewed {
    let req = Request::builder()
        .method("POST")
        .uri("/v1/member/auth/refresh")
        .header(
            "cookie",
            format!("vtc_member_refresh={refresh}; vtc_member_csrf=tok"),
        )
        .header("x-csrf-token", "tok")
        .body(Body::empty())
        .unwrap();
    send_renewal(f, req).await
}

/// The console's cookie renewal, `POST /v1/auth/refresh`.
async fn admin_refresh(f: &Fixture, refresh: &str) -> Renewed {
    let req = Request::builder()
        .method("POST")
        .uri("/v1/auth/refresh")
        .header(
            "cookie",
            format!(
                "{}={refresh}; csrf=tok",
                vti_common::auth::extractor::ADMIN_REFRESH_COOKIE
            ),
        )
        .header("x-csrf-token", "tok")
        .header("trust-task", REFRESH_TASK)
        .body(Body::empty())
        .unwrap();
    send_renewal(f, req).await
}

async fn session_row(
    ks: &vtc_service::store::KeyspaceHandle,
    did: &str,
) -> vtc_service::auth::session::Session {
    vtc_service::auth::session::list_sessions(ks)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.did == did)
        .expect("session row")
}

/// Move a session's absolute end into the past, as the clock would — the
/// suite has no clock to advance, so the record is aged instead (as `age`
/// does for a request).
async fn end_session(ks: &vtc_service::store::KeyspaceHandle, did: &str) {
    let mut s = session_row(ks, did).await;
    s.not_after = Some(now_epoch() - 1);
    vtc_service::auth::session::update_session(ks, &s)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_member_session_is_bounded_by_the_grants_not_after_across_refreshes() {
    let f = fixture().await;
    let not_after = now_epoch() + 600;
    let (member, done) = member_signed_in_until(&f, "198.51.100.110", not_after).await;

    // Redeem reports the session's true end, and that is what is stored.
    assert_eq!(epoch(&done.body["payload"]["sessionEndsAt"]), not_after);
    let row = session_row(&f.vtc.state.member_sessions_ks, &member.did).await;
    assert_eq!(row.not_after, Some(not_after));
    assert!(row.refresh_expires_at.unwrap() <= not_after);

    // Refresh after refresh: every new expiry — the stored refresh deadline,
    // the access token's, and each cookie — stays inside the grant.
    let mut refresh = cookie_in(&done.cookies, "vtc_member_refresh")
        .expect("refresh cookie")
        .to_string();
    for _ in 0..3 {
        // Read before the request: a cookie's Max-Age counts from the server's
        // clock, which is never earlier than this, whereas a reading taken after
        // the response can be a second later and overstate the cookie's end.
        let before = now_epoch();
        let r = member_refresh(&f, &refresh).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(r.body["expiresAt"].as_u64().unwrap() <= not_after);
        for name in [
            "vtc_member_session",
            "vtc_member_refresh",
            "__Host-vtc_member_csrf",
        ] {
            assert!(
                before + max_age(&r.cookies, name) <= not_after,
                "{name} outlives the grant: {:?}",
                r.cookies
            );
        }
        let row = session_row(&f.vtc.state.member_sessions_ks, &member.did).await;
        assert_eq!(row.not_after, Some(not_after), "the end never moves");
        assert!(
            row.refresh_expires_at.unwrap() <= not_after,
            "refresh extended the session past sessionEndsAt"
        );
        refresh = cookie_in(&r.cookies, "vtc_member_refresh")
            .unwrap()
            .to_string();
    }
}

#[tokio::test]
async fn a_member_refresh_near_the_end_is_clamped_to_it() {
    let f = fixture().await;
    // Nearer than both the access and the refresh TTL. Clock readings are taken
    // before each request: a Max-Age counts from the server's clock, never earlier.
    let start = now_epoch();
    let not_after = start + 30;
    let (member, done) = member_signed_in_until(&f, "198.51.100.111", not_after).await;
    assert_eq!(epoch(&done.body["payload"]["sessionEndsAt"]), not_after);
    assert!(start + max_age(&done.cookies, "vtc_member_session") <= not_after);

    let refresh = cookie_in(&done.cookies, "vtc_member_refresh").unwrap();
    let before = now_epoch();
    let r = member_refresh(&f, refresh).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["expiresAt"].as_u64().unwrap() <= not_after);
    assert!(max_age(&r.cookies, "vtc_member_session") <= 30);
    assert!(before + max_age(&r.cookies, "vtc_member_refresh") <= not_after);

    // The access token's own `exp` is clamped too, not just its cookie.
    let token = cookie_in(&r.cookies, "vtc_member_session").unwrap();
    let claims = vtc_service::member_portal::member_jwt_keys(&f.vtc.state)
        .unwrap()
        .decode(token)
        .expect("the renewed token is valid");
    assert!(claims.exp <= not_after, "exp {} > {not_after}", claims.exp);
    let row = session_row(&f.vtc.state.member_sessions_ks, &member.did).await;
    assert!(row.refresh_expires_at.unwrap() <= not_after);
}

#[tokio::test]
async fn a_member_refresh_after_the_end_is_refused() {
    let f = fixture().await;
    let (member, done) = member_signed_in_until(&f, "198.51.100.112", now_epoch() + 600).await;
    let refresh = cookie_in(&done.cookies, "vtc_member_refresh").unwrap();

    end_session(&f.vtc.state.member_sessions_ks, &member.did).await;

    let r = member_refresh(&f, refresh).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert!(
        cookie_in(&r.cookies, "vtc_member_session").is_none(),
        "no new session: {:?}",
        r.cookies
    );
}

#[tokio::test]
async fn a_console_session_is_bounded_by_the_grants_not_after() {
    let f = fixture().await;
    // Clock readings are taken before each request: a Max-Age counts from the
    // server's clock, which is never earlier.
    let start = now_epoch();
    let not_after = start + 600;
    let (admin, done) = admin_signed_in_until(&f, "198.51.100.113", not_after).await;
    let refresh_cookie = vti_common::auth::extractor::ADMIN_REFRESH_COOKIE;

    // Redeem reports the true end; the console row and every cookie keep it.
    assert_eq!(epoch(&done.body["payload"]["sessionEndsAt"]), not_after);
    let row = session_row(&f.vtc.state.sessions_ks, &admin.did).await;
    assert_eq!(row.not_after, Some(not_after));
    assert!(start + max_age(&done.cookies, refresh_cookie) <= not_after);

    let mut refresh = cookie_in(&done.cookies, refresh_cookie)
        .unwrap()
        .to_string();
    for _ in 0..2 {
        let before = now_epoch();
        let r = admin_refresh(&f, &refresh).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        for name in ["__Host-vtc_admin_session", refresh_cookie, "__Host-csrf"] {
            assert!(
                before + max_age(&r.cookies, name) <= not_after,
                "{name} outlives the grant: {:?}",
                r.cookies
            );
        }
        assert!(before + r.body["tokens"]["refreshExpiresIn"].as_u64().unwrap() <= not_after);
        let row = session_row(&f.vtc.state.sessions_ks, &admin.did).await;
        assert_eq!(row.not_after, Some(not_after));
        assert!(row.refresh_expires_at.unwrap() <= not_after);
        refresh = cookie_in(&r.cookies, refresh_cookie).unwrap().to_string();
    }

    // Past the end the console must sign in again.
    end_session(&f.vtc.state.sessions_ks, &admin.did).await;
    let r = admin_refresh(&f, &refresh).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert!(cookie_in(&r.cookies, "__Host-vtc_admin_session").is_none());
}

#[tokio::test]
async fn a_console_refresh_near_the_end_is_clamped_to_it() {
    let f = fixture().await;
    let not_after = now_epoch() + 30;
    let (_, done) = admin_signed_in_until(&f, "198.51.100.114", not_after).await;
    assert_eq!(epoch(&done.body["payload"]["sessionEndsAt"]), not_after);

    let refresh = cookie_in(
        &done.cookies,
        vti_common::auth::extractor::ADMIN_REFRESH_COOKIE,
    )
    .unwrap();
    let r = admin_refresh(&f, refresh).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["tokens"]["expiresIn"].as_u64().unwrap() <= 30);
    assert!(r.body["tokens"]["refreshExpiresIn"].as_u64().unwrap() <= 30);
    assert!(max_age(&r.cookies, "__Host-vtc_admin_session") <= 30);
}

/// A member session stored before sessions had an absolute end has no
/// `not_after` member. It still loads and refreshes, sliding as it always
/// did.
#[tokio::test]
async fn a_session_stored_before_not_after_existed_still_refreshes() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let ks = &f.vtc.state.member_sessions_ks;
    let now = now_epoch();
    let old = json!({
        "session_id": "pre-not-after",
        "did": member.did,
        "challenge": "",
        "state": "Authenticated",
        "created_at": now,
        "last_seen": now,
        "refresh_token": "old-refresh",
        "refresh_expires_at": now + 3600,
        "tee_attested": false,
        "amr": ["did", "oob", "uv"],
        "acr": "aal2",
        "token_id": "old-jti"
    });
    ks.insert("session:pre-not-after", &old).await.unwrap();
    vtc_service::auth::session::store_refresh_index(ks, "old-refresh", "pre-not-after")
        .await
        .unwrap();

    let row = session_row(ks, &member.did).await;
    assert_eq!(row.not_after, None, "an old row loads as unbounded");

    let r = member_refresh(&f, "old-refresh").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let row = session_row(ks, &member.did).await;
    assert_eq!(row.not_after, None);
    let ttl = f.vtc.state.config.read().await.auth.refresh_token_expiry;
    assert!(
        row.refresh_expires_at.unwrap() >= now + ttl,
        "an unbounded session keeps sliding by the full TTL"
    );
}

// ── Delegated signing (auth/oob/grant/0.3 `signingScope`) ────────────────────

const DIRECTORY: &str = "https://trusttasks.org/spec/vtc/directory";

/// Sign in, approving the scope step 2 offers (or `scope` instead),
/// and return the browser, the member and the redeem reply.
async fn sign_in_delegating(f: &Fixture, scope: Option<Value>) -> (Browser, Party, Reply, Reply) {
    vtc_service::policy::default::install_defaults(
        &f.vtc.state.policies_ks,
        &f.vtc.state.active_policies_ks,
    )
    .await
    .unwrap();
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, Some("Alice")).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.8",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.8",
    };
    let id = start(f, &b).await;
    let (_, number) = claim_and_number(f, &b, &p, &id).await;
    let identify = identify(&member, &id, &p.key.did, &number).await;
    let pr = post(
        &f.vtc,
        &doc(
            &p.key,
            &t("prove"),
            json!({ "identify": identify }),
            None,
            "authentication",
        )
        .await,
        p.ip,
        None,
    )
    .await;
    assert_eq!(pr.status, StatusCode::OK, "{}", pr.body);
    assert_vtc_attested(f, &pr.body);
    assert_eq!(pr.body["type"], format!("{}#response", t("prove")));
    assert_eq!(pr.body["payload"]["signingScope"], portal_scope());
    let digest = oob::context_digest(&pr.body).unwrap();
    let scope = scope.unwrap_or_else(|| pr.body["payload"]["signingScope"].clone());
    let grant = doc(
        &member,
        &t("grant"),
        json!({
            "requestId": id,
            "decision": "approve",
            "sessionKey": b.key.did,
            "approverKey": p.key.did,
            "origin": PORTAL,
            "contextDigest": digest,
            "sessionEndsAt": at(now_epoch() + 3600),
            "signingScope": scope,
        }),
        None,
        "assertionMethod",
    )
    .await;
    let rs = post(
        &f.vtc,
        &doc(
            &p.key,
            &t("respond"),
            json!({ "grant": grant }),
            None,
            "authentication",
        )
        .await,
        p.ip,
        None,
    )
    .await;
    let done = if rs.status == StatusCode::OK {
        redeem(f, &b, &id).await
    } else {
        Reply {
            status: rs.status,
            body: Value::Null,
            cookies: vec![],
            cache_control: None,
        }
    };
    (b, member, rs, done)
}

/// A document `K_b` signs, as the portal sends one.
async fn as_portal(f: &Fixture, b: &Browser, type_uri: &str, payload: Value) -> Reply {
    post(
        &f.vtc,
        &doc(&b.key, type_uri, payload, None, "authentication").await,
        b.ip,
        Some(PORTAL),
    )
    .await
}

/// auth/oob/grant/0.3 consumer item 4: once the member approves a grant
/// carrying `signingScope`, `K_b` signs directory documents as the member for
/// that session — and nothing outside the scope, and never a value made
/// public (item 6, `card/update`'s producer rule).
#[tokio::test]
async fn a_scoped_grant_lets_the_portal_key_sign_directory_documents_as_the_member() {
    let f = fixture().await;
    let (b, member, rs, done) = sign_in_delegating(&f, None).await;
    assert_eq!(rs.body["payload"]["status"], "approved", "{}", rs.body);
    assert_vtc_attested(&f, &rs.body);
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    let shown = as_portal(&f, &b, &format!("{DIRECTORY}/card/show/0.1"), json!({})).await;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.body);
    let entry = shown.body["payload"]["card"]["entryId"]
        .as_str()
        .unwrap()
        .to_string();

    let up = as_portal(
        &f,
        &b,
        &format!("{DIRECTORY}/card/update/0.1"),
        json!({ "values": { "displayName": "Alice" }, "visibility": { "displayName": "members" } }),
    )
    .await;
    assert_eq!(up.status, StatusCode::OK, "{}", up.body);
    // The card is the member's, keyed to their entry.
    let card = vtc_service::directory::cards::by_did(f.vtc.state.directory.ks(), &member.did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(card.entry_id, entry);
    assert_eq!(card.values["displayName"], "Alice");

    // Making a value public needs the membership DID itself.
    let public = as_portal(
        &f,
        &b,
        &format!("{DIRECTORY}/card/update/0.1"),
        json!({ "visibility": { "displayName": "public" } }),
    )
    .await;
    assert_eq!(code(&public), "permissionDenied", "{}", public.body);

    // Outside the scope the key is nobody.
    let profile = as_portal(
        &f,
        &b,
        "https://trusttasks.org/spec/vtc/community/profile/show/0.1",
        json!({}),
    )
    .await;
    assert_eq!(code(&profile), "permissionDenied", "{}", profile.body);
}

/// The portal names a room's authors with `vtc/directory/query/0.1`, signed by
/// `K_b`: it is a directory read like the others, so the delegated key reads as
/// its member — here, the member's own card by their DID. Before, it went
/// through `member_signer`, which knows only ACL entries, and every author was
/// refused (`permissionDenied`) and shown as a DID.
#[tokio::test]
async fn the_portal_key_looks_up_a_member_by_did_as_its_member() {
    let f = fixture().await;
    let (b, member, _, done) = sign_in_delegating(&f, None).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let up = as_portal(
        &f,
        &b,
        &format!("{DIRECTORY}/card/update/0.1"),
        json!({ "values": { "displayName": "Alice" }, "visibility": { "displayName": "members" } }),
    )
    .await;
    assert_eq!(up.status, StatusCode::OK, "{}", up.body);

    let got = as_portal(
        &f,
        &b,
        &format!("{DIRECTORY}/query/0.1"),
        json!({ "subject": member.did }),
    )
    .await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.body);
    assert_eq!(got.body["payload"]["subject"], member.did.as_str());
    assert_eq!(got.body["payload"]["fields"]["displayName"], "Alice");

    // At 0.2 the same key gets the member's entry: the one their card is keyed
    // by, which the portal reads a picture and opens the card with.
    let shown = as_portal(&f, &b, &format!("{DIRECTORY}/card/show/0.1"), json!({})).await;
    let entry = shown.body["payload"]["card"]["entryId"].clone();
    assert!(entry.is_string(), "{}", shown.body);
    let v2 = as_portal(
        &f,
        &b,
        &format!("{DIRECTORY}/query/0.2"),
        json!({ "subject": member.did }),
    )
    .await;
    assert_eq!(v2.status, StatusCode::OK, "{}", v2.body);
    assert_eq!(v2.body["payload"]["entryId"], entry, "{}", v2.body);
    assert_eq!(v2.body["payload"]["fields"]["displayName"], "Alice");
}

/// A member browsing the portal's directory signs every read with `K_b`. Those
/// are charged to the member's own signer bucket (a burst of 60), not the
/// address's anonymous burst of 10 — which refused a member within a few clicks.
#[tokio::test]
async fn a_portal_key_browsing_the_directory_is_charged_to_its_member_not_the_anonymous_burst() {
    let f = fixture().await;
    let (b, _member, _rs, done) = sign_in_delegating(&f, None).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    for i in 0..30 {
        let shown = as_portal(&f, &b, &format!("{DIRECTORY}/card/show/0.1"), json!({})).await;
        assert_ne!(
            shown.status,
            StatusCode::TOO_MANY_REQUESTS,
            "read {i} was rate limited within the member's own burst: {}",
            shown.body
        );
    }
}

/// Outside what the member delegated, the same key is a stranger: it pays the
/// anonymous governor and is refused at its burst.
#[tokio::test]
async fn a_portal_key_outside_its_scope_still_pays_the_anonymous_burst() {
    let f = fixture().await;
    let (b, _member, _rs, done) = sign_in_delegating(&f, None).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    let mut refused = false;
    for _ in 0..30 {
        let r = as_portal(
            &f,
            &b,
            "https://trusttasks.org/spec/vtc/community/profile/show/0.1",
            json!({}),
        )
        .await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            refused = true;
            break;
        }
    }
    assert!(refused, "a key nobody delegated this to was never limited");
}

/// A delegated portal key stands in for its member at the size gate: a
/// picture the portal uploads (`vtc/directory/images/upload`, declared up to
/// 360 KiB) is measured against that task's limit, not the 64 KiB a stranger
/// gets. Before this the portal could upload no photograph at all.
#[tokio::test]
async fn the_portal_key_uploads_a_picture_larger_than_the_default_document_limit() {
    use base64::Engine as _;
    let f = fixture().await;
    let (b, _member, _, done) = sign_in_delegating(&f, None).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    // Noise does not compress: about 190 KB of PNG, under the 256 KiB a
    // picture may be.
    let mut seed = 0x1234_5678u32;
    let img = image::RgbaImage::from_fn(220, 220, |_, _| {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        image::Rgba(seed.to_le_bytes())
    });
    let mut png = Vec::new();
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    assert!(
        png.len() > 128 * 1024 && png.len() <= 262_144,
        "{}",
        png.len()
    );
    let payload = json!({
        "mediaType": "image/png",
        "data": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&png),
    });

    let up = as_portal(
        &f,
        &b,
        &format!("{DIRECTORY}/images/upload/0.1"),
        payload.clone(),
    )
    .await;
    assert_eq!(up.status, StatusCode::OK, "{}", up.body);
    assert!(
        up.body["payload"]["image"]["sha256"].is_string(),
        "{}",
        up.body
    );

    // The same document from a key nobody delegated anything to meets the
    // default limit.
    let stranger = Browser {
        key: Party::new(),
        ip: "198.51.100.9",
    };
    let refused = as_portal(
        &f,
        &stranger,
        &format!("{DIRECTORY}/images/upload/0.1"),
        payload,
    )
    .await;
    assert_eq!(code(&refused), "malformedRequest", "{}", refused.body);
    assert_eq!(refused.body["payload"]["details"]["maxBytes"], 65536);
}

const GIT_NS: &str = "https://trusttasks.org/spec/git-ns";

/// The portal's Repos page: `K_b` reads the member's own `git-ns/view/0.7` and
/// where a link they began stands, as the member — and nothing that changes a
/// right or an account binding, whatever the scope names (grant 0.2 consumer
/// item 6). Those are the member's own signature, through their wallet.
#[tokio::test]
async fn the_portal_key_reads_the_members_repos_and_never_changes_them() {
    let f = fixture().await;
    let (b, member, _, done) = sign_in_delegating(&f, None).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    let admin = Party::new();
    enrol_as(&f.vtc, &admin.did, None, VtcRole::Admin).await;
    for (task, payload) in [
        (
            "namespace/bind/0.2",
            json!({ "forge": "github.com", "owner": "acme", "mode": "manual" }),
        ),
        (
            "right/grant/0.4",
            json!({
                "subject": member.did,
                "right": "git.commit.sign",
                "resource": "github.com/acme",
            }),
        ),
    ] {
        let r = post(
            &f.vtc,
            &doc(
                &admin,
                &format!("{GIT_NS}/{task}"),
                payload,
                None,
                "authentication",
            )
            .await,
            "198.51.100.20",
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{task}: {}", r.body);
    }

    let view = as_portal(&f, &b, &format!("{GIT_NS}/view/0.7"), json!({})).await;
    assert_eq!(view.status, StatusCode::OK, "{}", view.body);
    let p = &view.body["payload"];
    assert_eq!(p["namespaces"][0]["owner"], "acme", "{p}");
    let rights = p["rights"].as_array().unwrap();
    assert_eq!(rights.len(), 1, "{p}");
    assert_eq!(rights[0]["subject"], member.did);
    assert_eq!(rights[0]["right"], "git.commit.sign");
    assert_eq!(p["accounts"], json!([]));

    // A link the member never began is unknown to them, read as the member.
    let status = as_portal(
        &f,
        &b,
        &format!("{GIT_NS}/account/link-status/0.1"),
        json!({ "linkId": "lnk_nothing" }),
    )
    .await;
    assert_ne!(code(&status), "permissionDenied", "{}", status.body);
    assert_ne!(status.status, StatusCode::OK, "{}", status.body);

    // Linking, unlinking and granting are outside the scope: the key is nobody.
    for (task, payload) in [
        ("account/link/0.1", json!({ "forge": "github.com" })),
        ("account/unlink/0.1", json!({ "forge": "github.com" })),
        (
            "right/grant/0.4",
            json!({
                "subject": member.did,
                "right": "git.repo.create",
                "resource": "github.com/acme",
            }),
        ),
    ] {
        let r = as_portal(&f, &b, &format!("{GIT_NS}/{task}"), payload).await;
        assert_ne!(r.status, StatusCode::OK, "{task}: {}", r.body);
    }
    let again = as_portal(&f, &b, &format!("{GIT_NS}/view/0.7"), json!({})).await;
    assert_eq!(
        again.body["payload"]["rights"].as_array().map(Vec::len),
        Some(1),
        "a portal key changed a right: {}",
        again.body
    );

    // Signed out, the key reads nothing.
    for s in vti_common::auth::session::list_sessions(&f.vtc.state.member_sessions_ks)
        .await
        .unwrap()
        .iter()
        .filter(|s| s.did == member.did)
    {
        vti_common::auth::session::delete_session(&f.vtc.state.member_sessions_ks, &s.session_id)
            .await
            .unwrap();
    }
    let gone = as_portal(&f, &b, &format!("{GIT_NS}/view/0.7"), json!({})).await;
    assert_eq!(code(&gone), "permissionDenied", "{}", gone.body);
}

async fn audit_events(f: &Fixture) -> Vec<vtc_audit::AuditEvent> {
    f.vtc
        .state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<vtc_audit::AuditEnvelope>(&v).ok())
        .map(|env| env.event)
        .collect()
}

/// Item 7: every document the portal key signs that is accepted as the
/// member's is audited against the member, naming the key and the grant —
/// once per document, whichever family it is (directory, groups, git-ns), and
/// never for a document the key could not sign.
#[tokio::test]
async fn every_document_the_portal_key_signs_is_audited_with_its_grant() {
    use vtc_audit::AuditEvent;
    let f = fixture().await;
    let (b, member, _, done) = sign_in_delegating(&f, None).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    let card = as_portal(&f, &b, &format!("{DIRECTORY}/card/show/0.1"), json!({})).await;
    assert_eq!(card.status, StatusCode::OK, "{}", card.body);
    let groups = as_portal(
        &f,
        &b,
        "https://trusttasks.org/spec/vtc/groups/list/0.2",
        json!({ "limit": 10 }),
    )
    .await;
    assert_eq!(groups.status, StatusCode::OK, "{}", groups.body);
    let view = as_portal(&f, &b, &format!("{GIT_NS}/view/0.7"), json!({})).await;
    assert_eq!(view.status, StatusCode::OK, "{}", view.body);
    // Outside the scope: the key is nobody, and nothing is accepted.
    let refused = as_portal(
        &f,
        &b,
        "https://trusttasks.org/spec/vtc/community/profile/show/0.1",
        json!({}),
    )
    .await;
    assert_eq!(code(&refused), "permissionDenied", "{}", refused.body);

    let events = audit_events(&f).await;
    let grant_id = events
        .iter()
        .find_map(|e| match e {
            AuditEvent::MemberWalletSignIn(d) if d.stage == "approved" => d
                .grant
                .as_ref()
                .and_then(|g| g["id"].as_str())
                .map(str::to_string),
            _ => None,
        })
        .expect("the approval is audited with its grant");
    let used: Vec<_> = events
        .into_iter()
        .filter_map(|e| match e {
            AuditEvent::MemberPortalKeyUsed(d) => Some(d),
            _ => None,
        })
        .collect();
    let mut types: Vec<&str> = used.iter().map(|d| d.task_type.as_str()).collect();
    types.sort_unstable();
    assert_eq!(
        types,
        [
            "https://trusttasks.org/spec/git-ns/view/0.7",
            "https://trusttasks.org/spec/vtc/directory/card/show/0.1",
            "https://trusttasks.org/spec/vtc/groups/list/0.2",
        ],
        "one row per accepted document, none for the refused one"
    );
    for d in &used {
        assert_eq!(d.member, member.did);
        assert_eq!(d.start_key_did, b.key.did);
        assert_eq!(d.grant_id.as_deref(), Some(grant_id.as_str()));
        assert!(!d.document_id.is_empty());
    }
}

/// Item 3: the grant's scope must be the one step 2 offered.
#[tokio::test]
async fn a_grant_widening_the_offered_scope_is_refused() {
    let f = fixture().await;
    let (_, _, rs, _) = sign_in_delegating(
        &f,
        Some(json!([
            "vtc/directory",
            "vtc/groups",
            "vtc/boards",
            "vtc/badges",
            "vtc/events",
            "git-ns/view",
            "git-ns/account/link-status",
            "vtc/rooms"
        ])),
    )
    .await;
    assert_eq!(
        rs.body["payload"]["code"], "auth/oob/respond:contextMismatch",
        "{}",
        rs.body
    );
}

/// Item 4.2: the delegation lives exactly as long as the session.
#[tokio::test]
async fn ending_the_session_disarms_the_portal_key() {
    let f = fixture().await;
    let (b, member, _, done) = sign_in_delegating(&f, None).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let sessions = vti_common::auth::session::list_sessions(&f.vtc.state.member_sessions_ks)
        .await
        .unwrap();
    for s in sessions.iter().filter(|s| s.did == member.did) {
        vti_common::auth::session::delete_session(&f.vtc.state.member_sessions_ks, &s.session_id)
            .await
            .unwrap();
    }
    let shown = as_portal(&f, &b, &format!("{DIRECTORY}/card/show/0.1"), json!({})).await;
    assert_eq!(
        code(&shown),
        "vtc/directory/card/show:notMember",
        "{}",
        shown.body
    );
}

// ── The operational exchange (claim 0.4, prove 0.6, respond 0.4) ────────────
//
// What a community at key assurance level 2 answers (VTI-KEY-087,
// trust-tasks-tf #1595): step 1, step 2 and every reply signed with a key it
// lists under `authentication`, for `authentication`, addressed to the lock
// key. At level 1 it is served beside the attested exchange.

/// The operational exchange's version of each wallet task; the starter's are
/// the attested exchange's ([`t`]).
fn t2(task: &str) -> String {
    let version = match task {
        "claim" | "respond" | "grant" => "0.4",
        "prove" => "0.6",
        "identify" => "0.2",
        _ => return t(task),
    };
    format!("{BASE}/{task}/{version}")
}

const OP_SEED: [u8; 32] = [43; 32];

/// A community at key assurance level 2: the service holds only its
/// `operational` key (`#operational-0`), and its `attestation` key is its
/// VTA's. Returns the fixture and the operational key's public bytes.
async fn level_2_fixture() -> (Fixture, Vec<u8>) {
    oob::set_redeem_hold_for_tests(Duration::from_millis(300));
    let operational = || {
        LocalSigner::from_ed25519_seed_as(
            VTC_DID.into(),
            &format!("{VTC_DID}#operational-0"),
            &OP_SEED,
        )
    };
    let vtc = TestVtc::builder()
        .vtc_did(VTC_DID)
        .with_public_url(PORTAL)
        .with_audit(true)
        .with_credential_signer(std::sync::Arc::new(operational()))
        .with_issuance(vtc_service::credentials::IssuanceContext::fixed(
            vta_sdk::key_assurance::KeyAssuranceLevel::RoleSeparated,
        ))
        .build()
        .await;
    let signer = operational();
    let public = signer.public_bytes().to_vec();
    (Fixture { vtc, signer }, public)
}

/// `doc` is the community's reply to `answers` from the lock key `k_a`,
/// signed for `authentication` by the key whose public bytes are `key`
/// under `method` (VTI-KEY-087, VTI-KEY-088: `recipient` the lock key,
/// `threadId` the request's `id`).
fn assert_operational_reply(doc: &Value, key: &[u8], method: &str, k_a: &str, answers: &Value) {
    let proof: DataIntegrityProof = serde_json::from_value(doc["proof"].clone()).unwrap();
    assert_eq!(proof.proof_purpose, "authentication", "{doc}");
    assert_eq!(proof.verification_method, method, "{doc}");
    assert_eq!(doc["issuer"], VTC_DID, "{doc}");
    assert_eq!(doc["recipient"], k_a, "{doc}");
    assert_eq!(doc["threadId"], answers["id"], "{doc}");
    let mut unsigned = doc.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    proof
        .verify_with_public_key(&unsigned, key, VerifyOptions::new())
        .expect("the community's authentication key signed it");
}

/// The whole operational exchange, end to end: a member session for `K_b`,
/// every reply checked with `assert_reply(reply, request)`.
async fn sign_in_operationally(
    f: &Fixture,
    ip: &'static str,
    assert_reply: impl Fn(&Value, &Party, &Value),
) {
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, Some("Alice")).await;
    let b = Browser {
        key: Party::new(),
        ip,
    };
    let p = Phone {
        key: Party::new(),
        ip,
    };
    let id = start(f, &b).await;

    let claim = doc(
        &p.key,
        &t2("claim"),
        json!({ "requestId": id }),
        Some(&id),
        "authentication",
    )
    .await;
    let c = post(&f.vtc, &claim, p.ip, None).await;
    assert_eq!(c.status, StatusCode::OK, "{}", c.body);
    assert_eq!(c.body["type"], format!("{}#response", t2("claim")));
    assert_reply(&c.body, &p.key, &claim);
    assert_eq!(c.body["payload"]["purpose"], "login");
    let r = redeem(f, &b, &id).await;
    let number = r.body["payload"]["details"]["matchNumber"]
        .as_str()
        .expect("number once claimed")
        .to_string();
    assert_eq!(number.len(), 2, "login keeps two digits");

    let identify = doc(
        &member,
        &t2("identify"),
        json!({ "requestId": id, "approverKey": p.key.did, "enteredNumber": number }),
        None,
        "authentication",
    )
    .await;
    let prove = doc(
        &p.key,
        &t2("prove"),
        json!({ "identify": identify }),
        None,
        "authentication",
    )
    .await;
    let pr = post(&f.vtc, &prove, p.ip, None).await;
    assert_eq!(pr.status, StatusCode::OK, "{}", pr.body);
    assert_eq!(pr.body["type"], format!("{}#response", t2("prove")));
    assert_reply(&pr.body, &p.key, &prove);
    assert_eq!(pr.body["payload"]["identifiedAs"], member.did.as_str());
    assert_eq!(pr.body["payload"]["signingScope"], portal_scope());

    let grant = doc(
        &member,
        &t2("grant"),
        json!({
            "requestId": id,
            "purpose": "login",
            "decision": "approve",
            "sessionKey": b.key.did,
            "approverKey": p.key.did,
            "origin": PORTAL,
            "contextDigest": oob::context_digest(&pr.body).unwrap(),
            "sessionEndsAt": at(now_epoch() + 3600),
            "signingScope": portal_scope(),
        }),
        None,
        "assertionMethod",
    )
    .await;
    let respond = doc(
        &p.key,
        &t2("respond"),
        json!({ "grant": grant }),
        None,
        "authentication",
    )
    .await;
    let rs = post(&f.vtc, &respond, p.ip, None).await;
    assert_eq!(rs.status, StatusCode::OK, "{}", rs.body);
    assert_eq!(rs.body["payload"]["status"], "approved");
    assert_reply(&rs.body, &p.key, &respond);

    let done = redeem(f, &b, &id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(done.body["payload"]["subject"], member.did.as_str());
    assert!(
        done.cookies
            .iter()
            .any(|c| c.starts_with("vtc_member_session=")),
        "a member session"
    );
    assert_eq!(record(f, &id).await.state, OobState::Consumed);
}

/// VTI-KEY-087 / VTI-KEY-088: a community at key assurance level 2 signs a
/// member in with the operational exchange. Step 1, step 2 and the respond
/// reply are signed by its `operational` key for `authentication`, addressed
/// to the lock key, and verify under that key; nothing asks its VTA.
#[tokio::test]
async fn vti_key_087_a_level_2_community_signs_members_in_with_claim_0_4_and_prove_0_6() {
    let (f, key) = level_2_fixture().await;
    let method = format!("{VTC_DID}#operational-0");
    sign_in_operationally(&f, "198.51.100.60", |reply, k_a, request| {
        assert_operational_reply(reply, &key, &method, &k_a.did, request)
    })
    .await;
}

/// At level 1 the operational exchange is served too, signed for
/// `authentication` by the community's one key, which its document lists
/// under both relationships.
#[tokio::test]
async fn at_level_1_the_operational_exchange_signs_with_the_one_key_for_authentication() {
    let f = fixture().await;
    let key = f.signer.public_bytes().to_vec();
    let method = f.signer.authentication_method_id().to_string();
    sign_in_operationally(&f, "198.51.100.61", |reply, k_a, request| {
        assert_operational_reply(reply, &key, &method, &k_a.did, request)
    })
    .await;
}

/// VTI-KEY-087: a level-2 community serves no version whose step 1 or step 2
/// must verify under `assertionMethod`. `claim/0.2` and `prove/0.3` are
/// refused as `unsupportedVersion` and change nothing; the request is still
/// claimable with `claim/0.4`. A cancel's reply is signed for
/// `authentication` (VTI-KEY-081).
#[tokio::test]
async fn vti_key_087_a_level_2_community_refuses_claim_0_2_and_prove_0_3() {
    let (f, key) = level_2_fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.62",
    };
    let p = Phone {
        key: Party::new(),
        ip: "198.51.100.62",
    };
    let id = start(&f, &b).await;

    let refused = claim(&f, &p, &id).await;
    assert_eq!(code(&refused), "unsupportedVersion", "{}", refused.body);
    assert!(
        refused.body["payload"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("auth/oob/claim/0.4"),
        "names the version served: {}",
        refused.body
    );
    let rec = record(&f, &id).await;
    assert_eq!(rec.state, OobState::Pending);
    assert!(rec.approver_key.is_none());

    let c = post(
        &f.vtc,
        &doc(
            &p.key,
            &t2("claim"),
            json!({ "requestId": id }),
            Some(&id),
            "authentication",
        )
        .await,
        p.ip,
        None,
    )
    .await;
    assert_eq!(c.status, StatusCode::OK, "{}", c.body);

    let identify = identify(&member, &id, &p.key.did, "00").await;
    let pr = prove(&f, &p, identify).await;
    assert_eq!(code(&pr), "unsupportedVersion", "{}", pr.body);
    assert_eq!(record(&f, &id).await.state, OobState::Claimed);

    let cancel = op(&p.key, "cancel", json!({ "requestId": id }), None).await;
    let r = post(&f.vtc, &cancel, p.ip, None).await;
    assert_eq!(r.body["payload"]["status"], "cancelled", "{}", r.body);
    assert_operational_reply(
        &r.body,
        &key,
        &format!("{VTC_DID}#operational-0"),
        &p.key.did,
        &cancel,
    );
}

/// A level-2 community's reply to a request no step was signed for yet —
/// the starter cancelling an unclaimed request — is signed by its
/// `operational` key for `authentication`: it makes no `assertionMethod`
/// reply at all (VTI-KEY-081, VTI-KEY-087).
#[tokio::test]
async fn vti_key_087_a_level_2_community_signs_an_unclaimed_cancel_operationally() {
    let (f, key) = level_2_fixture().await;
    let b = Browser {
        key: Party::new(),
        ip: "198.51.100.63",
    };
    let id = start(&f, &b).await;
    assert!(
        record(&f, &id).await.step_proof.is_none(),
        "nothing signed yet"
    );
    let cancel = op(&b.key, "cancel", json!({ "requestId": id }), None).await;
    let r = post(&f.vtc, &cancel, b.ip, Some(PORTAL)).await;
    assert_eq!(r.body["payload"]["status"], "cancelled", "{}", r.body);
    assert_operational_reply(
        &r.body,
        &key,
        &format!("{VTC_DID}#operational-0"),
        &b.key.did,
        &cancel,
    );
}

// ── redeem 0.7 (trust-tasks-tf #1656) ──────────────────────────────────────
//
// The console and the portal poll `redeem/0.7`: "not yet" is a
// `trust-task-next-step/0.1`, a declined or cancelled request is a response,
// and a decline after approval says why (`reason`). `redeem/0.2` is still
// served, unchanged, for pages loaded before the move (the tests above).

const REDEEM_0_7: &str = "https://trusttasks.org/spec/auth/oob/redeem/0.7";
const NEXT_STEP: &str = "https://trusttasks.org/spec/trust-task-next-step/0.1";

async fn redeem_0_7(f: &Fixture, b: &Browser, id: &str) -> Reply {
    post(
        &f.vtc,
        &doc(
            &b.key,
            REDEEM_0_7,
            json!({ "requestId": id }),
            None,
            "authentication",
        )
        .await,
        b.ip,
        Some(PORTAL),
    )
    .await
}

/// A `redeem/0.7` `#response`, signed by the community, whose payload the
/// specification's schema accepts.
fn response_0_7(r: &Reply) -> &Value {
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        r.body["type"],
        format!("{REDEEM_0_7}#response"),
        "{}",
        r.body
    );
    assert!(r.body["proof"].is_object(), "signed: {}", r.body);
    <vti_specs::auth::oob::redeem::v0_7::Response as trust_tasks_rs::validate::ValidatedPayload>::validate_value(&r.body["payload"])
        .unwrap_or_else(|e| panic!("not a redeem 0.7 response: {e}: {}", r.body));
    &r.body["payload"]
}

/// Over 0.7 the portal's sign-in runs end to end: next steps before
/// approval (202, signed, the number in the hint once claimed), the member
/// session at approval, and `requestExpired` for a re-poll of the consumed
/// request.
#[tokio::test]
async fn redeem_0_7_signs_a_member_in_with_next_steps_before_approval() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, Some("Alice")).await;
    let b = browser("198.51.100.71");
    let p = phone("198.51.100.71");
    let id = start(&f, &b).await;

    let held = redeem_0_7(&f, &b, &id).await;
    assert_eq!(held.status, StatusCode::ACCEPTED, "{}", held.body);
    assert_eq!(held.body["type"], NEXT_STEP, "{}", held.body);
    assert!(held.body["proof"].is_object(), "signed: {}", held.body);
    let expects = &held.body["payload"]["expects"];
    assert_eq!(held.body["payload"]["continuation"], "resubmit");
    assert_eq!(expects[0]["typeUri"], REDEEM_0_7);
    assert_eq!(expects[0]["hint"], json!({ "state": "pending" }));

    let c = claim(&f, &p, &id).await;
    assert_eq!(c.status, StatusCode::OK, "{}", c.body);
    let held = redeem_0_7(&f, &b, &id).await;
    assert_eq!(held.status, StatusCode::ACCEPTED, "{}", held.body);
    let hint = &held.body["payload"]["expects"][0]["hint"];
    assert_eq!(hint["state"], "claimed", "{}", held.body);
    let number = hint["matchNumber"].as_str().unwrap().to_string();
    assert_eq!(number.len(), 2);

    let pr = prove(&f, &p, identify(&member, &id, &p.key.did, &number).await).await;
    assert_eq!(pr.status, StatusCode::OK, "{}", pr.body);
    let digest = oob::context_digest(&pr.body).unwrap();
    let g = grant(
        &member,
        &id,
        "approve",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &digest,
        "assertionMethod",
    )
    .await;
    let rs = respond(&f, &p, g).await;
    assert_eq!(rs.body["payload"]["status"], "approved", "{}", rs.body);

    let done = redeem_0_7(&f, &b, &id).await;
    let body = response_0_7(&done);
    assert_eq!(body["subject"], member.did.as_str());
    assert_eq!(body["displayName"], "Alice");
    assert_eq!(body["amr"], json!(["did", "oob", "uv"]));
    assert!(
        done.cookies
            .iter()
            .any(|c| c.starts_with("vtc_member_session=")),
        "{:?}",
        done.cookies
    );

    let again = redeem_0_7(&f, &b, &id).await;
    assert_eq!(code(&again), "auth/oob:requestExpired", "{}", again.body);
    assert!(again.cookies.is_empty());
}

/// Over 0.7, a member who is not an administrator and approves a console
/// request is declined with `reason: notAdministrator` (service item 3b),
/// and a re-poll is answered the same: the request stays `declined`.
#[tokio::test]
async fn redeem_0_7_tells_the_console_not_administrator_after_approval() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = browser("198.51.100.73");
    let p = phone("198.51.100.74");
    let id = start_admin(&f, &b).await;
    let (_, number) = claim_and_number(&f, &b, &p, &id).await;
    let pr = prove(&f, &p, identify(&member, &id, &p.key.did, &number).await).await;
    assert_eq!(pr.status, StatusCode::OK, "{}", pr.body);
    let digest = oob::context_digest(&pr.body).unwrap();
    let g = admin_grant(
        &member,
        &id,
        "approve",
        &b.key.did,
        &p.key.did,
        PORTAL,
        &digest,
        "assertionMethod",
    )
    .await;
    let rs = respond(&f, &p, g).await;
    assert_eq!(code(&rs), "auth/oob:notAuthorized", "{}", rs.body);
    assert!(rs.body["payload"].get("details").is_none(), "{}", rs.body);

    for _ in 0..2 {
        let r = redeem_0_7(&f, &b, &id).await;
        assert_eq!(
            *response_0_7(&r),
            json!({ "state": "declined", "reason": "notAdministrator" })
        );
        assert!(r.cookies.is_empty(), "{:?}", r.cookies);
    }
}

/// Over 0.7, an administrator removed after approving is declined at the
/// re-check with the reason; the request is consumed, so a re-poll is
/// `requestExpired` (starter item 3a).
#[tokio::test]
async fn redeem_0_7_an_administrator_removed_after_approving_is_told_once() {
    let f = fixture().await;
    let admin = Party::new();
    enrol_admin(&f.vtc, &admin.did, None).await;
    let b = browser("198.51.100.75");
    let p = phone("198.51.100.76");
    let id = start_admin(&f, &b).await;
    approve(&f, &b, &p, &admin, &id).await;
    vtc_service::acl::delete_acl_entry(&f.vtc.state.acl_ks, &admin.did)
        .await
        .unwrap();

    let r = redeem_0_7(&f, &b, &id).await;
    assert_eq!(
        *response_0_7(&r),
        json!({ "state": "declined", "reason": "notAdministrator" })
    );
    assert!(r.cookies.is_empty());
    let again = redeem_0_7(&f, &b, &id).await;
    assert_eq!(code(&again), "auth/oob:requestExpired", "{}", again.body);
}

/// Over 0.7, a member removed after approving fails the membership re-check
/// at redeem: `{ state: declined }` with no reason (service item 4), no
/// session, and `requestExpired` for a re-poll.
#[tokio::test]
async fn redeem_0_7_a_failed_membership_re_check_is_declined_without_a_reason() {
    let f = fixture().await;
    let member = Party::new();
    enrol_member(&f.vtc, &member.did, None).await;
    let b = browser("198.51.100.77");
    let p = phone("198.51.100.78");
    let id = start(&f, &b).await;
    approve(&f, &b, &p, &member, &id).await;
    vtc_service::acl::delete_acl_entry(&f.vtc.state.acl_ks, &member.did)
        .await
        .unwrap();

    let r = redeem_0_7(&f, &b, &id).await;
    assert_eq!(*response_0_7(&r), json!({ "state": "declined" }));
    assert!(r.cookies.is_empty(), "{:?}", r.cookies);
    let again = redeem_0_7(&f, &b, &id).await;
    assert_eq!(code(&again), "auth/oob:requestExpired", "{}", again.body);
}
