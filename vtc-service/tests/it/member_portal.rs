//! Member-portal sign-in (`/v1/member/*`, `crate::member_portal`).
//!
//! The properties that make the portal a separate application rather than the
//! console with a role check:
//!
//! - only an **active member** gets a session — not an administrator with no
//!   member record, not a removed member, not one removed mid-session;
//! - a member token is refused by the console (audience), and a console token
//!   by the portal;
//! - a member's refresh token cannot be spent at the console's
//!   `/v1/auth/refresh` (separate session keyspace) — even when the member is
//!   also an administrator.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::time::SystemTime;
use tower::ServiceExt;
use vtc_service::clock;

use vti_common::auth::session::now_epoch;

use vtc_service::acl::{VtcAclEntry, VtcRole, store_acl_entry};
use vtc_service::members::{Member, get_member, store_member};
use vtc_service::test_support::TestVtc;
use vti_passkey::webauthn::{CreationChallengeResponse, RequestChallengeResponse};

use crate::common::webauthn_harness::SoftEd25519Authenticator;

const VTC_DID: &str = "did:webvh:scidvtc:vtc.example.com";
const AUTH_TYPE: &str = "https://trusttasks.org/spec/auth/authenticate/0.3";
const REFRESH_TYPE: &str = "https://trusttasks.org/spec/auth/refresh/0.2";

fn holder_identity(seed: u8) -> (SigningKey, String, String) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let mut buf = Vec::with_capacity(34);
    buf.extend_from_slice(&[0xed, 0x01]);
    buf.extend_from_slice(&sk.verifying_key().to_bytes());
    let mb = multibase::encode(multibase::Base::Base58Btc, &buf);
    let did = format!("did:key:{mb}");
    let kid = format!("{did}#{mb}");
    (sk, did, kid)
}

fn sign_id_token(sk: &SigningKey, kid: &str, did: &str, nonce: &str) -> String {
    let now = now_epoch();
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
    let payload = json!({
        "iss": did, "sub": did, "aud": VTC_DID, "nonce": nonce,
        "iat": now, "exp": now + 300,
    });
    let h = B64.encode(serde_json::to_vec(&header).unwrap());
    let p = B64.encode(serde_json::to_vec(&payload).unwrap());
    let input = format!("{h}.{p}");
    let sig = sk.sign(input.as_bytes());
    format!("{input}.{}", B64.encode(sig.to_bytes()))
}

fn acl_entry(did: &str, role: VtcRole) -> VtcAclEntry {
    VtcAclEntry {
        did: did.into(),
        admin: role.implied_authority(),
        role,
        label: None,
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
    }
}

async fn vtc() -> TestVtc {
    TestVtc::builder()
        .vtc_did(VTC_DID)
        .with_did_resolver(true)
        .build()
        .await
}

/// An ACL entry with `role`, and — when `member` — a live member record.
async fn enrol(vtc: &TestVtc, did: &str, role: VtcRole, member: bool) {
    store_acl_entry(&vtc.state.acl_ks, &acl_entry(did, role))
        .await
        .unwrap();
    if member {
        store_member(&vtc.state.members_ks, &Member::fresh(did))
            .await
            .unwrap();
    }
}

async fn send(
    router: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value, Vec<String>) {
    let mut req = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let body = match body {
        Some(b) => {
            req = req.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&b).unwrap())
        }
        None => Body::empty(),
    };
    let res = router
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let cookies = res
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        cookies,
    )
}

/// Wallet sign-in at `<base>`; returns the authenticate status and body.
async fn wallet_sign_in(
    router: &axum::Router,
    base: &str,
    sk: &SigningKey,
    did: &str,
    kid: &str,
) -> (StatusCode, Value) {
    let (status, body, _) = send(
        router,
        "POST",
        &format!("{base}/auth/challenge"),
        &[],
        Some(json!({ "did": did })),
    )
    .await;
    // Every caller gets a challenge (VTI-SES-007); a non-member's is unusable.
    assert_eq!(status, StatusCode::OK, "challenge: {body}");
    let session_id = body["sessionId"].as_str().unwrap().to_string();
    let challenge = body["challenge"].as_str().unwrap().to_string();
    let (status, body, _) = send(
        router,
        "POST",
        &format!("{base}/auth/"),
        &[],
        Some(json!({
            "type": AUTH_TYPE,
            "payload": { "id_token": sign_id_token(sk, kid, did, &challenge), "session_id": session_id },
        })),
    )
    .await;
    (status, body)
}

async fn member_sign_in(vtc: &TestVtc, sk: &SigningKey, did: &str, kid: &str) -> Value {
    let (status, body) = wallet_sign_in(&vtc.router, "/v1/member/wallet", sk, did, kid).await;
    assert_eq!(status, StatusCode::OK, "member sign-in: {body}");
    body
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

#[tokio::test]
async fn active_member_signs_in_and_reads_me() {
    let vtc = vtc().await;
    let (sk, did, kid) = holder_identity(41);
    enrol(&vtc, &did, VtcRole::Member, true).await;

    let body = member_sign_in(&vtc, &sk, &did, &kid).await;
    let token = body["tokens"]["accessToken"].as_str().unwrap();

    let (status, me, _) = send(
        &vtc.router,
        "GET",
        "/v1/member/me",
        &[("authorization", &bearer(token))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["did"], did);
    assert_eq!(me["role"], "member");
    assert_eq!(
        me["canManagePasskeys"], true,
        "a wallet session proves the DID"
    );
}

#[tokio::test]
async fn member_token_is_refused_by_the_console_and_vice_versa() {
    let vtc = vtc().await;
    let (sk, did, kid) = holder_identity(42);
    // An administrator who is also a member: the strongest case, since the
    // console would admit this DID on its own terms.
    enrol(&vtc, &did, VtcRole::Admin, true).await;

    let member = member_sign_in(&vtc, &sk, &did, &kid).await;
    let member_token = member["tokens"]["accessToken"].as_str().unwrap();
    // The console's access-token extractor (`common::session_probe`; the
    // bearer whoami it used to be checked on is a signed document now).
    let (status, _) =
        crate::common::session_probe::probe(&vtc, &[("authorization", bearer(member_token))]).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "member token reached the console"
    );

    let (status, admin) = wallet_sign_in(&vtc.router, "/v1/wallet", &sk, &did, &kid).await;
    assert_eq!(status, StatusCode::OK, "{admin}");
    let admin_token = admin["tokens"]["accessToken"].as_str().unwrap();
    let (status, _, _) = send(
        &vtc.router,
        "GET",
        "/v1/member/me",
        &[("authorization", &bearer(admin_token))],
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "console token reached the portal"
    );
}

#[tokio::test]
async fn member_refresh_token_cannot_be_spent_at_the_console() {
    let vtc = vtc().await;
    let (sk, did, kid) = holder_identity(43);
    enrol(&vtc, &did, VtcRole::Admin, true).await;

    let member = member_sign_in(&vtc, &sk, &did, &kid).await;
    let refresh = member["tokens"]["refreshToken"].as_str().unwrap();
    let doc = json!({
        "id": "urn:uuid:5b3c1f0e-8d1e-4d7e-9a43-2f1d6c0b7a11",
        "type": REFRESH_TYPE,
        "issuedAt": clock::rfc3339_offset(SystemTime::now()),
        "payload": { "refreshToken": refresh },
    });

    let (status, body, _) = send(
        &vtc.router,
        "POST",
        "/v1/wallet/auth/refresh",
        &[],
        Some(doc.clone()),
    )
    .await;
    assert_ne!(
        status,
        StatusCode::OK,
        "console minted from a member refresh: {body}"
    );

    // It still works where it belongs.
    let (status, body, _) = send(
        &vtc.router,
        "POST",
        "/v1/member/wallet/auth/refresh",
        &[],
        Some(doc),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "member refresh: {body}");
}

#[tokio::test]
async fn administrator_without_a_member_record_is_refused() {
    let vtc = vtc().await;
    let (sk, did, kid) = holder_identity(44);
    enrol(&vtc, &did, VtcRole::Admin, false).await;
    let (status, _) = wallet_sign_in(&vtc.router, "/v1/member/wallet", &sk, &did, &kid).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn stranger_and_application_entries_are_refused() {
    let vtc = vtc().await;
    let (sk, did, kid) = holder_identity(45);
    let (status, _) = wallet_sign_in(&vtc.router, "/v1/member/wallet", &sk, &did, &kid).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no entry at all");

    let (sk, did, kid) = holder_identity(46);
    enrol(&vtc, &did, VtcRole::Application, true).await;
    let (status, _) = wallet_sign_in(&vtc.router, "/v1/member/wallet", &sk, &did, &kid).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "an application entry is not a membership"
    );
}

#[tokio::test]
async fn member_removed_mid_session_is_refused_on_the_next_request() {
    let vtc = vtc().await;
    let (sk, did, kid) = holder_identity(47);
    enrol(&vtc, &did, VtcRole::Member, true).await;
    let body = member_sign_in(&vtc, &sk, &did, &kid).await;
    let token = body["tokens"]["accessToken"].as_str().unwrap().to_string();

    let mut m = get_member(&vtc.state.members_ks, &did)
        .await
        .unwrap()
        .unwrap();
    m.tombstone();
    store_member(&vtc.state.members_ks, &m).await.unwrap();

    let (status, _, _) = send(
        &vtc.router,
        "GET",
        "/v1/member/me",
        &[("authorization", &bearer(&token))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // And a removed member cannot sign in again.
    let (status, _) = wallet_sign_in(&vtc.router, "/v1/member/wallet", &sk, &did, &kid).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn session_cookies_are_scoped_to_the_member_api() {
    let vtc = vtc().await;
    let (sk, did, kid) = holder_identity(48);
    enrol(&vtc, &did, VtcRole::Member, true).await;
    let body = member_sign_in(&vtc, &sk, &did, &kid).await;

    let (status, resp, cookies) = send(
        &vtc.router,
        "POST",
        "/v1/member/session",
        &[("sec-fetch-site", "same-origin")],
        Some(json!({
            "accessToken": body["tokens"]["accessToken"],
            "refreshToken": body["tokens"]["refreshToken"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let find = |name: &str| {
        cookies
            .iter()
            .find(|c| c.starts_with(&format!("{name}=")))
            .unwrap_or_else(|| panic!("{name} not set: {cookies:?}"))
            .clone()
    };
    assert!(find("vtc_member_session").contains("Path=/v1/member;"));
    assert!(find("vtc_member_refresh").contains("Path=/v1/member;"));
    assert!(find("__Host-vtc_member_csrf").contains("Path=/;"));
    assert!(
        !cookies
            .iter()
            .any(|c| c.starts_with("__Host-vtc_admin_session=")),
        "the portal must never set the console's cookie"
    );

    // The cookie alone authenticates `me`.
    let session = find("vtc_member_session");
    let pair = session.split(';').next().unwrap();
    let (status, me, _) = send(
        &vtc.router,
        "GET",
        "/v1/member/me",
        &[("cookie", pair)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{me}");
}

#[tokio::test]
async fn passkey_changes_require_a_wallet_proven_session() {
    // A passkey session cannot add passkeys; a wallet one gets past the gate
    // (and, in this harness with no WebAuthn configured, stops there).
    let vtc = vtc().await;
    let (sk, did, kid) = holder_identity(49);
    enrol(&vtc, &did, VtcRole::Member, true).await;
    let body = member_sign_in(&vtc, &sk, &did, &kid).await;
    let token = body["tokens"]["accessToken"].as_str().unwrap();
    let (status, resp, _) = send(
        &vtc.router,
        "POST",
        "/v1/member/passkeys/register/start",
        &[("authorization", &bearer(token))],
        None,
    )
    .await;
    assert_ne!(
        status,
        StatusCode::FORBIDDEN,
        "wallet session refused: {resp}"
    );
}

#[cfg(feature = "admin-ui")]
#[tokio::test]
async fn members_path_serves_the_portal_not_the_console_or_the_website() {
    let vtc = vtc().await;
    for path in ["/members/", "/members/some/deep/link"] {
        let res = vtc
            .router
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(
            html.contains("<title>VTC Members</title>"),
            "{path}: {html}"
        );
    }
}

// ── Portal passkeys: single use and one credential per id ───────────────────

const RP_ORIGIN: &str = "https://vtc.example.com";

async fn vtc_with_rp() -> TestVtc {
    TestVtc::builder()
        .vtc_did(VTC_DID)
        .with_did_resolver(true)
        .with_public_url(RP_ORIGIN)
        .build()
        .await
}

/// A relying-party result as the browser's published JSON.
fn published(v: impl serde::Serialize) -> Value {
    let mut v = serde_json::to_value(v).unwrap();
    let obj = v.as_object_mut().unwrap();
    obj.remove("extensions");
    obj.insert("clientExtensionResults".into(), json!({}));
    v
}

/// A wallet-signed-in member with a soft authenticator; the access token.
async fn portal_member(vtc: &TestVtc, seed: u8) -> String {
    let (sk, did, kid) = holder_identity(seed);
    enrol(vtc, &did, VtcRole::Member, true).await;
    let body = member_sign_in(vtc, &sk, &did, &kid).await;
    body["tokens"]["accessToken"].as_str().unwrap().to_string()
}

/// `register/start`, then the finish body for a credential under `cred_id`.
async fn portal_registration(
    vtc: &TestVtc,
    token: &str,
    authenticator: &mut SoftEd25519Authenticator,
    cred_id: &[u8],
) -> Value {
    let (status, start, _) = send(
        &vtc.router,
        "POST",
        "/v1/member/passkeys/register/start",
        &[("authorization", &bearer(token))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "register/start: {start}");
    let ccr: CreationChallengeResponse =
        serde_json::from_value(json!({ "publicKey": start["options"] })).unwrap();
    let cred = authenticator.register_with_id(&ccr, RP_ORIGIN, cred_id);
    json!({
        "registrationId": start["registrationId"],
        "credential": published(&cred),
    })
}

async fn portal_register_finish(vtc: &TestVtc, token: &str, body: &Value) -> (StatusCode, Value) {
    let (status, resp, _) = send(
        &vtc.router,
        "POST",
        "/v1/member/passkeys/register/finish",
        &[("authorization", &bearer(token))],
        Some(body.clone()),
    )
    .await;
    (status, resp)
}

/// A finished registration cannot be finished again: its state was taken.
#[tokio::test]
async fn a_portal_registration_cannot_be_replayed() {
    let vtc = vtc_with_rp().await;
    let token = portal_member(&vtc, 71).await;
    let mut authenticator = SoftEd25519Authenticator::new();
    let finish = portal_registration(&vtc, &token, &mut authenticator, &[0x71; 16]).await;
    let (status, resp) = portal_register_finish(&vtc, &token, &finish).await;
    assert_eq!(status, StatusCode::OK, "first finish: {resp}");
    let (status, resp) = portal_register_finish(&vtc, &token, &finish).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "replay: {resp}");
}

/// WebAuthn L3 §7.1 step 26: a credential id already registered anywhere in
/// the community — here as an administrator's session passkey — is refused,
/// and the member holds no passkey after.
#[tokio::test]
async fn a_portal_registration_under_a_taken_credential_id_is_refused() {
    let vtc = vtc_with_rp().await;
    let token = portal_member(&vtc, 72).await;
    let id = [0x72; 16];
    vti_passkey::store::store_credential_mapping(
        &vtc.state.passkey_ks,
        &hex::encode(id),
        uuid::Uuid::new_v4(),
    )
    .await
    .unwrap();
    let mut authenticator = SoftEd25519Authenticator::new();
    let finish = portal_registration(&vtc, &token, &mut authenticator, &id).await;
    let (status, resp) = portal_register_finish(&vtc, &token, &finish).await;
    assert_eq!(status, StatusCode::CONFLICT, "{resp}");
    let (_, did, _) = holder_identity(72);
    assert!(
        vti_passkey::store::get_passkey_user_by_did(&vtc.state.member_passkey_ks, &did)
            .await
            .unwrap()
            .is_none_or(|u| u.credentials.is_empty())
    );
    // A fresh id registers.
    let finish = portal_registration(&vtc, &token, &mut authenticator, &[0x73; 16]).await;
    let (status, resp) = portal_register_finish(&vtc, &token, &finish).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
}

/// A portal passkey sign-in: the assertion finish body, after a registration.
async fn portal_login(vtc: &TestVtc, authenticator: &mut SoftEd25519Authenticator) -> Value {
    let (status, start, _) = send(
        &vtc.router,
        "POST",
        "/v1/member/passkey-login/start",
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login start: {start}");
    let rcr: RequestChallengeResponse =
        serde_json::from_value(json!({ "publicKey": start["options"] })).unwrap();
    let assertion = authenticator.authenticate(&rcr, RP_ORIGIN);
    json!({ "authId": start["authId"], "credential": published(&assertion) })
}

async fn registered_portal_member(vtc: &TestVtc, seed: u8) -> SoftEd25519Authenticator {
    let token = portal_member(vtc, seed).await;
    let mut authenticator = SoftEd25519Authenticator::new();
    let finish = portal_registration(vtc, &token, &mut authenticator, &[seed; 16]).await;
    let (status, resp) = portal_register_finish(vtc, &token, &finish).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    authenticator
}

/// A finished sign-in cannot be finished again.
#[tokio::test]
async fn a_portal_passkey_sign_in_cannot_be_replayed() {
    let vtc = vtc_with_rp().await;
    let mut authenticator = registered_portal_member(&vtc, 74).await;
    let finish = portal_login(&vtc, &mut authenticator).await;
    let (status, resp, _) = send(
        &vtc.router,
        "POST",
        "/v1/member/passkey-login/finish",
        &[],
        Some(finish.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "first finish: {resp}");
    let (status, resp, _) = send(
        &vtc.router,
        "POST",
        "/v1/member/passkey-login/finish",
        &[],
        Some(finish),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "replay: {resp}");
}

/// Two finishes of one sign-in racing: exactly one gets a session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_concurrent_portal_sign_in_finishes_exactly_one_succeeds() {
    let vtc = vtc_with_rp().await;
    let mut authenticator = registered_portal_member(&vtc, 75).await;
    let finish = portal_login(&vtc, &mut authenticator).await;
    let attempts = (0..6).map(|_| {
        let (router, body) = (vtc.router.clone(), finish.clone());
        tokio::spawn(async move {
            send(
                &router,
                "POST",
                "/v1/member/passkey-login/finish",
                &[],
                Some(body),
            )
            .await
            .0
        })
    });
    let mut ok = 0;
    for a in attempts.collect::<Vec<_>>() {
        if a.await.unwrap() == StatusCode::OK {
            ok += 1;
        }
    }
    assert_eq!(ok, 1);
}

async fn require_member(vtc: &TestVtc, level: vti_passkey::AttestationRequirement) {
    vtc.state
        .config
        .write()
        .await
        .webauthn
        .attestation
        .require
        .member = level;
}

/// `[webauthn.attestation.require] member`: a portal passkey that does not
/// meet it is refused at registration with the generic refusal, and the
/// member holds no passkey after.
#[tokio::test]
async fn a_portal_registration_below_the_attestation_requirement_is_refused() {
    let vtc = vtc_with_rp().await;
    let token = portal_member(&vtc, 81).await;
    require_member(&vtc, vti_passkey::AttestationRequirement::Attested).await;
    let mut authenticator = SoftEd25519Authenticator::new();
    let finish = portal_registration(&vtc, &token, &mut authenticator, &[0x81; 16]).await;
    let (status, resp) = portal_register_finish(&vtc, &token, &finish).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{resp}");
    assert!(
        resp.to_string()
            .contains("does not meet the attestation requirement for member passkeys (attested)"),
        "{resp}"
    );
    let (_, did, _) = holder_identity(81);
    assert!(
        vti_passkey::store::get_passkey_user_by_did(&vtc.state.member_passkey_ks, &did)
            .await
            .unwrap()
            .is_none_or(|u| u.credentials.is_empty())
    );
}

/// Raised after registration, the requirement refuses the sign-in — but only
/// once membership is settled: a removed member is told they are not a
/// member, never what the requirement is.
#[tokio::test]
async fn a_portal_sign_in_below_the_attestation_requirement_is_refused_after_membership() {
    let vtc = vtc_with_rp().await;
    let mut authenticator = registered_portal_member(&vtc, 82).await;
    require_member(&vtc, vti_passkey::AttestationRequirement::Attested).await;
    let finish = portal_login(&vtc, &mut authenticator).await;
    let (status, resp, _) = send(
        &vtc.router,
        "POST",
        "/v1/member/passkey-login/finish",
        &[],
        Some(finish),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{resp}");
    assert!(
        resp.to_string()
            .contains("does not meet the attestation requirement for member passkeys (attested)"),
        "{resp}"
    );
    assert!(resp.get("tokens").is_none(), "{resp}");

    // Removed: the membership refusal, with nothing about attestation.
    let (_, did, _) = holder_identity(82);
    let mut m = get_member(&vtc.state.members_ks, &did)
        .await
        .unwrap()
        .unwrap();
    m.tombstone();
    store_member(&vtc.state.members_ks, &m).await.unwrap();
    let finish = portal_login(&vtc, &mut authenticator).await;
    let (status, resp, _) = send(
        &vtc.router,
        "POST",
        "/v1/member/passkey-login/finish",
        &[],
        Some(finish),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{resp}");
    assert!(
        !resp.to_string().contains("attestation"),
        "a non-member does not learn the requirement: {resp}"
    );
}
