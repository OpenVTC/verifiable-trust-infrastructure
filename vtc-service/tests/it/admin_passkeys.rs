//! End-to-end coverage for an administrator's own passkeys —
//! `auth/passkey/list/0.1`, `auth/passkey/enroll/{start,finish}/0.2` and
//! `auth/passkey/revoke/{start,finish}/0.1` — on the signed-document door.
//!
//! Each specification declares `proof` REQUIRED, and the `/v1/admin/passkeys/*`
//! bearer routes that served them were removed (#1641). Builds a fixture with a
//! fully-bootstrapped admin (one passkey, one ACL entry, audit writer wired) and
//! drives the tasks through `POST /v1/trust-tasks`, signed by the admin's own
//! `did:key`, with the soft EdDSA harness producing the WebAuthn assertions.

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::time::SystemTime;
use uuid::Uuid;
use vtc_audit::{AuditEnvelope, AuditEvent};
use vtc_service::acl::{AdminAuthority, VtcAclEntry, VtcRole, store_acl_entry};
use vti_passkey::RelyingParty;
use vti_passkey::store::{PasskeyUser, store_credential_mapping, store_passkey_user};
use vti_passkey::webauthn::{CreationChallengeResponse, RequestChallengeResponse};
use vti_rooms_dtg::test_support::Party;

use vtc_service::acl::admin::{AdminEntry, RegisteredPasskey, get_admin_entry, store_admin_entry};
use vtc_service::test_support::TestVtc;

use crate::common::signed::{
    bearer_route_served, call, error_code, party_with_role, payload, post, unsigned,
};
use crate::common::webauthn_harness::{AttestationCa, SoftEd25519Authenticator};

/// Re-wrap the inner WebAuthn options as the relying party's `{publicKey: …}`.
///
/// `enroll/start/0.2` and its siblings send the *inner* options — the value a
/// browser passes as `create({ publicKey: … })` — because that is what the
/// canonical `CredentialCreationOptions` describes. The soft-authenticator
/// harness deserialises the relying party's wrapper type, so the test does the same
/// re-wrap a real client does, one line before calling the authenticator.
fn wrap_options<T: serde::de::DeserializeOwned>(inner: &Value) -> T {
    serde_json::from_value(json!({ "publicKey": inner })).expect("options re-wrap")
}

/// A relying-party result as the browser's published JSON — what the console's
/// `serializeRegistration` / `serializeAssertion` send.
fn published(v: impl serde::Serialize) -> Value {
    fn strip_nulls(v: &mut Value) {
        if let Value::Object(map) = v {
            map.retain(|_, v| !v.is_null());
            map.values_mut().for_each(strip_nulls);
        }
    }
    let mut v = serde_json::to_value(v).unwrap();
    let obj = v.as_object_mut().unwrap();
    obj.remove("extensions");
    obj.insert("clientExtensionResults".into(), json!({}));
    strip_nulls(&mut v);
    v
}

const RP_ORIGIN: &str = "https://vtc.example.com";
const LIST_TASK: &str = "https://trusttasks.org/spec/auth/passkey/list/0.1";
const ENROLL_START_TASK: &str = "https://trusttasks.org/spec/auth/passkey/enroll/start/0.2";
const ENROLL_FINISH_TASK: &str = "https://trusttasks.org/spec/auth/passkey/enroll/finish/0.2";
const REVOKE_START_TASK: &str = "https://trusttasks.org/spec/auth/passkey/revoke/start/0.2";
const REVOKE_FINISH_TASK: &str = "https://trusttasks.org/spec/auth/passkey/revoke/finish/0.2";

struct Fixture {
    vtc: TestVtc,
    /// The bootstrapped administrator, who signs every document.
    admin: Party,
    /// Soft authenticator pre-loaded with the bootstrap passkey,
    /// ready to drive UV and additional-device ceremonies.
    authenticator: SoftEd25519Authenticator,
}

/// Build a fixture where:
/// - WebAuthn (via public_url) + audit writer are configured.
/// - One admin is pre-bootstrapped: PasskeyUser, AdminEntry, ACL
///   entry, credential mapping all match a single soft-authenticator
///   credential whose Ed25519 key we know.
async fn build_fixture(with_audit: bool) -> Fixture {
    build_fixture_with(with_audit, None).await
}

/// [`build_fixture`]; with `ca`, the relying party trusts `ca`'s root and
/// the bootstrap passkey carries a packed attestation under it.
async fn build_fixture_with(with_audit: bool, ca: Option<&AttestationCa>) -> Fixture {
    let mut builder = TestVtc::builder()
        .with_audit(with_audit)
        .with_public_url(RP_ORIGIN);
    if let Some(ca) = ca {
        builder = builder.with_attestation_trust(ca.trust_store());
    }
    let vtc = builder.build().await;

    // Run a real WebAuthn registration ceremony against the same RP as
    // the AppState's webauthn so the persisted PasskeyUser has a real
    // `Passkey` that subsequent UV-assertion flows can exercise. Mirrors
    // the post-bootstrap state M0.6.2 leaves the system in.
    let webauthn: RelyingParty =
        vti_passkey::build_webauthn_with_trust(RP_ORIGIN, ca.map(AttestationCa::trust_store))
            .expect("webauthn builder");
    let mut authenticator = SoftEd25519Authenticator::new();
    let user_uuid = Uuid::new_v4();
    let (ccr, reg_state) = vtc_service::webauthn::start_passkey_registration(
        &webauthn,
        user_uuid,
        &vti_passkey::AuthenticatorName::for_did("did:key:zPlaceholder"),
        None,
        vti_passkey::AttestationConveyance::None,
    )
    .unwrap();
    let (register_cred, _) = match ca {
        Some(ca) => authenticator.register_packed(&ccr, RP_ORIGIN, ca),
        None => authenticator.register(&ccr, RP_ORIGIN),
    };
    let bootstrap_passkey = vtc_service::webauthn::finish_passkey_registration(
        &webauthn,
        &register_cred,
        vti_webauthn::rp::ceremony::MemoryStore::taken(&reg_state),
    )
    .unwrap();
    let admin = Party::new();
    let bootstrap_cred_id_hex =
        hex::encode(<_ as AsRef<[u8]>>::as_ref(bootstrap_passkey.cred_id()));

    // Persist the post-bootstrap fixture state into the daemon keyspaces.
    let pk_user = PasskeyUser {
        user_uuid,
        did: admin.did.clone(),
        display_name: admin.did.clone(),
        credentials: vec![bootstrap_passkey],
    };
    store_passkey_user(&vtc.state.passkey_ks, &pk_user)
        .await
        .unwrap();
    store_credential_mapping(&vtc.state.passkey_ks, &bootstrap_cred_id_hex, user_uuid)
        .await
        .unwrap();
    let admin_entry = AdminEntry {
        did: admin.did.clone(),
        passkeys: vec![RegisteredPasskey {
            credential_id: bootstrap_cred_id_hex.clone(),
            label: "install".into(),
            transports: Vec::new(),
            registered_at: SystemTime::now(),
            last_used_at: None,
        }],
        extensions: Value::Null,
        created_at: SystemTime::now(),
    };
    store_admin_entry(&vtc.state.passkey_ks, &admin_entry)
        .await
        .unwrap();
    let acl_entry = VtcAclEntry {
        label: Some("install bootstrap".into()),
        ..VtcAclEntry::new(
            &admin.did,
            VtcRole::Admin,
            AdminAuthority::community_admin(),
            "did:key:vtc-install",
        )
    };
    store_acl_entry(&vtc.state.acl_ks, &acl_entry)
        .await
        .unwrap();

    Fixture {
        vtc,
        admin,
        authenticator,
    }
}

/// Run `enroll/{start,finish}` for a second passkey labelled `label`; the
/// finish reply.
async fn enrol_second(fix: &mut Fixture, label: &str) -> (StatusCode, Value) {
    enrol_second_with(fix, label, None).await
}

/// [`enrol_second`]; with `ca`, the new passkey carries a packed
/// attestation under `ca`'s root.
async fn enrol_second_with(
    fix: &mut Fixture,
    label: &str,
    ca: Option<&AttestationCa>,
) -> (StatusCode, Value) {
    let (status, start) = call(&fix.vtc, &fix.admin, ENROLL_START_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "start: {start}");
    let body = payload(&start).clone();
    let enrollment_id = body["enrollmentId"].as_str().unwrap().to_string();
    let register_options: CreationChallengeResponse = wrap_options(&body["options"]);
    let uv_options: RequestChallengeResponse = wrap_options(&body["uvOptions"]);
    let (register_response, _) = match ca {
        Some(ca) => fix
            .authenticator
            .register_packed(&register_options, RP_ORIGIN, ca),
        None => fix.authenticator.register(&register_options, RP_ORIGIN),
    };
    let uv_response = fix.authenticator.authenticate(&uv_options, RP_ORIGIN);
    call(
        &fix.vtc,
        &fix.admin,
        ENROLL_FINISH_TASK,
        json!({
            "enrollmentId": enrollment_id,
            "credential": published(&register_response),
            "uvCredential": published(&uv_response),
            "deviceLabel": label,
        }),
    )
    .await
}

fn bogus_assertion() -> Value {
    json!({
        "id": "AAAA",
        "rawId": "AAAA",
        "response": {
            "authenticatorData": "AA",
            "clientDataJSON": "AA",
            "signature": "AA"
        },
        "type": "public-key",
        "clientExtensionResults": {}
    })
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_returns_bootstrap_passkey() {
    let fix = build_fixture(true).await;
    let (status, doc) = call(&fix.vtc, &fix.admin, LIST_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    // `credentials`, the name `auth/passkey/list/0.1` publishes (#1112).
    let arr = payload(&doc)["credentials"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    // `deviceLabel`, the name the shared `RegisteredCredential` component
    // publishes — `label` was the storage row's name, never the wire's.
    assert_eq!(arr[0]["deviceLabel"], "install");
}

/// An admin who has enrolled no passkeys gets an empty list, not a refusal.
///
/// This is an entirely ordinary state, not an error: an operator who signs in
/// with their VTA wallet holds an ACL entry and no passkey enrolment, and this
/// page is the first place they land. Answering 404 made the console render
/// "FAILED TO LOAD PASSKEYS" directly above its own, correct, "No passkeys
/// registered" empty state — one page disagreeing with itself about whether
/// anything was wrong.
#[tokio::test]
async fn list_is_empty_for_an_admin_with_no_passkeys() {
    let fix = build_fixture(true).await;

    // A DID with the admin ACL role and no `AdminEntry`, which is exactly what
    // wallet sign-in produces.
    let wallet_admin = party_with_role(&fix.vtc, VtcRole::Admin, &[]).await;
    assert!(
        get_admin_entry(&fix.vtc.state.passkey_ks, &wallet_admin.did)
            .await
            .unwrap()
            .is_none(),
        "the premise of this test is an admin with no enrolment"
    );

    let (status, doc) = call(&fix.vtc, &wallet_admin, LIST_TASK, json!({})).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an empty collection is not a refusal: {doc}"
    );
    assert_eq!(
        payload(&doc)["credentials"].as_array().map(Vec::len),
        Some(0),
        "the member must be present and empty, not absent: the console reads \
         `credentials.length`, and an absent member is a different failure"
    );
}

/// Each task names the signer's own passkeys, never another administrator's:
/// a second admin listing sees theirs (none), not the bootstrapped admin's.
#[tokio::test]
async fn list_shows_only_the_signers_own_passkeys() {
    let fix = build_fixture(true).await;
    let other = party_with_role(&fix.vtc, VtcRole::Admin, &[]).await;
    let (_, doc) = call(&fix.vtc, &other, LIST_TASK, json!({})).await;
    assert_eq!(payload(&doc)["credentials"], json!([]), "{doc}");
}

/// What the bearer routes' `AdminAuth` refused, the signed door refuses: a
/// signer whose ACL row makes it no administrator.
#[tokio::test]
async fn list_requires_admin_role() {
    let fix = build_fixture(true).await;
    let member = party_with_role(&fix.vtc, VtcRole::Member, &[]).await;
    let (status, doc) = call(&fix.vtc, &member, LIST_TASK, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{doc}");
    assert_eq!(error_code(&doc), Some("permissionDenied"), "{doc}");
}

/// A signer the ACL does not know is refused.
#[tokio::test]
async fn list_refuses_a_signer_with_no_acl_entry() {
    let fix = build_fixture(true).await;
    let (status, doc) = call(&fix.vtc, &Party::new(), LIST_TASK, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{doc}");
    assert_eq!(error_code(&doc), Some("permissionDenied"), "{doc}");
}

/// VTI-OPS-020: each of the five declares `proof` REQUIRED, so a document
/// naming the admin as issuer but carrying no proof is refused before it runs.
#[tokio::test]
async fn every_admin_passkey_task_refuses_an_unsigned_document() {
    let fix = build_fixture(true).await;
    for (task, body) in [
        (LIST_TASK, json!({})),
        (ENROLL_START_TASK, json!({})),
        (
            ENROLL_FINISH_TASK,
            json!({ "enrollmentId": "x", "credential": {} }),
        ),
        (REVOKE_START_TASK, json!({ "credentialId": "x" })),
        (
            REVOKE_FINISH_TASK,
            json!({ "revocationId": "x", "uvCredential": bogus_assertion() }),
        ),
    ] {
        let (status, doc) = post(&fix.vtc, &unsigned(&fix.admin, task, body)).await;
        assert_ne!(status, StatusCode::OK, "{task}: {doc}");
        assert!(error_code(&doc).is_some(), "{task}: {doc}");
    }
}

/// A console key acts for the administrator that enrolled it, exactly as it
/// does for every other administrator verb.
#[tokio::test]
async fn a_console_key_lists_its_administrators_passkeys() {
    let fix = build_fixture(true).await;
    let console = Party::new();
    vtc_service::acl::console_key::enrol_delegation(
        &fix.vtc.state.console_keys_ks,
        &fix.vtc.state.acl_ks,
        &console.did,
        &fix.admin.did,
        Some("test browser".into()),
        None,
    )
    .await
    .unwrap();
    let (status, doc) = call(&fix.vtc, &console, LIST_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        payload(&doc)["credentials"].as_array().map(Vec::len),
        Some(1)
    );
}

/// The `/v1/admin/passkeys/*` bearer routes are gone (#1641).
#[tokio::test]
async fn the_admin_passkey_bearer_routes_are_gone() {
    let fix = build_fixture(true).await;
    for (method, path) in [
        ("GET", "/v1/admin/passkeys"),
        ("POST", "/v1/admin/passkeys/register/start"),
        ("POST", "/v1/admin/passkeys/register/finish"),
        ("POST", "/v1/admin/passkeys/revoke/start"),
        ("POST", "/v1/admin/passkeys/revoke/finish"),
    ] {
        assert!(
            !bearer_route_served(&fix.vtc, method, path).await,
            "{method} {path} is still served"
        );
    }
}

// ---------------------------------------------------------------------------
// enroll
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_succeeds_with_step_up_uv() {
    let mut fix = build_fixture(true).await;
    let (status, doc) = enrol_second(&mut fix, "yubikey").await;
    assert_eq!(status, StatusCode::OK, "finish: {doc}");
    let body = payload(&doc);
    assert!(!body["credentialId"].as_str().unwrap().is_empty());
    assert_eq!(body["subject"].as_str(), Some(fix.admin.did.as_str()));
    assert_eq!(body["deviceLabel"], "yubikey");

    // verify the AdminEntry now lists 2 passkeys
    let admin_entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(admin_entry.passkeys.len(), 2);
    assert!(admin_entry.passkeys.iter().any(|p| p.label == "yubikey"));
}

/// An administrator with no passkey has nothing to re-authenticate with, so no
/// authenticator can be added from the console: `reauthUnavailable`.
#[tokio::test]
async fn enroll_start_without_a_passkey_to_reauthenticate_is_refused() {
    let fix = build_fixture(true).await;
    let wallet_admin = party_with_role(&fix.vtc, VtcRole::Admin, &[]).await;
    let (status, doc) = call(&fix.vtc, &wallet_admin, ENROLL_START_TASK, json!({})).await;
    assert_ne!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        error_code(&doc),
        Some("auth/passkey/enroll/start:reauthUnavailable"),
        "{doc}"
    );
}

#[tokio::test]
async fn register_finish_without_start_is_refused() {
    let fix = build_fixture(true).await;
    let bogus_cred = json!({
        "id": "AAAA",
        "rawId": "AAAA",
        "response": { "attestationObject": "AA", "clientDataJSON": "AA", "transports": [] },
        "type": "public-key",
        "clientExtensionResults": {}
    });
    let (status, doc) = call(
        &fix.vtc,
        &fix.admin,
        ENROLL_FINISH_TASK,
        json!({
            "enrollmentId": Uuid::new_v4().to_string(),
            "credential": bogus_cred,
            "uvCredential": bogus_assertion(),
            "deviceLabel": "bogus",
        }),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        error_code(&doc),
        Some("auth/passkey/enroll/finish:enrollmentNotFound"),
        "{doc}"
    );
}

/// The step-up UV is not optional here, though the specification lets a first
/// enrolment omit it: there is no first enrolment on this door, and a finish
/// without it must not bind an authenticator.
#[tokio::test]
async fn register_finish_without_the_step_up_assertion_is_refused() {
    let mut fix = build_fixture(true).await;
    let (_, start) = call(&fix.vtc, &fix.admin, ENROLL_START_TASK, json!({})).await;
    let body = payload(&start).clone();
    let register_options: CreationChallengeResponse = wrap_options(&body["options"]);
    let (register_response, _) = fix.authenticator.register(&register_options, RP_ORIGIN);
    let (status, doc) = call(
        &fix.vtc,
        &fix.admin,
        ENROLL_FINISH_TASK,
        json!({
            "enrollmentId": body["enrollmentId"],
            "credential": published(&register_response),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{doc}");
    assert_eq!(error_code(&doc), Some("permissionDenied"), "{doc}");
    let entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.passkeys.len(), 1, "nothing was bound");
}

#[tokio::test]
async fn register_rejects_when_uv_signed_by_wrong_authenticator() {
    use base64::Engine;

    let mut fix = build_fixture(true).await;
    let (_, start) = call(&fix.vtc, &fix.admin, ENROLL_START_TASK, json!({})).await;
    let body = payload(&start).clone();
    let enrollment_id = body["enrollmentId"].as_str().unwrap().to_string();
    let register_options: CreationChallengeResponse = wrap_options(&body["options"]);

    // New device produced by the legitimate harness (so the register half
    // passes), but the UV is a forged assertion over the right credential id
    // with a bogus signature. The server must fail its verification.
    let (register_response, _) = fix.authenticator.register(&register_options, RP_ORIGIN);
    let uv_options: RequestChallengeResponse = wrap_options(&body["uvOptions"]);
    let cred_id_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(uv_options.public_key.allow_credentials[0].id.as_ref() as &[u8]);
    let bogus_uv = json!({
        "id": cred_id_b64,
        "rawId": cred_id_b64,
        "response": {
            "authenticatorData": "AAAA",
            "clientDataJSON": "AAAA",
            "signature": "AAAA"
        },
        "type": "public-key",
        "clientExtensionResults": {}
    });

    let (status, doc) = call(
        &fix.vtc,
        &fix.admin,
        ENROLL_FINISH_TASK,
        json!({
            "enrollmentId": enrollment_id,
            "credential": published(&register_response),
            "uvCredential": bogus_uv,
            "deviceLabel": "evil",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{doc}");
    let entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.passkeys.len(), 1, "nothing was bound");
}

#[tokio::test]
async fn register_is_refused_when_audit_writer_missing() {
    let mut fix = build_fixture(false).await;
    let (status, doc) = enrol_second(&mut fix, "x").await;
    assert_ne!(status, StatusCode::OK, "{doc}");
    let entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.passkeys.len(), 1, "nothing was bound");
}

// ---------------------------------------------------------------------------
// revoke
// ---------------------------------------------------------------------------

/// Start, then finish, a revocation of `cred_id` with a genuine UV.
async fn revoke(fix: &mut Fixture, cred_id: &str) -> (StatusCode, Value) {
    let (status, start) = call(
        &fix.vtc,
        &fix.admin,
        REVOKE_START_TASK,
        json!({ "credentialId": cred_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "revoke start: {start}");
    let body = payload(&start).clone();
    let uv_options: RequestChallengeResponse = wrap_options(&body["uvOptions"]);
    let uv_response = fix.authenticator.authenticate(&uv_options, RP_ORIGIN);
    call(
        &fix.vtc,
        &fix.admin,
        REVOKE_FINISH_TASK,
        json!({
            "revocationId": body["revocationId"],
            "uvCredential": published(&uv_response),
        }),
    )
    .await
}

#[tokio::test]
async fn revoke_last_passkey_is_refused_last_credential() {
    let fix = build_fixture(true).await;
    let entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap();
    let cred_id = entry.passkeys[0].credential_id.clone();

    // Refused because this would leave 0 session passkeys — at start, before
    // any challenge is issued (revoke/start 0.2 step 4).
    let (status, doc) = call(
        &fix.vtc,
        &fix.admin,
        REVOKE_START_TASK,
        json!({ "credentialId": cred_id }),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "revoke start: {doc}");
    assert_eq!(
        error_code(&doc),
        Some("auth/passkey/revoke/start:lastCredential"),
        "{doc}"
    );
}

/// revoke/start 0.2: an administrator's session passkey is its owner's to
/// remove. Another administrator naming them as `subject` is refused.
#[tokio::test]
async fn revoke_of_another_administrators_session_passkey_is_not_authorized() {
    let fix = build_fixture(true).await;
    let entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap();
    let other = party_with_role(&fix.vtc, VtcRole::Admin, &[]).await;
    let (status, doc) = call(
        &fix.vtc,
        &other,
        REVOKE_START_TASK,
        json!({
            "credentialId": entry.passkeys[0].credential_id,
            "subject": fix.admin.did,
        }),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        error_code(&doc),
        Some("auth/passkey/revoke/start:notAuthorized"),
        "{doc}"
    );
}

#[tokio::test]
async fn revoke_after_register_succeeds_and_emits_audit_event() {
    let mut fix = build_fixture(true).await;
    let (status, doc) = enrol_second(&mut fix, "yk5").await;
    assert_eq!(status, StatusCode::OK, "register: {doc}");
    let new_cred_id = payload(&doc)["credentialId"].as_str().unwrap().to_string();

    // Now revoke the original bootstrap passkey (which is NOT the one we just
    // added). After this the admin still has the new device, so the >1 guard
    // is satisfied.
    let entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap();
    let bootstrap_id = entry
        .passkeys
        .iter()
        .find(|p| p.credential_id != new_cred_id)
        .map(|p| p.credential_id.clone())
        .unwrap();

    let (status, doc) = revoke(&mut fix, &bootstrap_id).await;
    assert_eq!(status, StatusCode::OK, "revoke: {doc}");
    assert_eq!(payload(&doc)["remaining"], 1);
    assert_eq!(payload(&doc)["subject"], fix.admin.did.as_str());
    assert_eq!(payload(&doc)["purpose"], "session");

    // Verify AdminEntry now has exactly one passkey.
    let entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.passkeys.len(), 1);
    assert_eq!(entry.passkeys[0].credential_id, new_cred_id);

    // Audit log should contain AdminPasskeyRegistered + AdminPasskeyRevoked
    let raw = fix
        .vtc
        .state
        .audit_ks
        .prefix_iter_raw(b"2".to_vec())
        .await
        .unwrap();
    let envelopes: Vec<AuditEnvelope> = raw
        .iter()
        .map(|(_, v)| serde_json::from_slice(v).unwrap())
        .collect();
    let mut saw_register = false;
    let mut saw_revoke = false;
    for env in &envelopes {
        match &env.event {
            AuditEvent::AdminPasskeyRegistered(_) => saw_register = true,
            AuditEvent::AdminPasskeyRevoked(_) => saw_revoke = true,
            _ => {}
        }
    }
    assert!(saw_register, "AdminPasskeyRegistered envelope missing");
    assert!(saw_revoke, "AdminPasskeyRevoked envelope missing");
}

#[tokio::test]
async fn revoke_rejects_unknown_credential_id() {
    let fix = build_fixture(true).await;
    let (status, doc) = call(
        &fix.vtc,
        &fix.admin,
        REVOKE_START_TASK,
        json!({ "credentialId": "deadbeef" }),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        error_code(&doc),
        Some("auth/passkey/revoke/start:credentialNotFound"),
        "{doc}"
    );
}

/// Another administrator cannot revoke this one's passkey: the credential is
/// looked up among the *signer's* own.
#[tokio::test]
async fn revoke_names_only_the_signers_own_credentials() {
    let fix = build_fixture(true).await;
    let entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap();
    let other = party_with_role(&fix.vtc, VtcRole::Admin, &[]).await;
    let (_, doc) = call(
        &fix.vtc,
        &other,
        REVOKE_START_TASK,
        json!({ "credentialId": entry.passkeys[0].credential_id }),
    )
    .await;
    assert_eq!(
        error_code(&doc),
        Some("auth/passkey/revoke/start:credentialNotFound"),
        "{doc}"
    );
}

#[tokio::test]
async fn revoke_finish_without_start_is_refused() {
    let fix = build_fixture(true).await;
    let (status, doc) = call(
        &fix.vtc,
        &fix.admin,
        REVOKE_FINISH_TASK,
        json!({
            "revocationId": Uuid::new_v4().to_string(),
            "uvCredential": bogus_assertion(),
        }),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        error_code(&doc),
        Some("auth/passkey/revoke/finish:revocationNotFound"),
        "{doc}"
    );
}

// ---------------------------------------------------------------------------
// passkey login binds the browser key (#1641)
// ---------------------------------------------------------------------------

/// `POST` `body` to a passkey-login leg; the status, the body and the
/// `Set-Cookie` values.
async fn login_leg(fix: &Fixture, leg: &str, body: Value) -> (StatusCode, Value, Vec<String>) {
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let task = format!("https://trusttasks.org/spec/auth/passkey/login/{leg}/0.2");
    let req = Request::builder()
        .method("POST")
        .uri(format!("/v1/auth/passkey-login/{leg}"))
        .header("Trust-Task", task)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = fix.vtc.router.clone().oneshot(req).await.unwrap();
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

/// Run a passkey login with `ext`; the finish reply.
async fn passkey_login(fix: &mut Fixture, ext: Option<Value>) -> (StatusCode, Value, Vec<String>) {
    let (status, start, _) = login_leg(fix, "start", json!({})).await;
    assert_eq!(status, StatusCode::OK, "start: {start}");
    let options: RequestChallengeResponse = wrap_options(&start["options"]);
    let assertion = fix.authenticator.authenticate(&options, RP_ORIGIN);
    let mut body = json!({ "auth_id": start["authId"], "credential": assertion });
    if let Some(ext) = ext {
        body["ext"] = ext;
    }
    login_leg(fix, "finish", body).await
}

/// A console passkey login binds the browser key it names, which then signs
/// `auth/whoami/0.1` for that session — the cookie is not what answers.
#[tokio::test]
async fn a_passkey_login_binds_the_browser_key_to_its_session() {
    let mut fix = build_fixture(true).await;
    let browser = Party::new();
    let (status, body, cookies) = passkey_login(
        &mut fix,
        Some(json!({ "org.openvtc": { "sessionKey": browser.did } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("__Host-vtc_admin_session="))
    );
    let session_id = body["session"]["id"].as_str().unwrap().to_string();

    let (status, who) = call(
        &fix.vtc,
        &browser,
        "https://trusttasks.org/spec/auth/whoami/0.1",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{who}");
    assert_eq!(who["payload"]["session"]["id"], session_id.as_str());
    assert_eq!(who["payload"]["session"]["subject"], fix.admin.did.as_str());
}

/// Without a key the login still works, and nothing can sign `whoami` for it.
#[tokio::test]
async fn a_passkey_login_with_no_browser_key_binds_none() {
    let mut fix = build_fixture(true).await;
    let (status, body, _) = passkey_login(&mut fix, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = call(
        &fix.vtc,
        &Party::new(),
        "https://trusttasks.org/spec/auth/whoami/0.1",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// A login naming a post-quantum subject — an ML-DSA-87 `did:key`, 3,468
/// characters — gets its challenge like any other; the old 1,024-byte DID bound
/// refused it. A subject past the convention's 8,192 is still refused
/// (trust-tasks-tf #1541, raised by #1648).
#[tokio::test]
async fn a_passkey_login_names_a_post_quantum_subject() {
    use vta_signing::Signer as _;
    let fix = build_fixture(false).await;
    let did =
        vta_signing::SigningSecret::ml_dsa_from_seed(vta_signing::Algorithm::MlDsa87, &[3; 32])
            .expect("ML-DSA-87 key")
            .public_key()
            .to_did_key();
    assert!(did.len() > 3_400, "an ML-DSA-87 did:key: {}", did.len());
    let (status, body, _) = login_leg(&fix, "start", json!({ "subject": did })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["authId"].is_string(), "{body}");

    let over = format!(
        "did:key:z{}",
        "a".repeat(vta_sdk::identifier::MAX_DID_LEN + 1 - "did:key:z".len())
    );
    let (status, body, _) = login_leg(&fix, "start", json!({ "subject": over })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// A key that is not an Ed25519 `did:key` is refused before the ceremony is
/// spent, and no session is minted.
#[tokio::test]
async fn a_passkey_login_refuses_a_malformed_browser_key() {
    let mut fix = build_fixture(true).await;
    let (status, body, cookies) = passkey_login(
        &mut fix,
        Some(json!({ "org.openvtc": { "sessionKey": "did:web:example.com" } })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(cookies.is_empty(), "{cookies:?}");
}

// ---------------------------------------------------------------------------
// credential-id uniqueness (WebAuthn L3 §7.1 step 26) and the UV counter
// ---------------------------------------------------------------------------

/// Run `enroll/{start,finish}` registering a credential under `cred_id`.
async fn enrol_with_id(fix: &mut Fixture, cred_id: &[u8]) -> (StatusCode, Value) {
    let (status, start) = call(&fix.vtc, &fix.admin, ENROLL_START_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "start: {start}");
    let body = payload(&start).clone();
    let enrollment_id = body["enrollmentId"].as_str().unwrap().to_string();
    let register_options: CreationChallengeResponse = wrap_options(&body["options"]);
    let uv_options: RequestChallengeResponse = wrap_options(&body["uvOptions"]);
    let register_response =
        fix.authenticator
            .register_with_id(&register_options, RP_ORIGIN, cred_id);
    let uv_response = fix.authenticator.authenticate(&uv_options, RP_ORIGIN);
    call(
        &fix.vtc,
        &fix.admin,
        ENROLL_FINISH_TASK,
        json!({
            "enrollmentId": enrollment_id,
            "credential": published(&register_response),
            "uvCredential": published(&uv_response),
            "deviceLabel": "duplicate",
        }),
    )
    .await
}

/// Credential ids are public — any sign-in start lists them — so a
/// registration under an id already bound anywhere in this community (here:
/// a member-portal passkey, then a step-up passkey) is refused, and the
/// existing binding is left alone.
#[tokio::test]
async fn a_credential_id_registered_elsewhere_is_refused() {
    let mut fix = build_fixture(true).await;
    let victim = Uuid::new_v4();
    for (n, ks) in [
        fix.vtc.state.member_passkey_ks.clone(),
        fix.vtc.state.step_up_passkeys_ks.clone(),
        fix.vtc.state.passkey_ks.clone(),
    ]
    .into_iter()
    .enumerate()
    {
        let id = [0xa0 + n as u8; 16];
        store_credential_mapping(&ks, &hex::encode(id), victim)
            .await
            .unwrap();
        let (status, doc) = enrol_with_id(&mut fix, &id).await;
        assert_ne!(status, StatusCode::OK, "keyspace {n}: {doc}");
        assert!(
            doc.to_string().contains("already registered"),
            "keyspace {n}: {doc}"
        );
        let admin_entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(admin_entry.passkeys.len(), 1, "keyspace {n}");
    }
    // A fresh id still registers.
    let (status, doc) = enrol_with_id(&mut fix, &[0xb0; 16]).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// The UV assertion enroll/finish verifies advances the stored counter, so
/// the next assertion is held to it.
#[tokio::test]
async fn the_step_up_uv_assertion_advances_the_stored_counter() {
    let mut fix = build_fixture(true).await;
    let counter = |fix: &Fixture| {
        let ks = fix.vtc.state.passkey_ks.clone();
        let did = fix.admin.did.clone();
        async move {
            let user = vti_passkey::store::get_passkey_user_by_did(&ks, &did)
                .await
                .unwrap()
                .unwrap();
            user.credentials[0].counter()
        }
    };
    assert_eq!(counter(&fix).await, 0);
    let (status, doc) = enrol_second(&mut fix, "second").await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(counter(&fix).await, 1);
}

// ---------------------------------------------------------------------------
// Single use: every ceremony is taken from its store by its finish
// ---------------------------------------------------------------------------

/// A finished enrolment cannot be finished again (a fresh document each
/// time, so the spine's duplicate-id record is not what refuses it).
#[tokio::test]
async fn a_finished_enrolment_cannot_be_replayed() {
    let mut fix = build_fixture(true).await;
    let (status, start) = call(&fix.vtc, &fix.admin, ENROLL_START_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "start: {start}");
    let body = payload(&start).clone();
    let register_options: CreationChallengeResponse = wrap_options(&body["options"]);
    let uv_options: RequestChallengeResponse = wrap_options(&body["uvOptions"]);
    let (register_response, _) = fix.authenticator.register(&register_options, RP_ORIGIN);
    let uv_response = fix.authenticator.authenticate(&uv_options, RP_ORIGIN);
    let finish = json!({
        "enrollmentId": body["enrollmentId"],
        "credential": published(&register_response),
        "uvCredential": published(&uv_response),
        "deviceLabel": "once",
    });
    let (status, doc) = call(&fix.vtc, &fix.admin, ENROLL_FINISH_TASK, finish.clone()).await;
    assert_eq!(status, StatusCode::OK, "first finish: {doc}");
    let (status, doc) = call(&fix.vtc, &fix.admin, ENROLL_FINISH_TASK, finish).await;
    assert_ne!(status, StatusCode::OK, "replay: {doc}");
    assert!(doc.to_string().contains("enrollmentNotFound"), "{doc}");
    let entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.passkeys.len(), 2);
}

/// A finished revocation cannot be finished again.
#[tokio::test]
async fn a_finished_revocation_cannot_be_replayed() {
    let mut fix = build_fixture(true).await;
    let (status, doc) = enrol_second(&mut fix, "second").await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let cred_id = payload(&doc)["credentialId"].as_str().unwrap().to_string();
    let (status, start) = call(
        &fix.vtc,
        &fix.admin,
        REVOKE_START_TASK,
        json!({ "credentialId": cred_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let body = payload(&start).clone();
    let uv_options: RequestChallengeResponse = wrap_options(&body["uvOptions"]);
    let uv_response = fix.authenticator.authenticate(&uv_options, RP_ORIGIN);
    let finish = json!({
        "revocationId": body["revocationId"],
        "uvCredential": published(&uv_response),
    });
    let (status, doc) = call(&fix.vtc, &fix.admin, REVOKE_FINISH_TASK, finish.clone()).await;
    assert_eq!(status, StatusCode::OK, "first finish: {doc}");
    let (status, doc) = call(&fix.vtc, &fix.admin, REVOKE_FINISH_TASK, finish).await;
    assert_ne!(status, StatusCode::OK, "replay: {doc}");
}

/// A finished console sign-in cannot be finished again, and of two racing
/// finishes exactly one signs in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_sign_in_finishes_once() {
    let mut fix = build_fixture(true).await;
    let (status, start, _) = login_leg(&fix, "start", json!({})).await;
    assert_eq!(status, StatusCode::OK, "start: {start}");
    let options: RequestChallengeResponse = wrap_options(&start["options"]);
    let assertion = fix.authenticator.authenticate(&options, RP_ORIGIN);
    let body = json!({ "auth_id": start["authId"], "credential": assertion });
    let (a, b) = tokio::join!(
        login_leg(&fix, "finish", body.clone()),
        login_leg(&fix, "finish", body.clone()),
    );
    assert_eq!(
        [a.0, b.0].iter().filter(|s| **s == StatusCode::OK).count(),
        1,
        "{} / {}",
        a.1,
        b.1
    );
    let (status, doc, _) = login_leg(&fix, "finish", body).await;
    assert_ne!(status, StatusCode::OK, "replay: {doc}");
}

// ---------------------------------------------------------------------------
// `[webauthn.attestation.require] admin`
// ---------------------------------------------------------------------------

async fn require_admin(fix: &Fixture, level: &str) {
    fix.vtc
        .state
        .config
        .write()
        .await
        .webauthn
        .attestation
        .require
        .admin = serde_json::from_value(json!(level)).unwrap();
}

/// A new console passkey that does not meet the admin requirement (the soft
/// authenticator sends no attestation) is refused with the one generic
/// refusal, and nothing is bound. The ceremony asked for `direct`
/// attestation. The step-up gesture from the existing, non-qualifying
/// passkey is still accepted: it is how an administrator moves to a
/// qualifying key.
#[tokio::test]
async fn register_is_refused_when_the_passkey_does_not_meet_the_attestation_requirement() {
    let mut fix = build_fixture(true).await;
    require_admin(&fix, "attested").await;
    let (status, start) = call(&fix.vtc, &fix.admin, ENROLL_START_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "start: {start}");
    assert_eq!(payload(&start)["options"]["attestation"], "direct");

    let (status, doc) = enrol_second(&mut fix, "phone").await;
    assert_ne!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        error_code(&doc),
        Some("auth/passkey/enroll/finish:attestationInvalid"),
        "{doc}"
    );
    assert!(
        doc.to_string().contains(
            "does not meet the attestation requirement for administrator passkeys (attested)"
        ),
        "{doc}"
    );
    let admin_entry = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(admin_entry.passkeys.len(), 1, "nothing was bound");
}

/// The listing says, per passkey, whether it meets the requirement now —
/// and says nothing about it when nothing is required.
#[tokio::test]
async fn list_shows_whether_each_passkey_meets_the_requirement() {
    let fix = build_fixture(true).await;
    let (_, doc) = call(&fix.vtc, &fix.admin, LIST_TASK, json!({})).await;
    let ns = &payload(&doc)["ext"]["org.openvtc.webauthn"];
    assert!(ns.get("requirement").is_none(), "{doc}");

    require_admin(&fix, "certified").await;
    let (status, doc) = call(&fix.vtc, &fix.admin, LIST_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let body = payload(&doc);
    let id = body["credentials"][0]["credentialId"].as_str().unwrap();
    let req = &body["ext"]["org.openvtc.webauthn"]["requirement"];
    assert_eq!(req["role"], "admin", "{doc}");
    assert_eq!(req["level"], "certified");
    assert_eq!(req["met"][id], false);
}

/// The passing case: a console passkey with a packed attestation chaining to
/// a configured root meets `configured` (and `attested`), registers, and is
/// listed as meeting it.
#[tokio::test]
async fn register_accepts_a_passkey_attested_under_a_configured_root() {
    let ca = AttestationCa::new("Corporate");
    let mut fix = build_fixture_with(true, Some(&ca)).await;
    require_admin(&fix, "configured").await;
    let (status, doc) = enrol_second_with(&mut fix, "yk", Some(&ca)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let new_id = payload(&doc)["credentialId"].as_str().unwrap().to_string();

    let (status, doc) = call(&fix.vtc, &fix.admin, LIST_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ns = &payload(&doc)["ext"]["org.openvtc.webauthn"];
    assert_eq!(ns["requirement"]["met"][&new_id], true, "{doc}");
    assert_eq!(ns["attestation"][&new_id]["trust"], "verified", "{doc}");
    assert_eq!(
        ns["attestation"][&new_id]["trustSource"], "configured",
        "{doc}"
    );
}

/// The runtime lockout guard: with `admin` above `any`, the last console
/// passkey that meets it, held by the last administrator holding one, cannot
/// be revoked — at start or at finish — and the refusal says why. One that
/// does not qualify can still be revoked.
#[tokio::test]
async fn revoking_the_last_qualifying_admin_passkey_is_refused() {
    let ca = AttestationCa::new("Corporate");
    let mut fix = build_fixture_with(true, Some(&ca)).await;
    let bootstrap_id = get_admin_entry(&fix.vtc.state.passkey_ks, &fix.admin.did)
        .await
        .unwrap()
        .unwrap()
        .passkeys[0]
        .credential_id
        .clone();
    // A second, unattested passkey (registered while nothing was required).
    let (status, doc) = enrol_second(&mut fix, "phone").await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let phone_id = payload(&doc)["credentialId"].as_str().unwrap().to_string();

    require_admin(&fix, "configured").await;
    let (status, start) = call(
        &fix.vtc,
        &fix.admin,
        REVOKE_START_TASK,
        json!({ "credentialId": bootstrap_id }),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "{start}");
    assert_eq!(
        error_code(&start),
        Some("auth/passkey/revoke/start:lastCredential"),
        "{start}"
    );
    assert!(
        start
            .to_string()
            .contains("meets the administrator attestation requirement"),
        "the refusal says why: {start}"
    );

    // The non-qualifying one goes.
    let (status, doc) = revoke(&mut fix, &phone_id).await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    // At `any` there is nothing to protect (the last-passkey guard aside).
    require_admin(&fix, "any").await;
    let (status, _) = enrol_second(&mut fix, "phone2").await;
    assert_eq!(status, StatusCode::OK);
    let (status, doc) = revoke(&mut fix, &bootstrap_id).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}
