//! Wallet sign-in: the default VTA policy for `auth/oob/identify` and
//! `auth/oob/grant` through `vault/sign-trust-task` (base design §5 and §11;
//! sign-in trigger-link contract C5, C6 and C9).
//!
//! - `identify` is signed unattended, for `authentication`, but only in its
//!   exact shape, for an enrolled device, as the entry's principal and for a
//!   DID the entry targets.
//! - `grant` is signed for `assertionMethod` only on a `task-consent/decision`
//!   from the device's UV key approving the digest of exactly that unsigned
//!   grant — a raw hardware key (phone) or a WebAuthn passkey with UV (browser
//!   plugin) — and never twice for one grant `id`.
//! - A UV key is enrolled on `device/register` and replaced on
//!   `device/heartbeat`, both by the device's transport key; a replacement
//!   also needs the current UV key's approval of the new one.

use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_secrets_resolver::secrets::Secret;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use vta_service::operations::device::uv_key_change_digest;
use vta_service::operations::uv_pin::pin_signing_key;
use vta_service::operations::vault::oob_sign_in::grant_digest;
use vta_service::test_support::{
    SoftAuthenticator, TestAppContext, build_test_app, did_for_seed, sign_as,
};
use vti_common::vault::{
    SecretKind, SiteTarget, StoredVaultEntry, VaultEntry, VaultSecret, VaultStatus,
    put_stored_vault_entry,
};

const DEVICE_SEED: u8 = 0x71;
const CONTEXT: &str = "wallet";
const ENTRY: &str = "persona-oob";
const VTC: &str = "did:web:vtc.example";
const SIGN_TT: &str = "https://trusttasks.org/spec/vault/sign-trust-task/0.2";
const KEYS_CREATE: &str = "https://trusttasks.org/spec/keys/create/0.1";
const REGISTER: &str = "https://trusttasks.org/spec/device/register/0.2";
const HEARTBEAT: &str = "https://trusttasks.org/spec/device/heartbeat/0.3";
const IDENTIFY: &str = "https://trusttasks.org/spec/auth/oob/identify/0.1";
const GRANT: &str = "https://trusttasks.org/spec/auth/oob/grant/0.3";
/// The operational exchange's (`prove/0.6`) carried documents.
const IDENTIFY_V0_2: &str = "https://trusttasks.org/spec/auth/oob/identify/0.2";
const GRANT_V0_4: &str = "https://trusttasks.org/spec/auth/oob/grant/0.4";
const DECISION: &str = "https://trusttasks.org/spec/task-consent/decision/0.2";
const AUTHORIZE: &str = "https://trusttasks.org/spec/auth/signing-key/authorize/0.1";
const SIGN_DOCUMENT: &str = "https://trusttasks.org/spec/keys/sign-document/0.1";
const REQUEST_ID: &str = "q1w2e3r4t5y6u7i8o9p0aA";
const RP_ID: &str = "abcdefghijklmnopabcdefghijklmnop";
const ORIGIN: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";

fn now() -> String {
    vta_sdk::tt_time::now_rfc3339_secs()
}

fn k_a() -> String {
    did_for_seed(0x0a).0
}

fn k_b() -> String {
    did_for_seed(0x0b).0
}

struct App {
    router: axum::Router,
    token: String,
    principal: String,
    /// The persona's signing key.
    key_id: String,
    vta_did: String,
    ctx: TestAppContext,
}

fn signed_doc(seed: u8, type_uri: &str, payload: Value, vta: &str) -> Value {
    let mut typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuedAt": now(),
        "issuer": did_for_seed(seed).0,
        "recipient": vta,
        "payload": payload,
    }))
    .expect("envelope deserialises");
    sign_as(seed, &mut typed);
    serde_json::to_value(&typed).expect("envelope serialises")
}

async fn post(app: &App, token: &str, doc: &Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/trust-tasks")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(doc).unwrap()))
        .unwrap();
    let resp = app.router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn call(app: &App, type_uri: &str, payload: Value) -> (StatusCode, Value) {
    let doc = signed_doc(DEVICE_SEED, type_uri, payload, &app.vta_did);
    post(app, &app.token, &doc).await
}

/// A persona entry targeting the VTC, and — when `uv_key` is `Some` — the
/// caller registered as a mobile device with that UV key enrolment
/// (`Some(Value::Null)` registers with no UV key; `None` does not register).
async fn app(uv_key: Option<Value>) -> App {
    app_over(build_test_app().await, uv_key).await
}

/// [`app`] over a test app already built (a sealed one, say).
async fn app_over(built: (axum::Router, TestAppContext), uv_key: Option<Value>) -> App {
    let (router, ctx) = built;
    vta_service::contexts::create_context(&ctx.contexts_ks, CONTEXT, "Wallet personas")
        .await
        .expect("context");
    let token = ctx
        .mint_token(&did_for_seed(DEVICE_SEED).0, "admin", vec![])
        .await;
    let mut app = App {
        router,
        token,
        principal: String::new(),
        key_id: String::new(),
        vta_did: ctx.vta_did.clone(),
        ctx,
    };

    let (status, body) = call(
        &app,
        KEYS_CREATE,
        json!({ "keyType": "ed25519", "derivationPath": "", "label": "persona", "contextId": CONTEXT }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "keys/create: {body}");
    let key = &body["payload"]["key"];
    // The entry keeps the key as stored, as `vault/upsert` writes it: the
    // name `keys/create` answered with resolves in the creator's namespace
    // (VTI-B084).
    let name = key["keyId"].as_str().expect("keyId").to_string();
    let handle = vta_keys::owner::handle_of(&app.ctx.keys_ks, &did_for_seed(DEVICE_SEED).0, None)
        .await
        .expect("creator's handle");
    let key_id = vta_keys::owner::resolve(&app.ctx.keys_ks, handle.as_deref(), &name)
        .await
        .expect("creator's key");
    let principal = format!("did:key:{}", key["publicKey"].as_str().expect("publicKey"));

    let stamp = "2026-01-01T00:00:00Z".to_string();
    let entry = StoredVaultEntry {
        entry: VaultEntry {
            id: ENTRY.to_string(),
            context_id: CONTEXT.to_string(),
            targets: vec![SiteTarget::Did {
                did: VTC.to_string(),
            }],
            label: "Persona".to_string(),
            secret_kind: SecretKind::DidSelfIssued,
            tags: Vec::new(),
            notes: None,
            favicon: None,
            selectors: Vec::new(),
            custom_field_names: Vec::new(),
            attachments: Vec::new(),
            expires_at: None,
            breached_at: None,
            password_changed_at: None,
            created_at: stamp.clone(),
            created_by: None,
            updated_at: stamp,
            updated_by: None,
            last_used_at: None,
            version: 1,
            principal_did: Some(principal.clone()),
            status: VaultStatus::Active,
            archived_at: None,
            deleted_at: None,
            grace_until: None,
        },
        secret: VaultSecret::DidSelfIssued {
            did: principal.clone(),
            signing_key_id: key_id.clone(),
            secure_notes: None,
        },
    };
    app.key_id = name;
    put_stored_vault_entry(&app.ctx.vault_ks, &entry)
        .await
        .expect("seed the persona entry");
    app.principal = principal;

    if let Some(uv) = uv_key {
        let mut payload = json!({
            "consumerKind": { "kind": "companion", "formFactor": "mobile" },
            "displayName": "Test phone",
            "hpkePublicKey": "did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
        });
        if !uv.is_null() {
            payload["ext"] = json!({ "org.openvtc.uv-key": uv });
        }
        let (status, body) = call(&app, REGISTER, payload).await;
        assert_eq!(status, StatusCode::OK, "device/register: {body}");
    }
    app
}

// ─── UV keys ────────────────────────────────────────────────────────────────

/// A P-256 hardware UV key (the Secure Enclave's curve), as a `did:key`.
fn hardware_key(seed: u8) -> (String, Secret) {
    let probe = Secret::generate_p256(None, Some(&[seed; 32])).expect("p256");
    let mb = probe.get_public_keymultibase().expect("multibase");
    let did = format!("did:key:{mb}");
    let secret = Secret::generate_p256(Some(&format!("{did}#{mb}")), Some(&[seed; 32])).unwrap();
    (did, secret)
}

/// An Ed25519 UV key the browser plugin holds sealed under its PRF passkey.
fn prf_sealed_key(seed: u8) -> (String, Secret) {
    let probe = Secret::generate_ed25519(None, Some(&[seed; 32]));
    let mb = probe.get_public_keymultibase().expect("multibase");
    let did = format!("did:key:{mb}");
    let secret = Secret::generate_ed25519(Some(&format!("{did}#{mb}")), Some(&[seed; 32]));
    (did, secret)
}

fn prf_sealed_enrolment(did: &str) -> Value {
    json!({ "kind": "prfSealedKey", "did": did, "hardwareBacked": false, "biometricGated": false })
}

fn hardware_enrolment(did: &str) -> Value {
    json!({ "kind": "hardwareKey", "did": did, "hardwareBacked": true, "biometricGated": true })
}

fn passkey_enrolment(auth: &SoftAuthenticator) -> Value {
    let reg = auth.register(RP_ID, ORIGIN, "AAAAAAAAAAAAAAAAAAAAAA");
    json!({
        "kind": "webauthn",
        "credentialId": reg.credential_id,
        "publicKeyMultibase": reg.public_key_multibase,
        "rpId": RP_ID,
        "origin": ORIGIN,
        "hardwareBacked": true,
        "biometricGated": false,
    })
}

/// The Ed25519 transport key of the device `seed` names.
fn transport_secret(seed: u8) -> Secret {
    let (_, vm) = did_for_seed(seed);
    Secret::generate_ed25519(Some(&vm), Some(&[seed; 32]))
}

// ─── Documents ──────────────────────────────────────────────────────────────

fn identify(app: &App) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": IDENTIFY,
        "issuer": app.principal,
        "recipient": VTC,
        "issuedAt": now(),
        "payload": { "requestId": REQUEST_ID, "approverKey": k_a(), "enteredNumber": "47" },
    })
}

fn grant(app: &App) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": GRANT,
        "issuer": app.principal,
        "recipient": VTC,
        "issuedAt": now(),
        "payload": {
            "requestId": REQUEST_ID,
            "decision": "approve",
            "sessionKey": k_b(),
            "approverKey": k_a(),
            "origin": "https://portal.vtc.example",
            "contextDigest": "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR",
            "sessionEndsAt": vta_sdk::tt_time::stamp_secs(affinidi_time::now() + std::time::Duration::from_hours(1)),
        },
    })
}

/// [`grant`] as a `login` `grant/0.4`.
fn grant_v0_4(app: &App) -> Value {
    let mut g = grant(app);
    g["type"] = json!(GRANT_V0_4);
    g["payload"]["purpose"] = json!("login");
    g
}

/// A `task-consent/decision/0.2` approving `digest`, issued and signed by
/// `signer`, optionally carrying `evidence`.
async fn decision(
    app: &App,
    issuer: &str,
    signer: &Secret,
    digest: &str,
    evidence: Option<Value>,
) -> Value {
    let mut payload =
        json!({ "challenge": digest, "payloadDigest": digest, "decision": "approve" });
    if let Some(e) = evidence {
        payload["evidence"] = e;
    }
    let unsigned = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": DECISION,
        "issuer": issuer,
        "recipient": app.vta_did,
        "issuedAt": now(),
        "payload": payload,
    });
    let proof = DataIntegrityProof::sign(
        &unsigned,
        signer,
        SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .expect("sign the decision");
    let mut signed = unsigned;
    signed["proof"] = serde_json::to_value(proof).unwrap();
    signed
}

async fn hardware_decision(app: &App, uv: &(String, Secret), grant: &Value) -> Value {
    let digest = grant_digest(grant).unwrap();
    decision(app, &uv.0, &uv.1, &digest, None).await
}

async fn passkey_decision(
    app: &App,
    auth: &SoftAuthenticator,
    grant: &Value,
    user_verified: bool,
) -> Value {
    passkey_decision_by(app, DEVICE_SEED, auth, grant, user_verified).await
}

/// A passkey decision issued and signed by the transport key of `device`,
/// carrying `auth`'s assertion.
async fn passkey_decision_by(
    app: &App,
    device: u8,
    auth: &SoftAuthenticator,
    grant: &Value,
    user_verified: bool,
) -> Value {
    let digest = grant_digest(grant).unwrap();
    passkey_decision_over(app, device, auth, &digest, user_verified).await
}

/// A passkey decision over `digest`, issued and signed by the transport key of
/// `device`, carrying `auth`'s assertion.
async fn passkey_decision_over(
    app: &App,
    device: u8,
    auth: &SoftAuthenticator,
    digest: &str,
    user_verified: bool,
) -> Value {
    let digest = digest.to_string();
    // Chrome signs an extension's assertion over SHA-256 of its origin
    // (`chrome-extension://<id>`), not of the bare id it passed as `rpId`.
    let a = auth.assert(
        ORIGIN,
        ORIGIN,
        &URL_SAFE_NO_PAD.encode(digest.as_bytes()),
        user_verified,
    );
    let evidence = json!({
        "kind": "webauthn",
        "assertion": {
            "id": a.credential_id,
            "rawId": a.credential_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": a.client_data_json,
                "authenticatorData": a.authenticator_data,
                "signature": a.signature,
            },
        },
    });
    decision(
        app,
        &did_for_seed(device).0,
        &transport_secret(device),
        &digest,
        Some(evidence),
    )
    .await
}

/// A decision by which `signer` (the current UV key, or for a passkey the
/// transport key) approves replacing the caller's (`DEVICE_SEED`'s) UV key
/// with `new_key`.
async fn change_decision(
    app: &App,
    issuer: &str,
    signer: &Secret,
    new_key: &Value,
    evidence: Option<Value>,
) -> Value {
    change_decision_for(
        app,
        &did_for_seed(DEVICE_SEED).0,
        issuer,
        signer,
        new_key,
        evidence,
    )
    .await
}

/// [`change_decision`] for the device `device_did`.
async fn change_decision_for(
    app: &App,
    device_did: &str,
    issuer: &str,
    signer: &Secret,
    new_key: &Value,
    evidence: Option<Value>,
) -> Value {
    let digest = uv_key_change_digest(device_did, new_key).unwrap();
    decision(app, issuer, signer, &digest, evidence).await
}

/// A heartbeat payload replacing the UV key with `new_key`, approved by
/// `decision`.
fn replace_uv_key(new_key: &Value, decision: Value) -> Value {
    json!({ "ext": {
        "org.openvtc.uv-key": new_key,
        "org.openvtc.uv-key-change": { "decision": decision },
    } })
}

async fn audit_text(app: &App) -> String {
    app.ctx
        .state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
        .into_iter()
        .map(|(_, v)| String::from_utf8_lossy(&v).into_owned())
        .collect()
}

async fn sign(app: &App, envelope: &Value, decision: Option<Value>) -> (StatusCode, Value) {
    let mut payload = json!({ "entryId": ENTRY, "unsignedEnvelope": envelope });
    if let Some(d) = decision {
        payload["ext"] = json!({ "org.openvtc.uv-consent": { "decision": d } });
    }
    call(app, SIGN_TT, payload).await
}

fn assert_signed(status: StatusCode, body: &Value, purpose: &str) {
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["payload"]["signedEnvelope"]["proof"]["proofPurpose"], purpose,
        "{body}"
    );
}

fn assert_refused(status: StatusCode, body: &Value, code: &str) {
    let text = body.to_string();
    assert!(
        status != StatusCode::OK || !text.contains("signedEnvelope"),
        "expected a refusal: {text}"
    );
    assert!(
        text.contains(code) && !text.contains("signedEnvelope"),
        "expected {code}: {text}"
    );
}

/// A bearer request from a device whose entry no longer confers access: refused
/// as unauthenticated, and never a signed envelope.
fn assert_withdrawn(status: StatusCode, body: &Value) {
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(!body.to_string().contains("signedEnvelope"), "{body}");
}

// ─── identify ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn identify_is_signed_without_user_verification_for_authentication() {
    let app = app(Some(Value::Null)).await;
    let (status, body) = sign(&app, &identify(&app), None).await;
    assert_signed(status, &body, "authentication");
}

#[tokio::test]
async fn identify_must_match_the_schema_exactly() {
    let app = app(Some(Value::Null)).await;

    let mut extra = identify(&app);
    extra["payload"]["ext"] = json!({ "org.example": { "x": 1 } });
    let (s, b) = sign(&app, &extra, None).await;
    assert_refused(s, &b, "oobDocumentInvalid");

    let mut number = identify(&app);
    number["payload"]["enteredNumber"] = json!(47);
    let (s, b) = sign(&app, &number, None).await;
    assert_refused(s, &b, "oobDocumentInvalid");

    let mut member = identify(&app);
    member["ext"] = json!({ "org.example": {} });
    let (s, b) = sign(&app, &member, None).await;
    assert_refused(s, &b, "oobDocumentInvalid");

    let mut version = identify(&app);
    version["type"] = json!("https://trusttasks.org/spec/auth/oob/identify/0.3");
    let (s, b) = sign(&app, &version, None).await;
    assert_refused(s, &b, "oobUnsupportedType");

    // identify/0.1's number has two digits; four is identify/0.2's.
    let mut four = identify(&app);
    four["payload"]["enteredNumber"] = json!("4711");
    let (s, b) = sign(&app, &four, None).await;
    assert_refused(s, &b, "oobDocumentInvalid");
}

/// The operational exchange (`prove/0.6`, which a community at key assurance
/// level 2 serves, VTI-KEY-087) carries an `identify/0.2`: signed unattended
/// for `authentication` like `identify/0.1`, with login's two-digit number.
/// The schema's four digits are `deviceEnrol`'s, which this VTA does not
/// serve, so they are refused.
#[tokio::test]
async fn identify_0_2_is_signed_without_user_verification_for_authentication() {
    let app = app(Some(Value::Null)).await;
    let mut doc = identify(&app);
    doc["type"] = json!(IDENTIFY_V0_2);
    let (status, body) = sign(&app, &doc, None).await;
    assert_signed(status, &body, "authentication");
    for number in ["4711", "471", "4a"] {
        let mut doc = identify(&app);
        doc["type"] = json!(IDENTIFY_V0_2);
        doc["payload"]["enteredNumber"] = json!(number);
        let (s, b) = sign(&app, &doc, None).await;
        assert_refused(s, &b, "oobDocumentInvalid");
    }
}

#[tokio::test]
async fn the_recipient_must_be_a_did_the_entry_targets() {
    let app = app(Some(Value::Null)).await;
    let mut doc = identify(&app);
    doc["recipient"] = json!("did:web:elsewhere.example");
    let (s, b) = sign(&app, &doc, None).await;
    assert_refused(s, &b, "oobRecipientNotTarget");
}

#[tokio::test]
async fn a_stale_document_is_refused() {
    let app = app(Some(Value::Null)).await;
    let mut doc = identify(&app);
    doc["issuedAt"] = json!("2026-01-01T00:00:00Z");
    let (s, b) = sign(&app, &doc, None).await;
    assert_refused(s, &b, "oobStale");
}

#[tokio::test]
async fn only_an_enrolled_device_gets_sign_in_documents_signed() {
    let app = app(None).await;
    let (s, b) = sign(&app, &identify(&app), None).await;
    assert_refused(s, &b, "oobNotEnrolledDevice");
}

// ─── grant ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_grant_needs_a_uv_decision_and_a_uv_key() {
    let app = app(Some(Value::Null)).await;
    let (s, b) = sign(&app, &grant(&app), None).await;
    assert_refused(s, &b, "oobNoUvKey");

    let uv = hardware_key(0x51);
    let app = app_with_hardware(&uv).await;
    let (s, b) = sign(&app, &grant(&app), None).await;
    assert_refused(s, &b, "oobUvRequired");
}

async fn app_with_hardware(uv: &(String, Secret)) -> App {
    app(Some(hardware_enrolment(&uv.0))).await
}

#[tokio::test]
async fn a_grant_approved_by_the_hardware_uv_key_is_signed_once() {
    let uv = hardware_key(0x52);
    let app = app_with_hardware(&uv).await;
    let g = grant(&app);
    let d = hardware_decision(&app, &uv, &g).await;
    let (s, b) = sign(&app, &g, Some(d.clone())).await;
    assert_signed(s, &b, "assertionMethod");

    // The same grant id is never signed twice, even with a fresh approval.
    let d2 = hardware_decision(&app, &uv, &g).await;
    let (s, b) = sign(&app, &g, Some(d2)).await;
    assert_refused(s, &b, "oobGrantReplayed");
}

/// VTI-VTA-009 / VTI-KEY-081: a grant as a key-role identity — the key its
/// document lists under `assertionMethod` is bound to its `attestation`
/// role — is refused as `policyDeny` before the UV decision is checked: no
/// grant id is recorded, the refusal is audited, and the same grant with the
/// same approval signs once the key is no longer an attestation key, so
/// nothing was spent.
#[tokio::test]
async fn a_grant_as_a_key_role_identity_is_refused_before_its_approval_is_spent() {
    let uv = hardware_key(0x52);
    let app = app_with_hardware(&uv).await;
    let stored = vti_common::vault::get_stored_vault_entry(&app.ctx.vault_ks, ENTRY)
        .await
        .unwrap()
        .expect("the entry");
    let VaultSecret::DidSelfIssued { signing_key_id, .. } = &stored.secret else {
        panic!("a did-self-issued entry");
    };
    let binding_row = format!(
        "{}{signing_key_id}",
        vta_service::operations::dids::role_keys::BINDING_PREFIX
    );
    app.ctx
        .keys_ks
        .insert(
            binding_row.clone(),
            &json!({
                "keyId": signing_key_id,
                "did": app.principal,
                "role": "attestation",
                "slot": "current",
                "assuranceLevel": 2,
                "export": { "neverExportable": true, "inBackups": true },
                "previewId": "test",
                "boundAt": 0,
            }),
        )
        .await
        .unwrap();

    let g = grant(&app);
    let d = hardware_decision(&app, &uv, &g).await;
    let (s, b) = sign(&app, &g, Some(d.clone())).await;
    assert_refused(s, &b, "policyDeny");
    let markers = app
        .ctx
        .state
        .task_consent_ks
        .prefix_iter_raw("oob-grant:")
        .await
        .unwrap();
    assert!(markers.is_empty(), "no grant id is burned");
    assert!(
        audit_text(&app)
            .await
            .contains("vault.sign-trust-task.oob-refused")
    );
    assert!(
        !audit_text(&app).await.contains("key.role_use_refused"),
        "a policy answer, not a key-role alert"
    );

    app.ctx.keys_ks.remove(binding_row).await.unwrap();
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");
}

/// A `grant/0.4` (the operational exchange's, after `prove/0.6`) is a
/// `grant/0.3` with `purpose` added: a `login` one is signed on the device's
/// UV approval for `assertionMethod`, once, exactly as a `grant/0.3` is.
#[tokio::test]
async fn a_login_grant_0_4_approved_by_the_hardware_uv_key_is_signed_once() {
    let uv = hardware_key(0x5e);
    let app = app_with_hardware(&uv).await;
    let g = grant_v0_4(&app);
    let d = hardware_decision(&app, &uv, &g).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");
    let d2 = hardware_decision(&app, &uv, &g).await;
    let (s, b) = sign(&app, &g, Some(d2)).await;
    assert_refused(s, &b, "oobGrantReplayed");
}

/// A `grant/0.4` this VTA does not sign: one for `deviceEnrol` (it would ask
/// the VTA to write an ACL entry, which it does not serve), and a `login` one
/// without `sessionEndsAt` or with an `aclScope`.
#[tokio::test]
async fn a_grant_0_4_for_device_enrolment_or_out_of_shape_is_refused() {
    let uv = hardware_key(0x5f);
    let app = app_with_hardware(&uv).await;
    let mut enrol = grant_v0_4(&app);
    enrol["payload"]["purpose"] = json!("deviceEnrol");
    enrol["payload"]["decision"] = json!("decline");
    enrol["payload"]
        .as_object_mut()
        .unwrap()
        .remove("sessionEndsAt");
    let mut open_ended = grant_v0_4(&app);
    open_ended["payload"]
        .as_object_mut()
        .unwrap()
        .remove("sessionEndsAt");
    // A well-formed aclScope (the specification's example) on a login grant.
    let mut scoped = grant_v0_4(&app);
    scoped["payload"]["aclScope"] = json!({
        "contexts": ["personal"],
        "role": "application",
        "capabilities": { "scope": "listed", "grants": [{ "capability": "memory.read" }] },
        "purposes": { "scope": "listed", "purposes": ["taskExecution"] },
        "keys": { "scope": "none" },
        "expiresAt": vta_sdk::tt_time::stamp_secs(affinidi_time::now() + std::time::Duration::from_hours(24)),
        "consumerKind": { "kind": "service", "serviceKind": "aiAgent" }
    });
    for (g, why) in [
        (enrol, "deviceEnrol"),
        (open_ended, "sessionEndsAt"),
        (scoped, "aclScope"),
    ] {
        let d = hardware_decision(&app, &uv, &g).await;
        let (s, b) = sign(&app, &g, Some(d)).await;
        assert_refused(s, &b, "oobDocumentInvalid");
        assert!(b.to_string().contains(why), "refused for {why}: {b}");
    }
}

#[tokio::test]
async fn a_decision_for_another_grant_or_by_another_key_is_refused() {
    let uv = hardware_key(0x53);
    let app = app_with_hardware(&uv).await;

    // Approves a different grant.
    let g = grant(&app);
    let other = grant(&app);
    let d = hardware_decision(&app, &uv, &other).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");

    // Approves this grant, but not with the enrolled UV key.
    let impostor = hardware_key(0x54);
    let d = hardware_decision(&app, &impostor, &g).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");

    // A refusal does not burn the grant id: the real approval still works.
    let d = hardware_decision(&app, &uv, &g).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");
}

#[tokio::test]
async fn a_grant_approved_by_the_prf_sealed_uv_key_is_signed_once() {
    let uv = prf_sealed_key(0x5a);
    let app = app(Some(prf_sealed_enrolment(&uv.0))).await;
    let g = grant(&app);
    let d = hardware_decision(&app, &uv, &g).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");

    let d2 = hardware_decision(&app, &uv, &g).await;
    let (s, b) = sign(&app, &g, Some(d2)).await;
    assert_refused(s, &b, "oobGrantReplayed");
}

#[tokio::test]
async fn a_prf_sealed_decision_must_be_by_that_key_and_carry_no_evidence() {
    let uv = prf_sealed_key(0x5b);
    let app = app(Some(prf_sealed_enrolment(&uv.0))).await;
    let g = grant(&app);
    let digest = grant_digest(&g).unwrap();

    // Signed by the device's transport key, as a passkey decision is.
    let (device, _) = did_for_seed(DEVICE_SEED);
    let d = decision(&app, &device, &transport_secret(DEVICE_SEED), &digest, None).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");

    // Signed by another key.
    let impostor = prf_sealed_key(0x5c);
    let d = hardware_decision(&app, &impostor, &g).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");

    // Carrying evidence it does not take.
    let d = decision(
        &app,
        &uv.0,
        &uv.1,
        &digest,
        Some(json!({ "kind": "webauthn", "assertion": {} })),
    )
    .await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");

    // None of those burnt the grant id.
    let d = hardware_decision(&app, &uv, &g).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");
}

#[tokio::test]
async fn a_tampered_grant_no_longer_matches_its_approval() {
    let uv = hardware_key(0x55);
    let app = app_with_hardware(&uv).await;
    let g = grant(&app);
    let d = hardware_decision(&app, &uv, &g).await;
    let mut swapped = g.clone();
    swapped["payload"]["sessionKey"] = json!(did_for_seed(0x0c).0);
    let (s, b) = sign(&app, &swapped, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");
}

#[tokio::test]
async fn a_grant_must_match_the_schema_exactly() {
    let uv = hardware_key(0x56);
    let app = app_with_hardware(&uv).await;
    for (field, bad) in [
        ("decision", json!("deny")),
        (
            "sessionEndsAt",
            json!(vta_sdk::tt_time::stamp_secs(
                affinidi_time::now() - std::time::Duration::from_secs(10)
            )),
        ),
        ("contextDigest", json!("sha-256:abc")),
        ("origin", json!("https://portal.vtc.example/members")),
        ("sessionKey", json!("did:web:browser.example")),
    ] {
        let mut g = grant(&app);
        g["payload"][field] = bad.clone();
        let d = hardware_decision(&app, &uv, &g).await;
        let (s, b) = sign(&app, &g, Some(d)).await;
        assert_refused(s, &b, "oobDocumentInvalid");
    }
}

#[tokio::test]
async fn a_grant_approved_with_the_passkey_and_uv_is_signed() {
    let auth = SoftAuthenticator::new(0x61);
    let app = app(Some(passkey_enrolment(&auth))).await;
    let g = grant(&app);
    let d = passkey_decision(&app, &auth, &g, true).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");
}

#[tokio::test]
async fn a_passkey_assertion_without_user_verification_is_refused() {
    let auth = SoftAuthenticator::new(0x62);
    let app = app(Some(passkey_enrolment(&auth))).await;
    let g = grant(&app);
    let d = passkey_decision(&app, &auth, &g, false).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");

    // Another authenticator's assertion is refused too.
    let other = SoftAuthenticator::new(0x63);
    let d = passkey_decision(&app, &other, &g, true).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");
}

// ─── device/register and device/heartbeat ───────────────────────────────────

#[tokio::test]
async fn a_malformed_uv_key_refuses_the_registration() {
    let app = app(None).await;
    let (status, body) = call(
        &app,
        REGISTER,
        json!({
            "consumerKind": { "kind": "companion", "formFactor": "mobile" },
            "displayName": "Test phone",
            "hpkePublicKey": "did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
            "ext": { "org.openvtc.uv-key": {
                "kind": "hardwareKey", "did": hardware_key(0x57).0,
                "hardwareBacked": true, "biometricGated": false } },
        }),
    )
    .await;
    assert!(
        status != StatusCode::OK || body.to_string().contains("uvKeyInvalid"),
        "{body}"
    );
    assert!(body.to_string().contains("uvKeyInvalid"), "{body}");
}

/// Two devices enrolled with one hardware UV key (SEC-4254, VTI #3059). The
/// key's decision names the device it approves a change for, so one decision
/// replaces the key of that device only: the other refuses it, even though it
/// was never spent there, until it brings a decision of its own.
#[tokio::test]
async fn a_uv_key_change_decision_replaces_only_the_device_it_names() {
    let shared = hardware_key(0x5b);
    let new = hardware_key(0x5c);
    let app = app_with_hardware(&shared).await;
    let second = device(
        &app,
        0x86,
        Some("mobile"),
        "Second phone",
        Some(hardware_enrolment(&shared.0)),
    )
    .await;
    let new_key = hardware_enrolment(&new.0);

    // Approved for the first device (the caller): applies there.
    let d = change_decision(&app, &shared.0, &shared.1, &new_key, None).await;
    let (s, b) = call(&app, HEARTBEAT, replace_uv_key(&new_key, d.clone())).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // The same decision, replayed on the second device: refused.
    let (_, b) = call_as(&app, &second, HEARTBEAT, replace_uv_key(&new_key, d)).await;
    assert!(b.to_string().contains("uvKeyChangeProofInvalid"), "{b}");
    let row = acl_row(&app, &second.did()).await;
    let kept = row.device.and_then(|d| d.uv_key).expect("a UV key");
    assert_eq!(
        serde_json::to_value(&kept.enrolment).unwrap(),
        hardware_enrolment(&shared.0),
        "the second device keeps the shared key"
    );

    // Its own decision, naming it, does replace it.
    let d = change_decision_for(&app, &second.did(), &shared.0, &shared.1, &new_key, None).await;
    let (s, b) = call_as(&app, &second, HEARTBEAT, replace_uv_key(&new_key, d)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn the_device_replaces_its_uv_key_on_heartbeat() {
    let old = hardware_key(0x58);
    let new = hardware_key(0x59);
    let app = app_with_hardware(&old).await;
    let new_key = hardware_enrolment(&new.0);

    // The transport key alone cannot replace the second factor: a copied
    // profile holds it.
    let (_, b) = call(
        &app,
        HEARTBEAT,
        json!({ "ext": { "org.openvtc.uv-key": new_key } }),
    )
    .await;
    assert!(b.to_string().contains("uvKeyChangeProofRequired"), "{b}");
    // Nor a decision by the new key, by the transport key, or by the old key
    // for another new key.
    for d in [
        change_decision(&app, &new.0, &new.1, &new_key, None).await,
        change_decision(
            &app,
            &did_for_seed(DEVICE_SEED).0,
            &transport_secret(DEVICE_SEED),
            &new_key,
            None,
        )
        .await,
        change_decision(
            &app,
            &old.0,
            &old.1,
            &hardware_enrolment(&hardware_key(0x5a).0),
            None,
        )
        .await,
    ] {
        let (_, b) = call(&app, HEARTBEAT, replace_uv_key(&new_key, d)).await;
        assert!(b.to_string().contains("uvKeyChangeProofInvalid"), "{b}");
    }
    // A decision for a grant is not a decision for a key change.
    let g = grant(&app);
    let d = hardware_decision(&app, &old, &g).await;
    let (_, b) = call(&app, HEARTBEAT, replace_uv_key(&new_key, d)).await;
    assert!(b.to_string().contains("uvKeyChangeProofInvalid"), "{b}");
    // The old key still approves: nothing was replaced.
    let d = hardware_decision(&app, &old, &g).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");

    // The current key's approval replaces it.
    let d = change_decision(&app, &old.0, &old.1, &new_key, None).await;
    let (status, body) = call(&app, HEARTBEAT, replace_uv_key(&new_key, d)).await;
    assert_eq!(status, StatusCode::OK, "heartbeat: {body}");
    let audit = audit_text(&app).await;
    assert!(
        audit.contains("device.uv-key.replace"),
        "replacement audited"
    );
    assert!(audit.contains("denied"), "refused replacements audited");

    let g = grant(&app);
    let d = hardware_decision(&app, &old, &g).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");

    let d = hardware_decision(&app, &new, &g).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");
}

// ─── Many devices, one member ───────────────────────────────────────────────
//
// A member signs in from several devices at once. Each is its own DID, its own
// ACL entry and its own binding — so its own `consumerKind`, form factor,
// transport key and UV key. The member's own administrative entry (the
// `DEVICE_SEED` caller `app` builds with, standing in for `pnm`) is not a
// device at all.

const BROWSER_A: u8 = 0x81;
const BROWSER_B: u8 = 0x82;
const PHONE: u8 = 0x83;
const DISABLE: &str = "https://trusttasks.org/spec/device/disable/0.1";
const WIPE: &str = "https://trusttasks.org/spec/device/wipe/0.2";
const LIST: &str = "https://trusttasks.org/spec/device/list/0.3";

/// One of the member's devices: an ACL entry of its own in the member's
/// context, as onboarding writes one for every wallet install.
struct Device {
    seed: u8,
    token: String,
    device_id: String,
}

impl Device {
    fn did(&self) -> String {
        did_for_seed(self.seed).0
    }
}

async fn call_as(
    app: &App,
    device: &Device,
    type_uri: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let doc = signed_doc(device.seed, type_uri, payload, &app.vta_did);
    post(app, &device.token, &doc).await
}

async fn sign_as_device(
    app: &App,
    device: &Device,
    envelope: &Value,
    decision: Option<Value>,
) -> (StatusCode, Value) {
    let mut payload = json!({ "entryId": ENTRY, "unsignedEnvelope": envelope });
    if let Some(d) = decision {
        payload["ext"] = json!({ "org.openvtc.uv-consent": { "decision": d } });
    }
    call_as(app, device, SIGN_TT, payload).await
}

/// Give `seed` an ACL entry confined to the member's context (what onboarding
/// writes for a wallet) and, unless `form_factor` is `None`, register it as a
/// companion of that form factor with `uv` as its UV key.
async fn device(
    app: &App,
    seed: u8,
    form_factor: Option<&str>,
    name: &str,
    uv: Option<Value>,
) -> Device {
    let token = app
        .ctx
        .mint_token(&did_for_seed(seed).0, "admin", vec![CONTEXT.to_string()])
        .await;
    let mut d = Device {
        seed,
        token,
        device_id: String::new(),
    };
    if let Some(ff) = form_factor {
        let mut payload = json!({
            "consumerKind": { "kind": "companion", "formFactor": ff },
            "displayName": name,
        });
        if let Some(uv) = uv {
            payload["ext"] = json!({ "org.openvtc.uv-key": uv });
        }
        let (status, body) = call_as(app, &d, REGISTER, payload).await;
        assert_eq!(status, StatusCode::OK, "device/register {name}: {body}");
        d.device_id = body["payload"]["binding"]["deviceId"]
            .as_str()
            .expect("deviceId")
            .to_string();
    }
    d
}

async fn acl_row(app: &App, did: &str) -> vti_common::acl::AclEntry {
    vti_common::acl::get_acl_entry(&app.ctx.acl_ks, did)
        .await
        .expect("read ACL")
        .expect("entry exists")
}

/// The stored row, for comparing before and after.
async fn acl_json(app: &App, did: &str) -> Value {
    serde_json::to_value(acl_row(app, did).await).expect("row serialises")
}

struct Member {
    app: App,
    browser_a: Device,
    auth_a: SoftAuthenticator,
    browser_b: Device,
    auth_b: SoftAuthenticator,
    phone: Device,
    phone_uv: (String, Secret),
}

/// Two browser installs with their own passkeys and a phone with a hardware
/// UV key, all one member's.
async fn member() -> Member {
    let app = app(None).await;
    let auth_a = SoftAuthenticator::new(0x91);
    let auth_b = SoftAuthenticator::new(0x92);
    let phone_uv = hardware_key(0x93);
    let browser_a = device(
        &app,
        BROWSER_A,
        Some("browser"),
        "Chrome on macOS",
        Some(passkey_enrolment(&auth_a)),
    )
    .await;
    let browser_b = device(
        &app,
        BROWSER_B,
        Some("browser"),
        "Firefox on Linux",
        Some(passkey_enrolment(&auth_b)),
    )
    .await;
    let phone = device(
        &app,
        PHONE,
        Some("mobile"),
        "Phone",
        Some(hardware_enrolment(&phone_uv.0)),
    )
    .await;
    Member {
        app,
        browser_a,
        auth_a,
        browser_b,
        auth_b,
        phone,
        phone_uv,
    }
}

/// Each device signs both documents with its own UV key.
async fn assert_device_signs_in(m: &Member, which: &Device) {
    let app = &m.app;
    let (s, b) = sign_as_device(app, which, &identify(app), None).await;
    assert_signed(s, &b, "authentication");
    let g = grant(app);
    let d = if which.seed == PHONE {
        hardware_decision(app, &m.phone_uv, &g).await
    } else {
        let auth = if which.seed == BROWSER_A {
            &m.auth_a
        } else {
            &m.auth_b
        };
        passkey_decision_by(app, which.seed, auth, &g, true).await
    };
    let (s, b) = sign_as_device(app, which, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");
}

#[tokio::test]
async fn two_browsers_and_a_phone_each_sign_in_on_their_own_binding() {
    let m = member().await;
    for d in [&m.browser_a, &m.browser_b, &m.phone] {
        assert_device_signs_in(&m, d).await;
    }

    // Three rows, three bindings, each with its own kind and form factor.
    let ids: std::collections::BTreeSet<_> = [&m.browser_a, &m.browser_b, &m.phone]
        .iter()
        .map(|d| d.device_id.clone())
        .collect();
    assert_eq!(ids.len(), 3, "every device has its own deviceId");
    use vti_common::acl::{CompanionFormFactor, ConsumerKind};
    for (d, ff) in [
        (&m.browser_a, CompanionFormFactor::Browser),
        (&m.browser_b, CompanionFormFactor::Browser),
        (&m.phone, CompanionFormFactor::Mobile),
    ] {
        let row = acl_row(&m.app, &d.did()).await;
        assert_eq!(row.kind, ConsumerKind::Companion { form_factor: ff });
        assert_eq!(row.device.expect("binding").device_id, d.device_id);
    }

    // The member's own administrative entry is not a device: registering three
    // devices left its kind and (absent) binding alone, and it cannot sign in.
    let admin = acl_row(&m.app, &did_for_seed(DEVICE_SEED).0).await;
    assert_eq!(admin.kind, ConsumerKind::default());
    assert!(admin.device.is_none());
    let (s, b) = sign(&m.app, &identify(&m.app), None).await;
    assert_refused(s, &b, "oobNotEnrolledDevice");

    // The member lists all three, each under its own DID.
    let (s, b) = call(&m.app, LIST, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let listed = b["payload"]["devices"].as_array().expect("devices");
    for d in [&m.browser_a, &m.browser_b, &m.phone] {
        let row = listed
            .iter()
            .find(|x| x["deviceId"] == d.device_id.as_str())
            .unwrap_or_else(|| panic!("{} listed: {b}", d.device_id));
        assert_eq!(row["consumerDid"], d.did().as_str());
        assert!(row["ext"]["org.openvtc"]["uvKey"].is_object(), "{row}");
    }
}

#[tokio::test]
async fn each_devices_uv_key_approves_grants_for_that_device_only() {
    let m = member().await;
    let app = &m.app;
    let g = grant(app);

    // Browser B sends browser A's passkey assertion, under B's own transport
    // key: A's credential is not B's.
    let d = passkey_decision_by(app, BROWSER_B, &m.auth_a, &g, true).await;
    let (s, b) = sign_as_device(app, &m.browser_b, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");

    // Browser B relays browser A's whole decision, signed by A: a passkey
    // decision must be by the caller's own transport key.
    let d = passkey_decision_by(app, BROWSER_A, &m.auth_a, &g, true).await;
    let (s, b) = sign_as_device(app, &m.browser_b, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");

    // Browser B relays the phone's hardware-key decision.
    let d = hardware_decision(app, &m.phone_uv, &g).await;
    let (s, b) = sign_as_device(app, &m.browser_b, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");

    // The phone relays browser A's passkey decision.
    let d = passkey_decision_by(app, BROWSER_A, &m.auth_a, &g, true).await;
    let (s, b) = sign_as_device(app, &m.phone, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");

    // None of those burned the grant id: B's own approval signs it.
    let d = passkey_decision_by(app, BROWSER_B, &m.auth_b, &g, true).await;
    let (s, b) = sign_as_device(app, &m.browser_b, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");

    // Replacing B's UV key on heartbeat leaves A's and the phone's alone. The
    // replacement is approved by B's current passkey, with UV — and only that:
    // A's passkey, or B's without UV, approves nothing.
    let auth_b2 = SoftAuthenticator::new(0x94);
    let new_key = passkey_enrolment(&auth_b2);
    let digest = uv_key_change_digest(&did_for_seed(BROWSER_B).0, &new_key).unwrap();
    for d in [
        passkey_decision_over(app, BROWSER_B, &m.auth_a, &digest, true).await,
        passkey_decision_over(app, BROWSER_B, &m.auth_b, &digest, false).await,
    ] {
        let (_, b) = call_as(app, &m.browser_b, HEARTBEAT, replace_uv_key(&new_key, d)).await;
        assert!(b.to_string().contains("uvKeyChangeProofInvalid"), "{b}");
    }
    let d = passkey_decision_over(app, BROWSER_B, &m.auth_b, &digest, true).await;
    let (s, b) = call_as(app, &m.browser_b, HEARTBEAT, replace_uv_key(&new_key, d)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_device_signs_in(&m, &m.browser_a).await;
    assert_device_signs_in(&m, &m.phone).await;
    let g = grant(app);
    let d = passkey_decision_by(app, BROWSER_B, &m.auth_b, &g, true).await;
    let (s, b) = sign_as_device(app, &m.browser_b, &g, Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");
    let d = passkey_decision_by(app, BROWSER_B, &auth_b2, &g, true).await;
    let (s, b) = sign_as_device(app, &m.browser_b, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");
}

#[tokio::test]
async fn disabling_or_wiping_one_device_leaves_the_others_signing_in() {
    let m = member().await;
    let app = &m.app;
    let before_b = acl_json(app, &m.browser_b.did()).await;
    let before_phone = acl_json(app, &m.phone.did()).await;

    // The member disables browser A.
    let (s, b) = call(app, DISABLE, json!({ "deviceId": m.browser_a.device_id })).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // A's session ends with the disable: its very next request — either
    // document, or a re-key — is refused as unauthenticated, before any
    // handler runs (VTI-ACL-001), and signing in again is refused as a
    // disabled device. `oobDeviceDisabled` / `deviceDisabled` remain the
    // handlers' own answer to a sender with no session to end (DIDComm, TSP).
    let (s, b) = sign_as_device(app, &m.browser_a, &identify(app), None).await;
    assert_withdrawn(s, &b);
    let g = grant(app);
    let d = passkey_decision_by(app, BROWSER_A, &m.auth_a, &g, true).await;
    let (s, b) = sign_as_device(app, &m.browser_a, &g, Some(d)).await;
    assert_withdrawn(s, &b);
    let (s, b) = call_as(
        app,
        &m.browser_a,
        HEARTBEAT,
        json!({ "ext": { "org.openvtc.uv-key": passkey_enrolment(&SoftAuthenticator::new(0x95)) } }),
    )
    .await;
    assert_withdrawn(s, &b);

    // The other two rows are untouched and sign in as before.
    assert_eq!(acl_json(app, &m.browser_b.did()).await, before_b);
    assert_eq!(acl_json(app, &m.phone.did()).await, before_phone);
    assert_device_signs_in(&m, &m.browser_b).await;
    assert_device_signs_in(&m, &m.phone).await;

    // Wiping the phone stops the phone, and only the phone.
    let (s, b) = call(
        app,
        WIPE,
        json!({ "deviceId": m.phone.device_id, "reason": "lost", "scope": "full" }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = sign_as_device(app, &m.phone, &identify(app), None).await;
    assert_withdrawn(s, &b);
    assert_device_signs_in(&m, &m.browser_b).await;

    // Each device's state is its own in the listing.
    let (s, b) = call(
        app,
        LIST,
        json!({ "includeDisabled": true, "includeWiped": true }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let devices = b["payload"]["devices"].as_array().expect("devices");
    let state = |id: &str| {
        let row = devices
            .iter()
            .find(|x| x["deviceId"] == id)
            .unwrap_or_else(|| panic!("{id} listed: {b}"));
        (
            row.get("disabledAt").is_some(),
            row.get("wipedAt").is_some(),
        )
    };
    assert_eq!(state(&m.browser_a.device_id), (true, false));
    assert_eq!(state(&m.browser_b.device_id), (false, false));
    assert_eq!(state(&m.phone.device_id), (true, true));
}

#[tokio::test]
async fn a_device_registering_changes_only_its_own_row() {
    let app = app(None).await;
    let auth_a = SoftAuthenticator::new(0x96);
    let a = device(
        &app,
        BROWSER_A,
        Some("browser"),
        "Chrome on macOS",
        Some(passkey_enrolment(&auth_a)),
    )
    .await;
    let a_row = acl_json(&app, &a.did()).await;
    let admin_row = acl_json(&app, &did_for_seed(DEVICE_SEED).0).await;

    // A second install of the same browser registers, then a phone.
    let b = device(&app, BROWSER_B, Some("browser"), "Chrome on macOS", None).await;
    let _phone = device(&app, PHONE, Some("mobile"), "Phone", None).await;
    assert_ne!(a.device_id, b.device_id);
    assert_eq!(acl_json(&app, &a.did()).await, a_row);
    assert_eq!(
        acl_json(&app, &did_for_seed(DEVICE_SEED).0).await,
        admin_row
    );

    // Registering again is refused and changes nothing (the spec: rotate keys).
    let (s, body) = call_as(
        &app,
        &a,
        REGISTER,
        json!({ "consumerKind": { "kind": "companion", "formFactor": "desktop" }, "displayName": "again" }),
    )
    .await;
    assert!(body.to_string().contains("alreadyRegistered"), "{s} {body}");
    assert_eq!(acl_json(&app, &a.did()).await, a_row);
}

/// A device registered before UV keys existed — its stored binding has no
/// `uvKey`, and its row predates `version`, `capabilities` and the rest —
/// still loads, still signs `identify`, and enrols a passkey on heartbeat to
/// approve grants. No re-registration, no re-onboarding.
#[tokio::test]
async fn a_device_enrolled_before_this_change_keeps_signing_in() {
    let app = app(None).await;
    let did = did_for_seed(BROWSER_A).0;
    let legacy = json!({
        "did": did,
        "role": "admin",
        "label": "browser-plugin onboarding",
        "allowed_contexts": [CONTEXT],
        "created_at": 1_780_000_000u64,
        "created_by": did_for_seed(DEVICE_SEED).0,
        "kind": { "kind": "companion", "form-factor": "browser" },
        "device": {
            "deviceId": "dev-legacy",
            "displayName": "VTA Wallet browser extension",
            "registeredAt": "2026-06-01T00:00:00Z",
            "lastSeenAt": "2026-06-02T00:00:00Z",
        },
    });
    app.ctx
        .acl_ks
        .insert(format!("acl:{did}"), &legacy)
        .await
        .expect("write the legacy row");
    let token = app
        .ctx
        .mint_token(&did, "admin", vec![CONTEXT.to_string()])
        .await;
    let dev = Device {
        seed: BROWSER_A,
        token,
        device_id: "dev-legacy".into(),
    };

    let row = acl_row(&app, &did).await;
    assert!(row.device.as_ref().is_some_and(|b| b.uv_key.is_none()));

    let (s, b) = sign_as_device(&app, &dev, &identify(&app), None).await;
    assert_signed(s, &b, "authentication");
    let (s, b) = sign_as_device(&app, &dev, &grant(&app), None).await;
    assert_refused(s, &b, "oobNoUvKey");

    let auth = SoftAuthenticator::new(0x97);
    let (s, b) = call_as(
        &app,
        &dev,
        HEARTBEAT,
        json!({ "ext": { "org.openvtc.uv-key": passkey_enrolment(&auth) } }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let g = grant(&app);
    let d = passkey_decision_by(&app, BROWSER_A, &auth, &g, true).await;
    let (s, b) = sign_as_device(&app, &dev, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");
    assert_eq!(
        acl_row(&app, &did).await.device.expect("binding").device_id,
        "dev-legacy",
        "the binding is the one it always had"
    );
}

// ─── vtaPin: a PIN the VTA checks, with a guess limit ───────────────────────
//
// For a browser with no PRF passkey. The browser enrols the public key of the
// Ed25519 seed HKDF'd from `K` (its PBKDF2 output) as the verifier, and
// approves a grant with a decision signed by its transport key plus
// `pinProof` = that seed's signature over "org.openvtc.uv-pin/v2|" + D.

const PIN_K: [u8; 32] = [0x4b; 32];
const OTHER_K: [u8; 32] = [0x4c; 32];

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A PIN proof over `message`, as the browser makes it from `K`.
fn prove(k: &[u8; 32], message: &str) -> String {
    use ed25519_dalek::Signer as _;
    b64(&pin_signing_key(k).sign(message.as_bytes()).to_bytes())
}

/// A PIN enrolment from `k`, under a fresh random salt: a salt is used by one
/// enrolment only (decision/0.3 consumer item 7).
fn pin_enrolment(k: &[u8; 32]) -> Value {
    json!({
        "kind": "vtaPin",
        "salt": b64(uuid::Uuid::new_v4().as_bytes()),
        "iterations": 600_000,
        "verifier": b64(&pin_signing_key(k).verifying_key().to_bytes()),
        "hardwareBacked": false,
        "biometricGated": false,
    })
}

/// The device's PIN approval of `grant`: a decision by its transport key, and
/// the PIN proof by `k` over the grant digest.
async fn pin_consent(app: &App, grant: &Value, k: &[u8; 32]) -> Value {
    let digest = grant_digest(grant).unwrap();
    let (device, _) = did_for_seed(DEVICE_SEED);
    let d = decision(app, &device, &transport_secret(DEVICE_SEED), &digest, None).await;
    json!({
        "decision": d,
        "pinProof": prove(k, &format!("org.openvtc.uv-pin/v2|{digest}")),
    })
}

async fn sign_with_consent(app: &App, envelope: &Value, consent: Value) -> (StatusCode, Value) {
    call(
        app,
        SIGN_TT,
        json!({
            "entryId": ENTRY,
            "unsignedEnvelope": envelope,
            "ext": { "org.openvtc.uv-consent": consent },
        }),
    )
    .await
}

/// The first value under `key` anywhere in `v` — a refusal's `details` sit at
/// a depth the binding decides.
fn find<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Object(m) => m.get(key).or_else(|| m.values().find_map(|x| find(x, key))),
        Value::Array(a) => a.iter().find_map(|x| find(x, key)),
        _ => None,
    }
}

fn now_secs() -> i64 {
    affinidi_time::unix_seconds(affinidi_time::now())
}

/// Move the device's PIN lock into the past, as waiting it out would.
async fn expire_pin_lock(app: &App) {
    let key = format!("uv-pin:{}", did_for_seed(DEVICE_SEED).0);
    let raw = app
        .ctx
        .acl_ks
        .get_raw(key.clone())
        .await
        .unwrap()
        .expect("a guard row");
    let mut guard: Value = serde_json::from_slice(&raw).unwrap();
    guard["lockedUntil"] = json!(now_secs() - 1);
    app.ctx.acl_ks.insert(key, &guard).await.unwrap();
}

#[tokio::test]
async fn a_grant_approved_with_the_vta_pin_is_signed_once() {
    let app = app(Some(pin_enrolment(&PIN_K))).await;
    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &PIN_K).await).await;
    assert_signed(s, &b, "assertionMethod");

    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &PIN_K).await).await;
    assert_refused(s, &b, "oobGrantReplayed");
}

#[tokio::test]
async fn a_pin_decision_must_be_the_devices_own_and_carry_a_proof() {
    let app = app(Some(pin_enrolment(&PIN_K))).await;
    let g = grant(&app);
    let digest = grant_digest(&g).unwrap();

    // No pinProof.
    let mut c = pin_consent(&app, &g, &PIN_K).await;
    c.as_object_mut().unwrap().remove("pinProof");
    let (s, b) = sign_with_consent(&app, &g, c).await;
    assert_refused(s, &b, "oobUvInvalid");

    // A decision signed by another key.
    let other = prf_sealed_key(0x5d);
    let mut c = pin_consent(&app, &g, &PIN_K).await;
    c["decision"] = decision(&app, &other.0, &other.1, &digest, None).await;
    let (s, b) = sign_with_consent(&app, &g, c).await;
    assert_refused(s, &b, "oobUvInvalid");

    // A proof over another grant's digest is a wrong PIN, counted.
    let mut c = pin_consent(&app, &g, &PIN_K).await;
    c["pinProof"] = json!(prove(&PIN_K, "org.openvtc.uv-pin/v2|zSomethingElse"));
    let (s, b) = sign_with_consent(&app, &g, c).await;
    assert_refused(s, &b, "oobUvPinWrong");

    // None of those burnt the grant id.
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &PIN_K).await).await;
    assert_signed(s, &b, "assertionMethod");
}

#[tokio::test]
async fn a_wrong_pin_reports_attempts_remaining_and_a_right_one_resets_the_count() {
    let app = app(Some(pin_enrolment(&PIN_K))).await;
    for remaining in [4, 3] {
        let g = grant(&app);
        let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &OTHER_K).await).await;
        assert_refused(s, &b, "oobUvPinWrong");
        assert_eq!(
            find(&b, "attemptsRemaining"),
            Some(&json!(remaining)),
            "{b}"
        );
        assert!(find(&b, "lockedUntil").is_none(), "{b}");
    }
    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &PIN_K).await).await;
    assert_signed(s, &b, "assertionMethod");

    // The count started again.
    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &OTHER_K).await).await;
    assert_refused(s, &b, "oobUvPinWrong");
    assert_eq!(find(&b, "attemptsRemaining"), Some(&json!(4)), "{b}");
}

#[tokio::test]
async fn five_wrong_pins_lock_and_each_lock_after_one_expires_is_twice_as_long() {
    let app = app(Some(pin_enrolment(&PIN_K))).await;
    for _ in 0..4 {
        let g = grant(&app);
        let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &OTHER_K).await).await;
        assert_refused(s, &b, "oobUvPinWrong");
    }
    // The fifth locks for 15 minutes.
    let g = grant(&app);
    let before = now_secs();
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &OTHER_K).await).await;
    assert_refused(s, &b, "oobUvPinWrong");
    assert_eq!(find(&b, "attemptsRemaining"), Some(&json!(0)), "{b}");
    let until = find(&b, "lockedUntil")
        .and_then(Value::as_i64)
        .expect("locked");
    assert!((before + 900..=now_secs() + 900).contains(&until), "{b}");

    // While locked even the right PIN is refused, unchecked.
    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &PIN_K).await).await;
    assert_refused(s, &b, "oobUvLocked");
    assert_eq!(find(&b, "lockedUntil"), Some(&json!(until)), "{b}");

    // Once it has expired, one wrong PIN locks again — for 30 minutes.
    expire_pin_lock(&app).await;
    let g = grant(&app);
    let before = now_secs();
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &OTHER_K).await).await;
    assert_refused(s, &b, "oobUvPinWrong");
    let until = find(&b, "lockedUntil")
        .and_then(Value::as_i64)
        .expect("locked");
    assert!((before + 1800..=now_secs() + 1800).contains(&until), "{b}");

    // And then an hour.
    expire_pin_lock(&app).await;
    let g = grant(&app);
    let before = now_secs();
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &OTHER_K).await).await;
    assert_refused(s, &b, "oobUvPinWrong");
    let until = find(&b, "lockedUntil")
        .and_then(Value::as_i64)
        .expect("locked");
    assert!((before + 3600..=now_secs() + 3600).contains(&until), "{b}");

    // The right PIN after the lock signs, and resets the doubling: the next
    // wrong PIN has the full five attempts again.
    expire_pin_lock(&app).await;
    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &PIN_K).await).await;
    assert_signed(s, &b, "assertionMethod");
    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &OTHER_K).await).await;
    assert_refused(s, &b, "oobUvPinWrong");
    assert_eq!(find(&b, "attemptsRemaining"), Some(&json!(4)), "{b}");
}

/// A PIN set with browser plugin 0.2.0, whose verifier is `K` itself, signs a
/// grant after the VTA has started; one that could not be converted is told
/// what to do, under the same code and count.
#[tokio::test]
async fn a_pin_of_plugin_0_2_0_signs_after_the_boot_conversion() {
    use vta_service::operations::uv_pin;
    // The one in sixteen that can be a public key too (`operations::uv_pin`'s
    // tests), and one that cannot.
    let like_a_key: [u8; 32] = URL_SAFE_NO_PAD
        .decode("kPznYE7ENda_dnokYvuCBRiPGc0Rybq6AHUQfM5Fy6k")
        .unwrap()
        .try_into()
        .unwrap();
    let plain: [u8; 32] = URL_SAFE_NO_PAD
        .decode("nscw9OqciJT_bmfM1zrOTMJbYnz9xxsoY9njj5Smq2o")
        .unwrap()
        .try_into()
        .unwrap();
    for (k, converts) in [(plain, true), (like_a_key, false)] {
        let mut enrolment = pin_enrolment(&k);
        enrolment["verifier"] = json!(b64(&k));
        let app = app(Some(enrolment)).await;
        let done = uv_pin::convert_old_pins(&app.ctx.acl_ks, &app.ctx.state.audit_sink)
            .await
            .unwrap();
        assert_eq!(done.converted, usize::from(converts));
        assert_eq!(done.undecided, usize::from(!converts));

        let g = grant(&app);
        let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &k).await).await;
        if converts {
            assert_signed(s, &b, "assertionMethod");
        } else {
            assert_refused(s, &b, "oobUvPinWrong");
            assert_eq!(find(&b, "attemptsRemaining"), Some(&json!(4)), "{b}");
            assert!(b.to_string().contains("connect the browser again"), "{b}");
        }
    }
}

#[tokio::test]
async fn the_pin_verifier_never_leaves_the_vta() {
    let app = app(None).await;
    let verifier = b64(&PIN_K);
    let enrolment = pin_enrolment(&PIN_K);

    // Register (its response carries the binding).
    let (s, register) = call(
        &app,
        REGISTER,
        json!({
            "consumerKind": { "kind": "companion", "formFactor": "browser" },
            "displayName": "Chromium on Linux",
            "ext": { "org.openvtc.uv-key": enrolment.clone() },
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{register}");
    let summary = find(&register, "uvKey").expect("summary").clone();
    assert_eq!(summary["kind"], "vtaPin", "{summary}");
    assert_eq!(summary["salt"], enrolment["salt"], "{summary}");
    assert_eq!(summary["iterations"], 600_000, "{summary}");
    assert_eq!(summary["failedAttempts"], 0, "{summary}");
    assert_eq!(summary["lockedUntil"], Value::Null, "{summary}");

    // One wrong PIN, so the failure is audited.
    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &OTHER_K).await).await;
    assert_refused(s, &b, "oobUvPinWrong");

    // The listing and the heartbeat show the count, never the verifier.
    let (s, list) = call(&app, LIST, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let listed = find(&list, "uvKey").expect("listed summary");
    assert_eq!(listed["failedAttempts"], 1, "{listed}");
    let (s, hb) = call(&app, HEARTBEAT, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{hb}");
    let own = find(&hb, "org.openvtc.uv-key").expect("own summary");
    assert_eq!(own["kind"], "vtaPin", "{hb}");
    assert_eq!(own["failedAttempts"], 1, "{hb}");

    let audit: String = app
        .ctx
        .state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
        .into_iter()
        .map(|(_, v)| String::from_utf8_lossy(&v).into_owned())
        .collect();
    assert!(
        audit.contains("device.uv-key.enrol"),
        "the enrolment is audited"
    );
    assert!(
        audit.contains("device.uv-pin.failed"),
        "the failure is audited"
    );
    for (what, text) in [
        ("register", register.to_string()),
        ("list", list.to_string()),
        ("heartbeat", hb.to_string()),
        ("refusal", b.to_string()),
        ("audit", audit),
    ] {
        assert!(!text.contains(&verifier), "{what} leaks the verifier");
    }
}

#[tokio::test]
async fn replacing_a_pin_needs_the_current_pin() {
    let app = app(Some(pin_enrolment(&PIN_K))).await;
    let uv = prf_sealed_key(0x5e);
    let new_key = prf_sealed_enrolment(&uv.0);
    let change = |k: &[u8; 32]| {
        let canonical = serde_json_canonicalizer::to_string(&new_key).unwrap();
        let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(canonical.as_bytes()));
        prove(k, &format!("org.openvtc.uv-pin/v2|change|{digest}"))
    };

    // No proof.
    let (s, b) = call(
        &app,
        HEARTBEAT,
        json!({ "ext": { "org.openvtc.uv-key": new_key } }),
    )
    .await;
    assert!(s != StatusCode::OK || b.to_string().contains("uvKeyChangeProofRequired"));
    assert!(b.to_string().contains("uvKeyChangeProofRequired"), "{b}");

    // The wrong PIN: counted against the same limit.
    let (s, b) = call(
        &app,
        HEARTBEAT,
        json!({ "ext": {
            "org.openvtc.uv-key": new_key,
            "org.openvtc.uv-key-change": { "pinProof": change(&OTHER_K) },
        } }),
    )
    .await;
    assert!(s != StatusCode::OK || b.to_string().contains("device:uvPinWrong"));
    assert!(b.to_string().contains("device:uvPinWrong"), "{b}");
    assert_eq!(find(&b, "attemptsRemaining"), Some(&json!(4)), "{b}");
    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &OTHER_K).await).await;
    assert_refused(s, &b, "oobUvPinWrong");
    assert_eq!(
        find(&b, "attemptsRemaining"),
        Some(&json!(3)),
        "one limit: {b}"
    );

    // A proof for a different new key does not authorise this one.
    let (_, b) = call(
        &app,
        HEARTBEAT,
        json!({ "ext": {
            "org.openvtc.uv-key": prf_sealed_enrolment(&prf_sealed_key(0x5f).0),
            "org.openvtc.uv-key-change": { "pinProof": change(&PIN_K) },
        } }),
    )
    .await;
    assert!(b.to_string().contains("device:uvPinWrong"), "{b}");

    // The PIN still approves: nothing was replaced.
    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &PIN_K).await).await;
    assert_signed(s, &b, "assertionMethod");

    // The right PIN replaces it.
    let (s, b) = call(
        &app,
        HEARTBEAT,
        json!({ "ext": {
            "org.openvtc.uv-key": new_key,
            "org.openvtc.uv-key-change": { "pinProof": change(&PIN_K) },
        } }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, pin_consent(&app, &g, &PIN_K).await).await;
    assert_refused(s, &b, "oobUvInvalid");
    let d = hardware_decision(&app, &uv, &g).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_signed(s, &b, "assertionMethod");

    // Replacing a key of another kind needs that key's own approval too: the
    // transport key alone no longer swaps a second factor (the copied-profile
    // attack this kind exists to withstand).
    let pin_key = pin_enrolment(&OTHER_K);
    let (_, b) = call(
        &app,
        HEARTBEAT,
        json!({ "ext": { "org.openvtc.uv-key": pin_key } }),
    )
    .await;
    assert!(b.to_string().contains("uvKeyChangeProofRequired"), "{b}");
    let d = change_decision(&app, &uv.0, &uv.1, &pin_key, None).await;
    let (s, b) = call(&app, HEARTBEAT, replace_uv_key(&pin_key, d)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn a_locked_pin_cannot_be_replaced() {
    let app = app(Some(pin_enrolment(&PIN_K))).await;
    for _ in 0..5 {
        let g = grant(&app);
        let _ = sign_with_consent(&app, &g, pin_consent(&app, &g, &OTHER_K).await).await;
    }
    let new_key = pin_enrolment(&OTHER_K);
    let canonical = serde_json_canonicalizer::to_string(&new_key).unwrap();
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(canonical.as_bytes()));
    let (_, b) = call(
        &app,
        HEARTBEAT,
        json!({ "ext": {
            "org.openvtc.uv-key": new_key,
            "org.openvtc.uv-key-change": {
                "pinProof": prove(&PIN_K, &format!("org.openvtc.uv-pin/v2|change|{digest}")),
            },
        } }),
    )
    .await;
    assert!(b.to_string().contains("device:uvKeyLocked"), "{b}");
    assert!(find(&b, "lockedUntil").is_some(), "{b}");
}

// ─── remoteApprover: approve on the phone ───────────────────────────────────
//
// The browser names the member's phone; the VTA pushes a VTA-signed
// `task-consent/request` to it and answers `oobUvPending` until the phone's
// `task-consent/decision/0.2` approves it.

fn remote_enrolment(approver: &str) -> Value {
    json!({ "kind": "remoteApprover", "approver": approver,
            "hardwareBacked": false, "biometricGated": false })
}

/// A member's browser (the `DEVICE_SEED` caller, registered as a browser
/// companion with no UV key) and their phone, an ACL entry as `pnm acl create`
/// writes one, named by the operator as the browser's step-up approver.
async fn browser_and_phone() -> (App, Device) {
    let app = app(None).await;
    let (s, b) = call(
        &app,
        REGISTER,
        json!({
            "consumerKind": { "kind": "companion", "formFactor": "browser" },
            "displayName": "Chromium on Linux",
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let phone = device(&app, PHONE, None, "Phone", None).await;
    let mut browser = acl_row(&app, &did_for_seed(DEVICE_SEED).0).await;
    browser.step_up_approver = Some(phone.did());
    vti_common::acl::store_acl_entry(&app.ctx.acl_ks, &browser)
        .await
        .unwrap();
    (app, phone)
}

async fn enrol_remote(app: &App, approver: &str) -> (StatusCode, Value) {
    call(
        app,
        HEARTBEAT,
        json!({ "ext": { "org.openvtc.uv-key": remote_enrolment(approver) } }),
    )
    .await
}

/// The live request the VTA raised for the browser.
async fn raised(app: &App) -> Vec<vti_common::task_consent::PendingTaskConsent> {
    app.ctx
        .state
        .task_consent_ks
        .prefix_iter_raw("pending:")
        .await
        .unwrap()
        .into_iter()
        .map(|(_, v)| serde_json::from_slice(&v).unwrap())
        .collect()
}

/// The phone's `task-consent/decision/0.2`, as Cierge sends it.
async fn phone_decides(
    app: &App,
    by: &Device,
    pending: &vti_common::task_consent::PendingTaskConsent,
    answer: &str,
) -> (StatusCode, Value) {
    call_as(
        app,
        by,
        DECISION,
        json!({
            "challenge": pending.challenge,
            "payloadDigest": pending.wire_digest,
            "decision": answer,
        }),
    )
    .await
}

fn remote() -> Value {
    json!({ "remote": true })
}

#[tokio::test]
async fn a_remote_approver_must_be_a_phone_the_operator_named() {
    let (app, phone) = browser_and_phone().await;

    // Not itself.
    let (_, b) = enrol_remote(&app, &did_for_seed(DEVICE_SEED).0).await;
    assert!(b.to_string().contains("uvApproverNotPermitted"), "{b}");
    // Not a DID the VTA does not know.
    let (_, b) = enrol_remote(&app, &did_for_seed(0x99).0).await;
    assert!(b.to_string().contains("uvApproverNotPermitted"), "{b}");
    // Not a DID in the ACL that nobody designated (another browser).
    let other = device(&app, BROWSER_B, Some("browser"), "Firefox", None).await;
    let (_, b) = enrol_remote(&app, &other.did()).await;
    assert!(b.to_string().contains("uvApproverNotPermitted"), "{b}");
    // Not a malformed DID.
    let (_, b) = enrol_remote(&app, "phone").await;
    assert!(b.to_string().contains("uvKeyInvalid"), "{b}");
    // Not an entry the browser created itself, even one it designated.
    let minted = did_for_seed(0x9a).0;
    let mut own = vti_common::acl::AclEntry::new(
        &minted,
        vti_common::acl::Role::Reader,
        did_for_seed(DEVICE_SEED).0,
    );
    own.allowed_contexts = vec![CONTEXT.into()];
    vti_common::acl::store_acl_entry(&app.ctx.acl_ks, &own)
        .await
        .unwrap();
    let mut browser = acl_row(&app, &did_for_seed(DEVICE_SEED).0).await;
    browser.step_up_approver = Some(minted.clone());
    vti_common::acl::store_acl_entry(&app.ctx.acl_ks, &browser)
        .await
        .unwrap();
    let (_, b) = enrol_remote(&app, &minted).await;
    assert!(b.to_string().contains("uvApproverNotPermitted"), "{b}");
    browser.step_up_approver = Some(phone.did());
    vti_common::acl::store_acl_entry(&app.ctx.acl_ks, &browser)
        .await
        .unwrap();

    // The picker lists the phone, and only the phone.
    let (s, b) = call(
        &app,
        HEARTBEAT,
        json!({ "ext": { "org.openvtc.uv-approvers": {} } }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let approvers = find(&b, "approvers")
        .and_then(Value::as_array)
        .expect("approvers");
    assert_eq!(approvers.len(), 1, "{b}");
    assert_eq!(approvers[0]["did"], phone.did(), "{b}");

    // The phone enrols.
    let (s, b) = enrol_remote(&app, &phone.did()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let own = find(&b, "org.openvtc.uv-key").expect("summary");
    assert_eq!(own["kind"], "remoteApprover", "{b}");
    assert_eq!(own["approver"], phone.did(), "{b}");
}

/// A `remoteApprover` key is replaced only with the phone's approval: the
/// browser cannot drop the phone and approve its own sign-ins.
#[tokio::test]
async fn a_remote_approver_is_replaced_only_with_the_phones_approval() {
    let (app, phone) = browser_and_phone().await;
    let (s, b) = enrol_remote(&app, &phone.did()).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let own = prf_sealed_key(0x6a);
    let new_key = prf_sealed_enrolment(&own.0);
    let (_, b) = call(
        &app,
        HEARTBEAT,
        json!({ "ext": { "org.openvtc.uv-key": new_key } }),
    )
    .await;
    assert!(b.to_string().contains("uvKeyChangeProofRequired"), "{b}");
    for (issuer, signer) in [
        (own.0.clone(), own.1.clone()),
        (did_for_seed(DEVICE_SEED).0, transport_secret(DEVICE_SEED)),
    ] {
        let d = change_decision(&app, &issuer, &signer, &new_key, None).await;
        let (_, b) = call(&app, HEARTBEAT, replace_uv_key(&new_key, d)).await;
        assert!(b.to_string().contains("uvKeyChangeProofInvalid"), "{b}");
    }
    let d = change_decision(&app, &phone.did(), &transport_secret(PHONE), &new_key, None).await;
    let (s, b) = call(&app, HEARTBEAT, replace_uv_key(&new_key, d)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn a_member_of_an_approver_set_may_be_named_too() {
    let (app, _) = browser_and_phone().await;
    let tablet = device(&app, 0x84, None, "Tablet", None).await;
    let (_, b) = enrol_remote(&app, &tablet.did()).await;
    assert!(b.to_string().contains("uvApproverNotPermitted"), "{b}");
    vta_service::policy::seed_declarative_approvals(
        &app.ctx.policy_ks,
        &[],
        &std::collections::HashMap::from([("phones".to_string(), vec![tablet.did()])]),
        &vta_sdk::tt_time::now_rfc3339_offset(),
    )
    .await
    .unwrap();
    let (s, b) = enrol_remote(&app, &tablet.did()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn a_grant_approved_on_the_phone_is_signed_once() {
    let (app, phone) = browser_and_phone().await;
    let (s, b) = enrol_remote(&app, &phone.did()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let g = grant(&app);

    // The phone is asked once; polling re-reads the same request.
    let (s, b) = sign_with_consent(&app, &g, remote()).await;
    assert_refused(s, &b, "oobUvPending");
    let code = find(&b, "matchCode")
        .and_then(Value::as_str)
        .expect("code")
        .to_string();
    let expires = find(&b, "expiresAt")
        .and_then(Value::as_u64)
        .expect("expiry");
    let now = now_secs() as u64;
    assert!(expires > now && expires <= now + 120, "{b}");
    let (s, b) = sign_with_consent(&app, &g, remote()).await;
    assert_refused(s, &b, "oobUvPending");
    assert_eq!(find(&b, "matchCode"), Some(&json!(code)), "{b}");
    let pending = raised(&app).await;
    assert_eq!(pending.len(), 1, "one request, however often it is polled");
    let p = &pending[0];
    assert_eq!(p.bound_approver.as_deref(), Some(phone.did().as_str()));
    assert_eq!(p.requester_did, did_for_seed(DEVICE_SEED).0);
    assert_eq!(
        vta_sdk::task_consent::match_code(&p.wire_digest).unwrap(),
        code,
        "the browser shows the code the phone shows"
    );

    // A decision without the phone, or a PIN decision, does not stand in.
    let (s, b) = sign(&app, &g, None).await;
    assert_refused(s, &b, "oobUvRequired");

    // The phone approves; the browser's next poll signs.
    let (s, b) = phone_decides(&app, &phone, p, "approve").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(find(&b, "status"), Some(&json!("granted")), "{b}");
    let (s, b) = sign_with_consent(&app, &g, remote()).await;
    assert_signed(s, &b, "assertionMethod");

    // Single use: the same grant again is refused, and nothing is re-asked.
    let (s, b) = sign_with_consent(&app, &g, remote()).await;
    assert_refused(s, &b, "oobGrantReplayed");
    assert!(raised(&app).await.is_empty());

    // The signature is audited as the phone's approval.
    let audit: String = app
        .ctx
        .state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
        .into_iter()
        .map(|(_, v)| String::from_utf8_lossy(&v).into_owned())
        .collect();
    assert!(audit.contains("remoteApprover"), "kind is audited");
    assert!(audit.contains(&phone.did()), "the approver is audited");
}

#[tokio::test]
async fn a_declined_or_lapsed_remote_approval_is_refused() {
    let (app, phone) = browser_and_phone().await;
    enrol_remote(&app, &phone.did()).await;

    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, remote()).await;
    assert_refused(s, &b, "oobUvPending");
    let p = raised(&app).await.remove(0);
    let (s, b) = phone_decides(&app, &phone, &p, "deny").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    for _ in 0..2 {
        let (s, b) = sign_with_consent(&app, &g, remote()).await;
        assert_refused(s, &b, "oobUvDeclined");
    }
    assert!(raised(&app).await.is_empty(), "a decline does not re-ask");

    // A request nobody answered lapses.
    let g = grant(&app);
    let (s, b) = sign_with_consent(&app, &g, remote()).await;
    assert_refused(s, &b, "oobUvPending");
    let mut p = raised(&app).await.remove(0);
    p.expires_at = now_secs() as u64 - 1;
    app.ctx
        .state
        .task_consent_ks
        .insert(format!("pending:{}", p.digest), &p)
        .await
        .unwrap();
    let (s, b) = sign_with_consent(&app, &g, remote()).await;
    assert_refused(s, &b, "oobUvExpired");
    let (s, b) = phone_decides(&app, &phone, &p, "approve").await;
    assert!(b.to_string().contains("noPending"), "{s} {b}");
    let (s, b) = sign_with_consent(&app, &g, remote()).await;
    assert_refused(s, &b, "oobUvExpired");
}

#[tokio::test]
async fn only_the_named_phone_approving_this_grant_counts() {
    let (app, phone) = browser_and_phone().await;
    enrol_remote(&app, &phone.did()).await;
    let g1 = grant(&app);
    let g2 = grant(&app);
    let (s, b) = sign_with_consent(&app, &g1, remote()).await;
    assert_refused(s, &b, "oobUvPending");
    let (s, b) = sign_with_consent(&app, &g2, remote()).await;
    assert_refused(s, &b, "oobUvPending");
    let pending = raised(&app).await;
    assert_eq!(pending.len(), 2);

    // Another device in the ACL answers with the right challenge and digest:
    // it is not the approver this request is bound to.
    let intruder = device(&app, BROWSER_A, Some("browser"), "Other browser", None).await;
    for p in &pending {
        let (s, b) = phone_decides(&app, &intruder, p, "approve").await;
        assert!(
            s != StatusCode::OK && b.to_string().contains("not a member"),
            "{s} {b}"
        );
    }
    // The phone answers with a digest that names no request.
    let mut wrong = pending[0].clone();
    wrong.wire_digest = pending[0].digest.clone();
    let (s, b) = phone_decides(&app, &phone, &wrong, "approve").await;
    assert!(b.to_string().contains("noPending"), "{s} {b}");
    // …or with the other request's challenge.
    let mut crossed = pending[0].clone();
    crossed.challenge = pending[1].challenge.clone();
    let (s, b) = phone_decides(&app, &phone, &crossed, "approve").await;
    assert!(s != StatusCode::OK, "{b}");
    for g in [&g1, &g2] {
        let (s, b) = sign_with_consent(&app, g, remote()).await;
        assert_refused(s, &b, "oobUvPending");
    }

    // Approving one grant's request approves that grant and no other.
    let digest_of = |g: &Value| grant_digest(g).unwrap();
    let _ = digest_of;
    let (s, b) = phone_decides(&app, &phone, &pending[0], "approve").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let mut signed = 0;
    for g in [&g1, &g2] {
        let (s, b) = sign_with_consent(&app, g, remote()).await;
        if s == StatusCode::OK && b.to_string().contains("signedEnvelope") {
            signed += 1;
        } else {
            assert_refused(s, &b, "oobUvPending");
        }
    }
    assert_eq!(signed, 1, "exactly the approved grant is signed");
}

// ─── auth/signing-key/authorize ─────────────────────────────────────────────

/// An `auth/signing-key/authorize/0.1` enrolling `k_b()` as a console key of
/// the persona at the VTC.
fn key_authorization(app: &App) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": AUTHORIZE,
        "issuer": app.principal,
        "recipient": VTC,
        "issuedAt": now(),
        "expiresAt": vta_sdk::tt_time::stamp_secs(affinidi_time::now() + std::time::Duration::from_mins(5)),
        "payload": {
            "signingKeyDid": k_b(),
            "identityDid": app.principal,
            "scope": "console",
            "deviceLabel": "Work laptop",
            "expiresAt": vta_sdk::tt_time::stamp_secs(affinidi_time::now() + std::time::Duration::from_secs(86_400 * 14)),
        },
    })
}

/// The authorization that enrols a console key carries at least a grant's
/// authority, so the vault holds it to the same rule: never signed without
/// the device's UV approval of exactly this document.
#[tokio::test]
async fn a_key_authorization_needs_a_uv_decision() {
    let app = app(Some(Value::Null)).await;
    let (s, b) = sign(&app, &key_authorization(&app), None).await;
    assert_refused(s, &b, "oobNoUvKey");

    let uv = hardware_key(0x61);
    let app = app_with_hardware(&uv).await;
    let (s, b) = sign(&app, &key_authorization(&app), None).await;
    assert_refused(s, &b, "oobUvRequired");

    // An approval of another document does not carry over.
    let other = key_authorization(&app);
    let d = hardware_decision(&app, &uv, &other).await;
    let (s, b) = sign(&app, &key_authorization(&app), Some(d)).await;
    assert_refused(s, &b, "oobUvInvalid");
}

#[tokio::test]
async fn a_key_authorization_approved_by_the_uv_key_is_signed_once() {
    let uv = hardware_key(0x62);
    let app = app_with_hardware(&uv).await;
    let a = key_authorization(&app);
    let d = hardware_decision(&app, &uv, &a).await;
    let (s, b) = sign(&app, &a, Some(d)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b["payload"]["signedEnvelope"]["proof"].is_object(), "{b}");

    let d2 = hardware_decision(&app, &uv, &a).await;
    let (s, b) = sign(&app, &a, Some(d2)).await;
    assert_refused(s, &b, "oobGrantReplayed");
}

#[tokio::test]
async fn a_key_authorization_must_be_exactly_the_schemas_and_the_personas() {
    let uv = hardware_key(0x63);
    let app = app_with_hardware(&uv).await;
    let approved = |doc: Value| {
        let app = &app;
        let uv = &uv;
        async move {
            let d = hardware_decision(app, uv, &doc).await;
            sign(app, &doc, Some(d)).await
        }
    };

    let mut extra = key_authorization(&app);
    extra["payload"]["role"] = json!("admin");
    let (s, b) = approved(extra).await;
    assert_refused(s, &b, "oobDocumentInvalid");

    let mut another = key_authorization(&app);
    another["payload"]["identityDid"] = json!(k_a());
    let (s, b) = approved(another).await;
    assert_refused(s, &b, "oobDocumentInvalid");

    let mut itself = key_authorization(&app);
    itself["payload"]["signingKeyDid"] = json!(app.principal);
    let (s, b) = approved(itself).await;
    assert_refused(s, &b, "oobDocumentInvalid");

    let mut later = key_authorization(&app);
    later["type"] = json!("https://trusttasks.org/spec/auth/signing-key/authorize/0.2");
    let (s, b) = approved(later).await;
    assert_refused(s, &b, "oobUnsupportedType");

    let mut elsewhere = key_authorization(&app);
    elsewhere["recipient"] = json!("did:web:other.example");
    let (s, b) = approved(elsewhere).await;
    assert_refused(s, &b, "oobRecipientNotTarget");
}

/// The general document signer is not a way around the approval: it refuses
/// a grant and a key authorization the persona could sign there by `issuer`.
#[tokio::test]
async fn keys_sign_document_does_not_sign_a_grant_or_a_key_authorization() {
    let uv = hardware_key(0x64);
    let app = app_with_hardware(&uv).await;
    let key_id = app.key_id.clone();
    for document in [grant(&app), key_authorization(&app)] {
        let (s, b) = call(
            &app,
            SIGN_DOCUMENT,
            json!({ "keyId": key_id, "document": document }),
        )
        .await;
        let text = b.to_string();
        assert!(
            s != StatusCode::OK || !text.contains("\"proof\""),
            "signed: {text}"
        );
        assert!(text.contains("permissionDenied"), "{text}");
    }
}

// ─── Remote UV key change: the phone approves replacing itself ──────────────

/// A heartbeat asking to replace a `remoteApprover` key with `new_key` by the
/// phone's remotely-asked approval.
async fn remote_change(app: &App, new_key: &Value) -> (StatusCode, Value) {
    call(
        app,
        HEARTBEAT,
        json!({ "ext": {
            "org.openvtc.uv-key": new_key,
            "org.openvtc.uv-key-change": { "remote": true },
        } }),
    )
    .await
}

/// The key-change requests the VTA raised.
async fn key_changes_raised(app: &App) -> Vec<vti_common::task_consent::PendingTaskConsent> {
    raised(app)
        .await
        .into_iter()
        .filter(|p| p.approver_set == "org.openvtc.uv-key-change")
        .collect()
}

/// The phone's decision over `digest` (as the iOS app builds it: challenge
/// and payloadDigest both the key-change digest), signed and addressed to the
/// VTA. Returned whole so a test can send it again.
fn phone_change_decision(app: &App, digest: &str, answer: &str) -> Value {
    signed_doc(
        PHONE,
        DECISION,
        json!({ "challenge": digest, "payloadDigest": digest, "decision": answer }),
        &app.vta_did,
    )
}

/// The kind of the browser's UV key as stored.
async fn uv_kind(app: &App) -> String {
    let row = acl_row(app, &did_for_seed(DEVICE_SEED).0).await;
    let key = row.device.and_then(|d| d.uv_key).expect("a UV key");
    serde_json::to_value(&key.enrolment).unwrap()["kind"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A browser enrolled with the phone as its `remoteApprover`.
async fn remote_browser() -> (App, Device) {
    let (app, phone) = browser_and_phone().await;
    let (s, b) = enrol_remote(&app, &phone.did()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    (app, phone)
}

#[tokio::test]
async fn a_remote_approver_is_replaced_after_the_phone_approves_remotely() {
    let (app, phone) = remote_browser().await;
    let own = prf_sealed_key(0x6b);
    let new_key = prf_sealed_enrolment(&own.0);
    let digest = uv_key_change_digest(&did_for_seed(DEVICE_SEED).0, &new_key).unwrap();

    // Asked once; a poll re-reads the same request.
    let (s, b) = remote_change(&app, &new_key).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.to_string().contains("device:uvKeyChangePending"), "{b}");
    let code = find(&b, "matchCode")
        .and_then(Value::as_str)
        .expect("code")
        .to_string();
    assert_eq!(
        code,
        vta_sdk::task_consent::match_code(&digest).unwrap(),
        "{b}"
    );
    let (_, b) = remote_change(&app, &new_key).await;
    assert_eq!(find(&b, "matchCode"), Some(&json!(code)), "{b}");
    let pending = key_changes_raised(&app).await;
    assert_eq!(pending.len(), 1);
    let p = &pending[0];
    assert_eq!(
        p.challenge, digest,
        "challenge is the unsalted key-change digest"
    );
    assert_eq!(
        p.wire_digest, digest,
        "payloadDigest is the unsalted key-change digest"
    );
    assert_eq!(p.bound_approver.as_deref(), Some(phone.did().as_str()));
    // Still the old key until the phone answers.
    assert_eq!(uv_kind(&app).await, "remoteApprover");

    let d = phone_change_decision(&app, &digest, "approve");
    let (s, b) = post(&app, &phone.token, &d).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(find(&b, "status"), Some(&json!("granted")), "{b}");
    assert!(key_changes_raised(&app).await.is_empty());

    let (s, b) = remote_change(&app, &new_key).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let own_summary = find(&b, "org.openvtc.uv-key").expect("summary");
    assert_eq!(own_summary["kind"], "prfSealedKey", "{b}");
    let audit = audit_text(&app).await;
    assert!(
        audit.contains("device.uv-key.replace"),
        "the replacement is audited"
    );
}

#[tokio::test]
async fn a_declined_remote_key_change_stays_declined() {
    let (app, phone) = remote_browser().await;
    let new_key = prf_sealed_enrolment(&prf_sealed_key(0x6c).0);
    let digest = uv_key_change_digest(&did_for_seed(DEVICE_SEED).0, &new_key).unwrap();
    let (_, b) = remote_change(&app, &new_key).await;
    assert!(b.to_string().contains("uvKeyChangePending"), "{b}");
    let (s, b) = post(
        &app,
        &phone.token,
        &phone_change_decision(&app, &digest, "deny"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    for _ in 0..2 {
        let (s, b) = remote_change(&app, &new_key).await;
        assert_ne!(s, StatusCode::OK, "{b}");
        assert!(b.to_string().contains("device:uvKeyChangeDeclined"), "{b}");
    }
    assert!(
        key_changes_raised(&app).await.is_empty(),
        "a decline does not re-ask"
    );
    assert_eq!(uv_kind(&app).await, "remoteApprover");
}

#[tokio::test]
async fn a_remote_key_change_decision_is_spent_once() {
    let (app, phone) = remote_browser().await;
    // Re-enrolling the same phone keeps it the approver, so the same
    // decision would verify again if it were not spent.
    let same = remote_enrolment(&phone.did());
    let digest = uv_key_change_digest(&did_for_seed(DEVICE_SEED).0, &same).unwrap();
    let (_, b) = remote_change(&app, &same).await;
    assert!(b.to_string().contains("uvKeyChangePending"), "{b}");
    let d = phone_change_decision(&app, &digest, "approve");
    let (s, b) = post(&app, &phone.token, &d).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = remote_change(&app, &same).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // The same signed decision, inline: already used.
    let (s, b) = call(&app, HEARTBEAT, replace_uv_key(&same, d.clone())).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.to_string().contains("uvKeyChangeProofInvalid"), "{b}");
    // …or sent to the decision handler again: the spine's duplicate-id
    // record answers it without running it, so nothing is stored to spend.
    let _ = post(&app, &phone.token, &d).await;
    assert!(
        app.ctx
            .state
            .task_consent_ks
            .prefix_iter_raw("bdecision:")
            .await
            .unwrap()
            .is_empty(),
        "a re-sent decision leaves nothing to present"
    );
    // …and the remote poll finds nothing left to spend.
    let (s, b) = remote_change(&app, &same).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.to_string().contains("uvKeyChangeExpired"), "{b}");
}

#[tokio::test]
async fn a_remote_approval_applies_only_to_the_enrolment_it_names() {
    let (app, phone) = remote_browser().await;
    let key_a = prf_sealed_enrolment(&prf_sealed_key(0x6d).0);
    let key_b = prf_sealed_enrolment(&prf_sealed_key(0x6e).0);
    let digest_a = uv_key_change_digest(&did_for_seed(DEVICE_SEED).0, &key_a).unwrap();
    let digest_b = uv_key_change_digest(&did_for_seed(DEVICE_SEED).0, &key_b).unwrap();
    let (_, b) = remote_change(&app, &key_a).await;
    assert!(b.to_string().contains("uvKeyChangePending"), "{b}");

    // A decision over another key's digest names no request.
    let (s, b) = post(
        &app,
        &phone.token,
        &phone_change_decision(&app, &digest_b, "approve"),
    )
    .await;
    assert!(
        s != StatusCode::OK && b.to_string().contains("noPending"),
        "{s} {b}"
    );
    // A decision whose challenge and digest disagree is refused.
    let crossed = signed_doc(
        PHONE,
        DECISION,
        json!({ "challenge": digest_b, "payloadDigest": digest_a, "decision": "approve" }),
        &app.vta_did,
    );
    let (s, b) = post(&app, &phone.token, &crossed).await;
    assert_ne!(s, StatusCode::OK, "{b}");

    // The phone approves A; the browser presents B: B is only asked for.
    let (s, b) = post(
        &app,
        &phone.token,
        &phone_change_decision(&app, &digest_a, "approve"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = remote_change(&app, &key_b).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.to_string().contains("uvKeyChangePending"), "{b}");
    // A applies.
    let (s, b) = remote_change(&app, &key_a).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(
        find(&b, "org.openvtc.uv-key").unwrap()["kind"],
        "prfSealedKey",
        "{b}"
    );
}

#[tokio::test]
async fn only_the_enrolled_phone_answers_a_remote_key_change() {
    let (app, _phone) = remote_browser().await;
    let new_key = prf_sealed_enrolment(&prf_sealed_key(0x6f).0);
    let digest = uv_key_change_digest(&did_for_seed(DEVICE_SEED).0, &new_key).unwrap();
    let (_, b) = remote_change(&app, &new_key).await;
    assert!(b.to_string().contains("uvKeyChangePending"), "{b}");
    let intruder = device(&app, BROWSER_A, Some("browser"), "Other browser", None).await;
    let d = signed_doc(
        BROWSER_A,
        DECISION,
        json!({ "challenge": digest, "payloadDigest": digest, "decision": "approve" }),
        &app.vta_did,
    );
    let (s, b) = post(&app, &intruder.token, &d).await;
    assert!(
        s != StatusCode::OK && b.to_string().contains("not a member"),
        "{s} {b}"
    );
    let (s, b) = remote_change(&app, &new_key).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.to_string().contains("uvKeyChangePending"), "{b}");
}

#[tokio::test]
async fn an_unanswered_or_uncollected_remote_key_change_expires() {
    let (app, phone) = remote_browser().await;
    let new_key = prf_sealed_enrolment(&prf_sealed_key(0x70).0);
    let digest = uv_key_change_digest(&did_for_seed(DEVICE_SEED).0, &new_key).unwrap();
    let (_, b) = remote_change(&app, &new_key).await;
    assert!(b.to_string().contains("uvKeyChangePending"), "{b}");
    let mut p = key_changes_raised(&app).await.remove(0);
    p.expires_at = now_secs() as u64 - 1;
    app.ctx
        .state
        .task_consent_ks
        .insert(format!("pending:{}", p.digest), &p)
        .await
        .unwrap();
    let (s, b) = remote_change(&app, &new_key).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.to_string().contains("device:uvKeyChangeExpired"), "{b}");
    let (s, b) = post(
        &app,
        &phone.token,
        &phone_change_decision(&app, &digest, "approve"),
    )
    .await;
    assert!(
        s != StatusCode::OK && b.to_string().contains("noPending"),
        "{s} {b}"
    );

    // A decision the browser never collected lapses too.
    let other = prf_sealed_enrolment(&prf_sealed_key(0x7a).0);
    let other_digest = uv_key_change_digest(&did_for_seed(DEVICE_SEED).0, &other).unwrap();
    let (_, b) = remote_change(&app, &other).await;
    assert!(b.to_string().contains("uvKeyChangePending"), "{b}");
    let (s, b) = post(
        &app,
        &phone.token,
        &phone_change_decision(&app, &other_digest, "approve"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let ks = &app.ctx.state.task_consent_ks;
    for (key, value) in ks.prefix_iter_raw("bdecision:").await.unwrap() {
        let mut d: vti_common::task_consent::BoundDecision =
            serde_json::from_slice(&value).unwrap();
        d.keep_until = now_secs() as u64 - 1;
        ks.insert(key, &d).await.unwrap();
    }
    let (s, b) = remote_change(&app, &other).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.to_string().contains("device:uvKeyChangeExpired"), "{b}");
    assert_eq!(uv_kind(&app).await, "remoteApprover");
}

#[tokio::test]
async fn a_device_has_a_bounded_number_of_remote_key_changes_in_flight() {
    let (app, _phone) = remote_browser().await;
    for (i, seed) in [0x72u8, 0x73, 0x74].into_iter().enumerate() {
        let key = prf_sealed_enrolment(&prf_sealed_key(seed).0);
        let (_, b) = remote_change(&app, &key).await;
        let want = if i < 2 {
            "uvKeyChangePending"
        } else {
            "uvKeyChangeTooMany"
        };
        assert!(b.to_string().contains(want), "#{i}: {b}");
    }
    assert_eq!(key_changes_raised(&app).await.len(), 2);
}

// ─── vault/sign-trust-task/0.4: item 7a (VTI-KEY-089) ───────────────────────
//
// An approval signed for `authentication` — `auth/oob/grant/0.5`,
// `auth/step-up/approve-response/0.8`, `task-consent/decision/0.3` — is signed
// only on the principal's user verification for exactly that envelope, carried
// in `userVerification`: a `task-consent/decision` by the device's UV key, or
// by the device's own key with `webauthn` or `pin` evidence (form 1). The
// decision is spent once, when the signature is made.

const SIGN_TT_0_4: &str = "https://trusttasks.org/spec/vault/sign-trust-task/0.4";
const GRANT_V0_5: &str = "https://trusttasks.org/spec/auth/oob/grant/0.5";
const DECISION_V0_3: &str = "https://trusttasks.org/spec/task-consent/decision/0.3";
const APPROVE_RESPONSE_V0_8: &str = "https://trusttasks.org/spec/auth/step-up/approve-response/0.8";

/// [`grant`] as a `login` `grant/0.5`, signed for `authentication`.
fn grant_v0_5(app: &App) -> Value {
    let mut g = grant_v0_4(app);
    g["type"] = json!(GRANT_V0_5);
    g
}

/// A `task-consent/decision/0.3` approving `digest`, issued and signed — for
/// `authentication`, as 0.3 is — by `signer`, optionally carrying `evidence`.
async fn decision_v0_3(
    app: &App,
    issuer: &str,
    signer: &Secret,
    digest: &str,
    evidence: Option<Value>,
) -> Value {
    let mut payload =
        json!({ "challenge": digest, "payloadDigest": digest, "decision": "approve" });
    if let Some(e) = evidence {
        payload["evidence"] = e;
    }
    let unsigned = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": DECISION_V0_3,
        "issuer": issuer,
        "recipient": app.vta_did,
        "issuedAt": now(),
        "payload": payload,
    });
    let proof = DataIntegrityProof::sign(
        &unsigned,
        signer,
        SignOptions::new().with_proof_purpose("authentication"),
    )
    .await
    .expect("sign the decision");
    let mut signed = unsigned;
    signed["proof"] = serde_json::to_value(proof).unwrap();
    signed
}

async fn uv_decision(app: &App, uv: &(String, Secret), envelope: &Value) -> Value {
    let digest = grant_digest(envelope).unwrap();
    decision_v0_3(app, &uv.0, &uv.1, &digest, None).await
}

/// The device's PIN decision over `envelope`: by its transport key, carrying
/// a `pin` proof by `k` over the decision/0.3 PIN message.
async fn pin_decision(app: &App, envelope: &Value, k: &[u8; 32]) -> Value {
    let digest = grant_digest(envelope).unwrap();
    let message =
        vta_service::operations::uv_pin::decision_pin_message(&app.vta_did, &digest, &digest);
    let (device, _) = did_for_seed(DEVICE_SEED);
    decision_v0_3(
        app,
        &device,
        &transport_secret(DEVICE_SEED),
        &digest,
        Some(json!({ "kind": "pin", "proof": prove(k, &message) })),
    )
    .await
}

async fn sign_v0_4(app: &App, envelope: &Value, uv: Option<Value>) -> (StatusCode, Value) {
    let mut payload = json!({ "entryId": ENTRY, "unsignedEnvelope": envelope });
    if let Some(uv) = uv {
        payload["userVerification"] = uv;
    }
    call(app, SIGN_TT_0_4, payload).await
}

/// A `notSignable` refusal with `reason`, and never a signature.
fn assert_not_signable(status: StatusCode, body: &Value, reason: &str) {
    assert_refused(status, body, "notSignable");
    assert_eq!(
        find(body, "reason").and_then(Value::as_str),
        Some(reason),
        "{body}"
    );
}

/// A test app over a sealed store: the PIN verifier is encrypted at rest.
async fn sealed_app(uv_key: Option<Value>) -> App {
    app_over(
        vta_service::test_support::build_sealed_test_app([0x3c; 32]).await,
        uv_key,
    )
    .await
}

#[tokio::test]
async fn a_grant_0_5_approved_by_the_uv_key_is_signed_for_authentication_once() {
    let uv = hardware_key(0x5b);
    let app = app_with_hardware(&uv).await;
    let g = grant_v0_5(&app);
    let d = uv_decision(&app, &uv, &g).await;
    let (s, b) = sign_v0_4(&app, &g, Some(d.clone())).await;
    assert_signed(s, &b, "authentication");
    let audit = audit_text(&app).await;
    assert!(
        audit.contains("vault.sign-trust-task.user-verification"),
        "the approval is audited"
    );
    assert!(audit.contains("hardwareKey"), "with its factor");

    // The decision is spent: the same one, even for the same envelope, is
    // refused before the grant's own replay check.
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_not_signable(s, &b, "userVerificationSpent");
    // A fresh approval of a grant already signed meets the grant's own
    // single-use id.
    let d = uv_decision(&app, &uv, &g).await;
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_refused(s, &b, "oobGrantReplayed");
}

#[tokio::test]
async fn a_grant_0_5_approved_by_the_prf_sealed_uv_key_is_signed() {
    let uv = prf_sealed_key(0x5c);
    let app = app(Some(prf_sealed_enrolment(&uv.0))).await;
    let g = grant_v0_5(&app);
    let d = uv_decision(&app, &uv, &g).await;
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_signed(s, &b, "authentication");
}

#[tokio::test]
async fn an_approval_without_user_verification_is_not_signed_unless_it_declines() {
    let uv = hardware_key(0x5b);
    let app = app_with_hardware(&uv).await;
    let g = grant_v0_5(&app);
    let (s, b) = sign_v0_4(&app, &g, None).await;
    assert_not_signable(s, &b, "userVerificationRequired");

    // Exactly the declining value needs none.
    let mut declined = grant_v0_5(&app);
    declined["payload"]["decision"] = json!("decline");
    let (s, b) = sign_v0_4(&app, &declined, None).await;
    assert_signed(s, &b, "authentication");

    // The other approval types, which the sign-in gate does not know.
    for (t, payload) in [
        (
            DECISION_V0_3,
            json!({ "challenge": "c1", "payloadDigest": "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR", "decision": "approve" }),
        ),
        (
            APPROVE_RESPONSE_V0_8,
            json!({ "subject": app.principal, "challenge": "c1", "decision": "approved" }),
        ),
    ] {
        let env = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": t,
            "issuer": app.principal,
            "recipient": VTC,
            "issuedAt": now(),
            "payload": payload,
        });
        let (s, b) = sign_v0_4(&app, &env, None).await;
        assert_not_signable(s, &b, "userVerificationRequired");
        let d = uv_decision(&app, &uv, &env).await;
        let (s, b) = sign_v0_4(&app, &env, Some(d)).await;
        assert_signed(s, &b, "authentication");
    }
}

/// VTI-KEY-089 in every version: the `assertionMethod` approval versions
/// (`auth/step-up/approve-response/0.7`, `task-consent/decision/0.2`) that
/// approve are signed only on item 7a user verification of exactly that
/// envelope, like the `authentication` ones; with it they are signed, still for
/// `assertionMethod`; declining needs none; and `vault/sign-trust-task/0.2`,
/// which cannot carry user verification, refuses them.
#[tokio::test]
async fn vti_key_089_the_assertion_method_approval_versions_need_user_verification() {
    let uv = hardware_key(0x5b);
    let app = app_with_hardware(&uv).await;
    for (t, payload, declining) in [
        (
            DECISION,
            json!({ "challenge": "c1", "payloadDigest": "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR", "decision": "approve" }),
            "deny",
        ),
        (
            "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
            json!({ "subject": app.principal, "challenge": "c1", "decision": "approved" }),
            "denied",
        ),
    ] {
        let env = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": t,
            "issuer": app.principal,
            "recipient": VTC,
            "issuedAt": now(),
            "payload": payload,
        });
        // 0.2 cannot carry user verification.
        let (s, b) = sign(&app, &env, None).await;
        assert_refused(s, &b, "not signed");
        // 0.4 without it.
        let (s, b) = sign_v0_4(&app, &env, None).await;
        assert_not_signable(s, &b, "userVerificationRequired");
        // 0.4 with it.
        let d = uv_decision(&app, &uv, &env).await;
        let (s, b) = sign_v0_4(&app, &env, Some(d)).await;
        assert_signed(s, &b, "assertionMethod");
        // Declining needs none.
        let mut declined = env.clone();
        declined["id"] = json!(format!("urn:uuid:{}", uuid::Uuid::new_v4()));
        declined["payload"]["decision"] = json!(declining);
        let (s, b) = sign_v0_4(&app, &declined, None).await;
        assert_signed(s, &b, "assertionMethod");
    }
}

#[tokio::test]
async fn a_decision_for_another_envelope_is_refused_and_not_spent() {
    let uv = hardware_key(0x5b);
    let app = app_with_hardware(&uv).await;
    let g = grant_v0_5(&app);
    let other = grant_v0_5(&app);
    let d = uv_decision(&app, &uv, &other).await;
    let (s, b) = sign_v0_4(&app, &g, Some(d.clone())).await;
    assert_not_signable(s, &b, "userVerificationInvalid");
    assert!(
        audit_text(&app)
            .await
            .contains("vault.sign-trust-task.uv-refused")
    );
    // Refused, it was not spent: it still approves the envelope it was for.
    let (s, b) = sign_v0_4(&app, &other, Some(d)).await;
    assert_signed(s, &b, "authentication");
}

#[tokio::test]
async fn a_decision_not_by_the_devices_keys_or_not_approving_is_refused() {
    let uv = hardware_key(0x5b);
    let app = app_with_hardware(&uv).await;
    let g = grant_v0_5(&app);
    let digest = grant_digest(&g).unwrap();

    // Another key's decision.
    let stranger = hardware_key(0x5d);
    let d = decision_v0_3(&app, &stranger.0, &stranger.1, &digest, None).await;
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_not_signable(s, &b, "userVerificationInvalid");

    // The device's own key with no evidence.
    let (device, _) = did_for_seed(DEVICE_SEED);
    let d = decision_v0_3(&app, &device, &transport_secret(DEVICE_SEED), &digest, None).await;
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_not_signable(s, &b, "userVerificationInvalid");

    // A decision/0.2 signed for authentication fails its proof.
    let mut d = uv_decision(&app, &uv, &g).await;
    d["type"] = json!(DECISION);
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_not_signable(s, &b, "userVerificationInvalid");

    // A decision/0.2 signed for assertionMethod is accepted.
    let d = hardware_decision(&app, &uv, &g).await;
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_signed(s, &b, "authentication");
}

#[tokio::test]
async fn remote_and_approver_signed_factors_are_refused_by_policy() {
    let app = app(Some(Value::Null)).await;
    let g = grant_v0_5(&app);
    let (s, b) = sign_v0_4(&app, &g, Some(json!({ "remote": true }))).await;
    assert_not_signable(s, &b, "userVerificationFactorRefused");

    let digest = grant_digest(&g).unwrap();
    let (device, _) = did_for_seed(DEVICE_SEED);
    let d = decision_v0_3(
        &app,
        &device,
        &transport_secret(DEVICE_SEED),
        &digest,
        Some(json!({ "kind": "approverSigned", "statement": { "id": "urn:uuid:1" } })),
    )
    .await;
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_not_signable(s, &b, "userVerificationFactorRefused");
}

#[tokio::test]
async fn a_grant_0_5_approved_with_the_passkey_and_uv_is_signed() {
    let auth = SoftAuthenticator::new(0x63);
    let app = app(Some(passkey_enrolment(&auth))).await;
    let g = grant_v0_5(&app);
    let digest = grant_digest(&g).unwrap();
    let a = auth.assert(
        ORIGIN,
        ORIGIN,
        &URL_SAFE_NO_PAD.encode(digest.as_bytes()),
        true,
    );
    let evidence = json!({
        "kind": "webauthn",
        "assertion": {
            "id": a.credential_id,
            "rawId": a.credential_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": a.client_data_json,
                "authenticatorData": a.authenticator_data,
                "signature": a.signature,
            },
        },
    });
    let (device, _) = did_for_seed(DEVICE_SEED);
    let d = decision_v0_3(
        &app,
        &device,
        &transport_secret(DEVICE_SEED),
        &digest,
        Some(evidence.clone()),
    )
    .await;
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_signed(s, &b, "authentication");

    // Without the user-verified flag, refused.
    let g = grant_v0_5(&app);
    let digest = grant_digest(&g).unwrap();
    let a = auth.assert(
        ORIGIN,
        ORIGIN,
        &URL_SAFE_NO_PAD.encode(digest.as_bytes()),
        false,
    );
    let mut evidence = evidence;
    evidence["assertion"]["response"] = json!({
        "clientDataJSON": a.client_data_json,
        "authenticatorData": a.authenticator_data,
        "signature": a.signature,
    });
    let d = decision_v0_3(
        &app,
        &device,
        &transport_secret(DEVICE_SEED),
        &digest,
        Some(evidence),
    )
    .await;
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_not_signable(s, &b, "userVerificationInvalid");
}

#[tokio::test]
async fn a_pin_is_refused_where_its_verifier_is_not_encrypted_at_rest() {
    let app = app(Some(pin_enrolment(&PIN_K))).await;
    let g = grant_v0_5(&app);
    let d = pin_decision(&app, &g, &PIN_K).await;
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_not_signable(s, &b, "userVerificationFactorRefused");
}

#[tokio::test]
async fn a_grant_0_5_approved_with_the_pin_is_signed_and_the_proof_is_not_kept() {
    let app = sealed_app(Some(pin_enrolment(&PIN_K))).await;
    let g = grant_v0_5(&app);
    let d = pin_decision(&app, &g, &PIN_K).await;
    let proof = d["payload"]["evidence"]["proof"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_signed(s, &b, "authentication");

    // Neither the audit trail nor the spent record holds the proof.
    assert!(!audit_text(&app).await.contains(&proof));
    for (_, v) in app
        .ctx
        .state
        .task_consent_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
    {
        assert!(!String::from_utf8_lossy(&v).contains(&proof));
    }
}

#[tokio::test]
async fn wrong_pins_count_down_then_lock() {
    let app = sealed_app(Some(pin_enrolment(&PIN_K))).await;
    for left in (1..5u64).rev() {
        let g = grant_v0_5(&app);
        let d = pin_decision(&app, &g, &OTHER_K).await;
        let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
        assert_not_signable(s, &b, "userVerificationInvalid");
        assert_eq!(find(&b, "attemptsRemaining"), Some(&json!(left)), "{b}");
    }
    // The fifth wrong PIN imposes the lock.
    let g = grant_v0_5(&app);
    let d = pin_decision(&app, &g, &OTHER_K).await;
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_not_signable(s, &b, "userVerificationInvalid");
    assert_eq!(find(&b, "attemptsRemaining"), Some(&json!(0)), "{b}");
    assert!(find(&b, "lockedUntil").is_some(), "{b}");

    // Locked: even the right PIN is refused unchecked, with the lock's end.
    let g = grant_v0_5(&app);
    let d = pin_decision(&app, &g, &PIN_K).await;
    let (s, b) = sign_v0_4(&app, &g, Some(d.clone())).await;
    assert_not_signable(s, &b, "userVerificationLocked");
    assert!(
        find(&b, "lockedUntil")
            .and_then(Value::as_str)
            .is_some_and(|t| t.parse::<affinidi_time::Rfc3339Timestamp>().is_ok()),
        "{b}"
    );

    // Once the lock has passed, the right PIN signs — the same decision, which
    // the lock left unspent.
    expire_pin_lock(&app).await;
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_signed(s, &b, "authentication");
}

#[tokio::test]
async fn a_weak_or_reused_pin_enrolment_is_refused() {
    let app = sealed_app(None).await;
    let register = |uv: Value| {
        json!({
            "consumerKind": { "kind": "companion", "formFactor": "browser" },
            "displayName": "Chromium",
            "ext": { "org.openvtc.uv-key": uv },
        })
    };
    // A salt under 128 bits.
    let mut short = pin_enrolment(&PIN_K);
    short["salt"] = json!(b64(&[0x11; 8]));
    let (s, b) = call(&app, REGISTER, register(short)).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    // Under 600,000 iterations.
    let mut few = pin_enrolment(&PIN_K);
    few["iterations"] = json!(100_000);
    let (s, b) = call(&app, REGISTER, register(few)).await;
    assert_ne!(s, StatusCode::OK, "{b}");

    // A salt is one enrolment's: a second device enrolling it is refused.
    let first = pin_enrolment(&PIN_K);
    let (s, b) = call(&app, REGISTER, register(first.clone())).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let other = device(&app, BROWSER_A, None, "Browser A", None).await;
    let (s, b) = call_as(&app, &other, REGISTER, register(first)).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.to_string().contains("uvKeyInvalid"), "{b}");
}

#[tokio::test]
async fn sign_in_documents_that_are_not_approvals_sign_as_on_0_2() {
    let app = app(Some(Value::Null)).await;
    let (s, b) = sign_v0_4(&app, &identify(&app), None).await;
    assert_signed(s, &b, "authentication");
    let mut id = identify(&app);
    id["type"] = json!(IDENTIFY_V0_2);
    let (s, b) = sign_v0_4(&app, &id, None).await;
    assert_signed(s, &b, "authentication");
}

#[tokio::test]
async fn grant_0_5_is_still_refused_on_0_2() {
    let uv = hardware_key(0x5b);
    let app = app_with_hardware(&uv).await;
    let g = grant_v0_5(&app);
    let d = uv_decision(&app, &uv, &g).await;
    let (s, b) = sign(&app, &g, Some(d)).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(!b.to_string().contains("signedEnvelope"), "{b}");
}

#[tokio::test]
async fn a_grant_0_3_on_0_4_keeps_the_extension_uv_policy() {
    let uv = hardware_key(0x5b);
    let app = app_with_hardware(&uv).await;
    let g = grant(&app);
    let d = hardware_decision(&app, &uv, &g).await;
    let (s, b) = call(
        &app,
        SIGN_TT_0_4,
        json!({
            "entryId": ENTRY,
            "unsignedEnvelope": g,
            "ext": { "org.openvtc.uv-consent": { "decision": d } },
        }),
    )
    .await;
    assert_signed(s, &b, "assertionMethod");
}

/// Everything written to the log while it is held.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// decision/0.3 consumer item 7: a PIN proof is never returned, logged or
/// audited — not by the schema check (whose error quotes the instance), not
/// by a wrong PIN, not by the right one.
#[tokio::test]
async fn a_pin_proof_reaches_no_log_no_answer_and_no_record() {
    let log = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(log.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let app = sealed_app(Some(pin_enrolment(&PIN_K))).await;
    let mut proofs = Vec::new();

    // Out of schema: a decision with no proof of its own fails the
    // `userVerification` oneOf, with the PIN proof inside it.
    let g = grant_v0_5(&app);
    let mut d = pin_decision(&app, &g, &PIN_K).await;
    proofs.push(
        d["payload"]["evidence"]["proof"]
            .as_str()
            .unwrap()
            .to_string(),
    );
    d.as_object_mut().unwrap().remove("proof");
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_ne!(s, StatusCode::OK, "{b}");
    assert!(b.to_string().contains("does not conform"), "{b}");

    // A wrong PIN.
    let g = grant_v0_5(&app);
    let d = pin_decision(&app, &g, &OTHER_K).await;
    proofs.push(
        d["payload"]["evidence"]["proof"]
            .as_str()
            .unwrap()
            .to_string(),
    );
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_not_signable(s, &b, "userVerificationInvalid");

    // The right one.
    let g = grant_v0_5(&app);
    let d = pin_decision(&app, &g, &PIN_K).await;
    proofs.push(
        d["payload"]["evidence"]["proof"]
            .as_str()
            .unwrap()
            .to_string(),
    );
    let (s, b) = sign_v0_4(&app, &g, Some(d)).await;
    assert_signed(s, &b, "authentication");
    let answers = b.to_string();

    let logged = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    assert!(
        logged.contains("payload failed schema validation"),
        "the log was captured"
    );
    let st = &app.ctx.state;
    let mut kept = String::new();
    for ks in [
        &st.audit_ks,
        &st.task_consent_ks,
        &st.acl_ks,
        &st.accepted_ids_ks,
        &st.idempotency_ks,
        &st.vault_ks,
    ] {
        for (k, v) in ks.prefix_iter_raw(Vec::new()).await.unwrap() {
            kept.push_str(&String::from_utf8_lossy(&k));
            kept.push_str(&String::from_utf8_lossy(&v));
        }
    }
    for p in &proofs {
        assert!(!logged.contains(p.as_str()), "a PIN proof reached the log");
        assert!(!kept.contains(p.as_str()), "a PIN proof was kept");
        assert!(!answers.contains(p.as_str()), "a PIN proof was answered");
    }
}

/// A UV key is a key of its own: the device's transport key enrolled as its
/// `hardwareKey` or `prfSealedKey` is refused, since a decision by the UV key
/// carries no other evidence (item 7a).
#[tokio::test]
async fn a_uv_key_that_is_the_devices_own_key_is_refused() {
    let app = app(None).await;
    let (device, _) = did_for_seed(DEVICE_SEED);
    for uv in [hardware_enrolment(&device), prf_sealed_enrolment(&device)] {
        let (s, b) = call(
            &app,
            REGISTER,
            json!({
                "consumerKind": { "kind": "companion", "formFactor": "mobile" },
                "displayName": "Phone",
                "ext": { "org.openvtc.uv-key": uv },
            }),
        )
        .await;
        assert_ne!(s, StatusCode::OK, "{b}");
        assert!(b.to_string().contains("transport key"), "{b}");
    }
}

/// The entry of the DID `did`, an administrator of `contexts`.
async fn set_entry(app: &App, did: &str, contexts: Vec<String>) {
    let mut entry = vti_common::acl::get_acl_entry(&app.ctx.acl_ks, did)
        .await
        .unwrap()
        .unwrap_or_else(|| {
            vti_common::acl::AclEntry::new(did, vti_common::acl::Role::Admin, "test")
        });
    entry.allowed_contexts = contexts;
    vti_common::acl::store_acl_entry(&app.ctx.acl_ks, &entry)
        .await
        .unwrap();
}

/// A user's verification says who decided, not that they may decide as the
/// persona: an approval addressed to this VTA also needs authority over the
/// persona's entry, or, where it has none, the widest there is.
#[tokio::test]
async fn an_approval_addressed_here_needs_authority_over_the_persona() {
    let uv = hardware_key(0x5e);
    let app = app_with_hardware(&uv).await;
    let (device, _) = did_for_seed(DEVICE_SEED);
    set_entry(&app, &device, vec![CONTEXT.into()]).await;
    let to = |recipient: &str, decision: &str| {
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": DECISION_V0_3,
            "issuer": app.principal,
            "recipient": recipient,
            "issuedAt": now(),
            "payload": {
                "challenge": "c", "payloadDigest": "zQm", "decision": decision,
            },
        })
    };
    let sign = async |envelope: Value| {
        let d = uv_decision(&app, &uv, &envelope).await;
        sign_v0_4(&app, &envelope, Some(d)).await
    };
    let refused = |(status, body): (StatusCode, Value)| {
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["payload"]["code"], "permissionDenied", "{body}");
    };

    // No entry, and one that reaches further than the caller's.
    refused(sign(to(&app.vta_did, "approve")).await);
    refused(sign_v0_4(&app, &to(&app.vta_did, "deny"), None).await);
    set_entry(&app, &app.principal, vec![]).await;
    refused(sign(to(&app.vta_did, "approve")).await);
    // Elsewhere it stays the user's decision alone.
    let (s, b) = sign(to(VTC, "approve")).await;
    assert_signed(s, &b, "authentication");
    // One the caller could write.
    set_entry(&app, &app.principal, vec![CONTEXT.into()]).await;
    let (s, b) = sign(to(&app.vta_did, "approve")).await;
    assert_signed(s, &b, "authentication");
}
